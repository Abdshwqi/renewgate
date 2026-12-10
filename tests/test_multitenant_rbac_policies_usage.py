"""Multi-tenancy isolation, RBAC API keys, live immutable policies, and usage ingestion."""

from __future__ import annotations

import sqlite3
from datetime import timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app
from engine.paths import DEFAULT_POLICY_PATH
from tests.conftest import PAID_AT, base_payload, iso

MASTER_KEY = "master_platform_secret_key"


@pytest.fixture
def mt_app(tmp_path: Path):
    db_file = tmp_path / "multitenant.db"
    settings = Settings(
        require_auth=True,
        api_key=MASTER_KEY,
        policy_path=DEFAULT_POLICY_PATH,
        db_path=db_file,
    )
    return create_app(settings), db_file


def test_tenant_isolation_separate_hash_chains_and_cross_tenant_tamper_detection(mt_app):
    app, db_file = mt_app
    master_headers = {"X-API-Key": MASTER_KEY}

    with TestClient(app) as client:
        # Provision two SaaS tenants
        r_acme = client.post(
            "/v1/admin/tenants",
            headers=master_headers,
            json={"tenant_id": "acme", "display_name": "Acme Cloud", "execution_mode": "shadow"},
        )
        assert r_acme.status_code == 201, r_acme.text
        r_globex = client.post(
            "/v1/admin/tenants",
            headers=master_headers,
            json={"tenant_id": "globex", "display_name": "Globex Corp", "execution_mode": "decision_only"},
        )
        assert r_globex.status_code == 201, r_globex.text

        # Duplicate tenant -> 409
        assert (
            client.post(
                "/v1/admin/tenants",
                headers=master_headers,
                json={"tenant_id": "acme", "display_name": "Dup"},
            ).status_code
            == 409
        )

        # Issue scoped evaluator keys for each tenant
        acme_eval = client.post(
            "/v1/admin/tenants/acme/keys",
            headers=master_headers,
            json={"name": "Acme Zendesk Bot", "role": "evaluator"},
        ).json()["raw_api_key"]
        globex_eval = client.post(
            "/v1/admin/tenants/globex/keys",
            headers=master_headers,
            json={"name": "Globex Bot", "role": "evaluator"},
        ).json()["raw_api_key"]
        acme_auditor = client.post(
            "/v1/admin/tenants/acme/keys",
            headers=master_headers,
            json={"name": "Acme CFO ReadOnly", "role": "auditor"},
        ).json()["raw_api_key"]

        # Both tenants evaluate the exact same synthetic payload independently (no cross-tenant collision)
        r1 = client.post("/v1/evaluate", headers={"X-API-Key": acme_eval}, json=base_payload())
        r2 = client.post("/v1/evaluate", headers={"X-API-Key": globex_eval}, json=base_payload())
        assert r1.status_code == 200 and r2.status_code == 200
        assert r1.json()["decision_id"] == r2.json()["decision_id"]
        assert r1.headers["X-RenewGate-Execution"] == "decision-only"

        # /v1/evaluate takes caller-supplied facts, so even Acme's shadow mode records no execution
        acme_recs = client.get(
            f"/v1/reconcile/{r1.json()['decision_id']}", headers={"X-API-Key": acme_auditor}
        ).json()
        assert acme_recs == []

        globex_recs = client.get(
            f"/v1/reconcile/{r2.json()['decision_id']}",
            headers={**master_headers, "X-Tenant-ID": "globex"},
        ).json()
        assert globex_recs == []

        # Metrics and ledger verification are strictly isolated per tenant
        assert client.get("/v1/metrics", headers={"X-API-Key": acme_auditor}).json()["total_decisions"] == 1
        assert client.get("/v1/metrics", headers=master_headers).json()["total_decisions"] == 0  # default tenant

        assert client.get("/v1/ledger/verify", headers={"X-API-Key": acme_auditor}).json()["valid"] is True
        assert (
            client.get(
                "/v1/ledger/verify", headers={**master_headers, "X-Tenant-ID": "globex"}
            ).json()["valid"]
            is True
        )

        # Tenant key spoofing X-Tenant-ID for another tenant -> 403
        spoof = client.post(
            "/v1/evaluate",
            headers={"X-API-Key": acme_eval, "X-Tenant-ID": "globex"},
            json=base_payload(ticket_id="tkt_spoof"),
        )
        assert spoof.status_code == 403

    # Simulate DB-level cross-tenant transplant attack: re-label globex's row into a new tenant
    with TestClient(app) as client:
        client.post(
            "/v1/admin/tenants",
            headers=master_headers,
            json={"tenant_id": "victim", "display_name": "Victim SaaS"},
        )
    conn = sqlite3.connect(db_file, isolation_level=None)
    conn.execute("DROP TRIGGER IF EXISTS audit_ledger_no_update")
    globex_hash = conn.execute(
        "SELECT record_hash FROM audit_ledger WHERE tenant_id = 'globex'"
    ).fetchone()[0]
    conn.execute("UPDATE audit_ledger SET tenant_id = 'victim' WHERE tenant_id = 'globex'")
    conn.execute(
        "UPDATE ledger_head SET row_count = 1, last_record_hash = ? WHERE tenant_id = 'victim'",
        (globex_hash,),
    )
    conn.close()

    with TestClient(app) as client:
        verify_victim = client.get(
            "/v1/ledger/verify", headers={**master_headers, "X-Tenant-ID": "victim"}
        ).json()
        assert verify_victim["valid"] is False
        assert any("prev_hash link broken" in e for e in verify_victim["errors"])


def test_rbac_enforcement_and_key_revocation(mt_app):
    app, _ = mt_app
    master = {"X-API-Key": MASTER_KEY}
    with TestClient(app) as client:
        client.post("/v1/admin/tenants", headers=master, json={"tenant_id": "t1", "display_name": "T1"})
        keys = {}
        for role in ("admin", "evaluator", "telemetry", "reviewer", "auditor"):
            issued = client.post(
                "/v1/admin/tenants/t1/keys",
                headers=master,
                json={"name": f"{role}-key", "role": role},
            ).json()
            keys[role] = issued

        h = {role: {"X-API-Key": keys[role]["raw_api_key"]} for role in keys}

        # Tenant admin cannot create a new platform tenant (403)
        assert (
            client.post(
                "/v1/admin/tenants", headers=h["admin"], json={"tenant_id": "t2", "display_name": "T2"}
            ).status_code
            == 403
        )
        # Tenant admin CAN publish policy for its own tenant; other roles CANNOT (403)
        new_pol = {"policy": {"policy_version": "v2.0.0", "allowed_currencies": ["usd", "eur"]}, "activate": True}
        for denied_role in ("evaluator", "telemetry", "reviewer", "auditor"):
            assert client.post("/v1/policies", headers=h[denied_role], json=new_pol).status_code == 403
        assert client.post("/v1/policies", headers=h["admin"], json=new_pol).status_code == 201

        # Telemetry can ingest usage; evaluator, reviewer, and auditor CANNOT (403 prevents 0-usage forgery)
        usage_body = {"customer_id": "cus_t1_1"}
        for denied_usage_role in ("evaluator", "reviewer", "auditor"):
            assert client.post("/v1/usage/events", headers=h[denied_usage_role], json=usage_body).status_code == 403
        assert client.post("/v1/usage/events", headers=h["telemetry"], json=usage_body).status_code == 201

        # Evaluator can evaluate; telemetry, reviewer, and auditor cannot (403)
        assert client.post("/v1/evaluate", headers=h["telemetry"], json=base_payload()).status_code == 403
        assert client.post("/v1/evaluate", headers=h["reviewer"], json=base_payload()).status_code == 403
        assert client.post("/v1/evaluate", headers=h["auditor"], json=base_payload()).status_code == 403
        ev_res = client.post(
            "/v1/evaluate", headers=h["evaluator"], json=base_payload(post_renewal_usage_events=None)
        )
        assert ev_res.status_code == 200
        dec_id = ev_res.json()["decision_id"]

        # Reviewer can reconcile; evaluator, telemetry, and auditor cannot (403)
        rec_body = {"reviewer_id": "rev_1", "override_verdict": "APPROVED", "override_reason": "manual check"}
        assert client.post(f"/v1/reconcile/{dec_id}", headers=h["evaluator"], json=rec_body).status_code == 403
        assert client.post(f"/v1/reconcile/{dec_id}", headers=h["telemetry"], json=rec_body).status_code == 403
        assert client.post(f"/v1/reconcile/{dec_id}", headers=h["auditor"], json=rec_body).status_code == 403
        assert client.post(f"/v1/reconcile/{dec_id}", headers=h["reviewer"], json=rec_body).status_code == 201

        # Auditor can read metrics and decisions
        assert client.get("/v1/metrics", headers=h["auditor"]).status_code == 200
        assert client.get("/v1/decisions", headers=h["auditor"]).status_code == 200

        # Revoke evaluator key via tenant admin -> immediately returns 401
        rev_resp = client.delete(f"/v1/admin/keys/{keys['evaluator']['key_id']}", headers=h["admin"])
        assert rev_resp.status_code == 204
        assert client.post("/v1/evaluate", headers=h["evaluator"], json=base_payload()).status_code == 401


def test_live_immutable_policy_publishing_and_hot_activation(client):
    # Initially v1.0.0 (USD only) -> EUR escalates
    assert client.post("/v1/evaluate", json=base_payload(ticket_id="t_eur_1", currency="eur")).json()["verdict"] == "ESCALATE_TO_HUMAN"

    # Publish v1.1.0-eu (staged, activate=False) -> active policy remains v1.0.0
    staged = client.post(
        "/v1/policies",
        json={
            "policy": {
                "policy_version": "v1.1.0-eu",
                "allowed_currencies": ["usd", "eur"],
                "max_auto_refund_by_currency": {"usd": 10000, "eur": 9500},
            },
            "activate": False,
        },
    )
    assert staged.status_code == 201
    assert staged.json()["is_active"] is False
    assert client.get("/v1/policy").json()["policy_version"] == "v1.0.0"

    # Re-publishing existing policy_version fails closed (409 immutable)
    assert (
        client.post(
            "/v1/policies",
            json={"policy": {"policy_version": "v1.1.0-eu", "renewal_window_hours": 10}},
        ).status_code
        == 409
    )

    # Activate v1.1.0-eu live without restarting -> EUR ticket now auto-approves immediately
    act = client.post("/v1/policies/v1.1.0-eu/activate")
    assert act.status_code == 200 and act.json()["is_active"] is True
    assert client.get("/v1/policy").json()["policy_version"] == "v1.1.0-eu"

    r_eur = client.post("/v1/evaluate", json=base_payload(ticket_id="t_eur_2", currency="eur"))
    assert r_eur.json()["verdict"] == "AUTO_APPROVE"
    assert r_eur.json()["policy_version"] == "v1.1.0-eu"

    versions = client.get("/v1/policies").json()
    assert [v["policy_version"] for v in versions] == ["v1.1.0-eu", "v1.0.0"]


def test_usage_ingestion_idempotency_and_fail_closed_auto_resolution(client):
    requested = PAID_AT + timedelta(hours=5)

    # 1. Customer with NO usage sync record -> omitting usage signals stays None and escalates
    r_unsynced = client.post(
        "/v1/evaluate",
        json=base_payload(
            ticket_id="t_unsynced",
            customer_id="cus_never_synced",
            post_renewal_usage_events=None,
            usage_synced_at=None,
        ),
    ).json()
    assert r_unsynced["verdict"] == "ESCALATE_TO_HUMAN"
    assert r_unsynced["missing_signals"] == ["post_renewal_usage_events", "usage_synced_at"]

    # 2. Ingest 2 post-renewal events + 1 pre-renewal event (outside window) + 1 duplicate event_id
    ing = client.post(
        "/v1/usage/events",
        json={
            "synced_at": iso(requested - timedelta(minutes=3)),
            "events": [
                {
                    "event_id": "ev_pre",
                    "customer_id": "cus_tracked",
                    "occurred_at": iso(PAID_AT - timedelta(hours=1)),
                },
                {
                    "event_id": "ev_post_1",
                    "customer_id": "cus_tracked",
                    "occurred_at": iso(PAID_AT + timedelta(hours=1)),
                },
                {
                    "event_id": "ev_post_2",
                    "customer_id": "cus_tracked",
                    "occurred_at": iso(PAID_AT + timedelta(hours=2)),
                },
                {
                    "event_id": "ev_post_1",  # duplicate in same batch
                    "customer_id": "cus_tracked",
                    "occurred_at": iso(PAID_AT + timedelta(hours=1)),
                },
            ],
        },
    )
    assert ing.status_code == 201, ing.text
    assert ing.json()["inserted_count"] == 3
    assert ing.json()["duplicate_count"] == 1

    # Evaluate omitting usage signals -> auto-resolves 2 post-renewal events (<= 3 limit) -> AUTO_APPROVE!
    r_ok = client.post(
        "/v1/evaluate",
        json=base_payload(
            ticket_id="t_tracked_approve",
            customer_id="cus_tracked",
            requested_at=iso(requested),
            post_renewal_usage_events=None,
            usage_synced_at=None,
        ),
    ).json()
    assert r_ok["verdict"] == "AUTO_APPROVE"
    assert r_ok["missing_signals"] == []

    # Ingest 3 more post-renewal events (total 5 > 3 limit) -> AUTO_DENY!
    client.post(
        "/v1/usage/events",
        json={
            "synced_at": iso(requested - timedelta(minutes=1)),
            "events": [
                {
                    "event_id": f"ev_extra_{i}",
                    "customer_id": "cus_tracked",
                    "occurred_at": iso(PAID_AT + timedelta(hours=3, minutes=i)),
                }
                for i in range(3)
            ],
        },
    )
    r_deny = client.post(
        "/v1/evaluate",
        json=base_payload(
            ticket_id="t_tracked_deny",
            customer_id="cus_tracked",
            requested_at=iso(requested),
            post_renewal_usage_events=None,
            usage_synced_at=None,
        ),
    ).json()
    assert r_deny["verdict"] == "AUTO_DENY"
    assert [x["rule_code"] for x in r_deny["rule_results"] if x["triggered"]] == ["POST_RENEWAL_USAGE_EXCEEDED"]
