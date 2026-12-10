"""Helpdesk webhook adapter (Zendesk/Intercom) and HMAC-signed audit bundle tests."""

from __future__ import annotations

import json
import sqlite3
from datetime import timedelta
from pathlib import Path

from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app
from engine.paths import PROJECT_ROOT
from integrations.stripe_gateway import HttpStripeGateway
from ledger.audit_bundle import verify_signed_audit_bundle
from scripts import verify_audit_bundle as cli_verifier
from tests.conftest import PAID_AT, base_payload, iso
from tests.test_stripe_integration import MockStripeServer


def test_helpdesk_adapter_stripe_live_and_direct_escalation_modes(tmp_path: Path):
    server = MockStripeServer()
    gw = HttpStripeGateway("sk_test_renewgate", transport=server.transport())
    master = "helpdesk_master_key"
    settings = Settings(
        require_auth=True,
        api_key=master,
        policy_path=PROJECT_ROOT / "policy" / "v1.1.0.json",
        db_path=tmp_path / "helpdesk.db",
        execution_mode="live",
        stripe_api_key="sk_test_renewgate",
        audit_signing_key="audit_secret_999",
    )
    requested = PAID_AT + timedelta(hours=120)
    app = create_app(settings, stripe_gateway=gw, clock=lambda: requested)

    with TestClient(app, headers={"X-API-Key": master}) as client:
        # Usage telemetry synced server-side (the helpdesk never supplies it)
        sync = client.post(
            "/v1/usage/events",
            json={
                "customer_id": "cus_stripe_1",
                "synced_at": iso(requested - timedelta(minutes=2)),
                "events": [
                    {"event_id": f"zd_ev_{i}", "customer_id": "cus_stripe_1", "occurred_at": iso(PAID_AT + timedelta(hours=i + 1))}
                    for i in range(2)
                ],
            },
        )
        assert sync.status_code == 201, sync.text

        # 1. Zendesk webhook via Stripe lookup -> AUTO_APPROVE + live refund + solved status + customer reply
        r_zd = client.post(
            "/v1/integrations/helpdesk/evaluate",
            json={
                "provider": "zendesk",
                "ticket_id": "zd_9001",
                "customer_name": "Sara",
                "customer_id": "cus_stripe_1",  # the ticket requester, as the helpdesk knows them
                "stripe_invoice_id": "in_clean_1",
                "requested_at": iso(requested),
            },
        )
        assert r_zd.status_code == 200, r_zd.text
        zd = r_zd.json()
        assert zd["verdict"]["verdict"] == "AUTO_APPROVE"
        assert zd["execution_mode"] == "live"
        assert zd["recommended_ticket_status"] == "solved"
        assert "renewgate:auto_approve" in zd["suggested_tags"]
        assert "renewgate:stripe_succeeded" in zd["suggested_tags"]
        assert "re_live_1" in zd["internal_note_markdown"]
        assert "Hi Sara," in zd["suggested_customer_reply"]
        assert "240.00 EUR" in zd["suggested_customer_reply"]
        assert len(server.executed_refunds) == 1

        # Stripe mode refuses caller-supplied usage
        r_usage = client.post(
            "/v1/integrations/helpdesk/evaluate",
            json={
                "ticket_id": "zd_9002",
                "stripe_invoice_id": "in_clean_1",
                "post_renewal_usage_events": 0,
                "usage_synced_at": iso(requested),
            },
        )
        assert r_usage.status_code == 422, r_usage.text

        # 2. Intercom direct-mode webhook with open dispute -> ESCALATE_TO_HUMAN + open status + NO auto-reply
        r_ic = client.post(
            "/v1/integrations/helpdesk/evaluate",
            json={
                "provider": "intercom",
                "lookup_from_stripe": False,
                **base_payload(ticket_id="ic_4002", has_open_dispute=True),
            },
        )
        assert r_ic.status_code == 200, r_ic.text
        ic = r_ic.json()
        assert ic["verdict"]["verdict"] == "ESCALATE_TO_HUMAN"
        assert ic["recommended_ticket_status"] == "open"
        assert ic["suggested_customer_reply"] is None
        assert "renewgate:rule_open_dispute_detected" in ic["suggested_tags"]

        # 3. Direct-mode "clean" facts on a live tenant -> advisory only, never executed
        r_direct = client.post(
            "/v1/integrations/helpdesk/evaluate",
            json={
                "provider": "zendesk",
                "lookup_from_stripe": False,
                **base_payload(ticket_id="zd_9003", stripe_charge_id="ch_clean_1"),
            },
        )
        assert r_direct.status_code == 200, r_direct.text
        direct = r_direct.json()
        assert direct["verdict"]["verdict"] == "AUTO_APPROVE"
        assert direct["execution_mode"] == "decision_only"
        assert direct["reconciliation"] is None
        assert direct["recommended_ticket_status"] == "open"
        assert direct["suggested_customer_reply"] is None
        assert "not verified with Stripe" in direct["internal_note_markdown"]
        assert len(server.executed_refunds) == 1


def test_signed_audit_bundle_export_cli_verification_and_tamper_detection(tmp_path: Path):
    signing_key = "cfo_hmac_signing_key_2026"
    db_file = tmp_path / "audit_export.db"
    settings = Settings(
        require_auth=False,
        api_key=None,
        policy_path=PROJECT_ROOT / "policy" / "v1.0.0.json",
        db_path=db_file,
        audit_signing_key=signing_key,
    )
    with TestClient(create_app(settings)) as client:
        client.post("/v1/evaluate", json=base_payload(ticket_id="tkt_a1"))
        e2 = client.post("/v1/evaluate", json=base_payload(ticket_id="tkt_a2", post_renewal_usage_events=None)).json()
        client.post(
            f"/v1/reconcile/{e2['decision_id']}",
            json={"reviewer_id": "rev_cfo", "override_verdict": "APPROVED", "override_reason": "verified"},
        )

        resp = client.get("/v1/audit/export")
        assert resp.status_code == 200, resp.text
        bundle = resp.json()

    # Verify programmatically and via CLI script
    check = verify_signed_audit_bundle(bundle, signing_key)
    assert check.valid and check.rows_checked == 2 and check.tenant_id == "default"

    bundle_file = tmp_path / "bundle.json"
    bundle_file.write_text(json.dumps(bundle, indent=2), encoding="utf-8")
    assert cli_verifier.main([str(bundle_file), "--key", signing_key]) == 0
    assert cli_verifier.main([str(bundle_file), "--key", "wrong_key"]) == 1

    # Tamper a single field in the exported JSON -> both hash and HMAC fail
    forged = json.loads(bundle_file.read_text(encoding="utf-8"))
    forged["payload"]["decisions"][0]["verdict"] = "AUTO_DENY"
    forged_file = tmp_path / "forged.json"
    forged_file.write_text(json.dumps(forged), encoding="utf-8")
    assert not verify_signed_audit_bundle(forged, signing_key).valid
    assert cli_verifier.main([str(forged_file), "--key", signing_key]) == 1

    # Corrupt underlying DB -> /v1/audit/export refuses to sign (HTTP 503 fail-closed)
    conn = sqlite3.connect(db_file, isolation_level=None)
    conn.execute("DROP TRIGGER IF EXISTS audit_ledger_no_delete")
    conn.execute("DELETE FROM audit_ledger WHERE id = 2")
    conn.close()
    with TestClient(create_app(settings)) as client:
        assert client.get("/v1/audit/export").status_code == 503
