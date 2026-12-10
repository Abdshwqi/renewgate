"""Second-review hardening.

* Stripe webhooks are rate limited only after they fail verification, per sender IP, so
  forged traffic can never block genuine deliveries.
* Rate limits apply per API key (with a tenant-wide cap), so one noisy key cannot starve
  the tenant's other keys.
* Every recorded decision carries a tamper-evident ``facts_source``; advisory decisions on
  caller-supplied facts are kept out of the operational metrics.
"""

from __future__ import annotations

import json
import re
import sqlite3
from datetime import timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app
from engine.canonical import canonical_json
from engine.evaluator import evaluate, to_engine_input
from engine.paths import PROJECT_ROOT
from integrations.stripe_gateway import HttpStripeGateway
from ledger import GENESIS_HASH, Ledger, compute_record_hash
from ledger.audit_bundle import build_signed_audit_bundle, verify_signed_audit_bundle
from ledger.store import HASHED_COLUMNS, SCHEMA
from tests.conftest import PAID_AT, base_payload, iso, make_request
from tests.test_stripe_integration import (
    MASTER_KEY,
    REQUESTED_AT,
    MockStripeServer,
    _sign_webhook,
    _stripe_eval_payload,
    _sync_usage,
)

WEBHOOK_SECRET = "whsec_review_two_secret"
MASTER = {"X-API-Key": MASTER_KEY}


def _make_app(tmp_path: Path, *, rate_limit: int) -> tuple[object, list[float]]:
    fake_mono = [1000.0]
    gateway = HttpStripeGateway("sk_test_renewgate", transport=MockStripeServer().transport())
    settings = Settings(
        require_auth=True,
        api_key=MASTER_KEY,
        policy_path=PROJECT_ROOT / "policy" / "v1.1.0.json",
        db_path=tmp_path / "review2.db",
        stripe_api_key="sk_test_renewgate",
        stripe_webhook_secret=WEBHOOK_SECRET,
        rate_limit_per_minute=rate_limit,
    )
    app = create_app(
        settings, stripe_gateway=gateway, clock=lambda: REQUESTED_AT, rate_clock=lambda: fake_mono[0]
    )
    return app, fake_mono


# --------------------------------------------------------------------------- #
# 1. Webhooks: verify first, throttle only failed deliveries
# --------------------------------------------------------------------------- #
def test_forged_webhooks_cannot_block_genuine_stripe_deliveries(tmp_path: Path):
    app, _clock = _make_app(tmp_path, rate_limit=3)
    event = json.dumps({"id": "evt_1", "type": "refund.updated", "data": {"object": {}}}).encode("utf-8")

    with TestClient(app) as anonymous:  # webhooks carry no API key, only a Stripe signature
        forged = [
            anonymous.post(
                "/v1/webhooks/stripe", content=event, headers={"Stripe-Signature": "t=1,v1=forged"}
            ).status_code
            for _ in range(6)
        ]
        assert forged == [400, 400, 400, 429, 429, 429]

        # Misrouted deliveries (unknown tenant) are charged to the same sender budget.
        assert anonymous.post("/v1/webhooks/stripe/ghost_tenant", content=event).status_code == 429

        # Genuine, correctly signed deliveries are never throttled.
        for _ in range(10):
            genuine = anonymous.post(
                "/v1/webhooks/stripe",
                content=event,
                headers={"Stripe-Signature": _sign_webhook(event, WEBHOOK_SECRET)},
            )
            assert genuine.status_code == 200, genuine.text


# --------------------------------------------------------------------------- #
# 2. Per-key rate limits with a tenant-wide cap
# --------------------------------------------------------------------------- #
def test_one_noisy_key_cannot_starve_the_tenants_other_keys(tmp_path: Path):
    app, clock = _make_app(tmp_path, rate_limit=2)  # 2/min per key, 8/min per tenant

    with TestClient(app) as client:
        assert client.post(
            "/v1/admin/tenants", headers=MASTER, json={"tenant_id": "acme", "display_name": "Acme"}
        ).status_code == 201
        keys: dict[str, str] = {}
        for name, role in (("agent", "evaluator"), ("sync", "telemetry"), ("k1", "reviewer"),
                           ("k2", "reviewer"), ("k3", "reviewer")):
            clock[0] += 61  # the master key has its own 2/min budget too
            issued = client.post(
                "/v1/admin/tenants/acme/keys", headers=MASTER, json={"name": name, "role": role}
            )
            assert issued.status_code == 201, issued.text
            keys[name] = issued.json()["raw_api_key"]

        clock[0] += 61
        agent = {"X-API-Key": keys["agent"]}
        assert [client.get("/v1/policy", headers=agent).status_code for _ in range(2)] == [200, 200]
        for _ in range(10):  # a runaway AI agent hammering the API
            blocked = client.get("/v1/policy", headers=agent)
            assert blocked.status_code == 429
            assert "this API key" in blocked.json()["detail"]
            assert int(blocked.headers["Retry-After"]) >= 1

        # Usage sync on the telemetry key is unaffected, and the agent's rejected
        # attempts did not use up the tenant-wide cap.
        sync = {"X-API-Key": keys["sync"]}
        for i in range(2):
            synced = client.post(
                "/v1/usage/events",
                headers=sync,
                json={
                    "customer_id": "cus_acme",
                    "synced_at": iso(REQUESTED_AT - timedelta(minutes=1)),
                    "events": [{"event_id": f"ev_{i}", "customer_id": "cus_acme",
                                "occurred_at": iso(PAID_AT + timedelta(hours=1))}],
                },
            )
            assert synced.status_code == 201, synced.text
        for name in ("k1", "k2"):
            assert [client.get("/v1/policy", headers={"X-API-Key": keys[name]}).status_code
                    for _ in range(2)] == [200, 200]

        # 8 requests used across the tenant: a fresh key still hits the tenant-wide cap.
        capped = client.get("/v1/policy", headers={"X-API-Key": keys["k3"]})
        assert capped.status_code == 429
        assert "tenant 'acme'" in capped.json()["detail"]

        # Other tenants are unaffected.
        assert client.get("/v1/policy", headers=MASTER).status_code == 200


# --------------------------------------------------------------------------- #
# 3. Tamper-evident provenance of recorded decisions
# --------------------------------------------------------------------------- #
def test_advisory_decisions_are_marked_and_kept_out_of_metrics(tmp_path: Path):
    app, _clock = _make_app(tmp_path, rate_limit=1000)

    with TestClient(app, headers=MASTER) as client:
        for i in range(3):  # invented tickets on caller-supplied facts
            assert client.post("/v1/evaluate", json=base_payload(ticket_id=f"invented_{i}")).status_code == 200
        _sync_usage(client)
        verified = client.post("/v1/evaluate/stripe", json=_stripe_eval_payload())
        assert verified.status_code == 200, verified.text

        sources = {d["ticket_id"]: d["facts_source"] for d in client.get("/v1/decisions").json()}
        assert sources == {
            "invented_0": "caller_supplied",
            "invented_1": "caller_supplied",
            "invented_2": "caller_supplied",
            "tkt_stripe_001": "stripe_verified",
        }

        metrics = client.get("/v1/metrics").json()
        assert metrics["total_decisions"] == 4
        assert metrics["advisory_decisions_excluded"] == 3
        automated = verified.json()["verdict"]["verdict"] in ("AUTO_APPROVE", "AUTO_DENY")
        assert metrics["automation_rate_pct"] == (100.0 if automated else 0.0)

        assert client.get("/v1/ledger/verify").json()["valid"] is True


def test_same_facts_get_separate_ledger_slots_per_source(ledger: Ledger, policy):
    engine_input = to_engine_input(make_request())
    advisory = evaluate(engine_input, policy, caller_supplied_facts=True)
    verified = evaluate(engine_input, policy)
    assert advisory.decision_id != verified.decision_id
    assert advisory.verdict == verified.verdict

    # An advisory decision recorded first cannot take the verified decision's slot.
    _, advisory_created = ledger.record_decision(engine_input, advisory, facts_source="caller_supplied")
    _, verified_created = ledger.record_decision(engine_input, verified, facts_source="stripe_verified")
    assert advisory_created and verified_created
    assert sorted(d["facts_source"] for d in ledger.list_decisions()) == ["caller_supplied", "stripe_verified"]
    assert ledger.verify_hash_chain().valid


def test_record_decision_defaults_to_advisory_and_rejects_unknown_sources(ledger: Ledger, policy):
    engine_input = to_engine_input(make_request())
    verdict = evaluate(engine_input, policy)
    with pytest.raises(ValueError, match="facts_source"):
        ledger.record_decision(engine_input, verdict, facts_source="trust_me")  # type: ignore[arg-type]
    ledger.record_decision(engine_input, verdict)
    assert ledger.list_decisions()[0]["facts_source"] == "caller_supplied"


@pytest.mark.parametrize("forged", ["stripe_verified", None])
def test_facts_source_is_covered_by_the_record_hash(ledger: Ledger, policy, db_path: Path, forged):
    engine_input = to_engine_input(make_request())
    ledger.record_decision(engine_input, evaluate(engine_input, policy), facts_source="caller_supplied")
    assert ledger.verify_hash_chain().valid

    attacker = sqlite3.connect(db_path, isolation_level=None)
    try:
        attacker.execute("DROP TRIGGER IF EXISTS audit_ledger_no_update")
        attacker.execute("UPDATE audit_ledger SET facts_source = ?", (forged,))
    finally:
        attacker.close()
    result = ledger.verify_hash_chain()
    assert not result.valid
    assert any("record_hash mismatch" in e for e in result.errors)


def test_rows_from_before_provenance_still_verify_after_upgrade(tmp_path: Path, policy):
    db = tmp_path / "pre_provenance.db"
    legacy_schema, removed = re.subn(r"^\s*facts_source\s.*\n", "", SCHEMA, flags=re.MULTILINE)
    assert removed == 1

    engine_input = to_engine_input(make_request(ticket_id="tkt_legacy"))
    verdict = evaluate(engine_input, policy)
    record = {
        "decision_id": verdict.decision_id,
        "ticket_id": engine_input.ticket_id,
        "customer_id": engine_input.customer_id,
        "stripe_invoice_id": engine_input.stripe_invoice_id,
        "stripe_charge_id": engine_input.stripe_charge_id,
        "policy_version": verdict.policy_version,
        "usage_snapshot_json": canonical_json(engine_input.model_dump(mode="python")),
        "verdict": verdict.verdict,
        "verdict_json": canonical_json(verdict.model_dump(mode="python")),
        "prev_hash": GENESIS_HASH,
    }
    legacy_hash = compute_record_hash(GENESIS_HASH, record)  # the pre-provenance formula
    conn = sqlite3.connect(db, isolation_level=None)
    try:
        conn.executescript(legacy_schema)
        conn.execute(
            f"INSERT INTO audit_ledger (tenant_id, {', '.join(HASHED_COLUMNS)}, record_hash, created_at) "
            f"VALUES ('default', {', '.join('?' for _ in HASHED_COLUMNS)}, ?, ?)",
            (*[record[c] for c in HASHED_COLUMNS], legacy_hash, "2026-12-01T00:00:00+00:00"),
        )
        conn.execute(
            "INSERT INTO ledger_head (tenant_id, row_count, last_record_hash) VALUES ('default', 1, ?)",
            (legacy_hash,),
        )
    finally:
        conn.close()

    upgraded = Ledger(db)  # adds the facts_source column in place
    assert upgraded.verify_hash_chain().valid
    assert upgraded.list_decisions()[0]["facts_source"] is None

    fresh_input = to_engine_input(make_request(ticket_id="tkt_after_upgrade"))
    upgraded.record_decision(fresh_input, evaluate(fresh_input, policy), facts_source="stripe_verified")
    chain = upgraded.verify_hash_chain()
    assert chain.valid and chain.rows_checked == 2

    metrics = upgraded.metrics()
    assert metrics["total_decisions"] == 2
    assert metrics["advisory_decisions_excluded"] == 0  # legacy rows keep counting as before

    signing_key = "review_two_bundle_signing_key"
    bundle = build_signed_audit_bundle(upgraded.export_tenant_snapshot(), signing_key)
    assert verify_signed_audit_bundle(bundle, signing_key).valid
    assert '"stripe_verified"' in json.dumps(bundle)
