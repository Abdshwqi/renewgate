"""Reconciliations (refund results, reviewer overrides) are attributed to the authenticated
actor and protected by their own per-tenant hash chain, which verification and signed audit
bundles both check.
"""

from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app
from engine.canonical import canonical_json
from engine.evaluator import evaluate, to_engine_input
from engine.models import ReconciliationRequest
from engine.paths import DEFAULT_POLICY_PATH
from ledger import GENESIS_HASH, Ledger, LedgerIntegrityError, compute_record_hash
from ledger import audit_bundle
from ledger.audit_bundle import build_signed_audit_bundle, verify_signed_audit_bundle
from ledger.store import HASHED_COLUMNS, SCHEMA
from tests.conftest import base_payload, make_request
from tests.test_stripe_integration import (
    MockStripeServer,
    _make_client,
    _sign_webhook,
    _stripe_eval_payload,
    _sync_usage,
)

MASTER_KEY = "reconciliation_chain_master_key"
OVERRIDE = {"reviewer_id": "alice", "override_verdict": "APPROVED", "override_reason": "checked usage logs"}
BUNDLE_KEY = "reconciliation_bundle_signing_key"


def _record_decision(ledger: Ledger, policy, ticket: str = "tkt_rec") -> str:
    engine_input = to_engine_input(make_request(ticket_id=ticket))
    stored, _ = ledger.record_decision(engine_input, evaluate(engine_input, policy))
    return stored.decision_id


def _override(ledger: Ledger, decision_id: str, actor: str = "key_reviewer"):
    return ledger.add_reconciliation(decision_id, ReconciliationRequest(**OVERRIDE), recorded_by=actor)


def _attacker(db_path: Path) -> sqlite3.Connection:
    """Raw DB access that bypasses the append-only triggers (simulated attacker)."""
    conn = sqlite3.connect(db_path, isolation_level=None)
    for name in ("reconciliations_no_update", "reconciliations_no_delete"):
        conn.execute(f"DROP TRIGGER IF EXISTS {name}")
    return conn


# --------------------------------------------------------------------------- #
# Attribution
# --------------------------------------------------------------------------- #
def test_reconcile_records_the_authenticated_key_not_the_claimed_name(tmp_path: Path):
    settings = Settings(
        require_auth=True, api_key=MASTER_KEY, policy_path=DEFAULT_POLICY_PATH, db_path=tmp_path / "attr.db"
    )
    master = {"X-API-Key": MASTER_KEY}
    with TestClient(create_app(settings)) as client:
        issued = client.post(
            "/v1/admin/tenants/default/keys", headers=master, json={"name": "bob", "role": "reviewer"}
        ).json()
        bob = {"X-API-Key": issued["raw_api_key"]}
        decision_id = client.post("/v1/evaluate", headers=master, json=base_payload()).json()["decision_id"]
        url = f"/v1/reconcile/{decision_id}"

        # Bob claims to be Alice: the claim stays as a label, Bob's key is what is recorded.
        by_bob = client.post(url, headers=bob, json=OVERRIDE)
        assert by_bob.status_code == 201, by_bob.text
        assert by_bob.json()["reviewer_id"] == "alice"
        assert by_bob.json()["recorded_by"] == issued["key_id"]

        assert client.post(url, headers=master, json=OVERRIDE).json()["recorded_by"] == "master_key"

        # The caller cannot choose recorded_by.
        assert client.post(url, headers=bob, json={**OVERRIDE, "recorded_by": "master_key"}).status_code == 422

        listed = client.get(url, headers=master).json()
        assert [r["recorded_by"] for r in listed] == [issued["key_id"], "master_key"]
        verify = client.get("/v1/ledger/verify", headers=master).json()
        assert verify["valid"] is True and verify["reconciliations_checked"] == 2


def test_execution_and_webhook_reconciliations_are_attributed(tmp_path: Path):
    server = MockStripeServer()
    secret = "whsec_attribution_secret"
    with _make_client(tmp_path, server, mode="live", webhook_secret=secret) as client:
        _sync_usage(client)
        body = client.post("/v1/evaluate/stripe", json=_stripe_eval_payload()).json()
        assert body["reconciliation"]["recorded_by"] == "stripe_execution:master_key"

        decision_id = body["verdict"]["decision_id"]
        event = json.dumps(
            {
                "id": "evt_attr",
                "type": "refund.updated",
                "data": {"object": {"id": "re_wh_attr", "status": "succeeded",
                                    "metadata": {"renewgate_decision_id": decision_id}}},
            }
        ).encode("utf-8")
        delivered = client.post(
            "/v1/webhooks/stripe", content=event, headers={"Stripe-Signature": _sign_webhook(event, secret)}
        )
        assert delivered.status_code == 200, delivered.text

        history = client.get(f"/v1/reconcile/{decision_id}").json()
        assert [r["recorded_by"] for r in history] == ["stripe_execution:master_key", "stripe_webhook"]
        assert client.get("/v1/ledger/verify").json()["valid"] is True


def test_recorded_by_must_be_a_real_actor(ledger: Ledger, policy):
    decision_id = _record_decision(ledger, policy)
    for bad in ("", "   ", "x" * 129):
        with pytest.raises(ValueError, match="recorded_by"):
            _override(ledger, decision_id, actor=bad)


# --------------------------------------------------------------------------- #
# Tamper evidence
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize(
    ("tamper", "expected"),
    [
        ("UPDATE reconciliations SET override_verdict = 'REJECTED' WHERE id = 2", "record_hash mismatch"),
        ("UPDATE reconciliations SET recorded_by = 'master_key' WHERE id = 2", "record_hash mismatch"),
        ("UPDATE reconciliations SET reviewer_id = 'carol' WHERE id = 1", "record_hash mismatch"),
        ("DELETE FROM reconciliations WHERE id = 2", "prev_hash link broken"),
        ("DELETE FROM reconciliations WHERE id = 3", "reconciliation_head row_count"),
        (
            "INSERT INTO reconciliations (tenant_id, decision_id, reviewer_id, override_verdict, override_reason, "
            "reconciled_at) SELECT tenant_id, decision_id, 'alice', 'REJECTED', 'forged', reconciled_at "
            "FROM reconciliations WHERE id = 1",
            "unhashed row after the chain started",
        ),
    ],
)
def test_reconciliation_tampering_is_detected(ledger: Ledger, policy, db_path: Path, tamper, expected):
    decision_id = _record_decision(ledger, policy)
    for _ in range(3):
        _override(ledger, decision_id)
    assert ledger.verify_hash_chain().valid

    conn = _attacker(db_path)
    try:
        conn.execute(tamper)
    finally:
        conn.close()
    result = ledger.verify_hash_chain()
    assert not result.valid
    assert any(expected in e for e in result.errors), result.errors
    assert result.rows_checked == 1  # the decision chain itself is untouched


def test_appends_are_refused_after_tail_tampering(ledger: Ledger, policy, db_path: Path):
    decision_id = _record_decision(ledger, policy)
    _override(ledger, decision_id)
    _override(ledger, decision_id)
    conn = _attacker(db_path)
    try:
        conn.execute("DELETE FROM reconciliations WHERE id = 2")
    finally:
        conn.close()
    with pytest.raises(LedgerIntegrityError):
        _override(ledger, decision_id)


def test_reconcile_endpoint_fails_closed_with_503(client, db_path: Path):
    decision_id = client.post("/v1/evaluate", json=base_payload()).json()["decision_id"]
    url = f"/v1/reconcile/{decision_id}"
    assert client.post(url, json=OVERRIDE).status_code == 201
    conn = _attacker(db_path)
    try:
        conn.execute("DELETE FROM reconciliations")
    finally:
        conn.close()
    refused = client.post(url, json=OVERRIDE)
    assert refused.status_code == 503
    assert "ledger integrity failure" in refused.json()["detail"]


# --------------------------------------------------------------------------- #
# Databases from before the chain
# --------------------------------------------------------------------------- #
def _pre_chain_db(db: Path, policy, unhashed_rows: int) -> str:
    """A database written before reconciliations were chained (no hash columns, no head)."""
    columns = "    recorded_by          TEXT,\n    prev_hash            TEXT,\n    record_hash          TEXT,\n"
    assert SCHEMA.count(columns) == 1
    legacy_schema = SCHEMA.replace(columns, "")
    legacy_schema, removed = re.subn(
        r"CREATE TABLE IF NOT EXISTS reconciliation_head \(.*?\);\n", "", legacy_schema, flags=re.S
    )
    assert removed == 1

    engine_input = to_engine_input(make_request(ticket_id="tkt_pre_chain"))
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
    decision_hash = compute_record_hash(GENESIS_HASH, record)
    conn = sqlite3.connect(db, isolation_level=None)
    try:
        conn.executescript(legacy_schema)
        conn.execute(
            f"INSERT INTO audit_ledger (tenant_id, {', '.join(HASHED_COLUMNS)}, record_hash, created_at) "
            f"VALUES ('default', {', '.join('?' for _ in HASHED_COLUMNS)}, ?, ?)",
            (*[record[c] for c in HASHED_COLUMNS], decision_hash, "2026-12-01T00:00:00+00:00"),
        )
        conn.execute(
            "INSERT INTO ledger_head (tenant_id, row_count, last_record_hash) VALUES ('default', 1, ?)",
            (decision_hash,),
        )
        for i in range(unhashed_rows):
            conn.execute(
                "INSERT INTO reconciliations (tenant_id, decision_id, stripe_refund_id, actual_stripe_status, "
                "reconciled_at) VALUES ('default', ?, ?, 'succeeded', '2026-12-01T00:00:00+00:00')",
                (verdict.decision_id, f"re_pre_chain_{i}"),
            )
    finally:
        conn.close()
    return verdict.decision_id


def _insert_unhashed_reconciliation(db: Path, decision_id: str) -> None:
    conn = sqlite3.connect(db, isolation_level=None)  # inserts pass the append-only triggers
    try:
        conn.execute(
            "INSERT INTO reconciliations (tenant_id, decision_id, actual_stripe_status, reconciled_at) "
            "VALUES ('default', ?, 'succeeded', '2026-12-02T00:00:00+00:00')",
            (decision_id,),
        )
    finally:
        conn.close()


def test_pre_chain_rows_still_verify_and_new_rows_are_chained(tmp_path: Path, policy):
    db = tmp_path / "pre_chain.db"
    decision_id = _pre_chain_db(db, policy, unhashed_rows=2)

    upgraded = Ledger(db)
    check = upgraded.verify_hash_chain()
    assert check.valid, check.errors
    assert check.reconciliations_checked == 2
    assert [r.recorded_by for r in upgraded.list_reconciliations()] == [None, None]

    _override(upgraded, decision_id)
    check = upgraded.verify_hash_chain()
    assert check.valid and check.reconciliations_checked == 3

    _insert_unhashed_reconciliation(db, decision_id)
    assert any("unhashed row after the chain started" in e for e in upgraded.verify_hash_chain().errors)


def test_forged_pre_chain_rows_are_caught_before_any_chained_row(tmp_path: Path, policy):
    db = tmp_path / "pre_chain_window.db"
    decision_id = _pre_chain_db(db, policy, unhashed_rows=1)
    Ledger(db)  # upgrade: the head fixes the pre-chain row count at 1

    _insert_unhashed_reconciliation(db, decision_id)
    reopened = Ledger(db)  # a restart must not re-count and bless the forged row
    errors = reopened.verify_hash_chain().errors
    assert any("legacy_row_count" in e for e in errors), errors


# --------------------------------------------------------------------------- #
# Signed audit bundles
# --------------------------------------------------------------------------- #
def test_signed_bundle_carries_and_verifies_the_reconciliation_chain(ledger: Ledger, policy):
    decision_id = _record_decision(ledger, policy)
    _override(ledger, decision_id)
    _override(ledger, decision_id, actor="master_key")

    bundle = build_signed_audit_bundle(ledger.export_tenant_snapshot(), BUNDLE_KEY)
    assert bundle["payload"]["bundle_version"] == "1.1"
    check = verify_signed_audit_bundle(bundle, BUNDLE_KEY)
    assert check.valid, check.errors
    assert check.reconciliations_checked == 2

    # Someone holding the signing key rewrites an override and re-signs: the chain still shows it.
    snapshot = ledger.export_tenant_snapshot()
    snapshot["reconciliations"][0]["override_verdict"] = "REJECTED"
    check = verify_signed_audit_bundle(build_signed_audit_bundle(snapshot, BUNDLE_KEY), BUNDLE_KEY)
    assert not check.valid
    assert any("record_hash mismatch" in e for e in check.errors)


def test_bundle_versions(ledger: Ledger, policy, monkeypatch):
    _override(ledger, _record_decision(ledger, policy))
    snapshot = ledger.export_tenant_snapshot()

    monkeypatch.setattr(audit_bundle, "BUNDLE_VERSION", "1.0")  # exported before the chain existed
    old = verify_signed_audit_bundle(build_signed_audit_bundle(snapshot, BUNDLE_KEY), BUNDLE_KEY)
    assert old.valid and old.reconciliations_checked == 0

    monkeypatch.setattr(audit_bundle, "BUNDLE_VERSION", "9.9")
    unknown = verify_signed_audit_bundle(build_signed_audit_bundle(snapshot, BUNDLE_KEY), BUNDLE_KEY)
    assert not unknown.valid
    assert any("unsupported bundle_version" in e for e in unknown.errors)
