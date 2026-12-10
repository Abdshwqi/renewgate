"""Append-only ledger: hash-chain spec, triggers, and all 5 tamper scenarios."""

from __future__ import annotations

import json
import sqlite3

import pytest

from engine.canonical import canonical_json
from engine.evaluator import evaluate, to_engine_input
from ledger import GENESIS_HASH, Ledger, LedgerIntegrityError, compute_record_hash
from ledger.store import HASHED_COLUMNS, record_hash_payload
from tests.conftest import make_request


def seed(ledger: Ledger, policy, n: int = 5) -> list[str]:
    ids = []
    for i in range(n):
        ei = to_engine_input(make_request(ticket_id=f"tkt_l_{i}", amount_cents=1000 + i))
        stored, created = ledger.record_decision(ei, evaluate(ei, policy))
        assert created
        ids.append(stored.decision_id)
    return ids


def attacker_conn(db_path) -> sqlite3.Connection:
    """Raw DB access that bypasses the append-only triggers (simulated attacker)."""
    conn = sqlite3.connect(db_path, isolation_level=None)
    for name in ("audit_ledger_no_update", "audit_ledger_no_delete"):
        conn.execute(f"DROP TRIGGER IF EXISTS {name}")
    return conn


def rows(db_path) -> list[sqlite3.Row]:
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        return conn.execute("SELECT * FROM audit_ledger ORDER BY id").fetchall()
    finally:
        conn.close()


def test_genesis_and_hash_formula(ledger, policy, db_path):
    seed(ledger, policy, 3)
    stored = rows(db_path)
    assert stored[0]["prev_hash"] == GENESIS_HASH == "0" * 64
    for prev, row in zip([None, *stored[:-1]], stored):
        if prev is not None:
            assert row["prev_hash"] == prev["record_hash"]
        payload = record_hash_payload(row)
        assert set(payload) == {*HASHED_COLUMNS, "facts_source"}
        assert payload["facts_source"] == "caller_supplied"  # record_decision's fail-closed default
        assert "id" not in payload and "created_at" not in payload
        import hashlib

        expected = hashlib.sha256(f"{row['prev_hash']}|{canonical_json(payload)}".encode()).hexdigest()
        assert row["record_hash"] == expected == compute_record_hash(row["prev_hash"], payload)


def test_row_stores_full_verdict_and_snapshot(ledger, policy, db_path):
    ei = to_engine_input(make_request(post_renewal_usage_events=None))
    v = evaluate(ei, policy)
    ledger.record_decision(ei, v)
    row = rows(db_path)[0]
    assert json.loads(row["verdict_json"]) == json.loads(canonical_json(v.model_dump()))
    snapshot = json.loads(row["usage_snapshot_json"])
    assert snapshot["post_renewal_usage_events"] is None
    assert snapshot["requested_at"].endswith("+00:00")
    assert row["verdict"] == "ESCALATE_TO_HUMAN"


def test_head_tracks_count_and_tail(ledger, policy, db_path):
    seed(ledger, policy, 4)
    with sqlite3.connect(db_path) as conn:
        count, last = conn.execute("SELECT row_count, last_record_hash FROM ledger_head").fetchone()
    assert count == 4
    assert last == rows(db_path)[-1]["record_hash"]


def test_clean_chain_verifies(ledger, policy):
    seed(ledger, policy, 5)
    result = ledger.verify_hash_chain()
    assert result.valid and result.errors == [] and result.rows_checked == 5


def test_empty_chain_verifies(ledger):
    assert ledger.verify_hash_chain().valid


def test_triggers_block_update_and_delete(ledger, policy, db_path):
    seed(ledger, policy, 2)
    conn = sqlite3.connect(db_path)
    try:
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute("UPDATE audit_ledger SET verdict='AUTO_APPROVE' WHERE id=1")
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute("DELETE FROM audit_ledger WHERE id=1")
    finally:
        conn.close()


# --------------------------------------------------------------------------- #
# Tamper scenarios
# --------------------------------------------------------------------------- #
def test_tamper_row_modification(ledger, policy, db_path):
    seed(ledger, policy, 5)
    conn = attacker_conn(db_path)
    row = rows(db_path)[2]
    forged = json.loads(row["verdict_json"])
    forged["verdict"] = "AUTO_DENY"
    conn.execute(
        "UPDATE audit_ledger SET verdict='AUTO_DENY', verdict_json=? WHERE id=?",
        (canonical_json(forged), row["id"]),
    )
    conn.close()
    result = ledger.verify_hash_chain()
    assert not result.valid
    assert any("record_hash mismatch" in e and f"id={row['id']}" in e for e in result.errors)


def test_tamper_snapshot_modification(ledger, policy, db_path):
    seed(ledger, policy, 3)
    conn = attacker_conn(db_path)
    conn.execute(
        "UPDATE audit_ledger SET usage_snapshot_json = replace(usage_snapshot_json, '\"amount_cents\":1001', '\"amount_cents\":9999') WHERE id=2"
    )
    conn.close()
    assert not ledger.verify_hash_chain().valid


def test_tamper_mid_chain_deletion(ledger, policy, db_path):
    seed(ledger, policy, 5)
    conn = attacker_conn(db_path)
    conn.execute("DELETE FROM audit_ledger WHERE id=3")
    conn.close()
    result = ledger.verify_hash_chain()
    assert not result.valid
    assert any("prev_hash link broken" in e and "id=4" in e for e in result.errors)


def test_tamper_tail_deletion_caught_by_ledger_head(ledger, policy, db_path):
    seed(ledger, policy, 5)
    conn = attacker_conn(db_path)
    conn.execute("DELETE FROM audit_ledger WHERE id=(SELECT MAX(id) FROM audit_ledger)")
    conn.close()
    result = ledger.verify_hash_chain()
    assert not result.valid
    # The remaining chain is internally consistent: only ledger_head exposes it.
    assert result.errors and all("ledger_head" in e for e in result.errors)
    assert result.rows_checked == 4


def test_tail_deletion_blocks_further_appends(ledger, policy, db_path):
    seed(ledger, policy, 3)
    conn = attacker_conn(db_path)
    conn.execute("DELETE FROM audit_ledger WHERE id=3")
    conn.close()
    ei = to_engine_input(make_request(ticket_id="tkt_after_tamper"))
    with pytest.raises(LedgerIntegrityError):
        ledger.record_decision(ei, evaluate(ei, policy))


def test_tamper_reordering(ledger, policy, db_path):
    seed(ledger, policy, 5)
    conn = attacker_conn(db_path)
    conn.execute("UPDATE audit_ledger SET id=-2 WHERE id=2")
    conn.execute("UPDATE audit_ledger SET id=2 WHERE id=3")
    conn.execute("UPDATE audit_ledger SET id=3 WHERE id=-2")
    conn.close()
    result = ledger.verify_hash_chain()
    assert not result.valid
    assert any("prev_hash link broken" in e for e in result.errors)


def _forged_record(prev_hash: str, ticket: str) -> dict:
    return {
        "decision_id": f"dec_forged_{ticket}",
        "ticket_id": ticket,
        "customer_id": "cus_forged",
        "stripe_invoice_id": "in_forged",
        "stripe_charge_id": "ch_forged",
        "policy_version": "v1.0.0",
        "usage_snapshot_json": "{}",
        "verdict": "AUTO_APPROVE",
        "verdict_json": canonical_json({"decision_id": f"dec_forged_{ticket}", "verdict": "AUTO_APPROVE"}),
        "prev_hash": prev_hash,
    }


def _insert(conn, record: dict, record_hash: str, row_id: int | None = None) -> None:
    cols = list(HASHED_COLUMNS) + ["record_hash", "created_at"]
    values = [record[c] for c in HASHED_COLUMNS] + [record_hash, "2026-12-01T00:00:00+00:00"]
    if row_id is not None:
        cols.insert(0, "id")
        values.insert(0, row_id)
    conn.execute(
        f"INSERT INTO audit_ledger ({', '.join(cols)}) VALUES ({', '.join('?' for _ in cols)})", values
    )


def test_tamper_forged_insertion_at_tail_with_valid_hash(ledger, policy, db_path):
    """Attacker knows the algorithm and chains a perfectly hashed row: head catches it."""
    seed(ledger, policy, 3)
    tail = rows(db_path)[-1]["record_hash"]
    record = _forged_record(tail, "tkt_forged_tail")
    conn = attacker_conn(db_path)
    _insert(conn, record, compute_record_hash(tail, record))
    conn.close()
    result = ledger.verify_hash_chain()
    assert not result.valid
    assert any("ledger_head" in e for e in result.errors)


def test_tamper_forged_insertion_mid_chain(ledger, policy, db_path):
    seed(ledger, policy, 3)
    conn = attacker_conn(db_path)
    # Spread ids out so a row can be slotted between 1 and 2.
    for old, new in ((3, 30), (2, 20), (1, 10)):
        conn.execute("UPDATE audit_ledger SET id=? WHERE id=?", (new, old))
    first = rows(db_path)[0]["record_hash"]
    record = _forged_record(first, "tkt_forged_mid")
    _insert(conn, record, compute_record_hash(first, record), row_id=15)
    conn.close()
    result = ledger.verify_hash_chain()
    assert not result.valid
    assert any("id=20" in e and "prev_hash link broken" in e for e in result.errors)


def test_tamper_forged_insertion_garbage_hash(ledger, policy, db_path):
    seed(ledger, policy, 2)
    tail = rows(db_path)[-1]["record_hash"]
    conn = attacker_conn(db_path)
    _insert(conn, _forged_record(tail, "tkt_garbage"), "f" * 64)
    conn.close()
    result = ledger.verify_hash_chain()
    assert not result.valid
    assert any("record_hash mismatch" in e for e in result.errors)


def test_ledger_persists_across_instances(db_path, policy):
    seed(Ledger(db_path), policy, 2)
    reopened = Ledger(db_path)
    assert reopened.row_count() == 2
    assert reopened.verify_hash_chain().valid


def test_wal_mode_enabled(ledger, db_path):
    with sqlite3.connect(db_path) as conn:
        assert conn.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"


def test_api_verify_endpoint_reports_tampering(client, db_path):
    from tests.conftest import base_payload

    client.post("/v1/evaluate", json=base_payload())
    client.post("/v1/evaluate", json=base_payload(ticket_id="t2"))
    assert client.get("/v1/ledger/verify").json()["valid"] is True
    conn = attacker_conn(db_path)
    conn.execute("DELETE FROM audit_ledger WHERE id=2")
    conn.close()
    assert client.get("/v1/ledger/verify").json()["valid"] is False
    # fail-closed: no new decisions are appended onto a tampered ledger
    assert client.post("/v1/evaluate", json=base_payload(ticket_id="t3")).status_code == 503
