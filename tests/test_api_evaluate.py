"""/v1/evaluate: HTTP validation, idempotency, ledger writes and concurrency."""

from __future__ import annotations

import sqlite3
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

import pytest

from tests.conftest import PAID_AT, base_payload, iso


def ledger_rows(db_path) -> int:
    with sqlite3.connect(db_path) as conn:
        return conn.execute("SELECT COUNT(*) FROM audit_ledger").fetchone()[0]


def test_evaluate_auto_approve_and_ledger_row(client, db_path):
    r = client.post("/v1/evaluate", json=base_payload())
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["verdict"] == "AUTO_APPROVE"
    assert set(body) == {"decision_id", "verdict", "policy_version", "rule_results", "missing_signals"}
    assert len(body["rule_results"]) == 11
    assert ledger_rows(db_path) == 1
    assert client.app.state.ledger.verify_hash_chain().valid


def test_evaluate_idempotent_replay(client, db_path):
    first = client.post("/v1/evaluate", json=base_payload())
    second = client.post("/v1/evaluate", json=base_payload())
    assert first.status_code == second.status_code == 200
    assert first.json() == second.json()
    assert ledger_rows(db_path) == 1


def test_idempotent_replay_across_timezone_representations(client, db_path):
    a = base_payload(renewal_paid_at="2026-11-02T12:00:00Z")
    b = base_payload(renewal_paid_at="2026-11-02T15:00:00+03:00")
    ra, rb = client.post("/v1/evaluate", json=a), client.post("/v1/evaluate", json=b)
    assert ra.json()["decision_id"] == rb.json()["decision_id"]
    assert ledger_rows(db_path) == 1


def test_idempotent_replay_returns_stored_verdict_verbatim(client):
    r = client.post("/v1/evaluate", json=base_payload(post_renewal_usage_events=None))
    stored = client.app.state.ledger.get_verdict(r.json()["decision_id"])
    assert stored.model_dump() == r.json()
    assert client.post("/v1/evaluate", json=base_payload(post_renewal_usage_events=None)).json() == r.json()


def test_distinct_requests_create_distinct_rows(client, db_path):
    client.post("/v1/evaluate", json=base_payload())
    client.post("/v1/evaluate", json=base_payload(ticket_id="tkt_2"))
    assert ledger_rows(db_path) == 2


@pytest.mark.parametrize("field", ["renewal_paid_at", "requested_at", "usage_synced_at"])
def test_naive_datetime_http_422(client, field, db_path):
    r = client.post("/v1/evaluate", json=base_payload(**{field: "2026-11-02T12:00:00"}))
    assert r.status_code == 422
    assert ledger_rows(db_path) == 0


@pytest.mark.parametrize("amount", [0, -100, 100_000_001])
def test_amount_bounds_http_422(client, amount, db_path):
    r = client.post("/v1/evaluate", json=base_payload(amount_cents=amount))
    assert r.status_code == 422
    assert ledger_rows(db_path) == 0


def test_missing_required_field_http_422(client):
    payload = base_payload()
    payload.pop("has_open_dispute")
    assert client.post("/v1/evaluate", json=payload).status_code == 422


def test_inverted_timestamps_escalate(client):
    requested = PAID_AT - timedelta(hours=2)
    r = client.post(
        "/v1/evaluate",
        json=base_payload(requested_at=iso(requested), usage_synced_at=iso(requested - timedelta(minutes=1))),
    )
    assert r.json()["verdict"] == "ESCALATE_TO_HUMAN"
    assert [x["rule_code"] for x in r.json()["rule_results"] if x["triggered"]] == ["TIMESTAMP_ANOMALY"]


def test_future_usage_sync_escalates(client):
    requested = PAID_AT + timedelta(hours=5)
    r = client.post("/v1/evaluate", json=base_payload(usage_synced_at=iso(requested + timedelta(minutes=10))))
    assert r.json()["verdict"] == "ESCALATE_TO_HUMAN"
    assert "USAGE_TIMESTAMP_ANOMALY" in [x["rule_code"] for x in r.json()["rule_results"] if x["triggered"]]


def test_eur_currency_escalates(client):
    r = client.post("/v1/evaluate", json=base_payload(currency="eur"))
    assert r.json()["verdict"] == "ESCALATE_TO_HUMAN"


def test_null_usage_escalates_with_missing_signals(client):
    r = client.post("/v1/evaluate", json=base_payload(post_renewal_usage_events=None, usage_synced_at=None))
    assert r.json()["verdict"] == "ESCALATE_TO_HUMAN"
    assert r.json()["missing_signals"] == ["post_renewal_usage_events", "usage_synced_at"]


def test_parallel_evaluations_keep_single_valid_chain(client, db_path):
    payloads = [base_payload(ticket_id=f"tkt_conc_{i:03d}") for i in range(40)]
    # duplicates of the first 10 interleaved: must be idempotent under contention
    payloads += [base_payload(ticket_id=f"tkt_conc_{i:03d}") for i in range(10)]

    def call(p):
        return client.post("/v1/evaluate", json=p)

    with ThreadPoolExecutor(max_workers=16) as pool:
        responses = list(pool.map(call, payloads))

    assert all(r.status_code == 200 for r in responses)
    assert ledger_rows(db_path) == 40
    result = client.app.state.ledger.verify_hash_chain()
    assert result.valid, result.errors
    assert result.rows_checked == 40

    with sqlite3.connect(db_path) as conn:
        prevs = [r[0] for r in conn.execute("SELECT prev_hash FROM audit_ledger ORDER BY id")]
        head = conn.execute("SELECT row_count FROM ledger_head").fetchone()[0]
    assert len(prevs) == len(set(prevs)), "fork detected: two rows share a prev_hash"
    assert head == 40


def test_parallel_evaluations_across_ledger_instances(db_path, policy):
    """Two Ledger objects (separate locks) on one DB: BEGIN IMMEDIATE still serializes."""
    from engine.evaluator import evaluate, to_engine_input
    from engine.models import RefundEvaluationRequest
    from ledger import Ledger

    l1, l2 = Ledger(db_path), Ledger(db_path)

    def write(i):
        req = RefundEvaluationRequest.model_validate(base_payload(ticket_id=f"tkt_x_{i:03d}"))
        ei = to_engine_input(req)
        return (l1 if i % 2 else l2).record_decision(ei, evaluate(ei, policy))

    with ThreadPoolExecutor(max_workers=12) as pool:
        list(pool.map(write, range(30)))
    assert l1.verify_hash_chain().valid
    assert l1.row_count() == 30
