"""Reconciliation workflow and CFO metrics."""

from __future__ import annotations

import sqlite3

import pytest

from engine import evaluator
from tests.conftest import base_payload, make_request


def evaluate(client, **overrides) -> dict:
    """Record a decision on Stripe-verified facts, as /v1/evaluate/stripe does.

    Metrics count only verified decisions; advisory /v1/evaluate calls are excluded
    (see test_advisory_evaluations_do_not_move_the_metrics).
    """
    state = client.app.state
    engine_input = evaluator.to_engine_input(make_request(**overrides))
    stored, _created = state.ledger.record_decision(
        engine_input, evaluator.evaluate(engine_input, state.policy), facts_source="stripe_verified"
    )
    return stored.model_dump(mode="json")


def test_metrics_empty_ledger(client):
    r = client.get("/v1/metrics")
    assert r.status_code == 200
    assert r.json() == {
        "total_decisions": 0,
        "advisory_decisions_excluded": 0,
        "automation_rate_pct": 0.0,
        "total_review_hours_saved": 0.0,
        "escalation_breakdown_by_reason": {},
        "reconciled_override_count": 0,
    }


def test_reconcile_stripe_execution(client, db_path):
    d = evaluate(client)
    r = client.post(
        f"/v1/reconcile/{d['decision_id']}",
        json={"stripe_refund_id": "re_123", "actual_stripe_status": "succeeded"},
    )
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["decision_id"] == d["decision_id"]
    assert body["override_verdict"] is None
    assert body["stripe_refund_id"] == "re_123"
    assert body["reconciled_at"]


@pytest.mark.parametrize("override", ["APPROVED", "REJECTED"])
def test_reconcile_override(client, db_path, override):
    d = evaluate(client, post_renewal_usage_events=None)
    assert d["verdict"] == "ESCALATE_TO_HUMAN"
    r = client.post(
        f"/v1/reconcile/{d['decision_id']}",
        json={"reviewer_id": "agent_7", "override_verdict": override, "override_reason": "checked usage logs"},
    )
    assert r.status_code == 201, r.text
    assert r.json()["override_verdict"] == override
    # audit_ledger row is never mutated
    with sqlite3.connect(db_path) as conn:
        verdict = conn.execute(
            "SELECT verdict FROM audit_ledger WHERE decision_id=?", (d["decision_id"],)
        ).fetchone()[0]
    assert verdict == "ESCALATE_TO_HUMAN"
    assert client.app.state.ledger.verify_hash_chain().valid
    history = client.get(f"/v1/reconcile/{d['decision_id']}").json()
    assert [h["override_verdict"] for h in history] == [override]


def test_reconcile_unknown_decision_404(client):
    r = client.post("/v1/reconcile/dec_doesnotexist", json={"actual_stripe_status": "succeeded"})
    assert r.status_code == 404


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"override_verdict": "MAYBE", "reviewer_id": "a", "override_reason": "x"},
        {"override_verdict": "APPROVED", "override_reason": "x"},
        {"override_verdict": "APPROVED", "reviewer_id": "a"},
        {"actual_stripe_status": "exploded"},
    ],
)
def test_reconcile_validation(client, payload):
    d = evaluate(client)
    assert client.post(f"/v1/reconcile/{d['decision_id']}", json=payload).status_code == 422


def test_reconciliations_append_only(client, db_path):
    d = evaluate(client)
    client.post(f"/v1/reconcile/{d['decision_id']}", json={"actual_stripe_status": "pending"})
    client.post(f"/v1/reconcile/{d['decision_id']}", json={"actual_stripe_status": "succeeded", "stripe_refund_id": "re_1"})
    history = client.get(f"/v1/reconcile/{d['decision_id']}").json()
    assert [h["actual_stripe_status"] for h in history] == ["pending", "succeeded"]
    conn = sqlite3.connect(db_path)
    try:
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("UPDATE reconciliations SET actual_stripe_status='failed'")
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("DELETE FROM reconciliations")
    finally:
        conn.close()


def test_metrics_full_shape_and_values(client):
    approve = evaluate(client, ticket_id="a1")
    evaluate(client, ticket_id="a2")
    evaluate(client, ticket_id="d1", prior_refund_in_cycle=True)
    e1 = evaluate(client, ticket_id="e1", post_renewal_usage_events=None)
    e2 = evaluate(client, ticket_id="e2", amount_cents=50000, prior_refunds_last_12m=4)
    evaluate(client, ticket_id="e3", has_open_dispute=True, currency="eur")
    evaluate(client, ticket_id="a1")  # idempotent replay: no new decision

    for d, ov in ((e1, "APPROVED"), (e1, "REJECTED"), (e2, "REJECTED")):
        client.post(
            f"/v1/reconcile/{d['decision_id']}",
            json={"reviewer_id": "r1", "override_verdict": ov, "override_reason": "manual review"},
        )
    client.post(f"/v1/reconcile/{approve['decision_id']}", json={"actual_stripe_status": "succeeded"})

    m = client.get("/v1/metrics", params={"avg_review_minutes": 6}).json()
    assert set(m) == {
        "total_decisions",
        "advisory_decisions_excluded",
        "automation_rate_pct",
        "total_review_hours_saved",
        "escalation_breakdown_by_reason",
        "reconciled_override_count",
    }
    assert m["total_decisions"] == 6
    assert m["automation_rate_pct"] == 50.0
    assert m["total_review_hours_saved"] == pytest.approx(3 * 6 / 60)
    assert m["escalation_breakdown_by_reason"] == {
        "STALE_OR_MISSING_USAGE": 1,
        "AMOUNT_EXCEEDS_AUTO_LIMIT": 1,
        "REPEAT_REFUND_LIMIT_EXCEEDED": 1,
        "OPEN_DISPUTE_DETECTED": 1,
        "CURRENCY_MISMATCH": 1,
    }
    assert m["reconciled_override_count"] == 2  # distinct decision_ids with an override


def test_advisory_evaluations_do_not_move_the_metrics(client):
    evaluate(client, ticket_id="verified_escalation", post_renewal_usage_events=None)
    for i in range(5):  # invented AUTO_APPROVE tickets on caller-supplied facts
        r = client.post("/v1/evaluate", json=base_payload(ticket_id=f"invented_{i}"))
        assert r.status_code == 200 and r.json()["verdict"] == "AUTO_APPROVE"
    m = client.get("/v1/metrics").json()
    assert m["total_decisions"] == 6
    assert m["advisory_decisions_excluded"] == 5
    assert m["automation_rate_pct"] == 0.0
    assert m["total_review_hours_saved"] == 0.0
    assert m["escalation_breakdown_by_reason"] == {"STALE_OR_MISSING_USAGE": 1}


def test_metrics_default_review_minutes(client):
    evaluate(client)
    m = client.get("/v1/metrics").json()
    assert m["total_review_hours_saved"] == pytest.approx(4 / 60, abs=0.01)
    assert client.get("/v1/metrics", params={"avg_review_minutes": -1}).status_code == 422


def test_metrics_excludes_vanity_money_metric(client):
    evaluate(client)
    m = client.get("/v1/metrics").json()
    assert not any("money" in k.lower() or "held" in k.lower() for k in m)
