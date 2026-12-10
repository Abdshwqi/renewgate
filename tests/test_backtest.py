"""Read-only backtesting (JSON + CSV), fail-closed CSV parsing, exact sample counts."""

from __future__ import annotations

import csv
import io
import json
import sqlite3

import pytest

import engine.evaluator as evaluator_module
from engine.csv_io import CSVValidationError, parse_backtest_csv
from tests.conftest import base_payload

CSV_COLUMNS = [
    "ticket_id", "customer_id", "stripe_invoice_id", "stripe_charge_id", "amount_cents", "currency",
    "renewal_paid_at", "requested_at", "post_renewal_usage_events", "usage_synced_at",
    "prior_refund_in_cycle", "prior_refunds_last_12m", "has_open_dispute",
    "historical_decision", "historical_reviewer_notes",
]


def ledger_rows(db_path) -> int:
    with sqlite3.connect(db_path) as conn:
        return conn.execute("SELECT COUNT(*) FROM audit_ledger").fetchone()[0]


def csv_row(**overrides) -> dict:
    p = base_payload()
    row = {
        **{k: str(v) for k, v in p.items()},
        "prior_refund_in_cycle": "false",
        "has_open_dispute": "false",
        "historical_decision": "APPROVED",
        "historical_reviewer_notes": "",
    }
    row.update(overrides)
    return row


def to_csv(rows: list[dict], columns=CSV_COLUMNS) -> bytes:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=columns, lineterminator="\n")
    w.writeheader()
    w.writerows(rows)
    return buf.getvalue().encode()


def post_csv(client, content: bytes, **form):
    return client.post(
        "/v1/backtest/csv",
        files={"file": ("tickets.csv", content, "text/csv")},
        data={k: (json.dumps(v) if isinstance(v, dict) else str(v)) for k, v in form.items()},
    )


# --------------------------------------------------------------------------- #
# Sample dataset: exact counts + read-only guarantee
# --------------------------------------------------------------------------- #
def test_sample_csv_exact_counts_and_read_only(client, db_path, sample_csv_bytes):
    client.post("/v1/evaluate", json=base_payload())  # pre-existing live decision
    before = ledger_rows(db_path)
    r = post_csv(client, sample_csv_bytes)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["total_tickets"] == 100
    assert body["auto_approve_count"] == 45
    assert body["auto_deny_count"] == 30
    assert body["escalate_count"] == 25
    assert len(body["critical_discrepancies"]) == 5
    assert len(body["false_deny_discrepancies"]) == 5
    assert body["automation_rate_pct"] == 75.0
    assert body["estimated_review_minutes_saved"] == 300.0
    assert body["estimated_monthly_labor_value_usd"] == pytest.approx(50.0)
    assert ledger_rows(db_path) == before == 1


def test_sample_discrepancy_schema(client, sample_csv_bytes):
    body = post_csv(client, sample_csv_bytes).json()
    for d in body["critical_discrepancies"]:
        assert set(d) == {"ticket_id", "engine_verdict", "historical_decision", "triggered_rules", "historical_reviewer_notes"}
        assert d["engine_verdict"] == "AUTO_APPROVE" and d["historical_decision"] == "REJECTED"
        assert d["triggered_rules"] == []
        assert d["historical_reviewer_notes"]
    for d in body["false_deny_discrepancies"]:
        assert d["engine_verdict"] == "AUTO_DENY" and d["historical_decision"] == "APPROVED"
        assert d["triggered_rules"]


def test_sample_escalations_cover_required_reasons(client, sample_csv_bytes):
    body = post_csv(client, sample_csv_bytes).json()
    escalated_rules = set()
    for t in body["ticket_results"]:
        if t["engine_verdict"] == "ESCALATE_TO_HUMAN":
            escalated_rules.update(t["triggered_rules"])
    assert {
        "STALE_OR_MISSING_USAGE",
        "AMOUNT_EXCEEDS_AUTO_LIMIT",
        "OPEN_DISPUTE_DETECTED",
        "CURRENCY_MISMATCH",
        "REPEAT_REFUND_LIMIT_EXCEEDED",
    } <= escalated_rules
    missing = [t for t in body["ticket_results"] if t["missing_signals"]]
    assert missing, "sample must contain tickets with missing usage signals"


def test_json_backtest_matches_csv_backtest_and_is_read_only(client, db_path, sample_csv_bytes):
    tickets = [t.model_dump(mode="json") for t in parse_backtest_csv(sample_csv_bytes)]
    r = client.post("/v1/backtest", json={"tickets": tickets})
    assert r.status_code == 200, r.text
    body = r.json()
    assert (body["auto_approve_count"], body["auto_deny_count"], body["escalate_count"]) == (45, 30, 25)
    assert body == post_csv(client, sample_csv_bytes).json()
    assert ledger_rows(db_path) == 0


def test_backtest_uses_identical_engine_evaluate(client, monkeypatch, sample_csv_bytes):
    calls = []
    original = evaluator_module.evaluate

    def spy(request, policy, **kwargs):
        calls.append(request)
        return original(request, policy, **kwargs)

    monkeypatch.setattr(evaluator_module, "evaluate", spy)
    client.post("/v1/evaluate", json=base_payload())
    assert len(calls) == 1
    post_csv(client, sample_csv_bytes)
    assert len(calls) == 101
    tickets = [t.model_dump(mode="json") for t in parse_backtest_csv(sample_csv_bytes)][:7]
    client.post("/v1/backtest", json={"tickets": tickets})
    assert len(calls) == 108


def test_backtest_with_custom_policy(client, sample_csv_bytes):
    loose = {"policy_version": "v-loose", "renewal_window_hours": 1000, "post_renewal_usage_limit": 1000,
             "usage_data_freshness_minutes": 15, "max_auto_refund_cents": 10000, "max_prior_refunds_12m": 1}
    body = post_csv(client, sample_csv_bytes, policy=loose).json()
    assert body["policy_version"] == "v-loose"
    assert body["auto_deny_count"] == 7  # only PRIOR_REFUND_IN_CYCLE denials remain
    # the 3 late tickets with stale/missing usage are no longer exempted by a tier-2 deny
    assert body["escalate_count"] == 28
    assert body["auto_approve_count"] == 65


def test_backtest_labor_math(client):
    tickets = [
        {**base_payload(ticket_id=f"t{i}"), "historical_decision": "APPROVED"} for i in range(6)
    ] + [{**base_payload(ticket_id="esc", currency="eur"), "historical_decision": "APPROVED"}]
    r = client.post(
        "/v1/backtest",
        json={"tickets": tickets, "avg_review_minutes": 10, "hourly_agent_cost_usd": 60, "sample_period_days": 30},
    ).json()
    assert r["total_tickets"] == 7
    assert r["automation_rate_pct"] == pytest.approx(6 / 7 * 100, abs=0.01)
    assert r["estimated_review_minutes_saved"] == 60.0
    assert r["estimated_monthly_labor_value_usd"] == 60.0


def test_backtest_zero_tickets(client):
    r = client.post("/v1/backtest", json={"tickets": []}).json()
    assert r["total_tickets"] == 0 and r["automation_rate_pct"] == 0.0
    assert r["estimated_monthly_labor_value_usd"] == 0.0


def test_backtest_rejects_invalid_params(client):
    assert client.post("/v1/backtest", json={"tickets": [], "sample_period_days": 0}).status_code == 422
    assert client.post("/v1/backtest", json={"tickets": [], "avg_review_minutes": -1}).status_code == 422


def test_json_backtest_invalid_ticket_rejects_all(client, db_path):
    good = {**base_payload(), "historical_decision": "APPROVED"}
    bad = {**base_payload(ticket_id="bad", amount_cents=0), "historical_decision": "APPROVED"}
    assert client.post("/v1/backtest", json={"tickets": [good, bad]}).status_code == 422
    bad_hist = {**base_payload(ticket_id="bad2"), "historical_decision": "MAYBE"}
    assert client.post("/v1/backtest", json={"tickets": [good, bad_hist]}).status_code == 422


# --------------------------------------------------------------------------- #
# CSV parsing semantics
# --------------------------------------------------------------------------- #
def test_csv_empty_usage_fields_parse_to_none(client):
    content = to_csv([csv_row(post_renewal_usage_events="", usage_synced_at="")])
    tickets = parse_backtest_csv(content)
    assert tickets[0].post_renewal_usage_events is None and tickets[0].usage_synced_at is None
    body = post_csv(client, content).json()
    assert body["escalate_count"] == 1
    assert body["ticket_results"][0]["missing_signals"] == ["post_renewal_usage_events", "usage_synced_at"]


def test_csv_zero_usage_is_not_missing():
    tickets = parse_backtest_csv(to_csv([csv_row(post_renewal_usage_events="0")]))
    assert tickets[0].post_renewal_usage_events == 0


@pytest.mark.parametrize("token,expected", [("TRUE", True), ("True", True), ("1", True), ("FALSE", False), ("0", False), (" false ", False)])
def test_csv_boolean_case_insensitive(token, expected):
    assert parse_backtest_csv(to_csv([csv_row(has_open_dispute=token)]))[0].has_open_dispute is expected


def test_csv_invalid_row_rejects_entire_upload_with_row_numbers(client, db_path):
    rows = [
        csv_row(ticket_id="ok1"),
        csv_row(ticket_id="bad_amount", amount_cents="0"),
        csv_row(ticket_id="ok2"),
        csv_row(ticket_id="bad_naive", requested_at="2026-11-02T17:00:00"),
        csv_row(ticket_id="bad_bool", has_open_dispute="yes"),
        csv_row(ticket_id="bad_hist", historical_decision="MAYBE"),
        csv_row(ticket_id="bad_big", amount_cents="100000001"),
    ]
    r = post_csv(client, to_csv(rows))
    assert r.status_code == 422
    detail = r.json()["detail"]
    assert detail["invalid_row_numbers"] == [2, 4, 5, 6, 7]
    by_row = {row["row_number"]: row for row in detail["invalid_rows"]}
    assert by_row[2]["line_number"] == 3
    assert any(e["field"] == "amount_cents" for e in by_row[2]["errors"])
    assert any(e["field"] == "requested_at" for e in by_row[4]["errors"])
    assert any(e["field"] == "has_open_dispute" for e in by_row[5]["errors"])
    assert any(e["field"] == "historical_decision" for e in by_row[6]["errors"])
    assert ledger_rows(db_path) == 0


def test_csv_negative_amount_rejected():
    with pytest.raises(CSVValidationError) as exc:
        parse_backtest_csv(to_csv([csv_row(), csv_row(amount_cents="-5")]))
    assert [r["row_number"] for r in exc.value.invalid_rows] == [2]


def test_csv_missing_required_column(client):
    cols = [c for c in CSV_COLUMNS if c != "has_open_dispute"]
    row = {k: v for k, v in csv_row().items() if k != "has_open_dispute"}
    r = post_csv(client, to_csv([row], columns=cols))
    assert r.status_code == 422
    assert "has_open_dispute" in r.json()["detail"]["message"]


def test_csv_unknown_column_rejected(client):
    r = post_csv(client, to_csv([{**csv_row(), "extra": "x"}], columns=CSV_COLUMNS + ["extra"]))
    assert r.status_code == 422


def test_csv_optional_columns_default(client):
    cols = [c for c in CSV_COLUMNS if c not in ("currency", "historical_reviewer_notes")]
    row = {k: v for k, v in csv_row().items() if k in cols}
    tickets = parse_backtest_csv(to_csv([row], columns=cols))
    assert tickets[0].currency == "usd" and tickets[0].historical_reviewer_notes == ""


def test_csv_eur_currency_escalates(client):
    body = post_csv(client, to_csv([csv_row(currency="eur")])).json()
    assert body["escalate_count"] == 1
    assert body["ticket_results"][0]["triggered_rules"] == ["CURRENCY_MISMATCH"]


def test_csv_mixed_offsets_normalized():
    a = parse_backtest_csv(to_csv([csv_row(renewal_paid_at="2026-11-02T15:00:00+03:00")]))[0]
    b = parse_backtest_csv(to_csv([csv_row(renewal_paid_at="2026-11-02T12:00:00Z")]))[0]
    assert a.renewal_paid_at == b.renewal_paid_at


def test_csv_not_utf8_rejected(client):
    r = post_csv(client, b"\xff\xfe\x00bad")
    assert r.status_code == 422


def test_csv_empty_file_rejected(client):
    assert post_csv(client, b"").status_code == 422


def test_csv_header_only_is_zero_tickets(client):
    body = post_csv(client, to_csv([])).json()
    assert body["total_tickets"] == 0 and body["automation_rate_pct"] == 0.0


def test_csv_ragged_row_rejected():
    content = to_csv([csv_row()]) + b"only,three,cells\n"
    with pytest.raises(CSVValidationError) as exc:
        parse_backtest_csv(content)
    assert [r["row_number"] for r in exc.value.invalid_rows] == [2]


def test_csv_invalid_policy_form_rejected(client, sample_csv_bytes):
    assert post_csv(client, sample_csv_bytes, policy={"renewal_window_hours": -1}).status_code == 422
    r = client.post(
        "/v1/backtest/csv",
        files={"file": ("t.csv", sample_csv_bytes, "text/csv")},
        data={"policy": "{not json"},
    )
    assert r.status_code == 422
