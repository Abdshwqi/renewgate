"""Multi-currency policies, per-currency amount caps, and plan-tier overrides."""

from __future__ import annotations

from datetime import timedelta

import pytest
from pydantic import ValidationError

from engine.csv_io import parse_backtest_csv
from engine.evaluator import evaluate
from engine.models import PlanPolicyOverride, PolicyConfig
from engine.paths import PROJECT_ROOT
from engine.policy import load_policy
from tests.conftest import PAID_AT, iso, make_request


def triggered(verdict) -> set[str]:
    return {r.rule_code for r in verdict.rule_results if r.triggered}


def test_v1_1_0_policy_file_loads_and_evaluates():
    policy = load_policy(PROJECT_ROOT / "policy" / "v1.1.0.json")
    assert policy.policy_version == "v1.1.0"
    assert policy.allowed_currencies == ["usd", "eur", "gbp"]
    assert policy.max_auto_refund_by_currency == {"usd": 10000, "eur": 9500, "gbp": 8000}
    assert set(policy.plan_overrides) == {"monthly", "annual"}


def test_multi_currency_allowed_and_per_currency_caps():
    policy = PolicyConfig(
        policy_version="v1.1.0",
        allowed_currencies=["USD", " EUR ", "gbp"],
        max_auto_refund_cents=10000,
        max_auto_refund_by_currency={"EUR": 9000, "gbp": 7500},
    )
    assert policy.allowed_currencies == ["usd", "eur", "gbp"]

    assert evaluate(make_request(currency="EUR", amount_cents=9000), policy).verdict == "AUTO_APPROVE"
    v_eur_over = evaluate(make_request(currency="eur", amount_cents=9001), policy)
    assert v_eur_over.verdict == "ESCALATE_TO_HUMAN"
    assert triggered(v_eur_over) == {"AMOUNT_EXCEEDS_AUTO_LIMIT"}

    assert evaluate(make_request(currency="GBP", amount_cents=7500), policy).verdict == "AUTO_APPROVE"
    assert evaluate(make_request(currency="GBP", amount_cents=7501), policy).verdict == "ESCALATE_TO_HUMAN"

    # USD falls back to max_auto_refund_cents (10000) when not in max_auto_refund_by_currency
    assert evaluate(make_request(currency="usd", amount_cents=10000), policy).verdict == "AUTO_APPROVE"
    assert evaluate(make_request(currency="usd", amount_cents=10001), policy).verdict == "ESCALATE_TO_HUMAN"

    # Disallowed currency still escalates on CURRENCY_MISMATCH
    v_cad = evaluate(make_request(currency="cad", amount_cents=2000), policy)
    assert v_cad.verdict == "ESCALATE_TO_HUMAN"
    assert "CURRENCY_MISMATCH" in triggered(v_cad)


def test_plan_tier_overrides_window_usage_and_amount():
    policy = load_policy(PROJECT_ROOT / "policy" / "v1.1.0.json")
    # 5 days after renewal (120h): outside monthly 72h window, inside annual 336h window
    requested = PAID_AT + timedelta(hours=120)
    sync = requested - timedelta(minutes=2)

    monthly = evaluate(
        make_request(
            plan_tier="monthly",
            requested_at=iso(requested),
            usage_synced_at=iso(sync),
            post_renewal_usage_events=8,
            currency="eur",
            amount_cents=25000,
        ),
        policy,
    )
    assert monthly.verdict == "AUTO_DENY"
    assert {"RENEWAL_WINDOW_EXCEEDED", "POST_RENEWAL_USAGE_EXCEEDED", "AMOUNT_EXCEEDS_AUTO_LIMIT"} <= triggered(monthly)

    annual = evaluate(
        make_request(
            plan_tier="  ANNUAL ",
            requested_at=iso(requested),
            usage_synced_at=iso(sync),
            post_renewal_usage_events=8,
            currency="eur",
            amount_cents=25000,
        ),
        policy,
    )
    assert annual.verdict == "AUTO_APPROVE"
    assert triggered(annual) == set()


def test_unknown_plan_tier_falls_back_to_base_policy():
    policy = load_policy(PROJECT_ROOT / "policy" / "v1.1.0.json")
    v = evaluate(make_request(plan_tier="starter", amount_cents=9500, currency="eur"), policy)
    assert v.verdict == "AUTO_APPROVE"


def test_plan_tier_changes_decision_id(policy):
    d_none = evaluate(make_request(plan_tier=None), policy).decision_id
    d_annual = evaluate(make_request(plan_tier="annual"), policy).decision_id
    d_annual_upper = evaluate(make_request(plan_tier="ANNUAL"), policy).decision_id
    assert d_none != d_annual
    assert d_annual == d_annual_upper


@pytest.mark.parametrize(
    "bad_kwargs",
    [
        {"allowed_currencies": []},
        {"allowed_currencies": [""]},
        {"allowed_currencies": ["usd"], "max_auto_refund_by_currency": {"eur": 5000}},
        {"allowed_currencies": ["usd"], "max_auto_refund_by_currency": {"usd": -1}},
        {"allowed_currencies": ["usd"], "max_auto_refund_by_currency": {"usd": True}},
        {
            "allowed_currencies": ["usd"],
            "plan_overrides": {"annual": PlanPolicyOverride(max_auto_refund_by_currency={"eur": 10000})},
        },
        {"plan_overrides": {"   ": {"renewal_window_hours": 100}}},
    ],
)
def test_invalid_multi_currency_policy_fails_closed(bad_kwargs):
    with pytest.raises(ValidationError):
        PolicyConfig(**bad_kwargs)


def test_csv_backtest_supports_optional_plan_tier_column():
    from tests.test_backtest import CSV_COLUMNS, csv_row, to_csv

    cols = CSV_COLUMNS + ["plan_tier"]
    rows = [
        {**csv_row(ticket_id="t1"), "plan_tier": "annual"},
        {**csv_row(ticket_id="t2"), "plan_tier": ""},
    ]
    tickets = parse_backtest_csv(to_csv(rows, columns=cols))
    assert tickets[0].plan_tier == "annual"
    assert tickets[1].plan_tier is None
