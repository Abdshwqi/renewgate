"""Every eligibility rule, boundaries, and the exact 5-tier precedence."""

from __future__ import annotations

from datetime import timedelta

import pytest

from engine.evaluator import RULE_ORDER, evaluate, select_verdict, to_engine_input
from engine.models import PolicyConfig
from tests.conftest import PAID_AT, iso, make_request


def triggered(verdict) -> set[str]:
    return {r.rule_code for r in verdict.rule_results if r.triggered}


def test_clean_request_auto_approves(policy):
    v = evaluate(make_request(), policy)
    assert v.verdict == "AUTO_APPROVE"
    assert triggered(v) == set()
    assert v.missing_signals == []
    assert v.policy_version == "v1.0.0"
    assert v.decision_id.startswith("dec_") and len(v.decision_id) == 4 + 24


def test_all_rules_always_evaluated_in_canonical_order(policy):
    v = evaluate(make_request(has_open_dispute=True), policy)
    assert [r.rule_code for r in v.rule_results] == list(RULE_ORDER)
    assert len(v.rule_results) == 13
    for r in v.rule_results:
        assert (r.reason is not None) == r.triggered


def test_rule_effects(policy):
    v = evaluate(make_request(), policy)
    effects = {r.rule_code: r.effect for r in v.rule_results}
    assert effects == {
        "OPEN_DISPUTE_DETECTED": "ESCALATE_TO_HUMAN",
        "TIMESTAMP_ANOMALY": "ESCALATE_TO_HUMAN",
        "CURRENCY_MISMATCH": "ESCALATE_TO_HUMAN",
        "NOT_A_RENEWAL_INVOICE": "ESCALATE_TO_HUMAN",
        "REQUESTER_NOT_VERIFIED": "ESCALATE_TO_HUMAN",
        "REFUND_OPERATION_UNRESOLVED": "ESCALATE_TO_HUMAN",
        "RENEWAL_WINDOW_EXCEEDED": "AUTO_DENY",
        "PRIOR_REFUND_IN_CYCLE": "AUTO_DENY",
        "USAGE_TIMESTAMP_ANOMALY": "ESCALATE_TO_HUMAN",
        "STALE_OR_MISSING_USAGE": "ESCALATE_TO_HUMAN",
        "REPEAT_REFUND_LIMIT_EXCEEDED": "ESCALATE_TO_HUMAN",
        "AMOUNT_EXCEEDS_AUTO_LIMIT": "ESCALATE_TO_HUMAN",
        "POST_RENEWAL_USAGE_EXCEEDED": "AUTO_DENY",
    }


# --------------------------------------------------------------------------- #
# Individual rules
# --------------------------------------------------------------------------- #
def test_open_dispute(policy):
    v = evaluate(make_request(has_open_dispute=True), policy)
    assert triggered(v) == {"OPEN_DISPUTE_DETECTED"}
    assert v.verdict == "ESCALATE_TO_HUMAN"


def test_timestamp_anomaly_inverted_timestamps(policy):
    requested = PAID_AT - timedelta(hours=1)
    v = evaluate(
        make_request(requested_at=iso(requested), usage_synced_at=iso(requested - timedelta(minutes=1))),
        policy,
    )
    assert triggered(v) == {"TIMESTAMP_ANOMALY"}
    assert v.verdict == "ESCALATE_TO_HUMAN"


@pytest.mark.parametrize("currency", ["eur", "EUR", "gbp", ""])
def test_currency_mismatch(policy, currency):
    v = evaluate(make_request(currency=currency), policy)
    assert triggered(v) == {"CURRENCY_MISMATCH"}
    assert v.verdict == "ESCALATE_TO_HUMAN"


@pytest.mark.parametrize("currency", ["usd", "USD", "Usd"])
def test_usd_any_case_is_not_mismatch(policy, currency):
    assert evaluate(make_request(currency=currency), policy).verdict == "AUTO_APPROVE"


def test_currency_defaults_to_usd(policy):
    from tests.conftest import base_payload
    from engine.models import RefundEvaluationRequest

    payload = base_payload()
    payload.pop("currency")
    req = RefundEvaluationRequest.model_validate(payload)
    assert req.currency == "usd"
    assert evaluate(req, policy).verdict == "AUTO_APPROVE"


def test_renewal_window_exceeded(policy):
    requested = PAID_AT + timedelta(hours=72, seconds=1)
    v = evaluate(
        make_request(requested_at=iso(requested), usage_synced_at=iso(requested - timedelta(minutes=1))),
        policy,
    )
    assert triggered(v) == {"RENEWAL_WINDOW_EXCEEDED"}
    assert v.verdict == "AUTO_DENY"


def test_renewal_window_exact_boundary_is_allowed(policy):
    requested = PAID_AT + timedelta(hours=72)
    v = evaluate(make_request(requested_at=iso(requested), usage_synced_at=iso(requested)), policy)
    assert "RENEWAL_WINDOW_EXCEEDED" not in triggered(v)
    assert v.verdict == "AUTO_APPROVE"


def test_requested_equal_to_paid_delta_zero_is_valid(policy):
    v = evaluate(
        make_request(requested_at=iso(PAID_AT), usage_synced_at=iso(PAID_AT), post_renewal_usage_events=0),
        policy,
    )
    assert triggered(v) == set()
    assert v.verdict == "AUTO_APPROVE"


def test_prior_refund_in_cycle(policy):
    v = evaluate(make_request(prior_refund_in_cycle=True), policy)
    assert triggered(v) == {"PRIOR_REFUND_IN_CYCLE"}
    assert v.verdict == "AUTO_DENY"


def test_usage_timestamp_anomaly_future_sync(policy):
    requested = PAID_AT + timedelta(hours=5)
    v = evaluate(make_request(usage_synced_at=iso(requested + timedelta(seconds=1))), policy)
    assert triggered(v) == {"USAGE_TIMESTAMP_ANOMALY"}
    assert v.verdict == "ESCALATE_TO_HUMAN"


def test_stale_usage(policy):
    requested = PAID_AT + timedelta(hours=5)
    v = evaluate(make_request(usage_synced_at=iso(requested - timedelta(minutes=15, seconds=1))), policy)
    assert triggered(v) == {"STALE_OR_MISSING_USAGE"}
    assert v.verdict == "ESCALATE_TO_HUMAN"
    assert v.missing_signals == []


def test_usage_exactly_at_freshness_limit_is_fresh(policy):
    requested = PAID_AT + timedelta(hours=5)
    v = evaluate(make_request(usage_synced_at=iso(requested - timedelta(minutes=15))), policy)
    assert v.verdict == "AUTO_APPROVE"


def test_missing_usage_events_none_escalates(policy):
    v = evaluate(make_request(post_renewal_usage_events=None), policy)
    assert triggered(v) == {"STALE_OR_MISSING_USAGE"}
    assert v.verdict == "ESCALATE_TO_HUMAN"
    assert v.missing_signals == ["post_renewal_usage_events"]


def test_missing_usage_synced_at_escalates(policy):
    v = evaluate(make_request(usage_synced_at=None), policy)
    assert v.verdict == "ESCALATE_TO_HUMAN"
    assert v.missing_signals == ["usage_synced_at"]


def test_missing_both_usage_signals(policy):
    v = evaluate(make_request(post_renewal_usage_events=None, usage_synced_at=None), policy)
    assert v.verdict == "ESCALATE_TO_HUMAN"
    assert v.missing_signals == ["post_renewal_usage_events", "usage_synced_at"]


def test_zero_usage_is_valid_not_missing(policy):
    v = evaluate(make_request(post_renewal_usage_events=0), policy)
    assert v.verdict == "AUTO_APPROVE"
    assert v.missing_signals == []


def test_repeat_refund_limit(policy):
    assert evaluate(make_request(prior_refunds_last_12m=1), policy).verdict == "AUTO_APPROVE"
    v = evaluate(make_request(prior_refunds_last_12m=2), policy)
    assert triggered(v) == {"REPEAT_REFUND_LIMIT_EXCEEDED"}
    assert v.verdict == "ESCALATE_TO_HUMAN"


def test_amount_exceeds_auto_limit(policy):
    assert evaluate(make_request(amount_cents=10000), policy).verdict == "AUTO_APPROVE"
    v = evaluate(make_request(amount_cents=10001), policy)
    assert triggered(v) == {"AMOUNT_EXCEEDS_AUTO_LIMIT"}
    assert v.verdict == "ESCALATE_TO_HUMAN"


def test_post_renewal_usage_exceeded(policy):
    assert evaluate(make_request(post_renewal_usage_events=3), policy).verdict == "AUTO_APPROVE"
    v = evaluate(make_request(post_renewal_usage_events=4), policy)
    assert triggered(v) == {"POST_RENEWAL_USAGE_EXCEEDED"}
    assert v.verdict == "AUTO_DENY"


def test_policy_thresholds_are_respected():
    strict = PolicyConfig(policy_version="v-strict", post_renewal_usage_limit=0, max_auto_refund_cents=1000)
    v = evaluate(make_request(post_renewal_usage_events=1, amount_cents=999), strict)
    assert v.verdict == "AUTO_DENY"
    assert v.policy_version == "v-strict"


# --------------------------------------------------------------------------- #
# Precedence
# --------------------------------------------------------------------------- #
def _late(hours: float = 100) -> dict:
    requested = PAID_AT + timedelta(hours=hours)
    return {"requested_at": iso(requested), "usage_synced_at": iso(requested - timedelta(minutes=1))}


def test_window_exceeded_plus_stale_usage_is_auto_deny(policy):
    requested = PAID_AT + timedelta(hours=100)
    v = evaluate(
        make_request(requested_at=iso(requested), usage_synced_at=iso(requested - timedelta(hours=3))), policy
    )
    assert triggered(v) == {"RENEWAL_WINDOW_EXCEEDED", "STALE_OR_MISSING_USAGE"}
    assert v.verdict == "AUTO_DENY"


def test_window_exceeded_plus_missing_usage_is_auto_deny(policy):
    v = evaluate(make_request(**{**_late(), "post_renewal_usage_events": None, "usage_synced_at": None}), policy)
    assert {"RENEWAL_WINDOW_EXCEEDED", "STALE_OR_MISSING_USAGE"} <= triggered(v)
    assert v.verdict == "AUTO_DENY"
    assert v.missing_signals == ["post_renewal_usage_events", "usage_synced_at"]


def test_open_dispute_plus_window_exceeded_is_escalate(policy):
    v = evaluate(make_request(**_late(), has_open_dispute=True), policy)
    assert triggered(v) == {"OPEN_DISPUTE_DETECTED", "RENEWAL_WINDOW_EXCEEDED"}
    assert v.verdict == "ESCALATE_TO_HUMAN"


def test_currency_mismatch_beats_prior_refund_in_cycle(policy):
    v = evaluate(make_request(currency="eur", prior_refund_in_cycle=True), policy)
    assert v.verdict == "ESCALATE_TO_HUMAN"


def test_prior_refund_in_cycle_beats_amount_limit(policy):
    v = evaluate(make_request(prior_refund_in_cycle=True, amount_cents=50000), policy)
    assert v.verdict == "AUTO_DENY"


def test_tier3_escalation_beats_usage_exceeded(policy):
    v = evaluate(make_request(amount_cents=50000, post_renewal_usage_events=50), policy)
    assert triggered(v) == {"AMOUNT_EXCEEDS_AUTO_LIMIT", "POST_RENEWAL_USAGE_EXCEEDED"}
    assert v.verdict == "ESCALATE_TO_HUMAN"


def test_repeat_refund_beats_usage_exceeded(policy):
    v = evaluate(make_request(prior_refunds_last_12m=5, post_renewal_usage_events=50), policy)
    assert v.verdict == "ESCALATE_TO_HUMAN"


@pytest.mark.parametrize(
    "rules,expected",
    [
        (set(), "AUTO_APPROVE"),
        ({"POST_RENEWAL_USAGE_EXCEEDED"}, "AUTO_DENY"),
        ({"POST_RENEWAL_USAGE_EXCEEDED", "STALE_OR_MISSING_USAGE"}, "ESCALATE_TO_HUMAN"),
        ({"POST_RENEWAL_USAGE_EXCEEDED", "USAGE_TIMESTAMP_ANOMALY"}, "ESCALATE_TO_HUMAN"),
        ({"STALE_OR_MISSING_USAGE", "PRIOR_REFUND_IN_CYCLE"}, "AUTO_DENY"),
        ({"AMOUNT_EXCEEDS_AUTO_LIMIT", "RENEWAL_WINDOW_EXCEEDED"}, "AUTO_DENY"),
        ({"RENEWAL_WINDOW_EXCEEDED", "TIMESTAMP_ANOMALY"}, "ESCALATE_TO_HUMAN"),
        ({"PRIOR_REFUND_IN_CYCLE", "CURRENCY_MISMATCH"}, "ESCALATE_TO_HUMAN"),
        ({"PRIOR_REFUND_IN_CYCLE", "OPEN_DISPUTE_DETECTED"}, "ESCALATE_TO_HUMAN"),
        (set(RULE_ORDER), "ESCALATE_TO_HUMAN"),
    ],
)
def test_select_verdict_tiers(rules, expected):
    assert select_verdict(set(rules)) == expected


def test_evaluate_is_deterministic(policy):
    a = evaluate(make_request(post_renewal_usage_events=None), policy)
    b = evaluate(make_request(post_renewal_usage_events=None), policy)
    assert a.model_dump() == b.model_dump()


def test_decision_id_depends_on_policy_version_and_payload(policy):
    base = evaluate(make_request(), policy).decision_id
    assert evaluate(make_request(), PolicyConfig(policy_version="v2.0.0")).decision_id != base
    assert evaluate(make_request(amount_cents=2901), policy).decision_id != base
    assert evaluate(make_request(ticket_id="tkt_other"), policy).decision_id != base


# --------------------------------------------------------------------------- #
# NOT_A_RENEWAL_INVOICE: billing_reason is set only on the Stripe-verified path
# --------------------------------------------------------------------------- #
def _with_billing_reason(billing_reason: str, **overrides):
    return to_engine_input(make_request(**overrides), billing_reason=billing_reason)


def test_renewal_invoice_passes_and_unchecked_requests_are_unaffected(policy):
    assert evaluate(_with_billing_reason("subscription_cycle"), policy).verdict == "AUTO_APPROVE"
    assert evaluate(make_request(), policy).verdict == "AUTO_APPROVE"  # advisory: not checked


@pytest.mark.parametrize("reason", ["subscription_create", "subscription_update", "manual", "not_reported"])
def test_non_renewal_invoice_escalates(policy, reason):
    v = evaluate(_with_billing_reason(reason), policy)
    assert triggered(v) == {"NOT_A_RENEWAL_INVOICE"}
    assert v.verdict == "ESCALATE_TO_HUMAN"
    assert reason in next(r.reason for r in v.rule_results if r.triggered)


def test_non_renewal_invoice_outranks_deny_rules(policy):
    # Out of scope beats a Tier-2 deny: a human decides, not the renewal policy.
    v = evaluate(_with_billing_reason("subscription_update", prior_refund_in_cycle=True), policy)
    assert triggered(v) == {"NOT_A_RENEWAL_INVOICE", "PRIOR_REFUND_IN_CYCLE"}
    assert v.verdict == "ESCALATE_TO_HUMAN"


def test_billing_reason_is_part_of_the_decision_id(policy):
    # A verdict recorded before the renewal check can never be replayed for a checked request.
    ids = {
        evaluate(make_request(), policy).decision_id,
        evaluate(_with_billing_reason("subscription_cycle"), policy).decision_id,
        evaluate(_with_billing_reason("subscription_update"), policy).decision_id,
    }
    assert len(ids) == 3
