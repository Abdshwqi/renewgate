"""Deterministic, fail-closed renewal refund eligibility engine.

Zero I/O, zero randomness, zero LLM calls. Every rule is always evaluated so
``rule_results`` is complete for auditability; the final verdict is chosen by a
strict tiered precedence.
"""

from __future__ import annotations

import hashlib
from datetime import timedelta
from typing import Callable

from engine.canonical import canonical_json
from engine.models import (
    ChargeRefundOperation,
    EligibilityVerdict,
    EngineInput,
    PolicyConfig,
    RefundEvaluationRequest,
    RequesterMatch,
    RuleEffect,
    RuleResult,
    Verdict,
)

# Stripe's billing_reason for the invoice of a subscription renewing into a new period.
RENEWAL_BILLING_REASON = "subscription_cycle"

# Canonical rule order (also the order of ``rule_results``).
RULE_ORDER: tuple[str, ...] = (
    "OPEN_DISPUTE_DETECTED",
    "TIMESTAMP_ANOMALY",
    "CURRENCY_MISMATCH",
    "NOT_A_RENEWAL_INVOICE",
    "REQUESTER_NOT_VERIFIED",
    "REFUND_OPERATION_UNRESOLVED",
    "RENEWAL_WINDOW_EXCEEDED",
    "PRIOR_REFUND_IN_CYCLE",
    "USAGE_TIMESTAMP_ANOMALY",
    "STALE_OR_MISSING_USAGE",
    "REPEAT_REFUND_LIMIT_EXCEEDED",
    "AMOUNT_EXCEEDS_AUTO_LIMIT",
    "POST_RENEWAL_USAGE_EXCEEDED",
)

RULE_EFFECTS: dict[str, RuleEffect] = {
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

TIER1_ESCALATE = frozenset(
    {
        "OPEN_DISPUTE_DETECTED",
        "TIMESTAMP_ANOMALY",
        "CURRENCY_MISMATCH",
        "NOT_A_RENEWAL_INVOICE",
        "REQUESTER_NOT_VERIFIED",
        "REFUND_OPERATION_UNRESOLVED",
    }
)
TIER2_DENY = frozenset({"RENEWAL_WINDOW_EXCEEDED", "PRIOR_REFUND_IN_CYCLE"})
TIER3_ESCALATE = frozenset(
    {
        "STALE_OR_MISSING_USAGE",
        "USAGE_TIMESTAMP_ANOMALY",
        "REPEAT_REFUND_LIMIT_EXCEEDED",
        "AMOUNT_EXCEEDS_AUTO_LIMIT",
    }
)
TIER4_DENY = frozenset({"POST_RENEWAL_USAGE_EXCEEDED"})

USAGE_SIGNAL_FIELDS: tuple[str, ...] = ("post_renewal_usage_events", "usage_synced_at")

_Check = Callable[[EngineInput, PolicyConfig], "str | None"]


def _open_dispute(r: EngineInput, p: PolicyConfig) -> str | None:
    if r.has_open_dispute is True:
        return "Open Stripe dispute on this customer/charge; refund must be handled by a human."
    return None


def _timestamp_anomaly(r: EngineInput, p: PolicyConfig) -> str | None:
    if r.requested_at < r.renewal_paid_at:
        return (
            f"requested_at ({r.requested_at.isoformat()}) precedes renewal_paid_at "
            f"({r.renewal_paid_at.isoformat()})."
        )
    if r.unverified_delayed_request is True:
        return (
            f"Claimed requested_at ({r.requested_at.isoformat()}) exceeds maximum verified server skew "
            "window; escalated for human verification."
        )
    return None


def _currency_mismatch(r: EngineInput, p: PolicyConfig) -> str | None:
    if not p.is_currency_allowed(r.currency):
        allowed = ", ".join(f"'{c}'" for c in p.allowed_currencies)
        return f"Currency '{r.currency}' is not in allowed currencies ({allowed}); manual review required."
    return None


def _not_a_renewal_invoice(r: EngineInput, p: PolicyConfig) -> str | None:
    # Out of scope rather than a deny: first invoices, plan-change prorations and manual
    # invoices go to a human, whatever the other rules say.
    if r.billing_reason is not None and r.billing_reason != RENEWAL_BILLING_REASON:
        return (
            f"Stripe invoice billing_reason is '{r.billing_reason}', not '{RENEWAL_BILLING_REASON}'; "
            "only subscription renewal invoices are decided automatically."
        )
    return None


def _requester_not_verified(r: EngineInput, p: PolicyConfig) -> str | None:
    # Tier 1: without proof that the requester owns the invoice, even a deny would tell a
    # stranger about someone else's renewal, so a human decides.
    if r.requester_match == "mismatch":
        return (
            "The requester's customer id or email does not match the Stripe customer on this invoice; "
            "a human must confirm who is asking."
        )
    if r.requester_match == "not_provided":
        return (
            "No requester identity was provided, so RenewGate cannot confirm that the requester "
            "owns this invoice."
        )
    return None


def match_requester(
    *,
    requester_customer_id: str | None,
    requester_email: str | None,
    invoice_customer_id: str,
    invoice_customer_email: str | None,
) -> RequesterMatch:
    """Compare the requester's identity with the customer Stripe reports for the invoice.

    Every identifier given must match: one that does not (or an email when Stripe has none
    to compare with) is a mismatch.
    """
    matched_by: RequesterMatch | None = None
    if requester_customer_id is not None:
        if requester_customer_id.strip() != invoice_customer_id.strip():
            return "mismatch"
        matched_by = "customer_id"
    if requester_email is not None:
        stripe_email = (invoice_customer_email or "").strip().casefold()
        if not stripe_email or requester_email.strip().casefold() != stripe_email:
            return "mismatch"
        matched_by = matched_by or "email"
    return matched_by or "not_provided"


def _renewal_window(r: EngineInput, p: PolicyConfig) -> str | None:
    window_hours = p.effective_renewal_window_hours(r.plan_tier)
    delta = r.requested_at - r.renewal_paid_at
    if delta > timedelta(hours=window_hours):
        hours = delta.total_seconds() / 3600
        return f"Refund requested {hours:.2f}h after renewal; window is {window_hours}h."
    return None


def _refund_operation_unresolved(r: EngineInput, p: PolicyConfig) -> str | None:
    # Tier 1: RenewGate already started a refund on this charge and does not know (or could
    # not complete) its outcome, so no second refund may be decided until a human checks Stripe.
    if r.charge_refund_operation == "unresolved":
        return (
            "A RenewGate refund on this charge is reserved, in flight, refused by Stripe or of unknown "
            "outcome; a human must check Stripe before any further refund."
        )
    return None


def _prior_refund_in_cycle(r: EngineInput, p: PolicyConfig) -> str | None:
    if r.prior_refund_in_cycle is True:
        return "A refund was already issued for this billing cycle."
    if r.charge_refund_operation == "completed":
        return "RenewGate already refunded this renewal charge."
    return None


def _usage_timestamp_anomaly(r: EngineInput, p: PolicyConfig) -> str | None:
    if r.usage_synced_at is not None and r.usage_synced_at > r.requested_at:
        return (
            f"usage_synced_at ({r.usage_synced_at.isoformat()}) is after requested_at "
            f"({r.requested_at.isoformat()})."
        )
    return None


def _stale_or_missing_usage(r: EngineInput, p: PolicyConfig) -> str | None:
    missing = [name for name in USAGE_SIGNAL_FIELDS if getattr(r, name) is None]
    if missing:
        return f"Missing usage signal(s): {', '.join(missing)}."
    assert r.usage_synced_at is not None  # narrowed by the missing check
    age = r.requested_at - r.usage_synced_at
    if age > timedelta(minutes=p.usage_data_freshness_minutes):
        minutes = age.total_seconds() / 60
        return (
            f"Usage data is {minutes:.1f} min old at request time; freshness limit is "
            f"{p.usage_data_freshness_minutes} min."
        )
    return None


def _repeat_refund_limit(r: EngineInput, p: PolicyConfig) -> str | None:
    limit = p.effective_max_prior_refunds_12m(r.plan_tier)
    if r.prior_refunds_last_12m > limit:
        return f"{r.prior_refunds_last_12m} refunds in the last 12 months exceeds the limit of {limit}."
    return None


def _amount_limit(r: EngineInput, p: PolicyConfig) -> str | None:
    limit = p.effective_max_auto_refund_cents(r.currency, r.plan_tier)
    if r.amount_cents > limit:
        return f"Amount {r.amount_cents} cents ({r.currency.lower()}) exceeds auto-refund limit of {limit} cents."
    return None


def _post_renewal_usage(r: EngineInput, p: PolicyConfig) -> str | None:
    limit = p.effective_post_renewal_usage_limit(r.plan_tier)
    if r.post_renewal_usage_events is not None and r.post_renewal_usage_events > limit:
        return f"{r.post_renewal_usage_events} post-renewal usage events exceeds the limit of {limit}."
    return None


RULE_CHECKS: dict[str, _Check] = {
    "OPEN_DISPUTE_DETECTED": _open_dispute,
    "TIMESTAMP_ANOMALY": _timestamp_anomaly,
    "CURRENCY_MISMATCH": _currency_mismatch,
    "NOT_A_RENEWAL_INVOICE": _not_a_renewal_invoice,
    "REQUESTER_NOT_VERIFIED": _requester_not_verified,
    "REFUND_OPERATION_UNRESOLVED": _refund_operation_unresolved,
    "RENEWAL_WINDOW_EXCEEDED": _renewal_window,
    "PRIOR_REFUND_IN_CYCLE": _prior_refund_in_cycle,
    "USAGE_TIMESTAMP_ANOMALY": _usage_timestamp_anomaly,
    "STALE_OR_MISSING_USAGE": _stale_or_missing_usage,
    "REPEAT_REFUND_LIMIT_EXCEEDED": _repeat_refund_limit,
    "AMOUNT_EXCEEDS_AUTO_LIMIT": _amount_limit,
    "POST_RENEWAL_USAGE_EXCEEDED": _post_renewal_usage,
}


def to_engine_input(
    request: RefundEvaluationRequest | EngineInput,
    *,
    unverified_delayed_request: bool = False,
    billing_reason: str | None = None,
    requester_match: RequesterMatch | None = None,
) -> EngineInput:
    """Promote a validated boundary DTO to the strict layer-2 engine model.

    The keyword arguments are server-verified facts; only the Stripe-verified path passes them.
    """
    if isinstance(request, EngineInput):
        server_facts: dict[str, object] = {}
        if unverified_delayed_request:
            server_facts["unverified_delayed_request"] = True
        if billing_reason is not None:
            server_facts["billing_reason"] = billing_reason
        if requester_match is not None:
            server_facts["requester_match"] = requester_match
        if not server_facts:
            return request
        return EngineInput.model_validate({**request.model_dump(mode="python"), **server_facts})
    if isinstance(request, RefundEvaluationRequest):
        return EngineInput.from_request(
            request,
            unverified_delayed_request=unverified_delayed_request,
            billing_reason=billing_reason,
            requester_match=requester_match,
        )
    raise TypeError("evaluate() requires a RefundEvaluationRequest or EngineInput")


def with_charge_refund_operation(
    engine_input: EngineInput, charge_refund_operation: ChargeRefundOperation | None
) -> EngineInput:
    """Add what RenewGate's refund-operation ledger shows for the charge (a server fact)."""
    if engine_input.charge_refund_operation == charge_refund_operation:
        return engine_input
    data = engine_input.model_dump(mode="python")
    data["charge_refund_operation"] = charge_refund_operation
    return EngineInput.model_validate(data)


def compute_decision_id(
    policy_version: str,
    engine_input: EngineInput,
    *,
    caller_supplied_facts: bool = False,
) -> str:
    payload = canonical_json(engine_input.model_dump(mode="python"))
    # Advisory decisions on caller-supplied facts get their own id space, so one can never
    # take the ledger slot of the Stripe-verified decision for the same facts.
    domain = "caller_supplied|" if caller_supplied_facts else ""
    digest = hashlib.sha256(f"{domain}{policy_version}|{engine_input.ticket_id}|{payload}".encode()).hexdigest()
    return "dec_" + digest[:24]


def select_verdict(triggered: set[str]) -> Verdict:
    """Strict 5-tier precedence."""
    if triggered & TIER1_ESCALATE:
        return "ESCALATE_TO_HUMAN"
    if triggered & TIER2_DENY:
        return "AUTO_DENY"
    if triggered & TIER3_ESCALATE:
        return "ESCALATE_TO_HUMAN"
    if triggered & TIER4_DENY:
        return "AUTO_DENY"
    return "AUTO_APPROVE"


def evaluate(
    request: RefundEvaluationRequest | EngineInput,
    policy: PolicyConfig,
    *,
    caller_supplied_facts: bool = False,
) -> EligibilityVerdict:
    """Evaluate one renewal refund request. Pure and deterministic.

    ``caller_supplied_facts`` changes only the decision id (see compute_decision_id).
    """
    if not isinstance(policy, PolicyConfig):
        raise TypeError("evaluate() requires a PolicyConfig")
    engine_input = to_engine_input(request)

    rule_results: list[RuleResult] = []
    triggered: set[str] = set()
    for code in RULE_ORDER:
        reason = RULE_CHECKS[code](engine_input, policy)
        hit = reason is not None
        if hit:
            triggered.add(code)
        rule_results.append(RuleResult(rule_code=code, triggered=hit, effect=RULE_EFFECTS[code], reason=reason))

    missing_signals = [name for name in USAGE_SIGNAL_FIELDS if getattr(engine_input, name) is None]

    return EligibilityVerdict(
        decision_id=compute_decision_id(
            policy.policy_version, engine_input, caller_supplied_facts=caller_supplied_facts
        ),
        verdict=select_verdict(triggered),
        policy_version=policy.policy_version,
        rule_results=rule_results,
        missing_signals=missing_signals,
    )
