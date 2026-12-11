"""Zendesk / Intercom / generic helpdesk webhook adapter.

Evaluates a renewal refund ticket and formats deterministic helpdesk automation
artifacts: internal timeline note, routing tags, ticket status, and optional
customer reply template (never generated for escalated tickets).
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_validator, model_validator

from engine.models import (
    MAX_AMOUNT_CENTS,
    BoundaryBool,
    EligibilityVerdict,
    ExecutionMode,
    ReconciliationRecord,
    RefundOperation,
    reject_caller_usage_fields,
    validate_requester_email,
)

HelpdeskProvider = Literal["zendesk", "intercom", "generic"]


def _slug_tag(text: str) -> str:
    return re.sub(r"[^a-z0-9_:-]+", "_", text.strip().lower())


class HelpdeskEvaluateRequest(BaseModel):
    """Helpdesk webhook payload.

    * ``lookup_from_stripe=True`` (default): billing facts are fetched from Stripe,
      usage comes from the telemetry store, ``requested_at`` defaults to server
      time, and the tenant's execution mode (shadow/live) may apply.
    * ``lookup_from_stripe=False``: every fact is supplied by the caller, so the
      result is advisory only — RenewGate never executes a refund for it.
    """

    model_config = ConfigDict(strict=False, extra="forbid", str_strip_whitespace=True)

    provider: HelpdeskProvider = "generic"
    ticket_id: str = Field(min_length=1)
    customer_name: str | None = Field(default=None, max_length=120)
    stripe_invoice_id: str | None = Field(default=None, min_length=1)
    stripe_charge_id: str | None = Field(default=None, min_length=1)
    requested_at: AwareDatetime | None = None
    post_renewal_usage_events: int | None = Field(default=None, ge=0)
    usage_synced_at: AwareDatetime | None = None
    plan_tier: str | None = Field(default=None, min_length=1)

    # Optional direct-mode billing fields (when lookup_from_stripe=False)
    lookup_from_stripe: bool = True
    # With lookup_from_stripe=True, customer_id and requester_email identify the ticket's
    # requester as the helpdesk knows them; the refund is decided automatically only when
    # they match the invoice's Stripe customer. With lookup_from_stripe=False, customer_id
    # is the (caller-supplied) billing customer.
    customer_id: str | None = Field(default=None, min_length=1, max_length=255)
    requester_email: str | None = None
    amount_cents: int | None = Field(default=None, gt=0, le=MAX_AMOUNT_CENTS)
    currency: str = "usd"
    renewal_paid_at: AwareDatetime | None = None
    prior_refund_in_cycle: BoundaryBool | None = None
    prior_refunds_last_12m: int | None = Field(default=None, ge=0)
    has_open_dispute: BoundaryBool | None = None

    @field_validator("requested_at", "usage_synced_at", "renewal_paid_at", mode="after")
    @classmethod
    def _to_utc(cls, value: datetime | None) -> datetime | None:
        return None if value is None else value.astimezone(timezone.utc)

    @field_validator("plan_tier", mode="after")
    @classmethod
    def _norm_tier(cls, value: str | None) -> str | None:
        return None if value is None else value.lower()

    @field_validator("requester_email", mode="before")
    @classmethod
    def _check_requester_email(cls, value: Any) -> str | None:
        return validate_requester_email(value)

    @model_validator(mode="before")
    @classmethod
    def _no_caller_usage_in_stripe_mode(cls, data: Any) -> Any:
        if isinstance(data, dict) and data.get("lookup_from_stripe", True) is not False:
            return reject_caller_usage_fields(data)
        return data

    @model_validator(mode="after")
    def _validate_mode_fields(self) -> "HelpdeskEvaluateRequest":
        if self.lookup_from_stripe:
            if not self.stripe_invoice_id and not self.stripe_charge_id:
                raise ValueError(
                    "lookup_from_stripe=True requires stripe_invoice_id or stripe_charge_id"
                )
        else:
            required = (
                "customer_id",
                "stripe_invoice_id",
                "stripe_charge_id",
                "amount_cents",
                "renewal_paid_at",
                "requested_at",
                "prior_refund_in_cycle",
                "prior_refunds_last_12m",
                "has_open_dispute",
            )
            missing = [f for f in required if getattr(self, f) is None]
            if missing:
                raise ValueError(f"lookup_from_stripe=False missing required billing fields: {missing}")
        return self


class HelpdeskActionResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    provider: HelpdeskProvider
    ticket_id: str
    verdict: EligibilityVerdict
    execution_mode: ExecutionMode
    reconciliation: ReconciliationRecord | None = None
    # Live mode: the charge's refund operation (one RenewGate refund per charge) as it stands.
    refund_operation: RefundOperation | None = None
    recommended_ticket_status: Literal["solved", "open"]
    suggested_tags: list[str]
    internal_note_markdown: str
    suggested_customer_reply: str | None = None


def build_helpdesk_response(
    *,
    provider: HelpdeskProvider,
    ticket_id: str,
    customer_name: str | None,
    amount_cents: int,
    currency: str,
    verdict: EligibilityVerdict,
    execution_mode: ExecutionMode,
    reconciliation: ReconciliationRecord | None,
    facts_verified: bool = True,
    refund_operation: RefundOperation | None = None,
) -> HelpdeskActionResponse:
    """Format helpdesk artifacts.

    ``facts_verified=False`` (caller-supplied billing facts) is always reported as
    ``decision_only``: the ticket stays open for a human and no reply is suggested.
    """
    if not facts_verified:
        execution_mode = "decision_only"
        reconciliation = None
        refund_operation = None
    triggered = [r for r in verdict.rule_results if r.triggered]
    tags = [
        f"renewgate:{_slug_tag(verdict.verdict)}",
        f"renewgate:mode_{_slug_tag(execution_mode)}",
        f"renewgate:policy_{_slug_tag(verdict.policy_version)}",
    ]
    for rule in triggered:
        tags.append(f"renewgate:rule_{_slug_tag(rule.rule_code)}")
    if reconciliation and reconciliation.actual_stripe_status:
        tags.append(f"renewgate:stripe_{_slug_tag(reconciliation.actual_stripe_status)}")

    greeting = f"Hi {customer_name}," if customer_name else "Hello,"
    amount_display = f"{amount_cents / 100:.2f} {currency.upper()}"

    refund_executed = bool(
        reconciliation
        and reconciliation.stripe_refund_id
        and reconciliation.actual_stripe_status in ("succeeded", "pending")
    )

    if verdict.verdict == "AUTO_APPROVE" and execution_mode == "live" and refund_executed:
        recommended_status: Literal["solved", "open"] = "solved"
        reply: str | None = (
            f"{greeting}\n\n"
            f"We have processed a full refund of {amount_display} for your recent subscription renewal "
            f"(reference: {reconciliation.stripe_refund_id if reconciliation else verdict.decision_id}). "
            "Funds typically appear on your statement within 5–10 business days."
        )
    elif verdict.verdict == "AUTO_DENY" and execution_mode == "live":
        recommended_status = "solved"
        reasons_summary = "; ".join(r.reason for r in triggered if r.reason)
        reply = (
            f"{greeting}\n\n"
            "We reviewed your subscription renewal refund request against our refund policy and "
            f"are unable to issue an automatic refund ({reasons_summary}). "
            "Reply to this message if you believe there are special circumstances for our billing team to review."
        )
    else:
        # Escalated or non-live (shadow / decision_only): keep ticket open for human handling
        recommended_status = "open"
        reply = None

    note_lines = [
        f"### RenewGate Eligibility Verdict: `{verdict.verdict}`",
        f"- **Decision ID:** `{verdict.decision_id}`",
        f"- **Policy Version:** `{verdict.policy_version}`",
        f"- **Execution Mode:** `{execution_mode}`",
        f"- **Amount:** `{amount_display}`",
    ]
    if not facts_verified:
        note_lines.append(
            "- **Billing facts:** supplied by the caller (not verified with Stripe) — advisory only, "
            "no refund was executed."
        )
    if reconciliation:
        note_lines.append(
            f"- **Stripe Execution:** `{reconciliation.actual_stripe_status}`"
            + (f" (`{reconciliation.stripe_refund_id}`)" if reconciliation.stripe_refund_id else "")
        )
    if refund_operation and refund_operation.state != "completed":
        note_lines.append(
            f"- **Refund Operation:** `{refund_operation.state}` (attempts: {refund_operation.attempts}); "
            "the refund is not confirmed yet, so the ticket stays open."
        )
    if verdict.missing_signals:
        note_lines.append(f"- **Missing Signals:** `{', '.join(verdict.missing_signals)}`")
    if triggered:
        note_lines.append("- **Triggered Rules:**")
        for r in triggered:
            note_lines.append(f"  - `{r.rule_code}` -> `{r.effect}`: {r.reason}")
    else:
        note_lines.append("- **Triggered Rules:** None (all eligibility checks passed).")

    return HelpdeskActionResponse(
        provider=provider,
        ticket_id=ticket_id,
        verdict=verdict,
        execution_mode=execution_mode,
        reconciliation=reconciliation,
        refund_operation=refund_operation,
        recommended_ticket_status=recommended_status,
        suggested_tags=tags,
        internal_note_markdown="\n".join(note_lines),
        suggested_customer_reply=reply,
    )
