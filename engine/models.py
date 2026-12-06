"""Two-layer validation models.

Layer 1 (boundary DTOs, ``strict=False``): used at the FastAPI and CSV
boundaries. Parses ISO-8601 strings, rejects naive datetimes, normalizes every
datetime to UTC and enforces amount bounds.

Layer 2 (core engine model, ``strict=True``): accepts only already-validated,
UTC-normalized ``datetime`` objects and strict primitive types.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Annotated, Any, Literal

from pydantic import (
    AwareDatetime,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    field_validator,
    model_validator,
)

MAX_AMOUNT_CENTS = 100_000_000

Verdict = Literal["AUTO_APPROVE", "AUTO_DENY", "ESCALATE_TO_HUMAN"]
RuleEffect = Literal["AUTO_DENY", "ESCALATE_TO_HUMAN"]
HistoricalDecision = Literal["APPROVED", "REJECTED"]
OverrideVerdict = Literal["APPROVED", "REJECTED"]
StripeRefundStatus = Literal[
    "pending", "requires_action", "succeeded", "failed", "canceled", "not_executed"
]

_TRUE_TOKENS = {"true", "1"}
_FALSE_TOKENS = {"false", "0"}


def parse_strict_bool(value: Any) -> Any:
    """Fail-closed boolean parsing shared by JSON and CSV boundaries.

    Accepts real booleans, the integers 0/1, and the strings
    ``true``/``false``/``1``/``0`` (case-insensitive, surrounding whitespace
    ignored). Everything else (``"yes"``, ``"y"``, ``""``, ``2``...) is rejected.
    """
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        token = value.strip().lower()
        if token in _TRUE_TOKENS:
            return True
        if token in _FALSE_TOKENS:
            return False
    raise ValueError("invalid boolean: expected true/false/1/0 (case-insensitive)")


BoundaryBool = Annotated[bool, BeforeValidator(parse_strict_bool)]


def _to_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value.astimezone(timezone.utc)


# --------------------------------------------------------------------------- #
# Layer 1 — boundary DTOs
# --------------------------------------------------------------------------- #
class RefundEvaluationRequest(BaseModel):
    """Live evaluation request (boundary DTO, lax parsing, UTC-normalized)."""

    model_config = ConfigDict(strict=False, extra="forbid", str_strip_whitespace=True)

    ticket_id: str = Field(min_length=1)
    customer_id: str = Field(min_length=1)
    stripe_invoice_id: str = Field(min_length=1)
    stripe_charge_id: str = Field(min_length=1)
    amount_cents: int = Field(gt=0, le=MAX_AMOUNT_CENTS)
    currency: str = "usd"
    renewal_paid_at: AwareDatetime
    requested_at: AwareDatetime
    post_renewal_usage_events: int | None = Field(default=None, ge=0)
    usage_synced_at: AwareDatetime | None = None
    prior_refund_in_cycle: BoundaryBool
    prior_refunds_last_12m: int = Field(ge=0)
    has_open_dispute: BoundaryBool

    @field_validator("renewal_paid_at", "requested_at", "usage_synced_at", mode="after")
    @classmethod
    def _normalize_utc(cls, value: datetime | None) -> datetime | None:
        return _to_utc(value)


ENGINE_INPUT_FIELDS: tuple[str, ...] = tuple(RefundEvaluationRequest.model_fields.keys())


class BacktestTicket(RefundEvaluationRequest):
    """Historical ticket used for read-only backtesting."""

    historical_decision: HistoricalDecision
    historical_reviewer_notes: str = ""


# --------------------------------------------------------------------------- #
# Layer 2 — core engine model
# --------------------------------------------------------------------------- #
class EngineInput(BaseModel):
    """Strict engine input: only validated, UTC-normalized python values."""

    model_config = ConfigDict(strict=True, extra="forbid", frozen=True)

    ticket_id: str
    customer_id: str
    stripe_invoice_id: str
    stripe_charge_id: str
    amount_cents: int = Field(gt=0, le=MAX_AMOUNT_CENTS)
    currency: str
    renewal_paid_at: datetime
    requested_at: datetime
    post_renewal_usage_events: int | None = Field(ge=0)
    usage_synced_at: datetime | None
    prior_refund_in_cycle: bool
    prior_refunds_last_12m: int = Field(ge=0)
    has_open_dispute: bool

    @model_validator(mode="after")
    def _require_utc(self) -> "EngineInput":
        for name in ("renewal_paid_at", "requested_at", "usage_synced_at"):
            value = getattr(self, name)
            if value is None:
                continue
            if value.tzinfo is None or value.utcoffset() != timedelta(0):
                raise ValueError(f"{name} must be a UTC-normalized aware datetime")
        return self

    @classmethod
    def from_request(cls, request: RefundEvaluationRequest) -> "EngineInput":
        return cls.model_validate(request.model_dump(mode="python", include=set(ENGINE_INPUT_FIELDS)))


# --------------------------------------------------------------------------- #
# Policy + output
# --------------------------------------------------------------------------- #
class PolicyConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    policy_version: str = Field(default="v1.0.0", min_length=1)
    renewal_window_hours: int = Field(default=72, gt=0)
    post_renewal_usage_limit: int = Field(default=3, ge=0)
    usage_data_freshness_minutes: int = Field(default=15, gt=0)
    max_auto_refund_cents: int = Field(default=10000, ge=0)
    max_prior_refunds_12m: int = Field(default=1, ge=0)


class RuleResult(BaseModel):
    rule_code: str
    triggered: bool
    effect: RuleEffect
    reason: str | None = None


class EligibilityVerdict(BaseModel):
    decision_id: str
    verdict: Verdict
    policy_version: str
    rule_results: list[RuleResult]
    missing_signals: list[str]


class ReconciliationRequest(BaseModel):
    """Stripe execution result and/or human reviewer override."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    stripe_refund_id: str | None = None
    actual_stripe_status: StripeRefundStatus | None = None
    reviewer_id: str | None = None
    override_verdict: OverrideVerdict | None = None
    override_reason: str | None = None

    @model_validator(mode="after")
    def _fail_closed(self) -> "ReconciliationRequest":
        if self.stripe_refund_id is None and self.actual_stripe_status is None and self.override_verdict is None:
            raise ValueError(
                "reconciliation must carry a Stripe execution result or an override_verdict"
            )
        if self.override_verdict is not None:
            if not self.reviewer_id:
                raise ValueError("override_verdict requires reviewer_id")
            if not self.override_reason:
                raise ValueError("override_verdict requires override_reason")
        return self


class ReconciliationRecord(ReconciliationRequest):
    id: int
    decision_id: str
    reconciled_at: str
