"""Two-layer validation models.

Layer 1 (boundary DTOs, ``strict=False``): used at the FastAPI and CSV
boundaries. Parses ISO-8601 strings, rejects naive datetimes, normalizes every
datetime to UTC and enforces amount bounds.

Layer 2 (core engine model, ``strict=True``): accepts only already-validated,
UTC-normalized ``datetime`` objects and strict primitive types.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import re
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
TENANT_ID_PATTERN = re.compile(r"^[a-z0-9][a-z0-9_-]{0,62}$")

Verdict = Literal["AUTO_APPROVE", "AUTO_DENY", "ESCALATE_TO_HUMAN"]
RuleEffect = Literal["AUTO_DENY", "ESCALATE_TO_HUMAN"]
HistoricalDecision = Literal["APPROVED", "REJECTED"]
OverrideVerdict = Literal["APPROVED", "REJECTED"]
StripeRefundStatus = Literal[
    "pending", "requires_action", "succeeded", "failed", "canceled", "not_executed"
]
ApiKeyRole = Literal["admin", "evaluator", "telemetry", "reviewer", "auditor"]
ExecutionMode = Literal["decision_only", "shadow", "live"]
# Where a recorded decision's billing facts came from: fetched from Stripe by the server,
# or supplied by the caller (advisory only, never executed).
FactsSource = Literal["stripe_verified", "caller_supplied"]
FACTS_SOURCES: tuple[str, ...] = ("stripe_verified", "caller_supplied")


def validate_tenant_id(value: str) -> str:
    """Validate and normalize a tenant identifier slug (fail-closed)."""
    if not isinstance(value, str):
        raise ValueError("tenant_id must be a string")
    cleaned = value.strip().lower()
    if not TENANT_ID_PATTERN.match(cleaned):
        raise ValueError(
            f"invalid tenant_id {value!r}: expected 1-63 chars matching [a-z0-9][a-z0-9_-]*"
        )
    return cleaned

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
    plan_tier: str | None = Field(default=None, min_length=1)

    @field_validator("renewal_paid_at", "requested_at", "usage_synced_at", mode="after")
    @classmethod
    def _normalize_utc(cls, value: datetime | None) -> datetime | None:
        return _to_utc(value)

    @field_validator("plan_tier", mode="after")
    @classmethod
    def _normalize_plan_tier(cls, value: str | None) -> str | None:
        return None if value is None else value.lower()


ENGINE_INPUT_FIELDS: tuple[str, ...] = tuple(RefundEvaluationRequest.model_fields.keys())


class BacktestTicket(RefundEvaluationRequest):
    """Historical ticket used for read-only backtesting."""

    historical_decision: HistoricalDecision
    historical_reviewer_notes: str = ""


CALLER_USAGE_FIELDS: tuple[str, ...] = ("post_renewal_usage_events", "usage_synced_at")


def reject_caller_usage_fields(data: Any) -> Any:
    """Verified (Stripe-backed) evaluations never accept usage signals from the caller.

    Usage must come from the server-side telemetry store (``POST /v1/usage/events``)
    so that a caller cannot claim "zero usage, synced just now" to unlock an
    automatic refund.
    """
    if isinstance(data, dict):
        supplied = [name for name in CALLER_USAGE_FIELDS if name in data]
        if supplied:
            raise ValueError(
                f"{', '.join(supplied)} cannot be supplied by the caller on Stripe-verified evaluations; "
                "usage is resolved from the telemetry store (ingest it via POST /v1/usage/events)"
            )
    return data


class StripeEvaluationRequest(BaseModel):
    """Minimal live request for /v1/evaluate/stripe.

    Billing facts come from Stripe and usage from the server-side telemetry store.
    ``requested_at`` defaults to server time (a caller-supplied value must be close
    to server time) and ``plan_tier`` is only an assertion that must match the tier
    Stripe reports.
    """

    model_config = ConfigDict(strict=False, extra="forbid", str_strip_whitespace=True)

    ticket_id: str = Field(min_length=1)
    stripe_invoice_id: str | None = Field(default=None, min_length=1)
    stripe_charge_id: str | None = Field(default=None, min_length=1)
    requested_at: AwareDatetime | None = None
    plan_tier: str | None = Field(default=None, min_length=1)

    @model_validator(mode="before")
    @classmethod
    def _no_caller_usage(cls, data: Any) -> Any:
        return reject_caller_usage_fields(data)

    @field_validator("requested_at", mode="after")
    @classmethod
    def _normalize_utc(cls, value: datetime | None) -> datetime | None:
        return _to_utc(value)

    @field_validator("plan_tier", mode="after")
    @classmethod
    def _normalize_tier(cls, value: str | None) -> str | None:
        return None if value is None else value.lower()

    @model_validator(mode="after")
    def _require_stripe_reference(self) -> "StripeEvaluationRequest":
        if not self.stripe_invoice_id and not self.stripe_charge_id:
            raise ValueError("at least one of stripe_invoice_id or stripe_charge_id is required")
        return self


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
    plan_tier: str | None = Field(default=None, min_length=1)
    unverified_delayed_request: bool = False
    # Stripe invoice billing_reason. Only the server sets it, on the Stripe-verified path;
    # None means it was not checked (caller-supplied, advisory facts).
    billing_reason: str | None = Field(default=None, min_length=1)

    @model_validator(mode="after")
    def _require_utc(self) -> "EngineInput":
        for name in ("renewal_paid_at", "requested_at", "usage_synced_at"):
            value = getattr(self, name)
            if value is None:
                continue
            if value.tzinfo is None or value.utcoffset() != timedelta(0):
                raise ValueError(f"{name} must be a UTC-normalized aware datetime")
        if self.plan_tier is not None and self.plan_tier != self.plan_tier.strip().lower():
            raise ValueError("plan_tier must be normalized to lowercase with no surrounding whitespace")
        return self

    @classmethod
    def from_request(
        cls,
        request: RefundEvaluationRequest,
        *,
        unverified_delayed_request: bool = False,
        billing_reason: str | None = None,
    ) -> "EngineInput":
        data = request.model_dump(mode="python", include=set(ENGINE_INPUT_FIELDS))
        data["unverified_delayed_request"] = unverified_delayed_request
        data["billing_reason"] = billing_reason
        return cls.model_validate(data)


# --------------------------------------------------------------------------- #
# Policy + output
# --------------------------------------------------------------------------- #
def _normalize_currency_caps(raw: dict[str, int]) -> dict[str, int]:
    if not isinstance(raw, dict):
        raise ValueError("max_auto_refund_by_currency must be a mapping")
    normalized: dict[str, int] = {}
    for code, amount in raw.items():
        if not isinstance(code, str) or not code.strip():
            raise ValueError("currency code in max_auto_refund_by_currency must be a non-empty string")
        if isinstance(amount, bool) or not isinstance(amount, int) or amount < 0:
            raise ValueError(f"max_auto_refund_by_currency['{code}'] must be an integer >= 0")
        key = code.strip().lower()
        if key in normalized:
            raise ValueError(f"duplicate currency key '{key}' in max_auto_refund_by_currency")
        normalized[key] = amount
    return normalized


class PlanPolicyOverride(BaseModel):
    """Per-tier threshold overrides (e.g. 'monthly', 'annual')."""

    model_config = ConfigDict(extra="forbid")

    renewal_window_hours: int | None = Field(default=None, gt=0)
    post_renewal_usage_limit: int | None = Field(default=None, ge=0)
    max_auto_refund_cents: int | None = Field(default=None, ge=0)
    max_auto_refund_by_currency: dict[str, int] = Field(default_factory=dict)
    max_prior_refunds_12m: int | None = Field(default=None, ge=0)

    @field_validator("max_auto_refund_by_currency", mode="before")
    @classmethod
    def _validate_caps(cls, value: Any) -> dict[str, int]:
        if value is None:
            return {}
        return _normalize_currency_caps(value)


class PolicyConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    policy_version: str = Field(default="v1.0.0", min_length=1)
    renewal_window_hours: int = Field(default=72, gt=0)
    post_renewal_usage_limit: int = Field(default=3, ge=0)
    usage_data_freshness_minutes: int = Field(default=15, gt=0)
    max_auto_refund_cents: int = Field(default=10000, ge=0)
    max_prior_refunds_12m: int = Field(default=1, ge=0)
    allowed_currencies: list[str] = Field(default_factory=lambda: ["usd"], min_length=1)
    max_auto_refund_by_currency: dict[str, int] = Field(default_factory=dict)
    plan_overrides: dict[str, PlanPolicyOverride] = Field(default_factory=dict)

    @field_validator("allowed_currencies", mode="before")
    @classmethod
    def _normalize_allowed_currencies(cls, value: Any) -> list[str]:
        if not isinstance(value, list) or not value:
            raise ValueError("allowed_currencies must be a non-empty list of currency codes")
        seen: list[str] = []
        for item in value:
            if not isinstance(item, str) or not item.strip():
                raise ValueError("allowed_currencies entries must be non-empty strings")
            code = item.strip().lower()
            if code not in seen:
                seen.append(code)
        return seen

    @field_validator("max_auto_refund_by_currency", mode="before")
    @classmethod
    def _validate_currency_caps(cls, value: Any) -> dict[str, int]:
        if value is None:
            return {}
        return _normalize_currency_caps(value)

    @field_validator("plan_overrides", mode="before")
    @classmethod
    def _normalize_plan_overrides(cls, value: Any) -> dict[str, Any]:
        if value is None:
            return {}
        if not isinstance(value, dict):
            raise ValueError("plan_overrides must be a mapping")
        out: dict[str, Any] = {}
        for tier, override in value.items():
            if not isinstance(tier, str) or not tier.strip():
                raise ValueError("plan_overrides tier keys must be non-empty strings")
            key = tier.strip().lower()
            if key in out:
                raise ValueError(f"duplicate plan_overrides key '{key}'")
            out[key] = override
        return out

    @model_validator(mode="after")
    def _check_currency_caps_subset(self) -> "PolicyConfig":
        allowed = set(self.allowed_currencies)
        for code in self.max_auto_refund_by_currency:
            if code not in allowed:
                raise ValueError(
                    f"max_auto_refund_by_currency key '{code}' is not in allowed_currencies {self.allowed_currencies}"
                )
        for tier, override in self.plan_overrides.items():
            for code in override.max_auto_refund_by_currency:
                if code not in allowed:
                    raise ValueError(
                        f"plan_overrides['{tier}'].max_auto_refund_by_currency key '{code}' "
                        f"is not in allowed_currencies {self.allowed_currencies}"
                    )
        return self

    def _tier_override(self, plan_tier: str | None) -> PlanPolicyOverride | None:
        if not plan_tier:
            return None
        return self.plan_overrides.get(plan_tier.strip().lower())

    def is_currency_allowed(self, currency: str) -> bool:
        code = currency.strip().lower()
        return bool(code) and code in self.allowed_currencies

    def effective_renewal_window_hours(self, plan_tier: str | None = None) -> int:
        ov = self._tier_override(plan_tier)
        if ov is not None and ov.renewal_window_hours is not None:
            return ov.renewal_window_hours
        return self.renewal_window_hours

    def effective_post_renewal_usage_limit(self, plan_tier: str | None = None) -> int:
        ov = self._tier_override(plan_tier)
        if ov is not None and ov.post_renewal_usage_limit is not None:
            return ov.post_renewal_usage_limit
        return self.post_renewal_usage_limit

    def effective_max_prior_refunds_12m(self, plan_tier: str | None = None) -> int:
        ov = self._tier_override(plan_tier)
        if ov is not None and ov.max_prior_refunds_12m is not None:
            return ov.max_prior_refunds_12m
        return self.max_prior_refunds_12m

    def effective_max_auto_refund_cents(self, currency: str, plan_tier: str | None = None) -> int:
        code = currency.strip().lower()
        ov = self._tier_override(plan_tier)
        if ov is not None:
            if code in ov.max_auto_refund_by_currency:
                return ov.max_auto_refund_by_currency[code]
            if ov.max_auto_refund_cents is not None:
                return ov.max_auto_refund_cents
        if code in self.max_auto_refund_by_currency:
            return self.max_auto_refund_by_currency[code]
        return self.max_auto_refund_cents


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
    # Authenticated actor that wrote the row (API key id, master key or system component).
    # reviewer_id above is the caller's self-reported label. None for pre-chain rows.
    recorded_by: str | None = None


# --------------------------------------------------------------------------- #
# Phase 2 — Multi-Tenancy, RBAC API Keys, Live Policies & Usage Telemetry
# --------------------------------------------------------------------------- #
class AuthenticatedPrincipal(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    tenant_id: str
    role: ApiKeyRole
    actor_id: str
    is_master: bool = False


class TenantCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    tenant_id: str
    display_name: str = Field(min_length=1, max_length=120)
    execution_mode: ExecutionMode = "shadow"
    stripe_api_key: str | None = Field(default=None, min_length=1)
    stripe_webhook_secret: str | None = Field(default=None, min_length=1)
    initial_policy: PolicyConfig | None = None

    @field_validator("tenant_id", mode="before")
    @classmethod
    def _check_tid(cls, value: Any) -> str:
        return validate_tenant_id(value)

    @model_validator(mode="after")
    def _require_stripe_key_for_live(self) -> "TenantCreateRequest":
        if self.execution_mode == "live" and not self.stripe_api_key:
            raise ValueError("execution_mode='live' requires stripe_api_key")
        return self


class TenantConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tenant_id: str
    display_name: str
    execution_mode: ExecutionMode
    stripe_api_key_configured: bool
    stripe_webhook_secret_configured: bool
    active_policy_version: str | None = None
    created_at: str


class ApiKeyCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    name: str = Field(min_length=1, max_length=120)
    role: ApiKeyRole = "evaluator"


class ApiKeyRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    key_id: str
    tenant_id: str
    name: str
    role: ApiKeyRole
    key_prefix: str
    created_at: str
    revoked_at: str | None = None


class ApiKeyIssued(ApiKeyRecord):
    raw_api_key: str


class PolicyPublishRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    policy: PolicyConfig
    activate: bool = True


class PolicyVersionRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tenant_id: str
    policy_version: str
    is_active: bool
    policy: PolicyConfig
    created_by: str
    created_at: str


class UsageEventItem(BaseModel):
    model_config = ConfigDict(strict=False, extra="forbid", str_strip_whitespace=True)

    event_id: str = Field(min_length=1, max_length=128)
    customer_id: str = Field(min_length=1, max_length=128)
    occurred_at: AwareDatetime
    event_type: str = Field(default="product_activity", min_length=1, max_length=128)

    @field_validator("occurred_at", mode="after")
    @classmethod
    def _utc_occurred(cls, value: datetime) -> datetime:
        return value.astimezone(timezone.utc)


class UsageIngestRequest(BaseModel):
    model_config = ConfigDict(strict=False, extra="forbid", str_strip_whitespace=True)

    events: list[UsageEventItem] = Field(default_factory=list, max_length=1000)
    customer_id: str | None = Field(default=None, min_length=1, max_length=128)
    synced_at: AwareDatetime | None = None

    @field_validator("synced_at", mode="after")
    @classmethod
    def _utc_synced(cls, value: datetime | None) -> datetime | None:
        return _to_utc(value)

    @model_validator(mode="after")
    def _require_events_or_customer_heartbeat(self) -> "UsageIngestRequest":
        if not self.events and not self.customer_id:
            raise ValueError("UsageIngestRequest requires at least one event or a customer_id heartbeat")
        return self


class UsageIngestResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tenant_id: str
    inserted_count: int
    duplicate_count: int
    customers_synced: list[str]
    synced_at: str


class UsageSignalSnapshot(BaseModel):
    model_config = ConfigDict(extra="forbid")

    customer_id: str
    has_sync_record: bool
    post_renewal_usage_events: int | None = None
    usage_synced_at: datetime | None = None
