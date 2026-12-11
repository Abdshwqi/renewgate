"""RenewGate multi-tenant SaaS gateway, RBAC, live policy registry, usage ingestion & Stripe API.

Run (single worker SQLite): ``uvicorn app.main:app --workers 1``
Run (multi-worker PostgreSQL): ``uvicorn app.main:app --workers 4``
"""

from __future__ import annotations

import json
import secrets
from datetime import datetime, timedelta, timezone
from typing import Annotated, Any, Callable

from fastapi import Depends, FastAPI, File, Form, Header, HTTPException, Query, Request, Response, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field, ValidationError

from app.config import ConfigurationError, Settings
from app.landing import LANDING_PAGE_HTML
from app.legal import PRIVACY_PAGE_HTML, TERMS_PAGE_HTML
from app.rate_limit import SlidingWindowRateLimiter
from engine import evaluator
from engine.backtest import BacktestReport, run_backtest
from engine.csv_io import CSVValidationError, parse_backtest_csv
from engine.models import (
    ApiKeyCreateRequest,
    ApiKeyIssued,
    ApiKeyRecord,
    ApiKeyRole,
    AuthenticatedPrincipal,
    BacktestTicket,
    EligibilityVerdict,
    EngineInput,
    ExecutionMode,
    FactsSource,
    PolicyConfig,
    REQUESTER_MATCHED,
    PolicyPublishRequest,
    PolicyVersionRecord,
    ChargeRefundOperation,
    ReconciliationRecord,
    ReconciliationRequest,
    RefundEvaluationRequest,
    RefundOperation,
    RefundOperationState,
    StripeEvaluationRequest,
    TenantConfig,
    TenantCreateRequest,
    TenantUpdateRequest,
    UsageIngestRequest,
    UsageIngestResponse,
    validate_tenant_id,
)
from engine.policy import load_policy
from integrations.helpdesk import (
    HelpdeskActionResponse,
    HelpdeskEvaluateRequest,
    build_helpdesk_response,
)
from integrations.notifications import EscalationNotifier
from integrations.stripe_gateway import (
    ACTIVE_REFUND_STATUSES,
    VALID_STRIPE_STATUSES,
    HttpStripeGateway,
    StripeBillingContext,
    StripeGateway,
    StripeGatewayError,
    StripeRefundResult,
    StripeRequestRejected,
    StripeWebhookError,
    verify_stripe_webhook,
)
from ledger import (
    DecisionNotFoundError,
    DefaultTenantConfigError,
    LedgerIntegrityError,
    PolicyNotFoundError,
    PolicyVersionConflictError,
    RefundOperationConflict,
    SecretEncryptionError,
    TenantAlreadyExistsError,
    TenantNotFoundError,
    open_ledger,
)
from ledger.audit_bundle import build_signed_audit_bundle

MAX_CSV_BYTES = 10 * 1024 * 1024
MAX_WEBHOOK_BYTES = 1 * 1024 * 1024
ALL_ROLES: tuple[ApiKeyRole, ...] = ("admin", "evaluator", "telemetry", "reviewer", "auditor")
REFUND_WEBHOOK_EVENTS: frozenset[str] = frozenset(
    {"refund.created", "refund.updated", "charge.refund.updated", "charge.refunded"}
)
# A caller-supplied requested_at may run slightly ahead of server time (clock skew) but never more.
MAX_REQUESTED_AT_FUTURE_SKEW = timedelta(minutes=5)
DECISION_ONLY_HEADER = "X-RenewGate-Execution"
# recorded_by values for reconciliations the server writes itself.
STRIPE_WEBHOOK_ACTOR = "stripe_webhook"
STRIPE_EXECUTION_ACTOR_PREFIX = "stripe_execution:"  # + the actor whose request triggered it
# A refund attempt still 'submitted' after this long has lost its worker (a Stripe call
# times out after 10 seconds), so a later request may take the operation over.
REFUND_ATTEMPT_STALE_AFTER = timedelta(minutes=2)
# All API keys of one tenant together may use this many times the per-key rate limit.
TENANT_RATE_LIMIT_MULTIPLIER = 4


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class BacktestRequest(BaseModel):
    tickets: list[BacktestTicket]
    policy: PolicyConfig | None = None
    avg_review_minutes: float = Field(default=4.0, ge=0)
    hourly_agent_cost_usd: float = Field(default=30.0, ge=0)
    sample_period_days: int = Field(default=90, gt=0)


class MetricsResponse(BaseModel):
    total_decisions: int
    # Decisions on caller-supplied facts: in total_decisions, left out of every figure below.
    advisory_decisions_excluded: int = 0
    automation_rate_pct: float
    total_review_hours_saved: float
    escalation_breakdown_by_reason: dict[str, int]
    reconciled_override_count: int


class StripeEvaluationResponse(BaseModel):
    verdict: EligibilityVerdict
    execution_mode: ExecutionMode
    # Only returned when the requester matched the invoice's customer, so a caller cannot
    # read someone else's billing details by naming their invoice.
    billing_context: StripeBillingContext | None = None
    reconciliation: ReconciliationRecord | None = None
    # Live mode: the charge's refund operation (one RenewGate refund per charge) as it stands.
    refund_operation: RefundOperation | None = None


class RefundOperationResumeResponse(BaseModel):
    refund_operation: RefundOperation
    reconciliation: ReconciliationRecord | None = None


def _validation_detail(exc: ValidationError) -> list[dict]:
    return [
        {"loc": list(e["loc"]), "msg": e["msg"], "type": e["type"]} for e in exc.errors(include_url=False)
    ]


def _extract_webhook_refund_objects(event: dict[str, Any]) -> list[dict[str, Any]]:
    event_type = event.get("type", "")
    if event_type not in REFUND_WEBHOOK_EVENTS:
        return []
    data = event.get("data")
    if not isinstance(data, dict) or not isinstance(data.get("object"), dict):
        return []
    obj = data["object"]
    if event_type == "charge.refunded":
        refunds = obj.get("refunds")
        if isinstance(refunds, dict) and isinstance(refunds.get("data"), list):
            return [r for r in refunds["data"] if isinstance(r, dict)]
        return []
    return [obj]


def create_app(
    settings: Settings | None = None,
    *,
    stripe_gateway: StripeGateway | None = None,
    escalation_notifier: EscalationNotifier | None = None,
    clock: Callable[[], datetime] | None = None,
    rate_clock: Callable[[], float] | None = None,
) -> FastAPI:
    """Build the multi-tenant app. Configuration problems raise here at startup.

    ``clock`` returns the trusted server time (timezone-aware); tests inject a fixed one.
    """
    settings = settings or Settings.from_env()
    settings.validate()
    now_utc: Callable[[], datetime] = clock or _utc_now
    seed_policy = load_policy(settings.policy_path)
    try:
        ledger = open_ledger(
            settings.db_path,
            settings.database_url,
            secrets_encryption_key=settings.secrets_encryption_key,
        )
        ledger.configure_default_tenant(
            execution_mode=settings.execution_mode,  # type: ignore[arg-type]
            stripe_api_key=settings.stripe_api_key,
            stripe_webhook_secret=settings.stripe_webhook_secret,
            seed_policy=seed_policy,
            escalation_webhook_url=settings.escalation_webhook_url,
        )
    except (SecretEncryptionError, DefaultTenantConfigError) as exc:
        raise ConfigurationError(str(exc)) from exc

    # Each API key gets its own budget, so one noisy key (say an AI agent's evaluator key)
    # cannot starve the tenant's telemetry or reviewer keys; the tenant-wide cap still
    # bounds the total load a tenant can generate by minting more keys.
    rate_limiter = SlidingWindowRateLimiter(settings.rate_limit_per_minute, clock=rate_clock)
    tenant_rate_limiter = SlidingWindowRateLimiter(
        settings.rate_limit_per_minute * TENANT_RATE_LIMIT_MULTIPLIER, clock=rate_clock
    )
    # Charged only for webhook deliveries that fail verification; see _handle_stripe_webhook.
    unverified_webhook_limiter = SlidingWindowRateLimiter(settings.rate_limit_per_minute, clock=rate_clock)
    if not settings.require_auth:
        live_tenants = [t.tenant_id for t in ledger.list_tenants() if t.execution_mode == "live"]
        if live_tenants:
            raise ConfigurationError(
                f"tenants {live_tenants} are in execution_mode='live' but RENEWGATE_REQUIRE_AUTH=false; "
                "an unauthenticated gateway must never move money; refusing to start"
            )

    injected_gateway: StripeGateway | None = stripe_gateway
    default_gateway: StripeGateway | None = injected_gateway
    # The default tenant's key may have been set by the environment or by
    # PATCH /v1/admin/tenants/default; the ledger holds whichever came last.
    default_stripe_key = ledger.get_tenant_runtime_secrets("default").get("stripe_api_key")
    if default_gateway is None and default_stripe_key:
        default_gateway = HttpStripeGateway(
            default_stripe_key,
            api_base=settings.stripe_api_base,
        )

    # Generic alert webhooks are signed per tenant with a secret derived from the audit key
    # (GET /v1/admin/tenants/{tenant_id}/escalation-signing-secret); the key itself stays here.
    notifier = escalation_notifier or EscalationNotifier(signing_master_key=settings.audit_signing_key)

    app = FastAPI(
        title="RenewGate",
        version="1.0.0",
        description="Multi-tenant deterministic renewal refund eligibility, Stripe execution & AI guardrail engine.",
    )
    app.state.settings = settings
    app.state.policy = seed_policy
    app.state.ledger = ledger
    app.state.stripe_gateway = default_gateway
    app.state.escalation_notifier = notifier
    app.state.rate_limiter = rate_limiter
    app.state.tenant_rate_limiter = tenant_rate_limiter

    @app.exception_handler(LedgerIntegrityError)
    async def _ledger_integrity_failure(_request: Request, exc: LedgerIntegrityError) -> JSONResponse:
        # A chain head that no longer matches its tail: refuse to append anywhere, visibly.
        return JSONResponse(status_code=503, content={"detail": f"ledger integrity failure: {exc}"})

    def _enforce_rate_limit(limiter: SlidingWindowRateLimiter, bucket: str, label: str) -> None:
        allowed, retry_after = limiter.allow(bucket)
        if not allowed:
            raise HTTPException(
                status_code=429,
                detail=f"Rate limit exceeded for {label}; retry after {retry_after}s",
                headers={"Retry-After": str(retry_after)},
            )

    def _client_host(http_request: Request) -> str:
        return (http_request.client.host if http_request.client else None) or "unknown"

    def _parse_tenant_header(x_tenant_id: str | None) -> str:
        if x_tenant_id is None or not x_tenant_id.strip():
            return "default"
        try:
            return validate_tenant_id(x_tenant_id)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    def resolve_principal(
        http_request: Request,
        x_api_key: Annotated[str | None, Header()] = None,
        x_tenant_id: Annotated[str | None, Header(alias="X-Tenant-ID")] = None,
    ) -> AuthenticatedPrincipal:
        provided = x_api_key or ""
        expected_master = settings.api_key or ""
        client_host = _client_host(http_request)

        # 1. Master / bootstrap platform key (constant-time comparison)
        if expected_master and provided and secrets.compare_digest(
            provided.encode("utf-8"), expected_master.encode("utf-8")
        ):
            target_tid = _parse_tenant_header(x_tenant_id)
            # The platform key has its own budget per target tenant and never uses a tenant's cap.
            _enforce_rate_limit(rate_limiter, f"master:{target_tid}", "the master API key")
            return AuthenticatedPrincipal(
                tenant_id=target_tid,
                role="admin",
                actor_id="master_key",
                is_master=True,
            )

        # 2. Scoped tenant API key (SHA-256 lookup, never trusts X-Tenant-ID mismatch)
        if provided:
            tenant_principal = ledger.authenticate_api_key(provided)
            if tenant_principal is not None:
                if x_tenant_id is not None and x_tenant_id.strip():
                    requested_tid = _parse_tenant_header(x_tenant_id)
                    if requested_tid != tenant_principal.tenant_id:
                        raise HTTPException(
                            status_code=403,
                            detail="API key is not authorized for requested X-Tenant-ID",
                        )
                # Per-key budget first: a key over its own limit is turned away without
                # using up the tenant-wide cap that the tenant's other keys rely on.
                _enforce_rate_limit(rate_limiter, f"key:{tenant_principal.actor_id}", "this API key")
                _enforce_rate_limit(
                    tenant_rate_limiter,
                    f"tenant:{tenant_principal.tenant_id}",
                    f"tenant '{tenant_principal.tenant_id}'",
                )
                return tenant_principal
            if settings.require_auth or provided.strip().startswith("rg_"):
                _enforce_rate_limit(rate_limiter, f"unauth:{client_host}", "unauthenticated client")
                raise HTTPException(status_code=401, detail="invalid or missing X-API-Key")

        # 3. Missing key when auth is required
        if settings.require_auth:
            _enforce_rate_limit(rate_limiter, f"unauth:{client_host}", "unauthenticated client")
            raise HTTPException(status_code=401, detail="invalid or missing X-API-Key")

        # 4. Local unauthenticated dev mode
        target_tid = _parse_tenant_header(x_tenant_id)
        _enforce_rate_limit(rate_limiter, f"local_dev:{target_tid}", f"tenant '{target_tid}'")
        return AuthenticatedPrincipal(
            tenant_id=target_tid,
            role="admin",
            actor_id="local_dev",
            is_master=True,
        )

    def require_roles(*allowed_roles: ApiKeyRole) -> Callable[..., AuthenticatedPrincipal]:
        def _dep(principal: AuthenticatedPrincipal = Depends(resolve_principal)) -> AuthenticatedPrincipal:
            if principal.role not in allowed_roles:
                raise HTTPException(
                    status_code=403,
                    detail=f"Role '{principal.role}' is not permitted; requires one of {list(allowed_roles)}",
                )
            return principal

        return _dep

    def ensure_tenant_registered(tenant_id: str) -> dict[str, Any]:
        try:
            return ledger.get_tenant_runtime_secrets(tenant_id)
        except TenantNotFoundError as exc:
            raise HTTPException(status_code=404, detail=f"unknown tenant_id: {tenant_id}") from exc
        except SecretEncryptionError as exc:
            raise HTTPException(status_code=503, detail=f"tenant secret decryption failure: {exc}") from exc

    def active_policy_for_tenant(tenant_id: str) -> PolicyConfig:
        ensure_tenant_registered(tenant_id)
        active = ledger.get_active_policy(tenant_id=tenant_id)
        return active if active is not None else seed_policy

    def stripe_gateway_for_tenant(tenant_id: str, runtime: dict[str, Any]) -> StripeGateway:
        tenant_key = runtime.get("stripe_api_key")
        if injected_gateway is not None and (tenant_id == "default" or not tenant_key):
            return injected_gateway
        if tenant_key:
            return HttpStripeGateway(tenant_key, api_base=settings.stripe_api_base)
        if app.state.stripe_gateway is not None and tenant_id == "default":
            return app.state.stripe_gateway
        raise HTTPException(
            status_code=503,
            detail=f"Stripe integration is not configured for tenant '{tenant_id}'",
        )

    def resolve_stored_usage(
        req: RefundEvaluationRequest,
        tenant_id: str,
    ) -> RefundEvaluationRequest:
        """Replace usage signals with the server-side telemetry store's view (None if never synced)."""
        snapshot = ledger.resolve_usage_signals(
            req.customer_id,
            renewal_paid_at=req.renewal_paid_at,
            requested_at=req.requested_at,
            tenant_id=tenant_id,
        )
        if not snapshot.has_sync_record:
            return req.model_copy(update={"post_renewal_usage_events": None, "usage_synced_at": None})
        return req.model_copy(
            update={
                "post_renewal_usage_events": snapshot.post_renewal_usage_events,
                "usage_synced_at": snapshot.usage_synced_at,
            }
        )

    def maybe_resolve_stored_usage(
        req: RefundEvaluationRequest,
        tenant_id: str,
    ) -> RefundEvaluationRequest:
        """Advisory (caller-supplied) path: only fill usage from the store when the caller sent none."""
        if req.post_renewal_usage_events is not None or req.usage_synced_at is not None:
            return req
        return resolve_stored_usage(req, tenant_id)

    def effective_requested_at(claimed: datetime | None) -> tuple[datetime, bool, datetime]:
        """Resolve ``(requested_at, is_delayed, server_now)``.

        Future timestamps (> 5m ahead) are rejected as malformed (HTTP 422).
        Timestamps older than ``max_request_age_minutes`` are accepted *only* as
        ``unverified_delayed_request=True``, which forces a Tier-1 ``TIMESTAMP_ANOMALY``
        ``ESCALATE_TO_HUMAN`` verdict recorded in the audit ledger (never executed).
        """
        server_now = now_utc().astimezone(timezone.utc)
        if claimed is None:
            return server_now, False, server_now
        if claimed > server_now + MAX_REQUESTED_AT_FUTURE_SKEW:
            raise HTTPException(
                status_code=422,
                detail="requested_at is in the future relative to server time",
            )
        max_age = timedelta(minutes=settings.max_request_age_minutes)
        if claimed < server_now - max_age:
            return claimed, True, server_now
        return claimed, False, server_now

    def build_verified_request(
        *,
        tenant_id: str,
        runtime: dict[str, Any],
        ticket_id: str,
        stripe_invoice_id: str | None,
        stripe_charge_id: str | None,
        claimed_requested_at: datetime | None,
        claimed_plan_tier: str | None,
        requester_customer_id: str | None,
        requester_email: str | None,
    ) -> tuple[EngineInput, StripeBillingContext]:
        """Assemble a strict EngineInput whose every fact comes from a server-side source."""
        requested_at, delayed, server_now = effective_requested_at(claimed_requested_at)
        gw = stripe_gateway_for_tenant(tenant_id, runtime)
        try:
            billing = gw.fetch_billing_context(
                stripe_invoice_id=stripe_invoice_id,
                stripe_charge_id=stripe_charge_id,
                # Anchor 12m Stripe history lookback at server_now when delayed so backdating cannot hide refunds
                reference_time=server_now if delayed else requested_at,
            )
        except StripeGatewayError as exc:
            raise HTTPException(status_code=502, detail=f"Stripe context fetch failed: {exc}") from exc

        requester_match = evaluator.match_requester(
            requester_customer_id=requester_customer_id,
            requester_email=requester_email,
            invoice_customer_id=billing.customer_id,
            invoice_customer_email=billing.customer_email,
        )
        if claimed_plan_tier is not None and claimed_plan_tier != billing.detected_plan_tier:
            # Only the invoice's own customer learns which tier Stripe reports.
            reported = (
                f" ('{billing.detected_plan_tier or 'unknown'}')" if requester_match in REQUESTER_MATCHED else ""
            )
            raise HTTPException(
                status_code=409,
                detail=(
                    f"plan_tier '{claimed_plan_tier}' does not match the tier Stripe reports{reported}; "
                    "the plan tier is taken from Stripe only"
                ),
            )

        request = RefundEvaluationRequest(
            ticket_id=ticket_id,
            customer_id=billing.customer_id,
            stripe_invoice_id=billing.stripe_invoice_id,
            stripe_charge_id=billing.stripe_charge_id,
            amount_cents=billing.amount_cents,
            currency=billing.currency,
            renewal_paid_at=billing.renewal_paid_at,
            requested_at=requested_at,
            prior_refund_in_cycle=billing.prior_refund_in_cycle,
            prior_refunds_last_12m=billing.prior_refunds_last_12m,
            has_open_dispute=billing.has_open_dispute,
            plan_tier=billing.detected_plan_tier,
        )
        resolved = resolve_stored_usage(request, tenant_id)
        engine_input = evaluator.to_engine_input(
            resolved,
            unverified_delayed_request=delayed,
            billing_reason=billing.billing_reason,
            requester_match=requester_match,
        )
        return engine_input, billing

    def apply_execution_mode(
        engine_input: EngineInput,
        stored: EligibilityVerdict,
        *,
        tenant_id: str,
        runtime: dict[str, Any],
        requested_by: str,
    ) -> tuple[ReconciliationRecord | None, RefundOperation | None]:
        """Shadow/live execution. Only call this for decide_verified() decisions.

        ``requested_by`` is the authenticated actor whose request triggered execution; it is
        recorded on the resulting reconciliation.
        """
        mode = runtime["execution_mode"]
        execution_actor = f"{STRIPE_EXECUTION_ACTOR_PREFIX}{requested_by}"
        if mode == "decision_only" or stored.verdict != "AUTO_APPROVE":
            return None, None
        if mode == "live" and not settings.require_auth:
            # Defence in depth: startup already refuses this combination.
            raise HTTPException(
                status_code=503,
                detail="live refund execution is disabled while RENEWGATE_REQUIRE_AUTH=false",
            )

        if mode == "shadow":
            existing = ledger.list_reconciliations(stored.decision_id, tenant_id=tenant_id)
            for rec in reversed(existing):
                if rec.actual_stripe_status == "not_executed":
                    return rec, None
            return (
                ledger.add_reconciliation(
                    stored.decision_id,
                    ReconciliationRequest(actual_stripe_status="not_executed"),
                    tenant_id=tenant_id,
                    recorded_by=execution_actor,
                ),
                None,
            )

        # mode == "live": record_decision reserved the charge's refund operation for this decision.
        op = ledger.get_refund_operation(engine_input.stripe_charge_id, tenant_id=tenant_id)
        if op is None or op.decision_id != stored.decision_id:
            raise HTTPException(
                status_code=503,
                detail="the refund operation of this approved decision is missing; nothing was executed",
            )
        return run_refund_operation(op, tenant_id=tenant_id, runtime=runtime, requested_by=requested_by)

    def latest_refund_reconciliation(decision_id: str, tenant_id: str) -> ReconciliationRecord | None:
        for rec in reversed(ledger.list_reconciliations(decision_id, tenant_id=tenant_id)):
            if rec.actual_stripe_status not in (None, "not_executed"):
                return rec
        return None

    def charge_refund_operation_fact(op: RefundOperation | None, tenant_id: str) -> ChargeRefundOperation | None:
        if op is None:
            return None
        if op.state != "completed":
            return "unresolved"
        latest = latest_refund_reconciliation(op.decision_id, tenant_id)
        if latest is not None and latest.actual_stripe_status in ("failed", "canceled"):
            # Stripe later reported the refund failed: no money reached the customer.
            return "unresolved"
        return "completed"

    def refund_operation_error(op: RefundOperation, message: str) -> HTTPException:
        return HTTPException(
            status_code=502,
            detail={
                "message": message,
                "decision_id": op.decision_id,
                "refund_operation": op.model_dump(mode="json"),
            },
        )

    def run_refund_operation(
        op: RefundOperation,
        *,
        tenant_id: str,
        runtime: dict[str, Any],
        requested_by: str,
    ) -> tuple[ReconciliationRecord | None, RefundOperation]:
        """Carry a refund operation toward a known outcome, with at most one Stripe call at a time.

        Raises 502 when the outcome is unknown (the same request resumes it later, with the
        same idempotency key) or Stripe refused the refund (a human takes over). Returns the
        operation still 'submitted' when another request is calling Stripe for it.
        """
        if op.state == "failed":
            raise refund_operation_error(
                op, f"Stripe refused this refund; a human must resolve it in Stripe: {op.last_error}"
            )
        if op.state == "completed":
            return latest_refund_reconciliation(op.decision_id, tenant_id), op
        gw = stripe_gateway_for_tenant(tenant_id, runtime)  # 503 before anything is claimed
        op, claimed = ledger.start_refund_attempt(
            op.stripe_charge_id,
            tenant_id=tenant_id,
            decision_id=op.decision_id,
            now=now_utc(),
            stale_after=REFUND_ATTEMPT_STALE_AFTER,
        )
        if not claimed:
            if op.state in ("completed", "failed"):  # finished meanwhile: answer as above
                return run_refund_operation(op, tenant_id=tenant_id, runtime=runtime, requested_by=requested_by)
            return None, op  # another request is calling Stripe for it

        result: StripeRefundResult | None = None
        try:
            if op.attempts > 1:
                # An earlier attempt may have created the refund: look for it before asking again.
                result = gw.find_refund_for_decision(
                    stripe_charge_id=op.stripe_charge_id, decision_id=op.decision_id
                )
            if result is None:
                result = gw.execute_refund(
                    stripe_charge_id=op.stripe_charge_id,
                    amount_cents=op.amount_cents,
                    decision_id=op.decision_id,
                    ticket_id=op.ticket_id,
                )
        except StripeRequestRejected as exc:
            outcome, error = "failed", str(exc)
        except StripeGatewayError as exc:
            outcome, error = "unknown", str(exc)
        except Exception as exc:
            ledger.finish_refund_attempt(
                op.stripe_charge_id,
                tenant_id=tenant_id,
                attempt=op.attempts,
                outcome="unknown",
                error=f"internal error during the Stripe call: {type(exc).__name__}",
                recorded_by=f"{STRIPE_EXECUTION_ACTOR_PREFIX}{requested_by}",
                now=now_utc(),
            )
            raise
        else:
            executed = result.actual_stripe_status in ACTIVE_REFUND_STATUSES
            outcome = "completed" if executed else "failed"
            error = None if executed else f"Stripe reported refund {result.stripe_refund_id} as {result.actual_stripe_status}"

        op, record = ledger.finish_refund_attempt(
            op.stripe_charge_id,
            tenant_id=tenant_id,
            attempt=op.attempts,
            outcome=outcome,
            stripe_refund_id=result.stripe_refund_id if result is not None else None,
            stripe_status=result.actual_stripe_status if result is not None else None,
            error=error,
            recorded_by=f"{STRIPE_EXECUTION_ACTOR_PREFIX}{requested_by}",
            now=now_utc(),
        )
        if op.state == "completed":
            return record or latest_refund_reconciliation(op.decision_id, tenant_id), op
        if op.state == "failed":
            raise refund_operation_error(op, f"Stripe refund execution failed: {op.last_error}")
        if op.state == "unknown":
            raise refund_operation_error(
                op,
                "Stripe refund outcome is unknown; repeat the same request to resume it with the same "
                f"idempotency key: {op.last_error}",
            )
        return None, op  # a newer attempt took the operation over meanwhile

    def decide_verified(
        engine_input: EngineInput,
        *,
        tenant_id: str,
        runtime: dict[str, Any],
        policy: PolicyConfig,
        requested_by: str,
    ) -> tuple[EngineInput, EligibilityVerdict, ReconciliationRecord | None, RefundOperation | None]:
        """Decide a build_verified_request() input and, in live mode, execute it: one refund per charge.

        In live mode an approval takes the charge's refund operation in the same transaction
        that records it. A ticket that already holds the charge gets its own decision back and
        its refund carried on, never a second decision or refund.
        """
        live = runtime["execution_mode"] == "live"
        for _ in range(2):
            op = ledger.get_refund_operation(engine_input.stripe_charge_id, tenant_id=tenant_id)
            if (
                live
                and op is not None
                and op.ticket_id == engine_input.ticket_id
                and engine_input.requester_match in REQUESTER_MATCHED
            ):
                original = ledger.get_verdict(op.decision_id, tenant_id=tenant_id)
                if original is None:
                    raise HTTPException(
                        status_code=503, detail="ledger integrity failure: refund operation without its decision"
                    )
                reconciliation, op = run_refund_operation(
                    op, tenant_id=tenant_id, runtime=runtime, requested_by=requested_by
                )
                return engine_input, original, reconciliation, op

            facts = evaluator.with_charge_refund_operation(
                engine_input, charge_refund_operation_fact(op, tenant_id)
            )
            verdict = evaluator.evaluate(facts, policy)
            try:
                stored, created = ledger.record_decision(
                    facts,
                    verdict,
                    tenant_id=tenant_id,
                    facts_source="stripe_verified",
                    reserve_refund=live and verdict.verdict == "AUTO_APPROVE",
                    now=now_utc(),
                )
            except RefundOperationConflict:
                continue  # another decision took the charge first: decide again knowing that
            except LedgerIntegrityError as exc:
                raise HTTPException(status_code=503, detail=f"ledger integrity failure: {exc}") from exc
            maybe_notify_escalation(
                facts,
                stored,
                created=created,
                tenant_id=tenant_id,
                runtime=runtime,
                facts_source="stripe_verified",
            )
            reconciliation, op = apply_execution_mode(
                facts, stored, tenant_id=tenant_id, runtime=runtime, requested_by=requested_by
            )
            return facts, stored, reconciliation, op
        raise HTTPException(
            status_code=409, detail="the charge's refund operation changed while deciding; repeat the request"
        )

    def maybe_notify_escalation(
        engine_input: EngineInput,
        stored: EligibilityVerdict,
        *,
        created: bool,
        tenant_id: str,
        runtime: dict[str, Any],
        facts_source: FactsSource,
    ) -> None:
        # Only Stripe-verified decisions page a human: advisory decisions on caller-supplied
        # facts are never executed, and alerting on them would let any evaluator key (or AI
        # agent) post invented tickets into the support channel.
        if not created or stored.verdict != "ESCALATE_TO_HUMAN" or facts_source != "stripe_verified":
            return
        webhook_url = runtime.get("escalation_webhook_url")
        if not webhook_url:
            return
        # Delivered in the background: the evaluation never waits for the endpoint.
        app.state.escalation_notifier.submit_escalation(
            webhook_url=webhook_url,
            tenant_id=tenant_id,
            engine_input=engine_input,
            verdict=stored,
            facts_source=facts_source,
        )

    # ------------------------------------------------------------------ #
    # Public commercial landing page (ROI calculator) & healthcheck
    # ------------------------------------------------------------------ #
    @app.get("/", response_class=HTMLResponse, include_in_schema=False)
    def landing_page() -> HTMLResponse:
        return HTMLResponse(content=LANDING_PAGE_HTML)

    @app.get("/terms", response_class=HTMLResponse, include_in_schema=False)
    def terms_page() -> HTMLResponse:
        return HTMLResponse(content=TERMS_PAGE_HTML)

    @app.get("/privacy", response_class=HTMLResponse, include_in_schema=False)
    def privacy_page() -> HTMLResponse:
        return HTMLResponse(content=PRIVACY_PAGE_HTML)

    @app.get("/healthz")
    def healthz() -> dict:
        active_default = ledger.get_active_policy(tenant_id="default") or seed_policy
        return {
            "status": "ok",
            "version": app.version,
            "policy_version": active_default.policy_version,
            "auth_required": settings.require_auth,
            "execution_mode": settings.execution_mode,
            "ledger_backend": settings.ledger_backend,
            "stripe_configured": app.state.stripe_gateway is not None,
            "secrets_encrypted_at_rest": bool(settings.secrets_encryption_key),
            "rate_limit_per_minute": settings.rate_limit_per_minute,
            "multi_tenant": True,
        }

    # ------------------------------------------------------------------ #
    # Platform & Tenant Administration (Multi-Tenancy + Scoped API Keys)
    # ------------------------------------------------------------------ #
    @app.post("/v1/admin/tenants", response_model=TenantConfig, status_code=201)
    def create_tenant_endpoint(
        request: TenantCreateRequest,
        principal: AuthenticatedPrincipal = Depends(require_roles("admin")),
    ) -> TenantConfig:
        if not principal.is_master:
            raise HTTPException(status_code=403, detail="Only platform master credentials may create tenants")
        if request.execution_mode == "live" and not settings.require_auth:
            raise HTTPException(
                status_code=400,
                detail="execution_mode='live' tenants require RENEWGATE_REQUIRE_AUTH=true",
            )
        try:
            return ledger.create_tenant(request, fallback_policy=seed_policy)
        except TenantAlreadyExistsError as exc:
            raise HTTPException(status_code=409, detail=f"tenant_id already exists: {exc}") from exc

    @app.get("/v1/admin/tenants", response_model=list[TenantConfig])
    def list_tenants_endpoint(
        principal: AuthenticatedPrincipal = Depends(require_roles("admin")),
    ) -> list[TenantConfig]:
        if not principal.is_master:
            return [ledger.get_tenant(principal.tenant_id)]
        return ledger.list_tenants()

    @app.patch("/v1/admin/tenants/{tenant_id}", response_model=TenantConfig)
    def update_tenant_endpoint(
        tenant_id: str,
        request: TenantUpdateRequest,
        principal: AuthenticatedPrincipal = Depends(require_roles("admin")),
    ) -> TenantConfig:
        try:
            tid = validate_tenant_id(tenant_id)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if not principal.is_master and principal.tenant_id != tid:
            raise HTTPException(status_code=403, detail="Cannot update another tenant")
        if request.execution_mode == "live" and not settings.require_auth:
            raise HTTPException(
                status_code=400,
                detail="execution_mode='live' tenants require RENEWGATE_REQUIRE_AUTH=true",
            )
        # Going live moves real money, so it is the platform operator's call. A tenant's own
        # admin can always step back to shadow or decision_only, but never forward to live.
        if "execution_mode" in request.model_fields_set and request.execution_mode == "live" and not principal.is_master:
            try:
                current_mode = ledger.get_tenant(tid).execution_mode
            except TenantNotFoundError as exc:
                raise HTTPException(status_code=404, detail=f"unknown tenant_id: {tid}") from exc
            if current_mode != "live":
                raise HTTPException(
                    status_code=403,
                    detail="Only platform master credentials may switch a tenant to execution_mode='live'",
                )
        try:
            updated = ledger.update_tenant(tid, request)
        except TenantNotFoundError as exc:
            raise HTTPException(status_code=404, detail=f"unknown tenant_id: {tid}") from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        if tid == "default" and "stripe_api_key" in request.model_fields_set and injected_gateway is None:
            app.state.stripe_gateway = (
                HttpStripeGateway(request.stripe_api_key, api_base=settings.stripe_api_base)
                if request.stripe_api_key
                else None
            )
        return updated

    @app.get("/v1/admin/tenants/{tenant_id}/escalation-signing-secret")
    def escalation_signing_secret_endpoint(
        tenant_id: str,
        principal: AuthenticatedPrincipal = Depends(require_roles("admin")),
    ) -> dict[str, str]:
        """The secret this tenant's generic escalation webhook verifies signatures with."""
        try:
            tid = validate_tenant_id(tenant_id)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if not principal.is_master and principal.tenant_id != tid:
            raise HTTPException(status_code=403, detail="Cannot read another tenant's signing secret")
        ensure_tenant_registered(tid)
        secret = app.state.escalation_notifier.signing_secret_for(tid)
        if not secret:
            raise HTTPException(
                status_code=503,
                detail="Escalation webhooks are unsigned: set RENEWGATE_AUDIT_SIGNING_KEY",
            )
        return {
            "tenant_id": tid,
            "signing_secret": secret,
            "signature_header": "X-RenewGate-Signature",
            "signature_format": "hmac-sha256=<hex HMAC-SHA256 of the raw request body>",
        }

    @app.post("/v1/admin/tenants/{tenant_id}/keys", response_model=ApiKeyIssued, status_code=201)
    def issue_tenant_key_endpoint(
        tenant_id: str,
        request: ApiKeyCreateRequest,
        principal: AuthenticatedPrincipal = Depends(require_roles("admin")),
    ) -> ApiKeyIssued:
        try:
            tid = validate_tenant_id(tenant_id)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if not principal.is_master and principal.tenant_id != tid:
            raise HTTPException(status_code=403, detail="Cannot issue API keys for another tenant")
        try:
            return ledger.issue_api_key(tid, request)
        except TenantNotFoundError as exc:
            raise HTTPException(status_code=404, detail=f"unknown tenant_id: {tid}") from exc

    @app.get("/v1/admin/tenants/{tenant_id}/keys", response_model=list[ApiKeyRecord])
    def list_tenant_keys_endpoint(
        tenant_id: str,
        principal: AuthenticatedPrincipal = Depends(require_roles("admin")),
    ) -> list[ApiKeyRecord]:
        try:
            tid = validate_tenant_id(tenant_id)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if not principal.is_master and principal.tenant_id != tid:
            raise HTTPException(status_code=403, detail="Cannot list API keys for another tenant")
        try:
            return ledger.list_api_keys(tid)
        except TenantNotFoundError as exc:
            raise HTTPException(status_code=404, detail=f"unknown tenant_id: {tid}") from exc

    @app.delete("/v1/admin/keys/{key_id}", status_code=204)
    def revoke_key_endpoint(
        key_id: str,
        principal: AuthenticatedPrincipal = Depends(require_roles("admin")),
    ) -> Response:
        scope = None if principal.is_master else principal.tenant_id
        revoked = ledger.revoke_api_key(key_id, tenant_id=scope)
        if not revoked:
            raise HTTPException(status_code=404, detail=f"unknown or already-revoked key_id: {key_id}")
        return Response(status_code=204)

    # ------------------------------------------------------------------ #
    # Live Immutable Policy Versioning
    # ------------------------------------------------------------------ #
    @app.get("/v1/policy", response_model=PolicyConfig)
    def get_policy(
        principal: AuthenticatedPrincipal = Depends(require_roles(*ALL_ROLES)),
    ) -> PolicyConfig:
        return active_policy_for_tenant(principal.tenant_id)

    @app.get("/v1/policies", response_model=list[PolicyVersionRecord])
    def list_policies_endpoint(
        principal: AuthenticatedPrincipal = Depends(require_roles(*ALL_ROLES)),
    ) -> list[PolicyVersionRecord]:
        ensure_tenant_registered(principal.tenant_id)
        return ledger.list_policies(tenant_id=principal.tenant_id)

    @app.post("/v1/policies", response_model=PolicyVersionRecord, status_code=201)
    def publish_policy_endpoint(
        request: PolicyPublishRequest,
        principal: AuthenticatedPrincipal = Depends(require_roles("admin")),
    ) -> PolicyVersionRecord:
        try:
            return ledger.publish_policy(
                request.policy,
                tenant_id=principal.tenant_id,
                created_by=principal.actor_id,
                activate=request.activate,
            )
        except TenantNotFoundError as exc:
            raise HTTPException(status_code=404, detail=f"unknown tenant_id: {principal.tenant_id}") from exc
        except PolicyVersionConflictError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    @app.post("/v1/policies/{policy_version}/activate", response_model=PolicyVersionRecord)
    def activate_policy_endpoint(
        policy_version: str,
        principal: AuthenticatedPrincipal = Depends(require_roles("admin")),
    ) -> PolicyVersionRecord:
        ensure_tenant_registered(principal.tenant_id)
        try:
            return ledger.activate_policy(
                policy_version,
                tenant_id=principal.tenant_id,
                activated_by=principal.actor_id,
            )
        except PolicyNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    # ------------------------------------------------------------------ #
    # Usage Telemetry Ingestion (separated from 'evaluator' so AI/helpdesk keys cannot forge 0-usage syncs)
    # ------------------------------------------------------------------ #
    @app.post("/v1/usage/events", response_model=UsageIngestResponse, status_code=201)
    def ingest_usage_endpoint(
        request: UsageIngestRequest,
        principal: AuthenticatedPrincipal = Depends(require_roles("admin", "telemetry")),
    ) -> UsageIngestResponse:
        try:
            return ledger.ingest_usage(request, tenant_id=principal.tenant_id)
        except TenantNotFoundError as exc:
            raise HTTPException(status_code=404, detail=f"unknown tenant_id: {principal.tenant_id}") from exc

    # ------------------------------------------------------------------ #
    # Eligibility Evaluation & Stripe Execution
    # ------------------------------------------------------------------ #
    @app.post("/v1/evaluate", response_model=EligibilityVerdict)
    def evaluate_endpoint(
        request: RefundEvaluationRequest,
        response: Response,
        principal: AuthenticatedPrincipal = Depends(require_roles("admin", "evaluator")),
    ) -> EligibilityVerdict:
        """Advisory evaluation of caller-supplied facts.

        Nothing here is verified against Stripe, so this endpoint is always
        decision-only: it never executes (or shadow-logs) a refund, whatever the
        tenant's execution mode. Use /v1/evaluate/stripe for executable decisions.
        """
        tid = principal.tenant_id
        runtime = ensure_tenant_registered(tid)
        effective_policy = active_policy_for_tenant(tid)
        resolved_req = maybe_resolve_stored_usage(request, tid)
        engine_input = evaluator.to_engine_input(resolved_req)
        verdict = evaluator.evaluate(engine_input, effective_policy, caller_supplied_facts=True)
        try:
            stored, created = ledger.record_decision(
                engine_input, verdict, tenant_id=tid, facts_source="caller_supplied"
            )
        except LedgerIntegrityError as exc:
            raise HTTPException(status_code=503, detail=f"ledger integrity failure: {exc}") from exc
        maybe_notify_escalation(
            engine_input,
            stored,
            created=created,
            tenant_id=tid,
            runtime=runtime,
            facts_source="caller_supplied",
        )
        response.headers[DECISION_ONLY_HEADER] = "decision-only"
        return stored

    @app.post("/v1/evaluate/stripe", response_model=StripeEvaluationResponse)
    def evaluate_stripe_endpoint(
        request: StripeEvaluationRequest,
        principal: AuthenticatedPrincipal = Depends(require_roles("admin", "evaluator")),
    ) -> StripeEvaluationResponse:
        tid = principal.tenant_id
        runtime = ensure_tenant_registered(tid)
        effective_policy = active_policy_for_tenant(tid)
        engine_input, billing = build_verified_request(
            tenant_id=tid,
            runtime=runtime,
            ticket_id=request.ticket_id,
            stripe_invoice_id=request.stripe_invoice_id,
            stripe_charge_id=request.stripe_charge_id,
            claimed_requested_at=request.requested_at,
            claimed_plan_tier=request.plan_tier,
            requester_customer_id=request.requester_customer_id,
            requester_email=request.requester_email,
        )
        engine_input, stored, reconciliation, refund_operation = decide_verified(
            engine_input,
            tenant_id=tid,
            runtime=runtime,
            policy=effective_policy,
            requested_by=principal.actor_id,
        )
        return StripeEvaluationResponse(
            verdict=stored,
            execution_mode=runtime["execution_mode"],
            billing_context=billing if engine_input.requester_match in REQUESTER_MATCHED else None,
            reconciliation=reconciliation,
            refund_operation=refund_operation,
        )

    @app.get("/v1/refund-operations", response_model=list[RefundOperation])
    def list_refund_operations_endpoint(
        state: RefundOperationState | None = None,
        limit: Annotated[int, Query(ge=1, le=1000)] = 200,
        principal: AuthenticatedPrincipal = Depends(require_roles("admin", "reviewer", "auditor")),
    ) -> list[RefundOperation]:
        """The tenant's refund operations (one per refunded charge), most recently changed first."""
        ensure_tenant_registered(principal.tenant_id)
        return ledger.list_refund_operations(tenant_id=principal.tenant_id, state=state, limit=limit)

    @app.post("/v1/refund-operations/{stripe_charge_id}/resume", response_model=RefundOperationResumeResponse)
    def resume_refund_operation_endpoint(
        stripe_charge_id: str,
        principal: AuthenticatedPrincipal = Depends(require_roles("admin")),
    ) -> RefundOperationResumeResponse:
        """Carry on a refund whose outcome is unknown or whose worker stopped (live mode only)."""
        tid = principal.tenant_id
        runtime = ensure_tenant_registered(tid)
        op = ledger.get_refund_operation(stripe_charge_id, tenant_id=tid)
        if op is None:
            raise HTTPException(status_code=404, detail=f"no refund operation for charge '{stripe_charge_id}'")
        if op.state == "failed":
            raise HTTPException(
                status_code=409,
                detail=(
                    "Stripe refused this refund, so it is not retried automatically; resolve it in Stripe and "
                    f"record the outcome with POST /v1/reconcile/{op.decision_id} ({op.last_error})"
                ),
            )
        if op.state != "completed":
            if runtime["execution_mode"] != "live":
                raise HTTPException(
                    status_code=409,
                    detail=(
                        f"refunds are executed only in live mode (tenant mode is '{runtime['execution_mode']}'); "
                        "check the charge in Stripe and record the outcome with POST /v1/reconcile"
                    ),
                )
            if not settings.require_auth:
                raise HTTPException(
                    status_code=503,
                    detail="live refund execution is disabled while RENEWGATE_REQUIRE_AUTH=false",
                )
        reconciliation, op = run_refund_operation(
            op, tenant_id=tid, runtime=runtime, requested_by=principal.actor_id
        )
        return RefundOperationResumeResponse(refund_operation=op, reconciliation=reconciliation)

    # ------------------------------------------------------------------ #
    # Stripe Webhooks (Default & Per-Tenant)
    # ------------------------------------------------------------------ #
    async def _handle_stripe_webhook(
        http_request: Request,
        stripe_signature: str | None,
        tenant_id: str,
    ) -> dict[str, Any]:
        # A delivery is only rate limited after it fails verification, and then per sender
        # IP: forged or misrouted traffic can never use up the budget that genuine,
        # correctly signed Stripe deliveries need, so it cannot block reconciliation.
        client_host = _client_host(http_request)

        def reject(status_code: int, detail: str) -> HTTPException:
            _enforce_rate_limit(
                unverified_webhook_limiter, f"webhook_unverified:{client_host}", "unverified webhook sender"
            )
            return HTTPException(status_code=status_code, detail=detail)

        try:
            tid = validate_tenant_id(tenant_id)
        except ValueError as exc:
            raise reject(400, str(exc)) from exc
        try:
            runtime = ensure_tenant_registered(tid)
        except HTTPException as exc:
            raise reject(exc.status_code, str(exc.detail)) from exc
        secret = runtime.get("stripe_webhook_secret") or (
            settings.stripe_webhook_secret if tid == "default" else None
        )
        if not secret:
            raise reject(503, f"Stripe webhook secret is not configured for tenant '{tid}'")
        raw_body = await http_request.body()
        if len(raw_body) > MAX_WEBHOOK_BYTES:
            raise reject(413, "Webhook payload exceeds size limit")

        try:
            event = verify_stripe_webhook(raw_body, stripe_signature, secret)
        except StripeWebhookError as exc:
            raise reject(400, str(exc)) from exc

        reconciled_ids: list[int] = []
        matched_decisions: list[str] = []
        for refund_obj in _extract_webhook_refund_objects(event):
            metadata = refund_obj.get("metadata")
            if not isinstance(metadata, dict):
                continue
            decision_id = metadata.get("renewgate_decision_id")
            refund_id = refund_obj.get("id")
            raw_status = refund_obj.get("status")
            if not isinstance(decision_id, str) or not decision_id.strip():
                continue
            if not isinstance(refund_id, str) or not refund_id.strip():
                continue
            if not isinstance(raw_status, str) or raw_status.strip().lower() not in VALID_STRIPE_STATUSES:
                continue

            decision_id = decision_id.strip()
            refund_id = refund_id.strip()
            status_norm = raw_status.strip().lower()
            if ledger.get_verdict(decision_id, tenant_id=tid) is None:
                continue

            matched_decisions.append(decision_id)
            history = ledger.list_reconciliations(decision_id, tenant_id=tid)
            if (
                history
                and history[-1].stripe_refund_id == refund_id
                and history[-1].actual_stripe_status == status_norm
            ):
                continue

            rec = ledger.add_reconciliation(
                decision_id,
                ReconciliationRequest(
                    stripe_refund_id=refund_id,
                    actual_stripe_status=status_norm,  # type: ignore[arg-type]
                ),
                tenant_id=tid,
                recorded_by=STRIPE_WEBHOOK_ACTOR,
            )
            reconciled_ids.append(rec.id)

        return {
            "received": True,
            "tenant_id": tid,
            "event_type": event.get("type"),
            "reconciled": bool(reconciled_ids),
            "decision_ids": matched_decisions,
            "reconciliation_ids": reconciled_ids,
        }

    @app.post("/v1/webhooks/stripe")
    async def stripe_webhook_default(
        http_request: Request,
        stripe_signature: Annotated[str | None, Header(alias="Stripe-Signature")] = None,
    ) -> dict[str, Any]:
        return await _handle_stripe_webhook(http_request, stripe_signature, "default")

    @app.post("/v1/webhooks/stripe/{tenant_id}")
    async def stripe_webhook_tenant(
        tenant_id: str,
        http_request: Request,
        stripe_signature: Annotated[str | None, Header(alias="Stripe-Signature")] = None,
    ) -> dict[str, Any]:
        return await _handle_stripe_webhook(http_request, stripe_signature, tenant_id)

    # ------------------------------------------------------------------ #
    # Decisions, Reconciliations, Backtest, Metrics & Chain Verification
    # ------------------------------------------------------------------ #
    @app.get("/v1/decisions")
    def list_decisions(
        verdict: Annotated[str | None, Query(pattern="^(AUTO_APPROVE|AUTO_DENY|ESCALATE_TO_HUMAN)$")] = None,
        limit: Annotated[int, Query(ge=1, le=1000)] = 200,
        principal: AuthenticatedPrincipal = Depends(require_roles("admin", "reviewer", "auditor")),
    ) -> list[dict]:
        ensure_tenant_registered(principal.tenant_id)
        return ledger.list_decisions(verdict=verdict, limit=limit, tenant_id=principal.tenant_id)

    @app.post("/v1/reconcile/{decision_id}", response_model=ReconciliationRecord, status_code=201)
    def reconcile(
        decision_id: str,
        request: ReconciliationRequest,
        principal: AuthenticatedPrincipal = Depends(require_roles("admin", "reviewer")),
    ) -> ReconciliationRecord:
        ensure_tenant_registered(principal.tenant_id)
        try:
            # recorded_by comes from the authenticated key; reviewer_id is only the caller's label.
            return ledger.add_reconciliation(
                decision_id, request, tenant_id=principal.tenant_id, recorded_by=principal.actor_id
            )
        except LedgerIntegrityError as exc:
            raise HTTPException(status_code=503, detail=f"ledger integrity failure: {exc}") from exc
        except DecisionNotFoundError as exc:
            raise HTTPException(status_code=404, detail=f"unknown decision_id: {decision_id}") from exc

    @app.get("/v1/reconcile/{decision_id}", response_model=list[ReconciliationRecord])
    def list_reconciliations(
        decision_id: str,
        principal: AuthenticatedPrincipal = Depends(require_roles("admin", "reviewer", "auditor")),
    ) -> list[ReconciliationRecord]:
        ensure_tenant_registered(principal.tenant_id)
        return ledger.list_reconciliations(decision_id, tenant_id=principal.tenant_id)

    @app.post("/v1/backtest", response_model=BacktestReport)
    def backtest(
        request: BacktestRequest,
        principal: AuthenticatedPrincipal = Depends(require_roles("admin", "evaluator")),
    ) -> BacktestReport:
        effective = request.policy or active_policy_for_tenant(principal.tenant_id)
        return run_backtest(
            request.tickets,
            effective,
            avg_review_minutes=request.avg_review_minutes,
            hourly_agent_cost_usd=request.hourly_agent_cost_usd,
            sample_period_days=request.sample_period_days,
        )

    @app.post("/v1/backtest/csv", response_model=BacktestReport)
    async def backtest_csv(
        file: Annotated[UploadFile, File(description="Historical renewal tickets CSV")],
        policy_json: Annotated[str | None, Form(alias="policy")] = None,
        avg_review_minutes: Annotated[float, Form(ge=0)] = 4.0,
        hourly_agent_cost_usd: Annotated[float, Form(ge=0)] = 30.0,
        sample_period_days: Annotated[int, Form(gt=0)] = 90,
        principal: AuthenticatedPrincipal = Depends(require_roles("admin", "evaluator")),
    ) -> BacktestReport:
        content = await file.read(MAX_CSV_BYTES + 1)
        if len(content) > MAX_CSV_BYTES:
            raise HTTPException(status_code=413, detail=f"CSV exceeds {MAX_CSV_BYTES} bytes")

        effective_policy = active_policy_for_tenant(principal.tenant_id)
        if policy_json is not None and policy_json.strip():
            try:
                effective_policy = PolicyConfig.model_validate(json.loads(policy_json))
            except json.JSONDecodeError as exc:
                raise HTTPException(status_code=422, detail={"message": f"policy is not valid JSON: {exc}"}) from exc
            except ValidationError as exc:
                raise HTTPException(
                    status_code=422, detail={"message": "invalid policy", "errors": _validation_detail(exc)}
                ) from exc

        try:
            tickets = parse_backtest_csv(content)
        except CSVValidationError as exc:
            raise HTTPException(status_code=422, detail=exc.to_detail()) from exc

        return run_backtest(
            tickets,
            effective_policy,
            avg_review_minutes=avg_review_minutes,
            hourly_agent_cost_usd=hourly_agent_cost_usd,
            sample_period_days=sample_period_days,
        )

    @app.get("/v1/metrics", response_model=MetricsResponse)
    def metrics(
        avg_review_minutes: Annotated[float, Query(ge=0)] = 4.0,
        principal: AuthenticatedPrincipal = Depends(require_roles("admin", "reviewer", "auditor")),
    ) -> MetricsResponse:
        ensure_tenant_registered(principal.tenant_id)
        return MetricsResponse(
            **ledger.metrics(avg_review_minutes=avg_review_minutes, tenant_id=principal.tenant_id)
        )

    @app.get("/v1/ledger/verify")
    def verify_ledger(
        principal: AuthenticatedPrincipal = Depends(require_roles("admin", "reviewer", "auditor")),
    ) -> dict:
        ensure_tenant_registered(principal.tenant_id)
        result = ledger.verify_hash_chain(tenant_id=principal.tenant_id)
        return {
            "tenant_id": principal.tenant_id,
            "valid": result.valid,
            "rows_checked": result.rows_checked,
            "reconciliations_checked": result.reconciliations_checked,
            "errors": result.errors,
        }

    @app.get("/v1/audit/export")
    def export_signed_audit_bundle(
        principal: AuthenticatedPrincipal = Depends(require_roles("admin", "auditor")),
    ) -> dict[str, Any]:
        if not settings.audit_signing_key:
            raise HTTPException(
                status_code=503,
                detail="Audit bundle signing key is not configured (set RENEWGATE_AUDIT_SIGNING_KEY)",
            )
        ensure_tenant_registered(principal.tenant_id)
        snapshot = ledger.export_tenant_snapshot(tenant_id=principal.tenant_id)
        if not snapshot["chain_verification"]["valid"]:
            raise HTTPException(
                status_code=503,
                detail={
                    "message": "refusing to sign a tampered or inconsistent audit ledger",
                    "errors": snapshot["chain_verification"]["errors"],
                },
            )
        return build_signed_audit_bundle(snapshot, settings.audit_signing_key)

    @app.post("/v1/integrations/helpdesk/evaluate", response_model=HelpdeskActionResponse)
    def helpdesk_evaluate_endpoint(
        request: HelpdeskEvaluateRequest,
        principal: AuthenticatedPrincipal = Depends(require_roles("admin", "evaluator")),
    ) -> HelpdeskActionResponse:
        tid = principal.tenant_id
        runtime = ensure_tenant_registered(tid)
        effective_policy = active_policy_for_tenant(tid)

        reconciliation: ReconciliationRecord | None = None
        refund_operation: RefundOperation | None = None
        if request.lookup_from_stripe:
            engine_input, _billing = build_verified_request(
                tenant_id=tid,
                runtime=runtime,
                ticket_id=request.ticket_id,
                stripe_invoice_id=request.stripe_invoice_id,
                stripe_charge_id=request.stripe_charge_id,
                claimed_requested_at=request.requested_at,
                claimed_plan_tier=request.plan_tier,
                requester_customer_id=request.customer_id,
                requester_email=request.requester_email,
            )
            engine_input, stored, reconciliation, refund_operation = decide_verified(
                engine_input,
                tenant_id=tid,
                runtime=runtime,
                policy=effective_policy,
                requested_by=principal.actor_id,
            )
            facts_verified = True
        else:
            # Caller-supplied billing facts: advisory only, never executed.
            direct_fields = {
                "customer_id": request.customer_id,
                "stripe_invoice_id": request.stripe_invoice_id,
                "stripe_charge_id": request.stripe_charge_id,
                "amount_cents": request.amount_cents,
                "renewal_paid_at": request.renewal_paid_at,
                "requested_at": request.requested_at,
                "prior_refund_in_cycle": request.prior_refund_in_cycle,
                "prior_refunds_last_12m": request.prior_refunds_last_12m,
                "has_open_dispute": request.has_open_dispute,
            }
            missing = [name for name, value in direct_fields.items() if value is None]
            if missing:  # the request model already enforces this; fail closed regardless
                raise HTTPException(status_code=422, detail=f"missing required billing fields: {missing}")
            full_request = RefundEvaluationRequest(
                ticket_id=request.ticket_id,
                currency=request.currency,
                post_renewal_usage_events=request.post_renewal_usage_events,
                usage_synced_at=request.usage_synced_at,
                plan_tier=request.plan_tier,
                **direct_fields,
            )
            resolved_req = maybe_resolve_stored_usage(full_request, tid)
            engine_input = evaluator.to_engine_input(resolved_req)
            facts_verified = False
            verdict = evaluator.evaluate(engine_input, effective_policy, caller_supplied_facts=True)
            try:
                stored, created = ledger.record_decision(
                    engine_input,
                    verdict,
                    tenant_id=tid,
                    facts_source="caller_supplied",
                )
            except LedgerIntegrityError as exc:
                raise HTTPException(status_code=503, detail=f"ledger integrity failure: {exc}") from exc
            maybe_notify_escalation(
                engine_input,
                stored,
                created=created,
                tenant_id=tid,
                runtime=runtime,
                facts_source="caller_supplied",
            )

        return build_helpdesk_response(
            provider=request.provider,
            ticket_id=request.ticket_id,
            customer_name=request.customer_name,
            amount_cents=engine_input.amount_cents,
            currency=engine_input.currency,
            verdict=stored,
            execution_mode=runtime["execution_mode"],
            reconciliation=reconciliation,
            facts_verified=facts_verified,
            refund_operation=refund_operation,
        )

    return app


app = create_app()
