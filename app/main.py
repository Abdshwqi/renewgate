"""RenewGate gateway & backtest API.

Run (pilot-grade, single worker): ``uvicorn app.main:app --workers 1``
"""

from __future__ import annotations

import json
import secrets
from typing import Annotated

from fastapi import Depends, FastAPI, File, Form, Header, HTTPException, Query, UploadFile
from pydantic import BaseModel, Field, ValidationError

from app.config import Settings
from engine import evaluator
from engine.backtest import BacktestReport, run_backtest
from engine.csv_io import CSVValidationError, parse_backtest_csv
from engine.models import (
    BacktestTicket,
    EligibilityVerdict,
    PolicyConfig,
    ReconciliationRecord,
    ReconciliationRequest,
    RefundEvaluationRequest,
)
from engine.policy import load_policy
from ledger import DecisionNotFoundError, Ledger, LedgerIntegrityError

MAX_CSV_BYTES = 10 * 1024 * 1024


class BacktestRequest(BaseModel):
    tickets: list[BacktestTicket]
    policy: PolicyConfig | None = None
    avg_review_minutes: float = Field(default=4.0, ge=0)
    hourly_agent_cost_usd: float = Field(default=30.0, ge=0)
    sample_period_days: int = Field(default=90, gt=0)


class MetricsResponse(BaseModel):
    total_decisions: int
    automation_rate_pct: float
    total_review_hours_saved: float
    escalation_breakdown_by_reason: dict[str, int]
    reconciled_override_count: int


def _validation_detail(exc: ValidationError) -> list[dict]:
    return [
        {"loc": list(e["loc"]), "msg": e["msg"], "type": e["type"]} for e in exc.errors(include_url=False)
    ]


def create_app(settings: Settings | None = None) -> FastAPI:
    """Build the app. Configuration problems raise here, i.e. at startup."""
    settings = settings or Settings.from_env()
    settings.validate()
    policy = load_policy(settings.policy_path)
    ledger = Ledger(settings.db_path)

    app = FastAPI(
        title="RenewGate",
        version="0.1.0",
        description="Deterministic, fail-closed subscription renewal refund eligibility engine (pilot MVP).",
    )
    app.state.settings = settings
    app.state.policy = policy
    app.state.ledger = ledger

    def require_api_key(x_api_key: Annotated[str | None, Header()] = None) -> None:
        if not settings.require_auth:
            return
        expected = settings.api_key or ""
        provided = x_api_key or ""
        # compare_digest on bytes; evaluated even for empty input (constant-time).
        if not expected or not secrets.compare_digest(provided.encode(), expected.encode()):
            raise HTTPException(status_code=401, detail="invalid or missing X-API-Key")

    auth = [Depends(require_api_key)]

    @app.get("/healthz")
    def healthz() -> dict:
        return {"status": "ok", "policy_version": policy.policy_version, "auth_required": settings.require_auth}

    @app.get("/v1/policy", response_model=PolicyConfig, dependencies=auth)
    def get_policy() -> PolicyConfig:
        return policy

    @app.post("/v1/evaluate", response_model=EligibilityVerdict, dependencies=auth)
    def evaluate_endpoint(request: RefundEvaluationRequest) -> EligibilityVerdict:
        engine_input = evaluator.to_engine_input(request)
        verdict = evaluator.evaluate(engine_input, policy)
        try:
            stored, _created = ledger.record_decision(engine_input, verdict)
        except LedgerIntegrityError as exc:
            raise HTTPException(status_code=503, detail=f"ledger integrity failure: {exc}") from exc
        return stored

    @app.get("/v1/decisions", dependencies=auth)
    def list_decisions(
        verdict: Annotated[str | None, Query(pattern="^(AUTO_APPROVE|AUTO_DENY|ESCALATE_TO_HUMAN)$")] = None,
        limit: Annotated[int, Query(ge=1, le=1000)] = 200,
    ) -> list[dict]:
        return ledger.list_decisions(verdict=verdict, limit=limit)

    @app.post(
        "/v1/reconcile/{decision_id}",
        response_model=ReconciliationRecord,
        status_code=201,
        dependencies=auth,
    )
    def reconcile(decision_id: str, request: ReconciliationRequest) -> ReconciliationRecord:
        try:
            return ledger.add_reconciliation(decision_id, request)
        except DecisionNotFoundError as exc:
            raise HTTPException(status_code=404, detail=f"unknown decision_id: {decision_id}") from exc

    @app.get("/v1/reconcile/{decision_id}", response_model=list[ReconciliationRecord], dependencies=auth)
    def list_reconciliations(decision_id: str) -> list[ReconciliationRecord]:
        return ledger.list_reconciliations(decision_id)

    @app.post("/v1/backtest", response_model=BacktestReport, dependencies=auth)
    def backtest(request: BacktestRequest) -> BacktestReport:
        return run_backtest(
            request.tickets,
            request.policy or policy,
            avg_review_minutes=request.avg_review_minutes,
            hourly_agent_cost_usd=request.hourly_agent_cost_usd,
            sample_period_days=request.sample_period_days,
        )

    @app.post("/v1/backtest/csv", response_model=BacktestReport, dependencies=auth)
    async def backtest_csv(
        file: Annotated[UploadFile, File(description="Historical renewal tickets CSV")],
        policy_json: Annotated[str | None, Form(alias="policy")] = None,
        avg_review_minutes: Annotated[float, Form(ge=0)] = 4.0,
        hourly_agent_cost_usd: Annotated[float, Form(ge=0)] = 30.0,
        sample_period_days: Annotated[int, Form(gt=0)] = 90,
    ) -> BacktestReport:
        content = await file.read(MAX_CSV_BYTES + 1)
        if len(content) > MAX_CSV_BYTES:
            raise HTTPException(status_code=413, detail=f"CSV exceeds {MAX_CSV_BYTES} bytes")

        effective_policy = policy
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

    @app.get("/v1/metrics", response_model=MetricsResponse, dependencies=auth)
    def metrics(avg_review_minutes: Annotated[float, Query(ge=0)] = 4.0) -> MetricsResponse:
        return MetricsResponse(**ledger.metrics(avg_review_minutes=avg_review_minutes))

    @app.get("/v1/ledger/verify", dependencies=auth)
    def verify_ledger() -> dict:
        result = ledger.verify_hash_chain()
        return {"valid": result.valid, "rows_checked": result.rows_checked, "errors": result.errors}

    return app


app = create_app()
