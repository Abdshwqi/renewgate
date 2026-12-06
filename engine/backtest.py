"""Read-only historical backtesting.

Uses the *identical* ``engine.evaluator.evaluate`` function used by the live
``/v1/evaluate`` endpoint (looked up at call time via the module so tests can
assert the same function object is exercised). Never touches the ledger.
"""

from __future__ import annotations

from typing import Iterable

from pydantic import BaseModel, Field

from engine import evaluator
from engine.models import BacktestTicket, HistoricalDecision, PolicyConfig, Verdict


class Discrepancy(BaseModel):
    ticket_id: str
    engine_verdict: Verdict
    historical_decision: HistoricalDecision
    triggered_rules: list[str]
    historical_reviewer_notes: str


class TicketBacktestResult(BaseModel):
    ticket_id: str
    decision_id: str
    engine_verdict: Verdict
    historical_decision: HistoricalDecision
    triggered_rules: list[str]
    missing_signals: list[str]


class BacktestParams(BaseModel):
    avg_review_minutes: float = Field(default=4.0, ge=0)
    hourly_agent_cost_usd: float = Field(default=30.0, ge=0)
    sample_period_days: int = Field(default=90, gt=0)


class BacktestReport(BaseModel):
    policy_version: str
    total_tickets: int
    auto_approve_count: int
    auto_deny_count: int
    escalate_count: int
    automation_rate_pct: float
    critical_discrepancies: list[Discrepancy]
    false_deny_discrepancies: list[Discrepancy]
    estimated_review_minutes_saved: float
    estimated_monthly_labor_value_usd: float
    ticket_results: list[TicketBacktestResult]


def run_backtest(
    tickets: Iterable[BacktestTicket],
    policy: PolicyConfig,
    avg_review_minutes: float = 4.0,
    hourly_agent_cost_usd: float = 30.0,
    sample_period_days: int = 90,
) -> BacktestReport:
    params = BacktestParams(
        avg_review_minutes=avg_review_minutes,
        hourly_agent_cost_usd=hourly_agent_cost_usd,
        sample_period_days=sample_period_days,
    )
    counts = {"AUTO_APPROVE": 0, "AUTO_DENY": 0, "ESCALATE_TO_HUMAN": 0}
    critical: list[Discrepancy] = []
    false_deny: list[Discrepancy] = []
    results: list[TicketBacktestResult] = []

    for ticket in tickets:
        verdict = evaluator.evaluate(ticket, policy)
        counts[verdict.verdict] += 1
        triggered = [r.rule_code for r in verdict.rule_results if r.triggered]
        results.append(
            TicketBacktestResult(
                ticket_id=ticket.ticket_id,
                decision_id=verdict.decision_id,
                engine_verdict=verdict.verdict,
                historical_decision=ticket.historical_decision,
                triggered_rules=triggered,
                missing_signals=verdict.missing_signals,
            )
        )
        discrepancy = Discrepancy(
            ticket_id=ticket.ticket_id,
            engine_verdict=verdict.verdict,
            historical_decision=ticket.historical_decision,
            triggered_rules=triggered,
            historical_reviewer_notes=ticket.historical_reviewer_notes,
        )
        if verdict.verdict == "AUTO_APPROVE" and ticket.historical_decision == "REJECTED":
            critical.append(discrepancy)
        elif verdict.verdict == "AUTO_DENY" and ticket.historical_decision == "APPROVED":
            false_deny.append(discrepancy)

    total = len(results)
    automated = counts["AUTO_APPROVE"] + counts["AUTO_DENY"]
    automation_rate = (automated / total) * 100 if total else 0.0
    minutes_saved = automated * params.avg_review_minutes
    monthly_value = (minutes_saved / 60) * params.hourly_agent_cost_usd * (30 / params.sample_period_days)

    return BacktestReport(
        policy_version=policy.policy_version,
        total_tickets=total,
        auto_approve_count=counts["AUTO_APPROVE"],
        auto_deny_count=counts["AUTO_DENY"],
        escalate_count=counts["ESCALATE_TO_HUMAN"],
        automation_rate_pct=round(automation_rate, 2),
        critical_discrepancies=critical,
        false_deny_discrepancies=false_deny,
        estimated_review_minutes_saved=round(minutes_saved, 2),
        estimated_monthly_labor_value_usd=round(monthly_value, 2),
        ticket_results=results,
    )
