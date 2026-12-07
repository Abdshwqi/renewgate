"""RenewGate pilot & demo dashboard (Streamlit).

Talks to the FastAPI gateway by default. An explicit sidebar toggle switches to
the in-process engine when the API is offline (backtests and evaluations still
use the identical ``engine.evaluator.evaluate``; no ledger writes and no
reconciliation in that mode).

Run: ``streamlit run dashboard/app.py``
"""

from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx
import pandas as pd
import streamlit as st

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from engine import evaluator  # noqa: E402
from engine.backtest import run_backtest  # noqa: E402
from engine.csv_io import CSVValidationError, parse_backtest_csv  # noqa: E402
from engine.models import PolicyConfig, RefundEvaluationRequest  # noqa: E402
from engine.paths import DEFAULT_SAMPLE_CSV_PATH  # noqa: E402
from engine.policy import PolicyLoadError, load_policy  # noqa: E402

API_URL_DEFAULT = os.environ.get("RENEWGATE_API_URL", "http://127.0.0.1:8000")
API_KEY_DEFAULT = os.environ.get("RENEWGATE_API_KEY", "")
OFFLINE_DEFAULT = os.environ.get("RENEWGATE_DASHBOARD_OFFLINE", "false").strip().lower() in {"1", "true"}

st.set_page_config(page_title="RenewGate — Renewal Refund Eligibility", layout="wide")


# --------------------------------------------------------------------------- #
# API helpers
# --------------------------------------------------------------------------- #
class ApiError(RuntimeError):
    def __init__(self, status: int, detail: Any):
        super().__init__(f"HTTP {status}: {detail}")
        self.status = status
        self.detail = detail


def api_call(method: str, path: str, **kwargs: Any) -> Any:
    headers = kwargs.pop("headers", {})
    if st.session_state.get("api_key"):
        headers["X-API-Key"] = st.session_state["api_key"]
    with httpx.Client(base_url=st.session_state["api_url"], timeout=30.0) as client:
        response = client.request(method, path, headers=headers, **kwargs)
    if response.status_code >= 400:
        try:
            detail = response.json().get("detail", response.text)
        except ValueError:
            detail = response.text
        raise ApiError(response.status_code, detail)
    return response.json()


def api_online() -> bool:
    try:
        with httpx.Client(base_url=st.session_state["api_url"], timeout=2.0) as client:
            return client.get("/healthz").status_code == 200
    except httpx.HTTPError:
        return False


def default_policy() -> PolicyConfig:
    try:
        return load_policy()
    except PolicyLoadError:
        return PolicyConfig()


# --------------------------------------------------------------------------- #
# Sidebar
# --------------------------------------------------------------------------- #
st.sidebar.title("RenewGate")
st.sidebar.caption("Deterministic, fail-closed renewal refund eligibility — pilot MVP")
st.session_state["api_url"] = st.sidebar.text_input("FastAPI URL", value=API_URL_DEFAULT)
st.session_state["api_key"] = st.sidebar.text_input("X-API-Key (optional)", value=API_KEY_DEFAULT, type="password")
offline = st.sidebar.toggle(
    "Use in-process engine (API offline fallback)",
    value=OFFLINE_DEFAULT,
    key="offline_mode",
    help="Explicit fallback: runs the identical engine locally. No ledger writes, no reconciliation.",
)
if offline:
    st.sidebar.warning("Offline mode: in-process engine, nothing is written to the audit ledger.")
else:
    if api_online():
        st.sidebar.success("API online")
    else:
        st.sidebar.error("API unreachable — start uvicorn or enable the in-process fallback.")

base_policy = default_policy()
st.sidebar.header("Policy (what-if)")
policy_version = st.sidebar.text_input("policy_version", value=base_policy.policy_version)
renewal_window_hours = st.sidebar.slider("renewal_window_hours", 1, 720, base_policy.renewal_window_hours)
post_renewal_usage_limit = st.sidebar.slider("post_renewal_usage_limit", 0, 100, base_policy.post_renewal_usage_limit)
usage_data_freshness_minutes = st.sidebar.slider(
    "usage_data_freshness_minutes", 1, 1440, base_policy.usage_data_freshness_minutes
)
max_auto_refund_cents = st.sidebar.slider(
    "max_auto_refund_cents", 0, 100_000, base_policy.max_auto_refund_cents, step=100
)
max_prior_refunds_12m = st.sidebar.slider("max_prior_refunds_12m", 0, 12, base_policy.max_prior_refunds_12m)
policy = PolicyConfig(
    policy_version=policy_version or base_policy.policy_version,
    renewal_window_hours=renewal_window_hours,
    post_renewal_usage_limit=post_renewal_usage_limit,
    usage_data_freshness_minutes=usage_data_freshness_minutes,
    max_auto_refund_cents=max_auto_refund_cents,
    max_prior_refunds_12m=max_prior_refunds_12m,
)

st.sidebar.header("Labor model")
avg_review_minutes = st.sidebar.number_input("avg_review_minutes", min_value=0.0, value=4.0, step=0.5)
hourly_agent_cost_usd = st.sidebar.number_input("hourly_agent_cost_usd", min_value=0.0, value=30.0, step=1.0)
sample_period_days = st.sidebar.number_input("sample_period_days", min_value=1, value=90, step=1)

tab_backtest, tab_live = st.tabs(["1 · Historical Backtest (Paid Pilot)", "2 · Live Evaluator & Escalation Queue"])


# --------------------------------------------------------------------------- #
# Tab 1 — Historical backtest
# --------------------------------------------------------------------------- #
def run_backtest_any(csv_bytes: bytes) -> dict:
    if offline:
        tickets = parse_backtest_csv(csv_bytes)
        report = run_backtest(
            tickets,
            policy,
            avg_review_minutes=avg_review_minutes,
            hourly_agent_cost_usd=hourly_agent_cost_usd,
            sample_period_days=int(sample_period_days),
        )
        return report.model_dump(mode="json")
    return api_call(
        "POST",
        "/v1/backtest/csv",
        files={"file": ("tickets.csv", csv_bytes, "text/csv")},
        data={
            "policy": policy.model_dump_json(),
            "avg_review_minutes": str(avg_review_minutes),
            "hourly_agent_cost_usd": str(hourly_agent_cost_usd),
            "sample_period_days": str(int(sample_period_days)),
        },
    )


def discrepancy_frame(items: list[dict]) -> pd.DataFrame:
    if not items:
        return pd.DataFrame(columns=["ticket_id", "engine_verdict", "historical_decision", "triggered_rules", "historical_reviewer_notes"])
    df = pd.DataFrame(items)
    df["triggered_rules"] = df["triggered_rules"].apply(lambda rules: ", ".join(rules) or "—")
    return df


with tab_backtest:
    st.header("Historical backtest — read-only, zero ledger writes")
    st.caption(
        "Replays anonymized historical tickets through the exact production engine and compares "
        "against what your agents actually decided."
    )
    uploaded = st.file_uploader("Upload a historical tickets CSV (defaults to the bundled sample)", type=["csv"])
    if uploaded is not None:
        csv_bytes = uploaded.getvalue()
        source = uploaded.name
    elif DEFAULT_SAMPLE_CSV_PATH.exists():
        csv_bytes = DEFAULT_SAMPLE_CSV_PATH.read_bytes()
        source = "data/sample_renewal_tickets.csv"
    else:
        csv_bytes = b""
        source = None
        st.info("No sample CSV found. Run `python scripts/generate_sample_dataset.py`.")

    if source and st.button(f"Run backtest on {source}", key="run_backtest", type="primary"):
        try:
            st.session_state["backtest_report"] = run_backtest_any(csv_bytes)
            st.session_state.pop("backtest_error", None)
        except CSVValidationError as exc:
            st.session_state["backtest_error"] = exc.to_detail()
            st.session_state.pop("backtest_report", None)
        except ApiError as exc:
            st.session_state["backtest_error"] = exc.detail
            st.session_state.pop("backtest_report", None)
        except httpx.HTTPError as exc:
            st.session_state["backtest_error"] = f"API unreachable: {exc}. Enable the in-process fallback."
            st.session_state.pop("backtest_report", None)

    if "backtest_error" in st.session_state:
        st.error("Upload rejected (fail-closed). No ticket was evaluated.")
        st.json(st.session_state["backtest_error"])

    report = st.session_state.get("backtest_report")
    if report:
        c1, c2, c3, c4, c5 = st.columns(5)
        c1.metric("Tickets", report["total_tickets"])
        c2.metric("AUTO_APPROVE", report["auto_approve_count"])
        c3.metric("AUTO_DENY", report["auto_deny_count"])
        c4.metric("ESCALATE_TO_HUMAN", report["escalate_count"])
        c5.metric("Automation rate", f"{report['automation_rate_pct']:.1f}%")

        h1, h2 = st.columns(2)
        h1.metric("Agent review hours saved (sample)", f"{report['estimated_review_minutes_saved'] / 60:.1f} h")
        h2.metric("Est. monthly labor value", f"${report['estimated_monthly_labor_value_usd']:,.2f}")

        st.subheader(f"Engine Too Loose — {len(report['critical_discrepancies'])} critical discrepancies")
        st.caption("Engine would AUTO_APPROVE, but your team historically REJECTED. Review before go-live.")
        st.dataframe(discrepancy_frame(report["critical_discrepancies"]), hide_index=True)

        st.subheader(f"Policy vs Practice Gap — {len(report['false_deny_discrepancies'])} false denials")
        st.caption("Engine would AUTO_DENY, but your team historically APPROVED (goodwill / exceptions).")
        st.dataframe(discrepancy_frame(report["false_deny_discrepancies"]), hide_index=True)

        with st.expander("All ticket results"):
            frame = pd.DataFrame(report.get("ticket_results", []))
            if not frame.empty:
                frame["triggered_rules"] = frame["triggered_rules"].apply(lambda r: ", ".join(r))
                frame["missing_signals"] = frame["missing_signals"].apply(lambda r: ", ".join(r))
            st.dataframe(frame, hide_index=True)


# --------------------------------------------------------------------------- #
# Tab 2 — Live evaluator & escalation queue
# --------------------------------------------------------------------------- #
ANCHOR = datetime(2026, 11, 30, 15, 0, tzinfo=timezone.utc)  # fixed => idempotent replays


def _iso(dt: datetime) -> str:
    return dt.isoformat().replace("+00:00", "Z")


def _scenario(ticket: str, *, hours_after: float = 6, usage: int | None = 1, sync_age_min: float | None = 3, **extra: Any) -> dict:
    requested = ANCHOR + timedelta(hours=hours_after)
    payload = {
        "ticket_id": ticket,
        "customer_id": f"cus_demo_{ticket[-3:]}",
        "stripe_invoice_id": f"in_demo_{ticket[-3:]}",
        "stripe_charge_id": f"ch_demo_{ticket[-3:]}",
        "amount_cents": 2900,
        "currency": "usd",
        "renewal_paid_at": _iso(ANCHOR),
        "requested_at": _iso(requested),
        "post_renewal_usage_events": usage,
        "usage_synced_at": None if sync_age_min is None else _iso(requested - timedelta(minutes=sync_age_min)),
        "prior_refund_in_cycle": False,
        "prior_refunds_last_12m": 0,
        "has_open_dispute": False,
    }
    payload.update(extra)
    return payload


SCENARIOS: dict[str, dict] = {
    "Valid renewal refund (forgot to cancel)": _scenario("tkt_demo_001", usage=0),
    "High post-renewal usage → deny": _scenario("tkt_demo_002", usage=42),
    "Stale / missing usage → fail-closed escalation": _scenario("tkt_demo_003", usage=None, sync_age_min=240),
    "Duplicate claim in same cycle → deny": _scenario("tkt_demo_004", prior_refund_in_cycle=True),
    "Open Stripe dispute → escalation": _scenario("tkt_demo_005", has_open_dispute=True, amount_cents=4900),
}


def evaluate_any(payload: dict) -> dict:
    if offline:
        request = RefundEvaluationRequest.model_validate(payload)
        return evaluator.evaluate(request, policy).model_dump(mode="json")
    return api_call("POST", "/v1/evaluate", json=payload)


with tab_live:
    st.header("Live ticket evaluator")
    if not offline:
        st.caption("Live decisions use the server-loaded policy (sidebar sliders only affect backtests and offline mode).")
    left, right = st.columns([1, 1])
    with left:
        name = st.selectbox("Scenario", list(SCENARIOS.keys()), key="scenario")
        payload_text = st.text_area(
            "Request payload (editable JSON)", value=json.dumps(SCENARIOS[name], indent=2), height=380, key=f"payload_{name}"
        )
        b1, b2 = st.columns(2)
        run_one = b1.button("Evaluate ticket", key="evaluate_one", type="primary")
        run_all = b2.button("Run all 5 scenarios", key="evaluate_all")

    results: dict[str, dict] = st.session_state.setdefault("live_results", {})
    with right:
        try:
            if run_one:
                payload = json.loads(payload_text)
                results[payload["ticket_id"]] = evaluate_any(payload)
                st.session_state["last_ticket"] = payload["ticket_id"]
            if run_all:
                for scenario in SCENARIOS.values():
                    results[scenario["ticket_id"]] = evaluate_any(scenario)
                st.session_state["last_ticket"] = None
        except json.JSONDecodeError as exc:
            st.error(f"Invalid JSON: {exc}")
        except ApiError as exc:
            st.error(f"Rejected by API (HTTP {exc.status})")
            st.json(exc.detail)
        except httpx.HTTPError as exc:
            st.error(f"API unreachable: {exc}. Enable the in-process fallback in the sidebar.")
        except Exception as exc:  # pydantic.ValidationError in offline mode
            st.error(f"Validation failed (fail-closed): {exc}")

        if results:
            rows = []
            for ticket_id, verdict in results.items():
                rows.append(
                    {
                        "ticket_id": ticket_id,
                        "verdict": verdict["verdict"],
                        "triggered_rules": ", ".join(r["rule_code"] for r in verdict["rule_results"] if r["triggered"]) or "—",
                        "missing_signals": ", ".join(verdict["missing_signals"]) or "—",
                        "decision_id": verdict["decision_id"],
                    }
                )
            st.dataframe(pd.DataFrame(rows), hide_index=True)
            last = st.session_state.get("last_ticket")
            if last and last in results:
                with st.expander(f"Full verdict for {last}", expanded=True):
                    st.json(results[last])

    st.divider()
    st.header("Escalation queue")
    if offline:
        pending = [
            {"ticket_id": t, "decision_id": v["decision_id"], "reasons": [r["reason"] for r in v["rule_results"] if r["triggered"]]}
            for t, v in results.items()
            if v["verdict"] == "ESCALATE_TO_HUMAN"
        ]
        st.info("Offline mode: escalations are shown from this session only; reconciliation requires the API.")
        if pending:
            st.dataframe(pd.DataFrame(pending), hide_index=True)
    else:
        try:
            queue = api_call("GET", "/v1/decisions", params={"verdict": "ESCALATE_TO_HUMAN", "limit": 200})
        except (ApiError, httpx.HTTPError) as exc:
            queue = []
            st.warning(f"Could not load escalation queue: {exc}")
        if not queue:
            st.caption("No escalated decisions in the ledger yet.")
        else:
            st.dataframe(
                pd.DataFrame(
                    [
                        {
                            "ticket_id": q["ticket_id"],
                            "decision_id": q["decision_id"],
                            "created_at": q["created_at"],
                            "escalation_reasons": "; ".join(
                                r["rule_code"]
                                for r in q["eligibility_verdict"]["rule_results"]
                                if r["triggered"] and r["effect"] == "ESCALATE_TO_HUMAN"
                            ),
                        }
                        for q in queue
                    ]
                ),
                hide_index=True,
            )
            options = {f"{q['ticket_id']} · {q['decision_id']}": q["decision_id"] for q in queue}
            with st.form("reconcile_form"):
                choice = st.selectbox("Escalated decision", list(options.keys()))
                reviewer_id = st.text_input("reviewer_id", value="agent_demo")
                override_verdict = st.radio("override_verdict", ["APPROVED", "REJECTED"], horizontal=True)
                override_reason = st.text_input("override_reason", value="Verified usage logs manually")
                stripe_refund_id = st.text_input("stripe_refund_id (if refund executed)", value="")
                status = st.selectbox(
                    "actual_stripe_status",
                    ["", "pending", "requires_action", "succeeded", "failed", "canceled", "not_executed"],
                )
                submitted = st.form_submit_button("Resolve via /v1/reconcile")
            if submitted:
                body: dict[str, Any] = {
                    "reviewer_id": reviewer_id or None,
                    "override_verdict": override_verdict,
                    "override_reason": override_reason or None,
                }
                if stripe_refund_id.strip():
                    body["stripe_refund_id"] = stripe_refund_id.strip()
                if status:
                    body["actual_stripe_status"] = status
                try:
                    record = api_call("POST", f"/v1/reconcile/{options[choice]}", json=body)
                    st.success(f"Reconciliation #{record['id']} appended for {record['decision_id']}")
                except ApiError as exc:
                    st.error(f"Rejected (HTTP {exc.status})")
                    st.json(exc.detail)

        st.subheader("Operational metrics")
        try:
            metrics = api_call("GET", "/v1/metrics", params={"avg_review_minutes": avg_review_minutes})
            verify = api_call("GET", "/v1/ledger/verify")
            m1, m2, m3, m4 = st.columns(4)
            m1.metric("Total decisions", metrics["total_decisions"])
            m2.metric("Automation rate", f"{metrics['automation_rate_pct']:.1f}%")
            m3.metric("Review hours saved", f"{metrics['total_review_hours_saved']:.2f} h")
            m4.metric("Reviewer overrides", metrics["reconciled_override_count"])
            if metrics["escalation_breakdown_by_reason"]:
                st.bar_chart(pd.Series(metrics["escalation_breakdown_by_reason"], name="escalations"))
            if verify["valid"]:
                st.success(f"Audit ledger hash chain verified ({verify['rows_checked']} rows).")
            else:
                st.error("Audit ledger hash chain FAILED verification")
                st.json(verify["errors"])
        except (ApiError, httpx.HTTPError) as exc:
            st.warning(f"Metrics unavailable: {exc}")
