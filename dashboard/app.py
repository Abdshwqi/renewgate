"""RenewGate commercial pilot & demo dashboard (Streamlit).

Talks to the FastAPI gateway by default (displaying live execution mode,
database backend, Stripe pilot evaluator, and escalation queue). An explicit
sidebar toggle switches to the in-process engine when the API is offline.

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
from engine.models import PlanPolicyOverride, PolicyConfig, RefundEvaluationRequest  # noqa: E402
from engine.paths import DEFAULT_SAMPLE_CSV_PATH  # noqa: E402
from engine.policy import PolicyLoadError, load_policy  # noqa: E402

# The gateway URL is fixed by the operator (env), never by the browser: otherwise a visitor
# could point the dashboard at their own server and harvest whatever X-API-Key is entered.
API_URL = os.environ.get("RENEWGATE_API_URL", "http://127.0.0.1:8000").strip().rstrip("/")
# Deliberately no RENEWGATE_API_KEY default: a key pre-filled here is sent to every browser
# that opens the dashboard. Each operator types their own (ideally tenant-scoped) key.
TENANT_ID_DEFAULT = os.environ.get("RENEWGATE_TENANT_ID", "default")
OFFLINE_DEFAULT = os.environ.get("RENEWGATE_DASHBOARD_OFFLINE", "false").strip().lower() in {"1", "true"}
CURRENCY_CHOICES = ["usd", "eur", "gbp", "cad", "aud"]

st.set_page_config(page_title="RenewGate — Renewal refund eligibility & Stripe pilot", layout="wide")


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
    if st.session_state.get("tenant_id") and st.session_state["tenant_id"].strip():
        headers["X-Tenant-ID"] = st.session_state["tenant_id"].strip()
    with httpx.Client(base_url=st.session_state["api_url"], timeout=30.0) as client:
        response = client.request(method, path, headers=headers, **kwargs)
    if response.status_code >= 400:
        try:
            detail = response.json().get("detail", response.text)
        except ValueError:
            detail = response.text
        raise ApiError(response.status_code, detail)
    return response.json()


def fetch_health() -> dict[str, Any] | None:
    try:
        with httpx.Client(base_url=st.session_state["api_url"], timeout=2.0) as client:
            resp = client.get("/healthz")
            if resp.status_code == 200:
                return resp.json()
    except httpx.HTTPError:
        return None
    return None


def default_policy() -> PolicyConfig:
    try:
        return load_policy()
    except PolicyLoadError:
        return PolicyConfig()


# --------------------------------------------------------------------------- #
# Sidebar
# --------------------------------------------------------------------------- #
st.sidebar.title("RenewGate")
st.sidebar.caption("Multi-tenant deterministic renewal refund & AI guardrail SaaS — v0.3.0")
st.session_state["api_url"] = API_URL
st.sidebar.caption(f"Gateway: `{API_URL}` (set via RENEWGATE_API_URL)")
st.session_state["api_key"] = st.sidebar.text_input(
    "Your X-API-Key",
    value="",
    type="password",
    help="Use your own tenant-scoped key. It is kept in this browser session only.",
)
st.session_state["tenant_id"] = st.sidebar.text_input("Active tenant ID", value=TENANT_ID_DEFAULT)
offline = st.sidebar.toggle(
    "Use in-process engine (API offline fallback)",
    value=OFFLINE_DEFAULT,
    key="offline_mode",
    help="Runs the identical engine locally. No ledger writes, no Stripe execution, no reconciliation.",
)

health_info: dict[str, Any] | None = None
if offline:
    st.sidebar.warning("In-process mode active: nothing is written to the audit ledger.", icon=":material/science:")
else:
    health_info = fetch_health()
    if health_info is not None:
        exec_mode = str(health_info.get("execution_mode", "decision_only")).lower()
        backend = str(health_info.get("ledger_backend", "sqlite")).upper()
        stripe_ready = bool(health_info.get("stripe_configured", False))
        st.sidebar.success(f"Gateway online ({backend} ledger)", icon=":material/check_circle:")
        mode_color = {"live": "green", "shadow": "orange", "decision_only": "blue"}.get(exec_mode, "gray")
        st.sidebar.badge(f"Execution mode: {exec_mode.upper()}", color=mode_color, icon=":material/shield:")
        st.sidebar.badge(
            "Stripe API: configured" if stripe_ready else "Stripe API: not configured",
            color="green" if stripe_ready else "gray",
            icon=":material/payments:",
        )
    else:
        st.sidebar.error(
            "Gateway unreachable — start uvicorn or enable the in-process fallback.",
            icon=":material/error:",
        )

base_policy = default_policy()
st.sidebar.header("Policy (what-if)")
policy_version = st.sidebar.text_input("Policy version", value=base_policy.policy_version)
renewal_window_hours = st.sidebar.slider("Renewal window (hours)", 1, 720, base_policy.renewal_window_hours)
post_renewal_usage_limit = st.sidebar.slider(
    "Post-renewal usage limit", 0, 100, base_policy.post_renewal_usage_limit
)
usage_data_freshness_minutes = st.sidebar.slider(
    "Usage freshness limit (minutes)", 1, 1440, base_policy.usage_data_freshness_minutes
)
max_auto_refund_cents = st.sidebar.slider(
    "Max auto-refund (cents)", 0, 100_000, base_policy.max_auto_refund_cents, step=100
)
max_prior_refunds_12m = st.sidebar.slider(
    "Max prior refunds (12 months)", 0, 12, base_policy.max_prior_refunds_12m
)

default_currencies = [c for c in base_policy.allowed_currencies if c in CURRENCY_CHOICES] or ["usd"]
selected_currencies = st.sidebar.pills(
    "Allowed currencies",
    CURRENCY_CHOICES,
    selection_mode="multi",
    default=default_currencies,
    key="allowed_currencies_pills",
)
effective_currencies = list(selected_currencies) if selected_currencies else ["usd"]

enable_annual_override = st.sidebar.toggle(
    "Enable annual plan override (14-day window, 3x cap)",
    value="annual" in base_policy.plan_overrides,
    key="enable_annual_override",
)
plan_overrides: dict[str, PlanPolicyOverride] = {}
if enable_annual_override:
    plan_overrides["annual"] = PlanPolicyOverride(
        renewal_window_hours=max(renewal_window_hours, 336),
        post_renewal_usage_limit=max(post_renewal_usage_limit, 10),
        max_auto_refund_cents=max_auto_refund_cents * 3,
    )

policy = PolicyConfig(
    policy_version=policy_version or base_policy.policy_version,
    renewal_window_hours=renewal_window_hours,
    post_renewal_usage_limit=post_renewal_usage_limit,
    usage_data_freshness_minutes=usage_data_freshness_minutes,
    max_auto_refund_cents=max_auto_refund_cents,
    max_prior_refunds_12m=max_prior_refunds_12m,
    allowed_currencies=effective_currencies,
    plan_overrides=plan_overrides,
)

st.sidebar.header("Labor model")
avg_review_minutes = st.sidebar.number_input("Average review minutes", min_value=0.0, value=4.0, step=0.5)
hourly_agent_cost_usd = st.sidebar.number_input("Hourly agent cost (USD)", min_value=0.0, value=30.0, step=1.0)
sample_period_days = st.sidebar.number_input("Sample period (days)", min_value=1, value=90, step=1)

tab_backtest, tab_live, tab_stripe, tab_admin = st.tabs(
    [
        "1 · Historical backtest (paid pilot)",
        "2 · Live evaluator & escalation queue",
        "3 · Stripe shadow / live pilot",
        "4 · SaaS admin, live policies & audit export",
    ]
)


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
        return pd.DataFrame(
            columns=[
                "ticket_id",
                "engine_verdict",
                "historical_decision",
                "triggered_rules",
                "historical_reviewer_notes",
            ]
        )
    df = pd.DataFrame(items)
    df["triggered_rules"] = df["triggered_rules"].apply(lambda rules: ", ".join(rules) or "—")
    return df


with tab_backtest:
    st.header("Historical backtest — read-only, zero ledger writes")
    st.caption(
        "Replays anonymized historical tickets through the exact production engine and compares "
        "against what your support team historically decided."
    )
    uploaded = st.file_uploader("Upload a historical tickets CSV (defaults to bundled sample)", type=["csv"])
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

    if source and st.button(
        f"Run backtest on {source}",
        key="run_backtest",
        type="primary",
        icon=":material/play_arrow:",
    ):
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

        st.subheader(f"Engine too loose — {len(report['critical_discrepancies'])} critical discrepancies")
        st.caption("Engine would AUTO_APPROVE, but your team historically REJECTED. Review before go-live.")
        st.dataframe(
            discrepancy_frame(report["critical_discrepancies"]),
            hide_index=True,
            alt="Critical discrepancies where the engine auto-approves tickets that human agents rejected",
        )

        st.subheader(f"Policy vs practice gap — {len(report['false_deny_discrepancies'])} false denials")
        st.caption("Engine would AUTO_DENY, but your team historically APPROVED (goodwill / exceptions).")
        st.dataframe(
            discrepancy_frame(report["false_deny_discrepancies"]),
            hide_index=True,
            alt="False denial discrepancies where the engine auto-denies tickets that human agents approved",
        )

        with st.expander("All ticket results"):
            frame = pd.DataFrame(report.get("ticket_results", []))
            if not frame.empty:
                frame["triggered_rules"] = frame["triggered_rules"].apply(lambda r: ", ".join(r))
                frame["missing_signals"] = frame["missing_signals"].apply(lambda r: ", ".join(r))
            st.dataframe(
                frame,
                hide_index=True,
                alt="Complete per-ticket backtest verdicts, triggered rules, and missing signals",
            )


# --------------------------------------------------------------------------- #
# Tab 2 — Live evaluator & escalation queue
# --------------------------------------------------------------------------- #
ANCHOR = datetime(2026, 11, 30, 15, 0, tzinfo=timezone.utc)  # fixed => idempotent replays


def _iso(dt: datetime) -> str:
    return dt.isoformat().replace("+00:00", "Z")


def _scenario(
    ticket: str,
    *,
    hours_after: float = 6,
    usage: int | None = 1,
    sync_age_min: float | None = 3,
    **extra: Any,
) -> dict:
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
    "High post-renewal usage -> deny": _scenario("tkt_demo_002", usage=42),
    "Stale / missing usage -> fail-closed escalation": _scenario("tkt_demo_003", usage=None, sync_age_min=240),
    "Duplicate claim in same cycle -> deny": _scenario("tkt_demo_004", prior_refund_in_cycle=True),
    "Open Stripe dispute -> escalation": _scenario("tkt_demo_005", has_open_dispute=True, amount_cents=4900),
}


def evaluate_any(payload: dict) -> dict:
    if offline:
        request = RefundEvaluationRequest.model_validate(payload)
        return evaluator.evaluate(request, policy).model_dump(mode="json")
    return api_call("POST", "/v1/evaluate", json=payload)


with tab_live:
    st.header("Live ticket evaluator")
    if not offline:
        st.caption(
            "Live decisions use the server-loaded policy (sidebar sliders only affect backtests and offline mode)."
        )
    left, right = st.columns([1, 1])
    with left:
        name = st.selectbox("Sample scenario", list(SCENARIOS.keys()), key="scenario")
        payload_text = st.text_area(
            "Request payload (editable JSON)",
            value=json.dumps(SCENARIOS[name], indent=2),
            height=380,
            key=f"payload_{name}",
        )
        b1, b2 = st.columns(2)
        run_one = b1.button("Evaluate ticket", key="evaluate_one", type="primary", icon=":material/gavel:")
        run_all = b2.button("Run all 5 scenarios", key="evaluate_all", icon=":material/playlist_play:")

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
                        "triggered_rules": ", ".join(
                            r["rule_code"] for r in verdict["rule_results"] if r["triggered"]
                        )
                        or "—",
                        "missing_signals": ", ".join(verdict["missing_signals"]) or "—",
                        "decision_id": verdict["decision_id"],
                    }
                )
            st.dataframe(
                pd.DataFrame(rows),
                hide_index=True,
                alt="Recent live evaluation verdicts and triggered eligibility rules",
            )
            last = st.session_state.get("last_ticket")
            if last and last in results:
                with st.expander(f"Full verdict for {last}", expanded=True):
                    st.json(results[last])

    st.divider()
    st.header("Escalation queue")
    if offline:
        pending = [
            {
                "ticket_id": t,
                "decision_id": v["decision_id"],
                "reasons": [r["reason"] for r in v["rule_results"] if r["triggered"]],
            }
            for t, v in results.items()
            if v["verdict"] == "ESCALATE_TO_HUMAN"
        ]
        st.info("Offline mode: escalations are shown from this session only; reconciliation requires the API.")
        if pending:
            st.dataframe(
                pd.DataFrame(pending),
                hide_index=True,
                alt="Session escalations awaiting human review",
            )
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
                            "facts_source": q.get("facts_source") or "—",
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
                alt="Escalated renewal refund tickets queued for human review",
            )
            options = {f"{q['ticket_id']} · {q['decision_id']}": q["decision_id"] for q in queue}
            with st.form("reconcile_form"):
                choice = st.selectbox("Escalated decision", list(options.keys()))
                reviewer_id = st.text_input("Reviewer ID", value="agent_demo")
                override_verdict = st.segmented_control(
                    "Override verdict",
                    ["APPROVED", "REJECTED"],
                    default="APPROVED",
                    required=True,
                )
                override_reason = st.text_input("Override reason", value="Verified usage logs manually")
                stripe_refund_id = st.text_input("Stripe refund ID (if refund executed)", value="")
                status = st.selectbox(
                    "Actual Stripe status",
                    ["", "pending", "requires_action", "succeeded", "failed", "canceled", "not_executed"],
                )
                submitted = st.form_submit_button("Resolve via /v1/reconcile", icon=":material/task_alt:")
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
            m1, m2, m3, m4, m5 = st.columns(5)
            m1.metric("Total decisions", metrics["total_decisions"])
            m2.metric("Advisory excluded", metrics.get("advisory_decisions_excluded", 0))
            m3.metric("Automation rate", f"{metrics['automation_rate_pct']:.1f}%")
            m4.metric("Review hours saved", f"{metrics['total_review_hours_saved']:.2f} h")
            m5.metric("Reviewer overrides", metrics["reconciled_override_count"])
            if metrics["escalation_breakdown_by_reason"]:
                st.bar_chart(
                    pd.Series(metrics["escalation_breakdown_by_reason"], name="escalations"),
                    alt="Count of escalated refund decisions broken down by triggered rule reason",
                )
            if verify["valid"]:
                rec_checked = verify.get("reconciliations_checked", 0)
                st.success(
                    f"Audit ledger hash chains verified ({verify['rows_checked']} decisions, "
                    f"{rec_checked} reconciliations)."
                )
            else:
                st.error("Audit ledger hash chain FAILED verification")
                st.json(verify["errors"])
        except (ApiError, httpx.HTTPError) as exc:
            st.warning(f"Metrics unavailable: {exc}")


# --------------------------------------------------------------------------- #
# Tab 3 — Direct Stripe Shadow / Live Pilot Evaluator
# --------------------------------------------------------------------------- #
with tab_stripe:
    st.header("Stripe pilot evaluator (/v1/evaluate/stripe)")
    st.caption(
        "Fetches paid invoice, charge, prior refunds, and open disputes directly from Stripe, "
        "evaluates deterministic eligibility, and applies the server's execution mode "
        "(DECISION_ONLY, SHADOW, or LIVE). Plan tier comes from Stripe, product usage from the "
        "telemetry store (POST /v1/usage/events), and the request time is server time."
    )
    if offline:
        st.info(
            "Disable 'Use in-process engine' in the sidebar and connect to the FastAPI gateway "
            "with RENEWGATE_STRIPE_API_KEY configured to evaluate live Stripe invoices."
        )
    else:
        with st.form("stripe_eval_form"):
            sc1, sc2 = st.columns(2)
            with sc1:
                s_ticket = st.text_input("Support ticket ID", value="tkt_pilot_001")
                s_invoice = st.text_input("Stripe invoice ID (optional if charge ID set)", value="in_1Example")
                s_charge = st.text_input("Stripe charge ID (optional if invoice ID set)", value="")
            with sc2:
                s_req_cus = st.text_input("Requester's Stripe customer ID", value="")
                s_req_email = st.text_input("Requester's email", value="")
                st.caption(
                    "Usage and plan tier cannot be entered here: an executable decision only uses "
                    "facts RenewGate fetched itself. A customer with no synced usage escalates to a human."
                )
            submit_stripe = st.form_submit_button(
                "Evaluate via Stripe gateway",
                type="primary",
                icon=":material/payments:",
            )

        with st.expander("Sync usage telemetry for pilot testing (requires admin or telemetry key)"):
            with st.form("pilot_usage_sync_form"):
                u_cus = st.text_input("Stripe customer ID", value="cus_Example")
                u_count = st.number_input("Post-renewal usage events to record now", min_value=0, max_value=50, value=0)
                sync_u = st.form_submit_button("Send usage sync (/v1/usage/events)", icon=":material/sync:")
            if sync_u:
                now_ts = datetime.now(timezone.utc)
                events_list = [
                    {
                        "event_id": f"pilot_{u_cus.strip()}_{int(now_ts.timestamp())}_{idx}",
                        "customer_id": u_cus.strip(),
                        "occurred_at": _iso(now_ts - timedelta(seconds=30 - idx)),
                        "event_type": "pilot_demo_activity",
                    }
                    for idx in range(int(u_count))
                ]
                try:
                    u_res = api_call(
                        "POST",
                        "/v1/usage/events",
                        json={"customer_id": u_cus.strip(), "synced_at": _iso(now_ts), "events": events_list},
                    )
                    st.success(
                        f"Synced usage for '{u_cus.strip()}' ({u_res['inserted_count']} events recorded)."
                    )
                except (ApiError, httpx.HTTPError) as exc:
                    st.error(f"Usage sync rejected: {exc}")

        if submit_stripe:
            stripe_req: dict[str, Any] = {
                "ticket_id": s_ticket.strip(),
                "stripe_invoice_id": s_invoice.strip() or None,
                "stripe_charge_id": s_charge.strip() or None,
                # Who opened the ticket; without a match the decision goes to a human.
                "requester_customer_id": s_req_cus.strip() or None,
                "requester_email": s_req_email.strip() or None,
            }
            try:
                stripe_resp = api_call("POST", "/v1/evaluate/stripe", json=stripe_req)
                st.session_state["stripe_last_response"] = stripe_resp
            except ApiError as exc:
                st.error(f"Stripe evaluation rejected (HTTP {exc.status})")
                st.json(exc.detail)
            except httpx.HTTPError as exc:
                st.error(f"Gateway unreachable: {exc}")

        stripe_last = st.session_state.get("stripe_last_response")
        if stripe_last:
            v_info = stripe_last["verdict"]
            rec_info = stripe_last.get("reconciliation")
            k1, k2, k3 = st.columns(3)
            k1.metric("Verdict", v_info["verdict"])
            k2.metric("Execution mode", str(stripe_last["execution_mode"]).upper())
            k3.metric(
                "Stripe execution status",
                rec_info["actual_stripe_status"] if rec_info else "none",
            )
            st.json(stripe_last)


# --------------------------------------------------------------------------- #
# Tab 4 — SaaS Multi-Tenant Admin, Live Policy Registry & Signed Audit Export
# --------------------------------------------------------------------------- #
with tab_admin:
    st.header("Multi-tenant administration, live policies & signed audit export")
    if offline:
        st.info(
            "Disable 'Use in-process engine' in the sidebar and connect to the FastAPI gateway "
            "to manage tenants, live policy versions, RBAC API keys, and signed audit bundles."
        )
    else:
        col_pol, col_ten = st.columns(2)

        with col_pol:
            with st.container(border=True):
                st.subheader("Live immutable policy studio")
                st.caption("Publish the sidebar what-if policy directly to the active tenant with zero downtime.")
                new_pol_ver = st.text_input("New policy version tag", value="v1.2.0", key="publish_policy_ver")
                activate_now = st.toggle("Activate immediately upon publish", value=True, key="publish_activate")
                p_b1, p_b2 = st.columns(2)
                if p_b1.button("Publish sidebar policy", type="primary", icon=":material/publish:"):
                    candidate = policy.model_copy(update={"policy_version": new_pol_ver.strip()})
                    try:
                        published = api_call(
                            "POST",
                            "/v1/policies",
                            json={"policy": candidate.model_dump(mode="json"), "activate": activate_now},
                        )
                        st.success(
                            f"Published {published['policy_version']} for tenant '{published['tenant_id']}' "
                            f"(active={published['is_active']})."
                        )
                    except (ApiError, httpx.HTTPError) as exc:
                        st.error(f"Could not publish policy: {exc}")

                if p_b2.button("Load policy history", icon=":material/history:"):
                    try:
                        st.session_state["policy_history"] = api_call("GET", "/v1/policies")
                    except (ApiError, httpx.HTTPError) as exc:
                        st.error(f"Could not load policies: {exc}")

                pol_hist = st.session_state.get("policy_history")
                if pol_hist:
                    st.dataframe(
                        pd.DataFrame(
                            [
                                {
                                    "policy_version": p["policy_version"],
                                    "is_active": p["is_active"],
                                    "created_by": p["created_by"],
                                    "created_at": p["created_at"],
                                }
                                for p in pol_hist
                            ]
                        ),
                        hide_index=True,
                        alt="Immutable policy version history for the active tenant",
                    )

        with col_ten:
            with st.container(border=True):
                st.subheader("Provision tenant & scoped RBAC keys")
                with st.form("create_tenant_form"):
                    new_tid = st.text_input("Tenant ID slug", value="acme_saas")
                    new_tname = st.text_input("Company display name", value="Acme SaaS Inc.")
                    new_tmode = st.segmented_control(
                        "Tenant execution mode",
                        ["shadow", "decision_only", "live"],
                        default="shadow",
                        required=True,
                    )
                    create_t = st.form_submit_button("Create tenant (/v1/admin/tenants)", icon=":material/domain_add:")
                if create_t:
                    try:
                        created_tenant = api_call(
                            "POST",
                            "/v1/admin/tenants",
                            json={
                                "tenant_id": new_tid.strip(),
                                "display_name": new_tname.strip(),
                                "execution_mode": new_tmode,
                            },
                        )
                        st.success(f"Provisioned tenant '{created_tenant['tenant_id']}' ({created_tenant['execution_mode']}).")
                    except (ApiError, httpx.HTTPError) as exc:
                        st.error(f"Tenant provisioning failed: {exc}")

                with st.expander("Graduate tenant mode & rotate secrets (PATCH /v1/admin/tenants/{id})"):
                    with st.form("update_tenant_form"):
                        upd_tid = st.text_input(
                            "Tenant ID to update",
                            value=st.session_state.get("tenant_id", "default"),
                        )
                        upd_mode = st.segmented_control(
                            "Execution mode",
                            ["Keep current", "decision_only", "shadow", "live"],
                            default="Keep current",
                            required=True,
                            help="Only the platform master key can switch a tenant to live.",
                            key="upd_tenant_mode",
                        )
                        upd_sk = st.text_input(
                            "Rotate Stripe API key (leave blank to keep current)",
                            value="",
                            type="password",
                            key="upd_tenant_stripe_key",
                        )
                        upd_wh = st.text_input(
                            "Rotate Stripe webhook secret (leave blank to keep current)",
                            value="",
                            type="password",
                        )
                        upd_esc = st.text_input(
                            "Escalation Slack / HTTPS webhook URL (leave blank to keep current)",
                            value="",
                            type="password",
                        )
                        submit_upd = st.form_submit_button(
                            "Update tenant settings",
                            icon=":material/upgrade:",
                            key="submit_tenant_update",
                        )
                    if submit_upd:
                        # Send only what was changed, so rotating a secret never resets the mode.
                        patch_body: dict[str, Any] = {}
                        if upd_mode != "Keep current":
                            patch_body["execution_mode"] = upd_mode
                        if upd_sk.strip():
                            patch_body["stripe_api_key"] = upd_sk.strip()
                        if upd_wh.strip():
                            patch_body["stripe_webhook_secret"] = upd_wh.strip()
                        if upd_esc.strip():
                            patch_body["escalation_webhook_url"] = upd_esc.strip()
                        if not patch_body:
                            st.warning("Nothing to update: choose a mode or enter a new value.")
                        else:
                            try:
                                updated_tenant = api_call(
                                    "PATCH",
                                    f"/v1/admin/tenants/{upd_tid.strip()}",
                                    json=patch_body,
                                )
                                st.success(
                                    f"Updated tenant '{updated_tenant['tenant_id']}' → mode={updated_tenant['execution_mode']} "
                                    f"(Stripe key={updated_tenant['stripe_api_key_configured']}, "
                                    f"Escalation alert={updated_tenant['escalation_webhook_configured']})."
                                )
                            except (ApiError, httpx.HTTPError) as exc:
                                st.error(f"Tenant update rejected: {exc}")

                with st.form("issue_key_form"):
                    target_tid = st.text_input(
                        "Target tenant ID for key",
                        value=st.session_state.get("tenant_id", "default"),
                    )
                    key_label = st.text_input("API key label", value="Zendesk production bot")
                    key_role = st.segmented_control(
                        "Scoped RBAC role",
                        ["evaluator", "telemetry", "reviewer", "auditor", "admin"],
                        default="evaluator",
                        required=True,
                    )
                    issue_k = st.form_submit_button("Issue scoped API key", icon=":material/vpn_key:")
                if issue_k:
                    try:
                        issued_key = api_call(
                            "POST",
                            f"/v1/admin/tenants/{target_tid.strip()}/keys",
                            json={"name": key_label.strip(), "role": key_role},
                        )
                        st.success(f"Issued {issued_key['role']} key ({issued_key['key_id']}). Copy now — shown once:")
                        st.code(issued_key["raw_api_key"], language=None)
                    except (ApiError, httpx.HTTPError) as exc:
                        st.error(f"Key issuance failed: {exc}")

        st.divider()
        st.subheader("Signed CFO audit bundle export (/v1/audit/export)")
        st.caption(
            "Exports an HMAC-SHA256 signed JSON bundle of the tenant's hash-chained ledger, "
            "reconciliations, and immutable policy history for offline compliance verification."
        )
        if st.button("Generate signed audit bundle", icon=":material/verified:"):
            try:
                st.session_state["signed_audit_bundle"] = api_call("GET", "/v1/audit/export")
            except (ApiError, httpx.HTTPError) as exc:
                st.error(f"Audit export unavailable: {exc}")

        bundle_data = st.session_state.get("signed_audit_bundle")
        if bundle_data:
            st.success(
                f"Signed bundle ready for tenant '{bundle_data['payload']['tenant_id']}' — "
                f"SHA-256: {bundle_data['bundle_hash'][:16]}…"
            )
            st.download_button(
                "Download signed audit bundle JSON",
                data=json.dumps(bundle_data, indent=2),
                file_name=f"renewgate_audit_{bundle_data['payload']['tenant_id']}.json",
                mime="application/json",
                icon=":material/download:",
            )
