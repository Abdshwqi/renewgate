"""Streamlit dashboard smoke tests (in-process fallback mode, no server needed)."""

from __future__ import annotations

import pytest

from engine.paths import PROJECT_ROOT

from streamlit.testing.v1 import AppTest  # noqa: E402  (hard dependency: never skip)
DASHBOARD = str(PROJECT_ROOT / "dashboard" / "app.py")


@pytest.fixture
def offline_app(monkeypatch):
    monkeypatch.setenv("RENEWGATE_DASHBOARD_OFFLINE", "true")
    monkeypatch.setenv("RENEWGATE_API_URL", "http://127.0.0.1:9")  # nothing listens here
    at = AppTest.from_file(DASHBOARD, default_timeout=60)
    at.run()
    assert not at.exception
    return at


def test_dashboard_backtest_offline(offline_app):
    at = offline_app
    at.button(key="run_backtest").click().run()
    assert not at.exception
    report = at.session_state["backtest_report"]
    assert (report["auto_approve_count"], report["auto_deny_count"], report["escalate_count"]) == (45, 30, 25)
    assert len(report["critical_discrepancies"]) == 5
    assert len(report["false_deny_discrepancies"]) == 5
    labels = [m.label for m in at.metric]
    assert "Agent review hours saved (sample)" in labels


def test_dashboard_live_scenarios_offline(offline_app):
    at = offline_app
    at.button(key="evaluate_all").click().run()
    assert not at.exception
    verdicts = {t: v["verdict"] for t, v in at.session_state["live_results"].items()}
    assert verdicts == {
        "tkt_demo_001": "AUTO_APPROVE",
        "tkt_demo_002": "AUTO_DENY",
        "tkt_demo_003": "ESCALATE_TO_HUMAN",
        "tkt_demo_004": "AUTO_DENY",
        "tkt_demo_005": "ESCALATE_TO_HUMAN",
    }
