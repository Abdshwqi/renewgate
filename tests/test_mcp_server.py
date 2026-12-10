"""MCP stdio JSON-RPC 2.0 server tests against a real multi-tenant RenewGate app."""

from __future__ import annotations

import io
import json
from datetime import timedelta
from pathlib import Path

from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app
from engine.paths import PROJECT_ROOT
from integrations.stripe_gateway import HttpStripeGateway
from mcp_server import RenewGateMCPServer
from tests.conftest import PAID_AT, base_payload, iso
from tests.test_stripe_integration import MockStripeServer


def test_mcp_initialize_list_tools_and_stdio_loop(tmp_path: Path):
    settings = Settings(
        require_auth=True,
        api_key="mcp_master_secret",
        policy_path=PROJECT_ROOT / "policy" / "v1.1.0.json",
        db_path=tmp_path / "mcp.db",
    )
    app = create_app(settings)
    with TestClient(app) as tc:
        mcp = RenewGateMCPServer(api_key="mcp_master_secret", client=tc)

        stdin_lines = [
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}}),
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),  # notification -> no output frame
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
            json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "get_active_refund_policy"}}),
        ]
        out = io.StringIO()
        mcp.serve_stdio(stdin=io.StringIO("\n".join(stdin_lines) + "\n"), stdout=out)

    responses = [json.loads(line) for line in out.getvalue().strip().splitlines()]
    assert [r["id"] for r in responses] == [1, 2, 3]
    assert responses[0]["result"]["serverInfo"]["name"] == "renewgate-mcp"
    tool_names = [t["name"] for t in responses[1]["result"]["tools"]]
    assert tool_names == [
        "evaluate_renewal_refund",
        "get_active_refund_policy",
        "ingest_usage_events",
        "verify_audit_chain",
    ]
    assert responses[2]["result"]["isError"] is False
    assert responses[2]["result"]["structuredContent"]["policy_version"] == "v1.1.0"

    # The agent-facing evaluate tool exposes no billing, usage or tier facts at all.
    evaluate_schema = responses[1]["result"]["tools"][0]["inputSchema"]
    assert set(evaluate_schema["properties"]) == {"ticket_id", "stripe_invoice_id", "stripe_charge_id", "requested_at"}
    assert evaluate_schema["additionalProperties"] is False


def test_mcp_agent_guardrail_usage_ingest_stripe_eval_and_chain_verify(tmp_path: Path):
    stripe_mock = MockStripeServer()
    gw = HttpStripeGateway("sk_test_renewgate", transport=stripe_mock.transport())
    settings = Settings(
        require_auth=True,
        api_key="mcp_master",
        policy_path=PROJECT_ROOT / "policy" / "v1.1.0.json",
        db_path=tmp_path / "mcp_stripe.db",
        execution_mode="shadow",
        stripe_api_key="sk_test_renewgate",
    )
    requested = PAID_AT + timedelta(hours=120)
    app = create_app(settings, stripe_gateway=gw, clock=lambda: requested)

    with TestClient(app) as tc:
        mcp = RenewGateMCPServer(api_key="mcp_master", client=tc)

        # 1. Ingest customer usage via MCP tool
        ing = mcp.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {
                    "name": "ingest_usage_events",
                    "arguments": {
                        "synced_at": iso(requested - timedelta(minutes=2)),
                        "events": [
                            {
                                "event_id": "mcp_ev_1",
                                "customer_id": "cus_stripe_1",
                                "occurred_at": iso(PAID_AT + timedelta(hours=2)),
                            }
                        ],
                    },
                },
            }
        )
        assert ing is not None and ing["result"]["isError"] is False
        assert ing["result"]["structuredContent"]["inserted_count"] == 1

        # 2. Evaluate via Stripe through MCP without manually supplying usage count -> auto-resolved!
        ev = mcp.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {
                    "name": "evaluate_renewal_refund",
                    "arguments": {
                        "ticket_id": "tkt_ai_agent_1",
                        "stripe_invoice_id": "in_clean_1",
                        "requested_at": iso(requested),
                    },
                },
            }
        )
        assert ev is not None and ev["result"]["isError"] is False
        sc = ev["result"]["structuredContent"]
        assert sc["verdict"]["verdict"] == "AUTO_APPROVE"
        assert sc["execution_mode"] == "shadow"
        assert sc["reconciliation"]["actual_stripe_status"] == "not_executed"

        # 3a. Agent tries to supply its own billing/usage facts -> refused before any API call
        forged = mcp.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": {"name": "evaluate_renewal_refund", "arguments": base_payload(ticket_id="tkt_forged")},
            }
        )
        assert forged is not None and forged["result"]["isError"] is True
        assert "has_open_dispute" in forged["result"]["content"][0]["text"]

        # 3b. Naive timestamp -> fail-closed isError=True
        bad = mcp.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 14,
                "method": "tools/call",
                "params": {
                    "name": "evaluate_renewal_refund",
                    "arguments": {
                        "ticket_id": "tkt_naive",
                        "stripe_invoice_id": "in_clean_1",
                        "requested_at": "2026-11-07T12:00:00",
                    },
                },
            }
        )
        assert bad is not None and bad["result"]["isError"] is True

        # 4. Verify hash chain via MCP
        ver = mcp.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 13,
                "method": "tools/call",
                "params": {"name": "verify_audit_chain", "arguments": {}},
            }
        )
        assert ver is not None and ver["result"]["structuredContent"]["valid"] is True
        assert ver["result"]["structuredContent"]["rows_checked"] == 1
