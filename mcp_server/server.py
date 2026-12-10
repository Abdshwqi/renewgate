"""Stdio JSON-RPC 2.0 MCP server exposing RenewGate as a deterministic AI guardrail.

Run:
    python -m mcp_server

Environment:
    RENEWGATE_API_URL    FastAPI gateway URL (default: http://127.0.0.1:8000)
    RENEWGATE_API_KEY    Scoped tenant or master X-API-Key
    RENEWGATE_TENANT_ID  Optional X-Tenant-ID header (when using master key)
    RENEWGATE_MCP_REQUESTER_CUSTOMER_ID / RENEWGATE_MCP_REQUESTER_EMAIL
                         The signed-in customer this conversation belongs to, set by the host
                         that launches the server (one process per conversation). The agent can
                         never supply or change them. Without them, every evaluation goes to a
                         human, because RenewGate cannot tell who is asking.
"""

from __future__ import annotations

import json
import os
import sys
from typing import Any, TextIO

import httpx

DEFAULT_PROTOCOL_VERSION = "2024-11-05"
EVALUATE_ARGUMENT_KEYS: tuple[str, ...] = ("ticket_id", "stripe_invoice_id", "stripe_charge_id", "requested_at")

MCP_TOOLS: list[dict[str, Any]] = [
    {
        "name": "evaluate_renewal_refund",
        "description": (
            "Deterministically evaluate a subscription renewal refund request through RenewGate. "
            "Never approve or execute a refund outside this tool. Pass only the support ticket ID and "
            "the Stripe invoice and/or charge ID: billing, dispute and refund history are fetched from "
            "Stripe, the plan tier comes from Stripe, product usage comes from RenewGate's telemetry "
            "store, and the request time defaults to server time. The customer you are talking to is "
            "bound to this session by the host; a request for an invoice that belongs to someone else "
            "goes to a human. You cannot supply or override any of those facts."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "ticket_id": {"type": "string"},
                "stripe_invoice_id": {"type": "string"},
                "stripe_charge_id": {"type": "string"},
                "requested_at": {
                    "type": "string",
                    "description": (
                        "Optional timezone-aware ISO-8601 time the customer asked; must be within a few "
                        "minutes of server time. Omit to use server time."
                    ),
                },
            },
            "required": ["ticket_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "get_active_refund_policy",
        "description": (
            "Retrieve the tenant's active deterministic refund eligibility policy (window hours, "
            "allowed currencies, amount caps, usage limits, and plan-tier overrides)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
    {
        "name": "verify_audit_chain",
        "description": "Verify cryptographic hash-chain integrity of the tenant's append-only audit ledger.",
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
]


def _clean(value: str | None) -> str | None:
    if value is None or not value.strip():
        return None
    return value.strip()


class RenewGateMCPServer:
    """Stateless MCP JSON-RPC 2.0 dispatcher backed by the RenewGate HTTP API."""

    def __init__(
        self,
        *,
        api_url: str | None = None,
        api_key: str | None = None,
        tenant_id: str | None = None,
        requester_customer_id: str | None = None,
        requester_email: str | None = None,
        transport: httpx.BaseTransport | None = None,
        client: httpx.Client | None = None,
    ):
        self.api_url = (api_url or os.environ.get("RENEWGATE_API_URL") or "http://127.0.0.1:8000").rstrip("/")
        self.api_key = api_key if api_key is not None else os.environ.get("RENEWGATE_API_KEY")
        self.tenant_id = tenant_id if tenant_id is not None else os.environ.get("RENEWGATE_TENANT_ID")
        # Bound by the host per conversation, never taken from tool arguments.
        self.requester_customer_id = _clean(
            requester_customer_id
            if requester_customer_id is not None
            else os.environ.get("RENEWGATE_MCP_REQUESTER_CUSTOMER_ID")
        )
        self.requester_email = _clean(
            requester_email if requester_email is not None else os.environ.get("RENEWGATE_MCP_REQUESTER_EMAIL")
        )
        self._transport = transport
        self._client = client

    def _headers(self) -> dict[str, str]:
        headers: dict[str, str] = {}
        if self.api_key and self.api_key.strip():
            headers["X-API-Key"] = self.api_key.strip()
        if self.tenant_id and self.tenant_id.strip():
            headers["X-Tenant-ID"] = self.tenant_id.strip()
        return headers

    def _api_request(self, method: str, path: str, *, json_body: dict[str, Any] | None = None) -> tuple[int, Any]:
        if self._client is not None:
            resp = self._client.request(method, path, json=json_body, headers=self._headers())
        else:
            with httpx.Client(
                base_url=self.api_url,
                timeout=20.0,
                transport=self._transport,
            ) as client:
                resp = client.request(method, path, json=json_body, headers=self._headers())
        try:
            data = resp.json()
        except ValueError:
            data = {"raw": resp.text}
        return resp.status_code, data

    def _call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        try:
            if name == "get_active_refund_policy":
                status, data = self._api_request("GET", "/v1/policy")
            elif name == "verify_audit_chain":
                status, data = self._api_request("GET", "/v1/ledger/verify")
            elif name == "evaluate_renewal_refund":
                # Stripe-verified path only: the agent can never supply billing, usage or tier facts.
                rejected = sorted(k for k in arguments if k not in EVALUATE_ARGUMENT_KEYS)
                if rejected:
                    return {
                        "content": [
                            {
                                "type": "text",
                                "text": (
                                    f"evaluate_renewal_refund does not accept {rejected}: billing, dispute, "
                                    "refund history, plan tier and usage are fetched by RenewGate itself. "
                                    f"Allowed arguments: {list(EVALUATE_ARGUMENT_KEYS)}."
                                ),
                            }
                        ],
                        "isError": True,
                    }
                stripe_payload = {k: arguments[k] for k in EVALUATE_ARGUMENT_KEYS if k in arguments}
                if self.requester_customer_id:
                    stripe_payload["requester_customer_id"] = self.requester_customer_id
                if self.requester_email:
                    stripe_payload["requester_email"] = self.requester_email
                status, data = self._api_request("POST", "/v1/evaluate/stripe", json_body=stripe_payload)
            else:
                return {
                    "content": [{"type": "text", "text": f"Unknown tool: {name}"}],
                    "isError": True,
                }
        except httpx.HTTPError as exc:
            return {
                "content": [{"type": "text", "text": f"RenewGate gateway unreachable (fail-closed): {exc}"}],
                "isError": True,
            }

        is_err = status >= 400
        return {
            "content": [{"type": "text", "text": json.dumps(data, indent=2)}],
            "structuredContent": data if isinstance(data, dict) else {"items": data},
            "isError": is_err,
        }

    def handle_message(self, message: dict[str, Any]) -> dict[str, Any] | None:
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            return {
                "jsonrpc": "2.0",
                "id": message.get("id") if isinstance(message, dict) else None,
                "error": {"code": -32600, "message": "Invalid JSON-RPC 2.0 request"},
            }

        method = message.get("method")
        has_id = "id" in message
        req_id = message.get("id")

        # Notifications (no id) produce no response frame
        if not has_id:
            return None

        params = message.get("params") or {}
        if not isinstance(params, dict):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "params must be an object"},
            }

        if method == "initialize":
            requested_ver = params.get("protocolVersion")
            proto = requested_ver if isinstance(requested_ver, str) and requested_ver else DEFAULT_PROTOCOL_VERSION
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": proto,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "renewgate-mcp", "version": "0.3.0"},
                },
            }

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": MCP_TOOLS}}

        if method == "tools/call":
            tool_name = params.get("name")
            tool_args = params.get("arguments") or {}
            if not isinstance(tool_name, str) or not isinstance(tool_args, dict):
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": "tools/call requires string 'name' and object 'arguments'"},
                }
            return {"jsonrpc": "2.0", "id": req_id, "result": self._call_tool(tool_name, tool_args)}

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }

    def serve_stdio(self, stdin: TextIO = sys.stdin, stdout: TextIO = sys.stdout) -> None:
        for raw_line in stdin:
            line = raw_line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError as exc:
                err_resp = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": f"Parse error: {exc}"},
                }
                stdout.write(json.dumps(err_resp) + "\n")
                stdout.flush()
                continue

            resp = self.handle_message(msg)
            if resp is not None:
                stdout.write(json.dumps(resp) + "\n")
                stdout.flush()
