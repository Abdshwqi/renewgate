"""A refund is decided automatically only for the invoice's own customer.

The integration (helpdesk, or the host that launches the MCP server) says who opened the
ticket; RenewGate compares that with the customer Stripe reports for the invoice and sends
anything else to a human (REQUESTER_NOT_VERIFIED), without returning the other customer's
billing details.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from engine.evaluator import evaluate, match_requester, to_engine_input
from mcp_server.server import RenewGateMCPServer
from tests.conftest import make_request
from tests.test_stripe_integration import MockStripeServer, _make_client, _stripe_eval_payload, _sync_usage

OWNER = "cus_stripe_1"
OWNER_EMAIL = "owner@example.com"  # the mock invoice's customer_email


def triggered(verdict) -> set[str]:
    return {r["rule_code"] for r in verdict["rule_results"] if r["triggered"]}


# --------------------------------------------------------------------------- #
# Engine
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize(
    ("customer_id", "email", "stripe_email", "expected"),
    [
        (OWNER, None, OWNER_EMAIL, "customer_id"),
        (None, "Owner@Example.COM ", OWNER_EMAIL, "email"),
        (OWNER, OWNER_EMAIL, OWNER_EMAIL, "customer_id"),
        ("cus_someone_else", None, OWNER_EMAIL, "mismatch"),
        (None, "someone@example.com", OWNER_EMAIL, "mismatch"),
        (OWNER, "someone@example.com", OWNER_EMAIL, "mismatch"),  # every identifier must match
        (None, OWNER_EMAIL, None, "mismatch"),  # Stripe has no email to compare with
        (None, None, OWNER_EMAIL, "not_provided"),
    ],
)
def test_match_requester(customer_id, email, stripe_email, expected):
    assert (
        match_requester(
            requester_customer_id=customer_id,
            requester_email=email,
            invoice_customer_id=OWNER,
            invoice_customer_email=stripe_email,
        )
        == expected
    )


@pytest.mark.parametrize("outcome", ["mismatch", "not_provided"])
def test_unverified_requester_escalates_before_any_deny(policy, outcome):
    # Outside the window and already refunded: still a human decision, so a stranger never
    # gets an automatic answer about someone else's renewal.
    request = make_request(requested_at="2026-11-20T12:00:00Z", prior_refund_in_cycle=True)
    v = evaluate(to_engine_input(request, requester_match=outcome), policy)
    assert v.verdict == "ESCALATE_TO_HUMAN"
    assert "REQUESTER_NOT_VERIFIED" in {r.rule_code for r in v.rule_results if r.triggered}


@pytest.mark.parametrize("outcome", ["customer_id", "email", None])
def test_verified_or_advisory_requester_does_not_trigger(policy, outcome):
    v = evaluate(to_engine_input(make_request(), requester_match=outcome), policy)
    assert v.verdict == "AUTO_APPROVE"


# --------------------------------------------------------------------------- #
# /v1/evaluate/stripe in live mode
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize(
    "requester",
    [
        {"requester_customer_id": None},
        {"requester_customer_id": "cus_attacker"},
        {"requester_customer_id": None, "requester_email": "attacker@example.com"},
    ],
    ids=["no-identity", "other-customer-id", "other-email"],
)
def test_live_refund_needs_the_invoice_owner(tmp_path: Path, requester):
    server = MockStripeServer()
    with _make_client(tmp_path, server, mode="live") as client:
        _sync_usage(client)
        r = client.post("/v1/evaluate/stripe", json=_stripe_eval_payload(**requester))
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["verdict"]["verdict"] == "ESCALATE_TO_HUMAN"
        assert triggered(body["verdict"]) == {"REQUESTER_NOT_VERIFIED"}
        assert body["reconciliation"] is None
        assert body["billing_context"] is None  # no other customer's billing details
        assert server.executed_refunds == []


@pytest.mark.parametrize(
    "requester",
    [
        {"requester_customer_id": OWNER},
        {"requester_customer_id": None, "requester_email": "OWNER@example.com"},
    ],
    ids=["customer-id", "email"],
)
def test_live_refund_for_the_invoice_owner(tmp_path: Path, requester):
    server = MockStripeServer()
    with _make_client(tmp_path, server, mode="live") as client:
        _sync_usage(client)
        body = client.post("/v1/evaluate/stripe", json=_stripe_eval_payload(**requester)).json()
        assert body["verdict"]["verdict"] == "AUTO_APPROVE"
        assert body["reconciliation"]["actual_stripe_status"] == "succeeded"
        assert body["billing_context"]["customer_id"] == OWNER
        assert len(server.executed_refunds) == 1


def test_plan_tier_conflict_does_not_reveal_another_customers_tier(tmp_path: Path):
    with _make_client(tmp_path, MockStripeServer()) as client:
        stranger = client.post(
            "/v1/evaluate/stripe",
            json=_stripe_eval_payload(requester_customer_id="cus_attacker", plan_tier="monthly"),
        )
        assert stranger.status_code == 409
        assert "annual" not in stranger.json()["detail"]
        owner = client.post("/v1/evaluate/stripe", json=_stripe_eval_payload(plan_tier="monthly"))
        assert owner.status_code == 409
        assert "'annual'" in owner.json()["detail"]


@pytest.mark.parametrize("bad", ["not-an-email", "a@b", "x" * 250 + "@example.com"])
def test_malformed_requester_email_is_rejected(tmp_path: Path, bad):
    with _make_client(tmp_path, MockStripeServer()) as client:
        r = client.post("/v1/evaluate/stripe", json=_stripe_eval_payload(requester_email=bad))
        assert r.status_code == 422


def test_requester_identity_is_not_stored_in_the_ledger(tmp_path: Path):
    with _make_client(tmp_path, MockStripeServer()) as client:
        _sync_usage(client)
        client.post(
            "/v1/evaluate/stripe",
            json=_stripe_eval_payload(requester_customer_id=None, requester_email=OWNER_EMAIL),
        )
        snapshot = client.app.state.ledger.export_tenant_snapshot()
        stored = snapshot["decisions"][0]["usage_snapshot_json"]
        assert '"requester_match":"email"' in stored
        assert OWNER_EMAIL not in stored


# --------------------------------------------------------------------------- #
# Helpdesk
# --------------------------------------------------------------------------- #
def test_helpdesk_ticket_for_someone_elses_invoice_goes_to_a_human(tmp_path: Path):
    server = MockStripeServer()
    with _make_client(tmp_path, server, mode="live") as client:
        _sync_usage(client)
        r = client.post(
            "/v1/integrations/helpdesk/evaluate",
            json={
                "provider": "zendesk",
                "ticket_id": "zd_stranger",
                "customer_id": "cus_attacker",
                "stripe_invoice_id": "in_clean_1",
                "requested_at": _stripe_eval_payload()["requested_at"],
            },
        )
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["verdict"]["verdict"] == "ESCALATE_TO_HUMAN"
        assert body["recommended_ticket_status"] == "open"
        assert body["suggested_customer_reply"] is None
        assert server.executed_refunds == []

        by_email = client.post(
            "/v1/integrations/helpdesk/evaluate",
            json={
                "provider": "zendesk",
                "ticket_id": "zd_owner",
                "requester_email": OWNER_EMAIL,
                "stripe_invoice_id": "in_clean_1",
                "requested_at": _stripe_eval_payload()["requested_at"],
            },
        ).json()
        assert by_email["verdict"]["verdict"] == "AUTO_APPROVE"
        assert len(server.executed_refunds) == 1


# --------------------------------------------------------------------------- #
# MCP: the host binds the requester; the agent cannot
# --------------------------------------------------------------------------- #
def _mcp_evaluate(mcp: RenewGateMCPServer, **arguments):
    response = mcp.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "evaluate_renewal_refund", "arguments": arguments},
        }
    )
    assert response is not None
    return response["result"]


def test_mcp_uses_the_host_bound_requester_only(tmp_path: Path, monkeypatch):
    monkeypatch.delenv("RENEWGATE_MCP_REQUESTER_CUSTOMER_ID", raising=False)
    monkeypatch.delenv("RENEWGATE_MCP_REQUESTER_EMAIL", raising=False)
    server = MockStripeServer()
    args = {"ticket_id": "tkt_mcp", "stripe_invoice_id": "in_clean_1",
            "requested_at": _stripe_eval_payload()["requested_at"]}
    with _make_client(tmp_path, server, mode="live") as client:
        _sync_usage(client)

        unbound = RenewGateMCPServer(api_key="", client=client, requester_customer_id="")
        result = _mcp_evaluate(unbound, **args)
        assert result["structuredContent"]["verdict"]["verdict"] == "ESCALATE_TO_HUMAN"
        assert server.executed_refunds == []

        # The agent cannot name a requester itself.
        forged = _mcp_evaluate(unbound, **args, requester_customer_id=OWNER)
        assert forged["isError"] is True and "requester_customer_id" in forged["content"][0]["text"]

        monkeypatch.setenv("RENEWGATE_MCP_REQUESTER_EMAIL", OWNER_EMAIL)
        bound = RenewGateMCPServer(api_key="", client=client)
        result = _mcp_evaluate(bound, **{**args, "ticket_id": "tkt_mcp_bound"})
        assert result["structuredContent"]["verdict"]["verdict"] == "AUTO_APPROVE"
        assert len(server.executed_refunds) == 1
