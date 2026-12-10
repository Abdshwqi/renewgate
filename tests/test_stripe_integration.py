"""Stripe REST gateway, shadow/live execution modes, and HMAC webhook verification."""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

import httpx
import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app
from engine.paths import DEFAULT_POLICY_PATH, PROJECT_ROOT
from integrations.stripe_gateway import HttpStripeGateway, StripeGatewayError
from tests.conftest import PAID_AT, iso


class MockStripeServer:
    """Deterministic in-memory Stripe REST v1 mock wired via httpx.MockTransport."""

    def __init__(self) -> None:
        self.paid_unix = int(PAID_AT.timestamp())
        self.invoices: dict[str, dict[str, Any]] = {
            "in_clean_1": {
                "id": "in_clean_1",
                "customer": "cus_stripe_1",
                "customer_email": "owner@example.com",
                "charge": "ch_clean_1",
                "billing_reason": "subscription_cycle",
                "paid": True,
                "status": "paid",
                "status_transitions": {"paid_at": self.paid_unix},
                "lines": {"data": [{"price": {"recurring": {"interval": "year"}}}]},
            }
        }
        self.charges: dict[str, dict[str, Any]] = {
            "ch_clean_1": {
                "id": "ch_clean_1",
                "customer": "cus_stripe_1",
                "invoice": "in_clean_1",
                "amount": 24000,
                "amount_refunded": 0,
                "currency": "eur",
                "paid": True,
                "status": "succeeded",
                "refunded": False,
                "disputed": False,
                "created": self.paid_unix,
            }
        }
        self.customer_history: list[dict[str, Any]] = []
        self.refunds_by_charge: dict[str, list[dict[str, Any]]] = {}
        self.disputes_by_charge: dict[str, list[dict[str, Any]]] = {}
        self.executed_refunds: list[dict[str, Any]] = []
        self.fail_next_refund: bool = False

    def transport(self) -> httpx.MockTransport:
        def handler(request: httpx.Request) -> httpx.Response:
            assert request.headers.get("Authorization") == "Bearer sk_test_renewgate"
            path = request.url.path

            if request.method == "GET" and path.startswith("/v1/invoices/"):
                inv_id = path.rsplit("/", 1)[-1]
                if inv_id not in self.invoices:
                    return httpx.Response(404, json={"error": {"message": "No such invoice"}})
                return httpx.Response(200, json=self.invoices[inv_id])

            if request.method == "GET" and path.startswith("/v1/charges/"):
                ch_id = path.rsplit("/", 1)[-1]
                if ch_id not in self.charges:
                    return httpx.Response(404, json={"error": {"message": "No such charge"}})
                return httpx.Response(200, json=self.charges[ch_id])

            if request.method == "GET" and path == "/v1/charges":
                all_charges = [self.charges["ch_clean_1"], *self.customer_history]
                return httpx.Response(200, json={"data": all_charges, "has_more": False})

            if request.method == "GET" and path == "/v1/refunds":
                ch_id = request.url.params.get("charge", "")
                return httpx.Response(200, json={"data": self.refunds_by_charge.get(ch_id, [])})

            if request.method == "GET" and path == "/v1/disputes":
                ch_id = request.url.params.get("charge", "")
                return httpx.Response(200, json={"data": self.disputes_by_charge.get(ch_id, [])})

            if request.method == "POST" and path == "/v1/refunds":
                if self.fail_next_refund:
                    self.fail_next_refund = False
                    return httpx.Response(503, json={"error": {"message": "Stripe temporarily unavailable"}})
                form = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
                idem_key = request.headers.get("Idempotency-Key")
                rec = {
                    "id": f"re_live_{len(self.executed_refunds) + 1}",
                    "status": "succeeded",
                    "idempotency_key": idem_key,
                    "form": form,
                }
                self.executed_refunds.append(rec)
                return httpx.Response(200, json={"id": rec["id"], "status": "succeeded"})

            return httpx.Response(500, json={"error": {"message": f"Unhandled route {request.method} {path}"}})

        return httpx.MockTransport(handler)


# 5 days (120h) after renewal -> approved under v1.1.0 annual tier (336h window, EUR cap 28000)
REQUESTED_AT = PAID_AT + timedelta(hours=120)
MASTER_KEY = "stripe_suite_master_key"


def _stripe_eval_payload(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "ticket_id": "tkt_stripe_001",
        "stripe_invoice_id": "in_clean_1",
        "requested_at": iso(REQUESTED_AT),
        # The ticket's requester, as the integration knows them: the invoice's own customer.
        "requester_customer_id": "cus_stripe_1",
    }
    payload.update(overrides)
    return {k: v for k, v in payload.items() if v is not None}


def _make_client(
    tmp_path: Path,
    server: MockStripeServer,
    *,
    mode: str = "decision_only",
    webhook_secret: str | None = "whsec_test_secret",
    now: datetime = REQUESTED_AT,
) -> TestClient:
    gw = HttpStripeGateway("sk_test_renewgate", transport=server.transport())
    settings = Settings(
        require_auth=True,
        api_key=MASTER_KEY,
        policy_path=PROJECT_ROOT / "policy" / "v1.1.0.json",
        db_path=tmp_path / f"rg_{mode}.db",
        execution_mode=mode,
        stripe_api_key="sk_test_renewgate",
        stripe_webhook_secret=webhook_secret,
    )
    return TestClient(
        create_app(settings, stripe_gateway=gw, clock=lambda: now),
        headers={"X-API-Key": MASTER_KEY},
    )


def _sync_usage(
    client: TestClient,
    *,
    events: int = 4,
    synced_at: datetime = REQUESTED_AT - timedelta(minutes=3),
    customer_id: str = "cus_stripe_1",
) -> None:
    """Server-side telemetry: the only usage source for Stripe-verified evaluations."""
    r = client.post(
        "/v1/usage/events",
        json={
            "customer_id": customer_id,
            "synced_at": iso(synced_at),
            "events": [
                {
                    "event_id": f"ev_{customer_id}_{i}",
                    "customer_id": customer_id,
                    "occurred_at": iso(PAID_AT + timedelta(hours=1 + i)),
                }
                for i in range(events)
            ],
        },
    )
    assert r.status_code == 201, r.text


def test_stripe_fetch_context_detects_annual_tier_and_evaluates_decision_only(tmp_path: Path):
    server = MockStripeServer()
    with _make_client(tmp_path, server, mode="decision_only") as client:
        _sync_usage(client)
        health = client.get("/healthz").json()
        assert health["execution_mode"] == "decision_only"
        assert health["stripe_configured"] is True

        r = client.post("/v1/evaluate/stripe", json=_stripe_eval_payload())
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["verdict"]["verdict"] == "AUTO_APPROVE"
        assert body["execution_mode"] == "decision_only"
        assert body["billing_context"]["detected_plan_tier"] == "annual"
        assert body["billing_context"]["currency"] == "eur"
        assert body["billing_context"]["amount_cents"] == 24000
        assert body["reconciliation"] is None
        assert server.executed_refunds == []


def test_stripe_shadow_mode_records_not_executed_idempotently(tmp_path: Path):
    server = MockStripeServer()
    with _make_client(tmp_path, server, mode="shadow") as client:
        _sync_usage(client)
        r1 = client.post("/v1/evaluate/stripe", json=_stripe_eval_payload())
        assert r1.status_code == 200, r1.text
        b1 = r1.json()
        assert b1["verdict"]["verdict"] == "AUTO_APPROVE"
        assert b1["execution_mode"] == "shadow"
        assert b1["reconciliation"]["actual_stripe_status"] == "not_executed"
        assert b1["reconciliation"]["stripe_refund_id"] is None
        assert server.executed_refunds == []

        # Idempotent replay creates no second reconciliation or ledger row
        r2 = client.post("/v1/evaluate/stripe", json=_stripe_eval_payload())
        assert r2.status_code == 200
        assert r2.json()["reconciliation"]["id"] == b1["reconciliation"]["id"]
        recs = client.get(f"/v1/reconcile/{b1['verdict']['decision_id']}").json()
        assert len(recs) == 1


def test_stripe_live_mode_executes_refund_once_with_idempotency_key(tmp_path: Path):
    server = MockStripeServer()
    with _make_client(tmp_path, server, mode="live") as client:
        _sync_usage(client)
        r1 = client.post("/v1/evaluate/stripe", json=_stripe_eval_payload())
        assert r1.status_code == 200, r1.text
        b1 = r1.json()
        decision_id = b1["verdict"]["decision_id"]
        assert b1["verdict"]["verdict"] == "AUTO_APPROVE"
        assert b1["reconciliation"]["stripe_refund_id"] == "re_live_1"
        assert b1["reconciliation"]["actual_stripe_status"] == "succeeded"

        assert len(server.executed_refunds) == 1
        call = server.executed_refunds[0]
        assert call["idempotency_key"] == f"renewgate_{decision_id}"
        assert call["form"]["charge"] == "ch_clean_1"
        assert call["form"]["amount"] == "24000"
        assert call["form"]["metadata[renewgate_decision_id]"] == decision_id

        # Duplicate request replays stored reconciliation without calling Stripe refund API again
        r2 = client.post("/v1/evaluate/stripe", json=_stripe_eval_payload())
        assert r2.status_code == 200
        assert len(server.executed_refunds) == 1
        assert r2.json()["reconciliation"]["stripe_refund_id"] == "re_live_1"


def test_stripe_live_mode_never_executes_on_deny_or_escalate(tmp_path: Path):
    server = MockStripeServer()
    server.disputes_by_charge["ch_clean_1"] = [{"id": "dp_1", "status": "needs_response"}]
    with _make_client(tmp_path, server, mode="live") as client:
        r = client.post("/v1/evaluate/stripe", json=_stripe_eval_payload())
        assert r.status_code == 200
        body = r.json()
        assert body["verdict"]["verdict"] == "ESCALATE_TO_HUMAN"
        assert body["reconciliation"] is None
        assert server.executed_refunds == []


def test_stripe_live_mode_recovers_cleanly_on_retry_after_transient_503(tmp_path: Path):
    server = MockStripeServer()
    server.fail_next_refund = True
    with _make_client(tmp_path, server, mode="live") as client:
        _sync_usage(client)
        r_fail = client.post("/v1/evaluate/stripe", json=_stripe_eval_payload())
        assert r_fail.status_code == 502
        decision_id = r_fail.json()["detail"]["decision_id"]
        assert client.app.state.ledger.row_count() == 1
        assert client.get(f"/v1/reconcile/{decision_id}").json() == []

        # Retry succeeds, reuses exact decision_id, writes no second ledger row, records refund
        r_ok = client.post("/v1/evaluate/stripe", json=_stripe_eval_payload())
        assert r_ok.status_code == 200
        assert r_ok.json()["verdict"]["decision_id"] == decision_id
        assert client.app.state.ledger.row_count() == 1
        assert r_ok.json()["reconciliation"]["stripe_refund_id"] == "re_live_1"


def test_stripe_fail_closed_on_unpaid_invoice_or_missing_reference(tmp_path: Path):
    server = MockStripeServer()
    server.invoices["in_clean_1"]["paid"] = False
    server.invoices["in_clean_1"]["status"] = "open"
    with _make_client(tmp_path, server, mode="live") as client:
        r = client.post("/v1/evaluate/stripe", json=_stripe_eval_payload())
        assert r.status_code == 502
        assert client.app.state.ledger.row_count() == 0

        # Neither stripe_invoice_id nor stripe_charge_id -> 422
        bad = _stripe_eval_payload(stripe_invoice_id=None)
        assert client.post("/v1/evaluate/stripe", json=bad).status_code == 422


def test_stripe_unconfigured_returns_503(tmp_path: Path):
    settings = Settings(False, None, DEFAULT_POLICY_PATH, tmp_path / "no_stripe.db")
    with TestClient(create_app(settings, clock=lambda: REQUESTED_AT)) as client:
        r = client.post("/v1/evaluate/stripe", json=_stripe_eval_payload())
        assert r.status_code == 503


def _sign_webhook(body_bytes: bytes, secret: str, ts: int | None = None) -> str:
    timestamp = int(time.time()) if ts is None else ts
    signed = f"{timestamp}.{body_bytes.decode('utf-8')}".encode("utf-8")
    digest = hmac.new(secret.encode("utf-8"), signed, hashlib.sha256).hexdigest()
    return f"t={timestamp},v1={digest}"


def test_stripe_webhook_hmac_verification_and_idempotent_reconciliation(tmp_path: Path):
    server = MockStripeServer()
    secret = "whsec_renewgate_prod"
    with _make_client(tmp_path, server, mode="decision_only", webhook_secret=secret) as client:
        _sync_usage(client)
        eval_resp = client.post("/v1/evaluate/stripe", json=_stripe_eval_payload()).json()
        decision_id = eval_resp["verdict"]["decision_id"]

        event_payload = json.dumps(
            {
                "id": "evt_1",
                "type": "refund.updated",
                "data": {
                    "object": {
                        "id": "re_wh_99",
                        "status": "succeeded",
                        "metadata": {"renewgate_decision_id": decision_id},
                    }
                },
            }
        ).encode("utf-8")

        # Missing signature -> 400
        assert client.post("/v1/webhooks/stripe", content=event_payload).status_code == 400
        # Bad signature -> 400
        assert (
            client.post(
                "/v1/webhooks/stripe",
                content=event_payload,
                headers={"Stripe-Signature": f"t={int(time.time())},v1=deadbeef"},
            ).status_code
            == 400
        )
        # Replay outside 300s tolerance -> 400
        stale_sig = _sign_webhook(event_payload, secret, ts=int(time.time()) - 1000)
        assert (
            client.post(
                "/v1/webhooks/stripe",
                content=event_payload,
                headers={"Stripe-Signature": stale_sig},
            ).status_code
            == 400
        )

        # Valid signed webhook -> 200 & reconciliation appended
        valid_sig = _sign_webhook(event_payload, secret)
        ok = client.post(
            "/v1/webhooks/stripe",
            content=event_payload,
            headers={"Stripe-Signature": valid_sig},
        )
        assert ok.status_code == 200, ok.text
        assert ok.json()["reconciled"] is True
        assert ok.json()["decision_ids"] == [decision_id]

        # Duplicate webhook delivery does not append a duplicate reconciliation row
        dup = client.post(
            "/v1/webhooks/stripe",
            content=event_payload,
            headers={"Stripe-Signature": _sign_webhook(event_payload, secret)},
        )
        assert dup.status_code == 200
        assert dup.json()["reconciled"] is False
        history = client.get(f"/v1/reconcile/{decision_id}").json()
        assert len(history) == 1
        assert history[0]["stripe_refund_id"] == "re_wh_99"


def test_stripe_gateway_charge_only_lookup_and_12m_history():
    server = MockStripeServer()
    server.customer_history = [
        {"id": "ch_old_1", "refunded": True, "amount_refunded": 1900},
        {"id": "ch_old_2", "refunded": False, "amount_refunded": 0},
    ]
    gw = HttpStripeGateway("sk_test_renewgate", transport=server.transport())
    ctx = gw.fetch_billing_context(
        stripe_charge_id="ch_clean_1",
        reference_time=datetime(2026, 11, 10, 12, 0, tzinfo=timezone.utc),
    )
    assert ctx.stripe_invoice_id == "in_clean_1"
    assert ctx.prior_refunds_last_12m == 1
    assert ctx.prior_refund_in_cycle is False

    with pytest.raises(StripeGatewayError):
        HttpStripeGateway("")


# --------------------------------------------------------------------------- #
# Hardening: executable decisions only use server-verified facts
# --------------------------------------------------------------------------- #
def test_evaluate_endpoint_never_executes_caller_supplied_facts_in_live_mode(tmp_path: Path):
    from tests.conftest import base_payload

    server = MockStripeServer()
    with _make_client(tmp_path, server, mode="live") as client:
        # Fabricated "clean" facts for a real charge: approved as advice, never executed.
        fabricated = base_payload(stripe_charge_id="ch_clean_1", amount_cents=9999)
        r = client.post("/v1/evaluate", json=fabricated)
        assert r.status_code == 200, r.text
        assert r.json()["verdict"] == "AUTO_APPROVE"
        assert r.headers["X-RenewGate-Execution"] == "decision-only"
        assert server.executed_refunds == []
        assert client.get(f"/v1/reconcile/{r.json()['decision_id']}").json() == []


def test_stripe_rejects_caller_supplied_usage_signals(tmp_path: Path):
    server = MockStripeServer()
    with _make_client(tmp_path, server, mode="live") as client:
        for extra in (
            {"post_renewal_usage_events": 0},
            {"usage_synced_at": iso(REQUESTED_AT)},
            {"post_renewal_usage_events": 0, "usage_synced_at": iso(REQUESTED_AT)},
        ):
            r = client.post("/v1/evaluate/stripe", json=_stripe_eval_payload(**extra))
            assert r.status_code == 422, r.text
            assert "telemetry store" in r.text
        assert client.app.state.ledger.row_count() == 0
        assert server.executed_refunds == []


def test_stripe_without_synced_usage_escalates_and_never_executes(tmp_path: Path):
    server = MockStripeServer()
    with _make_client(tmp_path, server, mode="live") as client:
        r = client.post("/v1/evaluate/stripe", json=_stripe_eval_payload())
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["verdict"]["verdict"] == "ESCALATE_TO_HUMAN"
        assert body["verdict"]["missing_signals"] == ["post_renewal_usage_events", "usage_synced_at"]
        assert server.executed_refunds == []


def test_stripe_plan_tier_comes_from_stripe_only(tmp_path: Path):
    server = MockStripeServer()
    # The customer is really on a MONTHLY plan (72h window); 120h after renewal must not auto-approve.
    server.invoices["in_clean_1"]["lines"] = {"data": [{"price": {"recurring": {"interval": "month"}}}]}
    with _make_client(tmp_path, server, mode="live") as client:
        _sync_usage(client, events=0)
        claimed_annual = client.post("/v1/evaluate/stripe", json=_stripe_eval_payload(plan_tier="annual"))
        assert claimed_annual.status_code == 409, claimed_annual.text
        assert "monthly" in claimed_annual.text
        assert client.app.state.ledger.row_count() == 0

        honest = client.post("/v1/evaluate/stripe", json=_stripe_eval_payload(plan_tier="monthly"))
        assert honest.status_code == 200, honest.text
        assert honest.json()["verdict"]["verdict"] == "AUTO_DENY"

        unclaimed = client.post("/v1/evaluate/stripe", json=_stripe_eval_payload(ticket_id="tkt_stripe_002"))
        assert unclaimed.status_code == 200
        triggered = {r["rule_code"] for r in unclaimed.json()["verdict"]["rule_results"] if r["triggered"]}
        assert "RENEWAL_WINDOW_EXCEEDED" in triggered
        assert server.executed_refunds == []


def test_stripe_requested_at_cannot_be_backdated_into_the_window(tmp_path: Path):
    server = MockStripeServer()
    # Server time: 400h after renewal, past even the annual 336h window.
    now = PAID_AT + timedelta(hours=400)
    with _make_client(tmp_path, server, mode="live", now=now) as client:
        _sync_usage(client, events=0, synced_at=now - timedelta(minutes=1))

        # Backdated / delayed webhook (> 15m old): recorded in the audit ledger as ESCALATE_TO_HUMAN
        # via Tier-1 TIMESTAMP_ANOMALY (never dropped on the floor, never auto-refunded).
        backdated = client.post(
            "/v1/evaluate/stripe", json=_stripe_eval_payload(requested_at=iso(PAID_AT + timedelta(hours=1)))
        )
        assert backdated.status_code == 200, backdated.text
        b_body = backdated.json()
        assert b_body["verdict"]["verdict"] == "ESCALATE_TO_HUMAN"
        b_rules = {r["rule_code"] for r in b_body["verdict"]["rule_results"] if r["triggered"]}
        assert "TIMESTAMP_ANOMALY" in b_rules
        assert b_body["reconciliation"] is None
        assert client.app.state.ledger.row_count() == 1

        # Idempotent retry of the same delayed webhook writes no second row
        backdated_retry = client.post(
            "/v1/evaluate/stripe", json=_stripe_eval_payload(requested_at=iso(PAID_AT + timedelta(hours=1)))
        )
        assert backdated_retry.status_code == 200
        assert backdated_retry.json()["verdict"]["decision_id"] == b_body["verdict"]["decision_id"]
        assert client.app.state.ledger.row_count() == 1

        future = client.post(
            "/v1/evaluate/stripe", json=_stripe_eval_payload(requested_at=iso(now + timedelta(minutes=10)))
        )
        assert future.status_code == 422, future.text
        assert client.app.state.ledger.row_count() == 1

        # Omitted -> server time is used, so the window check sees the real 400h delay.
        server_time = client.post(
            "/v1/evaluate/stripe", json=_stripe_eval_payload(ticket_id="tkt_srv_time", requested_at=None)
        )
        assert server_time.status_code == 200, server_time.text
        assert server_time.json()["verdict"]["verdict"] == "AUTO_DENY"

        # A claim within the allowed skew is accepted as-is (keeps retries idempotent).
        recent = client.post(
            "/v1/evaluate/stripe",
            json=_stripe_eval_payload(ticket_id="tkt_recent", requested_at=iso(now - timedelta(minutes=5))),
        )
        assert recent.status_code == 200, recent.text
        assert server.executed_refunds == []


# --------------------------------------------------------------------------- #
# Only this invoice's own renewal payment is decided automatically
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("billing_reason", ["subscription_create", "subscription_update", "manual", None])
def test_stripe_non_renewal_invoice_escalates_and_never_executes(tmp_path: Path, billing_reason):
    server = MockStripeServer()
    if billing_reason is None:
        del server.invoices["in_clean_1"]["billing_reason"]
    else:
        server.invoices["in_clean_1"]["billing_reason"] = billing_reason
    with _make_client(tmp_path, server, mode="live") as client:
        _sync_usage(client)
        r = client.post("/v1/evaluate/stripe", json=_stripe_eval_payload())
        assert r.status_code == 200, r.text
        verdict = r.json()["verdict"]
        assert verdict["verdict"] == "ESCALATE_TO_HUMAN"
        fired = {x["rule_code"]: x["reason"] for x in verdict["rule_results"] if x["triggered"]}
        assert set(fired) == {"NOT_A_RENEWAL_INVOICE"}
        assert (billing_reason or "not_reported") in fired["NOT_A_RENEWAL_INVOICE"]
        assert server.executed_refunds == []
        queue = client.get("/v1/decisions", params={"verdict": "ESCALATE_TO_HUMAN"}).json()
        assert [d["ticket_id"] for d in queue] == ["tkt_stripe_001"]


def test_stripe_rejects_a_charge_paid_against_another_invoice(tmp_path: Path):
    server = MockStripeServer()
    del server.invoices["in_clean_1"]["charge"]  # an invoice that does not name its charge
    server.charges["ch_other"] = {**server.charges["ch_clean_1"], "id": "ch_other", "invoice": "in_other"}
    with _make_client(tmp_path, server, mode="live") as client:
        _sync_usage(client)
        r = client.post("/v1/evaluate/stripe", json=_stripe_eval_payload(stripe_charge_id="ch_other"))
        assert r.status_code == 502
        assert "does not belong to invoice" in r.json()["detail"]
        assert server.executed_refunds == []
        assert client.get("/v1/decisions").json() == []


def test_stripe_rejects_a_charge_from_another_customer(tmp_path: Path):
    server = MockStripeServer()
    server.charges["ch_clean_1"]["customer"] = "cus_someone_else"
    with _make_client(tmp_path, server, mode="live") as client:
        _sync_usage(client)
        r = client.post("/v1/evaluate/stripe", json=_stripe_eval_payload())
        assert r.status_code == 502
        assert "does not match invoice customer" in r.json()["detail"]
        assert server.executed_refunds == []


def test_seed_stripe_test_invoice_emits_subscription_cycle_renewal_invoice():
    from scripts.seed_stripe_test_invoice import seed_paid_renewal_invoice

    calls: list[tuple[str, str]] = []
    poll_count = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal poll_count
        path = request.url.path
        calls.append((request.method, path))
        if request.method == "POST" and path == "/v1/test_helpers/test_clocks":
            return httpx.Response(200, json={"id": "clock_test_1", "status": "ready"})
        if request.method == "POST" and path == "/v1/customers":
            return httpx.Response(200, json={"id": "cus_seeded_1"})
        if request.method == "POST" and path == "/v1/payment_methods/pm_card_visa/attach":
            return httpx.Response(200, json={"id": "pm_visa_1"})
        if request.method == "POST" and path == "/v1/customers/cus_seeded_1":
            return httpx.Response(200, json={"id": "cus_seeded_1"})
        if request.method == "POST" and path == "/v1/products":
            return httpx.Response(200, json={"id": "prod_seeded_1"})
        if request.method == "POST" and path == "/v1/prices":
            return httpx.Response(200, json={"id": "price_seeded_1"})
        if request.method == "POST" and path == "/v1/subscriptions":
            return httpx.Response(200, json={"id": "sub_seeded_1"})
        if request.method == "POST" and path == "/v1/test_helpers/test_clocks/clock_test_1/advance":
            return httpx.Response(200, json={"id": "clock_test_1", "status": "advancing"})
        if request.method == "GET" and path == "/v1/test_helpers/test_clocks/clock_test_1":
            poll_count += 1
            st = "advancing" if poll_count == 1 else "ready"
            return httpx.Response(200, json={"id": "clock_test_1", "status": st})
        if request.method == "GET" and path == "/v1/invoices":
            return httpx.Response(
                200,
                json={
                    "data": [
                        {
                            "id": "in_cycle_renewal_1",
                            "billing_reason": "subscription_cycle",
                            "status": "draft",
                            "charge": None,
                        },
                        {
                            "id": "in_initial_1",
                            "billing_reason": "subscription_create",
                            "status": "paid",
                            "charge": "ch_initial_1",
                        },
                    ]
                },
            )
        if request.method == "POST" and path == "/v1/invoices/in_cycle_renewal_1/finalize":
            return httpx.Response(
                200,
                json={
                    "id": "in_cycle_renewal_1",
                    "billing_reason": "subscription_cycle",
                    "status": "open",
                    "charge": None,
                },
            )
        if request.method == "POST" and path == "/v1/invoices/in_cycle_renewal_1/pay":
            return httpx.Response(
                200,
                json={
                    "id": "in_cycle_renewal_1",
                    "billing_reason": "subscription_cycle",
                    "status": "paid",
                    "charge": "ch_cycle_renewal_1",
                },
            )
        return httpx.Response(404, json={"error": {"message": f"unexpected {request.method} {path}"}})

    with httpx.Client(base_url="https://api.stripe.com", transport=httpx.MockTransport(handler)) as client:
        seeded = seed_paid_renewal_invoice(
            client,
            now=datetime(2026, 12, 10, 18, 0, tzinfo=timezone.utc),
            poll_interval_seconds=0,
        )

    assert seeded["stripe_invoice_id"] == "in_cycle_renewal_1"
    assert seeded["stripe_charge_id"] == "ch_cycle_renewal_1"
    assert seeded["billing_reason"] == "subscription_cycle"
    assert seeded["status"] == "paid"
    assert poll_count == 2

