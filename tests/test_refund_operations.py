"""One RenewGate refund per Stripe charge: refund operations.

Covers the commercial readiness review's F1 (concurrent tickets for one charge each made
their own Stripe call) and F2 (a refund created at Stripe whose response was lost was never
reconciled). Stripe is mocked with its documented refund rules; no network, test data only.
"""

from __future__ import annotations

import json
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qs

import httpx
import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import REFUND_ATTEMPT_STALE_AFTER, create_app
from engine.evaluator import evaluate, to_engine_input, with_charge_refund_operation
from engine.models import EngineInput, PolicyConfig, ReconciliationRequest
from engine.paths import PROJECT_ROOT
from integrations.stripe_gateway import HttpStripeGateway, StripeGatewayError, StripeRequestRejected
from ledger import Ledger, PostgresLedger, RefundOperationConflict
from tests.conftest import iso, make_request
from tests.test_postgres_ledger import _PgEmulatedConn
from tests.test_stripe_integration import (
    MASTER_KEY,
    REQUESTED_AT,
    MockStripeServer,
    _sign_webhook,
    _sync_usage,
)

WEBHOOK_SECRET = "whsec_refund_operations_test"


class StripeWithRefundRules(MockStripeServer):
    """MockStripeServer plus Stripe's refund rules.

    * an Idempotency-Key seen before returns the original refund (until the keys expire);
    * a charge cannot be refunded beyond its amount (HTTP 400, nothing created);
    * created refunds carry their metadata and show on the charge and in GET /v1/refunds.
    """

    def __init__(self) -> None:
        super().__init__()
        self.lock = threading.Lock()
        self.by_key: dict[str, dict[str, Any]] = {}
        self.refund_posts: list[str | None] = []  # every POST /v1/refunds that reached Stripe
        self.refunds_created: list[dict[str, Any]] = []
        self.lose_next_response = False
        self.reject_next_refund: str | None = None
        self.hold_refunds = threading.Event()  # set: POST /v1/refunds waits for `release`
        self.release = threading.Event()
        self.refund_in_flight = threading.Event()

    def expire_idempotency_keys(self) -> None:
        """Stripe prunes idempotency keys after about 24 hours."""
        with self.lock:
            self.by_key.clear()

    def transport(self) -> httpx.MockTransport:
        inner = super().transport()

        def handler(request: httpx.Request) -> httpx.Response:
            if request.method != "POST" or request.url.path != "/v1/refunds":
                return inner.handle_request(request)
            if self.hold_refunds.is_set():
                self.refund_in_flight.set()
                assert self.release.wait(timeout=10), "test never released the held refund"
            form = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
            key = request.headers.get("Idempotency-Key")
            with self.lock:
                self.refund_posts.append(key)
                if self.reject_next_refund is not None:
                    message, self.reject_next_refund = self.reject_next_refund, None
                    return httpx.Response(400, json={"error": {"code": "invalid_request", "message": message}})
                if key in self.by_key:
                    refund = self.by_key[key]
                else:
                    charge = self.charges[form["charge"]]
                    amount = int(form["amount"])
                    if charge["amount_refunded"] + amount > charge["amount"]:
                        return httpx.Response(
                            400,
                            json={"error": {"code": "charge_already_refunded", "message": "Charge already refunded"}},
                        )
                    refund = {
                        "id": f"re_{len(self.refunds_created) + 1}",
                        "object": "refund",
                        "status": "succeeded",
                        "amount": amount,
                        "charge": charge["id"],
                        "created": int(REQUESTED_AT.timestamp()),
                        "metadata": {
                            "renewgate_decision_id": form.get("metadata[renewgate_decision_id]"),
                            "renewgate_ticket_id": form.get("metadata[renewgate_ticket_id]"),
                        },
                    }
                    charge["amount_refunded"] += amount
                    charge["refunded"] = charge["amount_refunded"] >= charge["amount"]
                    self.refunds_by_charge.setdefault(charge["id"], []).append(refund)
                    self.refunds_created.append(refund)
                    if key is not None:
                        self.by_key[key] = refund
                if self.lose_next_response:
                    self.lose_next_response = False
                    raise httpx.ReadTimeout("response lost after Stripe created the refund", request=request)
            return httpx.Response(200, json={"id": refund["id"], "status": refund["status"]})

        return httpx.MockTransport(handler)


class Clock:
    def __init__(self, now: datetime) -> None:
        self.now = now

    def __call__(self) -> datetime:
        return self.now


def _client(
    tmp_path: Path,
    stripe: StripeWithRefundRules,
    *,
    mode: str = "live",
    clock: Callable[[], datetime] | None = None,
) -> TestClient:
    settings = Settings(
        require_auth=True,
        api_key=MASTER_KEY,
        policy_path=PROJECT_ROOT / "policy" / "v1.1.0.json",
        db_path=tmp_path / "refund_operations.db",
        execution_mode=mode,
        stripe_api_key="sk_test_renewgate",
        stripe_webhook_secret=WEBHOOK_SECRET,
        rate_limit_per_minute=100_000,
    )
    gateway = HttpStripeGateway("sk_test_renewgate", transport=stripe.transport())
    app = create_app(settings, stripe_gateway=gateway, clock=clock or (lambda: REQUESTED_AT))
    return TestClient(app, headers={"X-API-Key": MASTER_KEY})


def _ticket(ticket_id: str, **overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "ticket_id": ticket_id,
        "stripe_invoice_id": "in_clean_1",
        "requested_at": iso(REQUESTED_AT),
        "requester_customer_id": "cus_stripe_1",
    }
    payload.update(overrides)
    return payload


def _triggered(body: dict[str, Any]) -> set[str]:
    return {r["rule_code"] for r in body["verdict"]["rule_results"] if r["triggered"]}


def _key(client: TestClient, role: str) -> dict[str, str]:
    r = client.post("/v1/admin/tenants/default/keys", json={"name": f"{role} key", "role": role})
    assert r.status_code == 201, r.text
    return {"X-API-Key": r.json()["raw_api_key"]}


# --------------------------------------------------------------------------- #
# F1: one charge, one Stripe call
# --------------------------------------------------------------------------- #
def test_concurrent_tickets_for_one_charge_make_one_stripe_call(tmp_path: Path):
    stripe = StripeWithRefundRules()
    with _client(tmp_path, stripe) as client:
        _sync_usage(client)
        with ThreadPoolExecutor(max_workers=16) as pool:
            responses = list(pool.map(lambda i: client.post("/v1/evaluate/stripe", json=_ticket(f"tkt_dup_{i:02d}")), range(40)))

        assert [r.status_code for r in responses] == [200] * 40
        bodies = [r.json() for r in responses]
        approved = [b for b in bodies if b["verdict"]["verdict"] == "AUTO_APPROVE"]
        assert len(approved) == 1
        assert approved[0]["reconciliation"]["actual_stripe_status"] == "succeeded"
        assert approved[0]["refund_operation"]["state"] == "completed"
        for body in bodies:
            if body is approved[0]:
                continue
            rules = _triggered(body)
            assert body["verdict"]["verdict"] in ("ESCALATE_TO_HUMAN", "AUTO_DENY")
            assert rules & {"REFUND_OPERATION_UNRESOLVED", "PRIOR_REFUND_IN_CYCLE"}, rules
            assert body["reconciliation"] is None

        assert len(stripe.refund_posts) == 1
        assert len(stripe.refunds_created) == 1
        ops = client.get("/v1/refund-operations").json()
        assert len(ops) == 1
        assert ops[0]["decision_id"] == approved[0]["verdict"]["decision_id"]
        assert ops[0]["idempotency_key"] == f"renewgate_{ops[0]['decision_id']}"
        assert client.get("/v1/ledger/verify").json()["valid"] is True


def test_concurrent_retries_of_one_ticket_execute_once(tmp_path: Path):
    stripe = StripeWithRefundRules()
    with _client(tmp_path, stripe) as client:
        _sync_usage(client)
        with ThreadPoolExecutor(max_workers=16) as pool:
            responses = list(pool.map(lambda _: client.post("/v1/evaluate/stripe", json=_ticket("tkt_same")), range(40)))

        assert [r.status_code for r in responses] == [200] * 40
        decision_ids = {r.json()["verdict"]["decision_id"] for r in responses}
        assert len(decision_ids) == 1
        assert {r.json()["verdict"]["verdict"] for r in responses} == {"AUTO_APPROVE"}
        assert len(stripe.refund_posts) == 1
        assert len(client.get(f"/v1/reconcile/{decision_ids.pop()}").json()) == 1


def test_requests_while_the_refund_is_in_flight_do_not_call_stripe(tmp_path: Path):
    stripe = StripeWithRefundRules()
    stripe.hold_refunds.set()
    with _client(tmp_path, stripe) as client:
        _sync_usage(client)
        with ThreadPoolExecutor(max_workers=1) as pool:
            first = pool.submit(client.post, "/v1/evaluate/stripe", json=_ticket("tkt_slow"))
            assert stripe.refund_in_flight.wait(timeout=10)

            retry = client.post("/v1/evaluate/stripe", json=_ticket("tkt_slow"))
            assert retry.status_code == 200, retry.text
            assert retry.json()["verdict"]["verdict"] == "AUTO_APPROVE"
            assert retry.json()["reconciliation"] is None
            assert retry.json()["refund_operation"]["state"] == "submitted"

            other = client.post("/v1/evaluate/stripe", json=_ticket("tkt_other_ticket"))
            assert other.status_code == 200, other.text
            assert other.json()["verdict"]["verdict"] == "ESCALATE_TO_HUMAN"
            assert "REFUND_OPERATION_UNRESOLVED" in _triggered(other.json())

            stripe.release.set()
            done = first.result(timeout=10)
        assert done.status_code == 200, done.text
        assert done.json()["reconciliation"]["stripe_refund_id"] == "re_1"
        assert len(stripe.refund_posts) == 1

        after = client.post("/v1/evaluate/stripe", json=_ticket("tkt_after"))
        assert after.json()["verdict"]["verdict"] == "AUTO_DENY"
        assert "PRIOR_REFUND_IN_CYCLE" in _triggered(after.json())


# --------------------------------------------------------------------------- #
# F2: a refund whose outcome is unknown is resumed, never repeated
# --------------------------------------------------------------------------- #
def test_lost_response_is_resumed_and_reconciled_to_the_original_decision(tmp_path: Path):
    stripe = StripeWithRefundRules()
    stripe.lose_next_response = True
    with _client(tmp_path, stripe) as client:
        _sync_usage(client)
        lost = client.post("/v1/evaluate/stripe", json=_ticket("tkt_lost"))
        assert lost.status_code == 502, lost.text
        detail = lost.json()["detail"]
        decision_id = detail["decision_id"]
        assert detail["refund_operation"]["state"] == "unknown"
        assert "ReadTimeout" in detail["refund_operation"]["last_error"] or "network" in detail["message"]
        assert len(stripe.refunds_created) == 1  # Stripe did create it
        assert client.get(f"/v1/reconcile/{decision_id}").json() == []
        assert [op["state"] for op in client.get("/v1/refund-operations", params={"state": "unknown"}).json()] == [
            "unknown"
        ]

        retry = client.post("/v1/evaluate/stripe", json=_ticket("tkt_lost"))
        assert retry.status_code == 200, retry.text
        body = retry.json()
        assert body["verdict"]["decision_id"] == decision_id
        assert body["verdict"]["verdict"] == "AUTO_APPROVE"
        assert body["reconciliation"]["stripe_refund_id"] == "re_1"
        assert body["reconciliation"]["actual_stripe_status"] == "succeeded"
        assert body["refund_operation"]["state"] == "completed"
        assert body["refund_operation"]["attempts"] == 2

        # Found by its metadata: the retry made no second refund call.
        assert len(stripe.refund_posts) == 1
        assert len(stripe.refunds_created) == 1
        assert client.app.state.ledger.row_count() == 1
        assert client.get("/v1/ledger/verify").json()["valid"] is True


def test_resume_after_idempotency_keys_expired_finds_the_refund(tmp_path: Path):
    stripe = StripeWithRefundRules()
    stripe.lose_next_response = True
    clock = Clock(REQUESTED_AT)
    with _client(tmp_path, stripe, clock=clock) as client:
        _sync_usage(client)
        assert client.post("/v1/evaluate/stripe", json=_ticket("tkt_late")).status_code == 502

        # A day later Stripe no longer knows the key: a repeated POST would be a new request
        # (refused here only because the charge is already fully refunded).
        clock.now = REQUESTED_AT + timedelta(hours=25)
        stripe.expire_idempotency_keys()
        resumed = client.post("/v1/refund-operations/ch_clean_1/resume")
        assert resumed.status_code == 200, resumed.text
        assert resumed.json()["refund_operation"]["state"] == "completed"
        assert resumed.json()["reconciliation"]["stripe_refund_id"] == "re_1"
        assert len(stripe.refund_posts) == 1
        assert len(stripe.refunds_created) == 1


def test_stopped_worker_is_taken_over_only_after_the_stale_window(tmp_path: Path):
    stripe = StripeWithRefundRules()
    stripe.lose_next_response = True
    clock = Clock(REQUESTED_AT)
    with _client(tmp_path, stripe, clock=clock) as client:
        _sync_usage(client)
        lost = client.post("/v1/evaluate/stripe", json=_ticket("tkt_crash"))
        decision_id = lost.json()["detail"]["decision_id"]
        ledger = client.app.state.ledger

        # A worker claims the next attempt and stops before recording anything.
        crashed, claimed = ledger.start_refund_attempt(
            "ch_clean_1", decision_id=decision_id, now=clock.now, stale_after=REFUND_ATTEMPT_STALE_AFTER
        )
        assert claimed and crashed.state == "submitted" and crashed.attempts == 2

        early = client.post("/v1/evaluate/stripe", json=_ticket("tkt_crash"))
        assert early.status_code == 200, early.text
        assert early.json()["refund_operation"]["state"] == "submitted"
        assert early.json()["reconciliation"] is None

        clock.now = REQUESTED_AT + REFUND_ATTEMPT_STALE_AFTER + timedelta(seconds=1)
        late = client.post("/v1/evaluate/stripe", json=_ticket("tkt_crash"))
        assert late.status_code == 200, late.text
        assert late.json()["refund_operation"]["state"] == "completed"
        assert late.json()["refund_operation"]["attempts"] == 3
        assert late.json()["reconciliation"]["stripe_refund_id"] == "re_1"
        assert len(stripe.refund_posts) == 1

        # The stopped worker's late answer cannot overwrite the newer attempt.
        op, record = ledger.finish_refund_attempt(
            "ch_clean_1",
            attempt=2,
            outcome="unknown",
            error="late",
            recorded_by="stripe_execution:test",
            now=clock.now,
        )
        assert op.state == "completed" and record is None
        assert len(client.get(f"/v1/reconcile/{decision_id}").json()) == 1


def test_stripe_refusal_marks_the_operation_failed_for_a_human(tmp_path: Path):
    stripe = StripeWithRefundRules()
    stripe.reject_next_refund = "Insufficient funds in Stripe balance"
    with _client(tmp_path, stripe) as client:
        _sync_usage(client)
        refused = client.post("/v1/evaluate/stripe", json=_ticket("tkt_refused"))
        assert refused.status_code == 502, refused.text
        detail = refused.json()["detail"]
        assert detail["refund_operation"]["state"] == "failed"
        assert "Insufficient funds" in detail["refund_operation"]["last_error"]
        recs = client.get(f"/v1/reconcile/{detail['decision_id']}").json()
        assert [(r["actual_stripe_status"], r["stripe_refund_id"]) for r in recs] == [("failed", None)]

        again = client.post("/v1/evaluate/stripe", json=_ticket("tkt_refused"))
        assert again.status_code == 502
        assert again.json()["detail"]["refund_operation"]["state"] == "failed"
        assert len(stripe.refund_posts) == 1  # not retried automatically

        other = client.post("/v1/evaluate/stripe", json=_ticket("tkt_refused_second"))
        assert other.status_code == 200
        assert other.json()["verdict"]["verdict"] == "ESCALATE_TO_HUMAN"
        assert "REFUND_OPERATION_UNRESOLVED" in _triggered(other.json())

        resume = client.post("/v1/refund-operations/ch_clean_1/resume")
        assert resume.status_code == 409
        assert len(stripe.refund_posts) == 1


def test_refund_reported_failed_by_webhook_sends_new_tickets_to_a_human(tmp_path: Path):
    stripe = StripeWithRefundRules()
    with _client(tmp_path, stripe) as client:
        _sync_usage(client)
        first = client.post("/v1/evaluate/stripe", json=_ticket("tkt_card_closed")).json()
        decision_id = first["verdict"]["decision_id"]

        # The card was closed: Stripe reports the refund failed and the charge is unrefunded.
        stripe.refunds_created[0]["status"] = "failed"
        stripe.charges["ch_clean_1"]["amount_refunded"] = 0
        stripe.charges["ch_clean_1"]["refunded"] = False
        event = json.dumps(
            {
                "id": "evt_refund_failed",
                "type": "refund.updated",
                "data": {"object": {"id": "re_1", "object": "refund", "status": "failed",
                                    "metadata": {"renewgate_decision_id": decision_id}}},
            }
        ).encode()
        hook = client.post(
            "/v1/webhooks/stripe",
            content=event,
            headers={"Stripe-Signature": _sign_webhook(event, WEBHOOK_SECRET), "Content-Type": "application/json"},
        )
        assert hook.status_code == 200, hook.text

        second = client.post("/v1/evaluate/stripe", json=_ticket("tkt_card_closed_again"))
        assert second.json()["verdict"]["verdict"] == "ESCALATE_TO_HUMAN"
        assert "REFUND_OPERATION_UNRESOLVED" in _triggered(second.json())
        assert len(stripe.refund_posts) == 1


# --------------------------------------------------------------------------- #
# Endpoints, modes and the helpdesk path
# --------------------------------------------------------------------------- #
def test_refund_operation_endpoints_roles_and_tenant_isolation(tmp_path: Path):
    stripe = StripeWithRefundRules()
    with _client(tmp_path, stripe) as client:
        _sync_usage(client)
        assert client.post("/v1/evaluate/stripe", json=_ticket("tkt_roles")).status_code == 200

        assert client.get("/v1/refund-operations", headers=_key(client, "evaluator")).status_code == 403
        assert len(client.get("/v1/refund-operations", headers=_key(client, "reviewer")).json()) == 1
        assert len(client.get("/v1/refund-operations", headers=_key(client, "auditor")).json()) == 1
        assert client.post("/v1/refund-operations/ch_clean_1/resume", headers=_key(client, "reviewer")).status_code == 403
        assert client.get("/v1/refund-operations", params={"state": "bogus"}).status_code == 422

        created = client.post(
            "/v1/admin/tenants", json={"tenant_id": "acme", "display_name": "Acme", "execution_mode": "shadow"}
        )
        assert created.status_code == 201, created.text
        acme_admin = client.post("/v1/admin/tenants/acme/keys", json={"name": "acme admin", "role": "admin"})
        acme = {"X-API-Key": acme_admin.json()["raw_api_key"]}
        assert client.get("/v1/refund-operations", headers=acme).json() == []
        assert client.post("/v1/refund-operations/ch_clean_1/resume", headers=acme).status_code == 404

        # A completed operation resumes to itself, with no Stripe call.
        again = client.post("/v1/refund-operations/ch_clean_1/resume")
        assert again.status_code == 200
        assert again.json()["refund_operation"]["state"] == "completed"
        assert len(stripe.refund_posts) == 1


def test_resume_is_refused_outside_live_mode(tmp_path: Path):
    stripe = StripeWithRefundRules()
    stripe.lose_next_response = True
    with _client(tmp_path, stripe) as client:
        _sync_usage(client)
        assert client.post("/v1/evaluate/stripe", json=_ticket("tkt_kill_switch")).status_code == 502
        assert client.patch("/v1/admin/tenants/default", json={"execution_mode": "decision_only"}).status_code == 200
        refused = client.post("/v1/refund-operations/ch_clean_1/resume")
        assert refused.status_code == 409
        assert "live mode" in refused.json()["detail"]
        assert len(stripe.refund_posts) == 1


@pytest.mark.parametrize("mode", ["shadow", "decision_only"])
def test_non_live_modes_hold_no_refund_operation(tmp_path: Path, mode: str):
    stripe = StripeWithRefundRules()
    with _client(tmp_path, stripe, mode=mode) as client:
        _sync_usage(client)
        body = client.post("/v1/evaluate/stripe", json=_ticket("tkt_mode")).json()
        assert body["verdict"]["verdict"] == "AUTO_APPROVE"
        assert body["refund_operation"] is None
        assert client.get("/v1/refund-operations").json() == []
        assert stripe.refund_posts == []


def test_helpdesk_live_path_shares_the_refund_operation(tmp_path: Path):
    stripe = StripeWithRefundRules()
    with _client(tmp_path, stripe) as client:
        _sync_usage(client)
        payload = {
            "provider": "zendesk",
            "ticket_id": "zd_refund_op",
            "customer_id": "cus_stripe_1",
            "stripe_invoice_id": "in_clean_1",
            "requested_at": iso(REQUESTED_AT),
        }
        first = client.post("/v1/integrations/helpdesk/evaluate", json=payload)
        assert first.status_code == 200, first.text
        assert first.json()["refund_operation"]["state"] == "completed"
        assert first.json()["recommended_ticket_status"] == "solved"

        # The same ticket through the API gets the same decision back, with no second call.
        api = client.post("/v1/evaluate/stripe", json=_ticket("zd_refund_op"))
        assert api.json()["verdict"]["decision_id"] == first.json()["verdict"]["decision_id"]
        assert len(stripe.refund_posts) == 1

        dup = client.post("/v1/integrations/helpdesk/evaluate", json={**payload, "ticket_id": "zd_refund_op_dup"})
        assert dup.json()["verdict"]["verdict"] == "AUTO_DENY"
        assert len(stripe.refund_posts) == 1


@pytest.mark.parametrize("requester", [{"requester_customer_id": "cus_someone_else"}, {}])
def test_only_the_invoices_customer_resumes_its_refund(tmp_path: Path, requester: dict[str, str]):
    stripe = StripeWithRefundRules()
    stripe.lose_next_response = True
    with _client(tmp_path, stripe) as client:
        _sync_usage(client)
        assert client.post("/v1/evaluate/stripe", json=_ticket("tkt_owner")).status_code == 502
        payload = {k: v for k, v in _ticket("tkt_owner").items() if k != "requester_customer_id"}
        stranger = client.post("/v1/evaluate/stripe", json={**payload, **requester})
        assert stranger.status_code == 200, stranger.text
        assert "REQUESTER_NOT_VERIFIED" in _triggered(stranger.json())
        assert stranger.json()["verdict"]["verdict"] == "ESCALATE_TO_HUMAN"
        assert stranger.json()["refund_operation"] is None
        assert client.get("/v1/refund-operations").json()[0]["state"] == "unknown"
        assert len(stripe.refund_posts) == 1


# --------------------------------------------------------------------------- #
# Engine
# --------------------------------------------------------------------------- #
def test_engine_fact_unresolved_escalates_and_completed_denies(policy: PolicyConfig):
    base = to_engine_input(make_request())
    assert evaluate(base, policy).verdict == "AUTO_APPROVE"

    unresolved = evaluate(with_charge_refund_operation(base, "unresolved"), policy)
    assert unresolved.verdict == "ESCALATE_TO_HUMAN"
    assert {r.rule_code for r in unresolved.rule_results if r.triggered} == {"REFUND_OPERATION_UNRESOLVED"}

    completed = evaluate(with_charge_refund_operation(base, "completed"), policy)
    assert completed.verdict == "AUTO_DENY"
    assert {r.rule_code for r in completed.rule_results if r.triggered} == {"PRIOR_REFUND_IN_CYCLE"}


def test_decision_ids_without_a_refund_operation_are_unchanged(policy: PolicyConfig):
    base = to_engine_input(make_request())
    assert "charge_refund_operation" not in base.model_dump(mode="python")
    assert with_charge_refund_operation(base, None) is base
    held = with_charge_refund_operation(base, "unresolved")
    assert held.model_dump(mode="python")["charge_refund_operation"] == "unresolved"
    assert evaluate(held, policy).decision_id != evaluate(base, policy).decision_id
    # Round trip through the stored snapshot keeps the fact (or its absence).
    assert EngineInput.model_validate(held.model_dump(mode="python")) == held
    assert EngineInput.model_validate(base.model_dump(mode="python")) == base


# --------------------------------------------------------------------------- #
# Ledgers (SQLite and the PostgreSQL contract emulator)
# --------------------------------------------------------------------------- #
@pytest.fixture(params=["sqlite", "postgres"])
def any_ledger(request: pytest.FixtureRequest, tmp_path: Path) -> Ledger | PostgresLedger:
    if request.param == "sqlite":
        return Ledger(tmp_path / "ops.db")
    backing = tmp_path / "pg_emulated.sqlite"
    head_lock = threading.Lock()
    return PostgresLedger(
        "postgresql://renewgate:secret@localhost:5432/renewgate",
        connect_fn=lambda _url: _PgEmulatedConn(backing, [], head_lock),
    )


def _stripe_verified(ticket_id: str, policy: PolicyConfig) -> tuple[EngineInput, Any]:
    ei = to_engine_input(make_request(ticket_id=ticket_id), billing_reason="subscription_cycle", requester_match="customer_id")
    return ei, evaluate(ei, policy)


def test_ledger_reservation_gives_each_charge_to_one_decision(any_ledger, policy: PolicyConfig):
    ei_a, v_a = _stripe_verified("tkt_a", policy)
    ei_b, v_b = _stripe_verified("tkt_b", policy)
    assert v_a.verdict == v_b.verdict == "AUTO_APPROVE"
    assert ei_a.stripe_charge_id == ei_b.stripe_charge_id

    any_ledger.record_decision(ei_a, v_a, facts_source="stripe_verified", reserve_refund=True, now=REQUESTED_AT)
    op = any_ledger.get_refund_operation(ei_a.stripe_charge_id)
    assert (op.decision_id, op.state, op.attempts) == (v_a.decision_id, "reserved", 0)

    # Idempotent for the holder; refused (and not recorded) for anyone else.
    assert any_ledger.record_decision(ei_a, v_a, facts_source="stripe_verified", reserve_refund=True)[1] is False
    with pytest.raises(RefundOperationConflict) as conflict:
        any_ledger.record_decision(ei_b, v_b, facts_source="stripe_verified", reserve_refund=True)
    assert conflict.value.operation.decision_id == v_a.decision_id
    assert any_ledger.get_verdict(v_b.decision_id) is None
    assert any_ledger.row_count() == 1

    with pytest.raises(ValueError):
        any_ledger.record_decision(ei_b, v_b, facts_source="caller_supplied", reserve_refund=True)


def test_ledger_attempts_are_claimed_once_and_fenced(any_ledger, policy: PolicyConfig):
    ei, v = _stripe_verified("tkt_fence", policy)
    any_ledger.record_decision(ei, v, facts_source="stripe_verified", reserve_refund=True, now=REQUESTED_AT)
    charge = ei.stripe_charge_id
    stale = timedelta(minutes=2)

    op, claimed = any_ledger.start_refund_attempt(charge, decision_id=v.decision_id, now=REQUESTED_AT, stale_after=stale)
    assert claimed and op.state == "submitted" and op.attempts == 1 and op.first_submitted_at is not None
    assert any_ledger.start_refund_attempt(charge, decision_id=v.decision_id, now=REQUESTED_AT, stale_after=stale)[1] is False
    with pytest.raises(RefundOperationConflict):
        any_ledger.start_refund_attempt(charge, decision_id="dec_other", now=REQUESTED_AT, stale_after=stale)

    later = REQUESTED_AT + stale
    op2, claimed2 = any_ledger.start_refund_attempt(charge, decision_id=v.decision_id, now=later, stale_after=stale)
    assert claimed2 and op2.attempts == 2

    stale_answer = any_ledger.finish_refund_attempt(
        charge, attempt=1, outcome="completed", stripe_refund_id="re_x", stripe_status="succeeded",
        recorded_by="stripe_execution:old", now=later,
    )
    assert stale_answer[0].state == "submitted" and stale_answer[1] is None

    op3, record = any_ledger.finish_refund_attempt(
        charge, attempt=2, outcome="completed", stripe_refund_id="re_x", stripe_status="succeeded",
        recorded_by="stripe_execution:new", now=later,
    )
    assert (op3.state, op3.stripe_refund_id, op3.last_error) == ("completed", "re_x", None)
    assert record.stripe_refund_id == "re_x" and record.recorded_by == "stripe_execution:new"
    assert any_ledger.start_refund_attempt(charge, decision_id=v.decision_id, now=later, stale_after=stale)[1] is False
    assert [op.state for op in any_ledger.list_refund_operations(state="completed")] == ["completed"]
    assert any_ledger.list_refund_operations(state="unknown") == []
    assert any_ledger.verify_hash_chain().valid is True


def test_ledger_backfills_refunds_executed_before_operations_existed(any_ledger, policy: PolicyConfig):
    ei, v = _stripe_verified("tkt_legacy", policy)
    any_ledger.record_decision(ei, v, facts_source="stripe_verified")
    any_ledger.add_reconciliation(
        v.decision_id,
        ReconciliationRequest(stripe_refund_id="re_legacy", actual_stripe_status="succeeded"),
        recorded_by="stripe_execution:legacy",
    )
    any_ledger.record_decision(ei, v, facts_source="stripe_verified", reserve_refund=True)
    op = any_ledger.get_refund_operation(ei.stripe_charge_id)
    assert (op.state, op.stripe_refund_id, op.attempts) == ("completed", "re_legacy", 0)


# --------------------------------------------------------------------------- #
# Gateway: which Stripe errors leave the outcome unknown
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize(
    ("status", "definitive"),
    [(400, True), (402, True), (404, True), (401, False), (409, False), (429, False), (500, False), (503, False)],
)
def test_gateway_tells_refusals_from_unknown_outcomes(status: int, definitive: bool):
    transport = httpx.MockTransport(lambda request: httpx.Response(status, json={"error": {"message": "nope"}}))
    gw = HttpStripeGateway("sk_test_renewgate", transport=transport)
    with pytest.raises(StripeGatewayError) as exc:
        gw.execute_refund(stripe_charge_id="ch_1", amount_cents=100, decision_id="dec_1", ticket_id="t")
    assert isinstance(exc.value, StripeRequestRejected) is definitive


def test_gateway_network_failure_is_an_unknown_outcome():
    def boom(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectTimeout("no route", request=request)

    gw = HttpStripeGateway("sk_test_renewgate", transport=httpx.MockTransport(boom))
    with pytest.raises(StripeGatewayError) as exc:
        gw.execute_refund(stripe_charge_id="ch_1", amount_cents=100, decision_id="dec_1", ticket_id="t")
    assert not isinstance(exc.value, StripeRequestRejected)


def test_gateway_finds_a_decisions_refund_across_pages():
    pages = {
        None: {"data": [{"id": "re_a", "status": "succeeded", "metadata": {}}], "has_more": True},
        "re_a": {"data": [{"id": "re_b", "status": "pending", "metadata": {"renewgate_decision_id": "dec_1"}}],
                 "has_more": False},
    }
    seen: list[dict[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        params = dict(request.url.params)
        seen.append(params)
        return httpx.Response(200, json=pages[params.get("starting_after")])

    gw = HttpStripeGateway("sk_test_renewgate", transport=httpx.MockTransport(handler))
    found = gw.find_refund_for_decision(stripe_charge_id="ch_1", decision_id="dec_1")
    assert (found.stripe_refund_id, found.actual_stripe_status) == ("re_b", "pending")
    assert seen[0]["charge"] == "ch_1"
    assert gw.find_refund_for_decision(stripe_charge_id="ch_1", decision_id="dec_none") is None

    endless = HttpStripeGateway(
        "sk_test_renewgate",
        transport=httpx.MockTransport(
            lambda request: httpx.Response(200, json={"data": [{"id": "re_z", "status": "succeeded"}], "has_more": True})
        ),
    )
    with pytest.raises(StripeGatewayError):
        endless.find_refund_for_decision(stripe_charge_id="ch_1", decision_id="dec_1")
