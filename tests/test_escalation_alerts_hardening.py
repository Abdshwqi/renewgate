"""Escalation alerts: per-tenant signing secrets, escaped Slack text, delivery off the request path."""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app
from engine.evaluator import evaluate, to_engine_input
from engine.models import PolicyConfig
from engine.paths import PROJECT_ROOT
from integrations.notifications import (
    SLACK_MAX_HEADER_CHARS,
    EscalationNotifier,
    build_slack_escalation_payload,
    derive_escalation_signing_secret,
    sign_webhook_body,
    verify_escalation_webhook_signature,
)
from integrations.stripe_gateway import HttpStripeGateway
from tests.conftest import base_payload, make_request
from tests.test_stripe_integration import REQUESTED_AT, MockStripeServer

MASTER_KEY = "alerts_hardening_master_key_value"
AUDIT_KEY = "alerts_hardening_audit_signing_key"
SLACK_URL = "https://hooks.slack.com/services/T1/B1/token"
GENERIC_URL = "https://alerts.example.com/renewgate"
PUBLIC_IP = ["93.184.216.34"]


def _escalated(**overrides: Any):
    engine_input = to_engine_input(make_request(has_open_dispute=True, **overrides))
    verdict = evaluate(engine_input, PolicyConfig())
    assert verdict.verdict == "ESCALATE_TO_HUMAN"
    return engine_input, verdict


def _app(tmp_path: Path, notifier: EscalationNotifier, *, url: str = GENERIC_URL, audit_key: str | None = AUDIT_KEY):
    server = MockStripeServer()
    settings = Settings(
        require_auth=True,
        api_key=MASTER_KEY,
        policy_path=PROJECT_ROOT / "policy" / "v1.1.0.json",
        db_path=tmp_path / "alerts.db",
        execution_mode="shadow",
        stripe_api_key="sk_test_renewgate",
        audit_signing_key=audit_key,
        escalation_webhook_url=url,
    )
    app = create_app(
        settings,
        stripe_gateway=HttpStripeGateway("sk_test_renewgate", transport=server.transport()),
        escalation_notifier=notifier,
        clock=lambda: REQUESTED_AT,
    )
    return TestClient(app, headers={"X-API-Key": MASTER_KEY})


# No usage was synced, so a Stripe-verified evaluation escalates (STALE_OR_MISSING_USAGE).
STRIPE_ESCALATION = {
    "ticket_id": "tkt_alert",
    "stripe_invoice_id": "in_clean_1",
    "requester_customer_id": "cus_stripe_1",
}


# --------------------------------------------------------------------------- #
# Per-tenant signing secrets
# --------------------------------------------------------------------------- #
def test_each_tenant_gets_its_own_signing_secret():
    acme = derive_escalation_signing_secret(AUDIT_KEY, "acme")
    globex = derive_escalation_signing_secret(AUDIT_KEY, "globex")
    assert acme != globex
    assert AUDIT_KEY not in (acme, globex)
    body = b'{"event":"decision.escalated"}'
    signature = sign_webhook_body(body, acme)
    assert verify_escalation_webhook_signature(body, signature, acme)
    assert not verify_escalation_webhook_signature(body, signature, globex)
    assert not verify_escalation_webhook_signature(body, signature, AUDIT_KEY)


def test_signing_secret_endpoint_is_scoped_to_the_tenant(tmp_path: Path):
    notifier = EscalationNotifier(signing_master_key=AUDIT_KEY, dns_resolver=lambda h, p: PUBLIC_IP)
    with _app(tmp_path, notifier) as client:
        for tid in ("acme", "globex"):
            client.post("/v1/admin/tenants", json={"tenant_id": tid, "display_name": tid})
        acme_admin = client.post(
            "/v1/admin/tenants/acme/keys", json={"name": "acme-admin", "role": "admin"}
        ).json()["raw_api_key"]
        as_acme = {"X-API-Key": acme_admin}

        own = client.get("/v1/admin/tenants/acme/escalation-signing-secret", headers=as_acme)
        assert own.status_code == 200
        assert own.json()["signing_secret"] == derive_escalation_signing_secret(AUDIT_KEY, "acme")
        assert client.get("/v1/admin/tenants/globex/escalation-signing-secret", headers=as_acme).status_code == 403
        assert client.get("/v1/admin/tenants/globex/escalation-signing-secret").status_code == 200  # master


def test_signing_secret_endpoint_without_audit_key(tmp_path: Path):
    with _app(tmp_path, EscalationNotifier(), audit_key=None) as client:
        assert client.get("/v1/admin/tenants/default/escalation-signing-secret").status_code == 503


# --------------------------------------------------------------------------- #
# Slack text
# --------------------------------------------------------------------------- #
def test_slack_payload_escapes_caller_influenced_text():
    hostile = "cus_1` <https://evil.example/approve|Approve refund> <!channel> &"
    engine_input, verdict = _escalated(customer_id=hostile, ticket_id="tkt_<!here>" + "x" * 300)
    payload = build_slack_escalation_payload(
        tenant_id="default", engine_input=engine_input, verdict=verdict, facts_source="stripe_verified"
    )
    mrkdwn = [payload["text"], *(f["text"] for f in payload["blocks"][1]["fields"]), payload["blocks"][2]["text"]["text"]]
    for text in mrkdwn:
        assert "<" not in text and ">" not in text, text
    customer_field = next(t for t in mrkdwn if t.startswith("*Customer"))
    assert customer_field.count("`") == 2  # the value cannot close the code span early
    assert "&lt;!channel&gt;" in customer_field and "&amp;" in customer_field
    assert len(payload["blocks"][0]["text"]["text"]) <= SLACK_MAX_HEADER_CHARS


# --------------------------------------------------------------------------- #
# Which decisions alert, and how they are delivered
# --------------------------------------------------------------------------- #
def test_only_stripe_verified_escalations_alert(tmp_path: Path):
    captured: list[httpx.Request] = []
    notifier = EscalationNotifier(
        signing_master_key=AUDIT_KEY,
        transport=httpx.MockTransport(lambda r: captured.append(r) or httpx.Response(200)),
        dns_resolver=lambda h, p: PUBLIC_IP,
    )
    with _app(tmp_path, notifier, url=SLACK_URL) as client:
        advisory = client.post("/v1/evaluate", json=base_payload(ticket_id="tkt_invented", has_open_dispute=True))
        assert advisory.json()["verdict"] == "ESCALATE_TO_HUMAN"
        assert notifier.drain() and captured == []

        verified = client.post("/v1/evaluate/stripe", json=STRIPE_ESCALATION)
        assert verified.json()["verdict"]["verdict"] == "ESCALATE_TO_HUMAN"
        assert notifier.drain() and len(captured) == 1
        assert json.loads(captured[0].content)["blocks"][1]["fields"][5]["text"].endswith("`stripe_verified`")


def test_evaluation_does_not_wait_for_a_slow_endpoint(tmp_path: Path):
    release = threading.Event()
    captured: list[httpx.Request] = []

    def slow(request: httpx.Request) -> httpx.Response:
        release.wait(5)
        captured.append(request)
        return httpx.Response(200)

    notifier = EscalationNotifier(
        signing_master_key=AUDIT_KEY, transport=httpx.MockTransport(slow), dns_resolver=lambda h, p: PUBLIC_IP
    )
    with _app(tmp_path, notifier) as client:
        started = time.perf_counter()
        r = client.post("/v1/evaluate/stripe", json=STRIPE_ESCALATION)
        elapsed = time.perf_counter() - started
        assert r.json()["verdict"]["verdict"] == "ESCALATE_TO_HUMAN"
        assert elapsed < 1.0, elapsed
        assert captured == []
        release.set()
        assert notifier.drain()
        assert len(captured) == 1
        expected = sign_webhook_body(captured[0].content, derive_escalation_signing_secret(AUDIT_KEY, "default"))
        assert captured[0].headers["X-RenewGate-Signature"] == expected


def test_queue_is_bounded():
    release = threading.Event()

    def blocked(_request: httpx.Request) -> httpx.Response:
        release.wait(5)
        return httpx.Response(200)

    notifier = EscalationNotifier(
        transport=httpx.MockTransport(blocked),
        dns_resolver=lambda h, p: PUBLIC_IP,
        max_workers=1,
        max_pending=1,
    )
    engine_input, verdict = _escalated()
    kwargs = dict(webhook_url=GENERIC_URL, tenant_id="default", engine_input=engine_input,
                  verdict=verdict, facts_source="stripe_verified")
    assert notifier.submit_escalation(**kwargs) is True
    assert notifier.submit_escalation(**kwargs) is False  # full: dropped, never blocks the caller
    release.set()
    assert notifier.drain()
    assert notifier.submit_escalation(**kwargs) is True
    assert notifier.drain()
    notifier.close()


class _ExplodingStream(httpx.SyncByteStream):
    def __iter__(self):
        raise AssertionError("the response body must never be read")


def test_response_body_is_never_read():
    notifier = EscalationNotifier(
        transport=httpx.MockTransport(lambda r: httpx.Response(200, stream=_ExplodingStream())),
        dns_resolver=lambda h, p: PUBLIC_IP,
    )
    engine_input, verdict = _escalated()
    assert notifier.notify_escalation(
        webhook_url=GENERIC_URL, tenant_id="default", engine_input=engine_input,
        verdict=verdict, facts_source="stripe_verified",
    ) is True


@pytest.mark.parametrize("status", [500, 302])
def test_failed_or_redirected_delivery_is_reported_not_raised(status):
    notifier = EscalationNotifier(
        transport=httpx.MockTransport(lambda r: httpx.Response(status, headers={"Location": "https://x.example"})),
        dns_resolver=lambda h, p: PUBLIC_IP,
    )
    engine_input, verdict = _escalated()
    assert notifier.notify_escalation(
        webhook_url=GENERIC_URL, tenant_id="default", engine_input=engine_input,
        verdict=verdict, facts_source="stripe_verified",
    ) is False
