"""Tests for RenewGate v1.0.0 commercial launch features:
- Public bilingual landing page & ROI calculator (GET /)
- Tenant lifecycle graduation & encrypted secret rotation (PATCH /v1/admin/tenants/{tid})
- Outbound Slack Block Kit & HMAC-signed HTTPS escalation notifications + SSRF defenses
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app
from engine.paths import DEFAULT_POLICY_PATH, PROJECT_ROOT
from engine.evaluator import evaluate, to_engine_input
from engine.models import PolicyConfig
from integrations.notifications import (
    EscalationNotifier,
    derive_escalation_signing_secret,
    verify_escalation_webhook_signature,
)
from integrations.stripe_gateway import HttpStripeGateway
from ledger.crypto import SecretBox, is_encrypted_envelope
from tests.conftest import base_payload, iso, make_request
from tests.test_stripe_integration import REQUESTED_AT, MockStripeServer

MASTER_KEY = "rg_master_v1_launch_test_secret_key_32chars"
ENC_KEY_1 = "primary_v1_aes_256_gcm_secret_passphrase_01"
ENC_KEY_2 = "rotated_v2_aes_256_gcm_secret_passphrase_02"
SIGNING_KEY = "audit_and_webhook_hmac_signing_secret_32bytes"


def _build_settings(tmp_path: Path, **overrides: Any) -> Settings:
    defaults: dict[str, Any] = {
        "require_auth": True,
        "api_key": MASTER_KEY,
        "policy_path": DEFAULT_POLICY_PATH,
        "db_path": tmp_path / "v1_launch.db",
        "execution_mode": "shadow",
        "secrets_encryption_key": ENC_KEY_1,
        "require_secrets_encryption": True,
        "audit_signing_key": SIGNING_KEY,
    }
    defaults.update(overrides)
    return Settings(**defaults)


def test_landing_page_is_public_bilingual_and_healthz_reports_v1(tmp_path: Path):
    app = create_app(_build_settings(tmp_path))
    with TestClient(app) as client:
        # Public without X-API-Key even when require_auth=True
        landing = client.get("/")
        assert landing.status_code == 200
        assert "text/html" in landing.headers["content-type"]
        html = landing.text
        assert "RenewGate" in html
        assert "v1.0.0" in html
        assert "calcROI()" in html
        assert "toggleLang()" in html
        assert "العربية" in html
        assert 'href="/terms"' in html
        assert 'href="/privacy"' in html

        terms = client.get("/terms")
        assert terms.status_code == 200
        assert "text/html" in terms.headers["content-type"]
        assert "Limitation of Liability" in terms.text
        assert "Abdulla S S Jalhoum" in terms.text
        assert "سقف المسؤولية المالية" in terms.text

        privacy = client.get("/privacy")
        assert privacy.status_code == 200
        assert "text/html" in privacy.headers["content-type"]
        assert "Zero-PII" in privacy.text
        assert "AES-256-GCM" in privacy.text
        assert "سياسة الخصوصية" in privacy.text

        health = client.get("/healthz")
        assert health.status_code == 200
        assert health.json()["version"] == "1.0.0"


def test_tenant_patch_lifecycle_graduation_rbac_and_encryption_at_rest(tmp_path: Path):
    db_file = tmp_path / "lifecycle.db"
    settings = _build_settings(tmp_path, db_path=db_file)
    app = create_app(settings)
    master_headers = {"X-API-Key": MASTER_KEY}

    with TestClient(app) as client:
        # 1. Create tenant in decision_only without Stripe credentials
        created = client.post(
            "/v1/admin/tenants",
            headers=master_headers,
            json={
                "tenant_id": "acme",
                "display_name": "Acme Pilot",
                "execution_mode": "decision_only",
            },
        )
        assert created.status_code == 201, created.text
        assert created.json()["stripe_api_key_configured"] is False
        assert created.json()["escalation_webhook_configured"] is False

        # 2. Fail-closed: cannot graduate to live without a configured Stripe API key
        premature_live = client.patch(
            "/v1/admin/tenants/acme",
            headers=master_headers,
            json={"execution_mode": "live"},
        )
        assert premature_live.status_code == 400
        assert "stripe_api_key" in premature_live.json()["detail"]

        # 3. Issue tenant admin & evaluator keys, plus another tenant's admin key
        acme_admin = client.post(
            "/v1/admin/tenants/acme/keys",
            headers=master_headers,
            json={"name": "Acme Admin", "role": "admin"},
        ).json()["raw_api_key"]
        acme_eval = client.post(
            "/v1/admin/tenants/acme/keys",
            headers=master_headers,
            json={"name": "Acme Eval", "role": "evaluator"},
        ).json()["raw_api_key"]

        client.post(
            "/v1/admin/tenants",
            headers=master_headers,
            json={"tenant_id": "other", "display_name": "Other Co", "execution_mode": "shadow"},
        )
        other_admin = client.post(
            "/v1/admin/tenants/other/keys",
            headers=master_headers,
            json={"name": "Other Admin", "role": "admin"},
        ).json()["raw_api_key"]

        # Evaluator cannot PATCH; cross-tenant admin cannot PATCH acme
        assert (
            client.patch(
                "/v1/admin/tenants/acme",
                headers={"X-API-Key": acme_eval},
                json={"display_name": "Nope"},
            ).status_code
            == 403
        )
        assert (
            client.patch(
                "/v1/admin/tenants/acme",
                headers={"X-API-Key": other_admin},
                json={"display_name": "Nope"},
            ).status_code
            == 403
        )

        # 4. Tenant's own admin sets Stripe key + Slack webhook, but cannot graduate itself to live
        tenant_settings = {
            "display_name": "Acme Production Inc.",
            "stripe_api_key": "sk_test_acme_live_secret",
            "stripe_webhook_secret": "whsec_acme_secret",
            "escalation_webhook_url": "https://hooks.slack.com/services/T111/B222/secrettoken",
        }
        self_graduation = client.patch(
            "/v1/admin/tenants/acme",
            headers={"X-API-Key": acme_admin},
            json={**tenant_settings, "execution_mode": "live"},
        )
        assert self_graduation.status_code == 403
        assert client.get("/v1/admin/tenants", headers={"X-API-Key": acme_admin}).json()[0]["execution_mode"] == "decision_only"

        configured = client.patch("/v1/admin/tenants/acme", headers={"X-API-Key": acme_admin}, json=tenant_settings)
        assert configured.status_code == 200, configured.text
        assert configured.json()["execution_mode"] == "decision_only"

        # The platform operator graduates the tenant to live
        graduated = client.patch("/v1/admin/tenants/acme", headers=master_headers, json={"execution_mode": "live"})
        assert graduated.status_code == 200, graduated.text
        body = graduated.json()
        assert body["display_name"] == "Acme Production Inc."
        assert body["execution_mode"] == "live"
        assert body["stripe_api_key_configured"] is True
        assert body["stripe_webhook_secret_configured"] is True
        assert body["escalation_webhook_configured"] is True

        # Verify all three secrets are AES-256-GCM encrypted in SQLite
        with sqlite3.connect(db_file) as conn:
            row = conn.execute(
                "SELECT stripe_api_key, stripe_webhook_secret, escalation_webhook_url "
                "FROM tenants WHERE tenant_id = 'acme'"
            ).fetchone()
        assert all(is_encrypted_envelope(col) for col in row)

        # Re-sending the current live mode is harmless for the tenant's admin
        assert (
            client.patch(
                "/v1/admin/tenants/acme", headers={"X-API-Key": acme_admin}, json={"execution_mode": "live"}
            ).status_code
            == 200
        )

        # 5. Cannot clear stripe_api_key while remaining in live mode
        clear_in_live = client.patch(
            "/v1/admin/tenants/acme",
            headers={"X-API-Key": acme_admin},
            json={"stripe_api_key": None},
        )
        assert clear_in_live.status_code == 400

        # The tenant's own admin can always step back: downgrading to shadow + clearing secrets
        downgraded = client.patch(
            "/v1/admin/tenants/acme",
            headers={"X-API-Key": acme_admin},
            json={
                "execution_mode": "shadow",
                "stripe_api_key": "",
                "escalation_webhook_url": None,
            },
        )
        assert downgraded.status_code == 200
        assert downgraded.json()["execution_mode"] == "shadow"
        assert downgraded.json()["stripe_api_key_configured"] is False
        assert downgraded.json()["escalation_webhook_configured"] is False

    # 6. Key rotation re-encrypts escalation_webhook_url as well
    app.state.ledger.update_tenant(
        "other",
        request=app.state.ledger.get_tenant("other") and __import__(
            "engine.models", fromlist=["TenantUpdateRequest"]
        ).TenantUpdateRequest(escalation_webhook_url="https://ops.other.example/hooks/rg"),
    )
    rotated_settings = _build_settings(
        tmp_path,
        db_path=db_file,
        secrets_encryption_key=f"{ENC_KEY_2},{ENC_KEY_1}",
    )
    rotated_app = create_app(rotated_settings)
    box_new_only = SecretBox.from_key_string(ENC_KEY_2)
    with sqlite3.connect(db_file) as conn:
        esc_cipher = conn.execute(
            "SELECT escalation_webhook_url FROM tenants WHERE tenant_id = 'other'"
        ).fetchone()[0]
    assert box_new_only.decrypt(esc_cipher, tenant_id="other") == "https://ops.other.example/hooks/rg"
    assert rotated_app.state.ledger.get_tenant_runtime_secrets("other")["escalation_webhook_url"] == (
        "https://ops.other.example/hooks/rg"
    )


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://hooks.slack.com/services/T1/B2/plainhttp",
        "https://localhost/webhook",
        "https://127.0.0.1/webhook",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.15/internal",
        "https://192.168.1.10/router",
        "https://postgres.internal/hook",
        "https://intranet/hook",
        "https://user:secret@ops.example.com/hook",
    ],
)
def test_ssrf_urls_rejected_at_api_boundary(tmp_path: Path, bad_url: str):
    app = create_app(_build_settings(tmp_path))
    with TestClient(app) as client:
        res = client.patch(
            "/v1/admin/tenants/default",
            headers={"X-API-Key": MASTER_KEY},
            json={"escalation_webhook_url": bad_url},
        )
        assert res.status_code == 422, f"Expected 422 for {bad_url!r}, got {res.status_code}: {res.text}"


def test_dns_rebinding_ssrf_blocked_at_delivery_time(tmp_path: Path):
    delivered: list[httpx.Request] = []

    def transport_handler(req: httpx.Request) -> httpx.Response:
        delivered.append(req)
        return httpx.Response(200, json={"ok": True})

    # Simulate a domain that passed URL syntax checks but resolves to cloud metadata IP 169.254.169.254
    notifier = EscalationNotifier(
        signing_master_key=SIGNING_KEY,
        transport=httpx.MockTransport(transport_handler),
        dns_resolver=lambda _host, _port: ["169.254.169.254"],
    )
    engine_input = to_engine_input(make_request(ticket_id="tkt_ssrf_1", has_open_dispute=True))
    verdict = evaluate(engine_input, PolicyConfig())
    assert verdict.verdict == "ESCALATE_TO_HUMAN"
    delivered_ok = notifier.notify_escalation(
        webhook_url="https://rebind.attacker.example/hook",
        tenant_id="default",
        engine_input=engine_input,
        verdict=verdict,
        facts_source="stripe_verified",
    )
    # Outbound call was blocked before touching the HTTP transport.
    assert delivered_ok is False
    assert delivered == []


def test_slack_and_signed_generic_escalation_alerts_fire_once_and_fail_safe(tmp_path: Path):
    captured: list[tuple[str, dict[str, str], bytes]] = []
    should_fail = False

    def webhook_handler(req: httpx.Request) -> httpx.Response:
        if should_fail:
            return httpx.Response(500, text="upstream outage")
        captured.append((str(req.url), dict(req.headers), req.content))
        return httpx.Response(200, text="ok")

    notifier = EscalationNotifier(
        signing_master_key=SIGNING_KEY,
        transport=httpx.MockTransport(webhook_handler),
        dns_resolver=lambda _host, _port: ["93.184.216.34"],  # public IP
    )
    stripe_mock = MockStripeServer()
    now = REQUESTED_AT
    app = create_app(
        _build_settings(
            tmp_path,
            policy_path=PROJECT_ROOT / "policy" / "v1.1.0.json",
            stripe_api_key="sk_test_renewgate",
            escalation_webhook_url="https://hooks.slack.com/services/T99/B88/slacktoken",
        ),
        stripe_gateway=HttpStripeGateway("sk_test_renewgate", transport=stripe_mock.transport()),
        escalation_notifier=notifier,
        clock=lambda: now,
    )
    headers = {"X-API-Key": MASTER_KEY}

    with TestClient(app) as client:
        # 1. Clean AUTO_APPROVE does NOT trigger an escalation webhook
        client.post(
            "/v1/usage/events",
            headers=headers,
            json={"customer_id": "cus_stripe_1", "synced_at": iso(now - timedelta(minutes=2)), "events": []},
        )
        ok_res = client.post(
            "/v1/evaluate/stripe",
            headers=headers,
            json={"ticket_id": "tkt_clean_ok", "stripe_invoice_id": "in_clean_1", "requester_customer_id": "cus_stripe_1"},
        )
        assert ok_res.status_code == 200, ok_res.text
        assert ok_res.json()["verdict"]["verdict"] == "AUTO_APPROVE"
        assert notifier.drain()
        assert captured == []

        # 2. Escalated Stripe decision triggers Slack Block Kit payload ONCE
        stripe_mock.charges["ch_clean_1"]["disputed"] = True
        esc_res = client.post(
            "/v1/evaluate/stripe",
            headers=headers,
            json={"ticket_id": "tkt_dispute_1", "stripe_invoice_id": "in_clean_1", "requester_customer_id": "cus_stripe_1"},
        )
        assert esc_res.status_code == 200, esc_res.text
        assert esc_res.json()["verdict"]["verdict"] == "ESCALATE_TO_HUMAN"
        assert notifier.drain()  # delivered in the background
        assert len(captured) == 1
        url_1, _hdrs_1, body_1 = captured[0]
        assert url_1 == "https://hooks.slack.com/services/T99/B88/slacktoken"
        slack_json = json.loads(body_1.decode("utf-8"))
        assert "blocks" in slack_json
        assert "tkt_dispute_1" in slack_json["text"]
        assert "OPEN_DISPUTE_DETECTED" in slack_json["text"]

        # Idempotent retry of the same escalated request sends NO duplicate Slack message
        retry_res = client.post(
            "/v1/evaluate/stripe",
            headers=headers,
            json={"ticket_id": "tkt_dispute_1", "stripe_invoice_id": "in_clean_1", "requester_customer_id": "cus_stripe_1"},
        )
        assert retry_res.status_code == 200
        assert notifier.drain()
        assert len(captured) == 1

        # 3. Switch tenant webhook to generic HTTPS endpoint -> HMAC-SHA256 signed JSON event
        client.patch(
            "/v1/admin/tenants/default",
            headers=headers,
            json={"escalation_webhook_url": "https://ops.renewgate.example/webhooks/escalations"},
        )
        # Advisory escalations (caller-supplied facts) never page anyone.
        adv_esc = client.post(
            "/v1/evaluate",
            headers=headers,
            json=base_payload(ticket_id="tkt_advisory_quiet", has_open_dispute=True),
        )
        assert adv_esc.status_code == 200
        assert adv_esc.json()["verdict"] == "ESCALATE_TO_HUMAN"
        assert notifier.drain()
        assert len(captured) == 1

        gen_esc = client.post(
            "/v1/evaluate/stripe",
            headers=headers,
            json={"ticket_id": "tkt_generic_hook", "stripe_invoice_id": "in_clean_1", "requester_customer_id": "cus_stripe_1"},
        )
        assert gen_esc.status_code == 200
        assert notifier.drain()
        assert len(captured) == 2
        url_2, hdrs_2, body_2 = captured[1]
        assert url_2 == "https://ops.renewgate.example/webhooks/escalations"
        assert hdrs_2.get("x-renewgate-event") == "decision.escalated"
        sig = hdrs_2.get("x-renewgate-signature")
        tenant_secret = derive_escalation_signing_secret(SIGNING_KEY, "default")
        assert verify_escalation_webhook_signature(body_2, sig, tenant_secret) is True
        # The platform key itself is not what tenants verify with.
        assert verify_escalation_webhook_signature(body_2, sig, SIGNING_KEY) is False
        assert verify_escalation_webhook_signature(body_2, sig, "wrong_key") is False
        generic_payload = json.loads(body_2.decode("utf-8"))
        assert generic_payload["event"] == "decision.escalated"
        assert generic_payload["facts_source"] == "stripe_verified"
        assert "OPEN_DISPUTE_DETECTED" in generic_payload["triggered_escalation_rules"]

        # 4. Outbound webhook HTTP 500 failure is fail-safe and never breaks evaluation or ledger integrity
        should_fail = True
        outage_res = client.post(
            "/v1/evaluate/stripe",
            headers=headers,
            json={"ticket_id": "tkt_during_outage", "stripe_invoice_id": "in_clean_1", "requester_customer_id": "cus_stripe_1"},
        )
        assert outage_res.status_code == 200
        assert outage_res.json()["verdict"]["verdict"] == "ESCALATE_TO_HUMAN"
        assert notifier.drain()
        assert client.get("/v1/ledger/verify", headers=headers).json()["valid"] is True
