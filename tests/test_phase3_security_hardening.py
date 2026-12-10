"""Phase 3 hardening tests: AES-256-GCM encryption at rest, key rotation, AAD binding,
audited delayed-ticket escalation, and per-tenant sliding-window rate limiting.
"""

from __future__ import annotations

import sqlite3
from datetime import timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.config import ConfigurationError, Settings
from app.main import create_app
from engine.models import TenantCreateRequest
from engine.paths import DEFAULT_POLICY_PATH, PROJECT_ROOT
from integrations.stripe_gateway import HttpStripeGateway
from ledger import ENVELOPE_PREFIX, Ledger, SecretBox, SecretEncryptionError
from tests.conftest import PAID_AT, base_payload, iso
from tests.test_stripe_integration import MockStripeServer

KEY_V1 = "primary_encryption_secret_key_v1_32chars"
KEY_V2 = "rotated_encryption_secret_key_v2_32chars"
MASTER_KEY = "phase3_platform_master_secret_key"


def test_aes256_gcm_encryption_at_rest_auto_migration_and_key_rotation(tmp_path: Path):
    db_file = tmp_path / "secrets.db"

    # 1. Legacy database starts with plaintext tenant secrets
    legacy = Ledger(db_file)
    legacy.create_tenant(
        TenantCreateRequest(
            tenant_id="acme",
            display_name="Acme Inc.",
            execution_mode="shadow",
            stripe_api_key="sk_test_plaintext_legacy",
            stripe_webhook_secret="whsec_plaintext_legacy",
        )
    )
    with sqlite3.connect(db_file) as conn:
        raw_sk, raw_wh = conn.execute(
            "SELECT stripe_api_key, stripe_webhook_secret FROM tenants WHERE tenant_id = 'acme'"
        ).fetchone()
    assert raw_sk == "sk_test_plaintext_legacy"

    # 2. Reopening with KEY_V1 automatically encrypts legacy rows in-place at startup
    enc_ledger = Ledger(db_file, secret_box=SecretBox.from_key_string(KEY_V1))
    with sqlite3.connect(db_file) as conn:
        enc_sk_v1, enc_wh_v1 = conn.execute(
            "SELECT stripe_api_key, stripe_webhook_secret FROM tenants WHERE tenant_id = 'acme'"
        ).fetchone()
    assert enc_sk_v1.startswith(ENVELOPE_PREFIX) and "sk_test_" not in enc_sk_v1
    assert enc_wh_v1.startswith(ENVELOPE_PREFIX) and "whsec_" not in enc_wh_v1
    assert enc_ledger.get_tenant_runtime_secrets("acme")["stripe_api_key"] == "sk_test_plaintext_legacy"

    # 3. Reopening without encryption key (or with wrong key) FAILS CLOSED at startup
    with pytest.raises(SecretEncryptionError, match="not configured"):
        Ledger(db_file)
    with pytest.raises(SecretEncryptionError, match="Failed to decrypt"):
        Ledger(db_file, secret_box=SecretBox.from_key_string("completely_wrong_encryption_key_0000"))

    # 4. Zero-downtime key rotation ("KEY_V2, KEY_V1") re-encrypts everything under KEY_V2
    rotating = Ledger(db_file, secret_box=SecretBox.from_key_string(f"{KEY_V2}, {KEY_V1}"))
    assert rotating.get_tenant_runtime_secrets("acme")["stripe_api_key"] == "sk_test_plaintext_legacy"

    # Dropping KEY_V1 now succeeds because startup migrated ciphertext to primary KEY_V2
    v2_only = Ledger(db_file, secret_box=SecretBox.from_key_string(KEY_V2))
    secrets_out = v2_only.get_tenant_runtime_secrets("acme")
    assert secrets_out["stripe_api_key"] == "sk_test_plaintext_legacy"
    assert secrets_out["stripe_webhook_secret"] == "whsec_plaintext_legacy"


def test_cross_tenant_secret_transplant_rejected_by_aead_aad(tmp_path: Path):
    db_file = tmp_path / "aad.db"
    box = SecretBox.from_key_string(KEY_V1)
    ledger = Ledger(db_file, secret_box=box)
    ledger.create_tenant(
        TenantCreateRequest(
            tenant_id="tenant_a",
            display_name="Tenant A",
            execution_mode="shadow",
            stripe_api_key="sk_test_secret_belonging_to_a",
        )
    )
    ledger.create_tenant(
        TenantCreateRequest(
            tenant_id="tenant_b",
            display_name="Tenant B",
            execution_mode="shadow",
        )
    )

    # DB attacker copies tenant_a's encrypted Stripe key column into tenant_b
    with sqlite3.connect(db_file, isolation_level=None) as conn:
        ct_a = conn.execute("SELECT stripe_api_key FROM tenants WHERE tenant_id = 'tenant_a'").fetchone()[0]
        conn.execute("UPDATE tenants SET stripe_api_key = ? WHERE tenant_id = 'tenant_b'", (ct_a,))

    with pytest.raises(SecretEncryptionError, match="cross-tenant"):
        ledger.get_tenant_runtime_secrets("tenant_b")


def test_require_secrets_encryption_and_weak_key_fail_closed_at_startup(tmp_path: Path):
    with pytest.raises(ConfigurationError, match="RENEWGATE_SECRETS_ENCRYPTION_KEY is missing"):
        Settings(
            require_auth=True,
            api_key=MASTER_KEY,
            policy_path=DEFAULT_POLICY_PATH,
            db_path=tmp_path / "x.db",
            require_secrets_encryption=True,
            secrets_encryption_key=None,
        ).validate()

    with pytest.raises(ConfigurationError, match="at least 16 characters"):
        Settings(
            require_auth=True,
            api_key=MASTER_KEY,
            policy_path=DEFAULT_POLICY_PATH,
            db_path=tmp_path / "x.db",
            secrets_encryption_key="too_short",
        ).validate()

    with pytest.raises(ConfigurationError, match="placeholder"):
        Settings(
            require_auth=True,
            api_key=MASTER_KEY,
            policy_path=DEFAULT_POLICY_PATH,
            db_path=tmp_path / "x.db",
            secrets_encryption_key="enc_master_replace_with_32_byte_secret",
        ).validate()


def test_delayed_helpdesk_webhook_escalates_into_audit_ledger_without_refund(tmp_path: Path):
    server = MockStripeServer()
    gw = HttpStripeGateway("sk_test_renewgate", transport=server.transport())
    now = PAID_AT + timedelta(hours=3)
    settings = Settings(
        require_auth=True,
        api_key=MASTER_KEY,
        policy_path=PROJECT_ROOT / "policy" / "v1.1.0.json",
        db_path=tmp_path / "delayed_hd.db",
        execution_mode="live",
        stripe_api_key="sk_test_renewgate",
        secrets_encryption_key=KEY_V1,
    )
    app = create_app(settings, stripe_gateway=gw, clock=lambda: now)
    with TestClient(app, headers={"X-API-Key": MASTER_KEY}) as client:
        # Telemetry is fresh and clean (0 usage), invoice is only 3h old, BUT webhook arrived 45m after ticket creation
        client.post(
            "/v1/usage/events",
            json={"customer_id": "cus_stripe_1", "synced_at": iso(now - timedelta(minutes=1)), "events": []},
        )
        r = client.post(
            "/v1/integrations/helpdesk/evaluate",
            json={
                "provider": "zendesk",
                "ticket_id": "zd_delayed_77",
                "stripe_invoice_id": "in_clean_1",
                "requested_at": iso(now - timedelta(minutes=45)),
            },
        )
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["verdict"]["verdict"] == "ESCALATE_TO_HUMAN"
        assert body["recommended_ticket_status"] == "open"
        assert body["suggested_customer_reply"] is None
        assert "renewgate:rule_timestamp_anomaly" in body["suggested_tags"]
        assert server.executed_refunds == []

        # Appears in the human escalation queue feed
        queue = client.get("/v1/decisions", params={"verdict": "ESCALATE_TO_HUMAN"}).json()
        assert [q["ticket_id"] for q in queue] == ["zd_delayed_77"]


def test_per_tenant_sliding_window_rate_limiting_isolates_noisy_neighbor(tmp_path: Path):
    fake_mono = [1000.0]
    settings = Settings(
        require_auth=True,
        api_key=MASTER_KEY,
        policy_path=DEFAULT_POLICY_PATH,
        db_path=tmp_path / "ratelimit.db",
        rate_limit_per_minute=3,
    )
    app = create_app(settings, rate_clock=lambda: fake_mono[0])
    master_h = {"X-API-Key": MASTER_KEY}

    with TestClient(app) as client:
        # Create two tenants using master key on default bucket (2 of 3 master/default calls)
        client.post("/v1/admin/tenants", headers=master_h, json={"tenant_id": "noisy", "display_name": "Noisy"})
        client.post("/v1/admin/tenants", headers=master_h, json={"tenant_id": "quiet", "display_name": "Quiet"})

        # Advance window so master bucket resets cleanly, then issue keys
        fake_mono[0] += 61.0
        noisy_key = client.post(
            "/v1/admin/tenants/noisy/keys", headers=master_h, json={"name": "k1", "role": "evaluator"}
        ).json()["raw_api_key"]
        quiet_key = client.post(
            "/v1/admin/tenants/quiet/keys", headers=master_h, json={"name": "k2", "role": "evaluator"}
        ).json()["raw_api_key"]

        # Noisy tenant makes 3 allowed requests, 4th gets 429 + Retry-After
        for i in range(3):
            ok = client.post(
                "/v1/evaluate", headers={"X-API-Key": noisy_key}, json=base_payload(ticket_id=f"n_{i}")
            )
            assert ok.status_code == 200
        blocked = client.post(
            "/v1/evaluate", headers={"X-API-Key": noisy_key}, json=base_payload(ticket_id="n_blocked")
        )
        assert blocked.status_code == 429
        assert int(blocked.headers["Retry-After"]) >= 1

        # Quiet tenant is completely unaffected!
        quiet_ok = client.post(
            "/v1/evaluate", headers={"X-API-Key": quiet_key}, json=base_payload(ticket_id="q_1")
        )
        assert quiet_ok.status_code == 200

        # Public /healthz is never blocked by tenant rate limits
        assert client.get("/healthz").status_code == 200

        # After 60.5 seconds, noisy tenant's sliding window clears and requests succeed again
        fake_mono[0] += 60.5
        recovered = client.post(
            "/v1/evaluate", headers={"X-API-Key": noisy_key}, json=base_payload(ticket_id="n_recovered")
        )
        assert recovered.status_code == 200
