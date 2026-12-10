"""Fail-closed optional API-key auth."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.config import ConfigurationError, Settings
from app.main import create_app
from engine.paths import DEFAULT_POLICY_PATH
from tests.conftest import base_payload


def _settings(db_path, require_auth: bool, api_key: str | None) -> Settings:
    return Settings(require_auth=require_auth, api_key=api_key, policy_path=DEFAULT_POLICY_PATH, db_path=db_path)


@pytest.mark.parametrize("key", [None, "", "   "])
def test_require_auth_without_key_fails_startup_from_env(monkeypatch, db_path, key):
    monkeypatch.setenv("RENEWGATE_REQUIRE_AUTH", "true")
    monkeypatch.setenv("RENEWGATE_DB_PATH", str(db_path))
    if key is None:
        monkeypatch.delenv("RENEWGATE_API_KEY", raising=False)
    else:
        monkeypatch.setenv("RENEWGATE_API_KEY", key)
    with pytest.raises(ConfigurationError):
        create_app()
    assert not db_path.exists(), "nothing may be initialized when startup fails"


def test_require_auth_without_key_fails_with_explicit_settings(db_path):
    with pytest.raises(ConfigurationError):
        create_app(_settings(db_path, True, None))


def test_invalid_require_auth_flag_fails_closed(monkeypatch):
    monkeypatch.setenv("RENEWGATE_REQUIRE_AUTH", "maybe")
    with pytest.raises(ConfigurationError):
        Settings.from_env()


def test_auth_from_env(monkeypatch, db_path):
    monkeypatch.setenv("RENEWGATE_REQUIRE_AUTH", "TRUE")
    monkeypatch.setenv("RENEWGATE_API_KEY", "s3cret-key")
    monkeypatch.setenv("RENEWGATE_DB_PATH", str(db_path))
    with TestClient(create_app()) as client:
        assert client.get("/v1/metrics").status_code == 401
        assert client.get("/v1/metrics", headers={"X-API-Key": "s3cret-key"}).status_code == 200


@pytest.fixture
def auth_client(db_path):
    with TestClient(create_app(_settings(db_path, True, "s3cret-key"))) as client:
        yield client


@pytest.mark.parametrize(
    "method,path,kwargs",
    [
        ("post", "/v1/evaluate", {"json": base_payload()}),
        ("get", "/v1/metrics", {}),
        ("post", "/v1/backtest", {"json": {"tickets": []}}),
        ("post", "/v1/reconcile/dec_x", {"json": {"actual_stripe_status": "succeeded"}}),
        ("get", "/v1/policy", {}),
        ("get", "/v1/ledger/verify", {}),
    ],
)
def test_missing_or_invalid_key_rejected(auth_client, db_path, method, path, kwargs):
    assert getattr(auth_client, method)(path, **kwargs).status_code == 401
    bad = {"X-API-Key": "wrong"}
    assert getattr(auth_client, method)(path, headers=bad, **kwargs).status_code == 401
    assert getattr(auth_client, method)(path, headers={"X-API-Key": ""}, **kwargs).status_code == 401


def test_valid_key_accepted(auth_client):
    r = auth_client.post("/v1/evaluate", json=base_payload(), headers={"X-API-Key": "s3cret-key"})
    assert r.status_code == 200
    assert r.json()["verdict"] == "AUTO_APPROVE"


def test_unauthenticated_request_writes_nothing(auth_client):
    auth_client.post("/v1/evaluate", json=base_payload())
    assert auth_client.app.state.ledger.row_count() == 0


def test_auth_required_by_default(monkeypatch, db_path):
    monkeypatch.delenv("RENEWGATE_REQUIRE_AUTH", raising=False)
    monkeypatch.delenv("RENEWGATE_API_KEY", raising=False)
    monkeypatch.setenv("RENEWGATE_DB_PATH", str(db_path))
    # Secure default: with no explicit opt-out and no key, the gateway refuses to start.
    with pytest.raises(ConfigurationError):
        create_app()
    monkeypatch.setenv("RENEWGATE_API_KEY", "default-on-key")
    with TestClient(create_app()) as client:
        assert client.get("/v1/metrics").status_code == 401
        assert client.get("/v1/metrics", headers={"X-API-Key": "default-on-key"}).status_code == 200


def test_explicit_local_dev_opt_out_still_works(monkeypatch, db_path):
    monkeypatch.setenv("RENEWGATE_REQUIRE_AUTH", "false")
    monkeypatch.delenv("RENEWGATE_API_KEY", raising=False)
    monkeypatch.setenv("RENEWGATE_DB_PATH", str(db_path))
    with TestClient(create_app()) as client:
        assert client.get("/v1/metrics").status_code == 200


def test_live_mode_without_auth_refuses_to_start(db_path):
    settings = Settings(
        require_auth=False,
        api_key=None,
        policy_path=DEFAULT_POLICY_PATH,
        db_path=db_path,
        execution_mode="live",
        stripe_api_key="sk_test_x",
    )
    with pytest.raises(ConfigurationError, match="REQUIRE_AUTH"):
        create_app(settings)


@pytest.mark.parametrize("placeholder", ["rg_live_replace_with_32_byte_secret", "change_me_in_production"])
def test_placeholder_master_key_is_rejected(db_path, placeholder):
    with pytest.raises(ConfigurationError, match="placeholder"):
        create_app(_settings(db_path, True, placeholder))


@pytest.mark.parametrize(
    "kwargs",
    [
        {"audit_signing_key": "audit_hmac_replace_with_32_byte_secret"},
        {"audit_signing_key": "renewgate_pilot_audit_signing_key"},
        {"stripe_api_key": "sk_test_replace_me"},
        {"stripe_webhook_secret": "whsec_replace_me"},
    ],
)
def test_placeholder_integration_and_audit_secrets_are_rejected(db_path, kwargs):
    settings = Settings(
        require_auth=True,
        api_key="real_random_master_key",
        policy_path=DEFAULT_POLICY_PATH,
        db_path=db_path,
        **kwargs,
    )
    with pytest.raises(ConfigurationError, match="placeholder"):
        create_app(settings)


def test_live_tenants_cannot_exist_on_an_unauthenticated_gateway(db_path):
    # Auth off: creating a live tenant is refused.
    with TestClient(create_app(_settings(db_path, False, None))) as client:
        r = client.post(
            "/v1/admin/tenants",
            json={"tenant_id": "acme", "display_name": "Acme", "execution_mode": "live", "stripe_api_key": "sk_test_x"},
        )
        assert r.status_code == 400

    # A live tenant created while auth was on blocks a later unauthenticated restart.
    with TestClient(create_app(_settings(db_path, True, "s3cret-key"))) as client:
        r = client.post(
            "/v1/admin/tenants",
            headers={"X-API-Key": "s3cret-key"},
            json={"tenant_id": "acme", "display_name": "Acme", "execution_mode": "live", "stripe_api_key": "sk_test_x"},
        )
        assert r.status_code == 201, r.text
    with pytest.raises(ConfigurationError, match="acme"):
        create_app(_settings(db_path, False, None))


def test_healthz_is_public(auth_client):
    r = auth_client.get("/healthz")
    assert r.status_code == 200 and r.json()["auth_required"] is True
