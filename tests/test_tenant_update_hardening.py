"""Tenant updates: only the operator turns money on, default-tenant changes survive restarts,
and the dashboard sends only the fields that were changed."""

from __future__ import annotations

import dataclasses
import json
import sqlite3
import threading
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient
from streamlit.testing.v1 import AppTest

from app.config import ConfigurationError, Settings
from app.main import create_app
from engine.models import PolicyConfig, TenantUpdateRequest
from engine.paths import DEFAULT_POLICY_PATH, PROJECT_ROOT
from ledger import PostgresLedger
from ledger.store import (
    DefaultTenantConfigError,
    default_tenant_env_changes,
    env_setting_fingerprint,
)
from tests.test_postgres_ledger import _PgEmulatedConn

MASTER_KEY = "tenant_update_master_key_value"
MASTER = {"X-API-Key": MASTER_KEY}
SLACK_URL = "https://hooks.slack.com/services/T1/B1/patched"
DASHBOARD = str(PROJECT_ROOT / "dashboard" / "app.py")


def _settings(tmp_path: Path, **overrides) -> Settings:
    values = {
        "require_auth": True,
        "api_key": MASTER_KEY,
        "policy_path": DEFAULT_POLICY_PATH,
        "db_path": tmp_path / "tenants.db",
        "execution_mode": "decision_only",
    }
    values.update(overrides)
    return Settings(**values)


def _default_tenant(client: TestClient) -> dict:
    return next(t for t in client.get("/v1/admin/tenants", headers=MASTER).json() if t["tenant_id"] == "default")


def _runtime(app) -> dict:
    return app.state.ledger.get_tenant_runtime_secrets("default")


# --------------------------------------------------------------------------- #
# Going live is the operator's call
# --------------------------------------------------------------------------- #
def test_only_the_master_key_switches_a_tenant_to_live(tmp_path: Path):
    with TestClient(create_app(_settings(tmp_path))) as client:
        client.post(
            "/v1/admin/tenants",
            headers=MASTER,
            json={"tenant_id": "acme", "display_name": "Acme", "execution_mode": "shadow",
                  "stripe_api_key": "sk_test_acme"},
        )
        admin = client.post(
            "/v1/admin/tenants/acme/keys", headers=MASTER, json={"name": "acme admin", "role": "admin"}
        ).json()["raw_api_key"]
        as_admin = {"X-API-Key": admin}

        refused = client.patch("/v1/admin/tenants/acme", headers=as_admin, json={"execution_mode": "live"})
        assert refused.status_code == 403
        assert "master" in refused.json()["detail"]
        assert client.get("/v1/admin/tenants", headers=as_admin).json()[0]["execution_mode"] == "shadow"

        # Other changes in the same request are not applied either.
        refused = client.patch(
            "/v1/admin/tenants/acme", headers=as_admin, json={"display_name": "Renamed", "execution_mode": "live"}
        )
        assert refused.status_code == 403
        assert client.get("/v1/admin/tenants", headers=as_admin).json()[0]["display_name"] == "Acme"

        assert client.patch("/v1/admin/tenants/acme", headers=MASTER, json={"execution_mode": "live"}).status_code == 200

        # The tenant's admin can always step back.
        stepped_back = client.patch("/v1/admin/tenants/acme", headers=as_admin, json={"execution_mode": "decision_only"})
        assert stepped_back.status_code == 200
        assert stepped_back.json()["execution_mode"] == "decision_only"


# --------------------------------------------------------------------------- #
# Default tenant: whichever change came last wins
# --------------------------------------------------------------------------- #
def test_patch_to_the_default_tenant_survives_a_restart(tmp_path: Path):
    settings = _settings(tmp_path)
    with TestClient(create_app(settings)) as client:
        r = client.patch(
            "/v1/admin/tenants/default",
            headers=MASTER,
            json={"execution_mode": "shadow", "stripe_api_key": "sk_test_from_patch",
                  "escalation_webhook_url": SLACK_URL},
        )
        assert r.status_code == 200, r.text

    app = create_app(settings)  # same environment
    with TestClient(app) as client:
        tenant = _default_tenant(client)
        assert tenant["execution_mode"] == "shadow"
        assert tenant["stripe_api_key_configured"] is True
        assert tenant["escalation_webhook_configured"] is True
        assert _runtime(app)["stripe_api_key"] == "sk_test_from_patch"
        assert client.get("/healthz").json()["stripe_configured"] is True


def test_a_changed_environment_variable_still_wins(tmp_path: Path):
    settings = _settings(tmp_path, stripe_api_key="sk_test_env_one")
    with TestClient(create_app(settings)) as client:
        client.patch(
            "/v1/admin/tenants/default",
            headers=MASTER,
            json={"execution_mode": "shadow", "stripe_api_key": "sk_test_from_patch"},
        )

    changed = dataclasses.replace(settings, execution_mode="live", stripe_api_key="sk_test_env_two")
    app = create_app(changed)
    with TestClient(app):
        runtime = _runtime(app)
        assert runtime["execution_mode"] == "live"
        assert runtime["stripe_api_key"] == "sk_test_env_two"


def test_removing_a_variable_clears_only_the_value_it_set(tmp_path: Path):
    settings = _settings(tmp_path, stripe_api_key="sk_test_env", escalation_webhook_url=SLACK_URL)
    with TestClient(create_app(settings)) as client:
        # The Slack URL is replaced through PATCH; the Stripe key stays the environment's.
        client.patch(
            "/v1/admin/tenants/default",
            headers=MASTER,
            json={"escalation_webhook_url": "https://hooks.slack.com/services/T9/B9/dashboard"},
        )

    removed = dataclasses.replace(settings, stripe_api_key=None, escalation_webhook_url=None)
    app = create_app(removed)
    with TestClient(app) as client:
        tenant = _default_tenant(client)
        assert tenant["stripe_api_key_configured"] is False  # it was the environment's own value
        assert _runtime(app)["escalation_webhook_url"] == "https://hooks.slack.com/services/T9/B9/dashboard"


def test_live_default_tenant_without_its_key_refuses_to_start(tmp_path: Path):
    settings = _settings(tmp_path, stripe_api_key="sk_test_env")
    with TestClient(create_app(settings)) as client:
        assert client.patch(
            "/v1/admin/tenants/default", headers=MASTER, json={"execution_mode": "live"}
        ).status_code == 200

    with pytest.raises(ConfigurationError, match="RENEWGATE_STRIPE_API_KEY"):
        create_app(dataclasses.replace(settings, stripe_api_key=None))


def test_first_start_on_an_existing_database_keeps_the_old_behaviour():
    current = {"execution_mode": "decision_only", "stripe_api_key": None,
               "stripe_webhook_secret": None, "escalation_webhook_url": None}
    env = {"execution_mode": "shadow", "stripe_api_key": "sk_test_env",
           "stripe_webhook_secret": None, "escalation_webhook_url": None}
    assert default_tenant_env_changes(env, {}, current) == {"execution_mode": "shadow", "stripe_api_key": "sk_test_env"}


def test_fingerprints_do_not_store_the_secrets(tmp_path: Path):
    app = create_app(_settings(tmp_path, stripe_api_key="sk_test_very_secret_value",
                               stripe_webhook_secret="whsec_very_secret_value"))
    with TestClient(app):
        pass
    with sqlite3.connect(tmp_path / "tenants.db") as conn:
        rows = dict(conn.execute("SELECT setting, fingerprint FROM default_tenant_env").fetchall())
    assert rows["stripe_api_key"] == env_setting_fingerprint("stripe_api_key", "sk_test_very_secret_value")
    assert not any("secret" in value for value in rows.values())
    assert rows["escalation_webhook_url"] == "unset"


def test_postgres_backend_follows_the_same_rule(tmp_path: Path):
    backing = tmp_path / "pg.sqlite"
    recorded: list[str] = []
    lock = threading.Lock()

    def connect(_url: str) -> _PgEmulatedConn:
        return _PgEmulatedConn(backing, recorded, lock)

    url = "postgresql://renewgate:secret@localhost:5432/renewgate"
    env = {"execution_mode": "shadow", "stripe_api_key": "sk_test_env", "stripe_webhook_secret": None}
    ledger = PostgresLedger(url, connect_fn=connect)
    ledger.configure_default_tenant(**env, seed_policy=PolicyConfig())
    ledger.update_tenant("default", TenantUpdateRequest(execution_mode="decision_only", escalation_webhook_url=SLACK_URL))

    restarted = PostgresLedger(url, connect_fn=connect)
    restarted.configure_default_tenant(**env, seed_policy=PolicyConfig())
    runtime = restarted.get_tenant_runtime_secrets("default")
    assert runtime["execution_mode"] == "decision_only"
    assert runtime["escalation_webhook_url"] == SLACK_URL

    restarted.configure_default_tenant(**{**env, "stripe_api_key": None}, seed_policy=PolicyConfig())
    assert restarted.get_tenant_runtime_secrets("default")["stripe_api_key"] is None
    assert any("ON CONFLICT (setting) DO UPDATE" in sql for sql in recorded)

    # Live through PATCH, then the environment sets a new key: the newer change wins.
    restarted.update_tenant("default", TenantUpdateRequest(stripe_api_key="sk_test_patched", execution_mode="live"))
    restarted.configure_default_tenant(**{**env, "stripe_api_key": "sk_test_env_again"}, seed_policy=PolicyConfig())
    assert restarted.get_tenant_runtime_secrets("default")["stripe_api_key"] == "sk_test_env_again"
    # Removing that key would leave a live tenant without one.
    with pytest.raises(DefaultTenantConfigError):
        restarted.configure_default_tenant(**{**env, "stripe_api_key": None}, seed_policy=PolicyConfig())
    assert restarted.get_tenant_runtime_secrets("default")["stripe_api_key"] == "sk_test_env_again"


# --------------------------------------------------------------------------- #
# Dashboard sends only what changed
# --------------------------------------------------------------------------- #
@pytest.fixture
def dashboard(monkeypatch):
    sent: list[tuple[str, str, object]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method != "PATCH":  # health check, escalation queue, ...: not under test
            return httpx.Response(503, json={"detail": "not available in this test"})
        sent.append((request.method, request.url.path, json.loads(request.content or b"null")))
        return httpx.Response(200, json={"tenant_id": "default", "execution_mode": "live",
                                         "stripe_api_key_configured": True, "escalation_webhook_configured": False})

    real_client = httpx.Client
    monkeypatch.setattr(httpx, "Client", lambda *a, **kw: real_client(*a, transport=httpx.MockTransport(handler), **kw))
    monkeypatch.setenv("RENEWGATE_DASHBOARD_OFFLINE", "false")
    monkeypatch.setenv("RENEWGATE_API_URL", "http://renewgate.test")
    at = AppTest.from_file(DASHBOARD, default_timeout=60)
    at.run()
    assert not at.exception
    return at, sent


def test_dashboard_rotating_a_secret_leaves_the_mode_alone(dashboard):
    at, sent = dashboard
    at.text_input(key="upd_tenant_stripe_key").set_value("sk_test_rotated")
    at.button(key="submit_tenant_update").click().run()
    assert not at.exception
    assert sent == [("PATCH", "/v1/admin/tenants/default", {"stripe_api_key": "sk_test_rotated"})]


def test_dashboard_sends_the_mode_only_when_chosen(dashboard):
    at, sent = dashboard
    at.button(key="submit_tenant_update").click().run()
    assert not at.exception
    assert sent == []
    assert any("Nothing to update" in w.value for w in at.warning)

    at.get_by_key("upd_tenant_mode").set_value("shadow")
    at.button(key="submit_tenant_update").click().run()
    assert not at.exception
    assert sent == [("PATCH", "/v1/admin/tenants/default", {"execution_mode": "shadow"})]
