from __future__ import annotations

import os
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

# Keep the module-level ``app.main.app`` (created at import) away from the
# project's real renewgate.db and from any developer auth settings.
_SESSION_DIR = tempfile.mkdtemp(prefix="renewgate-tests-")
os.environ["RENEWGATE_IGNORE_DOTENV"] = "1"
os.environ["RENEWGATE_DB_PATH"] = str(Path(_SESSION_DIR) / "import-time.db")
os.environ["RENEWGATE_REQUIRE_AUTH"] = "false"
for _var in (
    "RENEWGATE_API_KEY",
    "RENEWGATE_POLICY_PATH",
    "RENEWGATE_DATABASE_URL",
    "RENEWGATE_EXECUTION_MODE",
    "RENEWGATE_STRIPE_API_KEY",
    "RENEWGATE_STRIPE_WEBHOOK_SECRET",
    "RENEWGATE_AUDIT_SIGNING_KEY",
    "RENEWGATE_SECRETS_ENCRYPTION_KEY",
    "RENEWGATE_REQUIRE_SECRETS_ENCRYPTION",
    "RENEWGATE_RATE_LIMIT_PER_MINUTE",
):
    os.environ.pop(_var, None)

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.config import Settings  # noqa: E402
from app.main import create_app  # noqa: E402
from engine.models import PolicyConfig, RefundEvaluationRequest  # noqa: E402
from engine.paths import DEFAULT_POLICY_PATH, PROJECT_ROOT  # noqa: E402
from ledger import Ledger  # noqa: E402

SAMPLE_CSV = PROJECT_ROOT / "data" / "sample_renewal_tickets.csv"
PAID_AT = datetime(2026, 11, 2, 12, 0, tzinfo=timezone.utc)


def iso(dt: datetime) -> str:
    return dt.isoformat().replace("+00:00", "Z")


def base_payload(**overrides: Any) -> dict[str, Any]:
    """A clean AUTO_APPROVE request (JSON-shaped, ISO strings)."""
    requested = PAID_AT + timedelta(hours=5)
    payload: dict[str, Any] = {
        "ticket_id": "tkt_test_0001",
        "customer_id": "cus_test_0001",
        "stripe_invoice_id": "in_test_0001",
        "stripe_charge_id": "ch_test_0001",
        "amount_cents": 2900,
        "currency": "usd",
        "renewal_paid_at": iso(PAID_AT),
        "requested_at": iso(requested),
        "post_renewal_usage_events": 1,
        "usage_synced_at": iso(requested - timedelta(minutes=2)),
        "prior_refund_in_cycle": False,
        "prior_refunds_last_12m": 0,
        "has_open_dispute": False,
    }
    payload.update(overrides)
    return payload


def make_request(**overrides: Any) -> RefundEvaluationRequest:
    return RefundEvaluationRequest.model_validate(base_payload(**overrides))


@pytest.fixture
def policy() -> PolicyConfig:
    return PolicyConfig()


@pytest.fixture
def db_path(tmp_path: Path) -> Path:
    return tmp_path / "renewgate-test.db"


@pytest.fixture
def ledger(db_path: Path) -> Ledger:
    return Ledger(db_path)


@pytest.fixture
def settings(db_path: Path) -> Settings:
    return Settings(require_auth=False, api_key=None, policy_path=DEFAULT_POLICY_PATH, db_path=db_path)


@pytest.fixture
def app(settings: Settings):
    return create_app(settings)


@pytest.fixture
def client(app) -> TestClient:
    with TestClient(app) as c:
        yield c


@pytest.fixture
def sample_csv_bytes() -> bytes:
    if not SAMPLE_CSV.exists():
        pytest.fail("data/sample_renewal_tickets.csv missing: run scripts/generate_sample_dataset.py")
    return SAMPLE_CSV.read_bytes()
