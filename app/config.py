"""Runtime settings (fail-closed)."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from engine.models import validate_escalation_webhook_url
from engine.paths import PROJECT_ROOT, db_path_from_env, policy_path_from_env
from ledger.crypto import SecretBox, SecretEncryptionError

_TRUE = {"true", "1", "yes", "on"}
_FALSE = {"false", "0", "no", "off", ""}
EXECUTION_MODES: tuple[str, ...] = ("decision_only", "shadow", "live")
SUPPORTED_DB_SCHEMES: tuple[str, ...] = ("postgresql://", "postgres://", "sqlite:///")
DEFAULT_MAX_REQUEST_AGE_MINUTES = 15
DEFAULT_RATE_LIMIT_PER_MINUTE = 120
# Fragments of the example secrets shipped in .env.example; never acceptable at runtime.
PLACEHOLDER_SECRET_MARKERS: tuple[str, ...] = (
    "replace_with",
    "replace_me",
    "change_me",
    "renewgate_pilot_",
)


class ConfigurationError(RuntimeError):
    pass


def _parse_bool_env(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    token = raw.strip().lower()
    if token in _TRUE:
        return True
    if token in _FALSE:
        return False
    # Fail closed: an unparseable security flag aborts startup.
    raise ConfigurationError(f"{name} has invalid boolean value {raw!r}")


def _parse_positive_int_env(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw.strip())
    except ValueError as exc:
        raise ConfigurationError(f"{name} must be a positive integer, got {raw!r}") from exc
    if value <= 0:
        raise ConfigurationError(f"{name} must be a positive integer, got {raw!r}")
    return value


def _clean_optional_env(name: str) -> str | None:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return None
    return raw.strip()


def load_dotenv_if_present(dotenv_path: Path | None = None) -> None:
    """Load key=value pairs from ``.env`` when not running under pytest."""
    if os.environ.get("RENEWGATE_IGNORE_DOTENV") == "1" or "PYTEST_CURRENT_TEST" in os.environ:
        return
    target = dotenv_path if dotenv_path is not None else (PROJECT_ROOT / ".env")
    if not target.is_file():
        return
    for raw_line in target.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        if key:
            os.environ.setdefault(key, val)


@dataclass(frozen=True)
class Settings:
    require_auth: bool
    api_key: str | None
    policy_path: Path
    db_path: Path
    database_url: str | None = None
    execution_mode: str = "decision_only"
    stripe_api_key: str | None = None
    stripe_webhook_secret: str | None = None
    stripe_api_base: str = "https://api.stripe.com"
    audit_signing_key: str | None = None
    max_request_age_minutes: int = DEFAULT_MAX_REQUEST_AGE_MINUTES
    secrets_encryption_key: str | None = None
    require_secrets_encryption: bool = False
    rate_limit_per_minute: int = DEFAULT_RATE_LIMIT_PER_MINUTE
    escalation_webhook_url: str | None = None

    @classmethod
    def from_env(cls) -> "Settings":
        load_dotenv_if_present()
        raw_mode = os.environ.get("RENEWGATE_EXECUTION_MODE", "decision_only")
        mode = raw_mode.strip().lower() if raw_mode is not None else "decision_only"
        api_base = _clean_optional_env("RENEWGATE_STRIPE_API_BASE") or "https://api.stripe.com"
        settings = cls(
            # Secure by default: local unauthenticated mode must be opted into explicitly.
            require_auth=_parse_bool_env("RENEWGATE_REQUIRE_AUTH", True),
            api_key=_clean_optional_env("RENEWGATE_API_KEY"),
            policy_path=policy_path_from_env(),
            db_path=db_path_from_env(),
            database_url=_clean_optional_env("RENEWGATE_DATABASE_URL"),
            execution_mode=mode,
            stripe_api_key=_clean_optional_env("RENEWGATE_STRIPE_API_KEY"),
            stripe_webhook_secret=_clean_optional_env("RENEWGATE_STRIPE_WEBHOOK_SECRET"),
            stripe_api_base=api_base.rstrip("/"),
            audit_signing_key=_clean_optional_env("RENEWGATE_AUDIT_SIGNING_KEY"),
            max_request_age_minutes=_parse_positive_int_env(
                "RENEWGATE_MAX_REQUEST_AGE_MINUTES", DEFAULT_MAX_REQUEST_AGE_MINUTES
            ),
            secrets_encryption_key=_clean_optional_env("RENEWGATE_SECRETS_ENCRYPTION_KEY"),
            require_secrets_encryption=_parse_bool_env("RENEWGATE_REQUIRE_SECRETS_ENCRYPTION", False),
            rate_limit_per_minute=_parse_positive_int_env(
                "RENEWGATE_RATE_LIMIT_PER_MINUTE", DEFAULT_RATE_LIMIT_PER_MINUTE
            ),
            escalation_webhook_url=_clean_optional_env("RENEWGATE_ESCALATION_WEBHOOK_URL"),
        )
        settings.validate()
        return settings

    @property
    def ledger_backend(self) -> str:
        if self.database_url and self.database_url.strip().startswith(("postgresql://", "postgres://")):
            return "postgresql"
        return "sqlite"

    def validate(self) -> None:
        if self.require_auth and not (self.api_key and self.api_key.strip()):
            raise ConfigurationError(
                "RENEWGATE_REQUIRE_AUTH=true but RENEWGATE_API_KEY is missing or empty; refusing to start"
            )
        for env_name, secret_value in (
            ("RENEWGATE_API_KEY", self.api_key),
            ("RENEWGATE_AUDIT_SIGNING_KEY", self.audit_signing_key),
            ("RENEWGATE_STRIPE_API_KEY", self.stripe_api_key),
            ("RENEWGATE_STRIPE_WEBHOOK_SECRET", self.stripe_webhook_secret),
            ("RENEWGATE_SECRETS_ENCRYPTION_KEY", self.secrets_encryption_key),
        ):
            if secret_value and any(marker in secret_value.lower() for marker in PLACEHOLDER_SECRET_MARKERS):
                raise ConfigurationError(
                    f"{env_name} still holds a placeholder/example value; set a real random secret or unset it"
                )
        if self.require_secrets_encryption and not (
            self.secrets_encryption_key and self.secrets_encryption_key.strip()
        ):
            raise ConfigurationError(
                "RENEWGATE_REQUIRE_SECRETS_ENCRYPTION=true but RENEWGATE_SECRETS_ENCRYPTION_KEY is missing"
            )
        if self.secrets_encryption_key is not None:
            try:
                SecretBox.from_key_string(self.secrets_encryption_key)
            except SecretEncryptionError as exc:
                raise ConfigurationError(str(exc)) from exc
        if self.database_url is not None and self.database_url.strip():
            url = self.database_url.strip()
            if not url.startswith(SUPPORTED_DB_SCHEMES):
                raise ConfigurationError(
                    f"RENEWGATE_DATABASE_URL has unsupported scheme {url!r}; "
                    f"expected one of {', '.join(SUPPORTED_DB_SCHEMES)}"
                )
            if url.startswith("sqlite:///") and not url[len("sqlite:///") :].strip():
                raise ConfigurationError("RENEWGATE_DATABASE_URL sqlite:/// must include a file path")
        if self.execution_mode not in EXECUTION_MODES:
            raise ConfigurationError(
                f"RENEWGATE_EXECUTION_MODE={self.execution_mode!r} is invalid; "
                f"expected one of {', '.join(EXECUTION_MODES)}"
            )
        if self.execution_mode == "live" and not (self.stripe_api_key and self.stripe_api_key.strip()):
            raise ConfigurationError(
                "RENEWGATE_EXECUTION_MODE='live' requires RENEWGATE_STRIPE_API_KEY; refusing to start"
            )
        if self.execution_mode == "live" and not self.require_auth:
            raise ConfigurationError(
                "RENEWGATE_EXECUTION_MODE='live' requires RENEWGATE_REQUIRE_AUTH=true: an unauthenticated "
                "gateway must never move money; refusing to start"
            )
        if isinstance(self.max_request_age_minutes, bool) or not isinstance(self.max_request_age_minutes, int) or (
            self.max_request_age_minutes <= 0
        ):
            raise ConfigurationError("max_request_age_minutes must be a positive integer")
        if isinstance(self.rate_limit_per_minute, bool) or not isinstance(self.rate_limit_per_minute, int) or (
            self.rate_limit_per_minute <= 0
        ):
            raise ConfigurationError("rate_limit_per_minute must be a positive integer")
        if self.escalation_webhook_url is not None:
            try:
                validate_escalation_webhook_url(self.escalation_webhook_url)
            except ValueError as exc:
                raise ConfigurationError(f"RENEWGATE_ESCALATION_WEBHOOK_URL is invalid: {exc}") from exc
