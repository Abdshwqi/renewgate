"""Runtime settings (fail-closed)."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from engine.paths import db_path_from_env, policy_path_from_env

_TRUE = {"true", "1", "yes", "on"}
_FALSE = {"false", "0", "no", "off", ""}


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


@dataclass(frozen=True)
class Settings:
    require_auth: bool
    api_key: str | None
    policy_path: Path
    db_path: Path

    @classmethod
    def from_env(cls) -> "Settings":
        api_key = os.environ.get("RENEWGATE_API_KEY")
        settings = cls(
            require_auth=_parse_bool_env("RENEWGATE_REQUIRE_AUTH", False),
            api_key=api_key if api_key and api_key.strip() else None,
            policy_path=policy_path_from_env(),
            db_path=db_path_from_env(),
        )
        settings.validate()
        return settings

    def validate(self) -> None:
        if self.require_auth and not (self.api_key and self.api_key.strip()):
            raise ConfigurationError(
                "RENEWGATE_REQUIRE_AUTH=true but RENEWGATE_API_KEY is missing or empty; refusing to start"
            )
