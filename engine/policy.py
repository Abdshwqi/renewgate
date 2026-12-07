"""Policy file loading (fail-closed: any parse/validation error aborts)."""

from __future__ import annotations

import json
from pathlib import Path

from engine.models import PolicyConfig
from engine.paths import policy_path_from_env


class PolicyLoadError(RuntimeError):
    pass


def load_policy(path: Path | None = None) -> PolicyConfig:
    policy_path = path if path is not None else policy_path_from_env()
    try:
        raw = json.loads(Path(policy_path).read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise PolicyLoadError(f"policy file not found: {policy_path}") from exc
    except json.JSONDecodeError as exc:
        raise PolicyLoadError(f"policy file is not valid JSON: {policy_path}: {exc}") from exc
    try:
        return PolicyConfig.model_validate(raw)
    except Exception as exc:  # pydantic.ValidationError
        raise PolicyLoadError(f"policy file failed validation: {policy_path}: {exc}") from exc
