"""Project-root-relative path resolution (never depends on the process CWD)."""

from __future__ import annotations

import os
from pathlib import Path

PROJECT_ROOT: Path = Path(__file__).resolve().parent.parent

DEFAULT_POLICY_PATH: Path = PROJECT_ROOT / "policy" / "v1.0.0.json"
DEFAULT_DB_PATH: Path = PROJECT_ROOT / "renewgate.db"
DEFAULT_SAMPLE_CSV_PATH: Path = PROJECT_ROOT / "data" / "sample_renewal_tickets.csv"


def resolve_project_path(value: str | os.PathLike[str] | None, default: Path) -> Path:
    """Resolve ``value`` against the project root.

    * ``None`` / empty string -> ``default``
    * absolute path -> used as-is
    * relative path -> interpreted relative to the project root (not the CWD)
    """
    if value is None or str(value).strip() == "":
        return default
    path = Path(str(value).strip()).expanduser()
    if not path.is_absolute():
        path = PROJECT_ROOT / path
    return path.resolve()


def policy_path_from_env() -> Path:
    return resolve_project_path(os.environ.get("RENEWGATE_POLICY_PATH"), DEFAULT_POLICY_PATH)


def db_path_from_env() -> Path:
    return resolve_project_path(os.environ.get("RENEWGATE_DB_PATH"), DEFAULT_DB_PATH)
