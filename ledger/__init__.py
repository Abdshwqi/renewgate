"""Append-only, tamper-evident multi-tenant audit ledgers (SQLite & PostgreSQL)."""

from __future__ import annotations

from pathlib import Path

from engine.paths import resolve_project_path
from ledger.postgres import PostgresLedger
from ledger.store import (
    GENESIS_HASH,
    ChainVerification,
    DecisionNotFoundError,
    Ledger,
    LedgerIntegrityError,
    PolicyNotFoundError,
    PolicyVersionConflictError,
    TenantAlreadyExistsError,
    TenantNotFoundError,
    compute_record_hash,
    genesis_hash_for_tenant,
    hash_api_key,
)

SUPPORTED_DATABASE_SCHEMES: tuple[str, ...] = ("postgresql://", "postgres://", "sqlite:///")


def open_ledger(db_path: str | Path, database_url: str | None = None) -> Ledger | PostgresLedger:
    """Open the configured audit ledger backend (fail-closed on unknown schemes)."""
    if database_url is None or not database_url.strip():
        return Ledger(db_path)
    url = database_url.strip()
    if url.startswith(("postgresql://", "postgres://")):
        return PostgresLedger(url)
    if url.startswith("sqlite:///"):
        raw_target = url[len("sqlite:///") :]
        if not raw_target.strip():
            raise ValueError("sqlite:/// URL must specify a database file path")
        resolved = resolve_project_path(raw_target, Path(db_path))
        return Ledger(resolved)
    raise ValueError(
        f"Unsupported RENEWGATE_DATABASE_URL scheme in {url!r}; "
        f"expected one of {', '.join(SUPPORTED_DATABASE_SCHEMES)}"
    )


__all__ = [
    "GENESIS_HASH",
    "ChainVerification",
    "DecisionNotFoundError",
    "Ledger",
    "LedgerIntegrityError",
    "PolicyNotFoundError",
    "PolicyVersionConflictError",
    "PostgresLedger",
    "SUPPORTED_DATABASE_SCHEMES",
    "TenantAlreadyExistsError",
    "TenantNotFoundError",
    "compute_record_hash",
    "genesis_hash_for_tenant",
    "hash_api_key",
    "open_ledger",
]
