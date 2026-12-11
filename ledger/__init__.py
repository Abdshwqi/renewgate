"""Append-only, tamper-evident multi-tenant audit ledgers (SQLite & PostgreSQL)."""

from __future__ import annotations

from pathlib import Path

from engine.paths import resolve_project_path
from ledger.crypto import ENVELOPE_PREFIX, SecretBox, SecretEncryptionError, is_encrypted_envelope
from ledger.postgres import PostgresLedger
from ledger.store import (
    GENESIS_HASH,
    ChainVerification,
    DecisionNotFoundError,
    DefaultTenantConfigError,
    Ledger,
    LedgerIntegrityError,
    PolicyNotFoundError,
    PolicyVersionConflictError,
    RefundOperationConflict,
    RefundOperationNotFoundError,
    TenantAlreadyExistsError,
    TenantNotFoundError,
    compute_record_hash,
    genesis_hash_for_tenant,
    hash_api_key,
)

SUPPORTED_DATABASE_SCHEMES: tuple[str, ...] = ("postgresql://", "postgres://", "sqlite:///")


def open_ledger(
    db_path: str | Path,
    database_url: str | None = None,
    *,
    secrets_encryption_key: str | None = None,
) -> Ledger | PostgresLedger:
    """Open the configured audit ledger backend (fail-closed on unknown schemes)."""
    box = SecretBox.from_key_string(secrets_encryption_key)
    if database_url is None or not database_url.strip():
        return Ledger(db_path, secret_box=box)
    url = database_url.strip()
    if url.startswith(("postgresql://", "postgres://")):
        return PostgresLedger(url, secret_box=box)
    if url.startswith("sqlite:///"):
        raw_target = url[len("sqlite:///") :]
        if not raw_target.strip():
            raise ValueError("sqlite:/// URL must specify a database file path")
        resolved = resolve_project_path(raw_target, Path(db_path))
        return Ledger(resolved, secret_box=box)
    raise ValueError(
        f"Unsupported RENEWGATE_DATABASE_URL scheme in {url!r}; "
        f"expected one of {', '.join(SUPPORTED_DATABASE_SCHEMES)}"
    )


__all__ = [
    "ENVELOPE_PREFIX",
    "GENESIS_HASH",
    "ChainVerification",
    "DecisionNotFoundError",
    "DefaultTenantConfigError",
    "Ledger",
    "LedgerIntegrityError",
    "PolicyNotFoundError",
    "PolicyVersionConflictError",
    "PostgresLedger",
    "RefundOperationConflict",
    "RefundOperationNotFoundError",
    "SUPPORTED_DATABASE_SCHEMES",
    "SecretBox",
    "SecretEncryptionError",
    "TenantAlreadyExistsError",
    "TenantNotFoundError",
    "compute_record_hash",
    "genesis_hash_for_tenant",
    "hash_api_key",
    "is_encrypted_envelope",
    "open_ledger",
]
