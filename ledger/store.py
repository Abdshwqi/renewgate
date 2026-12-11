"""Append-only, tamper-evident multi-tenant SQLite audit ledger, RBAC keys,
immutable policy registry, and usage telemetry store.

* ``PRAGMA journal_mode=WAL``; every write is serialized with a process-wide
  ``threading.Lock`` *and* ``BEGIN IMMEDIATE`` (which also serializes writers
  across processes).
* Every tenant has an isolated hash chain anchored at ``genesis_hash_for_tenant``
  (``"0"*64`` for ``"default"``; ``sha256("renewgate:genesis:" + tenant_id)``
  for named tenants so cross-tenant row transplant breaks verification).
* SQLite triggers refuse UPDATE/DELETE on ``audit_ledger``, ``reconciliations``
  and ``policies`` (immutable published policy versions).
* ``refund_operations`` holds at most one RenewGate refund per Stripe charge. It is
  reserved in the transaction that records the approving decision and carried to a
  known outcome with that decision's idempotency key; every outcome is also appended
  to the reconciliation chain in the same transaction.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
import threading
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator

from engine.canonical import canonical_json
from ledger.crypto import SecretBox, is_encrypted_envelope
from engine.models import (
    FACTS_SOURCES,
    ApiKeyCreateRequest,
    ApiKeyIssued,
    ApiKeyRecord,
    AuthenticatedPrincipal,
    EligibilityVerdict,
    EngineInput,
    ExecutionMode,
    FactsSource,
    PolicyConfig,
    PolicyVersionRecord,
    ReconciliationRecord,
    ReconciliationRequest,
    RefundOperation,
    TenantConfig,
    TenantCreateRequest,
    TenantUpdateRequest,
    UsageIngestRequest,
    UsageIngestResponse,
    UsageSignalSnapshot,
    refund_idempotency_key,
    validate_tenant_id,
)

GENESIS_HASH = "0" * 64

# Columns covered by record_hash: everything except id, tenant_id, created_at
# and record_hash itself (tenant binding is enforced via the tenant genesis root).
HASHED_COLUMNS: tuple[str, ...] = (
    "decision_id",
    "ticket_id",
    "customer_id",
    "stripe_invoice_id",
    "stripe_charge_id",
    "policy_version",
    "usage_snapshot_json",
    "verdict",
    "verdict_json",
    "prev_hash",
)
# Hashed only when non-NULL, so rows written before the column existed keep verifying,
# while the provenance of every newer row is covered by its record_hash.
OPTIONAL_HASHED_COLUMNS: tuple[str, ...] = ("facts_source",)
LEDGER_RECORD_COLUMNS: tuple[str, ...] = HASHED_COLUMNS + OPTIONAL_HASHED_COLUMNS
# Rows counted in operational metrics: everything except advisory caller-supplied decisions.
COUNTED_IN_METRICS_SQL = "(facts_source IS NULL OR facts_source <> 'caller_supplied')"

# Reconciliations (refund results, reviewer overrides) form a second per-tenant chain with
# its own head. recorded_by is the authenticated actor that wrote the row (an API key id,
# the master key, or a system component); it is set by the server, never by the caller.
RECONCILIATION_HASHED_COLUMNS: tuple[str, ...] = (
    "decision_id",
    "stripe_refund_id",
    "actual_stripe_status",
    "reviewer_id",
    "override_verdict",
    "override_reason",
    "reconciled_at",
    "recorded_by",
    "prev_hash",
)
RECONCILIATION_ROW_COLUMNS: tuple[str, ...] = ("id", *RECONCILIATION_HASHED_COLUMNS, "record_hash")
MAX_RECORDED_BY_LEN = 128

REFUND_OPERATION_COLUMNS: tuple[str, ...] = (
    "stripe_charge_id",
    "decision_id",
    "ticket_id",
    "amount_cents",
    "currency",
    "idempotency_key",
    "state",
    "attempts",
    "stripe_refund_id",
    "last_error",
    "created_at",
    "first_submitted_at",
    "updated_at",
)
REFUND_OPERATION_SELECT = f"SELECT {', '.join(REFUND_OPERATION_COLUMNS)} FROM refund_operations"
# Refund statuses that mean Stripe created a refund that is paid out or on its way.
EXECUTED_REFUND_STATUSES: tuple[str, ...] = ("succeeded", "pending", "requires_action")
REFUND_ATTEMPT_OUTCOMES: tuple[str, ...] = ("completed", "failed", "unknown")
MAX_REFUND_ERROR_LEN = 500
# Shared by both backends: format with p="?" (SQLite) or p="%s" (PostgreSQL).
REFUND_OPERATION_BY_CHARGE_SQL = REFUND_OPERATION_SELECT + " WHERE tenant_id = {p} AND stripe_charge_id = {p}"
REFUND_OPERATION_INSERT_SQL = (
    "INSERT INTO refund_operations (tenant_id, " + ", ".join(REFUND_OPERATION_COLUMNS) + ") VALUES ("
    + ", ".join("{p}" for _ in range(len(REFUND_OPERATION_COLUMNS) + 1)) + ")"
)
REFUND_ATTEMPT_START_SQL = (
    "UPDATE refund_operations SET state = 'submitted', attempts = attempts + 1, "
    "first_submitted_at = COALESCE(first_submitted_at, {p}), updated_at = {p} "
    "WHERE tenant_id = {p} AND stripe_charge_id = {p}"
)
REFUND_ATTEMPT_FINISH_SQL = (
    "UPDATE refund_operations SET state = {p}, stripe_refund_id = COALESCE({p}, stripe_refund_id), "
    "last_error = {p}, updated_at = {p} WHERE tenant_id = {p} AND stripe_charge_id = {p}"
)
# A refund this decision executed before refund operations existed (see _reserve_refund_in_txn).
EXECUTED_REFUND_FOR_DECISION_SQL = (
    "SELECT stripe_refund_id FROM reconciliations WHERE tenant_id = {p} AND decision_id = {p} "
    "AND stripe_refund_id IS NOT NULL "
    "AND actual_stripe_status IN ('succeeded', 'pending', 'requires_action') ORDER BY id DESC LIMIT 1"
)


def record_hash_payload(row: Any) -> dict[str, Any]:
    """The part of a ledger row that its record_hash covers (row: dict or sqlite3.Row)."""
    payload = {c: row[c] for c in HASHED_COLUMNS}
    present = set(row.keys())
    for column in OPTIONAL_HASHED_COLUMNS:
        if column in present and row[column] is not None:
            payload[column] = row[column]
    return payload

SCHEMA = """
CREATE TABLE IF NOT EXISTS tenants (
    tenant_id              TEXT PRIMARY KEY,
    display_name           TEXT NOT NULL,
    execution_mode         TEXT NOT NULL CHECK (execution_mode IN ('decision_only','shadow','live')),
    stripe_api_key         TEXT,
    stripe_webhook_secret  TEXT,
    escalation_webhook_url TEXT,
    created_at             TEXT NOT NULL
);

-- What the environment said about the default tenant at the last startup (one-way
-- fingerprints), so a restart applies only values the operator changed there.
CREATE TABLE IF NOT EXISTS default_tenant_env (
    setting     TEXT PRIMARY KEY,
    fingerprint TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tenant_api_keys (
    key_id     TEXT PRIMARY KEY,
    tenant_id  TEXT NOT NULL REFERENCES tenants(tenant_id),
    name       TEXT NOT NULL,
    role       TEXT NOT NULL CHECK (role IN ('admin','evaluator','telemetry','reviewer','auditor')),
    key_prefix TEXT NOT NULL,
    key_hash   TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL,
    revoked_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_api_keys_tenant ON tenant_api_keys(tenant_id);

CREATE TABLE IF NOT EXISTS policies (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id      TEXT NOT NULL REFERENCES tenants(tenant_id),
    policy_version TEXT NOT NULL,
    policy_json    TEXT NOT NULL,
    created_by     TEXT NOT NULL,
    created_at     TEXT NOT NULL,
    UNIQUE (tenant_id, policy_version)
);

CREATE TABLE IF NOT EXISTS tenant_active_policy (
    tenant_id      TEXT PRIMARY KEY REFERENCES tenants(tenant_id),
    policy_version TEXT NOT NULL,
    activated_by   TEXT NOT NULL,
    activated_at   TEXT NOT NULL,
    FOREIGN KEY (tenant_id, policy_version) REFERENCES policies(tenant_id, policy_version)
);

CREATE TABLE IF NOT EXISTS usage_events (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id        TEXT NOT NULL REFERENCES tenants(tenant_id),
    event_id         TEXT NOT NULL,
    customer_id      TEXT NOT NULL,
    occurred_at      TEXT NOT NULL,
    occurred_at_unix REAL NOT NULL,
    event_type       TEXT NOT NULL,
    ingested_at      TEXT NOT NULL,
    UNIQUE (tenant_id, event_id)
);

CREATE INDEX IF NOT EXISTS idx_usage_lookup ON usage_events(tenant_id, customer_id, occurred_at_unix);

CREATE TABLE IF NOT EXISTS customer_usage_sync (
    tenant_id      TEXT NOT NULL REFERENCES tenants(tenant_id),
    customer_id    TEXT NOT NULL,
    last_synced_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, customer_id)
);

CREATE TABLE IF NOT EXISTS audit_ledger (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id           TEXT NOT NULL DEFAULT 'default',
    decision_id         TEXT NOT NULL,
    ticket_id           TEXT NOT NULL,
    customer_id         TEXT NOT NULL,
    stripe_invoice_id   TEXT NOT NULL,
    stripe_charge_id    TEXT NOT NULL,
    policy_version      TEXT NOT NULL,
    usage_snapshot_json TEXT NOT NULL,
    verdict             TEXT NOT NULL CHECK (verdict IN ('AUTO_APPROVE','AUTO_DENY','ESCALATE_TO_HUMAN')),
    verdict_json        TEXT NOT NULL,
    facts_source        TEXT CHECK (facts_source IS NULL OR facts_source IN ('stripe_verified','caller_supplied')),
    prev_hash           TEXT NOT NULL,
    record_hash         TEXT NOT NULL UNIQUE,
    created_at          TEXT NOT NULL,
    UNIQUE (tenant_id, decision_id)
);

CREATE INDEX IF NOT EXISTS idx_audit_ledger_tenant ON audit_ledger(tenant_id, id);

CREATE TABLE IF NOT EXISTS ledger_head (
    tenant_id        TEXT PRIMARY KEY,
    row_count        INTEGER NOT NULL,
    last_record_hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS reconciliations (
    id                   INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id            TEXT NOT NULL DEFAULT 'default',
    decision_id          TEXT NOT NULL,
    stripe_refund_id     TEXT,
    actual_stripe_status TEXT,
    reviewer_id          TEXT,
    override_verdict     TEXT CHECK (override_verdict IS NULL OR override_verdict IN ('APPROVED','REJECTED')),
    override_reason      TEXT,
    reconciled_at        TEXT NOT NULL,
    recorded_by          TEXT,
    prev_hash            TEXT,
    record_hash          TEXT,
    FOREIGN KEY (tenant_id, decision_id) REFERENCES audit_ledger(tenant_id, decision_id)
);

CREATE INDEX IF NOT EXISTS idx_reconciliations_decision ON reconciliations(tenant_id, decision_id);

-- At most one RenewGate refund per Stripe charge (see the module docstring).
CREATE TABLE IF NOT EXISTS refund_operations (
    tenant_id          TEXT NOT NULL,
    stripe_charge_id   TEXT NOT NULL,
    decision_id        TEXT NOT NULL,
    ticket_id          TEXT NOT NULL,
    amount_cents       INTEGER NOT NULL CHECK (amount_cents > 0),
    currency           TEXT NOT NULL,
    idempotency_key    TEXT NOT NULL,
    state              TEXT NOT NULL CHECK (state IN ('reserved','submitted','completed','failed','unknown')),
    attempts           INTEGER NOT NULL DEFAULT 0,
    stripe_refund_id   TEXT,
    last_error         TEXT,
    created_at         TEXT NOT NULL,
    first_submitted_at TEXT,
    updated_at         TEXT NOT NULL,
    PRIMARY KEY (tenant_id, stripe_charge_id),
    UNIQUE (tenant_id, decision_id),
    FOREIGN KEY (tenant_id, decision_id) REFERENCES audit_ledger(tenant_id, decision_id)
);

CREATE INDEX IF NOT EXISTS idx_refund_operations_state ON refund_operations(tenant_id, state);

-- legacy_row_count: unhashed rows that predate the chain, fixed when the head is created.
CREATE TABLE IF NOT EXISTS reconciliation_head (
    tenant_id        TEXT PRIMARY KEY,
    row_count        INTEGER NOT NULL,
    last_record_hash TEXT NOT NULL,
    legacy_row_count INTEGER NOT NULL
);

CREATE TRIGGER IF NOT EXISTS audit_ledger_no_update BEFORE UPDATE ON audit_ledger
BEGIN SELECT RAISE(ABORT, 'audit_ledger is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_ledger_no_delete BEFORE DELETE ON audit_ledger
BEGIN SELECT RAISE(ABORT, 'audit_ledger is append-only'); END;
CREATE TRIGGER IF NOT EXISTS reconciliations_no_update BEFORE UPDATE ON reconciliations
BEGIN SELECT RAISE(ABORT, 'reconciliations is append-only'); END;
CREATE TRIGGER IF NOT EXISTS reconciliations_no_delete BEFORE DELETE ON reconciliations
BEGIN SELECT RAISE(ABORT, 'reconciliations is append-only'); END;
CREATE TRIGGER IF NOT EXISTS policies_no_update BEFORE UPDATE ON policies
BEGIN SELECT RAISE(ABORT, 'policies is append-only'); END;
CREATE TRIGGER IF NOT EXISTS policies_no_delete BEFORE DELETE ON policies
BEGIN SELECT RAISE(ABORT, 'policies is append-only'); END;
"""


class LedgerIntegrityError(RuntimeError):
    """Raised (fail-closed) when the ledger head and chain tail disagree."""


class DecisionNotFoundError(KeyError):
    pass


class TenantAlreadyExistsError(ValueError):
    pass


class TenantNotFoundError(KeyError):
    pass


class PolicyVersionConflictError(ValueError):
    pass


class RefundOperationConflict(RuntimeError):
    """Another decision already holds the refund operation on this charge."""

    def __init__(self, operation: RefundOperation):
        super().__init__(
            f"charge '{operation.stripe_charge_id}' is held by decision '{operation.decision_id}' "
            f"(refund operation {operation.state})"
        )
        self.operation = operation


class RefundOperationNotFoundError(KeyError):
    pass


class PolicyNotFoundError(KeyError):
    pass


@dataclass
class ChainVerification:
    valid: bool
    rows_checked: int  # decision rows
    errors: list[str] = field(default_factory=list)
    reconciliations_checked: int = 0

    def __bool__(self) -> bool:  # pragma: no cover - convenience
        return self.valid


DEFAULT_TENANT_ENV_SETTINGS: tuple[str, ...] = (
    "execution_mode",
    "stripe_api_key",
    "stripe_webhook_secret",
    "escalation_webhook_url",
)
DEFAULT_TENANT_ENV_UPSERT_SQL = (
    "INSERT INTO default_tenant_env (setting, fingerprint) VALUES ({p}, {p}) "
    "ON CONFLICT (setting) DO UPDATE SET fingerprint = excluded.fingerprint"
)


def env_setting_fingerprint(setting: str, value: str | None) -> str:
    """One-way fingerprint of an environment value, used only to notice that it changed."""
    if value is None:
        return "unset"
    return hashlib.sha256(f"renewgate:default-tenant-env:v1:{setting}:{value}".encode("utf-8")).hexdigest()


class DefaultTenantConfigError(ValueError):
    """The environment and the stored default tenant cannot be reconciled safely."""


def default_tenant_env_changes(
    env: dict[str, str | None],
    recorded: dict[str, str],
    current: dict[str, str | None],
) -> dict[str, str | None]:
    """What to write to the default tenant at this startup: whichever change came last wins.

    ``env`` is what the environment says now, ``recorded`` the fingerprints of what it said at
    the last startup, ``current`` the tenant's stored (decrypted) values.

    * Variable unchanged since the last startup: keep the stored value, which may have been
      changed through ``PATCH /v1/admin/tenants/default``.
    * Variable set to a new value: write it.
    * Variable removed: clear the stored value only if it is still the one the variable set;
      a value changed through PATCH since then stays.
    """
    unknown = set(env) - set(DEFAULT_TENANT_ENV_SETTINGS)
    if unknown:
        raise ValueError(f"not a default-tenant environment setting: {sorted(unknown)}")
    changes: dict[str, str | None] = {}
    for setting, value in env.items():
        last = recorded.get(setting)
        if last == env_setting_fingerprint(setting, value):
            continue
        if value is not None:
            changes[setting] = value
        elif last is not None and env_setting_fingerprint(setting, current.get(setting)) == last:
            changes[setting] = None

    final_mode = changes.get("execution_mode", current.get("execution_mode"))
    final_key = changes["stripe_api_key"] if "stripe_api_key" in changes else current.get("stripe_api_key")
    if final_mode == "live" and not final_key:
        if env.get("stripe_api_key"):
            # The environment switched to live (which requires its key) after the stored key
            # was cleared through PATCH: use the environment's key.
            changes["stripe_api_key"] = env["stripe_api_key"]
        else:
            raise DefaultTenantConfigError(
                "the default tenant is in execution_mode='live' but RENEWGATE_STRIPE_API_KEY, which "
                "supplied its Stripe key, was removed; set the key again, or switch the tenant out of "
                "live (PATCH /v1/admin/tenants/default) before removing it"
            )
    return changes


def genesis_hash_for_tenant(tenant_id: str = "default") -> str:
    tid = validate_tenant_id(tenant_id)
    if tid == "default":
        return GENESIS_HASH
    return hashlib.sha256(f"renewgate:genesis:{tid}".encode("utf-8")).hexdigest()


def compute_record_hash(prev_hash: str, record_payload: dict[str, Any]) -> str:
    return hashlib.sha256(f"{prev_hash}|{canonical_json(record_payload)}".encode()).hexdigest()


def hash_api_key(raw_key: str) -> str:
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _migrate_legacy_sqlite(conn: sqlite3.Connection) -> None:
    """In-place upgrade for pre-v0.3 single-tenant SQLite databases."""
    head_cols = {r["name"] for r in conn.execute("PRAGMA table_info(ledger_head)").fetchall()}
    if head_cols and "tenant_id" not in head_cols:
        old = conn.execute("SELECT row_count, last_record_hash FROM ledger_head WHERE id = 1").fetchone()
        conn.execute("DROP TABLE ledger_head")
        conn.execute(
            "CREATE TABLE ledger_head (tenant_id TEXT PRIMARY KEY, row_count INTEGER NOT NULL, last_record_hash TEXT NOT NULL)"
        )
        if old is not None:
            conn.execute(
                "INSERT INTO ledger_head (tenant_id, row_count, last_record_hash) VALUES ('default', ?, ?)",
                (old["row_count"], old["last_record_hash"]),
            )

    for tbl in ("audit_ledger", "reconciliations"):
        cols = {r["name"] for r in conn.execute(f"PRAGMA table_info({tbl})").fetchall()}
        if cols and "tenant_id" not in cols:
            conn.execute(f"ALTER TABLE {tbl} ADD COLUMN tenant_id TEXT NOT NULL DEFAULT 'default'")

    tenant_cols = {r["name"] for r in conn.execute("PRAGMA table_info(tenants)").fetchall()}
    if tenant_cols and "escalation_webhook_url" not in tenant_cols:
        conn.execute("ALTER TABLE tenants ADD COLUMN escalation_webhook_url TEXT")

    rec_cols = {r["name"] for r in conn.execute("PRAGMA table_info(reconciliations)").fetchall()}
    for column in ("recorded_by", "prev_hash", "record_hash"):
        if rec_cols and column not in rec_cols:
            conn.execute(f"ALTER TABLE reconciliations ADD COLUMN {column} TEXT")

    ledger_cols = {r["name"] for r in conn.execute("PRAGMA table_info(audit_ledger)").fetchall()}
    if ledger_cols and "facts_source" not in ledger_cols:
        conn.execute(
            "ALTER TABLE audit_ledger ADD COLUMN facts_source TEXT "
            "CHECK (facts_source IS NULL OR facts_source IN ('stripe_verified','caller_supplied'))"
        )

    key_tbl = conn.execute(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name='tenant_api_keys'"
    ).fetchone()
    if key_tbl is not None and key_tbl["sql"] and "'telemetry'" not in key_tbl["sql"]:
        conn.execute(
            """
            CREATE TABLE tenant_api_keys_v2 (
                key_id     TEXT PRIMARY KEY,
                tenant_id  TEXT NOT NULL REFERENCES tenants(tenant_id),
                name       TEXT NOT NULL,
                role       TEXT NOT NULL CHECK (role IN ('admin','evaluator','telemetry','reviewer','auditor')),
                key_prefix TEXT NOT NULL,
                key_hash   TEXT NOT NULL UNIQUE,
                created_at TEXT NOT NULL,
                revoked_at TEXT
            )
            """
        )
        conn.execute("INSERT INTO tenant_api_keys_v2 SELECT * FROM tenant_api_keys")
        conn.execute("DROP TABLE tenant_api_keys")
        conn.execute("ALTER TABLE tenant_api_keys_v2 RENAME TO tenant_api_keys")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_api_keys_tenant ON tenant_api_keys(tenant_id)")


class Ledger:
    def __init__(self, db_path: str | Path, *, secret_box: SecretBox | None = None):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._secret_box = secret_box or SecretBox()
        self._lock = threading.Lock()
        with self._lock, self._connect() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("BEGIN IMMEDIATE")
            try:
                _migrate_legacy_sqlite(conn)
                for statement in _split_sql(SCHEMA):
                    conn.execute(statement)
                now = _utc_now_iso()
                conn.execute(
                    "INSERT OR IGNORE INTO tenants (tenant_id, display_name, execution_mode, created_at) "
                    "VALUES ('default', 'Default Tenant', 'decision_only', ?)",
                    (now,),
                )
                conn.execute(
                    "INSERT OR IGNORE INTO ledger_head (tenant_id, row_count, last_record_hash) VALUES ('default', 0, ?)",
                    (GENESIS_HASH,),
                )
                self._ensure_reconciliation_heads_in_txn(conn)
                self._verify_and_rotate_secrets_in_txn(conn)
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise

    def _ensure_reconciliation_heads_in_txn(self, conn: sqlite3.Connection) -> None:
        """Give every tenant a reconciliation chain head (also upgrades older databases)."""
        for row in conn.execute("SELECT tenant_id FROM tenants").fetchall():
            tid = row["tenant_id"]
            if conn.execute("SELECT 1 FROM reconciliation_head WHERE tenant_id = ?", (tid,)).fetchone() is None:
                legacy = conn.execute(
                    "SELECT COUNT(*) FROM reconciliations WHERE tenant_id = ? AND record_hash IS NULL", (tid,)
                ).fetchone()[0]
                conn.execute(
                    "INSERT INTO reconciliation_head (tenant_id, row_count, last_record_hash, legacy_row_count) "
                    "VALUES (?, 0, ?, ?)",
                    (tid, reconciliation_genesis_hash(tid), int(legacy)),
                )

    def _verify_and_rotate_secrets_in_txn(self, conn: sqlite3.Connection) -> int:
        rows = conn.execute(
            "SELECT tenant_id, stripe_api_key, stripe_webhook_secret, escalation_webhook_url FROM tenants"
        ).fetchall()
        rotated = 0
        for row in rows:
            tid = row["tenant_id"]
            sk = row["stripe_api_key"]
            wh = row["stripe_webhook_secret"]
            esc = row["escalation_webhook_url"]
            # Always decrypt to verify key validity / fail-closed if encrypted without key
            plain_sk = self._secret_box.decrypt(sk, tenant_id=tid)
            plain_wh = self._secret_box.decrypt(wh, tenant_id=tid)
            plain_esc = self._secret_box.decrypt(esc, tenant_id=tid)
            if self._secret_box.enabled and (
                self._secret_box.needs_reencryption(sk, tenant_id=tid)
                or self._secret_box.needs_reencryption(wh, tenant_id=tid)
                or self._secret_box.needs_reencryption(esc, tenant_id=tid)
            ):
                conn.execute(
                    "UPDATE tenants SET stripe_api_key = ?, stripe_webhook_secret = ?, "
                    "escalation_webhook_url = ? WHERE tenant_id = ?",
                    (
                        self._secret_box.encrypt(plain_sk, tenant_id=tid),
                        self._secret_box.encrypt(plain_wh, tenant_id=tid),
                        self._secret_box.encrypt(plain_esc, tenant_id=tid),
                        tid,
                    ),
                )
                rotated += 1
            elif not self._secret_box.enabled and (
                is_encrypted_envelope(sk) or is_encrypted_envelope(wh) or is_encrypted_envelope(esc)
            ):
                # Unreachable because decrypt() above already raised SecretEncryptionError, kept for clarity
                raise AssertionError("encrypted tenant secrets must fail closed without key")
        return rotated

    def rotate_tenant_secrets(self) -> int:
        """Re-encrypt any plaintext or older-key tenant secrets under the primary key."""
        with self._write_txn() as conn:
            return self._verify_and_rotate_secrets_in_txn(conn)

    # ------------------------------------------------------------------ #
    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path, timeout=30.0, isolation_level=None, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA foreign_keys=ON")
            conn.execute("PRAGMA busy_timeout=30000")
            yield conn
        finally:
            conn.close()

    @contextmanager
    def _write_txn(self) -> Iterator[sqlite3.Connection]:
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                yield conn
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            else:
                conn.execute("COMMIT")

    # ------------------------------------------------------------------ #
    # Tenants & Scoped RBAC API Keys
    # ------------------------------------------------------------------ #
    def configure_default_tenant(
        self,
        *,
        execution_mode: ExecutionMode,
        stripe_api_key: str | None,
        stripe_webhook_secret: str | None,
        seed_policy: PolicyConfig,
        escalation_webhook_url: str | None = None,
    ) -> None:
        """Apply the environment to the default tenant; see ``default_tenant_env_changes``."""
        env = {
            "execution_mode": execution_mode,
            "stripe_api_key": stripe_api_key,
            "stripe_webhook_secret": stripe_webhook_secret,
            "escalation_webhook_url": escalation_webhook_url,
        }
        with self._write_txn() as conn:
            recorded = {
                row["setting"]: row["fingerprint"]
                for row in conn.execute("SELECT setting, fingerprint FROM default_tenant_env").fetchall()
            }
            row = conn.execute(
                "SELECT execution_mode, stripe_api_key, stripe_webhook_secret, escalation_webhook_url "
                "FROM tenants WHERE tenant_id = 'default'"
            ).fetchone()
            current = {
                setting: row[setting]
                if setting == "execution_mode"
                else self._secret_box.decrypt(row[setting], tenant_id="default")
                for setting in DEFAULT_TENANT_ENV_SETTINGS
            }
            changes = default_tenant_env_changes(env, recorded, current)
            for setting, value in changes.items():
                stored = value if setting == "execution_mode" else self._secret_box.encrypt(value, tenant_id="default")
                conn.execute(f"UPDATE tenants SET {setting} = ? WHERE tenant_id = 'default'", (stored,))
            for setting, value in env.items():
                conn.execute(
                    DEFAULT_TENANT_ENV_UPSERT_SQL.format(p="?"),
                    (setting, env_setting_fingerprint(setting, value)),
                )
            self._seed_policy_in_txn(conn, "default", seed_policy)

    def _seed_policy_in_txn(self, conn: sqlite3.Connection, tid: str, policy: PolicyConfig) -> None:
        now = _utc_now_iso()
        exists = conn.execute(
            "SELECT 1 FROM policies WHERE tenant_id = ? AND policy_version = ?",
            (tid, policy.policy_version),
        ).fetchone()
        if exists is None:
            conn.execute(
                "INSERT INTO policies (tenant_id, policy_version, policy_json, created_by, created_at) "
                "VALUES (?, ?, ?, 'system', ?)",
                (tid, policy.policy_version, canonical_json(policy.model_dump(mode="python")), now),
            )
        active = conn.execute(
            "SELECT policy_version FROM tenant_active_policy WHERE tenant_id = ?", (tid,)
        ).fetchone()
        if active is None:
            conn.execute(
                "INSERT INTO tenant_active_policy (tenant_id, policy_version, activated_by, activated_at) "
                "VALUES (?, ?, 'system', ?)",
                (tid, policy.policy_version, now),
            )

    def create_tenant(
        self, request: TenantCreateRequest, *, fallback_policy: PolicyConfig | None = None
    ) -> TenantConfig:
        tid = validate_tenant_id(request.tenant_id)
        now = _utc_now_iso()
        initial_policy = request.initial_policy or fallback_policy or PolicyConfig()
        enc_sk = self._secret_box.encrypt(request.stripe_api_key, tenant_id=tid)
        enc_wh = self._secret_box.encrypt(request.stripe_webhook_secret, tenant_id=tid)
        enc_esc = self._secret_box.encrypt(request.escalation_webhook_url, tenant_id=tid)
        with self._write_txn() as conn:
            if conn.execute("SELECT 1 FROM tenants WHERE tenant_id = ?", (tid,)).fetchone() is not None:
                raise TenantAlreadyExistsError(tid)
            conn.execute(
                "INSERT INTO tenants (tenant_id, display_name, execution_mode, stripe_api_key, "
                "stripe_webhook_secret, escalation_webhook_url, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    tid,
                    request.display_name,
                    request.execution_mode,
                    enc_sk,
                    enc_wh,
                    enc_esc,
                    now,
                ),
            )
            conn.execute(
                "INSERT INTO ledger_head (tenant_id, row_count, last_record_hash) VALUES (?, 0, ?)",
                (tid, genesis_hash_for_tenant(tid)),
            )
            conn.execute(
                "INSERT INTO reconciliation_head (tenant_id, row_count, last_record_hash, legacy_row_count) "
                "VALUES (?, 0, ?, 0)",
                (tid, reconciliation_genesis_hash(tid)),
            )
            self._seed_policy_in_txn(conn, tid, initial_policy)
        return self.get_tenant(tid)

    def update_tenant(
        self,
        tenant_id: str,
        request: TenantUpdateRequest,
        *,
        fallback_stripe_api_key: str | None = None,
    ) -> TenantConfig:
        tid = validate_tenant_id(tenant_id)
        fields = request.model_fields_set
        with self._write_txn() as conn:
            row = conn.execute("SELECT * FROM tenants WHERE tenant_id = ?", (tid,)).fetchone()
            if row is None:
                raise TenantNotFoundError(tid)
            plain_sk = self._secret_box.decrypt(row["stripe_api_key"], tenant_id=tid)
            plain_wh = self._secret_box.decrypt(row["stripe_webhook_secret"], tenant_id=tid)
            plain_esc = self._secret_box.decrypt(row["escalation_webhook_url"], tenant_id=tid)

            new_name = request.display_name if "display_name" in fields else row["display_name"]
            new_mode = request.execution_mode if "execution_mode" in fields else row["execution_mode"]
            next_plain_sk = request.stripe_api_key if "stripe_api_key" in fields else plain_sk
            next_plain_wh = request.stripe_webhook_secret if "stripe_webhook_secret" in fields else plain_wh
            next_plain_esc = (
                request.escalation_webhook_url if "escalation_webhook_url" in fields else plain_esc
            )

            has_effective_sk = bool(next_plain_sk or (tid == "default" and fallback_stripe_api_key))
            if new_mode == "live" and not has_effective_sk:
                raise ValueError("execution_mode='live' requires stripe_api_key to be configured")

            stored_sk = (
                self._secret_box.encrypt(next_plain_sk, tenant_id=tid)
                if "stripe_api_key" in fields
                else row["stripe_api_key"]
            )
            stored_wh = (
                self._secret_box.encrypt(next_plain_wh, tenant_id=tid)
                if "stripe_webhook_secret" in fields
                else row["stripe_webhook_secret"]
            )
            stored_esc = (
                self._secret_box.encrypt(next_plain_esc, tenant_id=tid)
                if "escalation_webhook_url" in fields
                else row["escalation_webhook_url"]
            )
            conn.execute(
                "UPDATE tenants SET display_name = ?, execution_mode = ?, stripe_api_key = ?, "
                "stripe_webhook_secret = ?, escalation_webhook_url = ? WHERE tenant_id = ?",
                (new_name, new_mode, stored_sk, stored_wh, stored_esc, tid),
            )
        return self.get_tenant(tid)

    def get_tenant(self, tenant_id: str) -> TenantConfig:
        tid = validate_tenant_id(tenant_id)
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM tenants WHERE tenant_id = ?", (tid,)).fetchone()
            if row is None:
                raise TenantNotFoundError(tid)
            active = conn.execute(
                "SELECT policy_version FROM tenant_active_policy WHERE tenant_id = ?", (tid,)
            ).fetchone()
        return TenantConfig(
            tenant_id=row["tenant_id"],
            display_name=row["display_name"],
            execution_mode=row["execution_mode"],
            stripe_api_key_configured=bool(row["stripe_api_key"]),
            stripe_webhook_secret_configured=bool(row["stripe_webhook_secret"]),
            escalation_webhook_configured=bool(row["escalation_webhook_url"]),
            active_policy_version=active["policy_version"] if active else None,
            created_at=row["created_at"],
        )

    def get_tenant_runtime_secrets(self, tenant_id: str) -> dict[str, Any]:
        tid = validate_tenant_id(tenant_id)
        with self._connect() as conn:
            row = conn.execute(
                "SELECT execution_mode, stripe_api_key, stripe_webhook_secret, escalation_webhook_url "
                "FROM tenants WHERE tenant_id = ?",
                (tid,),
            ).fetchone()
        if row is None:
            raise TenantNotFoundError(tid)
        return {
            "execution_mode": row["execution_mode"],
            "stripe_api_key": self._secret_box.decrypt(row["stripe_api_key"], tenant_id=tid),
            "stripe_webhook_secret": self._secret_box.decrypt(row["stripe_webhook_secret"], tenant_id=tid),
            "escalation_webhook_url": self._secret_box.decrypt(row["escalation_webhook_url"], tenant_id=tid),
        }

    def list_tenants(self) -> list[TenantConfig]:
        with self._connect() as conn:
            tids = [r["tenant_id"] for r in conn.execute("SELECT tenant_id FROM tenants ORDER BY created_at, tenant_id")]
        return [self.get_tenant(t) for t in tids]

    def issue_api_key(self, tenant_id: str, request: ApiKeyCreateRequest) -> ApiKeyIssued:
        tid = validate_tenant_id(tenant_id)
        raw_key = f"rg_live_{tid}_{secrets.token_urlsafe(24)}"
        key_id = f"key_{secrets.token_hex(8)}"
        key_prefix = raw_key[:18]
        digest = hash_api_key(raw_key)
        now = _utc_now_iso()
        with self._write_txn() as conn:
            if conn.execute("SELECT 1 FROM tenants WHERE tenant_id = ?", (tid,)).fetchone() is None:
                raise TenantNotFoundError(tid)
            conn.execute(
                "INSERT INTO tenant_api_keys (key_id, tenant_id, name, role, key_prefix, key_hash, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (key_id, tid, request.name, request.role, key_prefix, digest, now),
            )
        return ApiKeyIssued(
            key_id=key_id,
            tenant_id=tid,
            name=request.name,
            role=request.role,
            key_prefix=key_prefix,
            created_at=now,
            revoked_at=None,
            raw_api_key=raw_key,
        )

    def authenticate_api_key(self, raw_key: str) -> AuthenticatedPrincipal | None:
        if not raw_key:
            return None
        candidate = hash_api_key(raw_key)
        with self._connect() as conn:
            row = conn.execute(
                "SELECT key_id, tenant_id, role, key_hash, revoked_at FROM tenant_api_keys WHERE key_hash = ?",
                (candidate,),
            ).fetchone()
        if row is None or row["revoked_at"] is not None:
            return None
        if not secrets.compare_digest(row["key_hash"].encode("utf-8"), candidate.encode("utf-8")):
            return None
        return AuthenticatedPrincipal(
            tenant_id=row["tenant_id"],
            role=row["role"],
            actor_id=row["key_id"],
            is_master=False,
        )

    def list_api_keys(self, tenant_id: str) -> list[ApiKeyRecord]:
        tid = validate_tenant_id(tenant_id)
        with self._connect() as conn:
            if conn.execute("SELECT 1 FROM tenants WHERE tenant_id = ?", (tid,)).fetchone() is None:
                raise TenantNotFoundError(tid)
            rows = conn.execute(
                "SELECT key_id, tenant_id, name, role, key_prefix, created_at, revoked_at "
                "FROM tenant_api_keys WHERE tenant_id = ? ORDER BY created_at, key_id",
                (tid,),
            ).fetchall()
        return [ApiKeyRecord.model_validate(dict(r)) for r in rows]

    def revoke_api_key(self, key_id: str, *, tenant_id: str | None = None) -> bool:
        now = _utc_now_iso()
        with self._write_txn() as conn:
            if tenant_id is not None:
                tid = validate_tenant_id(tenant_id)
                cur = conn.execute(
                    "UPDATE tenant_api_keys SET revoked_at = ? WHERE key_id = ? AND tenant_id = ? AND revoked_at IS NULL",
                    (now, key_id, tid),
                )
            else:
                cur = conn.execute(
                    "UPDATE tenant_api_keys SET revoked_at = ? WHERE key_id = ? AND revoked_at IS NULL",
                    (now, key_id),
                )
            return cur.rowcount > 0

    # ------------------------------------------------------------------ #
    # Live Immutable Policy Versioning
    # ------------------------------------------------------------------ #
    def get_active_policy(self, *, tenant_id: str = "default") -> PolicyConfig | None:
        tid = validate_tenant_id(tenant_id)
        with self._connect() as conn:
            row = conn.execute(
                "SELECT p.policy_json FROM tenant_active_policy a "
                "JOIN policies p ON p.tenant_id = a.tenant_id AND p.policy_version = a.policy_version "
                "WHERE a.tenant_id = ?",
                (tid,),
            ).fetchone()
        return None if row is None else PolicyConfig.model_validate_json(row["policy_json"])

    def publish_policy(
        self,
        policy: PolicyConfig,
        *,
        tenant_id: str = "default",
        created_by: str = "admin",
        activate: bool = True,
    ) -> PolicyVersionRecord:
        tid = validate_tenant_id(tenant_id)
        now = _utc_now_iso()
        serialized = canonical_json(policy.model_dump(mode="python"))
        with self._write_txn() as conn:
            if conn.execute("SELECT 1 FROM tenants WHERE tenant_id = ?", (tid,)).fetchone() is None:
                raise TenantNotFoundError(tid)
            existing = conn.execute(
                "SELECT 1 FROM policies WHERE tenant_id = ? AND policy_version = ?",
                (tid, policy.policy_version),
            ).fetchone()
            if existing is not None:
                raise PolicyVersionConflictError(
                    f"policy_version '{policy.policy_version}' already exists for tenant '{tid}'"
                )
            conn.execute(
                "INSERT INTO policies (tenant_id, policy_version, policy_json, created_by, created_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (tid, policy.policy_version, serialized, created_by, now),
            )
            if activate:
                if conn.execute("SELECT 1 FROM tenant_active_policy WHERE tenant_id = ?", (tid,)).fetchone():
                    conn.execute(
                        "UPDATE tenant_active_policy SET policy_version = ?, activated_by = ?, activated_at = ? "
                        "WHERE tenant_id = ?",
                        (policy.policy_version, created_by, now, tid),
                    )
                else:
                    conn.execute(
                        "INSERT INTO tenant_active_policy (tenant_id, policy_version, activated_by, activated_at) "
                        "VALUES (?, ?, ?, ?)",
                        (tid, policy.policy_version, created_by, now),
                    )
            active_row = conn.execute(
                "SELECT policy_version FROM tenant_active_policy WHERE tenant_id = ?", (tid,)
            ).fetchone()
            is_active = bool(active_row and active_row["policy_version"] == policy.policy_version)
        return PolicyVersionRecord(
            tenant_id=tid,
            policy_version=policy.policy_version,
            is_active=is_active,
            policy=policy,
            created_by=created_by,
            created_at=now,
        )

    def activate_policy(
        self, policy_version: str, *, tenant_id: str = "default", activated_by: str = "admin"
    ) -> PolicyVersionRecord:
        tid = validate_tenant_id(tenant_id)
        now = _utc_now_iso()
        with self._write_txn() as conn:
            row = conn.execute(
                "SELECT policy_json, created_by, created_at FROM policies WHERE tenant_id = ? AND policy_version = ?",
                (tid, policy_version),
            ).fetchone()
            if row is None:
                raise PolicyNotFoundError(f"unknown policy_version '{policy_version}' for tenant '{tid}'")
            if conn.execute("SELECT 1 FROM tenant_active_policy WHERE tenant_id = ?", (tid,)).fetchone():
                conn.execute(
                    "UPDATE tenant_active_policy SET policy_version = ?, activated_by = ?, activated_at = ? "
                    "WHERE tenant_id = ?",
                    (policy_version, activated_by, now, tid),
                )
            else:
                conn.execute(
                    "INSERT INTO tenant_active_policy (tenant_id, policy_version, activated_by, activated_at) "
                    "VALUES (?, ?, ?, ?)",
                    (tid, policy_version, activated_by, now),
                )
        return PolicyVersionRecord(
            tenant_id=tid,
            policy_version=policy_version,
            is_active=True,
            policy=PolicyConfig.model_validate_json(row["policy_json"]),
            created_by=row["created_by"],
            created_at=row["created_at"],
        )

    def list_policies(self, *, tenant_id: str = "default") -> list[PolicyVersionRecord]:
        tid = validate_tenant_id(tenant_id)
        with self._connect() as conn:
            active_row = conn.execute(
                "SELECT policy_version FROM tenant_active_policy WHERE tenant_id = ?", (tid,)
            ).fetchone()
            active_ver = active_row["policy_version"] if active_row else None
            rows = conn.execute(
                "SELECT policy_version, policy_json, created_by, created_at FROM policies "
                "WHERE tenant_id = ? ORDER BY id DESC",
                (tid,),
            ).fetchall()
        return [
            PolicyVersionRecord(
                tenant_id=tid,
                policy_version=r["policy_version"],
                is_active=(r["policy_version"] == active_ver),
                policy=PolicyConfig.model_validate_json(r["policy_json"]),
                created_by=r["created_by"],
                created_at=r["created_at"],
            )
            for r in rows
        ]

    # ------------------------------------------------------------------ #
    # Usage Telemetry Store
    # ------------------------------------------------------------------ #
    def ingest_usage(self, request: UsageIngestRequest, *, tenant_id: str = "default") -> UsageIngestResponse:
        tid = validate_tenant_id(tenant_id)
        synced_dt = request.synced_at or datetime.now(timezone.utc)
        synced_iso = synced_dt.astimezone(timezone.utc).isoformat()
        now_iso = _utc_now_iso()
        inserted = 0
        duplicates = 0
        customers: set[str] = set()
        if request.customer_id:
            customers.add(request.customer_id)

        with self._write_txn() as conn:
            if conn.execute("SELECT 1 FROM tenants WHERE tenant_id = ?", (tid,)).fetchone() is None:
                raise TenantNotFoundError(tid)
            for ev in request.events:
                customers.add(ev.customer_id)
                exists = conn.execute(
                    "SELECT 1 FROM usage_events WHERE tenant_id = ? AND event_id = ?",
                    (tid, ev.event_id),
                ).fetchone()
                if exists is not None:
                    duplicates += 1
                    continue
                occ_utc = ev.occurred_at.astimezone(timezone.utc)
                conn.execute(
                    "INSERT INTO usage_events (tenant_id, event_id, customer_id, occurred_at, "
                    "occurred_at_unix, event_type, ingested_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (
                        tid,
                        ev.event_id,
                        ev.customer_id,
                        occ_utc.isoformat(),
                        occ_utc.timestamp(),
                        ev.event_type,
                        now_iso,
                    ),
                )
                inserted += 1

            for cid in sorted(customers):
                cur_sync = conn.execute(
                    "SELECT last_synced_at FROM customer_usage_sync WHERE tenant_id = ? AND customer_id = ?",
                    (tid, cid),
                ).fetchone()
                if cur_sync is None:
                    conn.execute(
                        "INSERT INTO customer_usage_sync (tenant_id, customer_id, last_synced_at) VALUES (?, ?, ?)",
                        (tid, cid, synced_iso),
                    )
                else:
                    prev_dt = datetime.fromisoformat(cur_sync["last_synced_at"])
                    if synced_dt >= prev_dt:
                        conn.execute(
                            "UPDATE customer_usage_sync SET last_synced_at = ? WHERE tenant_id = ? AND customer_id = ?",
                            (synced_iso, tid, cid),
                        )

        return UsageIngestResponse(
            tenant_id=tid,
            inserted_count=inserted,
            duplicate_count=duplicates,
            customers_synced=sorted(customers),
            synced_at=synced_iso,
        )

    def resolve_usage_signals(
        self,
        customer_id: str,
        *,
        renewal_paid_at: datetime,
        requested_at: datetime,
        tenant_id: str = "default",
    ) -> UsageSignalSnapshot:
        tid = validate_tenant_id(tenant_id)
        start_ts = renewal_paid_at.astimezone(timezone.utc).timestamp()
        end_ts = requested_at.astimezone(timezone.utc).timestamp()
        with self._connect() as conn:
            sync_row = conn.execute(
                "SELECT last_synced_at FROM customer_usage_sync WHERE tenant_id = ? AND customer_id = ?",
                (tid, customer_id),
            ).fetchone()
            if sync_row is None:
                return UsageSignalSnapshot(customer_id=customer_id, has_sync_record=False)
            cnt = int(
                conn.execute(
                    "SELECT COUNT(*) FROM usage_events "
                    "WHERE tenant_id = ? AND customer_id = ? AND occurred_at_unix >= ? AND occurred_at_unix <= ?",
                    (tid, customer_id, start_ts, end_ts),
                ).fetchone()[0]
            )
        return UsageSignalSnapshot(
            customer_id=customer_id,
            has_sync_record=True,
            post_renewal_usage_events=cnt,
            usage_synced_at=datetime.fromisoformat(sync_row["last_synced_at"]).astimezone(timezone.utc),
        )

    # ------------------------------------------------------------------ #
    # Core Audit Ledger & Reconciliations
    # ------------------------------------------------------------------ #
    def record_decision(
        self,
        engine_input: EngineInput,
        verdict: EligibilityVerdict,
        *,
        tenant_id: str = "default",
        facts_source: FactsSource = "caller_supplied",
        reserve_refund: bool = False,
        now: datetime | None = None,
    ) -> tuple[EligibilityVerdict, bool]:
        """Idempotently append a decision to ``tenant_id``'s hash chain.

        ``facts_source`` defaults to the advisory value: only a caller that fetched the
        billing facts from Stripe itself may record a decision as ``stripe_verified``.

        ``reserve_refund`` (live execution of a Stripe-verified approval): in the same
        transaction the decision takes the charge's refund operation. If another decision
        holds it, RefundOperationConflict is raised and nothing is recorded.
        """
        tid = validate_tenant_id(tenant_id)
        source = validate_facts_source(facts_source)
        if reserve_refund:
            check_refund_reservation(verdict, source)
        reserved_at = refund_operation_timestamp(now)
        genesis = genesis_hash_for_tenant(tid)
        with self._write_txn() as conn:
            existing = conn.execute(
                "SELECT verdict_json FROM audit_ledger WHERE tenant_id = ? AND decision_id = ?",
                (tid, verdict.decision_id),
            ).fetchone()
            if existing is not None:
                stored = EligibilityVerdict.model_validate_json(existing["verdict_json"])
                if reserve_refund and stored.verdict == "AUTO_APPROVE":
                    self._reserve_refund_in_txn(conn, tid, engine_input, stored.decision_id, reserved_at)
                return stored, False
            if reserve_refund:
                # Refuse before appending, so a decision that cannot hold the charge is never recorded.
                self._refund_holder_in_txn(conn, tid, engine_input.stripe_charge_id, verdict.decision_id)

            head = conn.execute(
                "SELECT row_count, last_record_hash FROM ledger_head WHERE tenant_id = ?", (tid,)
            ).fetchone()
            tail = conn.execute(
                "SELECT record_hash FROM audit_ledger WHERE tenant_id = ? ORDER BY id DESC LIMIT 1",
                (tid,),
            ).fetchone()
            tail_hash = tail["record_hash"] if tail is not None else genesis
            if head is None or head["last_record_hash"] != tail_hash:
                raise LedgerIntegrityError("ledger_head does not match chain tail; refusing to append")

            prev_hash = head["last_record_hash"]
            record = {
                "decision_id": verdict.decision_id,
                "ticket_id": engine_input.ticket_id,
                "customer_id": engine_input.customer_id,
                "stripe_invoice_id": engine_input.stripe_invoice_id,
                "stripe_charge_id": engine_input.stripe_charge_id,
                "policy_version": verdict.policy_version,
                "usage_snapshot_json": canonical_json(engine_input.model_dump(mode="python")),
                "verdict": verdict.verdict,
                "verdict_json": canonical_json(verdict.model_dump(mode="python")),
                "prev_hash": prev_hash,
                "facts_source": source,
            }
            record_hash = compute_record_hash(prev_hash, record_hash_payload(record))
            conn.execute(
                f"INSERT INTO audit_ledger (tenant_id, {', '.join(LEDGER_RECORD_COLUMNS)}, record_hash, created_at) "
                f"VALUES (?, {', '.join('?' for _ in LEDGER_RECORD_COLUMNS)}, ?, ?)",
                (tid, *[record[c] for c in LEDGER_RECORD_COLUMNS], record_hash, _utc_now_iso()),
            )
            conn.execute(
                "UPDATE ledger_head SET row_count = row_count + 1, last_record_hash = ? WHERE tenant_id = ?",
                (record_hash, tid),
            )
            if reserve_refund:
                self._reserve_refund_in_txn(conn, tid, engine_input, verdict.decision_id, reserved_at)
            return verdict, True

    # ------------------------------------------------------------------ #
    # Refund operations: at most one RenewGate refund per Stripe charge
    # ------------------------------------------------------------------ #
    def _refund_holder_in_txn(
        self, conn: sqlite3.Connection, tid: str, stripe_charge_id: str, decision_id: str
    ) -> RefundOperation | None:
        """The charge's operation if ``decision_id`` holds it, None if nobody does; else a conflict."""
        row = conn.execute(REFUND_OPERATION_BY_CHARGE_SQL.format(p="?"), (tid, stripe_charge_id)).fetchone()
        if row is None:
            return None
        op = refund_operation_from_row(row)
        if op.decision_id != decision_id:
            raise RefundOperationConflict(op)
        return op

    def _reserve_refund_in_txn(
        self, conn: sqlite3.Connection, tid: str, engine_input: EngineInput, decision_id: str, at: str
    ) -> None:
        if self._refund_holder_in_txn(conn, tid, engine_input.stripe_charge_id, decision_id) is not None:
            return
        executed = conn.execute(EXECUTED_REFUND_FOR_DECISION_SQL.format(p="?"), (tid, decision_id)).fetchone()
        conn.execute(
            REFUND_OPERATION_INSERT_SQL.format(p="?"),
            new_refund_operation_values(
                tid,
                engine_input,
                decision_id,
                at=at,
                executed_refund_id=executed["stripe_refund_id"] if executed is not None else None,
            ),
        )

    def get_refund_operation(self, stripe_charge_id: str, *, tenant_id: str = "default") -> RefundOperation | None:
        tid = validate_tenant_id(tenant_id)
        with self._connect() as conn:
            row = conn.execute(REFUND_OPERATION_BY_CHARGE_SQL.format(p="?"), (tid, stripe_charge_id)).fetchone()
        return None if row is None else refund_operation_from_row(row)

    def list_refund_operations(
        self, *, tenant_id: str = "default", state: str | None = None, limit: int = 200
    ) -> list[RefundOperation]:
        tid = validate_tenant_id(tenant_id)
        sql = REFUND_OPERATION_SELECT + " WHERE tenant_id = ?"
        params: list[Any] = [tid]
        if state is not None:
            sql += " AND state = ?"
            params.append(state)
        sql += " ORDER BY updated_at DESC, stripe_charge_id LIMIT ?"
        params.append(int(limit))
        with self._connect() as conn:
            rows = conn.execute(sql, tuple(params)).fetchall()
        return [refund_operation_from_row(r) for r in rows]

    def start_refund_attempt(
        self,
        stripe_charge_id: str,
        *,
        tenant_id: str = "default",
        decision_id: str,
        now: datetime,
        stale_after: timedelta,
    ) -> tuple[RefundOperation, bool]:
        """Atomically claim the next Stripe call for the operation.

        Returns the operation and whether this caller holds the attempt. Only the holder
        calls Stripe; ``op.attempts`` is its attempt number for finish_refund_attempt.
        """
        tid = validate_tenant_id(tenant_id)
        at = refund_operation_timestamp(now)
        sql = REFUND_OPERATION_BY_CHARGE_SQL.format(p="?")
        with self._write_txn() as conn:
            row = conn.execute(sql, (tid, stripe_charge_id)).fetchone()
            if row is None:
                raise RefundOperationNotFoundError(stripe_charge_id)
            op = refund_operation_from_row(row)
            if op.decision_id != decision_id:
                raise RefundOperationConflict(op)
            if not refund_attempt_claimable(op, now, stale_after):
                return op, False
            conn.execute(REFUND_ATTEMPT_START_SQL.format(p="?"), (at, at, tid, stripe_charge_id))
            return refund_operation_from_row(conn.execute(sql, (tid, stripe_charge_id)).fetchone()), True

    def finish_refund_attempt(
        self,
        stripe_charge_id: str,
        *,
        tenant_id: str = "default",
        attempt: int,
        outcome: str,
        stripe_refund_id: str | None = None,
        stripe_status: str | None = None,
        error: str | None = None,
        recorded_by: str,
        now: datetime,
    ) -> tuple[RefundOperation, ReconciliationRecord | None]:
        """Record attempt ``attempt``'s outcome, with its reconciliation row, in one transaction.

        An attempt that no longer holds the operation (a newer attempt took it over) changes
        nothing: the operation is returned as it stands, with no reconciliation.
        """
        tid = validate_tenant_id(tenant_id)
        actor = validate_recorded_by(recorded_by)
        request = refund_attempt_reconciliation(outcome, stripe_refund_id, stripe_status)
        at = refund_operation_timestamp(now)
        sql = REFUND_OPERATION_BY_CHARGE_SQL.format(p="?")
        with self._write_txn() as conn:
            row = conn.execute(sql, (tid, stripe_charge_id)).fetchone()
            if row is None:
                raise RefundOperationNotFoundError(stripe_charge_id)
            op = refund_operation_from_row(row)
            if op.state != "submitted" or op.attempts != attempt:
                return op, None
            record = (
                None
                if request is None
                else self._append_reconciliation_in_txn(conn, tid, op.decision_id, request, actor)
            )
            conn.execute(
                REFUND_ATTEMPT_FINISH_SQL.format(p="?"),
                (outcome, stripe_refund_id, truncate_refund_error(error), at, tid, stripe_charge_id),
            )
            return refund_operation_from_row(conn.execute(sql, (tid, stripe_charge_id)).fetchone()), record

    def get_verdict(self, decision_id: str, *, tenant_id: str = "default") -> EligibilityVerdict | None:
        tid = validate_tenant_id(tenant_id)
        with self._connect() as conn:
            row = conn.execute(
                "SELECT verdict_json FROM audit_ledger WHERE tenant_id = ? AND decision_id = ?",
                (tid, decision_id),
            ).fetchone()
        return None if row is None else EligibilityVerdict.model_validate_json(row["verdict_json"])

    def row_count(self, *, tenant_id: str = "default") -> int:
        tid = validate_tenant_id(tenant_id)
        with self._connect() as conn:
            return int(
                conn.execute("SELECT COUNT(*) FROM audit_ledger WHERE tenant_id = ?", (tid,)).fetchone()[0]
            )

    # ------------------------------------------------------------------ #
    def add_reconciliation(
        self,
        decision_id: str,
        request: ReconciliationRequest,
        *,
        tenant_id: str = "default",
        recorded_by: str,
    ) -> ReconciliationRecord:
        """Append to ``tenant_id``'s reconciliation chain.

        ``recorded_by`` is the authenticated actor writing the row; callers pass the
        principal's id (or a system component name), never a value from the request body.
        """
        tid = validate_tenant_id(tenant_id)
        actor = validate_recorded_by(recorded_by)
        with self._write_txn() as conn:
            return self._append_reconciliation_in_txn(conn, tid, decision_id, request, actor)

    def _append_reconciliation_in_txn(
        self,
        conn: sqlite3.Connection,
        tid: str,
        decision_id: str,
        request: ReconciliationRequest,
        actor: str,
    ) -> ReconciliationRecord:
        genesis = reconciliation_genesis_hash(tid)
        exists = conn.execute(
            "SELECT 1 FROM audit_ledger WHERE tenant_id = ? AND decision_id = ?",
            (tid, decision_id),
        ).fetchone()
        if exists is None:
            raise DecisionNotFoundError(decision_id)
        head = conn.execute(
            "SELECT row_count, last_record_hash FROM reconciliation_head WHERE tenant_id = ?", (tid,)
        ).fetchone()
        tail = conn.execute(
            "SELECT record_hash FROM reconciliations WHERE tenant_id = ? AND record_hash IS NOT NULL "
            "ORDER BY id DESC LIMIT 1",
            (tid,),
        ).fetchone()
        tail_hash = tail["record_hash"] if tail is not None else genesis
        if head is None or head["last_record_hash"] != tail_hash:
            raise LedgerIntegrityError("reconciliation_head does not match chain tail; refusing to append")
        record = new_reconciliation_record(decision_id, request, actor, prev_hash=head["last_record_hash"])
        cursor = conn.execute(
            f"INSERT INTO reconciliations (tenant_id, {', '.join(RECONCILIATION_HASHED_COLUMNS)}, record_hash) "
            f"VALUES (?, {', '.join('?' for _ in RECONCILIATION_HASHED_COLUMNS)}, ?)",
            (tid, *[record[c] for c in RECONCILIATION_HASHED_COLUMNS], record["record_hash"]),
        )
        conn.execute(
            "UPDATE reconciliation_head SET row_count = row_count + 1, last_record_hash = ? WHERE tenant_id = ?",
            (record["record_hash"], tid),
        )
        new_id = int(cursor.lastrowid)
        return ReconciliationRecord(
            id=new_id,
            decision_id=decision_id,
            reconciled_at=record["reconciled_at"],
            recorded_by=actor,
            **request.model_dump(),
        )

    def list_reconciliations(
        self, decision_id: str | None = None, *, tenant_id: str = "default"
    ) -> list[ReconciliationRecord]:
        tid = validate_tenant_id(tenant_id)
        sql = (
            "SELECT id, decision_id, stripe_refund_id, actual_stripe_status, reviewer_id, "
            "override_verdict, override_reason, reconciled_at, recorded_by FROM reconciliations WHERE tenant_id = ?"
        )
        params: list[Any] = [tid]
        if decision_id is not None:
            sql += " AND decision_id = ?"
            params.append(decision_id)
        sql += " ORDER BY id"
        with self._connect() as conn:
            rows = conn.execute(sql, tuple(params)).fetchall()
        return [ReconciliationRecord.model_validate(dict(r)) for r in rows]

    def list_decisions(
        self, verdict: str | None = None, limit: int = 200, *, tenant_id: str = "default"
    ) -> list[dict[str, Any]]:
        tid = validate_tenant_id(tenant_id)
        sql = (
            "SELECT id, decision_id, ticket_id, customer_id, verdict, verdict_json, facts_source, created_at "
            "FROM audit_ledger WHERE tenant_id = ?"
        )
        params: list[Any] = [tid]
        if verdict is not None:
            sql += " AND verdict = ?"
            params.append(verdict)
        sql += " ORDER BY id DESC LIMIT ?"
        params.append(int(limit))
        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        return [
            {
                "id": r["id"],
                "decision_id": r["decision_id"],
                "ticket_id": r["ticket_id"],
                "customer_id": r["customer_id"],
                "verdict": r["verdict"],
                "facts_source": r["facts_source"],
                "created_at": r["created_at"],
                "eligibility_verdict": json.loads(r["verdict_json"]),
            }
            for r in rows
        ]

    def export_tenant_snapshot(self, *, tenant_id: str = "default") -> dict[str, Any]:
        """Consistent snapshot of a tenant's chain, reconciliations, and policies for signed audit export."""
        tid = validate_tenant_id(tenant_id)
        with self._connect() as conn:
            conn.execute("BEGIN")
            try:
                rows = conn.execute(
                    f"SELECT id, {', '.join(LEDGER_RECORD_COLUMNS)}, record_hash, created_at "
                    "FROM audit_ledger WHERE tenant_id = ? ORDER BY id",
                    (tid,),
                ).fetchall()
                head = conn.execute(
                    "SELECT row_count, last_record_hash FROM ledger_head WHERE tenant_id = ?", (tid,)
                ).fetchone()
                recs = conn.execute(
                    f"SELECT {', '.join(RECONCILIATION_ROW_COLUMNS)} "
                    "FROM reconciliations WHERE tenant_id = ? ORDER BY id",
                    (tid,),
                ).fetchall()
                rec_head = conn.execute(
                    "SELECT row_count, last_record_hash, legacy_row_count FROM reconciliation_head "
                    "WHERE tenant_id = ?",
                    (tid,),
                ).fetchone()
                pols = conn.execute(
                    "SELECT policy_version, policy_json, created_by, created_at "
                    "FROM policies WHERE tenant_id = ? ORDER BY id",
                    (tid,),
                ).fetchall()
            finally:
                conn.execute("COMMIT")

        return assemble_tenant_snapshot(tid, rows, head, recs, rec_head, pols)

    # ------------------------------------------------------------------ #
    def metrics(self, avg_review_minutes: float = 4.0, *, tenant_id: str = "default") -> dict[str, Any]:
        tid = validate_tenant_id(tenant_id)
        with self._connect() as conn:
            conn.execute("BEGIN")  # consistent snapshot across the reads
            try:
                total = int(
                    conn.execute("SELECT COUNT(*) FROM audit_ledger WHERE tenant_id = ?", (tid,)).fetchone()[0]
                )
                advisory = int(
                    conn.execute(
                        "SELECT COUNT(*) FROM audit_ledger WHERE tenant_id = ? AND facts_source = 'caller_supplied'",
                        (tid,),
                    ).fetchone()[0]
                )
                automated = int(
                    conn.execute(
                        "SELECT COUNT(*) FROM audit_ledger "
                        f"WHERE tenant_id = ? AND verdict IN ('AUTO_APPROVE','AUTO_DENY') AND {COUNTED_IN_METRICS_SQL}",
                        (tid,),
                    ).fetchone()[0]
                )
                escalated = conn.execute(
                    "SELECT verdict_json FROM audit_ledger "
                    f"WHERE tenant_id = ? AND verdict = 'ESCALATE_TO_HUMAN' AND {COUNTED_IN_METRICS_SQL} ORDER BY id",
                    (tid,),
                ).fetchall()
                overrides = int(
                    conn.execute(
                        "SELECT COUNT(DISTINCT decision_id) FROM reconciliations "
                        "WHERE tenant_id = ? AND override_verdict IS NOT NULL",
                        (tid,),
                    ).fetchone()[0]
                )
            finally:
                conn.execute("COMMIT")

        breakdown: dict[str, int] = {}
        for row in escalated:
            payload = json.loads(row["verdict_json"])
            for rule in payload["rule_results"]:
                if rule["triggered"] and rule["effect"] == "ESCALATE_TO_HUMAN":
                    breakdown[rule["rule_code"]] = breakdown.get(rule["rule_code"], 0) + 1

        return metrics_summary(total, advisory, automated, breakdown, overrides, avg_review_minutes)

    # ------------------------------------------------------------------ #
    def verify_hash_chain(self, *, tenant_id: str = "default") -> ChainVerification:
        """Walk ``tenant_id``'s chain in id order and cross-check ``ledger_head``."""
        tid = validate_tenant_id(tenant_id)
        with self._connect() as conn:
            conn.execute("BEGIN")
            try:
                rows = conn.execute(
                    f"SELECT id, {', '.join(LEDGER_RECORD_COLUMNS)}, record_hash "
                    "FROM audit_ledger WHERE tenant_id = ? ORDER BY id",
                    (tid,),
                ).fetchall()
                head = conn.execute(
                    "SELECT row_count, last_record_hash FROM ledger_head WHERE tenant_id = ?", (tid,)
                ).fetchone()
                recs = conn.execute(
                    f"SELECT {', '.join(RECONCILIATION_ROW_COLUMNS)} "
                    "FROM reconciliations WHERE tenant_id = ? ORDER BY id",
                    (tid,),
                ).fetchall()
                rec_head = conn.execute(
                    "SELECT row_count, last_record_hash, legacy_row_count FROM reconciliation_head "
                    "WHERE tenant_id = ?",
                    (tid,),
                ).fetchone()
            finally:
                conn.execute("COMMIT")

        return combine_verifications(
            verify_chain_rows(rows, head, expected_genesis=genesis_hash_for_tenant(tid)),
            verify_reconciliation_rows(recs, rec_head, expected_genesis=reconciliation_genesis_hash(tid)),
        )


def validate_facts_source(value: str) -> str:
    if value not in FACTS_SOURCES:
        raise ValueError(f"facts_source must be one of {FACTS_SOURCES}, got {value!r}")
    return value


def metrics_summary(
    total: int,
    advisory: int,
    automated: int,
    breakdown: dict[str, int],
    overrides: int,
    avg_review_minutes: float,
) -> dict[str, Any]:
    """Automation figures cover only decisions on server-verified (or pre-provenance) facts.

    Advisory decisions on caller-supplied facts are counted in total_decisions but never in
    the automation rate, so a caller cannot inflate it by submitting invented tickets.
    """
    counted = total - advisory
    return {
        "total_decisions": total,
        "advisory_decisions_excluded": advisory,
        "automation_rate_pct": round((automated / counted) * 100, 2) if counted else 0.0,
        "total_review_hours_saved": round((automated * avg_review_minutes) / 60, 2) if counted else 0.0,
        "escalation_breakdown_by_reason": dict(sorted(breakdown.items())),
        "reconciled_override_count": overrides,
    }


def verify_chain_rows(
    rows: list[Any],
    head: Any,
    *,
    expected_genesis: str = GENESIS_HASH,
) -> ChainVerification:
    """Pure hash-chain verifier shared by SQLite and PostgreSQL ledgers."""
    errors: list[str] = []
    expected_prev = expected_genesis
    for row in rows:
        if row["prev_hash"] != expected_prev:
            errors.append(
                f"row id={row['id']}: prev_hash link broken (expected {expected_prev[:12]}…, "
                f"found {row['prev_hash'][:12]}…) — deletion, reordering or insertion"
            )
        recomputed = compute_record_hash(row["prev_hash"], record_hash_payload(row))
        if recomputed != row["record_hash"]:
            errors.append(f"row id={row['id']}: record_hash mismatch — row content modified or forged")
        try:
            stored = json.loads(row["verdict_json"])
            if stored.get("decision_id") != row["decision_id"] or stored.get("verdict") != row["verdict"]:
                errors.append(f"row id={row['id']}: verdict_json inconsistent with row columns")
        except (TypeError, ValueError):
            errors.append(f"row id={row['id']}: verdict_json is not valid JSON")
        expected_prev = row["record_hash"]

    if head is None:
        errors.append("ledger_head missing")
    else:
        if head["row_count"] != len(rows):
            errors.append(
                f"ledger_head row_count={head['row_count']} but audit_ledger has {len(rows)} rows "
                "— tail deletion or forged insertion"
            )
        if head["last_record_hash"] != expected_prev:
            errors.append("ledger_head last_record_hash does not match chain tail — tail tampering")

    return ChainVerification(valid=not errors, rows_checked=len(rows), errors=errors)


def reconciliation_genesis_hash(tenant_id: str) -> str:
    """Root of a tenant's reconciliation chain; distinct from the decision chain's root."""
    tid = validate_tenant_id(tenant_id)
    return hashlib.sha256(f"renewgate:reconciliation-genesis:{tid}".encode("utf-8")).hexdigest()


def validate_recorded_by(value: str) -> str:
    if not isinstance(value, str) or not value.strip() or len(value.strip()) > MAX_RECORDED_BY_LEN:
        raise ValueError(f"recorded_by must be a non-empty actor id of at most {MAX_RECORDED_BY_LEN} characters")
    return value.strip()


def new_reconciliation_record(
    decision_id: str, request: ReconciliationRequest, recorded_by: str, *, prev_hash: str
) -> dict[str, Any]:
    """Build the next reconciliation row, including its record_hash."""
    record: dict[str, Any] = {
        "decision_id": decision_id,
        "stripe_refund_id": request.stripe_refund_id,
        "actual_stripe_status": request.actual_stripe_status,
        "reviewer_id": request.reviewer_id,
        "override_verdict": request.override_verdict,
        "override_reason": request.override_reason,
        "reconciled_at": _utc_now_iso(),
        "recorded_by": recorded_by,
        "prev_hash": prev_hash,
    }
    record["record_hash"] = compute_record_hash(
        prev_hash, {c: record[c] for c in RECONCILIATION_HASHED_COLUMNS}
    )
    return record


def refund_operation_timestamp(now: datetime | None) -> str:
    moment = datetime.now(timezone.utc) if now is None else now
    if moment.tzinfo is None or moment.utcoffset() is None:
        raise ValueError("refund operation timestamps must be timezone-aware")
    return moment.astimezone(timezone.utc).isoformat()


def refund_operation_from_row(row: Any) -> RefundOperation:
    return RefundOperation.model_validate({c: row[c] for c in REFUND_OPERATION_COLUMNS})


def check_refund_reservation(verdict: EligibilityVerdict, facts_source: str) -> None:
    if verdict.verdict != "AUTO_APPROVE" or facts_source != "stripe_verified":
        raise ValueError("only a Stripe-verified AUTO_APPROVE decision may reserve a refund operation")


def new_refund_operation_values(
    tenant_id: str,
    engine_input: EngineInput,
    decision_id: str,
    *,
    at: str,
    executed_refund_id: str | None,
) -> tuple[Any, ...]:
    """Parameters for REFUND_OPERATION_INSERT_SQL: the row that gives the charge to ``decision_id``.

    ``executed_refund_id`` is a refund the decision executed before refund operations existed;
    the operation then starts out completed, so it is never executed a second time.
    """
    row = {
        "stripe_charge_id": engine_input.stripe_charge_id,
        "decision_id": decision_id,
        "ticket_id": engine_input.ticket_id,
        "amount_cents": engine_input.amount_cents,
        "currency": engine_input.currency,
        "idempotency_key": refund_idempotency_key(decision_id),
        "state": "completed" if executed_refund_id else "reserved",
        "attempts": 0,
        "stripe_refund_id": executed_refund_id,
        "last_error": None,
        "created_at": at,
        "first_submitted_at": None,
        "updated_at": at,
    }
    return (tenant_id, *[row[c] for c in REFUND_OPERATION_COLUMNS])


def refund_attempt_claimable(op: RefundOperation, now: datetime, stale_after: timedelta) -> bool:
    """May a Stripe call be made for ``op`` now?

    reserved or unknown: yes. submitted: only once the attempt in flight is older than
    ``stale_after``, which means its worker stopped before it could record the outcome.
    """
    if op.state in ("reserved", "unknown"):
        return True
    if op.state == "submitted":
        return datetime.fromisoformat(op.updated_at) <= now.astimezone(timezone.utc) - stale_after
    return False


def refund_attempt_reconciliation(
    outcome: str, stripe_refund_id: str | None, stripe_status: str | None
) -> ReconciliationRequest | None:
    """The reconciliation row an attempt's outcome appends (None while the outcome is unknown)."""
    if outcome not in REFUND_ATTEMPT_OUTCOMES:
        raise ValueError(f"refund attempt outcome must be one of {REFUND_ATTEMPT_OUTCOMES}")
    if outcome == "unknown":
        return None
    if outcome == "completed":
        if not stripe_refund_id or stripe_status not in EXECUTED_REFUND_STATUSES:
            raise ValueError("a completed refund attempt needs Stripe's refund id and an executed status")
        return ReconciliationRequest(stripe_refund_id=stripe_refund_id, actual_stripe_status=stripe_status)
    # failed: Stripe refused the request (no refund), or created a refund that failed.
    status = stripe_status if stripe_status in ("failed", "canceled") else "failed"
    return ReconciliationRequest(stripe_refund_id=stripe_refund_id, actual_stripe_status=status)


def truncate_refund_error(error: str | None) -> str | None:
    if error is None:
        return None
    return " ".join(str(error).split())[:MAX_REFUND_ERROR_LEN]


def verify_reconciliation_rows(
    rows: list[Any],
    head: Any,
    *,
    expected_genesis: str,
) -> ChainVerification:
    """Verify a tenant's reconciliation chain (rows in id order; dicts or sqlite3.Row).

    Rows written before the chain existed have no hashes. They must all come first, and
    their number must equal the head's legacy_row_count, fixed when the head was created.
    """
    errors: list[str] = []
    expected_prev = expected_genesis
    hashed = 0
    legacy = 0
    for row in rows:
        if row["record_hash"] is None:
            if hashed:
                errors.append(
                    f"reconciliation id={row['id']}: unhashed row after the chain started — forged insertion"
                )
            else:
                legacy += 1
            continue
        hashed += 1
        if row["prev_hash"] != expected_prev:
            errors.append(
                f"reconciliation id={row['id']}: prev_hash link broken — deletion, reordering or insertion"
            )
        payload = {c: row[c] for c in RECONCILIATION_HASHED_COLUMNS}
        if compute_record_hash(row["prev_hash"], payload) != row["record_hash"]:
            errors.append(
                f"reconciliation id={row['id']}: record_hash mismatch — row content modified or forged"
            )
        expected_prev = row["record_hash"]

    if head is None:
        errors.append("reconciliation_head missing")
    else:
        if head["legacy_row_count"] != legacy:
            errors.append(
                f"reconciliation_head legacy_row_count={head['legacy_row_count']} but {legacy} unhashed rows "
                "precede the chain — forged or deleted pre-chain rows"
            )
        if head["row_count"] != hashed:
            errors.append(
                f"reconciliation_head row_count={head['row_count']} but the chain has {hashed} rows "
                "— tail deletion or forged insertion"
            )
        if head["last_record_hash"] != expected_prev:
            errors.append("reconciliation_head last_record_hash does not match chain tail — tail tampering")

    return ChainVerification(valid=not errors, rows_checked=hashed + legacy, errors=errors)


def combine_verifications(decisions: ChainVerification, reconciliations: ChainVerification) -> ChainVerification:
    return ChainVerification(
        valid=decisions.valid and reconciliations.valid,
        rows_checked=decisions.rows_checked,
        errors=[*decisions.errors, *reconciliations.errors],
        reconciliations_checked=reconciliations.rows_checked,
    )


def assemble_tenant_snapshot(
    tid: str, rows: list[Any], head: Any, recs: list[Any], rec_head: Any, pols: list[Any]
) -> dict[str, Any]:
    """Shared by both backends: the tenant snapshot that a signed audit bundle is built from."""
    genesis = genesis_hash_for_tenant(tid)
    rec_genesis = reconciliation_genesis_hash(tid)
    verification = combine_verifications(
        verify_chain_rows(rows, head, expected_genesis=genesis),
        verify_reconciliation_rows(recs, rec_head, expected_genesis=rec_genesis),
    )
    return {
        "tenant_id": tid,
        "genesis_hash": genesis,
        "ledger_head": dict(head) if head is not None else None,
        "reconciliation_genesis_hash": rec_genesis,
        "reconciliation_head": dict(rec_head) if rec_head is not None else None,
        "chain_verification": {
            "valid": verification.valid,
            "rows_checked": verification.rows_checked,
            "reconciliations_checked": verification.reconciliations_checked,
            "errors": verification.errors,
        },
        "decisions": [dict(r) for r in rows],
        "reconciliations": [dict(r) for r in recs],
        "policies": [
            {
                "policy_version": p["policy_version"],
                "policy": json.loads(p["policy_json"]),
                "created_by": p["created_by"],
                "created_at": p["created_at"],
            }
            for p in pols
        ],
    }


def _split_sql(script: str) -> list[str]:
    """Split the schema into statements (trigger bodies contain ';')."""
    statements: list[str] = []
    buffer = ""
    for line in script.strip().splitlines():
        buffer += line + "\n"
        if sqlite3.complete_statement(buffer):
            statements.append(buffer.strip())
            buffer = ""
    if buffer.strip():
        statements.append(buffer.strip())
    return statements
