"""Production multi-worker, multi-tenant PostgreSQL audit ledger, RBAC keys,
immutable policy registry, and usage telemetry store.

* Acquires ``SELECT ... FROM ledger_head WHERE tenant_id = %s FOR UPDATE``
  before idempotency checks so concurrent workers serialize cleanly per tenant
  without blocking unrelated tenants.
* PL/pgSQL triggers enforce append-only immutability on ``audit_ledger``,
  ``reconciliations`` and ``policies``.
* ``refund_operations`` (one RenewGate refund per Stripe charge) is reserved under the
  tenant's ``ledger_head`` lock with the approving decision; each Stripe attempt locks the
  operation's row (``FOR UPDATE``) to claim it and to record its outcome.
"""

from __future__ import annotations

import json
import secrets
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Iterator

from engine.canonical import canonical_json
from ledger.crypto import SecretBox
from engine.models import (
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
    validate_tenant_id,
)
from ledger.store import (
    COUNTED_IN_METRICS_SQL,
    DEFAULT_TENANT_ENV_SETTINGS,
    DEFAULT_TENANT_ENV_UPSERT_SQL,
    default_tenant_env_changes,
    env_setting_fingerprint,
    GENESIS_HASH,
    LEDGER_RECORD_COLUMNS,
    RECONCILIATION_HASHED_COLUMNS,
    RECONCILIATION_ROW_COLUMNS,
    ChainVerification,
    DecisionNotFoundError,
    LedgerIntegrityError,
    PolicyNotFoundError,
    PolicyVersionConflictError,
    EXECUTED_REFUND_FOR_DECISION_SQL,
    REFUND_ATTEMPT_FINISH_SQL,
    REFUND_ATTEMPT_START_SQL,
    REFUND_OPERATION_BY_CHARGE_SQL,
    REFUND_OPERATION_INSERT_SQL,
    REFUND_OPERATION_SELECT,
    RefundOperationConflict,
    RefundOperationNotFoundError,
    TenantAlreadyExistsError,
    TenantNotFoundError,
    assemble_tenant_snapshot,
    check_refund_reservation,
    new_refund_operation_values,
    refund_attempt_claimable,
    refund_attempt_reconciliation,
    refund_operation_from_row,
    refund_operation_timestamp,
    truncate_refund_error,
    combine_verifications,
    compute_record_hash,
    metrics_summary,
    new_reconciliation_record,
    reconciliation_genesis_hash,
    validate_recorded_by,
    verify_reconciliation_rows,
    record_hash_payload,
    validate_facts_source,
    genesis_hash_for_tenant,
    hash_api_key,
    verify_chain_rows,
)

POSTGRES_DDL_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS tenants (
        tenant_id              TEXT PRIMARY KEY,
        display_name           TEXT NOT NULL,
        execution_mode         TEXT NOT NULL CHECK (execution_mode IN ('decision_only','shadow','live')),
        stripe_api_key         TEXT,
        stripe_webhook_secret  TEXT,
        escalation_webhook_url TEXT,
        created_at             TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS default_tenant_env (
        setting     TEXT PRIMARY KEY,
        fingerprint TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS tenant_api_keys (
        key_id     TEXT PRIMARY KEY,
        tenant_id  TEXT NOT NULL REFERENCES tenants(tenant_id),
        name       TEXT NOT NULL,
        role       TEXT NOT NULL CHECK (role IN ('admin','evaluator','telemetry','reviewer','auditor')),
        key_prefix TEXT NOT NULL,
        key_hash   TEXT NOT NULL UNIQUE,
        created_at TEXT NOT NULL,
        revoked_at TEXT
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_api_keys_tenant ON tenant_api_keys(tenant_id)",
    """
    CREATE TABLE IF NOT EXISTS policies (
        id             BIGSERIAL PRIMARY KEY,
        tenant_id      TEXT NOT NULL REFERENCES tenants(tenant_id),
        policy_version TEXT NOT NULL,
        policy_json    TEXT NOT NULL,
        created_by     TEXT NOT NULL,
        created_at     TEXT NOT NULL,
        UNIQUE (tenant_id, policy_version)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS tenant_active_policy (
        tenant_id      TEXT PRIMARY KEY REFERENCES tenants(tenant_id),
        policy_version TEXT NOT NULL,
        activated_by   TEXT NOT NULL,
        activated_at   TEXT NOT NULL,
        FOREIGN KEY (tenant_id, policy_version) REFERENCES policies(tenant_id, policy_version)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS usage_events (
        id               BIGSERIAL PRIMARY KEY,
        tenant_id        TEXT NOT NULL REFERENCES tenants(tenant_id),
        event_id         TEXT NOT NULL,
        customer_id      TEXT NOT NULL,
        occurred_at      TEXT NOT NULL,
        occurred_at_unix DOUBLE PRECISION NOT NULL,
        event_type       TEXT NOT NULL,
        ingested_at      TEXT NOT NULL,
        UNIQUE (tenant_id, event_id)
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_usage_lookup ON usage_events(tenant_id, customer_id, occurred_at_unix)",
    """
    CREATE TABLE IF NOT EXISTS customer_usage_sync (
        tenant_id      TEXT NOT NULL REFERENCES tenants(tenant_id),
        customer_id    TEXT NOT NULL,
        last_synced_at TEXT NOT NULL,
        PRIMARY KEY (tenant_id, customer_id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS audit_ledger (
        id                  BIGSERIAL PRIMARY KEY,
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
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_audit_ledger_tenant ON audit_ledger(tenant_id, id)",
    """
    CREATE TABLE IF NOT EXISTS ledger_head (
        tenant_id        TEXT PRIMARY KEY,
        row_count        BIGINT NOT NULL,
        last_record_hash TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS reconciliations (
        id                   BIGSERIAL PRIMARY KEY,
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
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_reconciliations_decision ON reconciliations(tenant_id, decision_id)",
    """
    CREATE TABLE IF NOT EXISTS refund_operations (
        tenant_id          TEXT NOT NULL,
        stripe_charge_id   TEXT NOT NULL,
        decision_id        TEXT NOT NULL,
        ticket_id          TEXT NOT NULL,
        amount_cents       BIGINT NOT NULL CHECK (amount_cents > 0),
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
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_refund_operations_state ON refund_operations(tenant_id, state)",
    """
    CREATE TABLE IF NOT EXISTS reconciliation_head (
        tenant_id        TEXT PRIMARY KEY,
        row_count        BIGINT NOT NULL,
        last_record_hash TEXT NOT NULL,
        legacy_row_count BIGINT NOT NULL
    )
    """,
    """
    CREATE OR REPLACE FUNCTION renewgate_forbid_mutation() RETURNS trigger AS $$
    BEGIN
        RAISE EXCEPTION '% is append-only', TG_TABLE_NAME;
    END;
    $$ LANGUAGE plpgsql
    """,
    """
    DO $$
    BEGIN
        IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'audit_ledger_no_mutate') THEN
            CREATE TRIGGER audit_ledger_no_mutate
            BEFORE UPDATE OR DELETE ON audit_ledger
            FOR EACH ROW EXECUTE FUNCTION renewgate_forbid_mutation();
        END IF;
        IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'reconciliations_no_mutate') THEN
            CREATE TRIGGER reconciliations_no_mutate
            BEFORE UPDATE OR DELETE ON reconciliations
            FOR EACH ROW EXECUTE FUNCTION renewgate_forbid_mutation();
        END IF;
        IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'policies_no_mutate') THEN
            CREATE TRIGGER policies_no_mutate
            BEFORE UPDATE OR DELETE ON policies
            FOR EACH ROW EXECUTE FUNCTION renewgate_forbid_mutation();
        END IF;
        ALTER TABLE tenants ADD COLUMN IF NOT EXISTS escalation_webhook_url TEXT;
        ALTER TABLE reconciliations ADD COLUMN IF NOT EXISTS recorded_by TEXT;
        ALTER TABLE reconciliations ADD COLUMN IF NOT EXISTS prev_hash TEXT;
        ALTER TABLE reconciliations ADD COLUMN IF NOT EXISTS record_hash TEXT;
        ALTER TABLE audit_ledger ADD COLUMN IF NOT EXISTS facts_source TEXT
            CHECK (facts_source IS NULL OR facts_source IN ('stripe_verified','caller_supplied'));
        ALTER TABLE tenant_api_keys DROP CONSTRAINT IF EXISTS tenant_api_keys_role_check;
        ALTER TABLE tenant_api_keys
            ADD CONSTRAINT tenant_api_keys_role_check
            CHECK (role IN ('admin','evaluator','telemetry','reviewer','auditor'));
    END
    $$
    """,
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _default_psycopg_connect(database_url: str) -> Any:
    try:
        import psycopg
        from psycopg.rows import dict_row
    except ImportError as exc:  # pragma: no cover - exercised when psycopg absent
        raise RuntimeError(
            "psycopg is required for PostgreSQL URLs; install 'psycopg[binary]>=3.2'"
        ) from exc
    return psycopg.connect(database_url, autocommit=False, row_factory=dict_row)


class PostgresLedger:
    """Multi-worker, multi-tenant PostgreSQL audit ledger."""

    def __init__(
        self,
        database_url: str,
        *,
        connect_fn: Callable[[str], Any] | None = None,
        secret_box: SecretBox | None = None,
    ):
        if not isinstance(database_url, str) or not database_url.strip().startswith(
            ("postgresql://", "postgres://")
        ):
            raise ValueError("PostgresLedger requires a postgresql:// or postgres:// URL")
        self.database_url = database_url.strip()
        self._connect_fn = connect_fn or _default_psycopg_connect
        self._secret_box = secret_box or SecretBox()
        self._lock = threading.Lock()

        with self._write_txn() as cur:
            for statement in POSTGRES_DDL_STATEMENTS:
                cur.execute(statement)
            cur.execute("SELECT 1 AS ok FROM tenants WHERE tenant_id = %s", ("default",))
            if cur.fetchone() is None:
                cur.execute(
                    "INSERT INTO tenants (tenant_id, display_name, execution_mode, created_at) "
                    "VALUES (%s, %s, %s, %s)",
                    ("default", "Default Tenant", "decision_only", _utc_now_iso()),
                )
            cur.execute("SELECT 1 AS ok FROM ledger_head WHERE tenant_id = %s", ("default",))
            if cur.fetchone() is None:
                cur.execute(
                    "INSERT INTO ledger_head (tenant_id, row_count, last_record_hash) VALUES (%s, %s, %s)",
                    ("default", 0, GENESIS_HASH),
                )
            self._ensure_reconciliation_heads_in_txn(cur)
            self._verify_and_rotate_secrets_in_txn(cur)

    def _ensure_reconciliation_heads_in_txn(self, cur: Any) -> None:
        """Give every tenant a reconciliation chain head (also upgrades older databases)."""
        cur.execute("SELECT tenant_id FROM tenants")
        for row in cur.fetchall():
            tid = row["tenant_id"]
            cur.execute("SELECT 1 AS ok FROM reconciliation_head WHERE tenant_id = %s", (tid,))
            if cur.fetchone() is not None:
                continue
            cur.execute(
                "SELECT COUNT(*) AS cnt FROM reconciliations WHERE tenant_id = %s AND record_hash IS NULL",
                (tid,),
            )
            legacy = int(cur.fetchone()["cnt"])
            cur.execute(
                "INSERT INTO reconciliation_head (tenant_id, row_count, last_record_hash, legacy_row_count) "
                "VALUES (%s, %s, %s, %s) ON CONFLICT (tenant_id) DO NOTHING",
                (tid, 0, reconciliation_genesis_hash(tid), legacy),
            )

    def _verify_and_rotate_secrets_in_txn(self, cur: Any) -> int:
        cur.execute("SELECT tenant_id, stripe_api_key, stripe_webhook_secret, escalation_webhook_url FROM tenants")
        rows = cur.fetchall()
        rotated = 0
        for row in rows:
            tid = row["tenant_id"]
            sk = row["stripe_api_key"]
            wh = row["stripe_webhook_secret"]
            esc = row["escalation_webhook_url"]
            plain_sk = self._secret_box.decrypt(sk, tenant_id=tid)
            plain_wh = self._secret_box.decrypt(wh, tenant_id=tid)
            plain_esc = self._secret_box.decrypt(esc, tenant_id=tid)
            if self._secret_box.enabled and (
                self._secret_box.needs_reencryption(sk, tenant_id=tid)
                or self._secret_box.needs_reencryption(wh, tenant_id=tid)
                or self._secret_box.needs_reencryption(esc, tenant_id=tid)
            ):
                cur.execute(
                    "UPDATE tenants SET stripe_api_key = %s, stripe_webhook_secret = %s, "
                    "escalation_webhook_url = %s WHERE tenant_id = %s",
                    (
                        self._secret_box.encrypt(plain_sk, tenant_id=tid),
                        self._secret_box.encrypt(plain_wh, tenant_id=tid),
                        self._secret_box.encrypt(plain_esc, tenant_id=tid),
                        tid,
                    ),
                )
                rotated += 1
        return rotated

    def rotate_tenant_secrets(self) -> int:
        with self._write_txn() as cur:
            return self._verify_and_rotate_secrets_in_txn(cur)

    @contextmanager
    def _connect(self) -> Iterator[Any]:
        conn = self._connect_fn(self.database_url)
        try:
            yield conn
        finally:
            conn.close()

    @contextmanager
    def _write_txn(self) -> Iterator[Any]:
        with self._lock, self._connect() as conn:
            cur = conn.cursor()
            try:
                yield cur
            except BaseException:
                conn.rollback()
                raise
            else:
                conn.commit()
            finally:
                cur.close()

    @contextmanager
    def _snapshot_read(self) -> Iterator[Any]:
        with self._connect() as conn:
            cur = conn.cursor()
            try:
                cur.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
                yield cur
            finally:
                conn.rollback()
                cur.close()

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
        with self._write_txn() as cur:
            cur.execute("SELECT setting, fingerprint FROM default_tenant_env")
            recorded = {row["setting"]: row["fingerprint"] for row in cur.fetchall()}
            cur.execute(
                "SELECT execution_mode, stripe_api_key, stripe_webhook_secret, escalation_webhook_url "
                "FROM tenants WHERE tenant_id = %s",
                ("default",),
            )
            row = cur.fetchone()
            current = {
                setting: row[setting]
                if setting == "execution_mode"
                else self._secret_box.decrypt(row[setting], tenant_id="default")
                for setting in DEFAULT_TENANT_ENV_SETTINGS
            }
            changes = default_tenant_env_changes(env, recorded, current)
            for setting, value in changes.items():
                stored = value if setting == "execution_mode" else self._secret_box.encrypt(value, tenant_id="default")
                cur.execute(f"UPDATE tenants SET {setting} = %s WHERE tenant_id = %s", (stored, "default"))
            for setting, value in env.items():
                cur.execute(
                    DEFAULT_TENANT_ENV_UPSERT_SQL.format(p="%s"),
                    (setting, env_setting_fingerprint(setting, value)),
                )
            self._seed_policy_in_txn(cur, "default", seed_policy)

    def _seed_policy_in_txn(self, cur: Any, tid: str, policy: PolicyConfig) -> None:
        now = _utc_now_iso()
        cur.execute(
            "SELECT 1 AS ok FROM policies WHERE tenant_id = %s AND policy_version = %s",
            (tid, policy.policy_version),
        )
        if cur.fetchone() is None:
            cur.execute(
                "INSERT INTO policies (tenant_id, policy_version, policy_json, created_by, created_at) "
                "VALUES (%s, %s, %s, %s, %s)",
                (tid, policy.policy_version, canonical_json(policy.model_dump(mode="python")), "system", now),
            )
        cur.execute("SELECT policy_version FROM tenant_active_policy WHERE tenant_id = %s", (tid,))
        if cur.fetchone() is None:
            cur.execute(
                "INSERT INTO tenant_active_policy (tenant_id, policy_version, activated_by, activated_at) "
                "VALUES (%s, %s, %s, %s)",
                (tid, policy.policy_version, "system", now),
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
        with self._write_txn() as cur:
            cur.execute("SELECT 1 AS ok FROM tenants WHERE tenant_id = %s", (tid,))
            if cur.fetchone() is not None:
                raise TenantAlreadyExistsError(tid)
            cur.execute(
                "INSERT INTO tenants (tenant_id, display_name, execution_mode, stripe_api_key, "
                "stripe_webhook_secret, escalation_webhook_url, created_at) VALUES (%s, %s, %s, %s, %s, %s, %s)",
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
            cur.execute(
                "INSERT INTO ledger_head (tenant_id, row_count, last_record_hash) VALUES (%s, %s, %s)",
                (tid, 0, genesis_hash_for_tenant(tid)),
            )
            cur.execute(
                "INSERT INTO reconciliation_head (tenant_id, row_count, last_record_hash, legacy_row_count) "
                "VALUES (%s, %s, %s, %s)",
                (tid, 0, reconciliation_genesis_hash(tid), 0),
            )
            self._seed_policy_in_txn(cur, tid, initial_policy)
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
        with self._write_txn() as cur:
            cur.execute("SELECT * FROM tenants WHERE tenant_id = %s FOR UPDATE", (tid,))
            row = cur.fetchone()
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
            cur.execute(
                "UPDATE tenants SET display_name = %s, execution_mode = %s, stripe_api_key = %s, "
                "stripe_webhook_secret = %s, escalation_webhook_url = %s WHERE tenant_id = %s",
                (new_name, new_mode, stored_sk, stored_wh, stored_esc, tid),
            )
        return self.get_tenant(tid)

    def get_tenant(self, tenant_id: str) -> TenantConfig:
        tid = validate_tenant_id(tenant_id)
        with self._snapshot_read() as cur:
            cur.execute("SELECT * FROM tenants WHERE tenant_id = %s", (tid,))
            row = cur.fetchone()
            if row is None:
                raise TenantNotFoundError(tid)
            cur.execute("SELECT policy_version FROM tenant_active_policy WHERE tenant_id = %s", (tid,))
            active = cur.fetchone()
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
        with self._snapshot_read() as cur:
            cur.execute(
                "SELECT execution_mode, stripe_api_key, stripe_webhook_secret, escalation_webhook_url "
                "FROM tenants WHERE tenant_id = %s",
                (tid,),
            )
            row = cur.fetchone()
        if row is None:
            raise TenantNotFoundError(tid)
        return {
            "execution_mode": row["execution_mode"],
            "stripe_api_key": self._secret_box.decrypt(row["stripe_api_key"], tenant_id=tid),
            "stripe_webhook_secret": self._secret_box.decrypt(row["stripe_webhook_secret"], tenant_id=tid),
            "escalation_webhook_url": self._secret_box.decrypt(row["escalation_webhook_url"], tenant_id=tid),
        }

    def list_tenants(self) -> list[TenantConfig]:
        with self._snapshot_read() as cur:
            cur.execute("SELECT tenant_id FROM tenants ORDER BY created_at, tenant_id")
            tids = [r["tenant_id"] for r in cur.fetchall()]
        return [self.get_tenant(t) for t in tids]

    def issue_api_key(self, tenant_id: str, request: ApiKeyCreateRequest) -> ApiKeyIssued:
        tid = validate_tenant_id(tenant_id)
        raw_key = f"rg_live_{tid}_{secrets.token_urlsafe(24)}"
        key_id = f"key_{secrets.token_hex(8)}"
        key_prefix = raw_key[:18]
        digest = hash_api_key(raw_key)
        now = _utc_now_iso()
        with self._write_txn() as cur:
            cur.execute("SELECT 1 AS ok FROM tenants WHERE tenant_id = %s", (tid,))
            if cur.fetchone() is None:
                raise TenantNotFoundError(tid)
            cur.execute(
                "INSERT INTO tenant_api_keys (key_id, tenant_id, name, role, key_prefix, key_hash, created_at) "
                "VALUES (%s, %s, %s, %s, %s, %s, %s)",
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
        with self._snapshot_read() as cur:
            cur.execute(
                "SELECT key_id, tenant_id, role, key_hash, revoked_at FROM tenant_api_keys WHERE key_hash = %s",
                (candidate,),
            )
            row = cur.fetchone()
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
        with self._snapshot_read() as cur:
            cur.execute("SELECT 1 AS ok FROM tenants WHERE tenant_id = %s", (tid,))
            if cur.fetchone() is None:
                raise TenantNotFoundError(tid)
            cur.execute(
                "SELECT key_id, tenant_id, name, role, key_prefix, created_at, revoked_at "
                "FROM tenant_api_keys WHERE tenant_id = %s ORDER BY created_at, key_id",
                (tid,),
            )
            rows = cur.fetchall()
        return [ApiKeyRecord.model_validate(dict(r)) for r in rows]

    def revoke_api_key(self, key_id: str, *, tenant_id: str | None = None) -> bool:
        now = _utc_now_iso()
        with self._write_txn() as cur:
            if tenant_id is not None:
                tid = validate_tenant_id(tenant_id)
                cur.execute(
                    "SELECT 1 AS ok FROM tenant_api_keys WHERE key_id = %s AND tenant_id = %s AND revoked_at IS NULL",
                    (key_id, tid),
                )
                if cur.fetchone() is None:
                    return False
                cur.execute(
                    "UPDATE tenant_api_keys SET revoked_at = %s WHERE key_id = %s AND tenant_id = %s",
                    (now, key_id, tid),
                )
                return True
            cur.execute("SELECT 1 AS ok FROM tenant_api_keys WHERE key_id = %s AND revoked_at IS NULL", (key_id,))
            if cur.fetchone() is None:
                return False
            cur.execute("UPDATE tenant_api_keys SET revoked_at = %s WHERE key_id = %s", (now, key_id))
            return True

    # ------------------------------------------------------------------ #
    # Live Immutable Policy Versioning
    # ------------------------------------------------------------------ #
    def get_active_policy(self, *, tenant_id: str = "default") -> PolicyConfig | None:
        tid = validate_tenant_id(tenant_id)
        with self._snapshot_read() as cur:
            cur.execute(
                "SELECT p.policy_json FROM tenant_active_policy a "
                "JOIN policies p ON p.tenant_id = a.tenant_id AND p.policy_version = a.policy_version "
                "WHERE a.tenant_id = %s",
                (tid,),
            )
            row = cur.fetchone()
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
        with self._write_txn() as cur:
            cur.execute("SELECT 1 AS ok FROM tenants WHERE tenant_id = %s", (tid,))
            if cur.fetchone() is None:
                raise TenantNotFoundError(tid)
            cur.execute(
                "SELECT 1 AS ok FROM policies WHERE tenant_id = %s AND policy_version = %s",
                (tid, policy.policy_version),
            )
            if cur.fetchone() is not None:
                raise PolicyVersionConflictError(
                    f"policy_version '{policy.policy_version}' already exists for tenant '{tid}'"
                )
            cur.execute(
                "INSERT INTO policies (tenant_id, policy_version, policy_json, created_by, created_at) "
                "VALUES (%s, %s, %s, %s, %s)",
                (tid, policy.policy_version, serialized, created_by, now),
            )
            if activate:
                cur.execute("SELECT 1 AS ok FROM tenant_active_policy WHERE tenant_id = %s", (tid,))
                if cur.fetchone() is not None:
                    cur.execute(
                        "UPDATE tenant_active_policy SET policy_version = %s, activated_by = %s, activated_at = %s "
                        "WHERE tenant_id = %s",
                        (policy.policy_version, created_by, now, tid),
                    )
                else:
                    cur.execute(
                        "INSERT INTO tenant_active_policy (tenant_id, policy_version, activated_by, activated_at) "
                        "VALUES (%s, %s, %s, %s)",
                        (tid, policy.policy_version, created_by, now),
                    )
            cur.execute("SELECT policy_version FROM tenant_active_policy WHERE tenant_id = %s", (tid,))
            active_row = cur.fetchone()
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
        with self._write_txn() as cur:
            cur.execute(
                "SELECT policy_json, created_by, created_at FROM policies WHERE tenant_id = %s AND policy_version = %s",
                (tid, policy_version),
            )
            row = cur.fetchone()
            if row is None:
                raise PolicyNotFoundError(f"unknown policy_version '{policy_version}' for tenant '{tid}'")
            cur.execute("SELECT 1 AS ok FROM tenant_active_policy WHERE tenant_id = %s", (tid,))
            if cur.fetchone() is not None:
                cur.execute(
                    "UPDATE tenant_active_policy SET policy_version = %s, activated_by = %s, activated_at = %s "
                    "WHERE tenant_id = %s",
                    (policy_version, activated_by, now, tid),
                )
            else:
                cur.execute(
                    "INSERT INTO tenant_active_policy (tenant_id, policy_version, activated_by, activated_at) "
                    "VALUES (%s, %s, %s, %s)",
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
        with self._snapshot_read() as cur:
            cur.execute("SELECT policy_version FROM tenant_active_policy WHERE tenant_id = %s", (tid,))
            active_row = cur.fetchone()
            active_ver = active_row["policy_version"] if active_row else None
            cur.execute(
                "SELECT policy_version, policy_json, created_by, created_at FROM policies "
                "WHERE tenant_id = %s ORDER BY id DESC",
                (tid,),
            )
            rows = cur.fetchall()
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

        with self._write_txn() as cur:
            cur.execute("SELECT 1 AS ok FROM tenants WHERE tenant_id = %s", (tid,))
            if cur.fetchone() is None:
                raise TenantNotFoundError(tid)
            for ev in request.events:
                customers.add(ev.customer_id)
                cur.execute(
                    "SELECT 1 AS ok FROM usage_events WHERE tenant_id = %s AND event_id = %s",
                    (tid, ev.event_id),
                )
                if cur.fetchone() is not None:
                    duplicates += 1
                    continue
                occ_utc = ev.occurred_at.astimezone(timezone.utc)
                cur.execute(
                    "INSERT INTO usage_events (tenant_id, event_id, customer_id, occurred_at, "
                    "occurred_at_unix, event_type, ingested_at) VALUES (%s, %s, %s, %s, %s, %s, %s)",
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
                cur.execute(
                    "SELECT last_synced_at FROM customer_usage_sync WHERE tenant_id = %s AND customer_id = %s",
                    (tid, cid),
                )
                cur_sync = cur.fetchone()
                if cur_sync is None:
                    cur.execute(
                        "INSERT INTO customer_usage_sync (tenant_id, customer_id, last_synced_at) VALUES (%s, %s, %s)",
                        (tid, cid, synced_iso),
                    )
                else:
                    prev_dt = datetime.fromisoformat(cur_sync["last_synced_at"])
                    if synced_dt >= prev_dt:
                        cur.execute(
                            "UPDATE customer_usage_sync SET last_synced_at = %s WHERE tenant_id = %s AND customer_id = %s",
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
        with self._snapshot_read() as cur:
            cur.execute(
                "SELECT last_synced_at FROM customer_usage_sync WHERE tenant_id = %s AND customer_id = %s",
                (tid, customer_id),
            )
            sync_row = cur.fetchone()
            if sync_row is None:
                return UsageSignalSnapshot(customer_id=customer_id, has_sync_record=False)
            cur.execute(
                "SELECT COUNT(*) AS cnt FROM usage_events "
                "WHERE tenant_id = %s AND customer_id = %s AND occurred_at_unix >= %s AND occurred_at_unix <= %s",
                (tid, customer_id, start_ts, end_ts),
            )
            cnt = int(cur.fetchone()["cnt"])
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
        """See Ledger.record_decision (including ``reserve_refund``)."""
        tid = validate_tenant_id(tenant_id)
        source = validate_facts_source(facts_source)
        if reserve_refund:
            check_refund_reservation(verdict, source)
        reserved_at = refund_operation_timestamp(now)
        genesis = genesis_hash_for_tenant(tid)
        with self._write_txn() as cur:
            # Serialize writers per tenant BEFORE the idempotency check. The same lock
            # serializes refund reservations, which are only ever made here.
            cur.execute(
                "SELECT row_count, last_record_hash FROM ledger_head WHERE tenant_id = %s FOR UPDATE",
                (tid,),
            )
            head = cur.fetchone()

            cur.execute(
                "SELECT verdict_json FROM audit_ledger WHERE tenant_id = %s AND decision_id = %s",
                (tid, verdict.decision_id),
            )
            existing = cur.fetchone()
            if existing is not None:
                stored = EligibilityVerdict.model_validate_json(existing["verdict_json"])
                if reserve_refund and stored.verdict == "AUTO_APPROVE":
                    self._reserve_refund_in_txn(cur, tid, engine_input, stored.decision_id, reserved_at)
                return stored, False
            if reserve_refund:
                # Refuse before appending, so a decision that cannot hold the charge is never recorded.
                self._refund_holder_in_txn(cur, tid, engine_input.stripe_charge_id, verdict.decision_id)

            cur.execute(
                "SELECT record_hash FROM audit_ledger WHERE tenant_id = %s ORDER BY id DESC LIMIT 1",
                (tid,),
            )
            tail = cur.fetchone()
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
            placeholders = ", ".join("%s" for _ in LEDGER_RECORD_COLUMNS)
            cur.execute(
                f"INSERT INTO audit_ledger (tenant_id, {', '.join(LEDGER_RECORD_COLUMNS)}, record_hash, created_at) "
                f"VALUES (%s, {placeholders}, %s, %s)",
                (tid, *[record[c] for c in LEDGER_RECORD_COLUMNS], record_hash, _utc_now_iso()),
            )
            cur.execute(
                "UPDATE ledger_head SET row_count = row_count + 1, last_record_hash = %s WHERE tenant_id = %s",
                (record_hash, tid),
            )
            if reserve_refund:
                self._reserve_refund_in_txn(cur, tid, engine_input, verdict.decision_id, reserved_at)
            return verdict, True

    # ------------------------------------------------------------------ #
    # Refund operations: at most one RenewGate refund per Stripe charge
    # ------------------------------------------------------------------ #
    def _refund_holder_in_txn(
        self, cur: Any, tid: str, stripe_charge_id: str, decision_id: str
    ) -> RefundOperation | None:
        cur.execute(REFUND_OPERATION_BY_CHARGE_SQL.format(p="%s"), (tid, stripe_charge_id))
        row = cur.fetchone()
        if row is None:
            return None
        op = refund_operation_from_row(row)
        if op.decision_id != decision_id:
            raise RefundOperationConflict(op)
        return op

    def _reserve_refund_in_txn(
        self, cur: Any, tid: str, engine_input: EngineInput, decision_id: str, at: str
    ) -> None:
        if self._refund_holder_in_txn(cur, tid, engine_input.stripe_charge_id, decision_id) is not None:
            return
        cur.execute(EXECUTED_REFUND_FOR_DECISION_SQL.format(p="%s"), (tid, decision_id))
        executed = cur.fetchone()
        cur.execute(
            REFUND_OPERATION_INSERT_SQL.format(p="%s"),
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
        with self._snapshot_read() as cur:
            cur.execute(REFUND_OPERATION_BY_CHARGE_SQL.format(p="%s"), (tid, stripe_charge_id))
            row = cur.fetchone()
        return None if row is None else refund_operation_from_row(row)

    def list_refund_operations(
        self, *, tenant_id: str = "default", state: str | None = None, limit: int = 200
    ) -> list[RefundOperation]:
        tid = validate_tenant_id(tenant_id)
        sql = REFUND_OPERATION_SELECT + " WHERE tenant_id = %s"
        params: list[Any] = [tid]
        if state is not None:
            sql += " AND state = %s"
            params.append(state)
        sql += " ORDER BY updated_at DESC, stripe_charge_id LIMIT %s"
        params.append(int(limit))
        with self._snapshot_read() as cur:
            cur.execute(sql, tuple(params))
            rows = cur.fetchall()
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
        """See Ledger.start_refund_attempt; the operation's row is locked while it is claimed."""
        tid = validate_tenant_id(tenant_id)
        at = refund_operation_timestamp(now)
        sql = REFUND_OPERATION_BY_CHARGE_SQL.format(p="%s")
        with self._write_txn() as cur:
            cur.execute(sql + " FOR UPDATE", (tid, stripe_charge_id))
            row = cur.fetchone()
            if row is None:
                raise RefundOperationNotFoundError(stripe_charge_id)
            op = refund_operation_from_row(row)
            if op.decision_id != decision_id:
                raise RefundOperationConflict(op)
            if not refund_attempt_claimable(op, now, stale_after):
                return op, False
            cur.execute(REFUND_ATTEMPT_START_SQL.format(p="%s"), (at, at, tid, stripe_charge_id))
            cur.execute(sql, (tid, stripe_charge_id))
            return refund_operation_from_row(cur.fetchone()), True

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
        """See Ledger.finish_refund_attempt. Locks the operation's row, then the reconciliation head."""
        tid = validate_tenant_id(tenant_id)
        actor = validate_recorded_by(recorded_by)
        request = refund_attempt_reconciliation(outcome, stripe_refund_id, stripe_status)
        at = refund_operation_timestamp(now)
        sql = REFUND_OPERATION_BY_CHARGE_SQL.format(p="%s")
        with self._write_txn() as cur:
            cur.execute(sql + " FOR UPDATE", (tid, stripe_charge_id))
            row = cur.fetchone()
            if row is None:
                raise RefundOperationNotFoundError(stripe_charge_id)
            op = refund_operation_from_row(row)
            if op.state != "submitted" or op.attempts != attempt:
                return op, None
            record = (
                None
                if request is None
                else self._append_reconciliation_in_txn(cur, tid, op.decision_id, request, actor)
            )
            cur.execute(
                REFUND_ATTEMPT_FINISH_SQL.format(p="%s"),
                (outcome, stripe_refund_id, truncate_refund_error(error), at, tid, stripe_charge_id),
            )
            cur.execute(sql, (tid, stripe_charge_id))
            return refund_operation_from_row(cur.fetchone()), record

    def get_verdict(self, decision_id: str, *, tenant_id: str = "default") -> EligibilityVerdict | None:
        tid = validate_tenant_id(tenant_id)
        with self._snapshot_read() as cur:
            cur.execute(
                "SELECT verdict_json FROM audit_ledger WHERE tenant_id = %s AND decision_id = %s",
                (tid, decision_id),
            )
            row = cur.fetchone()
        return None if row is None else EligibilityVerdict.model_validate_json(row["verdict_json"])

    def row_count(self, *, tenant_id: str = "default") -> int:
        tid = validate_tenant_id(tenant_id)
        with self._snapshot_read() as cur:
            cur.execute("SELECT COUNT(*) AS cnt FROM audit_ledger WHERE tenant_id = %s", (tid,))
            row = cur.fetchone()
        return int(row["cnt"])

    # ------------------------------------------------------------------ #
    def add_reconciliation(
        self,
        decision_id: str,
        request: ReconciliationRequest,
        *,
        tenant_id: str = "default",
        recorded_by: str,
    ) -> ReconciliationRecord:
        tid = validate_tenant_id(tenant_id)
        actor = validate_recorded_by(recorded_by)
        with self._write_txn() as cur:
            return self._append_reconciliation_in_txn(cur, tid, decision_id, request, actor)

    def _append_reconciliation_in_txn(
        self,
        cur: Any,
        tid: str,
        decision_id: str,
        request: ReconciliationRequest,
        actor: str,
    ) -> ReconciliationRecord:
        genesis = reconciliation_genesis_hash(tid)
        # Serialize writers per tenant on the chain head before reading the tail.
        cur.execute(
            "SELECT row_count, last_record_hash FROM reconciliation_head WHERE tenant_id = %s FOR UPDATE",
            (tid,),
        )
        head = cur.fetchone()
        cur.execute(
            "SELECT 1 AS ok FROM audit_ledger WHERE tenant_id = %s AND decision_id = %s",
            (tid, decision_id),
        )
        if cur.fetchone() is None:
            raise DecisionNotFoundError(decision_id)
        cur.execute(
            "SELECT record_hash FROM reconciliations WHERE tenant_id = %s AND record_hash IS NOT NULL "
            "ORDER BY id DESC LIMIT 1",
            (tid,),
        )
        tail = cur.fetchone()
        tail_hash = tail["record_hash"] if tail is not None else genesis
        if head is None or head["last_record_hash"] != tail_hash:
            raise LedgerIntegrityError("reconciliation_head does not match chain tail; refusing to append")
        record = new_reconciliation_record(decision_id, request, actor, prev_hash=head["last_record_hash"])
        placeholders = ", ".join("%s" for _ in RECONCILIATION_HASHED_COLUMNS)
        cur.execute(
            f"INSERT INTO reconciliations (tenant_id, {', '.join(RECONCILIATION_HASHED_COLUMNS)}, record_hash) "
            f"VALUES (%s, {placeholders}, %s) RETURNING id",
            (tid, *[record[c] for c in RECONCILIATION_HASHED_COLUMNS], record["record_hash"]),
        )
        new_id = int(cur.fetchone()["id"])
        cur.execute(
            "UPDATE reconciliation_head SET row_count = row_count + 1, last_record_hash = %s "
            "WHERE tenant_id = %s",
            (record["record_hash"], tid),
        )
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
            "override_verdict, override_reason, reconciled_at, recorded_by FROM reconciliations WHERE tenant_id = %s"
        )
        params: list[Any] = [tid]
        if decision_id is not None:
            sql += " AND decision_id = %s"
            params.append(decision_id)
        sql += " ORDER BY id"
        with self._snapshot_read() as cur:
            cur.execute(sql, tuple(params))
            rows = cur.fetchall()
        return [ReconciliationRecord.model_validate(dict(r)) for r in rows]

    def list_decisions(
        self, verdict: str | None = None, limit: int = 200, *, tenant_id: str = "default"
    ) -> list[dict[str, Any]]:
        tid = validate_tenant_id(tenant_id)
        sql = (
            "SELECT id, decision_id, ticket_id, customer_id, verdict, verdict_json, facts_source, created_at "
            "FROM audit_ledger WHERE tenant_id = %s"
        )
        params: list[Any] = [tid]
        if verdict is not None:
            sql += " AND verdict = %s"
            params.append(verdict)
        sql += " ORDER BY id DESC LIMIT %s"
        params.append(int(limit))
        with self._snapshot_read() as cur:
            cur.execute(sql, tuple(params))
            rows = cur.fetchall()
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
        tid = validate_tenant_id(tenant_id)
        with self._snapshot_read() as cur:
            cur.execute(
                f"SELECT id, {', '.join(LEDGER_RECORD_COLUMNS)}, record_hash, created_at "
                "FROM audit_ledger WHERE tenant_id = %s ORDER BY id",
                (tid,),
            )
            rows = cur.fetchall()
            cur.execute(
                "SELECT row_count, last_record_hash FROM ledger_head WHERE tenant_id = %s", (tid,)
            )
            head = cur.fetchone()
            cur.execute(
                f"SELECT {', '.join(RECONCILIATION_ROW_COLUMNS)} "
                "FROM reconciliations WHERE tenant_id = %s ORDER BY id",
                (tid,),
            )
            recs = cur.fetchall()
            cur.execute(
                "SELECT row_count, last_record_hash, legacy_row_count FROM reconciliation_head "
                "WHERE tenant_id = %s",
                (tid,),
            )
            rec_head = cur.fetchone()
            cur.execute(
                "SELECT policy_version, policy_json, created_by, created_at "
                "FROM policies WHERE tenant_id = %s ORDER BY id",
                (tid,),
            )
            pols = cur.fetchall()

        return assemble_tenant_snapshot(tid, rows, head, recs, rec_head, pols)

    # ------------------------------------------------------------------ #
    def metrics(self, avg_review_minutes: float = 4.0, *, tenant_id: str = "default") -> dict[str, Any]:
        tid = validate_tenant_id(tenant_id)
        with self._snapshot_read() as cur:
            cur.execute("SELECT COUNT(*) AS cnt FROM audit_ledger WHERE tenant_id = %s", (tid,))
            total = int(cur.fetchone()["cnt"])
            cur.execute(
                "SELECT COUNT(*) AS cnt FROM audit_ledger WHERE tenant_id = %s AND facts_source = 'caller_supplied'",
                (tid,),
            )
            advisory = int(cur.fetchone()["cnt"])
            cur.execute(
                "SELECT COUNT(*) AS cnt FROM audit_ledger "
                f"WHERE tenant_id = %s AND verdict IN ('AUTO_APPROVE','AUTO_DENY') AND {COUNTED_IN_METRICS_SQL}",
                (tid,),
            )
            automated = int(cur.fetchone()["cnt"])
            cur.execute(
                "SELECT verdict_json FROM audit_ledger "
                f"WHERE tenant_id = %s AND verdict = 'ESCALATE_TO_HUMAN' AND {COUNTED_IN_METRICS_SQL} ORDER BY id",
                (tid,),
            )
            escalated = cur.fetchall()
            cur.execute(
                "SELECT COUNT(DISTINCT decision_id) AS cnt FROM reconciliations "
                "WHERE tenant_id = %s AND override_verdict IS NOT NULL",
                (tid,),
            )
            overrides = int(cur.fetchone()["cnt"])

        breakdown: dict[str, int] = {}
        for row in escalated:
            payload = json.loads(row["verdict_json"])
            for rule in payload["rule_results"]:
                if rule["triggered"] and rule["effect"] == "ESCALATE_TO_HUMAN":
                    breakdown[rule["rule_code"]] = breakdown.get(rule["rule_code"], 0) + 1

        return metrics_summary(total, advisory, automated, breakdown, overrides, avg_review_minutes)

    def verify_hash_chain(self, *, tenant_id: str = "default") -> ChainVerification:
        tid = validate_tenant_id(tenant_id)
        with self._snapshot_read() as cur:
            cur.execute(
                f"SELECT id, {', '.join(LEDGER_RECORD_COLUMNS)}, record_hash "
                "FROM audit_ledger WHERE tenant_id = %s ORDER BY id",
                (tid,),
            )
            rows = cur.fetchall()
            cur.execute(
                "SELECT row_count, last_record_hash FROM ledger_head WHERE tenant_id = %s",
                (tid,),
            )
            head = cur.fetchone()
            cur.execute(
                f"SELECT {', '.join(RECONCILIATION_ROW_COLUMNS)} "
                "FROM reconciliations WHERE tenant_id = %s ORDER BY id",
                (tid,),
            )
            recs = cur.fetchall()
            cur.execute(
                "SELECT row_count, last_record_hash, legacy_row_count FROM reconciliation_head "
                "WHERE tenant_id = %s",
                (tid,),
            )
            rec_head = cur.fetchone()
        return combine_verifications(
            verify_chain_rows(rows, head, expected_genesis=genesis_hash_for_tenant(tid)),
            verify_reconciliation_rows(recs, rec_head, expected_genesis=reconciliation_genesis_hash(tid)),
        )
