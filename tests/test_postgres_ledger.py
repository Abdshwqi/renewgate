"""PostgreSQL ledger backend, SQL locking contract, and database URL configuration."""

from __future__ import annotations

import os
import re
import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from app.config import ConfigurationError, Settings
from engine.canonical import canonical_json
from engine.evaluator import evaluate, to_engine_input
from engine.models import ReconciliationRequest
from engine.paths import DEFAULT_POLICY_PATH
from ledger import Ledger, LedgerIntegrityError, PostgresLedger, RefundOperationConflict, open_ledger
from ledger.store import SCHEMA as SQLITE_SCHEMA
from tests.conftest import make_request


class _PgEmulatedCursor:
    """DB-API 2.0 cursor translating PostgresLedger SQL dialect onto SQLite for contract testing."""

    def __init__(self, conn: sqlite3.Connection, recorded_sql: list[str], head_lock: threading.Lock):
        self._conn = conn
        self._rows: list[dict[str, Any]] = []
        self._recorded = recorded_sql
        self._head_lock = head_lock
        self._holds_head_lock = False

    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> None:
        normalized = " ".join(sql.strip().split())
        self._recorded.append(normalized)

        # Ignore Postgres-only DDL / session isolation commands; initialize SQLite equivalent once.
        if normalized.startswith(("CREATE TABLE", "CREATE INDEX", "CREATE OR REPLACE FUNCTION", "DO $$")):
            if normalized.startswith("CREATE TABLE IF NOT EXISTS audit_ledger"):
                for stmt in _split_sqlite(SQLITE_SCHEMA):
                    self._conn.execute(stmt)
            self._rows = []
            return
        if normalized.startswith("SET TRANSACTION ISOLATION LEVEL"):
            self._conn.execute("BEGIN")
            self._rows = []
            return

        if normalized.endswith("FOR UPDATE"):
            if not self._holds_head_lock:
                self._head_lock.acquire()
                self._holds_head_lock = True
                self._conn.execute("BEGIN IMMEDIATE")
            normalized = normalized[: -len(" FOR UPDATE")]

        if "ON CONFLICT (id) DO NOTHING" in normalized:
            normalized = normalized.replace("INSERT INTO ledger_head", "INSERT OR IGNORE INTO ledger_head")
            normalized = normalized.replace(" ON CONFLICT (id) DO NOTHING", "")

        has_returning = normalized.endswith("RETURNING id")
        if has_returning:
            normalized = normalized[: -len(" RETURNING id")]
            if not self._holds_head_lock and not self._conn.in_transaction:
                self._conn.execute("BEGIN IMMEDIATE")

        sqlite_sql = re.sub(r"%s", "?", normalized)
        if not self._conn.in_transaction and sqlite_sql.upper().startswith(("INSERT", "UPDATE", "DELETE")):
            self._conn.execute("BEGIN IMMEDIATE")
        cur = self._conn.execute(sqlite_sql, params)
        if has_returning:
            self._rows = [{"id": int(cur.lastrowid)}]
        elif cur.description is not None:
            self._rows = [dict(r) for r in cur.fetchall()]
        else:
            self._rows = []

    def fetchone(self) -> dict[str, Any] | None:
        return self._rows[0] if self._rows else None

    def fetchall(self) -> list[dict[str, Any]]:
        return list(self._rows)

    def release_lock(self) -> None:
        if self._holds_head_lock:
            self._holds_head_lock = False
            self._head_lock.release()

    def close(self) -> None:
        self.release_lock()


class _PgEmulatedConn:
    def __init__(self, db_file: Path, recorded_sql: list[str], head_lock: threading.Lock):
        self._conn = sqlite3.connect(db_file, timeout=30.0, isolation_level=None, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys=ON")
        self._recorded = recorded_sql
        self._head_lock = head_lock
        self._cursors: list[_PgEmulatedCursor] = []

    def cursor(self) -> _PgEmulatedCursor:
        cur = _PgEmulatedCursor(self._conn, self._recorded, self._head_lock)
        self._cursors.append(cur)
        return cur

    def commit(self) -> None:
        if self._conn.in_transaction:
            self._conn.execute("COMMIT")
        for c in self._cursors:
            c.release_lock()

    def rollback(self) -> None:
        if self._conn.in_transaction:
            self._conn.execute("ROLLBACK")
        for c in self._cursors:
            c.release_lock()

    def close(self) -> None:
        for c in self._cursors:
            c.release_lock()
        self._conn.close()


def _split_sqlite(script: str) -> list[str]:
    out: list[str] = []
    buf = ""
    for line in script.strip().splitlines():
        buf += line + "\n"
        if sqlite3.complete_statement(buf):
            out.append(buf.strip())
            buf = ""
    return out


@pytest.fixture
def pg_harness(tmp_path: Path):
    backing = tmp_path / "pg_emulated.sqlite"
    recorded_sql: list[str] = []
    head_lock = threading.Lock()

    def connect_fn(_url: str) -> _PgEmulatedConn:
        return _PgEmulatedConn(backing, recorded_sql, head_lock)

    ledger = PostgresLedger("postgresql://renewgate:secret@localhost:5432/renewgate", connect_fn=connect_fn)
    return ledger, backing, recorded_sql, connect_fn


def test_postgres_ledger_acquires_for_update_lock_before_idempotency_check(pg_harness, policy):
    pg_ledger, _backing, recorded_sql, _connect_fn = pg_harness
    recorded_sql.clear()

    ei = to_engine_input(make_request(ticket_id="tkt_pg_1"))
    verdict = evaluate(ei, policy)
    stored, created = pg_ledger.record_decision(ei, verdict)
    assert created is True
    assert stored == verdict

    lock_idx = next(i for i, s in enumerate(recorded_sql) if "FROM ledger_head WHERE tenant_id = %s FOR UPDATE" in s)
    idem_idx = next(
        i for i, s in enumerate(recorded_sql) if "FROM audit_ledger WHERE tenant_id = %s AND decision_id = %s" in s
    )
    assert lock_idx < idem_idx, "FOR UPDATE on ledger_head must precede idempotency SELECT"

    # Idempotent replay writes no second row
    replayed, created2 = pg_ledger.record_decision(ei, verdict)
    assert created2 is False
    assert replayed == verdict
    assert pg_ledger.row_count() == 1
    assert pg_ledger.get_verdict(verdict.decision_id) == verdict
    assert pg_ledger.verify_hash_chain().valid


def test_postgres_ledger_reconciliations_metrics_and_listing(pg_harness, policy):
    pg_ledger, _backing, _recorded_sql, _connect_fn = pg_harness

    ei_ok = to_engine_input(make_request(ticket_id="tkt_pg_ok"))
    v_ok, _ = pg_ledger.record_decision(ei_ok, evaluate(ei_ok, policy), facts_source="stripe_verified")

    ei_esc = to_engine_input(make_request(ticket_id="tkt_pg_esc", post_renewal_usage_events=None))
    v_esc, _ = pg_ledger.record_decision(ei_esc, evaluate(ei_esc, policy), facts_source="stripe_verified")

    ei_adv = to_engine_input(make_request(ticket_id="tkt_pg_advisory"))
    pg_ledger.record_decision(ei_adv, evaluate(ei_adv, policy, caller_supplied_facts=True))

    rec1 = pg_ledger.add_reconciliation(
        v_ok.decision_id,
        ReconciliationRequest(stripe_refund_id="re_pg_1", actual_stripe_status="succeeded"),
        recorded_by="stripe_webhook",
    )
    assert rec1.stripe_refund_id == "re_pg_1"
    assert rec1.recorded_by == "stripe_webhook"

    pg_ledger.add_reconciliation(
        v_esc.decision_id,
        ReconciliationRequest(reviewer_id="lead_1", override_verdict="APPROVED", override_reason="verified logs"),
        recorded_by="key_reviewer_1",
    )
    assert len(pg_ledger.list_reconciliations(v_ok.decision_id)) == 1
    assert [r.recorded_by for r in pg_ledger.list_reconciliations()] == ["stripe_webhook", "key_reviewer_1"]
    chain = pg_ledger.verify_hash_chain()
    assert chain.valid, chain.errors
    assert chain.reconciliations_checked == 2

    escalated_list = pg_ledger.list_decisions(verdict="ESCALATE_TO_HUMAN")
    assert [d["ticket_id"] for d in escalated_list] == ["tkt_pg_esc"]
    assert {d["ticket_id"]: d["facts_source"] for d in pg_ledger.list_decisions()} == {
        "tkt_pg_ok": "stripe_verified",
        "tkt_pg_esc": "stripe_verified",
        "tkt_pg_advisory": "caller_supplied",
    }
    assert pg_ledger.verify_hash_chain().valid

    m = pg_ledger.metrics(avg_review_minutes=6.0)
    assert m["total_decisions"] == 3
    assert m["advisory_decisions_excluded"] == 1
    assert m["automation_rate_pct"] == 50.0
    assert m["total_review_hours_saved"] == pytest.approx(0.1)
    assert m["reconciled_override_count"] == 1
    assert m["escalation_breakdown_by_reason"] == {"STALE_OR_MISSING_USAGE": 1}


def test_postgres_ledger_tamper_detection_and_fail_closed_append(pg_harness, policy):
    pg_ledger, backing, _recorded_sql, _connect_fn = pg_harness
    for i in range(4):
        ei = to_engine_input(make_request(ticket_id=f"tkt_pg_t_{i}", amount_cents=1500 + i))
        pg_ledger.record_decision(ei, evaluate(ei, policy))

    assert pg_ledger.verify_hash_chain().valid

    # Simulate privileged DB attacker dropping triggers and deleting the tail row
    raw = sqlite3.connect(backing, isolation_level=None)
    raw.execute("DROP TRIGGER IF EXISTS audit_ledger_no_delete")
    raw.execute("DELETE FROM audit_ledger WHERE id = 4")
    raw.close()

    verification = pg_ledger.verify_hash_chain()
    assert not verification.valid
    assert any("ledger_head" in e for e in verification.errors)

    ei_next = to_engine_input(make_request(ticket_id="tkt_pg_blocked"))
    with pytest.raises(LedgerIntegrityError):
        pg_ledger.record_decision(ei_next, evaluate(ei_next, policy))


def test_postgres_ledger_multi_worker_concurrency(pg_harness, policy):
    _pg1, _backing, _recorded_sql, connect_fn = pg_harness
    w1 = PostgresLedger("postgresql://renewgate:secret@localhost:5432/renewgate", connect_fn=connect_fn)
    w2 = PostgresLedger("postgresql://renewgate:secret@localhost:5432/renewgate", connect_fn=connect_fn)

    def write(idx: int):
        ticket = f"tkt_mw_{idx % 20:03d}"  # 30 tasks for 20 distinct tickets => contention + idempotent replays
        ei = to_engine_input(make_request(ticket_id=ticket))
        target = w1 if idx % 2 == 0 else w2
        return target.record_decision(ei, evaluate(ei, policy))

    with ThreadPoolExecutor(max_workers=10) as pool:
        list(pool.map(write, range(30)))

    assert w1.row_count() == 20
    check = w2.verify_hash_chain()
    assert check.valid, check.errors
    assert check.rows_checked == 20


def test_postgres_reconciliation_chain_under_concurrent_writers(pg_harness, policy):
    _pg1, _backing, _recorded_sql, connect_fn = pg_harness
    w1 = PostgresLedger("postgresql://renewgate:secret@localhost:5432/renewgate", connect_fn=connect_fn)
    w2 = PostgresLedger("postgresql://renewgate:secret@localhost:5432/renewgate", connect_fn=connect_fn)
    ei = to_engine_input(make_request(ticket_id="tkt_pg_rec_race"))
    decision, _ = w1.record_decision(ei, evaluate(ei, policy))

    def write(idx: int):
        target = w1 if idx % 2 == 0 else w2
        return target.add_reconciliation(
            decision.decision_id,
            ReconciliationRequest(stripe_refund_id=f"re_race_{idx}", actual_stripe_status="pending"),
            recorded_by="stripe_webhook",
        )

    with ThreadPoolExecutor(max_workers=10) as pool:
        list(pool.map(write, range(30)))

    check = w2.verify_hash_chain()
    assert check.valid, check.errors
    assert check.reconciliations_checked == 30


def test_open_ledger_and_settings_validation(tmp_path: Path):
    sqlite_file = tmp_path / "via_url.db"
    l_default = open_ledger(tmp_path / "default.db", None)
    assert isinstance(l_default, Ledger)

    l_url = open_ledger(tmp_path / "ignored.db", f"sqlite:///{sqlite_file}")
    assert isinstance(l_url, Ledger)
    assert l_url.db_path == sqlite_file.resolve()

    with pytest.raises(ValueError):
        open_ledger(tmp_path / "x.db", "mysql://localhost/db")
    with pytest.raises(ValueError):
        open_ledger(tmp_path / "x.db", "sqlite:///   ")
    with pytest.raises(ValueError):
        PostgresLedger("sqlite:///not_pg.db")

    # Settings validation (fail-closed)
    with pytest.raises(ConfigurationError):
        Settings(False, None, DEFAULT_POLICY_PATH, tmp_path / "a.db", database_url="mysql://bad/db").validate()
    with pytest.raises(ConfigurationError):
        Settings(False, None, DEFAULT_POLICY_PATH, tmp_path / "a.db", execution_mode="yolo").validate()
    with pytest.raises(ConfigurationError):
        Settings(
            False, None, DEFAULT_POLICY_PATH, tmp_path / "a.db", execution_mode="live", stripe_api_key=None
        ).validate()

    s_pg = Settings(
        False, None, DEFAULT_POLICY_PATH, tmp_path / "a.db", database_url="postgresql://u:p@db:5432/rg"
    )
    s_pg.validate()
    assert s_pg.ledger_backend == "postgresql"


def test_postgres_ledger_update_tenant_and_escalation_webhook_rotation(tmp_path: Path):
    from engine.models import TenantCreateRequest, TenantUpdateRequest
    from ledger.crypto import SecretBox

    backing = tmp_path / "pg_tenant_update.sqlite"
    recorded_sql: list[str] = []
    head_lock = threading.Lock()

    def connect_fn(_url: str) -> _PgEmulatedConn:
        return _PgEmulatedConn(backing, recorded_sql, head_lock)

    pg = PostgresLedger(
        "postgresql://renewgate:secret@localhost:5432/renewgate",
        connect_fn=connect_fn,
        secret_box=SecretBox.from_key_string("pg_key_1_aes_256_gcm_secret_0001"),
    )
    pg.create_tenant(
        TenantCreateRequest(
            tenant_id="pg_acme",
            display_name="PG Acme",
            execution_mode="decision_only",
        )
    )
    with pytest.raises(ValueError, match="stripe_api_key"):
        pg.update_tenant("pg_acme", TenantUpdateRequest(execution_mode="live"))

    updated = pg.update_tenant(
        "pg_acme",
        TenantUpdateRequest(
            execution_mode="live",
            stripe_api_key="sk_test_pg_acme",
            escalation_webhook_url="https://hooks.slack.com/services/T1/B2/pgsecret",
        ),
    )
    assert updated.execution_mode == "live"
    assert updated.stripe_api_key_configured is True
    assert updated.escalation_webhook_configured is True
    assert any("SELECT * FROM tenants WHERE tenant_id = %s FOR UPDATE" in s for s in recorded_sql)

    # Rotate encryption key on PostgresLedger
    pg_rotated = PostgresLedger(
        "postgresql://renewgate:secret@localhost:5432/renewgate",
        connect_fn=connect_fn,
        secret_box=SecretBox.from_key_string(
            "pg_key_2_aes_256_gcm_secret_0002,pg_key_1_aes_256_gcm_secret_0001"
        ),
    )
    secrets = pg_rotated.get_tenant_runtime_secrets("pg_acme")
    assert secrets["stripe_api_key"] == "sk_test_pg_acme"
    assert secrets["escalation_webhook_url"] == "https://hooks.slack.com/services/T1/B2/pgsecret"


@pytest.mark.skipif(not os.environ.get("RENEWGATE_TEST_POSTGRES_URL"), reason="live Postgres URL not configured")
def test_live_postgres_instance(policy):
    from engine.models import ApiKeyCreateRequest, TenantCreateRequest, TenantUpdateRequest
    from ledger.crypto import SecretBox

    url = os.environ["RENEWGATE_TEST_POSTGRES_URL"]
    box = SecretBox.from_key_string("live_pg_ci_aes256_gcm_master_secret_key")
    live_pg = PostgresLedger(url, secret_box=box)

    # 1. Default tenant concurrent writes + hash chain verification
    def _write_concurrent(idx: int):
        ei = to_engine_input(make_request(ticket_id=f"tkt_live_pg_{idx % 10:02d}"))
        return live_pg.record_decision(ei, evaluate(ei, policy))

    with ThreadPoolExecutor(max_workers=6) as pool:
        list(pool.map(_write_concurrent, range(18)))
    assert live_pg.verify_hash_chain().valid

    # 2. Multi-tenant creation + graduation PATCH with encrypted Stripe secrets & Slack webhook
    tid = f"ci_tenant_{os.getpid()}"
    live_pg.create_tenant(
        TenantCreateRequest(
            tenant_id=tid,
            display_name="CI Live Postgres Tenant",
            execution_mode="shadow",
            stripe_api_key="sk_test_live_pg_secret",
            stripe_webhook_secret="whsec_live_pg_secret",
        )
    )
    graduated = live_pg.update_tenant(
        tid,
        TenantUpdateRequest(
            execution_mode="live",
            escalation_webhook_url="https://hooks.slack.com/services/TCI/BCI/livepg",
        ),
    )
    assert graduated.execution_mode == "live"
    assert graduated.escalation_webhook_configured is True

    runtime = live_pg.get_tenant_runtime_secrets(tid)
    assert runtime["stripe_api_key"] == "sk_test_live_pg_secret"
    assert runtime["stripe_webhook_secret"] == "whsec_live_pg_secret"
    assert runtime["escalation_webhook_url"] == "https://hooks.slack.com/services/TCI/BCI/livepg"

    issued = live_pg.issue_api_key(tid, ApiKeyCreateRequest(name="CI Key", role="telemetry"))
    principal = live_pg.authenticate_api_key(issued.raw_api_key)
    assert principal is not None and principal.tenant_id == tid and principal.role == "telemetry"
    assert live_pg.verify_hash_chain(tenant_id=tid).valid

    # 3. Default tenant from the environment: whichever change came last wins across restarts.
    #    Values are unique per run, so the check holds on a database reused between runs.
    run = os.getpid()
    env = {"execution_mode": "shadow", "stripe_api_key": f"sk_test_env_{run}", "stripe_webhook_secret": None}
    live_pg.configure_default_tenant(**env, seed_policy=policy)
    assert live_pg.get_tenant_runtime_secrets("default")["stripe_api_key"] == f"sk_test_env_{run}"
    live_pg.update_tenant("default", TenantUpdateRequest(execution_mode="decision_only"))

    restarted = PostgresLedger(url, secret_box=box)  # a new worker reads the recorded fingerprints
    restarted.configure_default_tenant(**env, seed_policy=policy)
    after_restart = restarted.get_tenant_runtime_secrets("default")
    assert after_restart["execution_mode"] == "decision_only"  # the PATCH survived
    assert after_restart["stripe_api_key"] == f"sk_test_env_{run}"

    restarted.configure_default_tenant(**{**env, "stripe_api_key": f"sk_test_env2_{run}"}, seed_policy=policy)
    assert restarted.get_tenant_runtime_secrets("default")["stripe_api_key"] == f"sk_test_env2_{run}"
    restarted.configure_default_tenant(**{**env, "stripe_api_key": None}, seed_policy=policy)
    assert restarted.get_tenant_runtime_secrets("default")["stripe_api_key"] is None

    # 4. Refund operations across workers (separate ledger instances, so only PostgreSQL's
    #    locks serialize them): one charge is reserved by exactly one of many approvals, and
    #    exactly one worker claims each Stripe attempt.
    workers = [PostgresLedger(url, secret_box=box) for _ in range(4)]
    charge = f"ch_live_pg_{run}"
    approvals = []
    for i in range(12):
        ei = to_engine_input(
            make_request(ticket_id=f"tkt_live_pg_op_{run}_{i}", stripe_charge_id=charge),
            billing_reason="subscription_cycle",
            requester_match="customer_id",
        )
        approvals.append((ei, evaluate(ei, policy)))
    assert {v.verdict for _, v in approvals} == {"AUTO_APPROVE"}

    def _reserve(idx: int) -> str | None:
        ei, v = approvals[idx]
        try:
            workers[idx % len(workers)].record_decision(
                ei, v, tenant_id=tid, facts_source="stripe_verified", reserve_refund=True
            )
        except RefundOperationConflict:
            return None
        return v.decision_id

    with ThreadPoolExecutor(max_workers=len(approvals)) as pool:
        holders = [d for d in pool.map(_reserve, range(len(approvals))) if d is not None]
    assert len(holders) == 1
    assert live_pg.row_count(tenant_id=tid) == 1
    op = live_pg.get_refund_operation(charge, tenant_id=tid)
    assert (op.decision_id, op.state) == (holders[0], "reserved")

    now = datetime.now(timezone.utc)

    def _claim(idx: int) -> bool:
        return workers[idx % len(workers)].start_refund_attempt(
            charge, tenant_id=tid, decision_id=holders[0], now=now, stale_after=timedelta(minutes=2)
        )[1]

    with ThreadPoolExecutor(max_workers=8) as pool:
        assert list(pool.map(_claim, range(8))).count(True) == 1
    done, record = live_pg.finish_refund_attempt(
        charge,
        tenant_id=tid,
        attempt=1,
        outcome="completed",
        stripe_refund_id=f"re_live_pg_{run}",
        stripe_status="succeeded",
        recorded_by="stripe_execution:ci",
        now=now,
    )
    assert done.state == "completed" and record is not None and record.stripe_refund_id == f"re_live_pg_{run}"
    assert [o.stripe_charge_id for o in live_pg.list_refund_operations(tenant_id=tid, state="completed")] == [charge]
    assert live_pg.verify_hash_chain(tenant_id=tid).valid
