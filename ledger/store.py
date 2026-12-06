"""Append-only, tamper-evident SQLite audit ledger + reconciliations.

* ``PRAGMA journal_mode=WAL``; every write is serialized with a process-wide
  ``threading.Lock`` *and* ``BEGIN IMMEDIATE`` (which also serializes writers
  across processes).
* The idempotency existence check and the insert run inside the same
  ``BEGIN IMMEDIATE`` transaction.
* ``ledger_head`` (row_count + last_record_hash) is updated atomically in the
  same transaction, so tail deletions are detectable.
* SQLite triggers refuse UPDATE/DELETE on ``audit_ledger`` and
  ``reconciliations``; the hash chain is the evidence if someone bypasses them.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from engine.canonical import canonical_json
from engine.models import (
    EligibilityVerdict,
    EngineInput,
    ReconciliationRecord,
    ReconciliationRequest,
)

GENESIS_HASH = "0" * 64

# Columns covered by record_hash: everything except id, created_at and the
# record_hash itself (prev_hash is both the hash prefix and part of the payload).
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

SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_ledger (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    decision_id         TEXT NOT NULL UNIQUE,
    ticket_id           TEXT NOT NULL,
    customer_id         TEXT NOT NULL,
    stripe_invoice_id   TEXT NOT NULL,
    stripe_charge_id    TEXT NOT NULL,
    policy_version      TEXT NOT NULL,
    usage_snapshot_json TEXT NOT NULL,
    verdict             TEXT NOT NULL CHECK (verdict IN ('AUTO_APPROVE','AUTO_DENY','ESCALATE_TO_HUMAN')),
    verdict_json        TEXT NOT NULL,
    prev_hash           TEXT NOT NULL,
    record_hash         TEXT NOT NULL UNIQUE,
    created_at          TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ledger_head (
    id               INTEGER PRIMARY KEY CHECK (id = 1),
    row_count        INTEGER NOT NULL,
    last_record_hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS reconciliations (
    id                   INTEGER PRIMARY KEY AUTOINCREMENT,
    decision_id          TEXT NOT NULL REFERENCES audit_ledger(decision_id),
    stripe_refund_id     TEXT,
    actual_stripe_status TEXT,
    reviewer_id          TEXT,
    override_verdict     TEXT CHECK (override_verdict IS NULL OR override_verdict IN ('APPROVED','REJECTED')),
    override_reason      TEXT,
    reconciled_at        TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_reconciliations_decision ON reconciliations(decision_id);

CREATE TRIGGER IF NOT EXISTS audit_ledger_no_update BEFORE UPDATE ON audit_ledger
BEGIN SELECT RAISE(ABORT, 'audit_ledger is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_ledger_no_delete BEFORE DELETE ON audit_ledger
BEGIN SELECT RAISE(ABORT, 'audit_ledger is append-only'); END;
CREATE TRIGGER IF NOT EXISTS reconciliations_no_update BEFORE UPDATE ON reconciliations
BEGIN SELECT RAISE(ABORT, 'reconciliations is append-only'); END;
CREATE TRIGGER IF NOT EXISTS reconciliations_no_delete BEFORE DELETE ON reconciliations
BEGIN SELECT RAISE(ABORT, 'reconciliations is append-only'); END;
"""


class LedgerIntegrityError(RuntimeError):
    """Raised (fail-closed) when the ledger head and chain tail disagree."""


class DecisionNotFoundError(KeyError):
    pass


@dataclass
class ChainVerification:
    valid: bool
    rows_checked: int
    errors: list[str] = field(default_factory=list)

    def __bool__(self) -> bool:  # pragma: no cover - convenience
        return self.valid


def compute_record_hash(prev_hash: str, record_payload: dict[str, Any]) -> str:
    return hashlib.sha256(f"{prev_hash}|{canonical_json(record_payload)}".encode()).hexdigest()


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class Ledger:
    def __init__(self, db_path: str | Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        with self._lock, self._connect() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("BEGIN IMMEDIATE")
            try:
                for statement in _split_sql(SCHEMA):
                    conn.execute(statement)
                conn.execute(
                    "INSERT OR IGNORE INTO ledger_head (id, row_count, last_record_hash) VALUES (1, 0, ?)",
                    (GENESIS_HASH,),
                )
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise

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
    def record_decision(self, engine_input: EngineInput, verdict: EligibilityVerdict) -> tuple[EligibilityVerdict, bool]:
        """Idempotently append a decision.

        Returns ``(stored_verdict, created)``. If ``decision_id`` already
        exists the stored verdict is replayed verbatim and nothing is written.
        """
        with self._write_txn() as conn:
            existing = conn.execute(
                "SELECT verdict_json FROM audit_ledger WHERE decision_id = ?", (verdict.decision_id,)
            ).fetchone()
            if existing is not None:
                return EligibilityVerdict.model_validate_json(existing["verdict_json"]), False

            head = conn.execute("SELECT row_count, last_record_hash FROM ledger_head WHERE id = 1").fetchone()
            tail = conn.execute(
                "SELECT record_hash FROM audit_ledger ORDER BY id DESC LIMIT 1"
            ).fetchone()
            tail_hash = tail["record_hash"] if tail is not None else GENESIS_HASH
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
            }
            record_hash = compute_record_hash(prev_hash, record)
            conn.execute(
                f"INSERT INTO audit_ledger ({', '.join(HASHED_COLUMNS)}, record_hash, created_at) "
                f"VALUES ({', '.join('?' for _ in HASHED_COLUMNS)}, ?, ?)",
                (*[record[c] for c in HASHED_COLUMNS], record_hash, _utc_now_iso()),
            )
            conn.execute(
                "UPDATE ledger_head SET row_count = row_count + 1, last_record_hash = ? WHERE id = 1",
                (record_hash,),
            )
            return verdict, True

    def get_verdict(self, decision_id: str) -> EligibilityVerdict | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT verdict_json FROM audit_ledger WHERE decision_id = ?", (decision_id,)
            ).fetchone()
        return None if row is None else EligibilityVerdict.model_validate_json(row["verdict_json"])

    def row_count(self) -> int:
        with self._connect() as conn:
            return int(conn.execute("SELECT COUNT(*) FROM audit_ledger").fetchone()[0])

    # ------------------------------------------------------------------ #
    def add_reconciliation(self, decision_id: str, request: ReconciliationRequest) -> ReconciliationRecord:
        with self._write_txn() as conn:
            exists = conn.execute(
                "SELECT 1 FROM audit_ledger WHERE decision_id = ?", (decision_id,)
            ).fetchone()
            if exists is None:
                raise DecisionNotFoundError(decision_id)
            reconciled_at = _utc_now_iso()
            cursor = conn.execute(
                "INSERT INTO reconciliations (decision_id, stripe_refund_id, actual_stripe_status, reviewer_id, "
                "override_verdict, override_reason, reconciled_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    decision_id,
                    request.stripe_refund_id,
                    request.actual_stripe_status,
                    request.reviewer_id,
                    request.override_verdict,
                    request.override_reason,
                    reconciled_at,
                ),
            )
            new_id = int(cursor.lastrowid)
        return ReconciliationRecord(
            id=new_id, decision_id=decision_id, reconciled_at=reconciled_at, **request.model_dump()
        )

    def list_reconciliations(self, decision_id: str | None = None) -> list[ReconciliationRecord]:
        sql = "SELECT * FROM reconciliations"
        params: tuple[Any, ...] = ()
        if decision_id is not None:
            sql += " WHERE decision_id = ?"
            params = (decision_id,)
        sql += " ORDER BY id"
        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        return [ReconciliationRecord.model_validate(dict(r)) for r in rows]

    def list_decisions(self, verdict: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
        sql = "SELECT id, decision_id, ticket_id, customer_id, verdict, verdict_json, created_at FROM audit_ledger"
        params: list[Any] = []
        if verdict is not None:
            sql += " WHERE verdict = ?"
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
                "created_at": r["created_at"],
                "eligibility_verdict": json.loads(r["verdict_json"]),
            }
            for r in rows
        ]

    # ------------------------------------------------------------------ #
    def metrics(self, avg_review_minutes: float = 4.0) -> dict[str, Any]:
        with self._connect() as conn:
            conn.execute("BEGIN")  # consistent snapshot across the reads
            try:
                total = int(conn.execute("SELECT COUNT(*) FROM audit_ledger").fetchone()[0])
                automated = int(
                    conn.execute(
                        "SELECT COUNT(*) FROM audit_ledger WHERE verdict IN ('AUTO_APPROVE','AUTO_DENY')"
                    ).fetchone()[0]
                )
                escalated = conn.execute(
                    "SELECT verdict_json FROM audit_ledger WHERE verdict = 'ESCALATE_TO_HUMAN' ORDER BY id"
                ).fetchall()
                overrides = int(
                    conn.execute(
                        "SELECT COUNT(DISTINCT decision_id) FROM reconciliations WHERE override_verdict IS NOT NULL"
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

        return {
            "total_decisions": total,
            "automation_rate_pct": round((automated / total) * 100, 2) if total else 0.0,
            "total_review_hours_saved": round((automated * avg_review_minutes) / 60, 2) if total else 0.0,
            "escalation_breakdown_by_reason": dict(sorted(breakdown.items())),
            "reconciled_override_count": overrides,
        }

    # ------------------------------------------------------------------ #
    def verify_hash_chain(self) -> ChainVerification:
        """Walk the chain in id order and cross-check ``ledger_head``.

        Detects: row modification, mid-chain deletion, tail deletion,
        reordering and forged insertion.
        """
        errors: list[str] = []
        with self._connect() as conn:
            conn.execute("BEGIN")
            try:
                rows = conn.execute(
                    f"SELECT id, {', '.join(HASHED_COLUMNS)}, record_hash FROM audit_ledger ORDER BY id"
                ).fetchall()
                head = conn.execute("SELECT row_count, last_record_hash FROM ledger_head WHERE id = 1").fetchone()
            finally:
                conn.execute("COMMIT")

        expected_prev = GENESIS_HASH
        for row in rows:
            if row["prev_hash"] != expected_prev:
                errors.append(
                    f"row id={row['id']}: prev_hash link broken (expected {expected_prev[:12]}…, "
                    f"found {row['prev_hash'][:12]}…) — deletion, reordering or insertion"
                )
            payload = {c: row[c] for c in HASHED_COLUMNS}
            recomputed = compute_record_hash(row["prev_hash"], payload)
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
