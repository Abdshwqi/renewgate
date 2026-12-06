# RenewGate

**Deterministic, fail-closed Subscription Renewal Refund Eligibility Engine for Stripe-based B2C/SaaS.**

> ⚠️ **Pilot-grade MVP.** SQLite only, single-worker `uvicorn app.main:app --workers 1`,
> **no Stripe SDK** (Stripe execution results are reconciled back via the API), no Docker,
> no PostgreSQL, zero LLM calls at runtime.

Stripe and helpdesks already enforce simple amount caps. The expensive part of a renewal
refund is checking *several systems at once*: the billing timestamp, post-renewal product
usage, prior refund history and open disputes. RenewGate turns that into one deterministic
verdict — `AUTO_APPROVE`, `AUTO_DENY` or `ESCALATE_TO_HUMAN` — with a full rule trace and a
tamper-evident audit trail. Missing, stale or anomalous data never auto-approves; it
escalates with an exact reason code.

## Quickstart

Requires Python 3.12+.

```bash
python -m venv .venv && source .venv/bin/activate
```

```bash
pip install -r requirements.txt
```

```bash
python scripts/generate_sample_dataset.py
```

```bash
pytest -v
```

```bash
uvicorn app.main:app --workers 1 --port 8000
```

```bash
streamlit run dashboard/app.py
```

The dashboard expects the API at `http://127.0.0.1:8000` (override with `RENEWGATE_API_URL`).
If the API is offline, flip **"Use in-process engine (API offline fallback)"** in the sidebar
(or set `RENEWGATE_DASHBOARD_OFFLINE=true`); evaluations then run locally with no ledger writes.

## Configuration

| Variable | Default | Notes |
| --- | --- | --- |
| `RENEWGATE_POLICY_PATH` | `<project_root>/policy/v1.0.0.json` | Relative paths resolve against the project root, never the CWD. |
| `RENEWGATE_DB_PATH` | `<project_root>/renewgate.db` | SQLite, WAL mode. |
| `RENEWGATE_REQUIRE_AUTH` | `false` | `true` requires `X-API-Key` on every `/v1/*` route. An unparseable value aborts startup. |
| `RENEWGATE_API_KEY` | — | Required when auth is on: **startup fails** if missing/empty. Compared with `secrets.compare_digest`. |
| `RENEWGATE_API_URL` | `http://127.0.0.1:8000` | Dashboard only. |

## Architecture

```
engine/      canonical_json, two-layer Pydantic models, evaluate(), backtest, fail-closed CSV parser
ledger/      append-only SQLite hash-chained audit ledger, ledger_head, reconciliations, metrics
app/         FastAPI gateway (create_app factory; config validated at startup)
dashboard/   Streamlit pilot/demo UI
policy/      v1.0.0.json
scripts/     generate_sample_dataset.py (seed=42, self-verifying)
data/        sample_renewal_tickets.csv (100 anonymized tickets)
tests/       pytest suite
```

**Two-layer validation.** `RefundEvaluationRequest` (boundary DTO, `strict=False`) parses
ISO-8601, rejects naive datetimes and out-of-range amounts (HTTP 422) and normalizes every
datetime to UTC. `EngineInput` (`strict=True`) accepts only validated UTC `datetime`s and
strict primitives. `canonical_json()` (sorted keys, compact separators, UTC `.isoformat()`) is
the single serializer for `decision_id`, `record_hash` and snapshots, so `+03:00` and `Z`
representations of the same instant yield the same `decision_id`.

### Rules (all always evaluated, in this order)

| Rule | Effect | Triggers when |
| --- | --- | --- |
| `OPEN_DISPUTE_DETECTED` | ESCALATE | `has_open_dispute` |
| `TIMESTAMP_ANOMALY` | ESCALATE | `requested_at < renewal_paid_at` |
| `CURRENCY_MISMATCH` | ESCALATE | `currency.lower() != "usd"` |
| `RENEWAL_WINDOW_EXCEEDED` | DENY | `requested_at - renewal_paid_at > renewal_window_hours` |
| `PRIOR_REFUND_IN_CYCLE` | DENY | `prior_refund_in_cycle` |
| `USAGE_TIMESTAMP_ANOMALY` | ESCALATE | `usage_synced_at > requested_at` |
| `STALE_OR_MISSING_USAGE` | ESCALATE | usage events/sync time missing, or sync older than `usage_data_freshness_minutes` |
| `REPEAT_REFUND_LIMIT_EXCEEDED` | ESCALATE | `prior_refunds_last_12m > max_prior_refunds_12m` |
| `AMOUNT_EXCEEDS_AUTO_LIMIT` | ESCALATE | `amount_cents > max_auto_refund_cents` |
| `POST_RENEWAL_USAGE_EXCEEDED` | DENY | `post_renewal_usage_events > post_renewal_usage_limit` |

**Precedence:** (1) dispute / timestamp / currency → ESCALATE; (2) window / prior-in-cycle →
DENY (these don't depend on usage, so stale usage can't block them); (3) any other escalation →
ESCALATE; (4) usage exceeded → DENY; (5) otherwise APPROVE.

`decision_id = "dec_" + sha256(f"{policy_version}|{ticket_id}|{canonical_json(payload)}")[:24]`.

### Audit ledger

* `audit_ledger` is append-only: SQLite triggers refuse UPDATE/DELETE, and every row is
  hash-chained: `record_hash = sha256(f"{prev_hash}|{canonical_json(row without id, created_at, record_hash)}")`,
  genesis `prev_hash = "0"*64`.
* `ledger_head` (`row_count`, `last_record_hash`) is updated in the same `BEGIN IMMEDIATE`
  transaction, so `verify_hash_chain()` catches tail deletion as well as modification,
  mid-chain deletion, reordering and forged insertion. Appends refuse to run (HTTP 503) if
  the head and the chain tail disagree.
* Writes are serialized by a threading lock plus `BEGIN IMMEDIATE`; the idempotency check
  and the insert run in the same transaction, so a duplicate `/v1/evaluate` replays the stored
  `verdict_json` byte-for-byte without writing a second row.
* Overrides and Stripe execution results live only in the append-only `reconciliations` table.

## API

| Method & path | Purpose |
| --- | --- |
| `POST /v1/evaluate` | Evaluate a live request; idempotent; appends to ledger. |
| `POST /v1/reconcile/{decision_id}` | Append Stripe result (`stripe_refund_id`, `actual_stripe_status`) and/or reviewer override (`override_verdict`: `APPROVED`/`REJECTED`, needs `reviewer_id` + `override_reason`). |
| `GET /v1/reconcile/{decision_id}` | Reconciliation history. |
| `POST /v1/backtest` | JSON backtest (`tickets`, optional `policy`, `avg_review_minutes`, `hourly_agent_cost_usd`, `sample_period_days`). Read-only. |
| `POST /v1/backtest/csv` | Multipart CSV backtest (`file`, optional `policy` as a JSON string plus the same numeric form fields). Read-only; any invalid row → 422 for the whole upload, with row numbers. |
| `GET /v1/metrics?avg_review_minutes=4.0` | `total_decisions`, `automation_rate_pct`, `total_review_hours_saved`, `escalation_breakdown_by_reason`, `reconciled_override_count`. |
| `GET /v1/decisions?verdict=ESCALATE_TO_HUMAN` | Escalation queue feed for the dashboard. |
| `GET /v1/ledger/verify` | Run `verify_hash_chain()`. |
| `GET /v1/policy`, `GET /healthz` | Loaded policy; liveness (no auth). |

### Backtest CSV contract

Columns: `ticket_id, customer_id, stripe_invoice_id, stripe_charge_id, amount_cents, currency,
renewal_paid_at, requested_at, post_renewal_usage_events, usage_synced_at, prior_refund_in_cycle,
prior_refunds_last_12m, has_open_dispute, historical_decision, historical_reviewer_notes`.
`currency` (default `usd`) and `historical_reviewer_notes` (default `""`) are optional columns.
Booleans accept `true/false/1/0` in any case. An empty `post_renewal_usage_events` or
`usage_synced_at` means *missing* (`None`), never `0`. Unknown or duplicate columns are rejected.

The bundled sample produces exactly **45 AUTO_APPROVE** (5 critical discrepancies),
**30 AUTO_DENY** (5 false denials) and **25 ESCALATE_TO_HUMAN** under `v1.0.0`.

## Pilot limitations

* Single-writer SQLite: run one uvicorn worker. Tamper-evidence holds against anyone who can't
  also rewrite `ledger_head`; anchor `last_record_hash` externally (e.g. a daily signed export)
  for stronger guarantees.
* No Stripe SDK: execute refunds in your existing tooling and post the result to `/v1/reconcile`.
* Policy is loaded at startup; changing it means a new `policy_version` file and a restart.
