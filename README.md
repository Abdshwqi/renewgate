# RenewGate (`v1.0.0` — Commercial SaaS & AI Guardrail Edition)

**Multi-tenant, deterministic, fail-closed Subscription Renewal Refund Eligibility, Stripe Execution & AI Support Agent Guardrail Engine for B2C/SaaS.**

Stripe and helpdesks only enforce basic amount caps. The expensive, error-prone part of a renewal refund is checking *several systems at once*: billing timestamps, post-renewal product usage, usage telemetry freshness, prior refund history, plan tier (`monthly` vs `annual`), currency caps, and open disputes.

RenewGate turns that into one deterministic verdict — `AUTO_APPROVE`, `AUTO_DENY`, or `ESCALATE_TO_HUMAN` — with zero LLM calls at runtime, a full rule trace, **per-tenant hash-chained audit trails**, **Shadow -> Live Stripe execution**, **Helpdesk automation webhooks**, **HMAC-signed compliance exports**, and a built-in **MCP Server** for AI customer support agents.

---

## Commercial SaaS & AI Guardrail Capabilities (`v1.0.0`)

1. **Multi-Tenancy & Scoped RBAC API Keys:**
   * Full tenant isolation (`tenant_id`) across PostgreSQL and SQLite, with tenant-bound genesis hashes (`sha256("renewgate:genesis:" + tenant_id)`) so cross-tenant row tampering breaks `verify_hash_chain()`.
   * SHA-256 hashed tenant API keys (`rg_live_<tenant>_<secret>`) with 5 least-privilege roles: `admin`, `evaluator`, `telemetry`, `reviewer`, and `auditor`.
2. **Live Immutable Policy Studio (Zero-Restart Updates):**
   * Append-only `policies` version registry enforced by database triggers. Publish and activate new multi-currency & plan-tier policies (`POST /v1/policies`, `POST /v1/policies/{version}/activate`) live without restarting workers.
3. **Usage Telemetry Store & Fail-Closed Auto-Resolution:**
   * Stream product usage events or heartbeats via `POST /v1/usage/events`. When tickets arrive without manual usage counts, RenewGate automatically counts post-renewal events; if a customer has never been synced, it stays `None` and escalates safely (`STALE_OR_MISSING_USAGE`).
4. **Direct Stripe Shadow -> Live Execution & Zendesk/Intercom Adapter:**
   * `POST /v1/evaluate/stripe` fetches invoice, charge, 12-month refund history, open disputes and the plan tier directly from Stripe, takes usage from the telemetry store and the request time from the server clock, runs `decision_only`, `shadow` (`not_executed`), or `live` (`Idempotency-Key: renewgate_{decision_id}`, at most one RenewGate refund per charge), and reconciles signed `POST /v1/webhooks/stripe/{tenant_id}` events.
   * `POST /v1/integrations/helpdesk/evaluate` returns ready-to-apply Zendesk/Intercom tags, timeline internal notes, ticket status, and customer reply templates.
5. **MCP Server for AI Customer Support Agents (`python -m mcp_server`):**
   * Stdio JSON-RPC 2.0 Model Context Protocol server exposing `evaluate_renewal_refund`, `get_active_refund_policy`, and `verify_audit_chain` (usage ingestion is deliberately excluded so AI agents cannot forge zero-usage heartbeats). `evaluate_renewal_refund` accepts only a ticket ID and Stripe invoice/charge ID (plus an optional recent `requested_at`); any agent-supplied billing, usage, plan-tier or requester fact is refused. The customer the conversation belongs to is bound by the host that launches the server (`RENEWGATE_MCP_REQUESTER_CUSTOMER_ID` / `RENEWGATE_MCP_REQUESTER_EMAIL`).
6. **HMAC-Signed CFO Audit Bundles:**
   * `GET /v1/audit/export` exports a cryptographically signed JSON compliance bundle (covering both the decision hash chain and the reconciliation hash chain) verifiable offline via `python scripts/verify_audit_bundle.py bundle.json --key <secret>`.
7. **Real-Time Escalation Alerts, Tenant Graduation & Bilingual ROI Landing Page:**
   * Configure a per-tenant Slack Incoming Webhook or generic HTTPS endpoint (`escalation_webhook_url`, encrypted at rest with AES-256-GCM and protected against SSRF) to receive instant alerts whenever a Stripe-verified decision escalates (`ESCALATE_TO_HUMAN`). Advisory decisions on caller-supplied facts never alert. Alerts are sent in the background (the evaluation never waits for the endpoint), Slack text is escaped so ids cannot inject links or mentions, and generic webhooks carry `X-RenewGate-Signature: hmac-sha256=<hex>` over the raw body, keyed with the tenant's own secret from `GET /v1/admin/tenants/{tenant_id}/escalation-signing-secret`.
   * Graduate tenants smoothly from `decision_only` -> `shadow` -> `live` and rotate Stripe credentials live via `PATCH /v1/admin/tenants/{tenant_id}`.
   * Built-in bilingual (English / Arabic) commercial landing page & interactive annual ROI calculator served at `GET /`. See [PILOT_ONBOARDING.md](docs/PILOT_ONBOARDING.md) for the full cloud go-live & customer onboarding playbook.

---

## Security Model (what may move money)

* **Only server-verified facts can trigger execution.** `shadow`/`live` execution applies only to `POST /v1/evaluate/stripe` and the helpdesk endpoint with `lookup_from_stripe=true`, where billing facts and plan tier come from Stripe, usage from the telemetry store, and `requested_at` from the server clock. If a caller-supplied `requested_at` lags server receipt by more than `RENEWGATE_MAX_REQUEST_AGE_MINUTES` (default 15), the decision is recorded in the audit ledger and escalated to `ESCALATE_TO_HUMAN` via `TIMESTAMP_ANOMALY` (never dropped on the floor, never auto-refunded).
* **One refund per charge, even when calls race or fail.** In `live` mode an approval takes the charge's *refund operation* in the same database transaction that records the decision, so of many tickets (or retries) for one charge only one decision can ever reach Stripe; the others are decided again knowing that and escalate (`REFUND_OPERATION_UNRESOLVED`, Tier 1) while the refund is open, or are denied (`PRIOR_REFUND_IN_CYCLE`) once it is done. The operation is marked `submitted` before Stripe is called. A timeout, network error, 5xx, 409 or 429 leaves it `unknown`: the same request (same ticket, same requester) or `POST /v1/refund-operations/{charge}/resume` carries it on, first looking the refund up by its `renewgate_decision_id` metadata (Stripe keeps idempotency keys for about a day only), then calling again with the same idempotency key. A retry of the ticket gets its original decision back, never a second one. A worker that stops mid-call is taken over after 2 minutes. A definitive refusal from Stripe (other 4xx) marks the operation `failed`, records a `failed` reconciliation and leaves it to a human. Every outcome is appended to the reconciliation chain in the same transaction.
* **Only the invoice's own customer gets an automatic decision.** Stripe-path callers say who opened the ticket: `requester_customer_id` (Stripe customer id) and/or `requester_email` on `POST /v1/evaluate/stripe`, `customer_id` and/or `requester_email` on the helpdesk endpoint. Every identifier given must match the invoice's Stripe customer (email compared case-insensitively with the invoice's `customer_email`); otherwise, or when none is given, the Tier-1 rule `REQUESTER_NOT_VERIFIED` escalates to a human and nothing is executed. `billing_context` is returned only on a match, so naming someone else's invoice reveals nothing about it. Only the match outcome is stored in the ledger, never the email. The identity must come from the integration (the helpdesk's ticket requester, the host's signed-in user), never from text an AI agent wrote.
* **Tenant secrets encrypted at rest.** Set `RENEWGATE_SECRETS_ENCRYPTION_KEY` (comma-separated for zero-downtime key rotation) and `RENEWGATE_REQUIRE_SECRETS_ENCRYPTION=true` to encrypt every tenant's `stripe_api_key` and `stripe_webhook_secret` with **AES-256-GCM** bound to `AAD = tenant_id`.
* **Per-key sliding-window rate limiting.** Each API key may make `RENEWGATE_RATE_LIMIT_PER_MINUTE` requests per minute (default `120`, HTTP `429` + `Retry-After`), and all keys of one tenant together at most 4x that. A runaway AI agent's evaluator key therefore cannot starve the tenant's telemetry or reviewer keys, nor other tenants. Limits are kept in memory per worker process.
* **Webhooks are throttled only after verification fails.** Correctly signed Stripe deliveries are never rate limited; forged, unsigned or misrouted deliveries count against the sender IP's budget, so forged traffic cannot block refund reconciliation.
* **Only renewal payments are decided automatically.** On the Stripe path the invoice's `billing_reason` must be `subscription_cycle`; a first invoice, plan-change proration, manual invoice or missing value escalates as the Tier-1 rule `NOT_A_RENEWAL_INVOICE` (recorded, never executed). The charge must be that invoice's own payment and belong to the invoice's customer, otherwise the request fails closed with HTTP `502`.
* **Reconciliations are attributed and tamper-evident.** Every refund result and reviewer override records `recorded_by`, taken from the authenticated API key id (`master_key`, or `stripe_execution:<key>` / `stripe_webhook` for rows the server writes); a caller cannot set it. `reviewer_id` stays as the caller's self-reported label. Reconciliations form their own per-tenant hash chain with a `reconciliation_head`, checked by `GET /v1/ledger/verify` and by signed audit bundles (version `1.1`). Rows written before this chain existed have no hashes; their number is fixed when the head is created, so a later unhashed row is reported as forged.
* **Caller-supplied facts are advisory.** `POST /v1/evaluate` and helpdesk `lookup_from_stripe=false` are always decision-only (`X-RenewGate-Execution: decision-only`), whatever the tenant's execution mode. Their ledger rows carry `facts_source = "caller_supplied"` (verified ones `"stripe_verified"`); this field is covered by the record hash, and `GET /v1/metrics` leaves advisory decisions out of the automation figures (`advisory_decisions_excluded`). Rows written before this field existed have `facts_source = null` and still verify.
* **Authentication is on by default.** `RENEWGATE_REQUIRE_AUTH` defaults to `true`; the gateway refuses to start in `live` mode (or with any `live` tenant in its database) when auth is disabled, and refuses the `.env.example` placeholder key.
* **The dashboard holds no credentials.** Operators type their own (tenant-scoped) key; the gateway URL is fixed by `RENEWGATE_API_URL`; Docker Compose binds the dashboard to `127.0.0.1` by default.

---

## Quickstart

### Option A — Production Stack (Docker + PostgreSQL + Multi-Worker API + Dashboard)

```bash
cp .env.example .env   # then replace RENEWGATE_API_KEY (and the other secrets) with real random values
docker compose up --build -d
```

* FastAPI Gateway & OpenAPI Docs: `http://127.0.0.1:8000/docs`
* Streamlit SaaS & Pilot Console: `http://127.0.0.1:8501`

### Option B — Local Development (Python 3.12+ & SQLite)

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
pytest -v
# Local dev without a key (decision_only / shadow only); otherwise set RENEWGATE_API_KEY
RENEWGATE_REQUIRE_AUTH=false uvicorn app.main:app --workers 1 --port 8000
streamlit run dashboard/app.py
```

### Connecting an AI Support Agent via MCP (`stdio`)

```json
{
  "mcpServers": {
    "renewgate": {
      "command": "python",
      "args": ["-m", "mcp_server"],
      "env": {
        "RENEWGATE_API_URL": "http://127.0.0.1:8000",
        "RENEWGATE_API_KEY": "rg_live_acme_your_evaluator_key",
        "RENEWGATE_MCP_REQUESTER_EMAIL": "signed-in-customer@example.com"
      }
    }
  }
}
```

Set `RENEWGATE_MCP_REQUESTER_CUSTOMER_ID` and/or `RENEWGATE_MCP_REQUESTER_EMAIL` per conversation, from the customer your platform has signed in, by launching one server process per conversation. If one server serves every conversation, leave them unset: evaluations then always go to a human, because RenewGate cannot tell who is asking.

---

## Configuration

| Variable | Default | Notes |
| --- | --- | --- |
| `RENEWGATE_DATABASE_URL` | — | `postgresql://...` enables multi-worker `PostgresLedger` with `FOR UPDATE` per-tenant locking. |
| `RENEWGATE_DB_PATH` | `<project_root>/renewgate.db` | SQLite WAL ledger used when `RENEWGATE_DATABASE_URL` is unset (auto-migrates legacy DBs). |
| `RENEWGATE_POLICY_PATH` | `<project_root>/policy/v1.0.0.json` | Seed policy for `default` tenant (`policy/v1.1.0.json` includes `usd`/`eur`/`gbp` + `monthly`/`annual`). |
| `RENEWGATE_EXECUTION_MODE` | `decision_only` | Default tenant mode: `decision_only`, `shadow`, or `live`. For the default tenant, this and the Stripe and escalation variables follow "whichever change came last": a value changed through `PATCH /v1/admin/tenants/default` survives restarts until you change that variable; removing a variable clears the value only if it is still the one the variable set. A `live` default tenant whose Stripe key would be removed refuses to start. |
| `RENEWGATE_REQUIRE_AUTH` | `true` | Requires master or tenant `X-API-Key` on all `/v1/*` routes (except Stripe webhooks). `false` is for local dev only and is refused in `live` mode. |
| `RENEWGATE_API_KEY` | — | Platform master key (required when `RENEWGATE_REQUIRE_AUTH=true`; the `.env.example` placeholder is refused). |
| `RENEWGATE_MAX_REQUEST_AGE_MINUTES` | `15` | How far a caller-supplied `requested_at` may lag server time before triggering a Tier-1 `TIMESTAMP_ANOMALY` human escalation in the ledger. |
| `RENEWGATE_SECRETS_ENCRYPTION_KEY` | — | Comma-separated AES-256-GCM passphrase(s) (16+ chars each) for encrypting tenant Stripe secrets at rest (`primary,old`). |
| `RENEWGATE_REQUIRE_SECRETS_ENCRYPTION` | `false` | `true` (default in Docker Compose & `render.yaml`) refuses startup without `RENEWGATE_SECRETS_ENCRYPTION_KEY`. |
| `RENEWGATE_RATE_LIMIT_PER_MINUTE` | `120` | Requests per 60s per API key (a tenant's keys together: 4x this); also the budget for failed webhook deliveries per sender IP. `HTTP 429` + `Retry-After`. |
| `RENEWGATE_STRIPE_API_KEY` | — | Default tenant Stripe secret key (`sk_test_...` / `sk_live_...`). |
| `RENEWGATE_STRIPE_WEBHOOK_SECRET` | — | Default tenant `whsec_...` secret for `Stripe-Signature` HMAC-SHA256 verification. |
| `RENEWGATE_ESCALATION_WEBHOOK_URL` | — | Optional HTTPS / Slack Incoming Webhook URL for `default` tenant `ESCALATE_TO_HUMAN` alerts (encrypted at rest). |
| `RENEWGATE_AUDIT_SIGNING_KEY` | — | Secret key used by `GET /v1/audit/export` and `scripts/verify_audit_bundle.py`. Escalation webhooks are signed with per-tenant secrets derived from it; never hand this key to a tenant. Rotating it changes every tenant's escalation signing secret. |

---

## API Overview

| Method & Path | Roles | Purpose |
| --- | --- | --- |
| `GET /` | Public | Bilingual (EN / AR) commercial landing page & interactive annual ROI calculator. |
| `POST /v1/admin/tenants` | Master `admin` | Provision an isolated SaaS tenant with execution mode, Stripe credentials, escalation webhook, and initial policy. |
| `GET /v1/admin/tenants` | `admin` | List tenants (all for master key; self for tenant admin). |
| `PATCH /v1/admin/tenants/{tid}` | `admin` | Graduate a tenant (`decision_only` -> `shadow` -> `live`), rotate Stripe secrets, or configure Slack/HTTPS escalation webhooks. Only the master key can switch a tenant to `live`; a tenant's own admin can always step back to `shadow` or `decision_only`. Only the fields sent are changed. |
| `GET /v1/admin/tenants/{tid}/escalation-signing-secret` | `admin` (own tenant) | The secret the tenant's generic escalation webhook verifies `X-RenewGate-Signature` with. |
| `POST /v1/admin/tenants/{tid}/keys` | `admin` | Issue a scoped `admin`, `evaluator`, `telemetry`, `reviewer`, or `auditor` API key (raw key shown once). |
| `DELETE /v1/admin/keys/{key_id}` | `admin` | Immediately revoke an API key. |
| `GET /v1/policy`, `GET /v1/policies` | Any role | Read active policy or list immutable policy version history. |
| `POST /v1/policies` | `admin` | Publish a new immutable policy version (with optional immediate activation). |
| `POST /v1/policies/{ver}/activate` | `admin` | Atomically switch the tenant's active policy version without restart. |
| `POST /v1/usage/events` | `admin`, `telemetry` | Idempotently ingest customer product usage events and sync heartbeats (isolated from `evaluator`). |
| `POST /v1/evaluate` | `admin`, `evaluator` | Advisory evaluation of a caller-supplied payload (stored usage used if omitted); appended to the ledger, **never executed**. |
| `POST /v1/evaluate/stripe` | `admin`, `evaluator` | Fetch Stripe billing/dispute/refund context and plan tier, resolve stored usage, evaluate at server time, and execute `shadow`/`live`. Rejects caller usage fields (422) and a `plan_tier` that differs from Stripe (409). Escalates non-renewal invoices (`NOT_A_RENEWAL_INVOICE`) and requesters that are not the invoice's customer (`REQUESTER_NOT_VERIFIED`, from `requester_customer_id` / `requester_email`); `502` if the charge is not the invoice's payment or belongs to another customer. |
| `GET /v1/refund-operations?state=` | `admin`, `reviewer`, `auditor` | The tenant's refund operations (one per refunded charge): `reserved`, `submitted`, `completed`, `failed` or `unknown`, with attempts and the last Stripe error. In `live` mode the Stripe and helpdesk evaluations return the charge's operation as `refund_operation`; a `502` carries it in `detail.refund_operation`. |
| `POST /v1/refund-operations/{charge_id}/resume` | `admin` | Carry on a refund whose outcome is `unknown` or whose worker stopped (looks the refund up in Stripe before calling again). `live` mode only; a `failed` operation is refused (`409`): resolve it in Stripe and record the outcome with `POST /v1/reconcile/{decision_id}`. |
| `POST /v1/integrations/helpdesk/evaluate` | `admin`, `evaluator` | Evaluate Zendesk/Intercom ticket and return tags, internal note, status, and reply template (`lookup_from_stripe=false` is advisory only). With `lookup_from_stripe=true`, `customer_id` / `requester_email` identify the ticket's requester and must match the invoice's customer. |
| `POST /v1/webhooks/stripe[/{tid}]` | `Stripe-Signature` | Verify HMAC-SHA256 webhook signature and append refund status updates to `reconciliations`. |
| `POST /v1/reconcile/{decision_id}` | `admin`, `reviewer` | Record human reviewer override (`APPROVED`/`REJECTED`) or Stripe execution status. `recorded_by` is set from the API key; `reviewer_id` is a self-reported label. |
| `GET /v1/decisions`, `GET /v1/metrics` | `admin`, `reviewer`, `auditor` | Tenant escalation queue feed (each item has `facts_source`) and operational ROI metrics (advisory decisions excluded). |
| `GET /v1/ledger/verify` | `admin`, `reviewer`, `auditor` | Verify both hash chains (decisions and reconciliations) for the active tenant. |
| `GET /v1/audit/export` | `admin`, `auditor` | Export HMAC-SHA256 signed JSON compliance audit bundle. |
| `POST /v1/backtest`, `POST /v1/backtest/csv` | `admin`, `evaluator` | Read-only historical backtesting (JSON or multipart CSV). |

---

## License

Copyright (c) 2026 **Abdulla S S Jalhoum** (RenewGate). All Rights Reserved.
Proprietary commercial software — see [`LICENSE`](LICENSE) for full terms.
