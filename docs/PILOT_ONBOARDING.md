# RenewGate `v1.0.0` — Cloud Deployment & Customer Pilot Onboarding Playbook

This runbook covers deploying RenewGate to the cloud in under 10 minutes and onboarding a paying SaaS customer safely from **Day-0 CSV Backtest** through **Shadow Pilot** to **Live Automated Refunds & AI Agent Guardrails**.

---

## 1. One-Click Cloud Deployment (Render + Managed PostgreSQL 16)

1. Push the repository to GitHub (the included [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) automatically verifies the SQLite suite, live PostgreSQL 16 concurrency & hash-chain integrity, and the production Docker container).
2. In Render, choose **New -> Blueprint** and select your repository. Render reads [`render.yaml`](../render.yaml) and automatically provisions:
   * `renewgate-postgres` (PostgreSQL 16)
   * `renewgate-api` (Docker multi-worker FastAPI gateway with auto-generated 256-bit `RENEWGATE_API_KEY`, `RENEWGATE_SECRETS_ENCRYPTION_KEY`, and `RENEWGATE_AUDIT_SIGNING_KEY`).
3. Verify your live deployment:
   * Commercial Landing Page & ROI Calculator: `https://<your-host>/`
   * Gateway Healthcheck: `https://<your-host>/healthz`
   * Interactive OpenAPI Reference: `https://<your-host>/docs`

---

## 2. Onboarding a New SaaS Customer (3-Stage Graduation)

### Stage A — Day 0: Historical CSV Backtest (Zero Integration Required)
Ask the customer for an anonymized 90-day CSV export of renewal refund tickets and run `/v1/backtest/csv` (or Tab 1 in the Streamlit operator console):
* Present their exact **Automation Rate (%)**, **Monthly Support Hours Saved**, and **Critical Discrepancies** (where human agents rejected a refund that a loose policy would have approved) to calibrate their tenant `PolicyConfig` before connecting live traffic.

### Stage B — Week 1: Provision Tenant in `shadow` Mode + Slack Escalations
1. Using your platform master `RENEWGATE_API_KEY`, create the customer's isolated tenant in `shadow` mode:

```bash
curl -X POST https://<your-host>/v1/admin/tenants \
  -H "X-API-Key: <PLATFORM_MASTER_KEY>" \
  -H "Content-Type: application/json" \
  -d '{
    "tenant_id": "acme_saas",
    "display_name": "Acme SaaS Inc.",
    "execution_mode": "shadow",
    "stripe_api_key": "sk_live_customer_restricted_refund_key",
    "stripe_webhook_secret": "whsec_customer_endpoint_secret",
    "escalation_webhook_url": "https://hooks.slack.com/services/T.../B.../..."
  }'
```

> **Tip (Least-Privilege Stripe Key):** Have the customer issue a **Stripe Restricted API Key** with **Read** access to `Invoices`, `Charges`, `Subscriptions`, `Customers`, and `Disputes`, and **Write** access to `Charges / Refunds` only (write includes reading refunds, which RenewGate needs to look up a refund whose response was lost). RenewGate encrypts it at rest with **AES-256-GCM** bound to `AAD = renewgate:tenant:acme_saas`.

2. Mint three least-privilege tenant keys (`POST /v1/admin/tenants/acme_saas/keys`):
   * `telemetry` key -> Customer backend streams post-renewal usage events / heartbeats to `POST /v1/usage/events`.
   * `evaluator` key -> Connected to Zendesk/Intercom (`POST /v1/integrations/helpdesk/evaluate`) or their AI support agent (`python -m mcp_server`). The integration must send who opened the ticket (`customer_id` and/or `requester_email` for the helpdesk; `RENEWGATE_MCP_REQUESTER_CUSTOMER_ID` / `RENEWGATE_MCP_REQUESTER_EMAIL` set by the host for MCP). Without a match to the invoice's Stripe customer, every decision goes to a human.
   * `reviewer` key -> Used by their support lead to review `ESCALATE_TO_HUMAN` alerts in Slack and record overrides via `POST /v1/reconcile/{decision_id}`.
   * Alerts fire only for Stripe-verified escalations. For a generic HTTPS endpoint instead of Slack, give the customer their own signing secret from `GET /v1/admin/tenants/acme_saas/escalation-signing-secret` (never the platform `RENEWGATE_AUDIT_SIGNING_KEY`) and have them verify `X-RenewGate-Signature`.

3. In Stripe Dashboard -> **Developers -> Webhooks**, register:
   * Endpoint URL: `https://<your-host>/v1/webhooks/stripe/acme_saas`
   * Events: `refund.created`, `refund.updated`, `charge.refund.updated`, `charge.refunded`.

During `shadow` mode, every `AUTO_APPROVE` decision logs `actual_stripe_status = "not_executed"` in the hash-chained reconciliation ledger without moving money.

### Stage C — Week 2+: Graduate Tenant to `live` Mode (`PATCH`)
Once the customer signs off on 7 days of Shadow decisions, graduate their tenant to `live` with zero downtime or key re-issuance. Only the platform master key can do this; the customer's own `admin` key can rotate secrets and step back to `shadow` or `decision_only` at any time, but never switch to `live` itself:

```bash
curl -X PATCH https://<your-host>/v1/admin/tenants/acme_saas \
  -H "X-API-Key: <PLATFORM_MASTER_KEY>" \
  -H "Content-Type: application/json" \
  -d '{"execution_mode": "live"}'
```

In `live` mode RenewGate makes at most one refund per Stripe charge. If Stripe does not answer (timeout, 5xx), the evaluation returns `502` with `detail.refund_operation.state = "unknown"`: the helpdesk can simply send the same ticket again, or an operator can run `POST /v1/refund-operations/{charge_id}/resume` with the tenant's `admin` key. Either way RenewGate first looks the refund up in Stripe and never creates a second one. Check `GET /v1/refund-operations?state=unknown` and `?state=failed` daily during the first weeks; a `failed` operation (Stripe refused the refund) needs a person to resolve it in Stripe and record the outcome via `POST /v1/reconcile/{decision_id}`.

At the end of every month or quarter, their finance/compliance team can export a cryptographically signed audit bundle via `GET /v1/audit/export` and verify both the decision chain and reconciliation chain offline with `scripts/verify_audit_bundle.py`.
