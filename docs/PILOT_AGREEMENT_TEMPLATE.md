# RenewGate Commercial Agreement Templates

> **Notice:** These commercial templates are drafted specifically for **RenewGate (`v1.0.0`)** operations (B2B SaaS / Self-Hosted Pilot Order Form & Co-Founder IP License). Review bracketed fields (`[...]`) before sending for electronic signature (e.g., via DocuSign, Dropbox Sign, or PandaDoc).

---

## Template 1 — Customer B2B Pilot & Subscription Order Form (1 Page)

**RENEWGATE B2B PILOT & SUBSCRIPTION ORDER FORM**

* **Effective Date:** `[YYYY-MM-DD]`
* **Provider:** `[RenewGate Ltd / Abdulla S S Jalhoum trading as RenewGate]` ("Provider")
* **Customer:** `[Customer Legal Company Name]`, registered in `[Jurisdiction]`, with principal address at `[Address]` ("Customer")

### 1. Service & Deployment Mode
Provider grants Customer a non-exclusive, non-transferable subscription to access **RenewGate v1.0** (`[Cloud Multi-Tenant API at https://renewgate-api.onrender.com  OR  Self-Hosted Docker Commercial License]`):
* **Assigned Tenant ID:** `[customer_slug]`
* **Included Capabilities:** Deterministic Stripe renewal refund evaluation (`/v1/evaluate/stripe`), usage telemetry store (`/v1/usage/events`), Zendesk/Intercom & MCP AI agent guardrail, Slack/HTTPS escalation alerts, and HMAC-signed compliance audit bundles.

### 2. Three-Stage Safe Graduation Schedule
1. **Stage 1 — Historical CSV Backtest (Days 1–2):** Read-only evaluation of Customer's historical tickets to calibrate Customer's `PolicyConfig` thresholds.
2. **Stage 2 — Shadow Mode Pilot (`[7 / 14]` Days, `$0` Pilot Fee):** Live ticket evaluation with `execution_mode = "shadow"` (`not_executed` logged in the hash-chained reconciliation ledger; zero funds moved on Stripe).
3. **Stage 3 — Live Production Subscription:** Upon Customer's written confirmation after Stage 2, Provider activates `execution_mode = "live"` (or Customer continues in `shadow`/`decision_only`).

### 3. Subscription Fees & Billing
* **Monthly Subscription Fee (post-Pilot):** `$[299.00] USD / month` (up to `[2,500]` evaluated renewal tickets/month; `$[0.10]` per additional ticket) — **OR** Annual Self-Hosted License: `$[1,800.00] USD / year`.
* **Cancellation:** Either party may cancel prior to the end of the Shadow Pilot at zero cost, or thereafter with `[30]` days' written notice prior to the next billing period.

### 4. Governing Terms, Data Protection & Liability Cap
This Order Form incorporates by reference the **RenewGate Commercial Terms of Service** (`https://renewgate-api.onrender.com/terms`) and **Privacy Policy** (`https://renewgate-api.onrender.com/privacy`), including:
* **Customer Policy Sign-Off:** Customer is solely responsible for approving its active `PolicyConfig` thresholds and usage telemetry feed before entering `live` mode.
* **Zero-PII Audit Ledger & AES-256-GCM Secret Encryption:** Provider stores no card numbers or end-customer emails in the audit ledger and encrypts Customer's Stripe Restricted API Key at rest with AES-256-GCM bound to Customer's `tenant_id`.
* **Limitation of Liability:** Each party's aggregate cumulative liability under this Agreement shall not exceed the subscription fees actually paid by Customer to Provider in the **three (3) months** immediately preceding the claim.

### Signatures (Valid via Electronic Signature — ESIGN / eIDAS)

| For Provider (`RenewGate`) | For Customer (`[Customer Company Name]`) |
| --- | --- |
| **Signature:** _________________________ | **Signature:** _________________________ |
| **Name:** `[Authorized Signatory Name]` | **Name:** `[Customer Signatory Name]` |
| **Title:** `[Managing Director / Owner]` | **Title:** `[Title, e.g., VP Operations / CEO]` |
| **Date:** `[YYYY-MM-DD]` | **Date:** `[YYYY-MM-DD]` |

---

## Template 2 — Co-Founder Software IP License & Revenue-Share Agreement
*(For operating commercially via `RenewGate Ltd` with your co-founder/brother in Malaysia while preserving your personal IP ownership)*

**SOFTWARE INTELLECTUAL PROPERTY LICENSE & REVENUE-SHARE AGREEMENT**

* **Effective Date:** `[YYYY-MM-DD]`
* **Licensor (IP Owner & Lead Architect):** **Abdulla S S Jalhoum** ("Licensor")
* **Licensee (Operating Company):** **`[RenewGate Ltd]`**, a Private Limited Company registered in England & Wales (Company No. `[________]`), represented by its Managing Director **`[Brother's Full Legal Name as on Passport]`** ("Company")

1. **Retention of Underlying Copyright:** Company acknowledges that Licensor (**Abdulla S S Jalhoum**) is the sole original author and legal copyright owner of the **RenewGate** software codebase, deterministic rule engine, dual hash-chain ledger, and documentation. Ownership of the underlying Intellectual Property remains vested in Licensor unless and until assigned by a separate signed Equity & IP Assignment deed.
2. **Commercial Operating License:** Licensor grants Company an exclusive worldwide commercial license to host, market, sublicense, and sell subscriptions to RenewGate (`Cloud SaaS` and `Self-Hosted Enterprise Licenses`) to third-party business customers, and to collect customer payments via Company's business banking and Stripe accounts.
3. **Revenue Share & Engineering Fees:** In consideration of the software license, ongoing architecture maintenance, and feature development provided by Licensor, Company shall pay Licensor **`[__]%` of Net Distributable Revenue** (gross customer receipts less payment processing fees, hosting infrastructure, and statutory UK corporate accounting/tax reserves), disbursed monthly or quarterly as **Software Licensing & Engineering Fees**.
4. **Future Equity Conversion Option:** At Licensor's election at any time, Licensor shall have the right to be allotted **`[__]%` of the ordinary voting shares** of Company at nominal par value (`£1.00` per share) upon completion of UK Companies House shareholder/PSC identity verification.

| Signed by Licensor (IP Owner) | Signed for and on behalf of `[RenewGate Ltd]` |
| --- | --- |
| **Signature:** _________________________ | **Signature:** _________________________ |
| **Name:** Abdulla S S Jalhoum | **Name:** `[Brother's Full Legal Name]` |
| **Role:** Copyright Holder & Lead Architect | **Role:** Managing Director |
| **Date:** `[YYYY-MM-DD]` | **Date:** `[YYYY-MM-DD]` |
