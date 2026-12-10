#!/usr/bin/env python3
"""Create a real paid test subscription/renewal invoice in Stripe Test Mode.

Safety: refuses to run unless ``RENEWGATE_STRIPE_API_KEY`` starts with ``sk_test_``.
"""

from __future__ import annotations

import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.config import load_dotenv_if_present  # noqa: E402
from integrations.stripe_gateway import HttpStripeGateway  # noqa: E402


def _stripe_post(client: httpx.Client, path: str, data: dict[str, Any]) -> dict[str, Any]:
    resp = client.post(path, data=data)
    payload = resp.json()
    if resp.status_code >= 400:
        msg = payload.get("error", {}).get("message", resp.text)
        raise RuntimeError(f"Stripe {path} failed (HTTP {resp.status_code}): {msg}")
    return payload


def main() -> int:
    load_dotenv_if_present()
    api_key = (os.environ.get("RENEWGATE_STRIPE_API_KEY") or "").strip()
    if not api_key.startswith("sk_test_"):
        print("ERROR: RENEWGATE_STRIPE_API_KEY must be a Stripe Test Mode key (sk_test_...).", file=sys.stderr)
        return 1

    api_base = (os.environ.get("RENEWGATE_STRIPE_API_BASE") or "https://api.stripe.com").rstrip("/")
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Stripe-Version": "2024-06-20",
    }

    with httpx.Client(base_url=api_base, headers=headers, timeout=20.0) as client:
        # 1. Create a test customer
        customer = _stripe_post(
            client,
            "/v1/customers",
            {
                "name": "RenewGate Pilot Test Customer",
                "email": "pilot-demo@renewgate.example",
            },
        )
        cus_id = customer["id"]

        # 2. Attach Stripe's test Visa card and set as default payment method
        pm = _stripe_post(
            client,
            "/v1/payment_methods/pm_card_visa/attach",
            {"customer": cus_id},
        )
        pm_id = pm["id"]
        _stripe_post(
            client,
            f"/v1/customers/{cus_id}",
            {"invoice_settings[default_payment_method]": pm_id},
        )

        # 3. Create a draft invoice and attach a $29.00 USD renewal line item
        invoice = _stripe_post(
            client,
            "/v1/invoices",
            {
                "customer": cus_id,
                "currency": "usd",
                "collection_method": "charge_automatically",
                "default_payment_method": pm_id,
                "auto_advance": "false",
            },
        )
        inv_id = invoice["id"]

        _stripe_post(
            client,
            "/v1/invoiceitems",
            {
                "customer": cus_id,
                "invoice": inv_id,
                "amount": "2900",
                "currency": "usd",
                "description": "Pro Monthly Subscription Renewal (RenewGate Pilot Test)",
            },
        )

        # 4. Finalize and pay the invoice immediately
        _stripe_post(client, f"/v1/invoices/{inv_id}/finalize", {})
        paid_invoice = _stripe_post(client, f"/v1/invoices/{inv_id}/pay", {})

    # 5. Also pin Stripe-Version in HttpStripeGateway verification check
    print("Created paid Stripe Test invoice successfully:")
    print(f"  customer_id       : {cus_id}")
    print(f"  stripe_invoice_id : {inv_id}")
    print(f"  stripe_charge_id  : {paid_invoice.get('charge')}")
    print(f"  amount            : $29.00 USD (2900 cents)")
    print(f"  status            : {paid_invoice.get('status')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
