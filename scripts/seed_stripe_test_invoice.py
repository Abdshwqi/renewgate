#!/usr/bin/env python3
"""Create a real paid subscription renewal invoice in Stripe Test Mode.

Uses Stripe Test Clocks to create a monthly subscription one billing cycle ago
and advance the clock across the renewal boundary, producing a genuine paid
invoice with ``billing_reason == "subscription_cycle"`` and ``plan_tier == "monthly"``
within RenewGate's renewal window.

Safety: refuses to run unless ``RENEWGATE_STRIPE_API_KEY`` starts with ``sk_test_``.
"""

from __future__ import annotations

import calendar
import os
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

import httpx

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.config import load_dotenv_if_present  # noqa: E402
from integrations.stripe_gateway import HttpStripeGateway  # noqa: E402


def _one_calendar_month_earlier(dt: datetime) -> datetime:
    if dt.month == 1:
        year, month = dt.year - 1, 12
    else:
        year, month = dt.year, dt.month - 1
    day = min(dt.day, calendar.monthrange(year, month)[1])
    return dt.replace(year=year, month=month, day=day)


def _stripe_request(
    client: httpx.Client,
    method: str,
    path: str,
    *,
    params: dict[str, Any] | None = None,
    data: dict[str, Any] | None = None,
) -> dict[str, Any]:
    resp = client.request(method, path, params=params, data=data)
    try:
        payload = resp.json()
    except ValueError as exc:
        raise RuntimeError(
            f"Stripe {method} {path} returned non-JSON response (HTTP {resp.status_code}): {resp.text!r}"
        ) from exc
    if resp.status_code >= 400:
        msg = payload.get("error", {}).get("message", resp.text) if isinstance(payload, dict) else resp.text
        raise RuntimeError(f"Stripe {method} {path} failed (HTTP {resp.status_code}): {msg}")
    return payload


def seed_paid_renewal_invoice(
    client: httpx.Client,
    *,
    now: datetime | None = None,
    amount_cents: int = 2900,
    currency: str = "usd",
    poll_interval_seconds: float = 1.0,
    max_polls: int = 45,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """Create a Test Clock + monthly subscription and advance 1 cycle to emit a paid renewal invoice."""
    now_utc = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    # Anchor the initial subscription 1 calendar month before (now - 3h), then advance to (now - 1h)
    # so Stripe rolls over the period AND completes automatic collection (~1h after period rollover).
    anchor_target = now_utc - timedelta(hours=3)
    initial_frozen_dt = _one_calendar_month_earlier(anchor_target)
    advance_frozen_dt = now_utc - timedelta(hours=1)

    clock = _stripe_request(
        client,
        "POST",
        "/v1/test_helpers/test_clocks",
        data={
            "frozen_time": str(int(initial_frozen_dt.timestamp())),
            "name": "RenewGate Subscription Renewal Seeder",
        },
    )
    clock_id = clock["id"]

    # 1. Create a test customer bound to the Test Clock
    customer = _stripe_request(
        client,
        "POST",
        "/v1/customers",
        data={
            "name": "RenewGate Pilot Test Customer",
            "email": "pilot-demo@renewgate.example",
            "test_clock": clock_id,
        },
    )
    cus_id = customer["id"]

    # 2. Attach Stripe's test Visa card and set as default payment method
    pm = _stripe_request(
        client,
        "POST",
        "/v1/payment_methods/pm_card_visa/attach",
        data={"customer": cus_id},
    )
    pm_id = pm["id"]
    _stripe_request(
        client,
        "POST",
        f"/v1/customers/{cus_id}",
        data={"invoice_settings[default_payment_method]": pm_id},
    )

    # 3. Create a recurring monthly product + price and start the subscription
    product = _stripe_request(
        client,
        "POST",
        "/v1/products",
        data={"name": "RenewGate Pro Monthly (Pilot Test)"},
    )
    price = _stripe_request(
        client,
        "POST",
        "/v1/prices",
        data={
            "product": product["id"],
            "unit_amount": str(amount_cents),
            "currency": currency,
            "recurring[interval]": "month",
        },
    )
    subscription = _stripe_request(
        client,
        "POST",
        "/v1/subscriptions",
        data={
            "customer": cus_id,
            "items[0][price]": price["id"],
            "default_payment_method": pm_id,
        },
    )
    sub_id = subscription["id"]

    # 4. Advance the Test Clock across the first renewal boundary and wait until ready
    _stripe_request(
        client,
        "POST",
        f"/v1/test_helpers/test_clocks/{clock_id}/advance",
        data={"frozen_time": str(int(advance_frozen_dt.timestamp()))},
    )
    for _ in range(max_polls):
        state = _stripe_request(client, "GET", f"/v1/test_helpers/test_clocks/{clock_id}")
        status = state.get("status")
        if status == "ready":
            break
        if status == "internal_failure":
            raise RuntimeError(f"Stripe Test Clock {clock_id} entered internal_failure")
        if poll_interval_seconds > 0:
            sleep_fn(poll_interval_seconds)
    else:
        raise RuntimeError(f"Timed out waiting for Stripe Test Clock {clock_id} to finish advancing")

    # 5. Locate the generated subscription_cycle renewal invoice (finalize/pay if still draft/open)
    invoices = _stripe_request(
        client,
        "GET",
        "/v1/invoices",
        params={"subscription": sub_id, "limit": 10},
    )
    renewal_invoice: dict[str, Any] | None = None
    for inv in invoices.get("data", []):
        if isinstance(inv, dict) and inv.get("billing_reason") == "subscription_cycle":
            renewal_invoice = inv
            break
    if renewal_invoice is None:
        raise RuntimeError(
            f"No subscription_cycle invoice emitted for subscription {sub_id} after clock advance"
        )

    inv_id = renewal_invoice["id"]
    if renewal_invoice.get("status") == "draft":
        renewal_invoice = _stripe_request(client, "POST", f"/v1/invoices/{inv_id}/finalize", data={})
    if renewal_invoice.get("status") != "paid":
        renewal_invoice = _stripe_request(client, "POST", f"/v1/invoices/{inv_id}/pay", data={})

    return {
        "test_clock_id": clock_id,
        "customer_id": cus_id,
        "subscription_id": sub_id,
        "stripe_invoice_id": inv_id,
        "stripe_charge_id": renewal_invoice.get("charge"),
        "billing_reason": renewal_invoice.get("billing_reason"),
        "status": renewal_invoice.get("status"),
        "amount_cents": amount_cents,
        "currency": currency,
    }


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

    with httpx.Client(base_url=api_base, headers=headers, timeout=30.0) as client:
        seeded = seed_paid_renewal_invoice(client)

    # Verify via HttpStripeGateway that the invoice satisfies all RenewGate billing checks
    gw = HttpStripeGateway(api_key, api_base=api_base)
    ctx = gw.fetch_billing_context(
        stripe_invoice_id=seeded["stripe_invoice_id"],
        reference_time=datetime.now(timezone.utc),
    )

    print("Created paid Stripe Test renewal invoice successfully:")
    print(f"  test_clock_id     : {seeded['test_clock_id']}")
    print(f"  customer_id       : {ctx.customer_id}  (send as requester_customer_id)")
    print(f"  customer_email    : {ctx.customer_email or '-'}")
    print(f"  subscription_id   : {seeded['subscription_id']}")
    print(f"  stripe_invoice_id : {ctx.stripe_invoice_id}")
    print(f"  stripe_charge_id  : {ctx.stripe_charge_id}")
    print(f"  billing_reason    : {ctx.billing_reason}")
    print(f"  detected_plan_tier: {ctx.detected_plan_tier}")
    print(f"  renewal_paid_at   : {ctx.renewal_paid_at.isoformat()}")
    print(f"  amount            : ${ctx.amount_cents / 100:.2f} {ctx.currency.upper()} ({ctx.amount_cents} cents)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
