"""Fail-closed Stripe REST v1 adapter and HMAC webhook signature verifier.

Uses ``httpx`` directly (zero extra runtime dependencies) with strict timeouts,
deterministic idempotency keys (``Idempotency-Key: renewgate_{decision_id}``),
and constant-time ``Stripe-Signature`` verification.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Protocol, get_args

import httpx
from pydantic import BaseModel, ConfigDict, Field

from engine.models import MAX_AMOUNT_CENTS, StripeRefundStatus, refund_idempotency_key

OPEN_DISPUTE_STATUSES: frozenset[str] = frozenset(
    {
        "warning_needs_response",
        "warning_under_review",
        "needs_response",
        "under_review",
    }
)
ACTIVE_REFUND_STATUSES: frozenset[str] = frozenset({"pending", "requires_action", "succeeded"})
VALID_STRIPE_STATUSES: frozenset[str] = frozenset(get_args(StripeRefundStatus))
MAX_CHARGE_PAGES = 5
MAX_REFUND_PAGES = 5
# Client errors after which the same request may still be carried out: a timeout, an
# idempotency conflict (the first request is still running), a rate limit, or a key Stripe
# refused (nothing was done; it can be retried once the key is fixed). Any other 4xx is
# a definitive refusal.
RETRYABLE_CLIENT_STATUSES: frozenset[int] = frozenset({401, 403, 408, 409, 425, 429})
# Reported when a Stripe invoice carries no billing_reason; never treated as a renewal.
BILLING_REASON_NOT_REPORTED = "not_reported"


class StripeGatewayError(RuntimeError):
    """Raised whenever Stripe returns an error, times out, or omits required fields.

    For a refund this means the outcome is not known: Stripe may have created it.
    """


class StripeRequestRejected(StripeGatewayError):
    """Stripe definitively refused the request (a 4xx other than RETRYABLE_CLIENT_STATUSES).

    Nothing was created, and repeating the request would be refused the same way.
    """

    def __init__(self, message: str, *, status_code: int):
        super().__init__(message)
        self.status_code = status_code


class StripeWebhookError(ValueError):
    """Raised when a Stripe webhook fails signature, timestamp, or JSON verification."""


class StripeBillingContext(BaseModel):
    """Normalized billing signals fetched directly from Stripe."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    customer_id: str = Field(min_length=1)
    stripe_invoice_id: str = Field(min_length=1)
    stripe_charge_id: str = Field(min_length=1)
    amount_cents: int = Field(gt=0, le=MAX_AMOUNT_CENTS)
    currency: str = Field(min_length=1)
    renewal_paid_at: datetime
    prior_refund_in_cycle: bool
    prior_refunds_last_12m: int = Field(ge=0)
    has_open_dispute: bool
    # The invoice's Stripe billing_reason, or BILLING_REASON_NOT_REPORTED. Required, so no
    # gateway can leave the renewal check out by omission.
    billing_reason: str = Field(min_length=1)
    detected_plan_tier: str | None = None
    # The invoice's customer_email, used to check that the requester owns the invoice.
    customer_email: str | None = None


class StripeRefundResult(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    stripe_refund_id: str = Field(min_length=1)
    actual_stripe_status: StripeRefundStatus


class StripeGateway(Protocol):
    def fetch_billing_context(
        self,
        *,
        stripe_invoice_id: str | None = None,
        stripe_charge_id: str | None = None,
        reference_time: datetime,
    ) -> StripeBillingContext: ...

    def execute_refund(
        self,
        *,
        stripe_charge_id: str,
        amount_cents: int,
        decision_id: str,
        ticket_id: str,
    ) -> StripeRefundResult: ...

    def find_refund_for_decision(
        self,
        *,
        stripe_charge_id: str,
        decision_id: str,
    ) -> StripeRefundResult | None: ...


def _require_non_empty_str(obj: dict[str, Any], key: str, context: str) -> str:
    val = obj.get(key)
    if isinstance(val, dict) and isinstance(val.get("id"), str) and val["id"].strip():
        return val["id"].strip()
    if not isinstance(val, str) or not val.strip():
        raise StripeGatewayError(f"Stripe {context} is missing required string field '{key}'")
    return val.strip()


def _unix_to_utc(ts: Any, field_name: str) -> datetime:
    if isinstance(ts, bool) or not isinstance(ts, (int, float)) or ts <= 0:
        raise StripeGatewayError(f"Stripe timestamp '{field_name}' is missing or invalid: {ts!r}")
    return datetime.fromtimestamp(ts, tz=timezone.utc)


def _billing_reason(invoice: dict[str, Any]) -> str:
    raw = invoice.get("billing_reason")
    if isinstance(raw, str) and raw.strip():
        return raw.strip()
    return BILLING_REASON_NOT_REPORTED


def _customer_email(invoice: dict[str, Any]) -> str | None:
    raw = invoice.get("customer_email")
    if isinstance(raw, str) and raw.strip():
        return raw.strip()
    return None


def _detect_plan_tier_from_invoice(invoice: dict[str, Any]) -> str | None:
    lines = invoice.get("lines")
    if not isinstance(lines, dict):
        return None
    data = lines.get("data")
    if not isinstance(data, list) or not data:
        return None
    first = data[0]
    if not isinstance(first, dict):
        return None
    interval: str | None = None
    price = first.get("price")
    if isinstance(price, dict) and isinstance(price.get("recurring"), dict):
        raw = price["recurring"].get("interval")
        if isinstance(raw, str):
            interval = raw.strip().lower()
    if interval is None and isinstance(first.get("plan"), dict):
        raw = first["plan"].get("interval")
        if isinstance(raw, str):
            interval = raw.strip().lower()
    if interval == "year":
        return "annual"
    if interval == "month":
        return "monthly"
    return None


class HttpStripeGateway:
    """Production Stripe REST v1 client backed by ``httpx``."""

    def __init__(
        self,
        api_key: str,
        *,
        api_base: str = "https://api.stripe.com",
        timeout_seconds: float = 10.0,
        transport: httpx.BaseTransport | None = None,
    ):
        if not api_key or not api_key.strip():
            raise StripeGatewayError("Stripe API key is missing or empty")
        self._api_key = api_key.strip()
        self._api_base = api_base.rstrip("/")
        self._timeout = timeout_seconds
        self._transport = transport

    def _request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        data: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        req_headers = {
            "Authorization": f"Bearer {self._api_key}",
            "Stripe-Version": "2024-06-20",
            **(headers or {}),
        }
        try:
            with httpx.Client(
                base_url=self._api_base,
                timeout=self._timeout,
                transport=self._transport,
            ) as client:
                resp = client.request(method, path, params=params, data=data, headers=req_headers)
        except httpx.HTTPError as exc:
            raise StripeGatewayError(f"Stripe network failure on {method} {path}: {exc}") from exc

        try:
            payload = resp.json()
        except ValueError as exc:
            raise StripeGatewayError(
                f"Stripe returned non-JSON response (HTTP {resp.status_code}) on {method} {path}"
            ) from exc

        if resp.status_code >= 400:
            err_msg = payload.get("error", {}).get("message") if isinstance(payload, dict) else None
            message = f"Stripe API error (HTTP {resp.status_code}) on {method} {path}: {err_msg or resp.text}"
            if resp.status_code < 500 and resp.status_code not in RETRYABLE_CLIENT_STATUSES:
                raise StripeRequestRejected(message, status_code=resp.status_code)
            raise StripeGatewayError(message)
        if not isinstance(payload, dict):
            raise StripeGatewayError(f"Stripe response on {method} {path} must be a JSON object")
        return payload

    def fetch_billing_context(
        self,
        *,
        stripe_invoice_id: str | None = None,
        stripe_charge_id: str | None = None,
        reference_time: datetime,
    ) -> StripeBillingContext:
        if not stripe_invoice_id and not stripe_charge_id:
            raise StripeGatewayError("fetch_billing_context requires stripe_invoice_id or stripe_charge_id")
        if reference_time.tzinfo is None:
            raise StripeGatewayError("reference_time must be timezone-aware")
        ref_utc = reference_time.astimezone(timezone.utc)

        invoice: dict[str, Any] | None = None
        charge: dict[str, Any] | None = None

        if stripe_invoice_id:
            invoice = self._request("GET", f"/v1/invoices/{stripe_invoice_id.strip()}")
            resolved_invoice_id = _require_non_empty_str(invoice, "id", "invoice")
            resolved_charge_id = stripe_charge_id.strip() if stripe_charge_id else _require_non_empty_str(
                invoice, "charge", "invoice"
            )
            if invoice.get("charge") and stripe_charge_id:
                inv_charge = _require_non_empty_str(invoice, "charge", "invoice")
                if inv_charge != resolved_charge_id:
                    raise StripeGatewayError(
                        f"stripe_charge_id '{resolved_charge_id}' does not match invoice charge '{inv_charge}'"
                    )
            charge = self._request("GET", f"/v1/charges/{resolved_charge_id}")
        else:
            assert stripe_charge_id is not None
            charge = self._request("GET", f"/v1/charges/{stripe_charge_id.strip()}")
            resolved_charge_id = _require_non_empty_str(charge, "id", "charge")
            resolved_invoice_id = _require_non_empty_str(charge, "invoice", "charge")
            invoice = self._request("GET", f"/v1/invoices/{resolved_invoice_id}")

        # The charge must be this invoice's own payment: a caller cannot pair a renewal
        # invoice with an unrelated charge, even when the invoice omits its `charge` field.
        if charge.get("invoice") != resolved_invoice_id:
            raise StripeGatewayError(
                f"Stripe charge '{resolved_charge_id}' does not belong to invoice '{resolved_invoice_id}'"
            )

        # Verify paid state (fail-closed)
        invoice_paid = invoice.get("paid") is True or invoice.get("status") == "paid"
        charge_paid = charge.get("paid") is True and charge.get("status") in (None, "succeeded")
        if not (invoice_paid and charge_paid):
            raise StripeGatewayError("Stripe invoice/charge is not in a paid succeeded state")

        customer_id = _require_non_empty_str(charge, "customer", "charge")
        invoice_customer = _require_non_empty_str(invoice, "customer", "invoice")
        if invoice_customer != customer_id:
            raise StripeGatewayError(
                f"Stripe charge customer '{customer_id}' does not match invoice customer '{invoice_customer}'"
            )
        currency = _require_non_empty_str(charge, "currency", "charge").lower()

        raw_amount = charge.get("amount")
        if isinstance(raw_amount, bool) or not isinstance(raw_amount, int) or raw_amount <= 0:
            raise StripeGatewayError(f"Stripe charge has invalid amount: {raw_amount!r}")

        paid_ts = None
        transitions = invoice.get("status_transitions")
        if isinstance(transitions, dict) and transitions.get("paid_at") is not None:
            paid_ts = transitions.get("paid_at")
        elif charge.get("created") is not None:
            paid_ts = charge.get("created")
        renewal_paid_at = _unix_to_utc(paid_ts, "paid_at")

        # 1. Prior refund in current billing cycle (charge-level)
        amount_refunded = charge.get("amount_refunded", 0)
        if isinstance(amount_refunded, bool) or not isinstance(amount_refunded, int) or amount_refunded < 0:
            raise StripeGatewayError("Stripe charge has invalid amount_refunded")
        prior_in_cycle = bool(charge.get("refunded") is True or amount_refunded > 0)
        if not prior_in_cycle:
            refunds_resp = self._request("GET", "/v1/refunds", params={"charge": resolved_charge_id, "limit": 25})
            refund_items = refunds_resp.get("data")
            if not isinstance(refund_items, list):
                raise StripeGatewayError("Stripe /v1/refunds response missing 'data' list")
            prior_in_cycle = any(
                isinstance(r, dict) and r.get("status") in ACTIVE_REFUND_STATUSES for r in refund_items
            )

        # 2. Prior refunds across customer charges in the last 12 months
        since_ts = int((ref_utc - timedelta(days=365)).timestamp())
        prior_refunds_12m = 0
        starting_after: str | None = None
        for page in range(MAX_CHARGE_PAGES):
            params: dict[str, Any] = {
                "customer": customer_id,
                "created[gte]": since_ts,
                "limit": 100,
            }
            if starting_after:
                params["starting_after"] = starting_after
            charges_page = self._request("GET", "/v1/charges", params=params)
            items = charges_page.get("data")
            if not isinstance(items, list):
                raise StripeGatewayError("Stripe /v1/charges response missing 'data' list")
            for ch in items:
                if not isinstance(ch, dict):
                    continue
                ch_id = ch.get("id")
                if ch_id == resolved_charge_id:
                    # Exclude current cycle charge from historical 12m count (covered by prior_refund_in_cycle)
                    continue
                ch_refunded = ch.get("refunded") is True or (
                    isinstance(ch.get("amount_refunded"), int) and ch.get("amount_refunded", 0) > 0
                )
                if ch_refunded:
                    prior_refunds_12m += 1
            if charges_page.get("has_more") is True:
                if page == MAX_CHARGE_PAGES - 1 or not items:
                    raise StripeGatewayError(
                        "Customer charge history exceeded pagination safety limit; failing closed"
                    )
                starting_after = _require_non_empty_str(items[-1], "id", "charge_list_item")
            else:
                break

        # 3. Open disputes on charge or customer
        has_open_dispute = bool(charge.get("disputed") is True)
        if not has_open_dispute:
            disputes_resp = self._request("GET", "/v1/disputes", params={"charge": resolved_charge_id, "limit": 25})
            dispute_items = disputes_resp.get("data")
            if not isinstance(dispute_items, list):
                raise StripeGatewayError("Stripe /v1/disputes response missing 'data' list")
            has_open_dispute = any(
                isinstance(d, dict) and d.get("status") in OPEN_DISPUTE_STATUSES for d in dispute_items
            )

        return StripeBillingContext(
            customer_id=customer_id,
            stripe_invoice_id=resolved_invoice_id,
            stripe_charge_id=resolved_charge_id,
            amount_cents=raw_amount,
            currency=currency,
            renewal_paid_at=renewal_paid_at,
            prior_refund_in_cycle=prior_in_cycle,
            prior_refunds_last_12m=prior_refunds_12m,
            has_open_dispute=has_open_dispute,
            billing_reason=_billing_reason(invoice),
            detected_plan_tier=_detect_plan_tier_from_invoice(invoice),
            customer_email=_customer_email(invoice),
        )

    def execute_refund(
        self,
        *,
        stripe_charge_id: str,
        amount_cents: int,
        decision_id: str,
        ticket_id: str,
    ) -> StripeRefundResult:
        payload = self._request(
            "POST",
            "/v1/refunds",
            data={
                "charge": stripe_charge_id,
                "amount": str(amount_cents),
                "reason": "requested_by_customer",
                "metadata[renewgate_decision_id]": decision_id,
                "metadata[renewgate_ticket_id]": ticket_id,
            },
            headers={"Idempotency-Key": refund_idempotency_key(decision_id)},
        )
        return _refund_result(payload)

    def find_refund_for_decision(
        self,
        *,
        stripe_charge_id: str,
        decision_id: str,
    ) -> StripeRefundResult | None:
        """The refund this decision created on the charge (by its metadata), if Stripe has one.

        Used before repeating a refund call whose outcome is unknown: Stripe keeps
        idempotency keys for about a day only, so a late retry must not rely on them.
        Raises StripeGatewayError when the charge's refunds cannot all be read.
        """
        params: dict[str, Any] = {"charge": stripe_charge_id, "limit": 100}
        for _ in range(MAX_REFUND_PAGES):
            payload = self._request("GET", "/v1/refunds", params=params)
            data = payload.get("data")
            if not isinstance(data, list):
                raise StripeGatewayError("Stripe refund list is missing 'data'")
            for refund in data:
                if not isinstance(refund, dict):
                    continue
                metadata = refund.get("metadata")
                if isinstance(metadata, dict) and metadata.get("renewgate_decision_id") == decision_id:
                    return _refund_result(refund)
            if not payload.get("has_more"):
                return None
            last = data[-1] if data else None
            if not isinstance(last, dict) or not isinstance(last.get("id"), str):
                break
            params = {**params, "starting_after": last["id"]}
        raise StripeGatewayError(
            f"could not read every refund on charge '{stripe_charge_id}' to look for decision '{decision_id}'"
        )


def _refund_result(payload: dict[str, Any]) -> StripeRefundResult:
    refund_id = _require_non_empty_str(payload, "id", "refund")
    raw_status = _require_non_empty_str(payload, "status", "refund").lower()
    if raw_status not in VALID_STRIPE_STATUSES:
        raise StripeGatewayError(f"Stripe returned unexpected refund status: {raw_status!r}")
    return StripeRefundResult(
        stripe_refund_id=refund_id,
        actual_stripe_status=raw_status,  # type: ignore[arg-type]
    )


def verify_stripe_webhook(
    raw_body: bytes,
    signature_header: str | None,
    webhook_secret: str,
    *,
    tolerance_seconds: int = 300,
    now_timestamp: int | None = None,
) -> dict[str, Any]:
    """Verify ``Stripe-Signature`` (HMAC-SHA256 + timestamp tolerance) and parse JSON event."""
    if not webhook_secret or not webhook_secret.strip():
        raise StripeWebhookError("webhook secret must not be empty")
    if not signature_header or not signature_header.strip():
        raise StripeWebhookError("missing Stripe-Signature header")

    timestamp_str: str | None = None
    signatures: list[str] = []
    for part in signature_header.split(","):
        key, sep, val = part.strip().partition("=")
        if not sep or not val:
            continue
        if key == "t":
            timestamp_str = val
        elif key == "v1":
            signatures.append(val)

    if timestamp_str is None or not signatures:
        raise StripeWebhookError("malformed Stripe-Signature header (expected t=... and v1=...)")

    try:
        ts = int(timestamp_str)
    except ValueError as exc:
        raise StripeWebhookError("invalid timestamp in Stripe-Signature header") from exc

    now = int(time.time()) if now_timestamp is None else int(now_timestamp)
    if tolerance_seconds > 0 and abs(now - ts) > tolerance_seconds:
        raise StripeWebhookError(
            f"Stripe webhook timestamp outside {tolerance_seconds}s replay tolerance"
        )

    try:
        body_text = raw_body.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise StripeWebhookError("webhook body is not valid UTF-8") from exc

    signed_payload = f"{ts}.{body_text}".encode("utf-8")
    expected_sig = hmac.new(
        webhook_secret.strip().encode("utf-8"), signed_payload, hashlib.sha256
    ).hexdigest()

    matched = any(
        secrets.compare_digest(sig.encode("utf-8"), expected_sig.encode("utf-8")) for sig in signatures
    )
    if not matched:
        raise StripeWebhookError("Stripe-Signature HMAC verification failed")

    try:
        event = json.loads(body_text)
    except json.JSONDecodeError as exc:
        raise StripeWebhookError(f"webhook body is not valid JSON: {exc}") from exc
    if not isinstance(event, dict) or not isinstance(event.get("type"), str):
        raise StripeWebhookError("webhook payload is missing event 'type'")
    return event
