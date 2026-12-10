"""Fail-safe outbound escalation notifications (Slack Block Kit & HMAC-signed webhooks).

Security & Reliability Guarantees:
* HTTPS-only destinations with DNS-resolution SSRF protection (refuses private,
  loopback, link-local, reserved, and unspecified IP addresses, and never follows
  HTTP redirects).
* Fires only on newly-recorded ``ESCALATE_TO_HUMAN`` decisions so idempotent API
  retries never trigger duplicate support alerts.
* Fail-safe delivery: outbound network failures or non-2xx responses are logged
  and return ``False`` without ever failing or rolling back the ledger decision.
* Delivered off the request path by a small bounded worker pool, so a slow or
  hostile endpoint can never hold up evaluations.
* Generic webhooks are signed with a per-tenant secret derived from the platform
  key (``derive_escalation_signing_secret``); the platform key itself never leaves
  the server, and one tenant's secret says nothing about another's.
* Text in Slack messages is escaped, so ticket or customer ids cannot inject links
  or mentions.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import logging
import secrets
import socket
import threading
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable
from urllib.parse import urlparse

import httpx

from engine.canonical import canonical_json
from engine.models import (
    EligibilityVerdict,
    EngineInput,
    FactsSource,
    validate_escalation_webhook_url,
    validate_tenant_id,
)

logger = logging.getLogger("renewgate.notifications")

WEBHOOK_SIGNATURE_PREFIX = "hmac-sha256="
ESCALATION_SIGNING_SECRET_PREFIX = "rgwhsec_"
_SIGNING_DERIVATION_LABEL = "renewgate:escalation-webhook-signing:v1"
SLACK_MAX_VALUE_CHARS = 200
SLACK_MAX_HEADER_CHARS = 150  # Slack's limit for header blocks
DEFAULT_MAX_WORKERS = 4
DEFAULT_MAX_PENDING = 1000


class EscalationNotificationError(RuntimeError):
    """Internal delivery or SSRF validation failure (caught by fail-safe wrapper)."""


def _default_resolve_ips(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return sorted({info[4][0] for info in infos if info and info[4]})


def _is_slack_incoming_webhook(url: str) -> bool:
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower().rstrip(".")
    return (host == "hooks.slack.com" or host.endswith(".slack.com")) and "/services/" in parsed.path


def derive_escalation_signing_secret(master_key: str, tenant_id: str) -> str:
    """The secret a tenant uses to verify its alerts: HMAC(platform key, label + tenant id).

    Domain-separated from audit-bundle signing, which uses the platform key directly.
    """
    if not master_key or not master_key.strip():
        raise ValueError("a platform signing key is required to derive escalation signing secrets")
    tid = validate_tenant_id(tenant_id)
    digest = hmac.new(
        master_key.strip().encode("utf-8"),
        f"{_SIGNING_DERIVATION_LABEL}:{tid}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return f"{ESCALATION_SIGNING_SECRET_PREFIX}{digest}"


def _truncate(value: object, limit: int) -> str:
    text = " ".join(str(value).split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _slack_text(value: object, limit: int = SLACK_MAX_VALUE_CHARS) -> str:
    """Escape caller-influenced text for Slack mrkdwn: no links, mentions or code-span breakout."""
    text = _truncate(value, limit)
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("`", "'")


def sign_webhook_body(raw_body: bytes, signing_key: str) -> str:
    mac = hmac.new(signing_key.strip().encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    return f"{WEBHOOK_SIGNATURE_PREFIX}{mac}"


def verify_escalation_webhook_signature(
    raw_body: bytes,
    signature_header: str | None,
    signing_key: str,
) -> bool:
    if not signature_header or not signing_key or not signing_key.strip():
        return False
    if not signature_header.startswith(WEBHOOK_SIGNATURE_PREFIX):
        return False
    expected = sign_webhook_body(raw_body, signing_key)
    return secrets.compare_digest(signature_header.encode("utf-8"), expected.encode("utf-8"))


def build_slack_escalation_payload(
    *,
    tenant_id: str,
    engine_input: EngineInput,
    verdict: EligibilityVerdict,
    facts_source: FactsSource,
) -> dict[str, Any]:
    triggered_rules = [
        r for r in verdict.rule_results if r.triggered and r.effect == "ESCALATE_TO_HUMAN"
    ]
    esc = _slack_text
    amount_display = f"{engine_input.amount_cents / 100:.2f} {engine_input.currency.upper()}"
    rule_codes = ", ".join(r.rule_code for r in triggered_rules) or "ESCALATE_TO_HUMAN"
    reasons_md = "\n".join(
        f"• *{esc(r.rule_code)}*: {esc(r.reason or '', 500)}" for r in triggered_rules
    ) or "• Manual review required."

    # "text" is also parsed as mrkdwn (notifications, fallbacks), so it is escaped too.
    summary_text = (
        f"[RenewGate:{esc(tenant_id)}] Escalated renewal refund ticket {esc(engine_input.ticket_id)} "
        f"({esc(amount_display)}) — {esc(rule_codes, 500)}"
    )
    return {
        "text": summary_text,
        "blocks": [
            {
                "type": "header",
                "text": {
                    "type": "plain_text",
                    "text": _truncate(
                        f"Renewal Refund Escalated · {engine_input.ticket_id}", SLACK_MAX_HEADER_CHARS
                    ),
                },
            },
            {
                "type": "section",
                "fields": [
                    {"type": "mrkdwn", "text": f"*Tenant:*\n`{esc(tenant_id)}`"},
                    {"type": "mrkdwn", "text": f"*Amount:*\n`{esc(amount_display)}`"},
                    {"type": "mrkdwn", "text": f"*Customer:*\n`{esc(engine_input.customer_id)}`"},
                    {
                        "type": "mrkdwn",
                        "text": (
                            f"*Invoice / Charge:*\n`{esc(engine_input.stripe_invoice_id)}` / "
                            f"`{esc(engine_input.stripe_charge_id)}`"
                        ),
                    },
                    {"type": "mrkdwn", "text": f"*Decision ID:*\n`{esc(verdict.decision_id)}`"},
                    {"type": "mrkdwn", "text": f"*Facts Source:*\n`{esc(facts_source)}`"},
                ],
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": f"*Escalation Reasons:*\n{reasons_md}",
                },
            },
        ],
    }


def build_generic_escalation_event(
    *,
    tenant_id: str,
    engine_input: EngineInput,
    verdict: EligibilityVerdict,
    facts_source: FactsSource,
) -> dict[str, Any]:
    triggered_codes = [
        r.rule_code for r in verdict.rule_results if r.triggered and r.effect == "ESCALATE_TO_HUMAN"
    ]
    return {
        "event": "decision.escalated",
        "tenant_id": tenant_id,
        "facts_source": facts_source,
        "ticket_id": engine_input.ticket_id,
        "customer_id": engine_input.customer_id,
        "stripe_invoice_id": engine_input.stripe_invoice_id,
        "stripe_charge_id": engine_input.stripe_charge_id,
        "amount_cents": engine_input.amount_cents,
        "currency": engine_input.currency,
        "plan_tier": engine_input.plan_tier,
        "triggered_escalation_rules": triggered_codes,
        "verdict": verdict.model_dump(mode="json"),
    }


class EscalationNotifier:
    """Delivers real-time escalation notifications to Slack or generic HTTPS webhooks."""

    def __init__(
        self,
        *,
        signing_master_key: str | None = None,
        timeout_seconds: float = 3.0,
        transport: httpx.BaseTransport | None = None,
        dns_resolver: Callable[[str, int], list[str]] | None = None,
        max_workers: int = DEFAULT_MAX_WORKERS,
        max_pending: int = DEFAULT_MAX_PENDING,
    ):
        # Platform key; each tenant's alerts are signed with a secret derived from it.
        self._signing_master_key = (
            signing_master_key.strip() if signing_master_key and signing_master_key.strip() else None
        )
        self._timeout = timeout_seconds
        self._transport = transport
        self._dns_resolver = dns_resolver
        self._max_pending = max_pending
        self._executor = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="renewgate-escalation")
        self._idle = threading.Condition()
        self._pending = 0

    def signing_secret_for(self, tenant_id: str) -> str | None:
        """The secret ``tenant_id`` verifies its generic webhooks with (None when unsigned)."""
        if not self._signing_master_key:
            return None
        return derive_escalation_signing_secret(self._signing_master_key, tenant_id)

    def submit_escalation(
        self,
        *,
        webhook_url: str | None,
        tenant_id: str,
        engine_input: EngineInput,
        verdict: EligibilityVerdict,
        facts_source: FactsSource,
    ) -> bool:
        """Queue delivery off the request path. False when not applicable or the queue is full."""
        if verdict.verdict != "ESCALATE_TO_HUMAN" or not webhook_url:
            return False
        with self._idle:
            if self._pending >= self._max_pending:
                logger.warning(
                    "Escalation webhook queue full (%s pending); dropping alert for tenant=%s decision=%s",
                    self._pending,
                    tenant_id,
                    verdict.decision_id,
                )
                return False
            self._pending += 1
        kwargs = {
            "webhook_url": webhook_url,
            "tenant_id": tenant_id,
            "engine_input": engine_input,
            "verdict": verdict,
            "facts_source": facts_source,
        }
        try:
            self._executor.submit(self._deliver_in_background, kwargs)
        except RuntimeError:  # executor already shut down
            self._finish_one()
            return False
        return True

    def _deliver_in_background(self, kwargs: dict[str, Any]) -> None:
        try:
            self.notify_escalation(**kwargs)
        finally:
            self._finish_one()

    def _finish_one(self) -> None:
        with self._idle:
            self._pending -= 1
            if self._pending == 0:
                self._idle.notify_all()

    def drain(self, timeout: float = 10.0) -> bool:
        """Wait until every queued alert has been attempted (tests, graceful shutdown)."""
        with self._idle:
            return self._idle.wait_for(lambda: self._pending == 0, timeout=timeout)

    def close(self) -> None:
        self._executor.shutdown(wait=False, cancel_futures=True)

    def _verify_destination_ssrf(self, webhook_url: str) -> str:
        cleaned = validate_escalation_webhook_url(webhook_url)
        if not cleaned:
            raise EscalationNotificationError("escalation_webhook_url is empty")
        parsed = urlparse(cleaned)
        host = (parsed.hostname or "").strip().lower().rstrip(".")
        port = parsed.port or 443

        # Always run DNS SSRF check on real network requests (or when an explicit resolver is injected).
        if self._transport is None or self._dns_resolver is not None:
            resolver = self._dns_resolver or _default_resolve_ips
            try:
                resolved_ips = resolver(host, port)
            except OSError as exc:
                raise EscalationNotificationError(f"DNS resolution failed for {host!r}: {exc}") from exc
            if not resolved_ips:
                raise EscalationNotificationError(f"DNS returned no addresses for {host!r}")
            for raw_ip in resolved_ips:
                ip = ipaddress.ip_address(raw_ip)
                if not ip.is_global:
                    raise EscalationNotificationError(
                        f"Refusing outbound webhook to non-global IP {raw_ip} for host {host!r}"
                    )
        return cleaned

    def notify_escalation(
        self,
        *,
        webhook_url: str | None,
        tenant_id: str,
        engine_input: EngineInput,
        verdict: EligibilityVerdict,
        facts_source: FactsSource,
    ) -> bool:
        """Send an escalation notification if applicable; returns True on 2xx delivery."""
        if verdict.verdict != "ESCALATE_TO_HUMAN" or not webhook_url:
            return False
        try:
            tid = validate_tenant_id(tenant_id)
            safe_url = self._verify_destination_ssrf(webhook_url)
            if _is_slack_incoming_webhook(safe_url):
                payload = build_slack_escalation_payload(
                    tenant_id=tid,
                    engine_input=engine_input,
                    verdict=verdict,
                    facts_source=facts_source,
                )
                body_bytes = canonical_json(payload).encode("utf-8")
                headers = {
                    "Content-Type": "application/json; charset=utf-8",
                    "User-Agent": "RenewGate-Webhook/1.0.0",
                }
            else:
                payload = build_generic_escalation_event(
                    tenant_id=tid,
                    engine_input=engine_input,
                    verdict=verdict,
                    facts_source=facts_source,
                )
                body_bytes = canonical_json(payload).encode("utf-8")
                headers = {
                    "Content-Type": "application/json; charset=utf-8",
                    "User-Agent": "RenewGate-Webhook/1.0.0",
                    "X-RenewGate-Event": "decision.escalated",
                    "X-RenewGate-Tenant-Id": tid,
                    "X-RenewGate-Decision-Id": verdict.decision_id,
                }
                tenant_secret = self.signing_secret_for(tid)
                if tenant_secret:
                    headers["X-RenewGate-Signature"] = sign_webhook_body(body_bytes, tenant_secret)

            with httpx.Client(
                timeout=self._timeout,
                transport=self._transport,
                follow_redirects=False,
            ) as client:
                # Only the status matters: the response body is never read, so an endpoint
                # cannot hold the worker by trickling one.
                with client.stream("POST", safe_url, content=body_bytes, headers=headers) as resp:
                    status = resp.status_code

            if 200 <= status < 300:
                return True
            logger.warning(
                "Escalation webhook delivery for tenant=%s decision=%s returned HTTP %s",
                tid,
                verdict.decision_id,
                status,
            )
            return False
        except Exception as exc:
            logger.warning(
                "Escalation webhook delivery failed for tenant=%s decision=%s: %s",
                tenant_id,
                verdict.decision_id,
                exc,
            )
            return False
