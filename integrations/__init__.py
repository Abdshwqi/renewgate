"""External billing & helpdesk integrations (fail-closed)."""

from integrations.helpdesk import (
    HelpdeskActionResponse,
    HelpdeskEvaluateRequest,
    build_helpdesk_response,
)
from integrations.notifications import (
    EscalationNotificationError,
    EscalationNotifier,
    build_generic_escalation_event,
    build_slack_escalation_payload,
    sign_webhook_body,
    verify_escalation_webhook_signature,
)
from integrations.stripe_gateway import (
    HttpStripeGateway,
    StripeBillingContext,
    StripeGateway,
    StripeGatewayError,
    StripeRefundResult,
    StripeRequestRejected,
    StripeWebhookError,
    verify_stripe_webhook,
)

__all__ = [
    "EscalationNotificationError",
    "EscalationNotifier",
    "HelpdeskActionResponse",
    "HelpdeskEvaluateRequest",
    "HttpStripeGateway",
    "StripeBillingContext",
    "StripeGateway",
    "StripeGatewayError",
    "StripeRefundResult",
    "StripeRequestRejected",
    "StripeWebhookError",
    "build_generic_escalation_event",
    "build_helpdesk_response",
    "build_slack_escalation_payload",
    "sign_webhook_body",
    "verify_escalation_webhook_signature",
    "verify_stripe_webhook",
]
