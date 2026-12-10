"""External billing & helpdesk integrations (fail-closed)."""

from integrations.helpdesk import (
    HelpdeskActionResponse,
    HelpdeskEvaluateRequest,
    build_helpdesk_response,
)
from integrations.stripe_gateway import (
    HttpStripeGateway,
    StripeBillingContext,
    StripeGateway,
    StripeGatewayError,
    StripeRefundResult,
    StripeWebhookError,
    verify_stripe_webhook,
)

__all__ = [
    "HelpdeskActionResponse",
    "HelpdeskEvaluateRequest",
    "HttpStripeGateway",
    "StripeBillingContext",
    "StripeGateway",
    "StripeGatewayError",
    "StripeRefundResult",
    "StripeWebhookError",
    "build_helpdesk_response",
    "verify_stripe_webhook",
]
