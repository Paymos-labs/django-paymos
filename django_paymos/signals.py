from __future__ import annotations

from django.dispatch import Signal

# Dispatched after a Paymos webhook signature and JSON object body are verified.
# Signal keyword arguments:
#   event: dict[str, Any]      - Parsed webhook JSON object
#   event_id: str | None       - Top-level event_id string if present
#   event_type: str | None     - Top-level event_type string if present
#   raw_body: bytes            - Exact raw request body bytes verified by HMAC
#   request: HttpRequest       - Django HttpRequest instance
paymos_webhook_received = Signal()
