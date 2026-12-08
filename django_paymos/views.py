"""Fail-closed Django webhook view for Paymos events."""

from __future__ import annotations

import json
import logging
from collections.abc import Callable
from typing import Any

from django.core.exceptions import RequestDataTooBig
from django.http import HttpRequest, HttpResponse, JsonResponse
from django.utils.decorators import method_decorator
from django.views import View
from django.views.decorators.csrf import csrf_exempt

from .client import PaymosConfigurationError
from .conf import get_webhook_settings
from .crypto import (
    MAX_UNIX_TIMESTAMP,
    MAX_WEBHOOK_TOLERANCE_SECONDS,
    MIN_WEBHOOK_TOLERANCE_SECONDS,
    PAYMOS_WEBHOOK_SIGNATURE_HEADER,
    verify_webhook_signature_detailed,
)
from .signals import paymos_webhook_received

logger = logging.getLogger(__name__)

_SERVER_MISCONFIG_REASONS = frozenset({"empty_secret", "invalid_secret", "invalid_tolerance", "invalid_timestamp"})
_MAX_CONTENT_LENGTH_SIGNIFICANT_DIGITS = 18


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-standard JSON constant not allowed: {token}")


def _error_response(code: str, message: str, status: int) -> JsonResponse:
    return JsonResponse({"error": {"code": code, "message": message}}, status=status)


def _server_config_error(log_reason: str) -> JsonResponse:
    logger.error("Paymos webhook endpoint misconfigured: %s", log_reason)
    return _error_response(
        "invalid_configuration",
        "Webhook endpoint is not properly configured.",
        status=500,
    )


def _get_header(request: HttpRequest, name: str) -> str | None:
    headers = getattr(request, "headers", None)
    if headers is not None:
        direct = headers.get(name)
        if direct is not None:
            return str(direct)
        target = name.lower()
        for key, value in headers.items():
            if str(key).lower() == target and value is not None:
                return str(value)
    meta = getattr(request, "META", None)
    if isinstance(meta, dict):
        meta_key = "HTTP_" + name.upper().replace("-", "_")
        if meta_key in meta and meta[meta_key] is not None:
            return str(meta[meta_key])
        if name.lower() == "content-length" and "CONTENT_LENGTH" in meta and meta["CONTENT_LENGTH"] is not None:
            return str(meta["CONTENT_LENGTH"])
    return None


@method_decorator(csrf_exempt, name="dispatch")
class PaymosWebhookView(View):
    """Receive, verify, parse, and dispatch signed Paymos webhooks.

    Enforcement order:
    1. ``POST`` only (all other HTTP methods receive ``405`` with ``Allow: POST``).
    2. Validate server-side webhook configuration (secret, tolerance, body size cap,
       clock) -> ``500 invalid_configuration`` without disclosing internal config details.
    3. Enforce ``MAX_WEBHOOK_BODY_BYTES`` cap (guarding against digit-limit DoS on
       ``Content-Length``) -> ``413``.
    4. Read exact raw ``request.body`` bytes and verify ``X-Webhook-Signature``
       HMAC-SHA256 fail-closed BEFORE any UTF-8 or JSON decoding -> ``401`` on client
       auth failures.
    5. Decode UTF-8 strictly (``errors="strict"``) -> ``400``.
    6. Parse strict JSON object (``dict``, catching ``RecursionError``) -> ``400`` on
       invalid JSON, arrays, ``null``, or primitives.
    7. Dispatch :data:`django_paymos.signals.paymos_webhook_received` and return
       ``200 {"received": true}`` (returning generic ``500`` without leaking secrets
       if a receiver raises).
    """

    http_method_names = ["post"]

    webhook_secret: str | None = None
    tolerance_seconds: int | None = None
    max_body_bytes: int | None = None
    now_seconds: int | Callable[[], int] | None = None

    def http_method_not_allowed(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        response = _error_response("method_not_allowed", "Only POST requests are accepted.", status=405)
        response["Allow"] = "POST"
        return response

    def post(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        need_secret = self.webhook_secret is None
        need_tolerance = self.tolerance_seconds is None
        need_max_bytes = self.max_body_bytes is None

        if need_secret or need_tolerance or need_max_bytes:
            try:
                cfg_secret, cfg_tolerance, cfg_max_bytes = get_webhook_settings(
                    need_secret=need_secret,
                    need_tolerance=need_tolerance,
                    need_max_body_bytes=need_max_bytes,
                )
            except PaymosConfigurationError:
                return _server_config_error("settings.PAYMOS webhook configuration is invalid")
        else:
            cfg_secret, cfg_tolerance, cfg_max_bytes = "", 0, 0

        secret = cfg_secret if need_secret else self.webhook_secret
        tolerance = cfg_tolerance if need_tolerance else self.tolerance_seconds
        max_bytes = cfg_max_bytes if need_max_bytes else self.max_body_bytes

        # Validate server configuration -> 500 without disclosing internal config state.
        if not isinstance(secret, str) or not secret.strip():
            return _server_config_error("webhook signing secret is missing or empty")
        try:
            secret.encode("utf-8")
        except UnicodeEncodeError:
            return _server_config_error("webhook signing secret is not valid UTF-8")

        if (
            isinstance(tolerance, bool)
            or not isinstance(tolerance, int)
            or tolerance < MIN_WEBHOOK_TOLERANCE_SECONDS
            or tolerance > MAX_WEBHOOK_TOLERANCE_SECONDS
        ):
            return _server_config_error("webhook tolerance_seconds is out of valid bounds")

        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 1:
            return _server_config_error("max_body_bytes must be a positive integer")

        resolved_now: int | None
        if callable(self.now_seconds):
            try:
                resolved_now = self.now_seconds()
            except Exception as exc:
                return _server_config_error(f"now_seconds callback raised {type(exc).__name__}")
        else:
            resolved_now = self.now_seconds

        if resolved_now is not None:
            if (
                isinstance(resolved_now, bool)
                or not isinstance(resolved_now, int)
                or resolved_now < 1
                or resolved_now > MAX_UNIX_TIMESTAMP
            ):
                return _server_config_error("now_seconds resolved to an invalid timestamp")

        # Reject oversized Content-Length before reading request.body (guarded against int() digit-limit DoS).
        content_length_raw = _get_header(request, "Content-Length")
        if content_length_raw is not None:
            stripped_len = content_length_raw.strip()
            if stripped_len.isascii() and stripped_len.isdigit():
                significant = stripped_len.lstrip("0") or "0"
                if len(significant) > _MAX_CONTENT_LENGTH_SIGNIFICANT_DIGITS:
                    return _error_response(
                        "payload_too_large",
                        "Webhook request body exceeds maximum allowed size.",
                        status=413,
                    )
                try:
                    content_length = int(significant)
                except ValueError:
                    return _error_response(
                        "payload_too_large",
                        "Webhook request body exceeds maximum allowed size.",
                        status=413,
                    )
                if content_length > max_bytes:
                    return _error_response(
                        "payload_too_large",
                        "Webhook request body exceeds maximum allowed size.",
                        status=413,
                    )

        try:
            raw_body = request.body
        except RequestDataTooBig:
            return _error_response(
                "payload_too_large",
                "Webhook request body exceeds maximum allowed size.",
                status=413,
            )

        if not isinstance(raw_body, (bytes, bytearray, memoryview)):
            return _error_response("invalid_body", "Webhook request body must be raw bytes.", status=400)

        raw_bytes = bytes(raw_body)
        if len(raw_bytes) > max_bytes:
            return _error_response(
                "payload_too_large",
                "Webhook request body exceeds maximum allowed size.",
                status=413,
            )

        signature_header = _get_header(request, PAYMOS_WEBHOOK_SIGNATURE_HEADER)
        verification = verify_webhook_signature_detailed(
            raw_bytes,
            signature_header,
            secret,
            tolerance_seconds=tolerance,
            now_seconds=resolved_now,
        )
        if not verification.valid:
            if verification.reason in _SERVER_MISCONFIG_REASONS:
                return _server_config_error(f"verification rejected config ({verification.reason})")
            return _error_response(
                verification.reason or "signature_mismatch",
                verification.message or "Webhook signature verification failed.",
                status=401,
            )

        try:
            body_text = raw_bytes.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            return _error_response("invalid_utf8", "Webhook body must be valid UTF-8.", status=400)

        json_text = body_text[1:] if body_text.startswith("\ufeff") else body_text
        try:
            event = json.loads(json_text, parse_constant=_reject_json_constant)
        except (json.JSONDecodeError, ValueError, RecursionError):
            return _error_response("invalid_json", "Webhook body must be valid JSON.", status=400)

        if not isinstance(event, dict):
            return _error_response("invalid_payload", "Webhook payload must be a JSON object.", status=400)

        raw_event_id = event.get("event_id")
        raw_event_type = event.get("event_type")
        event_id = raw_event_id if isinstance(raw_event_id, str) else None
        event_type = raw_event_type if isinstance(raw_event_type, str) else None

        try:
            paymos_webhook_received.send(
                sender=self.__class__,
                event=event,
                event_id=event_id,
                event_type=event_type,
                raw_body=raw_bytes,
                request=request,
            )
        except Exception as exc:
            # Never leak secrets, headers, or raw receiver tracebacks in HTTP responses.
            logger.error(
                "Paymos webhook signal receiver raised %s for event_type=%s",
                type(exc).__name__,
                event_type or "unknown",
            )
            return _error_response(
                "webhook_handler_error",
                "Webhook processing failed.",
                status=500,
            )

        return JsonResponse({"received": True}, status=200)


paymos_webhook_view = csrf_exempt(PaymosWebhookView.as_view())
