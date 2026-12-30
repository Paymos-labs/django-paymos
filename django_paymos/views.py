"""Fail-closed Django webhook view for Paymos events."""

from __future__ import annotations

import json
import logging
from collections.abc import Callable, Sequence
from typing import Any

from django.core.exceptions import RequestDataTooBig
from django.http import HttpRequest, HttpResponse, JsonResponse
from django.utils.decorators import method_decorator
from django.views import View
from django.views.decorators.csrf import csrf_exempt

from .client import PaymosConfigurationError
from .conf import get_webhook_api_key, get_webhook_settings
from .crypto import (
    MAX_UNIX_TIMESTAMP,
    MAX_WEBHOOK_TOLERANCE_SECONDS,
    MIN_WEBHOOK_TOLERANCE_SECONDS,
    PAYMOS_WEBHOOK_SIGNATURE_HEADER,
    WebhookEnvironmentMismatchError,
    WebhookVerificationResult,
    verify_webhook_environment_parity,
    verify_webhook_signature_detailed,
)
from .signals import paymos_webhook_received

logger = logging.getLogger(__name__)

HTTP_TITLES: dict[int, str] = {
    400: "Bad Request",
    401: "Unauthorized",
    403: "Forbidden",
    404: "Not Found",
    405: "Method Not Allowed",
    413: "Payload Too Large",
    415: "Unsupported Media Type",
    422: "Unprocessable Content",
    429: "Too Many Requests",
    500: "Internal Server Error",
    502: "Bad Gateway",
    503: "Service Unavailable",
}

_SERVER_MISCONFIG_REASONS = frozenset({"empty_secret", "invalid_secret", "invalid_tolerance", "invalid_timestamp"})
_MAX_CONTENT_LENGTH_SIGNIFICANT_DIGITS = 18


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-standard JSON constant not allowed: {token}")


def _error_response(code: str, detail: str, status: int) -> JsonResponse:
    response = JsonResponse(
        {
            "type": f"https://paymos.io/docs/errors/codes#{code}",
            "title": HTTP_TITLES.get(status, "Error"),
            "status": status,
            "detail": detail,
            "code": code,
        },
        status=status,
        content_type="application/problem+json; charset=utf-8",
    )
    response["X-Content-Type-Options"] = "nosniff"
    response["Cache-Control"] = "no-store"
    return response


def _invalid_signature_response() -> JsonResponse:
    return _error_response(
        "invalid_signature",
        "Invalid webhook signature.",
        status=401,
    )


def _server_config_error(log_reason: str) -> JsonResponse:
    logger.error("Paymos webhook endpoint misconfigured: %s", log_reason)
    return _invalid_signature_response()


def _log_if_server_misconfig(result: WebhookVerificationResult) -> None:
    reason = result.reason if isinstance(result.reason, str) else ""
    if reason in _SERVER_MISCONFIG_REASONS:
        logger.error(
            "Paymos webhook endpoint misconfigured: verification rejected config (%s)",
            reason,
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

    All error responses use RFC 9457 Problem Details
    (``application/problem+json; charset=utf-8``) with ``X-Content-Type-Options: nosniff``,
    ``Cache-Control: no-store``, and static safe details without disclosing internal
    configuration or exception details.

    Enforcement order:
    1. ``POST`` only (all other HTTP methods receive ``405`` with ``Allow: POST``).
    2. Validate ``MAX_WEBHOOK_BODY_BYTES`` cap (guarding against digit-limit DoS on
       ``Content-Length``) -> ``413`` (invalid cap logs server-side and fails closed
       with uniform ``401 invalid_signature``).
    3. Validate server-side webhook configuration (secret, tolerance, clock) and
       verify ``X-Webhook-Signature`` HMAC-SHA256 over exact raw ``request.body``
       bytes fail-closed BEFORE any UTF-8 or JSON decoding -> server misconfigurations
       are logged via ``logger.error(...)`` only, and ALL server misconfigurations and
       signature verification failures return a uniform ``401 invalid_signature``
       response (eliminating both configuration disclosure and config-presence oracles).
    4. Decode UTF-8 strictly (``errors="strict"``) -> ``400``.
    5. Parse strict JSON object (``dict``, catching ``RecursionError``) -> ``400`` on
       invalid JSON, arrays, ``null``, or primitives.
    6. Dispatch :data:`django_paymos.signals.paymos_webhook_received` and return
       ``200 {"received": true}`` (returning generic ``500`` without leaking secrets
       if a receiver raises).
    """

    http_method_names = ["post"]

    webhook_secret: str | Sequence[str] | None = None
    api_key: str | None = None
    tolerance_seconds: int | None = None
    max_body_bytes: int | None = None
    now_seconds: int | Callable[[], int] | None = None

    def http_method_not_allowed(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        response = _error_response("method_not_allowed", "Only POST requests are accepted.", status=405)
        response["Allow"] = "POST"
        return response

    def post(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        need_secret = self.webhook_secret is None
        need_api_key = self.api_key is None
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

        if need_api_key:
            try:
                cfg_api_key = get_webhook_api_key()
            except PaymosConfigurationError:
                return _server_config_error("settings.PAYMOS API_KEY configuration is invalid")
        else:
            cfg_api_key = ""

        secret = cfg_secret if need_secret else self.webhook_secret
        resolved_api_key = cfg_api_key if need_api_key else self.api_key
        tolerance = cfg_tolerance if need_tolerance else self.tolerance_seconds
        max_bytes = cfg_max_bytes if need_max_bytes else self.max_body_bytes

        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 1:
            return _server_config_error("max_body_bytes must be a positive integer")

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

        raw_bytes: bytes | None = None
        if isinstance(raw_body, (bytes, bytearray, memoryview)):
            raw_bytes = bytes(raw_body)
            if len(raw_bytes) > max_bytes:
                return _error_response(
                    "payload_too_large",
                    "Webhook request body exceeds maximum allowed size.",
                    status=413,
                )

        # Validate server configuration -> log server-side only and fail closed with uniform 401.
        secret_candidates: list[str]
        if isinstance(secret, str):
            if not secret.strip():
                return _server_config_error("webhook signing secret is missing or empty")
            try:
                secret.encode("utf-8")
            except UnicodeEncodeError:
                return _server_config_error("webhook signing secret is not valid UTF-8")
            secret_candidates = [secret]
        elif isinstance(secret, Sequence) and not isinstance(secret, (bytes, bytearray)) and len(secret) > 0:
            secret_candidates = []
            for candidate in secret:
                if not isinstance(candidate, str) or not candidate.strip():
                    return _server_config_error("webhook signing secret list contains an empty or invalid entry")
                try:
                    candidate.encode("utf-8")
                except UnicodeEncodeError:
                    return _server_config_error("webhook signing secret is not valid UTF-8")
                secret_candidates.append(candidate)
        else:
            return _server_config_error("webhook signing secret is missing or empty")

        if resolved_api_key is not None and not isinstance(resolved_api_key, str):
            return _server_config_error("webhook api_key override must be a string or None")

        if (
            isinstance(tolerance, bool)
            or not isinstance(tolerance, int)
            or tolerance < MIN_WEBHOOK_TOLERANCE_SECONDS
            or tolerance > MAX_WEBHOOK_TOLERANCE_SECONDS
        ):
            return _server_config_error("webhook tolerance_seconds is out of valid bounds")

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

        if raw_bytes is None:
            return _error_response("invalid_body", "Webhook request body must be raw bytes.", status=400)

        signature_header = _get_header(request, PAYMOS_WEBHOOK_SIGNATURE_HEADER)
        matched_secret: str | None = None
        if len(secret_candidates) == 1:
            verification = verify_webhook_signature_detailed(
                raw_bytes,
                signature_header,
                secret_candidates[0],
                tolerance_seconds=tolerance,
                now_seconds=resolved_now,
            )
            if verification.valid:
                matched_secret = secret_candidates[0]
        else:
            matched_result: WebhookVerificationResult | None = None
            last_failure: WebhookVerificationResult | None = None
            for candidate in secret_candidates:
                candidate_res = verify_webhook_signature_detailed(
                    raw_bytes,
                    signature_header,
                    candidate,
                    tolerance_seconds=tolerance,
                    now_seconds=resolved_now,
                )
                if candidate_res.valid and matched_result is None:
                    matched_result = candidate_res
                    matched_secret = candidate
                elif not candidate_res.valid:
                    last_failure = candidate_res
            verification = matched_result if matched_result is not None else last_failure  # type: ignore[assignment]

        if not verification.valid:
            _log_if_server_misconfig(verification)
            return _invalid_signature_response()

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

        try:
            verify_webhook_environment_parity(
                event,
                api_key=resolved_api_key,
                webhook_secret=matched_secret,
            )
        except WebhookEnvironmentMismatchError:
            logger.warning("Paymos webhook rejected due to environment mismatch.")
            return _error_response(
                "environment_mismatch",
                "Webhook event environment does not match configured Paymos credentials.",
                status=403,
            )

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
