"""Official Paymos custodial crypto payment integration for Django 4.2 and 5.x."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from ._version import __version__
from .client import (
    MAX_RESPONSE_BYTES,
    PAYMOS_ACCEPTED_ASSETS,
    PAYMOS_DEFAULT_BASE_URL,
    PAYMOS_DEPOSIT_NETWORKS,
    PAYMOS_GOLD_BACKED_ASSETS,
    PAYMOS_INVOICE_STATUSES,
    PAYMOS_REFUND_MODES,
    PAYMOS_STABLECOINS,
    PAYMOS_USER_AGENT,
    PAYMOS_WITHDRAWAL_NETWORKS,
    HttpResponse,
    PaymosApiError,
    PaymosClient,
    PaymosConfigurationError,
    PaymosError,
    is_accepted_crypto_asset,
    is_valid_base_url,
    is_valid_decimal_amount,
    is_valid_non_negative_decimal_amount,
    normalize_base_url,
    parse_problem_details,
)
from .crypto import (
    DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    MAX_UNIX_TIMESTAMP,
    MAX_WEBHOOK_TOLERANCE_SECONDS,
    MIN_WEBHOOK_TOLERANCE_SECONDS,
    PAYMOS_TIMESTAMP_HEADER,
    PAYMOS_WEBHOOK_SIGNATURE_HEADER,
    ParsedWebhookHeader,
    SignedRequest,
    WebhookVerificationResult,
    build_webhook_signature_header,
    canonicalize_query,
    encode_path_segment,
    parse_webhook_signature_header,
    sha256_hex,
    sign_request,
    sign_webhook_payload,
    utf16_len,
    verify_webhook_signature,
    verify_webhook_signature_detailed,
)

if TYPE_CHECKING:
    from .apps import PaymosConfig
    from .conf import PaymosSettings, get_settings
    from .signals import paymos_webhook_received
    from .views import PaymosWebhookView, paymos_webhook_view

__all__ = [
    "__version__",
    "DEFAULT_WEBHOOK_TOLERANCE_SECONDS",
    "MAX_RESPONSE_BYTES",
    "MAX_UNIX_TIMESTAMP",
    "MAX_WEBHOOK_TOLERANCE_SECONDS",
    "MIN_WEBHOOK_TOLERANCE_SECONDS",
    "PAYMOS_ACCEPTED_ASSETS",
    "PAYMOS_DEFAULT_BASE_URL",
    "PAYMOS_DEPOSIT_NETWORKS",
    "PAYMOS_GOLD_BACKED_ASSETS",
    "PAYMOS_INVOICE_STATUSES",
    "PAYMOS_REFUND_MODES",
    "PAYMOS_STABLECOINS",
    "PAYMOS_TIMESTAMP_HEADER",
    "PAYMOS_USER_AGENT",
    "PAYMOS_WEBHOOK_SIGNATURE_HEADER",
    "PAYMOS_WITHDRAWAL_NETWORKS",
    "HttpResponse",
    "ParsedWebhookHeader",
    "PaymosApiError",
    "PaymosClient",
    "PaymosConfig",
    "PaymosConfigurationError",
    "PaymosError",
    "PaymosSettings",
    "PaymosWebhookView",
    "SignedRequest",
    "WebhookVerificationResult",
    "build_webhook_signature_header",
    "canonicalize_query",
    "encode_path_segment",
    "get_settings",
    "is_accepted_crypto_asset",
    "is_valid_base_url",
    "is_valid_decimal_amount",
    "is_valid_non_negative_decimal_amount",
    "normalize_base_url",
    "parse_problem_details",
    "parse_webhook_signature_header",
    "paymos_webhook_received",
    "paymos_webhook_view",
    "sha256_hex",
    "sign_request",
    "sign_webhook_payload",
    "utf16_len",
    "verify_webhook_signature",
    "verify_webhook_signature_detailed",
]

_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    "PaymosConfig": (".apps", "PaymosConfig"),
    "PaymosSettings": (".conf", "PaymosSettings"),
    "get_settings": (".conf", "get_settings"),
    "paymos_webhook_received": (".signals", "paymos_webhook_received"),
    "PaymosWebhookView": (".views", "PaymosWebhookView"),
    "paymos_webhook_view": (".views", "paymos_webhook_view"),
}


def __getattr__(name: str) -> Any:
    target = _LAZY_EXPORTS.get(name)
    if target is not None:
        from importlib import import_module

        module = import_module(target[0], __name__)
        return getattr(module, target[1])
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
