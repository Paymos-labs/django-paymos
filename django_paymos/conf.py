"""Django settings accessor for django-paymos (reads ``settings.PAYMOS``)."""

from __future__ import annotations

import math
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from django.conf import settings as django_settings

from .client import (
    DEFAULT_TIMEOUT_SECONDS,
    PAYMOS_DEFAULT_BASE_URL,
    PaymosConfigurationError,
)
from .crypto import (
    DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    MAX_WEBHOOK_TOLERANCE_SECONDS,
    MIN_WEBHOOK_TOLERANCE_SECONDS,
    WebhookEnvironmentMismatchError,
    resolve_expected_webhook_is_test,
)

DEFAULT_MAX_WEBHOOK_BODY_BYTES = 1_048_576  # 1 MiB


@dataclass(frozen=True)
class PaymosSettings:
    """Resolved ``settings.PAYMOS`` configuration."""

    api_key: str = ""
    api_secret: str = ""
    project_id: str = ""
    webhook_secret: str = ""
    base_url: str = PAYMOS_DEFAULT_BASE_URL
    webhook_tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS
    max_webhook_body_bytes: int = DEFAULT_MAX_WEBHOOK_BODY_BYTES


def _get_raw_paymos_mapping() -> Mapping[str, Any]:
    raw = getattr(django_settings, "PAYMOS", None)
    if raw is None:
        return {}
    if not isinstance(raw, Mapping):
        raise PaymosConfigurationError("settings.PAYMOS must be a dictionary mapping.")
    return raw


def _read_optional_str(raw: Mapping[str, Any], key: str, default: str = "") -> str:
    value = raw.get(key)
    if value is None:
        return default
    if not isinstance(value, str):
        raise PaymosConfigurationError(f"settings.PAYMOS['{key}'] must be a string.")
    return value


def _read_int(
    raw: Mapping[str, Any],
    key: str,
    default: int,
    *,
    min_value: int,
    max_value: int | None = None,
) -> int:
    value = raw.get(key)
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int):
        raise PaymosConfigurationError(f"settings.PAYMOS['{key}'] must be an integer.")
    if value < min_value or (max_value is not None and value > max_value):
        if max_value is not None:
            raise PaymosConfigurationError(
                f"settings.PAYMOS['{key}'] must be between {min_value} and {max_value}."
            )
        raise PaymosConfigurationError(f"settings.PAYMOS['{key}'] must be >= {min_value}.")
    return value


def _read_positive_float(raw: Mapping[str, Any], key: str, default: float) -> float:
    value = raw.get(key)
    if value is None:
        return default
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        or value <= 0
    ):
        raise PaymosConfigurationError(f"settings.PAYMOS['{key}'] must be a positive finite number.")
    return float(value)


def validate_credential_environment_parity(api_key: str, webhook_secret: str) -> bool | None:
    """Validate that configured ``API_KEY`` and ``WEBHOOK_SECRET`` do not declare conflicting environments.

    Returns the resolved expected ``is_test`` boolean (or ``None`` when neither credential
    declares an explicit environment), or raises :class:`PaymosConfigurationError` on mismatch.
    """
    try:
        return resolve_expected_webhook_is_test(
            api_key=api_key,
            webhook_secret=webhook_secret,
        )
    except WebhookEnvironmentMismatchError as exc:
        raise PaymosConfigurationError(
            "settings.PAYMOS['WEBHOOK_SECRET'] environment prefix conflicts with settings.PAYMOS['API_KEY']."
        ) from exc


def get_webhook_api_key() -> str:
    """Read only ``API_KEY`` from ``settings.PAYMOS`` without validating unrelated client keys."""
    raw = _get_raw_paymos_mapping()
    return _read_optional_str(raw, "API_KEY", "")


def get_webhook_settings(
    *,
    need_secret: bool = True,
    need_tolerance: bool = True,
    need_max_body_bytes: bool = True,
) -> tuple[str, int, int]:
    """Read only the webhook-related keys requested from ``settings.PAYMOS``.

    Avoids failing webhook delivery if an unrelated client-only setting (such as
    ``TIMEOUT_SECONDS``) is misconfigured when webhook view overrides are supplied.
    """
    raw = _get_raw_paymos_mapping()
    secret = _read_optional_str(raw, "WEBHOOK_SECRET", "") if need_secret else ""
    tolerance = (
        _read_int(
            raw,
            "WEBHOOK_TOLERANCE_SECONDS",
            DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
            min_value=MIN_WEBHOOK_TOLERANCE_SECONDS,
            max_value=MAX_WEBHOOK_TOLERANCE_SECONDS,
        )
        if need_tolerance
        else DEFAULT_WEBHOOK_TOLERANCE_SECONDS
    )
    max_bytes = (
        _read_int(
            raw,
            "MAX_WEBHOOK_BODY_BYTES",
            DEFAULT_MAX_WEBHOOK_BODY_BYTES,
            min_value=1,
        )
        if need_max_body_bytes
        else DEFAULT_MAX_WEBHOOK_BODY_BYTES
    )
    return secret, tolerance, max_bytes


def get_settings() -> PaymosSettings:
    """Read and validate the ``PAYMOS`` dictionary from ``django.conf.settings``.

    Reads dynamically on every call so Django's ``@override_settings(PAYMOS={...})``
    works immediately in tests.
    """
    raw = _get_raw_paymos_mapping()

    base_url_raw = _read_optional_str(raw, "BASE_URL", PAYMOS_DEFAULT_BASE_URL)
    base_url = base_url_raw if base_url_raw.strip() else PAYMOS_DEFAULT_BASE_URL

    api_key = _read_optional_str(raw, "API_KEY", "")
    webhook_secret = _read_optional_str(raw, "WEBHOOK_SECRET", "")
    validate_credential_environment_parity(api_key, webhook_secret)

    return PaymosSettings(
        api_key=api_key,
        api_secret=_read_optional_str(raw, "API_SECRET", ""),
        project_id=_read_optional_str(raw, "PROJECT_ID", ""),
        webhook_secret=webhook_secret,
        base_url=base_url,
        webhook_tolerance_seconds=_read_int(
            raw,
            "WEBHOOK_TOLERANCE_SECONDS",
            DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
            min_value=MIN_WEBHOOK_TOLERANCE_SECONDS,
            max_value=MAX_WEBHOOK_TOLERANCE_SECONDS,
        ),
        timeout_seconds=_read_positive_float(raw, "TIMEOUT_SECONDS", DEFAULT_TIMEOUT_SECONDS),
        max_webhook_body_bytes=_read_int(
            raw,
            "MAX_WEBHOOK_BODY_BYTES",
            DEFAULT_MAX_WEBHOOK_BODY_BYTES,
            min_value=1,
        ),
    )
