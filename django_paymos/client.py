"""Zero-dependency Paymos Merchant API client for Django 4.2 and 5.x.

Uses only the Python 3.10+ standard library (``urllib.request``, ``ssl``, ``json``,
``ipaddress``) with strict anti-SSRF base URL validation, canonical HMAC-SHA256
request signing, RFC 9457 Problem Details error parsing, and safe retries.
"""

from __future__ import annotations

import ipaddress
import json
import math
import re
import ssl
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from http.client import HTTPException, HTTPMessage
from typing import IO, Any, Protocol
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, Request, build_opener

from ._version import __version__
from .crypto import (
    PAYMOS_TIMESTAMP_HEADER,
    _validate_api_key,
    _validate_api_secret,
    canonicalize_query,
    encode_path_segment,
    sign_request,
    utf16_len,
    validate_request_path,
)

PAYMOS_DEFAULT_BASE_URL = "https://api.paymos.io"
PAYMOS_USER_AGENT = f"paymos-django/{__version__}"
DEFAULT_TIMEOUT_SECONDS = 30.0
DEFAULT_MAX_RETRIES = 2
DEFAULT_BASE_DELAY_SECONDS = 0.150
MAX_RETRY_DELAY_SECONDS = 30.0
MAX_RESPONSE_BYTES = 10 * 1024 * 1024  # 10 MiB

_MAX_INT32 = 2_147_483_647
_MAX_CLIENT_ID_UTF16 = 200
_MAX_PRODUCT_TITLE_SCALARS = 200
_MAX_PRODUCT_DESCRIPTION_SCALARS = 2000

# Accepted stablecoins (4). XAUT is gold-backed and listed separately.
PAYMOS_STABLECOINS: tuple[str, ...] = ("USDT", "USDC", "USD1", "DAI")

# Accepted gold-backed asset (1).
PAYMOS_GOLD_BACKED_ASSETS: tuple[str, ...] = ("XAUT",)

# All 5 accepted crypto assets (4 stablecoins + 1 gold-backed asset).
PAYMOS_ACCEPTED_ASSETS: tuple[str, ...] = PAYMOS_STABLECOINS + PAYMOS_GOLD_BACKED_ASSETS

# All 13 mainnet networks supported for deposits.
PAYMOS_DEPOSIT_NETWORKS: tuple[str, ...] = (
    "TRC20",
    "ERC20",
    "BEP20",
    "POLYGON",
    "ARBITRUM",
    "OPTIMISM",
    "BASE",
    "TON",
    "AVAX",
    "SOL",
    "NEAR",
    "PLASMA",
    "SUI",
)

# All 11 mainnet networks supported for withdrawals (NEAR and SUI are deposit-only).
PAYMOS_WITHDRAWAL_NETWORKS: tuple[str, ...] = (
    "TRC20",
    "ERC20",
    "BEP20",
    "POLYGON",
    "ARBITRUM",
    "OPTIMISM",
    "BASE",
    "TON",
    "AVAX",
    "SOL",
    "PLASMA",
)

PAYMOS_INVOICE_STATUSES: tuple[str, ...] = (
    "awaiting_client",
    "awaiting_payment",
    "confirming",
    "underpaid_waiting",
    "paid",
    "paid_over",
    "underpaid",
    "expired",
    "cancelled",
)

PAYMOS_REFUND_MODES: tuple[str, ...] = ("full", "overpayment")

_ACCEPTED_ASSET_SET = frozenset(PAYMOS_ACCEPTED_ASSETS)
_INVOICE_STATUS_SET = frozenset(PAYMOS_INVOICE_STATUSES)
_REFUND_MODE_SET = frozenset(PAYMOS_REFUND_MODES)

_NON_NEGATIVE_DECIMAL_RE = re.compile(r"^(?:0|[1-9]\d{0,19})(?:\.\d{1,18})?$", re.ASCII)
_POSITIVE_DIGIT_RE = re.compile(r"[1-9]", re.ASCII)
_URL_FORBIDDEN_RAW_RE = re.compile(r"[\x00-\x1f\x7f\s\\?#]")
_HTTPS_PREFIX_RE = re.compile(r"^https://", re.IGNORECASE | re.ASCII)
_BRACKETED_AUTHORITY_RE = re.compile(r"^\[([^\[\]]+)\](?::(\d{1,5}))?$", re.ASCII)
_UNBRACKETED_AUTHORITY_RE = re.compile(r"^([^:\[\]]+)(?::(\d{1,5}))?$", re.ASCII)
_CANONICAL_PORT_RE = re.compile(r"^[1-9]\d{0,4}$", re.ASCII)
_CANONICAL_OCTET_RE = re.compile(r"^(?:0|[1-9]\d{0,2})$", re.ASCII)
_DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$", re.ASCII)
_ALPHA_TLD_RE = re.compile(r"^[a-z]{2,63}$", re.ASCII)
_PUNYCODE_TLD_RE = re.compile(r"^xn--[a-z0-9](?:[a-z0-9-]{0,57}[a-z0-9])?$", re.ASCII)
_ASCII_METHOD_RE = re.compile(r"^[A-Za-z]+$", re.ASCII)
_CONTROL_OR_C1_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")

_BLOCKED_HOSTNAMES = frozenset({"localhost", "ip6-localhost", "ip6-loopback"})
_BLOCKED_HOSTNAME_SUFFIXES = (
    ".localhost",
    ".local",
    ".internal",
    ".home.arpa",
    ".localdomain",
    ".lan",
    ".arpa",
)

_RESTRICTED_IPV4_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("0.0.0.0/8"),  # RFC 1122 "this network"
    ipaddress.IPv4Network("10.0.0.0/8"),  # RFC 1918 private
    ipaddress.IPv4Network("100.64.0.0/10"),  # RFC 6598 CGNAT
    ipaddress.IPv4Network("127.0.0.0/8"),  # RFC 1122 loopback
    ipaddress.IPv4Network("169.254.0.0/16"),  # RFC 3927 link-local / cloud metadata
    ipaddress.IPv4Network("172.16.0.0/12"),  # RFC 1918 private
    ipaddress.IPv4Network("192.0.0.0/24"),  # RFC 6890 IETF protocol assignments
    ipaddress.IPv4Network("192.0.2.0/24"),  # RFC 5737 TEST-NET-1
    ipaddress.IPv4Network("192.88.99.0/24"),  # RFC 7526 6to4 relay anycast
    ipaddress.IPv4Network("192.168.0.0/16"),  # RFC 1918 private
    ipaddress.IPv4Network("198.18.0.0/15"),  # RFC 2544 benchmarking
    ipaddress.IPv4Network("198.51.100.0/24"),  # RFC 5737 TEST-NET-2
    ipaddress.IPv4Network("203.0.113.0/24"),  # RFC 5737 TEST-NET-3
    ipaddress.IPv4Network("224.0.0.0/4"),  # Multicast
    ipaddress.IPv4Network("240.0.0.0/4"),  # Reserved + 255.255.255.255
)

_IPV6_GLOBAL_UNICAST = ipaddress.IPv6Network("2000::/3")
_RESTRICTED_GLOBAL_IPV6_NETWORKS: tuple[ipaddress.IPv6Network, ...] = (
    ipaddress.IPv6Network("2001::/23"),  # IETF protocol assignments (Teredo, benchmarking, ORCHID/v2)
    ipaddress.IPv6Network("2001:db8::/32"),  # RFC 3849 documentation
    ipaddress.IPv6Network("2002::/16"),  # 6to4 (unconditionally rejected)
    ipaddress.IPv6Network("3fff::/20"),  # RFC 9637 documentation
)


class PaymosError(Exception):
    """Base exception for all django-paymos errors."""


class PaymosConfigurationError(PaymosError):
    """Raised when credentials, base URL, settings, or call parameters are invalid."""


def parse_problem_details(raw_body: str, status: int | None = None) -> dict[str, Any] | None:
    """Parse RFC 9457 / RFC 7807 Paymos Problem Details without mutating nested codes."""
    if not isinstance(raw_body, str) or not raw_body.strip():
        return None
    try:
        parsed = json.loads(raw_body)
    except (json.JSONDecodeError, ValueError, RecursionError):
        return None
    if not isinstance(parsed, dict):
        return None

    parsed_status = parsed.get("status")
    if status is not None and parsed_status is not None:
        if isinstance(parsed_status, bool) or not isinstance(parsed_status, int) or parsed_status != status:
            return None

    has_marker = any(
        isinstance(parsed.get(k), str) for k in ("type", "title", "detail", "code")
    ) or isinstance(parsed.get("errors"), list)
    if not has_marker:
        return None

    raw_errors = parsed.get("errors")
    errors: list[dict[str, Any]] = (
        [dict(item) for item in raw_errors if isinstance(item, dict)] if isinstance(raw_errors, list) else []
    )
    raw_field = parsed.get("field")
    result: dict[str, Any] = {
        "type": str(parsed["type"]) if isinstance(parsed.get("type"), str) else None,
        "title": str(parsed["title"]) if isinstance(parsed.get("title"), str) else None,
        "status": parsed_status if isinstance(parsed_status, int) and not isinstance(parsed_status, bool) else status,
        "detail": str(parsed["detail"]) if isinstance(parsed.get("detail"), str) else None,
        "code": str(parsed["code"]) if isinstance(parsed.get("code"), str) else None,
        "field": str(raw_field) if isinstance(raw_field, str) else None,
        "errors": errors,
    }
    if isinstance(parsed.get("trace_id"), str):
        result["trace_id"] = parsed["trace_id"]
    return result


def _parse_retry_after_seconds(headers: Mapping[str, str]) -> float | None:
    value: str | None = None
    for key, raw in headers.items():
        if key.lower() == "retry-after":
            value = str(raw).strip()
            break
    if not value:
        return None
    if value.isascii() and value.isdigit():
        significant = value.lstrip("0") or "0"
        if len(significant) > 10:
            return MAX_RETRY_DELAY_SECONDS
        try:
            return float(int(significant))
        except (ValueError, OverflowError):
            return None
    try:
        dt = parsedate_to_datetime(value)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return max(0.0, (dt - datetime.now(timezone.utc)).total_seconds())
    except (TypeError, ValueError, OverflowError):
        return None


class PaymosApiError(PaymosError):
    """Represents a non-2xx HTTP response returned by the Paymos Merchant API."""

    def __init__(self, status: int, raw_body: str, headers: Mapping[str, str] | None = None) -> None:
        self.status = status
        self.raw_body = raw_body
        self.headers = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
        self.problem = parse_problem_details(raw_body, status=status)

        self.code: str | None = self.problem.get("code") if self.problem else None
        self.field: str | None = self.problem.get("field") if self.problem else None
        self.title: str | None = self.problem.get("title") if self.problem else None
        self.detail: str | None = self.problem.get("detail") if self.problem else None
        self.trace_id: str | None = self.problem.get("trace_id") if self.problem else None
        self.errors: tuple[dict[str, Any], ...] = (
            tuple(self.problem.get("errors", [])) if self.problem else ()
        )

        summary = self.detail or self.title or self.code or f"HTTP {status}"
        message = f"Paymos API {status}"
        if self.code:
            message += f" ({self.code})"
        message += f": {summary}"
        super().__init__(message)

    @property
    def retry_after_seconds(self) -> int | None:
        seconds = _parse_retry_after_seconds(self.headers)
        return None if seconds is None else math.ceil(seconds)


@dataclass(frozen=True)
class HttpResponse:
    """Transport-level HTTP response."""

    status: int
    body: str
    headers: Mapping[str, str]


class HttpTransport(Protocol):
    def __call__(
        self,
        method: str,
        url: str,
        headers: Mapping[str, str],
        body: bytes | None,
        timeout: float,
    ) -> HttpResponse: ...


class _NoRedirectHandler(HTTPRedirectHandler):
    """Never follow HTTP redirects so signed credentials never leave the validated origin."""

    def redirect_request(
        self,
        req: Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: HTTPMessage,
        newurl: str,
    ) -> Request | None:
        return None


def _build_tls_opener():
    context = ssl.create_default_context()
    if hasattr(ssl, "TLSVersion"):
        context.minimum_version = ssl.TLSVersion.TLSv1_2
    return build_opener(_NoRedirectHandler(), HTTPSHandler(context=context))


_DEFAULT_OPENER = _build_tls_opener()


def _read_bounded_response(stream: IO[bytes]) -> str:
    raw = stream.read(MAX_RESPONSE_BYTES + 1)
    if len(raw) > MAX_RESPONSE_BYTES:
        raise PaymosError(f"Paymos API response exceeded maximum allowed size of {MAX_RESPONSE_BYTES} bytes.")
    return raw.decode("utf-8", errors="replace")


def _default_transport(
    method: str,
    url: str,
    headers: Mapping[str, str],
    body: bytes | None,
    timeout: float,
) -> HttpResponse:
    request = Request(url, data=body, headers=dict(headers), method=method)
    try:
        with _DEFAULT_OPENER.open(request, timeout=timeout) as response:
            raw = _read_bounded_response(response)
            return HttpResponse(response.status, raw, dict(response.headers.items()))
    except HTTPError as exc:
        raw = _read_bounded_response(exc.fp) if exc.fp is not None else ""
        hdrs = dict(exc.headers.items()) if exc.headers is not None else {}
        return HttpResponse(exc.code, raw, hdrs)


def is_accepted_crypto_asset(currency: str) -> bool:
    """Return ``True`` if ``currency`` is one of the 5 Paymos accepted crypto assets."""
    if not isinstance(currency, str):
        return False
    return currency.strip().upper() in _ACCEPTED_ASSET_SET


def is_valid_non_negative_decimal_amount(value: str) -> bool:
    """Validate a non-negative decimal string (1..20 integer digits, 0..18 fractional digits).

    Rejects leading or trailing whitespace.
    """
    if not isinstance(value, str):
        return False
    return bool(_NON_NEGATIVE_DECIMAL_RE.fullmatch(value))


def is_valid_decimal_amount(value: str) -> bool:
    """Validate a strictly positive decimal string (1..20 integer digits, 0..18 fractional digits).

    Rejects leading or trailing whitespace.
    """
    if not is_valid_non_negative_decimal_amount(value):
        return False
    return bool(_POSITIVE_DIGIT_RE.search(value))


def _is_restricted_ipv4(addr: ipaddress.IPv4Address) -> bool:
    return any(addr in network for network in _RESTRICTED_IPV4_NETWORKS)


def _is_restricted_ipv6(addr: ipaddress.IPv6Address) -> bool:
    # Only IANA Global Unicast (2000::/3) is allowed. This immediately blocks ::/128, ::1/128,
    # [::127.0.0.1], ::ffff:0:0/96, NAT64 (64:ff9b::/96, 64:ff9b:1::/48), discard (100::/64),
    # ULA (fc00::/7), link-local (fe80::/10), deprecated site-local (fec0::/10), multicast (ff00::/8).
    if addr not in _IPV6_GLOBAL_UNICAST:
        return True
    return any(addr in network for network in _RESTRICTED_GLOBAL_IPV6_NETWORKS)


def _is_valid_icann_tld(tld: str) -> bool:
    if _ALPHA_TLD_RE.fullmatch(tld):
        return True
    if _PUNYCODE_TLD_RE.fullmatch(tld):
        try:
            decoded = tld.encode("ascii").decode("idna")
            round_tripped = decoded.encode("idna").decode("ascii").lower()
        except UnicodeError:
            return False
        if not decoded or decoded == tld or round_tripped != tld:
            return False
        return all(ch.isalpha() for ch in decoded)
    return False


def is_valid_base_url(raw_url: str) -> bool:
    """Strict anti-SSRF validator for Paymos API ``base_url``.

    Pre-validates the raw URL string before parsing and accepts ONLY public root
    ``https://`` URLs (default ``https://api.paymos.io``). Rejects:
    - cleartext ``http://`` or any non-HTTPS scheme
    - userinfo (``user:pass@``), query strings (``?``), fragments (``#``), backslashes (``\\``)
    - non-root paths (``/v1``, ``/foo/..``, ``/.``, ``//``)
    - port ``0``, leading-zero ports (``:0443``), or ports above ``65535``
    - unbalanced brackets, zone identifiers (``%``), control characters, or whitespace
    - hex, octal, shorthand, integer, leading-zero, or trailing-dot IPv4 encodings
    - private, loopback, link-local, CGNAT, multicast, and reserved IPv4 addresses
    - non-``2000::/3`` IPv6 (including ``::1``, ``[::127.0.0.1]``, ``::ffff:*``, NAT64, ULA,
      link-local) and reserved Global Unicast blocks (Teredo / ``2001::/23``, ``2001:db8::/32``,
      6to4 ``2002::/16``, ``3fff::/20``)
    - trailing dots, ``..``, single-label/internal hostnames, and invalid/non-ICANN TLDs
    """
    if not isinstance(raw_url, str) or not raw_url:
        return False
    if not raw_url.isascii():
        return False
    if raw_url != raw_url.strip():
        return False
    if _URL_FORBIDDEN_RAW_RE.search(raw_url):
        return False
    if not _HTTPS_PREFIX_RE.match(raw_url):
        return False

    after_scheme = raw_url[len("https://") :]
    slash_index = after_scheme.find("/")
    raw_authority = after_scheme if slash_index == -1 else after_scheme[:slash_index]
    raw_path = "" if slash_index == -1 else after_scheme[slash_index:]

    if not raw_authority or "@" in raw_authority:
        return False
    if raw_path not in ("", "/"):
        return False

    is_bracketed = False
    raw_port: str | None = None

    if raw_authority.startswith("["):
        match = _BRACKETED_AUTHORITY_RE.fullmatch(raw_authority)
        if match is None:
            return False
        raw_host = match.group(1)
        raw_port = match.group(2)
        is_bracketed = True
        if "%" in raw_host:
            return False
    else:
        if "[" in raw_authority or "]" in raw_authority:
            return False
        match = _UNBRACKETED_AUTHORITY_RE.fullmatch(raw_authority)
        if match is None:
            return False
        raw_host = match.group(1)
        raw_port = match.group(2)
        if raw_host.startswith(".") or raw_host.endswith(".") or ".." in raw_host:
            return False

    expected_port: int | None = None
    if raw_port is not None:
        if not _CANONICAL_PORT_RE.fullmatch(raw_port):
            return False
        expected_port = int(raw_port)
        if expected_port < 1 or expected_port > 65535:
            return False

    try:
        parsed = urlsplit(raw_url)
        parsed_port = parsed.port
    except ValueError:
        return False

    if parsed.scheme != "https":
        return False
    if parsed.username is not None or parsed.password is not None:
        return False
    if parsed.query != "" or parsed.fragment != "":
        return False
    if parsed.path not in ("", "/"):
        return False
    if parsed_port != expected_port:
        return False

    parsed_host = (parsed.hostname or "").lower()
    if not parsed_host or "%" in parsed_host:
        return False

    if is_bracketed:
        try:
            ipv6_addr = ipaddress.IPv6Address(raw_host)
        except ValueError:
            return False
        if parsed_host != raw_host.lower():
            return False
        return not _is_restricted_ipv6(ipv6_addr)

    # Check canonical 4-octet decimal IPv4 (no hex, octal, shorthand, integer, or trailing dot).
    parts = raw_host.split(".")
    if len(parts) == 4 and all(_CANONICAL_OCTET_RE.fullmatch(p) for p in parts):
        nums = [int(p) for p in parts]
        if all(0 <= n <= 255 for n in nums):
            try:
                ipv4_addr = ipaddress.IPv4Address(raw_host)
            except ValueError:
                return False
            if str(ipv4_addr) != raw_host or parsed_host != raw_host:
                return False
            return not _is_restricted_ipv4(ipv4_addr)
        return False

    # DNS hostname: require valid multi-label domain and ICANN alphabetic or punycode TLD.
    dns_host = raw_host.lower()
    if dns_host != parsed_host:
        return False
    if len(dns_host) > 253 or dns_host.startswith(".") or dns_host.endswith(".") or ".." in dns_host:
        return False

    labels = dns_host.split(".")
    if len(labels) < 2:
        return False
    if any(not _DNS_LABEL_RE.fullmatch(label) for label in labels):
        return False

    if dns_host in _BLOCKED_HOSTNAMES or dns_host.endswith(_BLOCKED_HOSTNAME_SUFFIXES):
        return False

    if not _is_valid_icann_tld(labels[-1]):
        return False

    return True


def normalize_base_url(raw_url: str) -> str:
    """Validate and return the normalized public HTTPS root origin without trailing slash."""
    if not is_valid_base_url(raw_url):
        raise PaymosConfigurationError(
            "Invalid base_url: must be a public root https:// URL without userinfo, "
            "query, fragment, or non-root path (defaults to https://api.paymos.io)."
        )
    parsed = urlsplit(raw_url)
    host = (parsed.hostname or "").lower()
    host_repr = f"[{host}]" if ":" in host else host
    if parsed.port is not None and parsed.port != 443:
        return f"https://{host_repr}:{parsed.port}"
    return f"https://{host_repr}"


def _require_non_empty_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise PaymosConfigurationError(f"Parameter '{field_name}' must be a non-empty string.")
    if "\x00" in value:
        raise PaymosConfigurationError(f"Parameter '{field_name}' must not contain NUL bytes.")
    return value.strip()


def _require_path_id(value: Any, field_name: str) -> str:
    clean = _require_non_empty_str(value, field_name)
    if clean in (".", "..") or _CONTROL_OR_C1_RE.search(clean) or "/" in clean or "\\" in clean:
        raise PaymosConfigurationError(f"Parameter '{field_name}' is invalid.")
    return clean


def _optional_str_filter(value: Any, field_name: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise PaymosConfigurationError(f"Parameter '{field_name}' must be a string.")
    if "\x00" in value or _CONTROL_OR_C1_RE.search(value):
        raise PaymosConfigurationError(f"Parameter '{field_name}' must not contain control characters.")
    stripped = value.strip()
    if not stripped:
        raise PaymosConfigurationError(f"Parameter '{field_name}' cannot be empty.")
    return stripped


def _parse_status_filter(status: Any, allowed: frozenset[str] | None) -> str | list[str]:
    if isinstance(status, str):
        if "\x00" in status or _CONTROL_OR_C1_RE.search(status) or not status.strip():
            raise PaymosConfigurationError("Parameter 'status' must be a non-empty string.")
        statuses = [status.strip()]
    elif isinstance(status, Sequence) and not isinstance(status, (bytes, bytearray)):
        if len(status) == 0:
            raise PaymosConfigurationError("Parameter 'status' cannot be empty.")
        statuses = []
        seen: set[str] = set()
        for item in status:
            if not isinstance(item, str) or "\x00" in item or _CONTROL_OR_C1_RE.search(item) or not item.strip():
                raise PaymosConfigurationError("Each item in 'status' must be a non-empty string.")
            clean_item = item.strip()
            if clean_item in seen:
                raise PaymosConfigurationError(f"Duplicate status filter: '{clean_item}'.")
            seen.add(clean_item)
            statuses.append(clean_item)
    else:
        raise PaymosConfigurationError("Parameter 'status' must be a string or sequence of strings.")

    if allowed is not None:
        invalid = [s for s in statuses if s not in allowed]
        if invalid:
            raise PaymosConfigurationError(f"Invalid invoice status filter(s): {', '.join(invalid)}.")
    return statuses[0] if len(statuses) == 1 else statuses


def _normalize_invoice_product(item: Any) -> dict[str, Any]:
    if not isinstance(item, Mapping):
        raise PaymosConfigurationError("Each invoice product item must be a mapping.")
    raw_title = item.get("title")
    if not isinstance(raw_title, str) or "\x00" in raw_title or not raw_title.strip():
        raise PaymosConfigurationError("products[].title must be a non-empty string without NUL bytes.")
    if len(raw_title) > _MAX_PRODUCT_TITLE_SCALARS:
        raise PaymosConfigurationError(
            f"products[].title must be at most {_MAX_PRODUCT_TITLE_SCALARS} characters."
        )
    quantity = item.get("quantity")
    if isinstance(quantity, bool) or not isinstance(quantity, int) or quantity < 1 or quantity > _MAX_INT32:
        raise PaymosConfigurationError(
            f"products[].quantity must be an integer between 1 and {_MAX_INT32}."
        )
    unit_amount = item.get("unit_amount")
    if not isinstance(unit_amount, str) or not is_valid_non_negative_decimal_amount(unit_amount):
        raise PaymosConfigurationError(
            "products[].unit_amount must be a non-negative decimal string without leading or trailing "
            "whitespace (1..20 integer digits, 0..18 fractional digits)."
        )
    serialized: dict[str, Any] = {
        "title": raw_title.strip(),
        "quantity": quantity,
        "unit_amount": unit_amount,
    }
    description = item.get("description")
    if description is not None:
        if not isinstance(description, str) or "\x00" in description:
            raise PaymosConfigurationError("products[].description must be a string without NUL bytes.")
        if len(description) > _MAX_PRODUCT_DESCRIPTION_SCALARS:
            raise PaymosConfigurationError(
                f"products[].description must be at most {_MAX_PRODUCT_DESCRIPTION_SCALARS} characters."
            )
        serialized["description"] = description
    return serialized


def _is_idempotent_method(method: str) -> bool:
    return method in {"GET", "HEAD", "OPTIONS"}


def _is_retryable_429_method(method: str) -> bool:
    return method in {"GET", "HEAD", "OPTIONS", "POST"}


class PaymosClient:
    """Canonical HMAC-SHA256 client for the Paymos Merchant API (``/v1/*``).

    Uses the single Paymos API base URL ``https://api.paymos.io`` for both
    Sandbox (``pk_test_*`` / ``rk_test_*``) and Production (``pk_live_*`` / ``rk_live_*``).
    """

    def __init__(
        self,
        api_key: str,
        api_secret: str,
        *,
        project_id: str | None = None,
        base_url: str = PAYMOS_DEFAULT_BASE_URL,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        max_retries: int = DEFAULT_MAX_RETRIES,
        base_delay_seconds: float = DEFAULT_BASE_DELAY_SECONDS,
        transport: HttpTransport | None = None,
        clock: Callable[[], float] | None = None,
        sleep: Callable[[float], None] | None = None,
    ) -> None:
        try:
            self.api_key = _validate_api_key(api_key)
            self.api_secret = _validate_api_secret(api_secret)
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc)) from exc

        self.base_url = normalize_base_url(base_url)

        if project_id is None:
            self.project_id: str | None = None
        else:
            if not isinstance(project_id, str):
                raise PaymosConfigurationError("project_id must be a string or None.")
            if "\x00" in project_id or _CONTROL_OR_C1_RE.search(project_id):
                raise PaymosConfigurationError("project_id must not contain control characters.")
            stripped_project = project_id.strip()
            if not stripped_project:
                raise PaymosConfigurationError("project_id cannot be empty when provided.")
            self.project_id = stripped_project

        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or not math.isfinite(timeout_seconds)
            or timeout_seconds <= 0
        ):
            raise PaymosConfigurationError("timeout_seconds must be a positive finite number.")
        if isinstance(max_retries, bool) or not isinstance(max_retries, int) or max_retries < 0:
            raise PaymosConfigurationError("max_retries must be a non-negative integer.")
        if (
            isinstance(base_delay_seconds, bool)
            or not isinstance(base_delay_seconds, (int, float))
            or not math.isfinite(base_delay_seconds)
            or base_delay_seconds < 0
        ):
            raise PaymosConfigurationError("base_delay_seconds must be a non-negative finite number.")

        self.timeout_seconds = float(timeout_seconds)
        self.max_retries = max_retries
        self.base_delay_seconds = float(base_delay_seconds)
        self._transport: HttpTransport = transport if transport is not None else _default_transport
        self._clock: Callable[[], float] = clock if clock is not None else time.time
        self._sleep: Callable[[float], None] = sleep if sleep is not None else time.sleep
        self._base_origin = urlsplit(self.base_url)

    @classmethod
    def from_settings(
        cls,
        *,
        transport: HttpTransport | None = None,
        clock: Callable[[], float] | None = None,
        sleep: Callable[[float], None] | None = None,
    ) -> PaymosClient:
        """Build a :class:`PaymosClient` from Django ``settings.PAYMOS``."""
        from .conf import get_settings

        cfg = get_settings()
        return cls(
            api_key=cfg.api_key,
            api_secret=cfg.api_secret,
            project_id=cfg.project_id or None,
            base_url=cfg.base_url,
            timeout_seconds=cfg.timeout_seconds,
            transport=transport,
            clock=clock,
            sleep=sleep,
        )

    def request(
        self,
        method: str,
        path: str,
        *,
        query: Mapping[str, Any] | str | None = None,
        payload: Mapping[str, Any] | None = None,
        max_retries: int | None = None,
    ) -> Any:
        """Execute a signed Paymos API request.

        Retries idempotent methods (``GET``, ``HEAD``, ``OPTIONS``) on transport
        errors and ``5xx``, and retries ``429`` on ``GET``, ``HEAD``, ``OPTIONS``,
        and ``POST`` (honoring ``Retry-After``). Redirects are never followed.
        """
        if not isinstance(method, str) or not _ASCII_METHOD_RE.fullmatch(method):
            raise PaymosConfigurationError("HTTP method must be a non-empty ASCII alphabetic token.")
        upper_method = method.upper()

        try:
            clean_path = validate_request_path(path)
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc)) from exc

        try:
            query_str = canonicalize_query(query)
        except (TypeError, ValueError) as exc:
            raise PaymosConfigurationError(str(exc)) from exc

        if payload is None:
            body_bytes: bytes | None = None
        else:
            if not isinstance(payload, Mapping):
                raise PaymosConfigurationError("Request payload must be a JSON object mapping or None.")
            try:
                body_text = json.dumps(
                    payload,
                    separators=(",", ":"),
                    ensure_ascii=False,
                    allow_nan=False,
                )
                body_bytes = body_text.encode("utf-8")
            except (TypeError, ValueError, UnicodeEncodeError) as exc:
                raise PaymosConfigurationError(f"Request payload could not be serialized to strict JSON: {exc}") from exc

        url = f"{self.base_url}{clean_path}{query_str}"
        parsed_target = urlsplit(url)
        if (
            parsed_target.scheme != self._base_origin.scheme
            or parsed_target.netloc != self._base_origin.netloc
        ):
            raise PaymosConfigurationError("Constructed request URL does not match configured base_url origin.")

        retries = self.max_retries if max_retries is None else max_retries
        if isinstance(retries, bool) or not isinstance(retries, int) or retries < 0:
            raise PaymosConfigurationError("max_retries must be a non-negative integer.")

        for attempt in range(retries + 1):
            timestamp = int(self._clock())
            try:
                signed = sign_request(
                    api_key=self.api_key,
                    api_secret=self.api_secret,
                    timestamp=timestamp,
                    method=upper_method,
                    path=clean_path,
                    query=query_str,
                    body=body_bytes if body_bytes is not None else b"",
                )
            except (TypeError, ValueError) as exc:
                raise PaymosConfigurationError(str(exc)) from exc

            headers: dict[str, str] = {
                "Authorization": signed.authorization,
                PAYMOS_TIMESTAMP_HEADER: signed.timestamp,
                "Accept": "application/json",
                "User-Agent": PAYMOS_USER_AGENT,
            }
            if body_bytes is not None:
                headers["Content-Type"] = "application/json"

            try:
                response = self._transport(upper_method, url, headers, body_bytes, self.timeout_seconds)
            except (OSError, URLError, HTTPException) as exc:
                if attempt < retries and _is_idempotent_method(upper_method):
                    delay = min(self.base_delay_seconds * (2**attempt), MAX_RETRY_DELAY_SECONDS)
                    if delay > 0:
                        self._sleep(delay)
                    continue
                raise PaymosError(f"Paymos request failed: {exc}") from exc

            should_retry = (
                response.status == 429 and _is_retryable_429_method(upper_method)
            ) or (500 <= response.status <= 599 and _is_idempotent_method(upper_method))

            if attempt < retries and should_retry:
                retry_after = _parse_retry_after_seconds(response.headers)
                backoff = self.base_delay_seconds * (2**attempt)
                delay = min(max(backoff, retry_after or 0.0), MAX_RETRY_DELAY_SECONDS)
                if delay > 0:
                    self._sleep(delay)
                continue

            if not (200 <= response.status < 300):
                raise PaymosApiError(response.status, response.body, response.headers)

            if not response.body or not response.body.strip():
                return {}

            try:
                return json.loads(response.body)
            except (json.JSONDecodeError, ValueError, RecursionError) as exc:
                raise PaymosError("Paymos API returned invalid JSON.") from exc

        raise AssertionError("unreachable")  # pragma: no cover

    def create_invoice(
        self,
        *,
        amount: str,
        currency: str,
        external_order_id: str,
        project_id: str | None = None,
        network: str | None = None,
        customer_fee_percent: int | None = None,
        client_id: str | None = None,
        products: Sequence[Mapping[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Create an invoice via ``POST /v1/invoices``.

        Fiat-priced invoices MUST omit ``network`` (passing ``network`` with a fiat
        currency raises :class:`PaymosConfigurationError`). Crypto-priced invoices
        (``USDT``, ``USDC``, ``USD1``, ``DAI``, ``XAUT``) may optionally pin ``network``.
        """
        resolved_project = project_id if project_id is not None else self.project_id
        clean_project = _require_non_empty_str(resolved_project, "project_id")

        if not isinstance(amount, str) or not is_valid_decimal_amount(amount):
            raise PaymosConfigurationError(
                "Parameter 'amount' must be a strictly positive decimal string without leading or "
                "trailing whitespace (1..20 integer digits, 0..18 fractional digits)."
            )

        clean_currency = _require_non_empty_str(currency, "currency").upper()

        if (
            not isinstance(external_order_id, str)
            or "\x00" in external_order_id
            or not external_order_id.strip()
            or utf16_len(external_order_id) > 128
        ):
            raise PaymosConfigurationError(
                "Parameter 'external_order_id' must be a non-empty string without NUL bytes "
                "of 1 to 128 UTF-16 code units."
            )
        clean_order_id = external_order_id.strip()

        body: dict[str, Any] = {
            "project_id": clean_project,
            "amount": amount,
            "currency": clean_currency,
            "external_order_id": clean_order_id,
        }

        if network is not None:
            if not isinstance(network, str) or "\x00" in network or not network.strip():
                raise PaymosConfigurationError(
                    "Parameter 'network' must be a non-empty string without NUL bytes when provided."
                )
            if not is_accepted_crypto_asset(clean_currency):
                raise PaymosConfigurationError(
                    "Parameter 'network' cannot be set for fiat-priced invoices; omit 'network' for fiat currencies."
                )
            body["network"] = network.strip().upper()

        if customer_fee_percent is not None:
            if (
                isinstance(customer_fee_percent, bool)
                or not isinstance(customer_fee_percent, int)
                or customer_fee_percent < 0
                or customer_fee_percent > 100
            ):
                raise PaymosConfigurationError(
                    "Parameter 'customer_fee_percent' must be an integer between 0 and 100."
                )
            body["customer_fee_percent"] = customer_fee_percent

        if client_id is not None:
            if not isinstance(client_id, str) or "\x00" in client_id:
                raise PaymosConfigurationError("Parameter 'client_id' must be a string without NUL bytes.")
            if utf16_len(client_id) > _MAX_CLIENT_ID_UTF16:
                raise PaymosConfigurationError(
                    f"Parameter 'client_id' must be at most {_MAX_CLIENT_ID_UTF16} UTF-16 code units."
                )
            if client_id.strip():
                body["client_id"] = client_id.strip()

        if products is not None:
            if isinstance(products, (str, bytes, bytearray)) or not isinstance(products, Sequence):
                raise PaymosConfigurationError("Parameter 'products' must be a sequence of product mappings.")
            if len(products) < 1 or len(products) > 50:
                raise PaymosConfigurationError("Parameter 'products' must contain between 1 and 50 items.")
            body["products"] = [_normalize_invoice_product(item) for item in products]

        return self.request("POST", "/v1/invoices", payload=body)

    def list_invoices(
        self,
        *,
        project_id: str | None = None,
        limit: int | None = None,
        cursor: str | None = None,
        status: str | Sequence[str] | None = None,
        external_order_id: str | None = None,
        created_from: int | None = None,
        created_to: int | None = None,
    ) -> dict[str, Any]:
        """List invoices via ``GET /v1/invoices`` using canonical RFC 3986 query sorting."""
        filters: dict[str, Any] = {}
        clean_project = _optional_str_filter(project_id, "project_id")
        if clean_project is not None:
            filters["project_id"] = clean_project
        if limit is not None:
            if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1 or limit > 100:
                raise PaymosConfigurationError("Parameter 'limit' must be an integer between 1 and 100.")
            filters["limit"] = limit
        clean_cursor = _optional_str_filter(cursor, "cursor")
        if clean_cursor is not None:
            filters["cursor"] = clean_cursor
        if status is not None:
            filters["status"] = _parse_status_filter(status, _INVOICE_STATUS_SET)
        clean_order = _optional_str_filter(external_order_id, "external_order_id")
        if clean_order is not None:
            filters["external_order_id"] = clean_order
        if created_from is not None:
            if isinstance(created_from, bool) or not isinstance(created_from, int) or created_from < 0:
                raise PaymosConfigurationError("Parameter 'created_from' must be a non-negative integer.")
            filters["created_from"] = created_from
        if created_to is not None:
            if isinstance(created_to, bool) or not isinstance(created_to, int) or created_to < 0:
                raise PaymosConfigurationError("Parameter 'created_to' must be a non-negative integer.")
            filters["created_to"] = created_to

        return self.request("GET", "/v1/invoices", query=filters)

    def get_invoice(self, invoice_id: str) -> dict[str, Any]:
        """Fetch an invoice by ID via ``GET /v1/invoices/{id}``."""
        clean_id = _require_path_id(invoice_id, "invoice_id")
        return self.request("GET", f"/v1/invoices/{encode_path_segment(clean_id)}")

    def cancel_invoice(self, invoice_id: str, reason: str) -> dict[str, Any]:
        """Cancel an invoice via ``POST /v1/invoices/{id}/cancel``.

        Requires a non-empty ``reason`` of 1 to 500 UTF-16 code units without NUL bytes.
        """
        clean_id = _require_path_id(invoice_id, "invoice_id")
        if (
            not isinstance(reason, str)
            or "\x00" in reason
            or not reason.strip()
            or utf16_len(reason) > 500
        ):
            raise PaymosConfigurationError(
                "Parameter 'reason' is required and must be 1 to 500 UTF-16 code units without NUL bytes."
            )
        return self.request(
            "POST",
            f"/v1/invoices/{encode_path_segment(clean_id)}/cancel",
            payload={"reason": reason.strip()},
        )

    def create_refund(
        self,
        *,
        invoice_id: str,
        mode: str,
        external_order_id: str,
    ) -> dict[str, Any]:
        """Create a server-calculated invoice refund via ``POST /v1/refunds``.

        Requires ``invoice_id``, ``mode`` (``"full"`` or ``"overpayment"``), and a
        non-empty ``external_order_id`` of 1 to 200 UTF-16 code units without NUL bytes.
        Amount, currency, network, and destination address are calculated by Paymos.
        """
        clean_invoice_id = _require_non_empty_str(invoice_id, "invoice_id")
        if not isinstance(mode, str) or mode not in _REFUND_MODE_SET:
            raise PaymosConfigurationError("Parameter 'mode' must be 'full' or 'overpayment'.")
        if (
            not isinstance(external_order_id, str)
            or "\x00" in external_order_id
            or not external_order_id.strip()
            or utf16_len(external_order_id) > 200
        ):
            raise PaymosConfigurationError(
                "Parameter 'external_order_id' is required and must be 1 to 200 UTF-16 code units without NUL bytes."
            )
        return self.request(
            "POST",
            "/v1/refunds",
            payload={
                "invoice_id": clean_invoice_id,
                "mode": mode,
                "external_order_id": external_order_id.strip(),
            },
        )

    def get_refund(self, refund_id: str) -> dict[str, Any]:
        """Fetch a refund by ID via ``GET /v1/refunds/{id}``."""
        clean_id = _require_path_id(refund_id, "refund_id")
        return self.request("GET", f"/v1/refunds/{encode_path_segment(clean_id)}")

    def list_refunds(
        self,
        *,
        invoice_id: str | None = None,
        status: str | Sequence[str] | None = None,
        created_from: str | None = None,
        created_to: str | None = None,
        cursor: str | None = None,
        limit: int | None = None,
    ) -> dict[str, Any]:
        """List refunds via ``GET /v1/refunds``."""
        filters: dict[str, Any] = {}
        clean_invoice_id = _optional_str_filter(invoice_id, "invoice_id")
        if clean_invoice_id is not None:
            filters["invoice_id"] = clean_invoice_id
        if status is not None:
            filters["status"] = _parse_status_filter(status, None)
        clean_from = _optional_str_filter(created_from, "created_from")
        if clean_from is not None:
            filters["created_from"] = clean_from
        clean_to = _optional_str_filter(created_to, "created_to")
        if clean_to is not None:
            filters["created_to"] = clean_to
        clean_cursor = _optional_str_filter(cursor, "cursor")
        if clean_cursor is not None:
            filters["cursor"] = clean_cursor
        if limit is not None:
            if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1 or limit > 100:
                raise PaymosConfigurationError("Parameter 'limit' must be an integer between 1 and 100.")
            filters["limit"] = limit
        return self.request("GET", "/v1/refunds", query=filters)

    def get_time(self) -> dict[str, Any]:
        """Fetch Paymos server Unix time via ``GET /v1/time``."""
        return self.request("GET", "/v1/time")
