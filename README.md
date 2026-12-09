# django-paymos

Official [Paymos](https://paymos.io) reusable app and zero-extra-dependency Merchant API client for **Django 4.2 and 5.x**.

Paymos is a custodial crypto payment processor accepting **4 stablecoins** (`USDT`, `USDC`, `USD1`, `DAI`) and **1 gold-backed asset** (`XAUT`) across **13 mainnet deposit networks** (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `PLASMA`, `SUI`) and **11 withdrawal networks** (`NEAR` and `SUI` are deposit-only) into a unified merchant balance per asset.

- Website: [paymos.io](https://paymos.io)
- Overview Docs: [paymos.io/docs/overview](https://paymos.io/docs/overview)
- Server SDK Docs: [paymos.io/docs/server-sdks](https://paymos.io/docs/server-sdks)
- Webhooks Docs: [paymos.io/docs/webhooks](https://paymos.io/docs/webhooks)

## Highlights

- **Zero External Runtime Dependencies Beyond `Django>=4.2,<6.0`:** Built exclusively on the Python 3.10+ standard library (`urllib.request`, `hmac`, `hashlib`, `ssl`, `json`, `ipaddress`).
- **Fail-Closed Webhook Endpoint (`PaymosWebhookView` / `paymos_webhook_view`):**
  - `@csrf_exempt` and `POST`-only (`405` with `Allow: POST` on other methods).
  - Logs server-side misconfiguration (missing/empty `WEBHOOK_SECRET`, invalid tolerance, invalid body size cap, or broken clock callback) via `logger.error(...)` only, and fails closed with the exact same uniform `401` (`invalid_signature`) Problem Details response as signature verification failures — eliminating both configuration disclosure and config-presence oracles.
  - Enforces a configurable body size cap (`MAX_WEBHOOK_BODY_BYTES`, default 1 MiB -> `413`).
  - Verifies `X-Webhook-Signature: t={unix},v1={hex}` against exact raw `request.body` bytes BEFORE UTF-8 or JSON decoding (returning uniform `401` `invalid_signature` across missing/malformed/duplicate/zero/leading-zero `t=`, non-64-hex `v1=`, replay skew outside `0..86400s` default `300s`, and HMAC mismatch). Supports dual-`v1=` secret rotation with `hmac.compare_digest`.
  - Strict UTF-8 decoding (`errors="strict"`) and strict JSON object validation (`400` on invalid UTF-8, invalid/deeply nested JSON, arrays, `null`, or primitives).
  - Dispatches Django's `paymos_webhook_received` signal and returns `{"received": true}` (`200`), returning generic `500` without leaking secrets if a receiver raises.
  - All webhook HTTP error responses use canonical RFC 9457 Problem Details (`Content-Type: application/problem+json; charset=utf-8`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`) with `{ "type", "title", "status", "detail", "code" }` linking to `https://paymos.io/docs/errors/codes#<code>` and static safe messages (zero exception or internal configuration leakage).
- **Canonical HMAC-SHA256 `PaymosClient`:**
  - Single base URL `https://api.paymos.io` for both Sandbox (`pk_test_*` / `rk_test_*`) and Production (`pk_live_*` / `rk_live_*`).
  - Strict `https://` anti-SSRF `is_valid_base_url()` validation, no HTTP redirect following, bounded response reads (10 MiB cap), RFC 9457 `PaymosApiError`, and safe retries on idempotent reads (`GET`/`HEAD`/`OPTIONS` on `5xx`/transport errors) and `429` (`GET`/`HEAD`/`OPTIONS`/`POST`).
  - Fiat-priced invoices MUST omit `network` (passing `network` with a fiat currency raises `PaymosConfigurationError`); crypto-priced invoices may optionally pin a deposit network.

## Installation

```bash
pip install django-paymos
```

## Quick Start

### 1. Configure `settings.py`

Add `django_paymos` to `INSTALLED_APPS` and define `PAYMOS`:

```python
import os

INSTALLED_APPS = [
    # ...
    "django_paymos",
]

PAYMOS = {
    "API_KEY": os.environ["PAYMOS_API_KEY"],          # pk_test_... or pk_live_...
    "API_SECRET": os.environ["PAYMOS_API_SECRET"],
    "PROJECT_ID": os.environ["PAYMOS_PROJECT_ID"],
    "WEBHOOK_SECRET": os.environ["PAYMOS_WEBHOOK_SECRET"],  # whsec_...
    # Optional overrides (shown with defaults):
    "BASE_URL": "https://api.paymos.io",
    "WEBHOOK_TOLERANCE_SECONDS": 300,
    "TIMEOUT_SECONDS": 30.0,
    "MAX_WEBHOOK_BODY_BYTES": 1_048_576,
}
```

### 2. Mount the Webhook URL

```python
from django.urls import include, path

urlpatterns = [
    # Exposes POST /paymos/webhook/ (named "django_paymos:paymos-webhook")
    path("paymos/", include("django_paymos.urls")),
]
```

Or mount `PaymosWebhookView.as_view()` directly with per-view overrides (useful for multi-project deployments):

```python
from django.urls import path
from django_paymos.views import PaymosWebhookView

urlpatterns = [
    path(
        "webhooks/paymos/storefront/",
        PaymosWebhookView.as_view(webhook_secret="whsec_storefront"),
        name="storefront-paymos-webhook",
    ),
]
```

### 3. Handle Verified Webhooks via Django Signals

Connect a receiver to `django_paymos.signals.paymos_webhook_received` (for example in your app's `AppConfig.ready()`):

```python
from django.dispatch import receiver
from django_paymos.signals import paymos_webhook_received


@receiver(paymos_webhook_received)
def handle_paymos_event(sender, event, event_id, event_type, raw_body, request, **kwargs):
    if event_type == "invoice.paid":
        invoice_id = event["data"]["invoice_id"]
        # Fulfill order idempotently using event_id
    elif event_type == "invoice.paid_late":
        # Reconcile late arrival
        pass
    elif event_type == "withdrawal.completed":
        # Mark refund or payout complete
        pass
```

### 4. Create Invoices, Cancel Invoices, and Issue Refunds

```python
from django_paymos import PaymosClient, PaymosApiError

client = PaymosClient.from_settings()

# Fiat-priced invoice (omit `network` so the payer chooses asset and network at checkout)
invoice = client.create_invoice(
    amount="47.00",
    currency="USD",
    external_order_id="order-1001",
    products=[
        {
            "title": "Studio Pro",
            "description": "One-month access",
            "quantity": 2,
            "unit_amount": "24.50",
        }
    ],
)
checkout_url = invoice["payment_url"]

# Crypto-priced invoice pinning USDT on TRC20
crypto_invoice = client.create_invoice(
    amount="100.00",
    currency="USDT",
    network="TRC20",
    external_order_id="order-1002",
)

# List and fetch invoices
page = client.list_invoices(limit=50, status=["paid", "paid_over"])
fetched = client.get_invoice(invoice["invoice_id"])

# Cancel an invoice (non-empty reason, 1-500 UTF-16 code units)
cancelled = client.cancel_invoice(invoice["invoice_id"], "Customer requested cancellation")

# Issue a server-calculated refund (mode: "full" | "overpayment", required external_order_id 1-200 UTF-16 code units)
refund = client.create_refund(
    invoice_id="inv_74BPZFhr9qy9Uz2fbRkdJX",
    mode="full",
    external_order_id="refund-order-1001",
)
```

### 5. Standalone Signing & Verification Helpers

```python
from django_paymos import (
    is_valid_base_url,
    sign_request,
    verify_webhook_signature,
)

signed = sign_request(
    api_key="pk_test_key",
    api_secret="sk_test_secret",
    timestamp=1700000000,
    method="GET",
    path="/v1/invoices",
    query={"limit": 50, "project_id": "prj/a", "status": ["paid_over", "paid"]},
)
# signed.headers -> {"Authorization": "HMAC-SHA256 pk_test_key:...", "X-Request-Timestamp": "1700000000"}

ok = verify_webhook_signature(
    raw_body=request.body,
    signature_header=request.headers.get("X-Webhook-Signature"),
    secret="whsec_...",
    tolerance_seconds=300,
)

is_valid_base_url("https://api.paymos.io")  # True
```

## API Reference

- **App & Config:** `PaymosConfig`, `get_settings()`, `PaymosSettings`
- **Webhook View & Signal:** `PaymosWebhookView`, `paymos_webhook_view`, `django_paymos.urls`, `paymos_webhook_received`
- **Client (`PaymosClient`):**
  - `PaymosClient.from_settings()`
  - `create_invoice(...)` (`POST /v1/invoices`)
  - `list_invoices(...)` (`GET /v1/invoices`)
  - `get_invoice(invoice_id)` (`GET /v1/invoices/{id}`)
  - `cancel_invoice(invoice_id, reason)` (`POST /v1/invoices/{id}/cancel`)
  - `create_refund(invoice_id=..., mode=..., external_order_id=...)` (`POST /v1/refunds`)
  - `get_refund(refund_id)` (`GET /v1/refunds/{id}`), `list_refunds(...)` (`GET /v1/refunds`), `get_time()` (`GET /v1/time`), `request(...)`
- **Crypto & Security:** `sign_request`, `canonicalize_query`, `sha256_hex`, `encode_path_segment`, `parse_webhook_signature_header`, `verify_webhook_signature`, `verify_webhook_signature_detailed`, `sign_webhook_payload`, `build_webhook_signature_header`, `utf16_len`, `is_valid_base_url`, `normalize_base_url`
- **Errors:** `PaymosError`, `PaymosConfigurationError`, `PaymosApiError`

## License

MIT — Copyright (c) 2026 Paymos Labs
