# Changelog

All notable changes to `django-paymos` will be documented in this file.

## [Unreleased]

## [1.0.3] - 2026-12-31

- fix(ecosystem): fix lockfile-less CI workflows, dynamic SemVer assertions, and canonical contract SHA-256 across 25 Tier-2 mirrors

## [1.0.2] - 2026-12-30

- fix(plugins,sdks): harden webhook env parity, retry storms, SSRF, redirects & release scripts (Waves 3-10)

## [1.0.1] - 2026-12-09

### Security & Changed
- **RFC 9457 ProblemDetails webhook errors (`django_paymos.views`)**: Converted every HTTP error response from `PaymosWebhookView` / `paymos_webhook_view` to Paymos's canonical RFC 9457 `ProblemDetails` format (`Content-Type: application/problem+json; charset=utf-8`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`) with `{ type, title, status, detail, code }` linking to `https://paymos.io/docs/errors/codes#<code>` and removed the legacy `{ "error": ... }` envelope.
- **Zero config disclosure, zero config-presence oracle, and zero exception leakage**: Logged internal webhook configuration errors (`settings.PAYMOS` errors, missing/invalid `WEBHOOK_SECRET`, invalid tolerance, invalid `MAX_WEBHOOK_BODY_BYTES`, or broken `now_seconds` clock) server-side via `logger.error(...)` only, and returned a uniform, byte-identical `401` (`code: "invalid_signature"`, `title: "Unauthorized"`, `detail: "Invalid webhook signature."`) across every server misconfiguration and every signature verification failure (`empty_secret`, `invalid_secret`, `invalid_tolerance`, `invalid_timestamp`, `max_body_bytes`, `now_seconds`, `missing_signature`, `malformed_header`, `timestamp_skew` / `timestamp_out_of_range`, `signature_mismatch`), ensuring runtime verification details, exception messages, and server configuration reasons never appear in HTTP error responses.
- Updated package version and `PAYMOS_USER_AGENT` to `1.0.1` (`paymos-django/1.0.1`).

## [1.0.0] - 2026-12-08

### Added
- Django 4.2 and 5.x reusable app (`PaymosConfig`, `django_paymos.conf.get_settings()`, `django_paymos.signals.paymos_webhook_received`, `django_paymos.views.PaymosWebhookView`, `django_paymos.views.paymos_webhook_view`, and `django_paymos.urls`).
- Zero-extra-dependency `PaymosClient` supporting `create_invoice`, `list_invoices`, `get_invoice`, `cancel_invoice`, `create_refund`, `get_refund`, `list_refunds`, `get_time`, `request`, and `PaymosClient.from_settings()`.
- Canonical Paymos HMAC-SHA256 request signing (`X-Request-Timestamp` and `Authorization: HMAC-SHA256 {api_key}:{signature}`) and RFC 3986 query canonicalization.
- Fail-closed raw-bytes webhook verification (`X-Webhook-Signature: t={unix},v1={hex}`) with dual-`v1=` rotation, `hmac.compare_digest`, and bounded `0..86400s` replay tolerance (`300s` default).
- Strict anti-SSRF `is_valid_base_url()` validation enforcing public root `https://` hosts only, plus non-redirecting TLS transport and RFC 9457 `PaymosApiError`.
