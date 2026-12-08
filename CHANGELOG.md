# Changelog

All notable changes to `django-paymos` will be documented in this file.

## [1.0.0] - 2026-12-08

### Added
- Django 4.2 and 5.x reusable app (`PaymosConfig`, `django_paymos.conf.get_settings()`, `django_paymos.signals.paymos_webhook_received`, `django_paymos.views.PaymosWebhookView`, `django_paymos.views.paymos_webhook_view`, and `django_paymos.urls`).
- Zero-extra-dependency `PaymosClient` supporting `create_invoice`, `list_invoices`, `get_invoice`, `cancel_invoice`, `create_refund`, `get_refund`, `list_refunds`, `get_time`, `request`, and `PaymosClient.from_settings()`.
- Canonical Paymos HMAC-SHA256 request signing (`X-Request-Timestamp` and `Authorization: HMAC-SHA256 {api_key}:{signature}`) and RFC 3986 query canonicalization.
- Fail-closed raw-bytes webhook verification (`X-Webhook-Signature: t={unix},v1={hex}`) with dual-`v1=` rotation, `hmac.compare_digest`, and bounded `0..86400s` replay tolerance (`300s` default).
- Strict anti-SSRF `is_valid_base_url()` validation enforcing public root `https://` hosts only, plus non-redirecting TLS transport and RFC 9457 `PaymosApiError`.
