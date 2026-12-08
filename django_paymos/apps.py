from __future__ import annotations

from django.apps import AppConfig


class PaymosConfig(AppConfig):
    """Django application configuration for django-paymos."""

    default_auto_field = "django.db.models.BigAutoField"
    name = "django_paymos"
    verbose_name = "Paymos Crypto Payments"
