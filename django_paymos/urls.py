"""URL configuration for django-paymos."""

from __future__ import annotations

from django.urls import path

from .views import paymos_webhook_view

app_name = "django_paymos"

urlpatterns = [
    path("webhook/", paymos_webhook_view, name="paymos-webhook"),
]
