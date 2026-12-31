"""Comprehensive unit, security & conformance test suite for django-paymos.

Runs seamlessly against BOTH real Django (4.2 / 5.x) when installed AND minimal
pure-Python Django stubs when executed in a bare stdlib Python environment.
"""

from __future__ import annotations

import http.client
import io
import json
import re
import sys
import time
import types
import unittest
from pathlib import Path
from typing import Any

# Ensure package root is importable when invoked from any working directory.
_PACKAGE_ROOT = str(Path(__file__).resolve().parent.parent)
if _PACKAGE_ROOT not in sys.path:
    sys.path.insert(0, _PACKAGE_ROOT)


def _install_minimal_django_stubs() -> None:
    """Install minimal Django 4.2/5.x stubs strictly when real Django is absent."""
    django_mod = types.ModuleType("django")
    apps_mod = types.ModuleType("django.apps")
    conf_mod = types.ModuleType("django.conf")
    core_mod = types.ModuleType("django.core")
    core_exc_mod = types.ModuleType("django.core.exceptions")
    dispatch_mod = types.ModuleType("django.dispatch")
    http_mod = types.ModuleType("django.http")
    urls_mod = types.ModuleType("django.urls")
    utils_mod = types.ModuleType("django.utils")
    utils_dec_mod = types.ModuleType("django.utils.decorators")
    views_mod = types.ModuleType("django.views")
    views_dec_mod = types.ModuleType("django.views.decorators")
    views_csrf_mod = types.ModuleType("django.views.decorators.csrf")

    class AppConfig:
        default_auto_field = "django.db.models.BigAutoField"
        name = ""
        verbose_name = ""

    class _Settings:
        PAYMOS: dict[str, Any] = {}

    class RequestDataTooBig(Exception):
        pass

    class Signal:
        def __init__(self) -> None:
            self._receivers: list[Any] = []

        def connect(self, receiver: Any, sender: Any = None, weak: bool = True, dispatch_uid: Any = None) -> None:
            self._receivers.append((receiver, sender))

        def disconnect(self, receiver: Any = None, sender: Any = None, dispatch_uid: Any = None) -> bool:
            before = len(self._receivers)
            self._receivers = [(r, s) for r, s in self._receivers if r is not receiver]
            return len(self._receivers) < before

        def send(self, sender: Any, **named: Any) -> list[tuple[Any, Any]]:
            responses = []
            for receiver, expected_sender in list(self._receivers):
                if expected_sender is None or expected_sender is sender:
                    responses.append((receiver, receiver(signal=self, sender=sender, **named)))
            return responses

    class _Headers(dict):
        def get(self, key: str, default: Any = None) -> Any:
            target = key.lower()
            for k, v in self.items():
                if k.lower() == target:
                    return v
            return default

    class HttpRequest:
        def __init__(
            self,
            method: str = "POST",
            path: str = "/paymos/webhook/",
            body: bytes = b"",
            headers: dict[str, str] | None = None,
        ) -> None:
            self.method = method
            self.path = path
            self._body = body
            self.headers = _Headers(headers or {})
            self.META: dict[str, Any] = {}
            for k, v in (headers or {}).items():
                if k.lower() == "content-length":
                    self.META["CONTENT_LENGTH"] = v
                else:
                    self.META["HTTP_" + k.upper().replace("-", "_")] = v

        @property
        def body(self) -> bytes:
            return self._body

    class HttpResponse:
        def __init__(self, content: bytes | str = b"", status: int = 200, content_type: str = "text/plain") -> None:
            self.content = content.encode("utf-8") if isinstance(content, str) else content
            self.status_code = status
            self._headers: dict[str, str] = {"Content-Type": content_type}

        def __setitem__(self, key: str, value: str) -> None:
            self._headers[key] = value

        def __getitem__(self, key: str) -> str:
            for k, v in self._headers.items():
                if k.lower() == key.lower():
                    return v
            raise KeyError(key)

        def get(self, key: str, default: Any = None) -> Any:
            for k, v in self._headers.items():
                if k.lower() == key.lower():
                    return v
            return default

    class JsonResponse(HttpResponse):
        def __init__(self, data: Any, status: int = 200, **kwargs: Any) -> None:
            content_type = kwargs.pop("content_type", "application/json")
            super().__init__(json.dumps(data).encode("utf-8"), status=status, content_type=content_type)

    def csrf_exempt(view_func: Any) -> Any:
        view_func.csrf_exempt = True
        return view_func

    def method_decorator(decorator: Any, name: str = ""):
        def _dec(obj: Any) -> Any:
            if name and hasattr(obj, name):
                setattr(obj, name, decorator(getattr(obj, name)))
            if getattr(decorator, "__name__", "") == "csrf_exempt":
                obj.csrf_exempt = True
            return obj

        return _dec

    class View:
        http_method_names = ["get", "post", "put", "patch", "delete", "head", "options", "trace"]

        def __init__(self, **kwargs: Any) -> None:
            for key, value in kwargs.items():
                setattr(self, key, value)

        @classmethod
        def as_view(cls, **initkwargs: Any):
            def view(request: Any, *args: Any, **kwargs: Any) -> Any:
                self = cls(**initkwargs)
                return self.dispatch(request, *args, **kwargs)

            view.view_class = cls
            view.view_initkwargs = initkwargs
            if getattr(cls, "csrf_exempt", False) or getattr(cls.dispatch, "csrf_exempt", False):
                view.csrf_exempt = True
            return view

        def dispatch(self, request: Any, *args: Any, **kwargs: Any) -> Any:
            method = request.method.lower()
            if method in self.http_method_names:
                handler = getattr(self, method, self.http_method_not_allowed)
            else:
                handler = self.http_method_not_allowed
            return handler(request, *args, **kwargs)

        def http_method_not_allowed(self, request: Any, *args: Any, **kwargs: Any) -> HttpResponse:
            resp = HttpResponse(status=405)
            resp["Allow"] = ", ".join(m.upper() for m in self.http_method_names)
            return resp

    class _URLPattern:
        def __init__(self, route: str, callback: Any, name: str | None = None) -> None:
            self.route = route
            self.callback = callback
            self.name = name

    def path(route: str, view: Any, kwargs: Any = None, name: str | None = None) -> _URLPattern:
        return _URLPattern(route, view, name=name)

    apps_mod.AppConfig = AppConfig  # type: ignore[attr-defined]
    conf_mod.settings = _Settings()  # type: ignore[attr-defined]
    core_exc_mod.RequestDataTooBig = RequestDataTooBig  # type: ignore[attr-defined]
    dispatch_mod.Signal = Signal  # type: ignore[attr-defined]
    http_mod.HttpRequest = HttpRequest  # type: ignore[attr-defined]
    http_mod.HttpResponse = HttpResponse  # type: ignore[attr-defined]
    http_mod.JsonResponse = JsonResponse  # type: ignore[attr-defined]
    urls_mod.path = path  # type: ignore[attr-defined]
    utils_dec_mod.method_decorator = method_decorator  # type: ignore[attr-defined]
    views_mod.View = View  # type: ignore[attr-defined]
    views_csrf_mod.csrf_exempt = csrf_exempt  # type: ignore[attr-defined]

    django_mod.apps = apps_mod  # type: ignore[attr-defined]
    django_mod.conf = conf_mod  # type: ignore[attr-defined]
    django_mod.core = core_mod  # type: ignore[attr-defined]
    core_mod.exceptions = core_exc_mod  # type: ignore[attr-defined]
    django_mod.dispatch = dispatch_mod  # type: ignore[attr-defined]
    django_mod.http = http_mod  # type: ignore[attr-defined]
    django_mod.urls = urls_mod  # type: ignore[attr-defined]
    django_mod.utils = utils_mod  # type: ignore[attr-defined]
    utils_mod.decorators = utils_dec_mod  # type: ignore[attr-defined]
    django_mod.views = views_mod  # type: ignore[attr-defined]
    views_mod.decorators = views_dec_mod  # type: ignore[attr-defined]
    views_dec_mod.csrf = views_csrf_mod  # type: ignore[attr-defined]

    for mod_name, mod_obj in {
        "django": django_mod,
        "django.apps": apps_mod,
        "django.conf": conf_mod,
        "django.core": core_mod,
        "django.core.exceptions": core_exc_mod,
        "django.dispatch": dispatch_mod,
        "django.http": http_mod,
        "django.urls": urls_mod,
        "django.utils": utils_mod,
        "django.utils.decorators": utils_dec_mod,
        "django.views": views_mod,
        "django.views.decorators": views_dec_mod,
        "django.views.decorators.csrf": views_csrf_mod,
    }.items():
        sys.modules[mod_name] = mod_obj


try:
    import django
    from django.conf import settings as _django_settings

    REAL_DJANGO = True
    if not _django_settings.configured:
        _django_settings.configure(
            SECRET_KEY="test-secret-key-for-django-paymos",
            DEBUG=False,
            ALLOWED_HOSTS=["testserver", "localhost"],
            INSTALLED_APPS=["django_paymos"],
            ROOT_URLCONF=__name__,
            MIDDLEWARE=["django.middleware.csrf.CsrfViewMiddleware"],
            PAYMOS={},
        )
        django.setup()
except ImportError:
    REAL_DJANGO = False
    _install_minimal_django_stubs()

if REAL_DJANGO:
    from django.urls import include as _django_include, path as _django_path

    urlpatterns = [
        _django_path("paymos/", _django_include("django_paymos.urls")),
    ]

from django.conf import settings as django_settings  # noqa: E402
from django.core.exceptions import RequestDataTooBig  # noqa: E402

import django_paymos  # noqa: E402
from django_paymos.apps import PaymosConfig  # noqa: E402
from django_paymos.client import (  # noqa: E402
    MAX_RESPONSE_BYTES,
    MAX_RETRY_DELAY_SECONDS,
    PAYMOS_ACCEPTED_ASSETS,
    PAYMOS_DEFAULT_BASE_URL,
    PAYMOS_DEPOSIT_NETWORKS,
    PAYMOS_GOLD_BACKED_ASSETS,
    PAYMOS_STABLECOINS,
    PAYMOS_USER_AGENT,
    PAYMOS_WITHDRAWAL_NETWORKS,
    HttpResponse as ClientHttpResponse,
    PaymosApiError,
    PaymosClient,
    PaymosConfigurationError,
    PaymosError,
    _NoRedirectHandler,
    _parse_retry_after_seconds,
    _read_bounded_response,
    is_accepted_crypto_asset,
    is_valid_base_url,
    is_valid_decimal_amount,
    is_valid_non_negative_decimal_amount,
    normalize_base_url,
    parse_problem_details,
)
from django_paymos.conf import get_settings  # noqa: E402
from django_paymos.crypto import (  # noqa: E402
    PAYMOS_TIMESTAMP_HEADER,
    PAYMOS_WEBHOOK_SIGNATURE_HEADER,
    WebhookEnvironmentMismatchError,
    WebhookVerificationResult,
    build_webhook_signature_header,
    canonicalize_query,
    parse_webhook_signature_header,
    sha256_hex,
    sign_request,
    sign_webhook_payload,
    utf16_len,
    validate_request_path,
    verify_webhook_environment_parity,
    verify_webhook_signature,
    verify_webhook_signature_detailed,
    verify_webhook_signature_with_matched_secret,
)
from django_paymos.signals import paymos_webhook_received  # noqa: E402
from django_paymos.urls import urlpatterns as paymos_urlpatterns  # noqa: E402
from django_paymos.views import PaymosWebhookView, _error_response, paymos_webhook_view  # noqa: E402


# All 16 canonical TON webhook fixtures from plugins/sdk-conformance/contract.json
TON_WEBHOOK_SECRET = "whsec_sdk_fixture"
TON_WEBHOOK_NOW = 1700000000
TON_WEBHOOK_FIXTURES: list[dict[str, Any]] = [
    {
        "name": "invoice_raw",
        "event_id": "evt_invoice_raw",
        "event_type": "invoice.paid",
        "header": "t=1700000000,v1=a4fa25190387f446a419bb30ab7e77845a420ca711044b55c4e2cc9cb0face4c",
        "raw_body": '{"event_id":"evt_invoice_raw","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","expected":"10.50"}}}',
    },
    {
        "name": "withdrawal_raw",
        "event_id": "evt_withdrawal_raw",
        "event_type": "withdrawal.completed",
        "header": "t=1700000000,v1=d2ddcc287aa77e0270f4a75af04e9f4008306ad8bb6f57803e6dc706875eac26",
        "raw_body": '{"event_id":"evt_withdrawal_raw","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
    },
    {
        "name": "refund_raw",
        "event_id": "evt_refund_raw",
        "event_type": "withdrawal.completed",
        "header": "t=1700000000,v1=624a1fe24a1af4dbc4937b739dd56e858f38f9077b1424ada3ddcef8e77bf649",
        "raw_body": '{"event_id":"evt_refund_raw","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","mode":"overpayment","external_order_id":"refund-order-1","status":"completed","is_final":true,"is_test":false,"amount":"10.50","currency":"USDT","network":"TON","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","first_sender":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","created_at":1700000000,"completed_at":1700000000}}',
    },
    {
        "name": "channel_deposit_raw",
        "event_id": "evt_channel_deposit_raw",
        "event_type": "payment_channel.deposit.confirmed",
        "header": "t=1700000000,v1=65304a7b178cf3585bd4dbf8896e7819539aa23a66b566f12142cc0f601e304b",
        "raw_body": '{"event_id":"evt_channel_deposit_raw","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","source_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
    },
    {
        "name": "invoice_friendly",
        "event_id": "evt_invoice_friendly",
        "event_type": "invoice.paid",
        "header": "t=1700000000,v1=443f23a357da0190dbe80a62a3543cbe31d901d94a56fbb02164b9670755b4e3",
        "raw_body": '{"event_id":"evt_invoice_friendly","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","expected":"10.50"}}}',
    },
    {
        "name": "withdrawal_friendly",
        "event_id": "evt_withdrawal_friendly",
        "event_type": "withdrawal.completed",
        "header": "t=1700000000,v1=db8ec30417aa24b9f9a1fef4029d6ee9783b9c4d51fa910552f3f69f3e85f76e",
        "raw_body": '{"event_id":"evt_withdrawal_friendly","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
    },
    {
        "name": "refund_friendly",
        "event_id": "evt_refund_friendly",
        "event_type": "withdrawal.completed",
        "header": "t=1700000000,v1=12091805f2b1ef4272463081317ebe8397d0f435f7cc614b28f621dd76af3a1b",
        "raw_body": '{"event_id":"evt_refund_friendly","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","mode":"overpayment","external_order_id":"refund-order-1","status":"completed","is_final":true,"is_test":false,"amount":"10.50","currency":"USDT","network":"TON","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","first_sender":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","created_at":1700000000,"completed_at":1700000000,"type":"refund","project_id":"prj_1"}}',
    },
    {
        "name": "channel_deposit_friendly",
        "event_id": "evt_channel_deposit_friendly",
        "event_type": "payment_channel.deposit.confirmed",
        "header": "t=1700000000,v1=71d49447016c1f340b666a1b9098d8389347898e1bbf0eb43dda2b72ae0908c3",
        "raw_body": '{"event_id":"evt_channel_deposit_friendly","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","source_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
    },
    {
        "name": "invoice_v1",
        "event_id": "evt_invoice_v1",
        "event_type": "invoice.paid",
        "header": "t=1700000000,v1=5c3feef93b8332f1d0bb4b66f5bfca34e9d45d6a798ecf195877c3eeefe71196",
        "raw_body": '{"event_id":"evt_invoice_v1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","expected":"10.50"}}}',
    },
    {
        "name": "withdrawal_v1",
        "event_id": "evt_withdrawal_v1",
        "event_type": "withdrawal.completed",
        "header": "t=1700000000,v1=fdbbc099095180b35f8939c8021bf73158cb3d2c99cf478b89ce7fd860447c63",
        "raw_body": '{"event_id":"evt_withdrawal_v1","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
    },
    {
        "name": "refund_v1",
        "event_id": "evt_refund_v1",
        "event_type": "withdrawal.completed",
        "header": "t=1700000000,v1=64ea37ea6428a281e13bc1edb5965f9b826f7fdbce04e859548cbf0f5989dbba",
        "raw_body": '{"event_id":"evt_refund_v1","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","type":"refund","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","first_sender":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
    },
    {
        "name": "channel_deposit_v1",
        "event_id": "evt_channel_deposit_v1",
        "event_type": "payment_channel.deposit.confirmed",
        "header": "t=1700000000,v1=26171784044cbce51177d844f98bd4dff1ccb33f7ea9be273ee5a266eb396557",
        "raw_body": '{"event_id":"evt_channel_deposit_v1","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","source_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
    },
    {
        "name": "invoice_v2",
        "event_id": "evt_invoice_v2",
        "event_type": "invoice.paid",
        "header": "t=1700000000,v1=b8aab224da702b154a069dd39a1c0ffa2bc3b5670436f577fe46e7a7d57e7bea",
        "raw_body": '{"event_id":"evt_invoice_v2","event_type":"invoice.paid","version":2,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","expected":"10.50"}}}',
    },
    {
        "name": "withdrawal_v2",
        "event_id": "evt_withdrawal_v2",
        "event_type": "withdrawal.completed",
        "header": "t=1700000000,v1=188597aa50246e9c4906d31728643cc9c539c1e4bdec083cd0a312a305882fc5",
        "raw_body": '{"event_id":"evt_withdrawal_v2","event_type":"withdrawal.completed","version":2,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
    },
    {
        "name": "refund_v2",
        "event_id": "evt_refund_v2",
        "event_type": "withdrawal.completed",
        "header": "t=1700000000,v1=7a9ebb281ce92c8e2e3860f5111ba39400ca62b7ca1433d83d541381c1508276",
        "raw_body": '{"event_id":"evt_refund_v2","event_type":"withdrawal.completed","version":2,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","type":"refund","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","first_sender":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
    },
    {
        "name": "channel_deposit_v2",
        "event_id": "evt_channel_deposit_v2",
        "event_type": "payment_channel.deposit.confirmed",
        "header": "t=1700000000,v1=97136e2e98719857858cae4a2db9cdc3a4592b8fd45d0b064f81192ecc1d732f",
        "raw_body": '{"event_id":"evt_channel_deposit_v2","event_type":"payment_channel.deposit.confirmed","version":2,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","source_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
    },
]


def _make_request(
    method: str = "POST",
    body: bytes = b"",
    headers: dict[str, str] | None = None,
    path: str = "/webhook/",
) -> Any:
    """Create a real Django RequestFactory request or minimal stub HttpRequest."""
    if REAL_DJANGO:
        from django.test import RequestFactory

        rf = RequestFactory()
        extra: dict[str, Any] = {}
        for k, v in (headers or {}).items():
            if k.lower() == "content-length":
                extra["CONTENT_LENGTH"] = v
            else:
                extra["HTTP_" + k.upper().replace("-", "_")] = v
        factory_method = getattr(rf, method.lower())
        if method.upper() in {"POST", "PUT", "PATCH"}:
            return factory_method(path, data=body, content_type="application/json", **extra)
        return factory_method(path, **extra)

    from django.http import HttpRequest

    return HttpRequest(method=method, path=path, body=body, headers=headers)


class _SettingsPatch:
    """Context manager to override ``settings.PAYMOS`` under both real Django and stubs."""

    def __init__(self, paymos_config: Any) -> None:
        self._new = paymos_config
        self._had = False
        self._old: Any = None

    def __enter__(self) -> None:
        self._had = hasattr(django_settings, "PAYMOS")
        if self._had:
            self._old = getattr(django_settings, "PAYMOS")
        setattr(django_settings, "PAYMOS", self._new)

    def __exit__(self, *exc_info: Any) -> None:
        if self._had:
            setattr(django_settings, "PAYMOS", self._old)
        elif hasattr(django_settings, "PAYMOS"):
            delattr(django_settings, "PAYMOS")


class ProductFactsAndMetadataTests(unittest.TestCase):
    def test_product_asset_and_network_constants(self) -> None:
        self.assertEqual(PAYMOS_DEFAULT_BASE_URL, "https://api.paymos.io")
        self.assertEqual(PAYMOS_STABLECOINS, ("USDT", "USDC", "USD1", "DAI"))
        self.assertEqual(PAYMOS_GOLD_BACKED_ASSETS, ("XAUT",))
        self.assertFalse("XAUT" in PAYMOS_STABLECOINS)
        self.assertEqual(len(PAYMOS_ACCEPTED_ASSETS), 5)
        self.assertEqual(len(PAYMOS_DEPOSIT_NETWORKS), 13)
        self.assertEqual(len(PAYMOS_WITHDRAWAL_NETWORKS), 11)
        self.assertIn("NEAR", PAYMOS_DEPOSIT_NETWORKS)
        self.assertIn("SUI", PAYMOS_DEPOSIT_NETWORKS)
        self.assertNotIn("NEAR", PAYMOS_WITHDRAWAL_NETWORKS)
        self.assertNotIn("SUI", PAYMOS_WITHDRAWAL_NETWORKS)
        for asset in PAYMOS_ACCEPTED_ASSETS:
            self.assertTrue(is_accepted_crypto_asset(asset))
            self.assertTrue(is_accepted_crypto_asset(asset.lower()))
        for fiat in ("USD", "EUR", "GBP", "JPY"):
            self.assertFalse(is_accepted_crypto_asset(fiat))

    def test_single_source_version_and_user_agent(self) -> None:
        pyproject_text = (Path(_PACKAGE_ROOT) / "pyproject.toml").read_text(encoding="utf-8")
        match = re.search(r'^version\s*=\s*"([^"]+)"', pyproject_text, re.MULTILINE)
        self.assertIsNotNone(match)
        assert match is not None
        self.assertRegex(match.group(1), r"^\d+\.\d+\.\d+$")
        self.assertEqual(django_paymos.__version__, match.group(1))
        self.assertEqual(PAYMOS_USER_AGENT, f"paymos-django/{django_paymos.__version__}")
        changelog_text = (Path(_PACKAGE_ROOT) / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertRegex(
            changelog_text,
            re.compile(rf"^## \[{re.escape(django_paymos.__version__)}\]", re.MULTILINE),
        )

    def test_django_app_config_and_urls(self) -> None:
        self.assertEqual(PaymosConfig.name, "django_paymos")
        self.assertEqual(PaymosConfig.verbose_name, "Paymos Crypto Payments")
        self.assertEqual(len(paymos_urlpatterns), 1)
        self.assertEqual(paymos_urlpatterns[0].name, "paymos-webhook")
        self.assertTrue(getattr(paymos_webhook_view, "csrf_exempt", False))
        # Lazy top-level re-exports via PEP 562 __getattr__
        self.assertIs(django_paymos.PaymosConfig, PaymosConfig)
        self.assertIs(django_paymos.paymos_webhook_received, paymos_webhook_received)
        self.assertIs(django_paymos.PaymosWebhookView, PaymosWebhookView)
        if REAL_DJANGO:
            from django.test import Client
            from django.urls import reverse

            url = reverse("django_paymos:paymos-webhook")
            self.assertEqual(url, "/paymos/webhook/")

            # End-to-end through real Django URL routing and CsrfViewMiddleware
            body = (
                b'{"event_id":"evt_csrf_e2e","event_type":"invoice.paid","version":1,'
                b'"occurred_at":1700000000,"data":{"invoice_id":"inv_csrf"}}'
            )
            now_ts = int(time.time())
            secret = "whsec_real_django_e2e"
            sig = build_webhook_signature_header(secret, now_ts, body)
            django_client = Client(enforce_csrf_checks=True)
            with _SettingsPatch({"WEBHOOK_SECRET": secret}):
                resp = django_client.post(
                    url,
                    data=body,
                    content_type="application/json",
                    HTTP_X_WEBHOOK_SIGNATURE=sig,
                )
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(json.loads(resp.content.decode("utf-8")), {"received": True})


class ConformanceSigningTests(unittest.TestCase):
    def test_vector_post_signing(self) -> None:
        body = '{"amount":"10.00"}'
        self.assertEqual(
            sha256_hex(body),
            "e9eb495accbce2a0e95bbe079b9f9e42ccae20371c1516e3ed3036d2a787cf53",
        )
        signed = sign_request(
            api_key="pk_test_key",
            api_secret="sk_test_secret",
            timestamp="1700000000",
            method="POST",
            path="/v1/invoices",
            query="",
            body=body,
        )
        self.assertEqual(signed.body_hash, "e9eb495accbce2a0e95bbe079b9f9e42ccae20371c1516e3ed3036d2a787cf53")
        self.assertEqual(signed.signature, "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=")
        self.assertEqual(
            signed.authorization,
            "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=",
        )
        self.assertEqual(signed.headers[PAYMOS_TIMESTAMP_HEADER], "1700000000")
        self.assertEqual(signed.headers["Authorization"], signed.authorization)

    def test_vector_post_empty_body_signing(self) -> None:
        self.assertEqual(sha256_hex(""), "")
        self.assertEqual(sha256_hex(b""), "")
        self.assertEqual(sha256_hex(None), "")
        signed = sign_request(
            api_key="pk_test_key",
            api_secret="sk_test_secret",
            timestamp="1700000000",
            method="POST",
            path="/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel",
            query="",
            body="",
        )
        self.assertEqual(signed.body_hash, "")
        self.assertTrue(signed.string_to_sign.endswith("\n"))
        self.assertEqual(signed.signature, "3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=")
        self.assertEqual(
            signed.authorization,
            "HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=",
        )

    def test_vector_get_query_signing(self) -> None:
        query = canonicalize_query(
            {
                "status": ["paid_over", "paid"],
                "project_id": "prj/a",
                "limit": 50,
            }
        )
        self.assertEqual(query, "?limit=50&project_id=prj%2Fa&status=paid&status=paid_over")
        signed = sign_request(
            api_key="pk_test_key",
            api_secret="sk_test_secret",
            timestamp=1700000000,
            method="GET",
            path="/v1/invoices",
            query=query,
            body="",
        )
        self.assertEqual(signed.signature, "O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=")

    def test_canonicalize_query_string_rfc3986_plus_and_malformed_rejection(self) -> None:
        # M-1: '+' must be preserved as %2B (never corrupted into %20)
        self.assertEqual(
            canonicalize_query("?created_from=2026-01-01T00:00:00+02:00"),
            "?created_from=2026-01-01T00%3A00%3A00%2B02%3A00",
        )
        self.assertEqual(
            canonicalize_query("status=paid_over&limit=50&project_id=prj%2Fa&status=paid"),
            "?limit=50&project_id=prj%2Fa&status=paid&status=paid_over",
        )
        bad_queries = [
            "?&&",
            "??a=1",
            "?a=1&",
            "?&a=1",
            "?a=1&&b=2",
            "?a=1?b=2",
            "?a",
            "?a=",
            "?=1",
            "?a=%ZZ",
            "?a=%2",
            "?a=caf\u00e9",
            "?a=1\r\n",
            "?a=%00",
        ]
        for bad_q in bad_queries:
            with self.subTest(query=bad_q):
                with self.assertRaises(ValueError):
                    canonicalize_query(bad_q)

        # H-4: sign_request also rejects non-ASCII and '??' string queries
        for bad_q in ("??a=1", "?a=caf\u00e9", "?a=%ZZ", "?a=1?b=2"):
            with self.subTest(sign_query=bad_q):
                with self.assertRaises(ValueError):
                    sign_request("pk_test_key", "sk_test_secret", 1700000000, "GET", "/v1/invoices", query=bad_q)

    def test_vector_webhook_dual_v1_rotation(self) -> None:
        secret = "whsec_test_secret"
        raw_body = (
            '{"event_id":"evt_123","event_type":"invoice.paid","version":1,'
            '"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}'
        )
        expected_sig = "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"
        header = (
            "t=1700000000,"
            "v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,"
            f"v1={expected_sig}"
        )
        self.assertEqual(sign_webhook_payload(secret, 1700000000, raw_body), expected_sig)
        self.assertTrue(
            verify_webhook_signature(
                raw_body.encode("utf-8"),
                header,
                secret,
                tolerance_seconds=300,
                now_seconds=1700000000,
            )
        )
        detail = verify_webhook_signature_detailed(
            raw_body.encode("utf-8"),
            header,
            secret,
            tolerance_seconds=300,
            now_seconds=1700000000,
        )
        self.assertTrue(detail.valid)
        self.assertEqual(detail.matched_index, 1)
        self.assertEqual(detail.signature_count, 2)

    def test_all_ton_webhook_fixtures(self) -> None:
        self.assertEqual(len(TON_WEBHOOK_FIXTURES), 16)
        for fixture in TON_WEBHOOK_FIXTURES:
            with self.subTest(fixture=fixture["name"]):
                ok = verify_webhook_signature(
                    fixture["raw_body"].encode("utf-8"),
                    fixture["header"],
                    TON_WEBHOOK_SECRET,
                    tolerance_seconds=300,
                    now_seconds=TON_WEBHOOK_NOW,
                )
                self.assertTrue(ok)

    def test_webhook_fail_closed_edge_cases_and_dos_guards(self) -> None:
        secret = "whsec_test_secret"
        body = b'{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}'
        valid_sig = sign_webhook_payload(secret, 1700000000, body)
        valid_header = f"t=1700000000,v1={valid_sig}"

        # Missing, empty, or lone-surrogate secret (M-9)
        for bad_secret in (None, "", "   ", "\ud800"):
            self.assertFalse(verify_webhook_signature(body, valid_header, bad_secret, now_seconds=1700000000))

        # M-9: None and lone-surrogate raw_body fail closed
        with self.assertRaises(TypeError):
            sign_webhook_payload(secret, 1700000000, None)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            sign_webhook_payload(secret, 1700000000, "\ud800")
        res_none = verify_webhook_signature_detailed(None, valid_header, secret, now_seconds=1700000000)  # type: ignore[arg-type]
        self.assertFalse(res_none.valid)
        self.assertEqual(res_none.reason, "invalid_body")
        res_surr = verify_webhook_signature_detailed("\ud800", valid_header, secret, now_seconds=1700000000)
        self.assertFalse(res_surr.valid)
        self.assertEqual(res_surr.reason, "invalid_body")

        # Duplicate / zero (L-2) / leading-zero / >12-digit DoS (H-1) / non-64-hex v1=
        bad_headers = [
            None,
            "",
            "   ",
            f"t=0,v1={valid_sig}",  # L-2: reject timestamp 0
            f"t={'9' * 5000},v1={valid_sig}",  # H-1: Python 3.11+ int() digit-limit DoS
            f"t=1000000000000,v1={valid_sig}",  # 13 digits > 12-digit cap
            f"t=1700000000,t=1700000000,v1={valid_sig}",
            f"t=01700000000,v1={valid_sig}",
            f"t=-1700000000,v1={valid_sig}",
            f"t=1700000000.0,v1={valid_sig}",
            f"t=abc,v1={valid_sig}",
            f"t=1700000000,,v1={valid_sig}",
            f"t=1700000000,v1={valid_sig},",
            f"t=1700000000,v1={valid_sig[:-1]}",  # 63 hex
            f"t=1700000000,v1={valid_sig}a",  # 65 hex
            f"t=1700000000,v1={'g' * 64}",  # non-hex
            f"t=1700000000,v1=short,v1={valid_sig}",  # malformed v1 mixed with valid v1 -> fail closed
            "t=1700000000",  # missing v1
            f"v1={valid_sig}",  # missing t
            f"t=1700000000,v1={valid_sig}\r\n",  # control chars
            f"t=1700000000,v1={valid_sig}\x85",  # C1 control char
        ]
        for bad_header in bad_headers:
            with self.subTest(header=repr(bad_header)[:60]):
                self.assertIsNone(parse_webhook_signature_header(bad_header))
                self.assertFalse(verify_webhook_signature(body, bad_header, secret, now_seconds=1700000000))

        # L-2: sign_request and sign_webhook_payload reject timestamp 0 and > 999_999_999_999
        for bad_ts in (0, "0", -1, "01700000000", 1_000_000_000_000, "9" * 5000, True):
            with self.subTest(bad_ts=repr(bad_ts)[:30]):
                with self.assertRaises(ValueError):
                    sign_request("pk_test_key", "sk_test_secret", bad_ts, "GET", "/v1/invoices")  # type: ignore[arg-type]
        for bad_wh_ts in (0, -1, 1_000_000_000_000, True):
            with self.assertRaises(ValueError):
                sign_webhook_payload(secret, bad_wh_ts, body)

        # Uppercase hex v1= is valid 64-hex
        self.assertTrue(
            verify_webhook_signature(body, f"t=1700000000,v1={valid_sig.upper()}", secret, now_seconds=1700000000)
        )

        # Bounded tolerance (0..86400)
        self.assertTrue(verify_webhook_signature(body, valid_header, secret, tolerance_seconds=0, now_seconds=1700000000))
        self.assertFalse(verify_webhook_signature(body, valid_header, secret, tolerance_seconds=0, now_seconds=1700000001))
        self.assertTrue(verify_webhook_signature(body, valid_header, secret, tolerance_seconds=300, now_seconds=1700000300))
        self.assertFalse(verify_webhook_signature(body, valid_header, secret, tolerance_seconds=300, now_seconds=1700000301))
        self.assertFalse(verify_webhook_signature(body, valid_header, secret, tolerance_seconds=300, now_seconds=1699999699))
        for bad_tol in (-1, 86401, True, False, 300.5, "300"):  # type: ignore[list-item]
            self.assertFalse(verify_webhook_signature(body, valid_header, secret, tolerance_seconds=bad_tol, now_seconds=1700000000))

        # Invalid now_seconds
        for bad_now in (0, -1, True, False, 1700000000.5, "1700000000", 1_000_000_000_000):  # type: ignore[list-item]
            self.assertFalse(verify_webhook_signature(body, valid_header, secret, now_seconds=bad_now))

    def test_api_key_ascii_and_api_secret_c1_utf8_validation(self) -> None:
        # H-4: strict printable ASCII excluding whitespace and ':' for api_key
        bad_keys = [
            "",
            " ",
            "pk_test\r\nX-Injected: 1",
            "pk_test\nfoo",
            "pk_test\rfoo",
            "pk_test\x00foo",
            "pk_test\tfoo",
            "pk_test foo",
            "pk_test\u00a0foo",
            "pk_test:evil",
            "pk_test_\u00e9",  # non-ASCII
            "pk_test_\U0001f511",  # non-ASCII emoji
            "pk_test_\x7f",  # DEL
        ]
        for bad_key in bad_keys:
            with self.subTest(api_key=repr(bad_key)):
                with self.assertRaises(ValueError):
                    sign_request(bad_key, "sk_test", 1700000000, "GET", "/v1/invoices")
                with self.assertRaises(PaymosConfigurationError):
                    PaymosClient(api_key=bad_key, api_secret="sk_test")

        # H-4: api_secret rejects C1 controls (\x80-\x9f) and lone surrogates
        for bad_secret in ("", "   ", "sk_\x00", "sk_\r\n", "sk_\x85", "sk_\x9f", "sk_\ud800"):
            with self.subTest(api_secret=repr(bad_secret)):
                with self.assertRaises(ValueError):
                    sign_request("pk_test_key", bad_secret, 1700000000, "GET", "/v1/invoices")
                with self.assertRaises(PaymosConfigurationError):
                    PaymosClient(api_key="pk_test_key", api_secret=bad_secret)


class AntiSsrfBaseUrlTests(unittest.TestCase):
    def test_valid_public_https_root_urls(self) -> None:
        valid_urls = [
            "https://api.paymos.io",
            "https://api.paymos.io/",
            "HTTPS://API.PAYMOS.IO/",
            "https://api.paymos.io:443",
            "https://api.paymos.io:8443",
            "https://api.paymos.io:8443/",
            "https://api.example.com",
            "https://api.xn--p1ai",
            "https://api.xn--80aswg/",
            "https://1.1.1.1",
            "https://8.8.8.8:8443/",
            "https://[2606:4700:4700::1111]",
            "https://[2001:4860:4860::8888]:8443/",
        ]
        for url in valid_urls:
            with self.subTest(url=url):
                self.assertTrue(is_valid_base_url(url))

        self.assertEqual(normalize_base_url("HTTPS://API.PAYMOS.IO:443/"), "https://api.paymos.io")
        self.assertEqual(normalize_base_url("https://api.paymos.io:8443/"), "https://api.paymos.io:8443")

    def test_rejected_ssrf_and_malformed_urls(self) -> None:
        invalid_urls = [
            # Empty / whitespace / control chars / non-ASCII
            "",
            " ",
            " https://api.paymos.io",
            "https://api.paymos.io ",
            "https://api.paymos.io\r\n",
            "https://api.paymos.io\x00",
            "https://127\u30020\u30020\u30021",
            # Cleartext / non-HTTPS schemes
            "http://api.paymos.io",
            "http://127.0.0.1",
            "http://localhost:8000",
            "ftp://api.paymos.io",
            "file:///etc/passwd",
            # Userinfo / query / fragment / backslashes / non-root paths
            "https://user:pass@api.paymos.io",
            "https://user@api.paymos.io",
            "https://@api.paymos.io",
            "https://api.paymos.io?foo=bar",
            "https://api.paymos.io#frag",
            "https://api.paymos.io/v1",
            "https://api.paymos.io/foo/..",
            "https://api.paymos.io/.",
            "https://api.paymos.io//",
            "https://api.paymos.io\\@127.0.0.1",
            "https://127.0.0.1\\api.paymos.io",
            # Bad ports
            "https://api.paymos.io:0",
            "https://api.paymos.io:0443",
            "https://api.paymos.io:00",
            "https://api.paymos.io:65536",
            "https://api.paymos.io:",
            "https://api.paymos.io:abc",
            # Unbalanced brackets / zone IDs
            "https://[2606:4700:4700::1111",
            "https://2606:4700:4700::1111]",
            "https://[api.paymos.io]",
            "https://api.[paymos].io",
            "https://[2606:4700:4700::1111%25eth0]",
            "https://[fe80::1%25eth0]",
            # Non-canonical IPv4 encodings (hex, octal, shorthand, integer, leading-zero, trailing dot)
            "https://0x7f000001",
            "https://0x7f.0.0.1",
            "https://0177.0.0.1",
            "https://127.1",
            "https://127.0.1",
            "https://2130706433",
            "https://08.8.8.8",
            "https://1.2.3.04",
            "https://8.8.8.8.",
            "https://127.0.0.0x1",
            # Private / loopback / link-local / CGNAT / reserved IPv4
            "https://0.0.0.0",
            "https://10.0.0.1",
            "https://100.64.0.1",
            "https://127.0.0.1",
            "https://169.254.169.254",
            "https://172.16.0.1",
            "https://192.0.0.1",
            "https://192.0.2.1",
            "https://192.88.99.1",
            "https://192.168.1.1",
            "https://198.18.0.1",
            "https://198.51.100.1",
            "https://203.0.113.1",
            "https://224.0.0.1",
            "https://240.0.0.1",
            "https://255.255.255.255",
            # Non-2000::/3 and reserved IPv6
            "https://[::]",
            "https://[::1]",
            "https://[::127.0.0.1]",
            "https://[::ffff:127.0.0.1]",
            "https://[::ffff:8.8.8.8]",
            "https://[64:ff9b::127.0.0.1]",
            "https://[64:ff9b::8.8.8.8]",
            "https://[64:ff9b:1::1]",
            "https://[100::1]",
            "https://[fc00::1]",
            "https://[fd00::1]",
            "https://[fe80::1]",
            "https://[fec0::1]",
            "https://[ff02::1]",
            "https://[2001:0000:4136:e378:8000:63bf:3fff:fdd2]",  # Teredo
            "https://[2001:2::1]",  # Benchmarking
            "https://[2001:10::1]",  # ORCHID
            "https://[2001:20::1]",  # ORCHIDv2
            "https://[2001:db8::1]",  # Documentation RFC 3849
            "https://[2002:0808:0808::1]",  # 6to4
            "https://[3fff::1]",  # Documentation RFC 9637
            "https://[3fff:0fff::1]",  # Documentation RFC 9637
            # Trailing dots / double dots / internal hosts / invalid & bogus punycode TLDs (M-8)
            "https://api.paymos.io.",
            "https://.api.paymos.io",
            "https://api..paymos.io",
            "https://localhost",
            "https://localhost.",
            "https://ip6-localhost",
            "https://metadata",
            "https://redis",
            "https://app.localhost",
            "https://printer.local",
            "https://svc.internal",
            "https://box.localdomain",
            "https://router.home.arpa",
            "https://host.lan",
            "https://example.a",
            "https://example.123",
            "https://example.xn--",
            "https://example.xn---bad",
            "https://example.xn--bad-",
            "https://a.xn--a",  # M-8: invalid/bogus punycode TLD
            "https://a.xn--123",  # M-8: non-alphabetic punycode TLD
        ]
        for url in invalid_urls:
            with self.subTest(url=url):
                self.assertFalse(is_valid_base_url(url))
                with self.assertRaises(PaymosConfigurationError):
                    normalize_base_url(url)


class PaymosClientTests(unittest.TestCase):
    def _make_client(self, responder: Any, **kwargs: Any) -> PaymosClient:
        return PaymosClient(
            api_key="pk_test_key",
            api_secret="sk_test_secret",
            project_id="prj_default",
            transport=responder,
            clock=lambda: 1700000000.0,
            sleep=lambda _s: None,
            **kwargs,
        )

    def test_init_project_id_type_and_nul_validation(self) -> None:
        # L-1: project_id must be str or None, never int/bool/blank/NUL
        for bad_pid in (123, True, "", "   ", "prj_\x00bad"):
            with self.subTest(project_id=repr(bad_pid)):
                with self.assertRaises(PaymosConfigurationError):
                    PaymosClient(api_key="pk_test_key", api_secret="sk_test_secret", project_id=bad_pid)  # type: ignore[arg-type]

    def test_from_settings_uses_django_settings(self) -> None:
        calls: list[dict[str, Any]] = []

        def transport(method: str, url: str, headers: Any, body: bytes | None, timeout: float) -> ClientHttpResponse:
            calls.append({"method": method, "url": url, "headers": dict(headers), "body": body, "timeout": timeout})
            return ClientHttpResponse(200, '{"server_time": 1700000000}', {})

        with _SettingsPatch(
            {
                "API_KEY": "pk_test_key",
                "API_SECRET": "sk_test_secret",
                "PROJECT_ID": "prj_from_settings",
                "TIMEOUT_SECONDS": 12.5,
            }
        ):
            cfg = get_settings()
            self.assertEqual(cfg.base_url, "https://api.paymos.io")
            self.assertEqual(cfg.webhook_tolerance_seconds, 300)
            client = PaymosClient.from_settings(transport=transport, clock=lambda: 1700000000.0)
            res = client.get_time()

        self.assertEqual(res, {"server_time": 1700000000})
        self.assertEqual(calls[0]["url"], "https://api.paymos.io/v1/time")
        self.assertEqual(calls[0]["timeout"], 12.5)
        self.assertIsNone(calls[0]["body"])
        self.assertNotIn("Content-Type", calls[0]["headers"])
        self.assertTrue(calls[0]["headers"]["Authorization"].startswith("HMAC-SHA256 pk_test_key:"))
        self.assertEqual(calls[0]["headers"]["X-Request-Timestamp"], "1700000000")

    def test_request_path_hijack_and_percent_encoded_traversal_blocked(self) -> None:
        called = False

        def transport(*_args: Any) -> ClientHttpResponse:
            nonlocal called
            called = True
            return ClientHttpResponse(200, "{}", {})

        client = self._make_client(transport)
        bad_paths = [
            "v1/invoices",
            "//evil.com/v1/invoices",
            "https://evil.com/v1/invoices",
            "/v1/invoices?injected=1",
            "/v1/invoices#frag",
            "/v1/invoices\\evil",
            "/v1/invoices\r\nX-Test: 1",
            "/v1/invoices/../withdrawals",
            "/v1/./invoices",
            "/v1/invoices with space",
            # H-4: percent-encoded traversal, separators, NUL/controls, invalid %, non-ASCII
            "/v1/invoices/%2e%2e/withdrawals",
            "/v1/invoices/%2E%2E/withdrawals",
            "/v1/invoices/.%2e/withdrawals",
            "/v1/invoices/%2e/withdrawals",
            "/v1/invoices/%2fsecret",
            "/v1/invoices/%5csecret",
            "/v1/invoices/%00",
            "/v1/invoices/%0d%0a",
            "/v1/invoices/%c2%85",  # C1 control U+0085
            "/v1/invoices/%ZZ",
            "/v1/invoices/%2",
            "/v1/invoices/caf\u00e9",
        ]
        for bad_path in bad_paths:
            with self.subTest(path=bad_path):
                with self.assertRaises(ValueError):
                    validate_request_path(bad_path)
                with self.assertRaises(PaymosConfigurationError):
                    client.request("GET", bad_path)
        self.assertFalse(called)

    def test_request_rejects_nan_infinity_and_lone_surrogates_in_payload(self) -> None:
        # M-5: strict RFC 8259 JSON serialization
        client = self._make_client(lambda *_: ClientHttpResponse(200, "{}", {}))
        for bad_payload in ({"x": float("nan")}, {"x": float("inf")}, {"x": float("-inf")}, {"x": "\ud800"}):
            with self.subTest(payload=repr(bad_payload)):
                with self.assertRaises(PaymosConfigurationError):
                    client.request("POST", "/v1/invoices", payload=bad_payload)

    def test_create_invoice_fiat_rejects_network_and_crypto_keeps_network(self) -> None:
        sent_bodies: list[dict[str, Any]] = []

        def transport(method: str, url: str, headers: Any, body: bytes | None, timeout: float) -> ClientHttpResponse:
            assert body is not None
            sent_bodies.append(json.loads(body.decode("utf-8")))
            return ClientHttpResponse(201, '{"invoice_id":"inv_1","status":"awaiting_client"}', {})

        client = self._make_client(transport)

        # H-3: Passing `network` on a fiat invoice MUST raise PaymosConfigurationError (never silently discard)
        with self.assertRaises(PaymosConfigurationError):
            client.create_invoice(amount="47.00", currency="USD", network="TRC20", external_order_id="ord-fiat-net")
        # H-3: Blank or non-string `network` MUST raise PaymosConfigurationError
        for bad_net in ("", "   ", 123, "TRC20\x00"):
            with self.assertRaises(PaymosConfigurationError):
                client.create_invoice(
                    amount="47.00",
                    currency="USDT",
                    network=bad_net,  # type: ignore[arg-type]
                    external_order_id="ord-bad-net",
                )
        self.assertEqual(len(sent_bodies), 0)

        # Fiat invoice omitting `network` succeeds and omits `network` on wire
        client.create_invoice(
            amount="47.00",
            currency="usd",
            external_order_id="\U0001f600" * 64,  # 128 UTF-16 code units -> accepted
            products=[
                {"title": "Studio Pro", "description": None, "quantity": 2, "unit_amount": "0.00"},
                {"title": "Add-on", "description": "Priority", "quantity": 1, "unit_amount": "47.00"},
            ],
        )
        self.assertNotIn("network", sent_bodies[0])
        self.assertEqual(sent_bodies[0]["project_id"], "prj_default")
        self.assertEqual(sent_bodies[0]["currency"], "USD")
        self.assertNotIn("description", sent_bodies[0]["products"][0])
        self.assertEqual(sent_bodies[0]["products"][0]["unit_amount"], "0.00")
        self.assertEqual(sent_bodies[0]["products"][1]["description"], "Priority")

        # Crypto invoice keeps `network`
        client.create_invoice(
            amount="100.50",
            currency="xaut",
            network="erc20",
            external_order_id="order-gold-1",
        )
        self.assertEqual(sent_bodies[1]["currency"], "XAUT")
        self.assertEqual(sent_bodies[1]["network"], "ERC20")

    def test_create_invoice_validation_rules_whitespace_nul_and_bounds(self) -> None:
        client = self._make_client(lambda *_: ClientHttpResponse(201, "{}", {}))

        # Decimal amount bounds + M-2 whitespace rejection
        self.assertTrue(is_valid_decimal_amount("9" * 20 + "." + "9" * 18))
        self.assertTrue(is_valid_non_negative_decimal_amount("0"))
        self.assertTrue(is_valid_non_negative_decimal_amount("0.00"))
        for ws_val in (" 0.00 ", "\t0.00\n", " 10.00", "10.00 "):
            self.assertFalse(is_valid_non_negative_decimal_amount(ws_val))
            self.assertFalse(is_valid_decimal_amount(ws_val))

        for bad_amount in (
            "0",
            "0.00",
            " 10.00 ",
            "\t10.00\n",
            "-10.00",
            "+10.00",
            "01.00",
            "1e5",
            "1.",
            ".5",
            "9" * 21,
            "1." + "1" * 19,
        ):
            with self.subTest(amount=repr(bad_amount)):
                self.assertFalse(is_valid_decimal_amount(bad_amount))
                with self.assertRaises(PaymosConfigurationError):
                    client.create_invoice(amount=bad_amount, currency="USD", external_order_id="ord-1")

        # UTF-16 length > 128 and embedded NUL rejected (L-1)
        self.assertEqual(utf16_len("\U0001f600" * 65), 130)
        with self.assertRaises(PaymosConfigurationError):
            client.create_invoice(amount="10.00", currency="USD", external_order_id="\U0001f600" * 65)
        with self.assertRaises(PaymosConfigurationError):
            client.create_invoice(amount="10.00", currency="USD", external_order_id="ord\x001")

        # L-1: client_id bounds & NUL
        with self.assertRaises(PaymosConfigurationError):
            client.create_invoice(amount="10.00", currency="USD", external_order_id="ord-1", client_id="c\x001")
        with self.assertRaises(PaymosConfigurationError):
            client.create_invoice(
                amount="10.00", currency="USD", external_order_id="ord-1", client_id="\U0001f600" * 101
            )

        # M-2 & L-1: product unit_amount whitespace, NUL, title/description length, int32 quantity cap
        bad_products = [
            {"title": "Bad", "quantity": 1, "unit_amount": "-1.00"},
            {"title": "Bad", "quantity": 1, "unit_amount": " 0.00 "},
            {"title": "Bad", "quantity": 1, "unit_amount": "\t1.00\n"},
            {"title": "Bad\x00Title", "quantity": 1, "unit_amount": "1.00"},
            {"title": "A" * 201, "quantity": 1, "unit_amount": "1.00"},
            {"title": "Ok", "description": "Bad\x00Desc", "quantity": 1, "unit_amount": "1.00"},
            {"title": "Ok", "description": "D" * 2001, "quantity": 1, "unit_amount": "1.00"},
            {"title": "Ok", "quantity": 2_147_483_648, "unit_amount": "1.00"},
        ]
        for prod in bad_products:
            with self.subTest(product=str(prod)[:60]):
                with self.assertRaises(PaymosConfigurationError):
                    client.create_invoice(
                        amount="10.00", currency="USD", external_order_id="ord-prod", products=[prod]
                    )

    def test_list_invoices_and_list_refunds_strict_filter_validation(self) -> None:
        # M-6: strict type validation on string filters and status lists
        client = self._make_client(lambda *_: ClientHttpResponse(200, '{"items":[],"next_cursor":null}', {}))

        for bad_kwargs in (
            {"project_id": 123},
            {"cursor": 456},
            {"external_order_id": 789},
            {"project_id": "   "},
            {"status": [None]},
            {"status": [123]},
            {"status": ["paid", "paid"]},
            {"status": ["  "]},
            {"status": ""},
        ):
            with self.subTest(list_invoices=bad_kwargs):
                with self.assertRaises(PaymosConfigurationError):
                    client.list_invoices(**bad_kwargs)  # type: ignore[arg-type]

        for bad_kwargs in (
            {"invoice_id": 123},
            {"created_from": 1700000000},
            {"created_to": 1700000000},
            {"cursor": 123},
            {"status": [None]},
            {"status": [123]},
            {"status": ["completed", "completed"]},
            {"status": [" "]},
        ):
            with self.subTest(list_refunds=bad_kwargs):
                with self.assertRaises(PaymosConfigurationError):
                    client.list_refunds(**bad_kwargs)  # type: ignore[arg-type]

    def test_cancel_invoice_and_create_refund_validation(self) -> None:
        captured: list[tuple[str, str, dict[str, Any]]] = []

        def transport(method: str, url: str, headers: Any, body: bytes | None, timeout: float) -> ClientHttpResponse:
            assert body is not None
            captured.append((method, url, json.loads(body.decode("utf-8"))))
            return ClientHttpResponse(201, '{"ok":true}', {})

        client = self._make_client(transport)

        # cancel_invoice: 1..500 UTF-16 code units, no NUL
        for bad_reason in ("", "   ", "\U0001f600" * 251, "bad\x00reason"):
            with self.assertRaises(PaymosConfigurationError):
                client.cancel_invoice("inv_1", bad_reason)
        with self.assertRaises(PaymosConfigurationError):
            client.cancel_invoice("..", "valid reason")

        client.cancel_invoice("inv_1", "\U0001f600" * 250)  # exactly 500 UTF-16 units
        self.assertEqual(captured[-1][1], "https://api.paymos.io/v1/invoices/inv_1/cancel")
        self.assertEqual(captured[-1][2], {"reason": "\U0001f600" * 250})

        # create_refund: requires invoice_id, mode in full|overpayment, external_order_id 1..200 UTF-16 units, no NUL
        for bad_mode in ("partial", "FULL", ""):
            with self.assertRaises(PaymosConfigurationError):
                client.create_refund(invoice_id="inv_1", mode=bad_mode, external_order_id="ref-1")
        for bad_ext in ("", "   ", "\U0001f600" * 101, "ref\x001"):
            with self.assertRaises(PaymosConfigurationError):
                client.create_refund(invoice_id="inv_1", mode="full", external_order_id=bad_ext)
        with self.assertRaises(TypeError):
            client.create_refund(  # type: ignore[call-arg]
                invoice_id="inv_1", mode="full", external_order_id="ref-1", amount="10.00"
            )

        client.create_refund(invoice_id="inv_1", mode="overpayment", external_order_id="\U0001f600" * 100)
        self.assertEqual(captured[-1][1], "https://api.paymos.io/v1/refunds")
        self.assertEqual(
            captured[-1][2],
            {"invoice_id": "inv_1", "mode": "overpayment", "external_order_id": "\U0001f600" * 100},
        )

    def test_retry_policy_http_exception_retry_after_cap_and_bounded_reads(self) -> None:
        # No redirect following handler returns None unconditionally
        handler = _NoRedirectHandler()
        self.assertIsNone(handler.redirect_request(None, None, 302, "Found", None, "http://127.0.0.1"))  # type: ignore[arg-type]

        # H-1: Retry-After digit-limit DoS and OverflowError protection
        self.assertEqual(_parse_retry_after_seconds({"Retry-After": "9" * 5000}), MAX_RETRY_DELAY_SECONDS)
        self.assertEqual(_parse_retry_after_seconds({"Retry-After": "0" * 5000 + "5"}), 5.0)
        self.assertEqual(_parse_retry_after_seconds({"Retry-After": "0" * 5000}), 0.0)

        # L-3: Bounded response reader rejects payloads > MAX_RESPONSE_BYTES
        oversized = io.BytesIO(b"a" * (MAX_RESPONSE_BYTES + 1))
        with self.assertRaises(PaymosError):
            _read_bounded_response(oversized)
        ok_stream = io.BytesIO(b'{"ok":true}')
        self.assertEqual(_read_bounded_response(ok_stream), '{"ok":true}')

        # M-5: GET retries on OSError, http.client.HTTPException, and 503
        attempts = {"count": 0}
        sleeps: list[float] = []

        def flaky_get(method: str, url: str, headers: Any, body: bytes | None, timeout: float) -> ClientHttpResponse:
            attempts["count"] += 1
            if attempts["count"] == 1:
                raise http.client.RemoteDisconnected("closed without response")
            if attempts["count"] == 2:
                return ClientHttpResponse(503, '{"status":503,"title":"Unavailable"}', {})
            return ClientHttpResponse(200, '{"items":[],"next_cursor":null}', {})

        client = PaymosClient(
            api_key="pk_test_key",
            api_secret="sk_test_secret",
            transport=flaky_get,
            clock=lambda: 1700000000.0,
            sleep=sleeps.append,
        )
        page = client.list_invoices(limit=10)
        self.assertEqual(page, {"items": [], "next_cursor": None})
        self.assertEqual(attempts["count"], 3)
        self.assertEqual(len(sleeps), 2)

        # POST does NOT retry HTTPException or 503
        post_http_exc_calls = {"count": 0}

        def post_http_exc(*_args: Any) -> ClientHttpResponse:
            post_http_exc_calls["count"] += 1
            raise http.client.BadStatusLine("bad")

        with self.assertRaises(PaymosError):
            self._make_client(post_http_exc).create_invoice(amount="10.00", currency="USD", external_order_id="ord-exc")
        self.assertEqual(post_http_exc_calls["count"], 1)

        # POST DOES retry on 429 respecting Retry-After
        post_429_calls = {"count": 0}
        post_sleeps: list[float] = []

        def post_429(*_args: Any) -> ClientHttpResponse:
            post_429_calls["count"] += 1
            if post_429_calls["count"] == 1:
                return ClientHttpResponse(429, '{"status":429,"code":"rate_limit"}', {"Retry-After": "2"})
            return ClientHttpResponse(201, '{"invoice_id":"inv_ok"}', {})

        client_429 = PaymosClient(
            api_key="pk_test_key",
            api_secret="sk_test_secret",
            project_id="prj_1",
            transport=post_429,
            clock=lambda: 1700000000.0,
            sleep=post_sleeps.append,
        )
        created = client_429.create_invoice(amount="10.00", currency="USD", external_order_id="ord-429")
        self.assertEqual(created["invoice_id"], "inv_ok")
        self.assertEqual(post_429_calls["count"], 2)
        self.assertEqual(post_sleeps, [2.0])

        # Multi-error RFC 9457 Problem Details preserves top-level code verbatim
        multi_problem = json.dumps(
            {
                "type": "about:blank",
                "title": "Bad Request",
                "status": 400,
                "detail": "Validation failed.",
                "code": "validation_failed",
                "errors": [{"code": "field_required", "field": "address", "message": "Required."}],
            }
        )
        err = PaymosApiError(400, multi_problem, {})
        self.assertEqual(err.code, "validation_failed")
        self.assertIsNone(err.field)
        self.assertEqual(len(err.errors), 1)
        self.assertEqual(err.errors[0]["code"], "field_required")


class PaymosWebhookViewTests(unittest.TestCase):
    SECRET = "whsec_test_secret"
    NOW = 1700000000

    def _view(self, **kwargs: Any) -> Any:
        kwargs.setdefault("now_seconds", self.NOW)
        return PaymosWebhookView.as_view(**kwargs)

    def _assert_problem_response(
        self,
        resp: Any,
        expected_status: int,
        expected_code: str,
        expected_title: str,
        expected_detail: str | None = None,
    ) -> dict[str, Any]:
        self.assertEqual(resp.status_code, expected_status)
        self.assertEqual(resp["Content-Type"], "application/problem+json; charset=utf-8")
        self.assertEqual(resp["X-Content-Type-Options"], "nosniff")
        self.assertEqual(resp["Cache-Control"], "no-store")
        raw_text = resp.content.decode("utf-8")
        payload = json.loads(raw_text)
        self.assertIsInstance(payload, dict)
        self.assertNotIn("error", payload)
        self.assertEqual(set(payload.keys()), {"type", "title", "status", "detail", "code"})
        self.assertEqual(payload["type"], f"https://paymos.io/docs/errors/codes#{expected_code}")
        self.assertEqual(payload["title"], expected_title)
        self.assertEqual(payload["status"], expected_status)
        self.assertEqual(payload["code"], expected_code)
        self.assertIsInstance(payload["detail"], str)
        self.assertTrue(payload["detail"])
        if expected_detail is not None:
            self.assertEqual(payload["detail"], expected_detail)
        parsed = parse_problem_details(raw_text, status=expected_status)
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual(parsed["type"], payload["type"])
        self.assertEqual(parsed["title"], expected_title)
        self.assertEqual(parsed["status"], expected_status)
        self.assertEqual(parsed["detail"], payload["detail"])
        self.assertEqual(parsed["code"], expected_code)
        return payload

    def _assert_uniform_invalid_signature(
        self,
        resp: Any,
        expected_bytes: bytes | None = None,
    ) -> bytes:
        self._assert_problem_response(
            resp,
            401,
            "invalid_signature",
            "Unauthorized",
            "Invalid webhook signature.",
        )
        if expected_bytes is not None:
            self.assertEqual(resp.content, expected_bytes)
        return bytes(resp.content)

    def test_error_response_helper_defaults_unknown_status_title(self) -> None:
        resp = _error_response("custom_problem", "Static problem detail.", status=418)
        self._assert_problem_response(resp, 418, "custom_problem", "Error", "Static problem detail.")

    def test_non_post_methods_return_405(self) -> None:
        view = self._view()
        with _SettingsPatch({"WEBHOOK_SECRET": self.SECRET}):
            for method in ("GET", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"):
                with self.subTest(method=method):
                    resp = view(_make_request(method=method))
                    self._assert_problem_response(
                        resp,
                        405,
                        "method_not_allowed",
                        "Method Not Allowed",
                        "Only POST requests are accepted.",
                    )
                    self.assertEqual(resp["Allow"], "POST")

    def test_server_misconfiguration_returns_uniform_401_without_disclosure(self) -> None:
        # ALL server misconfigurations MUST log via logger.error(...) server-side only and fail
        # closed with byte-identical HTTP 401 RFC 9457 invalid_signature (no 500 config disclosure
        # and no config-presence oracle).
        body = b'{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"is_test":true}}'
        sig = build_webhook_signature_header(self.SECRET, self.NOW, body)
        wrong_sig = build_webhook_signature_header("whsec_other_secret", self.NOW, body)

        with _SettingsPatch({"WEBHOOK_SECRET": self.SECRET}):
            baseline_resp = self._view()(
                _make_request("POST", body=body, headers={PAYMOS_WEBHOOK_SIGNATURE_HEADER: wrong_sig})
            )
            baseline_bytes = self._assert_uniform_invalid_signature(baseline_resp)

        # 1. Misconfigured settings.PAYMOS -> logger.error + byte-identical 401 invalid_signature
        for bad_cfg in (
            {},
            {"WEBHOOK_SECRET": ""},
            {"WEBHOOK_SECRET": "   "},
            {"WEBHOOK_SECRET": self.SECRET, "WEBHOOK_TOLERANCE_SECONDS": -1},
            {"WEBHOOK_SECRET": self.SECRET, "WEBHOOK_TOLERANCE_SECONDS": 86401},
            {"WEBHOOK_SECRET": self.SECRET, "MAX_WEBHOOK_BODY_BYTES": 0},
            {"WEBHOOK_SECRET": self.SECRET, "MAX_WEBHOOK_BODY_BYTES": True},
            "not-a-dict",
        ):
            with self.subTest(settings_paymos=repr(bad_cfg)):
                with _SettingsPatch(bad_cfg), self.assertLogs("django_paymos.views", level="ERROR") as logs:
                    resp = self._view()(_make_request("POST", body=body, headers={PAYMOS_WEBHOOK_SIGNATURE_HEADER: sig}))
                self.assertTrue(any("Paymos webhook endpoint misconfigured" in entry for entry in logs.output))
                self._assert_uniform_invalid_signature(resp, expected_bytes=baseline_bytes)
                resp_text = resp.content.decode("utf-8")
                for forbidden in (
                    "invalid_configuration",
                    "not properly configured",
                    "empty_secret",
                    "invalid_secret",
                    "invalid_tolerance",
                    "invalid_timestamp",
                    "max_body_bytes",
                    "settings.PAYMOS",
                    self.SECRET,
                ):
                    self.assertNotIn(forbidden, resp_text)

        # 2. Invalid view-level overrides -> logger.error + byte-identical 401 invalid_signature
        for bad_overrides in (
            {"webhook_secret": "\ud800"},
            {"webhook_secret": self.SECRET, "tolerance_seconds": -1},
            {"webhook_secret": self.SECRET, "tolerance_seconds": True},
            {"webhook_secret": self.SECRET, "max_body_bytes": 0},
            {"webhook_secret": self.SECRET, "max_body_bytes": True},
            {
                "webhook_secret": self.SECRET,
                "now_seconds": lambda: (_ for _ in ()).throw(RuntimeError("clock boom whsec_leak")),
            },
            {"webhook_secret": self.SECRET, "now_seconds": lambda: 0},
            {"webhook_secret": self.SECRET, "now_seconds": True},
        ):
            with self.subTest(overrides=repr(bad_overrides)):
                view = PaymosWebhookView.as_view(**bad_overrides)
                with self.assertLogs("django_paymos.views", level="ERROR") as logs:
                    resp = view(_make_request("POST", body=body, headers={PAYMOS_WEBHOOK_SIGNATURE_HEADER: sig}))
                self.assertTrue(any("Paymos webhook endpoint misconfigured" in entry for entry in logs.output))
                self._assert_uniform_invalid_signature(resp, expected_bytes=baseline_bytes)
                resp_text = resp.content.decode("utf-8")
                for forbidden in (
                    "invalid_configuration",
                    "clock boom",
                    "whsec_leak",
                    "RuntimeError",
                    self.SECRET,
                ):
                    self.assertNotIn(forbidden, resp_text)

        # 3. Oversized Content-Length returns identical 413 regardless of whether WEBHOOK_SECRET is set
        with _SettingsPatch({"WEBHOOK_SECRET": "", "MAX_WEBHOOK_BODY_BYTES": 64}):
            resp_big_unconfigured = self._view()(_make_request("POST", body=b"{}", headers={"Content-Length": "65"}))
        with _SettingsPatch({"WEBHOOK_SECRET": self.SECRET, "MAX_WEBHOOK_BODY_BYTES": 64}):
            resp_big_configured = self._view()(_make_request("POST", body=b"{}", headers={"Content-Length": "65"}))
        self.assertEqual(resp_big_unconfigured.status_code, 413)
        self.assertEqual(resp_big_unconfigured.content, resp_big_configured.content)

        # 4. Unrelated broken TIMEOUT_SECONDS in settings.PAYMOS does NOT break view with explicit webhook_secret
        with _SettingsPatch({"TIMEOUT_SECONDS": -999}):
            view = self._view(webhook_secret=self.SECRET)
            resp = view(_make_request("POST", body=body, headers={PAYMOS_WEBHOOK_SIGNATURE_HEADER: sig}))
            self.assertEqual(resp.status_code, 200)

    def test_body_size_cap_and_huge_content_length_dos_return_413(self) -> None:
        view = self._view()
        with _SettingsPatch({"WEBHOOK_SECRET": self.SECRET, "MAX_WEBHOOK_BODY_BYTES": 64}):
            # Content-Length cap
            req_cl = _make_request("POST", body=b"{}", headers={"Content-Length": "65"})
            self._assert_problem_response(
                view(req_cl),
                413,
                "payload_too_large",
                "Payload Too Large",
                "Webhook request body exceeds maximum allowed size.",
            )

            # H-1: 5000-digit Content-Length does NOT trigger Python int() ValueError DoS -> 413
            req_dos = _make_request("POST", body=b"{}", headers={"Content-Length": "9" * 5000})
            self._assert_problem_response(
                view(req_dos),
                413,
                "payload_too_large",
                "Payload Too Large",
                "Webhook request body exceeds maximum allowed size.",
            )

            # Raw body length cap
            big_body = b"{" + b" " * 100 + b"}"
            req_big = _make_request("POST", body=big_body)
            self._assert_problem_response(
                view(req_big),
                413,
                "payload_too_large",
                "Payload Too Large",
                "Webhook request body exceeds maximum allowed size.",
            )

            # RequestDataTooBig exception from Django (never leaks exception message)
            class _TooBigRequest:
                method = "POST"
                headers: dict[str, str] = {}
                META: dict[str, Any] = {}

                @property
                def body(self) -> bytes:
                    raise RequestDataTooBig("internal_django_limit_secret_marker")

            resp_too_big = view(_TooBigRequest())
            self._assert_problem_response(
                resp_too_big,
                413,
                "payload_too_large",
                "Payload Too Large",
                "Webhook request body exceeds maximum allowed size.",
            )
            self.assertNotIn("internal_django_limit_secret_marker", resp_too_big.content.decode("utf-8"))

    def test_non_bytes_body_returns_400_problem_details(self) -> None:
        class _StringBodyRequest:
            method = "POST"
            headers: dict[str, str] = {}
            META: dict[str, Any] = {}
            body = '{"event_id":"evt_1"}'

        view = self._view()
        with _SettingsPatch({"WEBHOOK_SECRET": self.SECRET}):
            resp = view(_StringBodyRequest())
            self._assert_problem_response(
                resp,
                400,
                "invalid_body",
                "Bad Request",
                "Webhook request body must be raw bytes.",
            )

    def test_raw_bytes_hmac_before_utf8_bom_and_invalid_utf8(self) -> None:
        received: list[dict[str, Any]] = []

        def on_webhook(sender: Any, **kwargs: Any) -> None:
            received.append(kwargs)

        paymos_webhook_received.connect(on_webhook)
        try:
            view = self._view()
            json_bytes = (
                b'{"event_id":"evt_bom","event_type":"invoice.paid","version":1,'
                b'"occurred_at":1700000000,"data":{"invoice_id":"inv_1","is_test":true}}'
            )
            bom_bytes = b"\xef\xbb\xbf" + json_bytes

            with _SettingsPatch({"WEBHOOK_SECRET": self.SECRET}):
                # 1. BOM-prepended body with signature computed WITHOUT BOM -> 401 invalid_signature
                sig_no_bom = build_webhook_signature_header(self.SECRET, self.NOW, json_bytes)
                resp1 = view(_make_request("POST", body=bom_bytes, headers={PAYMOS_WEBHOOK_SIGNATURE_HEADER: sig_no_bom}))
                baseline_401 = self._assert_uniform_invalid_signature(resp1)
                self.assertEqual(len(received), 0)

                # 2. BOM-signed body (HMAC over exact BOM + JSON bytes) -> 200
                sig_with_bom = build_webhook_signature_header(self.SECRET, self.NOW, bom_bytes)
                resp2 = view(_make_request("POST", body=bom_bytes, headers={PAYMOS_WEBHOOK_SIGNATURE_HEADER: sig_with_bom}))
                self.assertEqual(resp2.status_code, 200)
                self.assertEqual(json.loads(resp2.content.decode("utf-8")), {"received": True})
                self.assertEqual(len(received), 1)
                self.assertTrue(received[0]["raw_body"].startswith(b"\xef\xbb\xbf"))
                self.assertEqual(received[0]["event_id"], "evt_bom")

                # 3. Invalid UTF-8 byte 0x80 with signature computed for U+FFFD replacement -> 401 invalid_signature
                bad_utf8 = b'{"x":"' + b"\x80" + b'"}'
                replacement_utf8 = '{"x":"\ufffd"}'.encode("utf-8")
                sig_replacement = build_webhook_signature_header(self.SECRET, self.NOW, replacement_utf8)
                resp3 = view(_make_request("POST", body=bad_utf8, headers={PAYMOS_WEBHOOK_SIGNATURE_HEADER: sig_replacement}))
                self._assert_uniform_invalid_signature(resp3, expected_bytes=baseline_401)

                # 4. Validly signed invalid UTF-8 bytes -> passes HMAC, fails strict UTF-8 decode with 400
                sig_bad_utf8 = build_webhook_signature_header(self.SECRET, self.NOW, bad_utf8)
                resp4 = view(_make_request("POST", body=bad_utf8, headers={PAYMOS_WEBHOOK_SIGNATURE_HEADER: sig_bad_utf8}))
                self._assert_problem_response(
                    resp4,
                    400,
                    "invalid_utf8",
                    "Bad Request",
                    "Webhook body must be valid UTF-8.",
                )
        finally:
            paymos_webhook_received.disconnect(on_webhook)

    def test_validly_signed_invalid_deeply_nested_and_non_object_payloads_return_400(self) -> None:
        from unittest.mock import patch

        view = self._view()
        with _SettingsPatch({"WEBHOOK_SECRET": self.SECRET}):
            for raw_body, expected_code, expected_detail in [
                (b"{not-json", "invalid_json", "Webhook body must be valid JSON."),
                (b'{"a": NaN}', "invalid_json", "Webhook body must be valid JSON."),
                (b"null", "invalid_payload", "Webhook payload must be a JSON object."),
                (b"[1, 2, 3]", "invalid_payload", "Webhook payload must be a JSON object."),
                (b'"just a string"', "invalid_payload", "Webhook payload must be a JSON object."),
                (b"42", "invalid_payload", "Webhook payload must be a JSON object."),
                (b"true", "invalid_payload", "Webhook payload must be a JSON object."),
            ]:
                with self.subTest(raw_body=raw_body[:40]):
                    sig = build_webhook_signature_header(self.SECRET, self.NOW, raw_body)
                    resp = view(_make_request("POST", body=raw_body, headers={PAYMOS_WEBHOOK_SIGNATURE_HEADER: sig}))
                    self._assert_problem_response(resp, 400, expected_code, "Bad Request", expected_detail)
                    self.assertNotIn("NaN", resp.content.decode("utf-8"))

            # L-4: RecursionError during json.loads returns 400 invalid_json without leaking exception text
            nested_body = b'{"a":' * 2000 + b"1" + b"}" * 2000
            nested_sig = build_webhook_signature_header(self.SECRET, self.NOW, nested_body)
            with patch(
                "django_paymos.views.json.loads",
                side_effect=RecursionError("maximum recursion depth exceeded secret_marker"),
            ):
                resp_rec = view(
                    _make_request("POST", body=nested_body, headers={PAYMOS_WEBHOOK_SIGNATURE_HEADER: nested_sig})
                )
            self._assert_problem_response(
                resp_rec,
                400,
                "invalid_json",
                "Bad Request",
                "Webhook body must be valid JSON.",
            )
            self.assertNotIn("secret_marker", resp_rec.content.decode("utf-8"))
            self.assertNotIn("recursion", resp_rec.content.decode("utf-8").lower())

    def test_client_auth_failures_return_uniform_401(self) -> None:
        view = self._view()
        body = b'{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"is_test":true}}'
        sig = build_webhook_signature_header(self.SECRET, self.NOW, body)
        legacy_header = "X-" + "Paymos-Signature"

        with _SettingsPatch({"WEBHOOK_SECRET": self.SECRET}):
            cases = [
                ("missing_header", {}),
                ("legacy_header", {legacy_header: sig}),
                ("malformed_header_dos", {PAYMOS_WEBHOOK_SIGNATURE_HEADER: f"t={'9' * 5000},v1={'a' * 64}"}),
                ("expired_timestamp", {PAYMOS_WEBHOOK_SIGNATURE_HEADER: build_webhook_signature_header(self.SECRET, self.NOW - 600, body)}),
                ("future_timestamp", {PAYMOS_WEBHOOK_SIGNATURE_HEADER: build_webhook_signature_header(self.SECRET, self.NOW + 600, body)}),
                ("wrong_secret_hmac", {PAYMOS_WEBHOOK_SIGNATURE_HEADER: build_webhook_signature_header("whsec_other_secret", self.NOW, body)}),
            ]
            observed_bodies: set[bytes] = set()
            for name, headers in cases:
                with self.subTest(case=name):
                    resp = view(_make_request("POST", body=body, headers=headers))
                    observed_bodies.add(self._assert_uniform_invalid_signature(resp))
                    resp_text = resp.content.decode("utf-8")
                    for specific in (
                        "missing_signature",
                        "malformed_header",
                        "timestamp_skew",
                        "timestamp_out_of_range",
                        "signature_mismatch",
                    ):
                        self.assertNotIn(specific, resp_text)
            self.assertEqual(len(observed_bodies), 1)

    def test_verification_internal_reasons_and_messages_never_leak_to_http(self) -> None:
        from unittest.mock import patch

        view = self._view()
        body = b'{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"is_test":true}}'
        sig = build_webhook_signature_header(self.SECRET, self.NOW, body)
        poison = "POISONED_INTERNAL_DETAIL_whsec_secret_123"
        observed_bodies: set[bytes] = set()

        with _SettingsPatch({"WEBHOOK_SECRET": self.SECRET}):
            # 1. Server misconfiguration reasons from verifier -> logger.error + byte-identical 401 invalid_signature
            for internal_reason in ("empty_secret", "invalid_secret", "invalid_tolerance", "invalid_timestamp"):
                with self.subTest(internal_reason=internal_reason):
                    fake = WebhookVerificationResult(valid=False, reason=internal_reason, message=poison)
                    with (
                        patch("django_paymos.views.verify_webhook_signature_detailed", return_value=fake),
                        self.assertLogs("django_paymos.views", level="ERROR") as logs,
                    ):
                        resp = view(_make_request("POST", body=body, headers={PAYMOS_WEBHOOK_SIGNATURE_HEADER: sig}))
                    self.assertTrue(any(internal_reason in entry for entry in logs.output))
                    observed_bodies.add(self._assert_uniform_invalid_signature(resp))
                    resp_text = resp.content.decode("utf-8")
                    self.assertNotIn(internal_reason, resp_text)
                    self.assertNotIn("invalid_configuration", resp_text)
                    self.assertNotIn(poison, resp_text)

            # 2. Client signature failure reasons ALWAYS return byte-identical 401 invalid_signature, NEVER leak reason or message
            for client_reason in (
                "missing_signature",
                "malformed_header",
                "timestamp_skew",
                "timestamp_out_of_range",
                "signature_mismatch",
            ):
                with self.subTest(client_reason=client_reason):
                    fake = WebhookVerificationResult(valid=False, reason=client_reason, message=poison)
                    with patch("django_paymos.views.verify_webhook_signature_detailed", return_value=fake):
                        resp = view(_make_request("POST", body=body, headers={PAYMOS_WEBHOOK_SIGNATURE_HEADER: sig}))
                    observed_bodies.add(self._assert_uniform_invalid_signature(resp))
                    resp_text = resp.content.decode("utf-8")
                    self.assertNotIn(client_reason, resp_text)
                    self.assertNotIn(poison, resp_text)

            # 3. Unknown / unexpected / None reasons ALSO return byte-identical 401 invalid_signature, NEVER leak reason or message
            for unexpected_reason in ("invalid_body", "internal_crash_whsec_999", "", None):
                with self.subTest(unexpected_reason=repr(unexpected_reason)):
                    fake = WebhookVerificationResult(valid=False, reason=unexpected_reason, message=poison)
                    with patch("django_paymos.views.verify_webhook_signature_detailed", return_value=fake):
                        resp = view(_make_request("POST", body=body, headers={PAYMOS_WEBHOOK_SIGNATURE_HEADER: sig}))
                    observed_bodies.add(self._assert_uniform_invalid_signature(resp))
                    resp_text = resp.content.decode("utf-8")
                    self.assertNotIn(poison, resp_text)
                    if unexpected_reason:
                        self.assertNotIn(unexpected_reason, resp_text)

        # Every misconfiguration and every signature failure produced byte-identical 401 output
        self.assertEqual(len(observed_bodies), 1)

    def test_view_dispatches_ton_fixtures_and_signal_exception_never_leaks_secrets(self) -> None:
        received_ids: list[str | None] = []

        def recorder(
            sender: Any,
            event: dict[str, Any],
            event_id: str | None,
            event_type: str | None,
            raw_body: bytes,
            request: Any,
            **kwargs: Any,
        ) -> None:
            received_ids.append(event_id)
            self.assertIs(sender, PaymosWebhookView)
            self.assertIsInstance(raw_body, bytes)
            self.assertEqual(event.get("event_type"), event_type)

        paymos_webhook_received.connect(recorder)
        try:
            view = self._view(webhook_secret=TON_WEBHOOK_SECRET, now_seconds=TON_WEBHOOK_NOW)
            for fixture in TON_WEBHOOK_FIXTURES:
                resp = view(
                    _make_request(
                        "POST",
                        body=fixture["raw_body"].encode("utf-8"),
                        headers={PAYMOS_WEBHOOK_SIGNATURE_HEADER: fixture["header"]},
                    )
                )
                self.assertEqual(resp.status_code, 200)
                self.assertEqual(json.loads(resp.content.decode("utf-8")), {"received": True})
            self.assertEqual(received_ids, [f["event_id"] for f in TON_WEBHOOK_FIXTURES])
        finally:
            paymos_webhook_received.disconnect(recorder)

        # Signal receiver raising an exception with secret material MUST NOT leak to HTTP response
        leaked_marker = "whsec_super_secret_should_never_leak"

        def exploding_receiver(sender: Any, **kwargs: Any) -> None:
            raise RuntimeError(f"boom with {leaked_marker}")

        paymos_webhook_received.connect(exploding_receiver)
        try:
            view = self._view(webhook_secret=leaked_marker)
            body = b'{"event_id":"evt_err","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}'
            sig = build_webhook_signature_header(leaked_marker, self.NOW, body)
            resp = view(_make_request("POST", body=body, headers={PAYMOS_WEBHOOK_SIGNATURE_HEADER: sig}))
            self._assert_problem_response(
                resp,
                500,
                "webhook_handler_error",
                "Internal Server Error",
                "Webhook processing failed.",
            )
            resp_text = resp.content.decode("utf-8")
            self.assertNotIn(leaked_marker, resp_text)
            self.assertNotIn("boom", resp_text)
            self.assertNotIn("RuntimeError", resp_text)
        finally:
            paymos_webhook_received.disconnect(exploding_receiver)

    def test_webhook_environment_parity_settings_rotation_and_fail_closed(self) -> None:
        # 1. conf.get_settings() rejects conflicting API_KEY vs WEBHOOK_SECRET prefixes
        for bad_pair in (
            {"API_KEY": "pk_live_1", "WEBHOOK_SECRET": "whsec_test_1"},
            {"API_KEY": "rk_live_1", "WEBHOOK_SECRET": "whsec_test_1"},
            {"API_KEY": "pk_test_1", "WEBHOOK_SECRET": "whsec_live_1"},
            {"API_KEY": "rk_test_1", "WEBHOOK_SECRET": "whsec_live_1"},
        ):
            with self.subTest(bad_pair=bad_pair), _SettingsPatch(bad_pair):
                with self.assertRaises(PaymosConfigurationError):
                    get_settings()

        for good_pair in (
            {"API_KEY": "pk_live_1", "WEBHOOK_SECRET": "whsec_live_1"},
            {"API_KEY": "pk_test_1", "WEBHOOK_SECRET": "whsec_test_1"},
            {"API_KEY": "pk_live_1", "WEBHOOK_SECRET": "whsec_generic"},
            {"WEBHOOK_SECRET": "whsec_test_1"},
        ):
            with self.subTest(good_pair=good_pair), _SettingsPatch(good_pair):
                cfg = get_settings()
                self.assertEqual(cfg.webhook_secret, good_pair["WEBHOOK_SECRET"])

        received: list[dict[str, Any]] = []

        def recorder(sender: Any, event: dict[str, Any], **kwargs: Any) -> None:
            received.append(event)

        paymos_webhook_received.connect(recorder)
        try:
            live_body = (
                b'{"event_id":"evt_live_ok","event_type":"invoice.paid","version":1,'
                b'"occurred_at":1700000000,"data":{"invoice_id":"inv_1","is_test":false}}'
            )
            sandbox_body = (
                b'{"event_id":"evt_sandbox","event_type":"invoice.paid","version":1,'
                b'"occurred_at":1700000000,"data":{"invoice_id":"inv_1","is_test":true}}'
            )

            # 2. Live API_KEY + whsec_live_ accepts is_test: false and rejects is_test: true before signal
            with _SettingsPatch({"API_KEY": "pk_live_prod", "WEBHOOK_SECRET": "whsec_live_prod"}):
                view = self._view()
                resp_ok = view(
                    _make_request(
                        "POST",
                        body=live_body,
                        headers={
                            PAYMOS_WEBHOOK_SIGNATURE_HEADER: build_webhook_signature_header(
                                "whsec_live_prod", self.NOW, live_body
                            )
                        },
                    )
                )
                self.assertEqual(resp_ok.status_code, 200)
                self.assertEqual(len(received), 1)

                resp_cross = view(
                    _make_request(
                        "POST",
                        body=sandbox_body,
                        headers={
                            PAYMOS_WEBHOOK_SIGNATURE_HEADER: build_webhook_signature_header(
                                "whsec_live_prod", self.NOW, sandbox_body
                            )
                        },
                    )
                )
                self._assert_problem_response(resp_cross, 403, "environment_mismatch", "Forbidden")
                self.assertEqual(len(received), 1)

            # 3. Conflicting API_KEY (pk_live_) vs WEBHOOK_SECRET (whsec_test_) returns 403 for both is_test values
            #    while unauthenticated bad signature still returns uniform 401 (zero config oracle)
            with _SettingsPatch({"API_KEY": "pk_live_prod", "WEBHOOK_SECRET": "whsec_test_conflict"}):
                view = self._view()
                resp_unauth = view(
                    _make_request(
                        "POST",
                        body=live_body,
                        headers={PAYMOS_WEBHOOK_SIGNATURE_HEADER: f"t={self.NOW},v1={'0' * 64}"},
                    )
                )
                self._assert_uniform_invalid_signature(resp_unauth)

                for candidate in (live_body, sandbox_body):
                    resp_conflict = view(
                        _make_request(
                            "POST",
                            body=candidate,
                            headers={
                                PAYMOS_WEBHOOK_SIGNATURE_HEADER: build_webhook_signature_header(
                                    "whsec_test_conflict", self.NOW, candidate
                                )
                            },
                        )
                    )
                    self._assert_problem_response(resp_conflict, 403, "environment_mismatch", "Forbidden")
                    self.assertNotIn("whsec_test_conflict", resp_conflict.content.decode("utf-8"))
                    self.assertEqual(len(received), 1)

            # 4. Strict boolean data.is_test enforcement (reject missing, null, string, int, non-dict data)
            with _SettingsPatch({"API_KEY": "pk_test_1", "WEBHOOK_SECRET": "whsec_test_1"}):
                view = self._view()
                bad_payloads = [
                    b'{"event_id":"evt_m","event_type":"invoice.paid","data":{"invoice_id":"inv_1"}}',
                    b'{"event_id":"evt_n","event_type":"invoice.paid","data":{"invoice_id":"inv_1","is_test":null}}',
                    b'{"event_id":"evt_s1","event_type":"invoice.paid","data":{"invoice_id":"inv_1","is_test":"true"}}',
                    b'{"event_id":"evt_s0","event_type":"invoice.paid","data":{"invoice_id":"inv_1","is_test":"false"}}',
                    b'{"event_id":"evt_i1","event_type":"invoice.paid","data":{"invoice_id":"inv_1","is_test":1}}',
                    b'{"event_id":"evt_i0","event_type":"invoice.paid","data":{"invoice_id":"inv_1","is_test":0}}',
                    b'{"event_id":"evt_nodata","event_type":"invoice.paid"}',
                    b'{"event_id":"evt_listdata","event_type":"invoice.paid","data":[]}',
                ]
                for bad_body in bad_payloads:
                    with self.subTest(bad_body=bad_body):
                        resp_bad = view(
                            _make_request(
                                "POST",
                                body=bad_body,
                                headers={
                                    PAYMOS_WEBHOOK_SIGNATURE_HEADER: build_webhook_signature_header(
                                        "whsec_test_1", self.NOW, bad_body
                                    )
                                },
                            )
                        )
                        self._assert_problem_response(resp_bad, 403, "environment_mismatch", "Forbidden")
                        self.assertEqual(len(received), 1)

            # 5. Live API_KEY + unprefixed whsec_* enforces live environment
            with _SettingsPatch({"API_KEY": "pk_live_prod", "WEBHOOK_SECRET": "whsec_generic"}):
                view = self._view()
                resp_gen_bad = view(
                    _make_request(
                        "POST",
                        body=sandbox_body,
                        headers={
                            PAYMOS_WEBHOOK_SIGNATURE_HEADER: build_webhook_signature_header(
                                "whsec_generic", self.NOW, sandbox_body
                            )
                        },
                    )
                )
                self._assert_problem_response(resp_gen_bad, 403, "environment_mismatch", "Forbidden")
                self.assertEqual(len(received), 1)

                resp_gen_ok = view(
                    _make_request(
                        "POST",
                        body=live_body,
                        headers={
                            PAYMOS_WEBHOOK_SIGNATURE_HEADER: build_webhook_signature_header(
                                "whsec_generic", self.NOW, live_body
                            )
                        },
                    )
                )
                self.assertEqual(resp_gen_ok.status_code, 200)
                self.assertEqual(len(received), 2)

            # 6. Secret rotation tracks exact matched secret and validates its prefix against api_key & data.is_test
            sig_secondary = build_webhook_signature_header("whsec_test_secondary", self.NOW, sandbox_body)
            res_match, matched = verify_webhook_signature_with_matched_secret(
                sandbox_body,
                sig_secondary,
                ("whsec_live_primary", "whsec_test_secondary"),
                now_seconds=self.NOW,
            )
            self.assertTrue(res_match.valid)
            self.assertEqual(matched, "whsec_test_secondary")

            with self.assertRaises(WebhookEnvironmentMismatchError):
                verify_webhook_environment_parity(
                    {"data": {"is_test": True}},
                    api_key="pk_live_prod",
                    webhook_secret=matched,
                )

            with _SettingsPatch({"API_KEY": "pk_live_prod"}):
                rot_view = self._view(webhook_secret=("whsec_live_primary", "whsec_test_secondary"))
                resp_rot_conflict = rot_view(
                    _make_request(
                        "POST",
                        body=sandbox_body,
                        headers={PAYMOS_WEBHOOK_SIGNATURE_HEADER: sig_secondary},
                    )
                )
                self._assert_problem_response(resp_rot_conflict, 403, "environment_mismatch", "Forbidden")
                self.assertEqual(len(received), 2)

                resp_rot_live_ok = rot_view(
                    _make_request(
                        "POST",
                        body=live_body,
                        headers={
                            PAYMOS_WEBHOOK_SIGNATURE_HEADER: build_webhook_signature_header(
                                "whsec_live_primary", self.NOW, live_body
                            )
                        },
                    )
                )
                self.assertEqual(resp_rot_live_ok.status_code, 200)
                self.assertEqual(len(received), 3)
        finally:
            paymos_webhook_received.disconnect(recorder)


if __name__ == "__main__":
    unittest.main()
