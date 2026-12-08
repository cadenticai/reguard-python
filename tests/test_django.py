"""
invarity.django.InvarityMiddleware under Django's own test Client (sync) and AsyncClient (async):
settings.MIDDLEWARE and settings.INVARITY, request.invarity, blocking, dry runs, block.respond with an
HttpResponse, allow_if with request.user, /_s/* through Django, GZipMiddleware order, streaming
responses and summaries, and the {% invarity_script %} template tag ("invarity" in INSTALLED_APPS).
Skipped when Django isn't installed.
"""
from __future__ import annotations

import asyncio
import gzip
import re
from types import SimpleNamespace
from typing import Any, Dict, Iterator, List, Optional

import pytest

django = pytest.importorskip("django")

from django.conf import settings  # noqa: E402

if not settings.configured:
    settings.configure(
        DEBUG=False,
        ALLOWED_HOSTS=["*"],
        ROOT_URLCONF=__name__,
        SECRET_KEY="invarity-tests-not-a-secret",
        MIDDLEWARE=["invarity.django.InvarityMiddleware"],
        INSTALLED_APPS=["invarity"],  # for {% load invarity %}
        TEMPLATES=[{"BACKEND": "django.template.backends.django.DjangoTemplates", "OPTIONS": {"context_processors": ["django.template.context_processors.request"]}}],
        USE_TZ=True,
        # settings.INVARITY comes per test (override_settings): left out here, so settings.REGUARD can stand in for it
    )
    django.setup()

from django.http import HttpResponse, JsonResponse, StreamingHttpResponse  # noqa: E402
from django.template import engines  # noqa: E402
from django.test import AsyncClient, Client, override_settings  # noqa: E402
from django.urls import path  # noqa: E402

import invarity  # noqa: E402
import invarity.django  # noqa: E402
from invarity.testing import claim, test_key, verdict_cookie  # noqa: E402
from helpers import ApiTransport, FakeTransport  # noqa: E402

KEY = test_key("shop")
PAGE = "<!doctype html><html><head><title>Shop</title></head><body>" + "<p>a page long enough to be compressed</p>" * 8 + "</body></html>"
TAG = '<script async src="/_s/sdk.js" data-site="shop"></script>'


def page(request: Any) -> HttpResponse:
    return HttpResponse(PAGE)


def items(request: Any) -> JsonResponse:
    v, d = request.invarity, request.invarity_decision
    return JsonResponse({"sid": v.sid if v else None, "claims": len(v.claims) if v else None, "decision": d.reason if d else None, "same": invarity.verdict(request) is v})


async def async_items(request: Any) -> JsonResponse:
    v = request.invarity
    return JsonResponse({"sid": v.sid if v else None, "flagged": v.flagged() if v else None})


def echo(request: Any) -> JsonResponse:
    return JsonResponse({"read": len(request.body)})


def visitor(request: Any) -> JsonResponse:
    return JsonResponse({"visitor": request.invarity.visitor if request.invarity else None})


def stream(request: Any) -> StreamingHttpResponse:
    def parts() -> Iterator[bytes]:
        yield b"<html><he"
        yield b"ad><title>s</title></head>"
        yield b"<body>streamed</body></html>"

    return StreamingHttpResponse(parts(), content_type="text/html")


def script(request: Any) -> HttpResponse:
    r = HttpResponse("void 0;", content_type="text/javascript")
    r["SourceMap"] = "/static/app.js.map"
    return r


def source_map(request: Any) -> HttpResponse:
    return HttpResponse('{"version":3}', content_type="application/json")


def template_page(source: str, request: Any) -> HttpResponse:
    return HttpResponse(engines["django"].from_string(source).render({}, request))


def tagged(request: Any) -> HttpResponse:
    return template_page("{% load invarity %}<html><head>{% invarity_script %}</head></html>", request)


def tagged_django_csp(request: Any) -> HttpResponse:
    request.csp_nonce = "dj4ng0-csp-n0nce"  # what django-csp's middleware puts on the request
    return tagged(request)


def tagged_given(request: Any) -> HttpResponse:
    return template_page('{% load invarity %}<html><head>{% invarity_script nonce="g1ven" %}</head></html>', request)


urlpatterns = [
    path("", page),
    path("api/items", items),
    path("async/items", async_items),
    path("api/echo", echo),
    path("api/visitor", visitor),
    path("stream", stream),
    path("static/app.js", script),
    path("static/app.js.map", source_map),
    path("tagged", tagged),
    path("tagged/django-csp", tagged_django_csp),
    path("tagged/given", tagged_given),
]


class FakeUser:
    """Stands in for django.contrib.auth (no database here): request.user from a header."""

    def __init__(self, get_response: Any) -> None:
        self.get_response = get_response

    def __call__(self, request: Any) -> Any:
        request.user = SimpleNamespace(is_staff=request.headers.get("x-staff") == "yes")
        return self.get_response(request)


class SetsAVerdict:
    """An outer instance's work (a test's own, keyed middleware): a verdict already on the request."""

    def __init__(self, get_response: Any) -> None:
        self.get_response = get_response

    def __call__(self, request: Any) -> Any:
        request.invarity = invarity.Verdict(sid="sid_outer_0123456789", site="shop", outcome="insufficient_evidence", claims=(), exp=0)
        return self.get_response(request)


def options(**more: Any) -> Dict[str, Any]:
    o: Dict[str, Any] = {"key": KEY, "collector": "http://collector.test", "logger": False, "flush_interval": 3600, "transport": FakeTransport()}
    o.update(more)
    return o


def flagged() -> str:
    return verdict_cookie(KEY, claims=[claim("unauthorized_extraction", "alert")])


def client(cookie: Optional[str] = None, asynchronous: bool = False) -> Any:
    c = AsyncClient() if asynchronous else Client()
    if cookie:
        c.cookies.load(cookie)
    return c


def run(coro: Any) -> Any:
    return asyncio.run(coro)


# ---------------------------------------------------------------------------------------------


class TestSync:
    def test_the_tag_the_verdict_and_request_invarity(self) -> None:
        with override_settings(INVARITY=options()):
            c = client()
            res = c.get("/", headers={"accept": "text/html"})
            assert res.status_code == 200 and res.content.decode().count(TAG) == 1
            assert res.content.decode().startswith(f"<!doctype html><html><head>{TAG}<title>Shop</title>")
            assert c.get("/api/items").json() == {"sid": None, "claims": None, "decision": None, "same": True}
            cookie = verdict_cookie(KEY, sid="sid_django_0123456789")
            assert client(cookie).get("/api/items").json() == {"sid": "sid_django_0123456789", "claims": 0, "decision": None, "same": True}

    def test_blocking_and_a_dry_run(self) -> None:
        with override_settings(INVARITY=options(block=True)):
            res = client(flagged()).get("/api/items")
            assert res.status_code == 403 and res.json()["code"] == "invarity.blocked" and not res.has_header("Retry-After")
            res = client(flagged()).get("/", headers={"accept": "text/html"})
            page = res.content.decode()
            assert res.status_code == 403 and "This visit was blocked" in page and TAG not in page
            assert '<p class="host">testserver</p>' in page  # the test Client sends no Host: SERVER_NAME
            assert res["Content-Security-Policy"].startswith("default-src 'none'; style-src 'sha256-") and res["X-Robots-Tag"] == "noindex"
        with override_settings(INVARITY=options(block={"dry_run": True})):
            res = client(flagged()).get("/api/items")
            assert res.status_code == 200 and res.json()["decision"] == "flagged"

    def test_allow_if_gets_the_django_request(self) -> None:
        reg = options(block={"allow_if": lambda request: request.user.is_staff})
        with override_settings(MIDDLEWARE=[f"{__name__}.FakeUser", "invarity.django.InvarityMiddleware"], INVARITY=reg):
            assert client(flagged()).get("/api/items", headers={"x-staff": "yes"}).status_code == 200
            assert client(flagged()).get("/api/items").status_code == 403

    def test_respond_may_return_an_http_response(self) -> None:
        def respond(request: Any, d: invarity.Decision) -> HttpResponse:
            r = HttpResponse(f"blocked: {d.reason} for {request.path}", status=403, content_type="text/plain")
            r.set_cookie("seen", "1")
            return r

        with override_settings(INVARITY=options(block={"respond": respond})):
            res = client(flagged()).get("/api/items")
            assert (res.status_code, res.content, res.cookies["seen"].value) == (403, b"blocked: flagged for /api/items", "1")

    def test_s_goes_to_invarity_through_django(self) -> None:
        transport = FakeTransport()
        with override_settings(INVARITY=options(transport=transport)):
            c = client()
            res = c.get("/_s/sdk.js?v=1", headers={"x-forwarded-for": "203.0.113.7"})
            assert (res.status_code, res.content, res["content-type"], res["x-collector"]) == (200, b"collector says hi", "text/plain", "1")
            assert res.cookies["_s"].OutputString() == "_s=newsid; Path=/; HttpOnly" and c.cookies["_s"].value == "newsid"
            sent = transport.calls[-1]
            assert sent["url"] == "http://collector.test/_s/sdk.js?v=1" and sent["headers"]["x-invarity-site"].startswith("shop.")
            res = c.post("/_s/v1/init", data=b'{"v":1}', content_type="application/json")
            assert res.status_code == 200 and transport.calls[-1]["body"] == b'{"v":1}'

    def test_source_maps_and_summaries(self) -> None:
        transport = FakeTransport()
        with override_settings(INVARITY=options(transport=transport, block=True)):
            c = client()
            assert c.get("/static/app.js.map").status_code == 404
            res = c.get("/static/app.js")
            assert res.status_code == 200 and not res.has_header("SourceMap")
            c.cookies.load("_s=sid_summary_0123456789")
            c.post("/api/echo", data=b'{"q":"x"}', content_type="application/json")
            invarity.django._current.engine.flush()  # type: ignore[union-attr]  # this client's middleware
            events = [e for b in transport.batches() for e in b["events"]]
            echo_event = next(e for e in events if e.get("sid") == "sid_summary_0123456789")
            assert echo_event["url"] == "/api/echo" and echo_event["internal"] is True
            assert echo_event["exchange"]["params"]["body.q"]["shape"] == "word"  # the body the view read
            assert any(e["status"] == 404 for e in events)

    def test_streaming_responses_get_the_tag(self) -> None:
        with override_settings(INVARITY=options()):
            res = client().get("/stream", headers={"accept": "text/html"})
            assert b"".join(res.streaming_content) == f"<html><head>{TAG}<title>s</title></head><body>streamed</body></html>".encode()

    def test_after_gzip_it_sees_the_page_uncompressed(self) -> None:
        stack = ["django.middleware.gzip.GZipMiddleware", "invarity.django.InvarityMiddleware"]
        with override_settings(MIDDLEWARE=stack, INVARITY=options()):
            res = client().get("/", headers={"accept": "text/html", "accept-encoding": "gzip"})
            assert res["Content-Encoding"] == "gzip"
            assert gzip.decompress(res.content).decode().count(TAG) == 1

    def test_settings_mistakes_raise_when_django_loads_the_middleware(self) -> None:
        with override_settings(INVARITY=options(block={"min_stage": "alerts"})):
            with pytest.raises(invarity.ConfigError) as info:
                client().get("/")
            assert info.value.option == "block.min_stage"
        with override_settings(INVARITY="block"):
            with pytest.raises(invarity.ConfigError):
                client().get("/")

    def test_without_a_key_it_passes_through(self, monkeypatch: Any) -> None:
        monkeypatch.delenv("INVARITY_KEY", raising=False)
        with override_settings(INVARITY={"logger": False}):
            res = client().get("/api/items")
            assert res.json() == {"sid": None, "claims": None, "decision": None, "same": True}
            assert TAG not in client().get("/").content.decode()
            st = invarity.django.status()
            assert st is not None and (st["enabled"], st["collector"], st["blocking"]) == (False, "off", "off")

    def test_without_a_key_a_verdict_set_outside_stays(self, monkeypatch: Any) -> None:
        monkeypatch.delenv("INVARITY_KEY", raising=False)
        stack = [f"{__name__}.SetsAVerdict", "invarity.django.InvarityMiddleware"]
        with override_settings(MIDDLEWARE=stack, INVARITY={"logger": False}):
            assert client().get("/api/items").json() == {"sid": "sid_outer_0123456789", "claims": 0, "decision": None, "same": True}
            assert run(client(asynchronous=True).get("/async/items")).json() == {"sid": "sid_outer_0123456789", "flagged": False}

    def test_request_invarity_names_the_visitor(self) -> None:
        vid = "vis_AbCdEfGhIjKlMnOpQrStUv"
        with override_settings(INVARITY=options()):
            assert client(verdict_cookie(KEY, visitor=vid)).get("/api/visitor").json() == {"visitor": vid}
            assert client(verdict_cookie(KEY)).get("/api/visitor").json() == {"visitor": None}

    def test_client_is_the_visitors_api_for_the_settings(self, monkeypatch: Any) -> None:
        vid = "vis_AbCdEfGhIjKlMnOpQrStUv"
        api = ApiTransport()
        with override_settings(INVARITY=options(transport=api, collector="http://collector.test/_s")):
            c = invarity.django.client()
            assert invarity.django.client() is c  # one client per configuration
            assert c.visitor(vid) == {"id": vid, "caught": False}
            assert c.events(after="evt_9")["hasMore"] is False
            assert [(x["url"], x["headers"]["authorization"]) for x in api.calls] == [
                (f"http://collector.test/v1/visitors/{vid}", f"Bearer {KEY}"),
                ("http://collector.test/v1/events?after=evt_9", f"Bearer {KEY}"),
            ]
        with override_settings(INVARITY=options(transport=api, timeout=3)):
            assert invarity.django.client() is not c and invarity.django.client()._timeout == 3.0
        monkeypatch.setenv("INVARITY_KEY", KEY)
        with override_settings(INVARITY={"transport": api}):  # the key from the environment, as the middleware
            invarity.django.client().events()
            assert api.calls[-1]["url"] == "https://api.invarity.io/v1/events"
        monkeypatch.delenv("INVARITY_KEY")
        with override_settings(INVARITY={"logger": False}):
            with pytest.raises(invarity.ApiError) as info:
                invarity.django.client().events()
            assert (info.value.status, str(info.value)) == (0, "No site key: pass key= or set INVARITY_KEY.")
        with override_settings(INVARITY="block"):
            with pytest.raises(invarity.ConfigError):
                invarity.django.client()
        with override_settings(INVARITY=options(key="nope nope")):
            with pytest.raises(invarity.ConfigError) as bad:
                invarity.django.client()
            assert bad.value.option == "key"

    def test_status_and_script_tag(self) -> None:
        with override_settings(INVARITY=options(inject=False, cookie_domain="example.com")):
            assert TAG not in client().get("/").content.decode()
            assert invarity.django.script_tag(nonce="n1") == '<script async src="/_s/sdk.js" data-site="shop" data-cookie-domain="example.com" nonce="n1"></script>'
            st = invarity.django.status()
            assert st is not None and st["enabled"] and st["site"] == "shop"


class TestSettingsBefore015:
    """settings.REGUARD (the name before 0.15) still configures everything while there is no settings.INVARITY."""

    def test_settings_reguard_when_there_is_no_settings_invarity(self) -> None:
        assert getattr(settings, "INVARITY", None) is None
        with override_settings(REGUARD=options(block=True)):
            res = client(flagged()).get("/api/items")
            assert res.status_code == 403 and res.json()["code"] == "invarity.blocked"
            st = invarity.django.status()
            assert st is not None and st["enabled"] and st["blocking"] == "on"

    def test_settings_invarity_wins_when_both_are_set(self) -> None:
        with override_settings(INVARITY=options(), REGUARD=options(block=True)):
            assert client(flagged()).get("/api/items").status_code == 200
            st = invarity.django.status()
            assert st is not None and st["blocking"] == "off"

    def test_a_mistake_in_settings_reguard_names_it(self) -> None:
        with override_settings(REGUARD="block"):
            with pytest.raises(invarity.ConfigError) as info:
                client().get("/")
            assert info.value.option == "REGUARD"
        with override_settings(REGUARD=options(block={"min_stage": "alerts"})):
            with pytest.raises(invarity.ConfigError) as info:
                client().get("/")
            assert info.value.option == "block.min_stage"

    def test_client_reads_settings_reguard_and_the_reguard_environment(self, monkeypatch: Any) -> None:
        api = ApiTransport()
        with override_settings(REGUARD=options(transport=api, collector="http://old.test/_s")):
            invarity.django.client().events()
            assert (api.calls[-1]["url"], api.calls[-1]["headers"]["authorization"]) == ("http://old.test/v1/events", f"Bearer {KEY}")
        monkeypatch.setenv("REGUARD_KEY", KEY)
        monkeypatch.setenv("REGUARD_COLLECTOR", "http://env.test")
        with override_settings(REGUARD={"transport": api}):
            invarity.django.client().events()
            assert (api.calls[-1]["url"], api.calls[-1]["headers"]["authorization"]) == ("http://env.test/v1/events", f"Bearer {KEY}")


class TestAsync:
    def test_async_mode_tag_verdict_and_blocking(self) -> None:
        with override_settings(INVARITY=options(block={"require": ["/api/*"]})):
            res = run(client(asynchronous=True).get("/", headers={"accept": "text/html"}))
            assert res.status_code == 200 and res.content.decode().count(TAG.replace('"shop"', '"shop" data-fresh="30"')) == 1
            assert invarity.django._current.async_mode is True  # type: ignore[union-attr]
            res = run(client(asynchronous=True).get("/api/items"))
            assert res.status_code == 429 and res.json()["code"] == "invarity.require"
            ok = run(client(verdict_cookie(KEY, sid="sid_async_0123456789"), asynchronous=True).get("/async/items"))
            assert ok.json() == {"sid": "sid_async_0123456789", "flagged": False}

    def test_hooks_run_in_the_sync_thread_and_respond_may_be_async(self) -> None:
        seen: List[Any] = []

        def allow_if(request: Any) -> bool:
            seen.append(request)
            return request.headers.get("x-staff") == "yes"

        async def respond(request: Any, d: invarity.Decision) -> HttpResponse:
            return HttpResponse("async no", status=403)

        reg = options(block={"allow_if": allow_if, "respond": respond})
        with override_settings(INVARITY=reg):
            assert run(client(flagged(), asynchronous=True).get("/api/items", headers={"x-staff": "yes"})).status_code == 200
            res = run(client(flagged(), asynchronous=True).get("/api/items"))
            assert (res.status_code, res.content) == (403, b"async no")
            assert seen and all(hasattr(r, "META") for r in seen)

    def test_s_through_async_django(self) -> None:
        transport = FakeTransport()
        with override_settings(INVARITY=options(transport=transport)):
            res = run(client(asynchronous=True).get("/_s/sdk.js"))
            assert res.status_code == 200 and res.content == b"collector says hi"
            assert transport.calls[-1]["url"] == "http://collector.test/_s/sdk.js"


class TestTemplateTag:
    """{% load invarity %}{% invarity_script %}, with "invarity" in INSTALLED_APPS."""

    def test_invarity_script(self) -> None:
        with override_settings(INVARITY=options(inject=False)):
            assert client().get("/tagged").content.decode() == f"<html><head>{TAG}</head></html>"
        with override_settings(INVARITY=options()):  # injecting too: the page already has the tag, so it gets no second
            assert client().get("/tagged").content.decode().count("/_s/sdk.js") == 1

    def test_the_requests_csp_nonce_or_one_given(self) -> None:
        with override_settings(INVARITY=options(inject=False)):
            with_nonce = TAG.replace('shop"', 'shop" nonce="dj4ng0-csp-n0nce"')
            assert client().get("/tagged/django-csp").content.decode() == f"<html><head>{with_nonce}</head></html>"
            assert TAG.replace('shop"', 'shop" nonce="g1ven"') in client().get("/tagged/given").content.decode()

    @pytest.mark.skipif(django.VERSION < (6, 0), reason="Django's own CSP support arrived in 6.0")
    def test_djangos_own_csp_nonce_reaches_the_header_too(self) -> None:
        from django.utils.csp import CSP

        stack = ["django.middleware.csp.ContentSecurityPolicyMiddleware", "invarity.django.InvarityMiddleware"]
        with override_settings(MIDDLEWARE=stack, SECURE_CSP={"script-src": [CSP.SELF, CSP.NONCE]}, INVARITY=options(inject=False)):
            res = client().get("/tagged")
            nonce = re.search(r"'nonce-([^']+)'", res["Content-Security-Policy"])
            assert nonce is not None and TAG.replace('shop"', f'shop" nonce="{nonce.group(1)}"') in res.content.decode()

    def test_nothing_without_a_key(self, monkeypatch: Any) -> None:
        monkeypatch.delenv("INVARITY_KEY", raising=False)
        with override_settings(INVARITY={"logger": False}):
            assert client().get("/tagged").content.decode() == "<html><head></head></html>"
