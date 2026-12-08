"""
The middleware's behavior, mirroring packages/node/test/invarity.test.ts: serving /_s/*, the tag,
verdicts, blocking (with and without the browser), require and its grace, pace, source maps, data
choices and summaries. The app runs in-process (WSGI unless noted); the collector is a real HTTP
stand-in, so the keep-alive client is exercised too.
"""
from __future__ import annotations

import gzip
import hashlib
import hmac
import json
import time
from typing import Any, Dict, Iterable, List, Optional

import pytest

import invarity
from invarity._engine import Verdict
from invarity._shared import b64url, format_site_key, now_ms, sign_verdict
from helpers import StandInCollector, call_asgi, call_wsgi, html_app

SECRET = "test-secret_abc"
KEY = format_site_key("shop", 1, SECRET)
TAG = '<script async src="/_s/sdk.js" data-site="shop"></script>'
SID = "a" * 24


def payload(**over: Any) -> Dict[str, Any]:
    p = {
        "v": 1,
        "sid": SID,
        "site": "shop",
        "outcome": "insufficient_evidence",
        "claims": [{"rule": "extraction.claim.session_lifted_plus_enumeration", "label": "unauthorized_extraction", "stage": "candidate"}],
        "exp": now_ms() + 60_000,
    }
    p.update(over)
    return p


def flagged_cookie(**over: Any) -> str:
    return f"_s={SID}; _sv={sign_verdict(SECRET, payload(**over))}"


def fresh_cookie(sid: str = SID, age_ms: int = 0) -> str:
    return f"_s={sid}; _sv={sign_verdict(SECRET, payload(sid=sid, claims=[], exp=now_ms() + 10 * 60_000 - age_ms))}"


def mac(s: str, n: int = 16) -> str:
    return b64url(hmac.new(SECRET.encode(), s.encode(), hashlib.sha256).digest())[:n]


@pytest.fixture(scope="module")
def collector() -> Any:
    c = StandInCollector()
    yield c
    c.close()


@pytest.fixture
def opened(collector: StandInCollector) -> Any:
    mws: List[Any] = []
    yield mws
    for m in mws:
        m.close()
    collector.reset()


def make(app: Any, collector: StandInCollector, opened: List[Any], flavor: str = "wsgi", **options: Any) -> Any:
    opts = dict(key=KEY, collector=collector.url, flush_interval=3600)
    opts.update(options)
    mw = invarity.wsgi(app, **opts) if flavor == "wsgi" else invarity.asgi(app, **opts)
    opened.append(mw)
    return mw


def routes(environ: Dict[str, Any], start_response: Any) -> Iterable[bytes]:
    """A small site: /api/* JSON, /missing* 404, /static/* JS with SourceMap headers, *.map, pages."""
    path = environ["PATH_INFO"]
    if path.endswith(".map"):
        start_response("200 OK", [("Content-Type", "application/json")])
        return [b'{"version":3,"sourcesContent":["secret"]}']
    if path.startswith("/missing"):
        start_response("404 Not Found", [("Content-Type", "text/plain")])
        return [b"not found"]
    if path.startswith("/api/"):
        start_response("200 OK", [("Content-Type", "application/json")])
        return [b'{"ok":true}']
    if path.startswith("/static/"):
        start_response("200 OK", [("Content-Type", "text/javascript"), ("SourceMap", "/static/app.js.map"), ("X-SourceMap", "/static/app.js.map")])
        return [b"void 0;"]
    start_response("200 OK", [("Content-Type", "text/html")])
    return [b"<html><head></head><body>page</body></html>"]


# ---------------------------------------------------------------------------------------------


QUIET = {"requests": False}  # no summaries


def test_site_and_exports() -> None:
    assert invarity.wsgi(lambda e, s: [], key=KEY, collect=QUIET).site == "shop"
    assert invarity.asgi(lambda *a: None, key=KEY, collect=QUIET).site == "shop"
    assert invarity.__version__ == "0.15.0"


class TestServingInvarity:
    def test_streams_the_script(self, collector: StandInCollector, opened: List[Any]) -> None:
        def never(*a: Any) -> Any:
            raise AssertionError("the app never sees /_s/*")

        res = call_wsgi(make(never, collector, opened), "GET", "/_s/sdk.js")
        assert res.status == 200
        assert "text/javascript" in res.get("content-type")
        assert res.get("cache-control") == "public, max-age=300"
        assert res.text == "/* invarity sdk */"
        assert (collector.seen[0].method, collector.seen[0].url) == ("GET", "/_s/sdk.js")

    @pytest.mark.parametrize("flavor", ["wsgi", "asgi"])
    def test_post_bodies_visitor_hash_and_only_invaritys_cookie(self, collector: StandInCollector, opened: List[Any], flavor: str) -> None:
        body = json.dumps({"v": 1, "site": "shop", "path": "/", "deviceId": "d", "pad": "x" * 70_000}).encode()
        headers = {
            "content-type": "application/json",
            "cookie": f"app_session=SECRET; _s={'b' * 24}; theme=dark",
            "authorization": "Bearer app-token",
            "x-forwarded-for": "203.0.113.9",
            "x-real-ip": "203.0.113.9",
            "cf-connecting-ip": "203.0.113.9",
            "forwarded": "for=203.0.113.9",
            "referer": "http://shop.example/orders/12345?token=abc",
            "x-invarity-visitor": "spoofed.AAAAAAAAAAAAAAAA",
            "x-invarity-site": "other.AAAAAAAAAAAAAAAA",
            "x-reguard-visitor": "spoofed.AAAAAAAAAAAAAAAA",  # their names before 0.15: never passed on either
            "x-reguard-site": "other.AAAAAAAAAAAAAAAA",
        }
        mw = make(lambda *a: None, collector, opened, flavor)
        res = (call_wsgi if flavor == "wsgi" else call_asgi)(mw, "POST", "/_s/v1/init?x=1", headers, body)
        assert res.status == 200
        assert res.json() == {"echoed": len(body)}
        assert res.get_all("set-cookie") == ["a=1; Path=/", "b=2; Path=/"]
        got = next(s for s in collector.seen if s.url == "/_s/v1/init?x=1")
        assert got.method == "POST" and got.body == body
        assert got.headers["content-type"] == "application/json"
        assert got.headers["cookie"] == f"_s={'b' * 24}"
        assert "authorization" not in got.headers
        h = mac("visitor:203.0.113.9", 22)
        assert got.headers["x-invarity-visitor"] == f"{h}.{mac(f'visitor-header:{h}')}"
        for name in ("x-forwarded-for", "x-real-ip", "cf-connecting-ip", "forwarded"):
            assert name not in got.headers
        assert "203.0.113.9" not in json.dumps(got.headers)
        assert got.headers["referer"] == "http://shop.example/"
        assert got.headers["x-invarity-site"] == f"shop.{mac('prefix:shop')}"
        assert not [n for n in got.headers if n.startswith("x-reguard-")]
        assert SECRET not in json.dumps(got.headers)

    def test_502_when_invarity_cant_be_reached(self, opened: List[Any]) -> None:
        errors: List[Any] = []
        mw = invarity.wsgi(lambda e, s: [b"app"], key=KEY, collector="http://127.0.0.1:9", collect=QUIET, on_error=errors.append, logger=False)
        opened.append(mw)
        assert call_wsgi(mw, "GET", "/_s/sdk.js").status == 502
        assert errors

    def test_asgi_502(self, opened: List[Any]) -> None:
        mw = invarity.asgi(lambda *a: None, key=KEY, collector="http://127.0.0.1:9", collect=QUIET, logger=False)
        opened.append(mw)
        assert call_asgi(mw, "GET", "/_s/sdk.js").status == 502


class TestTag:
    def test_right_after_head_once(self, collector: StandInCollector, opened: List[Any]) -> None:
        res = call_wsgi(make(html_app(), collector, opened), "GET", "/")
        assert res.text == f"<!doctype html><html><head>{TAG}<title>Shop</title></head><body>Hello</body></html>"
        assert res.get("content-length") is None

    def test_streamed_pieces_and_non_utf8_bytes(self, collector: StandInCollector, opened: List[Any]) -> None:
        def app(environ: Dict[str, Any], start_response: Any) -> Iterable[bytes]:
            start_response("200 OK", [("Content-Type", "text/html; charset=iso-8859-1")])
            yield b"<!doctype html><html><he"
            yield bytes([0x61, 0x64, 0x20, 0x6C, 0x61, 0x6E, 0x67, 0x3D, 0x22, 0x66, 0x72, 0x22, 0x3E])
            yield bytes([0x3C, 0x74, 0x69, 0x74, 0x6C, 0x65, 0x3E, 0x43, 0x61, 0x66, 0xE9])
            yield b"</title></head><body>ok</body></html>"

        res = call_wsgi(make(app, collector, opened), "GET", "/")
        assert res.body == f'<!doctype html><html><head lang="fr">{TAG}<title>Caf'.encode() + bytes([0xE9]) + b"</title></head><body>ok</body></html>"

    def test_asgi_streamed_pieces(self, collector: StandInCollector, opened: List[Any]) -> None:
        async def app(scope: Any, receive: Any, send: Any) -> None:
            await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"text/html"), (b"content-length", b"999")]})
            for piece, more in ((b"<html><he", True), (b"ad><title>t</title></he", True), (b"ad><body>x</body></html>", False)):
                await send({"type": "http.response.body", "body": piece, "more_body": more})

        res = call_asgi(make(app, collector, opened, "asgi"), "GET", "/")
        assert res.text == f"<html><head>{TAG}<title>t</title></head><body>x</body></html>"
        assert res.get("content-length") is None

    def test_untouched_when_present_json_or_compressed(self, collector: StandInCollector, opened: List[Any]) -> None:
        present = '<!doctype html><html><head><script async src="https://api.invarity.io/_s/sdk.js" data-site="shop"></script></head><body></body></html>'
        assert call_wsgi(make(html_app(present), collector, opened), "GET", "/").text == present

        def json_app(environ: Dict[str, Any], start_response: Any) -> Iterable[bytes]:
            start_response("200 OK", [("Content-Type", "application/json")])
            return [b'{"head":"<head>"}']

        assert call_wsgi(make(json_app, collector, opened), "GET", "/").text == '{"head":"<head>"}'
        page = b"<!doctype html><html><head><title>z</title></head><body></body></html>"
        gz = gzip.compress(page)

        def gz_app(environ: Dict[str, Any], start_response: Any) -> Iterable[bytes]:
            start_response("200 OK", [("Content-Type", "text/html"), ("Content-Encoding", "gzip"), ("Content-Length", str(len(gz)))])
            return [gz]

        res = call_wsgi(make(gz_app, collector, opened), "GET", "/")
        assert res.body == gz and res.get("content-length") == str(len(gz))

    def test_head_204_304_untouched(self, collector: StandInCollector, opened: List[Any]) -> None:
        mw = make(html_app(), collector, opened)
        res = call_wsgi(mw, "HEAD", "/")
        assert TAG not in res.text and res.get("content-length") is not None

        def status_app(code: str) -> Any:
            def app(environ: Dict[str, Any], start_response: Any) -> Iterable[bytes]:
                start_response(code, [("Content-Type", "text/html")])
                return [b""]

            return app

        for code in ("204 No Content", "304 Not Modified"):
            assert call_wsgi(make(status_app(code), collector, opened), "GET", "/").body == b""

    def test_can_be_turned_off(self, collector: StandInCollector, opened: List[Any]) -> None:
        assert "/_s/sdk.js" not in call_wsgi(make(html_app(), collector, opened, inject=False), "GET", "/").text

    def test_imperative_write(self, collector: StandInCollector, opened: List[Any]) -> None:
        def app(environ: Dict[str, Any], start_response: Any) -> Iterable[bytes]:
            write = start_response("200 OK", [("Content-Type", "text/html")])
            write(b"<html><head>")
            write(b"<title>w</title></head>")
            return [b"<body></body></html>"]

        assert call_wsgi(make(app, collector, opened), "GET", "/").text == f"<html><head>{TAG}<title>w</title></head><body></body></html>"


class TestVerdicts:
    def test_verified_verdict_or_none(self, collector: StandInCollector, opened: List[Any]) -> None:
        got: List[Any] = []

        def app(environ: Dict[str, Any], start_response: Any) -> Iterable[bytes]:
            got.append(environ.get("invarity.verdict"))
            got.append(invarity.verdict(environ))
            start_response("200 OK", [])
            return [b""]

        mw = make(app, collector, opened)
        call_wsgi(mw, "GET", "/", {"cookie": flagged_cookie()})
        v = got[0]
        assert isinstance(v, Verdict) and v.sid == SID and got[1] is v
        assert v.flagged() is True
        assert v.flagged(labels=["reverse_engineering"]) is False
        assert v.flagged(min_stage="alert") is False
        got.clear()
        call_wsgi(mw, "GET", "/", {"cookie": f"_s={SID}; _sv=v1.forged.sig"})
        call_wsgi(mw, "GET", "/")
        assert got == [None, None, None, None]

    def test_asgi_scope_and_state(self, collector: StandInCollector, opened: List[Any]) -> None:
        got: List[Any] = []

        async def app(scope: Any, receive: Any, send: Any) -> None:
            got.append((scope.get("invarity"), scope["state"].get("invarity"), invarity.verdict(scope)))
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b""})

        call_asgi(make(app, collector, opened, "asgi"), "GET", "/", {"cookie": flagged_cookie()})
        a, b, c = got[0]
        assert isinstance(a, Verdict) and a is b and b is c and a.sid == SID

    def test_verdict_from_framework_like_objects(self) -> None:
        v = Verdict(sid="s", site="shop", outcome="review", claims=[], exp=1)

        class Flask:
            environ = {"invarity.verdict": v}

        class Django:
            META = {"invarity.verdict": v}

        class DjangoAsgi:
            META: Dict[str, Any] = {}
            scope = {"invarity": v}

        class Starlette:
            scope = {"state": {"invarity": v}}

        for obj in (Flask(), Django(), DjangoAsgi(), Starlette()):
            assert invarity.verdict(obj) is v
        assert invarity.verdict(object()) is None and invarity.verdict(None) is None


class TestBlocking:
    def test_403_json_for_api_page_for_documents(self, collector: StandInCollector, opened: List[Any]) -> None:
        mw = make(routes, collector, opened, block=True)
        cookie = flagged_cookie()
        api = call_wsgi(mw, "GET", "/api/answers", {"cookie": cookie, "accept": "application/json"})
        assert api.status == 403 and api.get("retry-after") is None and "error" in api.json()
        doc = call_wsgi(mw, "GET", "/", {"cookie": cookie, "accept": "text/html,application/xhtml+xml", "sec-fetch-dest": "document"})
        assert doc.status == 403 and "text/html" in doc.get("content-type")
        assert "style-src 'sha256-" in doc.get("content-security-policy")
        assert "This visit was blocked" in doc.text and "Invarity" not in doc.text  # it speaks for the site, never for us
        assert "<body>page" not in doc.text and "/_s/sdk.js" not in doc.text  # not the app's page; doesn't restart the script
        assert call_wsgi(mw, "GET", "/").status == 200

    def test_never_invarity_paths_labels_and_status(self, collector: StandInCollector, opened: List[Any]) -> None:
        cookie = flagged_cookie()
        assert call_wsgi(make(routes, collector, opened, block=True), "GET", "/_s/sdk.js", {"cookie": cookie}).status == 200
        assert call_wsgi(make(routes, collector, opened, block={"labels": ["reverse_engineering"]}), "GET", "/", {"cookie": cookie}).status == 200
        assert call_wsgi(make(routes, collector, opened, block={"labels": ["unauthorized_extraction"], "status": 403}), "GET", "/", {"cookie": cookie}).status == 403
        assert call_wsgi(make(routes, collector, opened, block={"min_stage": "alert"}), "GET", "/", {"cookie": cookie}).status == 200

    def test_asgi_block(self, collector: StandInCollector, opened: List[Any]) -> None:
        async def app(scope: Any, receive: Any, send: Any) -> None:
            await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json")]})
            await send({"type": "http.response.body", "body": b"{}"})

        res = call_asgi(make(app, collector, opened, "asgi", block=True), "GET", "/api/x", {"cookie": flagged_cookie()})
        assert res.status == 403 and res.get("retry-after") is None


class TestBlockingWithoutTheBrowser:
    claim = {"rule": "exploration.claim.crawler_plus_enumeration", "label": "automated_exploration", "stage": "candidate"}

    def test_sessions_and_visitors_flagged_in_the_reply(self, collector: StandInCollector, opened: List[Any]) -> None:
        sid = "b" * 24
        visitor = mac("visitor:203.0.113.50", 22)
        come = {"x-forwarded-for": "203.0.113.50"}
        collector.server_reply = {"applied": 1, "flagged": {"sessions": [{"sid": sid, "claims": [self.claim]}], "visitors": [{"visitor": visitor, "claims": [self.claim]}]}}
        mw = make(routes, collector, opened, block=True)
        assert call_wsgi(mw, "GET", "/api/items", {**come, "cookie": f"_s={sid}"}).status == 200  # reported, not yet flagged
        mw.flush()
        assert collector.batches()
        assert call_wsgi(mw, "GET", "/api/items", {**come, "cookie": f"_s={sid}"}).status == 403
        assert call_wsgi(mw, "GET", "/api/items", come).status == 403  # the same visitor without any cookie
        assert call_wsgi(mw, "GET", "/api/items").status == 200  # your own server (loopback) is never flagged by address
        assert call_wsgi(mw, "GET", "/_s/sdk.js").status == 200  # never /_s/*
        # Someone else behind the same address, with a live clean session of their own: not blocked.
        assert call_wsgi(mw, "GET", "/api/items", {**come, "cookie": fresh_cookie("c" * 24)}).status == 200
        narrow = make(routes, collector, opened, block={"labels": ["reverse_engineering"]})
        call_wsgi(narrow, "GET", "/api/items", {"cookie": f"_s={sid}"})
        narrow.flush()
        assert call_wsgi(narrow, "GET", "/api/items", {"cookie": f"_s={sid}"}).status == 200


class TestRequire:
    def test_fresh_verdict_grace_and_refresh(self, collector: StandInCollector, opened: List[Any]) -> None:
        mw = make(routes, collector, opened, block={"require": ["/api/*"], "require_grace_requests": 2, "require_refresh_requests": 5})
        assert call_wsgi(mw, "GET", "/api/items").status == 429  # never ran the page
        assert call_wsgi(mw, "GET", "/", {"accept": "text/html"}).status == 200
        assert call_wsgi(mw, "GET", "/api/items").status == 200
        assert call_wsgi(mw, "GET", "/api/items").status == 200
        assert call_wsgi(mw, "GET", "/api/items").status == 429  # grace spent
        assert call_wsgi(mw, "GET", "/api/items", {"cookie": fresh_cookie()}).status == 200
        stale = fresh_cookie(age_ms=61_000)
        for _ in range(5):
            assert call_wsgi(mw, "GET", "/api/items", {"cookie": stale}).status == 200  # refresh grace, once
        assert call_wsgi(mw, "GET", "/api/items", {"cookie": stale}).status == 429  # a lifted verdict ages out
        assert call_wsgi(mw, "GET", "/other").status == 200

    def test_redirect_opens_no_grace(self, collector: StandInCollector, opened: List[Any]) -> None:
        def app(environ: Dict[str, Any], start_response: Any) -> Iterable[bytes]:
            path = environ["PATH_INFO"]
            if path == "/go":
                start_response("302 Found", [("Location", "/"), ("Content-Type", "text/html")])
                return [b"<p>Found. Redirecting to /</p>"]
            if path.startswith("/api/"):
                start_response("200 OK", [("Content-Type", "application/json")])
                return [b'{"ok":true}']
            start_response("200 OK", [("Content-Type", "text/html; charset=utf-8")])
            return [b"<html><head></head><body>page</body></html>"]

        mw = make(app, collector, opened, block={"require": ["/api/*"], "require_grace_pages": 1})
        nav = {"accept": "text/html", "sec-fetch-dest": "document"}
        assert call_wsgi(mw, "GET", "/go", nav).status == 302
        assert call_wsgi(mw, "GET", "/api/items").status == 429
        assert call_wsgi(mw, "GET", "/", nav).status == 200
        assert call_wsgi(mw, "GET", "/api/items").status == 200

    def test_grace_pages_and_reset(self, collector: StandInCollector, opened: List[Any]) -> None:
        mw = make(routes, collector, opened, block={"require": ["/api/*"], "require_grace_pages": 2})

        def page() -> int:
            return call_wsgi(mw, "GET", "/", {"accept": "text/html"}).status

        def api(cookie: Optional[str] = None) -> int:
            return call_wsgi(mw, "GET", "/api/items", {"cookie": cookie} if cookie else None).status

        for _ in range(2):
            assert page() == 200 and api() == 200
        assert page() == 200
        assert api() == 429
        assert api(fresh_cookie()) == 200  # the script reported: reset
        assert page() == 200 and api() == 200

    def test_asgi_require(self, collector: StandInCollector, opened: List[Any]) -> None:
        async def app(scope: Any, receive: Any, send: Any) -> None:
            html = not scope["path"].startswith("/api/")
            await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"text/html" if html else b"application/json")]})
            await send({"type": "http.response.body", "body": b"<html><head></head></html>" if html else b"{}"})

        mw = make(app, collector, opened, "asgi", block={"require": ["/api/*"], "require_grace_requests": 1})
        assert call_asgi(mw, "GET", "/api/items").status == 429
        assert call_asgi(mw, "GET", "/", {"accept": "text/html"}).status == 200
        assert call_asgi(mw, "GET", "/api/items").status == 200
        assert call_asgi(mw, "GET", "/api/items").status == 429


class TestSummaries:
    def test_hashes_and_shapes_with_the_site_key(self, collector: StandInCollector, opened: List[Any]) -> None:
        def app(environ: Dict[str, Any], start_response: Any) -> Iterable[bytes]:
            start_response("200 OK", [("Content-Type", "application/json")])
            return [json.dumps({"answer": 42}).encode()]

        mw = make(app, collector, opened)
        call_wsgi(mw, "GET", "/api/answers?email=someone%40example.com&page=2", {"cookie": f"_s={SID}"})
        mw.flush()
        batch = collector.batches()[0]
        assert batch.headers["authorization"] == f"Bearer {KEY}"
        assert b"someone" not in batch.body
        data = json.loads(batch.body)
        assert data["site"] == "shop" and data["events"][0]["sid"] == SID
        assert "example.com" not in data["events"][0]["url"]

    @pytest.mark.parametrize("flavor", ["wsgi", "asgi"])
    def test_request_body_the_app_read_is_described(self, collector: StandInCollector, opened: List[Any], flavor: str) -> None:
        if flavor == "wsgi":

            def app(environ: Dict[str, Any], start_response: Any) -> Iterable[bytes]:
                n = int(environ.get("CONTENT_LENGTH") or 0)
                environ["wsgi.input"].read(n)
                start_response("200 OK", [("Content-Type", "application/json")])
                return [b"{}"]

        else:

            async def app(scope: Any, receive: Any, send: Any) -> None:  # type: ignore[misc]
                await receive()
                await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json")]})
                await send({"type": "http.response.body", "body": b"{}"})

        mw = make(app, collector, opened, flavor)
        body = json.dumps({"q": "x' OR 1=1 --", "page": 3}).encode()
        (call_wsgi if flavor == "wsgi" else call_asgi)(mw, "POST", "/api/search", {"cookie": f"_s={SID}", "content-type": "application/json"}, body)
        mw.flush()
        ev = json.loads(collector.batches()[0].body)["events"][0]
        params = ev["exchange"]["params"]
        assert params["body.q"]["strong"] is True and params["body.q"]["shape"] == "text"
        assert ev["exchange"]["pageValue"] == 3
        assert b"1=1" not in collector.batches()[0].body

    def test_body_the_app_never_read_is_not_read(self, collector: StandInCollector, opened: List[Any]) -> None:
        def app(environ: Dict[str, Any], start_response: Any) -> Iterable[bytes]:
            start_response("200 OK", [("Content-Type", "application/json")])
            return [b"{}"]

        mw = make(app, collector, opened)
        res = call_wsgi(mw, "POST", "/api/x", {"cookie": f"_s={SID}", "content-type": "application/json"}, b'{"q":"secret"}')
        assert res.extra["wsgi.input"].read() == b'{"q":"secret"}'  # still unread: Invarity never touched it
        mw.flush()
        assert json.loads(collector.batches()[0].body)["events"][0]["exchange"]["params"] == {}


class TestCollect:
    SESSION = {"cookie": f"_s={SID}"}
    TOOL = {"user-agent": "python-requests/2.32.3"}

    @staticmethod
    def site_app(environ: Dict[str, Any], start_response: Any) -> Iterable[bytes]:
        path = environ["PATH_INFO"]
        if path.startswith("/api/"):
            start_response("200 OK", [("Content-Type", "application/json")])
            return [json.dumps([{"id": 1}, {"id": 2}]).encode()]
        status = "404 Not Found" if path in ("/.env", "/robots.txt") or path.startswith("/missing") else "200 OK"
        start_response(status, [("Content-Type", "text/html; charset=utf-8")])
        return [b"<!doctype html><html><head><title>Shop</title></head><body>page</body></html>"]

    def batch(self, mw: Any, collector: StandInCollector) -> Dict[str, Any]:
        mw.flush()
        return json.loads(collector.batches()[0].body)

    def test_defaults(self, collector: StandInCollector, opened: List[Any]) -> None:
        mw = make(self.site_app, collector, opened)
        assert TAG in call_wsgi(mw, "GET", "/orders/12345").text
        call_wsgi(mw, "GET", "/api/orders/12345?email=a%40b.c", self.SESSION)
        call_wsgi(mw, "GET", "/missing/thing", self.TOOL)
        b = self.batch(mw, collector)
        assert b["collect"] == {"pages": "masked", "addresses": "hashed", "behavior": True}
        api = next(e for e in b["events"] if e.get("sid"))
        assert api["url"] == "/api/orders/:n?email=" and len(api["item"]) == 16 and "traits" not in api
        assert api["exchange"]["endpoint"] == "/api/orders/:n"
        assert len(next(e for e in b["events"] if not e.get("sid"))["visitor"]) == 22

    def test_pages_hashed(self, collector: StandInCollector, opened: List[Any]) -> None:
        mw = make(self.site_app, collector, opened, collect={"pages": "hashed"})
        assert ' data-pages="hashed"' in call_wsgi(mw, "GET", "/orders/12345").text
        call_wsgi(mw, "GET", "/api/orders/12345?email=a%40b.c", self.SESSION)
        call_wsgi(mw, "GET", "/.env", self.TOOL)
        call_wsgi(mw, "GET", "/robots.txt", self.TOOL)
        b = self.batch(mw, collector)
        text = json.dumps(b)
        assert "orders" not in text and "12345" not in text and "email=" not in text
        api = next(e for e in b["events"] if e.get("sid") and e["traits"]["kind"] == "api")
        assert api["url"] == "" and api["exchange"]["endpoint"].startswith("~") and len(api["exchange"]["endpoint"]) == 17
        assert next(e for e in b["events"] if e["traits"].get("family"))["traits"] == {"kind": "static", "family": ".env"}
        assert next(e for e in b["events"] if e["traits"].get("discovery"))["traits"] == {"kind": "static", "discovery": "/robots.txt"}

    def test_pages_off(self, collector: StandInCollector, opened: List[Any]) -> None:
        mw = make(self.site_app, collector, opened, collect={"pages": "off"})
        call_wsgi(mw, "GET", "/api/orders/12345", self.SESSION)
        call_wsgi(mw, "GET", "/orders/777", self.SESSION)
        b = self.batch(mw, collector)
        assert b["collect"]["pages"] == "off"
        for e in b["events"]:
            assert e["url"] == "" and "item" not in e and "traits" in e
        api = next(e for e in b["events"] if e["traits"]["kind"] == "api")
        assert api["exchange"]["endpoint"] == "" and "item" not in api["exchange"]

    def test_addresses_off(self, collector: StandInCollector, opened: List[Any]) -> None:
        mw = make(self.site_app, collector, opened, collect={"addresses": "off"})
        assert ' data-addresses="off"' in call_wsgi(mw, "GET", "/").text
        call_wsgi(mw, "GET", "/api/orders", {**self.SESSION, "x-forwarded-for": "203.0.113.9"})
        call_wsgi(mw, "GET", "/missing/thing", {**self.TOOL, "x-forwarded-for": "203.0.113.9"})
        call_wsgi(mw, "POST", "/_s/v1/init", {"content-type": "application/json", "x-forwarded-for": "203.0.113.9"}, b"{}")
        b = self.batch(mw, collector)
        assert [e.get("sid") for e in b["events"]] == [SID]
        assert all("visitor" not in e for e in b["events"]) and "203.0.113.9" not in json.dumps(b)
        init = next(s for s in collector.seen if s.url == "/_s/v1/init")
        assert init.headers["x-invarity-visitor"] == f"-.{mac('visitor-header:-')}"

    def test_behavior_and_requests_off(self, collector: StandInCollector, opened: List[Any]) -> None:
        mw = make(self.site_app, collector, opened, collect={"behavior": False, "requests": False})
        assert ' data-behavior="off"' in call_wsgi(mw, "GET", "/").text
        call_wsgi(mw, "GET", "/api/x", self.SESSION)
        mw.flush()
        assert collector.batches() == []

    def test_skip(self, collector: StandInCollector, opened: List[Any]) -> None:
        mw = make(self.site_app, collector, opened, collect={"skip": ["/account/*", "/billing"]}, block=True)
        assert 'data-skip="/account/*,/billing"' in call_wsgi(mw, "GET", "/shop").text
        for p in ("/account", "/account/settings", "/billing"):
            assert "/_s/sdk.js" not in call_wsgi(mw, "GET", p, self.SESSION).text
        assert "/_s/sdk.js" in call_wsgi(mw, "GET", "/billing/history").text
        assert call_wsgi(mw, "GET", "/account/settings", {"cookie": flagged_cookie()}).status == 403
        mw.flush()
        events = [e for s in collector.batches() for e in json.loads(s.body)["events"]]
        assert sorted(e["url"] for e in events) == ["/billing/history", "/shop"]

    def test_refuses_a_value_it_cant_use(self, collector: StandInCollector, opened: List[Any]) -> None:
        for collect, option in (({"addresses": "never-x"}, "collect.addresses"), ({"behavior": "sometimes"}, "collect.behavior"), ({"skip": "nope"}, "collect.skip")):
            with pytest.raises(invarity.ConfigError) as info:
                make(self.site_app, collector, opened, collect=collect)
            assert info.value.option == option
        assert ' data-skip="/a,/b"' in call_wsgi(make(self.site_app, collector, opened, collect={"skip": "/a, /b"}), "GET", "/").text


class TestWithoutAKey:
    def test_passes_everything_through(self, monkeypatch: Any) -> None:
        monkeypatch.delenv("INVARITY_KEY", raising=False)

        def app(environ: Dict[str, Any], start_response: Any) -> Iterable[bytes]:
            start_response("200 OK", [("Content-Type", "text/plain")])
            return [f"app {environ['PATH_INFO']}".encode()]

        a = invarity.wsgi(app)
        assert a.site is None
        assert call_wsgi(a, "GET", "/_s/sdk.js").text == "app /_s/sdk.js"
        a.close()
        a.flush()

        async def asgi_app(scope: Any, receive: Any, send: Any) -> None:
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"asgi app"})

        assert call_asgi(invarity.asgi(asgi_app), "GET", "/_s/sdk.js").text == "asgi app"

    def test_reads_invarity_key_from_the_environment(self, monkeypatch: Any) -> None:
        monkeypatch.setenv("INVARITY_KEY", KEY)
        mw = invarity.wsgi(lambda e, s: [], collect=QUIET)
        assert mw.site == "shop"
        mw.close()


class TestPace:
    tool = {"x-forwarded-for": "198.51.100.77"}
    # A person's browser: its user agent, Accept-Language and fetch metadata (one added header isn't enough).
    browser = {
        **tool,
        "user-agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36",
        "accept-language": "en-US,en;q=0.9",
        "sec-fetch-dest": "document",
        "sec-fetch-mode": "navigate",
        "accept": "text/html",
    }

    def test_documents(self, collector: StandInCollector, opened: List[Any]) -> None:
        mw = make(routes, collector, opened, block={"pace": {"documents": {"burst": 3, "per_second": 0.001}}})
        assert [call_wsgi(mw, "GET", f"/docs/page-{i}", self.tool).status for i in range(5)] == [200, 200, 200, 429, 429]
        paced = call_wsgi(mw, "GET", "/docs/page-9", self.tool)
        assert paced.get("retry-after") == "2" and "Too many requests" in paced.json()["error"] and paced.json()["code"] == "invarity.pace"
        # JSON at a page-like path is not a page: it never uses up the burst.
        api_like = {"x-forwarded-for": "198.51.100.78"}
        for i in range(6):
            assert call_wsgi(mw, "GET", f"/api/v-{i}", api_like).status == 200
        # Your own servers (no public address) are never paced.
        for i in range(6):
            assert call_wsgi(mw, "GET", f"/docs/ssr-{i}").status == 200
        for i in range(6):
            assert call_wsgi(mw, "GET", f"/docs/b-{i}", self.browser).status == 200
        for i in range(6):
            assert call_wsgi(mw, "GET", f"/docs/g-{i}", {**self.tool, "user-agent": "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"}).status == 200
        # Invarity hears about it at once, without waiting for the (here: one-hour) flush tick.
        for _ in range(80):
            if any(b'"pace":"document"' in s.body for s in collector.batches()):
                break
            time.sleep(0.025)
        batch = next(s for s in collector.batches() if b'"pace":"document"' in s.body)
        ev = next(e for e in json.loads(batch.body)["events"] if e.get("pace"))
        assert ev["pace"] == "document" and ev["status"] == 429 and isinstance(ev["visitor"], str)

    def test_not_found_cooling(self, collector: StandInCollector, opened: List[Any]) -> None:
        mw = make(routes, collector, opened, block={"pace": {"not_found": {"burst": 2, "per_second": 0.001}}})
        for i in range(4):
            assert call_wsgi(mw, "GET", f"/missing/b-{i}", self.browser).status == 404
        assert call_wsgi(mw, "GET", "/docs/ok", self.browser).status == 200
        assert [call_wsgi(mw, "GET", f"/missing/{c}", self.tool).status for c in "abc"] == [404, 404, 404]
        assert call_wsgi(mw, "GET", "/docs/ok", self.tool).status == 429  # cooling down, whatever it asks for
        assert call_wsgi(mw, "GET", "/docs/ok", self.browser).status == 200

    def test_api_per_page_session(self, collector: StandInCollector, opened: List[Any]) -> None:
        mw = make(routes, collector, opened, block={"require": ["/api/*"], "pace": {"api": {"burst": 3, "per_second": 0.001}}})
        fresh = fresh_cookie()
        assert [call_wsgi(mw, "GET", f"/api/items/{i}", {**self.tool, "cookie": fresh, "sec-fetch-dest": "empty"}).status for i in range(5)] == [200, 200, 200, 429, 429]
        assert call_wsgi(mw, "GET", "/api/items/1", {**self.tool, "cookie": fresh_cookie("d" * 24), "sec-fetch-dest": "empty"}).status == 200
        assert call_wsgi(mw, "GET", "/docs/x", self.browser).status == 200

    def test_off_and_generous_default(self, collector: StandInCollector, opened: List[Any]) -> None:
        off = make(routes, collector, opened, block={"pace": False})
        assert all(call_wsgi(off, "GET", f"/docs/p-{i}", self.tool).status == 200 for i in range(40))
        base = make(routes, collector, opened, block={"require": ["/api/*"]})
        fresh = fresh_cookie()
        assert all(call_wsgi(base, "GET", f"/api/w/{i}", {"cookie": fresh, "sec-fetch-dest": "empty"}).status == 200 for i in range(30))


class TestSourceMaps:
    def test_denied_with_block(self, collector: StandInCollector, opened: List[Any]) -> None:
        mw = make(routes, collector, opened, block=True)
        m = call_wsgi(mw, "GET", "/static/app.js.map")
        assert m.status == 404 and m.body == b""
        js = call_wsgi(mw, "GET", "/static/app.js")
        assert js.status == 200 and js.get("sourcemap") is None and js.get("x-sourcemap") is None
        mw.flush()
        assert b'"status":404' in collector.batches()[0].body

    def test_allowed_without_block_or_with_allow(self, collector: StandInCollector, opened: List[Any]) -> None:
        mw = make(routes, collector, opened)
        assert call_wsgi(mw, "GET", "/static/app.js.map").status == 200
        assert call_wsgi(mw, "GET", "/static/app.js").get("sourcemap") == "/static/app.js.map"
        assert call_wsgi(make(routes, collector, opened, block=True, source_maps="allow"), "GET", "/static/app.js.map").status == 200


class TestQuietSdk:
    def test_data_fresh_with_require(self, collector: StandInCollector, opened: List[Any]) -> None:
        assert 'data-site="shop" data-fresh="30"' in call_wsgi(make(html_app(), collector, opened, block={"require": ["/api/*"]}), "GET", "/", {"accept": "text/html"}).text
        assert TAG in call_wsgi(make(html_app(), collector, opened, block=True), "GET", "/", {"accept": "text/html"}).text

    def test_backs_off_on_429(self, collector: StandInCollector, opened: List[Any]) -> None:
        collector.server_reply = {"error": "monthly usage limit reached"}
        collector.server_status = 429
        errors: List[Any] = []
        mw = make(html_app(), collector, opened, on_error=errors.append)
        call_wsgi(mw, "GET", "/docs/a", {"cookie": f"_s={SID}"})
        mw.flush()
        assert len(collector.batches()) == 1
        for i in range(5):
            call_wsgi(mw, "GET", f"/docs/b-{i}", {"cookie": f"_s={SID}"})
        mw.flush()
        assert len(collector.batches()) == 1  # nothing more sent while refused
        assert "429" in str(errors[0])


class TestNeverRaises:
    def test_broken_hooks_and_collector(self, opened: List[Any]) -> None:
        def boom(*a: Any) -> Any:
            raise RuntimeError("boom")

        def transport(*a: Any) -> Any:
            raise OSError("collector down")

        errors: List[Any] = []
        mw = invarity.wsgi(html_app(), key=KEY, transport=transport, ignore_if=boom, on_error=lambda e: (errors.append(e), boom()), flush_interval=3600, logger=False)
        opened.append(mw)
        assert call_wsgi(mw, "GET", "/", {"cookie": f"_s={SID}"}).status == 200
        mw.flush()  # the transport raises: swallowed
        assert call_wsgi(mw, "GET", "/_s/sdk.js").status == 502
        assert len(errors) >= 2

    def test_app_errors_propagate_and_are_recorded(self, collector: StandInCollector, opened: List[Any]) -> None:
        def app(environ: Dict[str, Any], start_response: Any) -> Iterable[bytes]:
            raise ValueError("the app's own bug")

        mw = make(app, collector, opened)
        with pytest.raises(ValueError):
            call_wsgi(mw, "GET", "/api/x", {"cookie": f"_s={SID}"})
        mw.flush()
        assert json.loads(collector.batches()[0].body)["events"][0]["status"] == 500

    def test_lifespan_and_websocket_pass_through(self, opened: List[Any]) -> None:
        import asyncio

        seen: List[str] = []

        async def app(scope: Any, receive: Any, send: Any) -> None:
            seen.append(scope["type"])

        mw = invarity.asgi(app, key=KEY, collect=QUIET)
        opened.append(mw)
        for kind in ("lifespan", "websocket"):
            asyncio.run(mw({"type": kind, "path": "/_s/sdk.js"}, None, None))
        assert seen == ["lifespan", "websocket"]


def test_keep_alive_connections_are_reused(collector: StandInCollector, opened: List[Any]) -> None:
    mw = make(lambda *a: None, collector, opened)
    for _ in range(3):
        assert call_wsgi(mw, "GET", "/_s/sdk.js").status == 200
    pool = mw.engine.transport._idle  # type: ignore[attr-defined]
    assert sum(len(v) for v in pool.values()) == 1


def test_summaries_still_go_when_the_thread_never_runs(monkeypatch: Any) -> None:
    """uWSGI without --enable-threads starts threads that never run: the worker sends instead, after its response."""
    from helpers import FakeTransport
    import invarity._engine as engine_module

    clock = [1_000_000.0]
    monkeypatch.setattr(engine_module, "now_ms", lambda: clock[0])
    monkeypatch.setattr(engine_module.Engine, "_ensure_flusher", lambda self: None)
    transport = FakeTransport()
    mw = invarity.wsgi(html_app(), key=KEY, transport=transport)  # flush_interval 2 s: stalled after 10 s
    call_wsgi(mw, "GET", "/a", {"cookie": f"_s={SID}"})
    assert transport.batches() == []
    clock[0] += 11_000
    call_wsgi(mw, "GET", "/b", {"cookie": f"_s={SID}"})
    assert [len(b["events"]) for b in transport.batches()] == [2]
    # ASGI never sends from the event loop.
    async def app(scope: Any, receive: Any, send: Any) -> None:
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"text/plain")]})
        await send({"type": "http.response.body", "body": b"ok"})

    transport2 = FakeTransport()
    amw = invarity.asgi(app, key=KEY, transport=transport2)
    call_asgi(amw, "GET", "/a", {"cookie": f"_s={SID}"})
    clock[0] += 60_000
    call_asgi(amw, "GET", "/b", {"cookie": f"_s={SID}"})
    assert transport2.batches() == []


def test_a_forked_child_starts_clean() -> None:
    from helpers import FakeTransport

    transport = FakeTransport()
    mw = invarity.wsgi(html_app(), key=KEY, transport=transport, flush_interval=3600)
    call_wsgi(mw, "GET", "/", {"cookie": f"_s={SID}"})
    eng = mw.engine
    assert len(eng._queue) == 1
    eng._reset_after_fork()  # what os.register_at_fork runs in the child
    assert eng._queue == [] and eng._flusher is None
    call_wsgi(mw, "GET", "/", {"cookie": f"_s={SID}"})
    mw.flush()
    assert [len(b["events"]) for b in transport.batches()] == [1]
