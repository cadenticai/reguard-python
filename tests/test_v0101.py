"""
0.10.1, mirroring packages/node/test/v0101.test.ts: claims about an address never touch a
person's browser, an IPv6 address counts by its /64, case- and backslash-safe protections, a tool's
request summarized at once, a key-less passthrough that keeps verdicts, hints for block options given
at the top level, "1 request". And the Python fixes: /_s/* answers without the collector's Date and
Server, the script passed on compressed, report bodies read whole inside the proxy's error handling.
"""
from __future__ import annotations

import asyncio
import gzip
import json
import logging
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, Iterable, Iterator, List, Optional, Tuple

import pytest

import invarity
from invarity._config import ConfigError, check_options
from invarity._shared import now_ms
from invarity._wsgi import request_from_environ
from invarity.testing import claim, test_key, verdict_cookie
from helpers import FakeTransport, call_asgi, call_wsgi, make_environ, make_scope, test_logger, wait_until

KEY = test_key("shop")
CHROME = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36"
PERSON = {"user-agent": CHROME, "accept-language": "en-US,en;q=0.9", "sec-fetch-dest": "document", "sec-fetch-mode": "navigate", "accept": "text/html"}
CURL = {"user-agent": "curl/8.7.1"}
SCRIPT = b"/* invarity */" + b"x" * 5000

OPENED: List[Any] = []


@pytest.fixture(autouse=True)
def _close_after() -> Iterator[None]:
    yield
    while OPENED:
        OPENED.pop().close(timeout=1)


def site(environ: Dict[str, Any], start_response: Any) -> Iterable[bytes]:
    """JSON for /api/*, a 404 for /missing*, else an HTML page."""
    path = environ["PATH_INFO"]
    if path.startswith("/missing"):
        start_response("404 Not Found", [("Content-Type", "text/plain")])
        return [b"not found"]
    if path.lower().startswith("/api") or path.startswith("/webhooks/"):
        start_response("200 OK", [("Content-Type", "application/json")])
        return [b'{"ok":true}']
    start_response("200 OK", [("Content-Type", "text/html")])
    return [b"<html><head></head><body>page</body></html>"]


def as_asgi(wsgi_app: Any) -> Any:
    """The same small site as an ASGI app."""

    async def app(scope: Dict[str, Any], receive: Any, send: Any) -> None:
        got: Dict[str, Any] = {}

        def start_response(status: str, headers: List[Tuple[str, str]]) -> None:
            got["status"], got["headers"] = int(status.split(" ", 1)[0]), headers

        body = b"".join(wsgi_app({"PATH_INFO": scope["path"]}, start_response))
        await send({"type": "http.response.start", "status": got["status"], "headers": [(n.lower().encode(), v.encode()) for n, v in got["headers"]]})
        await send({"type": "http.response.body", "body": body})

    return app


def serve(flavor: str = "wsgi", app: Any = site, **options: Any) -> Any:
    """A middleware around ``app``; a FakeTransport unless ``transport`` is given (None: the built-in one)."""
    opts: Dict[str, Any] = dict(key=KEY, collector="http://collector.test", logger=False, flush_interval=3600)
    if "transport" not in options:
        opts["transport"] = FakeTransport()
    opts.update(options)
    mw = invarity.wsgi(app, **opts) if flavor == "wsgi" else invarity.asgi(as_asgi(app) if app is site else app, **opts)
    OPENED.append(mw)
    return mw


def caller(flavor: str) -> Any:
    return call_wsgi if flavor == "wsgi" else call_asgi


def flagging(visitor: str) -> Dict[str, Any]:
    """What the collector answers a batch with when it flags a visitor (by the keyed hash of its address)."""
    return {"flagged": {"visitors": [{"visitor": visitor, "claims": [claim("automated_exploration").to_dict()]}]}}


def visitor_hash(address: str) -> str:
    return invarity.wsgi(site, key=KEY, logger=False, collect={"requests": False}).engine.visitor_hash(address)


# ---------------------------------------------------------------------------------------------
# Claims about an address
# ---------------------------------------------------------------------------------------------


class TestClaimsAboutAnAddress:
    @pytest.mark.parametrize("flavor", ["wsgi", "asgi"])
    def test_block_the_tools_on_it_never_a_persons_browser(self, flavor: str) -> None:
        """Even its first page, before it has a verdict of its own."""
        transport = FakeTransport(server_reply=flagging(visitor_hash("203.0.113.9")))
        mw = serve(flavor, transport=transport, block=True)
        call = caller(flavor)

        def frm(headers: Dict[str, str]) -> Dict[str, str]:
            return {"x-forwarded-for": "203.0.113.9", **headers}

        # A scanner on the address: reported at once (a tool's request), and the reply flags the address.
        assert call(mw, "GET", "/pricing", frm(CURL)).status == 200
        assert wait_until(lambda: bool(mw.engine._pushed))
        assert call(mw, "GET", "/pricing", frm(CURL)).status == 403
        assert call(mw, "GET", "/pricing", frm(PERSON)).status == 200  # a person behind the same office address
        assert call(mw, "GET", "/pricing", frm({"sec-fetch-dest": "document"})).status == 403  # one added header isn't a browser
        headless = {**PERSON, "user-agent": CHROME.replace("Chrome/", "HeadlessChrome/")}
        assert call(mw, "GET", "/pricing", frm(headless)).status == 200  # runs the page, earns its own verdict

    def test_a_sessions_own_claims_still_apply_to_a_browser(self) -> None:
        sid = "sid_lifted_0123456789"
        transport = FakeTransport(server_reply={"flagged": {"sessions": [{"sid": sid, "claims": [claim("unauthorized_extraction").to_dict()]}]}})
        mw = serve(transport=transport, block=True)
        call_wsgi(mw, "GET", "/api/items", {"cookie": f"_s={sid}", **CURL})
        assert wait_until(lambda: bool(mw.engine._pushed))
        assert call_wsgi(mw, "GET", "/api/items", {"cookie": f"_s={sid}", **PERSON}).status == 403


# ---------------------------------------------------------------------------------------------
# IPv6: an address counts by its /64
# ---------------------------------------------------------------------------------------------


class TestIPv6:
    def test_visitor_hashes(self) -> None:
        eng = serve().engine
        same = {eng.visitor_hash(a) for a in ("2001:db8:1:2::1", "2001:db8:1:2:ffff:ffff:ffff:ffff", "2001:0db8:0001:0002::9")}
        assert len(same) == 1
        assert eng.visitor_hash("2001:db8:1:3::1") not in same
        assert eng.visitor_hash("203.0.113.7") != eng.visitor_hash("203.0.113.8")  # IPv4 as it is
        assert eng.visitor_hash("::ffff:203.0.113.7") == eng.visitor_hash("203.0.113.7")

    @pytest.mark.parametrize("flavor", ["wsgi", "asgi"])
    def test_rotating_through_a_64_does_not_reset_pace(self, flavor: str) -> None:
        mw = serve(flavor, collect={"requests": False}, block={"pace": {"documents": {"burst": 2, "per_second": 0.001}}})
        call = caller(flavor)
        codes = [call(mw, "GET", f"/docs/{i}", {"x-forwarded-for": f"2001:db8:1:2::{i + 1:x}"}).status for i in range(4)]
        assert codes == [200, 200, 429, 429]
        assert call(mw, "GET", "/docs/x", {"x-forwarded-for": "2001:db8:1:3::1"}).status == 200  # another /64

    @pytest.mark.parametrize("flavor", ["wsgi", "asgi"])
    def test_a_claim_about_one_address_covers_its_64(self, flavor: str) -> None:
        transport = FakeTransport(server_reply=flagging(visitor_hash("2001:db8:1:2::1")))
        mw = serve(flavor, transport=transport, block=True)
        call = caller(flavor)
        call(mw, "GET", "/api/x", {"x-forwarded-for": "2001:db8:1:2::1", **CURL})
        assert wait_until(lambda: bool(mw.engine._pushed))
        assert call(mw, "GET", "/api/x", {"x-forwarded-for": "2001:db8:1:2::abcd", **CURL}).status == 403
        assert call(mw, "GET", "/api/x", {"x-forwarded-for": "2001:db8:1:9::1", **CURL}).status == 200

    def test_the_s_visitor_header_and_summaries(self) -> None:
        transport = FakeTransport()
        mw = serve(transport=transport)
        for a in ("2001:db8:1:2::5", "2001:db8:1:2::6"):
            call_wsgi(mw, "GET", "/_s/sdk.js", {"x-forwarded-for": a})
        sent = [c["headers"]["x-invarity-visitor"] for c in transport.calls if "/_s/sdk.js" in c["url"]]
        assert len(sent) == 2 and sent[0] == sent[1]
        call_wsgi(mw, "GET", "/.env", {"x-forwarded-for": "2001:db8:1:2::7", **CURL})
        mw.flush()
        (event,) = [e for b in transport.batches() for e in b["events"]]
        assert event["visitor"] == visitor_hash("2001:db8:1:2::1")


# ---------------------------------------------------------------------------------------------
# Protections ignore case and read a backslash as a slash; exemptions stay exact
# ---------------------------------------------------------------------------------------------


class TestProtections:
    @pytest.mark.parametrize("flavor", ["wsgi", "asgi"])
    def test_require_and_allow(self, flavor: str) -> None:
        mw = serve(flavor, collect={"requests": False}, block={"require": ["/api/*"], "allow": ["/webhooks/*"]})
        call = caller(flavor)

        def status(path: str) -> int:
            return call(mw, "GET", path).status  # type: ignore[no-any-return]

        assert status("/api/items") == 429
        assert status("/API/items") == 429  # servers that ignore case serve this as /api/items
        assert status("/api%5Citems") == 429  # URL parsers read \ as /
        assert status("/api\\items") == 429
        assert status("/WEBHOOKS/../api/items") == 429  # an exemption needs an exact match of both forms
        assert status("/webhooks/stripe") == 200

    def test_skip_and_ignore(self) -> None:
        transport = FakeTransport()
        mw = serve(transport=transport, collect={"skip": ["/account/*"]}, ignore=["/healthz"])
        session = {"cookie": "_s=sid_protect_0123456789", "accept": "text/html"}
        assert "/_s/sdk.js" not in call_wsgi(mw, "GET", "/ACCOUNT/settings", session).text
        assert "/_s/sdk.js" not in call_wsgi(mw, "GET", "/account%5Csettings", session).text
        assert '/_s/sdk.js" data-site="shop" data-skip="/account/*"' in call_wsgi(mw, "GET", "/", session).text
        call_wsgi(mw, "GET", "/HEALTHZ", session)
        mw.flush()
        assert [e["url"] for b in transport.batches() for e in b["events"]] == ["/"]


# ---------------------------------------------------------------------------------------------
# A tool's request is summarized at once, at most twice a second
# ---------------------------------------------------------------------------------------------


class TestToolRequestsGoOutAtOnce:
    @pytest.mark.parametrize("flavor", ["wsgi", "asgi"])
    def test_a_tool_carrying_a_session_without_waiting_for_the_tick(self, flavor: str) -> None:
        transport = FakeTransport()
        mw = serve(flavor, transport=transport)  # the tick: once an hour
        caller(flavor)(mw, "GET", "/api/items", {"cookie": "_s=sid_lifted_0123456789", "user-agent": "python-requests/2.32.3"})
        assert wait_until(lambda: len(transport.batches()) == 1)
        assert [e["sid"] for e in transport.batches()[0]["events"]] == ["sid_lifted_0123456789"]

    def test_a_browsers_request_waits_for_the_tick(self) -> None:
        transport = FakeTransport()
        mw = serve(transport=transport)
        call_wsgi(mw, "GET", "/api/items", {"cookie": "_s=sid_person_0123456789", **PERSON, "accept": "application/json", "sec-fetch-dest": "empty", "sec-fetch-mode": "cors"})
        time.sleep(0.3)
        assert transport.batches() == []
        mw.flush()
        assert len(transport.batches()) == 1

    def test_at_most_twice_a_second(self) -> None:
        transport = FakeTransport()
        mw = serve(transport=transport)
        tool = {"cookie": "_s=sid_lifted_0123456789", **CURL}
        call_wsgi(mw, "GET", "/api/a", tool)
        assert wait_until(lambda: len(transport.batches()) == 1)
        mw.engine._last_urgent = now_ms()  # the last one just went out
        call_wsgi(mw, "GET", "/api/b", tool)
        time.sleep(0.25)
        assert len(transport.batches()) == 1  # waits for the next tick, or the next tool past 500 ms
        mw.engine._last_urgent = now_ms() - 600
        call_wsgi(mw, "GET", "/api/c", tool)
        assert wait_until(lambda: len(transport.batches()) == 2)
        assert [e["url"] for e in transport.batches()[1]["events"]] == ["/api/b", "/api/c"]

    def test_the_request_never_waits_for_the_send(self) -> None:
        transport = FakeTransport(delay=1.5)
        mw = serve(transport=transport)
        t0 = time.monotonic()
        res = call_wsgi(mw, "GET", "/api/items", {"x-forwarded-for": "203.0.113.20", **CURL})
        assert res.status == 200 and time.monotonic() - t0 < 0.5
        assert wait_until(lambda: len(transport.calls) == 1)


# ---------------------------------------------------------------------------------------------
# Without a key: a verdict an outer instance set stays
# ---------------------------------------------------------------------------------------------


class TestWithoutAKey:
    def test_wsgi(self) -> None:
        seen: List[Any] = []

        def app(environ: Dict[str, Any], start_response: Any) -> Iterable[bytes]:
            seen.append((invarity.verdict(environ), invarity.decision(environ)))
            start_response("200 OK", [("Content-Type", "application/json")])
            return [b"{}"]

        inner = invarity.wsgi(app, key="", logger=False)
        outer = serve(app=inner, collect={"requests": False}, block={"dry_run": True})
        call_wsgi(outer, "GET", "/api/x", {"cookie": verdict_cookie(KEY, claims=[claim("reverse_engineering")], sid="sid_outer_0123456789")})
        v, d = seen[0]
        assert v is not None and v.sid == "sid_outer_0123456789" and d is not None and d.reason == "flagged"
        alone = call_wsgi(inner, "GET", "/api/x")  # by itself it still sets the slots, to None
        assert alone.extra["invarity.verdict"] is None and alone.extra["invarity.decision"] is None

    def test_asgi(self) -> None:
        seen: List[Any] = []

        async def app(scope: Dict[str, Any], receive: Any, send: Any) -> None:
            seen.append((invarity.verdict(scope), scope["state"]["invarity"], scope["invarity.decision"]))
            await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json")]})
            await send({"type": "http.response.body", "body": b"{}"})

        inner = invarity.asgi(app, key="", logger=False)
        outer = serve("asgi", app=inner, collect={"requests": False}, block={"dry_run": True})
        call_asgi(outer, "GET", "/api/x", {"cookie": verdict_cookie(KEY, claims=[claim("reverse_engineering")], sid="sid_outer_0123456789")})
        v, state, d = seen[0]
        assert v is not None and v.sid == "sid_outer_0123456789" and state is v and d is not None and d.reason == "flagged"
        scope = call_asgi(inner, "GET", "/api/x").extra
        assert scope["invarity"] is None and scope["state"]["invarity"] is None and scope["invarity.decision"] is None


# ---------------------------------------------------------------------------------------------
# Options and logs
# ---------------------------------------------------------------------------------------------


class TestHintsAndLogs:
    @pytest.mark.parametrize(
        "given,hint",
        [
            ({"dry_run": True}, "block.dry_run"),
            ({"dryRun": True}, "block.dry_run"),
            ({"min_stage": "alert"}, "block.min_stage"),
            ({"require": ["/api/*"]}, "block.require"),
            ({"allow": ["/webhooks/*"]}, "block.allow"),
            ({"requireMaxAgeMs": 1000}, "block.require_max_age"),
            ({"onblock": print}, "block.on_block"),
            ({"timeoutMs": 500}, "timeout"),  # an option of its own level first
            ({"blocks": True}, "block"),
        ],
    )
    def test_block_options_given_at_the_top_level(self, given: Dict[str, Any], hint: str) -> None:
        with pytest.raises(ConfigError) as info:
            check_options(given)
        name = next(iter(given))
        assert (info.value.option, info.value.code) == (name, "unknown_option")
        assert str(info.value) == f"{name} isn't an option (did you mean {hint}?)"

    def test_one_request_is_one_request(self) -> None:
        logger, lines = test_logger()
        mw = serve(logger=logger, block={"dry_run": True}, collect={"requests": False})
        mw.engine._dry_since -= 61_000
        call_wsgi(mw, "GET", "/api/x", {"cookie": verdict_cookie(KEY, claims=[claim("reverse_engineering")])})
        assert [m for m in lines.messages(logging.INFO) if m.startswith("dry run")] == ["dry run: would have answered 1 request in the last minute (flagged 1)"]

    def test_hops_with_fewer_entries_reads_the_chain_as_the_default_does(self) -> None:
        eng = serve(client_ip={"hops": 2}).engine

        def address(xff: str, peer: str) -> str:
            return eng.address_of(request_from_environ(make_environ("GET", "/", {"x-forwarded-for": xff}, remote=peer))).address

        assert address("6.6.6.6", "198.51.100.30") == "198.51.100.30"  # the client reached the app directly
        assert address("203.0.113.7", "10.0.0.2") == "203.0.113.7"  # the entry your private proxy appended
        assert address("6.6.6.6, 203.0.113.7, 130.211.0.5", "35.191.0.1") == "203.0.113.7"


# ---------------------------------------------------------------------------------------------
# /_s/*: the collector's Date and Server stay behind; the script passes compressed
# ---------------------------------------------------------------------------------------------


class Collector:
    """A collector over real HTTP: the script gzipped for clients that take it (Vary: Accept-Encoding), plain otherwise."""

    def __init__(self) -> None:
        self.seen: List[Dict[str, str]] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args: Any) -> None:
                pass

            def do_GET(self) -> None:
                outer.seen.append({k.lower(): v for k, v in self.headers.items()})
                zipped = "gzip" in (self.headers.get("accept-encoding") or "")
                body = gzip.compress(SCRIPT) if zipped else SCRIPT
                self.send_response(200)  # with Server and Date, as every server sends them
                self.send_header("content-type", "text/javascript; charset=utf-8")
                self.send_header("vary", "Accept-Encoding")
                if zipped:
                    self.send_header("content-encoding", "gzip")
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.httpd.daemon_threads = True
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


@pytest.fixture(scope="module")
def collector() -> Iterator[Collector]:
    c = Collector()
    yield c
    c.close()


class TestTheScriptThroughThePythonProxy:
    @pytest.mark.parametrize("flavor", ["wsgi", "asgi"])
    def test_passes_compressed_for_browsers_that_take_it(self, collector: Collector, flavor: str) -> None:
        mw = serve(flavor, collector=collector.url, transport=None)  # the built-in transport
        call = caller(flavor)
        zipped = call(mw, "GET", "/_s/sdk.js", {"accept-encoding": "gzip, deflate, br"})
        assert collector.seen[-1]["accept-encoding"] == "gzip, deflate, br"
        assert (zipped.status, zipped.get("content-encoding"), zipped.get("vary")) == (200, "gzip", "Accept-Encoding")
        assert gzip.decompress(zipped.body) == SCRIPT and len(zipped.body) < len(SCRIPT) / 4  # as Invarity encoded it
        assert zipped.get("content-length") == str(len(zipped.body))
        plain = call(mw, "GET", "/_s/sdk.js")
        assert collector.seen[-1]["accept-encoding"] == "identity"  # http.client's own
        assert plain.get("content-encoding") is None and plain.body == SCRIPT
        for res in (zipped, plain):  # the app's server adds its own
            assert res.get("date") is None and res.get("server") is None

    def test_a_custom_transport_is_asked_for_nothing_and_its_encoding_dropped(self) -> None:
        sent: List[Dict[str, str]] = []

        def decoding(method: str, url: str, headers: Dict[str, str], body: Optional[bytes]) -> Tuple[int, List[Tuple[str, str]], bytes]:
            """Like requests or httpx: the body decoded, Content-Encoding still there."""
            sent.append(dict(headers))
            return 200, [("content-type", "text/javascript"), ("content-encoding", "gzip"), ("date", "Sat, 05 Dec 2026 08:00:00 GMT"), ("server", "collector")], b"/* decoded */"

        res = call_wsgi(serve(transport=decoding), "GET", "/_s/sdk.js", {"accept-encoding": "gzip"})
        assert "accept-encoding" not in sent[0]
        assert res.get("content-encoding") is None and res.body == b"/* decoded */"
        assert res.get("date") is None and res.get("server") is None and res.get("content-length") == "13"


# ---------------------------------------------------------------------------------------------
# Report bodies are read whole inside the proxy's error handling
# ---------------------------------------------------------------------------------------------


class TestReportBodies:
    def test_wsgi_a_body_short_of_its_length_or_a_stream_that_raises(self) -> None:
        errors: List[BaseException] = []
        transport = FakeTransport()
        mw = serve(transport=transport, on_error=errors.append)
        short = call_wsgi(mw, "POST", "/_s/v1/collect", {"content-type": "application/json", "content-length": "100"}, body=b'{"v":1')
        assert (short.status, short.body) == (502, b"")

        class Gone:
            def read(self, *args: Any) -> bytes:
                raise ConnectionResetError("the client went away")

        environ = make_environ("POST", "/_s/v1/collect", {"content-type": "application/json", "content-length": "10"})
        environ["wsgi.input"] = Gone()
        got: Dict[str, Any] = {}
        body = b"".join(mw(environ, lambda status, headers, exc_info=None: got.update(status=status)))
        assert got["status"].startswith("502") and body == b""
        assert transport.calls == [] and len(errors) == 2

    def test_asgi_a_visitor_who_leaves_mid_upload(self) -> None:
        transport = FakeTransport()
        errors: List[BaseException] = []
        mw = serve("asgi", transport=transport, on_error=errors.append)

        async def run(receive: Any, send: Any) -> None:
            await mw(make_scope("POST", "/_s/v1/collect", {"content-type": "application/json"}), receive, send)

        sent: List[Dict[str, Any]] = []
        parts = iter([{"type": "http.request", "body": b'{"v":', "more_body": True}, {"type": "http.disconnect"}])

        async def leaves() -> Dict[str, Any]:
            return next(parts)

        async def record(message: Dict[str, Any]) -> None:
            sent.append(message)

        asyncio.run(run(leaves, record))
        assert sent == [] and transport.calls == []  # nobody left to answer, nothing passed on

        async def raises() -> Dict[str, Any]:
            raise OSError("connection reset")

        async def closed(message: Dict[str, Any]) -> None:
            raise OSError("the connection is closed")

        asyncio.run(run(raises, closed))  # nothing escapes the middleware
        asyncio.run(run(raises, record))
        assert [m.get("status") for m in sent if m["type"] == "http.response.start"] == [502]
        assert transport.calls == [] and len(errors) == 2

    def test_a_whole_report_passes(self) -> None:
        transport = FakeTransport()
        mw = serve(transport=transport)
        res = call_wsgi(mw, "POST", "/_s/v1/collect", {"content-type": "application/json"}, body=json.dumps({"v": 1}).encode())
        assert res.status == 200 and transport.calls[-1]["body"] == b'{"v": 1}'
