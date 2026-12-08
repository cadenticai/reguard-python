"""
0.9: the visitor id on verdicts (signed, and on claims the collector pushes back), the
visitors API client (invarity.Client), the middleware's visitor() and events(), webhook verification,
and the test helpers that go with them.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import pickle
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple

import pytest

import invarity
from invarity._engine import HttpTransport, Verdict, merge_verdicts, pushed_verdict
from invarity._shared import is_visitor_id
from invarity.testing import claim, sign_webhook, test_key, verdict_cookie
from helpers import ApiTransport, FakeTransport, call_asgi, call_wsgi

KEY = test_key("shop")
VID = "vis_AbCdEfGhIjKlMnOpQrStUv"
OTHER = "vis_ZyXwVuTsRqPoNmLkJiHgFe"
QUIET: Dict[str, Any] = {"logger": False, "flush_interval": 3600}
REA = {"rule": "test.claim.rea", "label": "reverse_engineering", "stage": "alert"}
CRAWL = {"rule": "test.claim.crawl", "label": "automated_exploration", "stage": "candidate"}
ADDRESS = "203.0.113.50"  # through the loopback proxy the tests call from
VISITORS = "/v1/visitors/"


def recording_app(seen: List[Optional[invarity.Verdict]]) -> Any:
    def app(environ: Dict[str, Any], start_response: Any) -> Any:
        seen.append(invarity.verdict(environ))
        start_response("200 OK", [("content-type", "application/json")])
        return [b"{}"]

    return app


def recording_asgi(seen: List[Optional[invarity.Verdict]]) -> Any:
    async def app(scope: Dict[str, Any], receive: Any, send: Any) -> None:
        seen.append(invarity.verdict(scope))
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json")]})
        await send({"type": "http.response.body", "body": b"{}"})

    return app


def payload_of(cookie: str) -> Dict[str, Any]:
    body = cookie.split("_sv=", 1)[1].split(".")[1]
    return json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))  # type: ignore[no-any-return]


# ---------------------------------------------------------------------------------------------
# The visitor on verdicts
# ---------------------------------------------------------------------------------------------


class TestVisitorOnVerdicts:
    def test_from_the_signed_verdict_and_none_from_an_older_one(self) -> None:
        for flavor in ("wsgi", "asgi"):
            seen: List[Optional[invarity.Verdict]] = []
            if flavor == "wsgi":
                mw: Any = invarity.wsgi(recording_app(seen), key=KEY, collect={"requests": False}, **QUIET)
                call: Any = call_wsgi
            else:
                mw, call = invarity.asgi(recording_asgi(seen), key=KEY, collect={"requests": False}, **QUIET), call_asgi
            call(mw, "GET", "/api/x", {"cookie": verdict_cookie(KEY, visitor=VID)})
            call(mw, "GET", "/api/x", {"cookie": verdict_cookie(KEY)})
            assert [(v.visitor, v.source) for v in seen if v is not None] == [(VID, "browser"), (None, "browser")]
            assert [v.to_dict()["visitor"] for v in seen if v is not None] == [VID, None]

    def test_verdicts_without_one(self) -> None:
        payload = {"v": 1, "sid": "s", "site": "shop", "outcome": "review", "claims": [], "exp": 1}
        assert Verdict.from_payload(payload).visitor is None
        assert Verdict.from_payload({**payload, "vid": 5}).visitor is None  # signed, but not an id: none
        assert Verdict.from_payload({**payload, "vid": VID}).visitor == VID
        assert Verdict("s", "shop", "review", (), 1, 1, "server").visitor is None  # positional construction as before 0.9

    def test_visitor_ids(self) -> None:
        assert is_visitor_id(VID) and is_visitor_id("vis_" + "-" * 22) and is_visitor_id("vis_" + "_" * 22)
        for bad in (VID + "\n", VID[:-1], VID + "x", "vis_" + "é" * 22, "VIS_" + VID[4:], " " + VID, None, 5, b"vis_AbCdEfGhIjKlMnOpQrStUv"):
            assert not is_visitor_id(bad), bad

    def test_pushed_verdicts_and_merging(self) -> None:
        p = pushed_verdict("s", "shop", [REA], now=0, vid=VID)
        assert (p.visitor, p.source, p.outcome, p.exp) == (VID, "server", "review", 60_000)
        assert pushed_verdict("s", "shop", [REA], now=0).visitor is None
        assert pushed_verdict("s", "shop", [REA], now=0, vid="").visitor is None
        assert merge_verdicts(None, p) == p
        clean = Verdict("s", "shop", "insufficient_evidence", (), 10)
        merged = merge_verdicts(clean, p)
        assert merged is not None and (merged.visitor, merged.source, merged.outcome) == (VID, "both", "review")
        named = Verdict("s", "shop", "insufficient_evidence", (), 10, visitor=OTHER)
        both = merge_verdicts(named, p)
        assert both is not None and both.visitor == OTHER  # the browser's visitor first
        assert merge_verdicts(named, None) is named


class TestPushedVisitor:
    """Claims the collector pushes back with its reply to a batch of summaries carry the visitor."""

    def serve(self, reply: Dict[str, Any], seen: List[Optional[invarity.Verdict]], flavor: str = "wsgi") -> Any:
        transport = FakeTransport(server_reply=reply)
        if flavor == "wsgi":
            mw = invarity.wsgi(recording_app(seen), key=KEY, collector="http://collector.test", transport=transport, **QUIET)
            call_wsgi(mw, "GET", "/api/x", {"cookie": "_s=sid_reported_0123456789"})
        else:
            mw = invarity.asgi(recording_asgi(seen), key=KEY, collector="http://collector.test", transport=transport, **QUIET)
            call_asgi(mw, "GET", "/api/x", {"cookie": "_s=sid_reported_0123456789"})
        mw.flush()  # the batch goes out; its reply is absorbed
        assert transport.batches()
        seen.clear()
        return mw

    def test_the_sessions_visitor_then_the_addresss(self) -> None:
        for flavor in ("wsgi", "asgi"):
            seen: List[Optional[invarity.Verdict]] = []
            probe = invarity.wsgi(lambda e, s: [], key=KEY, collect={"requests": False}, **QUIET)
            hashed = probe.engine.visitor_hash(ADDRESS)
            reply = {"flagged": {"sessions": [{"sid": "sid_a", "claims": [REA], "vid": VID}], "visitors": [{"visitor": hashed, "claims": [CRAWL], "vid": OTHER}]}}
            mw = self.serve(reply, seen, flavor)
            call: Any = call_wsgi if flavor == "wsgi" else call_asgi
            call(mw, "GET", "/api/x", {"cookie": "_s=sid_a", "x-forwarded-for": ADDRESS})  # session and address both flagged
            call(mw, "GET", "/api/x", {"x-forwarded-for": ADDRESS})  # the address only
            call(mw, "GET", "/api/x", {"cookie": "_s=sid_a"})  # the session only (from this server: never by address)
            call(mw, "GET", "/api/x", {"cookie": "_s=sid_unflagged"})
            mw.close()
            got = [(v.visitor, [c.rule for c in v.claims]) if v is not None else None for v in seen]
            assert got == [(VID, ["test.claim.rea", "test.claim.crawl"]), (OTHER, ["test.claim.crawl"]), (VID, ["test.claim.rea"]), None], flavor

    def test_a_session_without_a_valid_id_takes_the_addresss(self) -> None:
        probe = invarity.wsgi(lambda e, s: [], key=KEY, collect={"requests": False}, **QUIET)
        hashed = probe.engine.visitor_hash(ADDRESS)
        for session_vid in (None, "vis_short", VID + "\n", 42):
            entry: Dict[str, Any] = {"sid": "sid_b", "claims": [REA]}
            if session_vid is not None:
                entry["vid"] = session_vid
            seen: List[Optional[invarity.Verdict]] = []
            mw = self.serve({"flagged": {"sessions": [entry], "visitors": [{"visitor": hashed, "claims": [CRAWL], "vid": OTHER}]}}, seen)
            call_wsgi(mw, "GET", "/api/x", {"cookie": "_s=sid_b", "x-forwarded-for": ADDRESS})
            call_wsgi(mw, "GET", "/api/x", {"cookie": "_s=sid_b"})
            mw.close()
            assert [v.visitor if v is not None else "none" for v in seen] == [OTHER, None], session_vid

    def test_with_a_verdict_from_the_browser(self) -> None:
        sid = "sid_merged_0123456789"
        seen: List[Optional[invarity.Verdict]] = []
        mw = self.serve({"flagged": {"sessions": [{"sid": sid, "claims": [REA], "vid": VID}]}}, seen)
        call_wsgi(mw, "GET", "/api/x", {"cookie": verdict_cookie(KEY, sid=sid)})  # the browser's verdict names no visitor
        call_wsgi(mw, "GET", "/api/x", {"cookie": verdict_cookie(KEY, sid=sid, visitor=OTHER)})
        mw.close()
        assert [(v.source, v.visitor) for v in seen if v is not None] == [("both", VID), ("both", OTHER)]


# ---------------------------------------------------------------------------------------------
# invarity.Client
# ---------------------------------------------------------------------------------------------


def raises_api_error(fn: Callable[[], Any]) -> invarity.ApiError:
    with pytest.raises(invarity.ApiError) as info:
        fn()
    return info.value


def raises_config_error(fn: Callable[[], Any]) -> invarity.ConfigError:
    with pytest.raises(invarity.ConfigError) as info:
        fn()
    return info.value


class TestClient:
    def test_looks_a_visitor_up_and_reads_the_event_feed(self) -> None:
        visitor = {"id": VID, "caught": True, "labels": ["reverse_engineering"], "firstSeen": "2026-12-01T00:00:00Z", "counts": {"catches": 1, "blocked": 0, "wouldBlock": 1, "returns": 0}}
        page = {"events": [{"id": "evt_7", "type": "visitor.caught", "created": 1, "site": "shop", "data": {"visitor": visitor}}], "next": "evt_7", "hasMore": False}
        api = ApiTransport(lambda url: (200, {"visitor": visitor}) if VISITORS in url else (200, page))
        client = invarity.Client(key=KEY, collector="https://collector.test/_s/", transport=api)
        assert client.visitor(VID) == visitor  # as the API sends it: camelCase keys and all
        assert client.events(after="evt_6", limit=10, types=["visitor.caught", "visitor.returned"]) == page
        assert client.events()["next"] == "evt_7"
        assert [c["url"] for c in api.calls] == [
            f"https://collector.test/v1/visitors/{VID}",
            "https://collector.test/v1/events?after=evt_6&limit=10&type=visitor.caught%2Cvisitor.returned",
            "https://collector.test/v1/events",
        ]
        for c in api.calls:
            assert (c["method"], c["body"], c["headers"]) == ("GET", None, {"authorization": f"Bearer {KEY}", "accept": "application/json"})

    def test_key_and_collector_defaults(self, monkeypatch: Any) -> None:
        api = ApiTransport()
        monkeypatch.setenv("INVARITY_KEY", f"  {KEY}\n")
        monkeypatch.setenv("INVARITY_COLLECTOR", "http://env.test/_s")
        invarity.Client(transport=api).events()
        other = test_key("other")
        invarity.Client(key=other, collector="http://given.test//", transport=api).events()
        monkeypatch.delenv("INVARITY_COLLECTOR")
        invarity.Client(transport=api).events()
        assert [(c["url"], c["headers"]["authorization"]) for c in api.calls] == [
            ("http://env.test/v1/events", f"Bearer {KEY}"),  # trimmed
            ("http://given.test/v1/events", f"Bearer {other}"),
            ("https://api.invarity.io/v1/events", f"Bearer {KEY}"),
        ]
        assert isinstance(invarity.Client(timeout=2.5)._transport, HttpTransport)
        assert invarity.Client(timeout=2.5)._transport.timeout == 2.5  # type: ignore[attr-defined]

    def test_query_strings_as_url_search_params_writes_them(self) -> None:
        api = ApiTransport()
        client = invarity.Client(key=KEY, collector="https://c.test", transport=api)
        client.events(after="evt 1/2~*é&x=y", limit=0)
        client.events(after="", limit=10.0, types="visitor.caught")  # one type as a string
        client.events(after=None, types=[])
        assert [c["url"].split("/v1/events")[1] for c in api.calls] == ["?after=evt+1%2F2%7E*%C3%A9%26x%3Dy", "?limit=10&type=visitor.caught", ""]

    def test_refuses_what_isnt_a_visitor_id_before_calling(self, monkeypatch: Any) -> None:
        api = ApiTransport()
        client = invarity.Client(key=KEY, transport=api)
        for bad in ("_s-cookie-value", VID + "\n", VID[:-1], "", None, 12345):
            e = raises_api_error(lambda: client.visitor(bad))  # type: ignore[arg-type]
            assert (e.status, str(e)) == (400, "Not a visitor id: they look like vis_ followed by 22 characters.")
        monkeypatch.delenv("INVARITY_KEY", raising=False)
        assert raises_api_error(lambda: invarity.Client(transport=api).visitor("nope")).status == 400  # the id first, then the key
        assert api.calls == []

    def test_reports_the_apis_errors(self) -> None:
        answers: Dict[str, Tuple[int, Any]] = {
            "a": (401, {"error": "That site key isn't valid (rotated, or for another site)."}),
            "b": (500, b"<html>bad gateway</html>"),
            "c": (404, {"message": "no"}),
            "d": (429, {"error": ""}),
            "e": (400, [1, 2]),
            "f": (403, b""),
        }
        for k, (status, body) in answers.items():
            client = invarity.Client(key=KEY, transport=ApiTransport(lambda url, a=(status, body): a))
            e = raises_api_error(client.events)
            assert e.status == status
            assert str(e) == e.message == (body["error"] if k == "a" else f"Invarity's API answered {status}")

    def test_unreachable_and_timeouts(self) -> None:
        def refuse(*args: Any) -> Any:
            raise ConnectionRefusedError(61, "Connection refused")

        def slow(*args: Any) -> Any:
            raise socket.timeout("no answer within 10 s")

        e = raises_api_error(lambda: invarity.Client(key=KEY, transport=refuse).visitor(VID))
        assert e.status == 0 and str(e).startswith("Invarity's API can't be reached: ") and "Connection refused" in str(e)
        assert isinstance(e.__cause__, ConnectionRefusedError)
        e = raises_api_error(lambda: invarity.Client(key=KEY, transport=slow).events())
        assert (e.status, str(e)) == (0, "Invarity's API can't be reached: no answer within 10 s")

    def test_without_a_key(self, monkeypatch: Any) -> None:
        api = ApiTransport()
        monkeypatch.delenv("INVARITY_KEY", raising=False)
        for client in (invarity.Client(transport=api), invarity.Client(key="  ", transport=api)):
            for call in (lambda: client.visitor(VID), client.events):
                e = raises_api_error(call)
                assert (e.status, str(e)) == (0, "No site key: pass key= or set INVARITY_KEY.")
        assert api.calls == []
        # An empty key counts as unset, as in Node and Go: the environment's is used.
        monkeypatch.setenv("INVARITY_KEY", KEY)
        invarity.Client(key="", transport=api).events()
        assert api.calls[-1]["headers"]["authorization"] == f"Bearer {KEY}"

    def test_keys_that_arent_site_keys(self, monkeypatch: Any) -> None:
        for bad in ("nope nope", "bare_secret-123", "ivk.shop.v1", "ivk.shop.vx.secret"):
            e = raises_config_error(lambda: invarity.Client(key=bad))
            assert (e.option, e.code) == ("key", "invalid_value") and bad not in str(e)
        e = raises_config_error(lambda: invarity.Client(key=123))  # type: ignore[arg-type]
        assert (e.option, e.code) == ("key", "invalid_type")
        # From the environment, as the middleware treats it: nothing raises until a call.
        monkeypatch.setenv("INVARITY_KEY", "bare_secret-0123456789")
        api = ApiTransport()
        e = raises_api_error(invarity.Client(transport=api).events)
        assert e.status == 0 and "INVARITY_KEY isn't a site key" in str(e) and "bare_secret-0123456789" not in str(e)
        assert api.calls == []

    def test_options_are_checked(self) -> None:
        for kwargs, option, code in (
            ({"collector": "ftp://collector.test"}, "collector", "invalid_value"),
            ({"collector": 5}, "collector", "invalid_type"),
            ({"timeout": 0}, "timeout", "out_of_range"),
            ({"timeout": 121}, "timeout", "out_of_range"),
            ({"timeout": "5"}, "timeout", "invalid_type"),
            ({"transport": "http"}, "transport", "invalid_type"),
        ):
            e = raises_config_error(lambda: invarity.Client(key=KEY, **kwargs))
            assert (e.option, e.code) == (option, code), kwargs

    def test_answers_that_arent_json(self) -> None:
        client = invarity.Client(key=KEY, transport=ApiTransport(lambda url: (200, b"collector says hi")))
        assert client.events() == {}  # as Node: the body as far as it goes
        assert client.visitor(VID) is None

    def test_repr_and_pickling(self) -> None:
        client = invarity.Client(key=KEY, collector="https://c.test/_s")
        assert repr(client) == "invarity.Client(site='shop', collector='https://c.test')" and KEY.split(".")[-1] not in repr(client)
        e = pickle.loads(pickle.dumps(invarity.ApiError(401, "rotated")))
        assert (type(e), e.status, str(e)) == (invarity.ApiError, 401, "rotated")
        w = pickle.loads(pickle.dumps(invarity.WebhookError("expired", "too old")))
        assert (type(w), w.code, str(w)) == (invarity.WebhookError, "expired", "too old")


class StandInApi:
    """Invarity's visitors API over real HTTP: the site key checked, an optional delay."""

    def __init__(self, key: str) -> None:
        self.delay = 0.0
        self.busy = 0  # requests being answered: close() waits for them (Python 3.9 never joins them)
        self.idle = threading.Condition()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args: Any) -> None:
                pass

            def do_GET(self) -> None:
                with outer.idle:
                    outer.busy += 1
                try:
                    time.sleep(outer.delay)
                    if self.headers.get("authorization") != f"Bearer {key}":
                        status, body = 401, {"error": "Send your site key: Authorization: Bearer ivk.…"}
                    elif self.path.startswith(VISITORS):
                        status, body = 200, {"visitor": {"id": self.path[len(VISITORS) :], "caught": False}}
                    else:
                        status, body = 200, {"events": [], "next": None, "hasMore": False, "query": self.path.partition("?")[2]}
                    data = json.dumps(body).encode()
                    self.send_response(status)
                    self.send_header("content-type", "application/json")
                    self.send_header("content-length", str(len(data)))
                    self.send_header("connection", "close")  # one request per connection: never a read after a reset
                    self.end_headers()
                    self.wfile.write(data)
                except (BrokenPipeError, ConnectionResetError):
                    self.close_connection = True  # the client stopped waiting (the timeout test)
                finally:
                    with outer.idle:
                        outer.busy -= 1
                        outer.idle.notify_all()

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.httpd.daemon_threads = True
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self) -> None:
        with self.idle:
            self.idle.wait_for(lambda: self.busy == 0, timeout=5)
        self.httpd.shutdown()
        self.httpd.server_close()


@pytest.fixture
def stand_in() -> Iterator[StandInApi]:
    api = StandInApi(KEY)
    yield api
    api.close()


class TestOverHttp:
    def test_the_default_transport(self, stand_in: StandInApi) -> None:
        client = invarity.Client(key=KEY, collector=stand_in.url + "/_s")
        assert client.visitor(VID) == {"id": VID, "caught": False}
        assert client.events(after="evt_3", types=["ping"])["query"] == "after=evt_3&type=ping"
        e = raises_api_error(invarity.Client(key=test_key("shop"), collector=stand_in.url).events)
        assert (e.status, str(e)) == (401, "Send your site key: Authorization: Bearer ivk.…")

    def test_timeouts_and_refused_connections(self, stand_in: StandInApi) -> None:
        stand_in.delay = 0.6
        started = time.monotonic()
        e = raises_api_error(lambda: invarity.Client(key=KEY, collector=stand_in.url, timeout=0.2).visitor(VID))
        assert (e.status, str(e)) == (0, "Invarity's API can't be reached: no answer within 0.2 s")
        assert time.monotonic() - started < 0.55
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        e = raises_api_error(invarity.Client(key=KEY, collector=f"http://127.0.0.1:{port}").events)
        assert e.status == 0 and str(e).startswith("Invarity's API can't be reached: ")


# ---------------------------------------------------------------------------------------------
# The middleware's visitor() and events()
# ---------------------------------------------------------------------------------------------


class TestOnTheMiddleware:
    def test_with_the_middlewares_key_collector_timeout_and_transport(self) -> None:
        for make in (invarity.wsgi, invarity.asgi):
            api = ApiTransport()
            mw: Any = make(lambda *a: None, key=KEY, collector="http://collector.test/_s", transport=api, timeout=3, collect={"requests": False}, **QUIET)  # type: ignore[operator]
            assert mw.visitor(VID) == {"id": VID, "caught": False}
            assert mw.events(after="evt_1", limit=5, types=["ping"]) == {"events": [], "next": None, "hasMore": False}
            assert [c["url"] for c in api.calls] == [f"http://collector.test/v1/visitors/{VID}", "http://collector.test/v1/events?after=evt_1&limit=5&type=ping"]
            assert all(c["headers"]["authorization"] == f"Bearer {KEY}" for c in api.calls)
            client = mw.engine.client()
            assert client is mw.engine.client() and client._transport is api and client._timeout == 3.0
            assert raises_api_error(lambda: mw.visitor("not-a-visitor")).status == 400
            mw.close()
        mw = invarity.wsgi(lambda e, s: [], key=KEY, timeout=4, collect={"requests": False}, **QUIET)
        assert mw.engine.client()._transport is mw.engine.transport  # the summaries' keep-alive pool

    def test_says_so_when_invarity_is_off(self, monkeypatch: Any) -> None:
        monkeypatch.delenv("INVARITY_KEY", raising=False)
        for mw in (invarity.wsgi(lambda e, s: [], **QUIET), invarity.asgi(lambda *a: None, **QUIET), invarity.wsgi(lambda e, s: [], key="nope nope", **QUIET)):  # type: ignore[arg-type]
            for call in (lambda: mw.visitor(VID), mw.events):
                e = raises_api_error(call)
                assert (e.status, str(e)) == (0, "Invarity is off here: no valid INVARITY_KEY.")


# ---------------------------------------------------------------------------------------------
# Webhooks
# ---------------------------------------------------------------------------------------------

T = 1_800_000_000
SECRET = "ivwh_test"
EVENT = {"id": "evt_1", "type": "visitor.caught", "created": T, "site": "shop", "data": {"visitor": {"id": VID}}}
BODY = json.dumps(EVENT)


def verify(payload: Any, header: Any, secret: Any = SECRET, **options: Any) -> str:
    """"ok", or the WebhookError's code."""
    options.setdefault("now", T)
    try:
        event = invarity.verify_webhook(payload, header, secret, **options)
    except invarity.WebhookError as e:
        return e.code
    assert isinstance(event, dict) and isinstance(event["id"], str)
    return "ok"


class TestVerifyWebhook:
    def test_returns_the_event_when_the_signature_checks_out(self, monkeypatch: Any) -> None:
        sig = sign_webhook(SECRET, BODY)
        assert invarity.verify_webhook(BODY, sig, SECRET) == EVENT
        raw = BODY.encode()
        for payload in (raw, bytearray(raw), memoryview(raw)):
            assert invarity.verify_webhook(payload, sig, SECRET) == EVENT
        assert invarity.verify_webhook(BODY, [sig, "t=1,v1=" + "0" * 64], SECRET) == EVENT  # repeated headers: the first
        assert invarity.verify_webhook(BODY, sig.encode("latin-1"), SECRET) == EVENT  # an ASGI header value
        assert invarity.verify_webhook(BODY, sign_webhook(b"ivwh_bytes", BODY), b"ivwh_bytes") == EVENT
        monkeypatch.setenv("INVARITY_WEBHOOK_SECRET", "ivwh_env")
        assert invarity.verify_webhook(BODY, sign_webhook("ivwh_env", BODY)) == EVENT
        # An empty secret counts as unset, as in Node and Go: the environment's is used.
        assert invarity.verify_webhook(BODY, sign_webhook("ivwh_env", BODY), "") == EVENT
        monkeypatch.delenv("INVARITY_WEBHOOK_SECRET")
        assert verify(BODY, sig, "", now=None) == "missing_secret"

    def test_refuses_tampered_replayed_and_unsigned_deliveries(self, monkeypatch: Any) -> None:
        monkeypatch.delenv("INVARITY_WEBHOOK_SECRET", raising=False)
        sig = sign_webhook(SECRET, BODY, T)
        assert verify(BODY, sig) == "ok"
        assert verify(BODY.replace("evt_1", "evt_2"), sig) == "bad_signature"
        assert verify(BODY, sig, "ivwh_other") == "bad_signature"
        assert verify(BODY + " ", sig) == "bad_signature"  # the raw body, byte for byte
        assert [verify(BODY, sig, now=T + d) for d in (300, 301, -300, -301)] == ["ok", "expired", "ok", "expired"]
        assert [verify(BODY, sig, now=T + 86_400, tolerance=t) for t in (0, -1, 86_400, 86_399)] == ["ok", "ok", "ok", "expired"]
        assert verify(BODY, sig, now=T + 300.5) == "expired"
        assert verify(BODY, sig, now=T + 301, tolerance=None) == "expired"  # None: the default 300 s
        for missing in (None, "", [], ()):
            assert verify(BODY, missing) == "missing_signature"
        assert verify(BODY, sig, None) == "missing_secret"

    def test_malformed_headers(self) -> None:
        mac = sign_webhook(SECRET, BODY, T).split(",")[1]
        for header in (mac, "garbage", ",,,", f"t={T}", f"t={T},v1=abc123", f"t={T},v1={mac[3:].upper()}", f"t={T},v1={mac[3:]}0", f"t=1{T}00,{mac}", f"t=abc,{mac}", f"T={T},{mac}", f"t=１８,{mac}", f"t=-{T},{mac}", f"t={T}.5,{mac}"):
            assert verify(BODY, header) == "malformed_signature", header

    def test_header_parsing_as_node_does_it(self) -> None:
        sig = sign_webhook(SECRET, BODY, T)
        t, mac = sig.split(",")
        assert verify(BODY, f" {t} ,\t{mac} ") == "ok"  # parts trimmed
        assert verify(BODY, f"t=1,{sig}") == "ok"  # the last valid t wins
        assert verify(BODY, f"{sig},t=1") == "expired"
        assert verify(BODY, f"{sig},t=1", tolerance=0) == "bad_signature"  # signed at T, not 1
        assert verify(BODY, f"t=0{T},{mac}") == "ok"  # 11 digits, read as a number: T
        assert verify(BODY, f"t={T},v1={'0' * 64},{mac},v1={'f' * 64}") == "ok"  # any v1 (a rotation)
        assert verify(BODY, f"{sig},v0=deadbeef,x=1,=y,novalue,v1=short") == "ok"  # what isn't t or v1 is ignored
        assert verify(BODY, f"t={T},v1={'0' * 64}") == "bad_signature"

    def test_checks_run_in_order(self, monkeypatch: Any) -> None:
        monkeypatch.delenv("INVARITY_WEBHOOK_SECRET", raising=False)
        stale = "t=1," + "v1=" + "0" * 64
        assert verify(BODY, None, None) == "missing_secret"  # the secret first
        assert verify(BODY, "garbage", "") == "missing_secret"
        assert verify(BODY, "", SECRET) == "missing_signature"  # then the header
        assert verify(BODY, "t=1", SECRET) == "malformed_signature"  # its form
        assert verify(BODY, stale, SECRET) == "expired"  # its time
        assert verify(BODY, stale, SECRET, tolerance=0) == "bad_signature"  # the signatures
        assert verify("not json", f"t={T},v1={'0' * 64}", SECRET) == "bad_signature"  # and only then the body

    def test_bodies_that_arent_events(self) -> None:
        for body in ("not json", "[1,2]", '"evt_1"', "null", '{"id": 1, "type": "visitor.caught"}', '{"id": "evt_1"}', '{"id": "evt_1", "type": null}', '{"id": "evt_1", "type": "ping", "n": NaN}', "﻿" + BODY):
            assert verify(body, sign_webhook(SECRET, body, T)) == "bad_payload", body
        with_bom = b"\xef\xbb\xbf" + BODY.encode()  # bytes as TextDecoder reads them: the BOM dropped
        assert verify(with_bom, sign_webhook(SECRET, with_bom, T)) == "ok"
        deep = "[" * 100_000 + "]" * 100_000
        assert verify(deep, sign_webhook(SECRET, deep, T)) == "bad_payload"

    def test_the_expired_message(self) -> None:
        with pytest.raises(invarity.WebhookError) as info:
            invarity.verify_webhook(BODY, sign_webhook(SECRET, BODY, T), SECRET, now=T + 301)
        assert str(info.value) == "The delivery is signed 301 s from now, more than the 300 s allowed (a replay, or a clock that's off)."


class TestTestingHelpers:
    def test_sign_webhook(self) -> None:
        header = sign_webhook(SECRET, BODY, T + 0.9)  # floored
        expected = hmac.new(SECRET.encode(), f"{T}.".encode() + BODY.encode(), hashlib.sha256).hexdigest()
        assert header == f"t={T},v1={expected}"
        assert sign_webhook(SECRET, BODY.encode(), T) == header
        fresh = int(sign_webhook(SECRET, BODY).split(",")[0][2:])  # default: now
        assert abs(fresh - time.time()) <= 2
        both = sign_webhook([SECRET, "ivwh_old"], BODY, T)
        assert both.startswith(header + ",v1=") and len(both.split(",")) == 3
        assert verify(BODY, both, "ivwh_old") == "ok"
        assert invarity.testing.__all__ == ["test_key", "claim", "verdict_cookie", "sign_webhook"]

    def test_verdict_cookie_names_the_visitor_last(self) -> None:
        cookie = verdict_cookie(KEY, claims=[claim("reverse_engineering")], sid="sid_v", issued_at=T * 1000, visitor=VID)
        p = payload_of(cookie)
        assert list(p) == ["v", "sid", "site", "outcome", "claims", "exp", "vid"] and p["vid"] == VID
        assert "vid" not in payload_of(verdict_cookie(KEY, visitor=""))  # empty: none, as Node
        assert "vid" not in payload_of(verdict_cookie(KEY))
