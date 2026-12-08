"""
0.8 behaviour, mirroring packages/node/test/v08.test.ts: startup checks, trusted addresses, canonical
paths, decisions (dry run, allow, respond, on_block), require's preflight and fail-open driven by the
server's own summary calls, key rotation, status, logs and health, timeouts and shutdown, tags,
verdict sources and the fixes from the audit. The collector is an in-process fake (helpers.FakeTransport).
"""
from __future__ import annotations

import json
import logging
import pickle
import socket
import threading
import time
from types import SimpleNamespace
from typing import Any, Dict, Iterable, List, Optional

import pytest

import invarity
import invarity._engine as engine_module
from invarity._shared import b64url, format_site_key, now_ms, sign_verdict
from helpers import FakeTransport, call_asgi, call_wsgi, make_environ, test_logger, wait_until

SECRET = "v08-secret_abc"
OLD = "v08-old-secret_xyz"
KEY = format_site_key("shop", 2, SECRET)
OLD_KEY = format_site_key("shop", 1, OLD)
SID = "a" * 24
CLAIM = {"rule": "extraction.claim.session_lifted_plus_enumeration", "label": "unauthorized_extraction", "stage": "candidate"}
TOOL = {"x-forwarded-for": "198.51.100.40"}


def verdict(claims: List[Dict[str, str]], secret: str = SECRET, sid: str = SID, outcome: Optional[str] = None) -> str:
    return sign_verdict(secret, {"v": 1, "sid": sid, "site": "shop", "outcome": outcome or ("review" if claims else "insufficient_evidence"), "claims": claims, "exp": now_ms() + 10 * 60_000})


def flagged() -> str:
    return f"_s={SID}; _sv={verdict([CLAIM])}"


def clean(secret: str = SECRET, sid: str = SID) -> str:
    return f"_s={sid}; _sv={verdict([], secret, sid)}"


def page(environ: Dict[str, Any], start_response: Any) -> Iterable[bytes]:
    """JSON for /api/* and /webhooks/* (with what Invarity decided), else an HTML page."""
    path = environ["PATH_INFO"]
    if path.startswith(("/api/", "/webhooks/")) or "/api/" in path:
        d, v = invarity.decision(environ), invarity.verdict(environ)
        start_response("200 OK", [("Content-Type", "application/json")])
        return [json.dumps({"ok": True, "decision": d.reason if d else None, "source": v.source if v else None}).encode()]
    if path.endswith(".map"):
        start_response("200 OK", [("Content-Type", "application/json")])
        return [b'{"version":3}']
    start_response("200 OK", [("Content-Type", "text/html")])
    return [b"<html><head><title>x</title></head><body>page</body></html>"]


OPENED: List[Any] = []


@pytest.fixture(autouse=True)
def _close_after() -> Any:
    yield
    while OPENED:
        OPENED.pop().close(timeout=1)


def serve(app: Any = page, flavor: str = "wsgi", **options: Any) -> Any:
    opts: Dict[str, Any] = dict(key=KEY, collector="http://collector.test", logger=False, flush_interval=3600)
    opts.setdefault("transport", FakeTransport())
    opts.update(options)
    mw = invarity.wsgi(app, **opts) if flavor == "wsgi" else invarity.asgi(app, **opts)
    OPENED.append(mw)
    return mw


def batches(transport: FakeTransport) -> List[Dict[str, Any]]:
    return transport.batches()


def events(transport: FakeTransport) -> List[Dict[str, Any]]:
    return [e for b in transport.batches() for e in b["events"]]


# ---------------------------------------------------------------------------------------------
# Startup checks
# ---------------------------------------------------------------------------------------------


class TestStartupChecks:
    @pytest.mark.parametrize(
        "options,option,code",
        [
            ({"forward": False}, "forward", "removed_option"),
            ({"flush_interval_ms": 5}, "flush_interval_ms", "unknown_option"),
            ({"block": {"min_stage": "alerts"}}, "block.min_stage", "invalid_value"),
            ({"block": {"labels": []}}, "block.labels", "empty_list"),
            ({"block": {"labels": ["bots"]}}, "block.labels", "invalid_value"),
            ({"block": {"pace": {"documents": {"per_second": 0}}}}, "block.pace.documents.per_second", "out_of_range"),
            ({"block": {"dry_run": ["everything"]}}, "block.dry_run", "invalid_value"),
            ({"block": {"dry_run": []}}, "block.dry_run", "empty_list"),
            ({"block": {"status": 200}}, "block.status", "out_of_range"),
            ({"block": {"require_max_age": 0.5}}, "block.require_max_age", "out_of_range"),
            ({"block": {"requireMaxAgeMs": 1000}}, "block.requireMaxAgeMs", "unknown_option"),
            ({"block": "yes"}, "block", "invalid_type"),
            ({"ignore": lambda p: p == "/x"}, "ignore", "invalid_type"),
            ({"ignore_if": "/x"}, "ignore_if", "invalid_type"),
            ({"client_ip": "first"}, "client_ip", "invalid_type"),
            ({"client_ip": {"hops": 0}}, "client_ip", "invalid_value"),
            ({"cookie_domain": "not a domain"}, "cookie_domain", "invalid_value"),
            ({"timeout": 0}, "timeout", "out_of_range"),
            ({"inject": "yes"}, "inject", "invalid_type"),
            ({"collector": "ftp://x"}, "collector", "invalid_value"),
            ({"logger": "invarity"}, "logger", "invalid_type"),
            ({"previous_key": "ivk.other.v1.abc"}, "previous_key", "invalid_value"),
        ],
    )
    def test_config_error_with_the_python_path_and_a_stable_code(self, options: Dict[str, Any], option: str, code: str) -> None:
        with pytest.raises(invarity.ConfigError) as info:
            invarity.wsgi(page, **{"key": KEY, "logger": False, **options})
        assert (info.value.option, info.value.code) == (option, code)
        assert isinstance(info.value, ValueError)

    @pytest.mark.parametrize(
        "options,hint",
        [
            ({"block": {"requireMaxAgeMs": 1000}}, "did you mean block.require_max_age?"),
            ({"flushIntervalMs": 5}, "did you mean flush_interval?"),
            ({"timeoutMs": 500}, "did you mean timeout?"),
            ({"block": {"minStage": "alert"}}, "did you mean block.min_stage?"),
            ({"block": {"pace": {"notFound": {"burst": 1}}}}, "did you mean block.pace.not_found?"),
            ({"clientIp": "auto"}, "did you mean client_ip?"),
            ({"fetch": print}, "did you mean transport?"),
            ({"collect": {"behaviour": False}}, "did you mean collect.behavior?"),
        ],
    )
    def test_node_style_names_get_a_hint(self, options: Dict[str, Any], hint: str) -> None:
        with pytest.raises(invarity.ConfigError, match=hint.replace(".", r"\.").replace("?", r"\?")):
            invarity.wsgi(page, key=KEY, **options)

    def test_checked_before_the_key(self, monkeypatch: Any) -> None:
        monkeypatch.delenv("INVARITY_KEY", raising=False)
        with pytest.raises(invarity.ConfigError):
            invarity.wsgi(page, block={"min_stage": "x"}, logger=False)
        with pytest.raises(invarity.ConfigError):
            invarity.asgi(page, forward=False, logger=False)

    def test_config_error_pickles(self) -> None:
        e = invarity.ConfigError("block.status", "out_of_range", "must be from 400 to 599")
        back = pickle.loads(pickle.dumps(e))
        assert (back.option, back.code, str(back)) == ("block.status", "out_of_range", str(e))

    def test_a_partial_pace_rate_merges_with_the_defaults(self) -> None:
        mw = serve(block={"pace": {"documents": {"burst": 2}}})
        assert [call_wsgi(mw, "GET", f"/docs/{i}", TOOL).status for i in range(3)] == [200, 200, 429]

    def test_an_empty_block_dict_turns_blocking_on(self) -> None:
        mw = serve(block={})
        assert call_wsgi(mw, "GET", "/api/x", {"cookie": flagged()}).status == 403
        assert mw.status()["blocking"] == "on"


# ---------------------------------------------------------------------------------------------
# Visitor addresses
# ---------------------------------------------------------------------------------------------


def mac(s: str, n: int = 16, secret: str = SECRET) -> str:
    import hashlib
    import hmac

    return b64url(hmac.new(secret.encode(), s.encode(), hashlib.sha256).digest())[:n]


class TestAddresses:
    def test_rotating_the_left_of_x_forwarded_for_does_not_help(self) -> None:
        mw = serve(block={"pace": {"documents": {"burst": 2, "per_second": 0.001}}})
        got = [call_wsgi(mw, "GET", f"/docs/{i}", {"x-forwarded-for": f"6.6.6.{i}, 203.0.113.60"}).status for i in range(4)]
        assert got == [200, 200, 429, 429]

    @pytest.mark.parametrize("flavor", ["wsgi", "asgi"])
    def test_the_resolved_address_is_signed_on_s(self, flavor: str) -> None:
        transport = FakeTransport()
        mw = serve(lambda *a: None, flavor, transport=transport)
        (call_wsgi if flavor == "wsgi" else call_asgi)(mw, "GET", "/_s/sdk.js", {"x-forwarded-for": "6.6.6.6, 203.0.113.61"})
        sent = next(c for c in transport.calls if c["url"].endswith("/_s/sdk.js"))
        assert sent["headers"]["x-invarity-visitor"].split(".")[0] == mac("visitor:203.0.113.61", 22)

    def test_client_ip_modes_and_a_function(self) -> None:
        transport = FakeTransport()
        mw = serve(lambda *a: None, transport=transport, client_ip={"header": "X-Real-IP"})
        call_wsgi(mw, "GET", "/_s/sdk.js", {"x-real-ip": "198.51.100.5", "x-forwarded-for": "6.6.6.6"})
        assert transport.calls[-1]["headers"]["x-invarity-visitor"].split(".")[0] == mac("visitor:198.51.100.5", 22)
        seen: List[Any] = []

        def from_header(environ: Dict[str, Any]) -> Optional[str]:
            seen.append(environ)
            return environ.get("HTTP_X_CLIENT")

        mw = serve(lambda *a: None, transport=transport, client_ip=from_header)
        call_wsgi(mw, "GET", "/_s/sdk.js", {"x-client": "198.51.100.6"})
        assert transport.calls[-1]["headers"]["x-invarity-visitor"].split(".")[0] == mac("visitor:198.51.100.6", 22)
        assert isinstance(seen[0], dict) and "PATH_INFO" in seen[0]  # the hook gets the WSGI environ
        call_wsgi(mw, "GET", "/_s/sdk.js", {"x-client": "not an address"}, remote="198.51.100.7")  # falls back to the peer
        assert transport.calls[-1]["headers"]["x-invarity-visitor"].split(".")[0] == mac("visitor:198.51.100.7", 22)

    def test_a_client_ip_function_that_raises_is_logged_once(self) -> None:
        logger, lines = test_logger()

        def boom(environ: Any) -> str:
            raise RuntimeError("no")

        mw = serve(page, client_ip=boom, logger=logger)
        assert call_wsgi(mw, "GET", "/").status == 200
        call_wsgi(mw, "GET", "/")
        assert len([m for m in lines.messages(logging.WARNING) if "client_ip threw (no)" in m]) == 1

    def test_the_host_header_on_a_known_platform(self, monkeypatch: Any) -> None:
        monkeypatch.setenv("FLY_APP_NAME", "shop")
        transport = FakeTransport()
        mw = serve(lambda *a: None, transport=transport)
        call_wsgi(mw, "GET", "/_s/sdk.js", {"fly-client-ip": "203.0.113.70", "x-forwarded-for": "6.6.6.6"}, remote="66.241.1.1")
        assert transport.calls[-1]["headers"]["x-invarity-visitor"].split(".")[0] == mac("visitor:203.0.113.70", 22)
        assert "fly-client-ip" not in transport.calls[-1]["headers"]  # an address header: never passed on

    def test_internal_requests_are_marked_in_summaries(self) -> None:
        transport = FakeTransport()
        mw = serve(transport=transport)
        call_wsgi(mw, "GET", "/a", {"cookie": f"_s={SID}"})
        call_wsgi(mw, "GET", "/b", {"cookie": f"_s={SID}", "x-forwarded-for": "203.0.113.9"})
        mw.flush()
        got = {e["url"]: e.get("internal") for e in events(transport)}
        assert got == {"/a": True, "/b": None}


# ---------------------------------------------------------------------------------------------
# Canonical paths
# ---------------------------------------------------------------------------------------------


class TestCanonicalPaths:
    @pytest.mark.parametrize("flavor", ["wsgi", "asgi"])
    def test_require_and_source_maps_see_the_decoded_path(self, flavor: str) -> None:
        call = call_wsgi if flavor == "wsgi" else call_asgi
        mw = serve(page, flavor if flavor == "wsgi" else "asgi", block={"require": ["/api/*"]}) if flavor == "wsgi" else serve(_asgi(page), "asgi", block={"require": ["/api/*"]})
        assert call(mw, "GET", "/%61pi/items").status == 429
        assert call(mw, "GET", "/static/app.js%2Emap").status == 404
        assert call(mw, "GET", "/x/..%2Fapi/items").status == 429

    def test_absolute_form_targets_are_cut_to_their_path(self) -> None:
        mw = serve(block={"require": ["/api/*"]})
        environ = make_environ("GET", "/api/items")
        environ["RAW_URI"] = "http://shop.example/api/items"
        captured: Dict[str, Any] = {}
        list(mw(environ, lambda status, headers, exc=None: captured.setdefault("status", status)))
        assert captured["status"].startswith("429")

    def test_without_a_raw_target_the_path_info(self) -> None:
        mw = serve(block={"require": ["/api/*"]})
        environ = make_environ("GET", "/api/items")
        del environ["RAW_URI"]
        captured: Dict[str, Any] = {}
        list(mw(environ, lambda status, headers, exc=None: captured.setdefault("status", status)))
        assert captured["status"].startswith("429")

    def test_summaries_keep_the_raw_target(self) -> None:
        transport = FakeTransport()
        mw = serve(transport=transport)
        call_wsgi(mw, "GET", "/%61bout?x=1", {"cookie": f"_s={SID}"})
        mw.flush()
        assert events(transport)[0]["url"] == "/%61bout?x="


def _asgi(wsgi_app: Any) -> Any:
    """A WSGI-style handler as a tiny ASGI app (same routes, same answers)."""

    async def app(scope: Dict[str, Any], receive: Any, send: Any) -> None:
        environ = {"PATH_INFO": scope["path"], "invarity.verdict": scope.get("invarity"), "invarity.decision": scope.get("invarity.decision")}
        started: Dict[str, Any] = {}
        body = b"".join(wsgi_app(environ, lambda status, headers: started.update(status=int(status.split()[0]), headers=headers)))
        await send({"type": "http.response.start", "status": started["status"], "headers": [(n.lower().encode(), v.encode()) for n, v in started["headers"]]})
        await send({"type": "http.response.body", "body": body})

    return app


# ---------------------------------------------------------------------------------------------
# Decisions
# ---------------------------------------------------------------------------------------------


class TestDecisions:
    def test_dry_run_decides_reports_and_calls_on_block_but_the_app_answers(self) -> None:
        got: List[Any] = []
        transport = FakeTransport()
        mw = serve(transport=transport, block={"dry_run": True, "on_block": lambda d, req: got.append((d, req))})
        res = call_wsgi(mw, "GET", "/api/items", {"cookie": flagged(), "x-forwarded-for": "203.0.113.9"})
        assert res.status == 200 and res.json() == {"ok": True, "decision": "flagged", "source": "browser"}
        d, req = got[0]
        assert isinstance(d, invarity.Decision) and isinstance(req, dict)  # on_block(decision, environ)
        assert (d.reason, d.dry_run, d.status, d.retry_after, d.path, d.client_ip, d.pace) == ("flagged", True, 403, 120, "/api/items", "203.0.113.9", None)
        assert d.claims == (invarity.Claim(**CLAIM),) and d.verdict is not None and d.verdict.sid == SID
        assert res.extra["invarity.decision"] is d and invarity.decision(res.extra) is d
        assert wait_until(lambda: any(e.get("decision") for e in events(transport)))  # a decision is sent at once
        ev = next(e for e in events(transport) if e.get("decision"))
        assert ev["decision"] == {"reason": "flagged", "dryRun": True}
        assert mw.status()["blocking"] == "dry run"
        assert call_wsgi(mw, "GET", "/static/x.js.map").status == 200  # only denied while enforcing

    def test_dry_run_per_reason(self) -> None:
        mw = serve(block={"require": ["/api/*"], "dry_run": ["require"]})
        assert call_wsgi(mw, "GET", "/api/items").json()["decision"] == "require"
        assert call_wsgi(mw, "GET", "/api/items", {"cookie": flagged()}).status == 403
        assert mw.status()["blocking"] == "partial dry run"
        assert call_wsgi(mw, "GET", "/static/x.js.map").status == 404  # something is enforced: maps denied

    def test_a_pace_dry_run_on_asgi(self) -> None:
        got: List[Any] = []

        async def app(scope: Any, receive: Any, send: Any) -> None:
            got.append(invarity.decision(scope))
            assert scope["state"]["invarity_decision"] is got[-1]
            await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"text/html")]})
            await send({"type": "http.response.body", "body": b"<html><head></head></html>"})

        mw = serve(app, "asgi", block={"dry_run": ["pace"], "pace": {"documents": {"burst": 1, "per_second": 0.001}}})
        assert [call_asgi(mw, "GET", f"/docs/{i}", TOOL).status for i in range(2)] == [200, 200]
        assert got[0] is None and got[1] is not None and (got[1].reason, got[1].pace, got[1].dry_run) == ("pace", "document", True)

    def test_allow_paths_both_forms_and_allow_if(self) -> None:
        seen: List[Any] = []

        def internal(environ: Dict[str, Any]) -> bool:
            seen.append(environ)
            return environ.get("HTTP_X_INTERNAL") == "yes"

        mw = serve(block={"allow": ["/webhooks/*"], "allow_if": internal})
        cookie = flagged()
        assert call_wsgi(mw, "GET", "/webhooks/stripe", {"cookie": cookie}).status == 200
        assert call_wsgi(mw, "GET", "/webhooks/..%2Fapi/x", {"cookie": cookie}).status == 403
        assert call_wsgi(mw, "GET", "/api/x", {"cookie": cookie, "x-internal": "yes"}).status == 200
        assert call_wsgi(mw, "GET", "/api/x", {"cookie": cookie}).status == 403
        assert isinstance(seen[0], dict)

    def test_allow_if_must_say_true(self) -> None:
        logger, lines = test_logger()

        def boom(environ: Any) -> bool:
            raise RuntimeError("bad hook")

        cookie = flagged()
        assert call_wsgi(serve(block={"allow_if": lambda e: "yes"}), "GET", "/api/x", {"cookie": cookie}).status == 403  # truthy is not True
        mw = serve(block={"allow_if": boom}, logger=logger)
        assert call_wsgi(mw, "GET", "/api/x", {"cookie": cookie}).status == 403
        assert call_wsgi(mw, "GET", "/api/x", {"cookie": cookie}).status == 403
        assert len([m for m in lines.messages(logging.WARNING) if "block.allow_if threw (bad hook): treated as false" in m]) == 1

    def test_respond_your_answer_and_the_default_when_it_raises_or_says_nothing(self) -> None:
        logger, lines = test_logger()

        def respond(environ: Dict[str, Any], d: invarity.Decision) -> Any:
            if "throw" in environ["PATH_INFO"]:
                raise RuntimeError("boom")
            if "silent" in environ["PATH_INFO"]:
                return None
            return 403, [("content-type", "application/json"), ("x-mine", "1")], json.dumps({"blocked": d.reason})

        mw = serve(block={"respond": respond}, logger=logger)
        cookie = flagged()
        mine = call_wsgi(mw, "GET", "/api/a", {"cookie": cookie})
        assert (mine.status, mine.json(), mine.get("x-mine")) == (403, {"blocked": "flagged"}, "1")
        for p in ("/api/throw", "/api/silent", "/api/throw"):
            r = call_wsgi(mw, "GET", p, {"cookie": cookie})
            assert r.status == 403 and r.json()["code"] == "invarity.blocked" and r.get("retry-after") is None
        assert len([m for m in lines.messages(logging.ERROR) if "block.respond threw (boom)" in m]) == 1
        assert len([m for m in lines.messages(logging.WARNING) if "didn't answer the request" in m]) == 1

    def test_respond_may_be_async_on_asgi(self) -> None:
        async def respond(scope: Dict[str, Any], d: invarity.Decision) -> Any:
            return 403, {"content-type": "text/plain"}, f"no: {d.reason}"

        mw = serve(_asgi(page), "asgi", block={"respond": respond})
        r = call_asgi(mw, "GET", "/api/a", {"cookie": flagged()})
        assert (r.status, r.text, r.get("content-type")) == (403, "no: flagged", "text/plain")

    def test_on_block_errors_never_stop_the_answer(self) -> None:
        logger, lines = test_logger()

        def boom(d: Any, req: Any) -> None:
            raise RuntimeError("hook")

        mw = serve(block={"on_block": boom}, logger=logger)
        assert call_wsgi(mw, "GET", "/api/a", {"cookie": flagged()}).status == 403
        assert any("block.on_block threw: hook" in m for m in lines.messages(logging.WARNING))

    def test_default_answers_carry_stable_codes_and_retry_after(self) -> None:
        mw = serve(block={"require": ["/api/*"]})
        r = call_wsgi(mw, "GET", "/api/items")
        assert (r.status, r.get("retry-after"), r.get("cache-control"), r.json()["code"]) == (429, "5", "no-store", "invarity.require")
        assert "Reload the page to continue" in call_wsgi(mw, "GET", "/api/items", {"accept": "text/html"}).text
        flagged_page = call_wsgi(mw, "GET", "/orders", {"cookie": flagged(), "sec-fetch-dest": "document"})
        assert flagged_page.status == 403 and "This visit was blocked" in flagged_page.text and "/_s/sdk.js" not in flagged_page.text
        assert flagged_page.get("retry-after") is None and flagged_page.get("cache-control") == "no-store"  # a block isn't "come back later"
        assert call_wsgi(mw, "HEAD", "/api/items").body == b""

    def test_block_status_applies_to_flagged_only(self) -> None:
        mw = serve(block={"status": 503, "require": ["/api/*"]})
        flagged_answer = call_wsgi(mw, "GET", "/x", {"cookie": flagged()})
        assert (flagged_answer.status, flagged_answer.get("retry-after")) == (503, "120")  # 503 means "come back later": Retry-After
        required = call_wsgi(mw, "GET", "/api/x")
        assert (required.status, required.get("retry-after")) == (429, "5")


# ---------------------------------------------------------------------------------------------
# require: preflights, and fail-open from the server's own summary calls
# ---------------------------------------------------------------------------------------------


class TestRequire:
    def test_a_cors_preflight_is_never_judged(self) -> None:
        mw = serve(block={"require": ["/api/*"]})
        r = call_wsgi(mw, "OPTIONS", "/api/items", {"access-control-request-method": "POST", "origin": "https://app.example"})
        assert r.status == 200
        assert call_wsgi(mw, "OPTIONS", "/api/items").status == 429  # an OPTIONS request that isn't a preflight

    @pytest.mark.parametrize("server_status,state", [(503, "failing"), (401, "rejected"), (429, "paused")])
    def test_stays_open_while_invarity_cant_take_summaries(self, server_status: int, state: str) -> None:
        transport = FakeTransport(server_status=server_status)
        mw = serve(transport=transport, block={"require": ["/api/*"]})
        assert call_wsgi(mw, "GET", "/api/items", {"cookie": f"_s={SID}"}).status == 429
        assert wait_until(lambda: mw.status()["collector"] == state)  # the decision's summary went out at once
        st = mw.status()
        assert st["fail_open"] is True and st["last_error"] == ("HTTP 429" if state == "paused" else f"HTTP {server_status}")
        assert call_wsgi(mw, "GET", "/api/items").status == 200

    def test_a_visitor_cant_move_health(self) -> None:
        mw = serve(block={"require": ["/api/*"]})
        for _ in range(5):
            call_wsgi(mw, "GET", "/_s/v1/init", {"cookie": "_s=x"})  # the proxy answers whatever
        assert mw.status()["collector"] == "ok"
        assert call_wsgi(mw, "GET", "/api/items").status == 429

    def test_a_network_error_or_timeout_is_failing(self) -> None:
        mw = serve(transport=FakeTransport(raises=socket.timeout("timed out")))
        call_wsgi(mw, "GET", "/x", {"cookie": f"_s={SID}"})
        mw.flush()
        assert (mw.status()["collector"], mw.status()["last_error"]) == ("failing", "no answer within 10 s")
        mw = serve(transport=FakeTransport(raises=ConnectionRefusedError("refused")))
        call_wsgi(mw, "GET", "/x", {"cookie": f"_s={SID}"})
        mw.flush()
        assert (mw.status()["collector"], mw.status()["last_error"]) == ("failing", "refused")

    def test_another_4xx_is_logged_once_and_leaves_health_alone(self) -> None:
        logger, lines = test_logger()
        mw = serve(transport=FakeTransport(server_status=400), logger=logger)
        for _ in range(2):
            call_wsgi(mw, "GET", "/x", {"cookie": f"_s={SID}"})
            mw.flush()
        assert mw.status()["collector"] == "ok"
        assert len([m for m in lines.messages(logging.ERROR) if "Invarity refused a batch of summaries (HTTP 400)" in m]) == 1


# ---------------------------------------------------------------------------------------------
# Keys, status and logs
# ---------------------------------------------------------------------------------------------


class TestKeysStatusAndLogs:
    def test_verdicts_signed_with_the_previous_key_during_a_rotation(self) -> None:
        mw = serve(previous_key=OLD_KEY)
        assert call_wsgi(mw, "GET", "/api/x", {"cookie": clean(OLD)}).json()["source"] == "browser"
        assert call_wsgi(serve(), "GET", "/api/x", {"cookie": clean(OLD)}).json()["source"] is None

    def test_the_previous_key_from_the_environment(self, monkeypatch: Any) -> None:
        monkeypatch.setenv("INVARITY_KEY_PREVIOUS", OLD_KEY)
        assert call_wsgi(serve(), "GET", "/api/x", {"cookie": clean(OLD)}).json()["source"] == "browser"
        logger, lines = test_logger()
        monkeypatch.setenv("INVARITY_KEY_PREVIOUS", "ivk.other.v1.abc")
        mw = serve(logger=logger)  # a warning, not an error: it came from the environment
        assert call_wsgi(mw, "GET", "/api/x", {"cookie": clean(OLD)}).json()["source"] is None
        assert any("INVARITY_KEY_PREVIOUS isn't an earlier key for site shop: ignored." in m for m in lines.messages(logging.WARNING))

    def test_status(self) -> None:
        import hashlib

        mw = serve(block=True)
        st = mw.status()
        fingerprint = b64url(hashlib.sha256(f"reguard-key:{SECRET}".encode()).digest())[:8]  # the label from before 0.15
        assert {k: st[k] for k in ("enabled", "site", "key_fingerprint", "collector", "fail_open", "blocking", "queued", "last_error")} == {
            "enabled": True,
            "site": "shop",
            "key_fingerprint": fingerprint,
            "collector": "ok",
            "fail_open": False,
            "blocking": "on",
            "queued": 0,
            "last_error": None,
        }
        assert abs(st["since"] - time.time()) < 60
        assert serve(collect={"requests": False}).status()["collector"] == "off"
        off = invarity.wsgi(page, logger=False, key="")
        assert off.status()["enabled"] is False and off.status()["collector"] == "off" and off.status()["blocking"] == "off"

    def test_says_loudly_when_invarity_rejects_the_key_once(self) -> None:
        logger, lines = test_logger()
        mw = serve(transport=FakeTransport(server_status=401), logger=logger)
        for _ in range(3):
            call_wsgi(mw, "GET", "/docs/a", {"cookie": f"_s={SID}"})
            mw.flush()
        assert len([m for m in lines.messages(logging.ERROR) if "rejected INVARITY_KEY (HTTP 401)" in m]) == 1
        assert mw.status()["collector"] == "rejected"

    def test_health_changes_are_logged_with_their_levels(self) -> None:
        logger, lines = test_logger()
        transport = FakeTransport(server_status=503)
        mw = serve(transport=transport, logger=logger)
        call_wsgi(mw, "GET", "/a", {"cookie": f"_s={SID}"})
        mw.flush()
        call_wsgi(mw, "GET", "/b", {"cookie": f"_s={SID}"})
        mw.flush()
        assert len([m for m in lines.messages(logging.WARNING) if m.startswith("can't reach Invarity (HTTP 503)")]) == 1
        transport.server_status = 200
        call_wsgi(mw, "GET", "/c", {"cookie": f"_s={SID}"})
        mw.flush()
        assert any(m.startswith("reaching Invarity again") for m in lines.messages(logging.INFO))
        transport.server_status = 429
        call_wsgi(mw, "GET", "/d", {"cookie": f"_s={SID}"})
        mw.flush()
        assert any("monthly requests are used up" in m for m in lines.messages(logging.WARNING))
        sent = len(transport.batches())
        call_wsgi(mw, "GET", "/e", {"cookie": f"_s={SID}"})
        mw.flush()
        assert len(transport.batches()) == sent  # paused: nothing sent for an hour
        assert all("[invarity]" not in m for m in lines.messages())

    def test_a_missing_key_and_a_malformed_one(self, monkeypatch: Any) -> None:
        monkeypatch.delenv("INVARITY_KEY", raising=False)
        monkeypatch.delenv("INVARITY_ENV", raising=False)
        monkeypatch.delenv("ENV", raising=False)
        logger, lines = test_logger()
        invarity.wsgi(page, logger=logger)
        assert lines.records[-1].levelno == logging.WARNING and "INVARITY_KEY is not set" in lines.records[-1].getMessage()
        logger, lines = test_logger()
        invarity.wsgi(page, key='"ivk.shop.v1.abc"', logger=logger)
        message = lines.messages(logging.WARNING)[-1]
        assert "isn't an Invarity key" in message and "quotes" in message and "abc" not in message
        logger, lines = test_logger()
        invarity.wsgi(page, key="bare_secret", logger=logger)
        assert "no site id" in lines.messages(logging.WARNING)[-1]
        monkeypatch.setenv("INVARITY_ENV", "production")
        logger, lines = test_logger()
        invarity.wsgi(page, logger=logger)
        assert lines.records[-1].levelno == logging.ERROR

    def test_logger_false_silences_everything(self, caplog: Any) -> None:
        with caplog.at_level(logging.DEBUG, logger="invarity"):
            mw = invarity.wsgi(page, key='"bad"', logger=False, debug=True)
            call_wsgi(mw, "GET", "/")
        assert not [r for r in caplog.records if r.name == "invarity"]

    def test_the_default_logger_is_invarity(self, caplog: Any) -> None:
        with caplog.at_level(logging.DEBUG, logger="invarity"):
            mw = invarity.wsgi(page, key=KEY, transport=FakeTransport(), flush_interval=3600, debug=True)
            OPENED.append(mw)
        assert any(r.name == "invarity" and r.getMessage().startswith("on for site shop") for r in caplog.records)

    def test_debug_lines(self, monkeypatch: Any) -> None:
        logger, lines = test_logger()
        mw = serve(logger=logger, debug=True, previous_key=OLD_KEY, block={"dry_run": ["require"], "require": ["/api/*"]})
        start = lines.messages(logging.DEBUG)[0]
        for part in ("on for site shop", "key v2", "plus the previous key", "collector http://collector.test", "blocking partial dry run (dry run: require)", 'client address "auto"', "source maps denied"):
            assert part in start, part
        call_wsgi(mw, "GET", "/api/x", {"cookie": flagged(), "x-forwarded-for": "203.0.113.9"})
        call_wsgi(mw, "GET", "/api/y", {"x-forwarded-for": "203.0.113.9"})
        assert "blocked GET /api/x: flagged from 203.0.113.9" in lines.messages(logging.DEBUG)
        assert "would block GET /api/y: require from 203.0.113.9" in lines.messages(logging.DEBUG)
        logger, lines = test_logger()
        serve(logger=logger)
        assert lines.messages(logging.DEBUG) == []
        monkeypatch.setenv("INVARITY_DEBUG", "1")
        logger, lines = test_logger()
        serve(logger=logger)
        assert lines.messages(logging.DEBUG)[0].startswith("on for site shop")

    def test_dry_runs_are_counted_once_a_minute(self) -> None:
        logger, lines = test_logger()
        mw = serve(logger=logger, block={"dry_run": True})
        for _ in range(3):
            call_wsgi(mw, "GET", "/api/x", {"cookie": flagged()})
        assert not [m for m in lines.messages(logging.INFO) if m.startswith("dry run")]
        mw.engine._dry_since -= 61_000
        call_wsgi(mw, "GET", "/api/x", {"cookie": flagged()})
        assert [m for m in lines.messages(logging.INFO) if m.startswith("dry run")] == ["dry run: would have answered 4 requests in the last minute (flagged 4)"]

    def test_a_crowd_behind_one_address_is_warned_about_once(self) -> None:
        logger, lines = test_logger()
        mw = serve(logger=logger, collect={"requests": False})
        for i in range(201):
            call_wsgi(mw, "GET", "/", {"cookie": f"_s=sid{i:021d}", "x-forwarded-for": "203.0.113.80"})
        warned = [m for m in lines.messages(logging.WARNING) if "200 different browser sessions" in m]
        assert len(warned) == 1 and "203.0.113.80, read from forwarded" in warned[0]

    def test_many_verdicts_with_the_wrong_signature_are_an_error_once(self) -> None:
        logger, lines = test_logger()
        mw = serve(logger=logger, collect={"requests": False})
        for i in range(25):
            call_wsgi(mw, "GET", "/", {"cookie": clean("rotated-away-secret", sid=f"s{i:023d}")})
        assert len([m for m in lines.messages(logging.ERROR) if "INVARITY_KEY is wrong for this site, or was replaced more than 24 hours ago" in m]) == 1


# ---------------------------------------------------------------------------------------------
# Timeouts and shutdown
# ---------------------------------------------------------------------------------------------


class TestTimeoutsAndShutdown:
    def test_the_default_timeout_is_ten_seconds(self) -> None:
        assert invarity.wsgi(page, key=KEY, logger=False).engine.transport.timeout == 10  # type: ignore[attr-defined]
        assert invarity.wsgi(page, key=KEY, logger=False, timeout=2.5).engine.transport.timeout == 2.5  # type: ignore[attr-defined]

    def test_the_request_path_never_waits_for_a_flush(self) -> None:
        transport = FakeTransport()
        mw = serve(transport=transport)
        eng = mw.engine
        with eng._qlock:
            eng._queue.extend({"n": i} for i in range(1200))
        eng._last_run = now_ms() - 10**9  # stalled: five flush intervals without a run
        eng._flush_lock.acquire()
        try:
            t0 = time.monotonic()
            eng.flush_if_stalled()  # another flush holds the lock: return at once
            assert time.monotonic() - t0 < 0.5 and transport.batches() == []
        finally:
            eng._flush_lock.release()
        eng._last_run = now_ms() - 10**9  # stalled: five flush intervals without a run
        eng.flush_if_stalled()
        assert [len(b["events"]) for b in transport.batches()] == [500]  # at most one batch

    def test_close_is_a_hard_deadline(self) -> None:
        transport = FakeTransport(delay=3)
        mw = invarity.wsgi(page, key=KEY, transport=transport, logger=False, flush_interval=3600)
        call_wsgi(mw, "GET", "/x", {"cookie": f"_s={SID}"})
        t0 = time.monotonic()
        mw.close(timeout=0.3)
        assert time.monotonic() - t0 < 1.5

    def test_the_exit_hook_is_bounded(self, monkeypatch: Any) -> None:
        import weakref

        mws = [invarity.wsgi(page, key=KEY, transport=FakeTransport(delay=3), logger=False, flush_interval=3600) for _ in range(3)]
        for mw in mws:
            call_wsgi(mw, "GET", "/x", {"cookie": f"_s={SID}"})
        only: "weakref.WeakSet[Any]" = weakref.WeakSet(mw.engine for mw in mws)
        monkeypatch.setattr(engine_module, "_engines", only)
        monkeypatch.setattr(engine_module, "EXIT_BUDGET", 0.3)
        t0 = time.monotonic()
        engine_module._close_all()
        assert time.monotonic() - t0 < 1.5


# ---------------------------------------------------------------------------------------------
# Tags
# ---------------------------------------------------------------------------------------------


class TestTags:
    @pytest.mark.parametrize("flavor", ["wsgi", "asgi"])
    def test_script_tag_a_csp_nonce_from_the_page_and_cookie_domain(self, flavor: str) -> None:
        def wsgi_app(environ: Any, start_response: Any) -> Any:
            start_response("200 OK", [("Content-Type", "text/html"), ("Content-Security-Policy", "default-src 'self'; script-src 'self' 'nonce-r4nd0m'")])
            return [b"<html><head></head><body></body></html>"]

        app = wsgi_app if flavor == "wsgi" else _asgi(wsgi_app)
        mw = serve(app, flavor, cookie_domain=".Example.com")
        html = (call_wsgi if flavor == "wsgi" else call_asgi)(mw, "GET", "/", {"accept": "text/html"}).text
        assert '<script async src="/_s/sdk.js" data-site="shop" data-cookie-domain="example.com" nonce="r4nd0m"></script>' in html
        assert mw.script_tag(nonce="abc") == '<script async src="/_s/sdk.js" data-site="shop" data-cookie-domain="example.com" nonce="abc"></script>'
        assert mw.script_tag(nonce="bad nonce") == '<script async src="/_s/sdk.js" data-site="shop" data-cookie-domain="example.com"></script>'
        assert invarity.wsgi(page, key="", logger=False).script_tag() == ""


# ---------------------------------------------------------------------------------------------
# Verdicts: always set, sources and merging
# ---------------------------------------------------------------------------------------------


class TestVerdicts:
    def test_always_set_even_without_a_key(self, monkeypatch: Any) -> None:
        monkeypatch.delenv("INVARITY_KEY", raising=False)
        res = call_wsgi(invarity.wsgi(page, logger=False), "GET", "/x")
        assert "invarity.verdict" in res.extra and res.extra["invarity.verdict"] is None and res.extra["invarity.decision"] is None

        async def app(scope: Any, receive: Any, send: Any) -> None:
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b""})

        scope = call_asgi(invarity.asgi(app, logger=False), "GET", "/x").extra
        assert scope["invarity"] is None and scope["state"]["invarity"] is None and scope["invarity.decision"] is None

    def test_sources_browser_server_and_both(self) -> None:
        sid = "b" * 24
        reply = {"flagged": {"sessions": [{"sid": sid, "claims": [{"rule": "x.server", "label": "reverse_engineering", "stage": "alert"}]}]}}
        transport = FakeTransport(server_reply=reply)
        mw = serve(transport=transport)
        call_wsgi(mw, "GET", "/api/x", {"cookie": f"_s={sid}"})
        mw.flush()
        got: List[Any] = []

        def app(environ: Any, start_response: Any) -> Any:
            got.append(invarity.verdict(environ))
            start_response("200 OK", [])
            return [b""]

        mw.app = app
        call_wsgi(mw, "GET", "/api/x", {"cookie": f"_s={sid}"})
        call_wsgi(mw, "GET", "/api/x", {"cookie": f"_s={sid}; _sv={verdict([], sid=sid)}"})
        call_wsgi(mw, "GET", "/api/x", {"cookie": clean()})
        server, both, browser = got
        assert server.source == "server" and [c.rule for c in server.claims] == ["x.server"] and server.flagged(min_stage="alert")
        assert both.source == "both" and both.outcome == "review" and [c.rule for c in both.claims] == ["x.server"]
        assert browser.source == "browser" and browser.claims == ()

    def test_claims_and_verdicts_are_hashable_values(self) -> None:
        a = invarity.Claim("r", "reverse_engineering", "alert")
        assert {a, invarity.Claim("r", "reverse_engineering", "alert")} == {a}
        v = invarity.Verdict(sid="s", site="shop", outcome="review", claims=[a], exp=1)
        assert v.claims == (a,) and hash(v) == hash(invarity.Verdict(sid="s", site="shop", outcome="review", claims=(a,), exp=1))
        assert v.flagged() and v.flagged("reverse_engineering") and v.flagged(["reverse_engineering"]) and not v.flagged("automated_exploration")
        assert v.flagged(min_stage="no-such-stage")  # an unknown stage ranks lowest
        assert v.to_dict()["claims"] == [{"rule": "r", "label": "reverse_engineering", "stage": "alert"}]

    def test_falcon_requests(self) -> None:
        v = invarity.Verdict(sid="s", site="shop", outcome="review", claims=[], exp=1)
        d = invarity.Decision(reason="pace", dry_run=True, status=429, retry_after=2, claims=(), verdict=None, path="/", client_ip="", pace="document")
        falcon_wsgi = SimpleNamespace(env={"invarity.verdict": v, "invarity.decision": d})
        falcon_ctx = SimpleNamespace(context=SimpleNamespace(invarity=v, invarity_decision=d))
        falcon_dict_ctx = SimpleNamespace(context={"invarity": v})
        for req in (falcon_wsgi, falcon_ctx):
            assert invarity.verdict(req) is v and invarity.decision(req) is d
        assert invarity.verdict(falcon_dict_ctx) is v
        django_like = SimpleNamespace(invarity=v, invarity_decision=None, META={})
        assert invarity.verdict(django_like) is v and invarity.decision(django_like) is None


def test_the_timeout_bounds_a_whole_call() -> None:
    """A collector that answers a byte at a time still can't hold a call past the timeout (as fetch's in Node)."""
    import http.server

    class Drip(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a: Any) -> None:
            pass

        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header("content-length", "100")
            self.end_headers()
            try:
                for _ in range(100):
                    self.wfile.write(b"x")
                    self.wfile.flush()
                    time.sleep(0.05)
            except OSError:
                pass

    class Quiet(http.server.ThreadingHTTPServer):
        def handle_error(self, request: Any, client_address: Any) -> None:
            pass  # the client hangs up mid-answer: that is the point

    server = Quiet(("127.0.0.1", 0), Drip)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        logger, lines = test_logger()
        mw = invarity.wsgi(page, key=KEY, collector=f"http://127.0.0.1:{server.server_address[1]}", timeout=0.5, logger=logger, collect={"requests": False})
        t0 = time.monotonic()
        assert call_wsgi(mw, "GET", "/_s/sdk.js").status == 502
        assert time.monotonic() - t0 < 2
        assert any("couldn't pass /_s/* to Invarity (no answer within 0.5 s)" in m for m in lines.messages(logging.WARNING))
    finally:
        server.shutdown()
        server.server_close()


class TestOneDecisionPerRequest:
    """A dry-run decision earlier in a request (pace) never stops an enforced one later (flagged, require)."""

    def test_an_enforced_decision_after_a_dry_run_answers_and_is_the_one_reported(self) -> None:
        seen: List[Any] = []
        transport = FakeTransport()
        mw = serve(transport=transport, block={"dry_run": ["pace"], "pace": {"documents": {"burst": 1, "per_second": 0.001}}, "on_block": lambda d, r: seen.append(d)})
        assert call_wsgi(mw, "GET", "/docs/x", TOOL).status == 200  # uses the one page
        res = call_wsgi(mw, "GET", "/docs/y", {**TOOL, "cookie": flagged()})
        assert res.status == 403 and res.json()["code"] == "invarity.blocked"
        assert [(d.reason, d.dry_run) for d in seen] == [("pace", True), ("flagged", False)]
        assert res.extra["invarity.decision"] is seen[0]  # the request keeps the dry run's decision, as in Node
        assert wait_until(lambda: any(e.get("decision", {}).get("reason") == "flagged" for e in events(transport)))
        ev = next(e for e in events(transport) if e.get("decision", {}).get("reason") == "flagged")
        assert ev["decision"] == {"reason": "flagged", "dryRun": False} and ev["pace"] == "document"
        assert call_wsgi(mw, "GET", "/docs/z", TOOL).status == 200  # the dry run still only reports

    def test_a_second_dry_run_keeps_the_first(self) -> None:
        seen: List[Any] = []
        mw = serve(block={"dry_run": ["pace", "flagged"], "pace": {"documents": {"burst": 1, "per_second": 0.001}}, "on_block": lambda d, r: seen.append(d)})
        call_wsgi(mw, "GET", "/docs/x", TOOL)
        res = call_wsgi(mw, "GET", "/docs/api/x", {**TOOL, "cookie": flagged()})  # a page (paced), answered with JSON
        assert res.status == 200 and res.json()["decision"] == "pace"
        assert [(d.reason, d.dry_run) for d in seen] == [("pace", True)]  # on_block once: one decision per request
        assert call_wsgi(mw, "GET", "/api/items", {"cookie": flagged()}).json()["decision"] == "flagged"  # no pace: the flagged dry run
