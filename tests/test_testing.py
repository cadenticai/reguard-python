"""invarity.testing: keys, claims and verdict cookies for your own tests, checked against the middleware."""
from __future__ import annotations

import re
from typing import Any, Dict, Iterable

import pytest

import invarity
from invarity._shared import now_ms, parse_site_key
from invarity.testing import claim, test_key, verdict_cookie
from helpers import FakeTransport, call_asgi, call_wsgi


def app(environ: Dict[str, Any], start_response: Any) -> Iterable[bytes]:
    v = invarity.verdict(environ)
    start_response("200 OK", [("Content-Type", "text/plain")])
    return [f"{v.sid if v else None} {v.outcome if v else None} {len(v.claims) if v else None}".encode()]


def middleware(key: str, **options: Any) -> Any:
    return invarity.wsgi(app, key=key, transport=FakeTransport(), logger=False, flush_interval=3600, **options)


def test_test_key() -> None:
    key = test_key("shop")
    assert re.fullmatch(r"ivk\.shop\.v1\.[A-Za-z0-9_-]{32}", key)
    parsed = parse_site_key(key)
    assert parsed is not None and parsed.site == "shop"
    assert test_key() != test_key() and test_key().startswith("ivk.test-site.v1.")
    assert getattr(test_key, "__test__") is False  # importing it into a test module doesn't make it a test


def test_claim() -> None:
    assert claim("reverse_engineering") == invarity.Claim("test.claim.reverse_engineering", "reverse_engineering", "alert")
    assert claim("unauthorized_extraction", "candidate", "custom.rule") == invarity.Claim("custom.rule", "unauthorized_extraction", "candidate")


def test_a_clean_visitor_and_a_flagged_one() -> None:
    key = test_key("shop")
    mw = middleware(key)
    assert call_wsgi(mw, "GET", "/", {"cookie": verdict_cookie(key)}).text == "test_session_0123456789 insufficient_evidence 0"
    cookie = verdict_cookie(key, claims=[claim("unauthorized_extraction", "alert")], sid="sid_mine_0123456789")
    assert call_wsgi(mw, "GET", "/", {"cookie": cookie}).text == "sid_mine_0123456789 review 1"
    blocking = middleware(key, block={"min_stage": "alert"})
    assert call_wsgi(blocking, "GET", "/api/x", {"cookie": cookie}).status == 403
    assert call_wsgi(blocking, "GET", "/api/x", {"cookie": verdict_cookie(key, claims=[claim("reverse_engineering", "candidate")])}).status == 200
    assert call_asgi(invarity.asgi(_asgi, key=key, block=True, transport=FakeTransport(), logger=False, flush_interval=3600), "GET", "/x", {"cookie": cookie}).status == 403


async def _asgi(scope: Any, receive: Any, send: Any) -> None:
    await send({"type": "http.response.start", "status": 200, "headers": []})
    await send({"type": "http.response.body", "body": b""})


def test_issued_at_and_expiry() -> None:
    key = test_key("shop")
    mw = middleware(key)
    fresh = verdict_cookie(key, issued_at=now_ms() - 9 * 60_000)  # valid for 10 minutes from issued_at
    assert call_wsgi(mw, "GET", "/", {"cookie": fresh}).text.startswith("test_session_0123456789")
    stale = verdict_cookie(key, issued_at=now_ms() - 11 * 60_000)
    assert call_wsgi(mw, "GET", "/", {"cookie": stale}).text == "None None None"
    other = verdict_cookie(test_key("shop"))  # another key for the same site
    assert call_wsgi(mw, "GET", "/", {"cookie": other}).text == "None None None"


def test_needs_an_ivk_key() -> None:
    for bad in ("bare_secret", "", "ivk.shop.v1"):
        with pytest.raises(ValueError, match="test_key"):
            verdict_cookie(bad)
