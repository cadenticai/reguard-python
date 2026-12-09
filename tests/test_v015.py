"""
0.15: Reguard is now Invarity, mirroring packages/node/test/v015.test.ts. What a server set up before
the rename keeps working with the new package: REGUARD_* environment variables (INVARITY_* wins when
both are set), the rgk.… spelling of a key, webhook secrets spelled rgwh_…, and x-reguard-* headers a
visitor sends, never passed on (like x-invarity-*). settings.REGUARD (Django) is in test_django.py.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
from typing import Any, Dict, Iterable, List, Optional

import pytest

import invarity
from invarity._engine import env_value
from invarity._shared import (
    LEGACY_SITE_KEY_PREFIX,
    LEGACY_WEBHOOK_SIGNATURE_HEADER,
    SITE_KEY_PREFIX,
    WEBHOOK_SIGNATURE_HEADER,
    b64url,
    format_site_key,
    is_reserved_header,
    parse_site_key,
)
from invarity.testing import claim, sign_webhook, test_key, verdict_cookie
from helpers import ApiTransport, FakeTransport, call_asgi, call_wsgi, test_logger

SECRET = "test-secret_abc"
KEY = format_site_key("shop", 1, SECRET)
OLD_KEY = "rgk." + KEY[len("ivk.") :]  # the same key, as the dashboard printed it before 0.15
QUIET: Dict[str, Any] = {"collect": {"requests": False}, "logger": False}


def mac(s: str, n: int = 16) -> str:
    return b64url(hmac.new(SECRET.encode(), s.encode(), hashlib.sha256).digest())[:n]


def recording_app(seen: List[Optional[invarity.Verdict]]) -> Any:
    def app(environ: Dict[str, Any], start_response: Any) -> Iterable[bytes]:
        seen.append(invarity.verdict(environ))
        start_response("200 OK", [("Content-Type", "application/json")])
        return [b"{}"]

    return app


def never(*a: Any) -> Any:
    raise AssertionError("the app never sees /_s/*")


class TestKeys:
    def test_prints_ivk_and_reads_the_rgk_spelling_of_the_same_key(self) -> None:
        assert (SITE_KEY_PREFIX, LEGACY_SITE_KEY_PREFIX) == ("ivk", "rgk")
        assert KEY.startswith("ivk.shop.v1.") and test_key("shop").startswith("ivk.shop.v1.")
        assert parse_site_key(OLD_KEY).to_dict() == parse_site_key(KEY).to_dict() == {"site": "shop", "version": 1, "secret": SECRET}  # type: ignore[union-attr]

    @pytest.mark.parametrize("flavor", ["wsgi", "asgi"])
    def test_the_middleware_takes_an_rgk_key(self, flavor: str) -> None:
        seen: List[Optional[invarity.Verdict]] = []

        async def asgi_app(scope: Dict[str, Any], receive: Any, send: Any) -> None:
            seen.append(invarity.verdict(scope))
            await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json")]})
            await send({"type": "http.response.body", "body": b"{}"})

        mw: Any = invarity.wsgi(recording_app(seen), key=OLD_KEY, **QUIET) if flavor == "wsgi" else invarity.asgi(asgi_app, key=OLD_KEY, **QUIET)
        call = call_wsgi if flavor == "wsgi" else call_asgi
        assert mw.site == "shop"
        for signed_with in (KEY, OLD_KEY):  # verdict_cookie takes either spelling too
            call(mw, "GET", "/api/x", {"cookie": verdict_cookie(signed_with, claims=[claim("reverse_engineering")])})
            v = seen[-1]
            assert v is not None and v.site == "shop" and v.flagged()

    def test_a_key_replaced_across_the_rename(self) -> None:
        """The key before (rgk.…, version 1) as previous_key, the new one (ivk.…, version 2) as key: verdicts signed with either verify."""
        new = format_site_key("shop", 2, "new-secret_xyz")
        seen: List[Optional[invarity.Verdict]] = []
        mw = invarity.wsgi(recording_app(seen), key=new, previous_key=OLD_KEY, **QUIET)
        call_wsgi(mw, "GET", "/x", {"cookie": verdict_cookie(OLD_KEY, sid="sid_old_0123456789")})
        call_wsgi(mw, "GET", "/x", {"cookie": verdict_cookie(new, sid="sid_new_0123456789")})
        assert [v.sid if v else None for v in seen] == ["sid_old_0123456789", "sid_new_0123456789"]
        with pytest.raises(invarity.ConfigError) as info:
            invarity.wsgi(recording_app(seen), key=new, previous_key="rgk.other.v1.abc", **QUIET)
        assert info.value.option == "previous_key"

    def test_the_visitors_api_takes_an_rgk_key(self) -> None:
        api = ApiTransport()
        invarity.Client(key=OLD_KEY, collector="https://c.test", transport=api).events()
        assert api.calls[-1]["headers"]["authorization"] == f"Bearer {OLD_KEY}"  # the collector reads either spelling

    def test_a_keys_fingerprint_stays_what_it_was(self) -> None:
        """The label hashed is still "reguard-key:", as in Node and Go: servers before and after 0.15 show the same fingerprint."""
        assert invarity.wsgi(never, key=KEY, **QUIET).status()["key_fingerprint"] == "ms6YvDc5"
        assert invarity.wsgi(never, key=OLD_KEY, **QUIET).status()["key_fingerprint"] == "ms6YvDc5"


class TestEnvironment:
    def test_invarity_names_fall_back_to_reguard_names(self, monkeypatch: Any) -> None:
        assert env_value("INVARITY_KEY") is None
        monkeypatch.setenv("REGUARD_KEY", OLD_KEY)
        assert env_value("INVARITY_KEY") == OLD_KEY
        monkeypatch.setenv("INVARITY_KEY", "")  # set but empty: as if unset
        assert env_value("INVARITY_KEY") == OLD_KEY
        monkeypatch.setenv("INVARITY_KEY", KEY)
        assert env_value("INVARITY_KEY") == KEY  # both set: the new name wins
        monkeypatch.delenv("REGUARD_KEY")
        monkeypatch.setenv("INVARITY_KEY", "")
        assert env_value("INVARITY_KEY") == ""  # nothing to fall back on: what is there
        monkeypatch.setenv("REGUARD_ENV", "production")
        assert env_value("ENV") is None  # only INVARITY_* names fall back

    @pytest.mark.parametrize("flavor", ["wsgi", "asgi"])
    def test_reguard_key_while_invarity_key_isnt_set(self, monkeypatch: Any, flavor: str) -> None:
        make = invarity.wsgi if flavor == "wsgi" else invarity.asgi
        monkeypatch.setenv("REGUARD_KEY", OLD_KEY)
        assert make(never, **QUIET).site == "shop"
        monkeypatch.setenv("INVARITY_KEY", "")
        assert make(never, **QUIET).site == "shop"
        monkeypatch.setenv("INVARITY_KEY", format_site_key("other", 2, "another-secret"))
        assert make(never, **QUIET).site == "other"

    def test_reguard_key_previous_and_collector(self, monkeypatch: Any) -> None:
        new = format_site_key("shop", 2, "new-secret_xyz")
        monkeypatch.setenv("REGUARD_KEY", new)
        monkeypatch.setenv("REGUARD_KEY_PREVIOUS", KEY)
        monkeypatch.setenv("REGUARD_COLLECTOR", "http://old.test/_s")
        transport = FakeTransport()
        seen: List[Optional[invarity.Verdict]] = []
        mw = invarity.wsgi(recording_app(seen), transport=transport, logger=False, flush_interval=3600)
        call_wsgi(mw, "GET", "/api/x", {"cookie": verdict_cookie(KEY, sid="sid_prev_0123456789")})
        assert seen[-1] is not None and seen[-1].sid == "sid_prev_0123456789"  # signed with the previous key
        call_wsgi(mw, "GET", "/_s/sdk.js")
        mw.close()  # the summary goes out (it may have already, from the sender thread)
        sent = {c["url"]: c["headers"] for c in transport.calls}
        assert "http://old.test/_s/sdk.js" in sent and sent["http://old.test/_s/v1/server"]["authorization"] == f"Bearer {new}"
        monkeypatch.setenv("INVARITY_COLLECTOR", "http://new.test")
        call_wsgi(invarity.wsgi(never, transport=transport, **QUIET), "GET", "/_s/sdk.js")
        assert transport.calls[-1]["url"] == "http://new.test/_s/sdk.js"

    def test_reguard_debug_and_reguard_env(self, monkeypatch: Any) -> None:
        def debug_lines(**options: Any) -> List[str]:
            logger, lines = test_logger()
            invarity.wsgi(never, logger=logger, collect={"requests": False}, **options)
            return [m for m in lines.messages(logging.DEBUG) if m.startswith("on for site shop")]

        def no_key_level() -> int:
            logger, lines = test_logger()
            invarity.wsgi(never, logger=logger)
            assert "INVARITY_KEY is not set" in lines.records[-1].getMessage()
            return lines.records[-1].levelno

        monkeypatch.setenv("REGUARD_DEBUG", "1")
        assert debug_lines(key=KEY)
        monkeypatch.setenv("INVARITY_DEBUG", "0")
        assert not debug_lines(key=KEY)
        monkeypatch.setenv("REGUARD_ENV", "production")
        assert no_key_level() == logging.ERROR
        monkeypatch.setenv("INVARITY_ENV", "staging")
        assert no_key_level() == logging.WARNING

    def test_the_visitors_api_reads_reguard_key_and_collector(self, monkeypatch: Any) -> None:
        api = ApiTransport()
        monkeypatch.setenv("REGUARD_KEY", OLD_KEY)
        monkeypatch.setenv("REGUARD_COLLECTOR", "http://old.test/_s")
        invarity.Client(transport=api).events()
        assert (api.calls[-1]["url"], api.calls[-1]["headers"]["authorization"]) == ("http://old.test/v1/events", f"Bearer {OLD_KEY}")
        monkeypatch.setenv("INVARITY_KEY", KEY)
        monkeypatch.setenv("INVARITY_COLLECTOR", "http://new.test")
        invarity.Client(transport=api).events()
        assert (api.calls[-1]["url"], api.calls[-1]["headers"]["authorization"]) == ("http://new.test/v1/events", f"Bearer {KEY}")


FORGED = {
    "x-invarity-site": "forged.AAAAAAAAAAAAAAAA",
    "x-invarity-visitor": "forged.AAAAAAAAAAAAAAAA",
    "x-invarity-anything": "1",
    "x-reguard-site": "forged.AAAAAAAAAAAAAAAA",
    "x-reguard-visitor": "forged.AAAAAAAAAAAAAAAA",
    "x-reguard-anything": "1",
    "x-custom": "app-own",
    # An app's or proxy's own headers can carry the address or the person under any name (0.15.1).
    "x-albie-visitor": "203.0.113.7",
    "x-user-email": "kid@example.com",
    "cf-ray": "8a1b2c3d4e5f6789-EWR",
    # What Invarity reads to tell a browser from a tool still goes.
    "accept-language": "en-US,en;q=0.9",
    "sec-fetch-mode": "cors",
    "sec-ch-ua-platform": '"macOS"',
}


class TestReservedHeaders:
    def test_both_spellings_are_reserved(self) -> None:
        assert all(is_reserved_header(n) for n in ("x-invarity-site", "x-invarity-visitor", "x-invarity-x", "x-reguard-site", "x-reguard-visitor", "x-reguard-x"))
        assert not any(is_reserved_header(n) for n in ("x-custom", "x-invarityx", "x-reguardx", "invarity-signature", "reguard-signature", "x-invarity"))

    @pytest.mark.parametrize("flavor", ["wsgi", "asgi"])
    def test_a_visitors_x_invarity_and_x_reguard_headers_never_reach_invarity(self, flavor: str) -> None:
        transport = FakeTransport()
        opts: Dict[str, Any] = dict(key=KEY, collector="http://collector.test", transport=transport, logger=False, flush_interval=3600)
        if flavor == "wsgi":
            call_wsgi(invarity.wsgi(never, **opts), "GET", "/_s/sdk.js", FORGED, remote="203.0.113.7")
        else:
            call_asgi(invarity.asgi(never, **opts), "GET", "/_s/sdk.js", FORGED, client=("203.0.113.7", 50000))
        sent = next(c["headers"] for c in transport.calls if c["url"] == "http://collector.test/_s/sdk.js")
        h = mac("visitor:203.0.113.7", 22)
        assert {n: v for n, v in sent.items() if n.startswith(("x-invarity-", "x-reguard-"))} == {
            "x-invarity-site": f"shop.{mac('prefix:shop')}",
            "x-invarity-visitor": f"{h}.{mac(f'visitor-header:{h}')}",
        }
        # 0.15.1: only the headers Invarity reads leave the server; the app's own never do.
        assert not {"x-custom", "x-albie-visitor", "x-user-email", "cf-ray"} & set(sent)
        assert "203.0.113.7" not in json.dumps(sent) and "kid@example.com" not in json.dumps(sent)
        assert (sent["accept-language"], sent["sec-fetch-mode"], sent["sec-ch-ua-platform"]) == ("en-US,en;q=0.9", "cors", '"macOS"')


BODY = json.dumps({"id": "evt_1", "type": "ping", "created": 1_800_000_000, "site": "shop", "data": {}})


class TestWebhooks:
    def test_the_header_and_its_name_before(self) -> None:
        assert (WEBHOOK_SIGNATURE_HEADER, LEGACY_WEBHOOK_SIGNATURE_HEADER) == ("invarity-signature", "reguard-signature")

    def test_a_secret_spelled_rgwh_verifies(self) -> None:
        header = sign_webhook(["ivwh_abc", "rgwh_abc"], BODY)  # the collector signs with both spellings
        assert invarity.verify_webhook(BODY, header, "ivwh_abc")["id"] == "evt_1"
        assert invarity.verify_webhook(BODY, header, "rgwh_abc")["id"] == "evt_1"

    def test_reguard_webhook_secret_while_invarity_webhook_secret_isnt_set(self, monkeypatch: Any) -> None:
        monkeypatch.setenv("REGUARD_WEBHOOK_SECRET", "rgwh_env")
        assert invarity.verify_webhook(BODY, sign_webhook("rgwh_env", BODY))["id"] == "evt_1"
        monkeypatch.setenv("INVARITY_WEBHOOK_SECRET", "ivwh_env")
        assert invarity.verify_webhook(BODY, sign_webhook("ivwh_env", BODY))["id"] == "evt_1"
        with pytest.raises(invarity.WebhookError) as info:  # both set: the new name wins
            invarity.verify_webhook(BODY, sign_webhook("rgwh_env", BODY))
        assert info.value.code == "bad_signature"

    def test_messages_name_the_new_header_and_variable(self) -> None:
        cases = [
            ((BODY, sign_webhook("ivwh_abc", BODY), None), "missing_secret", "INVARITY_WEBHOOK_SECRET"),
            ((BODY, None, "ivwh_abc"), "missing_signature", "No Invarity-Signature header"),
            ((BODY, "garbage", "ivwh_abc"), "malformed_signature", "The Invarity-Signature header"),
        ]
        for args, code, words in cases:
            with pytest.raises(invarity.WebhookError) as info:
                invarity.verify_webhook(*args)
            assert info.value.code == code and words in str(info.value) and "Reguard" not in str(info.value)
