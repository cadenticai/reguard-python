"""
0.12, mirroring packages/node/test/v012.test.ts: the block page speaks for the site, says "blocked"
(403), and gives a person a way out: the visitor id as a reference for the site's team, and
block.contact. And the Python side: the host under WSGI (Host, else SERVER_NAME) and ASGI (Host).
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
from typing import Any, Dict, Iterable, Iterator, List, Optional

import pytest

import invarity
from invarity._config import ConfigError, check_options
from invarity._engine import PAGE_CSP, PAGE_STYLE, PAGE_STYLE_HASH, answer_host, default_answer, sends_retry_after
from invarity._wsgi import request_from_environ
from invarity.testing import claim, test_key, verdict_cookie
from helpers import FakeTransport, call_asgi, call_wsgi, make_environ

VID = "vis_" + "Ab3-_" * 4 + "xy"
KEY = test_key("shop")


class TestDefaultAnswers:
    def test_pins_the_pages_one_style_block_by_hash_in_its_own_csp(self) -> None:
        digest = base64.b64encode(hashlib.sha256(PAGE_STYLE.encode("utf-8")).digest()).decode("ascii")
        assert PAGE_STYLE_HASH == f"sha256-{digest}"
        assert PAGE_CSP == f"default-src 'none'; style-src '{PAGE_STYLE_HASH}'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
        a = default_answer("flagged", True, {})
        assert a.csp == PAGE_CSP
        assert f"<style>{PAGE_STYLE}</style>" in a.body
        assert not re.search(r"<script|<img|<link|https?://", a.body)  # nothing to load, nothing to run

    def test_a_blocked_page_load_the_sites_host_the_reference_the_contact(self) -> None:
        page = default_answer("flagged", True, {"host": "Shop.Example:8443", "visitor": VID, "contact": "help@shop.example"}).body
        assert "<title>This visit was blocked</title>" in page
        assert '<p class="host">shop.example:8443</p>' in page
        assert f'<p class="ref">Reference <code>{VID}</code></p>' in page
        assert 'Send this code to <a href="mailto:help@shop.example">help@shop.example</a> so they can look into it.' in page
        assert '<meta name="robots" content="noindex">' in page
        link = default_answer("flagged_server", True, {"visitor": VID, "contact": "https://shop.example/help?a=1&b=2"}).body
        assert 'Send this code to <a href="https://shop.example/help?a=1&amp;b=2">the site’s team</a>' in link
        assert 'class="host"' not in link

    def test_leaves_out_what_it_cant_use_a_hostile_host_a_malformed_id(self) -> None:
        page = default_answer("flagged", True, {"host": '"><script>alert(1)</script>', "visitor": "vis_short"}).body
        assert "<script" not in page
        assert 'class="host"' not in page
        assert "Reference" not in page
        assert "Let the site’s team know so they can look into it." in page
        assert 'class="host"' not in default_answer("flagged", True, {"host": "shop.example\n"}).body  # the whole value, or nothing

    def test_json_for_everything_else_a_stable_code_and_the_reference_when_there_is_one(self) -> None:
        assert json.loads(default_answer("flagged", False, {"visitor": VID}).body) == {
            "error": "This visit was blocked. This site doesn't let automated tools copy it.",
            "code": "invarity.blocked",
            "reference": VID,
        }
        assert "reference" not in json.loads(default_answer("flagged", False).body)
        assert json.loads(default_answer("pace", False, {"visitor": VID}).body) == {"error": "Too many requests. Try again in a moment.", "code": "invarity.pace"}
        assert default_answer("pace", False).csp is None

    def test_require_and_pace_pages_share_the_design_without_the_persons_way_out(self) -> None:
        for reason in ("require", "pace"):
            a = default_answer(reason, True, {"host": "shop.example", "visitor": VID, "contact": "help@shop.example"})
            assert a.content_type == "text/html; charset=utf-8"
            assert '<p class="host">shop.example</p>' in a.body
            assert "Reference" not in a.body
            assert "help@shop.example" not in a.body
        assert "<h1>Too many requests</h1>" in default_answer("pace", True).body

    def test_retry_after_goes_only_with_429_and_503(self) -> None:
        assert [sends_retry_after(s) for s in (403, 429, 503, 451)] == [False, True, True, False]

    def test_the_host_a_proxys_first_x_forwarded_host_when_its_usable_else_host(self) -> None:
        assert answer_host({"host": "10.0.0.5:3000", "x-forwarded-host": "shop.example, cdn.internal"}.get) == "shop.example"
        assert answer_host({"host": "shop.example", "x-forwarded-host": "<bad>"}.get) == "shop.example"
        assert answer_host({}.get) is None


class TestContactAndThe403Default:
    @staticmethod
    def code(v: Any) -> str:
        try:
            check_options({"block": {"contact": v}})
            return "ok"
        except ConfigError as e:
            return f"{e.option} {e.code}"

    def test_takes_an_email_address_or_an_http_link_nothing_else(self) -> None:
        assert check_options({"block": {"contact": "  help@shop.example "}}).block.contact == "help@shop.example"  # type: ignore[union-attr]
        assert check_options({"block": {"contact": "https://shop.example/support"}}).block.contact == "https://shop.example/support"  # type: ignore[union-attr]
        assert check_options({"block": True}).block.contact is None  # type: ignore[union-attr]
        assert self.code(42) == "block.contact invalid_type"
        assert self.code(True) == "block.contact invalid_type"
        for bad in ("help", "javascript:alert(1)", "ftp://x.example", "a b@shop.example", "https://x.example/" + "a" * 300):
            assert self.code(bad) == "block.contact invalid_value", bad

    def test_reads_the_value_as_node_does(self) -> None:
        """JavaScript's trim and \\s, ASCII-only case folding under /i, and length in UTF-16 units."""
        assert check_options({"block": {"contact": "\ufeffhelp@shop.example\u2028"}}).block.contact == "help@shop.example"  # type: ignore[union-attr]
        assert self.code("HTTPS://shop.example/help") == "ok"
        assert self.code("http\u017f://shop.example") == "block.contact invalid_value"  # a long s is no "s" to JavaScript
        assert self.code("help@shop\u00a0team.example") == "block.contact invalid_value"  # no-break space is white space
        assert self.code("x@" + "\U0001F600" * 147 + ".io") == "ok"  # 299 UTF-16 units
        assert self.code("x@" + "\U0001F600" * 149 + ".io") == "block.contact invalid_value"  # 303 UTF-16 units

    def test_a_typo_points_at_it(self) -> None:
        with pytest.raises(ConfigError) as info:
            check_options({"block": {"contacts": "help@shop.example"}})
        assert (info.value.option, info.value.code) == ("block.contacts", "unknown_option") and "block.contact?" in str(info.value)
        with pytest.raises(ConfigError) as top:
            check_options({"contact": "help@shop.example"})
        assert top.value.code == "unknown_option" and "block.contact?" in str(top.value)

    def test_blocks_with_403_unless_block_status_says_otherwise(self) -> None:
        assert check_options({"block": True}).block.status == 403  # type: ignore[union-attr]
        assert check_options({"block": {"status": 429}}).block.status == 429  # type: ignore[union-attr]


# ---------------------------------------------------------------------------------------------
# In the middleware
# ---------------------------------------------------------------------------------------------

COOKIE = verdict_cookie(KEY, claims=[claim("unauthorized_extraction", "candidate")], visitor=VID)
OPENED: List[Any] = []


@pytest.fixture(autouse=True)
def _close_after() -> Iterator[None]:
    yield
    while OPENED:
        OPENED.pop().close(timeout=1)


def site(environ: Dict[str, Any], start_response: Any) -> Iterable[bytes]:
    start_response("200 OK", [("Content-Type", "text/html")])
    return [b"<html><head></head><body>the real page</body></html>"]


async def asgi_site(scope: Dict[str, Any], receive: Any, send: Any) -> None:
    await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"text/html")]})
    await send({"type": "http.response.body", "body": b"<html><head></head><body>the real page</body></html>"})


def serve(flavor: str, **options: Any) -> Any:
    opts: Dict[str, Any] = dict(key=KEY, collector="http://collector.test", logger=False, flush_interval=3600, transport=FakeTransport())
    opts.update(options)
    mw = invarity.wsgi(site, **opts) if flavor == "wsgi" else invarity.asgi(asgi_site, **opts)
    OPENED.append(mw)
    return mw


def call(flavor: str, mw: Any, headers: Dict[str, str]) -> Any:
    return (call_wsgi if flavor == "wsgi" else call_asgi)(mw, "GET", "/pricing", {"cookie": COOKIE, **headers})


class TestInTheMiddleware:
    @pytest.mark.parametrize("flavor", ["wsgi", "asgi"])
    def test_a_block_names_the_public_host_behind_a_proxy_and_carries_no_retry_after(self, flavor: str) -> None:
        res = call(flavor, serve(flavor, block=True), {"accept": "text/html", "host": "10.0.0.5:3000", "x-forwarded-host": "www.shop.example"})
        assert res.status == 403
        assert res.get("retry-after") is None
        assert (res.get("cache-control"), res.get("content-security-policy"), res.get("x-robots-tag")) == ("no-store", PAGE_CSP, "noindex")
        assert '<p class="host">www.shop.example</p>' in res.text
        assert f"<code>{VID}</code>" in res.text and "the real page" not in res.text and "/_s/sdk.js" not in res.text

    @pytest.mark.parametrize("flavor", ["wsgi", "asgi"])
    def test_a_site_that_keeps_block_status_429_still_gets_its_retry_after(self, flavor: str) -> None:
        res = call(flavor, serve(flavor, block={"status": 429}), {"accept": "application/json"})
        assert (res.status, res.get("retry-after"), res.get("cache-control")) == (429, "120", "no-store")
        assert res.json() == {"error": "This visit was blocked. This site doesn't let automated tools copy it.", "code": "invarity.blocked", "reference": VID}
        assert res.get("content-security-policy") is None and res.get("x-robots-tag") is None  # JSON is no page

    @pytest.mark.parametrize("flavor", ["wsgi", "asgi"])
    def test_the_contact_on_the_page_also_when_respond_falls_back(self, flavor: str) -> None:
        def silent(request: Any, d: invarity.Decision) -> Any:
            return None  # answers nothing: the default answer goes out

        for block in ({"contact": "help@shop.example"}, {"contact": "help@shop.example", "respond": silent}):
            res = call(flavor, serve(flavor, block=block), {"accept": "text/html", "host": "shop.example"})
            assert res.status == 403 and '<p class="host">shop.example</p>' in res.text
            assert 'Send this code to <a href="mailto:help@shop.example">help@shop.example</a>' in res.text

    def test_wsgi_without_a_host_header_the_servers_name(self) -> None:
        """As PEP 3333 rebuilds the URL: SERVER_NAME, and SERVER_PORT unless it is the scheme's default."""
        mw = serve("wsgi", block=True)

        def host(scheme: str, port: str, headers: Optional[Dict[str, str]] = None) -> Optional[str]:
            def server(environ: Dict[str, Any], start_response: Any) -> Iterable[bytes]:
                environ.update(SERVER_NAME="Shop.Example", SERVER_PORT=port)
                return mw(environ, start_response)  # type: ignore[no-any-return]

            res = call_wsgi(server, "GET", "/pricing", {"cookie": COOKIE, "accept": "text/html", **(headers or {})}, scheme=scheme)
            assert res.status == 403
            m = re.search(r'<p class="host">([^<]*)</p>', res.text)
            return m.group(1) if m else None

        assert host("http", "80") == "shop.example"
        assert host("https", "443") == "shop.example"
        assert host("https", "8443") == "shop.example:8443"
        assert host("http", "443") == "shop.example:443"
        assert host("http", "80", {"host": "www.shop.example"}) == "www.shop.example"  # the Host header when there is one
        assert "host" not in request_from_environ(make_environ("GET", "/")).headers  # a fallback, never a header (summaries)

    def test_asgi_uses_the_host_header_only(self) -> None:
        res = call("asgi", serve("asgi", block=True), {"accept": "text/html"})
        assert res.status == 403 and 'class="host"' not in res.text
