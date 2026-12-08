"""
Conformance with the Node implementation: vectors.json holds what Node answers for a fixed set of
inputs (generated from the Node SDK). Every section must match, the
middleware scenarios included. Option names in the vectors are Node's; options.json translates them.
"""
from __future__ import annotations

import json
import os
import re
from typing import Any, Callable, Dict, List, Optional

import pytest

import invarity
import invarity.testing
from invarity import _shared as s
from invarity._config import ConfigError, check_options
from invarity._engine import TagSettings, Verdict, answer_host, browser_headers, csp_nonce, default_answer, render_script_tag
from invarity._shared import CollectSettings as Settings
from helpers import FakeTransport, call_asgi, call_wsgi

HERE = os.path.dirname(__file__)
def _conformance_file(name: str) -> str:
    """The standalone repository carries a copy in tests/testdata; the monorepo keeps the source of truth."""
    local = os.path.join(HERE, "testdata", name)
    return local if os.path.exists(local) else os.path.join(HERE, "..", "..", "conformance", name)


VECTORS_PATH = _conformance_file("vectors.json")
OPTIONS_PATH = _conformance_file("options.json")
if not os.path.exists(VECTORS_PATH):  # an sdist: the vectors live in the repository
    pytest.skip("sdks/conformance/vectors.json not found", allow_module_level=True)
with open(VECTORS_PATH, encoding="utf-8") as f:
    V: Dict[str, Any] = json.load(f)
with open(OPTIONS_PATH, encoding="utf-8") as f:
    OPTIONS_TABLE: Dict[str, Any] = json.load(f)

SECRET = V["secret"]
KEY = V["key"]
SITE = V["site"]
HASH16 = s.keyed_hash(SECRET)
M = V["middleware"]

# ---------------------------------------------------------------------------------------------
# Option names: Node paths (as the vectors use them) to Python paths, through options.json
# ---------------------------------------------------------------------------------------------

NODE_TO_PY: Dict[str, str] = {o["node"]: o["python"] for o in OPTIONS_TABLE["options"]}
PY_TO_NODE: Dict[str, str] = {v: k for k, v in NODE_TO_PY.items()}


def py_path(node_path: str) -> str:
    """A Node option path in Python's names (the longest known prefix translated; unknown keys kept)."""
    parts = node_path.split(".")
    for i in range(len(parts), 0, -1):
        head = ".".join(parts[:i])
        if head in NODE_TO_PY:
            return ".".join([NODE_TO_PY[head]] + parts[i:])
    return node_path


def py_options(node: Dict[str, Any], prefix: str = "") -> Dict[str, Any]:
    """Node invarity() options as Python takes them: names translated, milliseconds (…Ms) to seconds."""
    out: Dict[str, Any] = {}
    for k, v in node.items():
        node_path = f"{prefix}.{k}" if prefix else k
        python = NODE_TO_PY.get(node_path)
        key = python.split(".")[-1] if python else k
        if python and k.endswith("Ms") and not key.endswith("_ms") and isinstance(v, (int, float)) and not isinstance(v, bool):
            v = v / 1000
        if python and isinstance(v, dict):
            v = py_options(v, node_path)
        out[key] = v
    return out


def node_shape(python: Dict[str, Any], prefix: str) -> Dict[str, Any]:
    """The reverse, for output compared with a vector (pace rates)."""
    out: Dict[str, Any] = {}
    for k, v in python.items():
        path = f"{prefix}.{k}"
        node = PY_TO_NODE.get(path)
        key = node.split(".")[-1] if node else k
        out[key] = node_shape(v, path) if isinstance(v, dict) else v
    return out


def _ids(cases: List[Any], field: str) -> List[str]:
    return [str(c.get(field))[:60] for c in cases]


COVERED = set()


def covers(*sections: str) -> Callable[[Any], Any]:
    COVERED.update(sections)
    return lambda fn: fn


# ---------------------------------------------------------------------------------------------
# Pure functions
# ---------------------------------------------------------------------------------------------


@covers("parseSiteKey")
@pytest.mark.parametrize("case", V["parseSiteKey"], ids=_ids(V["parseSiteKey"], "input"))
def test_parse_site_key(case: Dict[str, Any]) -> None:
    got = s.parse_site_key(case["input"])
    assert (got.to_dict() if got else None) == case["out"]


@covers("cookieValue")
@pytest.mark.parametrize("case", V["cookieValue"], ids=_ids(V["cookieValue"], "header"))
def test_cookie_value(case: Dict[str, Any]) -> None:
    assert s.cookie_value(case["header"], case["name"]) == case["out"]


@covers("verdicts")
@pytest.mark.parametrize("case", V["verdicts"], ids=_ids(V["verdicts"], "why"))
def test_verify_verdict(case: Dict[str, Any]) -> None:
    got = s.verify_verdict(SECRET, case["token"], site=case["site"], sid=case["sid"], now=V["now"])
    assert got == case["out"]


def test_sign_verdict_round_trips() -> None:
    payload = {"v": 1, "sid": "x", "site": SITE, "outcome": "review", "claims": [], "exp": V["now"] + 1}
    assert s.verify_verdict(SECRET, s.sign_verdict(SECRET, payload), site=SITE, sid="x", now=V["now"]) == payload


@covers("resolveCollect")
@pytest.mark.parametrize("case", V["resolveCollect"], ids=[json.dumps(c["input"])[:60] for c in V["resolveCollect"]])
def test_resolve_collect(case: Dict[str, Any]) -> None:
    warnings: List[str] = []
    inp = None if case["input"] == "__undefined__" else case["input"]
    got = s.resolve_collect(inp, warnings.append)
    assert got.to_dict() == case["out"]
    assert len(warnings) == case["warnings"], warnings


@covers("skipMatcher")
@pytest.mark.parametrize("case", V["skipMatcher"], ids=[f"{c['patterns']} {c['path']}" for c in V["skipMatcher"]])
def test_skip_matcher(case: Dict[str, Any]) -> None:
    assert s.skip_matcher(case["patterns"])(case["path"]) is case["out"]


@covers("collectAttributes")
@pytest.mark.parametrize("case", V["collectAttributes"])
def test_collect_attributes(case: Dict[str, Any]) -> None:
    assert s.collect_attributes(Settings(**case["settings"])) == case["out"]


@covers("normalizeEndpoint")
@pytest.mark.parametrize("case", V["normalizeEndpoint"], ids=_ids(V["normalizeEndpoint"], "input"))
def test_normalize_endpoint(case: Dict[str, Any]) -> None:
    assert s.normalize_endpoint(case["input"]) == case["out"]


@covers("privateUrl")
@pytest.mark.parametrize("case", V["privateUrl"], ids=_ids(V["privateUrl"], "input"))
def test_private_url(case: Dict[str, Any]) -> None:
    assert s.private_url(case["input"]) == case["out"]


@covers("values")
@pytest.mark.parametrize("case", V["values"], ids=[repr(c["value"])[:40] for c in V["values"]])
def test_values(case: Dict[str, Any]) -> None:
    v = case["value"]
    assert (s.shape_of(v), s.strong_marker(v), s.boundary_of(v)) == (case["shape"], case["strong"], case["boundary"])


@covers("describeExchange")
@pytest.mark.parametrize("case", V["describeExchange"], ids=[c["input"]["url"] for c in V["describeExchange"]])
def test_describe_exchange(case: Dict[str, Any]) -> None:
    assert s.describe_exchange(HASH16, case["input"]) == case["out"]


@covers("isApiLike")
@pytest.mark.parametrize("case", V["isApiLike"], ids=_ids(V["isApiLike"], "url"))
def test_is_api_like(case: Dict[str, Any]) -> None:
    assert s.is_api_like(case["url"], case["contentType"], case["requestBytes"]) is case["out"]


@covers("isSpeculative")
@pytest.mark.parametrize("case", V["isSpeculative"], ids=[json.dumps(c["headers"]) for c in V["isSpeculative"]])
def test_is_speculative(case: Dict[str, Any]) -> None:
    assert s.is_speculative_headers(case["headers"].get) is case["out"]


@covers("toolOf")
@pytest.mark.parametrize("case", V["toolOf"], ids=_ids(V["toolOf"], "ua"))
def test_tool_of(case: Dict[str, Any]) -> None:
    assert s.tool_of(case["ua"]) == case["out"]


@covers("browserIncoherence")
@pytest.mark.parametrize("case", V["browserIncoherence"], ids=[str(i) for i in range(len(V["browserIncoherence"]))])
def test_browser_incoherence(case: Dict[str, Any]) -> None:
    assert s.browser_incoherence(case["input"]) == case["out"]


@covers("watchworthy")
@pytest.mark.parametrize("case", V["watchworthy"], ids=[f"{c['input'].get('userAgent', '')[:20]} {c['input']['path']}" for c in V["watchworthy"]])
def test_watchworthy(case: Dict[str, Any]) -> None:
    assert s.watchworthy(case["input"]) is case["out"]


@covers("paths")
@pytest.mark.parametrize("case", V["paths"], ids=[f"{c['url']} rsc={c['rsc']}" for c in V["paths"]])
def test_paths(case: Dict[str, Any]) -> None:
    assert s.request_kind(case["url"], case["rsc"]) == case["kind"]
    assert s.path_traits(case["url"], case["rsc"]) == case["traits"]


@covers("allowance")
def test_allowance() -> None:
    a = V["allowance"]
    bucket = s.Allowance(a["capacity"], a["perSecond"] / 1000, 50_000)
    assert [bucket.take(step["key"], step["at"]) for step in a["steps"]] == [step["out"] for step in a["steps"]]


@covers("hmac")
def test_hmac() -> None:
    for case in V["hmac"]["hash16"]:
        assert HASH16(case["input"]) == case["out"]
    eng = invarity.wsgi(lambda e, sr: [], key=KEY, collect={"requests": False}, logger=False).engine
    for case in V["hmac"]["visitorHash"]:
        assert eng.visitor_hash(case["address"]) == case["out"]


# ---------------------------------------------------------------------------------------------
# 0.8: addresses, paths, options, flagged, answers, tags, test helpers
# ---------------------------------------------------------------------------------------------


@covers("normalizeIp")
@pytest.mark.parametrize("case", V["normalizeIp"], ids=_ids(V["normalizeIp"], "token"))
def test_normalize_ip(case: Dict[str, Any]) -> None:
    assert s.normalize_ip(case["token"]) == case["out"]


@covers("addressRanges")
def test_address_ranges():
    from invarity import _shared

    r = V["addressRanges"]
    assert list(_shared.CLOUDFLARE_RANGES) == r["cloudflare"]
    assert list(_shared.CLOUDFRONT_RANGES) == r["cloudfront"]
    assert list(_shared.NON_PUBLIC_RANGES) == r["nonPublic"]
    assert list(_shared.PORT_SUFFIXED_HEADERS) == r["portSuffixedHeaders"]


@covers("clientAddress")
@pytest.mark.parametrize("case", V["clientAddress"], ids=_ids(V["clientAddress"], "why"))
def test_client_address(case: Dict[str, Any]) -> None:
    got = s.resolve_client_address(case["peer"], case["headers"].get, case["mode"], case["platform"], case.get("framework"))
    assert got.to_dict() == case["out"]


@covers("canonicalPath")
@pytest.mark.parametrize("case", V["canonicalPath"], ids=_ids(V["canonicalPath"], "target"))
def test_canonical_path(case: Dict[str, Any]) -> None:
    assert s.canonical_path(case["target"]).to_dict() == case["out"]


@covers("pathRules")
@pytest.mark.parametrize("case", V["pathRules"], ids=[f"{c['patterns']} {c['target']}" for c in V["pathRules"]])
def test_path_rules(case: Dict[str, Any]) -> None:
    """either: a protection (require, skip, ignore: protection_matcher, ignoring case); both: an exemption (allow: exact)."""
    p = s.canonical_path(case["target"])
    either = s.matches_either(s.protection_matcher(case["patterns"]), p)
    both = s.matches_both(s.skip_matcher(case["patterns"]), p)
    assert (either, both) == (case["either"], case["both"])


@covers("addressKey")
@pytest.mark.parametrize("case", V["addressKey"], ids=_ids(V["addressKey"], "address"))
def test_address_key(case: Dict[str, Any]) -> None:
    assert s.address_key(case["address"]) == case["out"]


@covers("presentsAsBrowser")
@pytest.mark.parametrize("case", V["presentsAsBrowser"], ids=_ids(V["presentsAsBrowser"], "why"))
def test_presents_as_browser(case: Dict[str, Any]) -> None:
    h = case["headers"]
    got = s.presents_as_browser(
        {
            "userAgent": h.get("user-agent", ""),
            "acceptLanguage": h.get("accept-language"),
            "accept": h.get("accept"),
            "secFetchMode": h.get("sec-fetch-mode"),
            "secFetchDest": h.get("sec-fetch-dest"),
            "secChUa": h.get("sec-ch-ua"),
        }
    )
    assert got is case["out"]
    assert s.presents_as_browser(browser_headers(h.get)) is case["out"]


@covers("configErrors")
@pytest.mark.parametrize("case", V["configErrors"], ids=[json.dumps(c["options"]) for c in V["configErrors"]])
def test_config_errors(case: Dict[str, Any]) -> None:
    options = py_options(case["options"])
    want = case["error"]
    if want is None:
        check_options(options)
        return
    with pytest.raises(ConfigError) as info:
        check_options(options)
    assert {"option": info.value.option, "code": info.value.code} == {"option": py_path(want["option"]), "code": want["code"]}
    # The middleware refuses the same options at startup, before it looks at the key.
    with pytest.raises(ConfigError) as again:
        invarity.wsgi(lambda e, sr: [], logger=False, **options)
    assert (again.value.option, again.value.code) == (info.value.option, info.value.code)


@covers("configValid")
@pytest.mark.parametrize("case", V["configValid"], ids=[json.dumps(c["options"]) for c in V["configValid"]])
def test_config_valid(case: Dict[str, Any]) -> None:
    o = check_options(py_options(case["options"]))
    b = o.block
    pace = node_shape({name: rate._asdict() for name, rate in b.pace._asdict().items()}, "block.pace") if b is not None and b.pace is not None else None
    got = {
        "blocking": b is not None,
        "dryRun": sorted(b.dry_run) if b is not None else [],
        "minStage": b.min_stage if b is not None else None,
        "status": b.status if b is not None else None,
        "contact": b.contact if b is not None else None,
        "pace": pace,
        "cookieDomain": o.cookie_domain,
        "clientIp": "custom" if callable(o.client_ip) else o.client_ip,
    }
    assert got == case["out"]


@covers("flagged")
@pytest.mark.parametrize("case", V["flagged"], ids=[f"{c.get('labels')} {c.get('minStage')} {len(c['claims'])}" for c in V["flagged"]])
def test_flagged(case: Dict[str, Any]) -> None:
    v = Verdict(sid="s", site=SITE, outcome="review", claims=case["claims"], exp=V["now"])
    assert v.flagged(case.get("labels"), case.get("minStage", "candidate")) is case["out"]


@covers("answers")
@pytest.mark.parametrize("case", V["answers"], ids=[f"{c['reason']} html={c['html']} {json.dumps(c['ctx'])}"[:90] for c in V["answers"]])
def test_answers(case: Dict[str, Any]) -> None:
    a = default_answer(case["reason"], case["html"], case["ctx"])
    got = {"contentType": a.content_type, "body": a.body}
    if a.csp is not None:  # pages only
        got["csp"] = a.csp
    assert got == case["out"]


@covers("answerHost")
@pytest.mark.parametrize("case", V["answerHost"], ids=[json.dumps(c["headers"])[:60] for c in V["answerHost"]])
def test_answer_host(case: Dict[str, Any]) -> None:
    assert answer_host(case["headers"].get) == case["out"]


@covers("cspNonce")
@pytest.mark.parametrize("case", V["cspNonce"], ids=_ids(V["cspNonce"], "csp"))
def test_csp_nonce(case: Dict[str, Any]) -> None:
    assert csp_nonce(case["csp"]) == case["out"]


@covers("renderScriptTag")
@pytest.mark.parametrize("case", V["renderScriptTag"], ids=[json.dumps(c["collect"]) for c in V["renderScriptTag"]])
def test_render_script_tag(case: Dict[str, Any]) -> None:
    settings = TagSettings(SITE, s.resolve_collect(case["collect"]), case.get("fresh"), case.get("cookieDomain"))
    assert render_script_tag(settings, case.get("nonce")) == case["out"]


@covers("testCookie")
@pytest.mark.parametrize("case", V["testCookie"], ids=_ids(V["testCookie"], "sid"))
def test_test_cookie(case: Dict[str, Any]) -> None:
    claims = [invarity.testing.claim(c["label"], c["stage"], c["rule"]) for c in case["claims"]]
    visitor = case.get("visitor")
    assert invarity.testing.verdict_cookie(KEY, claims=claims, sid=case["sid"], issued_at=case["issuedAt"], visitor=visitor) == case["out"]
    # Claims given as dicts make the same bytes.
    assert invarity.testing.verdict_cookie(KEY, claims=case["claims"], sid=case["sid"], issued_at=case["issuedAt"], visitor=visitor) == case["out"]


# ---------------------------------------------------------------------------------------------
# The middleware, end to end (in-process)
# ---------------------------------------------------------------------------------------------

TAG_RE = re.compile(r"<script[^>]*></script>")
BASE: Dict[str, Any] = dict(key=KEY, collector="http://collector.test", flush_interval=3600, logger=False)


def _page_app(status: int, content_type: str, chunks: List[str]) -> Any:
    data = [c.encode("utf-8") for c in chunks]

    def app(environ: Dict[str, Any], start_response: Any) -> Any:
        start_response(f"{status} X", [("Content-Type", content_type), ("Content-Length", str(sum(len(d) for d in data)))])
        return iter(data)

    return app


def _asgi_page_app(status: int, content_type: str, chunks: List[str]) -> Any:
    data = [c.encode("utf-8") for c in chunks]

    async def app(scope: Dict[str, Any], receive: Any, send: Any) -> None:
        await send({"type": "http.response.start", "status": status, "headers": [(b"content-type", content_type.encode()), (b"content-length", str(sum(len(d) for d in data)).encode())]})
        for i, d in enumerate(data):
            await send({"type": "http.response.body", "body": d, "more_body": i < len(data) - 1})

    return app


@covers("middleware.scriptTags")
@pytest.mark.parametrize("flavor", ["wsgi", "asgi"])
@pytest.mark.parametrize("case", M["scriptTags"], ids=[json.dumps(c["options"]) for c in M["scriptTags"]])
def test_script_tags(case: Dict[str, Any], flavor: str) -> None:
    page = ["<html><head></head><body></body></html>"]
    opts = dict(BASE, transport=FakeTransport(), **py_options(case["options"]))
    if flavor == "wsgi":
        mw = invarity.wsgi(_page_app(200, "text/html", page), **opts)
        res = call_wsgi(mw, "GET", "/", {"accept": "text/html"})
    else:
        mw = invarity.asgi(_asgi_page_app(200, "text/html", page), **opts)
        res = call_asgi(mw, "GET", "/", {"accept": "text/html"})
    m = TAG_RE.search(res.text)
    assert (m.group(0) if m else "") == case["tag"]
    assert mw.script_tag() == case["tag"]


@covers("middleware.inject")
@pytest.mark.parametrize("flavor", ["wsgi", "asgi"])
@pytest.mark.parametrize("case", M["inject"], ids=[c["why"] for c in M["inject"]])
def test_injection(case: Dict[str, Any], flavor: str) -> None:
    opts = dict(BASE, transport=FakeTransport())
    if flavor == "wsgi":
        res = call_wsgi(invarity.wsgi(_page_app(case["status"], case["contentType"], case["chunks"]), **opts), "GET", "/page", {"accept": "text/html"})
    else:
        res = call_asgi(invarity.asgi(_asgi_page_app(case["status"], case["contentType"], case["chunks"]), **opts), "GET", "/page", {"accept": "text/html"})
    assert res.status == case["status"]
    assert res.text == case["out"]
    assert res.get("content-length") == case["contentLength"]


def _proxy(flavor: str, collect: Any = None) -> Dict[str, Any]:
    transport = FakeTransport()
    opts: Dict[str, Any] = dict(BASE, transport=transport)
    if collect:
        opts["collect"] = collect
    r = M["proxy"]["request"]

    def never(*a: Any) -> Any:
        raise AssertionError("the app never sees /_s/*")

    if flavor == "wsgi":
        res = call_wsgi(invarity.wsgi(never, **opts), r["method"], r["path"], r["headers"])
    else:
        res = call_asgi(invarity.asgi(never, **opts), r["method"], r["path"], r["headers"])
    call = next(c for c in transport.calls if "/_s/sdk.js" in c["url"])
    return {"res": res, "call": call}


@covers("middleware.proxy")
@pytest.mark.parametrize("flavor", ["wsgi", "asgi"])
def test_proxy(flavor: str) -> None:
    got = _proxy(flavor)
    assert got["call"]["url"] == M["proxy"]["upstreamUrl"]
    assert got["call"]["headers"] == M["proxy"]["upstreamHeaders"]
    res, want = got["res"], M["proxy"]["response"]
    assert res.status == want["status"]
    assert res.text == want["body"]
    assert res.get("content-type") == want["headers"]["content-type"]
    assert res.get("x-collector") == want["headers"]["x-collector"]
    assert res.get_all("set-cookie") == want["headers"]["set-cookie"]


@covers("middleware.proxyAddressesOff")
@pytest.mark.parametrize("flavor", ["wsgi", "asgi"])
def test_proxy_addresses_off(flavor: str) -> None:
    got = _proxy(flavor, {"addresses": "off"})
    assert got["call"]["headers"] == M["proxyAddressesOff"]["upstreamHeaders"]


def _strip(event: Dict[str, Any]) -> Dict[str, Any]:
    e = {k: v for k, v in event.items() if k != "at"}
    e["client"] = {k: v for k, v in e["client"].items() if k not in ("order", "httpVersion")}
    return e


@covers("middleware.summaries")
@pytest.mark.parametrize("flavor", ["wsgi", "asgi"])
@pytest.mark.parametrize("mode,collect", [("masked", None), ("hashed", {"pages": "hashed"}), ("off", {"pages": "off", "addresses": "off"})])
def test_summaries(mode: str, collect: Any, flavor: str) -> None:
    summaries = M["summaries"]
    requests = summaries["requests"]
    transport = FakeTransport()
    opts: Dict[str, Any] = dict(BASE, transport=transport, ignore=["/healthz"])
    if collect:
        opts["collect"] = collect

    def find(path: str) -> Dict[str, Any]:
        return next(r for r in requests if r["path"].split("?")[0] == path)

    def wsgi_app(environ: Dict[str, Any], start_response: Any) -> Any:
        r = find(environ["PATH_INFO"])
        start_response(f"{r['status']} X", [("Content-Type", r["contentType"])])
        return [r["body"].encode("utf-8")]

    async def asgi_app(scope: Dict[str, Any], receive: Any, send: Any) -> None:
        r = find(scope["path"])
        await send({"type": "http.response.start", "status": r["status"], "headers": [(b"content-type", r["contentType"].encode())]})
        await send({"type": "http.response.body", "body": r["body"].encode("utf-8")})

    mw = invarity.wsgi(wsgi_app, **opts) if flavor == "wsgi" else invarity.asgi(asgi_app, **opts)
    for r in requests:  # from the 127.0.0.1 peer, as in the vectors
        if flavor == "wsgi":
            call_wsgi(mw, r["method"], r["path"], r["headers"])
        else:
            call_asgi(mw, r["method"], r["path"], r["headers"])
    mw.flush()
    want = summaries[mode]
    posts = [c for c in transport.calls if c["url"].endswith("/_s/v1/server")]
    assert len(posts) == 1
    assert posts[0]["url"] == want["url"]
    assert posts[0]["headers"]["authorization"] == want["authorization"]
    batch = json.loads(posts[0]["body"].decode("utf-8"))
    assert batch["site"] == want["batch"]["site"]
    assert batch["collect"] == want["batch"]["collect"]
    assert [_strip(e) for e in batch["events"]] == [_strip(e) for e in want["batch"]["events"]]
    for e in batch["events"]:
        assert isinstance(e["at"], int) and isinstance(e["client"]["order"], list) and e["client"]["httpVersion"] == "1.1"
    mw.close()


@covers("middleware.scenarios")
@pytest.mark.parametrize("flavor", ["wsgi", "asgi"])
@pytest.mark.parametrize("scenario", M["scenarios"], ids=[sc["why"][:70] for sc in M["scenarios"]])
def test_scenarios(scenario: Dict[str, Any], flavor: str) -> None:
    """Each step through the middleware from the scenario's peer; the app reports that it ran and any dry-run decision."""
    current: Dict[str, Any] = {}

    def headers_for(decision: Optional[invarity.Decision]) -> List[Any]:
        a = current["app"]
        h = [("x-app", "ran"), ("content-type", a["contentType"])]
        if decision is not None:
            h.append(("x-decision", f"{decision.reason}:{'true' if decision.dry_run else 'false'}"))
        return h

    def wsgi_app(environ: Dict[str, Any], start_response: Any) -> Any:
        start_response(f"{current['app']['status']} X", headers_for(invarity.decision(environ)))
        return [current["app"]["body"].encode("utf-8")]

    async def asgi_app(scope: Dict[str, Any], receive: Any, send: Any) -> None:
        h = headers_for(invarity.decision(scope))
        await send({"type": "http.response.start", "status": current["app"]["status"], "headers": [(n.encode(), v.encode()) for n, v in h]})
        await send({"type": "http.response.body", "body": current["app"]["body"].encode("utf-8")})

    opts = dict(BASE, transport=FakeTransport(), **py_options(scenario["options"]))
    mw = invarity.wsgi(wsgi_app, **opts) if flavor == "wsgi" else invarity.asgi(asgi_app, **opts)
    got = []
    for step in scenario["steps"]:
        current["app"] = step["app"]
        method, path, headers = step.get("method", "GET"), step["path"], step.get("headers", {})
        if flavor == "wsgi":
            res = call_wsgi(mw, method, path, headers, remote=scenario["peer"])
        else:
            res = call_asgi(mw, method, path, headers, client=(scenario["peer"], 50000))
        code = None
        if "application/json" in (res.get("content-type") or "") and res.get("x-app") is None:
            try:
                code = json.loads(res.body).get("code")
            except ValueError:
                code = None
        xd = res.get("x-decision")
        got.append(
            {
                "status": res.status,
                "appRan": res.get("x-app") == "ran",
                "retryAfter": res.get("retry-after"),
                "code": code,
                "decision": {"reason": xd.split(":")[0], "dryRun": xd.split(":")[1] == "true"} if xd else None,
            }
        )
    mw.close()
    assert got == scenario["expect"]


# ---------------------------------------------------------------------------------------------
# 0.9: the visitor on verdicts, webhook signatures, the visitors API's requests
# ---------------------------------------------------------------------------------------------


@covers("verdictVisitor")
@pytest.mark.parametrize("case", V["verdictVisitor"], ids=_ids(V["verdictVisitor"], "visitor"))
def test_verdict_visitor(case: Dict[str, Any]) -> None:
    cookie = case["cookie"]
    p = s.verify_verdict(SECRET, s.cookie_value(cookie, "_sv"), site=SITE, sid=s.cookie_value(cookie, "_s"), now=case["now"])
    assert p is not None
    assert Verdict.from_payload(p).visitor == case["visitor"]


@covers("pushedVisitor")
@pytest.mark.parametrize("flavor", ["wsgi", "asgi"])
@pytest.mark.parametrize("case", V["pushedVisitor"], ids=[c["cookie"] for c in V["pushedVisitor"]])
def test_pushed_visitor(case: Dict[str, Any], flavor: str) -> None:
    """The collector answers a batch of summaries with ``reply``; the next request from that session carries its visitor."""
    seen: List[Optional[invarity.Verdict]] = []

    def wsgi_app(environ: Dict[str, Any], start_response: Any) -> Any:
        seen.append(invarity.verdict(environ))
        start_response("200 OK", [("content-type", "application/json")])
        return [b"{}"]

    async def asgi_app(scope: Dict[str, Any], receive: Any, send: Any) -> None:
        seen.append(invarity.verdict(scope))
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json")]})
        await send({"type": "http.response.body", "body": b"{}"})

    transport = FakeTransport(server_reply=case["reply"])
    opts = dict(BASE, transport=transport)
    mw = invarity.wsgi(wsgi_app, **opts) if flavor == "wsgi" else invarity.asgi(asgi_app, **opts)
    call = call_wsgi if flavor == "wsgi" else call_asgi
    call(mw, "GET", "/api/x", {"cookie": case["cookie"]})  # summarized...
    mw.flush()  # ...and the collector's reply to that batch absorbed
    call(mw, "GET", "/api/x", {"cookie": case["cookie"]})
    mw.close()
    assert transport.batches()
    pushed = seen[-1]
    assert pushed is not None and pushed.source == "server"
    assert pushed.visitor == case["visitor"]


WH = V["webhookSignature"]


@covers("webhookSignature")
@pytest.mark.parametrize("as_bytes", [False, True], ids=["str", "bytes"])
@pytest.mark.parametrize("case", WH["cases"], ids=_ids(WH["cases"], "name"))
def test_webhook_signature(case: Dict[str, Any], as_bytes: bool, monkeypatch: Any) -> None:
    monkeypatch.delenv("INVARITY_WEBHOOK_SECRET", raising=False)  # a null secret is a missing one
    options: Dict[str, Any] = {"now": case["now"]}
    if "tolerance" in case:
        options["tolerance"] = case["tolerance"]
    payload = case["payload"].encode("utf-8") if as_bytes else case["payload"]
    try:
        event = invarity.verify_webhook(payload, case["header"], case["secret"], **options)
        got: Dict[str, Any] = {"ok": True, "id": event["id"]}
    except invarity.WebhookError as e:
        got = {"ok": False, "code": e.code}
    assert got == case["out"]


def test_sign_webhook_makes_the_vector_headers() -> None:
    valid, rotation = WH["cases"][0], WH["cases"][1]
    t = int(valid["header"].split(",")[0][2:])
    assert invarity.testing.sign_webhook(WH["secret"], valid["payload"], timestamp=t) == valid["header"]
    assert invarity.testing.sign_webhook([WH["secret"], WH["previous"]], rotation["payload"], t) == rotation["header"]


@covers("apiRequests")
@pytest.mark.parametrize("case", V["apiRequests"], ids=[f"{c['call']} {json.dumps(c['args'])}" for c in V["apiRequests"]])
def test_api_requests(case: Dict[str, Any]) -> None:
    seen: List[Dict[str, Any]] = []

    def transport(method: str, url: str, headers: Dict[str, str], body: Optional[bytes]) -> Any:
        authorization = next((v for k, v in headers.items() if k.lower() == "authorization"), None)
        seen.append({"method": method, "url": url, "authorization": authorization, "body": body})
        reply = {"visitor": {"id": case["args"].get("id"), "caught": False}} if case["call"] == "visitor" else {"events": [], "next": None, "hasMore": False}
        return 200, [("content-type", "application/json")], json.dumps(reply).encode()

    client = invarity.Client(key=KEY, collector=case["collector"], transport=transport)
    try:
        if case["call"] == "visitor":
            client.visitor(case["args"]["id"])
        else:
            client.events(**case["args"])
        got: Dict[str, Any] = {"request": {"url": seen[0]["url"], "authorization": seen[0]["authorization"]} if seen else None}
    except invarity.ApiError as e:
        got = {"request": seen[0] if seen else None, "error": e.status}
    assert got == case["out"]
    assert all(c["method"] == "GET" and c["body"] is None for c in seen)


def test_every_section_is_covered() -> None:
    """A section added to vectors.json fails here until this file checks it."""
    meta = {"generatedBy", "site", "secret", "key", "now", "middleware"}
    sections = {k for k in V if k not in meta} | {f"middleware.{k}" for k in M}
    assert sections - COVERED == set()
