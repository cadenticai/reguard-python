"""
The framework-neutral middleware engine: everything invarity() does in Node (packages/node/src/index.ts
and core.ts), minus the HTTP plumbing, which lives in _wsgi.py, _asgi.py and django.py.

Per request, ``Engine.handle`` decides in the same order as the Node middleware: the visitor's address
is resolved, summaries are set up, source maps are refused, ``allow`` is checked, pace is checked
before the app runs, the tag injector is armed, the verdict is verified (and merged with claims the
collector pushed back), then flagged and require are decided. Responses flow through a
``RequestContext`` (``start`` with the status and headers, ``body`` per chunk, ``end``, ``finish``)
which strips SourceMap headers, adds the tag (with the page's CSP nonce), counts pace and opens
require grace for pages actually served, and queues the summary once the response is done.

Nothing here raises into the host app: errors go to ``on_error`` and the log, and the request passes.
"""
from __future__ import annotations

import atexit
import hashlib
import hmac
import http.client
import inspect
import json
import os
import re
import socket
import ssl
import threading
import time
import weakref
from dataclasses import dataclass
from http import HTTPStatus
from typing import TYPE_CHECKING, Any, Callable, Dict, List, Literal, Mapping, NamedTuple, Optional, Sequence, Tuple, TypedDict, Union

from . import _health
from ._config import BLOCK_REASONS, BlockConfig, ConfigError, Label, Reason, Stage, Transport, check_options
from ._health import Health, Log, describe
from ._shared import (
    _JS_DOT,
    _S,
    BENIGN_TOOL_FAMILIES,
    MAX_VERDICT_SIGNATURES,
    SESSION_COOKIE,
    SITE_TAG_HEADER,
    VERDICT_COOKIE,
    VISITOR_HEADER,
    Allowance,
    CanonicalPath,
    CollectSettings,
    ResolvedAddress,
    _unb64url,
    address_key,
    b64url,
    canonical_path,
    collect_attributes,
    collect_report,
    cookie_value,
    describe_exchange,
    detect_platform,
    is_api_like,
    is_public_ip,
    is_reserved_header,
    is_source_map_path,
    is_speculative_headers,
    is_visitor_id,
    js_trim,
    keyed_hash,
    matches_both,
    matches_either,
    normalize_ip,
    now_ms,
    parse_site_key,
    path_traits,
    presents_as_browser,
    private_url,
    protection_matcher,
    request_kind,
    resolve_client_address,
    skip_matcher,
    tool_of,
    utf8,
    verify_verdict,
    watchworthy,
)

if TYPE_CHECKING:
    from ._api import Client

DEFAULT_COLLECTOR = "https://api.invarity.io"
PREFIX = "/_s"
VERDICT_TTL_MS = 10 * 60_000
SCAN_LIMIT = 64 * 1024
BODY_CAPTURE_LIMIT = 64 * 1024
PROXY_BODY_LIMIT = 1024 * 1024
MAX_QUEUE = 5000
BATCH = 500
PUSHED_TTL_MS = 10 * 60_000
MAP_CAP = 50_000
EXIT_BUDGET = 2.0  # seconds the exit hook may spend sending what's queued, for every middleware together

STAGE_RANK = {"candidate": 0, "alert": 1, "enforce": 2}

VerdictSource = Literal["browser", "server", "both"]
PaceKind = Literal["document", "api", "notfound"]
HealthState = Literal["ok", "failing", "rejected", "paused"]
Answer = Tuple[int, List[Tuple[str, str]], bytes]

# Never passed to Invarity: connection-level headers, and the visitor's credentials for your site.
# Accept-Encoding goes only through the built-in transport, which hands the answer over as it came
# (see Engine.proxy).
NOT_FORWARDED = frozenset(
    [
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "host",
        "content-length",
        "expect",
        "accept-encoding",
        "cookie",
        "authorization",
    ]
)
# Dropped from Invarity's answers on /_s/*: Set-Cookie is passed on separately (every one of them), the
# length is counted again, and Date and Server are your server's to send (Werkzeug, uvicorn, gunicorn
# add their own: passed on, they went out twice). WSGI servers also refuse hop-by-hop headers from the app.
STRIP_FROM_RESPONSE = frozenset(
    ["content-length", "transfer-encoding", "connection", "keep-alive", "set-cookie", "proxy-authenticate", "proxy-authorization", "te", "trailer", "trailers", "upgrade", "date", "server"]
)
# Headers that carry the visitor's address or where it is: never passed to Invarity.
ADDRESS_HEADER = re.compile(
    r"^(?:x-forwarded-for|forwarded|x-real-ip|x-original-forwarded-for|x-envoy-external-address|x-nf-client-connection-ip|x-vercel-forwarded-for|x-vercel-proxied-for|fly-client-ip)\Z"
    r"|client-?ip|connecting-ip|^cf-ip|^cf-(?:region|metro|postal|timezone)|^x-vercel-ip-|^cloudfront-viewer-|^x-appengine-(?:user-ip|city|country|region)"
)
_SID = re.compile(r"[\w-]{1,64}", re.ASCII)
_HTML = re.compile("^" + _S + "*text/html", re.I)
_UTF16 = re.compile("charset" + _S + "*=" + _S + '*"?utf-16', re.I)
_TEXT_HTML = re.compile(r"text/html", re.I)
_HEAD_CLOSE = re.compile(r"</head[\t\n\f\r >]")
_HEAD_OPEN = re.compile("<head(?:" + _S + "[^>]*)?>", re.I)
_LOOPBACK = ("localhost", "127.0.0.1", "[::1]")
_PORT = re.compile(r":\d+\Z", re.ASCII)
_BAD_HEADER_VALUE = re.compile(r"[\r\n\x00]|[^\x00-\xff]")
_SITE_UNSAFE = re.compile(r"[^\w.-]", re.ASCII)
_NONCE = re.compile(r"[A-Za-z0-9+/=_-]{1,200}")
_NONCE_SOURCE = re.compile(r"'nonce-([A-Za-z0-9+/=_-]+)'")
_WS_RUN = re.compile(_S + "+")
_SPECIAL_PORTS = {"http": 80, "https": 443, "ws": 80, "wss": 443, "ftp": 21}
_TRUTHY = re.compile(r"1|true|yes", re.I)
_QUOTED_KEY = re.compile("[\"']" + _JS_DOT + "*[\"']")
# Characters a request path can't carry as they are (http.client refuses them; fetch encodes them).
_URL_UNSAFE = re.compile(r'[^\x21-\x7e]|["<>`{}]')


def status_line(status: int) -> str:
    try:
        return f"{status} {HTTPStatus(status).phrase}"
    except ValueError:
        return f"{status} Unknown"


def collector_base(collector: Optional[str]) -> str:
    """The collector's base URL without a trailing slash or `/_s`."""
    c = collector or DEFAULT_COLLECTOR
    c = re.sub(r"/+\Z", "", c)
    return re.sub(r"/_s\Z", "", c)


def env_value(name: str, env: Optional[Mapping[str, str]] = None) -> Optional[str]:
    """
    An environment variable. INVARITY_* falls back to its name before 0.15 (REGUARD_*) when it is unset
    or empty, so a server set up before the rename keeps working.
    """
    e = os.environ if env is None else env
    value = e.get(name)
    if value or not name.startswith("INVARITY_"):
        return value
    return e.get("REGUARD_" + name[len("INVARITY_") :]) or value


def is_invarity_path(path: str) -> bool:
    """Invarity's own paths (the script and its reports) are never blocked."""
    return path == PREFIX or path.startswith(PREFIX + "/")


def wants_page(get: Callable[[str], Optional[str]]) -> bool:
    """A page load gets the short HTML page; anything else (API calls, assets) gets JSON."""
    return get("sec-fetch-dest") == "document" or bool(_TEXT_HTML.search(get("accept") or ""))


def is_preflight(method: str, get: Callable[[str], Optional[str]]) -> bool:
    """A CORS preflight: never carries cookies, so ``require`` can't judge it (and never needs to)."""
    return method == "OPTIONS" and bool(get("access-control-request-method"))


def browser_headers(get: Callable[[str], Optional[str]]) -> Dict[str, Any]:
    """The headers that say whether a request presents as a person's browser (see presents_as_browser)."""
    return {
        "userAgent": get("user-agent") or "",
        "acceptLanguage": get("accept-language"),
        "accept": get("accept"),
        "secFetchMode": get("sec-fetch-mode"),
        "secFetchDest": get("sec-fetch-dest"),
        "secChUa": get("sec-ch-ua"),
    }


def key_fingerprint(secret: str) -> str:
    """A short public fingerprint of a key's secret: safe to log and to compare with the dashboard."""
    # The label is the one from before 0.15 (when Invarity was Reguard): a key keeps its fingerprint.
    return b64url(hashlib.sha256(utf8(f"reguard-key:{secret}")).digest())[:8]


def referer_origin(v: str) -> Optional[str]:
    """A Referer cut to its origin: the page's own address never leaves your server."""
    try:
        s = v.strip("\x00\x01\x02\x03\x04\x05\x06\x07\x08\t\n\x0b\x0c\r\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f ")
        s = s.replace("\t", "").replace("\n", "").replace("\r", "")
        from urllib.parse import urlsplit

        u = urlsplit(s.replace("\\", "/") if re.match(r"(?i)(?:https?|wss?|ftp):", s) else s)
        scheme = u.scheme.lower()
        if scheme not in _SPECIAL_PORTS or not u.hostname:
            return None
        host = u.hostname.lower()
        try:
            host = host.encode("idna").decode("ascii") if any(ord(c) > 127 for c in host) else host
        except Exception:
            return None
        if ":" in host:
            host = f"[{host}]"
        port = u.port
        netloc = host if port is None or port == _SPECIAL_PORTS[scheme] else f"{host}:{port}"
        return f"{scheme}://{netloc}/"
    except Exception:
        return None


# ---------------------------------------------------------------------------------------------
# Verdicts and decisions
# ---------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Claim:
    """One claim in a verdict: the rule, its label, and its stage (candidate, alert or enforce)."""

    rule: str
    label: Label
    stage: Stage

    def to_dict(self) -> Dict[str, str]:
        return {"rule": self.rule, "label": self.label, "stage": self.stage}


def _claim(c: Any) -> Claim:
    if isinstance(c, Claim):
        return c
    return Claim(str(c.get("rule")), str(c.get("label")), str(c.get("stage")))  # type: ignore[arg-type]


@dataclass(frozen=True)
class Verdict:
    """
    What Invarity concluded about the visitor, verified with your site key. ``source`` says where the
    claims came from: the visitor's browser (a signed cookie), your server's summaries (claims the
    collector pushed back), or both. ``visitor`` is the visitor's id (``vis_…``; collector 0.9+, None
    from older ones): stable across its page loads and signed by Invarity. Look it up with
    ``invarity.Client().visitor(id)``, or match it to webhook events.
    """

    sid: str
    site: str
    outcome: str
    claims: Tuple[Claim, ...]
    exp: int
    v: int = 1
    source: VerdictSource = "browser"
    visitor: Optional[str] = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "claims", tuple(_claim(c) for c in self.claims))

    @classmethod
    def from_payload(cls, p: Mapping[str, Any], source: VerdictSource = "browser") -> "Verdict":
        claims = tuple(_claim(c) for c in (p.get("claims") or []) if isinstance(c, Mapping))
        vid = p.get("vid")
        return cls(sid=p.get("sid"), site=p.get("site"), outcome=p.get("outcome"), claims=claims, exp=p.get("exp"), v=p.get("v", 1), source=source, visitor=vid if is_visitor_id(vid) else None)  # type: ignore[arg-type]

    def flagged(self, labels: Union[Sequence[str], str, None] = None, min_stage: str = "candidate") -> bool:
        """
        Whether there is a claim for one of ``labels`` (a list, one label, or None/empty for any) at
        ``min_stage`` or above (default "candidate", i.e. including rules still on trial).
        """
        want = [labels] if isinstance(labels, str) else (list(labels) if labels else None)
        rank = STAGE_RANK.get(min_stage, 0)
        return any(STAGE_RANK.get(c.stage, -1) >= rank and (want is None or c.label in want) for c in self.claims)

    def to_dict(self) -> Dict[str, Any]:
        return {"v": self.v, "sid": self.sid, "site": self.site, "outcome": self.outcome, "claims": [c.to_dict() for c in self.claims], "exp": self.exp, "source": self.source, "visitor": self.visitor}


@dataclass(frozen=True)
class Decision:
    """
    Why Invarity answered for the app (or, in a dry run, would have). ``status`` and ``retry_after``
    are what it answers (or would answer) with (a Retry-After header goes only with 429 or 503);
    ``path`` is the decoded request path and ``client_ip`` the visitor's address as resolved (see
    ``client_ip``).
    """

    reason: Reason
    dry_run: bool
    status: int
    retry_after: int
    claims: Tuple[Claim, ...]
    verdict: Optional[Verdict]
    path: str
    client_ip: str
    pace: Optional[PaceKind] = None


def merge_verdicts(browser: Optional[Verdict], pushed: Optional[Verdict]) -> Optional[Verdict]:
    """
    A browser verdict with claims the collector pushed to your server added (deduplicated by rule,
    label and stage). The visitor is the browser verdict's, else the pushed one's.
    """
    if pushed is None:
        return browser
    if browser is None:
        return Verdict(pushed.sid, pushed.site, pushed.outcome, pushed.claims, pushed.exp, pushed.v, "server", pushed.visitor)
    seen = {(c.rule, c.label, c.stage) for c in browser.claims}
    claims = browser.claims + tuple(c for c in pushed.claims if (c.rule, c.label, c.stage) not in seen)
    outcome = "review" if claims and browser.outcome == "insufficient_evidence" else browser.outcome
    visitor = browser.visitor if browser.visitor is not None else pushed.visitor
    return Verdict(browser.sid, browser.site, outcome, claims, browser.exp, browser.v, "both", visitor)


def pushed_verdict(sid: str, site: str, claims: Sequence[Any], now: Optional[float] = None, vid: Optional[str] = None) -> Verdict:
    """Claims the collector sent back to the site's server (no token: they arrived over its authenticated channel)."""
    t = now_ms() if now is None else now
    return Verdict(sid, site, "review" if claims else "insufficient_evidence", tuple(_claim(c) for c in claims), int(t + 60_000), 1, "server", vid or None)


def verdict_age_ms(v: Verdict, now: Optional[float] = None) -> float:
    """How long ago the collector issued a verified verdict."""
    return (now_ms() if now is None else now) - (v.exp - VERDICT_TTL_MS)


def looks_current(site: str, cookie_header: Optional[str], now: Optional[float] = None) -> bool:
    """
    Whether a verdict cookie that didn't verify looks current (right site, this session, not expired):
    then its signature is what failed, which means a wrong or rotated key, not a stale cookie.
    """
    token = cookie_value(cookie_header, VERDICT_COOKIE)
    parts = token.split(".") if token is not None else []
    if not 3 <= len(parts) <= 2 + MAX_VERDICT_SIGNATURES or parts[0] != "v1":
        return False
    try:
        p = json.loads(_unb64url(parts[1]).decode("latin-1"))
        if not isinstance(p, dict):
            return False
        exp = p.get("exp")
        sid = cookie_value(cookie_header, SESSION_COOKIE)
        same_session = ("sid" not in p) if sid is None else p.get("sid") == sid
        t = now_ms() if now is None else now
        return p.get("site") == site and isinstance(exp, (int, float)) and not isinstance(exp, bool) and exp > t and same_session
    except Exception:
        return False


# ---------------------------------------------------------------------------------------------
# The answers Invarity gives in the app's place
# ---------------------------------------------------------------------------------------------


ANSWER_CODES: Dict[str, str] = {"flagged": "invarity.blocked", "flagged_server": "invarity.blocked", "require": "invarity.require", "pace": "invarity.pace"}
RETRY_AFTER: Dict[str, int] = {"flagged": 120, "flagged_server": 120, "require": 5, "pace": 2}


def sends_retry_after(status: int) -> bool:
    """Retry-After only goes with a status that means "come back later" (429, 503); a block (403) has none."""
    return status in (429, 503)


class AnswerContext(TypedDict, total=False):
    """What the default answer can say beyond the reason. Everything is optional; anything unusable is left out."""

    host: Optional[str]
    """The host the visitor asked for (the request's Host), shown at the top of the page."""
    visitor: Optional[str]
    """The visitor's id, from the verdict: the reference a person sends the site's team, who find it in the dashboard."""
    contact: Optional[str]
    """block.contact: an email address or an http(s) link for a person blocked by mistake."""


class DefaultAnswer(NamedTuple):
    """The default answer: its content type and body, and for a page its own Content-Security-Policy."""

    content_type: str
    body: str
    csp: Optional[str] = None


# The page's one style block. Its Content-Security-Policy allows exactly this block (by hash) and
# nothing else, so the page looks the same under any site's CSP, and it reads fine unstyled.
PAGE_STYLE = ':root{--bg:#fff;--ink:#0d1117;--mute:#59616e;--line:#e6e9ee;--chip:#f4f6f8}@media (prefers-color-scheme:dark){:root{--bg:#0c0e12;--ink:#eef1f5;--mute:#9aa3b0;--line:#262b33;--chip:#161a20}}*{box-sizing:border-box}html{background:var(--bg)}body{margin:0;min-height:100vh;display:grid;place-items:center;padding:40px 22px;color:var(--ink);font:16px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;-webkit-font-smoothing:antialiased}main{width:100%;max-width:31rem}.host{margin:0 0 22px;font:500 13px/1 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;color:var(--mute)}h1{margin:0;font-size:clamp(1.625rem,4.5vw,2rem);line-height:1.15;letter-spacing:-.02em;font-weight:650;text-wrap:balance}p{margin:12px 0 0;color:var(--mute)}a{color:var(--ink);text-underline-offset:3px}.who{margin-top:28px;padding-top:24px;border-top:1px solid var(--line)}.ref{display:flex;flex-wrap:wrap;align-items:center;gap:8px 12px;margin-top:14px;font-size:14px}code{padding:7px 11px;border:1px solid var(--line);border-radius:8px;background:var(--chip);font:600 14px/1 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;letter-spacing:.02em;color:var(--ink);overflow-wrap:anywhere;-webkit-user-select:all;user-select:all}'
PAGE_STYLE_HASH = "sha256-KXSD6mQMlLNT78WrakDZX9T0ELyRDSMDBeoItZ4WqkU="
"""sha256 of PAGE_STYLE, base64 (a test recomputes it)."""
PAGE_CSP = f"default-src 'none'; style-src '{PAGE_STYLE_HASH}'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

_SHOWN_HOST = re.compile(r"[A-Za-z0-9.-]+(?::[0-9]{1,5})?")
_HTTP_LINK = re.compile(r"https?://", re.I | re.ASCII)


def escape_html(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;").replace("'", "&#39;")


def _host_of(h: Any) -> Optional[str]:
    """A Host header worth showing: a plain host name, maybe with a port. Anything else is left out."""
    return h.lower() if isinstance(h, str) and len(h) <= 253 and _SHOWN_HOST.fullmatch(h) else None


def answer_host(get: Callable[[str], Optional[str]]) -> Optional[str]:
    """The host a visitor asked for: the first X-Forwarded-Host when a proxy set a usable one, else Host."""
    forwarded = get("x-forwarded-host")
    return (_host_of(js_trim(forwarded.split(",")[0])) if forwarded is not None else None) or _host_of(get("host"))


def _contact_link(c: str) -> str:
    """block.contact as a link: an http(s) address reads "the site’s team", an email address reads as itself."""
    if _HTTP_LINK.match(c):
        return f'<a href="{escape_html(c)}">the site’s team</a>'
    return f'<a href="mailto:{escape_html(c)}">{escape_html(c)}</a>'


_PAGES: Dict[str, Tuple[str, str]] = {
    "flagged": ("This visit was blocked", "This site doesn’t let automated tools copy it, and this visit looked like one."),
    "flagged_server": ("This visit was blocked", "This site doesn’t let automated tools copy it, and this visit looked like one."),
    "require": ("Reload the page to continue", "This page needs its security check to run. Reload the page; if this keeps happening, allow scripts from this site."),
    "pace": ("Too many requests", "This visit sent too many requests too quickly. Try again in a moment."),
}
_MESSAGES: Dict[str, str] = {
    "flagged": "This visit was blocked. This site doesn't let automated tools copy it.",
    "flagged_server": "This visit was blocked. This site doesn't let automated tools copy it.",
    "require": "This request needs the page's security check. Reload the page and try again.",
    "pace": "Too many requests. Try again in a moment.",
}


def default_answer(reason: str, wants_html: bool, ctx: Optional[AnswerContext] = None) -> DefaultAnswer:
    """
    The default answer for a decision: a short page for page loads, JSON with a stable ``code``
    otherwise. It speaks for the site (its host, never Invarity's name), and a blocked visitor gets
    a reference (the visitor id) to send the site's team, who look it up and can unblock it.
    """
    c: Mapping[str, Any] = ctx or {}
    blocked = reason in ("flagged", "flagged_server")
    visitor = c.get("visitor") if blocked and is_visitor_id(c.get("visitor")) else None
    if not wants_html:
        data = {"error": _MESSAGES[reason], "code": ANSWER_CODES[reason]}
        if visitor:
            data["reference"] = visitor
        return DefaultAnswer("application/json", json.dumps(data, separators=(",", ":"), ensure_ascii=False))
    title, text = _PAGES[reason]
    host = _host_of(c.get("host"))
    who = ""
    if blocked:
        contact = c.get("contact")
        to = _contact_link(contact) if contact else "the site’s team"
        if visitor:
            who = f'<p class="who">If you’re a person, sorry about that. Send this code to {to} so they can look into it.</p><p class="ref">Reference <code>{visitor}</code></p>'
        else:
            who = f'<p class="who">If you’re a person, sorry about that. Let {to} know so they can look into it.</p>'
    shown = f'<p class="host">{escape_html(host)}</p>' if host else ""
    body = (
        '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
        '<meta name="robots" content="noindex"><meta name="color-scheme" content="light dark">'
        f"<title>{title}</title><style>{PAGE_STYLE}</style></head><body><main>{shown}<h1>{title}</h1><p>{text}</p>{who}</main></body></html>"
    )
    return DefaultAnswer("text/html; charset=utf-8", body, PAGE_CSP)


def _header_pairs(h: Any) -> Optional[List[Tuple[str, str]]]:
    if h is None:
        return []
    items = list(h.items()) if isinstance(h, Mapping) else list(h) if isinstance(h, (list, tuple)) else None
    if items is None:
        return None
    out: List[Tuple[str, str]] = []
    for item in items:
        if not isinstance(item, (tuple, list)) or len(item) != 2 or not isinstance(item[0], str) or not isinstance(item[1], (str, int)):
            return None
        out.append((item[0], str(item[1])))
    return out


def coerce_answer(raw: Any) -> Optional[Answer]:
    """
    An answer ``block.respond`` gave, as (status, headers, body): a tuple ``(status, headers[, body])``,
    or a Starlette, Django or Werkzeug (Flask) response. None when it is none of these.
    """
    if isinstance(raw, (tuple, list)) and len(raw) in (2, 3):
        status, headers = raw[0], raw[1]
        body = raw[2] if len(raw) == 3 else b""
        if isinstance(status, bool) or not isinstance(status, int) or not 100 <= status <= 999:
            return None
        pairs = _header_pairs(headers)
        if pairs is None:
            return None
        if body is None:
            body = b""
        if isinstance(body, str):
            body = body.encode("utf-8")
        if not isinstance(body, (bytes, bytearray, memoryview)):
            return None
        return status, pairs, bytes(body)
    response: Any = raw  # a framework's response object, by duck typing
    status = getattr(response, "status_code", None)
    if isinstance(status, int) and not isinstance(status, bool):
        raw_headers = getattr(response, "raw_headers", None)
        body = getattr(response, "body", None)
        if isinstance(raw_headers, list) and isinstance(body, (bytes, bytearray)):  # Starlette
            return status, [(bytes(n).decode("latin-1"), bytes(v).decode("latin-1")) for n, v in raw_headers], bytes(body)
        if not getattr(response, "streaming", False) and callable(getattr(response, "items", None)) and isinstance(getattr(response, "content", None), bytes):  # Django
            pairs = [(str(n), str(v)) for n, v in response.items()]
            cookies = getattr(response, "cookies", None)
            if cookies:
                pairs += [("Set-Cookie", m.OutputString()) for m in cookies.values()]
            return status, pairs, response.content
        get_data = getattr(response, "get_data", None)
        headers = getattr(response, "headers", None)
        if callable(get_data) and headers is not None and callable(getattr(headers, "items", None)):  # Werkzeug / Flask
            data = get_data()
            if isinstance(data, bytes):
                return status, [(str(n), str(v)) for n, v in headers.items()], data
    return None


# ---------------------------------------------------------------------------------------------
# The script tag
# ---------------------------------------------------------------------------------------------


def escape_attr(v: str) -> str:
    return v.replace("&", "&amp;").replace('"', "&quot;").replace("<", "&lt;").replace(">", "&gt;")


class TagSettings(NamedTuple):
    site: str
    collect: CollectSettings
    fresh: Optional[int] = None
    """block.require: seconds between refreshes while the page calls the site's API."""
    cookie_domain: Optional[str] = None
    prefix: str = PREFIX


def render_script_tag(t: TagSettings, nonce: Optional[str] = None) -> str:
    """The tag for a page: the site, data choices that differ from the defaults, freshness, cookie domain and a CSP nonce."""
    attrs = dict(collect_attributes(t.collect))
    if t.fresh:
        attrs["data-fresh"] = str(t.fresh)
    if t.cookie_domain:
        attrs["data-cookie-domain"] = t.cookie_domain
    if nonce and _NONCE.fullmatch(nonce):
        attrs["nonce"] = nonce
    rest = "".join(f' {k}="{escape_attr(v)}"' for k, v in attrs.items())
    return f'<script async src="{t.prefix}/sdk.js" data-site="{_SITE_UNSAFE.sub("", t.site)}"{rest}></script>'


def csp_nonce(csp: Optional[str]) -> Optional[str]:
    """
    The nonce a page's Content-Security-Policy allows scripts with ('nonce-…' in script-src-elem, else
    script-src, else default-src); None when it doesn't use one.
    """
    if not csp:
        return None
    directives = [_WS_RUN.split(js_trim(d)) for d in csp.split(";")]

    def pick(name: str) -> Optional[List[str]]:
        return next((d for d in directives if d[0].lower() == name), None)

    src = pick("script-src-elem")
    if src is None:
        src = pick("script-src")
    if src is None:
        src = pick("default-src")
    if src is None:
        return None
    for token in src[1:]:
        m = _NONCE_SOURCE.fullmatch(token)
        if m:
            return m.group(1)
    return None


def fresh_seconds(cfg: Optional[BlockConfig]) -> Optional[int]:
    """Seconds the script tag asks the browser to keep its verdict fresh on `require` sites (half the allowed age)."""
    if cfg is None or not cfg.require:
        return None
    return max(5, int(cfg.max_age_ms // 2000))


# ---------------------------------------------------------------------------------------------
# Requests
# ---------------------------------------------------------------------------------------------


class Request:
    """A request as the engine sees it, whatever the server interface. ``native`` is what hooks receive."""

    __slots__ = ("method", "url", "path", "headers", "order", "http_version", "peer", "scheme", "native", "server_host", "address", "_secure")

    def __init__(
        self,
        method: str,
        url: str,
        headers: Dict[str, str],
        order: List[str],
        http_version: str,
        peer: str,
        scheme: str,
        native: Any = None,
        server_host: Optional[str] = None,
    ) -> None:
        self.method = method
        self.url = url or "/"  # the request target as sent: summaries keep it
        self.path: CanonicalPath = canonical_path(self.url)
        self.headers = headers
        self.order = order
        self.http_version = http_version
        self.peer = peer
        self.scheme = scheme
        self.native = native
        # WSGI: the host the server names a request by when it has no Host header (SERVER_NAME and a
        # port, as PEP 3333 rebuilds the URL). Only the default answer shows it; never a header.
        self.server_host = server_host
        self.address: Optional[ResolvedAddress] = None  # resolved once, by the engine
        self._secure: Any = ...

    def header(self, name: str) -> Optional[str]:
        return self.headers.get(name)

    @property
    def secure(self) -> Optional[bool]:
        """Whether the browser reached this site securely (HTTPS or loopback): it sends fetch metadata only then."""
        if self._secure is ...:
            proto = (self.headers.get("x-forwarded-proto") or "").split(",")[0].strip().lower()
            if proto == "https" or self.scheme == "https":
                self._secure = True
            else:
                host = _PORT.sub("", (self.headers.get("host") or "").lower())
                if host in _LOOPBACK or host.endswith(".localhost"):
                    self._secure = True
                elif proto == "http":
                    self._secure = False
                else:
                    self._secure = None
        return self._secure


def http_version_of(protocol: str) -> str:
    """"HTTP/1.1" or "1.1" → "1.1"; HTTP/2 and HTTP/3 as Node names them ("2.0", "3.0")."""
    v = protocol.split("/", 1)[1] if "/" in protocol else protocol
    return v + ".0" if v in ("2", "3") else (v or "1.1")


# ---------------------------------------------------------------------------------------------
# Tag injection
# ---------------------------------------------------------------------------------------------


class Injector:
    """
    Adds the script tag right after <head> in uncompressed HTML responses, streaming: only the start
    of the page is held back, until </head> shows whether the tag is already there. Works on bytes,
    so any ASCII-compatible charset passes through intact. When the page's Content-Security-Policy
    allows scripts by nonce, the tag carries that nonce. Compressed responses, HEAD, 204/206/304 and
    pages with no <head> in their first 64 KB pass through untouched.
    """

    __slots__ = ("settings", "tag", "mode", "held", "fed")

    def __init__(self, settings: TagSettings) -> None:
        self.settings = settings
        self.tag = b""
        self.mode = "undecided"
        self.held = bytearray()
        self.fed = False

    def decide(self, method: str, status: int, headers: Sequence[Tuple[str, str]]) -> bool:
        """Scan this response? Can be asked again (WSGI exc_info) until the first body bytes."""
        if self.fed:
            return self.mode == "scan"
        ct = encoding = content_range = ""
        csp: List[str] = []
        for name, value in headers:
            n = name.lower()
            if n == "content-type":
                ct = value
            elif n == "content-encoding":
                encoding = value
            elif n == "content-range":
                content_range = value
            elif n == "content-security-policy":
                csp.append(value)
        html = bool(_HTML.search(ct)) and not _UTF16.search(ct) and not encoding and not content_range and method != "HEAD" and status not in (204, 206, 304)
        self.mode = "scan" if html else "pass"
        if html:
            self.tag = render_script_tag(self.settings, csp_nonce(", ".join(csp)) if csp else None).encode("utf-8")
        return html

    def feed(self, chunk: bytes) -> bytes:
        self.fed = True
        if self.mode != "scan":
            return chunk
        self.held += chunk
        out = self._release(False)
        return b"" if out is None else out

    def finish(self) -> bytes:
        self.fed = True
        if self.mode != "scan":
            return b""
        out = self._release(True)
        return b"" if out is None else out

    def bail(self) -> bytes:
        """Give back what is held, untouched (after an error)."""
        out = bytes(self.held)
        self.held = bytearray()
        self.mode = "pass"
        return out

    def _release(self, final: bool) -> Optional[bytes]:
        buf = bytes(self.held)
        text = buf.decode("latin-1")  # one character per byte: indexes are byte offsets
        lower = text.lower()
        m_close = _HEAD_CLOSE.search(lower)  # not </header>
        head_close = m_close.start() if m_close else -1
        if head_close == -1 and not final and len(buf) < SCAN_LIMIT:
            return None
        self.mode = "pass"
        self.held = bytearray()
        head = lower if head_close == -1 else lower[:head_close]
        if "/_s/sdk" in head or "re-detect.js" in head:
            return buf
        m = _HEAD_OPEN.search(text)
        at = m.end() if m and (head_close == -1 or m.start() < head_close) else head_close
        return buf if at == -1 else buf[:at] + self.tag + buf[at:]


# ---------------------------------------------------------------------------------------------
# One request's response pipeline
# ---------------------------------------------------------------------------------------------


class RequestContext:
    __slots__ = (
        "engine",
        "req",
        "started",
        "tracking",
        "strip_maps",
        "injector",
        "decision",
        "paced",
        "start_hooks",
        "finish_hooks",
        "status",
        "content_type",
        "bytes_out",
        "body_capture",
        "finished",
        "started_response",
        "inline_ok",
    )

    def __init__(self, engine: "Engine", req: Request) -> None:
        self.engine = engine
        self.req = req
        self.started = now_ms()
        self.tracking = False
        self.strip_maps = False
        self.injector: Optional[Injector] = None
        self.decision: Optional[Decision] = None  # what Invarity decided (answered, or reported in a dry run)
        self.paced: Optional[str] = None
        self.start_hooks: List[Callable[[int, str], None]] = []  # as the headers go out: (status, content type)
        self.finish_hooks: List[Callable[[int], None]] = []
        self.status = 200
        self.content_type = ""
        self.bytes_out = 0
        self.body_capture: Optional[bytearray] = None
        self.finished = False
        self.started_response = False
        self.inline_ok = False  # WSGI: the summary may be sent from this thread, after the response

    def start(self, status: int, headers: Sequence[Tuple[str, str]]) -> List[Tuple[str, str]]:
        """The response's status and headers are known: returns the headers to send."""
        self.started_response = True
        self.status = status
        try:
            out: List[Tuple[str, str]] = []
            ct = ""
            for name, value in headers:
                n = name.lower()
                if self.strip_maps and n in ("sourcemap", "x-sourcemap"):
                    continue
                if n == "content-type":
                    ct = value
                out.append((name, value))
            self.content_type = ct
            if self.injector is not None and self.injector.decide(self.req.method, status, out):
                out = [(n, v) for n, v in out if n.lower() != "content-length"]
        except Exception as e:  # never into the app's response
            self.engine.error(e)
            if self.injector is not None:
                self.injector.mode = "pass"
            out = list(headers)
        for hook in self.start_hooks:
            try:
                hook(status, self.content_type)
            except Exception as e:
                self.engine.error(e)
        return out

    def body(self, chunk: bytes) -> bytes:
        out = chunk
        inj = self.injector
        if inj is not None and inj.mode == "scan":
            try:
                out = inj.feed(chunk)
            except Exception as e:
                self.engine.error(e)
                out = inj.bail() + chunk
        elif inj is not None:
            inj.fed = True
        self.bytes_out += len(out)
        return out

    def end(self) -> bytes:
        inj = self.injector
        if inj is None or inj.mode != "scan":
            return b""
        try:
            out = inj.finish()
        except Exception as e:
            self.engine.error(e)
            out = inj.bail()
        self.bytes_out += len(out)
        return out

    def capture(self, data: bytes) -> None:
        """Keep the start of what the app read from the request body (for its description)."""
        cap = self.body_capture
        if cap is not None and data and len(cap) < BODY_CAPTURE_LIMIT:
            cap += data[: BODY_CAPTURE_LIMIT - len(cap)]

    def finish(self) -> None:
        """The response is done: the summary is queued."""
        if self.finished:
            return
        self.finished = True
        for hook in self.finish_hooks:
            try:
                hook(self.status)
            except Exception as e:
                self.engine.error(e)
        if self.tracking:
            self.engine._record(self)


class Outcome:
    """
    What ``Engine.handle`` decided: the context, the verdict, the decision Invarity acted on (the one
    its summary carries), the dry-run decision put on the request, and Invarity's own answer (None:
    the app answers).
    """

    __slots__ = ("ctx", "verdict", "decision", "dry_decision", "answer")

    def __init__(
        self,
        ctx: RequestContext,
        verdict: Optional[Verdict] = None,
        decision: Optional[Decision] = None,
        answer: Optional[Answer] = None,
        dry_decision: Optional[Decision] = None,
    ) -> None:
        self.ctx = ctx
        self.verdict = verdict
        self.decision = decision
        self.answer = answer
        # What the request carries (invarity.decision()): the first dry-run decision, as in Node, where an
        # enforced decision later in the request answers without clearing it.
        self.dry_decision = dry_decision if dry_decision is not None else decision if decision is not None and decision.dry_run else None

    @property
    def blocked(self) -> bool:
        """Invarity answers for a decision (block.respond may give the answer)."""
        return self.answer is not None and self.decision is not None and not self.decision.dry_run


# ---------------------------------------------------------------------------------------------
# HTTP to the collector
# ---------------------------------------------------------------------------------------------


class HttpTransport:
    """
    http.client with a small keep-alive pool per collector origin; one retry on a stale pooled
    connection. ``timeout`` bounds each call as a whole (connect, send, answer and body), like
    fetch's AbortSignal.timeout in Node, not just each socket operation.
    """

    def __init__(self, timeout: float = 10.0, max_idle: int = 8) -> None:
        self.timeout = timeout
        self.max_idle = max_idle
        self._idle: Dict[Tuple[str, str, int], List[http.client.HTTPConnection]] = {}
        self._lock = threading.Lock()
        self._pid = os.getpid()
        self._ssl: Optional[ssl.SSLContext] = None

    def _check_fork(self) -> None:
        if self._pid != os.getpid():  # sockets and locks belong to the parent process
            self._pid = os.getpid()
            self._lock = threading.Lock()
            self._idle = {}

    def _connect(self, scheme: str, host: str, port: int) -> http.client.HTTPConnection:
        if scheme == "https":
            if self._ssl is None:
                self._ssl = ssl.create_default_context()
            return http.client.HTTPSConnection(host, port, timeout=self.timeout, context=self._ssl)
        return http.client.HTTPConnection(host, port, timeout=self.timeout)

    def __call__(self, method: str, url: str, headers: Dict[str, str], body: Optional[bytes]) -> Tuple[int, List[Tuple[str, str]], bytes]:
        from urllib.parse import urlsplit

        self._check_fork()
        u = urlsplit(url)
        scheme = u.scheme.lower()
        host = u.hostname or ""
        port = u.port or (443 if scheme == "https" else 80)
        key = (scheme, host, port)
        target = (u.path or "/") + (f"?{u.query}" if u.query else "")
        deadline = time.monotonic() + self.timeout

        def left() -> float:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise socket.timeout(f"no answer within {self.timeout:g} s")
            return remaining

        for attempt in (0, 1):
            conn: Optional[http.client.HTTPConnection] = None
            with self._lock:
                idle = self._idle.get(key)
                if idle:
                    conn = idle.pop()
            reused = conn is not None
            c = conn if conn is not None else self._connect(scheme, host, port)
            try:
                c.timeout = left()  # used when it connects
                if c.sock is not None:
                    c.sock.settimeout(c.timeout)
                c.request(method, target, body=body, headers=headers)
                if c.sock is not None:
                    c.sock.settimeout(left())
                resp = c.getresponse()
                chunks: List[bytes] = []
                while True:
                    if c.sock is not None:
                        c.sock.settimeout(left())
                    chunk = resp.read1(65536)  # one socket read at a time, so the deadline holds
                    if not chunk:
                        break
                    chunks.append(chunk)
                resp.read()  # b"": marks the answer done (Python 3.9's read1 never does), so the connection can be reused
                data = b"".join(chunks)
                result = (resp.status, list(resp.getheaders()), data)
                pooled = False
                if not resp.will_close:
                    with self._lock:
                        idle = self._idle.setdefault(key, [])
                        if len(idle) < self.max_idle:
                            idle.append(c)
                            pooled = True
                if not pooled:
                    c.close()
                return result
            except socket.timeout as e:
                c.close()
                raise socket.timeout(f"no answer within {self.timeout:g} s") from e
            except (ConnectionResetError, BrokenPipeError, ConnectionAbortedError, http.client.BadStatusLine) as e:
                c.close()
                if reused and attempt == 0:
                    continue  # the collector closed an idle keep-alive connection: once more on a fresh one
                raise e
            except BaseException:
                c.close()
                raise
        raise RuntimeError("unreachable")


# ---------------------------------------------------------------------------------------------
# The engine
# ---------------------------------------------------------------------------------------------


class Status(TypedDict):
    """``status()``: whether Invarity is on and reachable, for health endpoints."""

    enabled: bool
    """False when no key is configured (everything passes through)."""
    site: Optional[str]
    key_fingerprint: Optional[str]
    """A short fingerprint of the key (the dashboard shows the same one), never the key."""
    collector: Literal["ok", "failing", "rejected", "paused", "off"]
    """What the last summaries to Invarity saw ("off" when summaries are off)."""
    since: float
    """When ``collector`` last changed (epoch seconds)."""
    last_error: Optional[str]
    fail_open: bool
    """require routes aren't enforced right now (Invarity unreachable, key rejected, plan paused)."""
    queued: int
    blocking: Literal["off", "on", "dry run", "partial dry run"]


_engines: "weakref.WeakSet[Engine]" = weakref.WeakSet()


def _close_all() -> None:
    """At exit: send what's queued, for every middleware together within EXIT_BUDGET seconds."""
    deadline = time.monotonic() + EXIT_BUDGET
    for e in list(_engines):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        try:
            e.close(timeout=remaining)
        except Exception:
            pass


def _after_fork_in_child() -> None:
    _health._seen_lock = threading.Lock()
    for e in list(_engines):
        e._reset_after_fork()


atexit.register(_close_all)
if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_after_fork_in_child)

_RAISED = object()  # block.respond raised (already logged)


def _production(env: Mapping[str, str]) -> bool:
    return (env_value("INVARITY_ENV", env) or env.get("ENV") or "").strip().lower() == "production"


def _key_shape(key: str) -> str:
    """A key's shape for log lines, never its secret."""
    quoted = " (it has quotes around it: remove them)" if _QUOTED_KEY.fullmatch(key) else ""
    return f'"{key[:4]}…", {len(key)} characters{quoted}'


def _upstream_path(path: str) -> str:
    """A decoded path as a URL path again: what fetch would send for it."""
    return _URL_UNSAFE.sub(lambda m: "".join(f"%{b:02X}" for b in utf8(m.group(0))), path)


class Engine:
    """
    One configured Invarity: options as in Node's invarity(), in snake_case, durations in seconds.
    Shared by the WSGI, ASGI and Django middlewares; thread-safe. Options are checked first (a
    ConfigError for a mistake, key or no key); without a key everything passes through.
    """

    enabled: bool
    site: Optional[str]

    def __init__(self, **options: Any) -> None:
        self._started = time.time()  # what status() reports as "since" when Invarity is off
        o = check_options(options)
        env = os.environ
        debugging = o.debug if o.debug is not None else bool(_TRUTHY.fullmatch((env_value("INVARITY_DEBUG", env) or "").strip()))
        self.log = Log(o.logger, debugging)
        self.on_error = o.on_error
        self.enabled = False
        self.site = None
        self._client: Optional["Client"] = None  # the visitors API, made on first use
        raw = o.key if o.key is not None else env_value("INVARITY_KEY", env)
        key = js_trim(raw) if raw is not None else ""
        parsed = parse_site_key(key)
        if parsed is None or not parsed.site:
            if not key:
                message = "INVARITY_KEY is not set: passing every request through (no script, no verdicts, no blocking)."
            elif parsed is not None:
                message = "this key has no site id (a key from before v0.4): use the ivk.… key from your dashboard. Passing every request through."
            else:
                message = f"INVARITY_KEY isn't an Invarity key (expected ivk.<site>.v<n>.<secret>; got {_key_shape(key)}). Passing every request through."
            self.log.once("no-key", "error" if _production(env) else "warning", message)
            return
        site = parsed.site
        secrets = [parsed.secret]
        previous = o.previous_key if o.previous_key is not None else env_value("INVARITY_KEY_PREVIOUS", env)
        if previous is not None and js_trim(previous):
            prev = parse_site_key(js_trim(previous))
            if prev is None or not prev.site or prev.site != site:
                if o.previous_key is not None:
                    raise ConfigError("previous_key", "invalid_value", f"must be an earlier ivk.{site}.… key for the same site")
                self.log.once("bad-previous", "warning", f"INVARITY_KEY_PREVIOUS isn't an earlier key for site {site}: ignored.")
            elif prev.secret != parsed.secret:
                secrets.append(prev.secret)
        self.enabled = True
        self.site = site
        self.key = key  # the whole site key: summaries authenticate with it
        self.secret = parsed.secret  # verdicts verify with its secret part (then the previous key's)
        self.secrets = secrets
        self.collector = collector_base(o.collector if o.collector is not None else env_value("INVARITY_COLLECTOR", env))
        self.timeout = o.timeout
        self.transport: Transport = o.transport if o.transport is not None else HttpTransport(timeout=o.timeout)
        self.flush_interval = o.flush_interval
        self.max_queue = MAX_QUEUE
        self.health = Health(self.log)
        self.platform = detect_platform(env)
        self.collect = o.collect
        self.watch_sessionless = o.watch_sessionless
        self.client_ip = o.client_ip
        self.ignore_if = o.ignore_if
        cfg = self.block = o.block
        self.all_dry = cfg is None or all(r in cfg.dry_run for r in BLOCK_REASONS)
        # Protections ignore case (some servers serve /API/x as /api/x); exemptions (allow) match exactly.
        self.skipped = protection_matcher(o.collect.skip)
        self.ignored = protection_matcher(o.ignore) if o.ignore else None
        self.required = protection_matcher(cfg.require) if cfg is not None and cfg.require else None
        self.allow_list = skip_matcher(cfg.allow) if cfg is not None and cfg.allow else None
        self.deny_maps = (o.source_maps or ("allow" if self.all_dry else "deny")) == "deny"
        self.inject = o.inject
        self.forward = o.collect.requests
        self.tag_settings = TagSettings(site, o.collect, fresh_seconds(cfg), o.cookie_domain)
        self.hash16 = keyed_hash(parsed.secret)
        self._key_bytes = utf8(parsed.secret)
        self.site_tag = f"{site}.{self._mac(f'prefix:{site}')}"
        self.fingerprint = key_fingerprint(parsed.secret)
        self.pace = cfg.pace if cfg is not None else None
        if self.pace is not None:
            p = self.pace
            self._pace_docs = Allowance(p.documents.burst, p.documents.per_second / 1000, 50_000)
            self._pace_api = Allowance(p.api.burst, p.api.per_second / 1000, 50_000)
            self._pace_misses = Allowance(p.not_found.burst, p.not_found.per_second / 1000, 50_000)
            self._cool_ms = 1000 / p.not_found.per_second
        self.blocking = "off" if cfg is None else "dry run" if self.all_dry else "partial dry run" if cfg.dry_run else "on"
        self._init_runtime()
        _engines.add(self)
        dry = f" (dry run: {', '.join(r for r in BLOCK_REASONS if r in cfg.dry_run)})" if cfg is not None and cfg.dry_run and not self.all_dry else ""
        mode = "custom" if callable(o.client_ip) else json.dumps(o.client_ip)
        self.log.debug(
            f"on for site {site} (key v{parsed.version if parsed.version is not None else '?'}, fingerprint {self.fingerprint}"
            f"{', plus the previous key' if len(secrets) > 1 else ''}); collector {self.collector}; blocking {self.blocking}{dry}; "
            f"client address {mode}{f' (host: {self.platform})' if self.platform else ''}; source maps {'denied' if self.deny_maps else 'allowed'}"
        )

    # -- runtime state (recreated in a forked child) --------------------------------------------

    def _init_runtime(self) -> None:
        self._pid = os.getpid()
        self._lock = threading.Lock()  # refresh, grace, pace, cooling, pushed, crowd, counters
        self._qlock = threading.Lock()
        self._flush_lock = threading.Lock()
        self._start_lock = threading.Lock()
        self.health._lock = threading.Lock()
        self._queue: List[Dict[str, Any]] = []
        self._wake = threading.Event()
        self._stopped = False
        self._flusher: Optional[threading.Thread] = None
        self._last_run = now_ms()
        if not hasattr(self, "_refresh"):
            self._refresh: Dict[str, Dict[str, float]] = {}
            self._grace: Dict[str, Dict[str, float]] = {}
            self._cooling: Dict[str, float] = {}
            self._pushed: Dict[str, Tuple[List[Dict[str, str]], float, Optional[str]]] = {}  # claims, until, visitor id
            self._crowd: Dict[str, List[Any]] = {}
            self._crowd_warned = False
            self._reads = 0
            self._bad_signatures = 0
            self._reads_since = now_ms()
            self._dry_counts: Dict[str, int] = {}
            self._dry_since = now_ms()
            self._proxy_failing = False
            self._last_urgent = 0.0  # when a summary last woke the sender (tools: at most twice a second)

    def _reset_after_fork(self) -> None:
        # The parent flushes what it queued; the child starts with its own locks, queue and thread.
        self._init_runtime()
        if isinstance(self.transport, HttpTransport):
            self.transport._check_fork()

    # -- helpers --------------------------------------------------------------------------------

    def error(self, e: BaseException) -> None:
        if self.on_error is not None:
            try:
                self.on_error(e)
            except Exception:
                pass

    def _mac(self, s: str, n: int = 16) -> str:
        return b64url(hmac.new(self._key_bytes, utf8(s), hashlib.sha256).digest())[:n]

    def visitor_hash(self, address: str) -> str:
        """
        Keyed hash of the visitor's address (never the address itself): groups cookieless visits, and
        keys pace, grace and pushed claims. An IPv6 address counts by its /64, which its owner can
        rotate through freely.
        """
        return self._mac(f"visitor:{address_key(address) or address}", 22)

    def visitor_header(self, address: str) -> str:
        """`x-invarity-visitor`: the visitor's keyed hash ("-" when addresses are off), signed with the site's key."""
        value = "-" if self.collect.addresses == "off" or not address else self.visitor_hash(address)
        return f"{value}.{self._mac(f'visitor-header:{value}')}"

    def address_of(self, req: Request) -> ResolvedAddress:
        """The visitor's address (see client_ip), worked out once per request."""
        a = req.address
        if a is not None:
            return a
        if callable(self.client_ip):
            custom: Any = None
            try:
                custom = self.client_ip(req.native)
            except Exception as e:
                self.log.once("client_ip-threw", "warning", f"client_ip threw ({describe(e)}): using the connecting address")
            ip = normalize_ip(custom) if isinstance(custom, str) else None
            a = ResolvedAddress(ip, not is_public_ip(ip), "custom") if ip else resolve_client_address(req.peer, req.header, "socket")
        else:
            a = resolve_client_address(req.peer, req.header, self.client_ip, self.platform)
        req.address = a
        return a

    def _visitor_of(self, req: Request) -> Optional[str]:
        return self.visitor_hash(self.address_of(req).address) if self.collect.addresses != "off" else None

    def _address_key(self, req: Request) -> str:
        return f"v:{self.visitor_hash(self.address_of(req).address)}"

    def _safe_if(self, fn: Optional[Callable[[Any], Any]], req: Request, name: str) -> bool:
        if fn is None:
            return False
        try:
            out = fn(req.native)
        except Exception as e:
            self.log.once(f"{name}-threw", "warning", f"{name} threw ({describe(e)}): treated as false")
            return False
        if inspect.isawaitable(out):
            getattr(out, "close", lambda: None)()
            self.log.once(f"{name}-async", "warning", f"{name} must be a plain function returning True or False (it returned an awaitable): treated as false")
            return False
        return out is True

    def _ignored(self, req: Request) -> bool:
        return (matches_either(self.ignored, req.path) if self.ignored is not None else False) or self._safe_if(self.ignore_if, req, "ignore_if")

    def _exempt(self, req: Request) -> bool:
        cfg = self.block
        assert cfg is not None
        return (matches_both(self.allow_list, req.path) if self.allow_list is not None else False) or self._safe_if(cfg.allow_if, req, "block.allow_if")

    def _watch_crowd(self, req: Request, a: ResolvedAddress) -> None:
        """One address carrying many browser sessions: a proxy's address is being read instead of the visitors'."""
        if self._crowd_warned or a.internal or not a.address:
            return
        sid = cookie_value(req.header("cookie"), SESSION_COOKIE)
        if not sid:
            return
        now = now_ms()
        warn = False
        with self._lock:
            c = self._crowd.get(a.address)
            if c is None or now - c[1] > 10 * 60_000:
                if len(self._crowd) > 10_000:
                    self._crowd.clear()
                c = [set(), now]
                self._crowd[a.address] = c
            c[0].add(sid)
            if len(c[0]) >= 200 and not self._crowd_warned:
                self._crowd_warned = warn = True
        if warn:
            self.log.warning(
                f"200 different browser sessions came from one address ({a.address}, read from {a.via}) within 10 minutes. Invarity is "
                "probably reading a proxy's address instead of your visitors': set client_ip (invarity.io/docs/production/#visitor-addresses)."
            )

    def read_verdict(self, cookie_header: Optional[str]) -> Optional[Verdict]:
        """
        The visitor's verified verdict from a Cookie header (the current key, then the previous one).
        None when absent, forged, expired or another session's.
        """
        token = cookie_value(cookie_header, VERDICT_COOKIE)
        if token:
            sid = cookie_value(cookie_header, SESSION_COOKIE)
            for secret in self.secrets:
                p = verify_verdict(secret, token, site=self.site, sid=sid)
                if p:
                    return Verdict.from_payload(p)
        if cookie_header and "_sv=" in cookie_header:
            now = now_ms()
            bad = False
            with self._lock:
                if now - self._reads_since > 10 * 60_000:
                    self._reads = self._bad_signatures = 0
                    self._reads_since = now
                self._reads += 1
                if looks_current(self.site or "", cookie_header, now):
                    self._bad_signatures += 1
                    bad = self._bad_signatures >= 20 and self._bad_signatures * 2 > self._reads
            if bad:
                self.log.once(
                    "bad-signatures",
                    "error",
                    "most visitors' verdicts carry a signature this key doesn't match: INVARITY_KEY is wrong for this site, "
                    "or was replaced more than 24 hours ago. Copy the current key from the dashboard (API keys).",
                )
        return None

    # -- the decision for one request -------------------------------------------------------------

    def handle(self, req: Request) -> Outcome:
        """What to do with a request (not /_s/*): see the module comment."""
        ctx = RequestContext(self, req)
        p = req.path
        a = self.address_of(req)
        self._watch_crowd(req, a)
        if self.forward and not is_invarity_path(p.decoded) and not p.raw.startswith(PREFIX + "/") and not matches_either(self.skipped, p) and not self._ignored(req):
            ctx.tracking = True
            if req.method not in ("GET", "HEAD"):
                ctx.body_capture = bytearray()
        if self.deny_maps:
            if is_source_map_path(p):
                return Outcome(ctx, answer=(404, [("cache-control", "no-store")], b""))
            ctx.strip_maps = True
        cfg = self.block
        allowed = self._exempt(req) if cfg is not None else True
        dry: Optional[Decision] = None
        if cfg is not None and not allowed:
            paced = self._pace_of(ctx)
            if paced:
                d = self._decide(req, "pace", None, paced)
                if self._act(ctx, d):
                    return Outcome(ctx, None, d, self.default_answer(req, d))
                dry = d
        # Pages the site keeps out of Invarity get no tag (and no summaries). Blocking still applies there.
        if self.inject and not matches_either(self.skipped, p):
            ctx.injector = Injector(self.tag_settings)
        browser = self.read_verdict(req.header("cookie"))
        pushed = self.pushed_for(req, browser is not None)
        v = merge_verdicts(browser, pushed)
        if cfg is None or allowed:
            return Outcome(ctx, v, dry)
        # A dry-run decision earlier in this request (pace) never stops an enforced one here.
        reason: Optional[str] = None
        if browser is not None and browser.flagged(cfg.labels, cfg.min_stage):
            reason = "flagged"
        elif pushed is not None and pushed.flagged(cfg.labels, cfg.min_stage):
            reason = "flagged_server"
        fresh = browser is not None and verdict_age_ms(browser) <= cfg.max_age_ms
        required = self.required
        with self._lock:
            if required is not None and fresh:
                g = self._grace.get(self._visitor_of(req) or "")
                if g is not None:
                    g["pages"] = 0  # the script is alive on this visitor's pages
        if reason is None and required is not None and matches_either(required, p) and not fresh and not is_preflight(req.method, req.header):
            if self.health.fail_open:
                self.log.debug(f"require not enforced for {p.decoded}: Invarity is {self.health.state}")
            else:
                now = now_ms()
                with self._lock:
                    # A verified verdict that has aged (an open page back from idle; its script refreshes as
                    # the page calls): a few calls, once per verdict. A lifted cookie gets these once.
                    r = self._refresh.get(f"{browser.sid}:{browser.exp}") if browser is not None else None
                    if browser is not None and r is None:
                        r = {"until": now + cfg.refresh_ms, "left": cfg.refresh_requests}
                        self._refresh[f"{browser.sid}:{browser.exp}"] = r
                        if len(self._refresh) > MAP_CAP:
                            for k in [k for k, x in self._refresh.items() if x["until"] < now]:
                                del self._refresh[k]
                    if r is not None and now <= r["until"] and r["left"] > 0:
                        r["left"] -= 1
                    else:
                        key = self._visitor_of(req)
                        g = self._grace.get(key) if key else None
                        if g is not None and now - g["at"] <= cfg.grace_ms and g["left"] > 0:
                            g["left"] -= 1
                        else:
                            reason = "require"
        if reason is not None:
            d = self._decide(req, reason, v)
            # One decision per request: an enforced one answers (and replaces a dry run's in the
            # summary); a second dry run keeps the first, without acting or calling on_block again.
            if not d.dry_run or dry is None:
                if not d.dry_run:
                    ctx.injector = None
                if self._act(ctx, d):
                    return Outcome(ctx, v, d, self.default_answer(req, d), dry_decision=dry)
                dry = d
        if required is not None and not matches_either(required, p) and req.method != "HEAD" and wants_page(req.header):
            key = self._visitor_of(req)
            # Only a page actually served (an HTML answer, which carries the tag) opens a grace and
            # counts as a page: a redirect loads no script, so it does neither.
            if key:
                ctx.start_hooks.append(self._grace_opener(key, fresh))
        return Outcome(ctx, v, dry)

    def _grace_opener(self, key: str, fresh: bool) -> Callable[[int, str], None]:
        cfg = self.block
        assert cfg is not None

        def open_grace(status: int, content_type: str) -> None:
            if not _HTML.search(content_type) or 300 <= status < 400 or status == 204:
                return
            now = now_ms()
            with self._lock:
                g = self._grace.get(key) or {"at": 0, "left": 0, "pages": 0}
                g["pages"] = 0 if fresh else g["pages"] + 1
                g["at"] = now
                g["left"] = cfg.grace_requests if g["pages"] <= cfg.grace_pages else 0
                self._grace[key] = g
                if len(self._grace) > MAP_CAP:
                    for k in [k for k, x in self._grace.items() if now - x["at"] > 10 * 60_000]:
                        del self._grace[k]

        return open_grace

    def _decide(self, req: Request, reason: str, verdict: Optional[Verdict], pace: Optional[str] = None) -> Decision:
        cfg = self.block
        assert cfg is not None
        flagged = reason in ("flagged", "flagged_server")
        return Decision(
            reason=reason,  # type: ignore[arg-type]
            dry_run=reason in cfg.dry_run,
            status=cfg.status if flagged else 429,
            retry_after=RETRY_AFTER[reason],
            claims=verdict.claims if flagged and verdict is not None else (),
            verdict=verdict,
            path=req.path.decoded,
            client_ip=self.address_of(req).address,
            pace=pace,  # type: ignore[arg-type]
        )

    def _act(self, ctx: RequestContext, d: Decision) -> bool:
        """Reports a decision; True when Invarity answers for the app (not a dry run)."""
        cfg = self.block
        assert cfg is not None
        ctx.decision = d
        if d.reason == "pace" and d.pace:
            ctx.paced = d.pace
        if cfg.on_block is not None:
            try:
                cfg.on_block(d, ctx.req.native)
            except Exception as e:
                self.log.once("on_block-threw", "warning", f"block.on_block threw: {describe(e)}")
        self.log.debug(f"{'would block' if d.dry_run else 'blocked'} {ctx.req.method} {d.path}: {d.reason}{f' ({d.pace})' if d.pace else ''} from {d.client_ip}")
        if d.dry_run:
            with self._lock:
                self._dry_counts[d.reason] = self._dry_counts.get(d.reason, 0) + 1
            self._report_dry_runs()
            return False
        return True

    def _report_dry_runs(self) -> None:
        """Dry runs are counted and logged once a minute, never per request."""
        now = now_ms()
        with self._lock:
            if now - self._dry_since < 60_000:
                return
            counts, self._dry_counts, self._dry_since = self._dry_counts, {}, now
        if counts:
            parts = ", ".join(f"{r} {n}" for r, n in counts.items())
            n = sum(counts.values())
            self.log.info(f"dry run: would have answered {n} request{'' if n == 1 else 's'} in the last minute ({parts})")

    def default_answer(self, req: Request, d: Decision) -> Answer:
        """
        Invarity's default answer for a decision: the status, a short page for page loads or JSON with a
        stable code, and a Retry-After when the status is 429 or 503. A blocked visitor's page names
        your site, shows the visitor id as a reference and offers block.contact.
        """
        def get(name: str) -> Optional[str]:
            # A request without a Host header (WSGI): the server's name for it, as PEP 3333 rebuilds the URL.
            return req.header(name) or (req.server_host if name == "host" else None)

        ctx: AnswerContext = {
            "host": answer_host(get),
            "visitor": d.verdict.visitor if d.verdict is not None else None,
            "contact": self.block.contact if self.block is not None else None,
        }
        a = default_answer(d.reason, wants_page(req.header), ctx)
        headers: List[Tuple[str, str]] = []
        if sends_retry_after(d.status):
            headers.append(("retry-after", str(d.retry_after)))
        headers += [("cache-control", "no-store"), ("content-type", a.content_type)]
        if a.csp:
            headers += [("content-security-policy", a.csp), ("x-robots-tag", "noindex")]
        return d.status, headers, a.body.encode("utf-8")

    def call_respond(self, req: Request, d: Decision) -> Any:
        """block.respond's own result (may be awaitable), or a marker when it raised (logged once)."""
        cfg = self.block
        if cfg is None or cfg.respond is None:
            return None
        try:
            return cfg.respond(req.native, d)
        except Exception as e:
            self.log.once("respond-threw", "error", f"block.respond threw ({describe(e)}): sent the default answer instead")
            return _RAISED

    def answer_from(self, req: Request, d: Decision, raw: Any) -> Answer:
        """What to send for a decision: block.respond's answer when it gave one Invarity can send, else the default."""
        if raw is _RAISED:
            return self.default_answer(req, d)
        if raw is None:
            self.log.once("respond-silent", "warning", "block.respond didn't answer the request: sent the default answer")
            return self.default_answer(req, d)
        ans = coerce_answer(raw)
        if ans is None:
            self.log.once(
                "respond-unusable",
                "warning",
                f"block.respond returned something Invarity can't send ({type(raw).__name__}): return (status, headers, body). Sent the default answer",
            )
            return self.default_answer(req, d)
        return ans

    def respond_sync(self, req: Request, d: Decision) -> Answer:
        """The answer for a block, for servers that can't await (WSGI)."""
        if self.block is None or self.block.respond is None:
            return self.default_answer(req, d)
        raw = self.call_respond(req, d)
        if inspect.isawaitable(raw):
            getattr(raw, "close", lambda: None)()
            self.log.once("respond-async", "error", "block.respond returned an awaitable: a WSGI app needs a plain function. Sent the default answer")
            raw = _RAISED
        return self.answer_from(req, d, raw)

    async def respond_async(self, req: Request, d: Decision) -> Answer:
        """The answer for a block, for ASGI (block.respond may be async)."""
        if self.block is None or self.block.respond is None:
            return self.default_answer(req, d)
        raw = self.call_respond(req, d)
        if inspect.isawaitable(raw):
            try:
                raw = await raw
            except Exception as e:
                self.log.once("respond-threw", "error", f"block.respond threw ({describe(e)}): sent the default answer instead")
                raw = _RAISED
        return self.answer_from(req, d, raw)

    def _pace_of(self, ctx: RequestContext) -> Optional[str]:
        """Whether this request is over pace (and which limit), counting it if not."""
        if self.pace is None:
            return None
        req = ctx.req
        if self.address_of(req).internal:
            return None  # your own servers (server-side rendering, health checks) are never paced
        get = req.header
        now = now_ms()
        # A person's browser (fetch metadata, Accept-Language, client hints that match) is never paced by
        # address, so people behind one office or carrier address are never slowed; one added header isn't enough.
        browser = presents_as_browser(browser_headers(get))
        tool = None if browser else tool_of(get("user-agent"))
        if not browser and not (tool is not None and tool["family"] in BENIGN_TOOL_FAMILIES):
            key = self._address_key(req)

            def cool(status: int) -> None:
                if status in (404, 405, 410):
                    t = now_ms()
                    with self._lock:
                        if not self._pace_misses.take(key, t):
                            self._cooling[key] = t + self._cool_ms
                            if len(self._cooling) > MAP_CAP:
                                for k in [k for k, until in self._cooling.items() if until < t]:
                                    del self._cooling[k]

            ctx.finish_hooks.append(cool)
            with self._lock:
                if self._cooling.get(key, 0) > now:
                    return "notfound"
            if req.method in ("GET", "HEAD") and request_kind(req.path.decoded) == "document" and not is_speculative_headers(get):
                with self._lock:
                    if not self._pace_docs.has(key, now):
                        return "document"

                # Counted once answered as an HTML page: JSON APIs and server-side calls never use up the burst.
                def take(status: int, content_type: str) -> None:
                    if _HTML.search(content_type) and not 300 <= status < 400 and status != 204:
                        with self._lock:
                            self._pace_docs.take(key, now_ms())

                ctx.start_hooks.append(take)
        if self.required is not None and matches_either(self.required, req.path):
            sid = cookie_value(get("cookie"), SESSION_COOKIE)
            with self._lock:
                if not self._pace_api.take(f"s:{sid}" if sid else self._address_key(req), now):
                    return "api"
        return None

    # -- claims pushed back by the collector ------------------------------------------------------

    def _absorb(self, body: Any) -> None:
        """
        Claims the collector sends back with its reply to a batch: sessions by id, visitors by keyed
        hash, each with the visitor's id when it gives a valid one.
        """
        f = body.get("flagged") if isinstance(body, Mapping) else None
        if not isinstance(f, Mapping):
            return
        now = now_ms()
        with self._lock:
            for x in f.get("sessions") or []:
                if isinstance(x, Mapping) and isinstance(x.get("sid"), str) and _is_claims(x.get("claims")):
                    self._pushed[f"s:{x['sid']}"] = (x["claims"], now + PUSHED_TTL_MS, _vid_of(x.get("vid")))
            for x in f.get("visitors") or []:
                if isinstance(x, Mapping) and isinstance(x.get("visitor"), str) and _is_claims(x.get("claims")):
                    self._pushed[f"v:{x['visitor']}"] = (x["claims"], now + PUSHED_TTL_MS, _vid_of(x.get("vid")))
            if len(self._pushed) > MAP_CAP:
                for k in [k for k, e in self._pushed.items() if e[1] < now]:
                    del self._pushed[k]

    def pushed_for(self, req: Request, verified: bool = False) -> Optional[Verdict]:
        """
        What the collector last said about this request's session or visitor; None when nothing is
        flagged. Visitor flags are keyed by the address, which offices and carriers share: they only
        apply to requests without a verified verdict from a public address that don't present as a
        browser, never to a person's live session or your own servers.
        """
        if not self._pushed:
            return None
        sid = cookie_value(req.header("cookie"), SESSION_COOKIE)
        a = self.address_of(req)
        # A person's browser runs the page and earns its own verdict, so a claim about its address (a
        # scanner on the same office or carrier network) never applies to it, even before that verdict.
        keyed = self.collect.addresses != "off" and not verified and not a.internal and not presents_as_browser(browser_headers(req.header))
        address = a.address if keyed else ""
        now = now_ms()
        claims: List[Dict[str, str]] = []
        vid: Optional[str] = None  # the session's visitor id, else the address's
        with self._lock:
            for k in (f"s:{sid}" if sid else "", f"v:{self.visitor_hash(address)}" if address else ""):
                e = self._pushed.get(k) if k else None
                if e is not None and e[1] > now:
                    claims.extend(e[0])
                    if vid is None:
                        vid = e[2]
        return pushed_verdict(sid or "", self.site or "", claims, now, vid) if claims else None

    # -- serving /_s/* ----------------------------------------------------------------------------

    def headers_for_invarity(self, req: Request) -> Dict[str, str]:
        """The request headers Invarity may see on /_s/*: no credentials, no address headers, no x-invarity-* (or x-reguard-*) from outside."""
        out: Dict[str, str] = {}
        for name, value in req.headers.items():
            # ":" = HTTP/2 pseudo-headers; x-invarity-* and x-reguard-* (their names before 0.15) are ours to set, never a visitor's.
            if name in NOT_FORWARDED or name.startswith(":") or is_reserved_header(name) or name == "referer" or ADDRESS_HEADER.search(name):
                continue
            if _BAD_HEADER_VALUE.search(value):
                continue  # a value HTTP can't carry: left out rather than fail the request
            out[name] = value
        referer = req.header("referer")
        origin = referer_origin(referer) if referer else None
        if origin:
            out["referer"] = origin
        # Invarity's own session cookie links the visit; nothing else of the visitor's leaves your server.
        sid = cookie_value(req.header("cookie"), SESSION_COOKIE)
        if sid and _SID.fullmatch(sid):
            out["cookie"] = f"{SESSION_COOKIE}={sid}"
        out[SITE_TAG_HEADER] = self.site_tag
        out[VISITOR_HEADER] = self.visitor_header(self.address_of(req).address)
        return out

    def proxy(self, req: Request, body: Optional[bytes]) -> Answer:
        """Pass a /_s/* request to Invarity; the answer's status, headers (ready to send) and body. 502 when it can't."""
        q = req.url.find("?")
        url = self.collector + _upstream_path(req.path.decoded) + (req.url[q:] if q >= 0 else "")
        # The script goes out compressed when the browser takes it so: the built-in transport (http.client)
        # never decodes, so the browser's Accept-Encoding is passed on and the answer comes back as Invarity
        # encoded it. A custom transport may decode (requests and httpx do) and keep the header: it asks
        # for nothing, and the answer goes out as the transport hands it over.
        raw = isinstance(self.transport, HttpTransport)
        upstream = self.headers_for_invarity(req)
        accept = req.header("accept-encoding") if raw else None
        if accept and not _BAD_HEADER_VALUE.search(accept):
            upstream["accept-encoding"] = accept
        try:
            status, headers, data = self.transport(req.method, url, upstream, body)
        except Exception as e:
            self.error(e)
            with self._lock:
                first, self._proxy_failing = not self._proxy_failing, True
            if first:
                self.log.warning(f"couldn't pass /_s/* to Invarity ({describe(e)}): pages load without Invarity's script until it answers")
            return 502, [("content-length", "0")], b""
        if self._proxy_failing:
            with self._lock:
                recovered, self._proxy_failing = self._proxy_failing, False
            if recovered:
                self.log.info("passing /_s/* to Invarity again")
        out: List[Tuple[str, str]] = []
        index: Dict[str, int] = {}
        cookies: List[Tuple[str, str]] = []
        for name, value in headers:
            n = name.lower()
            if n == "set-cookie":
                cookies.append(("set-cookie", value))
            elif n not in STRIP_FROM_RESPONSE and (raw or n != "content-encoding"):
                if n in index:  # one value per name, as fetch's Headers combines them
                    i = index[n]
                    out[i] = (n, f"{out[i][1]}, {value}")
                else:
                    index[n] = len(out)
                    out.append((n, value))
        out.extend(cookies)
        if req.method == "HEAD" or status in (204, 304) or 100 <= status < 200:
            data = b""
        else:
            out.append(("content-length", str(len(data))))
        return status, out, data

    # -- request summaries ------------------------------------------------------------------------

    def _record(self, ctx: RequestContext) -> None:
        try:
            req = ctx.req
            get = req.header
            sid = cookie_value(get("cookie"), SESSION_COOKIE)
            url = req.url
            path_only = url.split("?")[0]
            secure = req.secure
            decision = ctx.decision
            pace = ctx.paced
            # A tool at work: a client that isn't a browser, or asks for what only tools ask for.
            tool = watchworthy(
                {
                    "userAgent": get("user-agent") or "",
                    "acceptLanguage": get("accept-language"),
                    "accept": get("accept"),
                    "secFetchMode": get("sec-fetch-mode"),
                    "secChUa": get("sec-ch-ua"),
                    "secure": secure,
                    "path": path_only,
                    "status": ctx.status,
                }
            )
            if not sid and decision is None:
                # Requests without a session can only be grouped by the visitor's address: with
                # addresses "off" there is nothing to group them by, so they are not sent at all.
                if self.watch_sessionless is False or self.collect.addresses == "off":
                    return
                if not tool:
                    return
            a = self.address_of(req)
            visitor = self.visitor_hash(a.address) if not sid and a.address and self.collect.addresses != "off" else None
            content_type = ctx.content_type or ""
            request_bytes = _js_number(get("content-length"))
            exchange = None
            if not is_speculative_headers(get) and is_api_like(url, content_type, request_bytes):
                cap = ctx.body_capture
                exchange = describe_exchange(
                    self.hash16,
                    {
                        "method": req.method or "GET",
                        "url": url,
                        "requestContentType": get("content-type") or "",
                        "requestBody": bytes(cap).decode("utf-8", errors="replace") if cap else "",
                        "requestBytes": request_bytes,
                        "status": ctx.status,
                        "responseContentType": content_type,
                        "responseBytes": ctx.bytes_out,
                    },
                )
            picked = {n: get(n) for n in ("rsc", "next-router-prefetch", "sec-purpose", "purpose") if get(n) is not None}
            pages = self.collect.pages
            ev: Dict[str, Any] = {}
            if sid is not None:
                ev["sid"] = sid
            ev["at"] = ctx.started
            ev["method"] = req.method or "GET"
            ev["url"] = private_url(url) if pages == "masked" else ""
            if pages != "off":
                ev["item"] = self.hash16(f"path:{path_only}")
            if pages != "masked":
                ev["traits"] = path_traits(url, get("rsc") == "1")
            ev["status"] = ctx.status
            ev["headers"] = picked
            client: Dict[str, Any] = {"ua": get("user-agent") or "", "accept": get("accept") or "", "acceptLanguage": get("accept-language") or ""}
            for field, name in (("secFetchMode", "sec-fetch-mode"), ("secFetchSite", "sec-fetch-site"), ("secFetchDest", "sec-fetch-dest"), ("secChUa", "sec-ch-ua")):
                value = get(name)
                if value is not None:
                    client[field] = value
            client["hasCookie"] = bool(get("cookie"))
            client["hasReferer"] = bool(get("referer"))
            client["httpVersion"] = req.http_version
            client["order"] = list(req.order)
            if secure is not None:
                client["secure"] = secure
            ev["client"] = client
            if visitor:
                ev["visitor"] = visitor
            if exchange is not None:
                ev["exchange"] = self._without_endpoint(exchange, pages)
            if pace:
                ev["pace"] = pace
            if decision is not None:
                ev["decision"] = {"reason": decision.reason, "dryRun": decision.dry_run}
            if a.internal:
                ev["internal"] = True
            with self._qlock:
                if len(self._queue) >= self.max_queue:
                    return
                self._queue.append(ev)
                # A decision (going faster than a person, a block) or a tool's request (a session lifted
                # into a script, a scanner): Invarity judges now, not at the next tick; at most twice a second.
                t = now_ms()
                urgent = decision is not None or (tool and t - self._last_urgent >= 500)
                if urgent:
                    self._last_urgent = t
            self._ensure_flusher()
            if urgent:
                self._wake.set()  # the sender thread sends: the request never waits for it
            if ctx.inline_ok:
                self.flush_if_stalled()
        except Exception as e:
            self.error(e)

    def flush_if_stalled(self) -> None:
        """
        The summary thread isn't getting to run (uWSGI without --enable-threads, for one): send one batch
        from this worker instead, after its response, never waiting for a lock.
        """
        if now_ms() - self._last_run > max(10_000.0, 5_000 * self.flush_interval):
            self._last_run = now_ms()
            self._flush(blocking=False, max_batches=1)

    def _without_endpoint(self, d: Dict[str, Any], pages: str) -> Dict[str, Any]:
        if pages == "masked":
            return d
        if pages == "hashed":
            return {**d, "endpoint": "~" + self.hash16(f"endpoint:{d['endpoint']}")}
        rest = {k: v for k, v in d.items() if k != "item"}
        rest["endpoint"] = ""
        return rest

    def _ensure_flusher(self) -> None:
        t = self._flusher
        if t is not None and t.is_alive():
            return
        with self._start_lock:
            if self._stopped or (self._flusher is not None and self._flusher.is_alive()):
                return
            self._flusher = threading.Thread(target=self._run, name="invarity-summaries", daemon=True)
            self._last_run = now_ms()
            try:
                self._flusher.start()
            except RuntimeError:  # interpreter shutting down
                self._flusher = None

    def _run(self) -> None:
        while not self._stopped:
            self._wake.wait(self.flush_interval)
            self._wake.clear()
            self._last_run = now_ms()
            if self._stopped:
                break
            self._flush()
            self._report_dry_runs()

    def _send(self, events: List[Dict[str, Any]]) -> bool:
        """One batch to Invarity, recording what it answered in ``health``. False: drop the rest for now."""
        payload = json.dumps({"site": self.site, "collect": collect_report(self.collect), "events": events}, separators=(",", ":"), ensure_ascii=False)
        try:
            status, _, data = self.transport(
                "POST",
                f"{self.collector}{PREFIX}/v1/server",
                {"content-type": "application/json", "authorization": f"Bearer {self.key}"},
                utf8(payload),
            )
        except Exception as e:
            timed_out = isinstance(e, (socket.timeout, TimeoutError))
            self.health.failing(f"no answer within {self.timeout:g} s" if timed_out else describe(e))
            self.error(e)  # dropped: summaries are best-effort and must never back up the app
            return True
        if status == 429:
            self.health.paused()
            self.error(RuntimeError("collector answered 429 to /v1/server (monthly usage limit): summaries paused for an hour"))
            with self._qlock:
                self._queue.clear()
            return False
        if status in (401, 403):
            self.health.rejected(status)
            self.error(RuntimeError(f"collector answered {status} to /v1/server: the site key was rejected"))
            with self._qlock:
                self._queue.clear()
            return False
        if status >= 500:
            self.health.failing(f"HTTP {status}")
            self.error(RuntimeError(f"collector answered {status} to /v1/server"))
            return True
        if not 200 <= status < 300:
            self.log.once(f"server-{status}", "error", f"Invarity refused a batch of summaries (HTTP {status}): please report this with your invarity version")
            self.error(RuntimeError(f"collector answered {status} to /v1/server"))
            return True
        self.health.ok()
        try:
            self._absorb(json.loads(data.decode("utf-8")) if data else None)
        except ValueError:
            pass
        return True

    def _flush(self, blocking: bool = True, max_batches: Optional[int] = None, deadline: Optional[float] = None) -> None:
        """Send queued summaries: every batch, or at most ``max_batches``, stopping at ``deadline`` (time.monotonic)."""
        if not self._flush_lock.acquire(blocking=blocking):
            return
        try:
            sent = 0
            while max_batches is None or sent < max_batches:
                if deadline is not None and time.monotonic() >= deadline:
                    return
                with self._qlock:
                    if not self._queue:
                        return
                    if not self.health.can_send():  # paused for the plan's limit, or waiting after a rejected key
                        self._queue.clear()
                        return
                    events = self._queue[:BATCH]
                    del self._queue[:BATCH]
                sent += 1
                if not self._send(events):
                    return
        finally:
            self._flush_lock.release()

    # -- public ------------------------------------------------------------------------------------

    def flush(self) -> None:
        """Send queued summaries now (blocking)."""
        if self.enabled:
            self._flush()

    def close(self, timeout: float = 5.0) -> None:
        """Stop the summary thread and send what's queued, returning within ``timeout`` seconds whatever happens."""
        if not self.enabled:
            return
        deadline = time.monotonic() + max(0.0, timeout)
        self._stopped = True
        self._wake.set()
        t = self._flusher
        if t is not None and t.is_alive() and t is not threading.current_thread():
            t.join(max(0.0, deadline - time.monotonic()))
        with self._qlock:
            if not self._queue:
                return
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return
        try:
            helper = threading.Thread(target=self._flush, kwargs={"deadline": deadline}, name="invarity-close", daemon=True)
            helper.start()
        except RuntimeError:  # no new threads at interpreter shutdown: one batch at most, from here
            self._flush(blocking=False, max_batches=1, deadline=deadline)
            return
        helper.join(remaining)

    def status(self) -> Status:
        """For health endpoints: whether Invarity is on and reachable."""
        if not self.enabled:
            return {"enabled": False, "site": None, "key_fingerprint": None, "collector": "off", "since": self._started, "last_error": None, "fail_open": False, "queued": 0, "blocking": "off"}
        with self._qlock:
            queued = len(self._queue)
        return {
            "enabled": True,
            "site": self.site,
            "key_fingerprint": self.fingerprint,
            "collector": self.health.state if self.collect.requests else "off",  # type: ignore[typeddict-item]
            "since": self.health.since / 1000,
            "last_error": self.health.last_error,
            "fail_open": self.health.fail_open,
            "queued": queued,
            "blocking": self.blocking,  # type: ignore[typeddict-item]
        }

    def script_tag(self, nonce: Optional[str] = None) -> str:
        """The script tag for this site, for pages that don't get it added (inject=False, a template's CSP nonce)."""
        return render_script_tag(self.tag_settings, nonce) if self.enabled else ""

    def client(self) -> "Client":
        """
        The visitors API with this middleware's key, collector, timeout and transport (one client,
        made on first use). Raises ApiError (status 0) when Invarity is off: no key.
        """
        from ._api import ApiError, Client  # _api builds on this module

        if not self.enabled:
            raise ApiError(0, "Invarity is off here: no valid INVARITY_KEY.")
        c = self._client
        if c is None:
            c = self._client = Client(key=self.key, collector=self.collector, timeout=self.timeout, transport=self.transport)
        return c


def _is_claims(c: Any) -> bool:
    return isinstance(c, list) and all(
        isinstance(x, Mapping) and isinstance(x.get("rule"), str) and isinstance(x.get("label"), str) and isinstance(x.get("stage"), str) for x in c
    )


def _vid_of(v: Any) -> Optional[str]:
    """A pushed flag's visitor id, kept only when it is one."""
    return v if is_visitor_id(v) else None


def _js_number(v: Optional[str]) -> float:
    """``Number(v ?? 0) || 0`` for a header value."""
    if v is None:
        return 0
    s = v.strip()
    if not s:
        return 0
    try:
        n = float(s) if not s.lower().startswith(("0x", "-0x", "+0x")) else float(int(s, 16))
    except ValueError:
        return 0
    if n != n or n in (float("inf"), float("-inf")):
        return 0
    return int(n) if n.is_integer() else n
