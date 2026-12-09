"""
Ports of the pieces of @re-detect/shared the middleware uses: site keys, signed verdicts, data
choices (collect), request descriptions (exchange), tool recognition and token buckets.

Every function answers exactly as its TypeScript original, so the Python, Go and Node middlewares
judge requests alike. sdks/conformance/vectors.json holds the Node implementation's answers and the
tests check these functions against it.

JavaScript regular expressions differ from Python's in a few ways that matter here: \\d, \\w and \\b
are ASCII-only (re.ASCII), \\s is Unicode white space plus the BOM (spelled out as ``_S``), and ``$``
matches only at the very end (``\\Z`` or ``fullmatch``).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import re
import time
from collections import OrderedDict
from decimal import Decimal
from typing import Any, Callable, Dict, List, Literal, Mapping, Optional, Sequence, Tuple, Union
from urllib.parse import unquote_plus

__all__ = [
    "SESSION_COOKIE",
    "VERDICT_COOKIE",
    "ParsedSiteKey",
    "parse_site_key",
    "format_site_key",
    "SITE_TAG_HEADER",
    "VISITOR_HEADER",
    "is_reserved_header",
    "cookie_value",
    "verify_verdict",
    "sign_verdict",
    "resolve_collect",
    "skip_matcher",
    "protection_matcher",
    "collect_attributes",
    "collect_report",
    "normalize_endpoint",
    "private_url",
    "shape_of",
    "strong_marker",
    "boundary_of",
    "describe_exchange",
    "is_api_like",
    "is_speculative_headers",
    "tool_of",
    "browser_incoherence",
    "presents_as_browser",
    "watchworthy",
    "request_kind",
    "path_traits",
    "BENIGN_TOOL_FAMILIES",
    "Allowance",
    "normalize_ip",
    "parse_ip",
    "format_ip",
    "parse_cidr",
    "ip_in_ranges",
    "is_public_ip",
    "address_key",
    "detect_platform",
    "resolve_client_address",
    "client_ip_mode_problem",
    "ResolvedAddress",
    "CanonicalPath",
    "canonical_path",
    "decode_once",
    "normalize_segments",
    "matches_either",
    "matches_both",
    "is_source_map_path",
    "is_visitor_id",
    "WEBHOOK_SIGNATURE_HEADER",
    "LEGACY_WEBHOOK_SIGNATURE_HEADER",
    "WEBHOOK_TOLERANCE_SECONDS",
    "WebhookError",
    "WebhookErrorCode",
    "sign_webhook_payload",
    "parse_webhook_signature",
    "verify_webhook_signature",
]

# JavaScript's \s: Unicode White_Space plus U+FEFF. Used inside character classes.
_JS_WS = "\t\n\v\f\r    -     　﻿"
_S = "[" + _JS_WS + "]"
# The same characters, spelled out for str.strip (JavaScript's String.prototype.trim).
_JS_TRIM = "\t\n\v\f\r \u00a0\u1680" + "".join(chr(c) for c in range(0x2000, 0x200B)) + "\u2028\u2029\u202f\u205f\u3000\ufeff"
# JavaScript's `.` without the s flag: anything but a line terminator.
_JS_DOT = "[^\n\r\u2028\u2029]"


def js_trim(s: str) -> str:
    """``s.trim()`` as JavaScript does it (its white space set differs a little from str.strip's)."""
    return s.strip(_JS_TRIM)


SESSION_COOKIE = "_s"
VERDICT_COOKIE = "_sv"


def now_ms() -> int:
    return int(time.time() * 1000)


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


_SURROGATE = re.compile("[\ud800-\udfff]")


def utf8(s: str) -> bytes:
    """A string's UTF-8 bytes as Node encodes them: a lone surrogate becomes U+FFFD."""
    try:
        return s.encode("utf-8")
    except UnicodeEncodeError:
        return _SURROGATE.sub("�", s).encode("utf-8")


def keyed_hash(secret: str) -> Callable[[str], str]:
    """``hash(s)``: HMAC-SHA256 with the site's secret, base64url, first 16 characters."""
    key = utf8(secret)

    def h(s: str) -> str:
        return b64url(hmac.new(key, utf8(s), hashlib.sha256).digest())[:16]

    return h


# ---------------------------------------------------------------------------------------------
# Site keys: ivk.<siteId>.v<version>.<secret>. The same key spelled rgk.… (before 0.15, when Invarity
# was Reguard) parses the same, and bare secrets (the format before v0.4) still parse, without a site.
# ---------------------------------------------------------------------------------------------

SITE_KEY_PREFIX = "ivk"
LEGACY_SITE_KEY_PREFIX = "rgk"
"""The prefix keys had before 0.15: the same key, still accepted everywhere."""
_KEY_SECRET = re.compile(r"[\w-]+", re.ASCII)
_KEY_VERSION = re.compile(r"v(\d+)", re.ASCII)


class ParsedSiteKey:
    __slots__ = ("site", "version", "secret")

    def __init__(self, secret: str, site: Optional[str] = None, version: Optional[int] = None) -> None:
        self.secret = secret
        self.site = site
        self.version = version

    def to_dict(self) -> Dict[str, Any]:
        d: Dict[str, Any] = {}
        if self.site is not None:
            d["site"] = self.site
        if self.version is not None:
            d["version"] = self.version
        d["secret"] = self.secret
        return d

    def __repr__(self) -> str:  # never shows the secret
        return f"ParsedSiteKey(site={self.site!r}, version={self.version!r})"


def format_site_key(site: str, version: int, secret: str) -> str:
    return f"{SITE_KEY_PREFIX}.{site}.v{version}.{secret}"


def parse_site_key(key: Optional[str]) -> Optional[ParsedSiteKey]:
    k = js_trim(key or "")
    if not k:
        return None
    if not k.startswith(SITE_KEY_PREFIX + ".") and not k.startswith(LEGACY_SITE_KEY_PREFIX + "."):
        return ParsedSiteKey(k) if _KEY_SECRET.fullmatch(k) else None
    parts = k.split(".")
    if len(parts) < 4:
        return None
    secret = parts[-1]
    version = _KEY_VERSION.fullmatch(parts[-2])
    site = ".".join(parts[1:-2])
    if not version or not site or not _KEY_SECRET.fullmatch(secret):
        return None
    return ParsedSiteKey(secret, site, int(version.group(1)))


# Headers a site's own server adds when it passes /_s/* on: the site tag and the visitor's keyed hash,
# both signed with the site key. Servers on 0.14 and older send them as x-reguard-*.
SITE_TAG_HEADER = "x-invarity-site"
VISITOR_HEADER = "x-invarity-visitor"


def is_reserved_header(name: str) -> bool:
    """A header only a site's server may set (a lower-case name): never passed on from a visitor, in either spelling."""
    return name.startswith("x-invarity-") or name.startswith("x-reguard-")


# ---------------------------------------------------------------------------------------------
# Cookies and signed verdicts
# ---------------------------------------------------------------------------------------------


def cookie_value(header: Optional[str], name: str) -> Optional[str]:
    """Read one cookie from a Cookie header."""
    if not header:
        return None
    for part in header.split(";"):
        i = part.find("=")
        if i > 0 and part[:i].strip() == name:
            return part[i + 1 :].strip()
    return None


_ATOB_WS = re.compile(r"[\t\n\f\r ]")
_B64_CHARS = re.compile(r"[A-Za-z0-9+/]*")


def _unb64url(s: str) -> bytes:
    """Decode exactly as the TypeScript does (`atob` after mapping and padding): raises on bad input."""
    t = s.replace("-", "+").replace("_", "/")
    t = t + "==="[(len(t) + 3) % 4 :]
    t = _ATOB_WS.sub("", t)
    if len(t) % 4 == 0:
        if t.endswith("=="):
            t = t[:-2]
        elif t.endswith("="):
            t = t[:-1]
    if len(t) % 4 == 1 or not _B64_CHARS.fullmatch(t):
        raise ValueError("bad base64")
    return base64.b64decode(t + "=" * (-len(t) % 4))


def sign_verdict(secret: str, payload: Mapping[str, Any]) -> str:
    """The collector's token format (tests and tools only: servers verify, they never sign)."""
    body = b64url(utf8(json.dumps(payload, separators=(",", ":"), ensure_ascii=False)))
    sig = hmac.new(utf8(secret), ("v1." + body).encode("ascii"), hashlib.sha256).digest()
    return f"v1.{body}.{b64url(sig)}"


def _is_one(v: Any) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool) and v == 1


MAX_VERDICT_SIGNATURES = 4
"""The most signatures a verdict may carry; one with more is refused unread."""


def verify_verdict(
    secret: str,
    token: Optional[str],
    site: Optional[str] = None,
    sid: Optional[str] = None,
    now: Optional[float] = None,
) -> Optional[Dict[str, Any]]:
    """
    The payload if the token is authentic, unexpired and (when given) for this site and session;
    otherwise None. Never raises. A token carries one signature per key that may verify it (during
    a key rotation, the old key's and the new key's): any one matching ``secret`` will do.
    """
    try:
        if not token:
            return None
        parts = token.split(".")
        v = parts[0] if len(parts) > 0 else None
        body = parts[1] if len(parts) > 1 else None
        sigs = parts[2:]
        if v != "v1" or not body or not sigs or len(sigs) > MAX_VERDICT_SIGNATURES or not all(sigs):
            return None
        expected = hmac.new(utf8(secret), utf8("v1." + body), hashlib.sha256).digest()
        if not any(hmac.compare_digest(expected, _unb64url(sig)) for sig in sigs):
            return None
        p = json.loads(_unb64url(body).decode("utf-8", errors="replace"), parse_constant=_no_constants)
        if not isinstance(p, dict) or not _is_one(p.get("v")):
            return None
        if p["exp"] < (now if now is not None else now_ms()):
            return None
        if site is not None and p.get("site") != site:
            return None
        if sid is not None and p.get("sid") != sid:
            return None
        return p
    except Exception:
        return None


def _no_constants(name: str) -> Any:
    raise ValueError(f"{name} is not JSON")


_VISITOR_ID = re.compile(r"vis_[\w-]{22}", re.ASCII)


def is_visitor_id(v: Any) -> bool:
    """A visitor id as Invarity issues them (collector 0.9+): ``vis_`` followed by 22 characters."""
    return isinstance(v, str) and _VISITOR_ID.fullmatch(v) is not None


# ---------------------------------------------------------------------------------------------
# collect: what a site lets Invarity receive
# ---------------------------------------------------------------------------------------------

PAGES = ("masked", "hashed", "off")
ADDRESSES = ("hashed", "off")
_SKIP_PATTERN = re.compile(r"/[\w\-.~%!$&'()*+;=:@/]{0,199}", re.ASCII)
MAX_SKIP = 50


class CollectSettings:
    __slots__ = ("pages", "addresses", "behavior", "requests", "skip")

    def __init__(self, pages: str = "masked", addresses: str = "hashed", behavior: bool = True, requests: bool = True, skip: Optional[List[str]] = None) -> None:
        self.pages = pages
        self.addresses = addresses
        self.behavior = behavior
        self.requests = requests
        self.skip = list(skip or [])

    def to_dict(self) -> Dict[str, Any]:
        return {"pages": self.pages, "addresses": self.addresses, "behavior": self.behavior, "requests": self.requests, "skip": list(self.skip)}

    def __repr__(self) -> str:
        return f"CollectSettings({self.to_dict()!r})"


def _flag(v: Any) -> Optional[bool]:
    if isinstance(v, bool):
        return v
    if not isinstance(v, str):
        return None
    s = v.strip().lower()
    if s in ("on", "true", "1", "yes"):
        return True
    if s in ("off", "false", "0", "no"):
        return False
    return None


def _js(v: Any) -> str:
    try:
        return json.dumps(v, ensure_ascii=False)
    except Exception:
        return repr(v)


def resolve_collect(input: Any, warn: Callable[[str], None] = lambda m: None) -> CollectSettings:
    """
    The settings ``input`` asks for. Anything unrecognized is reported through ``warn`` and replaced
    by its default; unknown fields are ignored; a field set to None counts as not given.
    """
    out = CollectSettings()
    if input is None:
        return out
    if not isinstance(input, Mapping):
        warn("collect should be a dict; using the defaults")
        return out

    def bad(name: str, value: Any, allowed: str) -> None:
        warn(f"collect.{name} = {_js(value)} isn't {allowed}; using the default")

    pages = input.get("pages")
    if pages is not None:
        if isinstance(pages, str) and pages in PAGES:
            out.pages = pages
        else:
            bad("pages", pages, '"masked", "hashed" or "off"')
    addresses = input.get("addresses")
    if addresses is not None:
        if isinstance(addresses, str) and addresses in ADDRESSES:
            out.addresses = addresses
        else:
            bad("addresses", addresses, '"hashed" or "off"')
    for name in ("behavior", "requests"):
        raw = input.get(name)
        if raw is None:
            continue
        f = _flag(raw)
        if f is None:
            bad(name, raw, "true or false")
        else:
            setattr(out, name, f)
    skip = input.get("skip")
    if skip is not None:
        items: Optional[Sequence[Any]]
        if isinstance(skip, str):
            items = skip.split(",")
        elif isinstance(skip, (list, tuple)):
            items = skip
        else:
            items = None
        if items is None:
            bad("skip", skip, "a list of paths")
        else:
            for raw in items:
                p = raw.strip() if isinstance(raw, str) else raw
                if p == "":
                    continue
                if isinstance(p, str) and _SKIP_PATTERN.fullmatch(p) and len(out.skip) < MAX_SKIP:
                    out.skip.append(p)
                else:
                    bad("skip", p, f'a path that starts with "/" (at most {MAX_SKIP} of them)')
    return out


_QUERY_OR_FRAGMENT = re.compile(r"[?#]")


def skip_matcher(patterns: Sequence[str], ignore_case: bool = False) -> Callable[[str], bool]:
    """
    A matcher for skip patterns: ``*`` matches any characters (slashes included), and a pattern
    ending in "/*" also matches the path without it ("/account/*" covers "/account"). Query and
    fragment are ignored. Exemptions (block.allow) match exactly; protections use protection_matcher.
    """
    if not patterns:
        return lambda path: False
    compiled = []
    any_chars = _JS_DOT + "*"  # JavaScript's .* never crosses a line break (a decoded %0D, %0A)
    # JavaScript's i flag (without u) never folds a non-ASCII character into an ASCII one: re.ASCII keeps
    # the Kelvin sign or a dotless i from matching a letter of the pattern, as in Node. (Patterns are
    # ASCII: the options take nothing else.)
    flags = re.I | re.ASCII if ignore_case else 0
    for p in patterns:
        tail = p.endswith("/*")
        body = any_chars.join(re.escape(part) for part in (p[:-2] if tail else p).split("*"))
        compiled.append(re.compile(body + ("(?:/" + any_chars + ")?" if tail else ""), flags))

    def match(path: str) -> bool:
        p = _QUERY_OR_FRAGMENT.split(path, 1)[0]
        return any(r.fullmatch(p) for r in compiled)

    return match


def protection_matcher(patterns: Sequence[str]) -> Callable[[str], bool]:
    """
    A matcher for protections (require, collect.skip, ignore): as skip_matcher, ignoring case, since
    servers that match paths case-insensitively (Express by default, files on macOS and Windows)
    serve /API/x as /api/x.
    """
    return skip_matcher(patterns, True)


def collect_attributes(c: CollectSettings) -> Dict[str, str]:
    """The script tag's data-* attributes for the settings that differ from the defaults."""
    a: Dict[str, str] = {}
    if c.pages != "masked":
        a["data-pages"] = c.pages
    if c.addresses != "hashed":
        a["data-addresses"] = c.addresses
    if not c.behavior:
        a["data-behavior"] = "off"
    if c.skip:
        a["data-skip"] = ",".join(c.skip)
    return a


def collect_report(c: CollectSettings) -> Dict[str, Any]:
    return {"pages": c.pages, "addresses": c.addresses, "behavior": c.behavior}


# ---------------------------------------------------------------------------------------------
# exchange: what the server side may learn about one request without keeping its values
# ---------------------------------------------------------------------------------------------

IGNORED_PARAMS = frozenset(["_rsc", "_", "cb", "ts", "t", "_t", "v", "nocache", "__nextDataReq", "__nextLocale"])
_PAGE_KEYS = frozenset(["page", "p", "offset", "skip", "start", "cursor", "after", "from"])

_STRONG = [
    re.compile("['\"`]" + _S + "*(?:or|and|union|select|order" + _S + "+by|--|#|;|\\))", re.I | re.ASCII),
    re.compile(
        "\\bunion" + _S + "+(?:all" + _S + "+)?select\\b|\\bsleep" + _S + "*\\(|\\bbenchmark" + _S + "*\\(|\\bwaitfor" + _S + "+delay\\b|\\bxp_cmdshell\\b",
        re.I | re.ASCII,
    ),
    re.compile(r"\.\.[/\\]"),
    re.compile(r"\$\{[^}]*\}|\{\{[^}]*\}\}|<%[\s\S]*%>"),
    re.compile("<" + _S + "*/?" + _S + "*(?:script|iframe|svg|img)\\b|javascript:|\\bon(?:error|load)" + _S + "*=", re.I | re.ASCII),
    re.compile(r"%[0-9a-f]{2}", re.I),
    re.compile("\x00"),
]

_DIGITS = re.compile(r"\d+", re.ASCII)
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)
_HEX16 = re.compile(r"[0-9a-f]{16,}", re.I)
_EMAILISH = re.compile(r"@|%40", re.I)
_TOKEN_CHARS = re.compile(r"[A-Za-z0-9_-]{16,}", re.ASCII)
_DOTTED = re.compile(r"[A-Za-z0-9_-]{10,}(?:\.[A-Za-z0-9_-]{10,}){1,2}", re.ASCII)
_ENCODED_CHARS = re.compile(r"[A-Za-z0-9_%=+-]{16,}", re.ASCII)
_ENCODED_MARK = re.compile(r"=|%2[bf]|%3d", re.I)


def _opaque(s: str) -> bool:
    """A long opaque token: the same rule as opaque() in packages/shared/src/exchange.ts."""
    if _DOTTED.fullmatch(s):
        return True
    if _ENCODED_CHARS.fullmatch(s) and _ENCODED_MARK.search(s):
        return True
    if not _TOKEN_CHARS.fullmatch(s):
        return False
    digits = sum(c.isdigit() for c in s)
    letters = sum(("a" <= c <= "z") or ("A" <= c <= "Z") for c in s)
    upper = any("A" <= c <= "Z" for c in s)
    lower = any("a" <= c <= "z" for c in s)
    return (digits > 1 and letters > 1) or (upper and lower) or (digits > 0 and letters > 1 and "-" not in s)


def normalize_endpoint(path: str) -> str:
    """Path with id-like segments masked: numbers, UUIDs, hex, emails, long opaque tokens."""

    def seg(s: str) -> str:
        if _DIGITS.fullmatch(s):
            return ":n"
        if _UUID.fullmatch(s):
            return ":uuid"
        if _HEX16.fullmatch(s):
            return ":hex"
        if _EMAILISH.search(s):
            return ":email"
        if _opaque(s):
            return ":id"
        return s

    return "/".join(seg(s) for s in path.split("/"))


def url_search_params(s: str) -> List[Tuple[str, str]]:
    """``new URLSearchParams(s)``: application/x-www-form-urlencoded pairs, in order."""
    if s.startswith("?"):
        s = s[1:]
    out: List[Tuple[str, str]] = []
    for piece in s.split("&"):
        if not piece:
            continue
        name, _, value = piece.partition("=")
        out.append((unquote_plus(name, encoding="utf-8", errors="replace"), unquote_plus(value, encoding="utf-8", errors="replace")))
    return out


def _split_url(url: str) -> Tuple[str, Optional[str]]:
    """``const [path, query] = url.split("?")``: everything after a second "?" is dropped."""
    parts = url.split("?")
    return parts[0], (parts[1] if len(parts) > 1 else None)


def private_url(url: str) -> str:
    """A URL as it may leave a site's server: masked path, parameter names, no values."""
    path, query = _split_url(url)
    names: List[str] = []
    if query:
        seen = set()
        for k, _ in url_search_params(query):
            if k not in seen:
                seen.add(k)
                names.append(k)
    return normalize_endpoint(path) + ("?" + "&".join(n + "=" for n in names) if names else "")


_SHAPE_INT = re.compile(r"-?\d+", re.ASCII)
_SHAPE_DECIMAL = re.compile(r"-?\d*\.\d+", re.ASCII)
_SHAPE_BOOL = re.compile(r"(?:true|false)", re.I)
_SHAPE_EMAIL = re.compile("[^" + _JS_WS + "@]+@[^" + _JS_WS + "@]+\\.[^" + _JS_WS + "@]+")
_SHAPE_SLUG = re.compile(r"[a-z0-9]+(?:[-_.][a-z0-9]+)+", re.I | re.ASCII)
_SHAPE_WORD = re.compile(r"[^\W_]+")  # letters and numbers in any script: JS [\p{L}\p{N}]+ with the u flag


def shape_of(v: str) -> str:
    if v == "":
        return "empty"
    if _SHAPE_INT.fullmatch(v):
        return "int"
    if _SHAPE_DECIMAL.fullmatch(v):
        return "decimal"
    if _SHAPE_BOOL.fullmatch(v):
        return "bool"
    if _UUID.fullmatch(v):
        return "uuid"
    if _HEX16.fullmatch(v):
        return "hex"
    if _SHAPE_EMAIL.fullmatch(v):
        return "email"
    if _SHAPE_SLUG.fullmatch(v):
        return "slug"
    if _SHAPE_WORD.fullmatch(v):
        return "word"
    return "text"


def strong_marker(v: str) -> bool:
    return any(r.search(v) for r in _STRONG)


_ZEROS = re.compile(r"-?0+", re.ASCII)


def boundary_of(v: str) -> Optional[str]:
    if not _SHAPE_INT.fullmatch(v):
        return None
    if _ZEROS.fullmatch(v):
        return "zero"
    if v.startswith("-"):
        return "neg"
    if len(v) >= 10:
        return "overflow"
    return None


def js_number(x: Any) -> str:
    """``String(n)`` for a JSON number, as JavaScript writes it (10.0 → "10", 1e21 → "1e+21")."""
    if isinstance(x, bool):
        return "true" if x else "false"
    if isinstance(x, int):
        if -(2**53) < x < 2**53:
            return str(x)
        x = float(x)
    if math.isnan(x):
        return "NaN"
    if math.isinf(x):
        return "Infinity" if x > 0 else "-Infinity"
    if x == 0:
        return "0"
    if x.is_integer() and abs(x) < 1e21:
        return str(int(x))
    r = repr(x)
    if 1e-6 <= abs(x) < 1e21:
        return format(Decimal(r), "f") if "e" in r else r
    mantissa, _, exponent = r.partition("e")
    if not exponent:
        return r
    e = int(exponent)
    return f"{mantissa}e{'+' if e >= 0 else '-'}{abs(e)}"


_ARRAY_INDEX = re.compile(r"0|[1-9][0-9]*")


def js_keys(d: Mapping[str, Any]) -> List[str]:
    """Object key order as JavaScript enumerates it: array-index keys ascending, then the rest in order."""
    keys = list(d.keys())
    index = [k for k in keys if isinstance(k, str) and _ARRAY_INDEX.fullmatch(k) and int(k) < 2**32 - 1]
    if not index:
        return keys
    index.sort(key=int)
    rest = [k for k in keys if k not in set(index)]
    return index + rest


def js_json(v: Any) -> str:
    """``JSON.stringify(v)`` for parsed JSON values."""
    if v is None:
        return "null"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, (int, float)):
        if isinstance(v, float) and (math.isnan(v) or math.isinf(v)):
            return "null"
        return js_number(v)
    if isinstance(v, str):
        return json.dumps(v, ensure_ascii=False)
    if isinstance(v, (list, tuple)):
        return "[" + ",".join(js_json(x) for x in v) + "]"
    if isinstance(v, Mapping):
        return "{" + ",".join(json.dumps(str(k), ensure_ascii=False) + ":" + js_json(v[k]) for k in js_keys(v)) + "}"
    return json.dumps(str(v), ensure_ascii=False)


def js_slice(s: str, n: int) -> str:
    """``s.slice(0, n)``: n UTF-16 code units (a character outside the BMP counts two)."""
    if len(s) * 2 <= n:
        return s
    units = 0
    for i, ch in enumerate(s):
        w = 2 if ord(ch) > 0xFFFF else 1
        if units + w > n:
            if w == 2 and units + 1 == n:
                return s[:i] + chr(0xD800 + ((ord(ch) - 0x10000) >> 10))
            return s[:i]
        units += w
    return s


def describe_exchange(hash: Callable[[str], str], x: Mapping[str, Any]) -> Dict[str, Any]:
    """``hash(name=value)`` must be a keyed hash (HMAC with a per-site key)."""
    path, query = _split_url(x["url"])
    query = query or ""
    params: Dict[str, Any] = {}
    page_value: List[Any] = [None]

    def add(name: str, value: str, shape: Optional[str] = None, scanned: bool = True) -> None:
        p: Dict[str, Any] = {"h": hash(f"{name}={value}"), "shape": shape if shape is not None else shape_of(value)}
        if scanned:
            if strong_marker(value):
                p["strong"] = True
            b = boundary_of(value)
            if b:
                p["boundary"] = b
        params[name] = p
        bare = (name[5:] if name.startswith("body.") else name).lower()
        if bare in _PAGE_KEYS and _DIGITS.fullmatch(value):
            n = int(value)
            page_value[0] = n if n < 2**53 else float(n)

    for k, v in url_search_params(query):
        if k not in IGNORED_PARAMS:
            add(k, v)
    body = x.get("requestBody") or ""
    ct = (x.get("requestContentType") or "").lower()
    if body:
        try:
            if "json" in ct:
                parsed = json.loads(body, parse_constant=_no_constants)
                if isinstance(parsed, dict):
                    for k in js_keys(parsed):
                        v = parsed[k]
                        name = f"body.{k}"
                        # Only strings and numbers are scanned: booleans, nulls and nested structures are
                        # the app's own encoding, not something a person typed or a prober chose.
                        if isinstance(v, str):
                            add(name, v)
                        elif isinstance(v, bool):
                            add(name, "true" if v else "false", "bool", False)
                        elif isinstance(v, (int, float)):
                            add(name, js_number(v))
                        elif v is None:
                            add(name, "null", "empty", False)
                        else:
                            add(name, js_slice(js_json(v), 256), "json", False)
            elif "x-www-form-urlencoded" in ct:
                for k, v in url_search_params(body):
                    add(f"body.{k}", v)
        except Exception:
            pass  # unparseable body: sizes only
    list_length: Optional[int] = None
    head = x.get("responseHead") or ""
    if "json" in (x.get("responseContentType") or "") and head:
        try:
            parsed = json.loads(head, parse_constant=_no_constants)
            if isinstance(parsed, list):
                list_length = len(parsed)
            elif isinstance(parsed, dict):
                for k in js_keys(parsed):
                    if isinstance(parsed[k], list):
                        list_length = len(parsed[k])
                        break
        except Exception:
            pass
    return {
        "method": x["method"],
        "endpoint": normalize_endpoint(path),
        "item": hash(f"path:{path}"),
        "params": params,
        "requestBytes": x["requestBytes"],
        "status": x["status"],
        "responseBytes": x["responseBytes"],
        "listLength": list_length,
        "pageValue": page_value[0],
    }


def is_api_like(url: str, response_content_type: str, request_bytes: float) -> bool:
    """Requests worth describing: APIs, RSC payloads, JSON, form posts."""
    ct = response_content_type.lower()
    return url.startswith("/api/") or "_rsc=" in url or "json" in ct or "x-component" in ct or request_bytes > 0


_SPECULATIVE = re.compile(r"prefetch|prerender", re.I)


def is_speculative_headers(get: Callable[[str], Optional[str]]) -> bool:
    """Requests the browser or framework issued on speculation (router prefetch, prerender), not the visitor."""
    if get("next-router-prefetch") is not None:
        return True
    purpose = get("sec-purpose")
    if purpose is None:
        purpose = get("purpose")
    return bool(_SPECULATIVE.search(purpose or ""))


# ---------------------------------------------------------------------------------------------
# tools: reverse-engineering and extraction tools, recognized from the requests they send
# ---------------------------------------------------------------------------------------------

BENIGN_TOOL_FAMILIES = frozenset(["search_bot", "monitor"])

_TOOLS: List[Tuple["re.Pattern[str]", str, str]] = [
    (re.compile(p, re.I | re.ASCII), family, tool)
    for p, family, tool in [
        (r"fuzz faster u fool", "scanner", "ffuf"),
        (r"^feroxbuster/", "scanner", "feroxbuster"),
        (r"^gobuster/", "scanner", "gobuster"),
        (r"\bnikto\b", "scanner", "nikto"),
        (r"^sqlmap/", "scanner", "sqlmap"),
        (r"wpscan", "scanner", "wpscan"),
        (r"nuclei", "scanner", "nuclei"),
        (r"dirbuster|\bdirb\b|wfuzz|\bdirsearch\b", "scanner", "dirbuster"),
        (r"xnlinkfinder", "scanner", "xnlinkfinder"),
        (
            r"zgrab|masscan|nmap scripting engine|nessus|qualys|acunetix|netsparker|burp ?suite|owasp ?zap|zaproxy|arachni|w3af|whatweb|wappalyzer",
            "scanner",
            "scanner",
        ),
        (r"httrack", "cloner", "httrack"),
        (r"^wget/", "cloner", "wget"),
        (r"website ?(?:copier|downloader|ripper)|sitesucker|webcopy|teleport ?pro|offline ?explorer|webzip|pagenest", "cloner", "site-copier"),
        (r"katana", "crawler", "katana"),
        (r"gospider", "crawler", "gospider"),
        (r"hakrawler", "crawler", "hakrawler"),
        (r"colly", "crawler", "colly"),
        (r"^scrapy/", "crawler", "scrapy"),
        (r"crawl4ai", "crawler", "crawl4ai"),
        (r"firecrawl", "ai_crawler", "firecrawl"),
        (
            r"gptbot|chatgpt-user|oai-searchbot|claudebot|claude-user|claude-searchbot|anthropic-ai|perplexitybot|perplexity-user|\bccbot\b|bytespider|amazonbot|meta-external(?:agent|fetcher)|applebot-extended|cohere-ai|diffbot|youbot|imagesiftbot|timpibot|omgili|ai2bot|duckassistbot|mistralai-user|novaact",
            "ai_crawler",
            "ai-crawler",
        ),
        (
            r"googlebot|google-inspectiontool|bingbot|duckduckbot|baiduspider|yandex(?:bot)?/|applebot/|slurp|slackbot|twitterbot|facebookexternalhit|linkedinbot|discordbot|telegrambot|whatsapp|pinterestbot|embedly|redditbot|skypeuripreview|iframely|ahrefsbot|mj12bot|dotbot|petalbot|seznambot|qwantify|mojeek|coccocbot|yeti/|naverbot",
            "search_bot",
            "search-or-preview-bot",
        ),
        (r"uptimerobot|pingdom|statuscake|datadog|newrelic|site24x7|better ?uptime|betterstack|checkly|freshping|hetrixtools|uptime-kuma", "monitor", "uptime-monitor"),
        (r"screaming frog|sitebulb|deepcrawl|lumar|ahrefs(?:site)?audit|semrush|w3c_validator|w3c-checklink|ia_archiver|archive\.org_bot", "monitor", "site-audit"),
        (r"\bsentry/|rollbar|bugsnag|raygun|trackjs|honeybadger", "monitor", "error-tracker"),
        (r"headlesschrome", "headless_browser", "headless-chrome"),
        (
            r"^(?:python-requests|python-urllib|python-httpx|aiohttp|httpx|curl/|go-http-client|okhttp|java/|apache-httpclient|libwww-perl|lwp::|ruby|faraday|node-fetch|undici|axios|got \(|node\Z|deno/|bun/|guzzlehttp|restsharp|postmanruntime|insomnia|k6/|hey/|apachebench|wrk|httpie)",
            "http_library",
            "http-library",
        ),
    ]
]


def tool_of(user_agent: Optional[str]) -> Optional[Dict[str, str]]:
    """The tool a request's user agent names, if any. An empty user agent counts as a bare HTTP client."""
    ua = (user_agent or "").strip()
    if not ua:
        return {"family": "http_library", "tool": "no-user-agent"}
    for r, family, tool in _TOOLS:
        if r.search(ua):
            return {"family": family, "tool": tool}
    return None


_MOZILLA = re.compile(r"Mozilla/5\.0 \(")
_SPACES = re.compile(r" {2,}")
_CHROME = re.compile(r"(?:Chrome|CriOS)/(\d+)", re.ASCII)
_FIREFOX = re.compile(r"(?:Firefox|FxiOS)/(\d+)", re.ASCII)
_SAFARI = re.compile(r"Version/(\d+)[.\d]* (?:Mobile/\w+ )?Safari/", re.ASCII)
_HINTED = re.compile('"Chromium";' + _S + '*v="(\\d+)"', re.ASCII)


def browser_incoherence(h: Mapping[str, Any]) -> List[str]:
    """Ways a request claiming to be a browser does not behave like one (see the TypeScript original)."""
    ua = h.get("userAgent") or ""
    if not _MOZILLA.match(ua) or tool_of(ua):
        return []
    reasons: List[str] = []
    if not h.get("acceptLanguage"):
        reasons.append("no_accept_language")
    if _SPACES.search(ua) or _SPACES.search(h.get("accept") or ""):
        reasons.append("header_whitespace")
    chrome = _CHROME.search(ua)
    firefox = _FIREFOX.search(ua)
    safari = _SAFARI.search(ua)
    first = chrome or firefox or safari
    version = int(first.group(1)) if first else 0
    modern = bool((chrome and version >= 90) or (firefox and version >= 90) or (safari and version >= 17))
    secure = h.get("secure")
    if secure is not False and modern and not h.get("secFetchMode"):
        reasons.append("no_fetch_metadata")
    sec_ch_ua = h.get("secChUa")
    if secure is not False and sec_ch_ua and chrome and "CriOS" not in ua:
        hinted = _HINTED.search(sec_ch_ua)
        if hinted and int(hinted.group(1)) != int(chrome.group(1)):
            reasons.append("client_hints_version_mismatch")
        if '"HeadlessChrome"' in sec_ch_ua and "HeadlessChrome" not in ua:
            reasons.append("client_hints_headless_mismatch")
    return reasons


def presents_as_browser(h: Mapping[str, Any]) -> bool:
    """
    Whether a request presents as a person's browser: a browser's user agent (not a tool's), the
    fetch metadata every current browser sends to a secure origin (``secFetchDest``), and nothing
    incoherent (Accept-Language present, client hints matching the user agent). A script that adds
    one browser header doesn't pass. Such requests get to run the page and earn their own verdict:
    pace and claims keyed by an address never apply to them.
    """
    ua = h.get("userAgent") or ""
    if not _MOZILLA.match(ua) or not h.get("secFetchDest"):
        return False
    tool = tool_of(ua)
    if tool and tool["family"] != "headless_browser":
        return False
    return not browser_incoherence(h)


SENSITIVE_PATH = re.compile(
    r"^/(\.env|\.git|\.svn|\.hg|\.DS_Store|\.aws|\.ssh|\.htaccess|\.htpasswd|web\.config|wp-admin|wp-login\.php|xmlrpc\.php|phpinfo|phpmyadmin|server-status|server-info|actuator|backup|dump\.sql|config\.(?:json|ya?ml|php|js)|swagger|openapi|api-docs|admin|debug|console)(?=\Z|[/.?#_-])",
    re.I | re.ASCII,
)
DISCOVERY_FILE = re.compile(
    r"/(?:robots\.txt|sitemap[\w-]*\.xml(?:\.gz)?|\.well-known/security\.txt|security\.txt|humans\.txt|crossdomain\.xml|asset-manifest\.json|_next/static/[^/]+/_buildManifest\.js)",
    re.I | re.ASCII,
)
_BROWSER_AUTOMATIC = re.compile(
    r"/(?:favicon\.ico|apple-touch-icon[\w.-]*\.png|browserconfig\.xml|site\.webmanifest|manifest\.json|\.well-known/appspecific/)",
    re.I | re.ASCII,
)


def watchworthy(w: Mapping[str, Any]) -> bool:
    """Should cookieless traffic like this be watched as a visitor investigation?"""
    tool = tool_of(w.get("userAgent"))
    # A headless browser runs the page like any browser: the SDK's own probes judge it.
    if tool and tool["family"] != "headless_browser":
        return tool["family"] not in BENIGN_TOOL_FAMILIES
    if browser_incoherence(w):
        return True
    t = w.get("traits") or path_traits(w.get("path") or "")
    if t.get("family") or t.get("discovery") or t.get("map"):
        return True
    if t.get("auto"):
        return False
    return w.get("status") in (404, 405, 410)


_DOC_EXT = re.compile(r"\.(?:html?|php|aspx?|jsp)\Z", re.I)
_STATIC_EXT = re.compile(r"\.[a-z0-9]{1,6}\Z", re.I | re.ASCII)
_MAP = re.compile(r"\.map\Z", re.I)
_SCRIPT = re.compile(r"\.(?:m?js|cjs)\Z", re.I)
_RANDOM = re.compile(r"[0-9a-f]{32,}", re.I)


def request_kind(url: str, rsc: bool = False) -> str:
    """Page, API call, React Server Components payload or file, from the path, query and the `rsc` header."""
    path = url.split("?")[0]
    if rsc or "_rsc=" in url:
        return "rsc"
    if path.startswith("/api/"):
        return "api"
    if _DOC_EXT.search(path):
        return "document"
    if _STATIC_EXT.search(path) or path.startswith("/_next/"):
        return "static"
    return "document"


def path_traits(url: str, rsc: bool = False) -> Dict[str, Any]:
    path = url.split("?")[0]
    t: Dict[str, Any] = {"kind": request_kind(url, rsc)}
    m = SENSITIVE_PATH.search(path)
    if m:
        fam = m.group(1).lower()
        # Families, not paths: four /admin pages are one family; a scanner tries many.
        t["family"] = fam if fam.startswith(".") else fam.split(".", 1)[0]
    if DISCOVERY_FILE.fullmatch(path):
        t["discovery"] = path.lower()
    if _BROWSER_AUTOMATIC.match(path):
        t["auto"] = True
    if _MAP.search(path):
        t["map"] = True
    if _SCRIPT.search(path):
        t["script"] = True
    if _RANDOM.search(path):
        t["random"] = True
    return t


def is_source_map(path: str) -> bool:
    return bool(_MAP.search(path))


# ---------------------------------------------------------------------------------------------
# Token buckets
# ---------------------------------------------------------------------------------------------


class Allowance:
    """
    Token buckets, one per key: ``take`` answers whether this use still fits. Past ``max_keys``, the
    least recently used key is forgotten (it starts full again if it returns). Not thread-safe on
    its own: callers hold a lock. Times are epoch milliseconds.
    """

    __slots__ = ("capacity", "refill_per_ms", "max_keys", "_buckets")

    def __init__(self, capacity: float, refill_per_ms: float, max_keys: int = 100_000) -> None:
        self.capacity = capacity
        self.refill_per_ms = refill_per_ms
        self.max_keys = max_keys
        self._buckets: "OrderedDict[str, List[float]]" = OrderedDict()

    def take(self, key: str, now: Optional[float] = None) -> bool:
        b = self._refill(key, now_ms() if now is None else now)
        if b[0] < 1:
            return False
        b[0] -= 1
        return True

    def has(self, key: str, now: Optional[float] = None) -> bool:
        return self._refill(key, now_ms() if now is None else now)[0] >= 1

    def _refill(self, key: str, now: float) -> List[float]:
        prev = self._buckets.pop(key, None)
        b = [min(self.capacity, prev[0] + (now - prev[1]) * self.refill_per_ms), now] if prev else [self.capacity, now]
        self._buckets[key] = b  # most recent last, so the oldest go first when full
        if len(self._buckets) > self.max_keys:
            self._buckets.popitem(last=False)
        return b


# ---------------------------------------------------------------------------------------------
# The visitor's address, as a site's server can trust it (packages/shared/src/address.ts)
#
# X-Forwarded-For is a list every proxy appends to, so only its right end can be trusted: anything to
# the left of the last proxy you run was written by the client. "auto" never takes the first entry.
# In order it uses the host's own client header (when the host is known from the environment), then
# the chain [...X-Forwarded-For, connecting peer] read right to left: your own hops (private, loopback,
# shared-network) and CloudFront's origin-facing hops are skipped, a Cloudflare hop answers with
# cf-connecting-ip, and the first other address is the visitor. When no public address appears at all
# the request came from your own network: it is internal.
# ---------------------------------------------------------------------------------------------

PLATFORM_HEADERS: Dict[str, str] = {
    "fly": "fly-client-ip",
    "vercel": "x-vercel-forwarded-for",
    "railway": "x-real-ip",
    "netlify": "x-nf-client-connection-ip",
    "appengine": "x-appengine-user-ip",
    "workers": "cf-connecting-ip",
}

CLOUDFLARE_RANGES: Tuple[str, ...] = (
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
    "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
    "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
)  # fmt: skip

# CloudFront's origin-facing ranges (ip-ranges.amazonaws.com, service CLOUDFRONT_ORIGIN_FACING; checked
# 2026-12-04): the addresses CloudFront connects to origins from. Only CloudFront uses them.
CLOUDFRONT_RANGES: Tuple[str, ...] = (
    "13.124.199.0/24", "130.176.0.0/18", "130.176.128.0/21", "130.176.136.0/23", "130.176.140.0/22", "130.176.144.0/20",
    "130.176.160.0/19", "130.176.192.0/19", "130.176.64.0/21", "130.176.72.0/22", "130.176.76.0/24", "130.176.78.0/23",
    "130.176.80.0/22", "130.176.86.0/23", "130.176.88.0/21", "130.176.96.0/19", "15.158.0.0/16", "18.68.0.0/16",
    "204.246.166.0/24", "205.251.218.0/24", "24.110.128.0/17", "3.172.0.0/18", "3.172.64.0/18", "3.29.57.0/26",
    "51.72.40.128/28", "51.72.40.144/28", "51.72.96.0/23", "51.74.20.0/24", "51.74.21.0/24", "51.74.22.0/24",
    "52.46.0.0/18", "52.82.128.0/23", "52.82.134.0/23", "54.182.128.0/20", "54.182.144.0/21", "54.182.154.0/23",
    "54.182.156.0/22", "54.182.160.0/21", "54.182.172.0/22", "54.182.176.0/21", "54.182.184.0/22", "54.182.188.0/23",
    "54.182.224.0/21", "54.182.240.0/21", "54.182.248.0/22", "54.239.134.0/23", "54.239.170.0/23", "54.239.204.0/22",
    "54.239.208.0/21", "64.252.128.0/18", "64.252.64.0/18", "70.132.0.0/18", "2001:3fc6:4::/48", "2001:3fc6:5::/48",
    "2406:da10:847f:a100::/56", "2406:da11:438:2300::/56", "2406:da12:4b:c200::/56", "2406:da12:8b2e:9c00::/56", "2406:da14:17bd:2f00::/56", "2406:da14:80bb:ea00::/56",
    "2406:da16:c01:c200::/56", "2406:da18:9fa:1b00::/56", "2406:da19:e19:4a00::/56", "2406:da1a:6df:6c00::/56", "2406:da1b:e7c:ad00::/56", "2406:da1c:787:2b00::/56",
    "2406:da1c:8d8c:4600::/56", "2406:da1e:705:1600::/56", "2406:da1f:396:9100::/56", "2600:1f11:e79:a800::/56", "2600:1f13:417:4d00::/56", "2600:1f16:1923:3000::/56",
    "2600:1f17:4356:f100::/56", "2600:1f18:7530:7200::/56", "2600:1f1a:4568:b500::/56", "2600:1f1c:da:600::/56", "2600:1f1e:a7:2300::/56", "2600:9000:1000::/36",
    "2600:9000:5200::/40", "2600:9000:6000::/36", "2a05:d011:531:1800::/56", "2a05:d012:581:b400::/56", "2a05:d014:1362:b000::/56", "2a05:d016:9ed:de00::/56",
    "2a05:d018:1a3a:2d00::/56", "2a05:d019:80b:e300::/56", "2a05:d01a:8a9:be00::/56", "2a05:d01c:343:c300::/56", "2a05:d025:e59:fb00::/56",
)  # fmt: skip

# Headers whose value is always "address:port": the last ":port" is cut even from an IPv6 address
# written without brackets (CloudFront-Viewer-Address "2001:db8::1:443" is 2001:db8::1, port 443).
PORT_SUFFIXED_HEADERS: Tuple[str, ...] = ("cloudfront-viewer-address",)

NON_PUBLIC_RANGES: Tuple[str, ...] = (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
    "::/128", "::1/128", "fc00::/7", "fe80::/10",
)  # fmt: skip

MAX_FORWARDED = 32


def detect_platform(env: Optional[Mapping[str, str]]) -> Optional[str]:
    """The host, from environment variables it sets for every app (None when not one of the known hosts)."""
    if not env:
        return None
    if env.get("FLY_APP_NAME"):
        return "fly"
    if env.get("VERCEL"):
        return "vercel"
    if env.get("RAILWAY_ENVIRONMENT_ID") or env.get("RAILWAY_PROJECT_ID") or env.get("RAILWAY_ENVIRONMENT"):
        return "railway"
    if env.get("NETLIFY"):
        return "netlify"
    if env.get("GAE_APPLICATION"):
        return "appengine"
    return None


_V4_PART = re.compile(r"\d{1,3}", re.ASCII)
_IP_CHARS = re.compile(r"[0-9a-fA-F:.]+")
_HEX_GROUP = re.compile(r"[0-9a-fA-F]{1,4}")


def _parse_ipv4(s: str) -> Optional[List[int]]:
    parts = s.split(".")
    if len(parts) != 4:
        return None
    out: List[int] = []
    for p in parts:
        if not _V4_PART.fullmatch(p) or (len(p) > 1 and p.startswith("0")):
            return None
        n = int(p)
        if n > 255:
            return None
        out.append(n)
    return out


def parse_ip(text: str) -> Optional[bytes]:
    """An address as 16 bytes, or None. Accepts IPv4, IPv6 (with an IPv4 tail) and IPv4-mapped IPv6."""
    s = js_trim(text)
    if not s:
        return None
    v4 = _parse_ipv4(s)
    if v4 is not None:
        return bytes([0] * 10 + [0xFF, 0xFF] + v4)
    if ":" not in s or not _IP_CHARS.fullmatch(s):
        return None
    halves = s.split("::")
    if len(halves) > 2:
        return None

    def groups(part: str) -> Optional[List[int]]:
        if part == "":
            return []
        out: List[int] = []
        items = part.split(":")
        for i, it in enumerate(items):
            if i == len(items) - 1 and "." in it:
                tail = _parse_ipv4(it)
                if tail is None:
                    return None
                out.extend(((tail[0] << 8) | tail[1], (tail[2] << 8) | tail[3]))
            else:
                if not _HEX_GROUP.fullmatch(it):
                    return None
                out.append(int(it, 16))
        return out

    head = groups(halves[0])
    tail = groups(halves[1]) if len(halves) == 2 else []
    if head is None or tail is None:
        return None
    total = len(head) + len(tail)
    if (total > 7) if len(halves) == 2 else (total != 8):
        return None
    every = head + [0] * (8 - total) + tail
    out = bytearray(16)
    for i, g in enumerate(every):
        out[i * 2] = g >> 8
        out[i * 2 + 1] = g & 0xFF
    return bytes(out)


def _is_mapped(b: bytes) -> bool:
    return b[:10] == bytes(10) and b[10] == 0xFF and b[11] == 0xFF


def format_ip(b: bytes) -> str:
    """The canonical text of a parsed address: dotted IPv4 (mapped forms unmapped), RFC 5952 IPv6."""
    if _is_mapped(b):
        return f"{b[12]}.{b[13]}.{b[14]}.{b[15]}"
    g = [(b[i * 2] << 8) | b[i * 2 + 1] for i in range(8)]
    # The longest run of two or more zero groups (the first, on a tie) becomes "::".
    best, best_len, i = -1, 0, 0
    while i < 8:
        if g[i] != 0:
            i += 1
            continue
        j = i
        while j < 8 and g[j] == 0:
            j += 1
        if j - i > best_len and j - i >= 2:
            best, best_len = i, j - i
        i = j

    def hexed(xs: List[int]) -> str:
        return ":".join(format(x, "x") for x in xs)

    if best == -1:
        return hexed(g)
    return f"{hexed(g[:best])}::{hexed(g[best + best_len:])}"


_QUOTED = re.compile('"(' + _JS_DOT + '*)"')
_V4_PORT = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3}):\d{1,5}", re.ASCII)
_PORT_TAIL = re.compile("(" + _JS_DOT + r"*):\d{1,5}", re.ASCII)


def normalize_ip(token: Optional[str]) -> Optional[str]:
    """
    One address out of a header token: quotes, brackets, ports ("1.2.3.4:80", "[::1]:443",
    "2001:db8::1:46532" as CloudFront sends it) and zone ids removed, then normalized. None when the
    token is not an address ("unknown", obfuscated identifiers, garbage).
    """
    if not token:
        return None
    s = js_trim(token)
    q = _QUOTED.fullmatch(s)
    if q:
        s = q.group(1)
    if s.startswith("["):
        end = s.find("]")
        if end < 0:
            return None
        s = s[1:end]
    else:
        m = _V4_PORT.fullmatch(s)
        if m:
            s = m.group(1)
    zone = s.find("%")
    if zone > 0:
        s = s[:zone]
    b = parse_ip(s)
    if b is None and ":" in s:
        cut = _PORT_TAIL.fullmatch(s)
        if cut:
            b = parse_ip(cut.group(1))
    return format_ip(b) if b is not None else None


class _Cidr:
    __slots__ = ("bytes", "bits")

    def __init__(self, data: bytes, bits: int) -> None:
        self.bytes = data
        self.bits = bits


_CIDR_LEN = re.compile(r"\d{1,3}", re.ASCII)


def parse_cidr(text: str) -> Optional[_Cidr]:
    """"a.b.c.d/n", "v6/n" or a bare address; None when malformed."""
    parts = js_trim(text).split("/")
    if len(parts) > 2 or not parts[0]:
        return None
    addr = parts[0]
    length = parts[1] if len(parts) == 2 else None
    data = parse_ip(addr)
    if data is None:
        return None
    v4 = _parse_ipv4(js_trim(addr)) is not None
    top = 32 if v4 else 128
    if length is not None and not _CIDR_LEN.fullmatch(length):
        return None
    n = top if length is None else int(length)
    if n > top:
        return None
    return _Cidr(data, n + 96 if v4 else n)


def _in_cidr(c: _Cidr, b: bytes) -> bool:
    bits = c.bits
    i = 0
    while i < 16 and bits > 0:
        mask = 0xFF if bits >= 8 else (0xFF << (8 - bits)) & 0xFF
        if (c.bytes[i] & mask) != (b[i] & mask):
            return False
        i += 1
        bits -= 8
    return True


def _compile(ranges: Sequence[str]) -> List[_Cidr]:
    return [c for c in (parse_cidr(r) for r in ranges) if c is not None]


_NON_PUBLIC = _compile(NON_PUBLIC_RANGES)
_CLOUDFLARE = _compile(CLOUDFLARE_RANGES)
_CLOUDFRONT = _compile(CLOUDFRONT_RANGES)
_PORT_SUFFIX = re.compile(r":\d{1,5}$")


def ip_in_ranges(address: str, ranges: Sequence[Any]) -> bool:
    """Whether an address (any text form) belongs to one of the ranges (strings, or parsed ranges)."""
    b = parse_ip(address)
    if b is None:
        return False
    cidrs = _compile(ranges) if ranges and isinstance(ranges[0], str) else ranges
    return any(_in_cidr(c, b) for c in cidrs)


def is_public_ip(address: str) -> bool:
    """A visitor's address could be this one: not private, shared, loopback, link-local or unspecified."""
    b = parse_ip(address)
    return b is not None and not any(_in_cidr(c, b) for c in _NON_PUBLIC)


def address_key(address: Optional[str]) -> str:
    """
    What pace, claims and visitor hashes key an address by: an IPv6 address by its /64 (one host or
    home network's whole block, which its owner can rotate through freely), an IPv4 one as it is.
    "" for anything that isn't an address.
    """
    ip = normalize_ip(address)
    if not ip:
        return ""
    if ":" not in ip:
        return ip
    b = parse_ip(ip)
    assert b is not None  # normalize_ip only returns addresses it parsed
    return f"{format_ip(b[:8] + bytes(8))}/64"


class ResolvedAddress:
    """The visitor's address (normalized; "" when none could be read), whether it is internal, and where it came from."""

    __slots__ = ("address", "internal", "via")

    def __init__(self, address: str, internal: bool, via: str) -> None:
        self.address = address
        self.internal = internal
        self.via = via

    def to_dict(self) -> Dict[str, Any]:
        return {"address": self.address, "internal": self.internal, "via": self.via}

    def __repr__(self) -> str:
        return f"ResolvedAddress(address={self.address!r}, internal={self.internal!r}, via={self.via!r})"


HeaderGetter = Callable[[str], Optional[str]]


def _forwarded_of(header: HeaderGetter) -> List[str]:
    """The addresses in X-Forwarded-For, normalized, junk dropped; at most the last MAX_FORWARDED entries."""
    xff = header("x-forwarded-for") or ""
    entries = [e for e in (js_trim(s) for s in xff.split(",")) if e][-MAX_FORWARDED:]
    return [ip for ip in (normalize_ip(e) for e in entries) if ip]


def _result(address: str, via: str) -> ResolvedAddress:
    return ResolvedAddress(address, not is_public_ip(address), via)


def _walk(peer: str, header: HeaderGetter, trusted: Sequence[_Cidr], via: str, cdns: bool) -> ResolvedAddress:
    """
    Right to left through [...X-Forwarded-For, peer], skipping your own hops (and, under "auto",
    CloudFront's); a Cloudflare hop answers with cf-connecting-ip. The first other address is the visitor.
    """
    p = normalize_ip(peer)
    chain = _forwarded_of(header) + ([p] if p else [])
    edge = ""
    for i in range(len(chain) - 1, -1, -1):
        ip = chain[i]
        b = parse_ip(ip)
        assert b is not None
        if any(_in_cidr(c, b) for c in _NON_PUBLIC) or any(_in_cidr(c, b) for c in trusted):
            continue
        if cdns and any(_in_cidr(c, b) for c in _CLOUDFRONT):
            edge = ip
            continue
        if cdns and any(_in_cidr(c, b) for c in _CLOUDFLARE):
            client = normalize_ip(header("cf-connecting-ip"))
            return _result(client, "cloudflare") if client else ResolvedAddress(ip, False, via)
        return ResolvedAddress(ip, False, "socket" if p and i == len(chain) - 1 else via)
    # Only a CDN's address: public, so not one of yours.
    if edge:
        return ResolvedAddress(edge, False, via)
    # Nothing public: one of your own machines. Keyed by the nearest address (normally the peer).
    return ResolvedAddress(chain[-1] if chain else "", True, "socket")


def _header_address(header: HeaderGetter, name: str) -> Optional[str]:
    """The address in a client-address header (the first, if it holds a list); ports cut as the header writes them."""
    value = header(name)
    first = js_trim(value.split(",")[0]) if value is not None else ""
    if not first:
        return None
    if name in PORT_SUFFIXED_HEADERS and not first.startswith("["):
        return normalize_ip(_PORT_SUFFIX.sub("", first))
    return normalize_ip(first)


def resolve_client_address(peer: str, header: HeaderGetter, mode: Any = "auto", platform: Optional[str] = None, framework: Optional[str] = None) -> ResolvedAddress:
    """
    The visitor's address under ``mode`` ("auto", "socket", {"header": name}, {"hops": n} or
    {"proxies": [ranges]}). ``header(name)`` reads a request header by lower-case name; ``platform``
    is the host detected from the environment (detect_platform), passed in so the result never
    depends on hidden state; ``framework`` is an address a framework already resolved.
    """
    p = normalize_ip(peer) or ""
    if mode == "socket":
        return _result(p, "socket")
    if isinstance(mode, Mapping) and "header" in mode:
        ip = _header_address(header, str(mode["header"]).lower())
        return _result(ip, "header") if ip else _result(p, "socket")
    if isinstance(mode, Mapping) and "hops" in mode:
        # Each of your `hops` proxies appends one entry, so the visitor is the hops-th from the right,
        # counted in X-Forwarded-For alone: the same with or without a connecting peer.
        # Fewer entries than proxies: the request came around some of them, so no entry is known to be a
        # proxy's. It's read as the default chain is (your own hops skipped, the connecting address when
        # it's public), never by taking an entry the client may have written.
        hops = int(mode["hops"])
        xff = _forwarded_of(header)
        if len(xff) < hops:
            return _walk(peer, header, [], "hops", False)
        return _result(xff[len(xff) - hops], "hops")
    if isinstance(mode, Mapping) and "proxies" in mode:
        return _walk(peer, header, _compile(list(mode["proxies"])), "proxies", False)
    # auto
    fw = normalize_ip(framework)
    if fw:
        return _result(fw, "framework")
    if platform:
        ip = _header_address(header, PLATFORM_HEADERS[platform])
        if ip:
            return _result(ip, f"platform:{platform}")
    return _walk(peer, header, [], "forwarded", True)


_HEADER_NAME = re.compile(r"[A-Za-z0-9-]+")


def client_ip_mode_problem(value: Any) -> Optional[str]:
    """Why ``value`` isn't a client_ip mode (None when it is one). Functions are checked by the caller."""
    if value == "auto" or value == "socket":
        return None
    if not isinstance(value, Mapping):
        return 'must be "auto", "socket", {"header": name}, {"proxies": [ranges]} or {"hops": n}'
    if len(value) != 1:
        return 'must set exactly one of "header", "proxies" or "hops"'
    if "header" in value:
        h = value["header"]
        return None if isinstance(h, str) and _HEADER_NAME.fullmatch(h) else '"header" must be a header name'
    if "hops" in value:
        n = value["hops"]
        whole = isinstance(n, int) and not isinstance(n, bool) or isinstance(n, float) and n.is_integer()
        return None if whole and 1 <= n <= MAX_FORWARDED else f'"hops" must be a whole number from 1 to {MAX_FORWARDED}'
    if "proxies" in value:
        proxies = value["proxies"]
        if not isinstance(proxies, (list, tuple)) or not proxies:
            return '"proxies" must be a non-empty list of addresses or ranges'
        for x in proxies:
            if not isinstance(x, str) or parse_cidr(x) is None:
                return f'"proxies" has an entry that is not an address or range: {x!r}'
        return None
    return 'must set exactly one of "header", "proxies" or "hops"'


# ---------------------------------------------------------------------------------------------
# Request paths for matching rules (packages/shared/src/paths.ts)
#
# Frameworks route on different forms of the same path: Flask, Django and Starlette on the decoded
# one, static file servers on a decoded and normalized one. A rule checked against only one form can
# be walked around with the other (`/%61pi/items` reaches `/api/items`). So every rule sees both:
# `raw` (as sent, without query or fragment) and `decoded` (percent-decoded once, `\` read as `/` as
# URL parsers read it, `//` collapsed and dot segments resolved). Protections apply when either form
# matches, ignoring case (protection_matcher); exemptions only when both do, exactly.
# ---------------------------------------------------------------------------------------------


class CanonicalPath:
    """Both forms of a request path: ``raw`` as sent, ``decoded`` decoded once and normalized."""

    __slots__ = ("raw", "decoded")

    def __init__(self, raw: str, decoded: str) -> None:
        self.raw = raw
        self.decoded = decoded

    def to_dict(self) -> Dict[str, str]:
        return {"raw": self.raw, "decoded": self.decoded}

    def __repr__(self) -> str:
        return f"CanonicalPath(raw={self.raw!r}, decoded={self.decoded!r})"


_BAD_ESCAPE = re.compile(r"%(?![0-9a-fA-F]{2})")
_ESCAPES_OR_TEXT = re.compile(r"((?:%[0-9a-fA-F]{2})+)|([^%]+)")
_ASCII_ESCAPE = re.compile(r"%([0-7][0-9a-fA-F])")


def _decode_uri_component(s: str) -> Optional[str]:
    """JavaScript's decodeURIComponent; None where it throws (a malformed escape, or bytes that aren't UTF-8)."""
    if _BAD_ESCAPE.search(s):
        return None
    out: List[str] = []
    for m in _ESCAPES_OR_TEXT.finditer(s):
        if m.group(1):
            data = bytes(int(h, 16) for h in m.group(1)[1:].split("%"))
            try:
                out.append(data.decode("utf-8"))  # strict: overlong forms and surrogates fail, as in JavaScript
            except UnicodeDecodeError:
                return None
        else:
            out.append(m.group(2))
    return "".join(out)


def decode_once(s: str) -> str:
    """
    Percent-decoding, once. When the path holds a malformed escape or the bytes aren't UTF-8, only
    escapes of ASCII characters (%00-%7F) are decoded and the rest stay as they are.
    """
    if "%" not in s:
        return s
    decoded = _decode_uri_component(s)
    if decoded is not None:
        return decoded
    return _ASCII_ESCAPE.sub(lambda m: chr(int(m.group(1), 16)), s)


_SLASHES = re.compile(r"/{2,}")


def normalize_segments(path: str) -> str:
    """`//` collapsed, then `.` and `..` resolved (RFC 3986 section 5.2.4); never climbs above `/`."""
    segs = _SLASHES.sub("/", path).split("/")
    out: List[str] = []
    for i in range(1, len(segs)):
        s = segs[i]
        last = i == len(segs) - 1
        if s == ".":
            if last:
                out.append("")
        elif s == "..":
            if out:
                out.pop()
            if last:
                out.append("")
        else:
            out.append(s)
    return "/" + "/".join(out)


_ABSOLUTE = re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]*://[^/?#]*")
_PATH_END = re.compile(r"[?#]")


def canonical_path(target: Optional[str]) -> CanonicalPath:
    """Both forms of a request target (a RAW_URI, an ASGI raw_path, a WSGI path): see above."""
    t = target or "/"
    m = _ABSOLUTE.match(t)
    if m:
        t = t[m.end():] or "/"
    cut = _PATH_END.search(t)
    raw = t if cut is None else t[: cut.start()]
    if not raw.startswith("/"):
        raw = "/" + raw
    return CanonicalPath(raw, normalize_segments(decode_once(raw).replace("\\", "/")))


def matches_either(matcher: Callable[[str], bool], p: CanonicalPath) -> bool:
    """
    A protection (require, source maps, skip, ignore) applies when either form matches; build its
    matcher with protection_matcher, which ignores case.
    """
    return matcher(p.raw) or matcher(p.decoded)


def matches_both(matcher: Callable[[str], bool], p: CanonicalPath) -> bool:
    """An exemption (block.allow) applies only when both forms match, exactly (skip_matcher)."""
    return matcher(p.raw) and matcher(p.decoded)


def is_source_map_path(p: CanonicalPath) -> bool:
    """A source map request (`*.map`), in either form."""
    return bool(_MAP.search(p.raw) or _MAP.search(p.decoded))


# ---------------------------------------------------------------------------------------------
# Webhook signatures (collector 0.9): every delivery carries
#
#   Invarity-Signature: t=<unix seconds>,v1=<hex HMAC-SHA256(secret, "<t>.<raw body>")>
#
# with one v1 per signing secret in use (two for a day after the secret is rotated). Deliveries also
# carry the same value as Reguard-Signature, for endpoints written before 0.15.
# ---------------------------------------------------------------------------------------------

WEBHOOK_SIGNATURE_HEADER = "invarity-signature"
LEGACY_WEBHOOK_SIGNATURE_HEADER = "reguard-signature"
"""The header's name before 0.15 (when Invarity was Reguard): every delivery still carries it."""
WEBHOOK_TOLERANCE_SECONDS = 300
"""How far a delivery's timestamp may be from now, in seconds (replayed deliveries are refused)."""

WebhookErrorCode = Literal["missing_secret", "missing_signature", "malformed_signature", "expired", "bad_signature", "bad_payload"]


class WebhookError(Exception):
    """
    A webhook delivery that didn't verify. ``code`` is one of missing_secret, missing_signature,
    malformed_signature, expired, bad_signature, bad_payload.
    """

    def __init__(self, code: WebhookErrorCode, message: str) -> None:
        super().__init__(message)
        self.code: WebhookErrorCode = code
        self.message = message

    def __reduce__(self) -> Any:
        return (type(self), (self.code, self.message))


Secret = Union[str, bytes]
Body = Union[str, bytes, bytearray, memoryview]


def _secret_bytes(secret: Secret) -> bytes:
    if isinstance(secret, str):
        return utf8(secret)
    if isinstance(secret, (bytes, bytearray)):
        return bytes(secret)
    raise TypeError(f"a webhook signing secret is a string (got {type(secret).__name__})")


def _body_bytes(payload: Body) -> bytes:
    if isinstance(payload, str):
        return utf8(payload)
    if isinstance(payload, (bytes, bytearray, memoryview)):
        return bytes(payload)
    raise TypeError(f"pass the raw request body as bytes or str (got {type(payload).__name__})")


def _webhook_mac(secret: Secret, t: int, body: bytes) -> str:
    return hmac.new(_secret_bytes(secret), f"{t}.".encode("ascii") + body, hashlib.sha256).hexdigest()


def sign_webhook_payload(secrets: Union[Secret, Sequence[Secret]], payload: Body, timestamp: float) -> str:
    """The header value for ``payload`` (the exact bytes sent), signed with each secret given."""
    t = math.floor(timestamp)
    body = _body_bytes(payload)
    keys: Sequence[Secret] = [secrets] if isinstance(secrets, (str, bytes, bytearray)) else secrets
    return ",".join([f"t={t}"] + [f"v1={_webhook_mac(s, t, body)}" for s in keys])


_WEBHOOK_T = re.compile(r"[0-9]{1,12}")
_WEBHOOK_V1 = re.compile(r"[0-9a-f]{64}")


def parse_webhook_signature(header: str) -> Optional[Tuple[int, List[str]]]:
    """``t`` and every v1 signature of a header (the last valid ``t`` wins); None when it isn't one."""
    t: Optional[int] = None
    v1: List[str] = []
    for part in header.split(","):
        i = part.find("=")
        if i < 1:
            continue
        k = js_trim(part[:i])
        v = js_trim(part[i + 1 :])
        if k == "t" and _WEBHOOK_T.fullmatch(v):
            t = int(v)
        elif k == "v1" and _WEBHOOK_V1.fullmatch(v):
            v1.append(v)
    return None if t is None or not v1 else (t, v1)


def verify_webhook_signature(
    payload: Body,
    header: Optional[str],
    secret: Optional[Secret],
    tolerance: Optional[float] = None,
    now: Optional[float] = None,
) -> None:
    """
    Raises WebhookError unless ``header`` signs ``payload`` with ``secret`` within ``tolerance`` seconds
    (default 300; 0 or less skips the check) of ``now`` (epoch seconds, default the current time).
    Checks, in order: the secret, the header, its form, its time, the signatures. Pass the raw body
    exactly as received: parsed and re-serialized JSON no longer matches.
    """
    if not secret:
        raise WebhookError("missing_secret", "No webhook signing secret: pass it, or set INVARITY_WEBHOOK_SECRET.")
    if not header:
        raise WebhookError("missing_signature", "No Invarity-Signature header on this request.")
    parsed = parse_webhook_signature(header)
    if parsed is None:
        raise WebhookError("malformed_signature", "The Invarity-Signature header isn't in the form t=…,v1=….")
    t, signatures = parsed
    allowed = WEBHOOK_TOLERANCE_SECONDS if tolerance is None else tolerance
    at = math.floor(time.time()) if now is None else now
    if allowed > 0 and abs(at - t) > allowed:
        raise WebhookError(
            "expired",
            f"The delivery is signed {js_number(abs(at - t))} s from now, more than the {js_number(allowed)} s allowed (a replay, or a clock that's off).",
        )
    expected = _webhook_mac(secret, t, _body_bytes(payload))
    for sig in signatures:
        if hmac.compare_digest(expected, sig):
            return
    raise WebhookError("bad_signature", "The signature doesn't match: check the signing secret, and pass the raw request body.")
