"""
Options, checked at startup (packages/node/src/config.ts). A mistake raises ``invarity.ConfigError``
with the option's Python path and a stable code, so a typo can never quietly switch protection off.
The same inputs give the same codes in Node and Go (sdks/conformance/vectors.json, configErrors).

The TypedDicts below describe every option for editors and type checkers (``invarity.Options``).
"""
from __future__ import annotations

import difflib
import logging
import math
import re
from typing import TYPE_CHECKING, Any, Callable, Dict, FrozenSet, List, Literal, Mapping, NamedTuple, Optional, Sequence, Tuple, TypedDict, Union

from ._shared import _JS_WS, CollectSettings, client_ip_mode_problem, js_trim, resolve_collect

if TYPE_CHECKING:
    from ._engine import Decision

__all__ = [
    "ConfigError",
    "Options",
    "BlockOptions",
    "PaceOptions",
    "PaceRate",
    "CollectOptions",
    "Label",
    "Stage",
    "Reason",
    "check_options",
]

# ---------------------------------------------------------------------------------------------
# Types
# ---------------------------------------------------------------------------------------------

Label = Literal["reverse_engineering", "automated_exploration", "unauthorized_extraction"]
"""What a claim says the visitor is doing."""
Stage = Literal["candidate", "alert", "enforce"]
"""How far the rule behind a claim has been validated (candidate: still on trial)."""
Reason = Literal["flagged", "flagged_server", "require", "pace"]
"""Why Invarity answered for the app (or, in a dry run, would have)."""
PagesMode = Literal["masked", "hashed", "off"]
AddressesMode = Literal["hashed", "off"]
SourceMapPolicy = Literal["deny", "allow"]
ErrorCode = Literal["unknown_option", "removed_option", "invalid_type", "invalid_value", "empty_list", "out_of_range"]

Transport = Callable[[str, str, Dict[str, str], Optional[bytes]], Tuple[int, List[Tuple[str, str]], bytes]]
"""A custom HTTP sender: ``(method, url, headers, body) -> (status, headers, body)``."""


class ClientIpHeader(TypedDict):
    header: str


class ClientIpHops(TypedDict):
    hops: int


class ClientIpProxies(TypedDict):
    proxies: List[str]


ClientIpMode = Union[Literal["auto", "socket"], ClientIpHeader, ClientIpHops, ClientIpProxies]
"""How to find the visitor's address behind your proxies (see ``client_ip``)."""


class PaceRate(TypedDict, total=False):
    burst: int
    """Requests allowed at once (1-100000)."""
    per_second: float
    """Then this many a second (0.001-10000)."""


class PaceOptions(TypedDict, total=False):
    documents: PaceRate
    """Pages from clients that don't present as a browser, per address (default 30, then 1 a second)."""
    api: PaceRate
    """API calls on ``require`` routes, per page session (default 60, then 5 a second)."""
    not_found: PaceRate
    """Not-found answers to clients that don't present as a browser, per address (default 20, then 1 every 2 s)."""


class CollectOptions(TypedDict, total=False):
    pages: PagesMode
    """Page and API addresses: "masked" (default), "hashed" or "off"."""
    addresses: AddressesMode
    """Visitor addresses: "hashed" (default, a keyed hash only) or "off"."""
    behavior: bool
    """Click, key, scroll and pointer timings from the browser (default True)."""
    requests: bool
    """Request summaries from your server (default True)."""
    skip: Union[List[str], str]
    """Pages Invarity never runs on or reports, e.g. ["/account/*"]."""


class BlockOptions(TypedDict, total=False):
    labels: List[Label]
    """Only claims with these labels block (default: any label)."""
    status: int
    """Status for flagged visitors (400-599, default 403). Pace and require answers are always 429."""
    contact: str
    """
    Where a person blocked by mistake can reach your team: an email address or an http(s) link (at
    most 300 characters). The default block page offers it next to the visitor's reference.
    """
    min_stage: Stage
    """Least stage that blocks (default "candidate": rules still on trial count too)."""
    dry_run: Union[bool, List[Reason]]
    """Decide, report and call on_block, but never answer: True for every reason, or a list of reasons."""
    allow: List[str]
    """Paths never blocked, paced or required (both the raw and the decoded path must match)."""
    allow_if: Callable[[Any], bool]
    """``allow_if(request) -> bool``: True exempts this request (environ, scope or Django request)."""
    respond: Callable[[Any, "Decision"], Any]
    """``respond(request, decision)``: your own answer, as (status, headers, body) or your framework's response."""
    on_block: Callable[["Decision", Any], None]
    """``on_block(decision, request)``: called for every block, and in a dry run for every would-be block."""
    require: List[str]
    """Routes that need a live Invarity page (a fresh verdict), e.g. ["/api/*"]."""
    require_max_age: float
    """Seconds a verdict counts as fresh on require routes (1-600, default 60)."""
    require_grace: float
    """Seconds a served page's grace lasts (0-600, default 15)."""
    require_grace_requests: int
    """Calls a served page may make before its script reports (0-100000, default 30)."""
    require_grace_pages: int
    """Pages in a row without a live script that still get a grace (0-1000, default 3)."""
    require_refresh_requests: int
    """Calls an aged verdict may make while the page refreshes it (0-100000, default 30)."""
    require_refresh: float
    """Seconds that refresh grace lasts (0-600, default 10)."""
    pace: Union[bool, PaceOptions]
    """Slow down clients faster than a person (on with block; False turns it off)."""


class Options(TypedDict, total=False):
    """Every option of ``invarity.wsgi()``, ``invarity.asgi()`` and ``settings.INVARITY``."""

    key: str
    """Your site key (``ivk.…``). Default: the INVARITY_KEY environment variable."""
    previous_key: str
    """The key you rotated away from, while visitors still hold its verdicts. Default: INVARITY_KEY_PREVIOUS."""
    collector: str
    """Where Invarity answers. Default: INVARITY_COLLECTOR or https://api.invarity.io."""
    inject: bool
    """Add the script tag to HTML pages (default True)."""
    block: Union[bool, BlockOptions]
    """Answer flagged visitors for you (default False: you decide, with invarity.verdict())."""
    source_maps: SourceMapPolicy
    """"deny" answers 404 for *.map (default while block enforces anything) or "allow"."""
    ignore: List[str]
    """Paths never summarized, e.g. ["/healthz"]."""
    ignore_if: Callable[[Any], bool]
    """``ignore_if(request) -> bool``: requests never summarized, decided per request."""
    collect: CollectOptions
    """What Invarity receives, from your server and from the browser."""
    watch_sessionless: bool
    """Summarize cookieless requests worth watching (default True)."""
    client_ip: Union[ClientIpMode, Callable[[Any], Optional[str]]]
    """How to find the visitor's address: "auto" (default), "socket", {"header"}, {"hops"}, {"proxies"} or a function."""
    cookie_domain: str
    """A parent domain for Invarity's cookies (e.g. "example.com")."""
    debug: bool
    """Log the setup at startup and each decision. Default: INVARITY_DEBUG=1."""
    logger: Union[logging.Logger, logging.LoggerAdapter, Literal[False]]
    """Where Invarity logs (default logging.getLogger("invarity"); False for silence)."""
    timeout: float
    """Seconds for each call to Invarity: summaries and /_s/* (0.1-120, default 10)."""
    transport: Transport
    """A custom HTTP sender (advanced). It may decode what it receives, so /_s/* answers through it go out uncompressed."""
    on_error: Callable[[BaseException], None]
    """Called with errors Invarity swallowed (it never raises into your app)."""
    flush_interval: float
    """Seconds between summary batches (0.01-3600, default 2)."""


# ---------------------------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------------------------


class ConfigError(ValueError):
    """
    Raised at startup for an option Invarity can't use. ``option`` is its path (e.g.
    "block.min_stage") and ``code`` one of unknown_option, removed_option, invalid_type,
    invalid_value, empty_list, out_of_range.
    """

    def __init__(self, option: str, code: ErrorCode, detail: str) -> None:
        super().__init__(f"{option} {detail}")
        self.option = option
        self.code = code
        self.detail = detail

    def __reduce__(self) -> Any:
        return (type(self), (self.option, self.code, self.detail))


def _fail(option: str, code: ErrorCode, detail: str) -> Any:
    raise ConfigError(option, code, detail)


def _show(v: Any) -> str:
    return "a function" if callable(v) else repr(v)


LABELS: Tuple[str, ...] = ("reverse_engineering", "automated_exploration", "unauthorized_extraction")
STAGES: Tuple[str, ...] = ("candidate", "alert", "enforce")
BLOCK_REASONS: Tuple[str, ...] = ("flagged", "flagged_server", "require", "pace")

OPTION_KEYS: Tuple[str, ...] = (
    "key", "previous_key", "collector", "inject", "block", "source_maps", "ignore", "ignore_if", "collect", "watch_sessionless", "client_ip",
    "cookie_domain", "debug", "logger", "timeout", "transport", "on_error", "flush_interval",
)  # fmt: skip
BLOCK_KEYS: Tuple[str, ...] = (
    "labels", "status", "contact", "min_stage", "dry_run", "allow", "allow_if", "respond", "on_block", "require", "require_max_age", "require_grace",
    "require_grace_requests", "require_grace_pages", "require_refresh_requests", "require_refresh", "pace",
)  # fmt: skip
MOVED_OPTIONS: Dict[str, str] = {"forward": 'use collect={"requests": False} to stop request summaries'}
# Node names that differ from the Python ones by more than spelling.
_NODE_NAMES: Dict[str, str] = {"fetch": "transport"}

_CAMEL = re.compile(r"(?<=[a-z0-9])([A-Z])")
_UNIT = re.compile(r"_(?:ms|seconds|secs)\Z")


def _hint(key: str, allowed: Sequence[str], fuzzy: bool) -> Optional[str]:
    """
    The option a wrong key most likely meant: another spelling of it (Node's camelCase
    requireMaxAgeMs, a unit suffix, other case or underscores) or a Node name; with ``fuzzy``, a typo.
    """
    if fuzzy:
        close = difflib.get_close_matches(key, list(allowed), n=1, cutoff=0.8)
        return close[0] if close else None
    snake = _CAMEL.sub(r"_\1", key).lower()
    bare = _UNIT.sub("", snake)
    flat = key.replace("_", "").lower()
    for a in allowed:
        if a == bare or a == snake or a.replace("_", "") == flat:
            return a
    return _NODE_NAMES[key] if _NODE_NAMES.get(key) in allowed else None


def _check_keys(
    obj: Mapping[Any, Any],
    allowed: Sequence[str],
    prefix: str,
    moved: Optional[Mapping[str, str]] = None,
    nested: Optional[Tuple[str, Sequence[str]]] = None,
) -> None:
    """
    Refuses keys that aren't options, with a hint for removed ones, for Node-style spellings, and for
    an option that belongs one level down (``nested``: ``dry_run`` at the top is ``block.dry_run``).
    """
    for k, v in obj.items():
        if v is None or k in allowed:
            continue
        name = str(k)
        path = f"{prefix}.{name}" if prefix else name
        if moved and name in moved:
            _fail(path, "removed_option", f"was removed: {moved[name]}")
        hint: Optional[str] = None
        for fuzzy in (False, True):  # another spelling here, then one level down; only then a typo
            here = _hint(name, allowed, fuzzy)
            below = _hint(name, nested[1], fuzzy) if here is None and nested is not None else None
            hint = f"{prefix + '.' if prefix else ''}{here}" if here else f"{nested[0]}.{below}" if below and nested else None
            if hint:
                break
        _fail(path, "unknown_option", "isn't an option" + (f" (did you mean {hint}?)" if hint else ""))


def _check_bool(v: Any, option: str) -> Optional[bool]:
    if v is None:
        return None
    if not isinstance(v, bool):
        _fail(option, "invalid_type", f"must be True or False (got {_show(v)})")
    return v


def _check_function(v: Any, option: str) -> Any:
    if v is None:
        return None
    if not callable(v):
        _fail(option, "invalid_type", f"must be a function (got {_show(v)})")
    return v


def _check_string(v: Any, option: str) -> Optional[str]:
    if v is None:
        return None
    if not isinstance(v, str):
        _fail(option, "invalid_type", f"must be a string (got {_show(v)})")
    return v


def _check_number(v: Any, option: str, low: float, high: float, integer: bool = True, unit: str = "") -> Optional[float]:
    if v is None:
        return None
    if isinstance(v, bool) or not isinstance(v, (int, float)) or (isinstance(v, float) and not math.isfinite(v)):
        _fail(option, "invalid_type", f"must be a number (got {_show(v)})")
    if integer and isinstance(v, float) and not v.is_integer():
        _fail(option, "invalid_value", f"must be a whole number (got {v!r})")
    if v < low or v > high:
        _fail(option, "out_of_range", f"must be from {low:g} to {high:g}{unit} (got {v!r})")
    return int(v) if integer else v


def _check_one_of(v: Any, option: str, allowed: Sequence[str]) -> Optional[str]:
    if v is None:
        return None
    choices = ", ".join(f'"{a}"' for a in allowed)
    if not isinstance(v, str):
        _fail(option, "invalid_type", f"must be one of {choices} (got {_show(v)})")
    if v not in allowed:
        _fail(option, "invalid_value", f"must be one of {choices} (got {_show(v)})")
    return v


# URL path characters, without the comma that separates patterns in data-skip (as collect.skip).
_PATH_PATTERN = re.compile(r"/[\w\-.~%!$&'()*+;=:@/]{0,199}", re.ASCII)
MAX_PATHS = 50


def _check_paths(v: Any, option: str, commas: bool = False) -> Optional[List[str]]:
    """A list of path patterns ("/api/*"); a comma-separated string where ``commas`` is set."""
    if v is None:
        return None
    items = [p for p in (js_trim(s) for s in v.split(",")) if p] if commas and isinstance(v, str) else v
    if not isinstance(items, (list, tuple)):
        _fail(option, "invalid_type", f'must be a list of paths like "/api/*" (got {_show(v)})')
    out: List[str] = []
    for p in items:
        if not isinstance(p, str) or not _PATH_PATTERN.fullmatch(p):
            _fail(option, "invalid_value", f'has an entry that isn\'t a path starting with "/": {_show(p)}')
        out.append(p)
    if len(out) > MAX_PATHS:
        _fail(option, "out_of_range", f"can hold at most {MAX_PATHS} paths (got {len(out)})")
    return out


def _check_collect(v: Any, option: str = "collect") -> CollectSettings:
    """collect, checked strictly (the browser's resolve_collect stays lenient: it never throws into a page)."""
    if v is None:
        return resolve_collect(None)
    if not isinstance(v, Mapping):
        _fail(option, "invalid_type", f"must be a dict (got {_show(v)})")
    _check_keys(v, ("pages", "addresses", "behavior", "requests", "skip"), option)
    _check_one_of(v.get("pages"), f"{option}.pages", ("masked", "hashed", "off"))
    _check_one_of(v.get("addresses"), f"{option}.addresses", ("hashed", "off"))
    _check_bool(v.get("behavior"), f"{option}.behavior")
    _check_bool(v.get("requests"), f"{option}.requests")
    skip = _check_paths(v.get("skip"), f"{option}.skip", True)
    return resolve_collect({**v, "skip": skip} if skip is not None else dict(v))


def _check_client_ip(v: Any, option: str = "client_ip") -> Any:
    if v is None:
        return "auto"
    if callable(v):
        return v
    problem = client_ip_mode_problem(v)
    if problem:
        _fail(option, "invalid_value" if isinstance(v, (Mapping, list, tuple)) else "invalid_type", problem)
    if isinstance(v, Mapping):
        k, x = next(iter(v.items()))
        return {k: list(x)} if k == "proxies" else {k: int(x)} if k == "hops" else {k: x}
    return v


_DOMAIN = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def _check_cookie_domain(v: Any, option: str = "cookie_domain") -> Optional[str]:
    """A parent domain for Invarity's cookies ("example.com" or ".example.com"), normalized without the dot."""
    s = _check_string(v, option)
    if s is None:
        return None
    d = js_trim(s).lower()
    if d.startswith("."):
        d = d[1:]
    if not _DOMAIN.fullmatch(d):
        _fail(option, "invalid_value", f'must be a domain like "example.com" (got {_show(s)})')
    return d


_COLLECTOR = re.compile(r"https?://[^/?#" + _JS_WS + r"]+(?:/[^?#" + _JS_WS + r"]*)?", re.I)


def _check_collector(v: Any, option: str = "collector") -> Optional[str]:
    s = _check_string(v, option)
    if s is None:
        return None
    if not _COLLECTOR.fullmatch(s):
        _fail(option, "invalid_value", f"must be an http(s) URL (got {_show(s)})")
    return s


def _check_logger(v: Any, option: str = "logger") -> Any:
    if v is None or v is False:
        return v
    if isinstance(v, (logging.Logger, logging.LoggerAdapter)):
        return v
    if isinstance(v, (bool, str, bytes, int, float, list, tuple, dict)):
        _fail(option, "invalid_type", f"must be a logging.Logger or False (got {_show(v)})")
    if not (callable(getattr(v, "warning", None)) and callable(getattr(v, "error", None))):
        _fail(option, "invalid_value", "must be a logging.Logger (or have warning and error methods)")
    return v


# ---------------------------------------------------------------------------------------------
# block
# ---------------------------------------------------------------------------------------------


class Rate(NamedTuple):
    burst: int
    per_second: float


class PaceConfig(NamedTuple):
    documents: Rate
    api: Rate
    not_found: Rate


DEFAULT_PACE = PaceConfig(documents=Rate(30, 1), api=Rate(60, 5), not_found=Rate(20, 0.5))


class BlockConfig:
    """``block`` as the engine uses it (durations in milliseconds, like Node)."""

    __slots__ = (
        "labels", "status", "contact", "min_stage", "dry_run", "allow", "require", "max_age_ms", "grace_ms", "grace_requests", "grace_pages",
        "refresh_requests", "refresh_ms", "pace", "allow_if", "respond", "on_block",
    )  # fmt: skip

    labels: Optional[List[str]]
    status: int
    contact: Optional[str]
    min_stage: str
    dry_run: FrozenSet[str]
    allow: List[str]
    require: Optional[List[str]]
    max_age_ms: float
    grace_ms: float
    grace_requests: int
    grace_pages: int
    refresh_requests: int
    refresh_ms: float
    pace: Optional[PaceConfig]
    allow_if: Optional[Callable[[Any], Any]]
    respond: Optional[Callable[..., Any]]
    on_block: Optional[Callable[..., Any]]


def _check_rate(v: Any, option: str, base: Rate) -> Rate:
    if v is None:
        return base
    if not isinstance(v, Mapping):
        _fail(option, "invalid_type", f'must be {{"burst": n, "per_second": r}} (got {_show(v)})')
    _check_keys(v, ("burst", "per_second"), option)
    burst = _check_number(v.get("burst"), f"{option}.burst", 1, 100_000)
    per_second = _check_number(v.get("per_second"), f"{option}.per_second", 0.001, 10_000, integer=False)
    return Rate(base.burst if burst is None else int(burst), base.per_second if per_second is None else per_second)


def _or(v: Any, default: Any) -> Any:
    return default if v is None else v


# JavaScript's /…/ patterns from config.ts: its \s (_JS_WS), and only ASCII letters fold under /i.
_CONTACT_EMAIL = re.compile("[^" + _JS_WS + "@<>\"'()]+@[^" + _JS_WS + "@<>\"'()]+\\.[^" + _JS_WS + "@<>\"'()]+")
_CONTACT_LINK = re.compile("https?://[^" + _JS_WS + "<>\"']+", re.I | re.ASCII)
MAX_CONTACT = 300


_MAILTO = re.compile(r"[Mm][Aa][Ii][Ll][Tt][Oo]:")


def _check_contact(v: Any, option: str) -> Optional[str]:
    """block.contact: an email address or an http(s) link, trimmed, at most 300 characters (UTF-16 units, as in Node)."""
    if v is None:
        return None
    if not isinstance(v, str):
        _fail(option, "invalid_type", f"must be an email address or a link (got {_show(v)})")
    s = js_trim(v)
    # A leading "mailto:" (ASCII, any case, as JavaScript's /i folds it) is dropped, never doubled.
    if _MAILTO.match(s):
        s = s[7:]
    units = len(s) + sum(1 for ch in s if ord(ch) > 0xFFFF)
    if units > MAX_CONTACT or not (_CONTACT_EMAIL.fullmatch(s) or _CONTACT_LINK.fullmatch(s)):
        _fail(option, "invalid_value", f"must be an email address or an http(s) link (got {_show(v)})")
    return s


def _check_block(v: Any, option: str = "block") -> Optional[BlockConfig]:
    """``block`` (True, False or a dict); None when blocking is off. An empty dict turns it on."""
    if v is None or v is False:
        return None
    if v is not True and not isinstance(v, Mapping):
        _fail(option, "invalid_type", f"must be True, False or a dict (got {_show(v)})")
    b: Mapping[str, Any] = {} if v is True else v
    _check_keys(b, BLOCK_KEYS, option)
    labels: Optional[List[str]] = None
    if b.get("labels") is not None:
        raw = b["labels"]
        if not isinstance(raw, (list, tuple)):
            _fail(f"{option}.labels", "invalid_type", f"must be a list of labels (got {_show(raw)})")
        if not raw:
            _fail(f"{option}.labels", "empty_list", "is empty; leave it out to block on any label")
        labels = [_check_one_of(x, f"{option}.labels", LABELS) for x in raw]  # type: ignore[misc]
    dry: FrozenSet[str] = frozenset()
    raw_dry = b.get("dry_run")
    if raw_dry is True:
        dry = frozenset(BLOCK_REASONS)
    elif isinstance(raw_dry, (list, tuple)):
        if not raw_dry:
            _fail(f"{option}.dry_run", "empty_list", "is empty; use False, True, or a list of reasons")
        dry = frozenset(_check_one_of(r, f"{option}.dry_run", BLOCK_REASONS) for r in raw_dry)  # type: ignore[misc]
    elif raw_dry is not None and raw_dry is not False:
        _fail(f"{option}.dry_run", "invalid_type", f"must be True, False or a list of reasons (got {_show(raw_dry)})")
    require = _check_paths(b.get("require"), f"{option}.require")
    pace: Optional[PaceConfig] = DEFAULT_PACE
    raw_pace = b.get("pace")
    if raw_pace is False:
        pace = None
    elif raw_pace is not None and raw_pace is not True:
        if not isinstance(raw_pace, Mapping):
            _fail(f"{option}.pace", "invalid_type", f"must be True, False or a dict (got {_show(raw_pace)})")
        _check_keys(raw_pace, ("documents", "api", "not_found"), f"{option}.pace")
        pace = PaceConfig(
            documents=_check_rate(raw_pace.get("documents"), f"{option}.pace.documents", DEFAULT_PACE.documents),
            api=_check_rate(raw_pace.get("api"), f"{option}.pace.api", DEFAULT_PACE.api),
            not_found=_check_rate(raw_pace.get("not_found"), f"{option}.pace.not_found", DEFAULT_PACE.not_found),
        )
    cfg = BlockConfig()
    cfg.labels = labels
    cfg.status = int(_or(_check_number(b.get("status"), f"{option}.status", 400, 599), 403))
    cfg.contact = _check_contact(b.get("contact"), f"{option}.contact")
    cfg.min_stage = _or(_check_one_of(b.get("min_stage"), f"{option}.min_stage", STAGES), "candidate")
    cfg.dry_run = dry
    cfg.allow = _or(_check_paths(b.get("allow"), f"{option}.allow"), [])
    cfg.require = require or None
    cfg.max_age_ms = _or(_check_number(b.get("require_max_age"), f"{option}.require_max_age", 1, 600, False, " seconds"), 60) * 1000
    cfg.grace_ms = _or(_check_number(b.get("require_grace"), f"{option}.require_grace", 0, 600, False, " seconds"), 15) * 1000
    cfg.grace_requests = int(_or(_check_number(b.get("require_grace_requests"), f"{option}.require_grace_requests", 0, 100_000), 30))
    cfg.grace_pages = int(_or(_check_number(b.get("require_grace_pages"), f"{option}.require_grace_pages", 0, 1_000), 3))
    cfg.refresh_requests = int(_or(_check_number(b.get("require_refresh_requests"), f"{option}.require_refresh_requests", 0, 100_000), 30))
    cfg.refresh_ms = _or(_check_number(b.get("require_refresh"), f"{option}.require_refresh", 0, 600, False, " seconds"), 10) * 1000
    cfg.pace = pace
    cfg.allow_if = _check_function(b.get("allow_if"), f"{option}.allow_if")
    cfg.respond = _check_function(b.get("respond"), f"{option}.respond")
    cfg.on_block = _check_function(b.get("on_block"), f"{option}.on_block")
    return cfg


# ---------------------------------------------------------------------------------------------
# All options
# ---------------------------------------------------------------------------------------------


class CheckedOptions:
    """Every option, checked, with its default filled in (durations in seconds)."""

    __slots__ = OPTION_KEYS

    key: Optional[str]
    previous_key: Optional[str]
    collector: Optional[str]
    inject: bool
    block: Optional[BlockConfig]
    source_maps: Optional[str]
    ignore: List[str]
    ignore_if: Optional[Callable[[Any], Any]]
    collect: CollectSettings
    watch_sessionless: bool
    client_ip: Any
    cookie_domain: Optional[str]
    debug: Optional[bool]
    logger: Any
    timeout: float
    transport: Optional[Transport]
    on_error: Optional[Callable[[BaseException], Any]]
    flush_interval: float


def check_options(options: Any) -> CheckedOptions:
    """Every option checked; raises ConfigError on the first problem."""
    if options is None:
        options = {}
    if not isinstance(options, Mapping):
        _fail("options", "invalid_type", f"must be a dict (got {_show(options)})")
    o: Mapping[str, Any] = options
    _check_keys(o, OPTION_KEYS, "", MOVED_OPTIONS, ("block", BLOCK_KEYS))
    if callable(o.get("ignore")):
        _fail("ignore", "invalid_type", "is now a list of paths; use ignore_if for a function")
    c = CheckedOptions()
    c.key = _check_string(o.get("key"), "key")
    c.previous_key = _check_string(o.get("previous_key"), "previous_key")
    c.collector = _check_collector(o.get("collector"))
    c.inject = _or(_check_bool(o.get("inject"), "inject"), True)
    c.block = _check_block(o.get("block"))
    c.source_maps = _check_one_of(o.get("source_maps"), "source_maps", ("deny", "allow"))
    c.ignore = _or(_check_paths(o.get("ignore"), "ignore"), [])
    c.ignore_if = _check_function(o.get("ignore_if"), "ignore_if")
    c.collect = _check_collect(o.get("collect"))
    c.watch_sessionless = _or(_check_bool(o.get("watch_sessionless"), "watch_sessionless"), True)
    c.client_ip = _check_client_ip(o.get("client_ip"))
    c.cookie_domain = _check_cookie_domain(o.get("cookie_domain"))
    c.debug = _check_bool(o.get("debug"), "debug")
    c.logger = _check_logger(o.get("logger"))
    c.timeout = float(_or(_check_number(o.get("timeout"), "timeout", 0.1, 120, False, " seconds"), 10))
    c.transport = _check_function(o.get("transport"), "transport")
    c.on_error = _check_function(o.get("on_error"), "on_error")
    c.flush_interval = float(_or(_check_number(o.get("flush_interval"), "flush_interval", 0.01, 3600, False, " seconds"), 2))
    return c
