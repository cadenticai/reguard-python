"""
The visitors API and webhooks (0.9; packages/node/src/api.ts). Standard library only.

    import invarity

    client = invarity.Client()                             # INVARITY_KEY from the environment
    v = client.visitor(invarity.verdict(request).visitor)  # the id from the visitor's signed verdict
    if v["caught"]:
        ...

    after = None                                           # poll instead of receiving webhooks
    while True:
        page = client.events(after=after)
        for e in page["events"]:
            handle(e)
        after = page["next"]
        if not page["hasMore"]:
            break

    event = invarity.verify_webhook(request.get_data(), request.headers.get("Invarity-Signature"))  # INVARITY_WEBHOOK_SECRET

Objects come back exactly as the HTTP API (and webhooks) send them, camelCase keys included; the
TypedDicts below describe them. Calls block for at most ``timeout`` seconds: in async code, run them
in a thread (``await asyncio.to_thread(client.visitor, vid)``).
"""
from __future__ import annotations

import json
from typing import Any, Dict, List, Literal, Optional, Sequence, Tuple, TypedDict, Union, cast

from ._config import ConfigError, Label, Stage, Transport, _check_collector, _check_function, _check_number, _check_string
from ._engine import HttpTransport, _key_shape, collector_base, env_value
from ._health import describe
from ._shared import (
    WEBHOOK_TOLERANCE_SECONDS,
    Body,
    Secret,
    WebhookError,
    _no_constants,
    is_visitor_id,
    js_number,
    js_trim,
    parse_site_key,
    utf8,
    verify_webhook_signature,
)

__all__ = [
    "Client",
    "ApiError",
    "verify_webhook",
    "VisitorStatus",
    "VisitorCounts",
    "VisitorCatch",
    "CatchEvidence",
    "VisitorReturn",
    "VisitorLink",
    "ReturnReason",
    "Event",
    "EventData",
    "EventType",
    "EventsPage",
]

# ---------------------------------------------------------------------------------------------
# What the API answers (and webhooks deliver), as it sends it
# ---------------------------------------------------------------------------------------------

ReturnReason = Literal["network_device", "device_id"]
"""What matched when a caught visitor came back without its cookies."""
EventType = Literal["visitor.caught", "visitor.escalated", "visitor.returned", "ping"]


class CatchEvidence(TypedDict):
    rule: str
    observed: Any


class VisitorCatch(TypedDict):
    rule: str
    label: Label
    stage: Stage
    at: str
    page: Optional[str]
    evidence: List[CatchEvidence]


class VisitorReturn(TypedDict):
    """A caught visitor's later session without its cookies."""

    visitor: str
    reason: ReturnReason
    at: str
    gapSeconds: Optional[float]
    """Seconds since the caught visitor's last page load."""
    cookieCleared: bool
    """It came back while its session cookie should still have been there: cleared or blocked."""
    userAgent: Optional[str]
    page: Optional[str]


class VisitorLink(TypedDict):
    """The caught visitor a visitor was recognized as."""

    visitor: str
    reason: ReturnReason
    at: str
    gapSeconds: Optional[float]
    cookieCleared: bool


class VisitorCounts(TypedDict):
    catches: int
    blocked: int
    wouldBlock: int
    returns: int


class VisitorStatus(TypedDict):
    """What Invarity knows about a visitor. ``caught`` is False for clean visitors and unknown ids alike."""

    id: str
    caught: bool
    kind: Optional[Literal["browser", "cookieless"]]
    labels: List[Label]
    stage: Optional[Stage]
    firstSeen: Optional[str]
    lastSeen: Optional[str]
    caughtAt: Optional[str]
    userAgent: Optional[str]
    firstPage: Optional[str]
    counts: VisitorCounts
    catches: List[VisitorCatch]
    returns: List[VisitorReturn]
    linkedTo: List[VisitorLink]
    url: str
    """The visitor on the dashboard."""


class EventData(TypedDict, total=False):
    visitor: VisitorStatus
    previousStage: Optional[Stage]
    """visitor.escalated: the stage before."""
    returned: VisitorReturn
    """visitor.returned: the session that came back."""
    message: str
    """ping: the dashboard's test message."""


class Event(TypedDict):
    id: str
    """``evt_…``: unique; a delivery retried after a failure carries the same id."""
    type: EventType
    created: int
    """Epoch seconds."""
    site: str
    data: EventData


class EventsPage(TypedDict):
    events: List[Event]
    """Oldest first."""
    next: Optional[str]
    """Pass as ``after`` next time (None until there is an event)."""
    hasMore: bool
    """More events are waiting: ask again now."""


# ---------------------------------------------------------------------------------------------
# The client
# ---------------------------------------------------------------------------------------------


class ApiError(Exception):
    """
    A call to Invarity's API that didn't work. ``status`` is the HTTP status Invarity answered with, 400
    for an id that isn't a visitor id (refused before any request), or 0 when there was no answer
    (unreachable, timed out) or no key.
    """

    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message

    def __reduce__(self) -> Any:
        return (type(self), (self.status, self.message))


_NO_KEY = "No site key: pass key= or set INVARITY_KEY."
# application/x-www-form-urlencoded as URLSearchParams writes it: these bytes as they are, a space as +.
_FORM_SAFE = frozenset(b"*-._0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")


def _form(s: str) -> str:
    return "".join(chr(b) if b in _FORM_SAFE else "+" if b == 0x20 else f"%{b:02X}" for b in utf8(s))


def _decode(data: bytes) -> str:
    """Bytes as TextDecoder reads them: UTF-8, a leading BOM dropped, invalid bytes as U+FFFD."""
    text = data.decode("utf-8", errors="replace")
    return text[1:] if text.startswith("﻿") else text


def _parse(text: str) -> Any:
    """JSON.parse: no NaN or Infinity."""
    return json.loads(text, parse_constant=_no_constants)


class Client:
    """
    Invarity's visitors API, with your site key: a visitor by the id in its verdict, and the event feed
    (the events webhooks deliver), for polling instead of receiving them.

    - key: your site key (``ivk.…``). Default: the INVARITY_KEY environment variable.
    - collector: where Invarity answers. Default: INVARITY_COLLECTOR, then https://api.invarity.io.
    - timeout: seconds for each call, as a whole (0.1-120, default 10).
    - transport: a custom HTTP sender, ``(method, url, headers, body) -> (status, headers, body)``.

    A key passed here that isn't a site key raises ConfigError; with no key, each call raises ApiError
    (status 0). Thread-safe. Calls block: in async code, run them in a thread.
    """

    def __init__(self, key: Optional[str] = None, collector: Optional[str] = None, timeout: float = 10, transport: Optional[Transport] = None) -> None:
        given = _check_string(key, "key")
        # An empty key counts as unset (as in Node and Go): INVARITY_KEY is used.
        raw = given if given and js_trim(given) else env_value("INVARITY_KEY")
        given = given if given and js_trim(given) else None
        k = js_trim(raw) if raw else ""
        parsed = parse_site_key(k)
        self._key = ""
        self._site: Optional[str] = None
        self._problem = _NO_KEY
        if parsed is not None and parsed.site:
            self._key, self._site = k, parsed.site
        elif k:
            if given is not None:
                raise ConfigError("key", "invalid_value", f"must be a site key like ivk.<site>.v<n>.… (got {_key_shape(k)})")
            self._problem = f"INVARITY_KEY isn't a site key (expected ivk.<site>.v<n>.…; got {_key_shape(k)})."
        self._base = collector_base(_check_collector(collector) if collector else env_value("INVARITY_COLLECTOR"))
        seconds = _check_number(timeout, "timeout", 0.1, 120, False, " seconds")
        self._timeout = 10.0 if seconds is None else float(seconds)
        custom = _check_function(transport, "transport")
        self._transport: Transport = custom if custom is not None else HttpTransport(timeout=self._timeout)

    def visitor(self, id: str) -> VisitorStatus:
        """
        What Invarity knows about a visitor, by the id in its signed verdict (``verdict.visitor``):
        ``caught`` is False for clean visitors and unknown ids alike. An id that isn't one (``vis_``
        followed by 22 characters) raises ApiError (status 400) without calling Invarity.
        """
        if not is_visitor_id(id):
            raise ApiError(400, "Not a visitor id: they look like vis_ followed by 22 characters.")
        return cast(VisitorStatus, self._get(f"/v1/visitors/{id}").get("visitor"))

    def events(self, after: Optional[str] = None, limit: Optional[int] = None, types: Union[Sequence[EventType], EventType, None] = None) -> EventsPage:
        """
        The event feed, oldest first: the events after ``after`` (an ``evt_…`` id: pass the last page's
        ``next``), at most ``limit`` of them (Invarity's default 50, up to 100), only of ``types`` when
        given. ``hasMore``: more are waiting, ask again now.
        """
        query: List[Tuple[str, str]] = []
        if after:
            query.append(("after", str(after)))
        # Only a positive whole number is sent (Invarity's default applies otherwise), as in Node and Go.
        if isinstance(limit, (int, float)) and not isinstance(limit, bool) and limit > 0 and float(limit).is_integer():
            query.append(("limit", str(int(limit))))
        wanted = [types] if isinstance(types, str) else list(types or ())
        if wanted:
            query.append(("type", ",".join(str(t) for t in wanted)))
        qs = "&".join(f"{_form(k)}={_form(v)}" for k, v in query)
        return cast(EventsPage, self._get("/v1/events" + (f"?{qs}" if qs else "")))

    def _get(self, path: str) -> Dict[str, Any]:
        if not self._key:
            raise ApiError(0, self._problem)
        try:
            status, _, data = self._transport("GET", self._base + path, {"authorization": f"Bearer {self._key}", "accept": "application/json"}, None)
        except Exception as e:
            raise ApiError(0, f"Invarity's API can't be reached: {describe(e)}") from e
        try:
            body = _parse(_decode(data)) if data else None
        except (ValueError, RecursionError):
            body = None
        answer: Dict[str, Any] = body if isinstance(body, dict) else {}
        if not 200 <= status < 300:
            error = answer.get("error")
            raise ApiError(status, error if isinstance(error, str) and error else f"Invarity's API answered {status}")
        return answer

    def __repr__(self) -> str:  # never shows the key
        return f"invarity.Client(site={self._site!r}, collector={self._base!r})"


# ---------------------------------------------------------------------------------------------
# Webhooks
# ---------------------------------------------------------------------------------------------


def _header_value(signature: Any) -> Optional[str]:
    """One header value: the first of a list (repeated headers), bytes as latin-1 (ASGI)."""
    if isinstance(signature, (list, tuple)):
        signature = signature[0] if signature else None
    if isinstance(signature, (bytes, bytearray)):
        return bytes(signature).decode("latin-1")
    return signature if isinstance(signature, str) else None


def verify_webhook(
    payload: Body,
    signature: Union[str, bytes, Sequence[str], None],
    secret: Optional[Secret] = None,
    *,
    tolerance: float = WEBHOOK_TOLERANCE_SECONDS,
    now: Optional[float] = None,
) -> Event:
    """
    The event in a webhook delivery, once its signature checks out. Pass the raw request body exactly
    as received (Flask: ``request.get_data()``; Django: ``request.body``; Starlette: ``await
    request.body()``), the Invarity-Signature header, and the endpoint's signing secret (default:
    INVARITY_WEBHOOK_SECRET). Every delivery carries the same value as Reguard-Signature too, for
    code written before 0.15.

    Raises WebhookError otherwise, its ``code`` one of missing_secret, missing_signature,
    malformed_signature, expired (signed more than ``tolerance`` seconds from ``now``, in epoch seconds,
    default the current time; a tolerance of 0 skips this check), bad_signature, bad_payload.
    """
    secret = secret or env_value("INVARITY_WEBHOOK_SECRET")
    verify_webhook_signature(payload, _header_value(signature), secret, tolerance, now)
    try:
        event = _parse(payload if isinstance(payload, str) else _decode(bytes(payload)))
    except (ValueError, RecursionError):
        raise WebhookError("bad_payload", "The body isn't JSON (a Slack or Discord URL gets messages, not events).") from None
    if not isinstance(event, dict) or not isinstance(event.get("id"), str) or not isinstance(event.get("type"), str):
        raise WebhookError("bad_payload", "The body isn't an Invarity event.")
    return cast(Event, event)
