"""
ASGI: FastAPI, Starlette, Quart, Litestar and any other ASGI app (Django: use invarity.django.InvarityMiddleware).

    app.add_middleware(invarity.ASGIMiddleware)            # FastAPI / Starlette
    application = invarity.asgi(app)                       # anything else

The verdict is at ``scope["invarity"]`` and ``scope["state"]["invarity"]`` (Starlette:
``request.state.invarity``; FastAPI: ``Depends(invarity.fastapi.verdict)``), and in a dry run the
decision at ``scope["invarity.decision"]``; or use ``invarity.verdict(request)``. Hooks receive the ASGI
scope. Only HTTP requests are handled; lifespan and websocket connections pass straight through.
"""
from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING, Any, Awaitable, Callable, Dict, List, MutableMapping, Optional, Sequence, Tuple, Union
from urllib.parse import quote

from ._access import SCOPE_DECISION_KEY, SCOPE_VERDICT_KEY, STATE_DECISION_KEY, STATE_VERDICT_KEY
from ._engine import PROXY_BODY_LIMIT, Decision, Engine, Request, RequestContext, Status, Verdict, http_version_of, is_invarity_path

if TYPE_CHECKING:
    from typing_extensions import Unpack

    from ._api import EventsPage, EventType, VisitorStatus
    from ._config import Options

Scope = MutableMapping[str, Any]
Message = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]

_SAFE = "/;=,:@!$&'()*+~-._"


def request_from_scope(scope: Scope, native: Any = None) -> Request:
    headers: Dict[str, str] = {}
    order: List[str] = []
    for raw_name, raw_value in scope.get("headers") or []:
        name = raw_name.decode("latin-1").lower() if isinstance(raw_name, (bytes, bytearray)) else str(raw_name).lower()
        value = raw_value.decode("latin-1") if isinstance(raw_value, (bytes, bytearray)) else str(raw_value)
        order.append(name)
        if name in headers:
            headers[name] = headers[name] + ("; " if name == "cookie" else ", ") + value
        else:
            headers[name] = value
    raw_path = scope.get("raw_path")
    if raw_path:  # the request target as sent
        path = raw_path.decode("latin-1") if isinstance(raw_path, (bytes, bytearray)) else str(raw_path)
    else:
        path = quote(str(scope.get("path") or "/").encode("utf-8"), safe=_SAFE)
    if "?" in path:
        url = path  # a server that left the query on raw_path
    else:
        qs = scope.get("query_string") or b""
        qs_text = qs.decode("latin-1") if isinstance(qs, (bytes, bytearray)) else str(qs)
        url = path + ("?" + qs_text if qs_text else "")
    client = scope.get("client")
    peer = str(client[0]) if client else ""
    return Request(
        method=str(scope.get("method") or "GET").upper(),
        url=url or "/",
        headers=headers,
        order=order,
        http_version=http_version_of(str(scope.get("http_version") or "1.1")),
        peer=peer,
        scheme=str(scope.get("scheme") or "http"),
        native=scope if native is None else native,
    )


def _set(scope: Scope, verdict: Optional[Verdict], decision: Optional[Decision], keep: bool = False) -> None:
    """The verdict and decision on the scope and its state; ``keep``: only where nothing is set yet."""
    state = scope.get("state")
    if state is None:
        state = scope["state"] = {}
    places: List[Tuple[Any, str, Any]] = [(scope, SCOPE_VERDICT_KEY, verdict), (scope, SCOPE_DECISION_KEY, decision)]
    if isinstance(state, MutableMapping):
        places += [(state, STATE_VERDICT_KEY, verdict), (state, STATE_DECISION_KEY, decision)]
    for place, key, value in places:
        if not keep or place.get(key) is None:
            place[key] = value


def _encode(headers: List[Tuple[str, str]]) -> List[Tuple[bytes, bytes]]:
    return [(n.lower().encode("latin-1"), v.encode("latin-1")) for n, v in headers]


def _decode(headers: Any) -> List[Tuple[str, str]]:
    out: List[Tuple[str, str]] = []
    for n, v in headers or []:
        out.append((n.decode("latin-1") if isinstance(n, (bytes, bytearray)) else str(n), v.decode("latin-1") if isinstance(v, (bytes, bytearray)) else str(v)))
    return out


class ASGIMiddleware:
    """
    Invarity for an ASGI app: serves /_s/*, adds the script tag to HTML pages, verifies the visitor's
    verdict (``scope["invarity"]``, ``request.state.invarity``), optionally blocks, and sends request
    summaries. Options as in ``invarity.wsgi()``; a mistake raises ``invarity.ConfigError``.
    """

    def __init__(self, app: ASGIApp, **options: "Unpack[Options]") -> None:
        self.app = app
        self._engine = Engine(**options)

    @property
    def site(self) -> Optional[str]:
        """The site id read from the key (None when no key is configured)."""
        return self._engine.site

    @property
    def engine(self) -> Engine:
        return self._engine

    def script_tag(self, nonce: Optional[str] = None) -> str:
        """The script tag for this site, for pages that don't get it added (inject=False, a CSP nonce); "" without a key."""
        return self._engine.script_tag(nonce)

    def status(self) -> Status:
        """For health endpoints: whether Invarity is on and reachable."""
        return self._engine.status()

    def flush(self) -> None:
        """Send queued summaries now (blocking: call it from a thread in async code)."""
        self._engine.flush()

    def close(self, timeout: float = 5.0) -> None:
        """Stop the summary thread and send what's queued (e.g. on shutdown), within ``timeout`` seconds."""
        self._engine.close(timeout)

    def visitor(self, id: str) -> "VisitorStatus":
        """
        A visitor by the id in its verdict (``request.state.invarity.visitor``), with this middleware's
        key: see ``invarity.Client.visitor``. Raises ApiError (also when there is no key). Blocking: in
        async code, call it from a thread (``await asyncio.to_thread(mw.visitor, vid)``).
        """
        return self._engine.client().visitor(id)

    def events(self, after: Optional[str] = None, limit: Optional[int] = None, types: "Union[Sequence[EventType], EventType, None]" = None) -> "EventsPage":
        """The event feed, for polling instead of webhooks: see ``invarity.Client.events``. Raises ApiError. Blocking, like ``visitor``."""
        return self._engine.client().events(after=after, limit=limit, types=types)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        eng = self._engine
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        if not eng.enabled:
            # Without a key nothing is read or decided, and a verdict an outer instance set (a test's own,
            # keyed middleware around the app's) stays as it is.
            _set(scope, None, None, keep=True)
            await self.app(scope, receive, send)
            return
        _set(scope, None, None)
        try:
            req = request_from_scope(scope)
        except Exception as e:
            eng.error(e)
            await self.app(scope, receive, send)
            return
        if is_invarity_path(req.path.decoded):
            await self._serve_invarity(req, receive, send)
            return
        try:
            out = eng.handle(req)
        except Exception as e:
            eng.error(e)
            await self.app(scope, receive, send)
            return
        ctx = out.ctx
        _set(scope, out.verdict, out.dry_decision)
        if out.answer is not None:
            status, headers, body = await eng.respond_async(req, out.decision) if out.blocked else out.answer  # type: ignore[arg-type]
            try:
                await send({"type": "http.response.start", "status": status, "headers": _encode(ctx.start(status, headers))})
                data = b"" if req.method == "HEAD" else ctx.body(body) + ctx.end()
                await send({"type": "http.response.body", "body": data, "more_body": False})
            finally:
                ctx.finish()
            return
        await self._run_app(scope, receive, send, ctx)

    async def _run_app(self, scope: Scope, receive: Receive, send: Send, ctx: RequestContext) -> None:
        async def receive_wrapper() -> Message:
            message = await receive()
            if message.get("type") == "http.request":
                ctx.capture(message.get("body") or b"")
            return message

        async def send_wrapper(message: Message) -> None:
            kind = message.get("type")
            if kind == "http.response.start":
                status = int(message.get("status", 200))
                headers = ctx.start(status, _decode(message.get("headers")))
                await send({**message, "headers": _encode(headers)})
            elif kind == "http.response.body":
                more = bool(message.get("more_body", False))
                out = ctx.body(bytes(message.get("body") or b""))
                if not more:
                    out += ctx.end()
                if out or not more:
                    await send({**message, "body": out, "more_body": more})
                if not more:
                    ctx.finish()
            else:
                if kind in ("http.response.pathsend", "http.response.zerocopysend"):
                    if ctx.injector is not None:
                        ctx.injector.mode = "pass"
                await send(message)
                if kind == "http.response.pathsend" or (kind == "http.response.zerocopysend" and not message.get("more_body", False)):
                    ctx.finish()

        try:
            await self.app(scope, receive_wrapper if ctx.body_capture is not None else receive, send_wrapper)
        except BaseException:
            if not ctx.started_response:
                ctx.status = 500  # the server answers 500 for an app that raised
            ctx.finish()
            raise
        ctx.finish()

    async def _serve_invarity(self, req: Request, receive: Receive, send: Send) -> None:
        eng = self._engine
        try:
            body: Optional[bytes] = None
            if req.method not in ("GET", "HEAD"):
                # Reports are small: read whole, here, so a visitor who leaves mid-upload fails this
                # request alone (the server says so with http.disconnect, or raises from receive).
                chunks: List[bytes] = []
                size = 0
                while True:
                    message = await receive()
                    if message.get("type") == "http.disconnect":
                        return  # gone: there is no one to answer
                    if message.get("type") != "http.request":
                        continue
                    chunk = bytes(message.get("body") or b"")
                    size += len(chunk)
                    if size > PROXY_BODY_LIMIT:
                        raise ValueError("request body over 1 MiB")
                    chunks.append(chunk)
                    if not message.get("more_body", False):
                        break
                body = b"".join(chunks)
        except Exception as e:
            eng.error(e)
            try:
                await send({"type": "http.response.start", "status": 502, "headers": [(b"content-length", b"0")]})
                await send({"type": "http.response.body", "body": b"", "more_body": False})
            except Exception:
                pass  # the visitor left: servers may refuse to send on a closed connection
            return
        loop = asyncio.get_running_loop()
        status, headers, data = await loop.run_in_executor(None, eng.proxy, req, body)
        await send({"type": "http.response.start", "status": status, "headers": _encode(headers)})
        await send({"type": "http.response.body", "body": data, "more_body": False})
