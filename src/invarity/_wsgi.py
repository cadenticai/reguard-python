"""
WSGI: Flask, Pyramid, Bottle, Falcon and any other WSGI app (Django: use invarity.django.InvarityMiddleware).

    app.wsgi_app = invarity.wsgi(app.wsgi_app)            # Flask

The verdict is at ``environ["invarity.verdict"]`` and, in a dry run, the decision at
``environ["invarity.decision"]``; or use ``invarity.verdict(request)`` and ``invarity.decision(request)``.
Hooks (``block.allow_if``, ``block.respond``, ``block.on_block``, ``ignore_if``, ``client_ip``)
receive the WSGI environ.
"""
from __future__ import annotations

from typing import TYPE_CHECKING, Any, Callable, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple, Union
from urllib.parse import quote

from ._access import DECISION_KEY, VERDICT_KEY
from ._engine import PROXY_BODY_LIMIT, Engine, Request, RequestContext, Status, http_version_of, is_invarity_path, status_line

if TYPE_CHECKING:
    from typing_extensions import Unpack

    from ._api import EventsPage, EventType, VisitorStatus
    from ._config import Options

ENVIRON_KEY = VERDICT_KEY
WSGIApp = Callable[[Dict[str, Any], Callable[..., Any]], Iterable[bytes]]
_SAFE = "/;=,:@!$&'()*+~-._"


def request_from_environ(environ: Dict[str, Any], native: Any = None) -> Request:
    headers: Dict[str, str] = {}
    order: List[str] = []
    for k, v in environ.items():
        if k.startswith("HTTP_"):
            name = k[5:].replace("_", "-").lower()
        elif k in ("CONTENT_TYPE", "CONTENT_LENGTH"):
            if not v:
                continue
            name = k.replace("_", "-").lower()
        else:
            continue
        if not isinstance(v, str):
            continue
        order.append(name)
        headers[name] = v
    raw = environ.get("RAW_URI") or environ.get("REQUEST_URI")
    if isinstance(raw, str) and raw:
        url = raw  # the request target as sent
    else:
        path = (environ.get("SCRIPT_NAME") or "") + (environ.get("PATH_INFO") or "")
        url = quote(path.encode("latin-1", errors="replace"), safe=_SAFE) or "/"
        qs = environ.get("QUERY_STRING")
        if qs:
            url += "?" + qs
    scheme = str(environ.get("wsgi.url_scheme") or "http")
    return Request(
        method=str(environ.get("REQUEST_METHOD") or "GET").upper(),
        url=url,
        headers=headers,
        order=order,
        http_version=http_version_of(str(environ.get("SERVER_PROTOCOL") or "HTTP/1.1")),
        peer=str(environ.get("REMOTE_ADDR") or ""),
        scheme=scheme,
        native=environ if native is None else native,
        server_host=_server_host(environ, scheme),
    )


def _server_host(environ: Dict[str, Any], scheme: str) -> Optional[str]:
    """The host PEP 3333 rebuilds a URL with when there is no Host header: SERVER_NAME, and SERVER_PORT unless it's the scheme's default."""
    name = environ.get("SERVER_NAME")
    if not isinstance(name, str) or not name:
        return None
    port = environ.get("SERVER_PORT")
    if not isinstance(port, str) or not port or port == ("443" if scheme == "https" else "80"):
        return name
    return f"{name}:{port}"


class _CapturingInput:
    """wsgi.input that keeps the start of what the app reads (never reads anything the app didn't)."""

    def __init__(self, inner: Any, ctx: RequestContext) -> None:
        self._inner = inner
        self._ctx = ctx

    def read(self, *args: Any) -> bytes:
        data = self._inner.read(*args)
        self._ctx.capture(data)
        return data

    def readline(self, *args: Any) -> bytes:
        data = self._inner.readline(*args)
        self._ctx.capture(data)
        return data

    def readlines(self, *args: Any) -> List[bytes]:
        lines = self._inner.readlines(*args)
        for line in lines:
            self._ctx.capture(line)
        return lines

    def __iter__(self) -> Iterator[bytes]:
        for line in self._inner:
            self._ctx.capture(line)
            yield line

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


class _Body:
    """The app's response iterable, through the tag injector; the summary is queued on close()."""

    def __init__(self, result: Iterable[bytes], ctx: RequestContext) -> None:
        self._result = result
        self._ctx = ctx

    def __iter__(self) -> Iterator[bytes]:
        ctx = self._ctx
        for chunk in self._result:
            # While the injector holds the start of a page this yields b"" (PEP 3333: never block).
            yield ctx.body(chunk)
        tail = ctx.end()
        if tail:
            yield tail

    def close(self) -> None:
        try:
            close = getattr(self._result, "close", None)
            if close is not None:
                close()
        finally:
            self._ctx.finish()


class _Answer:
    """One of Invarity's own answers (a block, pace, a source map), queued as a summary on close()."""

    def __init__(self, body: bytes, ctx: RequestContext) -> None:
        self._body = body
        self._ctx = ctx

    def __iter__(self) -> Iterator[bytes]:
        yield self._body

    def close(self) -> None:
        self._ctx.finish()


def _read_body(environ: Dict[str, Any]) -> bytes:
    """
    A report's body, read whole (reports are small) inside the caller's error handling: a visitor who
    leaves mid-upload (the server raises, or the stream ends short of Content-Length) fails this
    request alone, never reaching Invarity as half a report.
    """
    stream = environ.get("wsgi.input")
    if stream is None:
        return b""
    length = environ.get("CONTENT_LENGTH")
    if length:
        n = int(length)
        if n > PROXY_BODY_LIMIT:
            raise ValueError("request body over 1 MiB")
        chunks: List[bytes] = []
        left = n
        while left > 0:
            c = stream.read(min(left, 65536))
            if not c:
                raise ValueError(f"request body ended {left} bytes short of its Content-Length (the client went away)")
            chunks.append(c)
            left -= len(c)
        return b"".join(chunks)
    if environ.get("wsgi.input_terminated"):
        data = stream.read(PROXY_BODY_LIMIT + 1)
        if len(data) > PROXY_BODY_LIMIT:
            raise ValueError("request body over 1 MiB")
        return data
    return b""


class WSGIMiddleware:
    """
    Invarity for a WSGI app: serves /_s/*, adds the script tag to HTML pages, verifies the visitor's
    verdict (``environ["invarity.verdict"]``), optionally blocks, and sends request summaries.
    Options as in ``invarity.wsgi()``; a mistake raises ``invarity.ConfigError``.
    """

    def __init__(self, app: WSGIApp, **options: "Unpack[Options]") -> None:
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
        """Send queued summaries now."""
        self._engine.flush()

    def close(self, timeout: float = 5.0) -> None:
        """Stop the summary thread and send what's queued (e.g. on shutdown), within ``timeout`` seconds."""
        self._engine.close(timeout)

    def visitor(self, id: str) -> "VisitorStatus":
        """
        A visitor by the id in its verdict (``invarity.verdict(request).visitor``), with this
        middleware's key: see ``invarity.Client.visitor``. Raises ApiError (also when there is no key).
        """
        return self._engine.client().visitor(id)

    def events(self, after: Optional[str] = None, limit: Optional[int] = None, types: "Union[Sequence[EventType], EventType, None]" = None) -> "EventsPage":
        """The event feed, for polling instead of webhooks: see ``invarity.Client.events``. Raises ApiError."""
        return self._engine.client().events(after=after, limit=limit, types=types)

    def __call__(self, environ: Dict[str, Any], start_response: Callable[..., Any]) -> Iterable[bytes]:
        eng = self._engine
        if not eng.enabled:
            # Without a key nothing is read or decided, and a verdict an outer instance set (a test's own,
            # keyed middleware around the app's) stays as it is.
            environ.setdefault(VERDICT_KEY, None)
            environ.setdefault(DECISION_KEY, None)
            return self.app(environ, start_response)
        environ[VERDICT_KEY] = None
        environ[DECISION_KEY] = None
        try:
            req = request_from_environ(environ)
        except Exception as e:
            eng.error(e)
            return self.app(environ, start_response)
        if is_invarity_path(req.path.decoded):
            return self._serve_invarity(environ, req, start_response)
        try:
            out = eng.handle(req)
        except Exception as e:
            eng.error(e)
            return self.app(environ, start_response)
        ctx = out.ctx
        environ[VERDICT_KEY] = out.verdict
        environ[DECISION_KEY] = out.dry_decision
        ctx.inline_ok = True
        if out.answer is not None:
            status, headers, body = eng.respond_sync(req, out.decision) if out.blocked else out.answer  # type: ignore[arg-type]
            start_response(status_line(status), ctx.start(status, headers))
            data = b"" if req.method == "HEAD" else ctx.body(body) + ctx.end()
            return _Answer(data, ctx)
        if ctx.body_capture is not None and environ.get("wsgi.input") is not None:
            environ["wsgi.input"] = _CapturingInput(environ["wsgi.input"], ctx)

        def wrapped_start_response(status: str, headers: List[Tuple[str, str]], exc_info: Any = None) -> Callable[[bytes], None]:
            try:
                code = int(str(status).split(" ", 1)[0])
            except ValueError:
                code = 200
            sent = ctx.start(code, list(headers))
            write = start_response(status, sent, exc_info) if exc_info is not None else start_response(status, sent)

            def wrapped_write(data: bytes) -> None:
                chunk = ctx.body(data)
                if chunk:
                    write(chunk)

            return wrapped_write

        try:
            result = self.app(environ, wrapped_start_response)
        except BaseException:
            if not ctx.started_response:
                ctx.status = 500  # the server answers 500 for an app that raised
            ctx.finish()
            raise
        return _Body(result, ctx)

    def _serve_invarity(self, environ: Dict[str, Any], req: Request, start_response: Callable[..., Any]) -> Iterable[bytes]:
        eng = self._engine
        try:
            body = _read_body(environ) if req.method not in ("GET", "HEAD") else None
        except Exception as e:
            eng.error(e)
            start_response(status_line(502), [("content-length", "0")])
            return [b""]
        status, headers, data = eng.proxy(req, body)
        start_response(status_line(status), headers)
        return [data]
