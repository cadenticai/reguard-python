"""
invarity.django: Invarity as Django middleware, sync and async.

    # settings.py
    MIDDLEWARE = [
        "django.middleware.gzip.GZipMiddleware",  # if you use it: Invarity goes after it, so it sees pages uncompressed
        "invarity.django.InvarityMiddleware",
        # ...
    ]
    INVARITY = {"block": {"dry_run": True}}  # optional: the same options as invarity.wsgi()

It reads INVARITY_KEY from the environment. ``request.invarity`` is the visitor's verified verdict
(None when there is none) and, in a dry run, ``request.invarity_decision`` what Invarity would have
done. Hooks (``block.allow_if``, ``block.respond``, ``block.on_block``, ``ignore_if``, ``client_ip``)
receive the Django request, so ``allow_if`` can check ``request.user``; under ASGI they run in
Django's sync thread. ``block.respond`` may return an HttpResponse. A mistake in ``settings.INVARITY``
raises ``invarity.ConfigError`` when Django loads its middleware (``settings.REGUARD``, its name before
0.15, is read when there is no ``settings.INVARITY``). ``invarity.django.client()`` is the visitors
API (``invarity.Client``) for the same settings. For templates (``inject`` False), add ``"invarity"``
to ``INSTALLED_APPS`` and write ``{% load invarity %}{% invarity_script %}``: the tag, with the
request's CSP nonce.
"""
from __future__ import annotations

import asyncio
import inspect
from http.cookies import Morsel
from typing import Any, AsyncIterator, Iterable, Iterator, List, Mapping, Optional, Tuple, Union

try:
    from django.conf import settings
    from django.http import HttpResponse
    from django.http.response import HttpResponseBase
except ImportError as e:  # pragma: no cover
    raise ImportError("invarity.django needs Django (pip install django)") from e

from asgiref.sync import sync_to_async

try:
    from asgiref.sync import iscoroutinefunction, markcoroutinefunction
except ImportError:  # asgiref < 3.6 (Django < 4.2)
    iscoroutinefunction = asyncio.iscoroutinefunction  # type: ignore[assignment]

    def markcoroutinefunction(func: Any) -> Any:  # type: ignore[misc]
        func._is_coroutine = getattr(asyncio.coroutines, "_is_coroutine", True)
        return func


from ._api import Client
from ._asgi import request_from_scope
from ._config import ConfigError
from ._engine import _RAISED, PROXY_BODY_LIMIT, Answer, Engine, Outcome, Request, RequestContext, Status, env_value, is_invarity_path
from ._health import describe
from ._wsgi import request_from_environ

__all__ = ["InvarityMiddleware", "status", "script_tag", "client"]

_current: "Optional[InvarityMiddleware]" = None


def _options() -> Mapping[str, Any]:
    """settings.INVARITY, else settings.REGUARD (its name before 0.15); {} when neither is set."""
    for name in ("INVARITY", "REGUARD"):
        options = getattr(settings, name, None)
        if options is None:
            continue
        if not isinstance(options, Mapping):
            raise ConfigError(name, "invalid_type", f"must be a dict of invarity options (got {options!r})")
        return options
    return {}


def request_from_django(request: Any) -> Request:
    """The engine's view of a Django request (ASGI: from its scope; WSGI and the test Client: from META)."""
    scope = getattr(request, "scope", None)
    if isinstance(scope, Mapping):
        return request_from_scope(scope, native=request)  # type: ignore[arg-type]
    return request_from_environ(request.META, native=request)


class _RawCookie(Morsel):  # type: ignore[type-arg]
    """A Set-Cookie passed on exactly as it came: Django sends cookies only from response.cookies."""

    def __init__(self, raw: str) -> None:
        super().__init__()
        name, _, value = raw.split(";", 1)[0].partition("=")
        self._raw = raw
        try:
            self.set(name.strip(), value.strip(), value.strip())
        except Exception:  # a name http.cookies won't take: kept as it came anyway
            self._key, self._value, self._coded_value = name.strip(), value.strip(), value.strip()

    def OutputString(self, attrs: Any = None) -> str:
        return self._raw


def _apply_headers(response: HttpResponseBase, headers: Iterable[Tuple[str, str]]) -> None:
    for name, value in headers:
        if name.lower() == "set-cookie":
            cookie = _RawCookie(value)
            response.cookies[cookie.key or f"_invarity_{len(response.cookies)}"] = cookie
        else:
            response[name] = value


def _build(answer: Answer, head: bool = False) -> HttpResponse:
    status, headers, body = answer
    response = HttpResponse(b"" if head else body, status=status)
    del response["Content-Type"]  # only what the answer says
    _apply_headers(response, headers)
    return response


def _keep_verdict(request: Any) -> None:
    """
    Without a key nothing is read or decided, and a verdict an outer instance set (a test's own, keyed
    middleware around the app's) stays as it is: only what nobody set becomes None.
    """
    for name in ("invarity", "invarity_decision"):
        if getattr(request, name, None) is None:
            setattr(request, name, None)


def _wrap_sync(content: Iterable[Any], ctx: RequestContext) -> Iterator[bytes]:
    try:
        for chunk in content:
            out = ctx.body(bytes(chunk))
            if out:
                yield out
        tail = ctx.end()
        if tail:
            yield tail
    finally:
        ctx.finish()


async def _wrap_async(content: AsyncIterator[Any], ctx: RequestContext) -> AsyncIterator[bytes]:
    try:
        async for chunk in content:
            out = ctx.body(bytes(chunk))
            if out:
                yield out
        tail = ctx.end()
        if tail:
            yield tail
    finally:
        ctx.finish()


class InvarityMiddleware:
    """
    Invarity for Django: serves /_s/*, adds the script tag to HTML pages, puts the visitor's verdict on
    ``request.invarity``, optionally blocks (see ``settings.INVARITY["block"]``), and sends request summaries.
    """

    sync_capable = True
    async_capable = True

    def __init__(self, get_response: Any) -> None:
        global _current
        self.get_response = get_response
        self.async_mode = iscoroutinefunction(get_response)
        if self.async_mode:
            markcoroutinefunction(self)
        self.engine = Engine(**_options())
        eng = self.engine
        cfg = eng.block if eng.enabled else None
        # Hooks that may touch the database (request.user) run in Django's sync thread under ASGI.
        self._hooks = eng.enabled and (callable(eng.client_ip) or eng.ignore_if is not None or (cfg is not None and (cfg.allow_if is not None or cfg.on_block is not None)))
        _current = self

    def status(self) -> Status:
        """For health endpoints: whether Invarity is on and reachable."""
        return self.engine.status()

    def script_tag(self, nonce: Optional[str] = None) -> str:
        """The script tag for this site, for templates when ``inject`` is False; "" without a key."""
        return self.engine.script_tag(nonce)

    # -- sync -------------------------------------------------------------------------------------

    def __call__(self, request: Any) -> Any:
        if self.async_mode:
            return self.__acall__(request)
        eng = self.engine
        if not eng.enabled:
            _keep_verdict(request)
            return self.get_response(request)
        request.invarity = None
        request.invarity_decision = None
        try:
            req = request_from_django(request)
        except Exception as e:
            eng.error(e)
            return self.get_response(request)
        if is_invarity_path(req.path.decoded):
            return self._proxy(request, req)
        try:
            out = eng.handle(req)
        except Exception as e:
            eng.error(e)
            return self.get_response(request)
        request.invarity = out.verdict
        request.invarity_decision = out.dry_decision
        if out.answer is not None:
            return self._answer(request, req, out, self._respond_sync(req, out))
        return self._after(request, out.ctx, self.get_response(request))

    def _respond_sync(self, req: Request, out: Outcome) -> Union[Answer, HttpResponseBase]:
        eng = self.engine
        d = out.decision
        if not out.blocked or d is None or eng.block is None or eng.block.respond is None:
            return out.answer  # type: ignore[return-value]
        raw = eng.call_respond(req, d)
        if inspect.isawaitable(raw):
            getattr(raw, "close", lambda: None)()
            eng.log.once("respond-async", "error", "block.respond returned an awaitable under sync Django: use a plain function. Sent the default answer")
            raw = _RAISED
        return raw if isinstance(raw, HttpResponseBase) else eng.answer_from(req, d, raw)

    # -- async ------------------------------------------------------------------------------------

    async def __acall__(self, request: Any) -> Any:
        eng = self.engine
        if not eng.enabled:
            _keep_verdict(request)
            return await self.get_response(request)
        request.invarity = None
        request.invarity_decision = None
        try:
            req = request_from_django(request)
        except Exception as e:
            eng.error(e)
            return await self.get_response(request)
        if is_invarity_path(req.path.decoded):
            return await sync_to_async(self._proxy, thread_sensitive=False)(request, req)
        try:
            out = await sync_to_async(eng.handle)(req) if self._hooks else eng.handle(req)
        except Exception as e:
            eng.error(e)
            return await self.get_response(request)
        request.invarity = out.verdict
        request.invarity_decision = out.dry_decision
        if out.answer is not None:
            return self._answer(request, req, out, await self._respond_async(req, out))
        return self._after(request, out.ctx, await self.get_response(request))

    async def _respond_async(self, req: Request, out: Outcome) -> Union[Answer, HttpResponseBase]:
        eng = self.engine
        d = out.decision
        if not out.blocked or d is None or eng.block is None or eng.block.respond is None:
            return out.answer  # type: ignore[return-value]
        respond = eng.block.respond
        raw = eng.call_respond(req, d) if iscoroutinefunction(respond) else await sync_to_async(eng.call_respond)(req, d)
        if inspect.isawaitable(raw):
            try:
                raw = await raw
            except Exception as e:
                eng.log.once("respond-threw", "error", f"block.respond threw ({describe(e)}): sent the default answer instead")
                raw = _RAISED
        return raw if isinstance(raw, HttpResponseBase) else eng.answer_from(req, d, raw)

    # -- shared -----------------------------------------------------------------------------------

    def _answer(self, request: Any, req: Request, out: Outcome, answer: Union[Answer, HttpResponseBase]) -> HttpResponseBase:
        response = answer if isinstance(answer, HttpResponseBase) else _build(answer, head=req.method == "HEAD")
        return self._after(request, out.ctx, response)

    def _after(self, request: Any, ctx: RequestContext, response: HttpResponseBase) -> HttpResponseBase:
        """The response on its way out: SourceMap headers dropped, the tag added, pace and grace counted, the summary queued."""
        eng = self.engine
        streaming = bool(getattr(response, "streaming", False))
        try:
            if ctx.body_capture is not None:
                body = getattr(request, "_body", None)  # what the view read (request.body)
                if isinstance(body, bytes):
                    ctx.capture(body)
            headers: List[Tuple[str, str]] = [(str(n), str(v)) for n, v in response.items()]
            had_length = response.has_header("Content-Length")
            sent = ctx.start(response.status_code, headers)
            kept = {n.lower() for n, _ in sent}
            for name, _ in headers:
                if name.lower() not in kept and response.has_header(name):
                    del response[name]
            if streaming:
                content = response.streaming_content  # type: ignore[attr-defined]
                if getattr(response, "is_async", False):
                    response.streaming_content = _wrap_async(content, ctx)  # type: ignore[attr-defined]
                else:
                    response.streaming_content = _wrap_sync(content, ctx)  # type: ignore[attr-defined]
                closers = getattr(response, "_resource_closers", None)
                if isinstance(closers, list):
                    closers.append(ctx.finish)  # also when the stream is never read (HEAD)
            else:
                content = response.content  # type: ignore[attr-defined]
                out = ctx.body(content) + ctx.end()
                if out != content:
                    response.content = out  # type: ignore[attr-defined]
                    if had_length:
                        response["Content-Length"] = str(len(out))
        except Exception as e:
            eng.error(e)
            streaming = False
        if not streaming:
            ctx.finish()
            if not self.async_mode:
                closers = getattr(response, "_resource_closers", None)
                if isinstance(closers, list):
                    closers.append(eng.flush_if_stalled)  # after the response is sent, never waiting
        return response

    def _proxy(self, request: Any, req: Request) -> HttpResponseBase:
        eng = self.engine
        body: Optional[bytes] = None
        if req.method not in ("GET", "HEAD"):
            # Reports are small: read whole, here, so a visitor who leaves mid-upload (UnreadablePostError)
            # fails this request alone.
            try:
                if int(request.META.get("CONTENT_LENGTH") or 0) > PROXY_BODY_LIMIT:
                    raise ValueError("request body over 1 MiB")
                body = request.body
                if len(body) > PROXY_BODY_LIMIT:  # type: ignore[arg-type]
                    raise ValueError("request body over 1 MiB")
            except Exception as e:
                eng.error(e)
                return _build((502, [("content-length", "0")], b""))
        return _build(eng.proxy(req, body))


def status() -> Optional[Status]:
    """``status()`` of the InvarityMiddleware Django loaded (None before it has loaded its middleware)."""
    return _current.status() if _current is not None else None


_client: Optional[Tuple[Tuple[Any, ...], Client]] = None


def client() -> Client:
    """
    The visitors API for ``settings.INVARITY``: its key, collector, timeout and transport (the key
    defaults to INVARITY_KEY, as for the middleware), e.g.
    ``invarity.django.client().visitor(request.invarity.visitor)``. Works where the middleware never
    loads too (management commands, task workers). One client per configuration.
    """
    global _client
    options = _options()
    args = (options.get("key"), options.get("collector"), options.get("timeout"), options.get("transport"))
    config = args + (env_value("INVARITY_KEY"), env_value("INVARITY_COLLECTOR"))
    cached = _client
    if cached is not None and cached[0] == config:
        return cached[1]
    made = Client(key=args[0], collector=args[1], timeout=10 if args[2] is None else args[2], transport=args[3])
    _client = (config, made)
    return made


def script_tag(nonce: Optional[str] = None) -> str:
    """
    The script tag of the InvarityMiddleware Django loaded, for templates when ``inject`` is False
    (in a template: ``{% load invarity %}{% invarity_script %}``, with "invarity" in INSTALLED_APPS).
    """
    return _current.script_tag(nonce) if _current is not None else ""
