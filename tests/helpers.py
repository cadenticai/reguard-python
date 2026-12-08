"""Test helpers: call WSGI and ASGI apps in-process, and a recording stand-in for the collector."""
from __future__ import annotations

import asyncio
import io
import itertools
import json
import logging
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple, Union
from urllib.parse import unquote

HeadersIn = Union[Dict[str, str], Sequence[Tuple[str, str]]]


def _pairs(headers: Optional[HeadersIn]) -> List[Tuple[str, str]]:
    if not headers:
        return []
    return list(headers.items()) if isinstance(headers, dict) else list(headers)


class Response:
    def __init__(self, status: int, headers: List[Tuple[str, str]], body: bytes, extra: Any = None) -> None:
        self.status = status
        self.headers = headers
        self.body = body
        self.extra = extra

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    def json(self) -> Any:
        return json.loads(self.body.decode("utf-8"))

    def get(self, name: str) -> Optional[str]:
        for n, v in self.headers:
            if n.lower() == name.lower():
                return v
        return None

    def get_all(self, name: str) -> List[str]:
        return [v for n, v in self.headers if n.lower() == name.lower()]


def make_environ(method: str, path: str, headers: Optional[HeadersIn] = None, body: bytes = b"", remote: str = "127.0.0.1", scheme: str = "http") -> Dict[str, Any]:
    p, _, q = path.partition("?")
    environ: Dict[str, Any] = {
        "REQUEST_METHOD": method,
        "SCRIPT_NAME": "",
        "PATH_INFO": unquote(p, encoding="latin-1"),
        "QUERY_STRING": q,
        "RAW_URI": path,
        "SERVER_NAME": "test",
        "SERVER_PORT": "80",
        "SERVER_PROTOCOL": "HTTP/1.1",
        "REMOTE_ADDR": remote,
        "wsgi.url_scheme": scheme,
        "wsgi.input": io.BytesIO(body),
        "wsgi.errors": sys.stderr,
        "wsgi.version": (1, 0),
        "wsgi.multithread": True,
        "wsgi.multiprocess": False,
        "wsgi.run_once": False,
    }
    for name, value in _pairs(headers):
        n = name.lower()
        if n == "content-type":
            environ["CONTENT_TYPE"] = value
        elif n == "content-length":
            environ["CONTENT_LENGTH"] = value
        else:
            key = "HTTP_" + n.upper().replace("-", "_")
            environ[key] = f"{environ[key]}, {value}" if key in environ else value
    if body and "CONTENT_LENGTH" not in environ:
        environ["CONTENT_LENGTH"] = str(len(body))
    return environ


def call_wsgi(app: Any, method: str, path: str, headers: Optional[HeadersIn] = None, body: bytes = b"", remote: str = "127.0.0.1", scheme: str = "http") -> Response:
    environ = make_environ(method, path, headers, body, remote, scheme)
    captured: Dict[str, Any] = {"written": []}

    def start_response(status: str, hdrs: List[Tuple[str, str]], exc_info: Any = None) -> Any:
        captured["status"] = int(status.split(" ", 1)[0])
        captured["headers"] = list(hdrs)
        return captured["written"].append

    result = app(environ, start_response)
    try:
        chunks = [c for c in result]
    finally:
        close = getattr(result, "close", None)
        if close is not None:
            close()
    return Response(captured.get("status", 0), captured.get("headers", []), b"".join(captured["written"]) + b"".join(chunks), environ)


def make_scope(method: str, path: str, headers: Optional[HeadersIn] = None, client: Tuple[str, int] = ("127.0.0.1", 50000), scheme: str = "http") -> Dict[str, Any]:
    p, _, q = path.partition("?")
    return {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.3"},
        "http_version": "1.1",
        "method": method,
        "scheme": scheme,
        "path": unquote(p),
        "raw_path": p.encode("latin-1"),
        "query_string": q.encode("latin-1"),
        "root_path": "",
        "headers": [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in _pairs(headers)],
        "client": client,
        "server": ("test", 80),
    }


def call_asgi(app: Any, method: str, path: str, headers: Optional[HeadersIn] = None, body: bytes = b"", client: Tuple[str, int] = ("127.0.0.1", 50000), scheme: str = "http") -> Response:
    scope = make_scope(method, path, headers, client, scheme)
    messages: List[Dict[str, Any]] = []
    state = {"sent": False}

    async def receive() -> Dict[str, Any]:
        if not state["sent"]:
            state["sent"] = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.disconnect"}

    async def send(message: Dict[str, Any]) -> None:
        messages.append(message)

    asyncio.run(app(scope, receive, send))
    start = next((m for m in messages if m["type"] == "http.response.start"), None)
    status = start["status"] if start else 0
    headers_out = [(n.decode("latin-1"), v.decode("latin-1")) for n, v in (start.get("headers") or [])] if start else []
    data = b"".join(m.get("body", b"") for m in messages if m["type"] == "http.response.body")
    return Response(status, headers_out, data, scope)


class FakeTransport:
    """
    Records what the middleware sends to the collector; answers like the vector harness's fake fetch.
    For summaries (/_s/v1/server) it can answer another status or reply, take ``delay`` seconds, or raise.
    """

    def __init__(self, server_status: int = 200, server_reply: Any = None, delay: float = 0.0, raises: Optional[BaseException] = None) -> None:
        self.calls: List[Dict[str, Any]] = []
        self.lock = threading.Lock()
        self.server_status = server_status
        self.server_reply = server_reply
        self.delay = delay
        self.raises = raises

    def __call__(self, method: str, url: str, headers: Dict[str, str], body: Optional[bytes]) -> Tuple[int, List[Tuple[str, str]], bytes]:
        with self.lock:
            self.calls.append({"method": method, "url": url, "headers": dict(headers), "body": body})
        if url.endswith("/_s/v1/server"):
            if self.raises is not None:
                raise self.raises
            if self.delay:
                time.sleep(self.delay)
            reply = {"ok": True} if self.server_reply is None else self.server_reply
            return self.server_status, [("content-type", "application/json")], json.dumps(reply).encode()
        return 200, [("content-type", "text/plain"), ("set-cookie", "_s=newsid; Path=/; HttpOnly"), ("x-collector", "1"), ("content-length", "17")], b"collector says hi"

    def batches(self) -> List[Dict[str, Any]]:
        return [json.loads(c["body"].decode("utf-8")) for c in self.calls if c["url"].endswith("/_s/v1/server")]


class ApiTransport:
    """
    Answers like Invarity's visitors API, recording each call: ``answer(url) -> (status, body)``, the body
    as JSON (or raw bytes). By default a clean visitor for /v1/visitors/<id> and an empty events page.
    """

    def __init__(self, answer: Any = None) -> None:
        self.calls: List[Dict[str, Any]] = []
        self.answer = answer if answer is not None else self.default

    @staticmethod
    def default(url: str) -> Tuple[int, Any]:
        if "/v1/visitors/" in url:
            return 200, {"visitor": {"id": url.rsplit("/", 1)[-1], "caught": False}}
        return 200, {"events": [], "next": None, "hasMore": False}

    def __call__(self, method: str, url: str, headers: Dict[str, str], body: Optional[bytes]) -> Tuple[int, List[Tuple[str, str]], bytes]:
        self.calls.append({"method": method, "url": url, "headers": dict(headers), "body": body})
        status, reply = self.answer(url)
        return status, [("content-type", "application/json")], reply if isinstance(reply, bytes) else json.dumps(reply).encode()


class Seen:
    def __init__(self, method: str, url: str, headers: Dict[str, str], body: bytes) -> None:
        self.method = method
        self.url = url
        self.headers = headers
        self.body = body


class StandInCollector:
    """A stand-in for api.invarity.io over real HTTP (keep-alive), recording what reaches it."""

    def __init__(self) -> None:
        self.seen: List[Seen] = []
        self.server_reply: Any = None
        self.server_status: Optional[int] = None
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args: Any) -> None:
                pass

            def _handle(self) -> None:
                length = int(self.headers.get("content-length") or 0)
                body = self.rfile.read(length) if length else b""
                outer.seen.append(Seen(self.command, self.path, {k.lower(): v for k, v in self.headers.items()}, body))
                if self.path == "/_s/sdk.js":
                    payload = [b"/* invarity ", b"sdk */"]
                    self.send_response(200)
                    self.send_header("content-type", "text/javascript; charset=utf-8")
                    self.send_header("cache-control", "public, max-age=300")
                    self.send_header("content-length", str(sum(len(p) for p in payload)))
                    self.end_headers()
                    self.wfile.write(payload[0])
                    self.wfile.flush()
                    time.sleep(0.005)
                    self.wfile.write(payload[1])
                    return
                if self.path == "/_s/v1/server" and outer.server_reply is not None:
                    data = json.dumps(outer.server_reply).encode()
                    self.send_response(outer.server_status or 200)
                    self.send_header("content-type", "application/json")
                    self.send_header("content-length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                    return
                data = json.dumps({"echoed": len(body)}).encode()
                self.send_response(200 if self.path.startswith("/_s/v1/init") else 202)
                self.send_header("content-type", "application/json")
                self.send_header("set-cookie", "a=1; Path=/")
                self.send_header("set-cookie", "b=2; Path=/")
                self.send_header("content-length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_GET = _handle
            do_POST = _handle
            do_HEAD = _handle

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.httpd.daemon_threads = True
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def reset(self) -> None:
        self.seen.clear()
        self.server_reply = None
        self.server_status = None

    def batches(self) -> List[Seen]:
        return [s for s in self.seen if s.url == "/_s/v1/server"]

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


def html_app(body: str = "<!doctype html><html><head><title>Shop</title></head><body>Hello</body></html>") -> Any:
    data = body.encode("utf-8")

    def app(environ: Dict[str, Any], start_response: Any) -> Iterable[bytes]:
        start_response("200 OK", [("Content-Type", "text/html; charset=utf-8"), ("Content-Length", str(len(data)))])
        return [data]

    return app


class Lines(logging.Handler):
    """Keeps every record a logger emits."""

    def __init__(self) -> None:
        super().__init__(logging.DEBUG)
        self.records: List[logging.LogRecord] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(record)

    def messages(self, level: Optional[int] = None) -> List[str]:
        return [r.getMessage() for r in self.records if level is None or r.levelno == level]


_loggers = itertools.count()


def test_logger() -> Tuple[logging.Logger, Lines]:
    """A logger of its own (so once-per-logger messages show again), with what it logged."""
    logger = logging.getLogger(f"invarity-test-{next(_loggers)}")
    logger.setLevel(logging.DEBUG)
    logger.propagate = False
    lines = Lines()
    logger.addHandler(lines)
    return logger, lines


test_logger.__test__ = False  # type: ignore[attr-defined]


def wait_until(ok: Any, seconds: float = 3.0) -> bool:
    deadline = time.monotonic() + seconds
    while not ok():
        if time.monotonic() > deadline:
            return False
        time.sleep(0.01)
    return True
