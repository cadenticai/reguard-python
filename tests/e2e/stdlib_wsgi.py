"""A plain WSGI app on the standard library's wsgiref (threaded), behind invarity.wsgi()."""
from __future__ import annotations

from socketserver import ThreadingMixIn
from typing import Any, Dict, Iterable
from wsgiref.simple_server import WSGIRequestHandler, WSGIServer, make_server

from common import OPTIONS, PAGE, forged_json, invarity, ready, stats_json, verdict_json


def app(environ: Dict[str, Any], start_response: Any) -> Iterable[bytes]:
    path = environ["PATH_INFO"]
    ct = "application/json"
    if path == "/api/verdict":
        body = verdict_json(invarity.verdict(environ))
    elif path == "/api/verdict-forged":
        body = forged_json(environ.get("HTTP_COOKIE"))
    elif path == "/api/items":
        body = b"[1,2,3]"
    elif path == "/e2e/stats":
        body = stats_json()
    else:
        body, ct = PAGE, "text/html; charset=utf-8"
    start_response("200 OK", [("Content-Type", ct), ("Content-Length", str(len(body)))])
    return [body]


class Server(ThreadingMixIn, WSGIServer):
    daemon_threads = True


class Quiet(WSGIRequestHandler):
    def log_message(self, *args: Any) -> None:
        pass


httpd = make_server("127.0.0.1", 0, invarity.wsgi(app, **OPTIONS), server_class=Server, handler_class=Quiet)
ready(httpd.server_port)
httpd.serve_forever()
