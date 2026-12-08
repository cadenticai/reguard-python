"""
A one-file Django project with invarity.django.InvarityMiddleware in settings.MIDDLEWARE (options in
settings.INVARITY): --wsgi (wsgiref, threaded) or --asgi (uvicorn).
"""
from __future__ import annotations

import socket
import sys
from socketserver import ThreadingMixIn
from typing import Any

import django
from django.conf import settings

from common import OPTIONS, PAGE, forged_json, invarity, ready, stats_json, verdict_json

settings.configure(
    DEBUG=False,
    ALLOWED_HOSTS=["*"],
    ROOT_URLCONF=__name__,
    SECRET_KEY="e2e-not-a-secret",
    MIDDLEWARE=["invarity.django.InvarityMiddleware"],
    INVARITY=OPTIONS,
    INSTALLED_APPS=[],
    USE_TZ=True,
)
django.setup()

from django.http import HttpRequest, HttpResponse  # noqa: E402
from django.urls import path  # noqa: E402


def page(request: HttpRequest) -> HttpResponse:
    return HttpResponse(PAGE, content_type="text/html; charset=utf-8")


def as_json(body: bytes) -> HttpResponse:
    return HttpResponse(body, content_type="application/json")


def api_verdict(request: HttpRequest) -> HttpResponse:
    assert request.invarity is invarity.verdict(request)  # type: ignore[attr-defined]
    return as_json(verdict_json(request.invarity))  # type: ignore[attr-defined]


urlpatterns = [
    path("", page),
    path("next", page),
    path("api/verdict", api_verdict),
    path("api/verdict-forged", lambda r: as_json(forged_json(r.headers.get("cookie")))),
    path("api/items", lambda r: as_json(b"[1,2,3]")),
    path("e2e/stats", lambda r: as_json(stats_json())),
]

if "--asgi" in sys.argv:
    import uvicorn
    from django.core.asgi import get_asgi_application

    application = get_asgi_application()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    ready(sock.getsockname()[1])
    uvicorn.Server(uvicorn.Config(application, log_level="warning", lifespan="off")).run(sockets=[sock])
else:
    from wsgiref.simple_server import WSGIRequestHandler, WSGIServer, make_server

    from django.core.wsgi import get_wsgi_application

    class Server(ThreadingMixIn, WSGIServer):
        daemon_threads = True

    class Quiet(WSGIRequestHandler):
        def log_message(self, *args: Any) -> None:
            pass

    httpd = make_server("127.0.0.1", 0, get_wsgi_application(), server_class=Server, handler_class=Quiet)
    ready(httpd.server_port)
    httpd.serve_forever()
