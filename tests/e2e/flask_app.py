"""Flask (werkzeug's threaded server), with app.wsgi_app = invarity.wsgi(app.wsgi_app)."""
from __future__ import annotations

from flask import Flask, Response, request
from werkzeug.serving import make_server

from common import OPTIONS, PAGE, forged_json, invarity, ready, stats_json, verdict_json

app = Flask(__name__)


def as_json(body: bytes) -> Response:
    return Response(body, mimetype="application/json")


@app.get("/")
@app.get("/next")
def page() -> Response:
    return Response(PAGE, mimetype="text/html")


@app.get("/api/verdict")
def api_verdict() -> Response:
    return as_json(verdict_json(invarity.verdict(request)))


@app.get("/api/verdict-forged")
def api_forged() -> Response:
    return as_json(forged_json(request.headers.get("cookie")))


@app.get("/api/items")
def api_items() -> Response:
    return as_json(b"[1,2,3]")


@app.get("/e2e/stats")
def stats() -> Response:
    return as_json(stats_json())


app.wsgi_app = invarity.wsgi(app.wsgi_app, **OPTIONS)  # type: ignore[method-assign]
server = make_server("127.0.0.1", 0, app, threaded=True)
ready(server.server_port)
server.serve_forever()
