"""FastAPI on uvicorn, with app.add_middleware(invarity.ASGIMiddleware) and Depends(invarity.fastapi.verdict)."""
from __future__ import annotations

import socket
from typing import Optional

import uvicorn
from fastapi import Depends, FastAPI, Request
from fastapi.responses import HTMLResponse, Response

from common import OPTIONS, PAGE, forged_json, invarity, ready, stats_json, verdict_json

import invarity.fastapi  # noqa: E402

app = FastAPI()
app.add_middleware(invarity.ASGIMiddleware, **OPTIONS)


@app.get("/", response_class=HTMLResponse)
@app.get("/next", response_class=HTMLResponse)
async def page() -> HTMLResponse:
    return HTMLResponse(PAGE)


@app.get("/api/verdict")
async def api_verdict(request: Request, verdict: Optional[invarity.Verdict] = Depends(invarity.fastapi.verdict)) -> Response:
    assert request.state.invarity is verdict and invarity.verdict(request) is verdict
    return Response(verdict_json(verdict), media_type="application/json")


@app.get("/api/verdict-forged")
async def api_forged(request: Request) -> Response:
    return Response(forged_json(request.headers.get("cookie")), media_type="application/json")


@app.get("/api/items")
async def api_items() -> Response:
    return Response(b"[1,2,3]", media_type="application/json")


@app.get("/e2e/stats")
async def stats() -> Response:
    return Response(stats_json(), media_type="application/json")


sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
sock.bind(("127.0.0.1", 0))
ready(sock.getsockname()[1])
uvicorn.Server(uvicorn.Config(app, log_level="warning")).run(sockets=[sock])
