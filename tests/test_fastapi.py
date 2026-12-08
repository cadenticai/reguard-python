"""
invarity.fastapi: the verdict and a dry run's decision as FastAPI dependencies, with Starlette's
TestClient; and the same functions called from a plain Starlette route. Skipped when FastAPI (or
httpx, which the TestClient needs) isn't installed.
"""
from __future__ import annotations

import inspect
import logging
import typing
from typing import Any, Dict, Optional

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")

from fastapi import Depends, FastAPI  # noqa: E402
from fastapi.responses import HTMLResponse  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from starlette.applications import Starlette  # noqa: E402
from starlette.requests import Request  # noqa: E402
from starlette.responses import JSONResponse  # noqa: E402
from starlette.routing import Route  # noqa: E402

import invarity  # noqa: E402
import invarity.fastapi  # noqa: E402
from invarity.testing import claim, test_key, verdict_cookie  # noqa: E402
from helpers import FakeTransport  # noqa: E402

KEY = test_key("shop")


def make_app(middleware: bool = True, **options: Any) -> FastAPI:
    app = FastAPI()
    if middleware:
        app.add_middleware(invarity.ASGIMiddleware, key=KEY, transport=FakeTransport(), logger=False, flush_interval=3600, **options)

    @app.get("/", response_class=HTMLResponse)
    async def page() -> str:
        return "<html><head><title>x</title></head><body>hi</body></html>"

    @app.get("/api/items")
    async def items(
        verdict: Optional[invarity.Verdict] = Depends(invarity.fastapi.verdict),
        decision: Optional[invarity.Decision] = Depends(invarity.fastapi.decision),
    ) -> Dict[str, Any]:
        return {"sid": verdict.sid if verdict else None, "flagged": verdict.flagged() if verdict else None, "decision": decision.reason if decision else None}

    @app.get("/api/annotated")
    def annotated(verdict: invarity.fastapi.VerdictDep, decision: invarity.fastapi.DecisionDep) -> Dict[str, Any]:  # type: ignore[name-defined]
        return {"sid": verdict.sid if verdict else None, "decision": decision.reason if decision else None}

    return app


def test_the_dependency_gives_the_verdict() -> None:
    with TestClient(make_app()) as client:
        assert client.get("/api/items").json() == {"sid": None, "flagged": None, "decision": None}
        cookie = verdict_cookie(KEY, sid="sid_fastapi_0123456789")
        assert client.get("/api/items", headers={"cookie": cookie}).json() == {"sid": "sid_fastapi_0123456789", "flagged": False, "decision": None}
        assert client.get("/api/annotated", headers={"cookie": cookie}).json() == {"sid": "sid_fastapi_0123456789", "decision": None}
        html = client.get("/", headers={"accept": "text/html"}).text
        assert '<head><script async src="/_s/sdk.js" data-site="shop"></script>' in html


def test_blocking_and_a_dry_run() -> None:
    cookie = verdict_cookie(KEY, claims=[claim("automated_exploration", "enforce")])
    with TestClient(make_app(block=True)) as client:
        res = client.get("/api/items", headers={"cookie": cookie})
        assert res.status_code == 403 and res.json()["code"] == "invarity.blocked" and "retry-after" not in res.headers
    with TestClient(make_app(block={"dry_run": True})) as client:
        assert client.get("/api/items", headers={"cookie": cookie}).json() == {"sid": "test_session_0123456789", "flagged": True, "decision": "flagged"}


def test_safe_without_the_middleware(caplog: Any) -> None:
    with caplog.at_level(logging.WARNING, logger="invarity"):
        with TestClient(make_app(middleware=False)) as client:
            assert client.get("/api/items").json() == {"sid": None, "flagged": None, "decision": None}
            assert client.get("/api/items").status_code == 200
    warned = [r for r in caplog.records if "didn't pass through Invarity's middleware" in r.getMessage()]
    assert len(warned) <= 1  # once per process (another test may have said it first)


def test_plain_starlette() -> None:
    async def items(request: Request) -> JSONResponse:
        v = invarity.fastapi.verdict(request)
        return JSONResponse({"sid": v.sid if v else None, "same": v is request.state.invarity})

    app = Starlette(routes=[Route("/api/items", items)])
    app.add_middleware(invarity.ASGIMiddleware, key=KEY, transport=FakeTransport(), logger=False, flush_interval=3600)
    with TestClient(app) as client:
        assert client.get("/api/items", headers={"cookie": verdict_cookie(KEY)}).json() == {"sid": "test_session_0123456789", "same": True}


def test_typed_for_depends() -> None:
    hints = typing.get_type_hints(invarity.fastapi.verdict)
    assert hints["request"] is Request and hints["return"] == Optional[invarity.Verdict]
    assert list(inspect.signature(invarity.fastapi.decision).parameters) == ["request"]
