"""
invarity.fastapi: the verdict (and a dry run's decision) as FastAPI dependencies. They work in plain
Starlette too: call them with the request.

    from typing import Optional
    from fastapi import Depends, FastAPI
    import invarity, invarity.fastapi

    app = FastAPI()
    app.add_middleware(invarity.ASGIMiddleware)

    @app.get("/api/items")
    async def items(verdict: Optional[invarity.Verdict] = Depends(invarity.fastapi.verdict)):
        if verdict and verdict.flagged(min_stage="alert"):
            ...

    # or, with Annotated:  async def items(verdict: invarity.fastapi.VerdictDep): ...
"""
from __future__ import annotations

from typing import Optional

try:
    from starlette.requests import Request
except ImportError as e:  # pragma: no cover
    raise ImportError("invarity.fastapi needs FastAPI or Starlette (pip install fastapi)") from e

from ._access import decision_of, has_verdict_slot, verdict_of
from ._engine import Decision, Verdict
from ._health import Log

__all__ = ["verdict", "decision"]

_log = Log(None, False)


def _seen(request: Request) -> bool:
    if has_verdict_slot(request.scope):
        return True
    _log.once(
        "fastapi-no-middleware",
        "warning",
        "invarity.fastapi: this request didn't pass through Invarity's middleware (add app.add_middleware(invarity.ASGIMiddleware)): the verdict is None",
    )
    return False


def verdict(request: Request) -> Optional[Verdict]:
    """The visitor's verified verdict, or None. Safe in ``Depends``: never raises."""
    return verdict_of(request.scope) if _seen(request) else None


def decision(request: Request) -> Optional[Decision]:
    """In a dry run, what Invarity would have done for this request; None otherwise. Safe in ``Depends``."""
    return decision_of(request.scope) if _seen(request) else None


try:  # FastAPI's Annotated shortcuts (Python 3.9+ has typing.Annotated)
    from typing import Annotated

    from fastapi import Depends

    VerdictDep = Annotated[Optional[Verdict], Depends(verdict)]
    """``async def view(verdict: invarity.fastapi.VerdictDep)``."""
    DecisionDep = Annotated[Optional[Decision], Depends(decision)]
    """``async def view(decision: invarity.fastapi.DecisionDep)``."""
    __all__ += ["VerdictDep", "DecisionDep"]
except ImportError:  # plain Starlette
    pass
