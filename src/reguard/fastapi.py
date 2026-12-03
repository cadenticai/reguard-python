"""
reguard.fastapi: the verdict (and a dry run's decision) as FastAPI dependencies. They work in plain
Starlette too: call them with the request.

    from typing import Optional
    from fastapi import Depends, FastAPI
    import reguard, reguard.fastapi

    app = FastAPI()
    app.add_middleware(reguard.ASGIMiddleware)

    @app.get("/api/items")
    async def items(verdict: Optional[reguard.Verdict] = Depends(reguard.fastapi.verdict)):
        if verdict and verdict.flagged(min_stage="alert"):
            ...

    # or, with Annotated:  async def items(verdict: reguard.fastapi.VerdictDep): ...
"""
from __future__ import annotations

from typing import Optional

try:
    from starlette.requests import Request
except ImportError as e:  # pragma: no cover
    raise ImportError("reguard.fastapi needs FastAPI or Starlette (pip install fastapi)") from e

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
        "reguard.fastapi: this request didn't pass through Reguard's middleware (add app.add_middleware(reguard.ASGIMiddleware)): the verdict is None",
    )
    return False


def verdict(request: Request) -> Optional[Verdict]:
    """The visitor's verified verdict, or None. Safe in ``Depends``: never raises."""
    return verdict_of(request.scope) if _seen(request) else None


def decision(request: Request) -> Optional[Decision]:
    """In a dry run, what Reguard would have done for this request; None otherwise. Safe in ``Depends``."""
    return decision_of(request.scope) if _seen(request) else None


try:  # FastAPI's Annotated shortcuts (Python 3.9+ has typing.Annotated)
    from typing import Annotated

    from fastapi import Depends

    VerdictDep = Annotated[Optional[Verdict], Depends(verdict)]
    """``async def view(verdict: reguard.fastapi.VerdictDep)``."""
    DecisionDep = Annotated[Optional[Decision], Depends(decision)]
    """``async def view(decision: reguard.fastapi.DecisionDep)``."""
    __all__ += ["VerdictDep", "DecisionDep"]
except ImportError:  # plain Starlette
    pass
