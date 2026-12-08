"""
Where the middlewares leave their results, and how ``invarity.verdict()`` / ``invarity.decision()`` find
them again from whatever request object a framework hands you.

- WSGI: ``environ["invarity.verdict"]`` and ``environ["invarity.decision"]`` (Flask ``request.environ``,
  Django ``request.META``, Falcon ``req.env``, Pyramid, Bottle).
- ASGI: ``scope["invarity"]``, ``scope["invarity.decision"]``, and ``scope["state"]["invarity"]`` /
  ``["invarity_decision"]`` (Starlette and FastAPI: ``request.state.invarity``).
- Django middleware: ``request.invarity`` and ``request.invarity_decision``.
"""
from __future__ import annotations

from typing import Any, Mapping, Optional, Tuple

from ._engine import Decision, Verdict

VERDICT_KEY = "invarity.verdict"
DECISION_KEY = "invarity.decision"
SCOPE_VERDICT_KEY = "invarity"
SCOPE_DECISION_KEY = "invarity.decision"
STATE_VERDICT_KEY = "invarity"
STATE_DECISION_KEY = "invarity_decision"

_MISSING = object()


def _from_mapping(d: Mapping[str, Any], keys: Tuple[str, str, str], kind: type) -> Any:
    environ_key, scope_key, state_key = keys
    for key in (environ_key, scope_key):
        if key in d:
            v = d[key]
            if v is None or isinstance(v, kind):
                return v
    state = d.get("state")
    if isinstance(state, Mapping) and state_key in state:
        v = state[state_key]
        if v is None or isinstance(v, kind):
            return v
    return _MISSING


def _attr(obj: Any, name: str) -> Any:
    try:
        return getattr(obj, name, None)
    except Exception:
        return None


def _find(obj: Any, keys: Tuple[str, str, str], attr: str, kind: type) -> Any:
    if obj is None:
        return None
    if isinstance(obj, Mapping):
        v = _from_mapping(obj, keys, kind)
        return None if v is _MISSING else v
    direct = _attr(obj, attr)  # Django: request.invarity
    if isinstance(direct, kind):
        return direct
    for name in ("environ", "META", "scope", "env"):  # Flask/Werkzeug, Django, Starlette/Falcon ASGI, Falcon WSGI
        d = _attr(obj, name)
        if isinstance(d, Mapping):
            v = _from_mapping(d, keys, kind)
            if v is not _MISSING and v is not None:
                return v
    context = _attr(obj, "context")  # Falcon: req.context
    v = context.get(attr) if isinstance(context, Mapping) else _attr(context, attr) if context is not None else None
    if isinstance(v, kind):
        return v
    state = _attr(obj, "state")  # Starlette: request.state
    if state is not None and not isinstance(state, Mapping):
        v = _attr(state, keys[2])
        if isinstance(v, kind):
            return v
    return None


def verdict_of(obj: Any) -> Optional[Verdict]:
    """The visitor's verified verdict from any request object, environ or scope; None when there is none."""
    return _find(obj, (VERDICT_KEY, SCOPE_VERDICT_KEY, STATE_VERDICT_KEY), "invarity", Verdict)  # type: ignore[no-any-return]


def decision_of(obj: Any) -> Optional[Decision]:
    """What Invarity decided in a dry run, from any request object, environ or scope; None when nothing."""
    return _find(obj, (DECISION_KEY, SCOPE_DECISION_KEY, STATE_DECISION_KEY), "invarity_decision", Decision)  # type: ignore[no-any-return]


def has_verdict_slot(scope: Mapping[str, Any]) -> bool:
    """Whether an invarity middleware saw this ASGI scope (it always sets the slot, None included)."""
    return SCOPE_VERDICT_KEY in scope
