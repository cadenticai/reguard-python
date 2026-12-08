"""
Logging and the connection to Invarity (packages/node/src/health.ts). The log reports changes (failing,
then recovered), never one line per request. Messages go to a ``logging.Logger`` (by default
``logging.getLogger("invarity")``, so they don't repeat an "[invarity]" prefix); ``logger=False``
silences everything.
"""
from __future__ import annotations

import logging
import sys
import threading
import weakref
from typing import Any, Callable, Dict, Optional, Set

from ._shared import now_ms

LEVELS = {"debug": logging.DEBUG, "info": logging.INFO, "warning": logging.WARNING, "error": logging.ERROR}

# Messages logged once per logger: several middlewares writing to one logger say a thing once, a
# custom logger still hears it, and a silenced one (logger=False) uses nothing up.
_seen_weak: "weakref.WeakKeyDictionary[Any, Set[str]]" = weakref.WeakKeyDictionary()
_seen_strong: Dict[int, Set[str]] = {}
_seen_lock = threading.Lock()


def _seen_for(out: Any) -> Set[str]:
    with _seen_lock:
        try:
            seen = _seen_weak.get(out)
            if seen is None:
                seen = _seen_weak[out] = set()
            return seen
        except TypeError:  # not weak-referenceable: keyed by identity instead
            return _seen_strong.setdefault(id(out), set())


class _DebugHandler(logging.StreamHandler):  # type: ignore[type-arg]
    """Added only for INVARITY_DEBUG / debug=True when nothing else would print Invarity's lines."""


def _show_debug_lines(logger: logging.Logger) -> None:
    """With debug on, make sure the lines asked for are printed (like OPENAI_LOG=debug does)."""
    if logger.getEffectiveLevel() > logging.DEBUG:
        logger.setLevel(logging.DEBUG)
    if not logger.hasHandlers() and not any(isinstance(h, _DebugHandler) for h in logger.handlers):
        h = _DebugHandler(sys.stderr)
        h.setFormatter(logging.Formatter("invarity %(levelname)s: %(message)s"))
        logger.addHandler(h)


class Log:
    """Where the engine logs: a logger (or nothing), with once-per-logger messages and debug lines."""

    def __init__(self, logger: Any, debugging: bool) -> None:
        self.out: Any = None if logger is False else (logger if logger is not None else logging.getLogger("invarity"))
        self.debugging = debugging
        if debugging and logger is None and isinstance(self.out, logging.Logger):
            _show_debug_lines(self.out)

    def _say(self, level: str, message: str) -> None:
        out = self.out
        if out is None:
            return
        try:
            if isinstance(out, (logging.Logger, logging.LoggerAdapter)):
                out.log(LEVELS[level], message)
            else:  # an object with warning/error (and maybe info/debug) methods
                fn: Optional[Callable[[str], Any]] = getattr(out, level, None) or getattr(out, "info", None) or getattr(out, "warning", None)
                if fn is not None:
                    fn(message)
        except Exception:
            pass  # a broken logger never breaks the app

    def warning(self, message: str) -> None:
        self._say("warning", message)

    def error(self, message: str) -> None:
        self._say("error", message)

    def info(self, message: str) -> None:
        self._say("info", message)

    def debug(self, message: str) -> None:
        if self.debugging:
            self._say("debug", message)

    def once(self, kind: str, level: str, message: str) -> None:
        """Logs ``message`` the first time ``kind`` comes up for this logger."""
        if self.out is None:
            return
        seen = _seen_for(self.out)
        with _seen_lock:
            if kind in seen:
                return
            seen.add(kind)
        self._say(level, message)


PAUSE_MS = 60 * 60_000
"""How long summaries stay paused after Invarity answers 429 (the plan's monthly limit)."""
REJECTED_RETRY_MS = 5 * 60_000
"""How long before summaries are tried again after Invarity rejects the key."""


class Health:
    """
    What the server's own authenticated calls to Invarity (request summaries) last saw. Only these drive
    ``fail_open``: nothing a visitor sends can make them fail. While Invarity is unreachable, rejects
    the key or is paused for the plan's limit, ``require`` routes stay open (a visitor can't get a
    fresh verdict then, and denying everyone would turn Invarity's outage into yours).
    """

    def __init__(self, log: Log, now: Callable[[], float] = now_ms) -> None:
        self.log = log
        self.now = now
        self.state = "ok"
        self.since = now()
        self.last_error: Optional[str] = None
        self._paused_until = 0.0
        self._retry_at = 0.0
        self._lock = threading.Lock()

    def _move(self, state: str, error: Optional[str] = None) -> None:
        if state != self.state:
            self.since = self.now()
        self.state = state
        self.last_error = error

    def ok(self) -> None:
        with self._lock:
            if self.state != "ok":
                self.log.info("reaching Invarity again: summaries and require routes are back to normal")
            self._move("ok")

    def failing(self, error: str) -> None:
        with self._lock:
            if self.state == "ok":
                self.log.warning(f"can't reach Invarity ({error}): summaries are dropped and require routes stay open until it answers")
            self._move("failing", error)

    def rejected(self, status: int) -> None:
        with self._lock:
            if self.state != "rejected":
                self.log.error(
                    f"Invarity rejected INVARITY_KEY (HTTP {status}): it is wrong, or was replaced more than 24 hours ago. "
                    "Copy the current key from the dashboard (API keys). Verdicts won't verify and require routes stay open until it is fixed."
                )
            self._retry_at = self.now() + REJECTED_RETRY_MS
            self._move("rejected", f"HTTP {status}")

    def paused(self) -> None:
        with self._lock:
            if self.state != "paused":
                self.log.warning(
                    "your plan's monthly requests are used up: summaries are paused for an hour and require routes stay open "
                    "(browsers stop starting too). Upgrade under Billing."
                )
            self._paused_until = self.now() + PAUSE_MS
            self._move("paused", "HTTP 429")

    def can_send(self) -> bool:
        """Whether a batch may be sent now (not while paused or waiting after a rejection)."""
        now = self.now()
        return now >= self._paused_until and now >= self._retry_at

    @property
    def fail_open(self) -> bool:
        """``require`` routes are not enforced while this is true."""
        return self.state != "ok"


def describe(e: BaseException) -> str:
    """An error as a log line shows it."""
    text = str(e)
    return text if text else type(e).__name__


__all__ = ["Log", "Health", "PAUSE_MS", "REJECTED_RETRY_MS", "describe"]
