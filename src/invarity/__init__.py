"""
invarity: Invarity for your Python server. One middleware, WSGI, ASGI or Django:

    import invarity

    app.wsgi_app = invarity.wsgi(app.wsgi_app)            # Flask (any WSGI app)
    app.add_middleware(invarity.ASGIMiddleware)            # FastAPI / Starlette (any ASGI app: invarity.asgi(app))
    MIDDLEWARE = [..., "invarity.django.InvarityMiddleware"]  # Django (options in settings.INVARITY)

It reads INVARITY_KEY from the environment, and then:
1. Serves /_s/* (the browser script and its reports) by passing it to Invarity, so the script is
   first-party on your domain. Only Invarity's own `_s` cookie is passed on, never yours.
2. Adds the script tag to your HTML pages (right after <head>), unless a page already has it.
3. Verifies the visitor's verdict: ``invarity.verdict(request)`` (None when there is none). With
   ``block`` it also answers flagged visitors for you (or, with ``block={"dry_run": True}``, reports
   what it would have done: ``invarity.decision(request)``).
4. Sends Invarity short summaries of the requests you serve: keyed hashes and coarse shapes, never
   values, so it can see scraping and probing across a visit.

A verdict names its visitor (``verdict.visitor``): look it up with ``invarity.Client().visitor(id)``,
poll the event feed with ``invarity.Client().events(after=...)``, or verify webhook deliveries with
``invarity.verify_webhook(body, signature)``.

Options are checked when the middleware is created: a mistake raises ``invarity.ConfigError`` at
startup instead of quietly switching protection off. It never raises into your request handling and
never delays a response: summaries are queued and sent from a background thread. With no key
configured it passes everything through. Options: see ``invarity.Options``, or
https://invarity.io/docs/python/.
"""
from __future__ import annotations

from typing import TYPE_CHECKING, Any, Optional

from ._access import decision_of, verdict_of
from ._api import (
    ApiError,
    Client,
    Event,
    EventsPage,
    EventType,
    ReturnReason,
    VisitorCatch,
    VisitorLink,
    VisitorReturn,
    VisitorStatus,
    verify_webhook,
)
from ._asgi import ASGIMiddleware
from ._config import BlockOptions, ClientIpMode, CollectOptions, ConfigError, Label, Options, PaceOptions, PaceRate, Reason, Stage, Transport
from ._engine import Claim, Decision, Status, Verdict
from ._shared import WebhookError, WebhookErrorCode, format_site_key, parse_site_key
from ._wsgi import WSGIMiddleware

if TYPE_CHECKING:
    from typing_extensions import Unpack

    from ._asgi import ASGIApp
    from ._wsgi import WSGIApp

__version__ = "0.15.1"
__all__ = [
    "wsgi",
    "asgi",
    "WSGIMiddleware",
    "ASGIMiddleware",
    "verdict",
    "decision",
    "Verdict",
    "Claim",
    "Decision",
    "ConfigError",
    "Status",
    "Options",
    "BlockOptions",
    "CollectOptions",
    "PaceOptions",
    "PaceRate",
    "ClientIpMode",
    "Label",
    "Stage",
    "Reason",
    "Transport",
    "parse_site_key",
    "format_site_key",
    "Client",
    "ApiError",
    "verify_webhook",
    "WebhookError",
    "WebhookErrorCode",
    "VisitorStatus",
    "VisitorCatch",
    "VisitorReturn",
    "VisitorLink",
    "ReturnReason",
    "Event",
    "EventType",
    "EventsPage",
    "__version__",
]


def wsgi(app: "WSGIApp", **options: "Unpack[Options]") -> WSGIMiddleware:
    """
    Wrap a WSGI app (Flask: ``app.wsgi_app = invarity.wsgi(app.wsgi_app)``). Every option is optional:

    - key: your site key (``ivk.…``). Default: the INVARITY_KEY environment variable.
    - block: True blocks a visitor with any claim and paces clients faster than a person; a dict
      narrows it: labels, status (default 403), contact (an email address or a link for the block
      page), min_stage, dry_run (True or a list of reasons), allow (paths never blocked),
      allow_if, respond, on_block, require (routes that need a live Invarity page),
      require_max_age (s), require_grace (s), require_grace_requests, require_grace_pages,
      require_refresh_requests, require_refresh (s), pace.
    - collect: what Invarity receives: pages, addresses, behavior, requests, skip.
    - client_ip: how to find the visitor's address behind your proxies ("auto" by default).
    - inject, source_maps, ignore, ignore_if, watch_sessionless, cookie_domain, previous_key,
      collector, debug, logger, timeout (s), transport, on_error, flush_interval (s).

    See ``invarity.Options`` for each option's type and default. Raises ConfigError for a mistake.
    """
    return WSGIMiddleware(app, **options)


def asgi(app: "ASGIApp", **options: "Unpack[Options]") -> ASGIMiddleware:
    """Wrap an ASGI app. Same options as :func:`wsgi`."""
    return ASGIMiddleware(app, **options)


def verdict(request: Any) -> Optional[Verdict]:
    """
    The visitor's verified verdict, or None: from a Flask/Werkzeug, Django, Starlette/FastAPI or Falcon
    request, a WSGI environ or an ASGI scope.
    """
    return verdict_of(request)


def decision(request: Any) -> Optional[Decision]:
    """In a dry run (``block={"dry_run": ...}``), what Invarity would have done for this request; None otherwise."""
    return decision_of(request)
