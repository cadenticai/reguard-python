"""
Shared by the end-to-end apps (verify/sdk-python-e2e.ts drives them in headless Chrome against a
local collector). Each app reads INVARITY_KEY and INVARITY_COLLECTOR from the environment, serves the
same routes and prints "READY <port>" once it listens.
"""
from __future__ import annotations

import json
import os
import sys
import threading
from typing import Any, Dict, List, Optional

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "src"))

import invarity  # noqa: E402,F401  (the apps import it from here)
from invarity._engine import HttpTransport  # noqa: E402
from invarity._shared import cookie_value, verify_verdict  # noqa: E402

PAGE = b"<!doctype html><html><head><title>e2e</title></head><body><a href='/next'>next</a></body></html>"


class CountingTransport(HttpTransport):
    """The real transport (so /_s/* passes the script compressed, as in production), counting the summary batches the collector accepted."""

    def __init__(self) -> None:
        super().__init__()
        self.ok = 0
        self.failed: List[int] = []
        self.lock = threading.Lock()

    def __call__(self, method: str, url: str, headers: Dict[str, str], body: Optional[bytes]) -> Any:
        status, h, data = super().__call__(method, url, headers, body)
        if url.endswith("/_s/v1/server"):
            with self.lock:
                if 200 <= status < 300:
                    self.ok += 1
                else:
                    self.failed.append(status)
        return status, h, data


TRANSPORT = CountingTransport()
ERRORS: List[str] = []
# require on /api/items with no grace: a call there needs a live verdict. Flagged visitors only in a
# dry run, so a headless browser flagged as automated is still served (this checks plumbing, not rules).
OPTIONS: Dict[str, Any] = dict(
    block={"require": ["/api/items"], "dry_run": ["flagged", "flagged_server"], "require_grace_requests": 0},
    flush_interval=0.5,
    transport=TRANSPORT,
    on_error=lambda e: ERRORS.append(repr(e)),
)


def verdict_json(v: Any) -> bytes:
    return json.dumps(None if v is None else {"sid": v.sid, "site": v.site, "outcome": v.outcome, "claims": len(v.claims)}).encode()


def forged_json(cookie_header: Optional[str]) -> bytes:
    """The same cookie verified with another key: must be refused."""
    return json.dumps(verify_verdict("wrong-secret", cookie_value(cookie_header, "_sv"))).encode()


def stats_json() -> bytes:
    with TRANSPORT.lock:
        return json.dumps({"ok": TRANSPORT.ok, "failed": list(TRANSPORT.failed), "errors": ERRORS[:5]}).encode()


def ready(port: int) -> None:
    print(f"READY {port}", flush=True)
