"""
invarity.testing: helpers for your own tests. Make a visitor Invarity has flagged (or a clean one)
without running a browser, and check how your app responds.

    from invarity.testing import claim, test_key, verdict_cookie

    key = test_key("shop")                       # pass it as key=... or INVARITY_KEY
    cookie = verdict_cookie(key, claims=[claim("unauthorized_extraction", "alert")])
    assert client.get("/api/items", headers={"cookie": cookie}).status_code == 403

``sign_webhook(secret, body)`` signs a webhook delivery, to test your handler the same way.
Never use a test key in production: it only signs verdicts your tests make up.
"""
from __future__ import annotations

import math
import secrets
import time
from typing import Any, Dict, Iterable, Mapping, Optional, Sequence, Union

from ._config import Label, Stage
from ._engine import VERDICT_TTL_MS, Claim
from ._shared import Body, Secret, b64url, format_site_key, now_ms, parse_site_key, sign_verdict, sign_webhook_payload

__all__ = ["test_key", "claim", "verdict_cookie", "sign_webhook"]


def test_key(site: str = "test-site") -> str:
    """A fresh, valid key for a made-up site (a random secret each call)."""
    return format_site_key(site, 1, b64url(secrets.token_bytes(24)))


test_key.__test__ = False  # type: ignore[attr-defined]  # pytest: a helper, not a test


def claim(label: Label, stage: Stage = "alert", rule: Optional[str] = None) -> Claim:
    """One claim, as Invarity would make it (default stage "alert", rule "test.claim.<label>")."""
    return Claim(rule if rule is not None else f"test.claim.{label}", label, stage)


def verdict_cookie(
    key: str,
    claims: Iterable[Union[Claim, Mapping[str, Any]]] = (),
    sid: str = "test_session_0123456789",
    issued_at: Optional[int] = None,
    visitor: Optional[str] = None,
) -> str:
    """
    A Cookie header value (``_s=…; _sv=…``) carrying a verdict signed with ``key``: no claims for a
    clean visitor, claims for a flagged one. Valid for 10 minutes from ``issued_at`` (epoch
    milliseconds; default now). ``visitor`` (``vis_…``) is the visitor id the verdict names
    (``verdict.visitor``).
    """
    parsed = parse_site_key(key)
    if parsed is None or not parsed.site:
        raise ValueError("verdict_cookie needs an ivk.… key (test_key() makes one)")
    items = [c.to_dict() if isinstance(c, Claim) else {"rule": c["rule"], "label": c["label"], "stage": c["stage"]} for c in claims]
    exp: Any = (now_ms() if issued_at is None else issued_at) + VERDICT_TTL_MS
    if isinstance(exp, float) and exp.is_integer():
        exp = int(exp)
    payload: Dict[str, Any] = {"v": 1, "sid": sid, "site": parsed.site, "outcome": "review" if items else "insufficient_evidence", "claims": items, "exp": exp}
    if visitor:
        payload["vid"] = visitor
    return f"_s={sid}; _sv={sign_verdict(parsed.secret, payload)}"


def sign_webhook(secret: Union[Secret, Sequence[Secret]], payload: Body, timestamp: Optional[float] = None) -> str:
    """
    An Invarity-Signature header value for ``payload`` (the exact body you'll send your webhook
    handler), signed with ``secret`` at ``timestamp`` (epoch seconds; default now): test your handler
    without Invarity. A list of secrets signs with each, as deliveries are during a secret rotation.

        body = json.dumps({"id": "evt_1", "type": "visitor.caught", "created": 0, "site": "shop", "data": {}})
        client.post("/hooks/invarity", data=body, headers={"Invarity-Signature": sign_webhook("ivwh_test", body)})
    """
    return sign_webhook_payload(secret, payload, math.floor(time.time()) if timestamp is None else timestamp)
