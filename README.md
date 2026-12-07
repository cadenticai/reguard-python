# reguard

Reguard for your Python server. Reguard spots tools that take your web app apart or copy it (REA, AI
browser agents, crawlers, scanners, site copiers, source-map downloaders) and tells your server,
so you can respond your way. Normal visitors see nothing.

```bash
pip install reguard
```

Put your site key in the server's environment as `REGUARD_KEY` (it looks like
`rgk.your-site.v1.…`; copy it from https://reguard.site/app/, under API keys). Then add the middleware.

## Setup

Flask (or any WSGI app: `reguard.wsgi(app, key=...)`):

```python
import os
import reguard

app.wsgi_app = reguard.wsgi(app.wsgi_app, key=os.environ.get("REGUARD_KEY"))
```

Django (`settings.py`; sync and async):

```python
MIDDLEWARE = [
    "django.middleware.gzip.GZipMiddleware",  # if you use it, keep it above Reguard
    "reguard.django.ReguardMiddleware",
    # ...
]
REGUARD = {"key": os.environ.get("REGUARD_KEY")}  # and other options, as below
```

FastAPI or Starlette (or any ASGI app: `reguard.asgi(app, key=...)`):

```python
import os
import reguard

app.add_middleware(reguard.ASGIMiddleware, key=os.environ.get("REGUARD_KEY"))
```

Reguard runs on your server and in your visitors' browsers, and the middleware sets up both: it
serves `/_s/*` from your own domain, adds the Reguard script tag to your HTML pages,
verifies each visitor's verdict, and sends Reguard short request summaries: hashes and shapes,
never values. Addresses are sent only as a keyed hash. With no `REGUARD_KEY` it passes everything
through, so local development keeps working.

Options are checked at startup: a mistake raises `reguard.ConfigError` (with `.option`, such as
`"block.min_stage"`, and `.code`) instead of quietly switching protection off.

Check it, with your app running (needs Node 20+):

```bash
npx reguard check http://localhost:8000
```

## If a session is flagged

```python
v = reguard.verdict(request)  # Flask, Django, Starlette or Falcon request; None when there is none
if v and v.flagged():
    ...  # your response here
```

Reguard flags the session, not one request: every request from a flagged session carries it.
`v.flagged(labels=[...], min_stage="alert")` narrows it.

Django also sets `request.reguard`. In FastAPI, use the dependency:

```python
import reguard.fastapi

@app.get("/api/items")
async def items(verdict: reguard.fastapi.VerdictDep):  # Optional[reguard.Verdict]
    ...
```

## Let Reguard answer for you

```python
reguard.wsgi(app, key=os.environ.get("REGUARD_KEY"), block={
    "require": ["/api/*"],          # API calls also need a live Reguard page
    "allow": ["/webhooks/*"],       # never blocked, paced or required
    "respond": respond,             # your response: fn(request, decision)
})
```

`respond(request, decision)` returns `(status, headers, body)` or your framework's response.
Without it, Reguard answers a flagged visitor with a 403: JSON with a stable `code` for API calls;
for page loads, a short page naming your site, with the visitor's reference and, if you set
`contact` (an email address or a link), a way to reach you.

## Visitors and webhooks

A verdict names its visitor: `v.visitor` is an id like `vis_…`, signed by Reguard and stable across
the visitor's page loads (None from collectors before 0.9). Look it up with your site key:

```python
client = reguard.Client()  # REGUARD_KEY, like the middleware
info = client.visitor(v.visitor)  # {"id": ..., "caught": True, "labels": [...], "returns": [...], ...}
```

`caught` is False for clean visitors and unknown ids alike. To follow what Reguard catches, poll the
event feed, oldest first:

```python
last = None  # keep it between runs
page = client.events(after=last)  # also limit=, types=["visitor.caught", "visitor.returned"]
for event in page["events"]:
    handle(event)
last = page["next"]  # page["hasMore"]: more are waiting, ask again
```

Or add a webhook in the dashboard and verify each delivery with the raw body and the endpoint's
signing secret (`REGUARD_WEBHOOK_SECRET`). Flask:

```python
@app.post("/hooks/reguard")
def reguard_hook():
    try:
        event = reguard.verify_webhook(request.get_data(), request.headers.get("Reguard-Signature"))
    except reguard.WebhookError:  # .code: "bad_signature", "expired", ...
        return "", 400
    handle(event)  # event["type"]: "visitor.caught", "visitor.escalated", "visitor.returned" or "ping"
    return "", 204
```

API calls raise `reguard.ApiError` (`.status`, 0 when Reguard can't be reached) and block: in async
code, run them in a thread. The middleware has them too, `mw.visitor(id)` and `mw.events()` (Django:
`reguard.django.client()`). In tests, `reguard.testing.sign_webhook(secret, body)` makes the header.

## Options

All optional, as keyword arguments (or keys of Django's `settings.REGUARD`). Durations are in seconds.

| Option | Default | |
|---|---|---|
| `key`, `previous_key` | `REGUARD_KEY`, `REGUARD_KEY_PREVIOUS` | Site key; the one you replaced (not needed: a replaced key works for 24 hours) |
| `block` | `False` | `True`, or a dict: `labels`, `status`, `contact`, `min_stage`, `dry_run`, `allow`, `allow_if`, `respond`, `on_block`, `require`, `require_max_age`, `require_grace`, `require_grace_requests`, `require_grace_pages`, `require_refresh_requests`, `require_refresh`, `pace` |
| `collect` | | What Reguard receives: `pages` (`"masked"`, `"hashed"`, `"off"`), `addresses` (`"hashed"`, `"off"`), `behavior`, `requests`, `skip` |
| `client_ip` | `"auto"` | Your proxies: `"socket"`, `{"header": "x-real-ip"}`, `{"hops": 2}`, `{"proxies": ["35.191.0.0/16"]}` or a function |
| `cookie_domain` | | A parent domain, e.g. `"example.com"`, so verdicts reach your API subdomain |
| `inject` | `True` | Add the tag to HTML pages (else render `mw.script_tag(nonce=...)` yourself) |
| `source_maps` | `"deny"` while blocking | `"deny"` answers 404 for `*.map` |
| `ignore`, `ignore_if` | | Paths, or a function of the request, never summarized |
| `watch_sessionless` | `True` | Summarize cookieless requests worth watching |
| `logger`, `debug` | `logging.getLogger("reguard")`, `REGUARD_DEBUG` | `logger=False` for silence |
| `timeout`, `flush_interval` | `10`, `2` | Calls to Reguard; summary batches |
| `collector`, `transport`, `on_error` | | Advanced |

`reguard.Options` types every option for your editor. Each data choice and what it costs in
detection: https://reguard.site/docs/data-controls/. Health endpoints: `mw.status()` (Django:
`reguard.django.status()`).

## Testing

```python
from reguard.testing import claim, test_key, verdict_cookie

key = test_key("shop")  # pass it as key=... or REGUARD_KEY
flagged = verdict_cookie(key, claims=[claim("unauthorized_extraction", "alert")])

client = app.test_client(use_cookies=False)  # Flask: else its cookie jar replaces your Cookie header
client.get("/api/items", headers={"Cookie": flagged})  # reguard.verdict(request).flagged() is True
```

`verdict_cookie(key)` with no claims makes a clean visitor. Django's test `Client` takes it as
`client.get(path, HTTP_COOKIE=flagged)`; Starlette's `TestClient` as `headers={"cookie": flagged}`.

Full guide: https://reguard.site/docs/python/. Python 3.9 or newer. No dependencies.
