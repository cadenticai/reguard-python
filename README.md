# invarity

Invarity for your Python server. Invarity spots tools that take your web app apart or copy it (REA, AI
browser agents, crawlers, scanners, site copiers, source-map downloaders) and tells your server,
so you can respond your way. Normal visitors see nothing.

```bash
pip install invarity
```

Put your site key in the server's environment as `INVARITY_KEY` (it looks like
`ivk.your-site.v1.…`; copy it from https://invarity.io/app/, under API keys). Then add the middleware.

## Setup

Flask (or any WSGI app: `invarity.wsgi(app, key=...)`):

```python
import os
import invarity

app.wsgi_app = invarity.wsgi(app.wsgi_app, key=os.environ.get("INVARITY_KEY"))
```

Django (`settings.py`; sync and async):

```python
MIDDLEWARE = [
    "django.middleware.gzip.GZipMiddleware",  # if you use it, keep it above Invarity
    "invarity.django.InvarityMiddleware",
    # ...
]
INVARITY = {"key": os.environ.get("INVARITY_KEY")}  # and other options, as below
```

FastAPI or Starlette (or any ASGI app: `invarity.asgi(app, key=...)`):

```python
import os
import invarity

app.add_middleware(invarity.ASGIMiddleware, key=os.environ.get("INVARITY_KEY"))
```

Invarity runs on your server and in your visitors' browsers, and the middleware sets up both: it
serves `/_s/*` from your own domain, adds the Invarity script tag to your HTML pages,
verifies each visitor's verdict, and sends Invarity short request summaries: hashes and shapes,
never values. Addresses are sent only as a keyed hash. With no `INVARITY_KEY` it passes everything
through, so local development keeps working.

Options are checked at startup: a mistake raises `invarity.ConfigError` (with `.option`, such as
`"block.min_stage"`, and `.code`) instead of quietly switching protection off.

Check it, with your app running (needs Node 20+):

```bash
npx invarity check http://localhost:8000
```

## If a session is flagged

```python
v = invarity.verdict(request)  # Flask, Django, Starlette or Falcon request; None when there is none
if v and v.flagged():
    ...  # your response here
```

Invarity flags the session, not one request: every request from a flagged session carries it.
`v.flagged(labels=[...], min_stage="alert")` narrows it.

Django also sets `request.invarity`. In FastAPI, use the dependency:

```python
import invarity.fastapi

@app.get("/api/items")
async def items(verdict: invarity.fastapi.VerdictDep):  # Optional[invarity.Verdict]
    ...
```

## Let Invarity answer for you

```python
invarity.wsgi(app, key=os.environ.get("INVARITY_KEY"), block={
    "require": ["/api/*"],          # API calls also need a live Invarity page
    "allow": ["/webhooks/*"],       # never blocked, paced or required
    "respond": respond,             # your response: fn(request, decision)
})
```

`respond(request, decision)` returns `(status, headers, body)` or your framework's response.
Without it, Invarity answers a flagged visitor with a 403: JSON with a stable `code` for API calls;
for page loads, a short page naming your site, with the visitor's reference and, if you set
`contact` (an email address or a link), a way to reach you.

## Visitors and webhooks

A verdict names its visitor: `v.visitor` is an id like `vis_…`, signed by Invarity and stable across
the visitor's page loads (None from collectors before 0.9). Look it up with your site key:

```python
client = invarity.Client()  # INVARITY_KEY, like the middleware
info = client.visitor(v.visitor)  # {"id": ..., "caught": True, "labels": [...], "returns": [...], ...}
```

`caught` is False for clean visitors and unknown ids alike. To follow what Invarity catches, poll the
event feed, oldest first:

```python
last = None  # keep it between runs
page = client.events(after=last)  # also limit=, types=["visitor.caught", "visitor.returned"]
for event in page["events"]:
    handle(event)
last = page["next"]  # page["hasMore"]: more are waiting, ask again
```

Or add a webhook in the dashboard and verify each delivery with the raw body and the endpoint's
signing secret (`INVARITY_WEBHOOK_SECRET`). Flask:

```python
@app.post("/hooks/invarity")
def invarity_hook():
    try:
        event = invarity.verify_webhook(request.get_data(), request.headers.get("Invarity-Signature"))
    except invarity.WebhookError:  # .code: "bad_signature", "expired", ...
        return "", 400
    handle(event)  # event["type"]: "visitor.caught", "visitor.escalated", "visitor.returned" or "ping"
    return "", 204
```

API calls raise `invarity.ApiError` (`.status`, 0 when Invarity can't be reached) and block: in async
code, run them in a thread. The middleware has them too, `mw.visitor(id)` and `mw.events()` (Django:
`invarity.django.client()`). In tests, `invarity.testing.sign_webhook(secret, body)` makes the header.

## Options

All optional, as keyword arguments (or keys of Django's `settings.INVARITY`). Durations are in seconds.

| Option | Default | |
|---|---|---|
| `key`, `previous_key` | `INVARITY_KEY`, `INVARITY_KEY_PREVIOUS` | Site key; the one you replaced (not needed: a replaced key works for 24 hours) |
| `block` | `False` | `True`, or a dict: `labels`, `status`, `contact`, `min_stage`, `dry_run`, `allow`, `allow_if`, `respond`, `on_block`, `require`, `require_max_age`, `require_grace`, `require_grace_requests`, `require_grace_pages`, `require_refresh_requests`, `require_refresh`, `pace` |
| `collect` | | What Invarity receives: `pages` (`"masked"`, `"hashed"`, `"off"`), `addresses` (`"hashed"`, `"off"`), `behavior`, `requests`, `skip` |
| `client_ip` | `"auto"` | Your proxies: `"socket"`, `{"header": "x-real-ip"}`, `{"hops": 2}`, `{"proxies": ["35.191.0.0/16"]}` or a function |
| `cookie_domain` | | A parent domain, e.g. `"example.com"`, so verdicts reach your API subdomain |
| `inject` | `True` | Add the tag to HTML pages (else render `mw.script_tag(nonce=...)` yourself) |
| `source_maps` | `"deny"` while blocking | `"deny"` answers 404 for `*.map` |
| `ignore`, `ignore_if` | | Paths, or a function of the request, never summarized |
| `watch_sessionless` | `True` | Summarize cookieless requests worth watching |
| `logger`, `debug` | `logging.getLogger("invarity")`, `INVARITY_DEBUG` | `logger=False` for silence |
| `timeout`, `flush_interval` | `10`, `2` | Calls to Invarity; summary batches |
| `collector`, `transport`, `on_error` | | Advanced |

`invarity.Options` types every option for your editor. Each data choice and what it costs in
detection: https://invarity.io/docs/data-controls/. Health endpoints: `mw.status()` (Django:
`invarity.django.status()`).

## Testing

```python
from invarity.testing import claim, test_key, verdict_cookie

key = test_key("shop")  # pass it as key=... or INVARITY_KEY
flagged = verdict_cookie(key, claims=[claim("unauthorized_extraction", "alert")])

client = app.test_client(use_cookies=False)  # Flask: else its cookie jar replaces your Cookie header
client.get("/api/items", headers={"Cookie": flagged})  # invarity.verdict(request).flagged() is True
```

`verdict_cookie(key)` with no claims makes a clean visitor. Django's test `Client` takes it as
`client.get(path, HTTP_COOKIE=flagged)`; Starlette's `TestClient` as `headers={"cookie": flagged}`.

Full guide: https://invarity.io/docs/python/. Python 3.9 or newer. No dependencies.
