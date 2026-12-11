# Machine-facing APIs behind an edge auth proxy

OCSP Monitor is designed to be reachable by **machines**, not just browsers:

- a Prometheus scraper pulling [`/metrics`](../../README.md#metrics),
- a cron job or CI script calling the JSON API with an
  [API token](../AUTH.md#api-tokens-non-interactive-access),
- an uptime monitor probing [`/api/status`](../../README.md#api).

If you put the app behind an **edge forward-auth proxy** — for example an
[authentik](https://goauthentik.io/) proxy outpost, or nginx `auth_request`,
or Traefik `forwardAuth` — that proxy will, by default, intercept **every**
request and redirect anything without an interactive SSO session to the login
page. A scraper or a token-bearing script never reaches the app: it just gets a
`302` to the identity provider. The machine APIs are then effectively
unreachable even though they work perfectly when the app is hit directly.

This guide explains how to keep humans gated while letting machines through.

## The app already authenticates itself

Every machine endpoint is **fail-closed in the app**, independent of any edge
proxy:

| Endpoint | Method(s) | In-app guard | Notes |
|---|---|---|---|
| `/metrics` | GET | `OCSPMON_METRICS_TOKEN` bearer (constant-time); if unset, served **only** in open mode, otherwise `401` | Never in `_PUBLIC_PATHS`; see [Metrics](../../README.md#metrics). |
| `/api/...` (CRUD, reports, history, settings, …) | GET/POST/PUT/DELETE | Session cookie **or** `Authorization: Bearer <api-token>`; read-only tokens are `403`ed on writes | See [API tokens](../AUTH.md#api-tokens-non-interactive-access). |
| `/api/status` | GET | **Public by design** — returns only `{status, database, version}` | Safe for uptime checks. |

Because the app enforces these itself, it is safe to let the proxy pass these
paths through **unauthenticated at the edge** — the app's own token/session
becomes the gate.

> **Security contract.** The moment you exempt a path from edge auth, the app's
> own credential is the *only* thing protecting it. So:
> - **Set `OCSPMON_METRICS_TOKEN`** before exempting `/metrics`. If you exempt
>   `/metrics` at the edge *and* leave the token unset while the app runs with
>   auth enabled, `/metrics` simply returns `401` to everyone (fail-closed) —
>   it never leaks.
> - **Use API tokens** for exempted `/api/...` access, and prefer a **read-only**
>   token for anything that only needs to read.
> - `/api/status` is intentionally low-information; it exposes no responder data.

## Model A (recommended for this app): let the app do the auth

This app has full built-in authentication (OIDC SSO + local login + RBAC + API
tokens). If it is the only thing behind the proxy, the simplest and least
error-prone setup is to **not** run edge forward-auth on it at all and let the
proxy do plain TLS termination / routing. Every human and machine path is then
governed by the app's own, well-tested gate, and there is no double login.

Use Model B only when you specifically want a single SSO wall in front of the
browser UI (e.g. to match sibling apps that have no auth of their own).

## Model B: keep edge SSO for humans, exempt the machine paths

Keep forward-auth on the browser paths, but tell the proxy to skip it for the
machine endpoints. Exempt these:

```
/metrics
/api/status
/api/            # the token-authenticated JSON API (app enforces bearer/session)
```

Exempting the whole `/api/` prefix is safe: the app fail-closes every `/api/`
route that isn't `/api/status`, so browser XHRs still need the app session and
scripts still need a valid token. (The OIDC/login callback paths under
`/api/auth/...` must be reachable anyway for SSO to work.)

### authentik (proxy / forward-auth provider)

In the **Provider** backing your outpost, set **Unauthenticated Paths** (one
regex per line — authentik matches against the request path):

```
^/metrics$
^/api/status$
^/api/
```

Leave everything else (the browser UI at `/`, static assets) protected as
before. If you serve the app under a subpath (e.g. `/ocsp`), prefix each
pattern accordingly (`^/ocsp/metrics$`, …).

> authentik versions differ on the field name ("Unauthenticated Paths" vs
> "Unauthenticated URLs") and on whether it matches the path or the full URL.
> Check your version's provider form and adjust the anchoring if needed.

### nginx `auth_request`

If your SSO is wired with `auth_request`, turn it **off** for the machine
locations:

```nginx
# Protected browser UI — requires the SSO subrequest.
location / {
    auth_request /outpost.goauthentik.io/auth/nginx;   # or your auth endpoint
    proxy_pass http://ocsp-monitor:8080;
}

# Machine endpoints — no edge auth; the app enforces its own tokens/session.
location = /metrics      { auth_request off; proxy_pass http://ocsp-monitor:8080; }
location = /api/status   { auth_request off; proxy_pass http://ocsp-monitor:8080; }
location ^~ /api/        { auth_request off; proxy_pass http://ocsp-monitor:8080; }
```

Make sure the proxy **forwards the `Authorization` header** to the app on the
exempted locations (nginx does by default with `proxy_pass`; some forward-auth
setups strip it — don't).

### Traefik (`forwardAuth` middleware)

Attach the `forwardAuth` middleware only to the router that serves the browser
UI, and define separate, higher-priority routers for the machine paths
(`PathPrefix(\`/api/\`)`, `Path(\`/metrics\`)`, `Path(\`/api/status\`)`) **without**
the middleware.

## Verifying

From a host that can reach the app through the proxy:

```bash
# Uptime probe — should be 200 with no auth:
curl -fsS https://ocspmonitor.example.com/api/status

# Metrics — 200 with the token, 401 without (when a token is configured):
curl -fsS -H "Authorization: Bearer $OCSPMON_METRICS_TOKEN" \
     https://ocspmonitor.example.com/metrics

# API with a read-only token — 200 on a GET:
curl -fsS -H "Authorization: Bearer $OCSPMON_API_TOKEN_READONLY" \
     https://ocspmonitor.example.com/api/responders
```

If any of these still returns a `302` to your identity provider, the edge
exemption for that path is not in effect yet.
