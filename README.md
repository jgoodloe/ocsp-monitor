# OCSP Monitor (single-container edition)

A lightweight tool for monitoring OCSP responders. It periodically sends real
OCSP requests for the certificates you configure, records the result
(good / revoked / unknown / error), tracks response time and the
`thisUpdate` / `nextUpdate` window, keeps a history of status changes, and can
push results to Uptime Kuma.

This is a from-scratch rebuild of the original three-container stack
(MongoDB + Node API + React/Vite frontend) as a **single Flask container** with
no separate frontend and backend. That design removes the part that fought with
reverse proxies: the old React frontend tried to *guess* the backend URL from
the browser hostname and port. Here, the UI and API are served by the same
process on the same origin, and every request the browser makes is **relative**,
so the app works behind a reverse proxy — including under a subpath — with no
URL configuration.

## Screenshots

The dashboard lists every responder with its overall status and a coloured pill
per verification test (green = pass, red = fail, grey = skipped):

![Dashboard](screenshots/dashboard.png)

Each responder's history records status changes over time. The same view also
shows an **uptime / SLA summary** — the maintenance-aware uptime % for the
selected window, with an up / down / maintenance breakdown — and plots a
**response-time trend chart** (dependency-free inline SVG) of the per-check
latency series. Both share one selectable 24-hour / 7-day / 30-day window;
samples from a non-`Valid` check are highlighted:

![History](screenshots/history.png)

Settings holds the global default test selection (foundational vs. evaluation
groups) and the default response-time threshold:

![Settings](screenshots/settings.png)

Adding or editing a responder lets you pin its own test selection (or inherit
the global default) and set a per-responder response-time threshold:

![Edit responder](screenshots/edit-responder.png)

## Why single-container

- **One upstream for your reverse proxy.** No CORS, no cross-service routing, no
  separate API port to expose.
- **No external database.** State lives in SQLite on a Docker volume. Fine for
  the intended scale of **fewer than ~30 responders**.
- **Built-in scheduler.** A background thread runs due checks; no cron, no job
  queue, no worker container.

## Quick start

```bash
git clone <this-repo> ocsp-monitor
cd ocsp-monitor
cp .env.example .env        # then configure authentication — see below
docker compose up -d --build
```

> **Authentication is required to start.** The app is fail-closed: it refuses to
> boot unless you configure sign-in (or explicitly opt into open mode). The
> quickest path is a local admin — set these in `.env`:
>
> ```ini
> OCSPMON_SESSION_SECRET=<openssl rand -hex 32>
> OCSPMON_BOOTSTRAP_ADMIN_PASSWORD=<a strong password>
> ```
>
> then sign in as `admin`. To wire up OIDC SSO (authentik), or to run with no
> auth on an isolated box (`OCSPMON_ALLOW_OPEN_MODE=true`), see
> **[docs/AUTH.md](docs/AUTH.md)**.

Open <http://localhost:8080>. Click **+ Add responder** and provide:

- **Alias** — a name for the dashboard.
- **Certificate to check (PEM)** — the cert whose revocation status you want.
- **Issuer certificate (PEM)** — the CA cert that issued it (required to build
  the OCSP request).
- **OCSP URI** — optional. If left blank, the app uses the OCSP URL embedded in
  the certificate's AIA extension.
- **Frequency**, **Uptime Kuma URL**, **Enabled** — as needed.

The first check runs immediately; subsequent checks run on the schedule. Use
**Check** on any row to run an on-demand check, or **Clone** to open the form
pre-filled from an existing responder as a new copy (handy for monitoring
several certs from the same CA).

## Configuration (environment variables)

| Variable | Default | Description |
|---|---|---|
| `PORT` | `8080` | Port the app listens on inside the container. |
| `URL_PREFIX` | *(empty)* | Subpath to mount under, e.g. `/ocsp`. Leave empty for root or a dedicated (sub)domain. |
| `SCHEDULER_INTERVAL` | `30` | How often (seconds) the scheduler looks for due checks. |
| `OCSP_TIMEOUT` | `30` | Per-request OCSP HTTP timeout (seconds). |
| `HISTORY_LIMIT` | `200` | Status-history rows retained per responder. |
| `LOG_LEVEL` | `INFO` | `DEBUG` / `INFO` / `WARNING` / `ERROR`. |
| `DATA_DIR` | `/data` | Where the SQLite DB is stored (mount a volume here). |
| `TRUSTED_PROXY_HOPS` | `1` | Proxy hops to trust for `X-Forwarded-*`. Set `0` to disable `ProxyFix` when exposed directly. |
| `OCSP_BLOCK_PRIVATE` | `true` | Block RFC 1918 / unique-local destinations for OCSP and Kuma fetches. |
| `OCSP_ALLOWED_HOSTS` | *(empty)* | Comma-separated hostnames / IPs / CIDRs that bypass the private-range block. |
| `MAX_PEM_BYTES` | `32768` | Maximum accepted size per PEM field. |
| `MAX_RESPONDERS` | `100` | Maximum responders (0 = unlimited). |
| `OCSPMON_MAX_CONTENT_LENGTH` | `16777216` | Hard cap (bytes) on request-body size; larger requests get `413` before any handler reads them. 0 = no cap. The 16 MiB default fits a full export of `MAX_RESPONDERS` responders with PEMs. |
| `RATE_LIMIT_MUTATE` | `60` | Per-IP create/update/delete/settings requests per minute (0 = off). |
| `RATE_LIMIT_CHECK` | `20` | Per-IP on-demand check requests per minute (0 = off). |
| `OCSPMON_HSTS_SECONDS` | `0` | When > 0, sets `Strict-Transport-Security: max-age=<n>; includeSubDomains`. Off by default because TLS normally terminates at a reverse proxy / edge that sets HSTS itself; enable only when the app terminates TLS directly and every subdomain is HTTPS-ready. |
| `OCSPMON_CERT_EXPIRY_WARN_DAYS` | `0` | Seeds the global default lead time (days) for the **Subject-cert expiry** test. `0` keeps that test lenient (always passes) until a lead time is set in Settings or per responder. |
| `OCSPMON_CERT_ID_HASH` | `sha1` | **Seeds** the global default OCSP **CertID** hash (`sha1` \| `sha256`) used when building requests. SHA-1 is the RFC 6960 baseline identifier (not a security primitive), so the default is unchanged for existing responders; set a per-responder override or `sha256` only for responders that support it. Unknown values fall back to `sha1`. Editable in Settings; DB-over-env. |
| `OCSPMON_ALERT_FAILURE_THRESHOLD` | `3` | **Seeds** the consecutive failing checks before a "down" notification fires (flap suppression). Minimum `1`. Editable in Settings; DB-over-env. |
| `OCSPMON_WEBHOOK_URL` | *(empty)* | **Seeds** the generic webhook endpoint; a JSON transition payload is POSTed here. Egress-checked and masked in logs **and in API responses** (may carry a token; handled like the Uptime Kuma push URL — revealed only via a CSRF-guarded admin endpoint). Editable in Settings; empty = off. |
| `OCSPMON_SMTP_HOST` | *(empty)* | **Seeds** the SMTP server for email notifications. Email sink is off unless host, `_FROM` and `_TO` are all set. Editable in Settings. |
| `OCSPMON_SMTP_PORT` | `587` | **Seeds** the SMTP server port. Editable in Settings. |
| `OCSPMON_SMTP_FROM` | *(empty)* | **Seeds** the Envelope/From address for notification emails. Editable in Settings. |
| `OCSPMON_SMTP_TO` | *(empty)* | **Seeds** the comma-separated recipient addresses. Editable in Settings. |
| `OCSPMON_SMTP_USERNAME` | *(empty)* | Optional SMTP auth username. **Secret: env-only**, never stored or returned by the API. |
| `OCSPMON_SMTP_PASSWORD` | *(empty)* | Optional SMTP auth password. **Secret: env-only**, never logged, stored, or returned by the API. |
| `OCSPMON_SMTP_USE_TLS` | `true` | **Seeds** use of STARTTLS on the connection. Editable in Settings. |
| `OCSPMON_SMTP_USE_SSL` | `false` | **Seeds** use of implicit TLS (SMTPS). Mutually exclusive with STARTTLS. Editable in Settings. |
| `OCSPMON_SMTP_TIMEOUT` | `10` | **Seeds** the per-connection SMTP timeout (seconds). Editable in Settings. |
| `OCSPMON_METRICS_TOKEN` | *(empty)* | Bearer token required to scrape `/metrics`. When unset, `/metrics` is reachable only in open mode; when set, a matching `Authorization: Bearer <token>` is always required (see [Metrics](#metrics)). |
| `OCSPMON_METRICS_UPTIME_WINDOW_HOURS` | `24` | Trailing window (hours) over which the `ocspmon_responder_uptime_ratio` gauge is computed. Minimum 1; invalid values fall back to 24. |

Authentication adds its own `OCSPMON_*` variables (session secret, local admin,
OIDC/SSO). They are documented in **[docs/AUTH.md](docs/AUTH.md)** and
`.env.example`.

## Authentication

The app has **built-in authentication**: OIDC SSO (designed for authentik) and a
local username/password fallback (argon2id). It is **fail-closed** — it refuses
to start unless auth is configured, or you explicitly opt into open mode with
`OCSPMON_ALLOW_OPEN_MODE=true`. There are no roles: any authenticated user has
full access (you can optionally restrict SSO sign-in to specific IdP groups).

For **non-interactive** access (cron/CI scripts), the API also accepts scoped,
hashed **API tokens** via `Authorization: Bearer <token>` as an alternative to a
session: a `read` token covers GET endpoints and reports, a `readwrite` token
covers everything. Seed them with `OCSPMON_API_TOKEN` / `OCSPMON_API_TOKEN_READONLY`
or mint and revoke them at runtime from the admin-only `/api/auth/tokens`
endpoints. See **[docs/AUTH.md](docs/AUTH.md)**.

See **[docs/AUTH.md](docs/AUTH.md)** for the full guide — the authentik setup
checklist, the exact redirect URI, every `OCSPMON_*` variable, and first-admin
bootstrap. The `OCSPMON_*` variables are also listed in `.env.example` and wired
through `docker-compose.yml`.

## Security

Authentication (above) is the primary access control. The hardening below
reduces the blast radius of the authenticated surface and of the server-side
fetches the app makes.

- **SSRF egress controls.** The OCSP URI, the URL from a certificate's AIA
  extension, and the Uptime Kuma push URL are all validated before any
  server-side fetch: only `http`/`https` is allowed, redirects are disabled,
  and loopback / link-local (incl. the `169.254.169.254` cloud-metadata
  address) / multicast / reserved destinations are always blocked. Private
  (RFC 1918 / ULA) ranges are blocked too unless you set
  `OCSP_BLOCK_PRIVATE=false` — internal-PKI users monitoring private responders
  should instead allowlist them via `OCSP_ALLOWED_HOSTS` (hostnames, IPs, or
  CIDRs). Note: DNS-rebinding is only partially mitigated; prefer the allowlist
  for sensitive networks.
- **CSRF.** State-changing API requests require an `X-Requested-With` header and
  a JSON content type, which browsers can't send cross-origin without a CORS
  preflight the app never grants. The session cookie is `HttpOnly`,
  `SameSite=Lax`, and `Secure` by default.
- **Secrets.** The Uptime Kuma push URL embeds a token. It is stored in SQLite
  and never logged, and **never returned in clear by any GET** — both the list
  and the single-responder detail view return it **masked**. The edit/clone form
  retrieves the real value on demand from a dedicated `POST
  /api/responders/<id>/kuma-url` endpoint, which (being a mutation-style POST) is
  covered by the `X-Requested-With` CSRF guard, so a cross-origin page can't
  trigger it and the token stays out of cacheable/loggable GET bodies. Treat the
  data volume as secret-bearing and protect it. On edit, the push-URL field is
  authoritative: it is saved exactly as shown (blank clears it).
- **Error messages.** Network/parse errors are returned to clients as generic,
  category-level messages (full detail is logged server-side) so they can't be
  used as an SSRF reconnaissance oracle.
- **Abuse limits.** Per-IP rate limits on mutating and on-demand-check
  endpoints, a cap on PEM size, and a cap on responder count.
- **Direct exposure.** `docker-compose.yml` binds to `127.0.0.1`. If you expose
  the container directly, set `TRUSTED_PROXY_HOPS=0` so clients can't spoof
  `X-Forwarded-*` headers.
- **Non-root runtime.** The app process runs as an unprivileged user
  (`uid:gid 10001:10001`), not root. The container still *starts* as root only
  so its entrypoint can migrate the `/data` volume's ownership on first boot,
  then drops privileges before exec-ing gunicorn. This is self-migrating: an
  existing deployment created by an older root-running image keeps working with
  no manual `chown`. If the data volume is owned by some *other* non-root user
  and the entrypoint can't fix it, the container exits immediately with a clear
  error (no crash-loop) telling you how to re-own the volume on the host.

## Notifications

Besides the passive Uptime Kuma push, the monitor can send **email** and/or
**generic webhook** notifications. They are a **safe no-op until configured** —
leave everything unset and nothing fires.

**Configuring from the UI.** The non-secret notification config —
failure threshold, webhook URL, and SMTP host/port/from/to/STARTTLS/SMTPS/timeout
— is editable in **Settings → Notifications**, consistent with the rest of the
app. Each `OCSPMON_*` environment variable **seeds** the matching stored setting
on first start (exactly like `OCSPMON_CERT_EXPIRY_WARN_DAYS` seeds the cert-expiry
lead time); thereafter the stored value is authoritative and resolution is
**DB-over-env** (the DB setting wins; env is only the fallback when no row exists
yet). Secrets stay in the environment: `OCSPMON_SMTP_PASSWORD` and
`OCSPMON_SMTP_USERNAME` are never written to the DB or returned by the API, and
the webhook URL (which may embed a token) is stored but **always masked** in API
responses — revealed only through a CSRF-guarded, admin-only endpoint, exactly as
the Uptime Kuma push URL is handled. A **Send test** button in Settings fires a
test through every currently-configured channel (Kuma / webhook / email) and
reports per-channel success or failure.

Key behaviours:

- **Transitions, not every check.** Alerts fire when a responder's health
  _changes_ — into a sustained failure, or back to healthy — computed from the
  status it had before each check vs after. A steady state is silent.
- **Flap suppression.** A "down" alert is raised only after the configured
  failure threshold (the `alert_failure_threshold` setting, seeded from
  `OCSPMON_ALERT_FAILURE_THRESHOLD`, default `3`) *consecutive* failing checks,
  and recovery is announced **exactly once**. A short blip shorter than the
  threshold that then recovers produces no noise at all. (A failing check is any
  status that isn't `Valid`: `Revoked`, `Unknown`, or `Error`.)
- **Webhook.** When a webhook URL is configured (the `webhook_url` setting,
  seeded from `OCSPMON_WEBHOOK_URL`), a JSON body is `POST`ed on each
  transition:

  ```json
  {
    "responder": "my-responder",
    "event": "down",
    "status": "Error",
    "previous_status": "Valid",
    "message": "responder unreachable",
    "timestamp": "2026-12-11T10:00:00Z"
  }
  ```

  `event` is `"down"` or `"recovery"`. The webhook URL is treated as
  secret-bearing: it goes through the same SSRF egress policy as the Kuma push
  URL (scheme check, private/loopback/metadata block, DNS-rebinding pin, no
  redirects) and is only ever logged — and returned by the API — **masked**.
- **Email (SMTP).** When the SMTP host, from and to are all configured (seeded
  from `OCSPMON_SMTP_HOST` / `_FROM` / `_TO`), a plain-text email is sent per
  transition using the Python standard library (`smtplib` — no extra
  dependency). STARTTLS is on by default (`smtp_use_tls`); enable `smtp_use_ssl`
  for implicit TLS. The SMTP **username and password are secrets**: they come
  from the environment only (`OCSPMON_SMTP_USERNAME` / `OCSPMON_SMTP_PASSWORD`),
  are never stored or returned by the API, and are never logged.

Each sink is isolated: a misconfigured or unreachable webhook/SMTP server is
logged and swallowed — it never breaks a check or blocks the other sink.

## Reverse proxy

The app trusts `X-Forwarded-For`, `X-Forwarded-Proto`, `X-Forwarded-Host`, and
`X-Forwarded-Prefix` (one proxy hop) via Werkzeug's `ProxyFix`.

### Own (sub)domain at root — simplest

Leave `URL_PREFIX` empty.

**nginx:**
```nginx
location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_set_header Host              $host;
    proxy_set_header X-Real-IP         $remote_addr;
    proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
}
```

### Under a subpath, e.g. `https://host/ocsp`

Set `URL_PREFIX=/ocsp` (in `.env` or compose). The UI uses relative paths, so it
adapts automatically; setting the prefix makes the app respond at `/ocsp/...`
and correctly 404 elsewhere.

**nginx (no trailing slash on `proxy_pass`, so the `/ocsp` prefix is preserved):**
```nginx
location /ocsp/ {
    proxy_pass http://127.0.0.1:8080;
    proxy_set_header Host              $host;
    proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Forwarded-Prefix /ocsp;
}
```

### Nginx Proxy Manager (NPM)

Create a Proxy Host, Forward Hostname/IP = the Docker host or container, Forward
Port = `8080`, scheme `http`. Enable **Websockets** is not required. For a
subpath, use the **Custom locations** tab with location `/ocsp` and the same
forward target, and set `URL_PREFIX=/ocsp`.

### Traefik (labels)

```yaml
labels:
  - "traefik.enable=true"
  - "traefik.http.routers.ocsp.rule=Host(`ocsp.example.com`)"
  - "traefik.http.services.ocsp.loadbalancer.server.port=8080"
```

### pfSense (HAProxy)

Point a backend server at the Docker host on port `8080`, attach it to the
frontend handling your hostname, and forward the standard `X-Forwarded-*`
headers (HAProxy does `X-Forwarded-For` by default). Use root deployment
(`URL_PREFIX` empty) for the least friction.

### Edge auth proxies (SSO / forward-auth) and the machine APIs

If you front the app with an **edge forward-auth proxy** — an authentik proxy
outpost, nginx `auth_request`, Traefik `forwardAuth` — be aware that by default
it intercepts **every** route and bounces anything without an interactive SSO
session to the login page. That breaks the machine-facing endpoints: a
Prometheus scraper on `/metrics`, a script using an [API token](docs/AUTH.md#api-tokens-non-interactive-access),
or an uptime monitor on `/api/status` all get a `302` to your IdP instead of a
response.

Those endpoints already authenticate **themselves** in the app (metrics token;
session-or-bearer on the API; `/api/status` is minimal and public), so the fix
is to let the proxy pass them through unauthenticated at the edge and rely on
the app's own guard. Exempt:

```
/metrics        # requires OCSPMON_METRICS_TOKEN — set it before exempting
/api/status     # minimal public health info, safe to expose
/api/           # token/session enforced by the app itself
```

**Set `OCSPMON_METRICS_TOKEN` and use API tokens before exempting these paths** —
once a path skips the edge, the app's own credential is the only thing guarding
it (and `/metrics` with no token configured fail-closes to `401` under auth).

Full, copy-pasteable config for authentik, nginx and Traefik, plus a
verification checklist, is in **[docs/deploy/edge-auth.md](docs/deploy/edge-auth.md)**.
For a single app with its own auth, the simplest option is to not run edge
forward-auth on it at all and let the app authenticate everything.

## How a check works

For each enabled responder whose `next_run` is due, the app:

1. Loads the certificate and issuer from stored PEM.
2. Builds a proper OCSP request with the `cryptography` library (SHA-1 `CertID`,
   per RFC 6960 — this is the hash of issuer name/key, not a signature digest)
   and HTTP-POSTs it to the OCSP URI (or the cert's AIA OCSP URL).
3. Parses the DER response, reads the certificate status, and extracts
   `thisUpdate` / `nextUpdate`. A `good` response whose `nextUpdate` is already
   in the past is flagged as an error (stale responder).
4. Stores status, message, response time, and the update window; appends a
   history row **only when the status changes**; optionally pushes to Uptime
   Kuma.

No `openssl` CLI is invoked — it's all in-process via `cryptography`.

## Enabling / disabling a monitor

Each responder can be enabled or disabled from its row (or the edit form). A
disabled monitor is skipped by the scheduler. Every enable/disable (and the
initial create) is written to an **audit log** with a timestamp, both for the
trail (`GET /api/responders/{id}/audit`) and so uptime reports can account for
the periods a monitor was intentionally off.

Administrators can review the whole trail at once from the **Audit** button in
the toolbar (shown only to admins), which lists recent events across every
responder, newest first, backed by the admin-only `GET /api/audit` endpoint. The
trail currently covers responder lifecycle events (create / enable / disable);
it does not yet record authentication or API-token events.

## Uptime reports & maintenance windows

Open **Reports** in the toolbar. Pick a time frame (quick ranges or custom
from/to) and, optionally, specific monitors (none selected = all). Three views:

- **Uptime** — per-monitor uptime %, with a breakdown of up / down / maintenance
  / disabled / excluded / no-data time, and the list of downtimes in range. Each
  downtime shows the **reason** (the error/status that caused it) and an editable
  **comment** that's stored on the status-change event for future reports. Each
  downtime also has an **Exclude** / **Re-include** toggle that drops (or
  restores) that single event from the uptime calculation — the choice is
  persisted on the event, so it survives closing and reopening Reports, and the
  uptime % updates immediately.
- **All downtimes** — a single chronological list of every downtime across the
  selected monitors for the period (with the same comment + exclude controls).
- **Maintenance windows** — define windows (per monitor or for all monitors)
  whose time is **excluded** from uptime calculations. A window also
  **suppresses alerting**: while a check falls inside an active window, no
  notification is sent on any channel (email / webhook / Uptime Kuma) and the
  flap-suppression state is held, so a window ending never triggers a backlog of
  delayed alerts. The check still runs and its result is recorded as normal.

Uptime is **time-weighted**: each status holds from its change until the next,
and the percentage is up-time ÷ (up + down) over the window. Three options are
chosen *at report time*:

- **Down counts as** — *anything not Valid* (Revoked/Unknown/Error all count as
  down) or *only errors* (Revoked/Unknown are treated as “answered” = up).
- **Disabled periods** — *excluded* from totals, *counted as downtime*, or
  *ignored* (use whatever status was last recorded).
- **Exclude maintenance** — whether maintenance-window time is removed from
  totals (downtimes inside a window are shown but flagged as excluded).

## Selectable verification tests

Every step of a check is an individually selectable **test**, in two groups.

**Foundational tests** form a dependency chain — each one is a prerequisite for
the next. When one fails the check can't continue, so the dependent tests are
skipped. They're all on by default; deselecting one means its failure is still
recorded but no longer flips the responder to an error (use this only if you
deliberately don't want to alert on, say, an unreachable responder — note that
deselecting a foundational step can let a responder report `Valid` without
actually verifying anything).

| Foundational test | What it checks |
|---|---|
| **Certificate & issuer load** | Both PEMs parse into valid X.509 certificates. |
| **OCSP URI available** | A URI was supplied or found in the cert's AIA extension. |
| **OCSP request builds** | A well-formed OCSP request can be constructed. |
| **Responder reachable** | The HTTP POST to the responder succeeds. |
| **HTTP 200 response** | The responder returns status code 200. |
| **Response parses (DER)** | The body decodes as a DER OCSP response. |
| **responseStatus successful** | The OCSP-layer status is `successful` (not `tryLater`, `internalError`, …). |

**Evaluation tests** inspect a successfully parsed response:

| Evaluation test | What it checks |
|---|---|
| **Certificate status** | The certificate is `GOOD` — not `REVOKED` or `UNKNOWN`. |
| **CertID serial match** | The response's `CertID` serial number matches the certificate you asked about (guards against mismatched/substituted responses). |
| **Response signature** | The OCSP response is cryptographically signed by the issuer, or by a delegated responder cert that carries the `id-kp-OCSPSigning` EKU and was itself issued by that CA. |
| **Signing-cert validity** | The certificate that signed the response (issuer or delegated responder) is currently within its `notBefore`/`notAfter` window. |
| **thisUpdate sanity** | `thisUpdate` is present and not future-dated (allowing 5 min of clock skew). |
| **nextUpdate freshness** | `nextUpdate` is present and not already in the past (stale responder). |
| **Nonce echo** | A random nonce is sent with the request and the response must echo it back (RFC 8954) — detects replayed/cached responses. Off by default, since many responders don't support nonces. |
| **Response-time threshold** | The responder's round-trip time is under a configurable limit (ms). Off by default. |
| **Subject-cert expiry** | The monitored certificate's own `notAfter` is not within a configurable lead time (and not already past) — warns that the certificate itself is nearing expiry, independent of OCSP-response freshness. Off by default. |

Selection works at two levels:

- **Global default** (Settings → *Default verification tests*) applies to every
  responder that doesn't override it. Stored in the `default_tests` setting. The
  default set is everything *except* **Nonce echo**, **Response-time
  threshold**, and **Subject-cert expiry**, which are opt-in.
- **Per responder** (Add/Edit → *Verification tests*) either inherits the global
  default or pins its own set. Untick **Use the global default set** to choose.

The **Response-time threshold** test reads its limit from the responder's own
*Response-time threshold (ms)* field, falling back to the global
*Default response-time threshold* in Settings (`default_response_time_ms`,
2000 ms out of the box).

The **Subject-cert expiry** test reads its lead time (in days) from the
responder's own *Certificate expiry lead time (days)* field, falling back to the
global *Default certificate expiry lead time* in Settings
(`default_cert_expiry_warn_days`), which is seeded from the
`OCSPMON_CERT_EXPIRY_WARN_DAYS` environment variable. A lead time of **0**
(the default) disables the test even when it is selected, so turning it on for an
existing deployment stays lenient until you set a lead time — for example 21
means a certificate whose `notAfter` is within 21 days (or already past) fails,
while anything further out passes.

The dashboard shows a coloured pill per test on each responder's row (green =
pass, red = fail, grey = skipped), and the overall status reflects only the
tests you enabled — e.g. disabling **Certificate status** means a revoked cert
won't flip the responder to `Revoked`, and disabling **nextUpdate freshness**
means a stale response won't be flagged as an error.

> **Note on public web certs:** Many public CAs have stopped including OCSP in
> their certificates (the CA/Browser Forum made OCSP optional in 2024). This
> tool is aimed at PKIs where OCSP is still required — e.g. federal PIV/PIV-I —
> and works against any responder that speaks RFC 6960.

## API

All endpoints are under `<prefix>/api`:

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/status` | Health check (used by Docker HEALTHCHECK). |
| GET | `/api/responders` | List responders (no PEM payload). |
| POST | `/api/responders` | Create a responder. |
| GET | `/api/responders/{id}` | Get one responder (PEM included; push URL masked). |
| POST | `/api/responders/{id}/kuma-url` | Reveal the real Uptime Kuma push URL (CSRF-guarded). |
| PUT | `/api/responders/{id}` | Update a responder. |
| DELETE | `/api/responders/{id}` | Delete a responder. |
| POST | `/api/responders/{id}/check` | Run a check now. |
| POST | `/api/responders/{id}/enable` | Enable the monitor (audited). |
| POST | `/api/responders/{id}/disable` | Disable the monitor (audited). |
| GET | `/api/responders/{id}/history?limit=N` | Status-change history (with `id` + `comment`). |
| GET | `/api/responders/{id}/response-times` | Per-check response-time series over a `from`/`to` window. |
| GET | `/api/responders/{id}/audit` | Enable/disable/create audit log. |
| GET | `/api/audit?limit=N&from=…&to=…` | **Admin only.** Global audit feed across all responders, newest first, with the responder alias joined in. `limit` defaults to 200 and is hard-capped (`OCSPMON_AUDIT_LIMIT_MAX`, default 1000). |
| PUT | `/api/history/{id}` | Set/clear the `comment` and/or the report `excluded` flag on a status-change row. |
| GET/POST | `/api/maintenance` | List / create maintenance windows. |
| DELETE | `/api/maintenance/{id}` | Delete a maintenance window. |
| GET | `/api/reports/uptime` | Per-monitor uptime + downtimes for a window. |
| GET | `/api/reports/downtimes` | Flat downtime list across selected monitors. |
| GET | `/api/tests` | Catalogue of selectable verification tests (`key` + `label`). |
| GET/PUT | `/api/settings` | Logging settings and the global `default_tests`. |
| GET | `/api/export` | Export all responders (PEMs included, push token masked), settings and maintenance windows as one JSON document. |
| POST | `/api/import` | Bulk create/update responders (and optionally settings + maintenance) from an export. Per-row report; supports `dry_run`. |

The report endpoints accept `from`/`to` (ISO 8601), `responder_ids` (CSV; empty
= all), `down_mode` (`not_valid`|`error_only`), `disabled_mode`
(`exclude`|`down`|`ignore`), and `exclude_maintenance` (`true`|`false`).

The response-times endpoint records one sample on **every** check (not just on
status changes) as `{ts, response_ms, status}`, oldest first, and accepts the
same `from`/`to` window params (defaulting to the last 30 days). The series is
capped per responder by `OCSPMON_SAMPLE_LIMIT` (default `HISTORY_LIMIT`) and
pruned on write, so it can't grow unbounded. The dashboard's History view
visualizes this series as an inline-SVG trend chart (see above).

Responder objects carry a `tests` field: `null` means "inherit the global
default set", and an array of test keys (e.g. `["cert_status","signature"]`)
pins that responder's own selection. A `response_time_ms` field (or `null` to
inherit the global default) sets the limit for the response-time test. A
`cert_expiry_warn_days` field (or `null` to inherit the global default) sets the
lead time in days for the subject-cert expiry test. A `cert_id_hash` field
(`"sha1"`, `"sha256"`, or `null`/absent to inherit the global default) chooses
the hash used to build the OCSP **CertID**; SHA-1 is the RFC 6960 default (an
identifier, not a security primitive), and SHA-256 is an opt-in for responders
that support it. The response's CertID is matched by serial number, so
`cert_id_match` validates correctly under either choice. The most recent
per-test outcomes are returned in `last_checks`. The `uptime_kuma_url`
field is **masked** in every GET response (both the list and the
single-responder detail); a boolean `uptime_kuma_url_set` indicates whether one
is configured. The real value is returned only by `POST
/api/responders/<id>/kuma-url` (used by the edit/clone form, and subject to the
`X-Requested-With` CSRF guard like other mutations). On update, an included
`uptime_kuma_url` is saved (blank clears it); omit the key to keep the stored
value. The push URL is **normalized** on save: repeated slashes in the path are
collapsed (Uptime Kuma sometimes emits `//api/push/...`, which can 404) and any
`status` / `msg` / `ping` query params are dropped (the app sets those itself),
while other query params are preserved — so it works however it was pasted.

State-changing requests (`POST`/`PUT`/`DELETE`) must include an
`X-Requested-With` header and a JSON body, and are rate-limited per client IP.
The `X-Requested-With` header is a CSRF defence for cookie (session) auth only —
it is not required on requests authenticated with an `Authorization: Bearer` API
token (browsers never attach that header automatically), so token clients can
script mutations without it. Rate limits still apply.

### API tokens

Scripts can authenticate without a session using a scoped bearer token:

```bash
curl -H "Authorization: Bearer $OCSPMON_API_TOKEN" https://host/api/responders
```

A `read` token may call any `GET` endpoint (including the report endpoints); a
mutating method (`POST`/`PUT`/`DELETE`) returns `403`. A `readwrite` token has
full access. Tokens are stored only as argon2id hashes and are never logged.
Seed them from the environment (`OCSPMON_API_TOKEN` read-write,
`OCSPMON_API_TOKEN_READONLY` read-only), or manage them at runtime as an admin:

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/auth/tokens` | List tokens (metadata only; secrets never returned). |
| POST | `/api/auth/tokens` | Create a token (`{name, scope}`); the plaintext is returned **once**. |
| DELETE | `/api/auth/tokens/{id}` | Revoke a token. |

The management endpoints require an **admin session** (a bearer token cannot
manage tokens). An invalid or revoked token is rejected with `401`. Admins can
also create, list and revoke tokens from the **API tokens** panel in the
dashboard header (the plaintext is shown once, at creation).

## Metrics

A Prometheus/OpenMetrics endpoint is exposed at `<prefix>/metrics` (text
exposition, content type `text/plain; version=0.0.4`) for Grafana and
Alertmanager. No extra dependency is pulled in — the format is emitted directly.

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `ocspmon_responder_up` | gauge | `responder`, `alias` | `1` when the last check status is `Valid`, else `0`. |
| `ocspmon_responder_enabled` | gauge | `responder`, `alias` | `1` when the monitor is enabled, else `0`. |
| `ocspmon_response_time_ms` | gauge | `responder`, `alias` | Round-trip time of the last OCSP check (ms); omitted until first measured. |
| `ocspmon_last_check_age_seconds` | gauge | `responder`, `alias` | Seconds since the responder was last checked; omitted until the first run. |
| `ocspmon_responder_uptime_ratio` | gauge | `responder`, `alias` | Time-weighted uptime ratio (`0`–`1`) over the trailing window (`OCSPMON_METRICS_UPTIME_WINDOW_HOURS`, default 24h); maintenance-aware (reuses the uptime report computation). Omitted for a responder with no data in the window, so it reads as absent rather than a misleading `0`. |
| `ocspmon_responders_total` | gauge | — | Number of configured responders. |
| `ocspmon_responders_enabled` | gauge | — | Number of enabled responders. |

Labels are kept to the responder `id` and `alias` only (no high-cardinality
labels). Alert on, for example, `ocspmon_responder_up == 0`, a large
`ocspmon_last_check_age_seconds` (the scheduler is stalled or a check is stuck),
or `ocspmon_responder_uptime_ratio < 0.999` for an SLA breach over the window.

**Access is fail-closed.** Set `OCSPMON_METRICS_TOKEN` to a random secret and
have the scraper send it as `Authorization: Bearer <token>`; the comparison is
constant-time. When the token is set it is **always** required (even in open
mode). When it is **not** set, `/metrics` is reachable only if the app is
running in open mode (`OCSPMON_ALLOW_OPEN_MODE=true`); with user authentication
enforced and no token configured, `/metrics` is denied. This gate is dedicated
to metrics and independent of the user-auth / session layer.

```yaml
# prometheus.yml
scrape_configs:
  - job_name: ocsp-monitor
    metrics_path: /metrics        # add your URL_PREFIX if you set one
    authorization:
      credentials: "<OCSPMON_METRICS_TOKEN>"
    static_configs:
      - targets: ["ocsp-monitor:8080"]
```

## Data & backup

Everything is in the `ocsp_data` volume at `/data/ocsp_monitor.db`. Back it up
with:

```bash
docker compose exec ocsp-monitor sh -c "cat /data/ocsp_monitor.db" > backup.db
```

### Config export / import

For a portable, human-readable backup of just the configuration (responders,
settings and maintenance windows — not history), use `GET /api/export`, which
returns a single JSON document, and `POST /api/import`, which applies one.

- **Secret masking.** The Uptime Kuma push URL carries a secret token and is
  **masked** in the export exactly as it is in every other GET (`https://host/…/••••`),
  so the raw token never leaves the box. On import a masked value is ignored:
  an in-place re-import keeps the stored token, while an import into a fresh
  database leaves the push URL empty for you to re-enter. PEMs are included in
  full.
- **Matching (idempotent-ish).** Each responder row updates an existing
  responder matched by explicit `id`, else by `cert_alias` (first match);
  otherwise it is created. Re-importing an export is therefore safe to repeat.
  `MAX_RESPONDERS` is enforced against the rows that would be created.
- **Validation & safety.** Every responder row is validated independently (the
  same validation the create endpoint uses). Invalid rows are reported as
  failures and never written, so one bad row cannot abort the good rows, and all
  valid writes are committed atomically at the very end (an unexpected error
  rolls the whole import back). The response is a per-row report with
  `counts` (`create`/`update`/`skip`/`fail`) and a `reason` for each row.
- **Dry run.** Send `{"dry_run": true, ...}` to validate and get the full plan
  back without writing anything.
- **Scope toggles.** `settings` and `maintenance` are applied when present; set
  `apply_settings: false` or `apply_maintenance: false` to skip either. Only
  known settings keys are honoured. Identical maintenance windows are
  de-duplicated on re-import. Maintenance windows reference their responder by
  `cert_alias` so they re-attach correctly after an import into a fresh database.

Like every mutation, `POST /api/import` requires authentication, the
`X-Requested-With` header and a JSON body.

## Migrating from the old version

The data models map cleanly: old `certAlias` → `cert_alias`, `certPath` (PEM
content) → `cert_pem`, `issuerCertPath` → `issuer_pem`, `ocspUri` → `ocsp_uri`,
`frequencyMinutes` → `frequency_min`, `uptimeKumaUrl` → `uptime_kuma_url`. You
can re-add responders through the UI, or script POSTs to `/api/responders` from
a dump of the old MongoDB `ocspconfigs` collection.

## Notes

- Run with a **single** gunicorn worker (the Dockerfile does this) so the
  in-process scheduler runs exactly once. Concurrency for the handful of
  responders + UI comes from threads, which is plenty for I/O-bound OCSP calls.
- For more than a few dozen responders you'd want a real scheduler/queue and a
  client/server database — out of scope here by design.
