# Changelog

All notable changes are recorded here. This project follows semantic
versioning. Releases are cut by the `release-cut` workflow, which moves the
entries under **Unreleased** into a dated version section.

## Unreleased

## v1.6.4 - 2027-01-01

- **Network diagnostics in history.** Each status-change event now records the
  network detail of the check: the responder host, the addresses DNS resolved
  to, and the IP actually used. On an *unreachable* event each resolved IP is
  additionally TCP-probed so the History detail shows which addresses answer a
  connection at all (host down vs. DNS pointing somewhere dead). This detail is
  only shown in the authenticated History view; the client-facing status message
  stays generic (the exact failure reason is an SSRF reconnaissance oracle for
  arbitrary URLs).
- **Reachability retries + a degraded "Warning" status.** A failed OCSP fetch is
  now retried up to a configurable number of times (`OCSPMON_CHECK_RETRIES`,
  default 2 → 3 attempts) with a linear backoff (`OCSPMON_RETRY_BACKOFF_MS`,
  default 1000). A fetch that succeeds only after a retry is reported as a new
  amber **Warning** (degraded) rather than a clean pass. When every attempt
  fails the responder is unreachable and takes `OCSPMON_UNREACHABLE_SEVERITY`
  (`error` default, or `warning`).
- **Configurable Warning impact, per monitor.** `OCSPMON_WARNING_MODE`
  (`up` default, or `down`) controls whether a Warning counts against uptime %
  and fires a down-alert. `up` means the responder answered (degraded) so it
  does not dent uptime or alert; `down` treats it like a failure. This, the
  retry count, and the unreachable severity are global defaults each with an
  optional **per-responder override** (matching the existing threshold /
  frequency pattern), set from the responder form and Settings.
- New responder columns `check_retries`, `unreachable_severity`, `warning_mode`
  and history column `net` (all added by in-place migration). Uptime reports,
  alerts, the Uptime Kuma push, and the `ocspmon_responder_up` metric all honour
  the Warning/warning_mode semantics.

## v1.6.3 - 2026-12-31

- **History now shows which checks passed/failed.** Each status-change event is
  stored with its per-check breakdown, so a History row with detail is clickable
  and expands into the full list of selected checks — each as a
  `PASS`/`FAIL`/`SKIP` pill with its message — instead of only the composed
  summary line. Existing rows (recorded before this version) have no stored
  breakdown and simply render without an expander. New column `history.checks`
  (added by in-place migration); the history API returns a parsed `checks`
  array per row.
- **Age-based retention so the 7/30-day views keep real data.** Retention was a
  fixed 200-row-per-responder cap on both status history and latency samples,
  which — for a frequently-checked or flapping responder — could be only hours
  of data and made the history charts look like they "lost" data after a while
  (software updates were never the cause: the DB is persistent and migrations
  are additive). Retention is now primarily by age, pruned on every write:
  status history is kept **90 days** (`OCSPMON_HISTORY_RETENTION_DAYS`) and
  latency samples **35 days** (`OCSPMON_SAMPLE_RETENTION_DAYS`) — the latency
  chart's largest window is 30 days, so 35 days covers it with margin at a
  fraction of the disk cost of keeping samples for 90. Hard per-responder row
  ceilings remain as a safety net against runaway growth (`HISTORY_LIMIT`
  default 10000, `OCSPMON_SAMPLE_LIMIT` default 100000; `0` = unlimited). Rows
  carrying an operator comment or manual exclusion are still never pruned. At
  the default 60-minute check frequency this is a few MB total; worst-case disk
  use stays bounded by the ceilings.

## v1.6.2 - 2026-12-20

- **Fix gunicorn control-server error under the non-root runtime** (regression
  from v1.6.0). The image left `HOME=/root` while the process drops to uid
  10001, so gunicorn 27's control server (and anything writing under `$HOME`)
  failed with `[Errno 13] Permission denied: '/root/.gunicorn'` on every boot —
  logged as an `ERROR` though the app served fine. The app user now has a
  writable home (`HOME=/home/ocspmon`, owned by 10001), which `setpriv` passes
  through the privilege drop. The CI boot test now also fails on privilege/error
  lines in the startup log, to catch this class of regression.

## v1.6.1 - 2026-12-20

- **Read-only viewer UX.** When authentication is active and a signed-in user
  has the viewer (non-admin) role, the dashboard now hides the admin-only
  controls it was still showing — the per-responder Check / Enable-Disable /
  Edit / Clone / Delete buttons, "+ Add responder", Settings, and the downtime
  comment/exclude controls (History and Reports stay visible) — and labels the
  signed-in user "(read-only)". A failed on-demand check now surfaces the
  server's actual message (e.g. the role `403` "your account is read-only
  (viewer)…") instead of a generic "Check failed." No backend or authorization
  change: the server already enforced admin-only on every mutation (a viewer's
  check returned `403`); this just stops the UI from offering actions the user
  can't perform and from hiding the reason when one is attempted.

## v1.6.0 - 2026-12-13

- **Non-root container runtime** (defense-in-depth; CIS Docker Benchmark 4.1).
  The image no longer runs the app as root: gunicorn (and the in-process
  scheduler) run as an unprivileged, fixed user `ocspmon` (`uid:gid
  10001:10001`). The container still *starts* as root so a new entrypoint
  (`docker-entrypoint.sh`) can migrate the `/data` volume's ownership, then
  drops privileges with `setpriv` before exec-ing gunicorn. The switch is
  **self-migrating and non-breaking**: an existing deployment whose `/data`
  volume was created root-owned by an older image is `chown`ed automatically on
  the next start (only when needed), with no manual step and no crash-loop. If
  the data volume is owned by some *other* non-root user and the running
  container can't fix it, a writability preflight exits immediately with a
  clear, actionable error (how to re-own the volume on the host) instead of
  letting SQLite emit an opaque `readonly database` error and restart-loop.
  A CI boot test proves the image self-migrates a pre-existing root-owned
  volume and then runs as `uid 10001`.

## v1.5.1 - 2026-12-12

- Security hardening batch (defense-in-depth; derived from an audit against the
  Arcanum-Sec `sec-context` AI-code anti-pattern catalog):
  - **Request-body cap** (CWE-770): a global `MAX_CONTENT_LENGTH` (configurable
    via `OCSPMON_MAX_CONTENT_LENGTH`, default 16 MiB; 0 disables) rejects an
    oversized body with `413` before any handler reads it, complementing the
    existing per-PEM and responder-count limits.
  - **Bounded login-throttle map** (CWE-770): the per-`(ip, username)` failed-
    login map is now pruned of expired entries past a cap, so a flood of distinct
    keys can't grow it without limit (mirrors the request rate-limiter's bound).
  - **Log/CRLF-injection guard** (CWE-117): a logging filter flattens CR/LF in
    rendered log messages, so an operator-controlled value (a responder alias or
    OCSP URI) can't forge extra log lines. Exception tracebacks are unaffected.
  - **Opt-in HSTS** (CWE-319): `OCSPMON_HSTS_SECONDS` (default 0 = off) emits
    `Strict-Transport-Security` when the app terminates TLS directly; off by
    default because TLS normally terminates at the reverse-proxy / edge.

## v1.5.0 - 2026-12-12

- Surface **uptime / SLA** (#71). The `/metrics` exposition gains a new
  `ocspmon_responder_uptime_ratio` gauge (0–1, labelled by `responder` id +
  `alias`) computed over a trailing window — `OCSPMON_METRICS_UPTIME_WINDOW_HOURS`
  (default 24h) — reusing the maintenance-aware uptime report computation, so
  Grafana / Alertmanager can alert on an SLA breach rather than only
  instantaneous up/down. A responder with no data in the window emits no sample
  (absent, not a misleading `0`). The responder History view now also shows an
  uptime % summary (with an up / down / maintenance-excluded breakdown) for the
  window selected by the existing 24h/7d/30d control, beside the latency chart.
  No new dependency; the summary renders under the strict CSP.

## v1.4.0 - 2026-12-12

- Harden `validate_outbound_url` against a malformed/out-of-range port (#69).
  `urlsplit(...).port` parses on access and raises `ValueError` for ports like
  `:abc`, `:99999` or `:-1`; the port is now read defensively and rejected with
  `UnsafeURLError("invalid port")`, so such URLs return a clean policy error
  instead of 500ing the request handler. Valid and absent ports are unchanged.
- Serialize a responder's checks with a per-id lock so a manual on-demand
  `/check` can no longer race the scheduler (or another manual check) for the
  same responder (#70). Previously a concurrent same-id check could double-run
  the network probe, append duplicate history/sample rows, and race the
  `alert_failures`/`alert_active` flap-suppression bookkeeping. `check_responder`
  now acquires the responder's lock and re-reads the row inside it, so a check
  that waited acts on the latest alert/config state instead of a stale snapshot
  (lost-update avoidance). Different responder ids use distinct locks and still
  run concurrently; the lock registry is pruned back to empty as checks finish,
  so it cannot grow unbounded.
- Make alerting **maintenance-window-aware** (#67). Previously maintenance
  windows were honoured only in the uptime report math; the notification path
  (`check_responder` → `compute_alert_transition`) ignored them, so a responder
  failing inside an active window still fired "down" alerts. Now, when a check's
  timestamp falls inside an active maintenance window for that responder (or a
  global window, `responder_id IS NULL`), the outbound notification is suppressed
  on every channel (email / webhook / Uptime Kuma) AND the flap-suppression state
  machine is held — `alert_failures`/`alert_active` are not advanced by in-window
  checks, so a window ending can't unleash a backlog of delayed alerts. Window
  membership reuses the same storage and semantics as the uptime path (new
  `_in_maintenance` helper). The check itself still runs and history/samples are
  still recorded. With no windows defined, alerting behaviour is unchanged
  (fail-safe).
- Complete the audit trail (#68): the `audit_events` table (and the admin-only
  `GET /api/audit` feed) now records the security-relevant actions that shipped
  unrecorded in #60. Added events: **auth** — `login_success`, `login_failure`
  and `logout` for both local username/password and OIDC (subject identified the
  way the app already does — the OIDC stable `sub` claim or the local username;
  a failed login records the attempted username but **never** the password);
  **API tokens** — `token_created` and `token_revoked` (logged by token **id and
  name only**, never the plaintext token or its hash); **settings** —
  `settings_changed` (recording the changed **key names only**, never the value
  of any secret-bearing setting such as the webhook URL or SMTP credentials); and
  **responders** — `updated` (edit) and `deleted`, complementing the existing
  create/enable/disable events. Events with no responder context use a NULL
  `responder_id` and already surface in `GET /api/audit` via its left join (no UI
  change required). A new, optional non-secret `detail` column carries the
  subject / key names / token id+name and is designed so a secret can never land
  in the trail. A lightweight migration relaxes the legacy `responder_id NOT NULL`
  constraint and adds the `detail` column for existing databases.
- Add an **opt-in SHA-256 OCSP CertID** per responder (#31). Requests are still
  built with a SHA-1 CertID by default — the RFC 6960 baseline identifier, which
  is *not* a security/integrity primitive — so existing responders receive the
  same request byte-for-byte. A responder may now be set to issue a SHA-256
  CertID instead via a new nullable `cert_id_hash` column (`sha1`/`sha256`;
  `NULL` inherits), following the `cert_expiry_warn_days` additive-migration and
  per-responder-override pattern. A global default (`default_cert_id_hash`,
  seeded from the new `OCSPMON_CERT_ID_HASH` env var, DB-over-env) sets the value
  for responders left to inherit. The `cert_id_match` verification compares the
  response's CertID serial number, which is identical under either hash, so it
  validates correctly in both cases. Surfaced in the add/edit responder form and
  Settings (strict-CSP `<select>`, no external assets), with a **SHA-256 CertID**
  pill on the dashboard for responders that opt in.

## v1.3.2 - 2026-12-12

- Make the non-secret notification config editable in **Settings → Notifications**
  (#58), instead of being environment-only — consistent with how the Uptime Kuma
  URL and the test thresholds are already UI-editable. The failure threshold and
  the non-secret targets (webhook URL and SMTP host/port/from/to/STARTTLS/SMTPS/
  timeout) now follow the cert-expiry pattern: each `OCSPMON_*` env var **seeds**
  a stored setting on first start, after which the stored value is authoritative
  (resolution is DB-over-env; env is the fallback when a row is unset). Secrets
  stay env-only and are never written to the DB or returned by the API:
  `OCSPMON_SMTP_PASSWORD` and `OCSPMON_SMTP_USERNAME`, and any token in the
  webhook URL — the webhook URL is stored but **always masked** in API responses
  and revealed only through a new CSRF-guarded, admin-only
  `POST /api/notifications/webhook-url`, mirroring the Kuma push-URL reveal. The
  SSRF egress checks on the webhook (`validate_outbound_url` + pinned request,
  redirects disabled) are unchanged. Adds `POST /api/notifications/test`
  (admin-only, CSRF-guarded) and a **Send test** button that fires a test through
  every currently-configured channel (Kuma / webhook / email) and reports
  per-channel success or failure.
- Add an **admin-only global audit view** (#60). A new `GET /api/audit` endpoint
  returns the audit trail across all responders, newest first, with the
  responder alias joined in; it takes a bounded `limit` (default 200, hard-capped
  via `OCSPMON_AUDIT_LIMIT_MAX`, default 1000) and optional `from`/`to` window
  params (parsed with the shared timestamp parser, fully parameterized SQL). The
  endpoint is gated to administrators (viewers and anonymous callers are denied);
  the existing per-responder `GET /api/responders/{id}/audit` is unchanged. The
  UI gains an **Audit** button, shown only to admins (gated via `/api/auth/me`),
  that lists recent events with timestamp, event and responder alias. The trail
  currently covers responder create/enable/disable events; auth and token events
  are not yet recorded.
- Add a **response-time trend chart** to the responder History view (#57): the
  per-check latency series from `GET /api/responders/{id}/response-times` is now
  drawn as a dependency-free inline SVG line chart (ms on the y-axis, a
  selectable 24h/7d/30d window, per-sample dots that turn red on a non-`Valid`
  check, an empty state, and an accessible `role="img"`/`aria-label` summary).
  UI only — no backend change; renders under the app's strict CSP with no
  external chart library.
- Add an admin-only **API tokens** screen to the dashboard UI (#59): list tokens
  (metadata only — the secret is never shown for existing tokens), create a token
  (name + `read`/`readwrite` scope; the plaintext is shown exactly once, with a
  copy button and a "store it now, it won't be shown again" warning), and revoke
  tokens. The section is gated on an admin session (`GET /api/auth/me`) and uses
  the existing `/api/auth/tokens` endpoints, which still enforce admin
  server-side. UI only — no backend or API change.

## v1.3.1 - 2026-12-11

- Document how to reach the machine-facing APIs (Prometheus `/metrics`, the
  bearer-token JSON API, and the public `/api/status` probe) when the app is
  deployed behind an edge forward-auth proxy such as an authentik outpost, which
  otherwise bounces non-interactive clients to SSO. Adds
  [`docs/deploy/edge-auth.md`](docs/deploy/edge-auth.md) with copy-pasteable
  authentik / nginx / Traefik exemptions and a verification checklist, plus a
  Reverse-proxy section in the README and a cross-reference in `docs/AUTH.md`.
  Documentation only — no behaviour change; the endpoints already fail-closed in
  the app.

## v1.3.0 - 2026-12-11

- Persist a per-check response-time time series: a new `samples` table records
  one row on every check (not just on status changes), exposed via
  `GET /api/responders/{id}/response-times` with the same `from`/`to` window
  params as the report endpoints. The series is capped per responder by
  `OCSPMON_SAMPLE_LIMIT` (default `HISTORY_LIMIT`) and pruned on write.
- Add a **Subject-cert expiry** verification test (#42): warns/fails when the
  monitored certificate's own `notAfter` is within a configurable lead time (or
  already past), independent of OCSP-response freshness. Opt-in, with a global
  default lead time (`default_cert_expiry_warn_days`, seeded from the new
  `OCSPMON_CERT_EXPIRY_WARN_DAYS` env var) and a per-responder
  `cert_expiry_warn_days` override (additive DB migration). A lead time of 0
  keeps it lenient, so existing deployments are unaffected. Shown as a pill in
  the dashboard and catalogued by `/api/tests`.
- Add pluggable notification channels (email/SMTP and a generic JSON webhook)
  alongside the existing Uptime Kuma push. Alerts fire on status **transitions**
  with **flap suppression**: a "down" alert only after
  `OCSPMON_ALERT_FAILURE_THRESHOLD` (default 3) consecutive failing checks, and a
  single recovery notice. Configured via `OCSPMON_*` env vars and a safe no-op
  until configured. Email uses stdlib `smtplib` (no new dependency); the webhook
  URL is egress-checked (SSRF policy) and masked in logs, and SMTP credentials
  are read from the environment only and never logged. Adds additive
  `alert_failures` / `alert_active` columns to the `responders` table.
- Add bulk config export/import & backup (issue #41): `GET /api/export` dumps all
  responders (PEMs included, Uptime Kuma push token masked), settings and
  maintenance windows as one JSON document, and `POST /api/import` creates/updates
  from it. Rows match existing responders by explicit `id` or `cert_alias`; every
  row is validated independently and reported per-row (`create`/`update`/`skip`/
  `fail` + reason), invalid rows never abort the good ones, valid writes commit
  atomically, and `dry_run` validates without writing. Masked push URLs are not
  written back, so an in-place re-import preserves the stored token. Respects
  `MAX_RESPONDERS` and the existing auth / `X-Requested-With` / rate-limit guards.
- Add a Prometheus `/metrics` endpoint (OpenMetrics text exposition) for
  Grafana/Alertmanager: per-responder gauges `ocspmon_responder_up`,
  `ocspmon_responder_enabled`, `ocspmon_response_time_ms` and
  `ocspmon_last_check_age_seconds` (labelled by `responder` id + `alias` only),
  plus `ocspmon_responders_total` / `ocspmon_responders_enabled`. Hand-rolled
  (no new dependency). Fail-closed: gated by an optional dedicated bearer token
  `OCSPMON_METRICS_TOKEN` (constant-time compare); public only in open mode when
  no token is set, otherwise the token is required.
- Add **role-based access control** (`admin` vs `viewer`), built on the existing
  `users.is_admin` flag (no schema change). A `viewer` is any authenticated
  non-admin and is **read-only**: the `before_request` auth gate now allows safe
  methods (GET/HEAD/OPTIONS) for everyone but refuses any mutating request
  (POST/PUT/PATCH/DELETE), including settings writes and the on-demand `/check`,
  with `403` unless the user is an admin. OIDC roles are derived from the group
  claim via the new `OCSPMON_OIDC_ADMIN_GROUPS` (fail-closed: an unmapped user
  gets least privilege, i.e. viewer) and re-synced on every login; the
  break-glass local admin stays an admin. `GET /api/auth/me` now returns `role`.
  **Behaviour change:** this replaces the previously documented "no roles — any
  authenticated user has full access" model; OIDC users are now viewers until
  added to an admin group. See `docs/AUTH.md`.
- Add scoped, hashed **API tokens** for non-interactive access (cron/CI).
  Presented as `Authorization: Bearer <token>` and validated in the auth gate as
  an alternative to a session. Two scopes: `read` (GET endpoints + reports;
  mutating methods get `403`) and `readwrite` (full access). Tokens are stored
  only as argon2id hashes (never plaintext, never logged) and compared with a
  constant-time verify. Seed via `OCSPMON_API_TOKEN` (read-write) /
  `OCSPMON_API_TOKEN_READONLY` (read-only), and/or manage at runtime through the
  admin-only `GET/POST /api/auth/tokens` and `DELETE /api/auth/tokens/<id>`
  (revoke) endpoints. Fail-closed: with no token configured, token auth is inert
  and any bearer value is rejected; an invalid or revoked token is `401`.
  Rate limiting and the per-IP guards still apply. See `docs/AUTH.md`.

## v1.2.0 - 2026-12-11

- Add authentication: OIDC SSO (authlib, matched on the stable `sub` claim) and
  a local argon2id username/password fallback with a break-glass admin. Signed
  `HttpOnly`/`SameSite=Lax` session cookie; OIDC state + nonce validation;
  reverse-proxy/subpath-aware callback URL. **Breaking:** the app is now
  fail-closed and refuses to start with no auth configured unless
  `OCSPMON_ALLOW_OPEN_MODE=true` is set. Config via `OCSPMON_*` env vars; see
  `docs/AUTH.md`. Pins `authlib>=1.8.0` (excludes CVE-2024-37568),
  `passlib[argon2]`, and `itsdangerous>=2.2.0`.

## v1.1.1 - 2026-11-11

- Fix OCSP checks reporting "malformed ... got unparseable" on healthy
  responders: the exactly-one-SingleResponse probe referenced `response_iter`,
  an attribute current `cryptography` does not expose, so EVERY response (even
  GOOD) errored. Now probes a stable single-response accessor and catches the
  version-agnostic ValueError; adds a good-response regression test.

## v1.1.0 - 2026-11-11

- Gated CI/CD release pipeline with CVE scanning and release approval gate.
- Dependency CVE remediation automation (Dependabot + CI auto-merge).
- Dependencies cleared of known CVEs and updated: cryptography 50.0.2, requests 2.34.2, Flask 3.1.3, gunicorn 26.2.0.
- Fix uncaught `ValueError` on malformed `SUCCESSFUL` OCSP responses.
- Automated release-cut / release-tag workflows.
- Pinned and updated CI actions (checkout, setup-python, build-push, setup-buildx, fetch-metadata).
