# Authentication

OCSP Monitor supports two sign-in methods, which can be used together:

- **OIDC SSO** against a standard OpenID Connect issuer (designed for
  [authentik](https://goauthentik.io/), but any compliant IdP works).
- A **local username/password** account (argon2id-hashed), as a fallback and a
  break-glass recovery path.

The app has **two roles** (see [Roles](#roles-admin-vs-viewer)):

- **`admin`** — full read/write access (create/update/delete responders and
  maintenance windows, run on-demand checks, change settings).
- **`viewer`** — read-only: may load every page and `GET` endpoint and view the
  reports, but any mutating request (`POST`/`PUT`/`PATCH`/`DELETE`) is refused
  with `403`.

You can also restrict *who may sign in via the IdP* to members of specific
groups (see [Restricting SSO to groups](#restricting-sso-to-groups)).

> **Changed in this release.** Earlier versions had **no roles**: every
> authenticated user had full access. Now a non-admin authenticated user is a
> read-only **viewer**. OIDC users are **viewers by default** and become admins
> only via `OCSPMON_OIDC_ADMIN_GROUPS` (below); the break-glass local admin
> stays an admin. This is fail-closed — an unmapped user gets least privilege.

## Fail-closed by default

Unlike the original build (which relied on binding to loopback behind a proxy),
the app now **refuses to start if no authentication is configured.** This is
deliberate: it can never silently come up open on a network.

To run with **no** authentication anyway — only on an isolated single-user or
development box — you must opt in explicitly:

```ini
OCSPMON_ALLOW_OPEN_MODE=true
```

In open mode every request has full access and a warning is logged on startup.

> **Upgrading from a version without auth?** This is a breaking change. Either
> configure authentication (below) or set `OCSPMON_ALLOW_OPEN_MODE=true` before
> you redeploy, or the container will fail to start.

## What "enabled" means

Authentication is **enforced** as soon as any of these is set:

- `OCSPMON_SESSION_SECRET`, or
- `OCSPMON_BOOTSTRAP_ADMIN_PASSWORD`, or
- a complete OIDC configuration (issuer **and** client id **and** client secret).

The **"Sign in with SSO"** button appears only when **all three** of
`OCSPMON_OIDC_ISSUER`, `OCSPMON_OIDC_CLIENT_ID`, and `OCSPMON_OIDC_CLIENT_SECRET`
are non-empty — that is the whole `oidc_enabled` rule. Setting the issuer alone
gives you local login only.

## How it works

- **Users** are either an OIDC identity (matched on the stable `sub` claim,
  **never** on email — email and display name are mutable and only used for
  display) or a local account. Local passwords are hashed with **argon2id**.
- **Sessions** use a signed, `HttpOnly`, `SameSite=Lax` cookie (secure flag on
  by default). The browser never holds IdP tokens. The cookie is signed with
  `OCSPMON_SESSION_SECRET`.
- The **health endpoint** (`/api/status`) and the login surfaces stay public;
  every other route requires a session. Unauthenticated API calls get `401`;
  unauthenticated page loads redirect to `/login`.
- The OIDC flow uses **state** (CSRF) and **nonce** (ID-token replay) validation,
  handled by authlib, and works behind an HTTPS reverse proxy and under a URL
  subpath.

## Roles (admin vs viewer)

Permissions are derived from the users table's `is_admin` flag — there is no
separate role column and no schema change:

- **admin** (`is_admin = 1`) — full read/write.
- **viewer** (`is_admin = 0`, the default for any authenticated non-admin) —
  read-only.

**Enforcement is by HTTP method**, in the single `before_request` auth gate.
Once a request is authenticated:

- **safe methods** (`GET`, `HEAD`, `OPTIONS`) are allowed for everyone;
- any **mutating method** (`POST`, `PUT`, `PATCH`, `DELETE`) requires the admin
  role — a viewer gets `403`.

This covers every write uniformly: creating/updating/deleting responders,
enable/disable, editing history, maintenance windows, **settings writes**, and
the on-demand `/check` (a mutation, so **admin-only**). There is no viewer
exception list: the one read-that-is-a-POST,
`POST /api/responders/<id>/kuma-url`, reveals a secret push token and so stays
admin-only under least privilege.

Who is an admin:

- The **break-glass local admin** (`OCSPMON_BOOTSTRAP_ADMIN_*`) is always
  provisioned as an admin.
- **OIDC users** default to **viewer** and are promoted to admin only when they
  belong to a group listed in `OCSPMON_OIDC_ADMIN_GROUPS` (see
  [Mapping SSO groups to the admin role](#mapping-sso-groups-to-the-admin-role)).
  The role is re-derived from the group claim on **every** login, so both
  promotion and demotion take effect at the user's next sign-in.
- Other local accounts can be made admins or viewers by setting `is_admin` in
  the `users` table directly.

## Turning auth on (local login)

Set a session secret and a break-glass admin password:

```ini
OCSPMON_SESSION_SECRET=<openssl rand -hex 32>   # required in production; keep stable
OCSPMON_BOOTSTRAP_ADMIN_PASSWORD=change-me       # creates/resets the 'admin' account
```

At startup the break-glass admin (`OCSPMON_BOOTSTRAP_ADMIN_USERNAME`, default
`admin`) is created, or its password reset. **This is how you create the first
user** — there is no self-registration. Sign in with it, then wire up OIDC.

Set these in your `.env` file (see `.env.example`); `docker-compose.yml` passes
every `OCSPMON_*` variable through to the container.

## OIDC (authentik)

```ini
OCSPMON_OIDC_ISSUER=https://authentik.example.com/application/o/ocspmon/
OCSPMON_OIDC_CLIENT_ID=...
OCSPMON_OIDC_CLIENT_SECRET=...
OCSPMON_OIDC_SCOPES=openid email profile
OCSPMON_OIDC_GROUP_CLAIM=groups
OCSPMON_PUBLIC_BASE_URL=https://ocspmonitor.goodloe.xyz
```

### The redirect / callback URL

Register this exact URL in your IdP (no trailing slash, https):

```
<public-base-url><url-prefix>/api/auth/oidc/callback
```

For the production deployments that means:

- `https://ocspmonitor.goodloe.xyz/api/auth/oidc/callback`
- `https://crlmonitor.goodloe.xyz/api/auth/oidc/callback`

Set `OCSPMON_PUBLIC_BASE_URL` to your public origin. If it is left empty, the
callback URL is derived from the forwarded host headers (requires
`TRUSTED_PROXY_HOPS >= 1` so `X-Forwarded-Proto`/`-Host` are honoured); setting
`OCSPMON_PUBLIC_BASE_URL` explicitly is the robust choice behind most proxies.

### One-time setup in authentik — checklist

1. **Create a provider and application.** In authentik, create an
   *OAuth2/OpenID Provider*, then an *Application* bound to it. Note the
   **application slug** — the issuer is
   `https://<authentik-host>/application/o/<slug>/`, and the issuer you configure
   must belong to the **same** application whose client id/secret you use.
   - **Client type:** Confidential.
   - **Redirect URI:** add it exactly (no trailing slash, https):
     ```
     https://ocspmonitor.goodloe.xyz/api/auth/oidc/callback
     ```
     (and/or the `crlmonitor.goodloe.xyz` equivalent for that instance).
   - **Scopes:** `openid`, `email`, `profile`.
   - Copy the generated **Client ID** and **Client Secret**.
2. **Set the variables** in `.env` — one block, no duplicates:
   ```ini
   OCSPMON_OIDC_ISSUER=https://<authentik-host>/application/o/<slug>/
   OCSPMON_OIDC_CLIENT_ID=<from the provider>
   OCSPMON_OIDC_CLIENT_SECRET=<from the provider>
   OCSPMON_OIDC_SCOPES=openid email profile
   OCSPMON_PUBLIC_BASE_URL=https://ocspmonitor.goodloe.xyz
   OCSPMON_SESSION_SECRET=<openssl rand -hex 32>
   ```
3. **Recreate the container** — an `env_file`/`environment` change does *not*
   apply on a plain `docker compose restart`:
   ```bash
   docker compose up -d --force-recreate ocsp-monitor
   ```
4. Reload `/login`: you should now see the local form **and** an SSO button.

### Restricting SSO to groups

By default, **any** user your IdP authenticates may sign in. To allow only
members of specific groups, set a comma-separated allowlist:

```ini
OCSPMON_OIDC_ALLOWED_GROUPS=ocsp-admins,ocsp-operators
```

A user whose group claim (`OCSPMON_OIDC_GROUP_CLAIM`, default `groups`) shares no
value with the allowlist is refused with `403` at the callback. Group names are
matched exactly. Leave the variable empty to allow all authenticated users.

### Mapping SSO groups to the admin role

By default every OIDC user who signs in is a read-only **viewer**. To grant the
**admin** role to members of specific groups, list them (comma-separated):

```ini
OCSPMON_OIDC_ADMIN_GROUPS=ocsp-admins
```

The admin group is matched against the same group claim
(`OCSPMON_OIDC_GROUP_CLAIM`). A user in any listed group becomes an admin;
everyone else is a viewer. **Fail-closed:** if `OCSPMON_OIDC_ADMIN_GROUPS` is
empty (the default) or the user matches none of it, they get least privilege
(viewer) — so no OIDC user is an admin until you opt in, and the break-glass
local admin remains your way in. The role is recomputed on every login, so
removing a user from the admin group demotes them at their next sign-in.

`OCSPMON_OIDC_ALLOWED_GROUPS` (who may sign in) and `OCSPMON_OIDC_ADMIN_GROUPS`
(who is an admin) are independent: typically the admin groups are a subset of,
or disjoint from, the allowed groups.

### SSO-only

To hide the local form and accept only SSO, set:

```ini
OCSPMON_LOCAL_LOGIN_ENABLED=false
```

The break-glass admin still works for recovery when the IdP is unavailable.

### Troubleshooting

- **No SSO button:** one of the three OIDC values is blank, or a **duplicate**
  later in `.env` overrides the earlier one — keep exactly one of each. Or you
  ran `restart` instead of `up -d --force-recreate` (step 3).
- **Button works but login fails:** the issuer doesn't match the application
  that issued the client id/secret, or the redirect URI in authentik doesn't
  exactly match `…/api/auth/oidc/callback` at your public host.
- **Redirect loops / insecure cookie:** behind a proxy, ensure TLS terminates at
  the proxy and `TRUSTED_PROXY_HOPS` matches your topology, or set
  `OCSPMON_PUBLIC_BASE_URL`. Keep `OCSPMON_SESSION_COOKIE_SECURE=true` for HTTPS.

> Treat the client secret and `OCSPMON_SESSION_SECRET` as credentials: they live
> only in the environment (never commit them, they are never logged). Rotate
> them if ever exposed (new secret in authentik; a fresh `openssl rand -hex 32`
> session secret — which signs out all existing sessions).

## API tokens (non-interactive access)

Session cookies are great for a browser but awkward for a cron job or a CI
pipeline. For those, the API also accepts a **scoped bearer token**, validated
by the same auth gate as an **alternative** to a session:

```
Authorization: Bearer <token>
```

> **Behind an edge SSO / forward-auth proxy?** A proxy that gates every route
> (e.g. an authentik outpost) will bounce token-bearing requests to the login
> page before they reach this gate. To let machines through while keeping the
> browser UI behind SSO, exempt the machine paths at the edge — see
> **[docs/deploy/edge-auth.md](deploy/edge-auth.md)**.

### Scopes

| Scope | Allows |
| --- | --- |
| `read` | Every `GET` endpoint, including the report endpoints. Any mutating method (`POST`/`PUT`/`DELETE`) is refused with **403**. |
| `readwrite` | Full access, the same as a signed-in user. |

### How tokens are stored and checked

- Tokens are stored **only as argon2id hashes** (the same passlib context used
  for local passwords). The plaintext is shown once at creation and is **never
  stored or logged**.
- A presented token is compared against the active tokens with passlib's
  **constant-time** verify.
- **Fail closed:** with no token configured, token auth is inert — any bearer
  value is rejected. An invalid or revoked token is **401**. A bearer header is
  always treated as a token-auth attempt: it must validate, and never silently
  falls through to the session gate.
- The `X-Requested-With` CSRF header is **not** required for bearer-authenticated
  requests (it defends cookie auth, which browsers send automatically; the
  `Authorization` header is not). Rate limiting still applies.

### Seeding tokens from the environment

Set either or both (treat them as secrets — e.g. `openssl rand -hex 32`):

```ini
OCSPMON_API_TOKEN=<read-write token>
OCSPMON_API_TOKEN_READONLY=<read-only token>
```

The environment is the source of truth for these two **bootstrap** tokens:
rotating a value replaces the stored hash on the next start, and unsetting a
variable retires (deactivates) its token. To revoke a bootstrap token, unset it
and recreate the container.

### Managing tokens at runtime (admin only)

A signed-in **admin** can mint and revoke additional tokens. These endpoints
require an admin *session* — a bearer token can never manage tokens:

```bash
# Create (the plaintext token is returned ONCE — store it now):
curl -X POST https://host/api/auth/tokens \
  -H "X-Requested-With: XMLHttpRequest" -H "Content-Type: application/json" \
  --cookie "$SESSION" -d '{"name":"ci-pipeline","scope":"read"}'

# List (metadata only; the secret is never returned):
curl --cookie "$SESSION" https://host/api/auth/tokens

# Revoke:
curl -X DELETE https://host/api/auth/tokens/3 \
  -H "X-Requested-With: XMLHttpRequest" --cookie "$SESSION"
```

A revoked token stops working immediately (next request is `401`).

#### From the dashboard (admin only)

The same create/list/revoke operations are available in the web UI. An admin
sees an **API tokens** button in the header toolbar (hidden for viewers and in
open mode); it opens a panel that lists existing tokens (metadata only — the
secret is never shown for a token that already exists), creates a token from a
name and scope, and revokes tokens. When a token is created its plaintext is
shown **once**, with a copy button and a reminder to store it now — it is never
displayed again. The panel calls the same admin-gated endpoints, so a viewer who
reaches it anyway is still refused server-side.

## Configuration reference

| Variable | Default | Purpose |
| --- | --- | --- |
| `OCSPMON_ALLOW_OPEN_MODE` | `false` | Opt in to running with **no** auth (unsafe). |
| `OCSPMON_SESSION_SECRET` | *(none)* | Signs the session cookie. Set a stable value in production. |
| `OCSPMON_SESSION_TTL_SECONDS` | `28800` | Session lifetime (8h). |
| `OCSPMON_SESSION_COOKIE_SECURE` | `true` | Send the cookie only over HTTPS. Set `false` only for local http testing. |
| `OCSPMON_SESSION_COOKIE_NAME` | `ocspmon_session` | Session cookie name. |
| `OCSPMON_BOOTSTRAP_ADMIN_USERNAME` | `admin` | Break-glass admin username. |
| `OCSPMON_BOOTSTRAP_ADMIN_PASSWORD` | *(none)* | Set to create/reset the break-glass admin at startup. |
| `OCSPMON_LOCAL_LOGIN_ENABLED` | `true` | Show the local username/password form. |
| `OCSPMON_OIDC_ISSUER` | *(none)* | OIDC issuer URL (authentik application endpoint). |
| `OCSPMON_OIDC_CLIENT_ID` | *(none)* | OIDC client id. |
| `OCSPMON_OIDC_CLIENT_SECRET` | *(none)* | OIDC client secret. |
| `OCSPMON_OIDC_SCOPES` | `openid email profile` | Requested scopes. |
| `OCSPMON_OIDC_GROUP_CLAIM` | `groups` | Claim listing the user's groups. |
| `OCSPMON_OIDC_ALLOWED_GROUPS` | *(empty = all)* | Comma-separated groups allowed to sign in via SSO. |
| `OCSPMON_OIDC_ADMIN_GROUPS` | *(empty = none)* | Comma-separated groups whose members get the **admin** role; everyone else is a read-only **viewer** (fail-closed). |
| `OCSPMON_PUBLIC_BASE_URL` | *(derived)* | External origin for building the OIDC redirect URI. |
| `OCSPMON_API_TOKEN` | *(none)* | Seed a **read-write** bootstrap API token. Stored hashed; empty disables it. |
| `OCSPMON_API_TOKEN_READONLY` | *(none)* | Seed a **read-only** bootstrap API token (GET + reports). Stored hashed; empty disables it. |

## Audit trail

Security-relevant actions are recorded in the `audit_events` table and exposed,
newest-first, through the admin-only `GET /api/audit` feed (and, for a single
responder, `GET /api/responders/{id}/audit`). Recorded events:

| Event | Context (`detail`) | Notes |
| --- | --- | --- |
| `login_success` / `login_failure` | `local:<username>` or `oidc:<sub>` | Both local login and OIDC. The subject is the local username or the stable OIDC `sub` claim (never email). A failed login records the **attempted username** if known — **never** the password. |
| `logout` | `<provider>:<subject>` | The signed-out user. |
| `token_created` / `token_revoked` | `#<id> <name>` | API token lifecycle, logged by **id and name only** — never the plaintext token or its hash. |
| `settings_changed` | changed key names | The **key names** only; the **value** of a setting is never recorded (webhook URL and SMTP credentials may be secret-bearing). |
| `created` / `enabled` / `disabled` / `updated` | — | Responder lifecycle (carry the responder id). |
| `deleted` | `#<id> <alias>` | Recorded with a NULL responder id so it survives the responder's `ON DELETE CASCADE`. |

Design rule: a secret, password, token plaintext or token hash is **never**
written to the trail. Events with no responder context (auth, token and settings
events, and `deleted`) use a NULL `responder_id`; the global feed left-joins the
responder alias, so those rows surface with a null alias.

## Endpoints

| Method | Path | Auth | Purpose |
| --- | --- | --- | --- |
| `GET` | `/login` | public | Login page (local form + SSO button). |
| `GET` | `/api/auth/config` | public | `{auth_required, local_login_enabled, oidc_enabled, oidc_login_url}`. |
| `POST` | `/api/auth/login` | public | Local login (JSON `{username, password}`; needs `X-Requested-With`). |
| `GET` | `/api/auth/oidc/login` | public | Begin the OIDC flow (redirects to the IdP). |
| `GET` | `/api/auth/oidc/callback` | public | OIDC redirect URI (validates state + nonce). |
| `GET` | `/api/auth/me` | required | The current user (`{…, is_admin, role}`; `role` is `admin` or `viewer`). |
| `POST` | `/api/auth/logout` | required | Clear the session. |
| `GET` | `/api/auth/tokens` | admin session | List API tokens (metadata only). |
| `POST` | `/api/auth/tokens` | admin session | Create a token (`{name, scope}`); returns the plaintext once. |
| `DELETE` | `/api/auth/tokens/{id}` | admin session | Revoke a token. |
| `GET` | `/api/audit` | admin session | Global audit feed (see **Audit trail**). |

Any other API route also accepts a valid `Authorization: Bearer <token>` in
place of a session (subject to the token's scope).

## Dependencies & security pinning

- `authlib>=1.8.0,<2.0.0` — the OIDC client. The floor is **above** the fix for
  **CVE-2024-37568** (JWS `alg` confusion / OIDC ID-token forgery); the whole
  range excludes every affected version.
- `passlib[argon2]>=1.7.4,<2.0.0` — argon2id password hashing.
- `itsdangerous>=2.2.0,<3.0.0` — session-cookie signing (a Flask dependency,
  pinned to the current fixed line).
