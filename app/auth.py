"""OIDC SSO + local login for OCSP Monitor.

Adapted from the reference implementation in ``jgoodloe/ocspcrltesting``
(``backend/app``: ``api/auth.py``, ``authz.py``, ``provisioning.py``,
``security.py`` and ``docs/AUTH.md``), reworked for THIS app's stack and model:

  * Single-process **Flask + SQLite**, not FastAPI/async/Postgres.
  * **Two roles, built on the users table's ``is_admin`` flag**: an ``admin``
    has full read/write access; a ``viewer`` (any authenticated non-admin) may
    only read. Enforcement is by HTTP method in the ``before_request`` gate —
    safe methods (GET/HEAD/OPTIONS) for everyone, mutating methods for admins.
    ``OCSPMON_OIDC_ALLOWED_GROUPS`` still restricts who may sign in via the IdP;
    ``OCSPMON_OIDC_ADMIN_GROUPS`` maps IdP groups to the admin role (fail
    closed: an unmapped user gets least privilege, i.e. viewer).

Behaviours preserved from the reference:

  * OIDC (authlib's OpenID Connect client) against a standard issuer (authentik).
    Users are identified by the stable ``sub`` claim, **never** by email.
  * A local username/password fallback (argon2id via passlib) so the app is
    usable without an IdP; a break-glass admin is provisioned from env.
  * **Fail closed**: if no auth is configured the app refuses to start unless
    ``OCSPMON_ALLOW_OPEN_MODE=true`` is set — it never silently runs open on a
    network.
  * Config purely from environment variables, prefixed ``OCSPMON_``. Secrets
    live only in the environment and are never logged.
  * The OIDC flow uses ``state`` + ``nonce`` validation (handled by authlib),
    a secure/httponly/SameSite=Lax signed session cookie, and derives its
    callback URL from ``OCSPMON_PUBLIC_BASE_URL`` or the forwarded host headers,
    so it is correct behind an HTTPS reverse proxy under a subpath.

authlib is pinned ``>=1.8.0`` in requirements.txt, which is above the fix for
CVE-2024-37568 (JWS algorithm-confusion / OIDC ID-token forgery).
"""
from __future__ import annotations

import logging
import os
import secrets
import time
from contextlib import closing
from datetime import datetime, timezone

from flask import (
    abort, current_app, g, jsonify, redirect, render_template, request,
    session as flask_session, url_for,
)
from itsdangerous import BadSignature
from passlib.context import CryptContext

log = logging.getLogger("ocsp-monitor.auth")

# argon2id for local passwords (matches the reference's passlib context).
_pwd = CryptContext(schemes=["argon2"], deprecated="auto")

# DB accessors injected by init_app() so this module stays decoupled from app.py.
_get_db = None
_raw_db = None
_now_iso = None
_add_audit = None

# Per-process ephemeral session key, used only when auth is on but no stable
# OCSPMON_SESSION_SECRET was provided (sessions then don't survive a restart).
_EPHEMERAL_KEY = None


# --------------------------------------------------------------------------- #
# Configuration (env, OCSPMON_ prefix). Read live so tests can re-import with
# different environments without any global cache to clear.
# --------------------------------------------------------------------------- #
def _env(name, default=""):
    return os.environ.get(name, default)


def _env_bool(name, default):
    return _env(name, str(default)).strip().lower() in ("1", "true", "yes", "on")


def _url_prefix():
    return _env("URL_PREFIX", "").rstrip("/")


def session_secret():
    return _env("OCSPMON_SESSION_SECRET")


def session_ttl_seconds():
    try:
        return max(300, int(_env("OCSPMON_SESSION_TTL_SECONDS", str(8 * 3600))))
    except ValueError:
        return 8 * 3600


def session_cookie_name():
    return _env("OCSPMON_SESSION_COOKIE_NAME", "ocspmon_session")


def session_cookie_secure():
    return _env_bool("OCSPMON_SESSION_COOKIE_SECURE", True)


def bootstrap_admin_username():
    return _env("OCSPMON_BOOTSTRAP_ADMIN_USERNAME", "admin").strip() or "admin"


def bootstrap_admin_password():
    return _env("OCSPMON_BOOTSTRAP_ADMIN_PASSWORD")


def local_login_enabled():
    return _env_bool("OCSPMON_LOCAL_LOGIN_ENABLED", True)


def api_token_bootstrap():
    """Read-write bootstrap API token (plaintext) seeded from the environment."""
    return _env("OCSPMON_API_TOKEN")


def api_token_bootstrap_readonly():
    """Read-only bootstrap API token (plaintext) seeded from the environment."""
    return _env("OCSPMON_API_TOKEN_READONLY")


def allow_open_mode():
    return _env_bool("OCSPMON_ALLOW_OPEN_MODE", False)


def metrics_token():
    """Dedicated bearer token for the Prometheus ``/metrics`` endpoint.

    Independent of the user-auth layer so a scraper can be granted metrics
    access without a session. Read live (no cache) like the rest of config."""
    return _env("OCSPMON_METRICS_TOKEN").strip()


def oidc_issuer():
    return _env("OCSPMON_OIDC_ISSUER").strip()


def oidc_client_id():
    return _env("OCSPMON_OIDC_CLIENT_ID").strip()


def oidc_client_secret():
    return _env("OCSPMON_OIDC_CLIENT_SECRET")


def oidc_scopes():
    return _env("OCSPMON_OIDC_SCOPES", "openid email profile")


def oidc_group_claim():
    return _env("OCSPMON_OIDC_GROUP_CLAIM", "groups")


def oidc_allowed_groups():
    return [g.strip() for g in _env("OCSPMON_OIDC_ALLOWED_GROUPS", "").split(",") if g.strip()]


def oidc_admin_groups():
    """Groups whose members are provisioned as ``admin``. Everyone else who is
    allowed to sign in becomes a read-only ``viewer`` (fail-closed: an unmapped
    user gets least privilege). Empty (the default) => no OIDC user is an admin;
    the break-glass local admin is then the only admin."""
    return [g.strip() for g in _env("OCSPMON_OIDC_ADMIN_GROUPS", "").split(",") if g.strip()]


def public_base_url():
    return _env("OCSPMON_PUBLIC_BASE_URL").rstrip("/")


def oidc_enabled():
    """OIDC is on only when all three core values are set (the reference's
    whole ``oidc_enabled`` rule — issuer alone gives you local login only)."""
    return bool(oidc_issuer() and oidc_client_id() and oidc_client_secret())


def auth_active():
    """True when authentication is enforced: on whenever any mechanism is
    configured. Otherwise the app runs 'open' (and only boots if the operator
    explicitly opted in)."""
    return bool(session_secret() or bootstrap_admin_password() or oidc_enabled())


# --------------------------------------------------------------------------- #
# Passwords (argon2id)
# --------------------------------------------------------------------------- #
def hash_password(password):
    return _pwd.hash(password)


def verify_password(password, password_hash):
    if not password_hash:
        return False
    try:
        return _pwd.verify(password, password_hash)
    except Exception:
        return False


# --------------------------------------------------------------------------- #
# Users table
# --------------------------------------------------------------------------- #
USERS_SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    provider      TEXT NOT NULL,              -- 'local' | 'oidc'
    subject       TEXT NOT NULL,              -- local username, or OIDC 'sub'
    email         TEXT,
    display_name  TEXT,
    password_hash TEXT,                        -- local accounts only
    is_admin      INTEGER NOT NULL DEFAULT 0,
    is_active     INTEGER NOT NULL DEFAULT 1,
    created_at    TEXT NOT NULL,
    last_login_at TEXT,
    UNIQUE(provider, subject)
);
"""


def _get_user(db, provider, subject):
    return db.execute(
        "SELECT * FROM users WHERE provider=? AND subject=?", (provider, subject)
    ).fetchone()


def _get_user_by_id(db, uid):
    return db.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()


def _touch_last_login(db, uid):
    db.execute("UPDATE users SET last_login_at=? WHERE id=?", (_now_iso(), uid))
    db.commit()


def get_or_create_oidc_user(db, subject, email, display_name, is_admin=False):
    """Match on the OIDC ``sub`` (never email), provisioning on first login.
    Email/name are display-only and refreshed each login (they can change).

    ``is_admin`` is derived from the IdP group claim on every login and
    re-synced here, so a user's role always reflects their current group
    membership (promotion *and* demotion propagate at next sign-in)."""
    admin_flag = 1 if is_admin else 0
    row = _get_user(db, "oidc", subject)
    if row is None:
        db.execute(
            "INSERT INTO users (provider, subject, email, display_name, is_admin, is_active, created_at) "
            "VALUES ('oidc', ?, ?, ?, ?, 1, ?)",
            (subject, email, display_name or email or subject, admin_flag, _now_iso()),
        )
        db.commit()
        row = _get_user(db, "oidc", subject)
        log.info("provisioned OIDC user sub=%s role=%s", subject, "admin" if is_admin else "viewer")
    else:
        db.execute(
            "UPDATE users SET email=COALESCE(?, email), display_name=COALESCE(?, display_name), is_admin=? WHERE id=?",
            (email, display_name, admin_flag, row["id"]),
        )
        db.commit()
    _touch_last_login(db, row["id"])
    return row["id"]


def ensure_bootstrap_admin(db):
    """Create (or refresh the password of) the break-glass local admin when
    ``OCSPMON_BOOTSTRAP_ADMIN_PASSWORD`` is set. Never demotes an existing one."""
    pw = bootstrap_admin_password()
    if not pw:
        return
    username = bootstrap_admin_username()
    row = _get_user(db, "local", username)
    if row is None:
        db.execute(
            "INSERT INTO users (provider, subject, display_name, password_hash, is_admin, is_active, created_at) "
            "VALUES ('local', ?, ?, ?, 1, 1, ?)",
            (username, username, hash_password(pw), _now_iso()),
        )
        log.info("provisioned break-glass admin '%s'", username)
    else:
        db.execute(
            "UPDATE users SET password_hash=?, is_admin=1, is_active=1 WHERE id=?",
            (hash_password(pw), row["id"]),
        )
    db.commit()


# --------------------------------------------------------------------------- #
# API tokens (scoped, hashed) — non-interactive access for cron/CI.
#
# Tokens authenticate via `Authorization: Bearer <token>` as an ALTERNATIVE to a
# session. They are stored ONLY as argon2id hashes (reusing the password context)
# and compared with passlib's constant-time verify; the plaintext is shown once
# at creation and never stored or logged. Two scopes:
#
#   * 'read'      — GET endpoints and reports only; 403 on any mutating method.
#   * 'readwrite' — full access (same as a session), still CSRF/rate-limited.
#
# Fail closed: with no active token, a presented bearer token simply never
# matches (401); without a bearer header, token auth is inert and the usual
# session gate applies.
# --------------------------------------------------------------------------- #
SCOPE_READ = "read"
SCOPE_READWRITE = "readwrite"
_SCOPES = (SCOPE_READ, SCOPE_READWRITE)

# Stable names for the env-seeded bootstrap tokens so re-seeding updates in place.
_BOOTSTRAP_RW_NAME = "bootstrap"
_BOOTSTRAP_RO_NAME = "bootstrap-readonly"

API_TOKENS_SCHEMA = """
CREATE TABLE IF NOT EXISTS api_tokens (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    name         TEXT NOT NULL UNIQUE,
    token_hash   TEXT NOT NULL,              -- argon2id hash; never the plaintext
    scope        TEXT NOT NULL,              -- 'read' | 'readwrite'
    is_active    INTEGER NOT NULL DEFAULT 1,
    created_at   TEXT NOT NULL,
    last_used_at TEXT
);
"""


def _normalize_scope(scope):
    scope = (scope or "").strip().lower()
    return scope if scope in _SCOPES else None


def ensure_bootstrap_tokens(db):
    """Seed/refresh the env-provided bootstrap tokens. The environment is the
    source of truth for these rows: a rotated value updates the stored hash and
    reactivates the row, so they always reflect the current env. To retire a
    bootstrap token, unset its variable (then it is deactivated on next start).
    DB-created tokens are never touched here, so their revocation sticks."""
    specs = [
        (_BOOTSTRAP_RW_NAME, SCOPE_READWRITE, api_token_bootstrap()),
        (_BOOTSTRAP_RO_NAME, SCOPE_READ, api_token_bootstrap_readonly()),
    ]
    for name, scope, secret in specs:
        row = db.execute("SELECT * FROM api_tokens WHERE name=?", (name,)).fetchone()
        secret = (secret or "").strip()
        if not secret:
            # Variable unset: deactivate any previously-seeded row (fail closed).
            if row is not None and row["is_active"]:
                db.execute("UPDATE api_tokens SET is_active=0 WHERE id=?", (row["id"],))
            continue
        if row is None:
            db.execute(
                "INSERT INTO api_tokens (name, token_hash, scope, is_active, created_at) "
                "VALUES (?, ?, ?, 1, ?)",
                (name, hash_password(secret), scope, _now_iso()),
            )
            log.info("seeded bootstrap API token '%s' (scope=%s)", name, scope)
        elif (not row["is_active"] or row["scope"] != scope
              or not verify_password(secret, row["token_hash"])):
            db.execute(
                "UPDATE api_tokens SET token_hash=?, scope=?, is_active=1 WHERE id=?",
                (hash_password(secret), scope, row["id"]),
            )
            log.info("refreshed bootstrap API token '%s' (scope=%s)", name, scope)
    db.commit()


def create_api_token(db, name, scope, *, token=None):
    """Create an active token row and return (id, plaintext). The plaintext is
    generated (or caller-supplied) here and returned to the caller ONCE; only its
    hash is persisted."""
    scope = _normalize_scope(scope) or SCOPE_READ
    token = token or ("ocspm_" + secrets.token_urlsafe(32))
    cur = db.execute(
        "INSERT INTO api_tokens (name, token_hash, scope, is_active, created_at) "
        "VALUES (?, ?, ?, 1, ?)",
        (name, hash_password(token), scope, _now_iso()),
    )
    db.commit()
    return cur.lastrowid, token


def revoke_api_token(db, token_id):
    """Deactivate a token by id. Returns True if a row was affected."""
    cur = db.execute("UPDATE api_tokens SET is_active=0 WHERE id=? AND is_active=1", (token_id,))
    db.commit()
    return cur.rowcount > 0


def _bearer_token():
    """The presented bearer credential, or None if no bearer header is sent."""
    header = request.headers.get("Authorization", "")
    scheme, _, value = header.partition(" ")
    if scheme.strip().lower() != "bearer":
        return None
    value = value.strip()
    return value or None


def authenticate_token():
    """Validate the presented bearer token against the active tokens and return
    its scope, or None if there is no valid token. Comparison is argon2id verify
    (constant-time per candidate). On success the row's last_used_at is touched.

    Returns None both when no bearer header is present and when the presented
    value matches no active token — the caller distinguishes those cases via
    ``_bearer_token()``."""
    token = _bearer_token()
    if not token:
        return None
    db = _get_db()
    rows = db.execute(
        "SELECT id, scope, token_hash FROM api_tokens WHERE is_active=1"
    ).fetchall()
    for row in rows:
        if verify_password(token, row["token_hash"]):
            db.execute("UPDATE api_tokens SET last_used_at=? WHERE id=?", (_now_iso(), row["id"]))
            db.commit()
            return row["scope"]
    return None


# --------------------------------------------------------------------------- #
# Session helpers (Flask's own signed cookie carries the user id)
# --------------------------------------------------------------------------- #
def _signing_key():
    s = session_secret()
    if s:
        return s
    global _EPHEMERAL_KEY
    if _EPHEMERAL_KEY is None:
        _EPHEMERAL_KEY = secrets.token_hex(32)
        if auth_active():
            log.warning(
                "OCSPMON_SESSION_SECRET is not set; using an ephemeral per-process "
                "session key. Sessions will not survive a restart. Set a stable "
                "OCSPMON_SESSION_SECRET (e.g. `openssl rand -hex 32`) in production."
            )
    return _EPHEMERAL_KEY


def current_user():
    """The authenticated user row (sqlite Row) from the session, or None."""
    uid = flask_session.get("uid")
    if not uid:
        return None
    db = _get_db()
    row = _get_user_by_id(db, uid)
    if row is None or not row["is_active"]:
        return None
    return row


# --------------------------------------------------------------------------- #
# Roles. Permissions are derived from the users table's ``is_admin`` flag: an
# admin has full read/write access, a viewer may only read. Fail closed — any
# authenticated user who is not an admin is a viewer (least privilege).
# --------------------------------------------------------------------------- #
ROLE_ADMIN = "admin"
ROLE_VIEWER = "viewer"


def role_for_user(row):
    """Map a user row to its role. None in, None out (no session)."""
    if row is None:
        return None
    return ROLE_ADMIN if row["is_admin"] else ROLE_VIEWER


def current_role():
    """The authenticated user's role, or None when unauthenticated."""
    return role_for_user(current_user())


def _login(db, uid):
    flask_session.clear()
    flask_session["uid"] = uid
    flask_session.permanent = True
    _touch_last_login(db, uid)


# --------------------------------------------------------------------------- #
# Tiny per-(ip, username) login throttle for the local form (OIDC is primary).
# --------------------------------------------------------------------------- #
_FAILURES = {}
_MAX_FAILURES = 5
_WINDOW = 300.0
# Bound the in-memory failure map so a flood of distinct (ip, username) keys
# can't grow it without limit (CWE-770). Once it exceeds this, drop every entry
# whose window has already expired; such entries no longer throttle anything.
_MAX_FAILURE_KEYS = 10_000


def _rate_key(username):
    return f"{request.remote_addr or '?'}:{username}"


def _prune_failures(now):
    for k in [k for k, (_, first) in _FAILURES.items() if (now - first) >= _WINDOW]:
        _FAILURES.pop(k, None)


def _rate_limited(key):
    count, first = _FAILURES.get(key, (0, 0.0))
    return count >= _MAX_FAILURES and (time.monotonic() - first) < _WINDOW


def _record_failure(key):
    now = time.monotonic()
    if len(_FAILURES) > _MAX_FAILURE_KEYS:
        _prune_failures(now)
    count, first = _FAILURES.get(key, (0, 0.0))
    if (now - first) >= _WINDOW:
        count, first = 0, now
    _FAILURES[key] = (count + 1, first or now)


def _clear_failures(key):
    _FAILURES.pop(key, None)


# --------------------------------------------------------------------------- #
# OIDC client + redirect URI
# --------------------------------------------------------------------------- #
def _oauth_client(app):
    """Lazily build (and cache on the app) the authlib OIDC client."""
    client = app.extensions.get("oidc_client")
    if client is not None:
        return client
    from authlib.integrations.flask_client import OAuth

    oauth = OAuth(app)
    oauth.register(
        name="oidc",
        client_id=oidc_client_id(),
        client_secret=oidc_client_secret(),
        server_metadata_url=oidc_issuer().rstrip("/") + "/.well-known/openid-configuration",
        client_kwargs={"scope": oidc_scopes()},
    )
    app.extensions["oidc_client"] = oauth.oidc
    return oauth.oidc


def _oidc_redirect_uri():
    """Absolute callback URL registered in the IdP. Prefer the configured public
    base URL; otherwise derive it from the (ProxyFix-applied) forwarded host, so
    it is correct behind an HTTPS reverse proxy and under a URL subpath."""
    base = public_base_url()
    if base:
        return base + (_url_prefix() or "") + "/api/auth/oidc/callback"
    return url_for("oidc_callback", _external=True)


# --------------------------------------------------------------------------- #
# Wiring
# --------------------------------------------------------------------------- #
# Paths reachable without a session (the login surfaces + health). Compared
# against request.path, which DispatcherMiddleware has already stripped of any
# URL_PREFIX, so these are prefix-less.
_PUBLIC_PATHS = {
    "/login",
    "/api/status",
    "/api/auth/config",
    "/api/auth/login",
    "/api/auth/logout",
    "/api/auth/oidc/login",
    "/api/auth/oidc/callback",
}

# Methods that never mutate state; a viewer may use them freely.
_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

# Non-safe-method requests that a viewer may nonetheless make, because the route
# is a read dressed as a POST (CSRF-hardening). Kept empty on purpose: the one
# POST-that-reads, ``/api/responders/<id>/kuma-url``, reveals a secret push
# token, so it stays admin-only under least privilege. Paths here are compared
# after DispatcherMiddleware has stripped URL_PREFIX (so they are prefix-less).
_VIEWER_WRITE_EXEMPT_PATHS = frozenset()


def _bearer_token():
    """Extract the presented bearer token from the Authorization header, or None.

    Only the ``Bearer`` scheme is accepted (case-insensitively on the scheme)."""
    header = request.headers.get("Authorization", "")
    scheme, _, value = header.partition(" ")
    if scheme.lower() != "bearer":
        return None
    value = value.strip()
    return value or None


def _metrics_denied():
    """401 for an unauthorized ``/metrics`` request (plain text, not JSON: the
    scraper speaks the exposition format, and this advertises how to authenticate)."""
    return (
        "Unauthorized\n", 401,
        {"WWW-Authenticate": 'Bearer realm="metrics"',
         "Content-Type": "text/plain; charset=utf-8"},
    )


def metrics_access_allowed():
    """Fail-closed access decision for the ``/metrics`` endpoint, independent of
    the session-auth layer.

      * If ``OCSPMON_METRICS_TOKEN`` is set, a matching ``Authorization: Bearer``
        token is required (constant-time compare) — in every mode.
      * If no token is set, metrics are public ONLY when the app runs in open
        mode (no user auth configured); otherwise access is denied.

    Returns True when the request may proceed to the metrics route."""
    token = metrics_token()
    if token:
        presented = _bearer_token()
        return presented is not None and secrets.compare_digest(presented, token)
    # No dedicated token configured: public only in open mode, else fail closed.
    return not auth_active()


def _audit(event, detail=None):
    """Record a security audit event with no responder context (NULL
    responder_id) via the injected ``add_audit`` helper, then commit.

    `detail` is optional non-secret context (a subject or token id/name) and
    MUST NEVER carry a password, token plaintext or hash. Best-effort: an audit
    failure must never break authentication."""
    if _add_audit is None:
        return
    try:
        db = _get_db()
        _add_audit(db, None, event, detail=detail)
        db.commit()
    except Exception:  # pragma: no cover - audit must never break auth
        log.exception("failed to record audit event %r", event)


def init_app(app, *, get_db, raw_db, now_iso, add_audit=None):
    """Install authentication on the Flask app. Called once at import time.

    Raises RuntimeError (fail closed) if no auth is configured and the operator
    has not explicitly opted into open mode.
    """
    global _get_db, _raw_db, _now_iso, _add_audit
    _get_db, _raw_db, _now_iso = get_db, raw_db, now_iso
    _add_audit = add_audit

    if not auth_active():
        if not allow_open_mode():
            raise RuntimeError(
                "Refusing to start: no authentication is configured, which would "
                "leave the OCSP Monitor API and UI open to anyone who can reach the "
                "port. Configure authentication (set OCSPMON_SESSION_SECRET and "
                "OCSPMON_BOOTSTRAP_ADMIN_PASSWORD, and/or enable OIDC via "
                "OCSPMON_OIDC_ISSUER/_CLIENT_ID/_CLIENT_SECRET), or — for an "
                "isolated single-user/dev box only — set OCSPMON_ALLOW_OPEN_MODE=true."
            )
        log.warning(
            "OPEN MODE: no authentication is configured; every request has full "
            "access. Unsafe on any shared or network-reachable host. Configure "
            "OCSPMON_SESSION_SECRET + OCSPMON_BOOTSTRAP_ADMIN_PASSWORD (or OIDC) "
            "to enable authentication."
        )

    # Signed, httponly session cookie. SameSite=Lax so the top-level GET redirect
    # back from the IdP still carries it (the OIDC state/nonce live here too).
    app.secret_key = _signing_key()
    app.config.update(
        SESSION_COOKIE_NAME=session_cookie_name(),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SECURE=session_cookie_secure(),
        SESSION_COOKIE_SAMESITE="Lax",
        PERMANENT_SESSION_LIFETIME=session_ttl_seconds(),
    )

    with closing(raw_db()) as db:
        db.executescript(USERS_SCHEMA)
        db.executescript(API_TOKENS_SCHEMA)
        db.commit()
        ensure_bootstrap_admin(db)
        ensure_bootstrap_tokens(db)

    _register_routes(app)
    log.info(
        "auth: %s (local_login=%s, oidc=%s)",
        "enforced" if auth_active() else "OPEN MODE",
        local_login_enabled(), oidc_enabled(),
    )


def _register_routes(app):
    # ---- enforcement -------------------------------------------------------
    @app.before_request
    def _require_auth():
        # /metrics has its own fail-closed gate (a dedicated scraper token),
        # evaluated before the user-auth logic so it works in open mode too and
        # never rides on the session-auth layer. It is deliberately NOT in
        # _PUBLIC_PATHS, which would leak metrics unconditionally.
        if request.path == "/metrics":
            return None if metrics_access_allowed() else _metrics_denied()
        if not auth_active():
            return None  # open mode: anonymous full access (opt-in only)
        path = request.path
        if path in _PUBLIC_PATHS or path.startswith("/static/"):
            return None
        # API bearer token, as an ALTERNATIVE to a session. A bearer header is
        # treated as a token-auth attempt: it must validate or the request is
        # rejected (401) — it never silently falls through to the session gate.
        if _bearer_token() is not None:
            scope = authenticate_token()
            if scope is None:
                return jsonify({"message": "Invalid or revoked API token."}), 401
            g.api_scope = scope
            # A read-only token may not use mutating methods.
            if request.method in ("POST", "PUT", "DELETE", "PATCH") and scope != SCOPE_READWRITE:
                return jsonify({"message": "This API token is read-only."}), 403
            return None
        # Otherwise require a session user.
        user = current_user()
        if user is None:
            if path.startswith("/api/"):
                return jsonify({"message": "Authentication required."}), 401
            return redirect((_url_prefix() or "") + "/login")
        # Authenticated. Enforce the role: a viewer (non-admin) may only read.
        # Any mutating method (POST/PUT/PATCH/DELETE) is forbidden unless the
        # route is an explicit read-only exception. Fail closed — non-admin is a
        # viewer regardless of provider.
        if (
            request.method not in _SAFE_METHODS
            and path not in _VIEWER_WRITE_EXEMPT_PATHS
            and not user["is_admin"]
        ):
            log.info(
                "viewer %s:%s denied %s %s (admin required)",
                user["provider"], user["subject"], request.method, path,
            )
            return jsonify({
                "message": "Forbidden: your account is read-only (viewer). "
                           "This action requires the admin role.",
            }), 403
        return None

    # ---- login page --------------------------------------------------------
    @app.route("/login")
    def login_page():
        if auth_active() and current_user() is not None:
            return redirect((_url_prefix() or "") + "/")
        resp = app.make_response(render_template(
            "login.html",
            local_login_enabled=local_login_enabled(),
            oidc_enabled=oidc_enabled(),
            url_prefix=_url_prefix() or "",
        ))
        resp.headers["Cache-Control"] = "no-store, max-age=0"
        return resp

    # ---- config / me / logout ---------------------------------------------
    @app.route("/api/auth/config")
    def auth_config():
        return jsonify({
            "auth_required": auth_active(),
            "local_login_enabled": local_login_enabled(),
            "oidc_enabled": oidc_enabled(),
            "oidc_login_url": ((_url_prefix() or "") + "/api/auth/oidc/login") if oidc_enabled() else None,
        })

    @app.route("/api/auth/me")
    def auth_me():
        u = current_user()
        if u is None:
            return jsonify({"message": "Not authenticated."}), 401
        return jsonify({
            "id": u["id"], "provider": u["provider"], "subject": u["subject"],
            "email": u["email"], "display_name": u["display_name"],
            "is_admin": bool(u["is_admin"]), "role": role_for_user(u),
        })

    @app.route("/api/auth/logout", methods=["POST"])
    def auth_logout():
        # Capture the subject before clearing the session so the audit event can
        # attribute the logout (provider:subject — never any secret).
        u = current_user()
        subject = f"{u['provider']}:{u['subject']}" if u is not None else None
        flask_session.clear()
        if u is not None:
            _audit("logout", detail=subject)
        return ("", 204)

    # ---- API token management (admin session only) ------------------------
    # These are deliberately gated on an admin *session*, not a token, so a
    # leaked token can never mint or inspect other tokens (current_user() is
    # None for a bearer-authenticated request).
    def _require_admin_session():
        u = current_user()
        if u is None:
            return jsonify({"message": "Authentication required."}), 401
        if not u["is_admin"]:
            return jsonify({"message": "Administrator privileges required."}), 403
        return None

    def _token_public(row):
        return {
            "id": row["id"],
            "name": row["name"],
            "scope": row["scope"],
            "is_active": bool(row["is_active"]),
            "created_at": row["created_at"],
            "last_used_at": row["last_used_at"],
        }

    @app.route("/api/auth/tokens", methods=["GET"])
    def list_tokens():
        denied = _require_admin_session()
        if denied:
            return denied
        db = _get_db()
        rows = db.execute(
            "SELECT * FROM api_tokens ORDER BY id"
        ).fetchall()
        return jsonify({"tokens": [_token_public(r) for r in rows]})

    @app.route("/api/auth/tokens", methods=["POST"])
    def create_token():
        denied = _require_admin_session()
        if denied:
            return denied
        data = request.get_json(silent=True) or {}
        name = (data.get("name") or "").strip()
        if not name:
            return jsonify({"message": "A token name is required."}), 400
        scope = _normalize_scope(data.get("scope"))
        if scope is None:
            return jsonify({"message": "scope must be 'read' or 'readwrite'."}), 400
        db = _get_db()
        if db.execute("SELECT 1 FROM api_tokens WHERE name=?", (name,)).fetchone():
            return jsonify({"message": "A token with that name already exists."}), 409
        token_id, plaintext = create_api_token(db, name, scope)
        # token_id is the integer DB row id; coerce it explicitly so no string
        # from the create call's return tuple can reach the audit log. The
        # plaintext secret is returned exactly once below and is never logged.
        row_id = int(token_id)
        log.info("created API token id=%d name=%r scope=%s", row_id, name, scope)
        # Audit the creation by id + name + scope only; the plaintext secret
        # (returned once below) and its hash are NEVER recorded.
        _audit("token_created", detail=f"#{row_id} {name} scope={scope}")
        return jsonify({"id": row_id, "name": name, "scope": scope, "token": plaintext}), 201

    @app.route("/api/auth/tokens/<int:token_id>", methods=["DELETE"])
    def delete_token(token_id):
        denied = _require_admin_session()
        if denied:
            return denied
        db = _get_db()
        # Read the name before revoking so the audit can name the token (id +
        # name only — never the token value or its hash).
        row = db.execute("SELECT name FROM api_tokens WHERE id=?", (token_id,)).fetchone()
        if not revoke_api_token(db, token_id):
            return jsonify({"message": "No such active token."}), 404
        log.info("revoked API token id=%s", token_id)
        detail = f"#{int(token_id)} {row['name']}" if row else f"#{int(token_id)}"
        _audit("token_revoked", detail=detail)
        return ("", 204)

    # ---- local username/password ------------------------------------------
    @app.route("/api/auth/login", methods=["POST"])
    def local_login():
        if not local_login_enabled():
            return jsonify({"message": "Local login is disabled."}), 403
        data = request.get_json(silent=True) or {}
        username = (data.get("username") or "").strip()
        password = data.get("password") or ""
        key = _rate_key(username)
        if _rate_limited(key):
            return jsonify({"message": "Too many login attempts; try again later."}), 429
        db = _get_db()
        row = _get_user(db, "local", username)
        if row is None or not row["is_active"] or not verify_password(password, row["password_hash"]):
            _record_failure(key)
            log.info("local login failed for %r", username)
            # Record the attempted username only; the password is NEVER recorded.
            _audit("login_failure", detail=f"local:{username}")
            return jsonify({"message": "Invalid username or password."}), 401
        _clear_failures(key)
        _login(db, row["id"])
        _audit("login_success", detail=f"local:{username}")
        return jsonify({"id": row["id"], "subject": username, "provider": "local"})

    # ---- OIDC --------------------------------------------------------------
    @app.route("/api/auth/oidc/login")
    def oidc_login():
        if not oidc_enabled():
            abort(404)
        client = _oauth_client(app)
        # authlib stores the state + nonce in the (signed) session and validates
        # both on callback — CSRF (state) and ID-token replay (nonce).
        return client.authorize_redirect(_oidc_redirect_uri())

    @app.route("/api/auth/oidc/callback", endpoint="oidc_callback")
    def oidc_callback():
        if not oidc_enabled():
            abort(404)
        client = _oauth_client(app)
        try:
            token = client.authorize_access_token()  # validates state + nonce
        except Exception as exc:  # pragma: no cover - network/validation path
            log.warning("OIDC token exchange failed: %s", exc)
            _audit("login_failure", detail="oidc")
            return jsonify({"message": "OIDC authentication failed."}), 401
        claims = token.get("userinfo") or {}
        if not claims:
            try:
                claims = client.userinfo(token=token)
            except Exception:  # pragma: no cover
                claims = {}
        sub = claims.get("sub")
        if not sub:
            _audit("login_failure", detail="oidc")
            return jsonify({"message": "OIDC response missing subject."}), 401

        groups = claims.get(oidc_group_claim()) or []
        if isinstance(groups, str):
            groups = [groups]
        groups = [str(g) for g in groups]
        allowed = oidc_allowed_groups()
        if allowed and not (set(groups) & set(allowed)):
            log.info("OIDC user sub=%s rejected: not in an allowed group", sub)
            # Identify by the stable sub claim (never email); no secret recorded.
            _audit("login_failure", detail=f"oidc:{sub}")
            return jsonify({"message": "Your account is not permitted to access this app."}), 403

        # Derive the role from the same group claim. Admin only when the user is
        # in a configured admin group; otherwise viewer. Fail closed: with no
        # admin group configured (or no match), the user gets least privilege.
        admin_groups = oidc_admin_groups()
        is_admin = bool(admin_groups) and bool(set(groups) & set(admin_groups))

        db = _get_db()
        uid = get_or_create_oidc_user(
            db, str(sub), claims.get("email"), claims.get("name"), is_admin=is_admin
        )
        _login(db, uid)
        # Identify by the stable sub claim (never email); no secret recorded.
        _audit("login_success", detail=f"oidc:{sub}")
        return redirect((_url_prefix() or "") + "/")
