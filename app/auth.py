"""OIDC SSO + local login for OCSP Monitor.

Adapted from the reference implementation in ``jgoodloe/ocspcrltesting``
(``backend/app``: ``api/auth.py``, ``authz.py``, ``provisioning.py``,
``security.py`` and ``docs/AUTH.md``), reworked for THIS app's stack and model:

  * Single-process **Flask + SQLite**, not FastAPI/async/Postgres.
  * **Two roles** — 'admin' (full access) and 'viewer' (read-only), enforced
    server-side: a viewer's state-changing requests are refused with 403. An
    optional ``OCSPMON_OIDC_ALLOWED_GROUPS`` restricts who may sign in via the
    IdP, and ``OCSPMON_OIDC_ADMIN_GROUPS`` maps IdP group membership to the
    admin role (fail-closed: everyone else is a viewer).
  * **Read-only API tokens** (``ocspm_<id>_<secret>``) for non-interactive
    clients: only the argon2id hash of the secret is stored, the plaintext is
    shown exactly once at creation, and any mutating method is refused.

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


def allow_open_mode():
    return _env_bool("OCSPMON_ALLOW_OPEN_MODE", False)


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
    return [x.strip() for x in _env("OCSPMON_OIDC_ALLOWED_GROUPS", "").split(",") if x.strip()]


def oidc_admin_groups():
    """Optional: OIDC group(s) whose members are provisioned as *admins*. A user
    in none of these groups becomes a read-only *viewer* (fail-closed). When this
    is empty the admin/viewer role of OIDC users is not driven by the IdP:
    existing users keep their stored role and newly provisioned ones default to
    viewer."""
    return [x.strip() for x in _env("OCSPMON_OIDC_ADMIN_GROUPS", "").split(",") if x.strip()]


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
    -- RBAC role: 'admin' (full access) or 'viewer' (read-only). New rows default
    -- to the fail-closed 'viewer'; callers set 'admin' explicitly (break-glass
    -- admin, or an OIDC admin-group member). is_admin is kept in sync for the API.
    role          TEXT NOT NULL DEFAULT 'viewer',
    is_active     INTEGER NOT NULL DEFAULT 1,
    created_at    TEXT NOT NULL,
    last_login_at TEXT,
    UNIQUE(provider, subject)
);

-- Read-only API tokens. Only the argon2 hash of the secret is stored; the
-- plaintext is shown exactly once at creation and never recoverable. The token
-- id is carried in the plaintext (ocspm_<id>_<secret>) so a presented token is
-- looked up directly and verified against its own hash.
CREATE TABLE IF NOT EXISTS api_tokens (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    name         TEXT NOT NULL,
    token_hash   TEXT NOT NULL,           -- argon2id of the secret portion
    created_at   TEXT NOT NULL,
    last_used_at TEXT,
    revoked_at   TEXT
);
"""


def _migrate(db):
    """Additive migrations for databases created before these columns existed
    (CREATE TABLE IF NOT EXISTS won't alter an existing table).

    RBAC: users gained a viewer/admin role. On a pre-existing DB every account
    predates roles and had full access, so backfill them all to 'admin' to
    preserve current behavior. New rows default to the fail-closed 'viewer';
    this one-time backfill runs only when the column is first added."""
    have = {r["name"] for r in db.execute("PRAGMA table_info(users)").fetchall()}
    if have and "role" not in have:
        db.execute("ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'viewer'")
        db.execute("UPDATE users SET role='admin'")


def _get_user(db, provider, subject):
    return db.execute(
        "SELECT * FROM users WHERE provider=? AND subject=?", (provider, subject)
    ).fetchone()


def _get_user_by_id(db, uid):
    return db.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()


def _touch_last_login(db, uid):
    db.execute("UPDATE users SET last_login_at=? WHERE id=?", (_now_iso(), uid))
    db.commit()


def get_or_create_oidc_user(db, subject, email, display_name, role=None):
    """Match on the OIDC ``sub`` (never email), provisioning on first login.
    Email/name are display-only and refreshed each login (they can change).

    ``role`` is 'admin'/'viewer' when the IdP drives roles (see
    ``_oidc_role_for``), or None to leave the role unmanaged. A newly
    provisioned user with no managed role falls back to the fail-closed
    'viewer'."""
    row = _get_user(db, "oidc", subject)
    if row is None:
        new_role = role or "viewer"
        db.execute(
            "INSERT INTO users (provider, subject, email, display_name, role, "
            "is_admin, is_active, created_at) "
            "VALUES ('oidc', ?, ?, ?, ?, ?, 1, ?)",
            (subject, email, display_name or email or subject, new_role,
             1 if new_role == "admin" else 0, _now_iso()),
        )
        db.commit()
        row = _get_user(db, "oidc", subject)
        log.info("provisioned OIDC user sub=%s role=%s", subject, new_role)
    elif role is not None:
        # The IdP manages roles: re-apply the mapped role on every login.
        db.execute(
            "UPDATE users SET email=COALESCE(?, email), "
            "display_name=COALESCE(?, display_name), role=?, is_admin=? WHERE id=?",
            (email, display_name, role, 1 if role == "admin" else 0, row["id"]),
        )
        db.commit()
    else:
        db.execute(
            "UPDATE users SET email=COALESCE(?, email), display_name=COALESCE(?, display_name) WHERE id=?",
            (email, display_name, row["id"]),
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
            "INSERT INTO users (provider, subject, display_name, password_hash, "
            "is_admin, role, is_active, created_at) "
            "VALUES ('local', ?, ?, ?, 1, 'admin', 1, ?)",
            (username, username, hash_password(pw), _now_iso()),
        )
        log.info("provisioned break-glass admin '%s'", username)
    else:
        # The break-glass admin is always a full admin (the recovery path).
        db.execute(
            "UPDATE users SET password_hash=?, is_admin=1, role='admin', is_active=1 WHERE id=?",
            (hash_password(pw), row["id"]),
        )
    db.commit()


# --------------------------------------------------------------------------- #
# Roles (RBAC): 'admin' (full access) vs 'viewer' (read-only)
# --------------------------------------------------------------------------- #
def _oidc_role_for(groups):
    """The role an OIDC login maps to, or None to leave the role unmanaged.

    When OCSPMON_OIDC_ADMIN_GROUPS is configured the role is driven by the IdP
    on every login (fail-closed: a member of an admin group is 'admin', anyone
    else 'viewer'). When it is empty the IdP does not manage roles, so this
    returns None: existing users keep their stored role and new users default
    to viewer.
    """
    admin_groups = oidc_admin_groups()
    if not admin_groups:
        return None
    return "admin" if (set(groups) & set(admin_groups)) else "viewer"


def _role_of(u):
    """The RBAC role of a principal mapping, tolerating rows without the column."""
    try:
        role = u["role"]
    except (KeyError, IndexError, TypeError):
        role = None
    if role:
        return role
    # Fall back to the legacy is_admin flag if a role is somehow absent.
    try:
        return "admin" if u["is_admin"] else "viewer"
    except (KeyError, IndexError, TypeError):
        return "viewer"


def _is_admin(u):
    """True when the principal is an admin. A None principal or a (read-only)
    API token principal is never an admin."""
    return bool(u) and _role_of(u) == "admin"


# Synthetic principal used in open mode so single-user deployments keep working
# with zero ceremony. Open mode has no roles — the anonymous principal is a
# full admin, exactly as before.
_ANONYMOUS_USER = {
    "id": 0, "provider": "local", "subject": "__anonymous__",
    "email": None, "display_name": "Anonymous", "is_admin": 1, "role": "admin",
}


# --------------------------------------------------------------------------- #
# Read-only API tokens
# --------------------------------------------------------------------------- #
# A token is `ocspm_<id>_<secret>`: the id is a public row lookup, the secret is
# a high-entropy value whose argon2 hash is all that is stored. A valid,
# non-revoked token grants GET-only access to the JSON API (any mutating method
# is refused).
_API_TOKEN_PREFIX = "ocspm"


def _generate_api_token(db, name):
    """Create a token row and return (row_id, plaintext). The plaintext is shown
    to the caller exactly once; only its argon2 hash is persisted."""
    secret = secrets.token_urlsafe(32)
    cur = db.execute(
        "INSERT INTO api_tokens (name, token_hash, created_at) VALUES (?, ?, ?)",
        (name, hash_password(secret), _now_iso()),
    )
    db.commit()
    tid = cur.lastrowid
    return tid, f"{_API_TOKEN_PREFIX}_{tid}_{secret}"


def _parse_api_token(raw):
    """Split `ocspm_<id>_<secret>` into (int id, secret); (None, None) if
    malformed. maxsplit keeps the secret intact even though it may contain
    underscores."""
    if not raw:
        return None, None
    parts = raw.split("_", 2)
    if len(parts) != 3 or parts[0] != _API_TOKEN_PREFIX or not parts[1].isdigit():
        return None, None
    return int(parts[1]), parts[2]


def _authenticate_api_token(raw):
    """Return a synthetic read-only token principal for a valid, non-revoked
    token, else None. Updates last_used_at on success."""
    tid, secret = _parse_api_token(raw)
    if tid is None:
        return None
    db = _get_db()
    row = db.execute(
        "SELECT * FROM api_tokens WHERE id=? AND revoked_at IS NULL", (tid,)
    ).fetchone()
    if row is None or not verify_password(secret, row["token_hash"]):
        return None
    db.execute("UPDATE api_tokens SET last_used_at=? WHERE id=?", (_now_iso(), tid))
    db.commit()
    # Read-only principal: never an admin, carries no session identity.
    return {
        "id": None, "provider": "token", "subject": "token:" + row["name"],
        "email": None, "display_name": row["name"], "is_admin": 0, "role": "token",
        "token_id": tid,
    }


def _api_token_public(row):
    """Non-sensitive token fields for listings: name + masked id, never the hash
    or plaintext secret."""
    return {
        "id": row["id"], "name": row["name"],
        "masked": f"{_API_TOKEN_PREFIX}_{row['id']}_" + ("•" * 8),
        "created_at": row["created_at"], "last_used_at": row["last_used_at"],
        "revoked_at": row["revoked_at"], "revoked": row["revoked_at"] is not None,
    }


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


def _rate_key(username):
    return f"{request.remote_addr or '?'}:{username}"


def _rate_limited(key):
    count, first = _FAILURES.get(key, (0, 0.0))
    return count >= _MAX_FAILURES and (time.monotonic() - first) < _WINDOW


def _record_failure(key):
    count, first = _FAILURES.get(key, (0, 0.0))
    if (time.monotonic() - first) >= _WINDOW:
        count, first = 0, time.monotonic()
    _FAILURES[key] = (count + 1, first or time.monotonic())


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

# Methods that never mutate state (safe to expose to read-only principals).
_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

# Mutating paths that must stay reachable regardless of role (the auth flow).
_ROLE_EXEMPT_PATHS = frozenset({"/api/auth/login", "/api/auth/logout"})


def init_app(app, *, get_db, raw_db, now_iso):
    """Install authentication on the Flask app. Called once at import time.

    Raises RuntimeError (fail closed) if no auth is configured and the operator
    has not explicitly opted into open mode.
    """
    global _get_db, _raw_db, _now_iso
    _get_db, _raw_db, _now_iso = get_db, raw_db, now_iso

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
        _migrate(db)
        db.commit()
        ensure_bootstrap_admin(db)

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
        """Authenticate the request and expose the principal on ``g``. Enforces
        that a Bearer API token is read-only. API calls without a valid
        principal get a 401; page loads redirect to the login page.

        Role (admin/viewer) enforcement for mutations happens in
        ``_enforce_role``, which runs after this. Keeping authentication and
        authorization in separate before-request hooks keeps each one simple
        and fail-closed."""
        g.principal = None
        g.auth_method = None
        if not auth_active():
            # Open mode: anonymous full access (opt-in only). No roles — the
            # anonymous principal is a full admin, exactly as before.
            g.principal = _ANONYMOUS_USER
            g.auth_method = "open"
            return None

        # Bearer API token: a stateless, strictly read-only credential.
        header = request.headers.get("Authorization", "")
        if header[:7].lower() == "bearer ":
            token_user = _authenticate_api_token(header[7:].strip())
            if token_user is None:
                return jsonify({"message": "Invalid or revoked API token."}), 401
            g.principal = token_user
            g.auth_method = "token"
            if request.method not in _SAFE_METHODS:
                return jsonify({"message": "API tokens are read-only."}), 403
            return None

        # Session cookie.
        path = request.path
        g.auth_method = "session"
        user = current_user()
        g.principal = user
        if path in _PUBLIC_PATHS or path.startswith("/static/"):
            return None
        if user is not None:
            return None
        if path.startswith("/api/"):
            return jsonify({"message": "Authentication required."}), 401
        return redirect((_url_prefix() or "") + "/login")

    @app.before_request
    def _enforce_role():
        """Authorize mutations: viewers are read-only, only admins may change
        state. Server-side and authoritative (any UI gating is advisory). Runs
        after ``_require_auth``, so ``g.principal`` is already resolved."""
        if not auth_active():
            return None  # open mode: the anonymous principal is a full admin
        if request.method in _SAFE_METHODS:
            return None
        if not request.path.startswith("/api/"):
            return None
        if request.path in _ROLE_EXEMPT_PATHS:
            return None
        principal = getattr(g, "principal", None)
        if principal is None:
            return None  # unauthenticated: _require_auth already returned a 401
        if not _is_admin(principal):
            return jsonify({"message": "Admin role required."}), 403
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
        role = _role_of(u)
        return jsonify({
            "id": u["id"], "provider": u["provider"], "subject": u["subject"],
            "email": u["email"], "display_name": u["display_name"],
            "is_admin": role == "admin", "role": role,
        })

    @app.route("/api/auth/logout", methods=["POST"])
    def auth_logout():
        flask_session.clear()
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
            return jsonify({"message": "Invalid username or password."}), 401
        _clear_failures(key)
        _login(db, row["id"])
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
            return jsonify({"message": "OIDC authentication failed."}), 401
        claims = token.get("userinfo") or {}
        if not claims:
            try:
                claims = client.userinfo(token=token)
            except Exception:  # pragma: no cover
                claims = {}
        sub = claims.get("sub")
        if not sub:
            return jsonify({"message": "OIDC response missing subject."}), 401

        groups = claims.get(oidc_group_claim()) or []
        if isinstance(groups, str):
            groups = [groups]
        groups = [str(x) for x in groups]
        allowed = oidc_allowed_groups()
        if allowed and not (set(groups) & set(allowed)):
            log.info("OIDC user sub=%s rejected: not in an allowed group", sub)
            return jsonify({"message": "Your account is not permitted to access this app."}), 403

        db = _get_db()
        # Map the IdP groups to an admin/viewer role (fail-closed; see
        # _oidc_role_for).
        uid = get_or_create_oidc_user(
            db, str(sub), claims.get("email"), claims.get("name"),
            role=_oidc_role_for(groups),
        )
        _login(db, uid)
        return redirect((_url_prefix() or "") + "/")

    # ---- read-only API tokens (admin-managed) -------------------------------
    def _admin_guard():
        """Return a 403 response when the current principal is not an admin,
        else None. Used to protect admin-only GET endpoints (which
        ``_enforce_role``, scoped to mutations, does not cover)."""
        if not auth_active():
            return None
        if not _is_admin(getattr(g, "principal", None)):
            return jsonify({"message": "Admin role required."}), 403
        return None

    @app.route("/api/tokens", methods=["GET"])
    def list_api_tokens():
        """List tokens (admin only). Never exposes the hash or plaintext secret."""
        guard = _admin_guard()
        if guard:
            return guard
        rows = _get_db().execute(
            "SELECT * FROM api_tokens ORDER BY revoked_at IS NOT NULL, id DESC"
        ).fetchall()
        return jsonify([_api_token_public(r) for r in rows])

    @app.route("/api/tokens", methods=["POST"])
    def create_api_token():
        """Create a token (admin only, via _enforce_role). Returns the plaintext
        exactly once."""
        data = request.get_json(silent=True) or {}
        name = (data.get("name") or "").strip()
        if not name:
            return jsonify({"message": "A token name is required."}), 400
        if len(name) > 100:
            return jsonify({"message": "Token name too long (max 100)."}), 400
        db = _get_db()
        tid, plaintext = _generate_api_token(db, name)
        row = db.execute("SELECT * FROM api_tokens WHERE id=?", (tid,)).fetchone()
        out = _api_token_public(row)
        # The one and only time the plaintext is returned; it is never stored.
        out["token"] = plaintext
        return jsonify(out), 201

    @app.route("/api/tokens/<int:tid>/revoke", methods=["POST"])
    def revoke_api_token(tid):
        """Revoke a token (admin only, via _enforce_role). Idempotent; a revoked
        token stops working."""
        db = _get_db()
        row = db.execute("SELECT * FROM api_tokens WHERE id=?", (tid,)).fetchone()
        if row is None:
            return jsonify({"message": "Not found"}), 404
        if row["revoked_at"] is None:
            db.execute("UPDATE api_tokens SET revoked_at=? WHERE id=?", (_now_iso(), tid))
            db.commit()
            row = db.execute("SELECT * FROM api_tokens WHERE id=?", (tid,)).fetchone()
        return jsonify(_api_token_public(row))
