"""Tests for the OIDC SSO + local-login authentication layer.

These cover the three behaviours the brief calls out explicitly:

  * login-required enforcement when auth is configured,
  * the fail-closed startup refusal when no auth is configured and the operator
    has not opted into open mode,
  * (mocked) OIDC callback handling — user provisioned by the stable ``sub``
    claim, never by email, with optional group gating.

Plus the local username/password fallback (argon2) and logout.

Each test imports ``app.py`` fresh against a throwaway database with a specific
environment, because auth configuration is read from the process environment at
startup. The ``_clean_env`` autouse fixture guarantees no OCSPMON_* variable
leaks between tests (or into the other test modules).
"""
import os
import importlib.util
from contextlib import closing

import pytest

APP_PATH = os.path.join(os.path.dirname(__file__), "..", "app", "app.py")

_counter = 0


@pytest.fixture(autouse=True)
def _clean_env():
    """Isolate OCSPMON_* configuration per test."""
    saved = {k: v for k, v in os.environ.items() if k.startswith("OCSPMON_")}
    for k in list(saved):
        del os.environ[k]
    yield
    for k in [k for k in os.environ if k.startswith("OCSPMON_")]:
        del os.environ[k]
    os.environ.update(saved)


def load_app(tmp_path, **env):
    """Import app.py fresh with the given OCSPMON_* environment."""
    global _counter
    _counter += 1
    os.environ["DATA_DIR"] = str(tmp_path)
    os.environ["DB_PATH"] = str(tmp_path / "auth.db")
    os.environ["TRUSTED_PROXY_HOPS"] = "0"
    for k, v in env.items():
        os.environ[k] = v
    spec = importlib.util.spec_from_file_location(f"ocsp_auth_under_test_{_counter}", APP_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    # Reset the tiny in-process login throttle between tests.
    mod.auth._FAILURES.clear()
    return mod


def client_for(mod):
    mod.app.testing = True
    return mod.app.test_client()


# --------------------------------------------------------------------------- #
# Fail-closed startup
# --------------------------------------------------------------------------- #
def test_refuses_to_start_without_auth_or_optin(tmp_path):
    """No auth configured and no explicit opt-in => the app must refuse to boot."""
    with pytest.raises(RuntimeError, match="Refusing to start"):
        load_app(tmp_path)


def test_open_mode_boots_with_explicit_optin(tmp_path):
    """With the opt-in, the app boots open and does not enforce auth."""
    mod = load_app(tmp_path, OCSPMON_ALLOW_OPEN_MODE="true")
    assert mod.auth.auth_active() is False
    c = client_for(mod)
    # No session, yet a protected endpoint is reachable in open mode.
    assert c.get("/api/responders").status_code == 200


# --------------------------------------------------------------------------- #
# Login-required enforcement (local auth configured)
# --------------------------------------------------------------------------- #
def _local_auth_app(tmp_path):
    return load_app(
        tmp_path,
        OCSPMON_SESSION_SECRET="test-session-secret-0123456789abcdef",
        OCSPMON_BOOTSTRAP_ADMIN_USERNAME="admin",
        OCSPMON_BOOTSTRAP_ADMIN_PASSWORD="correct horse battery staple",
        OCSPMON_SESSION_COOKIE_SECURE="false",  # test client speaks http
    )


def test_auth_required_blocks_unauthenticated_api(tmp_path):
    mod = _local_auth_app(tmp_path)
    assert mod.auth.auth_active() is True
    c = client_for(mod)
    # API without a session is rejected...
    r = c.get("/api/responders")
    assert r.status_code == 401
    # ...the UI redirects to the login page...
    r = c.get("/")
    assert r.status_code == 302
    assert r.headers["Location"].endswith("/login")
    # ...but health and the login surfaces stay public.
    assert c.get("/api/status").status_code == 200
    assert c.get("/login").status_code == 200
    assert c.get("/api/auth/config").status_code == 200


def test_local_login_roundtrip_and_logout(tmp_path):
    mod = _local_auth_app(tmp_path)
    c = client_for(mod)
    hdr = {"X-Requested-With": "XMLHttpRequest"}

    # Bad password is rejected.
    r = c.post("/api/auth/login", json={"username": "admin", "password": "wrong"}, headers=hdr)
    assert r.status_code == 401

    # Correct credentials establish a session.
    r = c.post(
        "/api/auth/login",
        json={"username": "admin", "password": "correct horse battery staple"},
        headers=hdr,
    )
    assert r.status_code == 200

    # The session now grants access to protected endpoints.
    assert c.get("/api/responders").status_code == 200
    me = c.get("/api/auth/me")
    assert me.status_code == 200
    assert me.get_json()["provider"] == "local"
    assert me.get_json()["subject"] == "admin"

    # Logout clears the session; access is revoked again.
    assert c.post("/api/auth/logout", headers=hdr).status_code == 204
    assert c.get("/api/responders").status_code == 401


def test_auth_config_reports_capabilities(tmp_path):
    mod = _local_auth_app(tmp_path)
    cfg = client_for(mod).get("/api/auth/config").get_json()
    assert cfg["auth_required"] is True
    assert cfg["local_login_enabled"] is True
    assert cfg["oidc_enabled"] is False
    assert cfg["oidc_login_url"] is None


# --------------------------------------------------------------------------- #
# OIDC (mocked token exchange)
# --------------------------------------------------------------------------- #
def _oidc_app(tmp_path, **extra):
    return load_app(
        tmp_path,
        OCSPMON_SESSION_SECRET="test-session-secret-0123456789abcdef",
        OCSPMON_OIDC_ISSUER="https://authentik.example.com/application/o/ocspmon/",
        OCSPMON_OIDC_CLIENT_ID="client-id",
        OCSPMON_OIDC_CLIENT_SECRET="client-secret",
        OCSPMON_SESSION_COOKIE_SECURE="false",
        **extra,
    )


class _FakeOIDCClient:
    """Stands in for authlib's client. ``authorize_access_token`` normally
    validates the OIDC ``state`` and id-token ``nonce``; that is authlib's own
    responsibility (and covered by its test suite), so here we return fixed
    claims to exercise this app's provisioning and session logic."""

    def __init__(self, claims):
        self._claims = claims

    def authorize_access_token(self):
        return {"userinfo": dict(self._claims)}


def _mock_oidc(monkeypatch, mod, claims):
    monkeypatch.setattr(mod.auth, "_oauth_client", lambda app: _FakeOIDCClient(claims))


def test_oidc_enabled_rule_and_config(tmp_path):
    mod = _oidc_app(tmp_path)
    assert mod.auth.oidc_enabled() is True
    cfg = client_for(mod).get("/api/auth/config").get_json()
    assert cfg["oidc_enabled"] is True
    assert cfg["oidc_login_url"].endswith("/api/auth/oidc/login")
    # The login page offers the SSO button.
    assert b"Sign in with SSO" in client_for(mod).get("/login").data


def test_oidc_callback_provisions_and_signs_in(tmp_path, monkeypatch):
    mod = _oidc_app(tmp_path)
    _mock_oidc(monkeypatch, mod, {"sub": "abc-123", "email": "u@example.com", "name": "Example User"})
    c = client_for(mod)

    r = c.get("/api/auth/oidc/callback?state=s&code=c")
    assert r.status_code == 302  # redirect home
    # Session established => protected endpoint reachable, /me reflects the sub.
    assert c.get("/api/responders").status_code == 200
    me = c.get("/api/auth/me").get_json()
    assert me["provider"] == "oidc"
    assert me["subject"] == "abc-123"
    assert me["email"] == "u@example.com"


def test_oidc_user_matched_by_sub_not_email(tmp_path):
    """Re-login with the same sub but a changed email must resolve to the SAME
    user (and refresh the display email); a different sub is a different user."""
    mod = _oidc_app(tmp_path)
    with closing(mod.raw_db()) as db:
        uid1 = mod.auth.get_or_create_oidc_user(db, "sub-1", "old@example.com", "Name")
        uid2 = mod.auth.get_or_create_oidc_user(db, "sub-1", "new@example.com", "Name")
        assert uid1 == uid2
        row = db.execute("SELECT email FROM users WHERE id=?", (uid1,)).fetchone()
        assert row["email"] == "new@example.com"
        uid3 = mod.auth.get_or_create_oidc_user(db, "sub-2", "old@example.com", "Other")
        assert uid3 != uid1


def test_oidc_group_restriction(tmp_path, monkeypatch):
    mod = _oidc_app(tmp_path, OCSPMON_OIDC_ALLOWED_GROUPS="ocsp-admins, ocsp-users")

    # A user with no matching group is refused.
    _mock_oidc(monkeypatch, mod, {"sub": "x", "email": "x@e.com", "groups": ["other"]})
    assert client_for(mod).get("/api/auth/oidc/callback?state=s&code=c").status_code == 403

    # A user in an allowed group gets in.
    _mock_oidc(monkeypatch, mod, {"sub": "y", "email": "y@e.com", "groups": ["ocsp-users"]})
    assert client_for(mod).get("/api/auth/oidc/callback?state=s&code=c").status_code == 302


def test_oidc_callback_missing_sub_rejected(tmp_path, monkeypatch):
    mod = _oidc_app(tmp_path)
    _mock_oidc(monkeypatch, mod, {"email": "no-sub@example.com"})
    assert client_for(mod).get("/api/auth/oidc/callback?state=s&code=c").status_code == 401


# --------------------------------------------------------------------------- #
# SSO-only mode
# --------------------------------------------------------------------------- #
def test_local_login_can_be_disabled(tmp_path):
    mod = _oidc_app(tmp_path, OCSPMON_LOCAL_LOGIN_ENABLED="false")
    c = client_for(mod)
    assert c.post(
        "/api/auth/login",
        json={"username": "admin", "password": "x"},
        headers={"X-Requested-With": "XMLHttpRequest"},
    ).status_code == 403
    assert mod.auth.local_login_enabled() is False


# --------------------------------------------------------------------------- #
# Role-based access control (admin vs viewer)
# --------------------------------------------------------------------------- #
def _promote_demote(mod, provider, subject, is_admin):
    """Flip a user's is_admin directly in the DB (simulates provisioning)."""
    with closing(mod.raw_db()) as db:
        db.execute(
            "UPDATE users SET is_admin=? WHERE provider=? AND subject=?",
            (1 if is_admin else 0, provider, subject),
        )
        db.commit()


def _make_viewer_app(tmp_path):
    """A local-auth app whose 'admin' break-glass account is demoted to a
    viewer, so we can drive read/write enforcement from a logged-in viewer."""
    mod = _local_auth_app(tmp_path)
    _promote_demote(mod, "local", "admin", is_admin=False)
    return mod


def _login_local(c, username="admin", password="correct horse battery staple"):
    r = c.post(
        "/api/auth/login",
        json={"username": username, "password": password},
        headers={"X-Requested-With": "XMLHttpRequest"},
    )
    assert r.status_code == 200, r.data
    return c


def test_admin_can_read_and_write(tmp_path):
    """The break-glass admin keeps full access: reads AND writes succeed."""
    mod = _local_auth_app(tmp_path)
    c = _login_local(client_for(mod))
    # /me reports the admin role.
    me = c.get("/api/auth/me").get_json()
    assert me["is_admin"] is True
    assert me["role"] == "admin"
    # Read.
    assert c.get("/api/responders").status_code == 200
    # Write (create): a valid payload is accepted (201), i.e. not blocked by RBAC.
    r = c.post(
        "/api/responders",
        json={
            "cert_alias": "rbac-admin",
            "cert_pem": "-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----",
            "issuer_pem": "-----BEGIN CERTIFICATE-----\ny\n-----END CERTIFICATE-----",
        },
        headers={"X-Requested-With": "XMLHttpRequest"},
    )
    assert r.status_code not in (401, 403)


def test_viewer_can_read(tmp_path):
    mod = _make_viewer_app(tmp_path)
    c = _login_local(client_for(mod))
    me = c.get("/api/auth/me").get_json()
    assert me["is_admin"] is False
    assert me["role"] == "viewer"
    # Representative reads are allowed.
    assert c.get("/api/responders").status_code == 200
    assert c.get("/api/reports/uptime").status_code == 200
    assert c.get("/api/settings").status_code == 200


def test_viewer_cannot_write(tmp_path):
    mod = _make_viewer_app(tmp_path)
    c = _login_local(client_for(mod))
    hdr = {"X-Requested-With": "XMLHttpRequest"}

    # Create (POST) -> 403.
    r = c.post(
        "/api/responders",
        json={
            "cert_alias": "nope",
            "cert_pem": "-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----",
            "issuer_pem": "-----BEGIN CERTIFICATE-----\ny\n-----END CERTIFICATE-----",
        },
        headers=hdr,
    )
    assert r.status_code == 403

    # Update (PUT) -> 403.
    assert c.put("/api/responders/1", json={"cert_alias": "x"}, headers=hdr).status_code == 403
    # Delete -> 403.
    assert c.delete("/api/responders/1", headers=hdr).status_code == 403
    # Settings write (PUT) -> 403.
    assert c.put("/api/settings", json={}, headers=hdr).status_code == 403
    # On-demand check is a mutation -> admin only -> 403 for a viewer. The
    # dashboard surfaces this message verbatim on a failed check, so pin that
    # the body clearly states the read-only/viewer reason (not a bare status).
    chk = c.post("/api/responders/1/check", headers=hdr)
    assert chk.status_code == 403
    assert "read-only" in chk.get_json()["message"].lower()


def test_viewer_write_denied_before_route_logic(tmp_path):
    """The 403 is produced by the auth gate, so even a non-existent id is
    blocked for a viewer (never reaches the 404 path)."""
    mod = _make_viewer_app(tmp_path)
    c = _login_local(client_for(mod))
    r = c.delete("/api/responders/999999", headers={"X-Requested-With": "XMLHttpRequest"})
    assert r.status_code == 403


def test_oidc_admin_group_maps_to_admin(tmp_path, monkeypatch):
    mod = _oidc_app(tmp_path, OCSPMON_OIDC_ADMIN_GROUPS="ocsp-admins")
    _mock_oidc(monkeypatch, mod, {"sub": "adm", "email": "a@e.com", "groups": ["ocsp-admins", "other"]})
    c = client_for(mod)
    assert c.get("/api/auth/oidc/callback?state=s&code=c").status_code == 302
    me = c.get("/api/auth/me").get_json()
    assert me["role"] == "admin"
    assert me["is_admin"] is True


def test_oidc_non_admin_group_maps_to_viewer(tmp_path, monkeypatch):
    """A signed-in OIDC user who is not in an admin group is a read-only viewer
    (fail closed), even though they are allowed to sign in."""
    mod = _oidc_app(tmp_path, OCSPMON_OIDC_ADMIN_GROUPS="ocsp-admins")
    _mock_oidc(monkeypatch, mod, {"sub": "usr", "email": "u@e.com", "groups": ["ocsp-users"]})
    c = client_for(mod)
    assert c.get("/api/auth/oidc/callback?state=s&code=c").status_code == 302
    me = c.get("/api/auth/me").get_json()
    assert me["role"] == "viewer"
    assert me["is_admin"] is False
    # And a write is forbidden.
    r = c.post("/api/responders/1/check", headers={"X-Requested-With": "XMLHttpRequest"})
    assert r.status_code == 403
    # ...but a read is fine.
    assert c.get("/api/responders").status_code == 200


def test_oidc_no_admin_groups_configured_is_viewer(tmp_path, monkeypatch):
    """With no admin-group mapping configured at all, OIDC users default to
    viewer (least privilege); the break-glass local admin remains the admin."""
    mod = _oidc_app(tmp_path)  # no OCSPMON_OIDC_ADMIN_GROUPS
    _mock_oidc(monkeypatch, mod, {"sub": "anyone", "email": "x@e.com", "groups": ["ocsp-admins"]})
    c = client_for(mod)
    assert c.get("/api/auth/oidc/callback?state=s&code=c").status_code == 302
    assert c.get("/api/auth/me").get_json()["role"] == "viewer"


def test_oidc_role_resynced_on_each_login(tmp_path):
    """Role is re-derived from the group claim at each login: demotion as well
    as promotion propagates."""
    mod = _oidc_app(tmp_path, OCSPMON_OIDC_ADMIN_GROUPS="ocsp-admins")
    with closing(mod.raw_db()) as db:
        uid = mod.auth.get_or_create_oidc_user(db, "s1", "a@e.com", "A", is_admin=True)
        assert db.execute("SELECT is_admin FROM users WHERE id=?", (uid,)).fetchone()["is_admin"] == 1
        # Next login without the admin group -> demoted to viewer.
        mod.auth.get_or_create_oidc_user(db, "s1", "a@e.com", "A", is_admin=False)
        assert db.execute("SELECT is_admin FROM users WHERE id=?", (uid,)).fetchone()["is_admin"] == 0


def test_bootstrap_admin_stays_admin(tmp_path):
    """The break-glass admin is provisioned with the admin role."""
    mod = _local_auth_app(tmp_path)
    with closing(mod.raw_db()) as db:
        row = db.execute("SELECT is_admin FROM users WHERE provider='local' AND subject='admin'").fetchone()
        assert row["is_admin"] == 1


# --------------------------------------------------------------------------- #
# Password hashing
# --------------------------------------------------------------------------- #
def test_password_hashing_is_argon2(tmp_path):
    mod = load_app(tmp_path, OCSPMON_ALLOW_OPEN_MODE="true")
    h = mod.auth.hash_password("s3cret")
    assert h.startswith("$argon2")
    assert mod.auth.verify_password("s3cret", h) is True
    assert mod.auth.verify_password("nope", h) is False
    assert mod.auth.verify_password("x", None) is False


# --------------------------------------------------------------------------- #
# Scoped API tokens (Authorization: Bearer) for non-interactive access
# --------------------------------------------------------------------------- #
_RW_TOKEN = "rw-bootstrap-token-value-0123456789abcdef"
_RO_TOKEN = "ro-bootstrap-token-value-fedcba9876543210"


def _token_auth_app(tmp_path, **extra):
    env = dict(
        OCSPMON_SESSION_SECRET="test-session-secret-0123456789abcdef",
        OCSPMON_BOOTSTRAP_ADMIN_USERNAME="admin",
        OCSPMON_BOOTSTRAP_ADMIN_PASSWORD="correct horse battery staple",
        OCSPMON_SESSION_COOKIE_SECURE="false",
        OCSPMON_API_TOKEN=_RW_TOKEN,
        OCSPMON_API_TOKEN_READONLY=_RO_TOKEN,
    )
    env.update(extra)
    return load_app(tmp_path, **env)


def _bearer(token):
    return {"Authorization": f"Bearer {token}"}


def _admin_session(mod):
    """A test client with an established admin session."""
    c = client_for(mod)
    r = c.post(
        "/api/auth/login",
        json={"username": "admin", "password": "correct horse battery staple"},
        headers={"X-Requested-With": "XMLHttpRequest"},
    )
    assert r.status_code == 200
    return c


def test_bootstrap_tokens_are_stored_hashed_never_plaintext(tmp_path):
    mod = _token_auth_app(tmp_path)
    with closing(mod.raw_db()) as db:
        rows = db.execute("SELECT name, token_hash, scope FROM api_tokens").fetchall()
        by_name = {r["name"]: r for r in rows}
        assert set(by_name) == {"bootstrap", "bootstrap-readonly"}
        assert by_name["bootstrap"]["scope"] == "readwrite"
        assert by_name["bootstrap-readonly"]["scope"] == "read"
        for r in rows:
            # argon2id hash, and the plaintext never appears in storage.
            assert r["token_hash"].startswith("$argon2")
            assert _RW_TOKEN not in r["token_hash"]
            assert _RO_TOKEN not in r["token_hash"]


def test_readwrite_token_authenticates_without_a_session(tmp_path):
    mod = _token_auth_app(tmp_path)
    c = client_for(mod)  # no session cookie
    # GET works...
    assert c.get("/api/responders", headers=_bearer(_RW_TOKEN)).status_code == 200
    # ...and a mutating method passes the scope gate (404 = reached handler, not
    # found — i.e. not blocked by auth/scope).
    r = c.delete("/api/responders/999999", headers=_bearer(_RW_TOKEN))
    assert r.status_code == 404


def test_readonly_token_allows_reads_but_blocks_writes(tmp_path):
    mod = _token_auth_app(tmp_path)
    c = client_for(mod)
    # Reads (including reports) are allowed.
    assert c.get("/api/responders", headers=_bearer(_RO_TOKEN)).status_code == 200
    assert c.get("/api/tests", headers=_bearer(_RO_TOKEN)).status_code == 200
    assert c.get("/api/reports/uptime", headers=_bearer(_RO_TOKEN)).status_code == 200
    # Every mutating method is forbidden (403), before the handler runs.
    assert c.post("/api/responders", json={}, headers=_bearer(_RO_TOKEN)).status_code == 403
    assert c.put("/api/settings", json={}, headers=_bearer(_RO_TOKEN)).status_code == 403
    assert c.delete("/api/responders/1", headers=_bearer(_RO_TOKEN)).status_code == 403


def test_invalid_token_is_rejected_401(tmp_path):
    mod = _token_auth_app(tmp_path)
    c = client_for(mod)
    r = c.get("/api/responders", headers=_bearer("not-a-real-token"))
    assert r.status_code == 401


def test_bearer_header_never_falls_through_to_session(tmp_path):
    """A bad bearer token is a failed token-auth attempt — it is 401'd even if a
    valid session cookie is also present (fail closed on explicit token use)."""
    mod = _token_auth_app(tmp_path)
    c = _admin_session(mod)  # has a valid admin session
    assert c.get("/api/responders").status_code == 200  # session alone: fine
    assert c.get("/api/responders", headers=_bearer("bogus")).status_code == 401


def test_token_auth_disabled_when_no_token_configured(tmp_path):
    """No OCSPMON_API_TOKEN* set => token auth is inert; any bearer value 401s
    and the session path is unaffected."""
    mod = load_app(
        tmp_path,
        OCSPMON_SESSION_SECRET="test-session-secret-0123456789abcdef",
        OCSPMON_BOOTSTRAP_ADMIN_PASSWORD="correct horse battery staple",
        OCSPMON_SESSION_COOKIE_SECURE="false",
    )
    with closing(mod.raw_db()) as db:
        assert db.execute("SELECT COUNT(*) c FROM api_tokens").fetchone()["c"] == 0
    c = client_for(mod)
    assert c.get("/api/responders", headers=_bearer(_RW_TOKEN)).status_code == 401


def test_admin_can_create_list_and_revoke_tokens(tmp_path):
    mod = _token_auth_app(tmp_path)
    admin = _admin_session(mod)
    hdr = {"X-Requested-With": "XMLHttpRequest"}

    # Create a read-write token; the plaintext is returned exactly once.
    r = admin.post("/api/auth/tokens", json={"name": "ci", "scope": "readwrite"}, headers=hdr)
    assert r.status_code == 201
    created = r.get_json()
    token = created["token"]
    assert token and created["scope"] == "readwrite"

    # It is listed (metadata only — never the secret).
    listing = admin.get("/api/auth/tokens").get_json()["tokens"]
    names = {t["name"]: t for t in listing}
    assert "ci" in names and "token" not in names["ci"]

    # The new token works...
    user = client_for(mod)
    assert user.get("/api/responders", headers=_bearer(token)).status_code == 200

    # ...until it is revoked, after which it is 401 (revoked token rejected).
    tid = created["id"]
    assert admin.delete(f"/api/auth/tokens/{tid}", headers=hdr).status_code == 204
    assert user.get("/api/responders", headers=_bearer(token)).status_code == 401
    # Revoking again is a no-op 404 (already inactive).
    assert admin.delete(f"/api/auth/tokens/{tid}", headers=hdr).status_code == 404


def test_token_management_requires_admin_session_not_a_token(tmp_path):
    mod = _token_auth_app(tmp_path)
    # Unauthenticated: 401.
    anon = client_for(mod)
    assert anon.get("/api/auth/tokens").status_code == 401
    # A (read-write) API token cannot manage tokens: current_user() is None for
    # bearer auth, so the admin-session gate rejects it (401).
    assert anon.get("/api/auth/tokens", headers=_bearer(_RW_TOKEN)).status_code == 401
    r = anon.post(
        "/api/auth/tokens",
        json={"name": "x", "scope": "read"},
        headers={**_bearer(_RW_TOKEN), "X-Requested-With": "XMLHttpRequest"},
    )
    assert r.status_code == 401


def test_bootstrap_token_rotation_and_retirement(tmp_path):
    """Re-seeding reflects the environment: a rotated value replaces the old one,
    and unsetting the variable deactivates the row (fail closed)."""
    mod = _token_auth_app(tmp_path)
    c = client_for(mod)
    assert c.get("/api/responders", headers=_bearer(_RW_TOKEN)).status_code == 200

    # Rotate the read-write bootstrap token against the SAME database. Drop the
    # read-only variable the first load set so the second load sees it unset.
    db_path = os.environ["DB_PATH"]
    os.environ.pop("OCSPMON_API_TOKEN_READONLY", None)
    mod2 = load_app(
        tmp_path,
        DB_PATH=db_path,
        OCSPMON_SESSION_SECRET="test-session-secret-0123456789abcdef",
        OCSPMON_BOOTSTRAP_ADMIN_PASSWORD="correct horse battery staple",
        OCSPMON_SESSION_COOKIE_SECURE="false",
        OCSPMON_API_TOKEN="rotated-rw-token-value-1111111111111111",
        # OCSPMON_API_TOKEN_READONLY intentionally unset -> retired.
    )
    c2 = client_for(mod2)
    assert c2.get("/api/responders", headers=_bearer("rotated-rw-token-value-1111111111111111")).status_code == 200
    # Old read-write value no longer valid; the read-only token was retired.
    assert c2.get("/api/responders", headers=_bearer(_RW_TOKEN)).status_code == 401
    assert c2.get("/api/responders", headers=_bearer(_RO_TOKEN)).status_code == 401


# --------------------------------------------------------------------------- #
# Global audit feed (GET /api/audit) — admin-only (issue #60)
# --------------------------------------------------------------------------- #
_PEM = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"


def _create_responder(c, alias):
    """Create a responder as the current session; this records 'created' and
    'enabled' audit events, giving the global feed something to return."""
    r = c.post(
        "/api/responders",
        json={"cert_alias": alias, "cert_pem": _PEM, "issuer_pem": _PEM},
        headers={"X-Requested-With": "XMLHttpRequest"},
    )
    assert r.status_code == 201, r.data
    return r.get_json()["id"]


def test_global_audit_requires_admin(tmp_path):
    """Anonymous -> 401, logged-in viewer -> 403, admin -> 200."""
    # Anonymous.
    anon_mod = _local_auth_app(tmp_path)
    assert client_for(anon_mod).get("/api/audit").status_code == 401

    # Viewer (demoted break-glass admin).
    viewer_mod = _make_viewer_app(tmp_path)
    vc = _login_local(client_for(viewer_mod))
    assert vc.get("/api/auth/me").get_json()["role"] == "viewer"
    assert vc.get("/api/audit").status_code == 403

    # Admin.
    admin_mod = _local_auth_app(tmp_path)
    ac = _login_local(client_for(admin_mod))
    assert ac.get("/api/audit").status_code == 200


def test_global_audit_shape_newest_first(tmp_path):
    """The feed returns the expected fields, joins the responder alias, and is
    ordered newest-first."""
    mod = _local_auth_app(tmp_path)
    c = _login_local(client_for(mod))
    rid = _create_responder(c, "audit-shape")

    rows = c.get("/api/audit").get_json()
    assert isinstance(rows, list) and rows, rows
    assert set(rows[0]) == {"id", "responder_id", "event", "timestamp", "detail", "cert_alias"}
    # The responder-scoped events are for the responder we just created, with its
    # alias; the login_success from _login_local has no responder context.
    responder_rows = [r for r in rows if r["responder_id"] is not None]
    assert {r["event"] for r in responder_rows} >= {"created", "enabled"}
    assert all(r["responder_id"] == rid for r in responder_rows)
    assert all(r["cert_alias"] == "audit-shape" for r in responder_rows)
    # Newest first: timestamps are non-increasing.
    ts = [r["timestamp"] for r in rows]
    assert ts == sorted(ts, reverse=True)


def test_global_audit_limit_is_bounded(tmp_path):
    """`limit` is honoured, clamped to >= 1, and hard-capped regardless of the
    value requested."""
    mod = _local_auth_app(tmp_path)
    c = _login_local(client_for(mod))
    # Two responders -> 4 responder audit events (created + enabled each), plus
    # the login_success from _login_local.
    _create_responder(c, "audit-a")
    _create_responder(c, "audit-b")

    # Explicit small limit is honoured.
    assert len(c.get("/api/audit?limit=1").get_json()) == 1
    # Non-positive / garbage limits fall back to a sane value (>= 1), never error.
    assert len(c.get("/api/audit?limit=0").get_json()) == 1
    assert c.get("/api/audit?limit=abc").status_code == 200

    # Hard cap: shrink it and confirm the response never exceeds it even when a
    # much larger limit is requested.
    mod.AUDIT_FEED_LIMIT_MAX = 2
    assert len(c.get("/api/audit?limit=100000").get_json()) == 2


# --------------------------------------------------------------------------- #
# Audit trail coverage for auth / token / settings events (issue #68).
#
# Every event with no responder context is stored with NULL responder_id and a
# `detail` that carries ONLY non-secret context (a subject, key names, a token
# id/name) — never a password, token plaintext or token hash.
# --------------------------------------------------------------------------- #
_CSRF = {"X-Requested-With": "XMLHttpRequest"}


def _audit_rows(mod, event=None):
    """Read audit_events straight from the DB (bypassing the API), optionally
    filtered to one event name."""
    with closing(mod.raw_db()) as db:
        if event is None:
            rows = db.execute("SELECT * FROM audit_events ORDER BY id").fetchall()
        else:
            rows = db.execute(
                "SELECT * FROM audit_events WHERE event=? ORDER BY id", (event,)
            ).fetchall()
        return [dict(r) for r in rows]


def _assert_no_secret(rows, *secrets):
    """No stored detail may contain any of the given secret substrings, nor an
    argon2 hash marker."""
    for r in rows:
        detail = r["detail"] or ""
        assert "$argon2" not in detail, r
        for s in secrets:
            assert s not in detail, (s, r)


def test_audit_records_login_success_and_failure(tmp_path):
    mod = _local_auth_app(tmp_path)
    c = client_for(mod)
    _BAD_PW = "definitely-not-the-password"
    # A failed attempt...
    assert c.post(
        "/api/auth/login", json={"username": "admin", "password": _BAD_PW}, headers=_CSRF
    ).status_code == 401
    # ...then a success.
    assert c.post(
        "/api/auth/login",
        json={"username": "admin", "password": "correct horse battery staple"},
        headers=_CSRF,
    ).status_code == 200

    fails = _audit_rows(mod, "login_failure")
    oks = _audit_rows(mod, "login_success")
    assert fails and oks
    # No responder context for auth events.
    assert all(r["responder_id"] is None for r in fails + oks)
    # The subject (local username) is recorded; the password NEVER is.
    assert any(r["detail"] == "local:admin" for r in oks)
    assert any(r["detail"] == "local:admin" for r in fails)
    _assert_no_secret(fails + oks, _BAD_PW, "correct horse battery staple")


def test_audit_records_logout(tmp_path):
    mod = _local_auth_app(tmp_path)
    c = _login_local(client_for(mod))
    assert c.post("/api/auth/logout", headers=_CSRF).status_code == 204
    rows = _audit_rows(mod, "logout")
    assert rows and all(r["responder_id"] is None for r in rows)
    assert rows[-1]["detail"] == "local:admin"


def test_audit_records_token_create_and_revoke(tmp_path):
    mod = _token_auth_app(tmp_path)
    admin = _admin_session(mod)

    r = admin.post("/api/auth/tokens", json={"name": "ci", "scope": "readwrite"}, headers=_CSRF)
    assert r.status_code == 201
    created = r.get_json()
    token, tid = created["token"], created["id"]

    create_rows = _audit_rows(mod, "token_created")
    assert create_rows and all(r["responder_id"] is None for r in create_rows)
    # id and name are recorded; the plaintext secret and its hash NEVER are.
    assert any(f"#{tid}" in (r["detail"] or "") and "ci" in (r["detail"] or "")
               for r in create_rows)
    _assert_no_secret(create_rows, token)

    # Revoke.
    assert admin.delete(f"/api/auth/tokens/{tid}", headers=_CSRF).status_code == 204
    revoke_rows = _audit_rows(mod, "token_revoked")
    assert revoke_rows and all(r["responder_id"] is None for r in revoke_rows)
    assert any(f"#{tid}" in (r["detail"] or "") for r in revoke_rows)
    _assert_no_secret(revoke_rows, token)


def test_audit_records_settings_change_keys_only(tmp_path):
    mod = _local_auth_app(tmp_path)
    c = _login_local(client_for(mod))

    secret_url = "https://hooks.example.com/t/SUPER-SECRET-TOKEN"
    smtp_host = "smtp.internal.example.com"
    assert c.put(
        "/api/settings",
        json={"webhook_url": secret_url, "smtp_host": smtp_host},
        headers=_CSRF,
    ).status_code == 200

    rows = _audit_rows(mod, "settings_changed")
    assert rows and all(r["responder_id"] is None for r in rows)
    detail = rows[-1]["detail"] or ""
    # The KEY NAMES are recorded...
    assert "webhook_url" in detail and "smtp_host" in detail
    # ...but NEVER the values (the webhook URL may embed a token).
    _assert_no_secret(rows, "SUPER-SECRET-TOKEN", secret_url, smtp_host)


def test_audit_responder_update_and_delete(tmp_path):
    mod = _local_auth_app(tmp_path)
    c = _login_local(client_for(mod))
    rid = _create_responder(c, "audit-mutate")

    # Edit -> 'updated' (responder-scoped).
    assert c.put(f"/api/responders/{rid}", json={"frequency_min": 42}, headers=_CSRF).status_code == 200
    updated = _audit_rows(mod, "updated")
    assert updated and all(r["responder_id"] == rid for r in updated)

    # Delete -> 'deleted' with NULL responder_id (survives the FK cascade).
    assert c.delete(f"/api/responders/{rid}", headers=_CSRF).status_code == 204
    deleted = _audit_rows(mod, "deleted")
    assert deleted and all(r["responder_id"] is None for r in deleted)
    assert any(f"#{rid}" in (r["detail"] or "") for r in deleted)


def test_auth_events_surface_in_global_audit_feed(tmp_path):
    """NULL-responder auth events appear in GET /api/audit (no UI change needed)."""
    mod = _local_auth_app(tmp_path)
    c = _login_local(client_for(mod))
    rows = c.get("/api/audit").get_json()
    login_rows = [r for r in rows if r["event"] == "login_success"]
    assert login_rows
    # Surfaced with NULL responder_id and a NULL alias (LEFT JOIN), plus detail.
    assert all(r["responder_id"] is None and r["cert_alias"] is None for r in login_rows)
    assert any(r["detail"] == "local:admin" for r in login_rows)
