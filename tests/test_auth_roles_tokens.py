"""RBAC (viewer/admin) and read-only API token tests.

Both features share the auth layer, so they are exercised together here,
mirroring the reference suite in ``jgoodloe/crl-monitor``
(``tests/test_auth_roles_tokens.py``). Each test imports ``app.py`` fresh
against a throwaway database with a specific environment (the same pattern as
``tests/test_auth.py``); the ``_clean_env`` autouse fixture guarantees no
OCSPMON_* variable leaks between tests.
"""
import os
import importlib.util
import sqlite3
from contextlib import closing

import pytest

APP_PATH = os.path.join(os.path.dirname(__file__), "..", "app", "app.py")

_counter = 0

_HDR = {"X-Requested-With": "XMLHttpRequest"}   # satisfies the CSRF guard
PEM = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"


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
    os.environ["DB_PATH"] = str(tmp_path / "roles_tokens.db")
    os.environ["TRUSTED_PROXY_HOPS"] = "0"
    for k, v in env.items():
        os.environ[k] = v
    spec = importlib.util.spec_from_file_location(
        f"ocsp_roles_tokens_under_test_{_counter}", APP_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    # Reset the tiny in-process login throttle between tests.
    mod.auth._FAILURES.clear()
    return mod


def client_for(mod):
    mod.app.testing = True
    return mod.app.test_client()


# --------------------------------------------------------------------------- #
# Fixtures: a bootstrap-admin app, plus an OIDC provider whose admin group is
# configurable so we can mint either an admin or a viewer session.
# --------------------------------------------------------------------------- #
def _local_admin_app(tmp_path):
    return load_app(
        tmp_path,
        OCSPMON_SESSION_SECRET="test-session-secret-0123456789abcdef",
        OCSPMON_BOOTSTRAP_ADMIN_USERNAME="admin",
        OCSPMON_BOOTSTRAP_ADMIN_PASSWORD="s3cret-pw",
        OCSPMON_SESSION_COOKIE_SECURE="false",  # test client speaks http
    )


@pytest.fixture
def admin_app(tmp_path):
    return _local_admin_app(tmp_path)


def _admin_client(mod):
    """A test client with an authenticated break-glass admin session."""
    c = client_for(mod)
    r = c.post("/api/auth/login",
               json={"username": "admin", "password": "s3cret-pw"}, headers=_HDR)
    assert r.status_code == 200, r.get_data(as_text=True)
    return c


class _FakeOIDCClient:
    """Stands in for authlib's client, returning canned userinfo claims (state
    and nonce validation are authlib's own responsibility)."""

    def __init__(self, claims):
        self._claims = claims

    def authorize_access_token(self):
        return {"userinfo": dict(self._claims)}


def _mock_oidc(monkeypatch, mod, claims):
    monkeypatch.setattr(mod.auth, "_oauth_client", lambda app: _FakeOIDCClient(claims))


def _oidc_app(tmp_path, monkeypatch, admin_groups, groups=("ocsp-users",)):
    mod = load_app(
        tmp_path,
        OCSPMON_SESSION_SECRET="test-session-secret-0123456789abcdef",
        OCSPMON_OIDC_ISSUER="https://authentik.example.com/application/o/ocspmon/",
        OCSPMON_OIDC_CLIENT_ID="client-id",
        OCSPMON_OIDC_CLIENT_SECRET="client-secret",
        OCSPMON_SESSION_COOKIE_SECURE="false",
        OCSPMON_OIDC_ADMIN_GROUPS=admin_groups,
    )
    _mock_oidc(monkeypatch, mod, {"sub": "ak-sub-1", "email": "v@example.com",
                                  "name": "Vic", "groups": list(groups)})
    return mod


def _oidc_client(mod):
    c = client_for(mod)
    r = c.get("/api/auth/oidc/callback?state=s&code=c")
    assert r.status_code == 302, r.get_data(as_text=True)
    return c


# --------------------------------------------------------------------------- #
# Feature A — read-only API tokens
# --------------------------------------------------------------------------- #
def _create_token(admin_c, name="scraper"):
    r = admin_c.post("/api/tokens", json={"name": name}, headers=_HDR)
    assert r.status_code == 201, r.get_data(as_text=True)
    return r.get_json()


def test_token_create_returns_plaintext_once_and_hashes_argon2(admin_app):
    c = _admin_client(admin_app)
    body = _create_token(c)
    assert body["token"].startswith("ocspm_")
    assert "token" not in body["masked"] and body["token"] not in body["masked"]
    # The listing never exposes the plaintext or the hash.
    listing = c.get("/api/tokens").get_json()
    assert len(listing) == 1
    row = listing[0]
    assert "token" not in row and "token_hash" not in row
    assert row["name"] == "scraper" and row["masked"].startswith("ocspm_")
    # Only an argon2 hash is persisted.
    with closing(admin_app.raw_db()) as db:
        stored = db.execute("SELECT token_hash FROM api_tokens").fetchone()
    assert stored["token_hash"].startswith("$argon2")
    assert body["token"] not in stored["token_hash"]


def test_token_grants_readonly_get_access(admin_app):
    admin_c = _admin_client(admin_app)
    token = _create_token(admin_c)["token"]
    # A fresh client with no session, only the bearer token.
    tc = client_for(admin_app)
    auth = {"Authorization": "Bearer " + token}
    r = tc.get("/api/responders", headers=auth)
    assert r.status_code == 200 and isinstance(r.get_json(), list)
    # Other read endpoints work too.
    assert tc.get("/api/settings", headers=auth).status_code == 200


def test_token_invalid_and_revoked_are_401(admin_app):
    admin_c = _admin_client(admin_app)
    body = _create_token(admin_c)
    tc = client_for(admin_app)
    # Garbage / unknown tokens.
    for bad in ("Bearer not-a-token", "Bearer ocspm_999_deadbeef", "Bearer ocspm_x_y"):
        assert tc.get("/api/responders", headers={"Authorization": bad}).status_code == 401
    # A tampered secret on a real id is rejected.
    assert tc.get("/api/responders",
                  headers={"Authorization": "Bearer ocspm_%d_wrong" % body["id"]}
                  ).status_code == 401
    # Revoke it -> now 401.
    assert admin_c.post("/api/tokens/%d/revoke" % body["id"], headers=_HDR).status_code == 200
    assert tc.get("/api/responders",
                  headers={"Authorization": "Bearer " + body["token"]}).status_code == 401


@pytest.mark.parametrize("method,path", [
    ("POST", "/api/responders"),
    ("PUT", "/api/responders/1"),
    ("DELETE", "/api/responders/1"),
    ("POST", "/api/responders/1/enable"),
    ("POST", "/api/responders/1/disable"),
    ("POST", "/api/responders/1/check"),
    ("POST", "/api/responders/1/kuma-url"),  # the secret-reveal endpoint
    ("PUT", "/api/settings"),
    ("POST", "/api/maintenance"),
    ("PUT", "/api/history/1"),
    ("POST", "/api/tokens"),          # a token cannot mint tokens
])
def test_token_denies_every_mutating_method(admin_app, method, path):
    token = _create_token(_admin_client(admin_app))["token"]
    tc = client_for(admin_app)
    headers = {**_HDR, "Authorization": "Bearer " + token}
    r = tc.open(path, method=method, json={}, headers=headers)
    assert r.status_code == 403, "%s %s -> %s" % (method, path, r.status_code)
    assert "read-only" in r.get_json()["message"]


def test_token_updates_last_used_at(admin_app):
    admin_c = _admin_client(admin_app)
    body = _create_token(admin_c)
    assert body["last_used_at"] is None
    tc = client_for(admin_app)
    tc.get("/api/responders", headers={"Authorization": "Bearer " + body["token"]})
    listing = admin_c.get("/api/tokens").get_json()
    assert listing[0]["last_used_at"] is not None


def test_token_endpoints_require_admin(admin_app):
    """A viewer (or anonymous) may not list, create or revoke tokens."""
    # Unauthenticated: 401 on the admin token endpoints.
    anon = client_for(admin_app)
    assert anon.get("/api/tokens").status_code == 401


# --------------------------------------------------------------------------- #
# Feature B — RBAC viewer/admin
# --------------------------------------------------------------------------- #
def test_auth_me_reports_role_admin(admin_app):
    c = _admin_client(admin_app)
    me = c.get("/api/auth/me").get_json()
    assert me["role"] == "admin" and me["is_admin"] is True


def test_open_mode_keeps_full_anonymous_access(tmp_path):
    """Open mode has no roles: the anonymous principal is a full admin, so
    reads and mutations both keep working with zero ceremony."""
    mod = load_app(tmp_path, OCSPMON_ALLOW_OPEN_MODE="true")
    c = client_for(mod)
    assert c.get("/api/responders").status_code == 200
    r = c.post("/api/responders",
               json={"cert_alias": "o", "cert_pem": PEM, "issuer_pem": PEM}, headers=_HDR)
    assert r.status_code == 201
    # Token management is reachable too (the anonymous principal is an admin).
    assert c.get("/api/tokens").status_code == 200


def test_bootstrap_admin_can_mutate(admin_app):
    c = _admin_client(admin_app)
    r = c.post("/api/responders",
               json={"cert_alias": "a", "cert_pem": PEM, "issuer_pem": PEM}, headers=_HDR)
    assert r.status_code == 201


def test_role_migration_backfills_existing_users_to_admin(tmp_path):
    """Accounts that predate the role column had full access, so adding the
    column must backfill every existing row to 'admin' (exactly once)."""
    db_path = tmp_path / "roles_tokens.db"
    with closing(sqlite3.connect(str(db_path))) as db:
        db.execute("""
            CREATE TABLE users (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                provider      TEXT NOT NULL,
                subject       TEXT NOT NULL,
                email         TEXT,
                display_name  TEXT,
                password_hash TEXT,
                is_admin      INTEGER NOT NULL DEFAULT 0,
                is_active     INTEGER NOT NULL DEFAULT 1,
                created_at    TEXT NOT NULL,
                last_login_at TEXT,
                UNIQUE(provider, subject)
            )""")
        db.execute(
            "INSERT INTO users (provider, subject, is_admin, is_active, created_at) "
            "VALUES ('oidc', 'old-sub', 0, 1, '2024-01-01T00:00:00+00:00')")
        db.commit()
    mod = _local_admin_app(tmp_path)
    with closing(mod.raw_db()) as db:
        row = db.execute(
            "SELECT role FROM users WHERE provider='oidc' AND subject='old-sub'"
        ).fetchone()
    assert row["role"] == "admin"


def test_oidc_admin_group_maps_to_admin(tmp_path, monkeypatch):
    mod = _oidc_app(tmp_path, monkeypatch, admin_groups="ocsp-users",
                    groups=("ocsp-users",))
    c = _oidc_client(mod)
    me = c.get("/api/auth/me").get_json()
    assert me["provider"] == "oidc" and me["role"] == "admin"
    assert c.post("/api/responders",
                  json={"cert_alias": "g", "cert_pem": PEM, "issuer_pem": PEM},
                  headers=_HDR).status_code == 201


@pytest.fixture
def viewer_mod(tmp_path, monkeypatch):
    """An OIDC user NOT in the admin group => fail-closed viewer."""
    return _oidc_app(tmp_path, monkeypatch, admin_groups="infra-admins",
                     groups=("ocsp-users",))


def test_oidc_non_admin_group_is_viewer_and_me_reports_it(viewer_mod):
    c = _oidc_client(viewer_mod)
    me = c.get("/api/auth/me").get_json()
    assert me["role"] == "viewer" and me["is_admin"] is False


def test_viewer_can_read(viewer_mod):
    c = _oidc_client(viewer_mod)
    assert c.get("/api/responders").status_code == 200
    assert c.get("/api/settings").status_code == 200


@pytest.mark.parametrize("method,path,body", [
    ("POST", "/api/responders", {"cert_alias": "x", "cert_pem": PEM, "issuer_pem": PEM}),
    ("PUT", "/api/responders/1", {"cert_alias": "y"}),
    ("DELETE", "/api/responders/1", None),
    ("POST", "/api/responders/1/enable", None),
    ("POST", "/api/responders/1/disable", None),
    ("POST", "/api/responders/1/check", None),
    ("POST", "/api/responders/1/kuma-url", None),  # secret reveal is admin-only
    ("PUT", "/api/settings", {"debug_logging": True}),
    ("POST", "/api/maintenance", {"start": "2030-01-01T00:00:00Z", "end": "2030-01-02T00:00:00Z"}),
    ("DELETE", "/api/maintenance/1", None),
    ("PUT", "/api/history/1", {"comment": "nope"}),
    ("GET", "/api/tokens", None),          # admin-only even though it is a GET
    ("POST", "/api/tokens", {"name": "t"}),
])
def test_viewer_blocked_from_every_mutation_class(viewer_mod, method, path, body):
    c = _oidc_client(viewer_mod)
    r = c.open(path, method=method, json=body, headers=_HDR)
    assert r.status_code == 403, "%s %s -> %s" % (method, path, r.status_code)


def test_admin_allowed_where_viewer_blocked(tmp_path, monkeypatch):
    """The exact mutation a viewer is refused succeeds for an admin."""
    mod = _oidc_app(tmp_path, monkeypatch, admin_groups="ocsp-users",
                    groups=("ocsp-users",))
    c = _oidc_client(mod)
    assert c.put("/api/settings", json={"debug_logging": True},
                 headers=_HDR).status_code == 200


def test_oidc_role_reevaluated_on_relogin(tmp_path, monkeypatch):
    """With an admin group configured the role follows IdP membership each login."""
    mod = _oidc_app(tmp_path, monkeypatch, admin_groups="ocsp-admins",
                    groups=("ocsp-admins",))
    c = _oidc_client(mod)
    assert c.get("/api/auth/me").get_json()["role"] == "admin"
    # The user loses the admin group at the IdP; next login downgrades to viewer.
    _mock_oidc(monkeypatch, mod, {"sub": "ak-sub-1", "email": "v@example.com",
                                  "name": "Vic", "groups": ["ocsp-users"]})
    c.get("/api/auth/oidc/callback?state=s&code=c")
    assert c.get("/api/auth/me").get_json()["role"] == "viewer"


def test_oidc_no_admin_groups_defaults_viewer_and_keeps_stored_role(tmp_path, monkeypatch):
    """With OCSPMON_OIDC_ADMIN_GROUPS empty, the IdP does not drive roles: a new
    OIDC user defaults to the fail-closed viewer, and a stored role survives
    later logins."""
    mod = _oidc_app(tmp_path, monkeypatch, admin_groups="", groups=("ocsp-users",))
    c = _oidc_client(mod)
    assert c.get("/api/auth/me").get_json()["role"] == "viewer"
    # An operator promotes the user directly in the DB; the next login keeps it.
    with closing(mod.raw_db()) as db:
        db.execute("UPDATE users SET role='admin', is_admin=1 WHERE provider='oidc'")
        db.commit()
    c.get("/api/auth/oidc/callback?state=s&code=c")
    assert c.get("/api/auth/me").get_json()["role"] == "admin"
