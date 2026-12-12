"""Tests for the Prometheus ``/metrics`` endpoint (issue #38).

Cover both halves of the feature:

  * the hand-rolled OpenMetrics text exposition (``# HELP``/``# TYPE`` lines,
    per-responder gauges, label escaping, response-time / age handling), via the
    pure ``render_metrics`` helper so values can be asserted exactly, and
  * the fail-closed access gate: public only in open mode with no token set;
    a matching ``Authorization: Bearer`` token required whenever
    ``OCSPMON_METRICS_TOKEN`` is configured or user-auth is enforced.

Each test imports ``app.py`` fresh against a throwaway DB with a chosen
environment (auth/metrics config is read from the environment at startup).
"""
import os
import importlib.util
from contextlib import closing
from datetime import datetime, timedelta, timezone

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
    global _counter
    _counter += 1
    os.environ["DATA_DIR"] = str(tmp_path)
    os.environ["DB_PATH"] = str(tmp_path / "metrics.db")
    os.environ["TRUSTED_PROXY_HOPS"] = "0"
    for k, v in env.items():
        os.environ[k] = v
    spec = importlib.util.spec_from_file_location(f"ocsp_metrics_under_test_{_counter}", APP_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def client_for(mod):
    mod.app.testing = True
    return mod.app.test_client()


def _seed(mod, alias, status, response_ms, last_run, enabled=1):
    pem = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"
    now = mod.now_iso()
    with closing(mod.raw_db()) as db:
        cur = db.execute(
            "INSERT INTO responders (cert_alias, cert_pem, issuer_pem, enabled, "
            "status, response_ms, last_run, created_at, updated_at) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            (alias, pem, pem, 1 if enabled else 0, status, response_ms, last_run, now, now),
        )
        db.commit()
        return cur.lastrowid


# --------------------------------------------------------------------------- #
# Exposition format (pure render_metrics)
# --------------------------------------------------------------------------- #
def test_render_metrics_exposition_format(tmp_path):
    mod = load_app(tmp_path, OCSPMON_ALLOW_OPEN_MODE="true")
    now = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
    rows = [
        {"id": 1, "cert_alias": 'ACME "prod"', "status": "Valid",
         "response_ms": 42, "last_run": "2026-01-01T11:59:30+00:00", "enabled": 1},
        {"id": 2, "cert_alias": "backup", "status": "Error",
         "response_ms": None, "last_run": None, "enabled": 0},
    ]
    body = mod.render_metrics(rows, now)

    # HELP/TYPE metadata is present for each metric family.
    for name in ("ocspmon_responder_up", "ocspmon_response_time_ms",
                 "ocspmon_last_check_age_seconds", "ocspmon_responders_total",
                 "ocspmon_responders_enabled", "ocspmon_responder_enabled"):
        assert f"# HELP {name} " in body
        assert f"# TYPE {name} gauge" in body

    # Cheap counters.
    assert "ocspmon_responders_total 2" in body
    assert "ocspmon_responders_enabled 1" in body

    # up gauge: 1 for Valid, 0 otherwise; label value escaping on the alias.
    assert 'ocspmon_responder_up{responder="1",alias="ACME \\"prod\\""} 1' in body
    assert 'ocspmon_responder_up{responder="2",alias="backup"} 0' in body

    # enabled gauge.
    assert 'ocspmon_responder_enabled{responder="1",alias="ACME \\"prod\\""} 1' in body
    assert 'ocspmon_responder_enabled{responder="2",alias="backup"} 0' in body

    # response time only where measured; the None row is omitted (no empty value).
    assert 'ocspmon_response_time_ms{responder="1",alias="ACME \\"prod\\""} 42' in body
    assert "ocspmon_response_time_ms{responder=\"2\"" not in body

    # age computed from last_run; the None-last_run row is omitted.
    assert 'ocspmon_last_check_age_seconds{responder="1",alias="ACME \\"prod\\""} 30' in body
    assert "ocspmon_last_check_age_seconds{responder=\"2\"" not in body

    # OpenMetrics text ends with a trailing newline.
    assert body.endswith("\n")


def test_metrics_endpoint_content_type_and_body(tmp_path):
    mod = load_app(tmp_path, OCSPMON_ALLOW_OPEN_MODE="true")
    _seed(mod, "live", "Valid", 10, mod.now_iso())
    r = client_for(mod).get("/metrics")
    assert r.status_code == 200
    assert r.headers["Content-Type"] == "text/plain; version=0.0.4; charset=utf-8"
    text = r.get_data(as_text=True)
    assert "# TYPE ocspmon_responder_up gauge" in text
    assert 'alias="live"' in text
    assert text.endswith("\n")


# --------------------------------------------------------------------------- #
# Uptime-ratio gauge (#71)
# --------------------------------------------------------------------------- #
def test_render_metrics_uptime_ratio_gauge(tmp_path):
    mod = load_app(tmp_path, OCSPMON_ALLOW_OPEN_MODE="true")
    now = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
    rows = [
        {"id": 1, "cert_alias": "a", "status": "Valid", "response_ms": 5,
         "last_run": None, "enabled": 1},
        {"id": 2, "cert_alias": "b", "status": "Valid", "response_ms": 5,
         "last_run": None, "enabled": 1},
    ]
    body = mod.render_metrics(rows, now, uptime_ratios={1: 0.99987, 2: None},
                              uptime_window_hours=24)
    assert "# HELP ocspmon_responder_uptime_ratio " in body
    assert "# TYPE ocspmon_responder_uptime_ratio gauge" in body
    assert "trailing 24h window" in body
    # A present ratio is emitted (rounded to 6 dp); a None ratio emits nothing.
    assert 'ocspmon_responder_uptime_ratio{responder="1",alias="a"} 0.99987' in body
    assert 'ocspmon_responder_uptime_ratio{responder="2"' not in body


def test_metrics_endpoint_uptime_ratio_integration(tmp_path):
    """End-to-end: a responder Valid for the whole window reports ratio 1;
    a responder with no history in the window emits no uptime sample."""
    mod = load_app(tmp_path, OCSPMON_ALLOW_OPEN_MODE="true")
    rid = _seed(mod, "up", "Valid", 10, mod.now_iso())
    _seed(mod, "nodata", "Unknown", None, None)
    # Seed a 'Valid' status that predates the 24h window so the whole window is up.
    old = (datetime.now(timezone.utc) - timedelta(days=2)).isoformat()
    with closing(mod.raw_db()) as db:
        db.execute(
            "INSERT INTO history (responder_id, status, message, timestamp) "
            "VALUES (?,?,?,?)", (rid, "Valid", "ok", old))
        db.commit()
    text = client_for(mod).get("/metrics").get_data(as_text=True)
    assert "# TYPE ocspmon_responder_uptime_ratio gauge" in text
    assert f'ocspmon_responder_uptime_ratio{{responder="{rid}",alias="up"}} 1' in text
    # The 'nodata' responder has no window data -> no uptime sample for it.
    uptime_lines = [l for l in text.splitlines()
                    if l.startswith("ocspmon_responder_uptime_ratio{")]
    assert uptime_lines and all('alias="nodata"' not in l for l in uptime_lines)


# --------------------------------------------------------------------------- #
# Access control (fail-closed)
# --------------------------------------------------------------------------- #
def test_metrics_public_in_open_mode_without_token(tmp_path):
    mod = load_app(tmp_path, OCSPMON_ALLOW_OPEN_MODE="true")
    assert client_for(mod).get("/metrics").status_code == 200


def test_metrics_token_required_when_configured(tmp_path):
    """A configured token is required even in open mode (fail-closed)."""
    mod = load_app(tmp_path, OCSPMON_ALLOW_OPEN_MODE="true",
                   OCSPMON_METRICS_TOKEN="s3cr3t-scrape-token")
    c = client_for(mod)

    # No credentials -> blocked, with a Bearer challenge.
    r = c.get("/metrics")
    assert r.status_code == 401
    assert r.headers.get("WWW-Authenticate", "").startswith("Bearer")

    # Wrong token -> blocked.
    assert c.get("/metrics", headers={"Authorization": "Bearer nope"}).status_code == 401
    # Wrong scheme -> blocked.
    assert c.get("/metrics", headers={"Authorization": "Basic s3cr3t-scrape-token"}).status_code == 401

    # Correct token -> allowed.
    r = c.get("/metrics", headers={"Authorization": "Bearer s3cr3t-scrape-token"})
    assert r.status_code == 200


def test_metrics_fail_closed_when_auth_enforced_and_no_token(tmp_path):
    """User-auth enforced but no dedicated metrics token: deny anonymous scrapes
    (NOT public), and do not rely on a user session."""
    mod = load_app(
        tmp_path,
        OCSPMON_SESSION_SECRET="test-session-secret-0123456789abcdef",
        OCSPMON_BOOTSTRAP_ADMIN_PASSWORD="correct horse battery staple",
        OCSPMON_SESSION_COOKIE_SECURE="false",
    )
    assert mod.auth.auth_active() is True
    assert client_for(mod).get("/metrics").status_code == 401


def test_metrics_token_works_when_auth_enforced(tmp_path):
    """With auth enforced, a valid metrics token still grants scraper access
    without a session."""
    mod = load_app(
        tmp_path,
        OCSPMON_SESSION_SECRET="test-session-secret-0123456789abcdef",
        OCSPMON_BOOTSTRAP_ADMIN_PASSWORD="correct horse battery staple",
        OCSPMON_SESSION_COOKIE_SECURE="false",
        OCSPMON_METRICS_TOKEN="scrape-me",
    )
    c = client_for(mod)
    assert c.get("/metrics").status_code == 401
    assert c.get("/metrics", headers={"Authorization": "Bearer scrape-me"}).status_code == 200
