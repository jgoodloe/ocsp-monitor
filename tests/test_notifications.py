"""Tests for issue 36 (pluggable notification channels): transition detection,
flap suppression, and the email/webhook sinks' fail-safe/no-op behaviour."""
import json
import os
import importlib.util

import pytest

APP_PATH = os.path.join(os.path.dirname(__file__), "..", "app", "app.py")


@pytest.fixture(scope="module")
def m(tmp_path_factory):
    d = tmp_path_factory.mktemp("data")
    os.environ["DATA_DIR"] = str(d)
    os.environ["DB_PATH"] = str(d / "notify.db")
    os.environ["TRUSTED_PROXY_HOPS"] = "0"
    os.environ["OCSPMON_ALLOW_OPEN_MODE"] = "true"
    spec = importlib.util.spec_from_file_location("ocsp_notify_under_test", APP_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(autouse=True)
def _clean_env():
    """Each test starts from a fully-unconfigured notification environment."""
    keys = [k for k in os.environ if k.startswith("OCSPMON_SMTP")]
    keys += ["OCSPMON_WEBHOOK_URL", "OCSPMON_ALERT_FAILURE_THRESHOLD"]
    saved = {k: os.environ.get(k) for k in keys}
    for k in keys:
        os.environ.pop(k, None)
    yield
    for k, v in saved.items():
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v


# --------------------------------------------------------------------------- #
# compute_alert_transition — the pure state machine
# --------------------------------------------------------------------------- #
def test_single_failure_below_threshold_is_silent(m):
    # threshold 3: one failing check must not alert.
    failures, active, event = m.compute_alert_transition(0, False, True, 3)
    assert (failures, active, event) == (1, False, None)


def test_alert_fires_exactly_at_threshold(m):
    failures, active, event = m.compute_alert_transition(2, False, True, 3)
    assert (failures, active, event) == (3, True, "down")


def test_threshold_one_fires_immediately(m):
    failures, active, event = m.compute_alert_transition(0, False, True, 1)
    assert event == "down" and active is True and failures == 1


def test_no_repeat_down_while_alert_active(m):
    # Already alerting; further failures bump the count but raise no new event.
    failures, active, event = m.compute_alert_transition(5, True, True, 3)
    assert (failures, active, event) == (6, True, None)


def test_recovery_fires_once_and_resets(m):
    failures, active, event = m.compute_alert_transition(7, True, False, 3)
    assert (failures, active, event) == (0, False, "recovery")


def test_healthy_without_prior_alert_is_silent(m):
    failures, active, event = m.compute_alert_transition(0, False, False, 3)
    assert (failures, active, event) == (0, False, None)


def test_flap_below_threshold_then_recover_is_fully_suppressed(m):
    """A burst of failures shorter than the threshold followed by recovery must
    produce no down AND no recovery notice."""
    threshold = 3
    failures, active = 0, False
    events = []
    # Two failing checks (below threshold), then a healthy one.
    for is_failing in (True, True, False):
        failures, active, event = m.compute_alert_transition(
            failures, active, is_failing, threshold)
        if event:
            events.append(event)
    assert events == []
    assert (failures, active) == (0, False)


def test_sustained_outage_then_recovery_emits_one_each(m):
    """A real outage emits exactly one 'down' (at the threshold) and one
    'recovery', regardless of how long the outage lasts."""
    threshold = 3
    failures, active = 0, False
    events = []
    # 5 failing checks, then 2 healthy checks.
    for is_failing in (True, True, True, True, True, False, False):
        failures, active, event = m.compute_alert_transition(
            failures, active, is_failing, threshold)
        if event:
            events.append(event)
    assert events == ["down", "recovery"]


def test_alert_threshold_env_parsing(m):
    os.environ["OCSPMON_ALERT_FAILURE_THRESHOLD"] = "5"
    assert m._alert_failure_threshold() == 5
    # Floors at 1 and tolerates garbage.
    os.environ["OCSPMON_ALERT_FAILURE_THRESHOLD"] = "0"
    assert m._alert_failure_threshold() == 1
    os.environ["OCSPMON_ALERT_FAILURE_THRESHOLD"] = "nonsense"
    assert m._alert_failure_threshold() == 3


# --------------------------------------------------------------------------- #
# Sinks: fail-safe no-op when unconfigured
# --------------------------------------------------------------------------- #
def test_dispatch_is_noop_when_unconfigured(m):
    # No env configured: must not raise and must not attempt any send.
    called = {"webhook": False, "email": False}
    orig_pinned = m._pinned_request
    orig_send = m._send_email
    m._pinned_request = lambda *a, **k: called.__setitem__("webhook", True)
    m._send_email = lambda *a, **k: called.__setitem__("email", True)
    try:
        m.dispatch_notifications("alias", "down", "Valid", "Error", "boom", "2026-01-01T00:00:00Z")
    finally:
        m._pinned_request = orig_pinned
        m._send_email = orig_send
    assert called == {"webhook": False, "email": False}


def test_dispatch_noop_when_event_none(m):
    called = {"n": 0}
    orig = m._pinned_request
    m._pinned_request = lambda *a, **k: called.__setitem__("n", called["n"] + 1)
    try:
        m.dispatch_notifications("alias", None, "Valid", "Valid", "ok", "t")
    finally:
        m._pinned_request = orig
    assert called["n"] == 0


def test_smtp_config_requires_host_from_and_recipient(m):
    assert m._smtp_config() is None
    os.environ["OCSPMON_SMTP_HOST"] = "smtp.example.com"
    assert m._smtp_config() is None  # still missing from/to
    os.environ["OCSPMON_SMTP_FROM"] = "mon@example.com"
    assert m._smtp_config() is None  # still missing to
    os.environ["OCSPMON_SMTP_TO"] = "a@example.com, b@example.com"
    cfg = m._smtp_config()
    assert cfg is not None
    assert cfg["host"] == "smtp.example.com"
    assert cfg["to"] == ["a@example.com", "b@example.com"]
    assert cfg["port"] == 587 and cfg["use_tls"] is True and cfg["use_ssl"] is False


# --------------------------------------------------------------------------- #
# Webhook sink: payload shape + egress + log masking
# --------------------------------------------------------------------------- #
def test_webhook_posts_expected_payload(m, monkeypatch):
    os.environ["OCSPMON_WEBHOOK_URL"] = "https://hooks.example.com/t/SECRETTOKEN"
    captured = {}

    def fake_validate(url):
        return "hooks.example.com", "203.0.113.5"

    def fake_pinned(method, url, host, ip, **kwargs):
        captured["method"] = method
        captured["url"] = url
        captured["json"] = kwargs.get("json")
        captured["allow_redirects"] = kwargs.get("allow_redirects")

    monkeypatch.setattr(m, "validate_outbound_url", fake_validate)
    monkeypatch.setattr(m, "_pinned_request", fake_pinned)

    m.dispatch_notifications("my-responder", "down", "Valid", "Error",
                             "responder unreachable", "2026-12-11T10:00:00Z")

    assert captured["method"] == "POST"
    assert captured["allow_redirects"] is False
    body = captured["json"]
    assert body == {
        "responder": "my-responder",
        "event": "down",
        "status": "Error",
        "previous_status": "Valid",
        "message": "responder unreachable",
        "timestamp": "2026-12-11T10:00:00Z",
    }


def test_webhook_blocked_url_is_swallowed(m, monkeypatch):
    os.environ["OCSPMON_WEBHOOK_URL"] = "http://169.254.169.254/latest"
    sent = {"n": 0}

    def boom(url):
        raise m.UnsafeURLError("destination is not permitted")

    monkeypatch.setattr(m, "validate_outbound_url", boom)
    monkeypatch.setattr(m, "_pinned_request",
                        lambda *a, **k: sent.__setitem__("n", sent["n"] + 1))
    # Must not raise and must not send.
    m.dispatch_notifications("r", "down", "Valid", "Error", "x", "t")
    assert sent["n"] == 0


def test_webhook_secret_never_logged_plaintext(m, monkeypatch, caplog):
    os.environ["OCSPMON_WEBHOOK_URL"] = "https://hooks.example.com/t/SUPERSECRET"
    monkeypatch.setattr(m, "validate_outbound_url",
                        lambda url: ("hooks.example.com", "203.0.113.5"))
    monkeypatch.setattr(m, "_pinned_request", lambda *a, **k: None)
    with caplog.at_level("INFO"):
        m.dispatch_notifications("r", "recovery", "Error", "Valid", "ok", "t")
    assert "SUPERSECRET" not in caplog.text


# --------------------------------------------------------------------------- #
# Email sink: uses stdlib smtplib, never logs the password, isolates failures
# --------------------------------------------------------------------------- #
def test_email_sends_via_smtplib(m, monkeypatch):
    os.environ["OCSPMON_SMTP_HOST"] = "smtp.example.com"
    os.environ["OCSPMON_SMTP_FROM"] = "mon@example.com"
    os.environ["OCSPMON_SMTP_TO"] = "ops@example.com"
    os.environ["OCSPMON_SMTP_USERNAME"] = "mon"
    os.environ["OCSPMON_SMTP_PASSWORD"] = "hunter2"

    events = []

    class FakeSMTP:
        def __init__(self, host, port, timeout=None):
            events.append(("init", host, port))

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def starttls(self, context=None):
            events.append(("starttls",))

        def login(self, user, password):
            events.append(("login", user, password))

        def send_message(self, msg):
            events.append(("send", msg["Subject"], msg["To"], msg.get_content()))

    monkeypatch.setattr(m.smtplib, "SMTP", FakeSMTP)
    m.dispatch_notifications("resp-1", "down", "Valid", "Revoked",
                             "cert revoked", "2026-12-11T10:00:00Z")

    kinds = [e[0] for e in events]
    assert kinds == ["init", "starttls", "login", "send"]
    send = [e for e in events if e[0] == "send"][0]
    assert "resp-1 DOWN" in send[1]
    assert send[2] == "ops@example.com"
    assert "Valid -> Revoked" in send[3]


def test_email_failure_is_isolated_and_password_not_logged(m, monkeypatch, caplog):
    os.environ["OCSPMON_SMTP_HOST"] = "smtp.example.com"
    os.environ["OCSPMON_SMTP_FROM"] = "mon@example.com"
    os.environ["OCSPMON_SMTP_TO"] = "ops@example.com"
    os.environ["OCSPMON_SMTP_PASSWORD"] = "topsecretpw"

    def boom(cfg, subject, body):
        raise OSError("connection refused")

    monkeypatch.setattr(m, "_send_email", boom)
    with caplog.at_level("INFO"):
        # Must not raise out of dispatch.
        m.dispatch_notifications("r", "recovery", "Error", "Valid", "ok", "t")
    assert "topsecretpw" not in caplog.text


# --------------------------------------------------------------------------- #
# Issue #58: non-secret notification config is UI-editable (DB-over-env), with
# secrets kept env-only; plus the admin-only "Send test" endpoint.
# --------------------------------------------------------------------------- #
def _reset_notify_settings(m):
    """Restore the seeded notification defaults so the shared module DB stays
    consistent for other tests."""
    db = m.raw_db()
    try:
        m._apply_settings(db, {
            "alert_failure_threshold": 3, "webhook_url": "",
            "smtp_host": "", "smtp_from": "", "smtp_to": "",
            "smtp_port": 587, "smtp_timeout": 10,
            "smtp_use_tls": True, "smtp_use_ssl": False,
        })
        db.commit()
    finally:
        db.close()


def test_alert_threshold_db_overrides_env(m):
    os.environ["OCSPMON_ALERT_FAILURE_THRESHOLD"] = "7"
    db = m.raw_db()
    try:
        m._apply_settings(db, {"alert_failure_threshold": 2})
        db.commit()
        # DB value wins over the conflicting env default.
        assert m.resolve_alert_failure_threshold(db) == 2
    finally:
        _reset_notify_settings(m)
        db.close()


def test_setting_env_fallback_when_row_absent(m):
    os.environ["OCSPMON_ALERT_FAILURE_THRESHOLD"] = "11"
    db = m.raw_db()
    try:
        db.execute("DELETE FROM settings WHERE key='alert_failure_threshold'")
        db.commit()
        # No DB row -> falls back to the live env value.
        assert m.resolve_alert_failure_threshold(db) == 11
    finally:
        m._apply_settings(db, {"alert_failure_threshold": 3})
        db.commit()
        db.close()


def test_resolvers_env_only_when_db_none(m):
    os.environ["OCSPMON_WEBHOOK_URL"] = "https://hooks.example.com/t/ENVTOKEN"
    os.environ["OCSPMON_SMTP_HOST"] = "smtp.env.example"
    os.environ["OCSPMON_SMTP_FROM"] = "mon@env.example"
    os.environ["OCSPMON_SMTP_TO"] = "ops@env.example"
    assert m.resolve_webhook_url(None) == "https://hooks.example.com/t/ENVTOKEN"
    cfg = m.resolve_smtp_config(None)
    assert cfg is not None and cfg["host"] == "smtp.env.example"


def test_webhook_url_db_overrides_env(m):
    os.environ["OCSPMON_WEBHOOK_URL"] = "https://env.example/t/ENV"
    db = m.raw_db()
    try:
        m._apply_settings(db, {"webhook_url": "https://db.example/t/DB"})
        db.commit()
        assert m.resolve_webhook_url(db) == "https://db.example/t/DB"
    finally:
        _reset_notify_settings(m)
        db.close()


def test_smtp_config_db_overrides_env_but_secret_stays_env(m):
    os.environ["OCSPMON_SMTP_HOST"] = "env-smtp.example"
    os.environ["OCSPMON_SMTP_FROM"] = "env@example"
    os.environ["OCSPMON_SMTP_TO"] = "envops@example"
    os.environ["OCSPMON_SMTP_PASSWORD"] = "pw-from-env"
    db = m.raw_db()
    try:
        m._apply_settings(db, {
            "smtp_host": "db-smtp.example", "smtp_from": "db@example",
            "smtp_to": "dbops@example", "smtp_port": 2525,
        })
        db.commit()
        cfg = m.resolve_smtp_config(db)
        assert cfg["host"] == "db-smtp.example"      # DB wins over env
        assert cfg["from"] == "db@example"
        assert cfg["to"] == ["dbops@example"]
        assert cfg["port"] == 2525
        # The password is a SECRET and is sourced only from the environment.
        assert cfg["password"] == "pw-from-env"
    finally:
        _reset_notify_settings(m)
        db.close()


def test_masked_webhook_is_not_persisted_over_real(m):
    db = m.raw_db()
    try:
        real = "https://hooks.example.com/t/REALTOKEN"
        m._apply_settings(db, {"webhook_url": real})
        db.commit()
        # The UI echoes the MASKED placeholder back on an unchanged save; the
        # real stored URL must survive.
        m._apply_settings(db, {"webhook_url": m._mask_secret_url(real)})
        db.commit()
        assert m.resolve_webhook_url(db) == real
    finally:
        _reset_notify_settings(m)
        db.close()


def test_settings_api_masks_webhook_and_hides_smtp_password(m):
    os.environ["OCSPMON_SMTP_PASSWORD"] = "supersecretpw"
    db = m.raw_db()
    try:
        m._apply_settings(db, {"webhook_url": "https://hooks.example.com/t/SECRETPATH"})
        db.commit()
    finally:
        db.close()
    try:
        client = m.app.test_client()
        body = client.get("/api/settings").get_json()
        blob = json.dumps(body)
        # The webhook URL is masked and the token path never appears in clear.
        assert "SECRETPATH" not in blob
        assert "•" in body["webhook_url"]
        assert body.get("webhook_url_set") is True
        # The SMTP password is not a settings key and never leaks via the API.
        assert "supersecretpw" not in blob
        assert "smtp_password" not in body
        assert body.get("smtp_password_set") is True
        # The CSRF-guarded reveal endpoint returns the real value (admin action).
        rv = client.post("/api/notifications/webhook-url",
                         headers={"X-Requested-With": "XMLHttpRequest"})
        assert rv.status_code == 200
        assert rv.get_json()["webhook_url"] == "https://hooks.example.com/t/SECRETPATH"
    finally:
        _reset_notify_settings(m)


def test_notifications_test_endpoint_requires_csrf(m):
    client = m.app.test_client()
    # No X-Requested-With -> rejected by the shared CSRF guard.
    r = client.post("/api/notifications/test")
    assert r.status_code == 403


def test_notifications_test_endpoint_reports_per_channel(m, monkeypatch):
    db = m.raw_db()
    try:
        m._apply_settings(db, {
            "webhook_url": "https://hooks.example.com/t/TESTTOKEN",
            "smtp_host": "smtp.example.com", "smtp_from": "mon@example.com",
            "smtp_to": "ops@example.com",
        })
        db.commit()
    finally:
        db.close()

    class FakeResp:
        status_code = 200

    monkeypatch.setattr(m, "validate_outbound_url",
                        lambda url: ("hooks.example.com", "203.0.113.5"))
    monkeypatch.setattr(m, "_pinned_request", lambda *a, **k: FakeResp())
    sent = {"email": 0}
    monkeypatch.setattr(m, "_send_email",
                        lambda cfg, s, b: sent.__setitem__("email", sent["email"] + 1))
    try:
        client = m.app.test_client()
        r = client.post("/api/notifications/test",
                        headers={"X-Requested-With": "XMLHttpRequest"})
        assert r.status_code == 200
        results = {x["channel"]: x for x in r.get_json()["results"]}
        assert results["webhook"]["configured"] is True
        assert results["webhook"]["ok"] is True
        assert results["email"]["configured"] is True
        assert results["email"]["ok"] is True
        assert sent["email"] == 1
        # No responder has a Kuma push URL in this suite.
        assert results["kuma"]["configured"] is False
        # Details must not echo the token-bearing URL.
        assert "TESTTOKEN" not in json.dumps(r.get_json())
    finally:
        _reset_notify_settings(m)
