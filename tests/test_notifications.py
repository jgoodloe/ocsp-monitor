"""Tests for issue 36 (pluggable notification channels): transition detection,
flap suppression, and the email/webhook sinks' fail-safe/no-op behaviour."""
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
