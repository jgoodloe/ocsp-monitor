"""Tests for v1.6.4: reachability retries, degraded/"Warning" severity, the
configurable per-responder warning_mode, and the DNS/IP + TCP-probe diagnostics
captured in the network record."""
import os
import importlib.util
from datetime import datetime, timezone, timedelta

import pytest

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from cryptography.x509 import ocsp as x509_ocsp

APP_PATH = os.path.join(os.path.dirname(__file__), "..", "app", "app.py")


@pytest.fixture(scope="module")
def m(tmp_path_factory):
    d = tmp_path_factory.mktemp("reach")
    os.environ["DATA_DIR"] = str(d)
    os.environ["DB_PATH"] = str(d / "reach.db")
    os.environ["OCSPMON_ALLOW_OPEN_MODE"] = "true"
    os.environ["TRUSTED_PROXY_HOPS"] = "0"
    spec = importlib.util.spec_from_file_location("ocsp_reach_under_test", APP_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="module")
def chain():
    now = datetime.now(timezone.utc)
    ikey = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    iname = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Reach CA")])
    issuer = (x509.CertificateBuilder().subject_name(iname).issuer_name(iname)
              .public_key(ikey.public_key()).serial_number(1)
              .not_valid_before(now - timedelta(days=1))
              .not_valid_after(now + timedelta(days=3650))
              .add_extension(x509.BasicConstraints(ca=True, path_length=None),
                             critical=True)
              .sign(ikey, hashes.SHA256()))
    lkey = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "leaf")]))
            .issuer_name(iname).public_key(lkey.public_key()).serial_number(42)
            .not_valid_before(now - timedelta(days=30))
            .not_valid_after(now + timedelta(days=200))
            .sign(ikey, hashes.SHA256()))
    pem = serialization.Encoding.PEM
    return {"ikey": ikey, "issuer": issuer, "leaf": leaf,
            "cert_pem": leaf.public_bytes(pem).decode(),
            "issuer_pem": issuer.public_bytes(pem).decode()}


def _good_der(chain):
    now = datetime.now(timezone.utc)
    return (x509_ocsp.OCSPResponseBuilder()
            .add_response(cert=chain["leaf"], issuer=chain["issuer"],
                          algorithm=hashes.SHA1(),
                          cert_status=x509_ocsp.OCSPCertStatus.GOOD,
                          this_update=now - timedelta(minutes=5),
                          next_update=now + timedelta(hours=12),
                          revocation_time=None, revocation_reason=None)
            .responder_id(x509_ocsp.OCSPResponderEncoding.NAME, chain["issuer"])
            .sign(chain["ikey"], hashes.SHA256())
            .public_bytes(serialization.Encoding.DER))


class _FakeResp:
    def __init__(self, der):
        self.status_code = 200
        self.content = der
        self.headers = {"Content-Type": "application/ocsp-response"}


def _stub_resolve(monkeypatch, m, ips=("203.0.113.9", "203.0.113.10")):
    monkeypatch.setattr(m, "validate_outbound_url",
                        lambda u, return_resolved=False: (
                            ("resp.test", ips[0], list(ips), 80)
                            if return_resolved else ("resp.test", ips[0])))


# --------------------------------------------------------------------------- #
# Status derivation
# --------------------------------------------------------------------------- #
def test_derive_status_degraded_is_warning(m):
    checks = [{"key": "reachable", "label": "x", "status": "pass", "message": "ok"}]
    assert m._derive_status(checks, None, degraded=True) == "Warning"
    assert m._derive_status(checks, None, degraded=False) == "Valid"


def test_derive_status_unreachable_severity(m):
    checks = [{"key": "reachable", "label": "x", "status": "fail", "message": "down"}]
    assert m._derive_status(checks, None, unreachable_severity="error") == "Error"
    assert m._derive_status(checks, None, unreachable_severity="warning") == "Warning"


def test_is_up_respects_warning_mode(m):
    assert m._is_up("Warning", "not_valid", warning_up=True) is True
    assert m._is_up("Warning", "not_valid", warning_up=False) is False
    assert m._is_up("Valid", "not_valid", warning_up=False) is True
    assert m._is_up("Error", "not_valid", warning_up=True) is False


# --------------------------------------------------------------------------- #
# run_ocsp_check: retries, diagnostics, net record
# --------------------------------------------------------------------------- #
def test_first_attempt_success_is_valid(monkeypatch, m, chain):
    _stub_resolve(monkeypatch, m)
    monkeypatch.setattr(m, "_pinned_request",
                        lambda *a, **k: _FakeResp(_good_der(chain)))
    res = m.run_ocsp_check(chain["cert_pem"], chain["issuer_pem"],
                           "http://resp.test/ocsp", m.FOUNDATIONAL_KEYS,
                           retries=2, backoff_ms=0)
    assert res.status == "Valid"
    assert res.net["attempts"] == 1
    assert res.net["ip_used"] == "203.0.113.9"
    assert res.net["resolved_ips"] == ["203.0.113.9", "203.0.113.10"]
    assert res.net["probes"] == []          # no probe on the success path


def test_recovered_after_retry_is_warning(monkeypatch, m, chain):
    _stub_resolve(monkeypatch, m)
    calls = {"n": 0}

    def flaky(*a, **k):
        calls["n"] += 1
        if calls["n"] == 1:
            raise m.requests.exceptions.ConnectionError("boom")
        return _FakeResp(_good_der(chain))

    monkeypatch.setattr(m, "_pinned_request", flaky)
    res = m.run_ocsp_check(chain["cert_pem"], chain["issuer_pem"],
                           "http://resp.test/ocsp", m.FOUNDATIONAL_KEYS,
                           retries=2, backoff_ms=0)
    assert res.status == "Warning"          # recovered after a retry -> degraded
    assert res.net["attempts"] == 2
    reachable = next(c for c in res.checks if c["key"] == "reachable")
    assert reachable["status"] == "pass" and "2 attempts" in reachable["message"]


def test_all_attempts_fail_records_probes(monkeypatch, m, chain):
    _stub_resolve(monkeypatch, m)
    monkeypatch.setattr(m, "_pinned_request",
                        lambda *a, **k: (_ for _ in ()).throw(
                            m.requests.exceptions.ConnectionError("down")))
    probed = {"ports": []}

    def fake_probe(ips, port, timeout=3.0):
        probed["ports"].append(port)
        return [{"ip": ips[0], "reachable": True, "ms": 5},
                {"ip": ips[1], "reachable": False, "ms": None}]

    monkeypatch.setattr(m, "_tcp_probe", fake_probe)
    # Default severity -> Error.
    res = m.run_ocsp_check(chain["cert_pem"], chain["issuer_pem"],
                           "http://resp.test/ocsp", m.FOUNDATIONAL_KEYS,
                           retries=2, backoff_ms=0, unreachable_severity="error")
    assert res.status == "Error"
    assert res.net["attempts"] == 3         # retries + 1
    assert len(res.net["probes"]) == 2
    assert res.net["probes"][0]["reachable"] is True
    reachable = next(c for c in res.checks if c["key"] == "reachable")
    assert reachable["status"] == "fail" and "3 attempts" in reachable["message"]
    assert probed["ports"] == [80]
    # Same failure, severity=warning -> Warning instead of Error.
    res2 = m.run_ocsp_check(chain["cert_pem"], chain["issuer_pem"],
                            "http://resp.test/ocsp", m.FOUNDATIONAL_KEYS,
                            retries=0, backoff_ms=0, unreachable_severity="warning")
    assert res2.status == "Warning"


# --------------------------------------------------------------------------- #
# Config resolution (global default + per-responder override)
# --------------------------------------------------------------------------- #
def test_warning_config_resolution(m):
    db = m.raw_db()

    class Row(dict):
        def keys(self):
            return super().keys()

    inherit = Row(check_retries=None, unreachable_severity=None, warning_mode=None)
    override = Row(check_retries=5, unreachable_severity="warning", warning_mode="down")
    # Inherit -> the seeded global defaults.
    assert m.resolve_check_retries(db, inherit) == m.DEFAULT_CHECK_RETRIES
    assert m.resolve_unreachable_severity(db, inherit) == m.DEFAULT_UNREACHABLE_SEVERITY
    assert m.resolve_warning_mode(db, inherit) == m.DEFAULT_WARNING_MODE
    # Override wins.
    assert m.resolve_check_retries(db, override) == 5
    assert m.resolve_unreachable_severity(db, override) == "warning"
    assert m.resolve_warning_mode(db, override) == "down"
    db.close()


def test_history_stores_net_on_status_change(monkeypatch, m, chain):
    """An end-to-end check writes the net diagnostics onto the status-change row
    and the history API returns them parsed."""
    client = m.app.test_client()
    pem = chain["cert_pem"]
    rid = client.post("/api/responders",
                      json={"cert_alias": "reach", "cert_pem": pem,
                            "issuer_pem": chain["issuer_pem"],
                            "ocsp_uri": "http://resp.test/ocsp"},
                      headers={"X-Requested-With": "XMLHttpRequest"}).get_json()["id"]
    _stub_resolve(monkeypatch, m)
    monkeypatch.setattr(m, "_pinned_request",
                        lambda *a, **k: _FakeResp(_good_der(chain)))
    db = m.raw_db()
    row = db.execute("SELECT * FROM responders WHERE id=?", (rid,)).fetchone()
    m.check_responder(db, row)   # Unknown -> Valid: a status change
    db.close()
    rows = client.get(f"/api/responders/{rid}/history").get_json()
    assert rows and rows[0]["net"]["ip_used"] == "203.0.113.9"
    assert rows[0]["net"]["resolved_ips"] == ["203.0.113.9", "203.0.113.10"]
