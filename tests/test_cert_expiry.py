"""Tests for issue #42: Subject/issuer certificate expiry warning.

The suite already validates OCSP *response* freshness; the `cert_expiry` test
adds a warning when the monitored certificate's own `notAfter` is within a
configurable lead time (or already past).
"""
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
    d = tmp_path_factory.mktemp("data")
    os.environ["DATA_DIR"] = str(d)
    os.environ["DB_PATH"] = str(d / "certexp.db")
    os.environ["TRUSTED_PROXY_HOPS"] = "0"
    os.environ["OCSPMON_ALLOW_OPEN_MODE"] = "true"
    spec = importlib.util.spec_from_file_location("ocsp_certexp_under_test", APP_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _csrf():
    return {"X-Requested-With": "XMLHttpRequest"}


# --------------------------------------------------------------------------- #
# Helpers: build a leaf (with a chosen notAfter), its issuer, and a GOOD OCSP
# response loaded back into a response object (as run_ocsp_check would see it).
# --------------------------------------------------------------------------- #
def _issuer_and_leaf(leaf_not_after):
    now = datetime.now(timezone.utc)
    ikey = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    iname = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Expiry CA")])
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
            .not_valid_after(leaf_not_after)
            .sign(ikey, hashes.SHA256()))
    return ikey, issuer, leaf


def _good_response(ikey, issuer, leaf):
    now = datetime.now(timezone.utc)
    der = (x509_ocsp.OCSPResponseBuilder()
           .add_response(cert=leaf, issuer=issuer, algorithm=hashes.SHA1(),
                         cert_status=x509_ocsp.OCSPCertStatus.GOOD,
                         this_update=now - timedelta(minutes=5),
                         next_update=now + timedelta(hours=12),
                         revocation_time=None, revocation_reason=None)
           .responder_id(x509_ocsp.OCSPResponderEncoding.NAME, issuer)
           .sign(ikey, hashes.SHA256())
           .public_bytes(serialization.Encoding.DER))
    return x509_ocsp.load_der_ocsp_response(der)


def _eval_expiry(m, leaf_not_after, lead_days):
    """Run only the cert_expiry test and return its check dict."""
    ikey, issuer, leaf = _issuer_and_leaf(leaf_not_after)
    resp = _good_response(ikey, issuer, leaf)
    checks, _ = m._evaluate_tests(
        ["cert_expiry"], resp, None, None, issuer, leaf,
        cert_expiry_warn_days=lead_days)
    return next(c for c in checks if c["key"] == "cert_expiry")


# --------------------------------------------------------------------------- #
# Core logic: within lead time / healthy / already expired / disabled
# --------------------------------------------------------------------------- #
def test_within_lead_time_fails(m):
    now = datetime.now(timezone.utc)
    c = _eval_expiry(m, now + timedelta(days=10), lead_days=30)
    assert c["status"] == "fail"
    assert "within the 30-day lead time" in c["message"]


def test_healthy_passes(m):
    now = datetime.now(timezone.utc)
    c = _eval_expiry(m, now + timedelta(days=200), lead_days=30)
    assert c["status"] == "pass"
    assert "beyond the 30-day lead time" in c["message"]


def test_already_expired_fails(m):
    now = datetime.now(timezone.utc)
    c = _eval_expiry(m, now - timedelta(days=5), lead_days=30)
    assert c["status"] == "fail"
    assert "has expired" in c["message"]


def test_zero_lead_time_disables_test(m):
    # Selected but lead time 0 -> never fails, even when expiry is imminent.
    now = datetime.now(timezone.utc)
    c = _eval_expiry(m, now + timedelta(days=1), lead_days=0)
    assert c["status"] == "pass"
    assert "no expiry lead time configured" in c["message"]


def test_expired_fails_even_with_zero_lead(m):
    # An already-expired cert is a hard fail regardless of lead time.
    now = datetime.now(timezone.utc)
    c = _eval_expiry(m, now - timedelta(days=1), lead_days=0)
    assert c["status"] == "fail"
    assert "has expired" in c["message"]


def test_cert_expiry_opt_in_not_in_defaults(m):
    assert "cert_expiry" not in m.DEFAULT_TESTS
    assert "cert_expiry" in m.ALL_TEST_KEYS
    assert m.test_group("cert_expiry") == "evaluation"


# --------------------------------------------------------------------------- #
# Threshold resolution: per-responder override wins over the global default.
# --------------------------------------------------------------------------- #
def test_resolve_cert_expiry_warn_days(m):
    db = m.raw_db()
    try:
        db.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)",
                   ("default_cert_expiry_warn_days", "14"))
        db.commit()
        # Inherit the global default.
        assert m.resolve_cert_expiry_warn_days(db, {"cert_expiry_warn_days": None}) == 14
        # Per-responder override wins.
        assert m.resolve_cert_expiry_warn_days(db, {"cert_expiry_warn_days": 45}) == 45
        # Explicit 0 override (disable) is honoured, not treated as "unset".
        assert m.resolve_cert_expiry_warn_days(db, {"cert_expiry_warn_days": 0}) == 0
    finally:
        db.close()


# --------------------------------------------------------------------------- #
# Registry / API / persistence
# --------------------------------------------------------------------------- #
def test_tests_catalogue_lists_cert_expiry(m):
    client = m.app.test_client()
    tests = client.get("/api/tests").get_json()
    entry = next(t for t in tests if t["key"] == "cert_expiry")
    assert entry["group"] == "evaluation"
    assert entry["label"]


def test_responder_persists_per_responder_lead_time(m):
    client = m.app.test_client()
    pem = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"
    # Create inheriting (None).
    r = client.post("/api/responders",
                    json={"cert_alias": "ce", "cert_pem": pem, "issuer_pem": pem},
                    headers=_csrf())
    assert r.status_code == 201, r.get_data(as_text=True)
    rid = r.get_json()["id"]
    assert r.get_json()["cert_expiry_warn_days"] is None

    # Set an override.
    r = client.put(f"/api/responders/{rid}",
                   json={"cert_expiry_warn_days": 21}, headers=_csrf())
    assert r.status_code == 200
    assert r.get_json()["cert_expiry_warn_days"] == 21

    # GET round-trips it.
    got = client.get(f"/api/responders/{rid}").get_json()
    assert got["cert_expiry_warn_days"] == 21

    # Clear it back to inherit.
    r = client.put(f"/api/responders/{rid}",
                   json={"cert_expiry_warn_days": None}, headers=_csrf())
    assert r.get_json()["cert_expiry_warn_days"] is None


def test_settings_default_lead_time_roundtrip(m):
    client = m.app.test_client()
    r = client.put("/api/settings",
                   json={"default_cert_expiry_warn_days": 30}, headers=_csrf())
    assert r.status_code == 200
    assert str(r.get_json()["default_cert_expiry_warn_days"]) == "30"
