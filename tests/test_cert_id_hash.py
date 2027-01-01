"""Tests for issue #31: optional SHA-256 OCSP CertID per responder.

Requests are built with a SHA-1 CertID by default (the RFC 6960 baseline
identifier, not a security primitive), so existing responders are unaffected.
A responder may opt in to a SHA-256 CertID instead. The `cert_id_match`
verification compares the response's CertID serial number, which is identical
under either hash, so it validates correctly in both cases.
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
    os.environ["DB_PATH"] = str(d / "certid.db")
    os.environ["TRUSTED_PROXY_HOPS"] = "0"
    os.environ["OCSPMON_ALLOW_OPEN_MODE"] = "true"
    spec = importlib.util.spec_from_file_location("ocsp_certid_under_test", APP_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _csrf():
    return {"X-Requested-With": "XMLHttpRequest"}


# --------------------------------------------------------------------------- #
# Crypto fixtures: an issuer + leaf, and a GOOD response that echoes whichever
# CertID hash the request used (as a well-behaved responder would).
# --------------------------------------------------------------------------- #
@pytest.fixture(scope="module")
def chain():
    now = datetime.now(timezone.utc)
    ikey = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    iname = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CertID CA")])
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
    return {
        "ikey": ikey, "issuer": issuer, "leaf": leaf,
        "cert_pem": leaf.public_bytes(pem).decode(),
        "issuer_pem": issuer.public_bytes(pem).decode(),
    }


def _good_response_der(chain, algorithm, serial=None):
    now = datetime.now(timezone.utc)
    leaf = chain["leaf"]
    if serial is not None and serial != leaf.serial_number:
        # Build a leaf copy with a different serial to simulate a CertID mismatch.
        lkey = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        leaf = (x509.CertificateBuilder()
                .subject_name(leaf.subject).issuer_name(chain["issuer"].subject)
                .public_key(lkey.public_key()).serial_number(serial)
                .not_valid_before(now - timedelta(days=30))
                .not_valid_after(now + timedelta(days=200))
                .sign(chain["ikey"], hashes.SHA256()))
    return (x509_ocsp.OCSPResponseBuilder()
            .add_response(cert=leaf, issuer=chain["issuer"], algorithm=algorithm,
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


def _run(monkeypatch, m, chain, cert_id_hash, tests, resp_serial=None):
    """Drive run_ocsp_check with the network stubbed, capturing the request that
    would be sent and returning (captured_request, OCSPResult)."""
    captured = {}

    def fake_pinned(method, uri, host, ip, data=None, headers=None,
                    timeout=None, allow_redirects=None):
        req = x509_ocsp.load_der_ocsp_request(data)
        captured["request"] = req
        # Echo the request's CertID hash algorithm, as a responder would.
        der = _good_response_der(chain, req.hash_algorithm, serial=resp_serial)
        return _FakeResp(der)

    monkeypatch.setattr(m, "validate_outbound_url",
                        lambda u, return_resolved=False: (
                            ("resp.test", "203.0.113.9", ["203.0.113.9"], 80)
                            if return_resolved else ("resp.test", "203.0.113.9")))
    monkeypatch.setattr(m, "_pinned_request", fake_pinned)
    res = m.run_ocsp_check(
        chain["cert_pem"], chain["issuer_pem"], "http://resp.test/ocsp",
        tests, cert_id_hash=cert_id_hash)
    return captured["request"], res


# --------------------------------------------------------------------------- #
# Request builder uses the selected algorithm.
# --------------------------------------------------------------------------- #
def test_request_builder_defaults_to_sha1(monkeypatch, m, chain):
    # No cert_id_hash argument at all -> SHA-1 (byte-for-byte as before).
    captured = {}

    def fake_pinned(method, uri, host, ip, data=None, headers=None,
                    timeout=None, allow_redirects=None):
        captured["request"] = x509_ocsp.load_der_ocsp_request(data)
        der = _good_response_der(chain, captured["request"].hash_algorithm)
        return _FakeResp(der)

    monkeypatch.setattr(m, "validate_outbound_url",
                        lambda u, return_resolved=False: (
                            ("resp.test", "203.0.113.9", ["203.0.113.9"], 80)
                            if return_resolved else ("resp.test", "203.0.113.9")))
    monkeypatch.setattr(m, "_pinned_request", fake_pinned)
    m.run_ocsp_check(chain["cert_pem"], chain["issuer_pem"],
                     "http://resp.test/ocsp", m.FOUNDATIONAL_KEYS)
    assert isinstance(captured["request"].hash_algorithm, hashes.SHA1)


def test_request_builder_sha1_explicit(monkeypatch, m, chain):
    req, _ = _run(monkeypatch, m, chain, "sha1", m.FOUNDATIONAL_KEYS)
    assert isinstance(req.hash_algorithm, hashes.SHA1)


def test_request_builder_sha256_opt_in(monkeypatch, m, chain):
    req, _ = _run(monkeypatch, m, chain, "sha256", m.FOUNDATIONAL_KEYS)
    assert isinstance(req.hash_algorithm, hashes.SHA256)


def test_unknown_hash_falls_back_to_sha1(monkeypatch, m, chain):
    req, _ = _run(monkeypatch, m, chain, "md5-nonsense", m.FOUNDATIONAL_KEYS)
    assert isinstance(req.hash_algorithm, hashes.SHA1)


# --------------------------------------------------------------------------- #
# cert_id_match validates under both hashes.
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("hash_name", ["sha1", "sha256"])
def test_cert_id_match_passes_under_both_hashes(monkeypatch, m, chain, hash_name):
    _, res = _run(monkeypatch, m, chain, hash_name,
                  m.FOUNDATIONAL_KEYS + ["cert_status", "cert_id_match"])
    cid = next(c for c in res.checks if c["key"] == "cert_id_match")
    assert cid["status"] == "pass", res.message


@pytest.mark.parametrize("hash_name", ["sha1", "sha256"])
def test_cert_id_match_detects_wrong_serial(monkeypatch, m, chain, hash_name):
    # Responder answers about a different serial -> mismatch, under either hash.
    _, res = _run(monkeypatch, m, chain, hash_name,
                  m.FOUNDATIONAL_KEYS + ["cert_id_match"], resp_serial=99)
    cid = next(c for c in res.checks if c["key"] == "cert_id_match")
    assert cid["status"] == "fail"


# --------------------------------------------------------------------------- #
# Defaults and normalization.
# --------------------------------------------------------------------------- #
def test_default_constant_is_sha1(m):
    assert m.DEFAULT_CERT_ID_HASH == "sha1"
    assert m._normalize_cert_id_hash("sha256") == "sha256"
    assert m._normalize_cert_id_hash("SHA1") == "sha1"
    assert m._normalize_cert_id_hash("") == "sha1"
    assert m._normalize_cert_id_hash(None) == "sha1"
    assert m._normalize_cert_id_hash("bogus") == "sha1"


# --------------------------------------------------------------------------- #
# Resolution: per-responder override wins over the global default.
# --------------------------------------------------------------------------- #
def test_resolve_cert_id_hash(m):
    db = m.raw_db()
    try:
        db.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)",
                   ("default_cert_id_hash", "sha256"))
        db.commit()
        # Inherit the global default when unset.
        assert m.resolve_cert_id_hash(db, {"cert_id_hash": None}) == "sha256"
        assert m.resolve_cert_id_hash(db, {"cert_id_hash": ""}) == "sha256"
        # Per-responder override wins.
        assert m.resolve_cert_id_hash(db, {"cert_id_hash": "sha1"}) == "sha1"
        # Unknown stored value falls back to sha1 (fail closed).
        assert m.resolve_cert_id_hash(db, {"cert_id_hash": "weird"}) == "sha1"
    finally:
        db.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)",
                   ("default_cert_id_hash", "sha1"))
        db.commit()
        db.close()


# --------------------------------------------------------------------------- #
# API persistence / validation.
# --------------------------------------------------------------------------- #
def test_responder_persists_cert_id_hash(m):
    client = m.app.test_client()
    pem = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"
    # Create inheriting (None).
    r = client.post("/api/responders",
                    json={"cert_alias": "ci", "cert_pem": pem, "issuer_pem": pem},
                    headers=_csrf())
    assert r.status_code == 201, r.get_data(as_text=True)
    rid = r.get_json()["id"]
    assert r.get_json()["cert_id_hash"] is None

    # Opt in to sha256.
    r = client.put(f"/api/responders/{rid}",
                   json={"cert_id_hash": "sha256"}, headers=_csrf())
    assert r.status_code == 200
    assert r.get_json()["cert_id_hash"] == "sha256"

    # GET round-trips it.
    assert client.get(f"/api/responders/{rid}").get_json()["cert_id_hash"] == "sha256"

    # Clear back to inherit.
    r = client.put(f"/api/responders/{rid}",
                   json={"cert_id_hash": None}, headers=_csrf())
    assert r.get_json()["cert_id_hash"] is None


def test_responder_rejects_invalid_cert_id_hash(m):
    client = m.app.test_client()
    pem = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"
    r = client.post("/api/responders",
                    json={"cert_alias": "bad", "cert_pem": pem, "issuer_pem": pem,
                          "cert_id_hash": "md5"},
                    headers=_csrf())
    assert r.status_code == 400
    assert any("cert_id_hash" in e for e in r.get_json()["errors"])


def test_settings_default_cert_id_hash_roundtrip(m):
    client = m.app.test_client()
    r = client.put("/api/settings",
                   json={"default_cert_id_hash": "sha256"}, headers=_csrf())
    assert r.status_code == 200
    assert r.get_json()["default_cert_id_hash"] == "sha256"
    # Unknown value is coerced to sha1 (never stored as garbage).
    r = client.put("/api/settings",
                   json={"default_cert_id_hash": "nope"}, headers=_csrf())
    assert r.get_json()["default_cert_id_hash"] == "sha1"
