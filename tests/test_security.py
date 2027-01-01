"""Regression tests for the two security fixes:

  * SSRF egress validation + DNS-rebinding-safe IP pinning.
  * XSS-safe dashboard rendering (no attacker text in inline handlers).

These are intentionally narrow: they guard the exact behaviours the security
review changed, so a future edit that reintroduces either flaw fails CI.
"""
import os
import socket
import threading
import importlib.util
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

APP_PATH = os.path.join(os.path.dirname(__file__), "..", "app", "app.py")
TEMPLATE_PATH = os.path.join(os.path.dirname(__file__), "..", "app", "templates", "index.html")


@pytest.fixture(scope="module")
def m(tmp_path_factory):
    """Import app.py against a throwaway database, directly exposed (no proxy)."""
    d = tmp_path_factory.mktemp("data")
    os.environ["DATA_DIR"] = str(d)
    os.environ["DB_PATH"] = str(d / "test.db")
    os.environ["TRUSTED_PROXY_HOPS"] = "0"
    # These tests exercise the (unauthenticated) API surface directly, so run the
    # app in explicit open mode rather than configuring auth.
    os.environ["OCSPMON_ALLOW_OPEN_MODE"] = "true"
    spec = importlib.util.spec_from_file_location("ocsp_app_under_test", APP_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# --------------------------------------------------------------------------- #
# SSRF: validation blocks dangerous destinations and returns a pinned IP
# --------------------------------------------------------------------------- #
@pytest.fixture
def fake_dns(monkeypatch, m):
    """Resolve test hostnames deterministically, without real DNS."""
    table = {
        "public.test": "93.184.216.34",
        "rebind.test": "127.0.0.1",          # pretends to be public, points to loopback
        "metadata.test": "169.254.169.254",
        "private.test": "10.1.2.3",
    }

    def fake_getaddrinfo(host, port, *args, **kwargs):
        if host not in table:
            raise socket.gaierror(f"no such host: {host}")
        ip = table[host]
        family = socket.AF_INET6 if ":" in ip else socket.AF_INET
        return [(family, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (ip, port or 0))]

    monkeypatch.setattr(m.socket, "getaddrinfo", fake_getaddrinfo)
    return table


def test_validate_returns_host_and_pinned_ip(fake_dns, m):
    host, ip = m.validate_outbound_url("http://public.test/ocsp")
    assert host == "public.test"
    assert ip == "93.184.216.34"


@pytest.mark.parametrize("url", [
    "http://rebind.test/x",       # resolves to loopback
    "http://metadata.test/x",     # cloud metadata
    "http://private.test/x",      # RFC1918 (blocked by default)
    "ftp://public.test/x",        # non-http scheme
    "http:///nohost",             # missing host
    "",                           # empty
])
def test_validate_blocks_unsafe(fake_dns, m, url):
    with pytest.raises(m.UnsafeURLError):
        m.validate_outbound_url(url)


@pytest.mark.parametrize("url", [
    "http://public.test:abc/x",    # non-numeric port
    "http://public.test:99999/x",  # out of range (> 65535)
    "http://public.test:-1/x",     # negative
])
def test_validate_malformed_port_raises_unsafe_url_error(fake_dns, m, url):
    """A malformed/out-of-range port makes urlsplit(...).port raise ValueError on
    access; it must surface as UnsafeURLError, not an unhandled 500."""
    with pytest.raises(m.UnsafeURLError):
        m.validate_outbound_url(url)


# --------------------------------------------------------------------------- #
# SSRF: the pinned adapter connects to the vetted IP, preserving Host/TLS name
# --------------------------------------------------------------------------- #
def test_pinned_adapter_rewrites_host_keeps_host_header(m):
    import requests
    adapter = m._PinnedIPAdapter("example.com", "93.184.216.34", is_https=False)
    req = requests.Request("POST", "http://example.com:8080/ocsp", data=b"x").prepare()

    captured = {}
    orig_send = requests.adapters.HTTPAdapter.send

    def fake_parent_send(self, request, **kwargs):
        captured["url"] = request.url
        captured["host"] = request.headers.get("Host")

        class _Resp:
            status_code = 200
            content = b""
        return _Resp()

    requests.adapters.HTTPAdapter.send = fake_parent_send
    try:
        adapter.send(req)
    finally:
        requests.adapters.HTTPAdapter.send = orig_send

    assert captured["url"] == "http://93.184.216.34:8080/ocsp"
    assert captured["host"] == "example.com:8080"


def test_pinned_adapter_tls_kwargs_only_for_https(m):
    https = m._PinnedIPAdapter("h.test", "1.2.3.4", is_https=True)
    http = m._PinnedIPAdapter("h.test", "1.2.3.4", is_https=False)
    assert https.poolmanager.connection_pool_kw.get("server_hostname") == "h.test"
    assert https.poolmanager.connection_pool_kw.get("assert_hostname") == "h.test"
    # Plain-HTTP pools reject those kwargs, so they must NOT be set there.
    assert "server_hostname" not in http.poolmanager.connection_pool_kw
    assert "assert_hostname" not in http.poolmanager.connection_pool_kw


def test_pinned_request_end_to_end(monkeypatch, m):
    """A real pinned request reaches the vetted IP with the right Host header."""
    seen = {}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers.get("Content-Length", 0)))
            seen["host"] = self.headers.get("Host")
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *a):  # silence
            pass

    srv = HTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    # Allow loopback just for this test so validation lets the request through.
    monkeypatch.setattr(m, "OCSP_ALLOWED_HOSTS", ["127.0.0.1"])
    try:
        host, ip = m.validate_outbound_url(f"http://127.0.0.1:{port}/ocsp")
        resp = m._pinned_request("POST", f"http://127.0.0.1:{port}/ocsp", host, ip,
                                 data=b"hello", timeout=5, allow_redirects=False)
        assert resp.status_code == 200
        assert resp.text == "ok"
        assert seen["host"] == f"127.0.0.1:{port}"
    finally:
        srv.shutdown()


# --------------------------------------------------------------------------- #
# XSS: the dashboard must not interpolate attacker text into inline handlers
# --------------------------------------------------------------------------- #
def test_template_has_no_alias_in_inline_handlers():
    html = open(TEMPLATE_PATH, encoding="utf-8").read()
    # The vulnerable pattern embedded cert_alias in a single-quoted JS string
    # inside an onclick attribute, where HTML-entity decoding undid the escape.
    assert "cert_alias)}')" not in html
    assert "esc(r.cert_alias)}'" not in html
    # Handlers should pass only the integer id and resolve the alias from state.
    assert "aliasFor" in html
    assert "showHist(${r.id})" in html
    assert "delRow(${r.id})" in html


def test_viewer_ui_gating_and_error_surfacing():
    """A read-only viewer must not be shown admin-only controls, and a failed
    on-demand check must surface the server's message (e.g. the role 403)
    rather than a generic 'Check failed.' The server enforces the role too
    (see tests/test_auth.py); this pins the cosmetic UI contract."""
    html = open(TEMPLATE_PATH, encoding="utf-8").read()
    # The CSS rule that hides admin-only controls for a viewer, and the body
    # class that activates it, both exist.
    assert "body.role-viewer .admin-only" in html
    assert "classList.toggle('role-viewer'" in html
    # The role is derived from auth state: active gate + non-admin => viewer.
    assert "AUTH_ACTIVE && !IS_ADMIN" in html
    # The mutating row actions carry the admin-only class; History (a read) does
    # not, so viewers keep it.
    assert 'admin-only" onclick="checkNow(${r.id})"' in html
    assert 'admin-only" onclick="editRow(${r.id})"' in html
    assert 'admin-only" onclick="delRow(${r.id})"' in html
    assert 'tiny" onclick="showHist(${r.id})"' in html  # History stays ungated
    # checkNow surfaces the server's JSON message instead of a hardcoded string.
    assert "data.message || ('Check failed (HTTP '" in html
    assert "'Check failed.'" not in html  # the old hardcoded generic is gone


def test_token_ui_is_surgical_and_xss_safe():
    """The admin token-management UI (#59) is wrapped in the agreed markers, is
    gated on admin, and never threads the token name/secret through an inline
    handler attribute (same XSS-safety contract as the responder table)."""
    html = open(TEMPLATE_PATH, encoding="utf-8").read()
    # Localised, delimited edits so parallel edits to this file stay mergeable.
    assert "<!-- BEGIN token-ui -->" in html and "<!-- END token-ui -->" in html
    assert "// === token-ui start ===" in html and "// === token-ui end ===" in html
    # The toolbar button is hidden by default; it is revealed only for an admin
    # session (is_admin from /api/auth/me).
    assert 'id="tokensBtn" style="display:none"' in html
    assert "me.is_admin" in html
    # Revoke passes only the integer id and resolves the name from state.
    assert "revokeToken(${t.id})" in html
    assert "tokenNameFor" in html
    # The one-time plaintext is placed via .value (not innerHTML) and the list
    # renders names through esc().
    assert "secret.value = data.token" in html
    assert "esc(t.name)" in html


def test_history_detail_expand_is_wired_and_xss_safe():
    """A history row carrying per-check detail is clickable and expands into a
    breakdown. The toggle passes only the DOM element (no user content threaded
    through the inline handler), and every check field renders through esc()."""
    html = open(TEMPLATE_PATH, encoding="utf-8").read()
    assert "function renderCheckDetail(checks)" in html
    assert "function toggleHistDetail(row)" in html
    # Rows with detail are expandable; the handler receives `this`, never a
    # server-provided string (same XSS contract as the responder table).
    assert 'onclick="toggleHistDetail(this)"' in html
    assert "renderCheckDetail(checks)" in html
    # Per-check label/status/message all pass through esc(); the status drives a
    # pill class only after esc().
    assert "esc(c.status" in html and "esc(c.label" in html and "esc(c.message)" in html
    assert 'class="pill ${st}"' in html


def test_network_diagnostics_render_is_xss_safe_and_wired():
    """The history network-diagnostics panel and the new retry/severity form
    fields are present, and every net field renders through esc()."""
    html = open(TEMPLATE_PATH, encoding="utf-8").read()
    assert "function renderNetDetail(net)" in html
    assert "renderNetDetail(h.net)" in html
    # Host / resolved IPs / ip_used / probe IPs all pass through esc().
    assert "esc(net.host" in html and "esc(net.ip_used" in html
    assert "net.resolved_ips || []).map(esc)" in html
    assert "esc(p.ip)" in html
    # A Warning status has its own badge style.
    assert ".badge.Warning" in html
    # Per-responder retry / severity / warning-mode controls exist.
    for fid in ('id="f_retries"', 'id="f_unreach"', 'id="f_warnmode"'):
        assert fid in html
    # And the global defaults in Settings.
    for sid in ('id="s_retries"', 'id="s_unreach"', 'id="s_warnmode"'):
        assert sid in html


def test_alias_round_trips_as_json_data(m):
    """A quote-laden alias is stored/returned verbatim as JSON (not HTML),
    so rendering safety stays a client concern and the data path isn't mangled."""
    client = m.app.test_client()
    pem = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"
    payload = {
        "cert_alias": "evil',alert(1),'",
        "cert_pem": pem,
        "issuer_pem": pem,
    }
    r = client.post("/api/responders", json=payload,
                    headers={"X-Requested-With": "XMLHttpRequest"})
    assert r.status_code == 201, r.get_data(as_text=True)
    assert r.get_json()["cert_alias"] == "evil',alert(1),'"


def test_mutation_requires_csrf_header(m):
    """State-changing API calls without X-Requested-With are rejected."""
    client = m.app.test_client()
    r = client.post("/api/responders", json={"cert_alias": "x"})
    assert r.status_code == 403


# --------------------------------------------------------------------------- #
# Push URL: never in clear in a GET body; revealed only via a CSRF-guarded POST
# --------------------------------------------------------------------------- #
def _csrf():
    return {"X-Requested-With": "XMLHttpRequest"}


def _make_responder(client, **extra):
    pem = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"
    payload = {"cert_alias": "kuma-test", "cert_pem": pem, "issuer_pem": pem}
    payload.update(extra)
    r = client.post("/api/responders", json=payload, headers=_csrf())
    assert r.status_code == 201, r.get_data(as_text=True)
    return r.get_json()["id"]


def test_push_url_masked_in_detail_and_list(m):
    """The token never appears in clear in any GET body (detail or list)."""
    client = m.app.test_client()
    url = "https://status.example.com/api/push/SECRETTOKEN"
    rid = _make_responder(client, uptime_kuma_url=url)

    detail = client.get(f"/api/responders/{rid}").get_json()
    assert "SECRETTOKEN" not in detail["uptime_kuma_url"]   # masked in detail
    assert detail["uptime_kuma_url_set"] is True

    listed = next(x for x in client.get("/api/responders").get_json() if x["id"] == rid)
    assert "SECRETTOKEN" not in listed["uptime_kuma_url"]   # masked in bulk list


def test_reveal_endpoint_returns_token_and_requires_csrf(m):
    """The real token is reachable only via the POST reveal endpoint, which the
    CSRF guard protects — a cross-origin page can't set X-Requested-With."""
    client = m.app.test_client()
    url = "https://status.example.com/api/push/SECRETTOKEN"
    rid = _make_responder(client, uptime_kuma_url=url)

    # Without the CSRF header the reveal is rejected (no token leak).
    blocked = client.post(f"/api/responders/{rid}/kuma-url")
    assert blocked.status_code == 403
    assert "SECRETTOKEN" not in blocked.get_data(as_text=True)

    # With the header, the operator gets the verbatim URL for verify/clone.
    revealed = client.post(f"/api/responders/{rid}/kuma-url", headers=_csrf())
    assert revealed.status_code == 200
    assert revealed.get_json()["uptime_kuma_url"] == url


def test_reveal_unknown_responder_is_404(m):
    client = m.app.test_client()
    r = client.post("/api/responders/999999/kuma-url", headers=_csrf())
    assert r.status_code == 404


def test_update_push_url_is_authoritative(m):
    client = m.app.test_client()
    url = "https://status.example.com/api/push/TOK1"
    rid = _make_responder(client, uptime_kuma_url=url)

    def stored():
        return client.post(f"/api/responders/{rid}/kuma-url",
                           headers=_csrf()).get_json()["uptime_kuma_url"]

    # Omitting the key keeps the stored value.
    client.put(f"/api/responders/{rid}", json={"frequency_min": 30}, headers=_csrf())
    assert stored() == url

    # An explicit empty value clears it (what you see is what's saved).
    client.put(f"/api/responders/{rid}", json={"uptime_kuma_url": ""}, headers=_csrf())
    assert stored() == ""


# --------------------------------------------------------------------------- #
# Malformed SUCCESSFUL OCSP response (!=1 SingleResponse): must not raise or
# freeze the status. A valid-DER response that reports SUCCESSFUL but carries 0
# or >1 SingleResponse makes cryptography's single-response accessors raise
# ValueError; before the fix that escaped run_ocsp_check (status silently frozen
# in the scheduler / HTTP 500 on manual check). It must now resolve to "Error".
# --------------------------------------------------------------------------- #
def _gen_cert_and_issuer():
    from datetime import datetime, timezone, timedelta
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    now = datetime.now(timezone.utc)
    ikey = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    iname = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Regr Issuer")])
    issuer = (x509.CertificateBuilder().subject_name(iname).issuer_name(iname)
              .public_key(ikey.public_key()).serial_number(1)
              .not_valid_before(now - timedelta(days=1))
              .not_valid_after(now + timedelta(days=365))
              .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
              .sign(ikey, hashes.SHA256()))
    lkey = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "leaf")]))
            .issuer_name(iname).public_key(lkey.public_key()).serial_number(42)
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=200))
            .sign(ikey, hashes.SHA256()))
    pem = serialization.Encoding.PEM
    return leaf.public_bytes(pem).decode(), issuer.public_bytes(pem).decode()


def _malformed_ocsp_der(n):
    """A valid-DER, SUCCESSFUL BasicOCSPResponse carrying exactly n SingleResponses."""
    from datetime import datetime, timezone
    from asn1crypto import ocsp, algos, core

    now = datetime.now(timezone.utc).replace(microsecond=0)

    def sr(serial):
        return ocsp.SingleResponse({
            "cert_id": ocsp.CertId({
                "hash_algorithm": algos.DigestAlgorithm({"algorithm": "sha1"}),
                "issuer_name_hash": b"\x00" * 20, "issuer_key_hash": b"\x00" * 20,
                "serial_number": serial}),
            "cert_status": ocsp.CertStatus({"good": core.Null()}),
            "this_update": now, "next_update": now})

    basic = ocsp.BasicOCSPResponse({
        "tbs_response_data": ocsp.ResponseData({
            "responder_id": ocsp.ResponderId({"by_key": b"\x00" * 20}),
            "produced_at": now,
            "responses": ocsp.Responses([sr(i + 1) for i in range(n)])}),
        "signature_algorithm": algos.SignedDigestAlgorithm({"algorithm": "sha256_rsa"}),
        "signature": core.OctetBitString(b"\x00" * 64)})
    return ocsp.OCSPResponse({
        "response_status": "successful",
        "response_bytes": ocsp.ResponseBytes({
            "response_type": "basic_ocsp_response", "response": basic})}).dump()


@pytest.mark.parametrize("n", [0, 2])
def test_malformed_single_response_count_yields_error(monkeypatch, m, n):
    der = _malformed_ocsp_der(n)

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers.get("Content-Length", 0)))
            self.send_response(200)
            self.send_header("Content-Type", "application/ocsp-response")
            self.end_headers()
            self.wfile.write(der)

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    monkeypatch.setattr(m, "OCSP_ALLOWED_HOSTS", ["127.0.0.1"])
    cert_pem, issuer_pem = _gen_cert_and_issuer()
    try:
        # Must not raise (the bug let a ValueError escape here), and must report
        # Error rather than leaving the previous status in place.
        res = m.run_ocsp_check(
            cert_pem, issuer_pem, f"http://127.0.0.1:{port}/ocsp",
            m.FOUNDATIONAL_KEYS + ["cert_status", "signature"])
    finally:
        srv.shutdown()

    assert res.status == "Error", res.status
    rs = next(c for c in res.checks if c["key"] == "response_status")
    assert rs["status"] == "fail"
    assert "SingleResponse" in rs["message"]


def _signed_good_response():
    """Issuer/leaf plus a GOOD single-response OCSP response signed by the
    issuer — the case that must resolve to Valid."""
    from datetime import datetime, timezone, timedelta
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    from cryptography.x509 import ocsp

    now = datetime.now(timezone.utc)
    ikey = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    iname = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Regr CA")])
    issuer = (x509.CertificateBuilder().subject_name(iname).issuer_name(iname)
              .public_key(ikey.public_key()).serial_number(1)
              .not_valid_before(now - timedelta(days=1))
              .not_valid_after(now + timedelta(days=365))
              .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
              .sign(ikey, hashes.SHA256()))
    lkey = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "leaf")]))
            .issuer_name(iname).public_key(lkey.public_key()).serial_number(42)
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=200))
            .sign(ikey, hashes.SHA256()))
    der = (ocsp.OCSPResponseBuilder()
           .add_response(cert=leaf, issuer=issuer, algorithm=hashes.SHA1(),
                         cert_status=ocsp.OCSPCertStatus.GOOD,
                         this_update=now - timedelta(minutes=5),
                         next_update=now + timedelta(hours=12),
                         revocation_time=None, revocation_reason=None)
           .responder_id(ocsp.OCSPResponderEncoding.NAME, issuer)
           .sign(ikey, hashes.SHA256())
           .public_bytes(serialization.Encoding.DER))
    pem = serialization.Encoding.PEM
    return leaf.public_bytes(pem).decode(), issuer.public_bytes(pem).decode(), der


def test_good_single_response_is_valid(monkeypatch, m):
    """A well-formed GOOD OCSP response must resolve to Valid. Regression for the
    `response_iter` bug: a wrong/absent attribute failed EVERY response (good or
    bad), which the malformed-only tests missed because both land on Error."""
    cert_pem, issuer_pem, der = _signed_good_response()

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers.get("Content-Length", 0)))
            self.send_response(200)
            self.send_header("Content-Type", "application/ocsp-response")
            self.end_headers()
            self.wfile.write(der)

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    monkeypatch.setattr(m, "OCSP_ALLOWED_HOSTS", ["127.0.0.1"])
    try:
        res = m.run_ocsp_check(
            cert_pem, issuer_pem, f"http://127.0.0.1:{port}/ocsp",
            m.FOUNDATIONAL_KEYS + ["cert_status", "cert_id_match", "signature",
                                   "this_update", "next_update"])
    finally:
        srv.shutdown()

    assert res.status == "Valid", f"{res.status}: {res.message}"
    assert all(c["status"] == "pass" for c in res.checks), res.message


# --------------------------------------------------------------------------- #
# Issue #7: baseline security headers on every response
# --------------------------------------------------------------------------- #
def test_security_headers_present(m):
    r = m.app.test_client().get("/api/status")
    assert r.headers.get("X-Frame-Options") == "DENY"
    assert r.headers.get("X-Content-Type-Options") == "nosniff"
    assert r.headers.get("Referrer-Policy") == "no-referrer"
    csp = r.headers.get("Content-Security-Policy", "")
    assert "frame-ancestors 'none'" in csp
    assert "default-src 'self'" in csp


# --------------------------------------------------------------------------- #
# Issue #8: history `limit` is validated (no 500 on junk, no negative bypass)
# --------------------------------------------------------------------------- #
def test_history_limit_param_is_validated(m):
    client = m.app.test_client()
    rid = _make_responder(client)
    # Non-numeric no longer raises an unhandled ValueError -> 500.
    r = client.get(f"/api/responders/{rid}/history?limit=abc")
    assert r.status_code == 200
    assert isinstance(r.get_json(), list)
    # Negative is clamped, so it can't become SQLite's unbounded `LIMIT -1`.
    r = client.get(f"/api/responders/{rid}/history?limit=-1")
    assert r.status_code == 200
    assert isinstance(r.get_json(), list)


# --------------------------------------------------------------------------- #
# Issue #6: the rate-limit bucket map is bounded (idle eviction at the cap)
# --------------------------------------------------------------------------- #
def test_rate_limit_map_is_bounded(m, monkeypatch):
    monkeypatch.setattr(m, "_RL_MAX_BUCKETS", 5)
    monkeypatch.setattr(m, "_RL_IDLE_SECS", 0)  # treat all existing entries as idle
    now = m.time.monotonic()
    m._rl_buckets.clear()
    for i in range(50):  # simulate a flood of distinct source IPs
        m._rl_buckets[(f"10.0.0.{i}", "mutate")] = (60, now - 10)
    with m.app.test_request_context("/api/responders/1/check", method="POST"):
        m._rate_ok("mutate", 60)
    assert len(m._rl_buckets) <= m._RL_MAX_BUCKETS + 1
    m._rl_buckets.clear()


# --------------------------------------------------------------------------- #
# Hardening batch (v1.5.1)
# --------------------------------------------------------------------------- #
import logging as _logging


def _load_app_with(tmp_path, **env):
    """Import app.py fresh against a throwaway DB with extra env (for settings
    read at import time, e.g. the body-size cap / HSTS)."""
    os.environ["DATA_DIR"] = str(tmp_path)
    os.environ["DB_PATH"] = str(tmp_path / "harden.db")
    os.environ["TRUSTED_PROXY_HOPS"] = "0"
    os.environ["OCSPMON_ALLOW_OPEN_MODE"] = "true"
    for k, v in env.items():
        os.environ[k] = v
    import importlib.util as _ilu
    _load_app_with.n = getattr(_load_app_with, "n", 0) + 1
    spec = _ilu.spec_from_file_location(f"ocsp_harden_{_load_app_with.n}", APP_PATH)
    mod = _ilu.module_from_spec(spec)
    spec.loader.exec_module(mod)
    for k in env:  # don't leak into other modules' imports
        os.environ.pop(k, None)
    return mod


# #2 — global request-body cap (CWE-770): oversized body => 413.
def test_max_content_length_rejects_oversized_body(tmp_path):
    mod = _load_app_with(tmp_path, OCSPMON_MAX_CONTENT_LENGTH="1024")
    assert mod.app.config["MAX_CONTENT_LENGTH"] == 1024
    mod.app.testing = True
    c = mod.app.test_client()
    big = "x" * 4096
    r = c.post("/api/import", data=big, content_type="application/json",
               headers={"X-Requested-With": "XMLHttpRequest"})
    assert r.status_code == 413


# #4 — HSTS is opt-in: absent by default, present when configured.
def test_hsts_absent_by_default(m):
    r = m.app.test_client().get("/api/status")
    assert "Strict-Transport-Security" not in r.headers


def test_hsts_present_when_configured(tmp_path):
    mod = _load_app_with(tmp_path, OCSPMON_HSTS_SECONDS="31536000")
    r = mod.app.test_client().get("/api/status")
    hsts = r.headers.get("Strict-Transport-Security")
    assert hsts == "max-age=31536000; includeSubDomains"


# #5 — log/CRLF injection (CWE-117): CR/LF in the rendered message is flattened.
def test_log_crlf_filter_flattens_newlines(m):
    f = m._NoCRLFLogFilter()
    rec = _logging.LogRecord("ocsp-monitor", _logging.INFO, __file__, 1,
                             "alias=%s", ("evil\r\nINFO forged line",), None)
    assert f.filter(rec) is True
    out = rec.getMessage()
    assert "\n" not in out and "\r" not in out
    assert "\\r\\n" in out and "forged line" in out


def test_log_crlf_filter_leaves_clean_message(m):
    f = m._NoCRLFLogFilter()
    rec = _logging.LogRecord("ocsp-monitor", _logging.INFO, __file__, 1,
                             "clean %s", ("value",), None)
    assert f.filter(rec) is True
    assert rec.getMessage() == "clean value"


# #3 — login-failure map is bounded: expired entries are pruned past the cap.
def test_login_failure_map_is_bounded(m):
    a = m.auth
    a._FAILURES.clear()
    # first=-1e9 is unconditionally older than the window (robust regardless of
    # the absolute monotonic clock value on a freshly-booted runner).
    a._FAILURES.update({f"ip{i}:u": (1, -1e9) for i in range(a._MAX_FAILURE_KEYS + 5)})
    a._record_failure("fresh:user")  # over the cap => prune expired entries
    assert len(a._FAILURES) <= 5
    assert a._FAILURES.get("fresh:user", (0, 0.0))[0] == 1
    a._FAILURES.clear()
