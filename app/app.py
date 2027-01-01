"""
OCSP Monitor — single-container edition.

A Flask app that serves both the JSON API and the web UI from one process on
one port, with no separate frontend/backend services and no external database.
Designed to sit cleanly behind a reverse proxy (nginx, Traefik, NPM, pfSense)
including under a URL subpath, and to manage fewer than ~30 OCSP responders.

State is stored in SQLite. Checks run on a background scheduler thread using
the `cryptography` library to build and verify real OCSP requests (no shelling
out to the openssl binary).
"""

# Single source of truth for the release version. The release-cut workflow bumps
# this; release.yml verifies the git tag matches it before publishing. Keep the
# exact `__version__ = "X.Y.Z"` form — tooling parses it by regex.
__version__ = "1.6.3"

import os
import sys
import json
import base64
import socket
import ssl
import smtplib
import ipaddress
import sqlite3
import threading
import time
import logging
from contextlib import closing, contextmanager
from email.message import EmailMessage
import re
from datetime import datetime, timezone, timedelta
from urllib.parse import urlsplit, urlunsplit, parse_qsl, urlencode

import requests
from flask import (
    Flask, request, jsonify, g, render_template, url_for, redirect
)
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.middleware.dispatcher import DispatcherMiddleware
from werkzeug.wrappers import Response

# Make sibling modules (auth.py) importable whether the app is launched with the
# app/ directory as CWD (gunicorn --chdir app app:app) or loaded by file path
# (the test suite uses importlib on app.py).
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import auth  # noqa: E402  (local module; relies on the sys.path shim above)

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, ec, rsa, ed25519, ed448
from cryptography.x509.ocsp import OCSPRequestBuilder, load_der_ocsp_response
from cryptography.x509 import ocsp as x509_ocsp

# --------------------------------------------------------------------------- #
# Configuration (all via environment variables)
# --------------------------------------------------------------------------- #
DATA_DIR = os.environ.get("DATA_DIR", "/data")
DB_PATH = os.environ.get("DB_PATH", os.path.join(DATA_DIR, "ocsp_monitor.db"))
PORT = int(os.environ.get("PORT", "8080"))
# URL prefix for running behind a reverse proxy subpath, e.g. "/ocsp".
URL_PREFIX = os.environ.get("URL_PREFIX", "").rstrip("/")
# How often (seconds) the scheduler wakes up to look for due checks.
SCHEDULER_INTERVAL = int(os.environ.get("SCHEDULER_INTERVAL", "30"))
# Per-request OCSP HTTP timeout (seconds).
OCSP_TIMEOUT = int(os.environ.get("OCSP_TIMEOUT", "30"))
# Retention is primarily AGE-based (pruned on every write) so the 7/30-day
# history views keep real data, with hard per-responder row ceilings as a
# safety net against runaway growth (a responder that flaps or is polled very
# frequently). Status-change history (which now carries the per-check detail)
# is small -- one row only when the status changes -- so it is kept longer than
# the latency samples (one row per check).
HISTORY_RETENTION_DAYS = int(os.environ.get("OCSPMON_HISTORY_RETENTION_DAYS", "90"))
# The UI latency chart tops out at a 30-day window, so samples older than that
# are never plotted; keeping ~35 days covers every chart window with margin at
# a fraction of the disk cost of 90 days. 0 = age pruning disabled.
SAMPLE_RETENTION_DAYS = int(os.environ.get("OCSPMON_SAMPLE_RETENTION_DAYS", "35"))
# Hard per-responder row ceilings (0 = unlimited). Age pruning above is primary;
# these only bite for a responder flapping/polled fast enough to exceed them
# inside the retention window, bounding worst-case disk use.
HISTORY_LIMIT = int(os.environ.get("HISTORY_LIMIT", "10000"))
SAMPLE_LIMIT = int(os.environ.get("OCSPMON_SAMPLE_LIMIT", "100000"))
# Global audit feed (GET /api/audit): default page size and a hard upper bound,
# so the admin feed can't be asked for an unbounded number of rows.
AUDIT_FEED_LIMIT_DEFAULT = int(os.environ.get("OCSPMON_AUDIT_LIMIT", "200"))
AUDIT_FEED_LIMIT_MAX = int(os.environ.get("OCSPMON_AUDIT_LIMIT_MAX", "1000"))
# Trailing window (hours) over which the /metrics uptime-ratio gauge is computed.
try:
    METRICS_UPTIME_WINDOW_HOURS = int(
        os.environ.get("OCSPMON_METRICS_UPTIME_WINDOW_HOURS", "24"))
except (TypeError, ValueError):
    METRICS_UPTIME_WINDOW_HOURS = 24
if METRICS_UPTIME_WINDOW_HOURS < 1:
    METRICS_UPTIME_WINDOW_HOURS = 24
LOG_LEVEL = os.environ.get("LOG_LEVEL", "INFO").upper()


def _env_bool(name, default):
    return os.environ.get(name, str(default)).strip().lower() in ("1", "true", "yes", "on")


def _env_int(name, default, minimum=None):
    """Parse an OCSPMON_* integer env var; garbage/unset -> default."""
    try:
        v = int(os.environ.get(name, str(default)))
    except (TypeError, ValueError):
        v = default
    return max(minimum, v) if minimum is not None else v


# --- SSRF egress controls --------------------------------------------------- #
# Block RFC 1918 / unique-local (private) destinations. Loopback, link-local
# (incl. 169.254 cloud-metadata), multicast, reserved and unspecified addresses
# are ALWAYS blocked regardless of this flag. Internal-PKI deployments that
# legitimately monitor responders on private IPs can set this false (and/or use
# OCSP_ALLOWED_HOSTS to permit specific hosts/CIDRs).
OCSP_BLOCK_PRIVATE = _env_bool("OCSP_BLOCK_PRIVATE", True)
# Comma-separated hostnames, IPs, or CIDRs that bypass the private-range block.
OCSP_ALLOWED_HOSTS = [
    h.strip() for h in os.environ.get("OCSP_ALLOWED_HOSTS", "").split(",") if h.strip()
]

# --- Reverse-proxy trust ---------------------------------------------------- #
# Number of proxy hops to trust for X-Forwarded-* headers. 0 disables ProxyFix
# entirely (correct when the app is exposed directly, not behind a proxy).
TRUSTED_PROXY_HOPS = int(os.environ.get("TRUSTED_PROXY_HOPS", "1"))

# --- Abuse / resource limits ------------------------------------------------ #
# Max accepted size (bytes) for each PEM field.
MAX_PEM_BYTES = int(os.environ.get("MAX_PEM_BYTES", "32768"))
# Max number of responders that may exist (0 = unlimited).
MAX_RESPONDERS = int(os.environ.get("MAX_RESPONDERS", "100"))
# Hard cap on request body size (bytes); Flask returns 413 above it. Guards the
# JSON endpoints (notably /api/import) from an oversized body exhausting memory
# before per-field/per-row limits apply. 0 = no cap. Default 16 MiB comfortably
# fits a full export of MAX_RESPONDERS responders with PEMs.
MAX_CONTENT_LENGTH = int(os.environ.get("OCSPMON_MAX_CONTENT_LENGTH", str(16 * 1024 * 1024)))
# Token-bucket rate limits per client IP (requests per minute; 0 = unlimited).
RATE_LIMIT_MUTATE = int(os.environ.get("RATE_LIMIT_MUTATE", "60"))
RATE_LIMIT_CHECK = int(os.environ.get("RATE_LIMIT_CHECK", "20"))
# HSTS max-age (seconds) for the Strict-Transport-Security header. 0 = disabled
# (the default), since TLS normally terminates at a reverse proxy / edge that
# sets HSTS itself. Set this only when the app terminates TLS directly, and only
# once every subdomain is HTTPS-ready (the header includes subDomains).
HSTS_SECONDS = int(os.environ.get("OCSPMON_HSTS_SECONDS", "0"))

logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format="%(asctime)s [%(levelname)s] %(message)s",
)
log = logging.getLogger("ocsp-monitor")


class _NoCRLFLogFilter(logging.Filter):
    """Neutralize log/CRLF injection (CWE-117).

    Some records interpolate operator-controlled strings (a responder alias or
    OCSP URI) with ``%s``; a value containing a newline/carriage return could
    forge extra log lines. This flattens CR/LF in the *rendered message* to
    their escaped forms. It runs before the formatter appends any traceback, so
    multi-line exception tracebacks (from ``log.exception``) are unaffected.
    """

    def filter(self, record):
        try:
            msg = record.getMessage()
        except Exception:
            return True
        if "\r" in msg or "\n" in msg:
            record.msg = msg.replace("\r", "\\r").replace("\n", "\\n")
            record.args = ()
        return True


log.addFilter(_NoCRLFLogFilter())

os.makedirs(DATA_DIR, exist_ok=True)

# --------------------------------------------------------------------------- #
# Selectable verification tests
# --------------------------------------------------------------------------- #
# Each OCSP check always performs the foundational steps (reach the responder,
# get HTTP 200, parse the DER, confirm responseStatus == successful) because
# without them there is nothing to evaluate. Beyond that, these named tests can
# be individually enabled per responder (or via a global default).
FOUNDATIONAL_TESTS = [
    ("cert_load",       "Certificate & issuer load"),
    ("ocsp_uri",        "OCSP URI available"),
    ("request_build",   "OCSP request builds"),
    ("reachable",       "Responder reachable"),
    ("http_200",        "HTTP 200 response"),
    ("response_parse",  "Response parses (DER)"),
    ("response_status", "OCSP responseStatus successful"),
]
EVAL_TESTS = [
    ("cert_status",   "Certificate status (GOOD / not revoked)"),
    ("cert_id_match", "CertID serial match (response is about this certificate)"),
    ("signature",     "Response signature verification"),
    ("signing_cert_validity", "Signing-cert validity (signer within notBefore/notAfter)"),
    ("this_update",   "thisUpdate sanity (present, not future-dated)"),
    ("next_update",   "nextUpdate freshness (present, not in the past)"),
    ("nonce",         "Nonce echo (response echoes the request nonce)"),
    ("response_time", "Response-time threshold (round-trip under the limit)"),
    ("cert_expiry",   "Subject-cert expiry (notAfter not within the lead time)"),
]
# Foundational tests are prerequisites in a chain (each enables the next); when
# one fails the check cannot continue and dependent tests are skipped. Whether
# that failure marks the responder as an error depends on whether the test is
# selected — deselect it and its failure is recorded but no longer fails the
# status. They default ON, preserving the obvious behaviour. Evaluation tests
# inspect a successfully parsed response.
TESTS = FOUNDATIONAL_TESTS + EVAL_TESTS
ALL_TEST_KEYS = [k for k, _ in TESTS]
TEST_LABELS = dict(TESTS)
FOUNDATIONAL_KEYS = [k for k, _ in FOUNDATIONAL_TESTS]


def test_group(key):
    return "foundational" if key in FOUNDATIONAL_KEYS else "evaluation"


# Default set for new installs: every foundational step, plus the evaluation
# tests except the three that can surprise people — `nonce` (many responders
# don't support it), `response_time` (depends on a threshold), and `cert_expiry`
# (depends on a lead time, and can fail an otherwise-healthy responder). All opt-in.
DEFAULT_TESTS = FOUNDATIONAL_KEYS + [
    "cert_status", "cert_id_match", "signature",
    "signing_cert_validity", "this_update", "next_update",
]
# Fallback response-time threshold (ms) when neither responder nor global set.
DEFAULT_RESPONSE_TIME_MS = 2000
# Fallback lead time (days) before the monitored certificate's notAfter at which
# the subject-expiry test starts failing, when neither responder nor global sets
# one. 0 disables it (the test then always passes), so enabling the test on an
# existing deployment stays lenient until an operator sets a lead time.
try:
    DEFAULT_CERT_EXPIRY_WARN_DAYS = max(
        0, int(os.environ.get("OCSPMON_CERT_EXPIRY_WARN_DAYS", "0")))
except (TypeError, ValueError):
    DEFAULT_CERT_EXPIRY_WARN_DAYS = 0

# Hash algorithm used to build the OCSP CertID (issuerNameHash / issuerKeyHash).
# RFC 6960 mandates SHA-1 here as the baseline identifier, and it is NOT a
# security/integrity primitive (it only names which certificate the request is
# about). SHA-1 therefore stays the DEFAULT so every existing responder keeps
# receiving the same byte-for-byte request; a responder may opt in to SHA-256.
# Seeds the global default; thereafter the DB value is authoritative (DB-over-env).
CERT_ID_HASHES = ("sha1", "sha256")


def _normalize_cert_id_hash(value, default="sha1"):
    """Coerce an arbitrary value to a supported CertID hash name (sha1/sha256).

    Fails closed to `default` (sha1 unless overridden) for anything unknown so a
    bad env var or stored value can never pick an unsupported algorithm."""
    name = str(value or "").strip().lower()
    return name if name in CERT_ID_HASHES else default


DEFAULT_CERT_ID_HASH = _normalize_cert_id_hash(
    os.environ.get("OCSPMON_CERT_ID_HASH", "sha1"))

# --- Reachability retries + degraded/"Warning" severity (network diagnostics) -
# On a failed OCSP fetch the request is retried up to DEFAULT_CHECK_RETRIES extra
# times (attempts = retries + 1) with a linear backoff. A fetch that only
# succeeds after a retry is reported as a degraded "Warning" rather than a clean
# pass; a fetch that fails every attempt is "unreachable" and takes
# DEFAULT_UNREACHABLE_SEVERITY (error|warning). DEFAULT_WARNING_MODE controls
# whether a Warning counts against uptime / fires a down-alert ("up" = it
# answered, so it does not; "down" = treated like a failure). Each seeds a
# stored default (DB-over-env) with an optional per-responder override.
DEFAULT_CHECK_RETRIES = _env_int("OCSPMON_CHECK_RETRIES", 2, minimum=0)
DEFAULT_RETRY_BACKOFF_MS = _env_int("OCSPMON_RETRY_BACKOFF_MS", 1000, minimum=0)
SEVERITY_CHOICES = ("error", "warning")
WARNING_MODES = ("up", "down")


def _normalize_choice(value, choices, default):
    """Coerce a value to one of `choices`, failing closed to `default`."""
    name = str(value or "").strip().lower()
    return name if name in choices else default


DEFAULT_UNREACHABLE_SEVERITY = _normalize_choice(
    os.environ.get("OCSPMON_UNREACHABLE_SEVERITY", "error"), SEVERITY_CHOICES, "error")
DEFAULT_WARNING_MODE = _normalize_choice(
    os.environ.get("OCSPMON_WARNING_MODE", "up"), WARNING_MODES, "up")

# Notification config defaults, seeded at import from the OCSPMON_* environment.
# Like OCSPMON_CERT_EXPIRY_WARN_DAYS, each of these SEEDS a stored default in the
# `settings` table on first init; thereafter the DB value is authoritative and
# the non-secret ones are editable from the Settings UI (DB-over-env precedence,
# with the live env as the fallback when a row is absent). The two SECRETS stay
# env-only and are never seeded, stored, logged, or returned by the API:
# OCSPMON_SMTP_PASSWORD and OCSPMON_SMTP_USERNAME. The webhook URL may embed a
# token, so it is handled like the Uptime Kuma push URL: stored but ALWAYS masked
# in API responses, revealed only through a CSRF-guarded admin endpoint.
DEFAULT_ALERT_FAILURE_THRESHOLD = _env_int("OCSPMON_ALERT_FAILURE_THRESHOLD", 3, minimum=1)
DEFAULT_WEBHOOK_URL = os.environ.get("OCSPMON_WEBHOOK_URL", "").strip()
DEFAULT_SMTP_HOST = os.environ.get("OCSPMON_SMTP_HOST", "").strip()
DEFAULT_SMTP_PORT = _env_int("OCSPMON_SMTP_PORT", 587, minimum=1)
DEFAULT_SMTP_FROM = os.environ.get("OCSPMON_SMTP_FROM", "").strip()
DEFAULT_SMTP_TO = os.environ.get("OCSPMON_SMTP_TO", "").strip()
DEFAULT_SMTP_USE_TLS = _env_bool("OCSPMON_SMTP_USE_TLS", True)
DEFAULT_SMTP_USE_SSL = _env_bool("OCSPMON_SMTP_USE_SSL", False)
DEFAULT_SMTP_TIMEOUT = _env_int("OCSPMON_SMTP_TIMEOUT", 10, minimum=1)


def parse_tests(value):
    """Parse a stored tests value into a clean list of known test keys.

    Returns None to mean "not set" (inherit the global default). Accepts a JSON
    array string or a comma-separated string; unknown keys are dropped and
    original ordering (per ALL_TEST_KEYS) is preserved.
    """
    if value is None:
        return None
    if isinstance(value, (list, tuple)):
        items = list(value)
    else:
        s = str(value).strip()
        if s == "":
            return None
        try:
            parsed = json.loads(s)
            items = parsed if isinstance(parsed, list) else [parsed]
        except (ValueError, TypeError):
            items = [p.strip() for p in s.split(",")]
    selected = {str(i).strip() for i in items}
    return [k for k in ALL_TEST_KEYS if k in selected]


# --------------------------------------------------------------------------- #
# Database helpers
# --------------------------------------------------------------------------- #
SCHEMA = """
CREATE TABLE IF NOT EXISTS responders (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    cert_alias      TEXT NOT NULL,
    cert_pem        TEXT NOT NULL,
    issuer_pem      TEXT NOT NULL,
    ocsp_uri        TEXT NOT NULL DEFAULT '',
    frequency_min   INTEGER NOT NULL DEFAULT 60,
    enabled         INTEGER NOT NULL DEFAULT 1,
    uptime_kuma_url TEXT NOT NULL DEFAULT '',
    tests           TEXT,
    response_time_ms INTEGER,
    cert_expiry_warn_days INTEGER,
    -- Per-responder OCSP CertID hash ('sha1'/'sha256'); NULL inherits the
    -- global default (default_cert_id_hash), which seeds to sha1 per RFC 6960.
    cert_id_hash    TEXT,
    -- Reachability retry / degraded-severity overrides; NULL inherits the
    -- corresponding global default. check_retries: extra attempts after the
    -- first; unreachable_severity: error|warning when all attempts fail;
    -- warning_mode: up|down (whether a Warning counts against uptime/alerts).
    check_retries   INTEGER,
    unreachable_severity TEXT,
    warning_mode    TEXT,
    last_checks     TEXT,
    last_run        TEXT,
    next_run        TEXT,
    status          TEXT NOT NULL DEFAULT 'Unknown',
    last_message    TEXT NOT NULL DEFAULT 'Configuration created.',
    response_ms     INTEGER,
    this_update     TEXT,
    next_update     TEXT,
    -- Notification flap-suppression state: consecutive failing checks seen so
    -- far, and whether a "down" alert is currently outstanding (so recovery is
    -- announced exactly once). See compute_alert_transition().
    alert_failures  INTEGER NOT NULL DEFAULT 0,
    alert_active    INTEGER NOT NULL DEFAULT 0,
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS history (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    responder_id INTEGER NOT NULL,
    status       TEXT NOT NULL,
    message      TEXT NOT NULL DEFAULT '',
    timestamp    TEXT NOT NULL,
    comment      TEXT,
    -- Operator-toggled exclusion of this status-change event from uptime
    -- reports (persists across report open/close).
    excluded     INTEGER NOT NULL DEFAULT 0,
    -- Per-check breakdown captured at this status change (JSON list of
    -- {key,label,status,message}), so a past event can show which of the
    -- selected checks passed/failed, not just the composed summary message.
    checks       TEXT,
    -- Network diagnostics captured at this status change (JSON:
    -- {host,port,resolved_ips[],ip_used,attempts,probes[]}) so a past event can
    -- show the DNS/IP that was used and, on an unreachable event, which
    -- addresses answered a TCP probe.
    net          TEXT,
    FOREIGN KEY (responder_id) REFERENCES responders(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_history_responder
    ON history(responder_id, timestamp DESC);

-- Per-check response-time time series. Unlike `history` (which records status
-- CHANGES only), this records one row on EVERY check so latency trends can be
-- plotted. Capped per responder (SAMPLE_LIMIT), pruned on write.
CREATE TABLE IF NOT EXISTS samples (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    responder_id INTEGER NOT NULL,
    ts           TEXT NOT NULL,
    response_ms  INTEGER,
    status       TEXT NOT NULL DEFAULT '',
    FOREIGN KEY (responder_id) REFERENCES responders(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_samples_responder
    ON samples(responder_id, ts);

-- Audit log of security-relevant events, used both for the audit trail and to
-- exclude "disabled" periods from uptime reports. Responder lifecycle events
-- (created/enabled/disabled/updated) carry a responder_id; events with no
-- responder context (auth, API-token and settings events, and 'deleted', whose
-- responder row is gone) use NULL responder_id. `detail` holds non-secret
-- context only (subject, key names, token id/name) and NEVER a secret.
CREATE TABLE IF NOT EXISTS audit_events (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    responder_id INTEGER,                -- NULL for non-responder events
    event        TEXT NOT NULL,          -- e.g. 'created'|'enabled'|'login_success'
    timestamp    TEXT NOT NULL,
    detail       TEXT,                   -- non-secret context only; never a secret
    FOREIGN KEY (responder_id) REFERENCES responders(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_audit_responder
    ON audit_events(responder_id, timestamp);

-- Operator-defined maintenance windows excluded from uptime calculations.
-- responder_id NULL means the window applies to every responder.
CREATE TABLE IF NOT EXISTS maintenance_windows (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    responder_id INTEGER,
    start_ts     TEXT NOT NULL,
    end_ts       TEXT NOT NULL,
    comment      TEXT NOT NULL DEFAULT '',
    created_at   TEXT NOT NULL,
    FOREIGN KEY (responder_id) REFERENCES responders(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_maint_responder
    ON maintenance_windows(responder_id, start_ts);

CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""

DEFAULT_SETTINGS = {
    "debug_logging": "false",
    "log_only_failures": "false",
    "uptime_kuma_logging": "true",
    # Global default set of verification tests, applied to any responder that
    # does not specify its own. Stored as comma-separated test keys.
    "default_tests": ",".join(DEFAULT_TESTS),
    # Global default response-time threshold (ms) for the response_time test,
    # used by any responder that doesn't set its own.
    "default_response_time_ms": str(DEFAULT_RESPONSE_TIME_MS),
    # Global default lead time (days) for the cert_expiry test, used by any
    # responder that doesn't set its own. Seeded from OCSPMON_CERT_EXPIRY_WARN_DAYS
    # (0 = disabled).
    "default_cert_expiry_warn_days": str(DEFAULT_CERT_EXPIRY_WARN_DAYS),
    # Global default OCSP CertID hash ('sha1'/'sha256') for any responder that
    # doesn't set its own. Seeded from OCSPMON_CERT_ID_HASH; SHA-1 by default
    # (RFC 6960 baseline) so existing responders are unaffected.
    "default_cert_id_hash": DEFAULT_CERT_ID_HASH,
    # Global defaults for reachability retries + degraded/Warning handling, each
    # overridable per responder. retries: extra attempts after the first;
    # backoff: linear delay between attempts (ms); unreachable_severity: status
    # when every attempt fails (error|warning); warning_mode: whether a Warning
    # counts against uptime / alerts (up = no, down = yes).
    "default_check_retries": str(DEFAULT_CHECK_RETRIES),
    "default_retry_backoff_ms": str(DEFAULT_RETRY_BACKOFF_MS),
    "default_unreachable_severity": DEFAULT_UNREACHABLE_SEVERITY,
    "default_warning_mode": DEFAULT_WARNING_MODE,
    # --- Notification config (issue 58): non-secret targets + threshold, each
    # seeded from its OCSPMON_* env var and thereafter editable in the Settings
    # UI. Secrets (SMTP password/username) are deliberately NOT keys here. ---
    # Consecutive failing checks before a "down" alert fires.
    "alert_failure_threshold": str(DEFAULT_ALERT_FAILURE_THRESHOLD),
    # Generic webhook endpoint (POST JSON). May carry a token, so it is stored
    # but ALWAYS masked in API responses (see get_settings / reveal_webhook_url).
    "webhook_url": DEFAULT_WEBHOOK_URL,
    # SMTP sink (non-secret parts only; password/username stay env-only).
    "smtp_host": DEFAULT_SMTP_HOST,
    "smtp_port": str(DEFAULT_SMTP_PORT),
    "smtp_from": DEFAULT_SMTP_FROM,
    "smtp_to": DEFAULT_SMTP_TO,
    "smtp_use_tls": "true" if DEFAULT_SMTP_USE_TLS else "false",
    "smtp_use_ssl": "true" if DEFAULT_SMTP_USE_SSL else "false",
    "smtp_timeout": str(DEFAULT_SMTP_TIMEOUT),
}

# Non-secret notification setting keys that the Settings UI may edit. Kept
# explicit so the whole group can be enumerated (e.g. docs/tests) without
# accidentally sweeping in unrelated keys.
NOTIFY_SETTING_KEYS = (
    "alert_failure_threshold", "webhook_url",
    "smtp_host", "smtp_port", "smtp_from", "smtp_to",
    "smtp_use_tls", "smtp_use_ssl", "smtp_timeout",
)


def get_db():
    """Per-request connection (also usable standalone via closing())."""
    db = getattr(g, "_db", None)
    if db is None:
        db = g._db = sqlite3.connect(DB_PATH)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys = ON")
    return db


def raw_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db():
    with closing(raw_db()) as db:
        db.executescript(SCHEMA)
        # Lightweight migrations for databases created before these columns
        # existed (SQLite has no "ADD COLUMN IF NOT EXISTS").
        existing_cols = {
            r["name"] for r in db.execute("PRAGMA table_info(responders)").fetchall()
        }
        for col, col_type in (("tests", "TEXT"), ("last_checks", "TEXT"),
                              ("response_time_ms", "INTEGER"),
                              ("cert_expiry_warn_days", "INTEGER"),
                              ("cert_id_hash", "TEXT"),
                              ("check_retries", "INTEGER"),
                              ("unreachable_severity", "TEXT"),
                              ("warning_mode", "TEXT"),
                              ("alert_failures", "INTEGER NOT NULL DEFAULT 0"),
                              ("alert_active", "INTEGER NOT NULL DEFAULT 0")):
            if col not in existing_cols:
                db.execute(f"ALTER TABLE responders ADD COLUMN {col} {col_type}")
        # audit_events migrations: add the optional `detail` column and relax a
        # legacy NOT NULL on `responder_id` so auth/settings/token events (which
        # have no responder context) can be stored with NULL responder_id.
        audit_cols = {
            r["name"]: r for r in db.execute("PRAGMA table_info(audit_events)").fetchall()
        }
        if audit_cols and "detail" not in audit_cols:
            db.execute("ALTER TABLE audit_events ADD COLUMN detail TEXT")
            audit_cols = {
                r["name"]: r
                for r in db.execute("PRAGMA table_info(audit_events)").fetchall()
            }
        if audit_cols and audit_cols["responder_id"]["notnull"]:
            # SQLite can't drop a NOT NULL in place, so rebuild the table,
            # carrying every column (responder_id values were already valid FKs).
            db.executescript(
                """
                DROP INDEX IF EXISTS idx_audit_responder;
                ALTER TABLE audit_events RENAME TO _audit_events_migrate;
                CREATE TABLE audit_events (
                    id           INTEGER PRIMARY KEY AUTOINCREMENT,
                    responder_id INTEGER,
                    event        TEXT NOT NULL,
                    timestamp    TEXT NOT NULL,
                    detail       TEXT,
                    FOREIGN KEY (responder_id) REFERENCES responders(id) ON DELETE CASCADE
                );
                INSERT INTO audit_events (id, responder_id, event, timestamp, detail)
                    SELECT id, responder_id, event, timestamp, detail
                    FROM _audit_events_migrate;
                DROP TABLE _audit_events_migrate;
                CREATE INDEX IF NOT EXISTS idx_audit_responder
                    ON audit_events(responder_id, timestamp);
                """
            )
        hist_cols = {
            r["name"] for r in db.execute("PRAGMA table_info(history)").fetchall()
        }
        if "comment" not in hist_cols:
            db.execute("ALTER TABLE history ADD COLUMN comment TEXT")
        if "excluded" not in hist_cols:
            db.execute("ALTER TABLE history ADD COLUMN excluded INTEGER NOT NULL DEFAULT 0")
        if "checks" not in hist_cols:
            # Per-check detail for status-change rows (added v1.6.3). Existing
            # rows stay NULL and simply render without an expandable breakdown.
            db.execute("ALTER TABLE history ADD COLUMN checks TEXT")
        if "net" not in hist_cols:
            # Network diagnostics for status-change rows (added v1.6.4).
            db.execute("ALTER TABLE history ADD COLUMN net TEXT")
        for k, v in DEFAULT_SETTINGS.items():
            db.execute(
                "INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)",
                (k, v),
            )
        db.commit()


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def get_setting(db, key, default="false"):
    row = db.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    return row["value"] if row else default


def add_audit(db, responder_id, event, ts=None, detail=None):
    """Record a security-relevant audit event.

    `responder_id` is the responder for lifecycle events (created/enabled/
    disabled/updated) or NULL for events with no responder context (auth,
    API-token, settings, and 'deleted'). `detail` is optional non-secret
    context (a subject, key names, a token id/name) and MUST NEVER contain a
    secret, password, token plaintext or token hash. Does not commit.
    """
    db.execute(
        "INSERT INTO audit_events (responder_id, event, timestamp, detail) "
        "VALUES (?, ?, ?, ?)",
        (responder_id, event, ts or now_iso(), detail),
    )


def _retention_cutoff(days):
    """ISO8601 UTC timestamp `days` in the past, or None when age pruning is
    disabled (days <= 0). Stored timestamps are ISO8601 UTC (+00:00), so a
    lexical `< cutoff` comparison on the indexed column is a correct age filter."""
    if days <= 0:
        return None
    return (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()


def _prune_samples(db, rid, limit):
    """Prune a responder's response-time samples: first by age
    (SAMPLE_RETENTION_DAYS), then down to the hard row ceiling `limit`
    (<= 0 = unlimited), keeping the most recent rows (by ts, id as tiebreaker).
    Runs on every write so the series stays self-bounding."""
    cutoff = _retention_cutoff(SAMPLE_RETENTION_DAYS)
    if cutoff:
        db.execute(
            "DELETE FROM samples WHERE responder_id=? AND ts < ?", (rid, cutoff)
        )
    if limit <= 0:
        return
    db.execute(
        """DELETE FROM samples
            WHERE responder_id=?
              AND id NOT IN (
                  SELECT id FROM samples WHERE responder_id=?
                  ORDER BY ts DESC, id DESC LIMIT ?
              )""",
        (rid, rid, limit),
    )


def _prune_history(db, rid):
    """Prune a responder's status-change history: first by age
    (HISTORY_RETENTION_DAYS), then down to the hard row ceiling HISTORY_LIMIT
    (<= 0 = unlimited). A row carrying an operator comment or a manual exclusion
    is never dropped -- uptime reports reference those. Runs on every insert."""
    cutoff = _retention_cutoff(HISTORY_RETENTION_DAYS)
    if cutoff:
        db.execute(
            """DELETE FROM history
                WHERE responder_id=? AND timestamp < ?
                  AND (comment IS NULL OR comment='')
                  AND (excluded IS NULL OR excluded=0)""",
            (rid, cutoff),
        )
    if HISTORY_LIMIT <= 0:
        return
    db.execute(
        """DELETE FROM history
            WHERE responder_id=?
              AND (comment IS NULL OR comment='')
              AND (excluded IS NULL OR excluded=0)
              AND id NOT IN (
                  SELECT id FROM history WHERE responder_id=?
                  ORDER BY timestamp DESC LIMIT ?
              )""",
        (rid, rid, HISTORY_LIMIT),
    )


def record_sample(db, rid, response_ms, status, ts=None, limit=None):
    """Append one per-check response-time sample and prune to the cap.

    Pruning happens on every write so the series is self-bounding regardless of
    how long a responder has been monitored. Does not commit (the caller does).
    """
    db.execute(
        "INSERT INTO samples (responder_id, ts, response_ms, status) VALUES (?,?,?,?)",
        (rid, ts or now_iso(), response_ms, status),
    )
    _prune_samples(db, rid, SAMPLE_LIMIT if limit is None else limit)


# --------------------------------------------------------------------------- #
# Outbound URL safety (SSRF egress controls)
# --------------------------------------------------------------------------- #
class UnsafeURLError(ValueError):
    """Raised when an outbound URL is rejected by the egress policy."""


def _host_in_allowlist(hostname, ip):
    """True if the hostname or resolved IP matches an OCSP_ALLOWED_HOSTS entry."""
    for entry in OCSP_ALLOWED_HOSTS:
        if hostname and hostname.lower() == entry.lower():
            return True
        try:
            if ip in ipaddress.ip_network(entry, strict=False):
                return True
        except ValueError:
            pass  # entry was a hostname, not a CIDR/IP
    return False


def validate_outbound_url(url, return_resolved=False):
    """Validate a URL we are about to fetch server-side.

    Enforces an http/https scheme and rejects addresses that should never be
    reached from the server: loopback, link-local (incl. 169.254 cloud
    metadata), multicast, reserved and unspecified are always blocked; private
    / unique-local are blocked when OCSP_BLOCK_PRIVATE is set, unless the host
    is explicitly allowlisted. Returns (hostname, pinned_ip) — the caller must
    connect to pinned_ip so the host cannot re-resolve to a blocked address
    after this check (DNS rebinding). With return_resolved=True also returns the
    full list of validated addresses and the port as
    (hostname, pinned_ip, resolved_ips, port), for diagnostics. Raises
    UnsafeURLError.
    """
    if not url or not url.strip():
        raise UnsafeURLError("empty URL")
    parts = urlsplit(url.strip())
    if parts.scheme.lower() not in ("http", "https"):
        raise UnsafeURLError("scheme must be http or https")
    hostname = parts.hostname
    if not hostname:
        raise UnsafeURLError("missing host")

    # urlsplit parses the port lazily on access and raises ValueError for a
    # malformed / out-of-range port (e.g. :abc, :99999, :-1); surface it as a
    # clean policy rejection rather than letting it 500 the request handler.
    try:
        port = parts.port or 0
    except ValueError:
        raise UnsafeURLError("invalid port")

    # Resolve every address the host maps to and check each one.
    try:
        infos = socket.getaddrinfo(hostname, port, proto=socket.IPPROTO_TCP)
    except socket.gaierror as e:
        raise UnsafeURLError(f"hostname does not resolve: {e}")

    seen = set()
    validated = []
    for info in infos:
        addr = info[4][0].split("%")[0]  # strip any IPv6 zone id
        if addr in seen:
            continue
        seen.add(addr)
        ip = ipaddress.ip_address(addr)
        allowed = _host_in_allowlist(hostname, ip)
        if ip.is_loopback or ip.is_link_local or ip.is_multicast \
                or ip.is_reserved or ip.is_unspecified:
            if not allowed:
                raise UnsafeURLError(f"destination {addr} is not permitted")
        elif ip.is_private and OCSP_BLOCK_PRIVATE and not allowed:
            raise UnsafeURLError(f"destination {addr} is in a private range")
        validated.append(addr)
    if not validated:
        raise UnsafeURLError("hostname does not resolve to any address")
    # Pin to an address we just validated. The caller dials this IP directly so
    # a hostile resolver can't swap in a blocked address between now and the
    # request (DNS rebinding).
    if return_resolved:
        # Default port for diagnostics (TCP probe) when the URL omits one.
        probe_port = port or (443 if parts.scheme.lower() == "https" else 80)
        return hostname, validated[0], validated, probe_port
    return hostname, validated[0]


# --------------------------------------------------------------------------- #
# Outbound fetch pinned to a pre-validated IP (DNS-rebinding safe)
# --------------------------------------------------------------------------- #
class _PinnedIPAdapter(requests.adapters.HTTPAdapter):
    """Connect only to the IP that validate_outbound_url() already vetted.

    The request URL's host is rewritten to the pinned IP so no second DNS
    lookup happens, while the original Host header (and, for TLS, the SNI /
    certificate hostname) is preserved so virtual hosting and cert verification
    still behave normally.
    """

    def __init__(self, hostname, pinned_ip, is_https, **kwargs):
        self._hostname = hostname
        self._pinned_ip = pinned_ip
        self._is_https = is_https
        super().__init__(**kwargs)

    def init_poolmanager(self, *args, **kwargs):
        if self._is_https:
            # Verify the cert against, and send SNI for, the real hostname even
            # though the socket connects to the pinned IP. (These pool kwargs
            # are only valid for HTTPS pools, hence the scheme guard.)
            kwargs["assert_hostname"] = self._hostname
            kwargs["server_hostname"] = self._hostname
        super().init_poolmanager(*args, **kwargs)

    def send(self, request, **kwargs):
        parts = urlsplit(request.url)
        if (parts.hostname or "").lower() == self._hostname.lower():
            host_header = parts.netloc  # original host[:port], for the Host hdr
            netloc = f"[{self._pinned_ip}]" if ":" in self._pinned_ip else self._pinned_ip
            if parts.port:
                netloc = f"{netloc}:{parts.port}"
            request.url = parts._replace(netloc=netloc).geturl()
            request.headers["Host"] = host_header
        return super().send(request, **kwargs)


def _pinned_request(method, url, hostname, pinned_ip, **kwargs):
    """Issue a request that connects only to `pinned_ip` for `hostname`."""
    scheme = urlsplit(url).scheme.lower()
    adapter = _PinnedIPAdapter(hostname, pinned_ip, scheme == "https")
    with requests.Session() as session:
        session.mount(f"{scheme}://", adapter)
        return session.request(method, url, **kwargs)


# --------------------------------------------------------------------------- #
# OCSP check core (uses `cryptography`, not the openssl CLI)
# --------------------------------------------------------------------------- #
def _tcp_probe(ips, port, timeout=3.0):
    """Diagnostic: try a TCP connect to each resolved IP and report which answer.

    Used only on the unreachable path to distinguish "the host is down" from
    "DNS points at an address that does not answer". Returns a list of
    {ip, reachable, ms} (ms is the connect time for a reachable address, else
    None). The IPs were already vetted by validate_outbound_url, so this adds no
    egress exposure. Best-effort and bounded by `timeout` per address; never
    raises.
    """
    probes = []
    for ip in ips:
        t0 = time.monotonic()
        reachable = False
        try:
            fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
            sock = socket.socket(fam, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            try:
                sock.connect((ip, port))
                reachable = True
            finally:
                sock.close()
        except OSError:
            reachable = False
        probes.append({"ip": ip, "reachable": reachable,
                       "ms": int((time.monotonic() - t0) * 1000) if reachable else None})
    return probes


class OCSPResult:
    def __init__(self, status, message, response_ms=None,
                 this_update=None, next_update=None, checks=None, net=None):
        self.status = status            # Valid | Warning | Revoked | Unknown | Error
        self.message = message
        self.response_ms = response_ms
        self.this_update = this_update
        self.next_update = next_update
        # Per-test outcomes: list of {key, label, status, message} where status
        # is one of pass | fail | skip.
        self.checks = checks or []
        # Network diagnostics: {host, port, resolved_ips[], ip_used, attempts,
        # probes[]} or None when the check never reached the fetch step.
        self.net = net


def _load_cert(pem_text, label):
    pem_bytes = pem_text.strip().encode("utf-8")
    if b"BEGIN CERTIFICATE" not in pem_bytes:
        raise ValueError(f"{label} is not valid PEM (missing BEGIN CERTIFICATE).")
    return x509.load_pem_x509_certificate(pem_bytes)


def _ocsp_uri_from_cert(cert):
    """Pull the OCSP responder URL from the cert's AIA extension."""
    try:
        aia = cert.extensions.get_extension_for_class(
            x509.AuthorityInformationAccess
        ).value
    except x509.ExtensionNotFound:
        return None
    for desc in aia:
        if desc.access_method == x509.oid.AuthorityInformationAccessOID.OCSP:
            return desc.access_location.value
    return None


# Allow a little clock skew before calling a thisUpdate "future-dated".
_CLOCK_SKEW = timedelta(minutes=5)


def _aware(dt):
    """Return a timezone-aware UTC datetime (treat naive as UTC)."""
    if dt is None:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _pubkey_verify(cert, signature, data, hash_alg):
    """Verify `signature` over `data` using `cert`'s public key.

    Raises InvalidSignature on mismatch, or ValueError for unsupported keys.
    """
    pub = cert.public_key()
    if isinstance(pub, rsa.RSAPublicKey):
        pub.verify(signature, data, padding.PKCS1v15(), hash_alg)
    elif isinstance(pub, ec.EllipticCurvePublicKey):
        pub.verify(signature, data, ec.ECDSA(hash_alg))
    elif isinstance(pub, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
        pub.verify(signature, data)  # Ed* carry their own hash
    else:
        raise ValueError(f"unsupported key type {type(pub).__name__}")


def _validate_delegate(cand, issuer):
    """A delegated OCSP responder cert must carry the OCSP-signing EKU and be
    issued by the same CA. Returns (ok, reason)."""
    try:
        eku = cand.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        if x509.oid.ExtendedKeyUsageOID.OCSP_SIGNING not in eku:
            return False, "delegated responder cert lacks the OCSP-signing EKU"
    except x509.ExtensionNotFound:
        return False, "delegated responder cert has no EKU extension"
    try:
        # Newer cryptography validates name chaining + signature in one call.
        if hasattr(cand, "verify_directly_issued_by"):
            cand.verify_directly_issued_by(issuer)
        else:
            _pubkey_verify(issuer, cand.signature, cand.tbs_certificate_bytes,
                           cand.signature_hash_algorithm)
    except Exception as e:
        return False, f"delegated responder cert not issued by this CA ({e})"
    return True, ""


def _verify_ocsp_signature(ocsp_resp, issuer):
    """Verify the OCSP response signature against a delegated responder cert
    embedded in the response, or against the issuer directly. Returns
    (ok, message)."""
    tbs = ocsp_resp.tbs_response_bytes
    sig = ocsp_resp.signature
    hash_alg = ocsp_resp.signature_hash_algorithm
    errors = []

    for cand in (getattr(ocsp_resp, "certificates", None) or []):
        try:
            _pubkey_verify(cand, sig, tbs, hash_alg)
        except InvalidSignature:
            continue  # not the signer; try the next embedded cert
        except Exception as e:
            errors.append(str(e))
            continue
        ok, reason = _validate_delegate(cand, issuer)
        if ok:
            return True, "Signature verified against the delegated responder certificate."
        errors.append(reason)

    try:
        _pubkey_verify(issuer, sig, tbs, hash_alg)
        return True, "Signature verified against the issuer certificate."
    except InvalidSignature:
        errors.append("issuer key does not match the signature")
    except Exception as e:
        errors.append(str(e))

    detail = "; ".join(dict.fromkeys(errors)) or "no matching signer found"
    return False, f"Signature verification failed ({detail})."


def _signer_cert(ocsp_resp, issuer):
    """Return the certificate whose key actually signed this response (an
    embedded delegated responder cert, or the issuer), or None if neither
    matches. Used by tests that need to inspect the signer itself."""
    tbs = ocsp_resp.tbs_response_bytes
    sig = ocsp_resp.signature
    hash_alg = ocsp_resp.signature_hash_algorithm
    for cand in list(getattr(ocsp_resp, "certificates", None) or []) + [issuer]:
        try:
            _pubkey_verify(cand, sig, tbs, hash_alg)
            return cand
        except Exception:
            continue
    return None


def _cert_validity_window(cert):
    """Return (not_before, not_after) as aware UTC datetimes."""
    try:
        nb, na = cert.not_valid_before_utc, cert.not_valid_after_utc
    except AttributeError:  # older cryptography
        nb, na = cert.not_valid_before, cert.not_valid_after
    return _aware(nb), _aware(na)


def _evaluate_tests(enabled, ocsp_resp, this_update, next_update, issuer, cert,
                    elapsed_ms=None, threshold_ms=0, sent_nonce=None,
                    cert_expiry_warn_days=0):
    """Run the enabled selectable tests against a successful OCSP response.

    Returns (checks, cert_status_raw). `checks` is a list of per-test dicts.
    """
    now = datetime.now(timezone.utc)
    cert_status = ocsp_resp.certificate_status
    checks = []

    def add(key, ok, message):
        checks.append({
            "key": key, "label": TEST_LABELS[key],
            "status": "pass" if ok else "fail", "message": message,
        })

    if "cert_status" in enabled:
        if cert_status == x509_ocsp.OCSPCertStatus.GOOD:
            add("cert_status", True, "Certificate status is good.")
        elif cert_status == x509_ocsp.OCSPCertStatus.REVOKED:
            rt = getattr(ocsp_resp, "revocation_time_utc", None) or getattr(
                ocsp_resp, "revocation_time", None)
            add("cert_status", False,
                f"Certificate is revoked. Revocation time: "
                f"{rt.isoformat() if rt else 'N/A'}.")
        else:
            add("cert_status", False, "OCSP responder returned status: unknown.")

    if "cert_id_match" in enabled:
        # The CertID serial number is the same value whether the request used a
        # SHA-1 or SHA-256 CertID (only issuerNameHash/issuerKeyHash are hashed),
        # so this comparison binds the response to the requested certificate
        # correctly regardless of the chosen cert_id_hash.
        resp_serial = getattr(ocsp_resp, "serial_number", None)
        if resp_serial is None:
            add("cert_id_match", False, "Response has no CertID serial number.")
        elif resp_serial != cert.serial_number:
            add("cert_id_match", False,
                f"Response CertID serial {resp_serial:x} does not match the "
                f"requested certificate ({cert.serial_number:x}).")
        else:
            add("cert_id_match", True, "Response CertID matches the requested certificate.")

    if "signature" in enabled:
        try:
            ok, msg = _verify_ocsp_signature(ocsp_resp, issuer)
        except Exception as e:
            ok, msg = False, f"Signature could not be verified ({e})."
        add("signature", ok, msg)

    if "signing_cert_validity" in enabled:
        signer = _signer_cert(ocsp_resp, issuer)
        if signer is None:
            add("signing_cert_validity", False,
                "Could not determine the signing certificate to check its validity.")
        else:
            nb, na = _cert_validity_window(signer)
            who = "delegated responder" if signer is not issuer else "issuer"
            if now < nb:
                add("signing_cert_validity", False,
                    f"Signing certificate ({who}) is not yet valid (notBefore {nb.isoformat()}).")
            elif now > na:
                add("signing_cert_validity", False,
                    f"Signing certificate ({who}) has expired (notAfter {na.isoformat()}).")
            else:
                add("signing_cert_validity", True,
                    f"Signing certificate ({who}) is within its validity window.")

    if "this_update" in enabled:
        if this_update is None:
            add("this_update", False, "Response has no thisUpdate field.")
        elif this_update > now + _CLOCK_SKEW:
            add("this_update", False,
                f"thisUpdate {this_update.isoformat()} is in the future.")
        else:
            add("this_update", True, "thisUpdate is present and not future-dated.")

    if "next_update" in enabled:
        if next_update is None:
            add("next_update", False, "Response has no nextUpdate field.")
        elif next_update < now:
            add("next_update", False,
                f"Response is stale (nextUpdate {next_update.isoformat()} is in the past).")
        else:
            add("next_update", True, "nextUpdate is present and not in the past.")

    if "nonce" in enabled:
        try:
            resp_nonce = ocsp_resp.extensions.get_extension_for_class(
                x509.OCSPNonce).value.nonce
        except x509.ExtensionNotFound:
            resp_nonce = None
        if not sent_nonce:
            add("nonce", False, "No nonce was sent with the request.")
        elif resp_nonce is None:
            add("nonce", False, "Responder did not echo a nonce (nonces may be unsupported).")
        elif resp_nonce != sent_nonce:
            add("nonce", False, "Returned nonce does not match the nonce sent.")
        else:
            add("nonce", True, "Responder echoed the request nonce.")

    if "response_time" in enabled:
        limit = int(threshold_ms or 0)
        if elapsed_ms is None:
            add("response_time", False, "Response time was not measured.")
        elif limit <= 0:
            add("response_time", True,
                f"Response time {elapsed_ms} ms (no threshold configured).")
        elif elapsed_ms > limit:
            add("response_time", False,
                f"Response time {elapsed_ms} ms exceeds the {limit} ms threshold.")
        else:
            add("response_time", True,
                f"Response time {elapsed_ms} ms is within the {limit} ms threshold.")

    if "cert_expiry" in enabled:
        lead = int(cert_expiry_warn_days or 0)
        _, na = _cert_validity_window(cert)
        if na is None:
            add("cert_expiry", False,
                "Certificate has no notAfter date to evaluate.")
        elif now > na:
            add("cert_expiry", False,
                f"Certificate has expired (notAfter {na.isoformat()}).")
        elif lead <= 0:
            add("cert_expiry", True,
                f"Certificate is valid until {na.isoformat()} "
                f"(no expiry lead time configured).")
        else:
            days_left = (na - now).days
            if na - now <= timedelta(days=lead):
                add("cert_expiry", False,
                    f"Certificate expires in {days_left} day(s) "
                    f"(notAfter {na.isoformat()}), within the {lead}-day lead time.")
            else:
                add("cert_expiry", True,
                    f"Certificate expires in {days_left} day(s) "
                    f"(notAfter {na.isoformat()}), beyond the {lead}-day lead time.")

    return checks, cert_status


def _derive_status(checks, cert_status_raw, degraded=False,
                   unreachable_severity="error"):
    """Overall responder status from the per-test check dicts.

    `degraded` is True when the probe succeeded but only after a retry (a soft
    degradation): with nothing failed this yields "Warning" instead of "Valid".
    `unreachable_severity` downgrades a reachability-only failure to "Warning"
    when set to "warning" (the whole request failed, so reachability is the only
    failure and every dependent test was skipped).
    """
    failed = [c for c in checks if c["status"] == "fail"]
    cert_check = next((c for c in checks if c["key"] == "cert_status"), None)
    cert_failed = cert_check is not None and cert_check["status"] == "fail"
    if cert_failed and cert_status_raw == x509_ocsp.OCSPCertStatus.REVOKED:
        return "Revoked"
    if cert_failed and cert_status_raw == x509_ocsp.OCSPCertStatus.UNKNOWN:
        return "Unknown"
    if failed:
        if (unreachable_severity == "warning"
                and len(failed) == 1 and failed[0]["key"] == "reachable"):
            return "Warning"
        return "Error"
    if degraded:
        return "Warning"
    return "Valid"


def _compose_message(checks, enabled):
    failed = [c for c in checks if c["status"] == "fail"]
    skipped = [c for c in checks if c["status"] == "skip"]
    if not enabled:
        return "No verification tests selected."
    if failed:
        return (f"{len(failed)} of {len(enabled)} checks failed: "
                + " ".join(c["message"] for c in failed))
    if skipped:
        # A deselected prerequisite step failed: nothing failed the status, but
        # the dependent tests could not run.
        passed = len(enabled) - len(skipped)
        return (f"A prerequisite step was not met (and not selected); "
                f"{len(skipped)} dependent check(s) skipped, {passed} passed.")
    return f"All {len(enabled)} selected checks passed."


def run_ocsp_check(cert_pem, issuer_pem, ocsp_uri, enabled_tests=None,
                   timeout=OCSP_TIMEOUT, threshold_ms=0, cert_expiry_warn_days=0,
                   cert_id_hash="sha1", retries=0, backoff_ms=0,
                   unreachable_severity="error"):
    """Build a real OCSP request, POST it, parse the response, and evaluate the
    selected verification tests.

    Every test — foundational and evaluation — is individually selectable via
    `enabled_tests` (see ALL_TEST_KEYS). The foundational steps form a
    dependency chain; when one fails the check cannot continue and the dependent
    tests are skipped. A failed foundational step only fails the overall status
    when that step is selected. `threshold_ms` is the response-time limit.

    The fetch is retried up to `retries` extra times (attempts = retries + 1)
    with a linear `backoff_ms` delay. A fetch that succeeds only after a retry is
    reported as a degraded "Warning"; a fetch that fails every attempt is
    unreachable and takes `unreachable_severity` (error|warning), with each
    resolved IP TCP-probed for the diagnostic record.
    """
    enabled = [k for k in ALL_TEST_KEYS if k in (enabled_tests or [])]
    enabled_set = set(enabled)
    checks = []
    net = None          # network diagnostics, populated once the URI validates
    degraded = False    # fetch succeeded, but only after a retry

    def record(key, ok, message):
        """Record a foundational step's outcome, but only if it's selected."""
        if key in enabled_set:
            checks.append({"key": key, "label": TEST_LABELS[key],
                           "status": "pass" if ok else "fail", "message": message})

    def finish(response_ms=None, this_update=None, next_update=None,
               cert_status_raw=None):
        # Any selected test we never reached couldn't run -> skip.
        done = {c["key"] for c in checks}
        for k in enabled:
            if k not in done:
                checks.append({"key": k, "label": TEST_LABELS[k], "status": "skip",
                               "message": "Not evaluated (a prerequisite step did not pass)."})
        order = {k: i for i, k in enumerate(ALL_TEST_KEYS)}
        checks.sort(key=lambda c: order.get(c["key"], 999))
        status = _derive_status(checks, cert_status_raw, degraded=degraded,
                                unreachable_severity=unreachable_severity)
        message = _compose_message(checks, enabled)
        if status == "Warning" and degraded and not any(
                c["status"] == "fail" for c in checks):
            attempts = net["attempts"] if net else 1
            message = f"Degraded: responder answered only after {attempts} attempts."
        return OCSPResult(
            status, message,
            response_ms=response_ms, this_update=this_update,
            next_update=next_update, checks=checks, net=net,
        )

    start = time.monotonic()

    # 1. Load the certificate and issuer.
    try:
        cert = _load_cert(cert_pem, "Certificate")
        issuer = _load_cert(issuer_pem, "Issuer certificate")
    except Exception as e:
        log.info("[OCSP] certificate load failed: %s", e)
        record("cert_load", False, "Certificate or issuer PEM could not be parsed.")
        return finish()
    record("cert_load", True, "Certificate and issuer loaded.")

    # 2. Resolve the OCSP URI (given, or from the cert's AIA extension) and
    #    validate it against the egress policy before we ever fetch it. The
    #    AIA-derived URI is attacker-controlled too, so it is checked the same.
    uri = (ocsp_uri or "").strip() or _ocsp_uri_from_cert(cert)
    if not uri:
        record("ocsp_uri", False,
               "No OCSP URI provided and none found in the certificate's AIA extension.")
        return finish()
    try:
        pin_host, pin_ip, resolved_ips, probe_port = validate_outbound_url(
            uri, return_resolved=True)
    except UnsafeURLError as e:
        log.warning("[OCSP] blocked outbound URI %r: %s", uri, e)
        record("ocsp_uri", False,
               "OCSP URI is not permitted by the server's egress policy.")
        return finish()
    net = {"host": pin_host, "port": probe_port, "resolved_ips": resolved_ips,
           "ip_used": pin_ip, "attempts": 0, "probes": []}
    record("ocsp_uri", True, "OCSP URI resolved and permitted.")

    # 3. Build the request (attaching a nonce only when that test is selected).
    sent_nonce = None
    try:
        # OCSP CertID hash algorithm is mandated by RFC 6960; it is a lookup
        # identifier for the certificate, not a security/integrity primitive.
        # SHA-1 is the default so existing responders receive the same request
        # byte-for-byte; a responder may opt in to a SHA-256 CertID instead.
        if _normalize_cert_id_hash(cert_id_hash) == "sha256":
            builder = OCSPRequestBuilder().add_certificate(cert, issuer, hashes.SHA256())
        else:
            builder = OCSPRequestBuilder().add_certificate(cert, issuer, hashes.SHA1())  # nosemgrep # nosec B303
        if "nonce" in enabled_set:
            sent_nonce = os.urandom(16)
            builder = builder.add_extension(x509.OCSPNonce(sent_nonce), critical=False)
        ocsp_req = builder.build()
        der = ocsp_req.public_bytes(serialization.Encoding.DER)
    except Exception as e:
        log.info("[OCSP] request build failed: %s", e)
        record("request_build", False, "Could not build the OCSP request.")
        return finish()
    record("request_build", True, "OCSP request built.")

    # 4. POST to the responder, retrying a transient failure up to `retries`
    #    extra times with a linear backoff. Redirects are disabled so a responder
    #    can't bounce us to an internal address that bypassed validation.
    attempts_total = max(1, retries + 1)
    resp = None
    last_exc = None
    for attempt in range(1, attempts_total + 1):
        net["attempts"] = attempt
        try:
            resp = _pinned_request(
                "POST", uri, pin_host, pin_ip, data=der,
                headers={"Content-Type": "application/ocsp-request",
                         "Accept": "application/ocsp-response"},
                timeout=timeout,
                allow_redirects=False,
            )
            break
        except requests.exceptions.RequestException as e:
            last_exc = e
            if attempt < attempts_total and backoff_ms > 0:
                time.sleep((backoff_ms / 1000.0) * attempt)
    if resp is None:
        # Every attempt failed. Probe each resolved IP so the event record can
        # show whether the addresses answer a TCP connect at all (host down vs.
        # DNS pointing somewhere dead) -- these IPs were already egress-vetted.
        # The client-facing message stays generic (the exact exception -- refused
        # vs. timeout vs. DNS -- is an SSRF reconnaissance oracle); the per-IP
        # probe detail is only stored for the authenticated History view.
        net["probes"] = _tcp_probe(resolved_ips, probe_port)
        log.warning("[OCSP] responder request failed for %r after %d attempt(s): %s",
                    uri, attempts_total, last_exc)
        suffix = f" (after {attempts_total} attempts)" if attempts_total > 1 else ""
        record("reachable", False, f"OCSP responder is unreachable{suffix}.")
        return finish()
    degraded = net["attempts"] > 1
    if degraded:
        record("reachable", True,
               f"Responder reachable after {net['attempts']} attempts (via {pin_ip}).")
    else:
        record("reachable", True, f"Responder reachable (via {pin_ip}).")

    elapsed_ms = int((time.monotonic() - start) * 1000)

    # 5. HTTP 200.
    if resp.status_code != 200:
        record("http_200", False, "OCSP responder did not return HTTP 200.")
        return finish(response_ms=elapsed_ms)
    record("http_200", True, "Responder returned HTTP 200.")

    # 6. Parse the DER response.
    try:
        ocsp_resp = load_der_ocsp_response(resp.content)
    except Exception as e:
        log.info("[OCSP] response parse failed: %s", e)
        record("response_parse", False, "OCSP response could not be parsed.")
        return finish(response_ms=elapsed_ms)
    record("response_parse", True, "Response parsed as DER.")

    # 7. responseStatus == successful (required before reading cert data).
    if ocsp_resp.response_status != x509_ocsp.OCSPResponseStatus.SUCCESSFUL:
        record("response_status", False,
               f"OCSP response status: {ocsp_resp.response_status.name}.")
        return finish(response_ms=elapsed_ms)
    # A SUCCESSFUL BasicOCSPResponse must carry exactly one SingleResponse. The
    # single-response accessors used below (certificate_status, this_update,
    # serial_number, ...) raise ValueError for 0 or >1 responses, so probe one
    # here and reject a malformed response cleanly — otherwise that ValueError
    # escapes and freezes the stored status (scheduler) or 500s a manual check.
    # Probe a stable accessor rather than iterating: the iterate-all attribute's
    # name differs across cryptography versions (responses vs response_iter) and
    # may be absent, which would wrongly fail every (even valid) response.
    try:
        ocsp_resp.certificate_status
    except ValueError:
        record("response_status", False,
               "OCSP response is malformed (expected exactly one SingleResponse).")
        return finish(response_ms=elapsed_ms)
    record("response_status", True, "OCSP responseStatus is successful.")

    def _fmt(dt):
        return dt.isoformat() if dt else None

    # this_update / next_update are timezone-aware in newer cryptography.
    try:
        this_update = ocsp_resp.this_update_utc
        next_update = ocsp_resp.next_update_utc
    except AttributeError:  # older cryptography
        this_update = ocsp_resp.this_update
        next_update = ocsp_resp.next_update
    this_update = _aware(this_update)
    next_update = _aware(next_update)

    eval_checks, cert_status_raw = _evaluate_tests(
        enabled, ocsp_resp, this_update, next_update, issuer, cert,
        elapsed_ms=elapsed_ms, threshold_ms=threshold_ms, sent_nonce=sent_nonce,
        cert_expiry_warn_days=cert_expiry_warn_days,
    )
    checks.extend(eval_checks)

    return finish(response_ms=elapsed_ms, this_update=_fmt(this_update),
                  next_update=_fmt(next_update), cert_status_raw=cert_status_raw)


# --------------------------------------------------------------------------- #
# Uptime Kuma passive push
# --------------------------------------------------------------------------- #
def push_to_uptime_kuma(url, status, message, logging_enabled=True, warning_up=True):
    # Canonicalize at send time too, so even rows stored before normalization
    # (or hand-edited in the DB) push to the right endpoint without conflicting
    # status/msg/ping params.
    url = normalize_kuma_url(url)
    if not url:
        return
    # The push URL carries a secret token and is attacker-influenceable, so it
    # is subject to the same egress policy and is never logged in full.
    try:
        pin_host, pin_ip = validate_outbound_url(url)
    except UnsafeURLError as e:
        log.warning("[UptimeKuma] push URL blocked by egress policy: %s", e)
        return
    # A Warning is "up" unless this responder's warning_mode downgrades it.
    up = status == "Valid" or (status == "Warning" and warning_up)
    kuma_status = "up" if up else "down"
    try:
        if logging_enabled:
            log.info("[UptimeKuma] push status=%s msg=%s", kuma_status, message)
        _pinned_request(
            "GET", url, pin_host, pin_ip,
            params={"status": kuma_status, "msg": message, "ping": ""},
            timeout=5,
            allow_redirects=False,
        )
    except requests.exceptions.RequestException as e:
        # Don't log `e` — it can contain the full URL (token).
        log.warning("[UptimeKuma] push failed (network error).")


# --------------------------------------------------------------------------- #
# Pluggable notification channels (email / generic webhook)
# --------------------------------------------------------------------------- #
# These fire on status TRANSITIONS, not on every check, and are flap-suppressed:
# a "down" alert is raised only after `alert_failure_threshold` consecutive
# failing checks, and recovery is announced exactly once. The whole feature is a
# safe no-op when unconfigured (fail-closed). Config resolves DB-over-env: each
# OCSPMON_* env var SEEDS a stored default in the `settings` table, after which
# the (non-secret) targets are editable from the Settings UI and the DB value
# wins; when a row is absent the live env value is the fallback. Secrets (SMTP
# password/username, any token in the webhook URL) are never logged in plaintext
# and never returned unmasked by the API.
#
# Env vars (all OCSPMON_*-prefixed) — those marked [UI] now SEED editable settings:
#   OCSPMON_ALERT_FAILURE_THRESHOLD  consecutive failing checks before alerting (default 3) [UI]
#   OCSPMON_WEBHOOK_URL              generic webhook endpoint (POST JSON); egress-checked, masked [UI]
#   OCSPMON_SMTP_HOST/_PORT          SMTP server (port default 587) [UI]
#   OCSPMON_SMTP_FROM/_TO            sender and comma-separated recipients [UI]
#   OCSPMON_SMTP_USE_TLS             STARTTLS (default true) [UI]
#   OCSPMON_SMTP_USE_SSL             implicit TLS / SMTPS (default false) [UI]
#   OCSPMON_SMTP_TIMEOUT             per-connection timeout, seconds (default 10) [UI]
#   OCSPMON_SMTP_USERNAME/_PASSWORD  optional SMTP auth — SECRET, env-only, never stored
def _alert_failure_threshold():
    """Env-only consecutive-failure threshold (fallback when there is no DB)."""
    return _env_int("OCSPMON_ALERT_FAILURE_THRESHOLD", 3, minimum=1)


def resolve_alert_failure_threshold(db=None):
    """Consecutive failing checks before a 'down' alert fires.

    DB setting (seeded from OCSPMON_ALERT_FAILURE_THRESHOLD, then UI-editable)
    overrides the env default; db=None resolves env-only.
    """
    env_default = _alert_failure_threshold()
    if db is None:
        return env_default
    try:
        return max(1, int(get_setting(db, "alert_failure_threshold", str(env_default))))
    except (TypeError, ValueError):
        return env_default


def resolve_webhook_url(db=None):
    """The generic webhook URL. DB setting overrides the env default; db=None
    (or a missing row) falls back to the live OCSPMON_WEBHOOK_URL."""
    env_default = os.environ.get("OCSPMON_WEBHOOK_URL", "").strip()
    if db is None:
        return env_default
    return (get_setting(db, "webhook_url", env_default) or "").strip()


def compute_alert_transition(prev_failures, alert_active, is_failing, threshold):
    """Pure flap-suppression / transition state machine.

    Tracks a two-state health model (OK vs ALERTING) layered over per-check
    results. Given the responder's running count of consecutive failing checks,
    whether a down-alert is already outstanding, whether THIS check failed, and
    the alert threshold, returns:

        (new_failures, new_alert_active, event)

    where ``event`` is ``"down"`` when the responder has just crossed into a
    sustained-failure state (``threshold`` consecutive failing checks, announced
    once), ``"recovery"`` when it returns to Valid after a down-alert, or
    ``None`` otherwise. A burst of failures shorter than ``threshold`` that then
    recovers yields no event at all — that is the flap suppression.
    """
    if is_failing:
        new_failures = prev_failures + 1
        if not alert_active and new_failures >= threshold:
            return new_failures, True, "down"
        return new_failures, alert_active, None
    # Healthy (Valid) check: reset the counter; announce recovery once if we had
    # previously alerted.
    if alert_active:
        return 0, False, "recovery"
    return 0, False, None


def _smtp_config():
    """Resolve SMTP sink config from the environment, or None if unconfigured.

    Returns None (no-op) unless host, sender and at least one recipient are all
    set, so a half-configured sink never half-fires.
    """
    host = os.environ.get("OCSPMON_SMTP_HOST", "").strip()
    sender = os.environ.get("OCSPMON_SMTP_FROM", "").strip()
    recipients = [
        a.strip() for a in os.environ.get("OCSPMON_SMTP_TO", "").split(",") if a.strip()
    ]
    if not host or not sender or not recipients:
        return None
    try:
        port = int(os.environ.get("OCSPMON_SMTP_PORT", "587"))
    except (TypeError, ValueError):
        port = 587
    try:
        timeout = int(os.environ.get("OCSPMON_SMTP_TIMEOUT", "10"))
    except (TypeError, ValueError):
        timeout = 10
    return {
        "host": host,
        "port": port,
        "from": sender,
        "to": recipients,
        "username": os.environ.get("OCSPMON_SMTP_USERNAME", ""),
        "password": os.environ.get("OCSPMON_SMTP_PASSWORD", ""),
        "use_tls": _env_bool("OCSPMON_SMTP_USE_TLS", True),
        "use_ssl": _env_bool("OCSPMON_SMTP_USE_SSL", False),
        "timeout": max(1, timeout),
    }


def resolve_smtp_config(db=None):
    """Resolve the SMTP sink config DB-over-env, or None if unconfigured.

    The non-secret parts (host/port/from/to/use_tls/use_ssl/timeout) are read
    from the `settings` table (seeded from the OCSPMON_SMTP_* env, then
    UI-editable); the DB value wins, with the live env as the fallback when a
    row is absent. The SECRETS — username and password — are ALWAYS read from
    the environment only and are never stored. Returns None unless host, sender
    and at least one recipient are all set, so a half-configured sink never
    half-fires. db=None resolves env-only (for callers without a DB).
    """
    if db is None:
        return _smtp_config()
    host = (get_setting(db, "smtp_host", DEFAULT_SMTP_HOST) or "").strip()
    sender = (get_setting(db, "smtp_from", DEFAULT_SMTP_FROM) or "").strip()
    recipients = [
        a.strip()
        for a in (get_setting(db, "smtp_to", DEFAULT_SMTP_TO) or "").split(",")
        if a.strip()
    ]
    if not host or not sender or not recipients:
        return None
    try:
        port = int(get_setting(db, "smtp_port", str(DEFAULT_SMTP_PORT)))
    except (TypeError, ValueError):
        port = DEFAULT_SMTP_PORT
    try:
        timeout = int(get_setting(db, "smtp_timeout", str(DEFAULT_SMTP_TIMEOUT)))
    except (TypeError, ValueError):
        timeout = DEFAULT_SMTP_TIMEOUT
    return {
        "host": host,
        "port": max(1, port),
        "from": sender,
        "to": recipients,
        # Secrets: env-only, never sourced from the DB.
        "username": os.environ.get("OCSPMON_SMTP_USERNAME", ""),
        "password": os.environ.get("OCSPMON_SMTP_PASSWORD", ""),
        "use_tls": get_setting(db, "smtp_use_tls",
                               "true" if DEFAULT_SMTP_USE_TLS else "false") == "true",
        "use_ssl": get_setting(db, "smtp_use_ssl",
                               "true" if DEFAULT_SMTP_USE_SSL else "false") == "true",
        "timeout": max(1, timeout),
    }


def _build_notification(alias, event, previous_status, status, message, timestamp):
    """Common payload/body builder shared by the sinks."""
    payload = {
        "responder": alias,
        "event": event,                     # "down" | "recovery"
        "status": status,                   # OCSP status after this check
        "previous_status": previous_status,  # status before this check
        "message": message,
        "timestamp": timestamp,
    }
    headline = "recovered" if event == "recovery" else "DOWN"
    subject = f"[OCSP Monitor] {alias} {headline}"
    body = (
        f"Responder: {alias}\n"
        f"Event: {event}\n"
        f"Status: {previous_status} -> {status}\n"
        f"Message: {message}\n"
        f"Time: {timestamp}\n"
    )
    return payload, subject, body


def _send_email(cfg, subject, body):
    """Send one notification email via stdlib smtplib (no new dependency)."""
    msg = EmailMessage()
    msg["From"] = cfg["from"]
    msg["To"] = ", ".join(cfg["to"])
    msg["Subject"] = subject
    msg.set_content(body)
    if cfg["use_ssl"]:
        context = ssl.create_default_context()
        smtp = smtplib.SMTP_SSL(cfg["host"], cfg["port"],
                                timeout=cfg["timeout"], context=context)
    else:
        smtp = smtplib.SMTP(cfg["host"], cfg["port"], timeout=cfg["timeout"])
    with smtp:
        if cfg["use_tls"] and not cfg["use_ssl"]:
            smtp.starttls(context=ssl.create_default_context())
        if cfg["username"] and cfg["password"]:
            smtp.login(cfg["username"], cfg["password"])
        smtp.send_message(msg)


def _notify_via_webhook(payload, db=None):
    """POST the JSON payload to the configured generic webhook, if any.

    The webhook URL resolves DB-over-env (seeded from OCSPMON_WEBHOOK_URL, then
    UI-editable). It may carry a secret token, so it is subject to the same
    egress policy as the Kuma push URL and is only ever logged masked.
    """
    url = resolve_webhook_url(db)
    if not url:
        return
    try:
        pin_host, pin_ip = validate_outbound_url(url)
    except UnsafeURLError as e:
        log.warning("[Notify] webhook URL blocked by egress policy: %s", e)
        return
    try:
        log.info("[Notify] webhook %s for '%s' (%s -> %s) to %s",
                 payload["event"], payload["responder"],
                 payload["previous_status"], payload["status"],
                 _mask_secret_url(url))
        _pinned_request(
            "POST", url, pin_host, pin_ip,
            json=payload, timeout=5, allow_redirects=False,
        )
    except requests.exceptions.RequestException:
        # Don't log the exception — it can echo the full (token-bearing) URL.
        log.warning("[Notify] webhook post failed (network error).")


def _notify_via_email(subject, body, event, alias, db=None):
    """Send the email notification, if an SMTP sink is configured."""
    cfg = resolve_smtp_config(db)
    if not cfg:
        return
    try:
        _send_email(cfg, subject, body)
        log.info("[Notify] email %s for '%s' sent to %d recipient(s)",
                 event, alias, len(cfg["to"]))
    except (OSError, smtplib.SMTPException) as e:
        # Log only the exception type — never the message (which could echo the
        # SMTP host/credentials or recipient addresses).
        log.warning("[Notify] email send failed (%s).", type(e).__name__)


def dispatch_notifications(alias, event, previous_status, status, message,
                           timestamp, db=None):
    """Fan a status-transition out to every configured notification sink.

    Config resolves DB-over-env when `db` is given (the worker passes its
    connection); db=None keeps the env-only behaviour for callers without one.
    Safe no-op when nothing is configured. Each sink is isolated so one
    unconfigured or failing sink never affects the others or the check itself.
    """
    if not event:
        return
    payload, subject, body = _build_notification(
        alias, event, previous_status, status, message, timestamp)
    _notify_via_webhook(payload, db)
    _notify_via_email(subject, body, event, alias, db)


# --------------------------------------------------------------------------- #
# On-demand "send test" across the currently-configured channels. Each result
# is {channel, configured, ok, detail}: `configured` is whether the channel has
# any config, `ok` is True/False once an attempt is made (None when skipped),
# and `detail` is a short, SECRET-FREE status string safe to return to the UI.
# --------------------------------------------------------------------------- #
def _test_webhook_payload():
    return {
        "responder": "(test)",
        "event": "test",
        "status": "Valid",
        "previous_status": "Valid",
        "message": "OCSP Monitor test notification",
        "timestamp": now_iso(),
    }


def _send_test_webhook(db):
    url = resolve_webhook_url(db)
    if not url:
        return {"channel": "webhook", "configured": False, "ok": None,
                "detail": "not configured"}
    try:
        pin_host, pin_ip = validate_outbound_url(url)
    except UnsafeURLError as e:
        # The egress message names scheme/IP but never the token-bearing path.
        return {"channel": "webhook", "configured": True, "ok": False,
                "detail": f"blocked by egress policy: {e}"}
    try:
        resp = _pinned_request(
            "POST", url, pin_host, pin_ip,
            json=_test_webhook_payload(), timeout=5, allow_redirects=False,
        )
        ok = 200 <= resp.status_code < 300
        return {"channel": "webhook", "configured": True, "ok": ok,
                "detail": f"HTTP {resp.status_code}"}
    except requests.exceptions.RequestException:
        # Never include the exception — it can echo the full (token-bearing) URL.
        return {"channel": "webhook", "configured": True, "ok": False,
                "detail": "network error"}


def _send_test_email(db):
    cfg = resolve_smtp_config(db)
    if not cfg:
        return {"channel": "email", "configured": False, "ok": None,
                "detail": "not configured"}
    try:
        _send_email(cfg, "[OCSP Monitor] Test notification",
                    "This is a test notification from OCSP Monitor.\n")
        return {"channel": "email", "configured": True, "ok": True,
                "detail": f"sent to {len(cfg['to'])} recipient(s)"}
    except (OSError, smtplib.SMTPException) as e:
        # Exception TYPE only — the message could echo host/credentials/recipients.
        return {"channel": "email", "configured": True, "ok": False,
                "detail": type(e).__name__}


def _push_kuma_test(url):
    """Send one benign ('up') labelled test push; return True on 2xx."""
    url = normalize_kuma_url(url)
    if not url:
        return False
    try:
        pin_host, pin_ip = validate_outbound_url(url)
    except UnsafeURLError:
        return False
    try:
        resp = _pinned_request(
            "GET", url, pin_host, pin_ip,
            params={"status": "up", "msg": "OCSP Monitor test notification",
                    "ping": ""},
            timeout=5, allow_redirects=False,
        )
        return 200 <= resp.status_code < 300
    except requests.exceptions.RequestException:
        return False


def _send_test_kuma(db):
    """Uptime Kuma is per-responder, so test every distinct configured push URL
    with a benign 'up' heartbeat (never a 'down', so no monitor is falsely
    alerted)."""
    rows = db.execute(
        "SELECT DISTINCT uptime_kuma_url FROM responders "
        "WHERE uptime_kuma_url IS NOT NULL AND uptime_kuma_url != ''"
    ).fetchall()
    urls = {normalize_kuma_url(r["uptime_kuma_url"]) for r in rows}
    urls.discard("")
    if not urls:
        return {"channel": "kuma", "configured": False, "ok": None,
                "detail": "no responder has a push URL"}
    ok_count = sum(1 for u in urls if _push_kuma_test(u))
    return {"channel": "kuma", "configured": True, "ok": ok_count == len(urls),
            "detail": f"{ok_count}/{len(urls)} push URL(s) reachable"}


def send_test_notifications(db):
    """Send a test through each currently-configured channel; return a list of
    per-channel {channel, configured, ok, detail} results (secret-free)."""
    return [_send_test_kuma(db), _send_test_webhook(db), _send_test_email(db)]


# --------------------------------------------------------------------------- #
# Worker: run a single responder's check and persist results
# --------------------------------------------------------------------------- #
def resolve_tests(db, row):
    """The tests to run for this responder: its own set if it has one,
    otherwise the global default."""
    own = parse_tests(row["tests"] if "tests" in row.keys() else None)
    if own is not None:
        return own
    return parse_tests(get_setting(db, "default_tests", ",".join(DEFAULT_TESTS))) or []


def resolve_threshold_ms(db, row):
    """The response-time threshold (ms) for this responder: its own if set,
    otherwise the global default."""
    own = row["response_time_ms"] if "response_time_ms" in row.keys() else None
    if own is not None:
        try:
            return int(own)
        except (TypeError, ValueError):
            pass
    try:
        return int(get_setting(db, "default_response_time_ms",
                               str(DEFAULT_RESPONSE_TIME_MS)))
    except (TypeError, ValueError):
        return DEFAULT_RESPONSE_TIME_MS


def resolve_cert_expiry_warn_days(db, row):
    """The cert-expiry lead time (days) for this responder: its own if set,
    otherwise the global default. 0 means the test is effectively disabled."""
    own = (row["cert_expiry_warn_days"]
           if "cert_expiry_warn_days" in row.keys() else None)
    if own is not None:
        try:
            return max(0, int(own))
        except (TypeError, ValueError):
            pass
    try:
        return max(0, int(get_setting(db, "default_cert_expiry_warn_days",
                                      str(DEFAULT_CERT_EXPIRY_WARN_DAYS))))
    except (TypeError, ValueError):
        return DEFAULT_CERT_EXPIRY_WARN_DAYS


# --------------------------------------------------------------------------- #
# Per-responder check serialization
# --------------------------------------------------------------------------- #
# A manual on-demand /check can race the scheduler (or another manual check)
# for the SAME responder, double-running the network probe, appending duplicate
# history/sample rows, and racing the alert_failures/alert_active
# flap-suppression bookkeeping. One Lock per responder id serializes a single
# responder's checks while letting different responders run concurrently (so we
# deliberately avoid a single global check lock).
_check_locks_guard = threading.Lock()
# responder_id -> [Lock, waiter_count]. An entry is dropped once no check holds
# or waits on it (waiter_count == 0), so the map is bounded by the number of
# in-flight/queued checks and can never grow without limit (CWE-770). The
# waiter count is maintained under the guard, so an entry that is in use is
# never evicted and two checks for one id always share the same Lock.
_check_locks = {}
# Safety-belt hard cap: if the live map ever reached this many distinct ids
# (would require that many concurrent checks), refuse to grow it silently.
_CHECK_LOCKS_MAX = 100_000


@contextmanager
def _responder_check_lock(rid):
    """Hold the per-responder check lock for `rid` for the duration of the block.

    Fetches (creating on first use) the single Lock object shared by all checks
    of this responder id, under a global guard so concurrent callers agree on
    one Lock. A waiter count tracked under the guard keeps an in-use entry from
    being evicted and drops the entry once the last check finishes, bounding the
    map without ever removing a lock that is held or awaited.
    """
    with _check_locks_guard:
        entry = _check_locks.get(rid)
        if entry is None:
            if len(_check_locks) >= _CHECK_LOCKS_MAX:
                raise RuntimeError("too many concurrent responder checks")
            entry = _check_locks[rid] = [threading.Lock(), 0]
        entry[1] += 1
        lock = entry[0]
    try:
        with lock:
            yield
    finally:
        with _check_locks_guard:
            entry[1] -= 1
            if entry[1] == 0:
                # Last waiter/holder for this id has finished: drop the entry so
                # the map stays bounded. Safe because the count is 0 under the
                # guard, so no other thread holds or awaits this Lock.
                _check_locks.pop(rid, None)


def resolve_cert_id_hash(db, row):
    """The OCSP CertID hash ('sha1'/'sha256') for this responder: its own if set,
    otherwise the global default (which seeds to sha1 per RFC 6960)."""
    own = row["cert_id_hash"] if "cert_id_hash" in row.keys() else None
    if own:
        return _normalize_cert_id_hash(own)
    return _normalize_cert_id_hash(
        get_setting(db, "default_cert_id_hash", DEFAULT_CERT_ID_HASH))


def _row_get(row, key):
    """Column value or None if the column isn't present on this row."""
    return row[key] if key in row.keys() else None


def resolve_check_retries(db, row):
    """Extra fetch attempts for this responder: its own if set, else the global
    default. Clamped to >= 0."""
    own = _row_get(row, "check_retries")
    if own is not None:
        try:
            return max(0, int(own))
        except (TypeError, ValueError):
            pass
    try:
        return max(0, int(get_setting(db, "default_check_retries",
                                      str(DEFAULT_CHECK_RETRIES))))
    except (TypeError, ValueError):
        return DEFAULT_CHECK_RETRIES


def resolve_retry_backoff_ms(db):
    """Linear backoff (ms) between fetch attempts. Global only."""
    try:
        return max(0, int(get_setting(db, "default_retry_backoff_ms",
                                      str(DEFAULT_RETRY_BACKOFF_MS))))
    except (TypeError, ValueError):
        return DEFAULT_RETRY_BACKOFF_MS


def resolve_unreachable_severity(db, row):
    """Status when every fetch attempt fails: this responder's override, else the
    global default. One of 'error' | 'warning'."""
    own = _row_get(row, "unreachable_severity")
    if own:
        return _normalize_choice(own, SEVERITY_CHOICES, DEFAULT_UNREACHABLE_SEVERITY)
    return _normalize_choice(
        get_setting(db, "default_unreachable_severity", DEFAULT_UNREACHABLE_SEVERITY),
        SEVERITY_CHOICES, DEFAULT_UNREACHABLE_SEVERITY)


def resolve_warning_mode(db, row):
    """Whether a Warning counts against uptime / fires a down-alert for this
    responder: its override, else the global default. One of 'up' | 'down'
    ('up' = Warning is treated as answered/up)."""
    own = _row_get(row, "warning_mode")
    if own:
        return _normalize_choice(own, WARNING_MODES, DEFAULT_WARNING_MODE)
    return _normalize_choice(
        get_setting(db, "default_warning_mode", DEFAULT_WARNING_MODE),
        WARNING_MODES, DEFAULT_WARNING_MODE)


def check_responder(db, row):
    """Run one responder's check, serialized per responder id.

    Acquires the responder's per-id lock, then RE-READS the row inside the lock
    so a check that waited for a concurrent same-id check acts on the latest
    alert_failures/alert_active/config rather than the stale snapshot it was
    handed before blocking (lost-update avoidance on the flap-suppression
    columns). The probe plus the history/sample/alert writes all run inside the
    lock, so the same responder is never double-run. Different responder ids use
    distinct locks and still run concurrently.
    """
    rid = row["id"]
    with _responder_check_lock(rid):
        # Re-read with the caller's connection (the scheduler uses a raw_db()
        # handle, the route uses the request connection); a fresh SELECT sees
        # the latest committed alert/config state written by any other thread.
        fresh = db.execute(
            "SELECT * FROM responders WHERE id=?", (rid,)
        ).fetchone()
        if fresh is not None:
            row = fresh
        return _run_responder_check(db, row)


def _run_responder_check(db, row):
    rid = row["id"]
    alias = row["cert_alias"]
    debug = get_setting(db, "debug_logging") == "true"
    log_only_failures = get_setting(db, "log_only_failures") == "true"
    kuma_logging = get_setting(db, "uptime_kuma_logging") == "true"

    enabled_tests = resolve_tests(db, row)
    threshold_ms = resolve_threshold_ms(db, row)
    cert_expiry_warn_days = resolve_cert_expiry_warn_days(db, row)
    cert_id_hash = resolve_cert_id_hash(db, row)
    retries = resolve_check_retries(db, row)
    backoff_ms = resolve_retry_backoff_ms(db)
    unreachable_severity = resolve_unreachable_severity(db, row)
    warning_mode = resolve_warning_mode(db, row)
    if debug:
        log.info("[Worker] checking '%s' (id=%s) uri=%s tests=%s threshold=%sms "
                 "expiry_lead=%sd certid=%s retries=%s severity=%s warn=%s",
                 alias, rid, row["ocsp_uri"], ",".join(enabled_tests) or "none",
                 threshold_ms, cert_expiry_warn_days, cert_id_hash,
                 retries, unreachable_severity, warning_mode)

    result = run_ocsp_check(
        row["cert_pem"], row["issuer_pem"], row["ocsp_uri"], enabled_tests,
        threshold_ms=threshold_ms, cert_expiry_warn_days=cert_expiry_warn_days,
        cert_id_hash=cert_id_hash, retries=retries, backoff_ms=backoff_ms,
        unreachable_severity=unreachable_severity,
    )

    now = datetime.now(timezone.utc)
    next_run = (now + timedelta(minutes=row["frequency_min"])).isoformat()
    prev_status = row["status"]

    # Notification flap-suppression bookkeeping. Compute the transition from the
    # status the responder had before this check vs after, carrying the running
    # consecutive-failure count and outstanding-alert flag on the responder row.
    keys = row.keys()
    prev_failures = (row["alert_failures"] or 0) if "alert_failures" in keys else 0
    prev_alert_active = bool(row["alert_active"]) if "alert_active" in keys else False
    # A Warning counts as "failing" (for uptime/alerts) only when this responder's
    # warning_mode is 'down'; with 'up' it answered and is treated as healthy.
    if result.status == "Warning":
        is_failing = warning_mode == "down"
    else:
        is_failing = result.status != "Valid"
    if _in_maintenance(db, rid, now):
        # Issue #67: this check falls inside an active maintenance window for the
        # responder (or a global window). Suppress any outbound notification AND
        # hold the flap-suppression state machine: in-window checks do not advance
        # alert_failures/alert_active, so the window ending cannot trigger a
        # delayed alert storm. The check itself still ran and history/samples are
        # recorded below exactly as normal.
        new_failures, new_alert_active, alert_event = (
            prev_failures, prev_alert_active, None)
        if debug:
            log.info("[Worker] '%s' (id=%s) in maintenance window; "
                     "alert state held, notifications suppressed", alias, rid)
    else:
        new_failures, new_alert_active, alert_event = compute_alert_transition(
            prev_failures, prev_alert_active, is_failing,
            resolve_alert_failure_threshold(db))

    db.execute(
        """UPDATE responders
              SET last_run=?, next_run=?, status=?, last_message=?,
                  response_ms=?, this_update=?, next_update=?, last_checks=?,
                  alert_failures=?, alert_active=?, updated_at=?
            WHERE id=?""",
        (
            now.isoformat(), next_run, result.status, result.message,
            result.response_ms, result.this_update, result.next_update,
            json.dumps(result.checks), new_failures, int(new_alert_active),
            now.isoformat(), rid,
        ),
    )

    if prev_status != result.status:
        # Capture the per-check breakdown with the event so the History view can
        # later show exactly which checks passed/failed at this status change,
        # not just the composed summary message.
        db.execute(
            "INSERT INTO history "
            "(responder_id, status, message, timestamp, checks, net) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (rid, result.status, result.message, now.isoformat(),
             json.dumps(result.checks),
             json.dumps(result.net) if result.net else None),
        )
        _prune_history(db, rid)
        log.info("[Worker] '%s' status changed %s -> %s", alias, prev_status, result.status)

    # Record the response-time sample for this check (every check, not just on a
    # status change), pruning the per-responder series to its cap.
    record_sample(db, rid, result.response_ms, result.status, ts=now.isoformat())

    db.commit()

    if not log_only_failures or result.status != "Valid":
        log.info("[Worker] '%s' -> %s (%s ms)", alias, result.status, result.response_ms)

    push_to_uptime_kuma(row["uptime_kuma_url"], result.status, result.message,
                        kuma_logging, warning_up=(warning_mode == "up"))

    # Fire pluggable notification channels only on a flap-suppressed transition
    # (sustained down / recovery), never on every check. No-op when unconfigured.
    if alert_event:
        dispatch_notifications(
            alias, alert_event, prev_status, result.status,
            result.message, now.isoformat(), db=db)
    return result


# --------------------------------------------------------------------------- #
# Background scheduler thread
# --------------------------------------------------------------------------- #
_scheduler_started = False
_scheduler_lock = threading.Lock()


def scheduler_loop():
    log.info("[Scheduler] started; tick every %ss", SCHEDULER_INTERVAL)
    while True:
        try:
            with closing(raw_db()) as db:
                now = now_iso()
                due = db.execute(
                    "SELECT * FROM responders WHERE enabled=1 "
                    "AND (next_run IS NULL OR next_run <= ?)",
                    (now,),
                ).fetchall()
                for row in due:
                    try:
                        check_responder(db, row)
                    except Exception as e:  # never let one bad row kill the loop
                        log.exception("[Scheduler] check failed for id=%s: %s", row["id"], e)
        except Exception as e:
            log.exception("[Scheduler] loop error: %s", e)
        time.sleep(SCHEDULER_INTERVAL)


def start_scheduler():
    global _scheduler_started
    with _scheduler_lock:
        if _scheduler_started:
            return
        t = threading.Thread(target=scheduler_loop, name="ocsp-scheduler", daemon=True)
        t.start()
        _scheduler_started = True


# --------------------------------------------------------------------------- #
# Uptime reporting engine
# --------------------------------------------------------------------------- #
# Status is recorded only on change, so each history row's status holds from its
# timestamp until the next row. Uptime is the time-weighted fraction spent in an
# "up" state over the window, with maintenance windows and (optionally) disabled
# periods excluded. All interval math is on timezone-aware UTC datetimes.
def _parse_ts(s):
    if not s:
        return None
    s = s.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        # A '+' in a query string can arrive decoded as a space (e.g.
        # "...00:00 00:00"); recover the offset rather than silently failing.
        try:
            dt = datetime.fromisoformat(s.replace(" ", "+"))
        except ValueError:
            return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _merge(intervals):
    """Merge a list of (start, end) into sorted, non-overlapping intervals."""
    ivs = sorted((s, e) for s, e in intervals if e > s)
    out = []
    for s, e in ivs:
        if out and s <= out[-1][1]:
            out[-1] = (out[-1][0], max(out[-1][1], e))
        else:
            out.append((s, e))
    return out


def _subtract(base, cut):
    """base minus cut (lists of (start, end))."""
    cut = _merge(cut)
    out = []
    for s, e in _merge(base):
        cur = s
        for cs, ce in cut:
            if ce <= cur or cs >= e:
                continue
            if cs > cur:
                out.append((cur, min(cs, e)))
            cur = max(cur, ce)
            if cur >= e:
                break
        if cur < e:
            out.append((cur, e))
    return out


def _intersect(a, b):
    a, b = _merge(a), _merge(b)
    out, i, j = [], 0, 0
    while i < len(a) and j < len(b):
        s = max(a[i][0], b[j][0])
        e = min(a[i][1], b[j][1])
        if e > s:
            out.append((s, e))
        if a[i][1] < b[j][1]:
            i += 1
        else:
            j += 1
    return out


def _dur(intervals):
    return sum((e - s).total_seconds() for s, e in intervals)


def _clip_intervals(intervals, lo, hi):
    out = []
    for s, e in intervals:
        s2, e2 = max(s, lo), min(e, hi)
        if e2 > s2:
            out.append((s2, e2))
    return _merge(out)


def _disabled_intervals(db, rid, win_start, win_end):
    """Spans during which the responder was disabled, clipped to the window."""
    events = db.execute(
        "SELECT event, timestamp FROM audit_events WHERE responder_id=? "
        "AND event IN ('enabled','disabled') ORDER BY timestamp",
        (rid,),
    ).fetchall()
    spans, state, since = [], None, None
    for ev in events:
        t = _parse_ts(ev["timestamp"])
        if t is None:
            continue
        if ev["event"] == "disabled":
            if state != "disabled":
                since, state = t, "disabled"
        else:
            if state == "disabled" and since is not None:
                spans.append((since, t))
                since = None
            state = "enabled"
    if state == "disabled" and since is not None:
        spans.append((since, win_end))  # still disabled now
    return _clip_intervals(spans, win_start, win_end)


def _maintenance_intervals(db, rid, win_start, win_end):
    rows = db.execute(
        "SELECT start_ts, end_ts FROM maintenance_windows "
        "WHERE responder_id=? OR responder_id IS NULL",
        (rid,),
    ).fetchall()
    spans = []
    for r in rows:
        s, e = _parse_ts(r["start_ts"]), _parse_ts(r["end_ts"])
        if s and e:
            spans.append((s, e))
    return _clip_intervals(spans, win_start, win_end)


def _in_maintenance(db, rid, ts):
    """True when ``ts`` falls inside an active maintenance window for responder
    ``rid`` (or a global window, ``responder_id IS NULL``).

    Reuses the same storage and membership semantics as the uptime path (see
    ``_maintenance_intervals``): a window ``[start_ts, end_ts]`` covers ``ts``
    when ``start_ts <= ts <= end_ts``. ``ts`` is a timezone-aware UTC datetime.
    Windows with unparseable bounds are ignored, so a malformed row can never
    suppress an alert, and with no windows defined this is always False — making
    the alerting path identical to before (fail-safe / fail-closed).
    """
    if ts is None:
        return False
    rows = db.execute(
        "SELECT start_ts, end_ts FROM maintenance_windows "
        "WHERE responder_id=? OR responder_id IS NULL",
        (rid,),
    ).fetchall()
    for r in rows:
        s, e = _parse_ts(r["start_ts"]), _parse_ts(r["end_ts"])
        if s and e and s <= ts <= e:
            return True
    return False


def _status_segments(db, rid, win_start, win_end):
    """List of (start, end, row) over the window; row is None for no-data gaps."""
    rows = db.execute(
        "SELECT id, status, message, timestamp, comment, excluded FROM history "
        "WHERE responder_id=? ORDER BY timestamp",
        (rid,),
    ).fetchall()
    seed, mids = None, []
    for r in rows:
        t = _parse_ts(r["timestamp"])
        if t is None:
            continue
        if t <= win_start:
            seed = r
        elif t < win_end:
            mids.append((t, r))
    segs, cursor, cur = [], win_start, seed
    for t, r in mids:
        segs.append((cursor, t, cur))
        cursor, cur = t, r
    segs.append((cursor, win_end, cur))
    return segs


def _is_up(status, down_mode, warning_up=True):
    if status is None:
        return None
    if status == "Valid":
        return True
    if status == "Warning":
        # A Warning is "up" (answered, just degraded) unless this responder's
        # warning_mode downgrades it to count as downtime.
        return warning_up
    if down_mode == "error_only":
        return status != "Error"   # Revoked / Unknown count as "up" (answered)
    return False                   # not_valid: anything other than Valid is down


def compute_uptime(db, rid, win_start, win_end, down_mode="not_valid",
                   exclude_maintenance=True, disabled_mode="exclude"):
    """Time-weighted uptime over [win_start, win_end] for one responder."""
    # Whether a Warning segment counts as up is this responder's own policy.
    rrow = db.execute("SELECT * FROM responders WHERE id=?", (rid,)).fetchone()
    warning_up = (resolve_warning_mode(db, rrow) == "up") if rrow else True
    up, down, nodata, downtimes, manual = [], [], [], [], []
    for s, e, row in _status_segments(db, rid, win_start, win_end):
        if row is None:
            nodata.append((s, e))
            continue
        if _is_up(row["status"], down_mode, warning_up):
            up.append((s, e))
        else:
            down.append((s, e))
            # Operator-toggled exclusion of this specific downtime event
            # (persisted on the history row), independent of maintenance.
            excl = "excluded" in row.keys() and bool(row["excluded"])
            if excl:
                manual.append((s, e))
            downtimes.append({
                "hist_id": row["id"], "status": row["status"],
                "reason": row["message"], "comment": row["comment"],
                "manually_excluded": excl,
                "_start": s, "_end": e,
            })

    maint = _maintenance_intervals(db, rid, win_start, win_end) if exclude_maintenance else []
    disabled = _disabled_intervals(db, rid, win_start, win_end)

    disabled_excluded = []
    if disabled_mode == "exclude":
        disabled_excluded = disabled
        up, down = _subtract(up, disabled), _subtract(down, disabled)
    elif disabled_mode == "down":
        moved = _intersect(up, disabled)      # "up" time while disabled -> down
        up = _subtract(up, disabled)
        down = _merge(down + moved)
    # "ignore": leave classification untouched

    if maint:
        up, down = _subtract(up, maint), _subtract(down, maint)
        disabled_excluded = _subtract(disabled_excluded, maint)
        nodata = _subtract(nodata, maint)

    # Manually excluded downtimes leave the totals entirely (like maintenance).
    manual = _merge(manual)
    if manual:
        up, down = _subtract(up, manual), _subtract(down, manual)

    up_s, down_s = _dur(up), _dur(down)
    denom = up_s + down_s
    uptime_pct = round(100.0 * up_s / denom, 4) if denom > 0 else None

    # Flag downtimes fully inside excluded (maintenance / disabled / manual) time.
    flag_excl = _merge(maint + (disabled if disabled_mode == "exclude" else []) + manual)
    for d in downtimes:
        visible = _subtract([(d["_start"], d["_end"])], flag_excl)
        d["excluded"] = _dur(visible) == 0
        d["duration_s"] = (d["_end"] - d["_start"]).total_seconds()
        d["start"], d["end"] = d.pop("_start").isoformat(), d.pop("_end").isoformat()

    return {
        "uptime_pct": uptime_pct,
        "up_seconds": up_s,
        "down_seconds": down_s,
        "maintenance_seconds": _dur(maint),
        "disabled_seconds": _dur(disabled_excluded) if disabled_mode == "exclude" else 0.0,
        "manual_excluded_seconds": _dur(manual),
        "nodata_seconds": _dur(nodata),
        "downtimes": downtimes,
    }


# --------------------------------------------------------------------------- #
# Flask app
# --------------------------------------------------------------------------- #
# Pin the template/static folders to this file's location so templates resolve
# regardless of the working directory or how the module is imported (gunicorn
# --chdir, or importlib-by-path in the test suite).
_APP_DIR = os.path.dirname(os.path.abspath(__file__))
app = Flask(
    __name__,
    template_folder=os.path.join(_APP_DIR, "templates"),
    static_folder=os.path.join(_APP_DIR, "static"),
)
# Reject oversized request bodies up front (413) before any handler reads them.
if MAX_CONTENT_LENGTH > 0:
    app.config["MAX_CONTENT_LENGTH"] = MAX_CONTENT_LENGTH
# Trust X-Forwarded-* only for the configured number of proxy hops. Setting
# TRUSTED_PROXY_HOPS=0 disables ProxyFix, which is the correct choice when the
# app is exposed directly (otherwise clients can spoof X-Forwarded-* to forge
# source IPs and influence generated URLs). Match the count to your topology.
if TRUSTED_PROXY_HOPS > 0:
    app.wsgi_app = ProxyFix(
        app.wsgi_app, x_for=TRUSTED_PROXY_HOPS, x_proto=TRUSTED_PROXY_HOPS,
        x_host=TRUSTED_PROXY_HOPS, x_prefix=TRUSTED_PROXY_HOPS,
    )


# --------------------------------------------------------------------------- #
# Lightweight per-IP token-bucket rate limiting (single-process, in-memory)
# --------------------------------------------------------------------------- #
_rl_lock = threading.Lock()
_rl_buckets = {}  # (ip, name) -> [tokens, last_refill_monotonic]
# Bound the bucket map so a flood of distinct/spoofed source IPs can't grow it
# without limit (CWE-770). A fully-refilled bucket carries no state worth
# keeping, so evicting idle entries (and hard-capping the map) is safe.
_RL_MAX_BUCKETS = 100_000
_RL_IDLE_SECS = 300


def _rate_ok(name, capacity):
    """Token bucket: `capacity` requests per 60s per client IP. 0 = unlimited."""
    if capacity <= 0:
        return True
    ip = request.remote_addr or "unknown"
    now = time.monotonic()
    rate = capacity / 60.0
    with _rl_lock:
        if len(_rl_buckets) > _RL_MAX_BUCKETS:
            stale = [k for k, (_, seen) in _rl_buckets.items()
                     if now - seen > _RL_IDLE_SECS]
            for k in stale:
                del _rl_buckets[k]
        tokens, last = _rl_buckets.get((ip, name), (capacity, now))
        tokens = min(capacity, tokens + (now - last) * rate)
        if tokens < 1:
            _rl_buckets[(ip, name)] = (tokens, now)
            return False
        _rl_buckets[(ip, name)] = (tokens - 1, now)
        return True


@app.before_request
def _guard_requests():
    """CSRF + rate-limit guard for state-changing API requests.

    Cross-site form posts can't set a custom header without triggering a CORS
    preflight (which we don't answer), so requiring X-Requested-With blocks
    forged requests from other origins. We also require a JSON content type for
    requests with a body and apply per-IP rate limits.
    """
    if request.method not in ("POST", "PUT", "DELETE", "PATCH"):
        return None
    if not request.path.startswith("/api/"):
        return None

    # The X-Requested-With check is a CSRF defence for cookie (session) auth:
    # a cross-site form post can't set a custom header without a CORS preflight.
    # It does not apply to `Authorization: Bearer` API tokens, which browsers
    # never attach automatically — requiring it there would only make the token
    # API (the whole point of non-interactive access) needlessly awkward.
    _bearer = request.headers.get("Authorization", "").split(" ", 1)[0].strip().lower() == "bearer"
    if not _bearer and not request.headers.get("X-Requested-With"):
        return jsonify({"message": "Missing X-Requested-With header."}), 403

    if request.method in ("POST", "PUT", "PATCH") and request.get_data():
        ctype = (request.content_type or "").split(";")[0].strip().lower()
        if ctype != "application/json":
            return jsonify({"message": "Content-Type must be application/json."}), 415

    # Rate limiting runs in a separate before_request registered after auth
    # (see _rate_limit_requests), so unauthenticated floods are rejected before
    # they can populate the bucket map.
    return None


@app.after_request
def _security_headers(resp):
    """Baseline security headers on every response (clickjacking, MIME sniffing).

    The dashboard is a fully self-hosted SPA, so 'self' plus the inline
    allowances (the template ships inline <script>/<style>) don't block
    anything. Move those inline blocks to static files to drop 'unsafe-inline'.
    """
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("Referrer-Policy", "no-referrer")
    resp.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; frame-ancestors 'none'; "
        "script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
        "base-uri 'none'; form-action 'self'",
    )
    # Opt-in HSTS (off by default; typically set by the TLS-terminating edge).
    if HSTS_SECONDS > 0:
        resp.headers.setdefault(
            "Strict-Transport-Security",
            f"max-age={HSTS_SECONDS}; includeSubDomains",
        )
    return resp


@app.teardown_appcontext
def close_db(exc):
    db = getattr(g, "_db", None)
    if db is not None:
        db.close()


def _mask_secret_url(url):
    """Mask the token-bearing path/query of a push URL, keeping scheme+host."""
    if not url:
        return ""
    try:
        p = urlsplit(url)
        if p.scheme and p.netloc:
            return f"{p.scheme}://{p.netloc}/…/••••"
    except ValueError:
        pass
    return "••••"


# Query params the app sets itself on every Uptime Kuma push; any copies pasted
# into the stored URL are dropped so they can't duplicate or override our values.
_KUMA_OWNED_PARAMS = {"status", "msg", "ping"}


def normalize_kuma_url(url):
    """Canonicalize an Uptime Kuma push URL so it works however it was pasted.

    Collapses runs of slashes in the path (Uptime Kuma sometimes emits
    `//api/push/...`, which can otherwise 404) and drops any `status` / `msg` /
    `ping` query params (the app sets those itself — a stray `status=up` could
    otherwise win over the real result), preserving all other query params and
    their order. A blank/whitespace value normalizes to "". Anything that
    doesn't parse as a normal http(s) URL is returned stripped but unchanged.
    """
    url = (url or "").strip()
    if not url:
        return ""
    try:
        p = urlsplit(url)
    except ValueError:
        return url
    if not p.scheme or not p.netloc:
        return url
    path = re.sub(r"/{2,}", "/", p.path)
    kept = [(k, v) for k, v in parse_qsl(p.query, keep_blank_values=True)
            if k.lower() not in _KUMA_OWNED_PARAMS]
    return urlunsplit((p.scheme, p.netloc, path, urlencode(kept), p.fragment))


def _load_checks(value):
    """Decode the stored last_checks JSON into a list (empty on error/None)."""
    if not value:
        return []
    try:
        data = json.loads(value)
        return data if isinstance(data, list) else []
    except (ValueError, TypeError):
        return []


def _load_json_obj(value):
    """Decode a stored JSON object into a dict (None on error/None/non-object)."""
    if not value:
        return None
    try:
        data = json.loads(value)
        return data if isinstance(data, dict) else None
    except (ValueError, TypeError):
        return None


def responder_to_dict(row, include_pem=True):
    d = {
        "id": row["id"],
        "cert_alias": row["cert_alias"],
        "ocsp_uri": row["ocsp_uri"],
        "frequency_min": row["frequency_min"],
        "enabled": bool(row["enabled"]),
        # The push URL embeds a secret token, so it is ALWAYS masked here — no
        # GET response ever carries it in clear. The edit/clone form retrieves
        # the real value on demand via the CSRF-guarded POST reveal endpoint
        # (see reveal_kuma_url), keeping the token out of cacheable/loggable GET
        # bodies and reachable only by an explicit, same-origin action.
        "uptime_kuma_url": _mask_secret_url(row["uptime_kuma_url"]),
        "uptime_kuma_url_set": bool((row["uptime_kuma_url"] or "").strip()),
        # None means "inherit the global default set".
        "tests": parse_tests(row["tests"] if "tests" in row.keys() else None),
        # None means "inherit the global default threshold".
        "response_time_ms": (row["response_time_ms"]
                             if "response_time_ms" in row.keys() else None),
        # None means "inherit the global default cert-expiry lead time".
        "cert_expiry_warn_days": (row["cert_expiry_warn_days"]
                                  if "cert_expiry_warn_days" in row.keys() else None),
        # None/empty means "inherit the global default CertID hash".
        "cert_id_hash": ((row["cert_id_hash"] or None)
                         if "cert_id_hash" in row.keys() else None),
        # None means "inherit the global default" for each of these.
        "check_retries": _row_get(row, "check_retries"),
        "unreachable_severity": (_row_get(row, "unreachable_severity") or None),
        "warning_mode": (_row_get(row, "warning_mode") or None),
        "last_checks": _load_checks(row["last_checks"] if "last_checks" in row.keys() else None),
        "last_run": row["last_run"],
        "next_run": row["next_run"],
        "status": row["status"],
        "last_message": row["last_message"],
        "response_ms": row["response_ms"],
        "this_update": row["this_update"],
        "next_update": row["next_update"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }
    if include_pem:
        d["cert_pem"] = row["cert_pem"]
        d["issuer_pem"] = row["issuer_pem"]
    return d


# ---- UI ---- #
@app.route("/")
def index():
    # The single-page shell carries the JS that talks to the API, so never let
    # a browser serve a stale copy against a newer backend (e.g. a cached page
    # that predates the X-Requested-With requirement).
    resp = app.make_response(render_template("index.html"))
    resp.headers["Cache-Control"] = "no-store, max-age=0"
    return resp


# ---- Health ---- #
@app.route("/api/status")
def api_status():
    try:
        get_db().execute("SELECT 1")
        return jsonify({"status": "ok", "database": "connected", "version": __version__})
    except Exception as e:
        log.error("[Health] database check failed: %s", e)
        return jsonify({"status": "error", "database": "unavailable"}), 500


# ---- Prometheus metrics ---- #
# OpenMetrics / Prometheus text exposition, hand-rolled (no prometheus_client
# dependency). Access control lives in the auth gate (see auth._require_auth /
# auth.metrics_access_allowed): fail-closed behind an optional dedicated bearer
# token OCSPMON_METRICS_TOKEN, public only in open mode when no token is set.
_METRICS_CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"


def _metric_label_escape(value):
    """Escape a label value per the Prometheus/OpenMetrics text format:
    backslash, double-quote and newline. Keeps alias values (operator-supplied)
    from breaking the exposition. Labels are id/alias only — no high cardinality."""
    return (
        str(value)
        .replace("\\", "\\\\")
        .replace("\n", "\\n")
        .replace('"', '\\"')
    )


def _fmt_number(value):
    """Render a number for exposition: ints bare, floats trimmed, as Prometheus
    expects a plain decimal sample value."""
    if isinstance(value, bool):
        return "1" if value else "0"
    if isinstance(value, int):
        return str(value)
    f = float(value)
    if f.is_integer():
        return str(int(f))
    return repr(f)


def render_metrics(rows, now, uptime_ratios=None, uptime_window_hours=None):
    """Build the OpenMetrics text body from responder rows and a reference time.

    Pure (no DB / clock access) so it is directly unit-testable. `rows` are
    sqlite Rows (or any mapping) from the responders table; `now` is an aware
    UTC datetime used for the last-check age. `uptime_ratios`, when given, maps
    responder id -> uptime ratio in [0, 1] over the trailing
    `uptime_window_hours` window; the caller computes it (DB access) and passes
    it in to keep this function pure. Ids absent from the map (or mapped to
    None — e.g. no data in the window) emit no uptime sample.
    """
    uptime_ratios = uptime_ratios or {}
    total = len(rows)
    enabled_count = sum(1 for r in rows if r["enabled"])

    lines = []

    def block(name, mtype, help_text):
        lines.append(f"# HELP {name} {help_text}")
        lines.append(f"# TYPE {name} {mtype}")

    block("ocspmon_responders_total", "gauge",
          "Total number of configured OCSP responders.")
    lines.append(f"ocspmon_responders_total {_fmt_number(total)}")

    block("ocspmon_responders_enabled", "gauge",
          "Number of OCSP responders currently enabled.")
    lines.append(f"ocspmon_responders_enabled {_fmt_number(enabled_count)}")

    def labels(row):
        return (f'responder="{_metric_label_escape(row["id"])}",'
                f'alias="{_metric_label_escape(row["cert_alias"])}"')

    block("ocspmon_responder_up", "gauge",
          "Responder health: 1 when the last check status is Valid (or a "
          "Warning the responder doesn't treat as down), else 0.")
    for r in rows:
        wm = r["warning_mode"] if "warning_mode" in r.keys() else None
        if r["status"] == "Valid":
            up = 1
        elif r["status"] == "Warning":
            up = 0 if wm == "down" else 1
        else:
            up = 0
        lines.append(f"ocspmon_responder_up{{{labels(r)}}} {up}")

    block("ocspmon_responder_enabled", "gauge",
          "Whether the responder monitor is enabled (1) or disabled (0).")
    for r in rows:
        lines.append(f"ocspmon_responder_enabled{{{labels(r)}}} "
                     f"{1 if r['enabled'] else 0}")

    block("ocspmon_response_time_ms", "gauge",
          "Round-trip time of the responder's last OCSP check, in milliseconds.")
    for r in rows:
        rt = r["response_ms"]
        if rt is None:
            continue
        lines.append(f"ocspmon_response_time_ms{{{labels(r)}}} {_fmt_number(rt)}")

    block("ocspmon_last_check_age_seconds", "gauge",
          "Seconds since the responder was last checked.")
    for r in rows:
        ts = _parse_ts(r["last_run"])
        if ts is None:
            continue
        age = (now - ts).total_seconds()
        if age < 0:
            age = 0.0
        lines.append(f"ocspmon_last_check_age_seconds{{{labels(r)}}} "
                     f"{_fmt_number(round(age, 3))}")

    win = (f" over the trailing {uptime_window_hours}h window"
           if uptime_window_hours else "")
    block("ocspmon_responder_uptime_ratio", "gauge",
          f"Time-weighted uptime ratio (0-1){win}; absent when there is no "
          f"data in the window.")
    for r in rows:
        ratio = uptime_ratios.get(r["id"])
        if ratio is None:
            continue
        lines.append(f"ocspmon_responder_uptime_ratio{{{labels(r)}}} "
                     f"{_fmt_number(round(ratio, 6))}")

    # OpenMetrics text ends with a trailing newline.
    return "\n".join(lines) + "\n"


@app.route("/metrics")
def metrics():
    """Prometheus/OpenMetrics exposition for Grafana / Alertmanager. Access is
    enforced by the auth gate before this handler runs."""
    db = get_db()
    rows = db.execute(
        "SELECT id, cert_alias, status, response_ms, last_run, enabled "
        "FROM responders ORDER BY id"
    ).fetchall()
    now = datetime.now(timezone.utc)
    # Time-weighted uptime over the trailing window, maintenance-aware (reuses
    # the report computation). uptime_pct is None when the window has no data;
    # such responders emit no uptime sample rather than a misleading 0.
    win_start = now - timedelta(hours=METRICS_UPTIME_WINDOW_HOURS)
    uptime_ratios = {}
    for r in rows:
        rep = compute_uptime(db, r["id"], win_start, now)
        pct = rep.get("uptime_pct")
        uptime_ratios[r["id"]] = None if pct is None else pct / 100.0
    body = render_metrics(rows, now, uptime_ratios=uptime_ratios,
                          uptime_window_hours=METRICS_UPTIME_WINDOW_HOURS)
    resp = app.make_response(body)
    resp.headers["Content-Type"] = _METRICS_CONTENT_TYPE
    resp.headers["Cache-Control"] = "no-store, max-age=0"
    return resp


# ---- Responders CRUD ---- #
@app.route("/api/responders", methods=["GET"])
def list_responders():
    db = get_db()
    rows = db.execute("SELECT * FROM responders ORDER BY cert_alias").fetchall()
    return jsonify([responder_to_dict(r, include_pem=False) for r in rows])


@app.route("/api/responders/<int:rid>", methods=["GET"])
def get_responder(rid):
    db = get_db()
    row = db.execute("SELECT * FROM responders WHERE id=?", (rid,)).fetchone()
    if not row:
        return jsonify({"message": "Not found"}), 404
    return jsonify(responder_to_dict(row, include_pem=True))


@app.route("/api/responders/<int:rid>/kuma-url", methods=["POST"])
def reveal_kuma_url(rid):
    """Return the Uptime Kuma push URL (secret token) in clear.

    Deliberately a POST so the global `_guard_requests` hook applies: it requires
    the `X-Requested-With` header, which a cross-origin page cannot set without a
    CORS preflight the app never grants. This keeps the token out of every GET
    body (so it can't leak via caches, proxy logs, or a future CORS misconfig)
    and makes revealing it an explicit, same-origin-only action. Used by the
    edit/clone form to populate the field for verification.
    """
    db = get_db()
    row = db.execute(
        "SELECT uptime_kuma_url FROM responders WHERE id=?", (rid,)
    ).fetchone()
    if not row:
        return jsonify({"message": "Not found"}), 404
    return jsonify({"uptime_kuma_url": row["uptime_kuma_url"] or ""})


def _tests_to_db(value):
    """Normalize an incoming `tests` value to what we store.

    None -> NULL (inherit the global default). A list -> a JSON array of clean
    known keys (an explicit empty list is preserved as "run no tests").
    """
    if value is None:
        return None
    cleaned = parse_tests(value)
    return None if cleaned is None else json.dumps(cleaned)


def _int_or_none(value):
    """Parse an optional integer; blank/None/garbage -> None (inherit)."""
    if value is None or value == "":
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _cert_id_hash_or_none(value):
    """Parse an optional per-responder CertID hash: blank/None/unknown -> None
    (inherit the global default); otherwise the normalized 'sha1'/'sha256'."""
    if value is None or str(value).strip() == "":
        return None
    name = str(value).strip().lower()
    return name if name in CERT_ID_HASHES else None


def _choice_or_none(value, choices):
    """Parse an optional per-responder enum override: blank/None/unknown -> None
    (inherit the global default); otherwise the lowercased value."""
    if value is None or str(value).strip() == "":
        return None
    name = str(value).strip().lower()
    return name if name in choices else None


def _validate_payload(data, partial=False):
    errors = []
    if "cert_id_hash" in data:
        v = data["cert_id_hash"]
        if v is not None and str(v).strip() != "" and _cert_id_hash_or_none(v) is None:
            errors.append("cert_id_hash must be one of: sha1, sha256.")
    if "unreachable_severity" in data:
        v = data["unreachable_severity"]
        if v is not None and str(v).strip() != "" \
                and _choice_or_none(v, SEVERITY_CHOICES) is None:
            errors.append("unreachable_severity must be one of: error, warning.")
    if "warning_mode" in data:
        v = data["warning_mode"]
        if v is not None and str(v).strip() != "" \
                and _choice_or_none(v, WARNING_MODES) is None:
            errors.append("warning_mode must be one of: up, down.")
    if "check_retries" in data and data["check_retries"] not in (None, ""):
        rv = _int_or_none(data["check_retries"])
        if rv is None or rv < 0:
            errors.append("check_retries must be a non-negative integer.")
    if not partial or "cert_alias" in data:
        if not (data.get("cert_alias") or "").strip():
            errors.append("cert_alias is required.")
    for field in ("cert_pem", "issuer_pem"):
        if partial and field not in data:
            continue
        value = data.get(field) or ""
        if "BEGIN CERTIFICATE" not in value:
            errors.append(f"{field} must be a PEM certificate.")
        elif len(value.encode("utf-8")) > MAX_PEM_BYTES:
            errors.append(f"{field} exceeds the maximum size of {MAX_PEM_BYTES} bytes.")
    return errors


@app.route("/api/responders", methods=["POST"])
def create_responder():
    data = request.get_json(silent=True) or {}
    errors = _validate_payload(data)
    if errors:
        return jsonify({"message": "Validation failed", "errors": errors}), 400
    db = get_db()
    if MAX_RESPONDERS > 0:
        count = db.execute("SELECT COUNT(*) AS n FROM responders").fetchone()["n"]
        if count >= MAX_RESPONDERS:
            return jsonify({"message": f"Responder limit ({MAX_RESPONDERS}) reached."}), 409
    now = now_iso()
    cur = db.execute(
        """INSERT INTO responders
           (cert_alias, cert_pem, issuer_pem, ocsp_uri, frequency_min,
            enabled, uptime_kuma_url, tests, response_time_ms,
            cert_expiry_warn_days, cert_id_hash, check_retries,
            unreachable_severity, warning_mode, next_run, status,
            last_message, created_at, updated_at)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            data["cert_alias"].strip(),
            data["cert_pem"].strip(),
            data["issuer_pem"].strip(),
            (data.get("ocsp_uri") or "").strip(),
            int(data.get("frequency_min", 60)),
            1 if data.get("enabled", True) else 0,
            normalize_kuma_url(data.get("uptime_kuma_url")),
            _tests_to_db(data.get("tests")),
            _int_or_none(data.get("response_time_ms")),
            _int_or_none(data.get("cert_expiry_warn_days")),
            _cert_id_hash_or_none(data.get("cert_id_hash")),
            _int_or_none(data.get("check_retries")),
            _choice_or_none(data.get("unreachable_severity"), SEVERITY_CHOICES),
            _choice_or_none(data.get("warning_mode"), WARNING_MODES),
            now,  # schedule an immediate first run
            "Unknown",
            "Configuration created.",
            now,
            now,
        ),
    )
    # Seed the audit log so disabled-period math has a clean starting point.
    add_audit(db, cur.lastrowid, "created")
    add_audit(db, cur.lastrowid, "enabled" if data.get("enabled", True) else "disabled")
    db.commit()
    row = db.execute("SELECT * FROM responders WHERE id=?", (cur.lastrowid,)).fetchone()
    return jsonify(responder_to_dict(row)), 201


@app.route("/api/responders/<int:rid>", methods=["PUT"])
def update_responder(rid):
    data = request.get_json(silent=True) or {}
    errors = _validate_payload(data, partial=True)
    if errors:
        return jsonify({"message": "Validation failed", "errors": errors}), 400
    db = get_db()
    row = db.execute("SELECT * FROM responders WHERE id=?", (rid,)).fetchone()
    if not row:
        return jsonify({"message": "Not found"}), 404

    fields = {
        "cert_alias": (data.get("cert_alias") or row["cert_alias"]).strip(),
        "cert_pem": (data.get("cert_pem") or row["cert_pem"]).strip(),
        "issuer_pem": (data.get("issuer_pem") or row["issuer_pem"]).strip(),
        "ocsp_uri": (data.get("ocsp_uri", row["ocsp_uri"]) or "").strip(),
        "frequency_min": int(data.get("frequency_min", row["frequency_min"])),
        "enabled": 1 if data.get("enabled", bool(row["enabled"])) else 0,
        # The form field is authoritative: save exactly what it holds, after
        # canonicalization (empty clears it). Only an omitted key leaves the
        # stored value untouched.
        "uptime_kuma_url": (
            normalize_kuma_url(data.get("uptime_kuma_url"))
            if "uptime_kuma_url" in data else row["uptime_kuma_url"]
        ),
        # Only touch the test selection if the client sent it.
        "tests": _tests_to_db(data["tests"]) if "tests" in data else row["tests"],
        "response_time_ms": (_int_or_none(data["response_time_ms"])
                             if "response_time_ms" in data else row["response_time_ms"]),
        "cert_expiry_warn_days": (
            _int_or_none(data["cert_expiry_warn_days"])
            if "cert_expiry_warn_days" in data else row["cert_expiry_warn_days"]),
        "cert_id_hash": (
            _cert_id_hash_or_none(data["cert_id_hash"])
            if "cert_id_hash" in data else row["cert_id_hash"]),
        "check_retries": (_int_or_none(data["check_retries"])
                          if "check_retries" in data else _row_get(row, "check_retries")),
        "unreachable_severity": (
            _choice_or_none(data["unreachable_severity"], SEVERITY_CHOICES)
            if "unreachable_severity" in data else _row_get(row, "unreachable_severity")),
        "warning_mode": (
            _choice_or_none(data["warning_mode"], WARNING_MODES)
            if "warning_mode" in data else _row_get(row, "warning_mode")),
    }
    # Re-check immediately if cert material changed.
    next_run = row["next_run"]
    if fields["cert_pem"] != row["cert_pem"] or fields["issuer_pem"] != row["issuer_pem"]:
        next_run = now_iso()

    db.execute(
        """UPDATE responders SET cert_alias=?, cert_pem=?, issuer_pem=?, ocsp_uri=?,
               frequency_min=?, enabled=?, uptime_kuma_url=?, tests=?,
               response_time_ms=?, cert_expiry_warn_days=?, cert_id_hash=?,
               check_retries=?, unreachable_severity=?, warning_mode=?,
               next_run=?, updated_at=?
           WHERE id=?""",
        (
            fields["cert_alias"], fields["cert_pem"], fields["issuer_pem"],
            fields["ocsp_uri"], fields["frequency_min"], fields["enabled"],
            fields["uptime_kuma_url"], fields["tests"], fields["response_time_ms"],
            fields["cert_expiry_warn_days"], fields["cert_id_hash"],
            fields["check_retries"], fields["unreachable_severity"],
            fields["warning_mode"], next_run, now_iso(), rid,
        ),
    )
    # Audit an enable/disable that happened via the edit form, plus the edit
    # itself (field names are not recorded — cert material may be sensitive).
    if fields["enabled"] != int(bool(row["enabled"])):
        add_audit(db, rid, "enabled" if fields["enabled"] else "disabled")
    add_audit(db, rid, "updated")
    db.commit()
    row = db.execute("SELECT * FROM responders WHERE id=?", (rid,)).fetchone()
    return jsonify(responder_to_dict(row))


def _set_enabled(rid, enabled):
    """Shared enable/disable: update the flag, audit it, reschedule if enabling."""
    db = get_db()
    row = db.execute("SELECT * FROM responders WHERE id=?", (rid,)).fetchone()
    if not row:
        return jsonify({"message": "Not found"}), 404
    if bool(row["enabled"]) == enabled:
        return jsonify(responder_to_dict(row, include_pem=False))  # no-op
    # Enabling schedules an immediate check; disabling leaves next_run as-is.
    next_run = now_iso() if enabled else row["next_run"]
    db.execute(
        "UPDATE responders SET enabled=?, next_run=?, updated_at=? WHERE id=?",
        (1 if enabled else 0, next_run, now_iso(), rid),
    )
    add_audit(db, rid, "enabled" if enabled else "disabled")
    db.commit()
    row = db.execute("SELECT * FROM responders WHERE id=?", (rid,)).fetchone()
    return jsonify(responder_to_dict(row, include_pem=False))


@app.route("/api/responders/<int:rid>/enable", methods=["POST"])
def enable_responder(rid):
    return _set_enabled(rid, True)


@app.route("/api/responders/<int:rid>/disable", methods=["POST"])
def disable_responder(rid):
    return _set_enabled(rid, False)


@app.route("/api/responders/<int:rid>/audit", methods=["GET"])
def responder_audit(rid):
    db = get_db()
    rows = db.execute(
        "SELECT event, timestamp FROM audit_events WHERE responder_id=? "
        "ORDER BY timestamp DESC LIMIT 200",
        (rid,),
    ).fetchall()
    return jsonify([dict(r) for r in rows])


def _require_admin():
    """Admin-only gate for a GET that would otherwise pass the global auth gate
    (which lets any authenticated viewer read). In open mode (no auth configured)
    the global gate already grants everyone full access, so this is a no-op; when
    auth is active an admin *session* is required — a viewer or anonymous caller
    is denied, mirroring the API-token management routes in auth.py."""
    if not auth.auth_active():
        return None
    user = auth.current_user()
    if user is None:
        return jsonify({"message": "Authentication required."}), 401
    if not user["is_admin"]:
        return jsonify({"message": "Administrator privileges required."}), 403
    return None


@app.route("/api/audit", methods=["GET"])
def global_audit():
    """Admin-only global audit feed: security-relevant events (responder
    create/enable/disable/update/delete, auth login/logout, API-token
    create/revoke, settings changes) newest first, with the responder's current
    alias left-joined in (NULL for events with no responder context). `detail`
    carries non-secret context only.

    Query params: `limit` (default AUDIT_FEED_LIMIT_DEFAULT, hard-capped at
    AUDIT_FEED_LIMIT_MAX) and optional `from`/`to` ISO timestamps (parsed with
    the shared `_parse_ts`). All values are bound as SQL parameters."""
    denied = _require_admin()
    if denied:
        return denied
    db = get_db()
    try:
        limit = int(request.args.get("limit", AUDIT_FEED_LIMIT_DEFAULT))
    except (TypeError, ValueError):
        limit = AUDIT_FEED_LIMIT_DEFAULT
    limit = max(1, min(limit, AUDIT_FEED_LIMIT_MAX))
    # Optional window. Absent bounds use lexicographic sentinels that bracket any
    # real ISO-8601 UTC timestamp, so the SQL stays a single static, fully
    # parameterized statement (no dynamic WHERE construction -> no B608 risk).
    win_start = _parse_ts(request.args.get("from"))
    win_end = _parse_ts(request.args.get("to"))
    lo = win_start.isoformat() if win_start else ""      # sorts before any ts
    hi = win_end.isoformat() if win_end else "~"         # sorts after any digit-led ts
    rows = db.execute(
        "SELECT a.id, a.responder_id, a.event, a.timestamp, a.detail, r.cert_alias "
        "FROM audit_events a "
        "LEFT JOIN responders r ON r.id = a.responder_id "
        "WHERE a.timestamp >= ? AND a.timestamp <= ? "
        "ORDER BY a.timestamp DESC, a.id DESC LIMIT ?",
        (lo, hi, limit),
    ).fetchall()
    return jsonify([dict(r) for r in rows])


@app.route("/api/responders/<int:rid>", methods=["DELETE"])
def delete_responder(rid):
    db = get_db()
    # Capture the alias before the delete; the responder row (and its own audit
    # rows, via ON DELETE CASCADE) are gone afterwards, so the 'deleted' event is
    # recorded with NULL responder_id to survive the cascade.
    row = db.execute("SELECT cert_alias FROM responders WHERE id=?", (rid,)).fetchone()
    cur = db.execute("DELETE FROM responders WHERE id=?", (rid,))
    if cur.rowcount == 0:
        return jsonify({"message": "Not found"}), 404
    detail = f"#{rid} {row['cert_alias']}" if row else f"#{rid}"
    add_audit(db, None, "deleted", detail=detail)
    db.commit()
    return ("", 204)


@app.route("/api/responders/<int:rid>/check", methods=["POST"])
def check_now(rid):
    """Run a check immediately and return the result."""
    db = get_db()
    row = db.execute("SELECT * FROM responders WHERE id=?", (rid,)).fetchone()
    if not row:
        return jsonify({"message": "Not found"}), 404
    result = check_responder(db, row)
    row = db.execute("SELECT * FROM responders WHERE id=?", (rid,)).fetchone()
    return jsonify(responder_to_dict(row, include_pem=False))


@app.route("/api/responders/<int:rid>/history", methods=["GET"])
def responder_history(rid):
    db = get_db()
    try:
        limit = int(request.args.get("limit", 50))
    except (TypeError, ValueError):
        limit = 50
    # Response-size cap, independent of the storage row ceiling (HISTORY_LIMIT).
    limit = max(1, min(limit, 500))
    rows = db.execute(
        "SELECT id, status, message, timestamp, comment, excluded, checks, net "
        "FROM history WHERE responder_id=? ORDER BY timestamp DESC LIMIT ?",
        (rid, limit),
    ).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["checks"] = _load_checks(d.pop("checks", None))
        d["net"] = _load_json_obj(d.pop("net", None))
        out.append(d)
    return jsonify(out)


@app.route("/api/responders/<int:rid>/response-times", methods=["GET"])
def responder_response_times(rid):
    """Return the per-check response-time series over a window.

    Accepts the same `from`/`to` window params as the report endpoints (ISO
    8601; defaults to the last 30 days ending now). Samples are returned oldest
    first so they can be plotted directly.
    """
    db = get_db()
    if not db.execute("SELECT 1 FROM responders WHERE id=?", (rid,)).fetchone():
        return jsonify({"message": "Not found"}), 404
    win_end = _parse_ts(request.args.get("to")) or datetime.now(timezone.utc)
    win_start = _parse_ts(request.args.get("from")) or (win_end - timedelta(days=30))
    if win_end <= win_start:
        return jsonify({"message": "'to' must be after 'from'."}), 400
    # Stored timestamps and the parsed bounds are all ISO 8601 in UTC (+00:00),
    # so a lexical range scan over the indexed `ts` column is correct here.
    rows = db.execute(
        "SELECT ts, response_ms, status FROM samples "
        "WHERE responder_id=? AND ts>=? AND ts<=? ORDER BY ts ASC, id ASC",
        (rid, win_start.isoformat(), win_end.isoformat()),
    ).fetchall()
    return jsonify({
        "responder_id": rid,
        "from": win_start.isoformat(),
        "to": win_end.isoformat(),
        "samples": [
            {"ts": r["ts"], "response_ms": r["response_ms"], "status": r["status"]}
            for r in rows
        ],
    })


# ---- Downtime comments & exclusion ---- #
@app.route("/api/history/<int:hid>", methods=["PUT"])
def update_history_comment(hid):
    """Update an operator comment and/or the exclude flag on a status-change row.

    Each field is touched only when its key is present, so a caller can toggle
    exclusion without clearing the comment (or vice versa). `excluded` persists
    the operator's choice to drop this event from uptime reports.
    """
    data = request.get_json(silent=True) or {}
    sets, params = [], []
    if "comment" in data:
        sets.append("comment=?")
        params.append((data.get("comment") or "").strip() or None)
    if "excluded" in data:
        sets.append("excluded=?")
        params.append(1 if data.get("excluded") else 0)
    if not sets:
        return jsonify({"message": "Nothing to update (send 'comment' and/or 'excluded')."}), 400
    db = get_db()
    params.append(hid)
    # SET fragments are hardcoded column names (comment=?, excluded=?); every value is a bound parameter.
    cur = db.execute(f"UPDATE history SET {', '.join(sets)} WHERE id=?", params)  # nosec B608
    db.commit()
    if cur.rowcount == 0:
        return jsonify({"message": "Not found"}), 404
    row = db.execute(
        "SELECT id, status, message, timestamp, comment, excluded FROM history WHERE id=?",
        (hid,),
    ).fetchone()
    return jsonify(dict(row))


# ---- Maintenance windows ---- #
@app.route("/api/maintenance", methods=["GET"])
def list_maintenance():
    db = get_db()
    rid = request.args.get("responder_id")
    if rid and rid.isdigit():
        rows = db.execute(
            "SELECT * FROM maintenance_windows WHERE responder_id=? OR responder_id IS NULL "
            "ORDER BY start_ts DESC", (int(rid),),
        ).fetchall()
    else:
        rows = db.execute(
            "SELECT * FROM maintenance_windows ORDER BY start_ts DESC"
        ).fetchall()
    return jsonify([dict(r) for r in rows])


def _create_maintenance_window(db, data):
    """Insert one maintenance window (no commit; caller commits).

    Returns (row, None) on success or (None, error_message) on a validation
    failure, so both the REST endpoint and the bulk importer can reuse it.
    """
    s, e = _parse_ts(data.get("start")), _parse_ts(data.get("end"))
    if not s or not e or e <= s:
        return None, "Valid 'start' and 'end' (end after start) are required."
    rid = data.get("responder_id")
    rid = int(rid) if (rid not in (None, "") and str(rid).isdigit()) else None
    if rid is not None and not db.execute(
            "SELECT 1 FROM responders WHERE id=?", (rid,)).fetchone():
        return None, "Unknown responder_id."
    cur = db.execute(
        "INSERT INTO maintenance_windows (responder_id, start_ts, end_ts, comment, created_at) "
        "VALUES (?,?,?,?,?)",
        (rid, s.isoformat(), e.isoformat(), (data.get("comment") or "").strip(), now_iso()),
    )
    row = db.execute("SELECT * FROM maintenance_windows WHERE id=?", (cur.lastrowid,)).fetchone()
    return row, None


@app.route("/api/maintenance", methods=["POST"])
def create_maintenance():
    data = request.get_json(silent=True) or {}
    db = get_db()
    row, err = _create_maintenance_window(db, data)
    if err:
        return jsonify({"message": err}), 400
    db.commit()
    return jsonify(dict(row)), 201


@app.route("/api/maintenance/<int:mid>", methods=["DELETE"])
def delete_maintenance(mid):
    db = get_db()
    cur = db.execute("DELETE FROM maintenance_windows WHERE id=?", (mid,))
    db.commit()
    if cur.rowcount == 0:
        return jsonify({"message": "Not found"}), 404
    return ("", 204)


# ---- Reports ---- #
def _report_params():
    args = request.args
    win_end = _parse_ts(args.get("to")) or datetime.now(timezone.utc)
    win_start = _parse_ts(args.get("from")) or (win_end - timedelta(days=30))
    ids = (args.get("responder_ids") or "").strip()
    rid_list = [int(x) for x in ids.split(",") if x.strip().isdigit()] if ids else None
    down_mode = args.get("down_mode", "not_valid")
    if down_mode not in ("not_valid", "error_only"):
        down_mode = "not_valid"
    exclude_maint = (args.get("exclude_maintenance", "true").lower() != "false")
    disabled_mode = args.get("disabled_mode", "exclude")
    if disabled_mode not in ("exclude", "down", "ignore"):
        disabled_mode = "exclude"
    return win_start, win_end, rid_list, down_mode, exclude_maint, disabled_mode


def _selected_responders(db, rid_list):
    rows = db.execute("SELECT id, cert_alias FROM responders ORDER BY cert_alias").fetchall()
    return [r for r in rows if rid_list is None or r["id"] in rid_list]


@app.route("/api/reports/uptime", methods=["GET"])
def report_uptime():
    db = get_db()
    ws, we, ids, dm, em, dim = _report_params()
    if we <= ws:
        return jsonify({"message": "'to' must be after 'from'."}), 400
    out = []
    for r in _selected_responders(db, ids):
        rep = compute_uptime(db, r["id"], ws, we, dm, em, dim)
        rep["responder_id"], rep["cert_alias"] = r["id"], r["cert_alias"]
        out.append(rep)
    return jsonify({
        "from": ws.isoformat(), "to": we.isoformat(), "down_mode": dm,
        "exclude_maintenance": em, "disabled_mode": dim, "responders": out,
    })


@app.route("/api/reports/downtimes", methods=["GET"])
def report_downtimes():
    db = get_db()
    ws, we, ids, dm, em, dim = _report_params()
    if we <= ws:
        return jsonify({"message": "'to' must be after 'from'."}), 400
    items = []
    for r in _selected_responders(db, ids):
        rep = compute_uptime(db, r["id"], ws, we, dm, em, dim)
        for d in rep["downtimes"]:
            items.append({**d, "responder_id": r["id"], "cert_alias": r["cert_alias"]})
    items.sort(key=lambda d: d["start"])
    return jsonify({"from": ws.isoformat(), "to": we.isoformat(), "downtimes": items})


# ---- Tests registry ---- #
@app.route("/api/tests", methods=["GET"])
def list_tests():
    """The catalogue of selectable verification tests (key, label, group)."""
    return jsonify([{"key": k, "label": v, "group": test_group(k)}
                    for k, v in TESTS])


# ---- Settings ---- #
@app.route("/api/settings", methods=["GET"])
def get_settings():
    db = get_db()
    rows = db.execute("SELECT key, value FROM settings").fetchall()
    out = {}
    for r in rows:
        v = r["value"]
        if r["key"] == "default_tests":
            out[r["key"]] = parse_tests(v) or []
        elif r["key"] == "webhook_url":
            # The webhook URL may embed a token, so it is ALWAYS masked here (as
            # the Kuma push URL is in responder_to_dict) — never returned in
            # clear by any GET. The edit form reveals it on demand via the
            # CSRF-guarded POST reveal endpoint (see reveal_webhook_url).
            out["webhook_url"] = _mask_secret_url(v)
            out["webhook_url_set"] = bool((v or "").strip())
        else:
            out[r["key"]] = (v == "true") if v in ("true", "false") else v
    # Surface (never the values of) the env-only SMTP secrets so the UI can show
    # "configured via environment" without rendering the secret itself.
    out["smtp_password_set"] = bool(os.environ.get("OCSPMON_SMTP_PASSWORD", "").strip())
    out["smtp_username_set"] = bool(os.environ.get("OCSPMON_SMTP_USERNAME", "").strip())
    return jsonify(out)


def _apply_settings(db, data):
    """Write known settings keys from `data` (no commit; caller commits).

    Only keys in DEFAULT_SETTINGS are honoured (no arbitrary key injection);
    unknown keys are ignored. Returns the list of keys actually written.
    """
    written = []
    for k, v in data.items():
        if k not in DEFAULT_SETTINGS:
            continue
        if k == "default_tests":
            sv = ",".join(parse_tests(v) or [])
        elif k == "default_response_time_ms":
            sv = str(_int_or_none(v) or DEFAULT_RESPONSE_TIME_MS)
        elif k == "default_cert_expiry_warn_days":
            parsed = _int_or_none(v)
            sv = str(max(0, parsed) if parsed is not None else DEFAULT_CERT_EXPIRY_WARN_DAYS)
        elif k == "default_cert_id_hash":
            # Fail closed to sha1 for anything unsupported (never store garbage).
            sv = _normalize_cert_id_hash(v)
        elif k == "default_check_retries":
            parsed = _int_or_none(v)
            sv = str(max(0, parsed) if parsed is not None else DEFAULT_CHECK_RETRIES)
        elif k == "default_retry_backoff_ms":
            parsed = _int_or_none(v)
            sv = str(max(0, parsed) if parsed is not None else DEFAULT_RETRY_BACKOFF_MS)
        elif k == "default_unreachable_severity":
            sv = _normalize_choice(v, SEVERITY_CHOICES, DEFAULT_UNREACHABLE_SEVERITY)
        elif k == "default_warning_mode":
            sv = _normalize_choice(v, WARNING_MODES, DEFAULT_WARNING_MODE)
        elif k == "alert_failure_threshold":
            parsed = _int_or_none(v)
            sv = str(max(1, parsed) if parsed is not None else DEFAULT_ALERT_FAILURE_THRESHOLD)
        elif k == "smtp_port":
            parsed = _int_or_none(v)
            sv = str(max(1, parsed) if parsed is not None else DEFAULT_SMTP_PORT)
        elif k == "smtp_timeout":
            parsed = _int_or_none(v)
            sv = str(max(1, parsed) if parsed is not None else DEFAULT_SMTP_TIMEOUT)
        elif k == "webhook_url":
            # The UI echoes the masked placeholder back on an unchanged save;
            # never persist the mask over the real stored URL (mirrors the Kuma
            # push-URL import guard, see _is_masked_kuma).
            if _is_masked_kuma(v):
                continue
            sv = (v or "").strip()
        elif v is True:
            sv = "true"
        elif v is False:
            sv = "false"
        else:
            sv = str(v)
        db.execute(
            "INSERT INTO settings (key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (k, sv),
        )
        written.append(k)
    return written


@app.route("/api/settings", methods=["PUT"])
def put_settings():
    data = request.get_json(silent=True) or {}
    db = get_db()
    written = _apply_settings(db, data)
    # Audit the change recording the KEY NAMES only — never a value. Some keys
    # are secret-bearing (e.g. webhook_url may embed a token), so values are
    # deliberately excluded.
    if written:
        add_audit(db, None, "settings_changed", detail=",".join(sorted(written)))
    db.commit()
    return get_settings()


@app.route("/api/notifications/webhook-url", methods=["POST"])
def reveal_webhook_url():
    """Return the stored webhook URL (which may carry a token) in clear.

    Parity with reveal_kuma_url: a POST so the global `_guard_requests` hook
    (X-Requested-With) and the RBAC gate (admin-only on mutating methods) both
    apply, keeping the token out of every GET body and out of a viewer's reach.
    Used by the Settings form to populate the field for editing/verification.
    """
    return jsonify({"webhook_url": resolve_webhook_url(get_db())})


@app.route("/api/notifications/test", methods=["POST"])
def post_test_notifications():
    """Send a test through every currently-configured notification channel.

    Admin-only + CSRF-guarded via the shared gates (POST under /api/). Returns
    per-channel success/failure. The details are deliberately secret-free (no
    URLs, tokens, credentials, or raw exception messages)."""
    return jsonify({"results": send_test_notifications(get_db())})


# ---- Bulk import / export (config backup) ---- #
# Bump when the on-disk export shape changes incompatibly. Import tolerates any
# schema it recognises (currently only this one); unknown future schemas are
# rejected so a newer dump isn't silently half-applied to an older app.
EXPORT_SCHEMA = 1


def _is_masked_kuma(value):
    """True if `value` is a masked push-URL placeholder rather than a real URL.

    Exports mask the token-bearing Uptime Kuma push URL (see `_mask_secret_url`),
    so an import must not treat that placeholder as a real URL and overwrite the
    stored secret with it.
    """
    return bool(value) and "•" in value


def _export_payload(db):
    """Assemble the full config export: responders (with PEMs), settings, windows.

    The Uptime Kuma push URL carries a secret token and is ALWAYS masked here
    (via `responder_to_dict`, the same masking every GET uses), so the raw token
    never leaves the box in an export. Everything else round-trips through
    `/api/import`; the push URL must be re-entered after import (or left as-is on
    an in-place re-import, which preserves the stored value).
    """
    responders = [
        responder_to_dict(r, include_pem=True)
        for r in db.execute("SELECT * FROM responders ORDER BY cert_alias").fetchall()
    ]
    alias_by_id = {
        r["id"]: r["cert_alias"]
        for r in db.execute("SELECT id, cert_alias FROM responders").fetchall()
    }
    # Maintenance windows reference responders by id, which is DB-local; export
    # the owning responder's cert_alias instead so windows can be re-attached
    # after an import into a fresh database (NULL alias = applies to all).
    maintenance = [
        {
            "responder_cert_alias": alias_by_id.get(r["responder_id"]),
            "start": r["start_ts"],
            "end": r["end_ts"],
            "comment": r["comment"],
        }
        for r in db.execute(
            "SELECT responder_id, start_ts, end_ts, comment "
            "FROM maintenance_windows ORDER BY start_ts"
        ).fetchall()
    ]
    return {
        "schema": EXPORT_SCHEMA,
        "app_version": __version__,
        "exported_at": now_iso(),
        "responders": responders,
        "settings": get_settings().get_json(),
        "maintenance": maintenance,
    }


def _match_existing_responder(db, data):
    """Find the responder an import row updates: explicit `id`, else `cert_alias`.

    An explicit, existing `id` wins. Otherwise the first responder sharing the
    row's `cert_alias` is updated (cert_alias is not unique in the schema). No
    match -> the row is a create.
    """
    rid = data.get("id")
    if rid not in (None, "") and str(rid).isdigit():
        row = db.execute("SELECT * FROM responders WHERE id=?", (int(rid),)).fetchone()
        if row:
            return row
    alias = (data.get("cert_alias") or "").strip()
    if alias:
        return db.execute(
            "SELECT * FROM responders WHERE cert_alias=? ORDER BY id LIMIT 1", (alias,)
        ).fetchone()
    return None


def _import_responder_row(db, data, existing):
    """Create or update one responder from a (pre-validated) import row.

    `existing` is the matched responder Row, or None to create. Returns
    (action, responder_id) where action is "create" or "update". A masked or
    omitted `uptime_kuma_url` is NOT written: on create it starts empty, on
    update the stored secret is preserved.
    """
    now = now_iso()
    raw_kuma = data.get("uptime_kuma_url")
    kuma_provided = ("uptime_kuma_url" in data and raw_kuma is not None
                     and not _is_masked_kuma(raw_kuma))

    if existing is None:
        cur = db.execute(
            """INSERT INTO responders
               (cert_alias, cert_pem, issuer_pem, ocsp_uri, frequency_min,
                enabled, uptime_kuma_url, tests, response_time_ms, next_run, status,
                last_message, created_at, updated_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                data["cert_alias"].strip(),
                data["cert_pem"].strip(),
                data["issuer_pem"].strip(),
                (data.get("ocsp_uri") or "").strip(),
                int(data.get("frequency_min", 60)),
                1 if data.get("enabled", True) else 0,
                normalize_kuma_url(raw_kuma) if kuma_provided else "",
                _tests_to_db(data.get("tests")),
                _int_or_none(data.get("response_time_ms")),
                now,  # schedule an immediate first run
                "Unknown",
                "Imported.",
                now,
                now,
            ),
        )
        rid = cur.lastrowid
        add_audit(db, rid, "created")
        add_audit(db, rid, "enabled" if data.get("enabled", True) else "disabled")
        return "create", rid

    row = existing
    enabled = 1 if data.get("enabled", bool(row["enabled"])) else 0
    fields = {
        "cert_alias": (data.get("cert_alias") or row["cert_alias"]).strip(),
        "cert_pem": (data.get("cert_pem") or row["cert_pem"]).strip(),
        "issuer_pem": (data.get("issuer_pem") or row["issuer_pem"]).strip(),
        "ocsp_uri": (data.get("ocsp_uri", row["ocsp_uri"]) or "").strip(),
        "frequency_min": int(data.get("frequency_min", row["frequency_min"])),
        "enabled": enabled,
        "uptime_kuma_url": (normalize_kuma_url(raw_kuma)
                            if kuma_provided else row["uptime_kuma_url"]),
        "tests": _tests_to_db(data["tests"]) if "tests" in data else row["tests"],
        "response_time_ms": (_int_or_none(data["response_time_ms"])
                             if "response_time_ms" in data else row["response_time_ms"]),
    }
    next_run = row["next_run"]
    if fields["cert_pem"] != row["cert_pem"] or fields["issuer_pem"] != row["issuer_pem"]:
        next_run = now  # re-check immediately if cert material changed
    db.execute(
        """UPDATE responders SET cert_alias=?, cert_pem=?, issuer_pem=?, ocsp_uri=?,
               frequency_min=?, enabled=?, uptime_kuma_url=?, tests=?,
               response_time_ms=?, next_run=?, updated_at=? WHERE id=?""",
        (
            fields["cert_alias"], fields["cert_pem"], fields["issuer_pem"],
            fields["ocsp_uri"], fields["frequency_min"], fields["enabled"],
            fields["uptime_kuma_url"], fields["tests"], fields["response_time_ms"],
            next_run, now, row["id"],
        ),
    )
    if fields["enabled"] != int(bool(row["enabled"])):
        add_audit(db, row["id"], "enabled" if fields["enabled"] else "disabled")
    return "update", row["id"]


@app.route("/api/export", methods=["GET"])
def export_config():
    """Export all responders (PEMs included, push token masked), settings and
    maintenance windows as a single JSON document for backup / migration."""
    return jsonify(_export_payload(get_db()))


@app.route("/api/import", methods=["POST"])
def import_config():
    """Bulk create/update responders (and optionally settings + maintenance).

    Admin-sensitive mutation: behind the auth gate and the shared CSRF-ish
    `X-Requested-With` + JSON-body guard like every other mutation. Each
    responder row is validated independently with `_validate_payload`; invalid
    rows are reported as failures and never written, so one bad row cannot abort
    the good rows. All valid writes are committed atomically at the very end, so
    an unexpected mid-write error leaves the database untouched. `dry_run`
    validates and reports the full plan without writing anything. Rows match
    existing responders by explicit `id` or `cert_alias` (update), otherwise
    create; `MAX_RESPONDERS` is enforced against creates.
    """
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({"message": "Request body must be a JSON object."}), 400

    schema = body.get("schema")
    if schema is not None and schema != EXPORT_SCHEMA:
        return jsonify({"message": f"Unsupported export schema {schema!r}; "
                                   f"expected {EXPORT_SCHEMA}."}), 400

    dry_run = bool(body.get("dry_run", False))
    responders_in = body.get("responders")
    if responders_in is None:
        responders_in = []
    if not isinstance(responders_in, list):
        return jsonify({"message": "'responders' must be a list."}), 400

    db = get_db()
    existing_count = db.execute("SELECT COUNT(*) AS n FROM responders").fetchone()["n"]
    counts = {"create": 0, "update": 0, "skip": 0, "fail": 0}

    # --- Plan (read-only): validate every row, decide create/update/fail. --- #
    responder_results = []
    to_apply = []  # (result_dict, row_data, existing_row)
    projected_new = 0
    for i, row_data in enumerate(responders_in):
        res = {"index": i, "cert_alias": None, "id": None, "action": None, "reason": ""}
        responder_results.append(res)
        if not isinstance(row_data, dict):
            res["action"], res["reason"] = "fail", "Row must be a JSON object."
            counts["fail"] += 1
            continue
        res["cert_alias"] = (row_data.get("cert_alias") or "").strip() or None
        errors = _validate_payload(row_data)
        if errors:
            res["action"], res["reason"] = "fail", "; ".join(errors)
            counts["fail"] += 1
            continue
        existing = _match_existing_responder(db, row_data)
        if existing is None:
            if MAX_RESPONDERS > 0 and existing_count + projected_new >= MAX_RESPONDERS:
                res["action"] = "fail"
                res["reason"] = f"Responder limit ({MAX_RESPONDERS}) reached."
                counts["fail"] += 1
                continue
            res["action"] = "create"
            projected_new += 1
        else:
            res["action"], res["id"] = "update", existing["id"]
        counts[res["action"]] += 1
        to_apply.append((res, row_data, existing))

    # --- Plan settings (optional). --- #
    settings_in = body.get("settings")
    apply_settings = bool(body.get("apply_settings", True))
    settings_result = {"action": "skip", "keys": [], "reason": ""}
    if settings_in is not None and not isinstance(settings_in, dict):
        settings_result["reason"] = "'settings' must be a JSON object."
    elif isinstance(settings_in, dict) and apply_settings:
        settings_result["keys"] = [k for k in settings_in if k in DEFAULT_SETTINGS]
        settings_result["action"] = "apply"
    elif isinstance(settings_in, dict) and not apply_settings:
        settings_result["reason"] = "apply_settings is false."

    # --- Plan maintenance (optional). Dedupe identical windows for re-import. --- #
    maint_in = body.get("maintenance")
    apply_maint = bool(body.get("apply_maintenance", True))
    maint_results = []
    maint_to_apply = []  # (result_dict, create_payload)
    if maint_in is not None and not isinstance(maint_in, list):
        return jsonify({"message": "'maintenance' must be a list."}), 400
    if isinstance(maint_in, list) and apply_maint:
        for i, mw in enumerate(maint_in):
            mr = {"index": i, "action": None, "reason": ""}
            maint_results.append(mr)
            if not isinstance(mw, dict):
                mr["action"], mr["reason"] = "fail", "Row must be a JSON object."
                continue
            alias = mw.get("responder_cert_alias")
            if alias in (None, ""):
                rid = None
            else:
                rrow = db.execute(
                    "SELECT id FROM responders WHERE cert_alias=? ORDER BY id LIMIT 1",
                    (alias,),
                ).fetchone()
                if not rrow:
                    mr["action"] = "fail"
                    mr["reason"] = f"Unknown responder_cert_alias {alias!r}."
                    continue
                rid = rrow["id"]
            s, e = _parse_ts(mw.get("start")), _parse_ts(mw.get("end"))
            if not s or not e or e <= s:
                mr["action"] = "fail"
                mr["reason"] = "Valid 'start' and 'end' (end after start) are required."
                continue
            comment = (mw.get("comment") or "").strip()
            dup = db.execute(
                "SELECT 1 FROM maintenance_windows WHERE responder_id IS ? "
                "AND start_ts=? AND end_ts=? AND comment=?",
                (rid, s.isoformat(), e.isoformat(), comment),
            ).fetchone()
            if dup:
                mr["action"], mr["reason"] = "skip", "Duplicate window."
                continue
            mr["action"] = "create"
            maint_to_apply.append((mr, {"start": mw.get("start"), "end": mw.get("end"),
                                        "comment": comment, "responder_id": rid}))

    # --- Apply (unless dry_run): one atomic commit; rollback on any error. --- #
    if not dry_run:
        try:
            for res, row_data, existing in to_apply:
                _, rid = _import_responder_row(db, row_data, existing)
                res["id"] = rid
            if settings_result["action"] == "apply":
                _apply_settings(db, settings_in)
            for mr, payload in maint_to_apply:
                _, err = _create_maintenance_window(db, payload)
                if err:  # should not happen (pre-validated), but stay safe
                    mr["action"], mr["reason"] = "fail", err
            db.commit()
        except Exception:
            db.rollback()
            raise

    return jsonify({
        "dry_run": dry_run,
        "schema": EXPORT_SCHEMA,
        "counts": counts,
        "responders": responder_results,
        "settings": settings_result,
        "maintenance": maint_results,
    })


# Initialise DB + scheduler at import time (works under gunicorn too).
init_db()
# Install authentication (OIDC SSO + local login). This also enforces the
# fail-closed policy: if no auth is configured and OCSPMON_ALLOW_OPEN_MODE is not
# set, init_app raises and the process refuses to start — so the scheduler below
# never runs on an unauthenticated, network-reachable deployment.
auth.init_app(app, get_db=get_db, raw_db=raw_db, now_iso=now_iso, add_audit=add_audit)


# Registered AFTER auth.init_app so the auth gate's before_request runs first:
# unauthenticated requests get 401'd before they can create a rate-limit bucket
# entry (bounding the DoS surface of _rl_buckets). In open mode the auth gate is
# a no-op and this still rate-limits normally.
@app.before_request
def _rate_limit_requests():
    if request.method not in ("POST", "PUT", "DELETE", "PATCH"):
        return None
    if not request.path.startswith("/api/"):
        return None
    limit = RATE_LIMIT_CHECK if request.path.endswith("/check") else RATE_LIMIT_MUTATE
    bucket = "check" if request.path.endswith("/check") else "mutate"
    if not _rate_ok(bucket, limit):
        return jsonify({"message": "Rate limit exceeded. Slow down."}), 429
    return None


start_scheduler()

# Apply URL prefix for subpath deployments.
if URL_PREFIX:
    def _not_found(environ, start_response):
        res = Response(
            f"Not found. App is mounted at '{URL_PREFIX}'.",
            status=404, mimetype="text/plain",
        )
        return res(environ, start_response)

    app.wsgi_app = DispatcherMiddleware(_not_found, {URL_PREFIX: app.wsgi_app})


if __name__ == "__main__":
    # Dev server only; production serves via gunicorn (see Dockerfile/entrypoint).
    app.run(host="0.0.0.0", port=PORT)  # nosemgrep # nosec B104
