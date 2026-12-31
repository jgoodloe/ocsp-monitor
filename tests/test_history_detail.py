"""Tests for v1.6.3: per-check detail persisted with each status-change event
(History view can show which checks passed/failed), and age-based retention for
history + latency samples (so the 7/30-day views keep real data) with hard
per-responder row ceilings as a safety net."""
import os
import json
import importlib.util
from datetime import datetime, timezone, timedelta

import pytest

APP_PATH = os.path.join(os.path.dirname(__file__), "..", "app", "app.py")


@pytest.fixture(scope="module")
def m(tmp_path_factory):
    d = tmp_path_factory.mktemp("histdetail")
    os.environ["DATA_DIR"] = str(d)
    os.environ["DB_PATH"] = str(d / "hist.db")
    os.environ["TRUSTED_PROXY_HOPS"] = "0"
    os.environ["OCSPMON_ALLOW_OPEN_MODE"] = "true"
    spec = importlib.util.spec_from_file_location("ocsp_histdetail_under_test", APP_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _csrf():
    return {"X-Requested-With": "XMLHttpRequest"}


def _make_responder(m, **extra):
    client = m.app.test_client()
    pem = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"
    payload = {"cert_alias": "hd", "cert_pem": pem, "issuer_pem": pem}
    payload.update(extra)
    r = client.post("/api/responders", json=payload, headers=_csrf())
    assert r.status_code == 201, r.get_data(as_text=True)
    return r.get_json()["id"]


# --------------------------------------------------------------------------- #
# Per-check detail persisted with each status-change row
# --------------------------------------------------------------------------- #
def test_history_schema_has_checks_column(m):
    db = m.raw_db()
    cols = {r["name"] for r in db.execute("PRAGMA table_info(history)").fetchall()}
    db.close()
    assert "checks" in cols


def test_history_api_returns_parsed_checks(m):
    rid = _make_responder(m)
    checks = [
        {"key": "reachable", "label": "Reachable", "status": "fail",
         "message": "OCSP responder is unreachable."},
        {"key": "signature", "label": "Signature", "status": "pass", "message": "OK"},
    ]
    db = m.raw_db()
    db.execute(
        "INSERT INTO history (responder_id, status, message, timestamp, checks) "
        "VALUES (?,?,?,?,?)",
        (rid, "Error", "1 of 2 checks failed", datetime.now(timezone.utc).isoformat(),
         json.dumps(checks)),
    )
    # An older-style row with NULL checks must degrade gracefully to [].
    db.execute(
        "INSERT INTO history (responder_id, status, message, timestamp, checks) "
        "VALUES (?,?,?,?,NULL)",
        (rid, "Valid", "recovered",
         (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat()),
    )
    db.commit()
    db.close()

    rows = m.app.test_client().get(f"/api/responders/{rid}/history").get_json()
    by_status = {r["status"]: r for r in rows}
    assert by_status["Error"]["checks"][0]["status"] == "fail"
    assert by_status["Error"]["checks"][0]["label"] == "Reachable"
    assert by_status["Valid"]["checks"] == []


def test_status_change_records_checks(m):
    """A real status transition persists the per-check breakdown, not just the
    summary message."""
    rid = _make_responder(m, frequency_min=1)
    fake = m.OCSPResult(
        "Error", "1 of 2 checks failed: boom", response_ms=12,
        checks=[{"key": "reachable", "label": "Reachable", "status": "fail",
                 "message": "boom"}],
    )
    orig = m.run_ocsp_check
    m.run_ocsp_check = lambda *a, **k: fake
    try:
        db = m.raw_db()
        row = db.execute("SELECT * FROM responders WHERE id=?", (rid,)).fetchone()
        m.check_responder(db, row)   # Unknown -> Error is a status change
        db.close()
    finally:
        m.run_ocsp_check = orig

    rows = m.app.test_client().get(f"/api/responders/{rid}/history").get_json()
    latest = rows[0]
    assert latest["status"] == "Error"
    assert any(c["status"] == "fail" and c["key"] == "reachable"
               for c in latest["checks"])


# --------------------------------------------------------------------------- #
# Age-based retention + safety ceilings
# --------------------------------------------------------------------------- #
def test_retention_defaults_are_storage_conscious(m):
    # Age pruning is the primary mechanism; samples (one row per check) are kept
    # no longer than history (one row per status change) to bound disk use.
    assert m.HISTORY_RETENTION_DAYS > 0
    assert m.SAMPLE_RETENTION_DAYS > 0
    assert m.SAMPLE_RETENTION_DAYS <= m.HISTORY_RETENTION_DAYS
    assert m.SAMPLE_LIMIT > 0 and m.HISTORY_LIMIT > 0


def test_prune_history_drops_old_but_keeps_commented(m):
    rid = _make_responder(m)
    now = datetime.now(timezone.utc)
    old = (now - timedelta(days=m.HISTORY_RETENTION_DAYS + 10)).isoformat()
    old2 = (now - timedelta(days=m.HISTORY_RETENTION_DAYS + 11)).isoformat()
    recent = (now - timedelta(days=1)).isoformat()
    db = m.raw_db()
    db.execute("INSERT INTO history (responder_id,status,message,timestamp) "
               "VALUES (?,?,?,?)", (rid, "Error", "old-plain", old))
    db.execute("INSERT INTO history (responder_id,status,message,timestamp,comment) "
               "VALUES (?,?,?,?,?)", (rid, "Error", "old-commented", old2, "keep me"))
    db.execute("INSERT INTO history (responder_id,status,message,timestamp) "
               "VALUES (?,?,?,?)", (rid, "Valid", "recent", recent))
    db.commit()
    m._prune_history(db, rid)
    db.commit()
    msgs = {r["message"] for r in db.execute(
        "SELECT message FROM history WHERE responder_id=?", (rid,)).fetchall()}
    db.close()
    assert "old-plain" not in msgs       # beyond window, no comment -> pruned
    assert "old-commented" in msgs       # commented rows are never dropped
    assert "recent" in msgs


def test_prune_samples_drops_old_by_age(m):
    rid = _make_responder(m)
    now = datetime.now(timezone.utc)
    old = (now - timedelta(days=m.SAMPLE_RETENTION_DAYS + 5)).isoformat()
    recent = (now - timedelta(hours=1)).isoformat()
    db = m.raw_db()
    db.execute("INSERT INTO samples (responder_id,ts,response_ms,status) "
               "VALUES (?,?,?,?)", (rid, old, 10, "Valid"))
    db.execute("INSERT INTO samples (responder_id,ts,response_ms,status) "
               "VALUES (?,?,?,?)", (rid, recent, 11, "Valid"))
    db.commit()
    m._prune_samples(db, rid, m.SAMPLE_LIMIT)
    db.commit()
    tslist = [r["ts"] for r in db.execute(
        "SELECT ts FROM samples WHERE responder_id=?", (rid,)).fetchall()]
    db.close()
    assert recent in tslist
    assert old not in tslist
