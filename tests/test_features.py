"""Tests for issue 3 (Uptime Kuma push-URL normalization) and issue 4
(persistent per-event exclude / re-include in uptime reports)."""
import os
import importlib.util
from datetime import datetime, timezone, timedelta

import pytest

APP_PATH = os.path.join(os.path.dirname(__file__), "..", "app", "app.py")


@pytest.fixture(scope="module")
def m(tmp_path_factory):
    d = tmp_path_factory.mktemp("data")
    os.environ["DATA_DIR"] = str(d)
    os.environ["DB_PATH"] = str(d / "feat.db")
    os.environ["TRUSTED_PROXY_HOPS"] = "0"
    # Feature tests hit the API directly; run the app in explicit open mode.
    os.environ["OCSPMON_ALLOW_OPEN_MODE"] = "true"
    spec = importlib.util.spec_from_file_location("ocsp_feat_under_test", APP_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _csrf():
    return {"X-Requested-With": "XMLHttpRequest"}


def _make_responder(client, **extra):
    pem = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"
    payload = {"cert_alias": "feat", "cert_pem": pem, "issuer_pem": pem}
    payload.update(extra)
    r = client.post("/api/responders", json=payload, headers=_csrf())
    assert r.status_code == 201, r.get_data(as_text=True)
    return r.get_json()["id"]


# --------------------------------------------------------------------------- #
# Issue 3: Uptime Kuma push-URL normalization
# --------------------------------------------------------------------------- #
def test_kuma_url_variants_normalize_to_same_endpoint(m):
    canonical = "https://host/api/push/TOKEN"
    variants = [
        "https://host//api/push/TOKEN?status=up&msg=OK&ping=",
        "https://host//api/push/TOKEN",
        "https://host/api/push/TOKEN?status=up&msg=OK&ping=",
        "https://host/api/push/TOKEN",
        "  https://host//api/push/TOKEN?msg=OK  ",
    ]
    for v in variants:
        assert m.normalize_kuma_url(v) == canonical, v


def test_kuma_url_preserves_other_query_params(m):
    # Non-owned params are kept; only status/msg/ping are dropped.
    out = m.normalize_kuma_url("https://host/api/push/TOKEN?foo=1&status=up&bar=2&ping=")
    assert out == "https://host/api/push/TOKEN?foo=1&bar=2"


def test_kuma_url_blank_and_nonurl(m):
    assert m.normalize_kuma_url("") == ""
    assert m.normalize_kuma_url("   ") == ""
    assert m.normalize_kuma_url(None) == ""
    # A non-http(s) token-ish string is returned stripped, not mangled.
    assert m.normalize_kuma_url("  not a url  ") == "not a url"


def test_kuma_url_normalized_on_save(m):
    client = m.app.test_client()
    rid = _make_responder(
        client, uptime_kuma_url="https://host//api/push/TOK?status=down&keep=1")
    # Revealed (stored) value is canonical: single slash, no status param.
    revealed = client.post(f"/api/responders/{rid}/kuma-url",
                           headers=_csrf()).get_json()["uptime_kuma_url"]
    assert revealed == "https://host/api/push/TOK?keep=1"


# --------------------------------------------------------------------------- #
# Issue 4: persistent per-event exclude / re-include in reports
# --------------------------------------------------------------------------- #
def _seed_one_downtime(m, rid):
    """Insert Error->Valid history so the window has 1h down then up."""
    now = datetime.now(timezone.utc)
    t_down = (now - timedelta(hours=2)).isoformat()
    t_up = (now - timedelta(hours=1)).isoformat()
    db = m.raw_db()
    db.execute("INSERT INTO history (responder_id, status, message, timestamp) "
               "VALUES (?,?,?,?)", (rid, "Error", "boom", t_down))
    db.execute("INSERT INTO history (responder_id, status, message, timestamp) "
               "VALUES (?,?,?,?)", (rid, "Valid", "ok", t_up))
    db.commit()
    db.close()
    # Window ends before "now" so any concurrent scheduler check (which would
    # append a row at ~now) can't perturb the math.
    return now - timedelta(hours=3), now - timedelta(minutes=30)


def test_exclude_and_reinclude_event_persists(m):
    client = m.app.test_client()
    rid = _make_responder(client)
    ws, we = _seed_one_downtime(m, rid)

    db = m.raw_db()
    rep = m.compute_uptime(db, rid, ws, we)
    db.close()
    down = next(d for d in rep["downtimes"] if d["status"] == "Error")
    hid = down["hist_id"]
    assert down["manually_excluded"] is False
    assert rep["down_seconds"] > 0
    assert rep["manual_excluded_seconds"] == 0.0
    base_pct = rep["uptime_pct"]
    assert base_pct is not None and base_pct < 100.0  # there is real downtime

    # Exclude the event via the API.
    r = client.put(f"/api/history/{hid}", json={"excluded": True}, headers=_csrf())
    assert r.status_code == 200
    assert r.get_json()["excluded"] == 1

    db = m.raw_db()
    rep2 = m.compute_uptime(db, rid, ws, we)
    db.close()
    down2 = next(d for d in rep2["downtimes"] if d["hist_id"] == hid)
    assert down2["manually_excluded"] is True
    assert down2["excluded"] is True
    assert rep2["down_seconds"] == 0.0           # excluded leaves the denominator
    assert rep2["manual_excluded_seconds"] > 0
    assert rep2["uptime_pct"] == 100.0           # only up-time remains in totals

    # Persisted: the history endpoint reflects it for a future report open.
    hist = client.get(f"/api/responders/{rid}/history?limit=50").get_json()
    assert next(h for h in hist if h["id"] == hid)["excluded"] == 1

    # Re-include restores the downtime.
    r = client.put(f"/api/history/{hid}", json={"excluded": False}, headers=_csrf())
    assert r.status_code == 200
    db = m.raw_db()
    rep3 = m.compute_uptime(db, rid, ws, we)
    db.close()
    assert rep3["down_seconds"] > 0
    assert rep3["manual_excluded_seconds"] == 0.0
    assert rep3["uptime_pct"] == base_pct


def test_exclude_toggle_does_not_wipe_comment(m):
    client = m.app.test_client()
    rid = _make_responder(client)
    ws, we = _seed_one_downtime(m, rid)
    db = m.raw_db()
    hid = next(d for d in m.compute_uptime(db, rid, ws, we)["downtimes"]
               if d["status"] == "Error")["hist_id"]
    db.close()

    client.put(f"/api/history/{hid}", json={"comment": "investigated"}, headers=_csrf())
    # Toggling exclusion must not clear the existing comment.
    client.put(f"/api/history/{hid}", json={"excluded": True}, headers=_csrf())
    row = client.put(f"/api/history/{hid}", json={"excluded": False},
                     headers=_csrf()).get_json()
    assert row["comment"] == "investigated"
    assert row["excluded"] == 0


def test_history_put_requires_a_field(m):
    client = m.app.test_client()
    rid = _make_responder(client)
    ws, we = _seed_one_downtime(m, rid)
    db = m.raw_db()
    hid = next(d for d in m.compute_uptime(db, rid, ws, we)["downtimes"]
               if d["status"] == "Error")["hist_id"]
    db.close()
    r = client.put(f"/api/history/{hid}", json={}, headers=_csrf())
    assert r.status_code == 400


# --------------------------------------------------------------------------- #
# Issue 39: persistent per-check response-time time series
# --------------------------------------------------------------------------- #
def _insert_sample(m, rid, response_ms, status, ts):
    db = m.raw_db()
    db.execute(
        "INSERT INTO samples (responder_id, ts, response_ms, status) VALUES (?,?,?,?)",
        (rid, ts, response_ms, status),
    )
    db.commit()
    db.close()


def test_check_records_a_sample(m):
    client = m.app.test_client()
    rid = _make_responder(client)
    # A manual check persists a response-time sample. (The fake PEM fails to load
    # so the status is Error, but a sample is recorded for every check.)
    r = client.post(f"/api/responders/{rid}/check", headers=_csrf())
    assert r.status_code == 200
    db = m.raw_db()
    rows = db.execute(
        "SELECT response_ms, status FROM samples WHERE responder_id=?", (rid,)
    ).fetchall()
    db.close()
    assert len(rows) >= 1


def test_response_times_windowed_query(m):
    client = m.app.test_client()
    rid = _make_responder(client)
    now = datetime.now(timezone.utc)
    # One sample older than the default 30-day window, two inside it.
    _insert_sample(m, rid, 111, "Valid", (now - timedelta(days=40)).isoformat())
    _insert_sample(m, rid, 222, "Valid", (now - timedelta(hours=2)).isoformat())
    _insert_sample(m, rid, 333, "Error", (now - timedelta(hours=1)).isoformat())

    # Default window (last 30 days) excludes the 40-day-old sample; results are
    # oldest-first.
    body = client.get(f"/api/responders/{rid}/response-times").get_json()
    got = [s["response_ms"] for s in body["samples"]]
    assert 111 not in got
    assert got == [222, 333]
    assert body["samples"][-1]["status"] == "Error"

    # An explicit from/to brackets only the first inside sample.
    frm = (now - timedelta(hours=3)).isoformat()
    to = (now - timedelta(minutes=90)).isoformat()
    body2 = client.get(
        f"/api/responders/{rid}/response-times?from={frm}&to={to}"
    ).get_json()
    assert [s["response_ms"] for s in body2["samples"]] == [222]


def test_response_times_unknown_responder_404(m):
    client = m.app.test_client()
    r = client.get("/api/responders/999999/response-times")
    assert r.status_code == 404


def test_sample_pruning_caps_rows(m):
    client = m.app.test_client()
    rid = _make_responder(client)
    now = datetime.now(timezone.utc)
    # Ten samples, response_ms 0..9 oldest..newest.
    for i in range(10):
        _insert_sample(m, rid, i, "Valid",
                       (now - timedelta(minutes=10 - i)).isoformat())
    db = m.raw_db()
    m._prune_samples(db, rid, 5)
    db.commit()
    kept = [r["response_ms"] for r in db.execute(
        "SELECT response_ms FROM samples WHERE responder_id=? ORDER BY ts ASC",
        (rid,)).fetchall()]
    db.close()
    # Only the five most recent samples survive.
    assert kept == [5, 6, 7, 8, 9]


# --------------------------------------------------------------------------- #
# Issue 41: bulk import / export & backup of responder config
# --------------------------------------------------------------------------- #
_PEM = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"


def _clear_responders(m):
    db = m.raw_db()
    db.execute("DELETE FROM maintenance_windows")
    db.execute("DELETE FROM responders")
    db.commit()
    db.close()


def test_export_includes_responders_settings_maintenance_and_masks_token(m):
    _clear_responders(m)
    client = m.app.test_client()
    rid = _make_responder(
        client, cert_alias="exp-a",
        uptime_kuma_url="https://host/api/push/SECRETTOKEN",
    )
    # A global maintenance window so it round-trips too.
    client.post("/api/maintenance",
                json={"start": "2026-01-01T00:00:00+00:00",
                      "end": "2026-01-02T00:00:00+00:00", "comment": "mw"},
                headers=_csrf())

    exp = client.get("/api/export").get_json()
    assert exp["schema"] == m.EXPORT_SCHEMA
    assert len(exp["responders"]) == 1
    r0 = exp["responders"][0]
    assert r0["cert_alias"] == "exp-a"
    # PEMs are included...
    assert "BEGIN CERTIFICATE" in r0["cert_pem"]
    assert "BEGIN CERTIFICATE" in r0["issuer_pem"]
    # ...but the push token is NEVER emitted in clear.
    assert "SECRETTOKEN" not in client.get("/api/export").get_data(as_text=True)
    assert r0["uptime_kuma_url_set"] is True
    assert isinstance(exp["settings"], dict)
    assert exp["maintenance"] and exp["maintenance"][0]["comment"] == "mw"
    assert exp["maintenance"][0]["responder_cert_alias"] is None


def test_export_import_round_trip_into_fresh_db(m):
    # Populate, export, wipe, re-import; responders + maintenance come back.
    _clear_responders(m)
    client = m.app.test_client()
    _make_responder(client, cert_alias="rt-1", frequency_min=15,
                    tests=["cert_status", "signature"], response_time_ms=1234)
    _make_responder(client, cert_alias="rt-2")
    client.post("/api/maintenance",
                json={"start": "2026-03-01T00:00:00+00:00",
                      "end": "2026-03-02T00:00:00+00:00",
                      "comment": "w", "responder_id": None},
                headers=_csrf())
    exp = client.get("/api/export").get_json()

    _clear_responders(m)
    assert client.get("/api/export").get_json()["responders"] == []

    res = client.post("/api/import", json=exp, headers=_csrf()).get_json()
    assert res["dry_run"] is False
    assert res["counts"]["create"] == 2
    assert res["counts"]["fail"] == 0

    back = client.get("/api/export").get_json()
    aliases = sorted(r["cert_alias"] for r in back["responders"])
    assert aliases == ["rt-1", "rt-2"]
    rt1 = next(r for r in back["responders"] if r["cert_alias"] == "rt-1")
    assert rt1["frequency_min"] == 15
    assert sorted(rt1["tests"]) == ["cert_status", "signature"]
    assert rt1["response_time_ms"] == 1234
    assert len(back["maintenance"]) == 1


def test_import_in_place_updates_by_cert_alias(m):
    _clear_responders(m)
    client = m.app.test_client()
    rid = _make_responder(client, cert_alias="dup", frequency_min=60)
    # Same cert_alias, no id -> should UPDATE the existing row, not create.
    payload = {"responders": [{"cert_alias": "dup", "cert_pem": _PEM,
                               "issuer_pem": _PEM, "frequency_min": 99}]}
    res = client.post("/api/import", json=payload, headers=_csrf()).get_json()
    assert res["counts"] == {"create": 0, "update": 1, "skip": 0, "fail": 0}
    assert res["responders"][0]["id"] == rid
    rows = client.get("/api/responders").get_json()
    assert len([x for x in rows if x["cert_alias"] == "dup"]) == 1
    got = client.get(f"/api/responders/{rid}").get_json()
    assert got["frequency_min"] == 99


def test_import_reports_validation_failures_per_row(m):
    _clear_responders(m)
    client = m.app.test_client()
    payload = {"responders": [
        {"cert_alias": "good", "cert_pem": _PEM, "issuer_pem": _PEM},
        {"cert_alias": "", "cert_pem": _PEM, "issuer_pem": _PEM},   # missing alias
        {"cert_alias": "bad-pem", "cert_pem": "nope", "issuer_pem": _PEM},
    ]}
    res = client.post("/api/import", json=payload, headers=_csrf()).get_json()
    assert res["counts"]["create"] == 1
    assert res["counts"]["fail"] == 2
    assert res["responders"][0]["action"] == "create"
    assert res["responders"][1]["action"] == "fail"
    assert "cert_alias" in res["responders"][1]["reason"]
    assert res["responders"][2]["action"] == "fail"
    assert "cert_pem" in res["responders"][2]["reason"]
    # Only the good row was written.
    rows = client.get("/api/responders").get_json()
    assert sorted(r["cert_alias"] for r in rows) == ["good"]


def test_import_dry_run_writes_nothing(m):
    _clear_responders(m)
    client = m.app.test_client()
    payload = {"dry_run": True, "responders": [
        {"cert_alias": "ghost", "cert_pem": _PEM, "issuer_pem": _PEM},
    ]}
    res = client.post("/api/import", json=payload, headers=_csrf()).get_json()
    assert res["dry_run"] is True
    assert res["counts"]["create"] == 1
    assert res["responders"][0]["action"] == "create"
    assert res["responders"][0]["id"] is None  # nothing was written
    assert client.get("/api/responders").get_json() == []


def test_import_masked_url_does_not_overwrite_stored_secret(m):
    _clear_responders(m)
    client = m.app.test_client()
    rid = _make_responder(client, cert_alias="keep",
                          uptime_kuma_url="https://host/api/push/REALTOKEN")
    exp = client.get("/api/export").get_json()
    # The exported URL is masked; re-importing it must preserve the real secret.
    assert "REALTOKEN" not in exp["responders"][0]["uptime_kuma_url"]
    client.post("/api/import", json=exp, headers=_csrf())
    revealed = client.post(f"/api/responders/{rid}/kuma-url",
                           headers=_csrf()).get_json()["uptime_kuma_url"]
    assert revealed == "https://host/api/push/REALTOKEN"


def test_import_respects_max_responders(m, monkeypatch):
    _clear_responders(m)
    client = m.app.test_client()
    monkeypatch.setattr(m, "MAX_RESPONDERS", 1)
    payload = {"responders": [
        {"cert_alias": "m1", "cert_pem": _PEM, "issuer_pem": _PEM},
        {"cert_alias": "m2", "cert_pem": _PEM, "issuer_pem": _PEM},
    ]}
    res = client.post("/api/import", json=payload, headers=_csrf()).get_json()
    assert res["counts"]["create"] == 1
    assert res["counts"]["fail"] == 1
    assert "limit" in res["responders"][1]["reason"].lower()


def test_import_applies_settings_when_present(m):
    _clear_responders(m)
    client = m.app.test_client()
    payload = {"responders": [],
               "settings": {"log_only_failures": True, "bogus_key": "x"}}
    res = client.post("/api/import", json=payload, headers=_csrf()).get_json()
    assert res["settings"]["action"] == "apply"
    assert res["settings"]["keys"] == ["log_only_failures"]  # unknown key dropped
    assert client.get("/api/settings").get_json()["log_only_failures"] is True


def test_import_requires_csrf_header(m):
    client = m.app.test_client()
    r = client.post("/api/import", json={"responders": []})
    assert r.status_code == 403
