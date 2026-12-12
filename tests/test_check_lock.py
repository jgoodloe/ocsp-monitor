"""Tests for issue #70: per-responder check lock + in-lock row re-read.

A manual on-demand ``/check`` can race the scheduler (or another manual check)
for the SAME responder, double-running the network probe, appending duplicate
history/sample rows, and racing the ``alert_failures``/``alert_active``
flap-suppression bookkeeping. ``check_responder`` now serializes checks per
responder id and re-reads the row inside the lock. These tests assert:

  * same-id checks run strictly one at a time (no probe interleaving);
  * different-id checks still run concurrently (no single global lock);
  * the row is re-read inside the lock (a waiter acts on fresh alert columns);
  * the per-id lock registry is pruned back to empty once checks finish.

Each check runs in its own thread with its own SQLite connection (connections
are per-thread here), and the network probe is patched out entirely.
"""
import os
import threading
import time
import importlib.util
from contextlib import closing

import pytest

APP_PATH = os.path.join(os.path.dirname(__file__), "..", "app", "app.py")

_counter = 0


@pytest.fixture(autouse=True)
def _clean_env():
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
    os.environ["DB_PATH"] = str(tmp_path / "checklock.db")
    os.environ["TRUSTED_PROXY_HOPS"] = "0"
    os.environ["OCSPMON_ALLOW_OPEN_MODE"] = "true"
    for k, v in env.items():
        os.environ[k] = v
    spec = importlib.util.spec_from_file_location(
        f"ocsp_checklock_under_test_{_counter}", APP_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_PEM = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"


def _seed(mod, alias, **cols):
    now = mod.now_iso()
    base = {
        "cert_alias": alias, "cert_pem": _PEM, "issuer_pem": _PEM,
        "ocsp_uri": "http://ocsp.example/", "enabled": 1, "frequency_min": 60,
        "status": "Valid", "alert_failures": 0, "alert_active": 0,
        # Far-future next_run so the background scheduler (started on import,
        # ticks on enabled responders whose next_run is NULL/past) never races
        # these tests by firing its own check on the seeded responder. These
        # tests drive check_responder explicitly; the scheduler must stay out.
        "next_run": "9999-01-01T00:00:00+00:00",
        "created_at": now, "updated_at": now,
    }
    base.update(cols)
    keys = list(base)
    with closing(mod.raw_db()) as db:
        cur = db.execute(
            f"INSERT INTO responders ({','.join(keys)}) "
            f"VALUES ({','.join('?' for _ in keys)})",
            tuple(base[k] for k in keys),
        )
        db.commit()
        return cur.lastrowid


def _row(mod, rid):
    with closing(mod.raw_db()) as db:
        return db.execute("SELECT * FROM responders WHERE id=?", (rid,)).fetchone()


def _sample_count(mod, rid):
    with closing(mod.raw_db()) as db:
        return db.execute(
            "SELECT COUNT(*) c FROM samples WHERE responder_id=?", (rid,)
        ).fetchone()["c"]


def _run_check(mod, rid, errors):
    """Run check_responder in a fresh per-thread connection; record failures."""
    try:
        with closing(mod.raw_db()) as db:
            row = db.execute(
                "SELECT * FROM responders WHERE id=?", (rid,)).fetchone()
            mod.check_responder(db, row)
    except BaseException as e:  # surfaced to the main thread for assertion
        errors.append(e)


def _wait_registry_drained(mod, timeout=5.0):
    """Wait for the per-id lock registry to return to empty.

    Each entry is popped in its check's ``finally``; on a loaded runner that can
    trail a worker thread's ``join`` return, and the main thread reads the
    registry without its guard. The contract is that it drains back to empty, so
    poll rather than sampling a single instant.
    """
    deadline = time.time() + timeout
    while mod._check_locks and time.time() < deadline:
        time.sleep(0.02)
    return mod._check_locks


def test_same_id_checks_are_serialized(tmp_path):
    mod = load_app(tmp_path)
    rid = _seed(mod, "same")

    state = {"active": 0, "max": 0}
    guard = threading.Lock()

    def fake_probe(*a, **k):
        with guard:
            state["active"] += 1
            state["max"] = max(state["max"], state["active"])
        time.sleep(0.25)  # hold the "probe" so a racing check would overlap
        with guard:
            state["active"] -= 1
        return mod.OCSPResult("Valid", "ok", response_ms=5)

    mod.run_ocsp_check = fake_probe

    errors = []
    threads = [threading.Thread(target=_run_check, args=(mod, rid, errors))
               for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10)

    assert errors == []
    # The probe was held by one check while the other waited on the per-id lock.
    assert state["max"] == 1
    # Each check ran exactly once: two samples, no duplicate/lost rows.
    assert _sample_count(mod, rid) == 2
    # Lock entry pruned once both checks finished -> registry does not grow.
    assert _wait_registry_drained(mod) == {}


def test_different_ids_run_concurrently(tmp_path):
    mod = load_app(tmp_path)
    rid_a = _seed(mod, "a")
    rid_b = _seed(mod, "b")

    # Both probes must be inside simultaneously; if the ids were serialized the
    # first would hold forever and the barrier would time out (BrokenBarrier).
    barrier = threading.Barrier(2, timeout=5)

    def fake_probe(*a, **k):
        barrier.wait()
        return mod.OCSPResult("Valid", "ok", response_ms=5)

    mod.run_ocsp_check = fake_probe

    errors = []
    threads = [
        threading.Thread(target=_run_check, args=(mod, rid_a, errors)),
        threading.Thread(target=_run_check, args=(mod, rid_b, errors)),
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=15)

    assert errors == []  # barrier cleared => both probes overlapped
    # Registry drains back to empty once both checks finish (poll, don't sample).
    assert _wait_registry_drained(mod) == {}


def test_row_is_reread_inside_lock(tmp_path):
    """A waiting check must act on the DB's latest alert columns, not its stale
    snapshot. Simulate a concurrent check having recorded 2 failures (threshold
    3): with a re-read, this failing check crosses the threshold and alerts;
    with a stale row (0 failures) it would not."""
    mod = load_app(tmp_path)
    rid = _seed(mod, "reread", alert_failures=0, alert_active=0)

    with closing(mod.raw_db()) as db:
        mod._apply_settings(db, {"alert_failure_threshold": 3})
        db.commit()

    # Snapshot captured BEFORE the (simulated) concurrent check bumped failures.
    with closing(mod.raw_db()) as db:
        stale = db.execute(
            "SELECT * FROM responders WHERE id=?", (rid,)).fetchone()

    # Concurrent check already advanced the counter to 2 in the DB.
    with closing(mod.raw_db()) as db:
        db.execute("UPDATE responders SET alert_failures=2 WHERE id=?", (rid,))
        db.commit()

    mod.run_ocsp_check = lambda *a, **k: mod.OCSPResult(
        "Error", "down", response_ms=1)

    with closing(mod.raw_db()) as db:
        mod.check_responder(db, stale)  # pass the STALE row deliberately

    after = _row(mod, rid)
    # Re-read => prev_failures=2, this failing check makes 3 == threshold =>
    # "down" alert fires. A stale (0) read would give 1 failure and no alert.
    assert after["alert_failures"] == 3
    assert bool(after["alert_active"]) is True
    assert mod._check_locks == {}
