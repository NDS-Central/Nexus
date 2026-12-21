"""
Offline tests for the integrity of the audit trail and the run ledger (second-pass review findings C16, C136,
G2, G4, G5, G7, G8, G17-G23, G46, G49). Temp SQLite DB, no server, no network.

Covers:
  - the chain is keyed (HMAC); rows sealed before the key existed still verify; a wrong key is detected
  - sealing from several threads at once gives every row one position; nothing is left unsealed
  - the outside copy is delivered at least once: a failed write is sent again, and marked only when written
  - rows that were never announced are sealed by the periodic check; rows stuck unsealed make the status
    "incomplete", not "ok"; the periodic check records itself and starts from a checkpoint
  - the run ledger: a "started" and a "final" row per run, written once; the write is safe to repeat; a run
    deleted while active leaves a row; a failed ledger write does not undo the run's result and is caught up;
    the ledger has its own chain
  - exports: JSON lines can be verified offline against their manifest; date filters mean the same thing with
    or without a zone; no database connection is held once a download ends; ledger rows of a folder whose id
    was reused are not shown to the new folder's people

Usage:  python test_audit_integrity.py        Exit code: 0 = all passed, 1 = failures.
"""
import json
import logging
import os
import sys
import tempfile
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

_TMP_DIR = tempfile.mkdtemp(prefix="nexus_test_aint_")
os.environ["DATABASE_URL"] = "sqlite:///" + (Path(_TMP_DIR) / "test_aint.db").as_posix()
os.environ["SMTP_ENABLED"] = "false"
os.environ["SMS_ENABLED"] = "false"
os.environ["LICENSE_ENFORCEMENT"] = "false"
os.environ["AUTH_REQUIRED"] = "true"
os.environ["JOB_CHANGE_APPROVAL_REQUIRED"] = "false"
os.environ["AUDIT_LOG_DIR"] = str(Path(_TMP_DIR) / "audit")
os.environ["AUDIT_EVENT_LOG"] = "false"
os.environ["AUDIT_CHAIN_KEY"] = "test-audit-chain-key-0123456789"
ADMIN_PW = "Throwaway-Test-Admin-Pw-1"
os.environ["DEFAULT_ADMIN_PASSWORD"] = ADMIN_PW

from fastapi.testclient import TestClient  # noqa: E402

from app import audit  # noqa: E402
from app.database import engine, get_db_context, init_db  # noqa: E402
from app.models import AuditLog, Customer, Job, JobRun, RunLedger, SystemState, User, utcnow  # noqa: E402
from app.security import hash_password, log_audit_event  # noqa: E402
from app.main import app  # noqa: E402

FAILS = []


def check(name, cond, detail=""):
    print(("PASS  " if cond else "FAIL  ") + name + (f"  [{detail}]" if detail and not cond else ""))
    if not cond:
        FAILS.append(name)


def login(client, username, password):
    r = client.post("/api/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def audit_count(action=None):
    with get_db_context() as db:
        q = db.query(AuditLog)
        if action:
            q = q.filter(AuditLog.action == action)
        return q.count()


def ledger(run_id, job_name="ledger-int-job"):
    """Ledger rows of one run. The job name is part of the lookup: SQLite reuses the id of a deleted run."""
    with get_db_context() as db:
        return [(r.phase, r.status, r.error_message, r.chain_index) for r in
                db.query(RunLedger).filter(RunLedger.run_id == run_id, RunLedger.job_name == job_name).order_by(RunLedger.id.asc()).all()]


# ----------------------------------------------------------------------------------------------------------
def test_keyed_chain():
    check("key: the chain key comes from AUDIT_CHAIN_KEY", audit.chain_key() == b"test-audit-chain-key-0123456789")
    with get_db_context() as db:
        log_audit_event(db, None, "KEYED_EVENT", "test", "t", "d", commit=False)
    with get_db_context() as db:
        row = db.query(AuditLog).filter(AuditLog.action == "KEYED_EVENT").first()
        keyed, row_hash, prev, index = row.chain_keyed, row.row_hash, row.prev_hash, row.chain_index
        plain = audit._row_digest(prev, index, row, keyed=False)
        with_key = audit._row_digest(prev, index, row, keyed=True)
    check("key: a newly sealed row is marked as keyed", keyed is True and index is not None)
    check("key: its hash is the HMAC, not the plain SHA-256 anyone could recompute", row_hash == with_key and row_hash != plain)

    # A row sealed before a key existed is plain SHA-256 and must still verify.
    audit._chain_key_cache["key"] = None
    with get_db_context() as db:
        log_audit_event(db, None, "UNKEYED_EVENT", "test", "t", "d", commit=False)
    audit.reset_chain_key_cache()
    with get_db_context() as db:
        old = db.query(AuditLog).filter(AuditLog.action == "UNKEYED_EVENT").first()
        check("key: a row sealed without a key is marked as such", old.chain_keyed is False and old.chain_index is not None)
    result = audit.verify_audit_chain()
    check("key: keyed and unkeyed rows verify side by side", result["status"] == "ok" and result["keyed"] is True, str(result)[:300])

    audit._chain_key_cache["key"] = b"a-different-key-entirely-000000"
    result = audit.verify_audit_chain()
    audit.reset_chain_key_cache()
    check("key: with the wrong key the keyed rows do not verify (the chain cannot be rebuilt without the key)",
          result["status"] == "broken" and any(p["kind"] == "edited" for p in result["problems"]), str(result["problems"])[:300])
    audit._chain_key_cache["key"] = None
    result = audit.verify_audit_chain()
    audit.reset_chain_key_cache()
    check("key: with no key available the check says it cannot check keyed rows, not that they are fine",
          result["status"] == "broken" and any(p["kind"] == "key" for p in result["problems"]), str(result["problems"])[:300])


def test_concurrent_sealing():
    audit.seal_audit_chain()
    before = audit_count()
    errors = []

    def worker(n):
        try:
            for i in range(8):
                with get_db_context() as db:
                    log_audit_event(db, None, "CONCURRENT_EVENT", "test", f"w{n}-{i}", None, commit=False)
        except Exception as exc:  # pragma: no cover
            errors.append(str(exc))

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    audit.seal_audit_chain()
    with get_db_context() as db:
        rows = db.query(AuditLog.chain_index).all()
        indexes = [r[0] for r in rows]
    check("concurrency: every writer committed", not errors and len(indexes) == before + 48, f"{errors[:2]} {len(indexes)}")
    check("concurrency: every row is sealed", all(i is not None for i in indexes), str(sum(1 for i in indexes if i is None)))
    check("concurrency: no position was given out twice and none was skipped", sorted(indexes) == list(range(1, len(indexes) + 1)),
          f"{len(set(indexes))} distinct of {len(indexes)}")
    check("concurrency: the chain verifies", audit.verify_audit_chain()["status"] == "ok")


def test_outside_copy():
    seen = []
    state = {"fail": True}

    class Flaky(logging.Handler):
        def emit(self, record):
            if state["fail"]:
                raise OSError("collector is down")
            seen.append(json.loads(record.getMessage()))

        def handleError(self, record):   # let the failure reach the caller, as a full disk would
            raise OSError("collector is down")

    handler = Flaky()
    audit.audit_logger.addHandler(handler)
    try:
        with get_db_context() as db:
            log_audit_event(db, None, "DELIVERY_EVENT", "test", "first", None, commit=False)
        with get_db_context() as db:
            row = db.query(AuditLog).filter(AuditLog.action == "DELIVERY_EVENT").first()
            check("delivery: the row is sealed even though the outside copy could not be written", row.chain_index is not None)
            check("delivery: a row that was not written is not marked as delivered", row.exported_at is None)
        state["fail"] = False
        audit.deliver_outside_copy()
        with get_db_context() as db:
            row = db.query(AuditLog).filter(AuditLog.action == "DELIVERY_EVENT").first()
            check("delivery: it is sent again later, then marked", row.exported_at is not None
                  and bool([s for s in seen if s.get("action") == "DELIVERY_EVENT"]), str(seen)[:200])
        line = next((s for s in seen if s.get("action") == "DELIVERY_EVENT"), {})
        check("delivery: the line is JSON only, with position, link and hash", line.get("event") == "audit" and line.get("chain_index")
              and len(line.get("row_hash") or "") == 64 and len(line.get("prev_hash") or "") == 64 and line.get("keyed") is True, str(line))
        count = len(seen)
        audit.deliver_outside_copy()
        check("delivery: a delivered row is not sent twice", len(seen) == count)
    finally:
        audit.audit_logger.removeHandler(handler)
    check("delivery: the audit logger has its own JSON file and does not pass lines to the application log",
          audit.audit_logger.propagate is False and any(s.startswith("file:") for s in audit.AUDIT_SINKS)
          and audit.audit_logger.level == logging.INFO, str(audit.AUDIT_SINKS))
    for h in audit.audit_logger.handlers:
        h.flush()
    path = audit.audit_log_file()
    text = path.read_text(encoding="utf-8") if path and path.exists() else ""
    check("delivery: the file holds one JSON object per line", bool(text) and all(json.loads(ln).get("event") for ln in text.splitlines() if ln.strip()), text[:120])


def test_scheduled_check():
    with get_db_context() as db:   # earlier tests broke the chain on purpose; start this one clean
        db.query(SystemState).filter(SystemState.key.in_(["audit_chain_reported", "audit_verify_checkpoint"])).delete(synchronize_session=False)
    # A row added without being announced (nothing marks the session): it stays unsealed until something seals it.
    with get_db_context() as db:
        db.add(AuditLog(actor="x", actor_role="system", action="UNANNOUNCED", target_type="test",
                        timestamp=utcnow() - timedelta(hours=2)))
    real_seal = audit._seal
    audit._seal = lambda chain: 0
    try:
        result = audit.verify_audit_chain()
    finally:
        audit._seal = real_seal
    check("incomplete: rows left unsealed for more than a minute make the status 'incomplete', not 'ok'",
          result["status"] == "incomplete" and result["unsealed_rows"] >= 1, str(result)[:200])

    result = audit.run_scheduled_verification()
    with get_db_context() as db:
        row = db.query(AuditLog).filter(AuditLog.action == "UNANNOUNCED").first()
        check("periodic: the periodic check seals what was left unsealed", row.chain_index is not None)
        stored = db.query(SystemState).filter(SystemState.key == "audit_verify_checkpoint").first()
        checkpoint = json.loads(stored.value) if stored else {}
    check("periodic: it passes, covers the whole chain the first time and records itself",
          result.get("status") == "ok" and result.get("scope") == "full" and audit_count("AUDIT_CHAIN_VERIFIED") >= 1, str(result)[:200])
    check("periodic: it stores a checkpoint for both chains", checkpoint.get("audit", {}).get("index") == result.get("last_index") and "ledger" in checkpoint, str(checkpoint))
    again = audit.run_scheduled_verification()
    check("periodic: the next one starts from the checkpoint", again.get("status") == "ok" and again.get("scope") == "since_last_check"
          and again.get("rows_checked", 10**9) < result.get("rows_checked", 0), f"{again.get('scope')} {again.get('rows_checked')}")

    # Changing the row a check ended on is caught by the next incremental check.
    with get_db_context() as db:
        checkpoint = json.loads(db.query(SystemState).filter(SystemState.key == "audit_verify_checkpoint").first().value)
    position = checkpoint["audit"]["index"]
    with engine.begin() as conn:
        original = conn.exec_driver_sql(f"SELECT row_hash FROM audit_logs WHERE chain_index = {position}").scalar()
        conn.exec_driver_sql(f"UPDATE audit_logs SET row_hash = '{'f' * 64}' WHERE chain_index = {position}")
    broken = audit.run_scheduled_verification()
    check("periodic: a change to the row the last check ended on is found", broken.get("status") == "broken"
          and any(p["kind"] in ("checkpoint", "link", "edited") for p in broken.get("problems", [])), str(broken.get("problems"))[:300])
    check("periodic: a break is recorded as AUDIT_CHAIN_BROKEN", audit_count("AUDIT_CHAIN_BROKEN") >= 1)
    with engine.begin() as conn:
        conn.exec_driver_sql(f"UPDATE audit_logs SET row_hash = '{original}' WHERE chain_index = {position}")
    check("periodic: (set-up) the chain is whole again", audit.verify_audit_chain()["status"] == "ok")
    check("periodic: it never raises, whatever happens inside", audit.run_scheduled_verification().get("status") in ("ok", "busy"))


def test_ledger():
    with get_db_context() as db:
        job = Job(name="ledger-int-job", script_type="python", script_content="print(1)", schedule_type="manual")
        db.add(job)
        db.flush()
        job_id = job.id
        run = JobRun(job_id=job_id, trigger_type="manual", status="queued", queued_at=utcnow(), triggered_by="tester")
        db.add(run)
        db.flush()
        run_id = run.id
    check("ledger: a queued run has no ledger row yet", ledger(run_id) == [])

    with get_db_context() as db:
        run = db.query(JobRun).filter(JobRun.id == run_id).first()
        run.status = "running"
        run.started_at = utcnow()
    rows = ledger(run_id)
    check("ledger: a run that starts gets a 'started' row", [(p, s) for p, s, _, _ in rows] == [("started", "running")], str(rows))
    check("ledger: and that row is sealed into the ledger's own chain", bool(rows) and rows[0][3] is not None, str(rows))

    with get_db_context() as db:
        run = db.query(JobRun).filter(JobRun.id == run_id).first()
        run.stdout = "progress..."          # a live-output sync: not a change of state
    check("ledger: updating a running run's output writes nothing more", len(ledger(run_id)) == 1)

    with get_db_context() as db:
        run = db.query(JobRun).filter(JobRun.id == run_id).first()
        run.status, run.finished_at, run.exit_code = "success", utcnow(), 0
    rows = ledger(run_id)
    check("ledger: a run that ends gets a 'final' row beside its 'started' row",
          [(p, s) for p, s, _, _ in rows] == [("started", "running"), ("final", "success")], str(rows))
    with get_db_context() as db:
        run = db.query(JobRun).filter(JobRun.id == run_id).first()
        final_id = run.ledger_id
        run.error_message = "edited afterwards"
        run.sla_alert_sent = True
    rows = ledger(run_id)
    check("ledger: rows are written once: a later edit of the run does not rewrite its record",
          len(rows) == 2 and rows[1][2] is None and final_id is not None, str(rows))

    # writing again is harmless (two sessions ending the same run, the catch-up running twice)
    with get_db_context() as db:
        run = db.query(JobRun).filter(JobRun.id == run_id).first()
        audit._write_ledger_rows(db.connection(), [run])
        audit._write_ledger_rows(db.connection(), [run], phase="started")
    check("ledger: repeating a write adds nothing", len(ledger(run_id)) == 2)
    dup = None
    try:
        with engine.begin() as conn:
            conn.exec_driver_sql(
                "INSERT INTO run_ledger (run_id, run_key, status, phase, recorded_at) "
                f"SELECT run_id, run_key, status, phase, recorded_at FROM run_ledger WHERE id = {final_id}")
    except Exception as exc:
        dup = exc
    check("ledger: the database itself refuses a second row for the same run and status", dup is not None)

    # a recorded outcome that later changes is a new row, not an overwrite
    with get_db_context() as db:
        run = db.query(JobRun).filter(JobRun.id == run_id).first()
        run.status = "failed"
    rows = ledger(run_id)
    check("ledger: a changed outcome is added as a new row; the earlier one stays",
          [s for _, s, _, _ in rows] == ["running", "success", "failed"], str(rows))

    # the dispatcher's claim is a bulk UPDATE: record_run_claimed writes the 'started' row for it
    with get_db_context() as db:
        run2 = JobRun(job_id=job_id, trigger_type="scheduled", status="queued", queued_at=utcnow())
        db.add(run2)
        db.flush()
        run2_id = run2.id
    with get_db_context() as db:
        db.query(JobRun).filter(JobRun.id == run2_id, JobRun.status == "queued").update(
            {"status": "running", "started_at": utcnow()}, synchronize_session=False)
        claimed = db.query(JobRun).filter(JobRun.id == run2_id).first()
        db.refresh(claimed)
        audit.record_run_claimed(db, claimed)
    check("ledger: a claimed run has its 'started' row", [(p, s) for p, s, _, _ in ledger(run2_id)] == [("started", "running")], str(ledger(run2_id)))

    # deleting the job while that run is still running leaves evidence
    with get_db_context() as db:
        db.delete(db.query(Job).filter(Job.id == job_id).first())
    rows = ledger(run2_id)
    check("ledger: a run whose record is deleted while it is running still leaves a closing row",
          [(p, s) for p, s, _, _ in rows] == [("started", "running"), ("final", "deleted")] and "deleted while" in (rows[1][2] or ""), str(rows))
    with get_db_context() as db:
        kept = db.query(RunLedger).filter(RunLedger.job_name == "ledger-int-job").count()
        nameless = db.query(RunLedger).filter(RunLedger.job_name.is_(None)).count()
    check("ledger: the rows keep the job's name after the job is gone", kept == 5 and nameless == 0, f"{kept} named, {nameless} nameless")

    # a ledger failure must not undo the run's own result
    with get_db_context() as db:
        job = Job(name="ledger-fail-job", script_type="python", script_content="print(1)", schedule_type="manual")
        db.add(job)
        db.flush()
        run3 = JobRun(job_id=job.id, trigger_type="manual", status="queued", queued_at=utcnow())
        db.add(run3)
        db.flush()
        run3_id = run3.id
    real_write = audit._write_ledger_rows

    def boom(*args, **kwargs):
        raise RuntimeError("ledger table unavailable")

    audit._write_ledger_rows = boom
    try:
        with get_db_context() as db:
            run = db.query(JobRun).filter(JobRun.id == run3_id).first()
            run.status, run.finished_at, run.exit_code = "success", utcnow(), 0
    finally:
        audit._write_ledger_rows = real_write
    with get_db_context() as db:
        run = db.query(JobRun).filter(JobRun.id == run3_id).first()
        check("ledger: when the ledger write fails the run's result is still saved", run.status == "success" and run.ledger_id is None, f"{run.status} {run.ledger_id}")
        check("ledger: the missing row is counted", audit.count_runs_without_ledger(db) >= 1)
    caught = audit.catch_up_run_ledger()
    with get_db_context() as db:
        run = db.query(JobRun).filter(JobRun.id == run3_id).first()
        check("ledger: the periodic catch-up writes the missing row", caught >= 1 and run.ledger_id is not None and audit.count_runs_without_ledger(db) == 0,
              f"{caught} {run.ledger_id}")
    check("ledger: running the catch-up again adds nothing", audit.catch_up_run_ledger() == 0 and len(ledger(run3_id, "ledger-fail-job")) == 1)

    # the ledger chain
    result = audit.verify_audit_chain()
    check("ledger: the ledger chain verifies", result["status"] == "ok" and result["ledger"]["rows_checked"] >= 6, str(result)[:300])
    with engine.begin() as conn:
        conn.exec_driver_sql(f"UPDATE run_ledger SET exit_code = 99 WHERE id = {final_id}")
    result = audit.verify_audit_chain()
    check("ledger: an edited ledger row is detected", result["status"] == "broken"
          and any(p["chain"] == "ledger" and p["kind"] == "edited" and p.get("ledger_id") == final_id for p in result["problems"]), str(result["problems"])[:300])
    with engine.begin() as conn:
        conn.exec_driver_sql(f"UPDATE run_ledger SET exit_code = 0 WHERE id = {final_id}")
    check("ledger: (set-up) the ledger chain is whole again", audit.verify_audit_chain()["status"] == "ok")
    return run_id


def test_exports_and_filters(client, admin, run_id):
    with get_db_context() as db:
        db.add(User(username="aud", password_hash=hash_password("Auditor-Pw-12345"), role="auditor", auth_provider="local"))
    auditor = login(client, "aud", "Auditor-Pw-12345")

    r = client.get("/api/auth/audit-logs?format=jsonl", headers=auditor)
    lines = r.text.splitlines(keepends=True)
    outcome = audit.verify_export_lines(lines, audit.chain_key())
    check("export: a JSON-lines export verifies offline against its own manifest", r.status_code == 200 and outcome["ok"] and outcome["rows"] > 10,
          str(outcome["problems"])[:300])
    manifest = outcome["manifest"] or {}
    check("export: the manifest names who exported, the row count, the last position and hash",
          manifest.get("generated_by") == "aud" and manifest.get("rows") == outcome["rows"]
          and manifest.get("last_chain_index") and len(manifest.get("last_row_hash") or "") == 64, str(manifest)[:300])
    tampered = [ln.replace("KEYED_EVENT", "KEYED_EVENT_X") for ln in lines]
    check("export: an altered file is detected offline", not audit.verify_export_lines(tampered, audit.chain_key())["ok"])
    check("export: a file cut short (no manifest) is detected offline", not audit.verify_export_lines(lines[:-1], audit.chain_key())["ok"])
    check("export: no database connection is held once the download has ended", engine.pool.checkedout() == 0, str(engine.pool.checkedout()))
    with get_db_context() as db:
        done = db.query(AuditLog).filter(AuditLog.action == "AUDIT_LOG_EXPORT_COMPLETED").order_by(AuditLog.id.desc()).first()
        asked = db.query(AuditLog).filter(AuditLog.action == "AUDIT_LOG_EXPORTED").order_by(AuditLog.id.desc()).first()
        check("export: the request records the filters; its end records the rows sent and the digest",
              asked is not None and '"filters"' in (asked.details or "") and done is not None
              and json.loads(done.details)["rows_written"] == outcome["rows"] and json.loads(done.details)["body_sha256"] == manifest.get("body_sha256"))

    # an export that the client abandons is recorded as such
    gen = audit.export_stream(
        model=AuditLog, columns=["id", "action"], conditions=[], fmt="csv", manifest={"export": "test"},
        on_finish=audit.record_export_finished("AUDIT_LOG_EXPORT", "audit_log", None, {}, "csv"), batch_size=5,
    )
    next(gen)
    next(gen)
    gen.close()
    check("export: a download that is cut off is recorded as aborted, with the rows sent so far", audit_count("AUDIT_LOG_EXPORT_ABORTED") == 1)
    check("export: and holds no database connection", engine.pool.checkedout() == 0)

    # date filters: a zone offset means the instant it names, on SQLite as on PostgreSQL
    with get_db_context() as db:
        db.add(AuditLog(actor="tz", actor_role="system", action="TZ_PROBE", target_type="test",
                        timestamp=datetime(2031, 6, 1, 3, 0, 0, tzinfo=timezone.utc)))
    audit.seal_audit_chain()

    def probe(start, end):
        return client.get("/api/auth/audit-logs", params={"action": "TZ_PROBE", "from": start, "to": end}, headers=auditor)

    in_utc = probe("2031-06-01T02:00:00Z", "2031-06-01T04:00:00Z")
    as_offset = probe("2031-05-31T20:00:00-06:00", "2031-05-31T22:00:00-06:00")
    wrong_window = probe("2031-06-01T02:00:00-06:00", "2031-06-01T04:00:00-06:00")
    naive = probe("2031-06-01T02:00:00", "2031-06-01T04:00:00")
    check("filters: a UTC window finds the row", in_utc.status_code == 200 and len(in_utc.json()) == 1, in_utc.text[:200])
    check("filters: the same window written with a -06:00 offset finds it too", as_offset.status_code == 200 and len(as_offset.json()) == 1, as_offset.text[:200])
    check("filters: a different instant written with the same clock time does not", wrong_window.status_code == 200 and len(wrong_window.json()) == 0, wrong_window.text[:200])
    check("filters: a time with no zone is read as UTC", naive.status_code == 200 and len(naive.json()) == 1, naive.text[:200])
    r = client.get("/api/auth/audit-logs", params={"action": "tz_probe"}, headers=auditor)
    check("filters: the action filter does not depend on letter case", len(r.json()) == 1)

    # CSV cells
    check("csv: a formula hidden behind a leading space is neutralised", audit._csv_cell(" =1+1").startswith("'"))
    check("csv: ordinary text is left alone", audit._csv_cell("ordinary") == "ordinary")

    # ledger listing and scope
    r = client.get("/api/runs/ledger?limit=1000", headers=admin)
    listed = [x for x in r.json()["items"] if x["run_id"] == run_id and x["job_name"] == "ledger-int-job"]
    check("ledger API: the 'started' row of a run that has a final row is folded away", sorted(x["phase"] for x in listed) == ["final", "final"],
          str([(x["phase"], x["status"]) for x in listed]))
    r = client.get("/api/runs/ledger?all_rows=true&limit=1000", headers=admin)
    check("ledger API: all_rows shows every row",
          len([x for x in r.json()["items"] if x["run_id"] == run_id and x["job_name"] == "ledger-int-job"]) == 3)
    r = client.get("/api/runs/ledger?format=jsonl", headers=admin)
    rows = [json.loads(ln) for ln in r.text.splitlines() if ln.strip()]
    check("ledger API: the export is keyed on the ledger's own id and carries the chain",
          r.status_code == 200 and "manifest" in rows[-1] and all("id" in x and "chain_index" in x for x in rows[:-1])
          and [x["id"] for x in rows[:-1]] == sorted(x["id"] for x in rows[:-1]), r.text[:200])

    with get_db_context() as db:
        new_folder = Customer(name="Reused Id Folder", code="REUSED")
        db.add(new_folder)
        db.flush()
        folder_id = new_folder.id
        # A ledger row left by an earlier folder that had this id (recorded before this folder existed) ...
        db.add(RunLedger(run_id=990001, run_key="990001:old", phase="final", status="success", job_name="previous-clients-job",
                         customer_id=folder_id, customer_name="Previous Client", recorded_at=utcnow() - timedelta(days=30)))
        # ... and one that really belongs to the new folder.
        db.add(RunLedger(run_id=990002, run_key="990002:new", phase="final", status="success", job_name="new-clients-job",
                         customer_id=folder_id, customer_name="Reused Id Folder", recorded_at=utcnow() + timedelta(seconds=5)))
        db.add(User(username="newclient", password_hash=hash_password("Scoped-Pw-12345"), role="viewer",
                    auth_provider="local", allowed_customer_ids=json.dumps([folder_id])))
    scoped = login(client, "newclient", "Scoped-Pw-12345")
    names = [x["job_name"] for x in client.get("/api/runs/ledger", headers=scoped).json()["items"]]
    check("ledger API: a folder-scoped person does not see runs recorded for an earlier folder that had the same id",
          names == ["new-clients-job"], str(names))
    r = client.get("/api/runs/ledger?format=csv", headers=scoped)
    check("ledger API: nor in an export", "previous-clients-job" not in r.text and "new-clients-job" in r.text)


def test_clear_keeps_evidence(client, admin):
    with get_db_context() as db:
        job = Job(name="clear-job", script_type="python", script_content="print(1)", schedule_type="manual")
        db.add(job)
        db.flush()
        job_id = job.id
        ledgered = JobRun(job_id=job_id, trigger_type="manual", status="success", queued_at=utcnow(), finished_at=utcnow())
        db.add(ledgered)
        db.flush()
        ledgered_id = ledgered.id
    # A finished run that has no ledger row (written behind the session's back, as a failed ledger write leaves it).
    with engine.begin() as conn:
        conn.exec_driver_sql(
            "INSERT INTO job_runs (job_id, trigger_type, status, sla_alert_sent) "
            f"VALUES ({job_id}, 'manual', 'failed', 0)")
        orphan_id = conn.exec_driver_sql("SELECT MAX(id) FROM job_runs").scalar()
    real_write = audit._write_ledger_rows

    def boom(*args, **kwargs):
        raise RuntimeError("ledger table unavailable")

    audit._write_ledger_rows = boom
    try:
        r = client.delete("/api/runs/clear", headers=admin)
    finally:
        audit._write_ledger_rows = real_write
    with get_db_context() as db:
        check("clear: when the ledger cannot be brought up to date, nothing is cleared",
              r.status_code == 503 and db.query(JobRun).filter(JobRun.id.in_([ledgered_id, orphan_id])).count() == 2, f"{r.status_code}")
    r = client.delete("/api/runs/clear", headers=admin)
    with get_db_context() as db:
        check("clear: every run that is cleared has its ledger row first",
              r.status_code == 204 and db.query(JobRun).filter(JobRun.id.in_([ledgered_id, orphan_id])).count() == 0
              and db.query(RunLedger).filter(RunLedger.job_name == "clear-job", RunLedger.phase == "final").count() == 2, f"{r.status_code}")


def use_seeded_admin():
    """The seeded administrator must choose a new password at first sign-in; these tests sign in as it directly."""
    with get_db_context() as db:
        db.query(User).filter(User.username == "admin").update({"must_change_password": False})


def main():
    init_db()
    use_seeded_admin()
    test_keyed_chain()
    test_concurrent_sealing()
    test_outside_copy()
    test_scheduled_check()
    run_id = test_ledger()
    with TestClient(app) as client:
        admin = login(client, "admin", ADMIN_PW)
        test_exports_and_filters(client, admin, run_id)
        test_clear_keeps_evidence(client, admin)
    print()
    if FAILS:
        print(f"{len(FAILS)} FAILED:")
        for f in FAILS:
            print("  - " + f)
        return 1
    print("ALL AUDIT INTEGRITY CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
