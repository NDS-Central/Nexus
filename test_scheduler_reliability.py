"""
Offline tests for the scheduler reliability work (code review findings F53, F45, F50).
Temp SQLite DB, no server, no network.

Covers:
  - the single-scheduler lease: first instance takes it, a second stays on standby while it is renewed, takes
    over when it is released, when it goes silent, or when its holder's process is gone; the old holder notices
  - two engines on one database: one is active, one on standby; the standby takes over when the active stops;
    /health reports the role
  - a queued run is claimed with a conditional update, so a run another scheduler already took is not started
  - a retry is a queued row with a not-before time: not started early, and still there after a restart
  - runs left 'running' by a crash become failures at the next start, with the failure alert, the retry and the
    on-failure chain applied
  - runs stopped by a clean shutdown are recorded as interrupted and get the same treatment at the next start
  - a slow watched folder does not hold up the event loop, and is not scanned again while it is still pending

Usage:  python test_scheduler_reliability.py        Exit code: 0 = all passed, 1 = failures.
"""
import asyncio
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from datetime import timedelta
from pathlib import Path

_TMP_DIR = tempfile.mkdtemp(prefix="nexus_test_sched_")
os.environ["DATABASE_URL"] = "sqlite:///" + (Path(_TMP_DIR) / "test_sched.db").as_posix()
os.environ["SMTP_ENABLED"] = "false"
os.environ["SMS_ENABLED"] = "false"
os.environ["LICENSE_ENFORCEMENT"] = "false"
os.environ["AUTH_REQUIRED"] = "false"
# A fixed admin password for the throwaway DB: otherwise init_db() generates one and overwrites the real
# .initial_admin_password.txt in the project folder.
os.environ["DEFAULT_ADMIN_PASSWORD"] = "Throwaway-Test-Admin-Pw-1"

from sqlalchemy import event, text  # noqa: E402

from app import notifications, scheduler as sched_mod  # noqa: E402
from app.config import settings  # noqa: E402
from app.database import SessionLocal, engine as db_engine, get_db_context, init_db  # noqa: E402
from app.leader import LEASE_KEY, SchedulerLease, _process_alive, machine_identity  # noqa: E402
from app.models import AuditLog, Job, JobRun, SystemState  # noqa: E402
from app.scheduler import JobSchedulerEngine, utcnow  # noqa: E402

FAILS = []
ALERTS = []


def check(name, cond, detail=""):
    print(("PASS  " if cond else "FAIL  ") + name + (f"  [{detail}]" if detail and not cond else ""))
    if not cond:
        FAILS.append(name)


async def _fake_alert(job_id, run_record_id):
    ALERTS.append((job_id, run_record_id))
    return {}


notifications.notify_job_error_async = _fake_alert


def make_job(**kw) -> int:
    defaults = dict(script_type="python", script_content="print('ok')", schedule_type="manual")
    defaults.update(kw)
    with get_db_context() as db:
        job = Job(**defaults)
        db.add(job)
        db.flush()
        return job.id


def runs_of(job_id):
    with get_db_context() as db:
        rows = db.query(JobRun).filter(JobRun.job_id == job_id).order_by(JobRun.id.asc()).all()
        return [dict(id=r.id, status=r.status, trigger=r.trigger_type, attempt=r.retry_attempt or 0,
                     error=r.error_message or "", pending=bool(r.recovery_pending), not_before=r.not_before,
                     parent=r.parent_run_id) for r in rows]


def job_status(job_id):
    with get_db_context() as db:
        return db.query(Job).filter(Job.id == job_id).first().last_status


def lease_row():
    with get_db_context() as db:
        row = db.query(SystemState).filter(SystemState.key == LEASE_KEY).first()
        return row.value if row else None


def clear_lease():
    with get_db_context() as db:
        db.query(SystemState).filter(SystemState.key == LEASE_KEY).delete()


async def wait_for(cond, timeout=15.0, step=0.1):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if cond():
            return True
        await asyncio.sleep(step)
    return cond()


def short_lease(ttl):
    lease = SchedulerLease()
    lease.ttl = ttl
    return lease


# ----------------------------------------------------------------------------------------------------------
def test_lease():
    clear_lease()
    a, b = short_lease(3), short_lease(3)
    ok, why = a.try_acquire()
    check("lease: the first instance takes it", ok and a.held, why)
    check("lease: the row names the holder", json.loads(lease_row())["instance"] == a.instance_id)
    ok, why = a.try_acquire()
    check("lease: the holder can take it again", ok, why)

    a.start_heartbeat()
    got = False
    deadline = time.monotonic() + 4.5
    while time.monotonic() < deadline:
        got, why = b.try_acquire()
        if got:
            break
        time.sleep(0.3)
    check("lease: a second instance stays on standby while the lease is renewed", not got and not b.held, why)
    check("lease: the standby is told who holds it", a.instance_id in why, why)

    a.release()
    check("lease: release clears the row", lease_row() == "")
    ok, why = b.try_acquire()
    check("lease: a released lease is taken at once", ok and "cleanly" in why, why)

    # b now holds it but never renews (a hung or dead process on another machine). c waits the lease period.
    c = short_lease(1)
    c.host = "another-host"  # so the same-machine process check does not apply
    ok, why = c.try_acquire()
    check("lease: a silent holder is not replaced before the lease period", not ok, why)
    time.sleep(1.3)
    ok, why = c.try_acquire()
    check("lease: a silent holder is replaced after the lease period", ok and "not renewed" in why, why)

    # b comes back to life and tries to renew: it must find out it is no longer the scheduler.
    b.ttl = 1
    b.start_heartbeat()
    check("lease: the old holder notices it lost the lease", b.lost.wait(5) and not b.held)
    b.reset_after_loss()
    c.release()

    # A holder on this machine whose process no longer exists is replaced without waiting.
    gone = subprocess.Popen([sys.executable, "-c", "pass"])
    gone.wait()
    check("lease: a finished process is seen as gone", _process_alive(gone.pid) is False)
    check("lease: this process is seen as alive", _process_alive(os.getpid()) is True)
    with get_db_context() as db:
        db.query(SystemState).filter(SystemState.key == LEASE_KEY).update({"value": json.dumps({
            "instance": "dead:1:x", "host": socket.gethostname(), "machine": machine_identity(), "pid": gone.pid,
            "beat": 9, "at": "earlier"})})
    d = short_lease(60)
    ok, why = d.try_acquire()
    check("lease: a crashed holder on the same machine is replaced at once", ok and "no longer running" in why, why)
    d.release()


async def test_two_engines():
    clear_lease()
    one, two = JobSchedulerEngine(), JobSchedulerEngine()
    one.start()
    check("engines: the first becomes the active scheduler", await wait_for(lambda: one.role == "active"), one.role)
    two.start()
    await asyncio.sleep(1.5)
    check("engines: the second stays on standby", two.role == "standby" and two._loop_task is None, two.role)

    # A run queued through the standby (a manual run from its console) is started by the active one only.
    job_id = make_job(name="two-engines")
    await two.enqueue_job(job_id, trigger_type="manual")
    done = await wait_for(lambda: [r["status"] for r in runs_of(job_id)] == ["success"], timeout=30)
    check("engines: a run queued on the standby is run once, by the active scheduler", done, str(runs_of(job_id)))

    from fastapi.testclient import TestClient
    from app import main as main_mod
    original = main_mod.scheduler_engine
    try:
        main_mod.scheduler_engine = two
        body = TestClient(main_mod.app).get("/health").json()
        check("engines: /health reports standby", body.get("scheduler") == "standby" and body.get("status") == "ok", str(body))
        main_mod.scheduler_engine = one
        body = TestClient(main_mod.app).get("/health").json()
        check("engines: /health reports active", body.get("scheduler") == "active", str(body))
    finally:
        main_mod.scheduler_engine = original

    await one.stop()
    check("engines: a stopped engine reports stopped", one.role == "stopped")
    check("engines: the standby takes over when the active one stops",
          await wait_for(lambda: two.role == "active", timeout=15), two.role)
    await two.stop()
    check("engines: stopping releases the lease", lease_row() == "", str(lease_row()))


async def test_atomic_claim():
    eng = JobSchedulerEngine()
    launched = []

    async def fake_run(run_id, job_id, queue_id):
        launched.append(run_id)

    eng._run_claimed_job = fake_run
    job_id = make_job(name="claim-race")
    run_id = await eng.enqueue_job(job_id, trigger_type="manual")

    # Another scheduler takes the run in the instant between this one reading the queue and claiming the run.
    stolen = []

    def steal(conn, cursor, statement, parameters, context, executemany):
        if not stolen and statement.lstrip().upper().startswith("UPDATE JOB_RUNS"):
            stolen.append(True)
            other = SessionLocal()
            try:
                other.execute(text("UPDATE job_runs SET status='running' WHERE id=:i"), {"i": run_id})
                other.commit()
            finally:
                other.close()

    event.listen(db_engine, "before_cursor_execute", steal)
    try:
        await eng._dispatch_queued_runs()
        await asyncio.sleep(0.1)
    finally:
        event.remove(db_engine, "before_cursor_execute", steal)
    check("claim: the race was actually exercised", bool(stolen))
    check("claim: a run another scheduler already took is not started", launched == [], str(launched))
    check("claim: no slot is held for the run that was lost", job_id not in eng._running_jobs)

    job2 = make_job(name="claim-normal")
    run2 = await eng.enqueue_job(job2, trigger_type="manual")
    await eng._dispatch_queued_runs()
    await asyncio.sleep(0.1)
    check("claim: an untouched queued run is claimed and started", launched == [run2] and runs_of(job2)[0]["status"] == "running",
          f"{launched} {runs_of(job2)}")
    with get_db_context() as db:
        db.query(JobRun).filter(JobRun.id.in_([run_id, run2])).update({"status": "cancelled"}, synchronize_session=False)


async def drive(engine, job_id, seconds):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        await engine._dispatch_queued_runs()
        await asyncio.sleep(0.2)


async def test_durable_retry():
    eng = JobSchedulerEngine()
    job_id = make_job(name="retry-row", script_content="import sys\nsys.exit(2)", max_retries=1, retry_delay_seconds=4)
    await eng.enqueue_job(job_id, trigger_type="scheduled")
    started = time.monotonic()
    while time.monotonic() - started < 20:
        await eng._dispatch_queued_runs()
        await asyncio.sleep(0.2)
        rows = runs_of(job_id)
        if len(rows) == 2:
            break
    rows = runs_of(job_id)
    check("retry: the retry is stored as a queued run", len(rows) == 2 and rows[1]["status"] == "queued"
          and rows[1]["trigger"] == "retry" and rows[1]["attempt"] == 1, str(rows))
    check("retry: it carries the time before which it may not start", len(rows) == 2 and rows[1]["not_before"] is not None)
    check("retry: it points back at the run that failed", len(rows) == 2 and rows[1]["parent"] == rows[0]["id"], str(rows))
    check("retry: nothing is left waiting in memory", not eng._retry_tasks)
    await drive(eng, job_id, 1.0)
    check("retry: it is not started before its delay has passed", runs_of(job_id)[1]["status"] == "queued", str(runs_of(job_id)))

    # The server restarts during the delay: a new engine, with no memory of the first, still runs the retry.
    restarted = JobSchedulerEngine()
    ok = False
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        await restarted._dispatch_queued_runs()
        await asyncio.sleep(0.2)
        rows = runs_of(job_id)
        if rows[1]["status"] == "failed" and not restarted._job_tasks:
            ok = True
            break
    check("retry: a retry that was waiting survives a restart and runs", ok, str(runs_of(job_id)))
    check("retry: no further retry once the attempts are used up", len(runs_of(job_id)) == 2, str(runs_of(job_id)))
    check("retry: the alert goes out once, after the last attempt", [a for a in ALERTS if a[0] == job_id] == [(job_id, rows[1]["id"])],
          str(ALERTS))


async def test_crash_recovery():
    ALERTS.clear()
    downstream = make_job(name="on-failure-target")
    no_retry = make_job(name="crashed-no-retry", max_retries=0, on_failure_job_ids=json.dumps([downstream]))
    with_retry = make_job(name="crashed-with-retry", max_retries=2, retry_delay_seconds=30,
                          on_failure_job_ids=json.dumps([downstream]))
    with get_db_context() as db:
        for jid in (no_retry, with_retry):
            db.add(JobRun(job_id=jid, trigger_type="scheduled", status="running", queued_at=utcnow(), started_at=utcnow(),
                          stdout="partial output", retry_attempt=0))
            db.query(Job).filter(Job.id == jid).update({"last_status": "running"})

    eng = JobSchedulerEngine()
    count = await eng._recover_interrupted_runs()
    check("crash: both interrupted runs are found", count == 2, str(count))

    rows = runs_of(no_retry)
    check("crash: the run is recorded as failed with the reason", rows[0]["status"] == "failed" and "Interrupted" in rows[0]["error"], str(rows))
    with get_db_context() as db:
        kept = db.query(JobRun).filter(JobRun.id == rows[0]["id"]).first()
        check("crash: output captured before the stop is kept", kept.stdout == "partial output" and kept.finished_at is not None)
    check("crash: the job's status says failed, not running", job_status(no_retry) == "failed", str(job_status(no_retry)))
    check("crash: the failure alert is sent", (no_retry, rows[0]["id"]) in ALERTS, str(ALERTS))
    ds = runs_of(downstream)
    check("crash: the on-failure job is queued", len(ds) == 1 and ds[0]["trigger"] == "dependency_failure" and ds[0]["parent"] == rows[0]["id"], str(ds))
    check("crash: no retry when the job allows none", len(rows) == 1, str(rows))

    rows = runs_of(with_retry)
    check("crash: a job with retries left gets a retry", len(rows) == 2 and rows[1]["status"] == "queued" and rows[1]["trigger"] == "retry"
          and rows[1]["attempt"] == 1 and rows[1]["not_before"] is not None, str(rows))
    check("crash: no alert yet while a retry is pending", not [a for a in ALERTS if a[0] == with_retry], str(ALERTS))
    check("crash: the on-failure job waits for the retries to run out", len(runs_of(downstream)) == 1, str(runs_of(downstream)))

    ALERTS.clear()
    check("crash: running recovery again does nothing", await eng._recover_interrupted_runs() == 0 and not ALERTS)
    with get_db_context() as db:
        db.query(JobRun).filter(JobRun.status == "queued").update({"status": "cancelled"}, synchronize_session=False)


async def test_shutdown_interrupt():
    ALERTS.clear()
    clear_lease()
    marker = Path(_TMP_DIR) / "long_started.txt"
    job_id = make_job(name="long-runner", timeout_seconds=300, max_retries=1, retry_delay_seconds=3600, script_content=(
        f"import time\nopen(r'{marker}', 'w').write('x')\nprint('working', flush=True)\ntime.sleep(120)\n"))
    eng = JobSchedulerEngine()
    eng.start()
    await wait_for(lambda: eng.role == "active")
    await eng.enqueue_job(job_id, trigger_type="scheduled")
    check("shutdown: the job is running", await wait_for(lambda: marker.exists(), timeout=40), str(runs_of(job_id)))
    t0 = time.monotonic()
    await eng.stop()
    took = time.monotonic() - t0

    rows = runs_of(job_id)
    check("shutdown: stopping does not wait for the job to finish", took < 40, f"{took:.1f}s")
    check("shutdown: the run is recorded as failed, not cancelled", rows[0]["status"] == "failed", str(rows))
    check("shutdown: the record says it was interrupted", "Interrupted" in rows[0]["error"], rows[0]["error"])
    check("shutdown: it is flagged for follow-up at the next start", rows[0]["pending"] is True)
    check("shutdown: no retry or alert is attempted while shutting down", len(rows) == 1 and not ALERTS, f"{rows} {ALERTS}")
    check("shutdown: the job's status says failed", job_status(job_id) == "failed", str(job_status(job_id)))

    restarted = JobSchedulerEngine()
    count = await restarted._recover_interrupted_runs()
    rows = runs_of(job_id)
    check("shutdown: the next start picks the interrupted run up", count == 1 and rows[0]["pending"] is False, f"{count} {rows}")
    check("shutdown: the retry the job is entitled to is queued", len(rows) == 2 and rows[1]["status"] == "queued" and rows[1]["attempt"] == 1,
          str(rows))
    with get_db_context() as db:
        db.query(JobRun).filter(JobRun.status == "queued").update({"status": "cancelled"}, synchronize_session=False)

    # An operator's Stop is still a cancellation, not a failure.
    marker.unlink()
    job2 = make_job(name="operator-stop", timeout_seconds=300, max_retries=1, script_content=(
        f"import time\nopen(r'{marker}', 'w').write('x')\ntime.sleep(120)\n"))
    eng2 = JobSchedulerEngine()
    run2 = await eng2.enqueue_job(job2, trigger_type="manual")
    await eng2._dispatch_queued_runs()
    await wait_for(lambda: marker.exists(), timeout=40)
    await eng2.cancel_run(run2, actor="tester")
    await wait_for(lambda: not eng2._job_tasks, timeout=40)
    rows = runs_of(job2)
    check("shutdown: an operator's Stop is still recorded as cancelled, with no retry",
          len(rows) == 1 and rows[0]["status"] == "cancelled" and rows[0]["pending"] is False, str(rows))


async def test_file_trigger_memory():
    """Files are remembered in their own table, must stop changing first, and are worked through in batches."""
    from app.models import ProcessedFile
    watch = Path(_TMP_DIR) / "incoming_settle"
    watch.mkdir()
    job_id = make_job(name="settle-watcher", schedule_type="file_watch", watch_folder=str(watch), watch_pattern="*.dat")
    eng = JobSchedulerEngine()

    # 1. A file is not complete just because it was unchanged for an instant.
    settings.FILE_WATCH_SETTLE_SECONDS = 2
    target = watch / "upload.dat"
    target.write_text("part 1")
    await eng._check_file_triggers()
    check("settle: a file that has only just appeared does not start a run", len(runs_of(job_id)) == 0, str(runs_of(job_id)))
    await asyncio.sleep(1.2)
    target.write_text("part 1 and part 2")          # the upload carries on
    await eng._check_file_triggers()
    await asyncio.sleep(1.2)
    await eng._check_file_triggers()
    check("settle: a file that is still changing keeps waiting", len(runs_of(job_id)) == 0, str(runs_of(job_id)))
    await asyncio.sleep(2.1)
    await eng._check_file_triggers()
    check("settle: once it has stopped changing for the settle time it starts one run", len(runs_of(job_id)) == 1, str(runs_of(job_id)))
    (watch / "still-arriving.dat.part").write_text("x")
    settings.FILE_WATCH_SETTLE_SECONDS = 0
    await eng._check_file_triggers()
    check("settle: a file with a 'still arriving' name (.part, .tmp) is left alone", len(runs_of(job_id)) == 1)

    # 2. The memory of a handled file survives a restart AND the pruning of its run log.
    with get_db_context() as db:
        remembered = db.query(ProcessedFile).filter(ProcessedFile.job_id == job_id).count()
        db.query(JobRun).filter(JobRun.job_id == job_id).delete(synchronize_session=False)   # retention removed the run
    fresh = JobSchedulerEngine()                                                             # a restart
    await fresh._check_file_triggers()
    check("memory: handled files are recorded in their own table", remembered == 1)
    check("memory: after a restart a handled file is not run again, even though its run log was pruned",
          len(runs_of(job_id)) == 0, str(runs_of(job_id)))
    target.write_text("a new delivery under the same name")
    os.utime(target, (time.time() + 5, time.time() + 5))
    await fresh._check_file_triggers()
    check("memory: the same name with new content does start a run", len(runs_of(job_id)) == 1, str(runs_of(job_id)))
    target.unlink()
    fresh._watch_cleanup_at.clear()
    await fresh._check_file_triggers()
    with get_db_context() as db:
        left = db.query(ProcessedFile).filter(ProcessedFile.job_id == job_id).count()
    check("memory: a file that has left the folder is forgotten (the table does not grow for ever)", left == 0, str(left))

    # 3. A large drop is worked through in batches instead of never triggering.
    bulk = Path(_TMP_DIR) / "incoming_bulk"
    bulk.mkdir()
    bulk_job = make_job(name="bulk-watcher", schedule_type="file_watch", watch_folder=str(bulk), watch_pattern="*.csv")
    for i in range(130):
        (bulk / f"statement_{i:03d}.csv").write_text("x")
    settings.FILE_WATCH_BATCH_SIZE = 50
    t0 = time.monotonic()
    await fresh._check_file_triggers()
    first_pass = len(runs_of(bulk_job))
    await fresh._check_file_triggers()
    await fresh._check_file_triggers()
    took = time.monotonic() - t0
    check("bulk: 130 files arriving at once are triggered, a batch per pass", first_pass == 50 and len(runs_of(bulk_job)) == 130,
          f"first pass {first_pass}, total {len(runs_of(bulk_job))}")
    check("bulk: it does not take a quarter second per file any more", took < 20, f"{took:.1f}s")
    settings.FILE_WATCH_BATCH_SIZE = 200

    # 4. The scheduler will not watch (and so will never move or delete files in) its own folders.
    from app.config import PROJECT_DIR
    own = make_job(name="own-folder-watcher", schedule_type="file_watch", watch_folder=str(PROJECT_DIR), watch_pattern="*.*",
                   watch_action="delete")
    await fresh._check_file_triggers()
    check("paths: the install folder is refused as a watch folder", len(runs_of(own)) == 0 and (PROJECT_DIR / "run.py").exists())
    with get_db_context() as db:
        refused = db.query(AuditLog).filter(AuditLog.action == "WATCH_FOLDER_REFUSED").count()
    check("paths: the refusal is in the audit trail", refused >= 1)
    with get_db_context() as db:
        for jid in (job_id, bulk_job, own):
            db.query(Job).filter(Job.id == jid).update({"is_enabled": False})


async def test_folder_scans():
    watch = Path(_TMP_DIR) / "incoming"
    watch.mkdir()
    job_id = make_job(name="watcher", schedule_type="file_watch", watch_folder=str(watch), watch_pattern="*.csv")
    eng = JobSchedulerEngine()
    settings.FILE_WATCH_SETTLE_SECONDS = 0   # the settle time has its own test (test_file_trigger_memory)

    (watch / "a.csv").write_text("1")
    (watch / "ignored.txt").write_text("1")
    await eng._check_file_triggers()
    rows = runs_of(job_id)
    with get_db_context() as db:
        files = [r.triggered_file for r in db.query(JobRun).filter(JobRun.job_id == job_id).all()]
    check("folders: a matching file still triggers the job", len(rows) == 1 and rows[0]["trigger"] == "file_watch"
          and files[0].endswith("a.csv"), f"{rows} {files}")
    await eng._check_file_triggers()
    check("folders: the same file is not triggered twice", len(runs_of(job_id)) == 1)

    # A folder that takes a long time to answer (an unreachable share) must not freeze everything else.
    real_scan = sched_mod.scan_watch_folder
    calls = []

    def slow_scan(folder, pattern):
        calls.append(folder)
        time.sleep(1.5)
        return real_scan(folder, pattern)

    worst_gap = 0.0
    ticking = True

    async def ticker():
        nonlocal worst_gap
        last = time.monotonic()
        while ticking:
            await asyncio.sleep(0.02)
            now = time.monotonic()
            worst_gap = max(worst_gap, now - last)
            last = now

    sched_mod.scan_watch_folder = slow_scan
    tick_task = asyncio.create_task(ticker())
    try:
        (watch / "b.csv").write_text("2")
        await eng._check_file_triggers()
        check("folders: a slow folder does not hold up the event loop", worst_gap < 0.6, f"worst pause {worst_gap:.2f}s")
        check("folders: the slow folder's file is still picked up", len(runs_of(job_id)) == 2, str(runs_of(job_id)))

        # With a short time limit the scheduler stops waiting, and does not pile up more scans of that folder.
        calls.clear()
        sched_mod.FOLDER_SCAN_TIMEOUT_SECONDS = 0.3
        t0 = time.monotonic()
        await eng._check_file_triggers()
        gave_up_after = time.monotonic() - t0
        await eng._check_file_triggers()
        check("folders: the scheduler stops waiting for a folder that does not answer", gave_up_after < 1.2, f"{gave_up_after:.2f}s")
        check("folders: a folder still being looked at is not scanned again", len(calls) == 1, str(calls))
        await asyncio.sleep(1.6)
        check("folders: it is scanned again once the earlier look has finished", not eng._scans_in_flight)
    finally:
        ticking = False
        await tick_task
        sched_mod.scan_watch_folder = real_scan
        sched_mod.FOLDER_SCAN_TIMEOUT_SECONDS = 30


async def main_async():
    await test_two_engines()
    await test_atomic_claim()
    await test_durable_retry()
    await test_crash_recovery()
    await test_shutdown_interrupt()
    await test_folder_scans()
    await test_file_trigger_memory()


def main():
    init_db()
    test_lease()
    asyncio.run(main_async())
    print()
    if FAILS:
        print(f"{len(FAILS)} FAILED:")
        for f in FAILS:
            print("  - " + f)
        return 1
    print("ALL SCHEDULER RELIABILITY CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
