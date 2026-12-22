"""
Offline tests for the upgrade path and the platform rules added in release 2.5.0.
Temp SQLite DB, no server, no network.

Covers:
  - upgrade: a database from an older release (columns and a table missing, no schema level recorded) is
    brought up to date at start, existing jobs get version 1, and the engine then runs a job on it
  - a database a NEWER release has changed is refused; foreign keys are enforced on SQLite
  - schedule time zone: daily and cron times follow SCHEDULER_TIMEZONE, through both daylight-saving changes;
    an unknown zone name is an error; an interval schedule does not drift
  - a stop is a conditional update: queued, stale, finished, and a run another instance owns
  - a result is only written by the instance that owns the run
  - the dispatcher holds waiting runs of a paused job, folder or queue, follows a renamed queue by id, and a
    'skip' blackout window applies to retries and chained runs, not to a run a person starts
  - vault secrets: refused in a job's arguments, handed over in the environment, recorded on the run and in
    the audit trail; the run carries the job version and the hash of the script that ran
  - the request guard: Host names, who is believed about the client address, proxy-only mode, /health
  - /health: the fields scripts rely on, and 503 when something failed at start
  - alert text and recipients
  - files the server creates for itself fall back to the data folder when the install folder is read-only

Usage:  python test_upgrade_and_platform.py        Exit code: 0 = all passed, 1 = failures.
"""
import asyncio
import json
import os
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

_TMP_DIR = tempfile.mkdtemp(prefix="nexus_test_upgrade_")
os.environ["DATABASE_URL"] = "sqlite:///" + (Path(_TMP_DIR) / "test_upgrade.db").as_posix()
os.environ["SMTP_ENABLED"] = "false"
os.environ["SMS_ENABLED"] = "false"
os.environ["LICENSE_ENFORCEMENT"] = "false"
os.environ["AUTH_REQUIRED"] = "false"
os.environ["APP_ENV"] = "development"
os.environ["TEMP_DIR"] = str(Path(_TMP_DIR) / "jobtemp")
# A fixed admin password for the throwaway DB: otherwise init_db() generates one and writes a password file
# into the project folder.
os.environ["DEFAULT_ADMIN_PASSWORD"] = "Throwaway-Test-Admin-Pw-1"
os.environ["NEXUS_STATE_DIR"] = str(Path(_TMP_DIR) / "state")
for _name in ("SCHEDULER_TIMEZONE", "TRUSTED_PROXY_IPS", "ALLOWED_HOSTS", "TLS_TERMINATED_BY_PROXY", "JOB_RUN_AS_REQUIRED",
              "JOB_SCRIPT_ROOTS", "JOB_ALLOW_SECRETS_IN_ARGUMENTS", "ALERT_ALLOWED_DOMAINS"):
    os.environ.pop(_name, None)

from sqlalchemy import text  # noqa: E402
from sqlalchemy.exc import IntegrityError  # noqa: E402

from app import config as config_mod, database, notifications, scheduler as sched_mod  # noqa: E402
from app.config import settings  # noqa: E402
from app.database import engine as db_engine, get_db_context, init_db  # noqa: E402
from app.executor import ExecutionResult  # noqa: E402
from app.models import AuditLog, BatchQueue, Credential, Customer, Job, JobRun, MaintenanceWindow, SystemState  # noqa: E402
from app.scheduler import JobSchedulerEngine, advance_job_schedule, calculate_next_run, utcnow  # noqa: E402
from app.security import credential_context, vault_crypto  # noqa: E402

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


def run_row(run_id):
    with get_db_context() as db:
        r = db.query(JobRun).filter(JobRun.id == run_id).first()
        if r is None:
            return None
        return dict(id=r.id, status=r.status, error=r.error_message or "", owner=r.owner_instance, stdout=r.stdout or "",
                    cancel_at=r.cancel_requested_at, cancel_by=r.cancel_requested_by, job_version=r.job_version,
                    script_sha256=r.script_sha256, credentials_used=r.credentials_used, queue_id=r.queue_id,
                    queue_name=r.queue_name, trigger=r.trigger_type)


def runs_of(job_id):
    with get_db_context() as db:
        return [r.id for r in db.query(JobRun).filter(JobRun.job_id == job_id).order_by(JobRun.id.asc()).all()]


async def run_until(engine, run_id, statuses=("success", "failed", "cancelled", "skipped", "timeout"), seconds=40.0):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        await engine._dispatch_queued_runs()
        await asyncio.sleep(0.2)
        row = run_row(run_id)
        if row and row["status"] in statuses and not engine._job_tasks:
            return row
    return run_row(run_id)


async def drive(engine, seconds):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        await engine._dispatch_queued_runs()
        await asyncio.sleep(0.2)


def columns_of(table):
    with db_engine.connect() as conn:
        return {row[1] for row in conn.execute(text(f"PRAGMA table_info({table})"))}


def tables():
    with db_engine.connect() as conn:
        return {row[0] for row in conn.execute(text("SELECT name FROM sqlite_master WHERE type='table'"))}


def utc(*args):
    return datetime(*args, tzinfo=timezone.utc)


# ----------------------------------------------------------------------------------------------------------
async def test_upgrade_from_older_database():
    job_id = make_job(name="existed-before-upgrade")
    # Make the database look like one from an older release: the columns and the table this release added
    # are not there, and no schema level was ever recorded.
    with db_engine.begin() as conn:
        conn.execute(text("ALTER TABLE jobs DROP COLUMN version"))
        conn.execute(text("ALTER TABLE job_runs DROP COLUMN script_sha256"))
        conn.execute(text("ALTER TABLE job_runs DROP COLUMN credentials_used"))
        conn.execute(text("DROP TABLE processed_files"))
        conn.execute(text("DELETE FROM system_state WHERE key IN ('schema_version', 'app_version')"))
    check("upgrade: the test database really is missing what this release added",
          "version" not in columns_of("jobs") and "script_sha256" not in columns_of("job_runs") and "processed_files" not in tables())

    init_db()
    check("upgrade: the missing job column is added at start", "version" in columns_of("jobs"))
    check("upgrade: the missing run columns are added at start", {"script_sha256", "credentials_used"} <= columns_of("job_runs"))
    check("upgrade: the missing table is created at start", "processed_files" in tables())
    with get_db_context() as db:
        job = db.query(Job).filter(Job.id == job_id).first()
        check("upgrade: a job that existed before gets version 1, not an empty version", job.version == 1, str(job.version))
        level = db.query(SystemState).filter(SystemState.key == "schema_version").first()
        check("upgrade: the schema level of this release is recorded", level is not None and level.value == str(database.SCHEMA_VERSION))
    check("upgrade: nothing was reported as failed while the database was prepared", not database.startup_problems, str(database.startup_problems))

    # The reason this matters: on the un-upgraded column set every scheduler pass failed and no job ran.
    eng = JobSchedulerEngine()
    await asyncio.to_thread(eng._due_jobs_pass, utcnow())
    run_id = await eng.enqueue_job(job_id, trigger_type="manual", triggered_by="tester")
    row = await run_until(eng, run_id)
    check("upgrade: the engine runs a job on the upgraded database", row and row["status"] == "success", str(row))
    with get_db_context() as db:
        job = db.query(Job).filter(Job.id == job_id).first()
        job.description = "edited after the upgrade"
    with get_db_context() as db:
        check("upgrade: a job that existed before can be edited", db.query(Job).filter(Job.id == job_id).first().description == "edited after the upgrade")


def test_old_table_gets_autoincrement_and_new_columns():
    """A table from before AUTOINCREMENT that also lacks a NOT NULL column is brought up in the right order."""
    import re
    with db_engine.begin() as conn:
        conn.execute(text("PRAGMA foreign_keys=OFF"))
        conn.execute(text("INSERT INTO batch_queues (name, max_concurrency, is_paused, created_at) VALUES ('old-queue', 2, 0, CURRENT_TIMESTAMP)"))
        sql = conn.execute(text("SELECT sql FROM sqlite_master WHERE type='table' AND name='batch_queues'")).scalar()
        old_sql = re.sub(r"\s+AUTOINCREMENT", "", sql)
        old_sql = re.sub(r"\n?\s*is_paused[^,\n]*,", "", old_sql, count=1).replace("batch_queues", "batch_queues_old", 1)
        conn.execute(text(old_sql))
        conn.execute(text("INSERT INTO batch_queues_old (id, name, max_concurrency, created_at) SELECT id, name, max_concurrency, created_at FROM batch_queues"))
        conn.execute(text("DROP TABLE batch_queues"))
        conn.execute(text("ALTER TABLE batch_queues_old RENAME TO batch_queues"))
        conn.execute(text("PRAGMA foreign_keys=ON"))
    check("migration order: the test table is old (no AUTOINCREMENT, no is_paused)",
          "is_paused" not in columns_of("batch_queues"))
    init_db()
    with db_engine.connect() as conn:
        sql = conn.execute(text("SELECT sql FROM sqlite_master WHERE type='table' AND name='batch_queues'")).scalar()
        names = [r[0] for r in conn.execute(text("SELECT name FROM batch_queues")).fetchall()]
    check("migration order: the missing column is added and the table is still rebuilt with AUTOINCREMENT",
          "is_paused" in columns_of("batch_queues") and "AUTOINCREMENT" in sql.upper(), sql[:200])
    check("migration order: its rows survive", "old-queue" in names, str(names))


def test_schema_level_and_foreign_keys():
    with get_db_context() as db:
        db.query(SystemState).filter(SystemState.key == "schema_version").update({"value": str(database.SCHEMA_VERSION + 5)})
    refused = ""
    try:
        database._check_and_record_schema_version()
    except RuntimeError as exc:
        refused = str(exc)
    check("schema: a database a newer release has changed is refused, with a reason", "newer release" in refused, refused)
    with get_db_context() as db:
        db.query(SystemState).filter(SystemState.key == "schema_version").update({"value": str(database.SCHEMA_VERSION)})
    database._check_and_record_schema_version()

    with db_engine.connect() as conn:
        check("database: SQLite enforces foreign keys", conn.execute(text("PRAGMA foreign_keys")).scalar() == 1)
    raised = False
    try:
        with get_db_context() as db:
            db.add(JobRun(job_id=987654321, status="queued", trigger_type="manual"))
            db.flush()
    except IntegrityError:
        raised = True
    check("database: a run that points at a job that does not exist cannot be stored", raised)


def test_time_zone():
    settings.SCHEDULER_TIMEZONE = "America/Chicago"
    try:
        # Summer: Chicago is UTC-5. Winter: UTC-6.
        check("zone: a daily 02:00 job runs at 02:00 Chicago time in summer",
              calculate_next_run("daily", "02:00", from_time=utc(2026, 7, 1, 0, 0)) == utc(2026, 7, 1, 7, 0),
              str(calculate_next_run("daily", "02:00", from_time=utc(2026, 7, 1, 0, 0))))
        check("zone: and at 02:00 Chicago time in winter",
              calculate_next_run("daily", "02:00", from_time=utc(2026, 1, 15, 0, 0)) == utc(2026, 1, 15, 8, 0),
              str(calculate_next_run("daily", "02:00", from_time=utc(2026, 1, 15, 0, 0))))
        check("zone: a cron time is read in the same zone",
              calculate_next_run("cron", "30 8 * * *", from_time=utc(2026, 7, 1, 0, 0)) == utc(2026, 7, 1, 13, 30),
              str(calculate_next_run("cron", "30 8 * * *", from_time=utc(2026, 7, 1, 0, 0))))

        # Clocks go back on 2026-11-01: 01:30 happens twice (06:30 UTC and 07:30 UTC).
        first = calculate_next_run("cron", "30 1 * * *", from_time=utc(2026, 11, 1, 5, 0))
        again = calculate_next_run("cron", "30 1 * * *", from_time=first)
        check("zone: when clocks go back, a job at a fixed hour runs at the first 01:30", first == utc(2026, 11, 1, 6, 30), str(first))
        check("zone: and not a second time in the repeated hour", again == utc(2026, 11, 2, 7, 30), str(again))
        d_first = calculate_next_run("daily", "01:30", from_time=utc(2026, 11, 1, 5, 0))
        d_again = calculate_next_run("daily", "01:30", from_time=d_first)
        check("zone: the same for a daily schedule", d_first == utc(2026, 11, 1, 6, 30) and d_again == utc(2026, 11, 2, 7, 30),
              f"{d_first} {d_again}")
        hourly = calculate_next_run("cron", "30 * * * *", from_time=utc(2026, 11, 1, 6, 30))
        check("zone: an hourly job still runs in both of the repeated hours", hourly == utc(2026, 11, 1, 7, 30), str(hourly))

        # Clocks go forward on 2026-03-08: 02:30 does not exist that day.
        spring = calculate_next_run("daily", "02:30", from_time=utc(2026, 3, 8, 6, 0))
        check("zone: when clocks go forward, a job in the missing hour still runs that day",
              spring is not None and utc(2026, 3, 8, 6, 0) < spring <= utc(2026, 3, 8, 10, 0), str(spring))
        after = calculate_next_run("daily", "02:30", from_time=spring)
        check("zone: and is back at 02:30 the next day", after == utc(2026, 3, 9, 7, 30), str(after))

        settings.SCHEDULER_TIMEZONE = "Not/AZone"
        problem = ""
        try:
            calculate_next_run("daily", "02:00", from_time=utc(2026, 7, 1, 0, 0))
        except RuntimeError as exc:
            problem = str(exc)
        check("zone: a zone name the server does not know is an error, not a silent fall back", "SCHEDULER_TIMEZONE" in problem, problem)
    finally:
        settings.SCHEDULER_TIMEZONE = ""
        sched_mod.schedule_zone()

    job_id = make_job(name="every-15", schedule_type="interval", schedule_value="15m")
    due = utc(2026, 6, 1, 12, 0)
    with get_db_context() as db:
        job = db.query(Job).filter(Job.id == job_id).first()
        nxt = advance_job_schedule(db, job, due, due + timedelta(seconds=7))
        check("interval: the next run is counted from when the run was due, not from when it was noticed",
              nxt == due + timedelta(minutes=15), str(nxt))
        late = advance_job_schedule(db, job, due, due + timedelta(minutes=31))
        check("interval: after an outage the schedule stays on its original clock times", late == due + timedelta(minutes=45), str(late))
        job.is_enabled = False


async def test_stop_rules():
    eng = JobSchedulerEngine()
    job_id = make_job(name="stop-rules")

    queued = await eng.enqueue_job(job_id, trigger_type="manual")
    res = await eng.cancel_run(queued, actor="tester")
    check("stop: a waiting run is cancelled", res.get("ok") and run_row(queued)["status"] == "cancelled", str(res))
    res = await eng.cancel_run(queued, actor="tester")
    check("stop: a finished run is left as it is", not res.get("ok") and res.get("reason") == "already_finished", str(res))
    check("stop: a run that does not exist is reported as such", (await eng.cancel_run(987654, actor="tester")).get("reason") == "not_found")

    def running_row(owner):
        with get_db_context() as db:
            r = JobRun(job_id=job_id, status="running", trigger_type="scheduled", started_at=utcnow(), owner_instance=owner)
            db.add(r)
            db.flush()
            return r.id

    # This process serves the console only; another instance runs the job.
    standby = JobSchedulerEngine()
    standby._is_leader = False
    lock_before = settings.SCHEDULER_SINGLE_INSTANCE_LOCK
    settings.SCHEDULER_SINGLE_INSTANCE_LOCK = True
    try:
        foreign = running_row("another-instance")
        res = await standby.cancel_run(foreign, actor="operator-1")
        row = run_row(foreign)
        check("stop: a run another instance is running is NOT recorded as cancelled by this one",
              res.get("status") == "stop_requested" and row["status"] == "running", f"{res} {row}")
        check("stop: the request is left on the run for the instance that owns it",
              row["cancel_at"] is not None and row["cancel_by"] == "operator-1", str(row))
    finally:
        settings.SCHEDULER_SINGLE_INSTANCE_LOCK = lock_before

    # The active scheduler has no process for a run still marked running: the record is closed.
    eng._is_leader = True
    stale = running_row(eng.instance_id)
    res = await eng.cancel_run(stale, actor="tester")
    check("stop: a run with no process on the active scheduler is closed as cancelled",
          res.get("ok") and run_row(stale)["status"] == "cancelled", str(res))

    # A stop asked for elsewhere while the run was still waiting is honoured by the dispatcher.
    waiting = await eng.enqueue_job(job_id, trigger_type="manual")
    with get_db_context() as db:
        db.query(JobRun).filter(JobRun.id == waiting).update({"cancel_requested_at": utcnow(), "cancel_requested_by": "operator-2"})
    await drive(eng, 1.0)
    check("stop: a waiting run with a stop request is cancelled instead of started", run_row(waiting)["status"] == "cancelled", str(run_row(waiting)))
    with get_db_context() as db:
        db.query(JobRun).filter(JobRun.id == foreign).update({"status": "failed", "finished_at": utcnow()})


def test_result_fencing():
    eng = JobSchedulerEngine()
    job_id = make_job(name="fencing")

    def make_running(owner):
        with get_db_context() as db:
            r = JobRun(job_id=job_id, status="running", trigger_type="scheduled", started_at=utcnow(), owner_instance=owner)
            db.add(r)
            db.flush()
            return r.id

    def result(status="success"):
        res = ExecutionResult()
        res.status = status
        res.exit_code = 0
        res.stdout = "written by the late instance"
        res.started_at = utcnow()
        res.finished_at = utcnow()
        res.duration_seconds = 1.0
        return res

    taken_over = make_running("the-instance-that-took-over")
    saved = eng._save_result(taken_over, job_id, result(), interrupted=False, follow_up=False)
    row = run_row(taken_over)
    check("fencing: an instance that no longer owns a run does not write its result",
          saved is None and row["status"] == "running" and row["stdout"] == "", f"{saved} {row}")

    closed = make_running(eng.instance_id)
    with get_db_context() as db:
        db.query(JobRun).filter(JobRun.id == closed).update({"status": "cancelled"})
    saved = eng._save_result(closed, job_id, result(), interrupted=False, follow_up=False)
    check("fencing: a result is not written over a run that was closed in the meantime",
          saved is None and run_row(closed)["status"] == "cancelled", str(run_row(closed)))

    mine = make_running(eng.instance_id)
    saved = eng._save_result(mine, job_id, result(), interrupted=False, follow_up=False)
    check("fencing: the owning instance's result is written", saved is not None and run_row(mine)["status"] == "success", str(run_row(mine)))
    with get_db_context() as db:
        db.query(JobRun).filter(JobRun.id == taken_over).update({"status": "failed", "finished_at": utcnow()})


async def test_dispatcher_holds():
    eng = JobSchedulerEngine()

    # A paused job keeps its waiting automatic run; a person can still start it.
    paused_job = make_job(name="paused-job")
    waiting = await eng.enqueue_job(paused_job, trigger_type="scheduled")
    with get_db_context() as db:
        db.query(Job).filter(Job.id == paused_job).update({"is_enabled": False})
    await drive(eng, 1.2)
    check("hold: a waiting scheduled run of a disabled job is not started", run_row(waiting)["status"] == "queued", str(run_row(waiting)))
    with get_db_context() as db:
        db.query(Job).filter(Job.id == paused_job).update({"is_enabled": True})
    row = await run_until(eng, waiting)
    check("hold: it runs once the job is enabled again", row["status"] == "success", str(row))

    # A paused Client Folder
    with get_db_context() as db:
        cust = Customer(name="Paused Folder", code="PAUSED", is_paused=True)
        db.add(cust)
        db.flush()
        cust_id = cust.id
    folder_job = make_job(name="in-paused-folder", customer_id=cust_id)
    waiting = await eng.enqueue_job(folder_job, trigger_type="retry")
    await drive(eng, 1.2)
    check("hold: a waiting retry in a paused Client Folder is not started", run_row(waiting)["status"] == "queued", str(run_row(waiting)))
    with get_db_context() as db:
        db.query(Customer).filter(Customer.id == cust_id).update({"is_paused": False})
    row = await run_until(eng, waiting)
    check("hold: it runs once the folder is resumed", row["status"] == "success", str(row))

    # A queue that is renamed while runs wait in it keeps them and its pause.
    with get_db_context() as db:
        q = BatchQueue(name="Nightly", max_concurrency=1, is_paused=True)
        db.add(q)
        db.flush()
        q_id = q.id
    queue_job = make_job(name="in-nightly-queue", queue_id=q_id)
    waiting = await eng.enqueue_job(queue_job, trigger_type="manual")
    check("queue: a waiting run records its queue by id as well as by name",
          run_row(waiting)["queue_id"] == q_id and run_row(waiting)["queue_name"] == "Nightly", str(run_row(waiting)))
    with get_db_context() as db:
        db.query(BatchQueue).filter(BatchQueue.id == q_id).update({"name": "Nightly (renamed)"})
    await drive(eng, 1.2)
    check("queue: renaming a paused queue does not release the runs waiting in it", run_row(waiting)["status"] == "queued", str(run_row(waiting)))
    with get_db_context() as db:
        db.query(BatchQueue).filter(BatchQueue.id == q_id).update({"is_paused": False})
    row = await run_until(eng, waiting)
    check("queue: they run under the renamed queue once it is resumed", row["status"] == "success", str(row))

    # A 'skip' blackout window applies to every automatic run, not only the timer.
    with get_db_context() as db:
        window = MaintenanceWindow(name="Patching now", window_type="one_time", start_at=utcnow() - timedelta(hours=1),
                                   end_at=utcnow() + timedelta(hours=1), behavior="skip", is_active=True)
        db.add(window)
        db.flush()
        window_id = window.id
    blackout_job = make_job(name="in-blackout")
    retry_run = await eng.enqueue_job(blackout_job, trigger_type="retry")
    await drive(eng, 1.2)
    row = run_row(retry_run)
    check("blackout: a retry inside a 'skip' window is recorded as skipped, not run",
          row["status"] == "skipped" and "Patching now" in row["error"], str(row))
    manual_run = await eng.enqueue_job(blackout_job, trigger_type="manual", triggered_by="operator")
    row = await run_until(eng, manual_run)
    check("blackout: a run a person starts is not stopped by the window", row["status"] == "success", str(row))
    with get_db_context() as db:
        db.query(MaintenanceWindow).filter(MaintenanceWindow.id == window_id).delete()


async def test_secrets_and_run_record():
    eng = JobSchedulerEngine()
    with get_db_context() as db:
        cred = Credential(name="Partner Api", credential_type="generic_secret", username="svc-partner")
        db.add(cred)
        db.flush()
        cred.encrypted_secret = vault_crypto.encrypt_secret("s3cr3t-partner-value", credential_context(cred.id, "secret"))
        cred_id = cred.id

    # In the arguments: refused, and the script never starts.
    marker = Path(_TMP_DIR) / "arg_job_ran.txt"
    arg_job = make_job(name="secret-in-arguments", arguments="--token {{CRED:Partner Api:secret}}",
                       script_content=f"open('{marker.as_posix()}', 'w').write('x')",
                       credential_ids=json.dumps([cred_id]))
    run_id = await eng.enqueue_job(arg_job, trigger_type="manual", triggered_by="tester")
    row = await run_until(eng, run_id)
    check("secrets: a job that puts a vault secret on its command line is refused",
          row["status"] == "failed" and "JOB_ALLOW_SECRETS_IN_ARGUMENTS" in row["error"] and not marker.exists(), str(row))
    check("secrets: the refusal does not contain the secret", "s3cr3t-partner-value" not in row["error"] + row["stdout"])

    # In the environment: handed over, masked in the output, recorded on the run and audited.
    code = ("import os\n"
            "v = os.environ.get('NEXUS_CRED_PARTNER_API_SECRET', '')\n"
            "print('got it' if v == 's3cr3t-partner-value' else 'missing')\n"
            "print('value: ' + v)\n")
    env_job = make_job(name="secret-in-environment", script_content=code, credential_ids=json.dumps([cred_id]))
    run_id = await eng.enqueue_job(env_job, trigger_type="manual", triggered_by="tester")
    row = await run_until(eng, run_id)
    check("secrets: the script reads the secret from its environment", row["status"] == "success" and "got it" in row["stdout"], str(row))
    check("secrets: a secret the script prints is masked in the stored output", "s3cr3t-partner-value" not in row["stdout"], row["stdout"])
    check("run record: which vault credentials the run was given", row["credentials_used"] == "Partner Api", str(row["credentials_used"]))
    with get_db_context() as db:
        job = db.query(Job).filter(Job.id == env_job).first()
        check("run record: the job version that ran", row["job_version"] == job.version and job.version is not None, f"{row['job_version']} {job.version}")
        check("run record: the hash of the script text that ran", row["script_sha256"] == sched_mod.sha256_text(code), str(row["script_sha256"]))
        audit = db.query(AuditLog).filter(AuditLog.action == "CREDENTIAL_USED_BY_JOB").order_by(AuditLog.id.desc()).first()
        check("audit: a job being given a vault credential is an audit event",
              audit is not None and "Partner Api" in (audit.details or "") and "s3cr3t" not in (audit.details or ""),
              str(audit.details if audit else None))
        before = db.query(AuditLog).filter(AuditLog.action == "CREDENTIAL_USED_BY_JOB").count()
    run_id = await eng.enqueue_job(env_job, trigger_type="manual", triggered_by="tester")
    await run_until(eng, run_id)
    with get_db_context() as db:
        after = db.query(AuditLog).filter(AuditLog.action == "CREDENTIAL_USED_BY_JOB").count()
    check("audit: the same job definition using the same credential again is not audited every run", after == before, f"{before} {after}")

    # A secret stored for one record does not decrypt as another record's.
    with get_db_context() as db:
        other = Credential(name="Other Cred", credential_type="generic_secret", username="svc-other")
        db.add(other)
        db.flush()
        other.encrypted_secret = db.query(Credential).filter(Credential.id == cred_id).first().encrypted_secret
        other_id = other.id
    moved_job = make_job(name="moved-secret", script_content="print('should not run')", credential_ids=json.dumps([other_id]))
    run_id = await eng.enqueue_job(moved_job, trigger_type="manual", triggered_by="tester")
    row = await run_until(eng, run_id)
    check("vault: a stored secret copied onto another credential's record is not handed to a job",
          row["status"] == "failed" and "should not run" not in row["stdout"], str(row))


# ----------------------------------------------------------------------------------------------------------
async def call_guard(main_mod, client, headers, path="/api/jobs", scheme="http"):
    """Sends one request through the request guard to a stand-in application and reports what it saw."""
    seen = {}

    async def inner(scope, receive, send):
        seen["client"] = scope.get("client")
        seen["scheme"] = scope.get("scheme")
        seen["client_ip"] = main_mod.request_client_ip.get()
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    sent = []

    async def send(message):
        sent.append(message)

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    scope = {"type": "http", "method": "GET", "path": path, "scheme": scheme, "client": client,
             "headers": [(k.lower().encode(), v.encode()) for k, v in headers.items()]}
    await main_mod.RequestGuardMiddleware(inner)(scope, receive, send)
    status = next((m["status"] for m in sent if m["type"] == "http.response.start"), None)
    return status, seen


async def test_request_guard():
    import app.main as main_mod
    saved = (main_mod._TRUST_ANY_PROXY, main_mod._TRUSTED_PROXY_NETWORKS, main_mod._ALLOWED_HOSTS,
             settings.AUTH_REQUIRED, settings.TLS_TERMINATED_BY_PROXY)
    outsider = ("203.0.113.50", 40000)
    try:
        # Sign-in off: only this machine's own names are accepted as the Host.
        settings.AUTH_REQUIRED = False
        main_mod._ALLOWED_HOSTS = set()
        main_mod._TRUST_ANY_PROXY, main_mod._TRUSTED_PROXY_NETWORKS = main_mod._parse_trusted_proxies("")
        status, _ = await call_guard(main_mod, outsider, {"host": "attacker.example:8080"})
        check("guard: with sign-in off, a request addressed to another host name is refused", status == 400, str(status))
        status, _ = await call_guard(main_mod, ("127.0.0.1", 40000), {"host": "localhost:8080"})
        check("guard: with sign-in off, localhost is served", status == 200, str(status))

        settings.AUTH_REQUIRED = True
        main_mod._ALLOWED_HOSTS = {"nexus.corp.local"}
        status, _ = await call_guard(main_mod, outsider, {"host": "nexus.corp.local"})
        check("guard: a host name in ALLOWED_HOSTS is served", status == 200, str(status))
        status, _ = await call_guard(main_mod, outsider, {"host": "something-else.example"})
        check("guard: any other host name is refused", status == 400, str(status))
        status, _ = await call_guard(main_mod, outsider, {"host": "10.1.2.3"}, path="/health")
        check("guard: the health check is answered however the server was named", status == 200, str(status))
        main_mod._ALLOWED_HOSTS = set()

        # Who is believed about the client's address.
        status, seen = await call_guard(main_mod, outsider, {"host": "nexus", "x-forwarded-for": "198.51.100.7", "x-forwarded-proto": "https"})
        check("guard: X-Forwarded-For from an unknown peer is ignored", seen.get("client_ip") == "203.0.113.50" and seen.get("scheme") == "http", str(seen))
        main_mod._TRUST_ANY_PROXY, main_mod._TRUSTED_PROXY_NETWORKS = main_mod._parse_trusted_proxies("10.0.0.0/24")
        proxy = ("10.0.0.5", 40000)
        status, seen = await call_guard(main_mod, proxy, {"host": "nexus", "x-forwarded-for": "198.51.100.7", "x-forwarded-proto": "https"})
        check("guard: a named proxy is believed about the client address", seen.get("client_ip") == "198.51.100.7", str(seen))
        check("guard: and about the client having used HTTPS", seen.get("scheme") == "https", str(seen))
        status, seen = await call_guard(main_mod, proxy, {"host": "nexus", "x-forwarded-for": "1.2.3.4, 198.51.100.7, 10.0.0.9"})
        check("guard: an address the client typed in front of the list is not believed", seen.get("client_ip") == "198.51.100.7", str(seen))

        # Proxy-only mode.
        settings.TLS_TERMINATED_BY_PROXY = True
        status, _ = await call_guard(main_mod, outsider, {"host": "nexus"})
        check("guard: with a proxy in front, a connection that bypasses it is refused", status == 403, str(status))
        status, _ = await call_guard(main_mod, proxy, {"host": "nexus"})
        check("guard: the proxy itself is served", status == 200, str(status))
        status, _ = await call_guard(main_mod, outsider, {"host": "10.1.2.3"}, path="/health")
        check("guard: a load balancer's health probe is still answered", status == 200, str(status))
        status, _ = await call_guard(main_mod, outsider, {"host": "nexus"}, path="/health/../api/jobs")
        check("guard: only the exact health path gets that treatment", status == 403, str(status))
    finally:
        (main_mod._TRUST_ANY_PROXY, main_mod._TRUSTED_PROXY_NETWORKS, main_mod._ALLOWED_HOSTS,
         settings.AUTH_REQUIRED, settings.TLS_TERMINATED_BY_PROXY) = saved


def test_health():
    import app.main as main_mod
    body, problems = main_mod.health_report()
    check("health: the fields the restart and upgrade scripts rely on are present",
          all(k in body for k in ("status", "version", "commit", "scheduler", "started_at", "running_jobs", "runs_without_ledger_row")),
          str(sorted(body)))
    check("health: the version is this release's", body["version"] == main_mod.APP_VERSION)
    check("health: running_jobs is a number", isinstance(body["running_jobs"], int))
    database.startup_problems.append("test: something failed while the database was prepared")
    try:
        body, problems = main_mod.health_report()
        check("health: a failure while the database was prepared makes it degraded", body["status"] == "degraded" and problems, str(body))
        response = main_mod.health_check()
        check("health: degraded is answered with 503, not 200", getattr(response, "status_code", 200) == 503)
    finally:
        database.startup_problems.pop()


def test_alert_text_and_recipients():
    check("alerts: a name with a line break cannot break the message header",
          "\n" not in notifications._one_line("Nightly\r\nBcc: someone@evil.example") and "\r" not in notifications._one_line("a\rb"))
    check("alerts: long text is cut", len(notifications._one_line("x" * 500)) == 200)
    settings.ALERT_ALLOWED_DOMAINS = "corp.local, Example.com"
    try:
        allowed, refused = notifications.split_allowed_recipients(["ops@corp.local", "someone@gmail.com", "a@EXAMPLE.com"])
        check("alerts: only addresses in the allowed domains are kept", allowed == ["ops@corp.local", "a@EXAMPLE.com"] and refused == ["someone@gmail.com"],
              f"{allowed} {refused}")
        allowed, refused = notifications.split_allowed_recipients(["x@notcorp.local", "y@sub.corp.local"])
        check("alerts: a look-alike domain is not accepted", "x@notcorp.local" in refused, f"{allowed} {refused}")
    finally:
        settings.ALERT_ALLOWED_DOMAINS = ""
    allowed, refused = notifications.split_allowed_recipients(["anyone@anywhere.example"])
    check("alerts: with no list configured every address is allowed", allowed == ["anyone@anywhere.example"] and not refused)


def test_state_files():
    state = Path(os.environ["NEXUS_STATE_DIR"])
    check("state: the data folder for the server's own files follows NEXUS_STATE_DIR", config_mod.state_dir() == state)
    names = config_mod.state_file_candidates(".audit_chain.key")
    check("state: the install folder is tried first, then the data folder",
          names == [config_mod.PROJECT_DIR / ".audit_chain.key", state / ".audit_chain.key"], str(names))

    # First-login password: written to the data folder when the install folder cannot be written.
    real = config_mod.state_file_candidates
    blocked = Path(_TMP_DIR) / "no_such_parent_file.txt"
    blocked.write_text("a file, so nothing can be created beneath it")
    config_mod.state_file_candidates = lambda name: [blocked / name, state / name]
    try:
        database._announce_generated_admin_password("Generated-Pw-For-Test-1")
    finally:
        config_mod.state_file_candidates = real
    saved = state / ".initial_admin_password.txt"
    check("state: the first-login password is saved in the data folder when the install folder is read-only",
          saved.is_file() and "Generated-Pw-For-Test-1" in saved.read_text(encoding="utf-8"))
    check("state: a file found in the data folder is used", config_mod.find_state_file(".initial_admin_password.txt") in (saved, config_mod.PROJECT_DIR / ".initial_admin_password.txt"))


async def main_async():
    await test_upgrade_from_older_database()
    test_schema_level_and_foreign_keys()
    test_old_table_gets_autoincrement_and_new_columns()
    test_time_zone()
    await test_stop_rules()
    test_result_fencing()
    await test_dispatcher_holds()
    await test_secrets_and_run_record()
    await test_request_guard()
    test_health()
    test_alert_text_and_recipients()
    test_state_files()


def main():
    init_db()
    asyncio.run(main_async())
    print()
    if FAILS:
        print(f"{len(FAILS)} FAILED:")
        for f in FAILS:
            print("  - " + f)
        return 1
    print("ALL UPGRADE AND PLATFORM CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
