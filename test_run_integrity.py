"""
Offline tests for the run-integrity findings of the code review
(F28, F29, F31, F55, F59, F38 and the cheap parts of F57 and F58).
Temp SQLite DB and temp folders, no server, no network.

Covers:
  - the run record names the account that really ran the job; a Run-As account that cannot be applied stops the run
  - a remote job with no target server, an unknown execution mode or a missing working directory does not run
  - secrets are masked in job output even when a read boundary cuts them in two, including credential extras
  - a failed commit while starting runs does not leave a queue stuck until restart
  - an error after the script finished does not rewrite a successful run as failed
  - /health reports a lost database or a stalled scheduler loop; missed runs alert; "nobody was told" is audited
  - reserved run-time value names; leftover temp files are removed

Usage:  python test_run_integrity.py        Exit code: 0 = all passed, 1 = failures.
"""
import asyncio
import getpass
import json
import os
import sys
import tempfile
import time
from contextlib import contextmanager
from datetime import timedelta
from pathlib import Path

_TMP_DIR = tempfile.mkdtemp(prefix="nexus_test_runint_")
os.environ["DATABASE_URL"] = "sqlite:///" + (Path(_TMP_DIR) / "test_runint.db").as_posix()
os.environ["SMTP_ENABLED"] = "false"
os.environ["SMS_ENABLED"] = "false"
os.environ["LICENSE_ENFORCEMENT"] = "false"
os.environ["AUTH_REQUIRED"] = "true"
os.environ["TEMP_DIR"] = str(Path(_TMP_DIR) / "jobtemp")
for name in ("JOB_DEFAULT_RUN_AS_CREDENTIAL", "JOB_RUN_AS_REQUIRED", "JOB_ENV_MODE", "JOB_SCRIPT_ROOTS",
             "JOB_RUN_AS_ALLOW_FALLBACK", "ALERT_ON_MISSED_RUNS", "SMTP_FALLBACK_TO", "SMS_FALLBACK_TO"):
    os.environ.pop(name, None)
# A fixed admin password for the throwaway DB: otherwise init_db() generates one and overwrites the real
# .initial_admin_password.txt in the project folder.
ADMIN_PW = "Throwaway-Test-Admin-Pw-1"
os.environ["DEFAULT_ADMIN_PASSWORD"] = ADMIN_PW

from fastapi.testclient import TestClient  # noqa: E402
from pydantic import ValidationError  # noqa: E402

from app import executor, isolation, notifications, schemas  # noqa: E402
from app import scheduler as scheduler_mod  # noqa: E402
import app.main as main_mod  # noqa: E402
from app.config import settings  # noqa: E402
from app.database import get_db_context, init_db  # noqa: E402
from app.executor import ExecutionResult, RunAsAccount, StreamRedactor, run_script  # noqa: E402
from app.models import AuditLog, Credential, Job, JobRun, utcnow  # noqa: E402
from app.scheduler import JobSchedulerEngine, is_reserved_runtime_name, _secret_extra_values  # noqa: E402
from app.security import vault_crypto  # noqa: E402
from app.main import app  # noqa: E402

FAILS = []
ME = getpass.getuser()
MASK = "***REDACTED***"


def check(name, cond, detail=""):
    print(("PASS  " if cond else "FAIL  ") + name + (f"  [{detail}]" if detail and not cond else ""))
    if not cond:
        FAILS.append(name)


def run(coro):
    return asyncio.run(coro)


async def run_job(eng, job_id, **enqueue):
    run_id = await eng.enqueue_job(job_id, trigger_type=enqueue.pop("trigger_type", "manual"), **enqueue)
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        await eng._dispatch_queued_runs()
        await asyncio.sleep(0.2)
        with get_db_context() as db:
            r = db.query(JobRun).filter(JobRun.id == run_id).first()
            if r.status not in ("queued", "running") and not eng._job_tasks:
                return dict(id=run_id, status=r.status, error=r.error_message or "", stdout=r.stdout or "",
                            stderr=r.stderr or "", user=r.executed_as_user, exit_code=r.exit_code)
    return dict(id=run_id, status="stuck", error="", stdout="", stderr="", user=None, exit_code=None)


def make_job(name, code, **fields):
    with get_db_context() as db:
        job = Job(name=name, script_type="python", script_content=code, schedule_type="manual", **fields)
        db.add(job)
        db.flush()
        return job.id


# ----------------------------------------------------------------------------------------------------------
def test_stream_redactor():
    secret = "S3cr3t-Passw0rd-Value"
    for cut in (1, 5, len(secret) - 1):
        r = StreamRedactor([secret])
        out = r.feed(("before " + secret[:cut]).encode()) + r.feed((secret[cut:] + " after").encode()) + r.flush()
        check(f"redactor: a secret cut after {cut} character(s) is masked", out == f"before {MASK} after", out)
    r = StreamRedactor([secret])
    check("redactor: ordinary output is released at once", r.feed(b"plain line\n") == "plain line\n")
    held = r.feed(b"value S3cr")
    check("redactor: text that may be the start of a secret is held back", held == "value ", held)
    check("redactor: and released when it turns out not to be one", r.feed(b"ambled eggs") == "S3crambled eggs")
    r = StreamRedactor([secret])
    r.feed(b"tail S3cr3t-Pass")
    check("redactor: held text is released when the stream ends", r.flush() == "S3cr3t-Pass")
    r = StreamRedactor([])
    euro = "caf\u00e9 \u20ac5".encode("utf-8")
    out = "".join(r.feed(euro[i:i + 1]) for i in range(len(euro))) + r.flush()
    check("redactor: a character cut across reads is not damaged", out == "caf\u00e9 \u20ac5", repr(out))
    r = StreamRedactor(["abcabd", "zz-long-other-secret"])
    out = r.feed(b"xabcabc") + r.feed(b"abd!") + r.flush()
    check("redactor: a secret whose start repeats is still caught", out == f"xabc{MASK}!", out)


def test_output_masking():
    secret = "Vault-Pw-9f8e7d6c5b4a"
    for pad in (2040, 2047, 4090):
        code = f"import sys\nsys.stdout.write('a' * {pad} + '{secret}' + 'END')\nsys.stderr.write('e' * {pad} + '{secret}')\n"
        res = run(run_script(script_type="python", script_content=code, secrets_to_redact=[secret]))
        ok = res.status == "success" and secret not in res.stdout and secret not in res.stderr \
            and res.stdout.endswith(MASK + "END") and len(res.stdout) == pad + len(MASK) + 3
        check(f"masking: a secret across the read boundary (after {pad} bytes) never reaches stored output", ok,
              f"{res.status} len={len(res.stdout)} tail={res.stdout[-40:]!r} err={res.error_message}")

    extra = {"api_token": "tok-11223344556677", "use_tls": True, "from_addr": "alerts@example.com", "pin": "12",
             "private_key": "-----BEGIN KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEF\nAASCBKcwggSjAgEAAoIBAQC7\n-----END KEY-----"}
    vals = _secret_extra_values(extra)
    check("masking: secret extras are collected, public settings and tiny values are not",
          "tok-11223344556677" in vals and "alerts@example.com" not in vals and "12" not in vals and "True" not in vals, str(vals))
    check("masking: a multi-line secret is also masked line by line", "MIIEvQIBADANBgkqhkiG9w0BAQEF" in vals)

    with get_db_context() as db:
        cred = Credential(name="Api Cred", credential_type="generic_secret", username="svc",
                          encrypted_secret=vault_crypto.encrypt_secret("main-secret-value-1"),
                          encrypted_extra=vault_crypto.encrypt_json({"api_token": "tok-11223344556677"}))
        db.add(cred)
        db.flush()
        cred_id = cred.id
    job_id = make_job("print-env", "import os\nfor k, v in sorted(os.environ.items()):\n    if k.startswith('NEXUS_CRED_'):\n        print(k + '=' + v)\n",
                      credential_ids=json.dumps([cred_id]))
    out = run(run_job(JobSchedulerEngine(), job_id))
    check("masking: a job that prints its credentials shows neither the secret nor its extra values",
          out["status"] == "success" and "NEXUS_CRED_API_CRED_API_TOKEN=" + MASK in out["stdout"]
          and "tok-11223344556677" not in out["stdout"] and "main-secret-value-1" not in out["stdout"], out["stdout"][:400])


def test_run_identity():
    marker = Path(_TMP_DIR) / "identity.txt"
    code = f"open(r'{marker}', 'a').write('x')\nprint('ran')\n"
    sim = RunAsAccount(domain="SIMULATE", username="svc_test", password="pw-123456")
    settings.APP_ENV, settings.JOB_RUN_AS_ALLOW_FALLBACK = "development", False

    res = run(run_script(script_type="python", script_content=code))
    check("identity: no Run-As account is recorded as the server's account", res.status == "success" and res.executed_as_user == ME, str(res.executed_as_user))
    res = run(run_script(script_type="python", script_content=code, run_as=sim))
    check("identity: a simulated Run-As is recorded as the server's account, which is what ran it", res.status == "success" and res.executed_as_user == ME, str(res.executed_as_user))
    res = run(run_script(script_type="python", script_content=code, run_as=RunAsAccount(domain=None, username=ME, password="x-not-used")))
    check("identity: a Run-As that is the server's own account runs", res.status == "success" and res.executed_as_user == ME)

    marker.unlink(missing_ok=True)
    settings.APP_ENV = "production"
    res = run(run_script(script_type="python", script_content=code, run_as=sim))
    check("identity: production refuses a simulated Run-As instead of running as the server",
          res.status == "failed" and "simulated" in (res.error_message or "") and not marker.exists(), f"{res.status} {res.error_message}")
    settings.JOB_RUN_AS_ALLOW_FALLBACK = True
    res = run(run_script(script_type="python", script_content=code, run_as=sim))
    check("identity: JOB_RUN_AS_ALLOW_FALLBACK lets it run, recorded as the server", res.status == "success" and res.executed_as_user == ME)
    settings.APP_ENV, settings.JOB_RUN_AS_ALLOW_FALLBACK = "development", False

    real = RunAsAccount(domain="CORP", username="svc_other_account", password="pw-123456")
    was = isolation.IS_WINDOWS
    isolation.IS_WINDOWS = False
    try:
        marker.unlink(missing_ok=True)
        reason = isolation.run_as_not_applied_reason(real)
        res = run(run_script(script_type="python", script_content=code, run_as=real))
        check("identity: where Run-As is unavailable the run is refused, not run as the server",
              bool(reason) and res.status == "failed" and "only available on Windows" in (res.error_message or "") and not marker.exists(),
              f"{res.status} {res.error_message}")
        settings.JOB_RUN_AS_ALLOW_FALLBACK = True
        check("identity: the fallback setting covers that case too", isolation.run_as_not_applied_reason(real) is None)
    finally:
        isolation.IS_WINDOWS = was
        settings.JOB_RUN_AS_ALLOW_FALLBACK = False
    check("identity: nothing blocks a job without a Run-As account", isolation.run_as_not_applied_reason(None) is None)


def test_fail_closed_targets():
    marker = Path(_TMP_DIR) / "target.txt"
    code = f"open(r'{marker}', 'a').write('x')\n"
    for mode in ("remote_winrm", "remote_ssh", "remote_agent"):
        res = run(run_script(script_type="python", script_content=code, execution_mode=mode, target_server="  "))
        check(f"target: {mode} with no server does not run on the scheduler host",
              res.status == "failed" and "no target server" in (res.error_message or "") and not marker.exists(), f"{res.status} {res.error_message}")
    res = run(run_script(script_type="python", script_content=code, execution_mode="remote_wimrn", target_server="srv1"))
    check("target: a misspelt execution mode does not run locally", res.status == "failed" and "Unknown execution mode" in (res.error_message or "") and not marker.exists())
    res = run(run_script(script_type="python", script_content=code, working_dir=str(Path(_TMP_DIR) / "no-such-folder")))
    check("folder: a missing working directory stops the run", res.status == "failed" and "Working directory not found" in (res.error_message or "") and not marker.exists(), f"{res.status} {res.error_message}")
    res = run(run_script(script_type="python", script_content="import os\nprint(os.getcwd())\n", working_dir=_TMP_DIR))
    check("folder: an existing working directory is used", res.status == "success" and Path(res.stdout.strip()).resolve() == Path(_TMP_DIR).resolve(), res.stdout)
    res = run(run_script(script_type="python", script_content=code))
    check("target: an ordinary local job still runs", res.status == "success" and marker.exists())

    def bad(fn):
        try:
            fn()
        except ValidationError:
            return True
        return False
    check("target: a Client Folder's default mode must be a real mode", bad(lambda: schemas.CustomerCreate(name="X", code="XXX", default_execution_mode="remote_wimrn"))
          and bad(lambda: schemas.CustomerUpdate(default_execution_mode="cloud")))
    check("target: valid modes are accepted", schemas.CustomerUpdate(default_execution_mode=" Remote_SSH ").default_execution_mode == "remote_ssh")


def test_dispatch_slot_leak():
    job_id = make_job("slot-job", "print('slot ok')\n")
    eng = JobSchedulerEngine()
    real = scheduler_mod.get_db_context

    @contextmanager
    def commit_fails():
        with real() as db:
            yield db
            db.rollback()
            raise RuntimeError("database is locked")

    async def scenario():
        run_id = await eng.enqueue_job(job_id, trigger_type="manual")
        scheduler_mod.get_db_context = commit_fails
        try:
            raised = False
            try:
                await eng._dispatch_queued_runs()
            except RuntimeError:
                raised = True
        finally:
            scheduler_mod.get_db_context = real
        leaked = bool(eng._running_jobs) or any(eng._active_runs_by_queue.values())
        with get_db_context() as db:
            still_queued = db.query(JobRun).filter(JobRun.id == run_id).first().status == "queued"
        deadline = time.monotonic() + 30
        status = "queued"
        while time.monotonic() < deadline:
            await eng._dispatch_queued_runs()
            await asyncio.sleep(0.2)
            with get_db_context() as db:
                status = db.query(JobRun).filter(JobRun.id == run_id).first().status
            if status not in ("queued", "running") and not eng._job_tasks:
                break
        return raised, leaked, still_queued, status

    raised, leaked, still_queued, status = run(scenario())
    check("dispatch: a failed commit is reported", raised)
    check("dispatch: its job and queue slots are given back", not leaked and still_queued)
    check("dispatch: the next round starts the run", status == "success", status)


def test_post_run_errors():
    job_id = make_job("follow-up-job", "print('work done')\n")
    eng = JobSchedulerEngine()
    alerts = []

    async def boom(**kwargs):
        raise RuntimeError("could not queue the downstream job")

    async def fake_notify(j, r):
        alerts.append((j, r))
        return {}

    real_notify = notifications.notify_job_error_async
    notifications.notify_job_error_async = fake_notify
    eng._handle_run_outcome = boom
    try:
        out = run(run_job(eng, job_id))
    finally:
        notifications.notify_job_error_async = real_notify
    check("after the run: a follow-up error leaves a successful run successful", out["status"] == "success" and out["exit_code"] == 0 and "work done" in out["stdout"], str(out))
    check("after the run: no false failure alert is sent", alerts == [], str(alerts))
    with get_db_context() as db:
        row = db.query(AuditLog).filter(AuditLog.action == "RUN_FOLLOW_UP_FAILED", AuditLog.target_name == str(out["id"])).first()
        follow_up_detail = row.details if row else None
        job_status = db.query(Job).filter(Job.id == job_id).first().last_status
    check("after the run: the follow-up failure is audited", "downstream" in (follow_up_detail or ""), str(follow_up_detail))
    check("after the run: the job's last status stays 'success'", job_status == "success", job_status)

    # the database refuses the first attempt to save the result
    eng2 = JobSchedulerEngine()
    real_ctx, real_run = scheduler_mod.get_db_context, scheduler_mod.run_script
    state = {"fail": False, "failed": 0}

    @contextmanager
    def flaky():
        if state["fail"]:
            state["fail"] = False
            state["failed"] += 1
            raise RuntimeError("database is locked")
        with real_ctx() as db:
            yield db

    async def fake_run(**kwargs):
        res = ExecutionResult()
        res.started_at = res.finished_at = utcnow()
        res.status, res.exit_code, res.stdout, res.duration_seconds = "success", 0, "saved later", 0.1
        state["fail"] = True
        return res

    scheduler_mod.get_db_context, scheduler_mod.run_script = flaky, fake_run
    try:
        out = run(run_job(eng2, job_id))
    finally:
        scheduler_mod.get_db_context, scheduler_mod.run_script = real_ctx, real_run
    check("after the run: a refused save is retried and the real result recorded", state["failed"] == 1 and out["status"] == "success" and out["stdout"] == "saved later", f"{state} {out}")

    # an error BEFORE the script runs is still a failed run
    def explode(**kwargs):
        raise RuntimeError("could not prepare the run")
    scheduler_mod.run_script = explode
    try:
        out = run(run_job(JobSchedulerEngine(), job_id))
    finally:
        scheduler_mod.run_script = real_run
    check("before the run: an error still fails the run", out["status"] == "failed" and "could not prepare" in out["error"], str(out))


def test_health_and_alerts(client):
    eng = main_mod.scheduler_engine
    r = client.get("/health")
    check("health: ok when the database answers", r.status_code == 200 and r.json()["status"] == "ok", r.text)

    saved = (type(eng).role, eng.last_tick_monotonic)
    type(eng).role = property(lambda self: "active")
    try:
        eng.last_tick_monotonic = time.monotonic()
        check("health: an active scheduler whose loop is turning is ok", client.get("/health").status_code == 200)
        eng.last_tick_monotonic = time.monotonic() - 3600
        r = client.get("/health")
        check("health: a stalled scheduler loop is reported as 503", r.status_code == 503 and "scheduler loop stalled" in r.json().get("problems", []), r.text)
    finally:
        type(eng).role = saved[0]
        eng.last_tick_monotonic = saved[1]

    real_ctx = main_mod.get_db_context

    @contextmanager
    def no_db():
        raise RuntimeError("connection refused")
        yield  # pragma: no cover

    main_mod.get_db_context = no_db
    try:
        r = client.get("/health")
    finally:
        main_mod.get_db_context = real_ctx
    check("health: an unreachable database is reported as 503", r.status_code == 503 and r.json()["status"] == "degraded" and "database not reachable" in r.json()["problems"], r.text)

    # a scheduled run that was missed and not caught up raises the same alert as a failure
    with get_db_context() as db:
        job = Job(name="nightly-missed", script_type="python", script_content="print(1)\n", schedule_type="cron",
                  schedule_value="0 2 * * *", is_enabled=True, misfire_policy="skip_and_log",
                  next_run_at=utcnow() - timedelta(days=2))
        db.add(job)
        db.flush()
        missed_job = job.id
    alerts = []

    async def fake_notify(j, r):
        alerts.append((j, r))
        return {}

    real_notify = notifications.notify_job_error_async
    notifications.notify_job_error_async = fake_notify
    try:
        settings.ALERT_ON_MISSED_RUNS = True
        run(JobSchedulerEngine()._check_and_run_due_jobs())
        with get_db_context() as db:
            rows = db.query(JobRun).filter(JobRun.job_id == missed_job, JobRun.status == "missed").all()
            ids = [r.id for r in rows]
        check("missed run: recorded", len(ids) == 1, str(ids))
        check("missed run: alerted like a failure", alerts == [(missed_job, ids[0])] if ids else False, str(alerts))
        with get_db_context() as db:
            db.query(Job).filter(Job.id == missed_job).first().next_run_at = utcnow() - timedelta(days=2)
        alerts.clear()
        settings.ALERT_ON_MISSED_RUNS = False
        run(JobSchedulerEngine()._check_and_run_due_jobs())
        check("missed run: the alert can be switched off", alerts == [], str(alerts))
    finally:
        notifications.notify_job_error_async = real_notify
        settings.ALERT_ON_MISSED_RUNS = True
        with get_db_context() as db:
            db.query(Job).filter(Job.id == missed_job).first().is_enabled = False

    res = run(notifications.notify_job_error_async(missed_job, ids[0]))
    with get_db_context() as db:
        row = db.query(AuditLog).filter(AuditLog.action == "JOB_ERROR_ALERT_NO_RECIPIENT", AuditLog.target_name == "nightly-missed").first()
        no_recipient_detail = row.details if row else None
    check("alerts: 'nobody was told' is written to the audit trail", res["email"].get("reason") == "no_recipient_configured" and "missed" in (no_recipient_detail or ""), str(no_recipient_detail))


def test_reserved_names_and_temp(client, admin):
    check("names: search-path and scheduler names are reserved",
          all(is_reserved_runtime_name(n) for n in ("PATH", "path", "PSModulePath", "PYTHONPATH", "PERL5OPT", "BASH_ENV", "LD_PRELOAD", "_NEXUS_RUNAS_PASS", "NEXUS_CRED_X_SECRET", "CRED:x:secret")))
    check("names: ordinary names are not", not any(is_reserved_runtime_name(n) for n in ("REPORT_DATE", "UPSTREAM_FILE", "PATHWAY", "Environment")))
    job_id = make_job("param-job", "import os\nprint('PP=' + os.environ.get('PYTHONPATH', '(unset)'))\nprint('OK=' + os.environ.get('REPORT_DATE', ''))\n"
                      "print('EXTRA=' + os.environ.get('NOT_DECLARED', '(unset)'))\nprint('UP=' + os.environ.get('UPSTREAM_JOB_NAME', ''))\n",
                      parameters_schema=json.dumps([{"name": "REPORT_DATE", "label": "Report date"}]))
    r = client.post(f"/api/jobs/{job_id}/run", headers=admin, json={"runtime_params": {"PATH": "C:\\evil", "REPORT_DATE": "2026-01-01"}})
    check("names: the API refuses a reserved run-time name", r.status_code == 400 and "PATH" in r.text, f"{r.status_code} {r.text[:200]}")
    out = run(run_job(JobSchedulerEngine(), job_id, trigger_type="dependency_success", runtime_params={
        "PYTHONPATH": "C:\\evil-modules", "REPORT_DATE": "2026-01-01", "NOT_DECLARED": "sneaked-in", "UPSTREAM_JOB_NAME": "the-upstream"}))
    check("names: a reserved name arriving another way is ignored, a declared parameter is applied",
          out["status"] == "success" and "evil-modules" not in out["stdout"] and "OK=2026-01-01" in out["stdout"], out["stdout"] + out["error"])
    check("names: a value the job does not declare is ignored", "EXTRA=(unset)" in out["stdout"], out["stdout"])
    check("names: a chained job still receives what the scheduler tells it about the upstream job", "UP=the-upstream" in out["stdout"], out["stdout"])
    out = run(run_job(JobSchedulerEngine(), job_id, runtime_params={"REPORT_DATE": "2026-02-02", "UPSTREAM_JOB_NAME": "forged"}))
    check("names: a person starting a run cannot supply the upstream values", "OK=2026-02-02" in out["stdout"] and "UP=forged" not in out["stdout"], out["stdout"])

    temp = Path(settings.TEMP_DIR)
    old, fresh, other = temp / "tmpold123.ps1", temp / "tmpfresh456.py", temp / "keep-me.txt"
    for f in (old, fresh, other):
        f.write_text("x")
    two_days_ago = time.time() - 2 * 86400
    os.utime(old, (two_days_ago, two_days_ago))
    os.utime(other, (two_days_ago, two_days_ago))
    removed = executor.purge_stale_temp_files()
    check("temp: a leftover script from long ago is removed", removed == 1 and not old.exists(), str(removed))
    check("temp: a recent script (a job may be running) and unrelated files stay", fresh.exists() and other.exists())
    res = run(run_script(script_type="python", script_content="print('tidy')\n"))
    left = [p.name for p in temp.iterdir() if p.name not in ("tmpfresh456.py", "keep-me.txt")]
    check("temp: a finished run leaves no script behind", res.status == "success" and left == [], str(left))


def main():
    init_db()
    client = TestClient(app)
    r = client.post("/api/auth/login", json={"username": "admin", "password": ADMIN_PW})
    assert r.status_code == 200, r.text
    admin = {"Authorization": "Bearer " + r.json()["access_token"]}

    test_stream_redactor()
    test_output_masking()
    test_run_identity()
    test_fail_closed_targets()
    test_dispatch_slot_leak()
    test_post_run_errors()
    test_health_and_alerts(client)
    test_reserved_names_and_temp(client, admin)

    print()
    if FAILS:
        print(f"{len(FAILS)} CHECK(S) FAILED:")
        for name in FAILS:
            print("  - " + name)
        sys.exit(1)
    print("ALL RUN INTEGRITY CHECKS PASSED")


if __name__ == "__main__":
    main()
