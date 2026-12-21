"""
Offline tests for the remaining parts of review findings G60, C24, C88 and C106.
Temp SQLite DB, no server, no network.

Covers:
  - G60: pausing a Client Folder or a job follows the rule queues and blackout windows follow. With change approval
    on, a pause with no auto-resume time (or one beyond PAUSE_UNAPPROVED_MAX_HOURS) is a change request (202) that
    an approver can approve; a short pause with an auto-resume time is immediate; resuming never needs approval;
    expired pauses end by themselves; state_revert_at is in the responses.
  - C24: with JOB_SCRIPT_FILE_PIN on, the script file is hashed when the run starts. Approval on: the hash is
    recorded when the version is approved, a run with a different file is refused. Approval off: the first run
    records it. The hash is on the run record.
  - C88: an open live-output stream re-derives 'view' and Client Folder scope from the account's current record.
  - C106: job processes start below normal priority, switchable with JOB_LOWER_PRIORITY.

Usage:  python test_remaining_jobs.py        Exit code: 0 = all passed, 1 = failures.
"""
import asyncio
import hashlib
import json
import os
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

_TMP_DIR = tempfile.mkdtemp(prefix="nexus_test_rj_")
os.environ["DATABASE_URL"] = "sqlite:///" + (Path(_TMP_DIR) / "test_rj.db").as_posix()
os.environ["SMTP_ENABLED"] = "false"
os.environ["SMS_ENABLED"] = "false"
os.environ["LICENSE_ENFORCEMENT"] = "false"
os.environ["AUTH_REQUIRED"] = "true"
os.environ["JOB_CHANGE_APPROVAL_REQUIRED"] = "false"
os.environ["AUDIT_LOG_DIR"] = str(Path(_TMP_DIR) / "audit")
os.environ["AUDIT_EVENT_LOG"] = "false"
os.environ["JOB_SCRIPT_ROOTS"] = ""
ADMIN_PW = "Throwaway-Test-Admin-Pw-1"
os.environ["DEFAULT_ADMIN_PASSWORD"] = ADMIN_PW

from fastapi.testclient import TestClient  # noqa: E402

from app.config import settings  # noqa: E402
from app.database import get_db_context, init_db  # noqa: E402
from app.models import Customer, Job, JobRevision, JobRun, ScriptFilePin, User  # noqa: E402
from app.security import Principal, hash_password  # noqa: E402
from app.main import app  # noqa: E402

FAILS = []
PW = "Another-Throwaway-Pw-2"


def check(name, cond, detail=""):
    print(("PASS  " if cond else "FAIL  ") + name + (f"  [{detail}]" if detail and not cond else ""))
    if not cond:
        FAILS.append(name)


def login(client, username, password=PW):
    r = client.post("/api/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def add_user(username, role, scope=None):
    with get_db_context() as db:
        db.add(User(username=username, password_hash=hash_password(PW), role=role, is_active=True,
                    allowed_customer_ids=json.dumps(scope) if scope else None))


def approve(client, headers, req_id):
    detail = client.get(f"/api/job-changes/requests/{req_id}", headers=headers)
    token = detail.json().get("review_token") if detail.status_code == 200 else None
    return client.post(f"/api/job-changes/requests/{req_id}/approve", json={"review_token": token}, headers=headers)


def req_id_of(response):
    return response.json().get("change_request_id") if response.status_code == 202 else None


def expire_hold(model, record_id):
    with get_db_context() as db:
        rec = db.query(model).filter(model.id == record_id).first()
        rec.state_revert_at = datetime.now(timezone.utc) - timedelta(minutes=1)


# ----------------------------------------------------------------------------------------------------------
def test_g60_pauses(client, admin, oper, bob):
    from app import job_versions
    r = client.post("/api/customers", json={"name": "Hold Folder", "code": "HOLD"}, headers=admin)
    folder = r.json()["id"]
    r = client.post("/api/jobs", json={"name": "hold-job", "script_type": "python", "script_content": "print(1)",
                                       "schedule_type": "manual", "customer_id": folder}, headers=admin)
    job_id = r.json()["id"]
    settings.JOB_CHANGE_APPROVAL_REQUIRED = True
    settings.ADMIN_CAN_APPROVE_JOBS = False

    # --- Client Folder
    url = f"/api/customers/{folder}/toggle-pause"
    r = client.post(url, json={"paused": True, "reason": "incident"}, headers=oper)
    check("folder: a pause with no auto-resume time is a change request (202)", r.status_code == 202, r.text[:200])
    with get_db_context() as db:
        check("folder: and nothing changed yet", db.query(Customer).get(folder).is_paused is False)
    r2 = approve(client, bob, req_id_of(r))
    check("folder: an approver approves it", r2.status_code == 200, r2.text[:300])
    with get_db_context() as db:
        check("folder: the folder is paused after approval", db.query(Customer).get(folder).is_paused is True)
    r = client.post(url, json={"paused": False}, headers=oper)
    check("folder: resuming never needs approval", r.status_code == 200 and r.json()["is_paused"] is False, r.text[:200])
    r = client.post(url, json={"paused": True, "resume_in_minutes": 60}, headers=oper)
    check("folder: a short pause with an auto-resume time is immediate and shows state_revert_at",
          r.status_code == 200 and r.json()["is_paused"] is True and r.json()["state_revert_at"], r.text[:200])
    expire_hold(Customer, folder)
    released = job_versions.release_expired_holds()
    with get_db_context() as db:
        c = db.query(Customer).get(folder)
        check("folder: an expired pause ends by itself", released >= 1 and c.is_paused is False and c.state_revert_at is None)
    r = client.post(url, json={"paused": True, "resume_in_minutes": 60 * 24 * 30}, headers=oper)
    check("folder: a pause beyond PAUSE_UNAPPROVED_MAX_HOURS is a change request", r.status_code == 202, r.text[:200])
    r = client.put(f"/api/customers/{folder}", json={"is_paused": True}, headers=oper)
    check("folder: pausing through the general update is governed too (operator may not edit the folder, so 403 or 202)",
          r.status_code in (202, 403), r.text[:200])

    # --- job
    url = f"/api/jobs/{job_id}/toggle"
    r = client.post(url, json={"enabled": False, "reason": "bad data"}, headers=oper)
    check("job: a pause with no auto-resume time is a change request (202)", r.status_code == 202, r.text[:200])
    with get_db_context() as db:
        check("job: and the job is still enabled", db.query(Job).get(job_id).is_enabled is True)
    r2 = approve(client, bob, req_id_of(r))
    check("job: an approver approves it", r2.status_code == 200, r2.text[:300])
    with get_db_context() as db:
        check("job: the job is paused after approval", db.query(Job).get(job_id).is_enabled is False)
    r = client.post(url, json={"enabled": True}, headers=oper)
    check("job: resuming a pause that was approved never needs approval again", r.status_code == 200 and r.json()["is_enabled"] is True, r.text[:200])
    r = client.post(url, json={"enabled": False, "resume_in_minutes": 60}, headers=oper)
    check("job: a short pause with an auto-resume time is immediate and shows state_revert_at",
          r.status_code == 200 and r.json()["is_enabled"] is False and r.json()["state_revert_at"], r.text[:200])
    expire_hold(Job, job_id)
    released = job_versions.release_expired_holds()
    with get_db_context() as db:
        j = db.query(Job).get(job_id)
        last = db.query(JobRevision).filter(JobRevision.job_id == job_id).order_by(JobRevision.id.desc()).first()
        check("job: an expired pause ends by itself, with a 'resumed' version by the system",
              released >= 1 and j.is_enabled and j.state_revert_at is None and last.action == "resumed" and "auto-resume" in last.author,
              f"{j.is_enabled} {last.action} {last.author}")
    r = client.post(url, json={"enabled": False, "resume_in_minutes": 60 * 24 * 30}, headers=oper)
    check("job: a pause beyond PAUSE_UNAPPROVED_MAX_HOURS is a change request", r.status_code == 202, r.text[:200])
    r = client.post(url, json={"enabled": True, "resume_in_minutes": 5}, headers=oper)
    check("job: an auto-resume time on a resume is refused", r.status_code == 400, r.text[:200])

    # --- queue and window responses carry the field
    r = client.get("/api/queues", headers=admin)
    check("queue: state_revert_at is in the response", r.status_code == 200 and all("state_revert_at" in q for q in r.json()), r.text[:200])
    r = client.get("/api/maintenance", headers=admin)
    check("window: state_revert_at is in the response", r.status_code == 200 and all("state_revert_at" in w for w in r.json()), r.text[:200])
    settings.JOB_CHANGE_APPROVAL_REQUIRED = False


# ----------------------------------------------------------------------------------------------------------
def _run_row(job_id):
    with get_db_context() as db:
        run = JobRun(job_id=job_id, status="running", trigger_type="manual")
        db.add(run)
        db.flush()
        return run.id


def _prepare(job_id):
    from app.scheduler import JobSchedulerEngine
    return JobSchedulerEngine()._prepare_run(_run_row(job_id), job_id)


def test_c24_script_pin(client, admin, carol, bob):
    from app.executor import run_script
    from app.scheduler import RunRefused
    script = Path(_TMP_DIR) / "pinned.py"
    script.write_text("print('v1')\n", encoding="utf-8")
    good = hashlib.sha256(script.read_bytes()).hexdigest()
    settings.JOB_SCRIPT_FILE_PIN = True

    # --- approval on: the hash is recorded when the version is approved
    settings.JOB_CHANGE_APPROVAL_REQUIRED = True
    body = {"name": "pinned-job", "script_type": "python", "script_path": str(script), "schedule_type": "manual"}
    r = client.post("/api/jobs", json=body, headers=carol)
    check("pin: creating a job with a script file needs approval", r.status_code == 202, r.text[:200])
    r2 = approve(client, bob, req_id_of(r))
    check("pin: it is approved", r2.status_code == 200, r2.text[:300])
    with get_db_context() as db:
        job = db.query(Job).filter(Job.name == "pinned-job").first()
        job_id = job.id
        pin = db.query(ScriptFilePin).filter(ScriptFilePin.job_id == job_id).first()
        check("pin: the file's hash is recorded with the approved version", pin is not None and pin.sha256 == good and pin.job_version == job.version,
              str(pin and (pin.sha256, pin.job_version)))
    prep = _prepare(job_id)
    check("pin: an unchanged file is expected at its approved hash", prep and prep.get("expected_script_sha256") == good)
    res = asyncio.run(run_script(script_type="python", script_path=str(script), expected_script_sha256=good, timeout_seconds=60))
    check("pin: the executor runs the unchanged file and reports its hash", res.status == "success" and res.script_file_sha256 == good, f"{res.status} {res.error_message}")
    script.write_text("print('tampered')\n", encoding="utf-8")
    try:
        _prepare(job_id)
        refused = False
    except RunRefused as exc:
        refused = "not the one that was approved" in str(exc)
    check("pin: a changed file is refused when the run is prepared", refused)
    res = asyncio.run(run_script(script_type="python", script_path=str(script), expected_script_sha256=good, timeout_seconds=60))
    check("pin: and again by the executor as the run starts (the file may change in between)",
          res.status != "success" and "changed after" in (res.error_message or "") and res.exit_code in (None, -1) or res.status == "failed",
          f"{res.status} {res.error_message}")
    check("pin: the refused run never printed", "tampered" not in (res.stdout or ""))

    # --- approval on, a version nobody approved a file for
    settings.JOB_CHANGE_APPROVAL_REQUIRED = False
    script2 = Path(_TMP_DIR) / "unpinned.py"
    script2.write_text("print('x')\n", encoding="utf-8")
    r = client.post("/api/jobs", json={"name": "unpinned-job", "script_type": "python", "script_path": str(script2),
                                       "schedule_type": "manual"}, headers=admin)
    other_id = r.json()["id"]
    settings.JOB_CHANGE_APPROVAL_REQUIRED = True
    try:
        _prepare(other_id)
        refused = False
    except RunRefused as exc:
        refused = "no approved fingerprint" in str(exc)
    check("pin: with approval on, a version with no approved file hash is refused", refused)

    # --- upgrade escape hatch: JOB_SCRIPT_PIN_ADOPT_UNPINNED lets a job with no pin row record its file once
    script3 = Path(_TMP_DIR) / "adopt.py"
    script3.write_text("print('adopt')\n", encoding="utf-8")
    settings.JOB_CHANGE_APPROVAL_REQUIRED = False
    r = client.post("/api/jobs", json={"name": "adopt-job", "script_type": "python", "script_path": str(script3),
                                       "schedule_type": "manual"}, headers=admin)
    adopt_id = r.json()["id"]
    with get_db_context() as db:
        db.query(ScriptFilePin).filter(ScriptFilePin.job_id == adopt_id).delete()
        db.commit()
    settings.JOB_CHANGE_APPROVAL_REQUIRED = True
    check("pin: the escape hatch is off by default", settings.JOB_SCRIPT_PIN_ADOPT_UNPINNED is False)
    try:
        _prepare(adopt_id)
        refused = False
    except RunRefused:
        refused = True
    check("pin: with the escape hatch off an unpinned job is refused", refused)
    settings.JOB_SCRIPT_PIN_ADOPT_UNPINNED = True
    h3 = hashlib.sha256(script3.read_bytes()).hexdigest()
    adopted = _prepare(adopt_id)
    check("pin: with the escape hatch on the unpinned job runs and its file is recorded",
          adopted is not None and adopted.get("expected_script_sha256") == h3)
    with get_db_context() as db:
        pin = db.query(ScriptFilePin).filter(ScriptFilePin.job_id == adopt_id).first()
        check("pin: the adopted pin says so", pin is not None and pin.source == "adopted" and pin.sha256 == h3)
        from app.models import AuditLog
        row = db.query(AuditLog).filter(AuditLog.action == "SCRIPT_PIN_ADOPTED").first()
        check("pin: adoption is audited", row is not None)
    script3.write_text("print('changed after adoption')\n", encoding="utf-8")
    try:
        _prepare(adopt_id)
        refused = False
    except RunRefused:
        refused = True
    check("pin: after adoption a changed file is refused even with the escape hatch on", refused)
    # a job whose pin exists but is for another version is NOT adopted
    with get_db_context() as db:
        pin = db.query(ScriptFilePin).filter(ScriptFilePin.job_id == adopt_id).first()
        pin.job_version = pin.job_version + 5
        db.commit()
    script3.write_text("print('adopt')\n", encoding="utf-8")
    try:
        _prepare(adopt_id)
        refused = False
    except RunRefused:
        refused = True
    check("pin: the escape hatch never overrides an existing pin that does not match", refused)
    settings.JOB_SCRIPT_PIN_ADOPT_UNPINNED = False

    # --- approval off: the version's first run records the hash, later runs must match
    settings.JOB_CHANGE_APPROVAL_REQUIRED = False
    first = _prepare(other_id)
    h2 = hashlib.sha256(script2.read_bytes()).hexdigest()
    with get_db_context() as db:
        pin = db.query(ScriptFilePin).filter(ScriptFilePin.job_id == other_id).first()
        check("pin: with approval off the first run records the hash", pin is not None and pin.sha256 == h2 and pin.source == "first_run")
    check("pin: and the run is allowed", first is not None and first.get("expected_script_sha256") == h2)
    script2.write_text("print('y')\n", encoding="utf-8")
    try:
        _prepare(other_id)
        refused = False
    except RunRefused:
        refused = True
    check("pin: a later run with a different file is refused", refused)
    settings.JOB_SCRIPT_FILE_PIN = False
    ok = _prepare(other_id)
    check("pin: with JOB_SCRIPT_FILE_PIN off nothing is enforced", ok is not None and ok.get("expected_script_sha256") is None)
    with get_db_context() as db:
        run = db.query(JobRun).filter(JobRun.job_id == other_id).order_by(JobRun.id.desc()).first()
        check("pin: the run record carries the file's hash", run.script_sha256 == hashlib.sha256(script2.read_bytes()).hexdigest())


# ----------------------------------------------------------------------------------------------------------
def test_c88_stream_rederive(client, admin):
    from app.api.runs import stream_view_still_allowed
    r = client.post("/api/customers", json={"name": "Stream A", "code": "STRA"}, headers=admin)
    fa = r.json()["id"]
    r = client.post("/api/customers", json={"name": "Stream B", "code": "STRB"}, headers=admin)
    fb = r.json()["id"]
    r = client.post("/api/jobs", json={"name": "stream-job", "script_type": "python", "script_content": "print(1)",
                                       "schedule_type": "manual", "customer_id": fa}, headers=admin)
    jid = r.json()["id"]
    run_id = _run_row(jid)
    add_user("watcher", "viewer", scope=[fa])
    with get_db_context() as db:
        user = db.query(User).filter(User.username == "watcher").first()
        old = Principal(id=user.id, username="watcher", role="viewer", auth_method="bearer", allowed_customer_ids={fa}, owner_user_id=user.id)
        uid = user.id

    def allowed():
        with get_db_context() as db:
            return stream_view_still_allowed(db, old, db.query(JobRun).get(run_id))

    check("stream: a viewer in the run's folder may keep watching", allowed())
    with get_db_context() as db:
        db.query(User).filter(User.id == uid).update({"allowed_customer_ids": json.dumps([fb])})
    check("stream: moved to another folder, the open stream ends", not allowed())
    with get_db_context() as db:
        db.query(User).filter(User.id == uid).update({"allowed_customer_ids": json.dumps([fa]), "role": "credential_rotator"})
    check("stream: a role without 'view' ends the open stream", not allowed())
    with get_db_context() as db:
        db.query(User).filter(User.id == uid).update({"role": "viewer"})
    check("stream: restored, it is allowed again", allowed())
    with get_db_context() as db:
        db.query(User).filter(User.id == uid).update({"is_active": False})
    check("stream: a disabled account ends it", not allowed())


# ----------------------------------------------------------------------------------------------------------
def test_c106_priority():
    from app import executor
    from app.executor import run_script
    settings.JOB_LOWER_PRIORITY = True
    win = executor.job_spawn_priority_kwargs(True)
    check("priority: Windows jobs get the BELOW_NORMAL creation flag", win.get("creationflags") == 0x00004000, str(win))
    posix = executor.job_spawn_priority_kwargs(False)
    check("priority: POSIX jobs get a pre-exec hook that calls nice", callable(posix.get("preexec_fn")))
    settings.JOB_LOWER_PRIORITY = False
    check("priority: switched off, nothing is added", executor.job_spawn_priority_kwargs(True) == {} and executor.job_spawn_priority_kwargs(False) == {})

    probe = (
        "import os, sys\n"
        "if os.name == 'nt':\n"
        "    import ctypes\n"
        "    ctypes.windll.kernel32.GetCurrentProcess.restype = ctypes.c_void_p\n"
        "    ctypes.windll.kernel32.GetPriorityClass.argtypes = [ctypes.c_void_p]\n"
        "    print('PRIO', hex(ctypes.windll.kernel32.GetPriorityClass(ctypes.windll.kernel32.GetCurrentProcess())))\n"
        "else:\n"
        "    print('PRIO', os.nice(0))\n"
    )
    settings.JOB_LOWER_PRIORITY = True
    res = asyncio.run(run_script(script_type="python", script_content=probe, timeout_seconds=60))
    line = next((l for l in (res.stdout or "").splitlines() if l.startswith("PRIO")), "")
    if os.name == "nt":
        check("priority: a real job process runs at BELOW_NORMAL on Windows", line.endswith("0x4000"), f"{line} {res.error_message}")
    else:
        base = os.nice(0)
        check("priority: a real job process is niced on POSIX", line and int(line.split()[1]) >= base + executor.JOB_NICE_INCREMENT, line)
    settings.JOB_LOWER_PRIORITY = False
    res = asyncio.run(run_script(script_type="python", script_content=probe, timeout_seconds=60))
    line = next((l for l in (res.stdout or "").splitlines() if l.startswith("PRIO")), "")
    if os.name == "nt":
        # Switched off, the job simply inherits its parent's priority class. Compare with this process's own class
        # instead of assuming NORMAL: CI runners (and some services) start their children at another class.
        import ctypes
        k32 = ctypes.windll.kernel32
        k32.GetCurrentProcess.restype = ctypes.c_void_p
        k32.GetPriorityClass.argtypes = [ctypes.c_void_p]
        parent_class = hex(k32.GetPriorityClass(k32.GetCurrentProcess()))
        check("priority: with JOB_LOWER_PRIORITY off a job inherits its parent's priority class",
              line.endswith(parent_class), f"{line} (parent {parent_class})")
    settings.JOB_LOWER_PRIORITY = True


def main():
    init_db()
    with get_db_context() as db:
        db.query(User).filter(User.username == "admin").update({"must_change_password": False})
    with TestClient(app) as client:
        admin = login(client, "admin", ADMIN_PW)
        add_user("oper", "operator")
        add_user("bob", "job_approver")
        add_user("carol", "admin")
        oper, bob, carol = login(client, "oper"), login(client, "bob"), login(client, "carol")
        test_g60_pauses(client, admin, oper, bob)
        test_c24_script_pin(client, admin, carol, bob)
        test_c88_stream_rederive(client, admin)
        test_c106_priority()
    print()
    if FAILS:
        print(f"{len(FAILS)} FAILED:")
        for f in FAILS:
            print("  - " + f)
        return 1
    print("ALL REMAINING-JOBS CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
