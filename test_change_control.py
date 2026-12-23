"""
Offline tests for change control beyond the job row (second-pass review findings C2, C25, C27, C36, C57, C58,
C59, C63, C89, C93, C119, C120, C125, C130, G1, G10, G27, G28, G51-G56, G60, G62, G65-G67, G70).
Temp SQLite DB, no server, no network. Each closed bypass has a negative test here.

Covers:
  - what a reviewer is shown: a cut line comparison is flagged and the full text is there; ids are named
  - an approval is tied to what was reviewed (review token), to two different people (not an API key, not an
    account the requester just set up) and to a requester who still has the right to ask
  - a request whose referenced records changed, or that is too old, cannot be approved
  - folder-scoped approvers cannot approve what reaches outside their folders
  - Client Folder defaults, global variables, queues, blackout windows and holiday dates need approval too
  - pause / resume: explicit state, a version each time, the right permission; enabling an approved-disabled job
  - a job with a queued or running run cannot be deleted; deletion cleans up workflow chains
  - run-time parameters must be declared; a manual run inside a blackout needs an override with a reason
  - schedule-control fields are validated; built-in records are protected; deletes do not leave dangling ids

Usage:  python test_change_control.py        Exit code: 0 = all passed, 1 = failures.
"""
import asyncio
import json
import os
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

_TMP_DIR = tempfile.mkdtemp(prefix="nexus_test_cc_")
os.environ["DATABASE_URL"] = "sqlite:///" + (Path(_TMP_DIR) / "test_cc.db").as_posix()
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
from app.models import (  # noqa: E402
    AuditLog, BatchQueue, ConfigRevision, Credential, Customer, GlobalVariable, HolidayCalendar, Job,
    JobChangeRequest, JobRevision, JobRun, MaintenanceWindow, User,
)
from app.scheduler import JobSchedulerEngine  # noqa: E402
from app.security import hash_password  # noqa: E402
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


def job_body(name, **kw):
    body = dict(name=name, script_type="python", script_content="print('v1')\nprint('same')\n", schedule_type="manual")
    body.update(kw)
    return body


def approve(client, headers, req_id, note=None):
    detail = client.get(f"/api/job-changes/requests/{req_id}", headers=headers)
    token = detail.json().get("review_token") if detail.status_code == 200 else None
    return client.post(f"/api/job-changes/requests/{req_id}/approve", json={"review_token": token, "note": note}, headers=headers)


def audit_rows(action):
    with get_db_context() as db:
        return [(a.actor, a.target_name, a.details) for a in db.query(AuditLog).filter(AuditLog.action == action).order_by(AuditLog.id.asc()).all()]


def req_id_of(response):
    return response.json().get("change_request_id") if response.status_code == 202 else None


# ----------------------------------------------------------------------------------------------------------
def test_validation(client, admin, oper):
    r = client.post("/api/jobs", json=job_body("bad-days", allowed_days="mon-thu"), headers=admin)
    check("validation: an allowed-days value that is not a list of days is refused", r.status_code == 422, r.text[:200])
    r = client.post("/api/jobs", json=job_body("good-days", allowed_days="Mon, Tue"), headers=admin)
    check("validation: day names are accepted and normalised", r.status_code == 201 and r.json()["allowed_days"] == "mon,tue", r.text[:200])
    r = client.post("/api/jobs", json=job_body("bad-creds", credential_ids="not json"), headers=admin)
    check("validation: credential_ids that is not a list of ids is refused", r.status_code == 422, r.text[:200])
    r = client.post("/api/jobs", json=job_body("bad-params", parameters_schema="{nope"), headers=admin)
    check("validation: a parameters_schema that is not a list of definitions is refused", r.status_code == 422, r.text[:200])
    r = client.post("/api/jobs", json=job_body("no-queue", queue_id=98765), headers=admin)
    check("validation: a job cannot point at a queue that does not exist", r.status_code == 400 and "queue" in r.text.lower(), r.text[:200])
    r = client.post("/api/jobs", json=job_body("no-cred", run_as_credential_id=98765), headers=admin)
    check("validation: nor at a credential that does not exist", r.status_code == 400, r.text[:200])
    r = client.post("/api/jobs", json=job_body("good-days"), headers=admin)
    check("validation: a duplicate job name is a conflict (409)", r.status_code == 409, r.text[:200])

    r = client.post("/api/holidays", json={"name": "CC Calendar"}, headers=admin)
    cal_id = r.json()["id"]
    for bad in ("12/25/2026", "2026-02-30", "*-7-40", "christmas"):
        r = client.post(f"/api/holidays/{cal_id}/dates", json={"date_str": bad, "name": "x"}, headers=admin)
        check(f"validation: holiday date '{bad}' is refused", r.status_code == 422, r.text[:160])
    r = client.post(f"/api/holidays/{cal_id}/dates", json={"date_str": "2027-7-4", "name": "Fourth"}, headers=admin)
    check("validation: a holiday date is stored zero-padded, as it is matched", r.status_code == 201 and r.json()["date_str"] == "2027-07-04", r.text[:200])
    r = client.post(f"/api/holidays/{cal_id}/dates", json={"date_str": "2027-07-04", "name": "Again"}, headers=admin)
    check("validation: the same date twice in one calendar is refused", r.status_code == 409, r.text[:200])

    weekly = {"name": "W1", "window_type": "weekly", "days_of_week": "sundy", "start_time": "02:00", "end_time": "04:00"}
    r = client.post("/api/maintenance", json=weekly, headers=admin)
    check("validation: a weekly window with a misspelt day is refused (it used to mean every day)", r.status_code == 422, r.text[:200])
    r = client.post("/api/maintenance", json=dict(weekly, days_of_week="sun", end_time="02:00"), headers=admin)
    check("validation: a weekly window whose start and end are the same is refused", r.status_code == 400, r.text[:200])
    r = client.post("/api/maintenance", json=dict(weekly, days_of_week="sun", customer_id=98765), headers=admin)
    check("validation: a window for a Client Folder that does not exist is refused", r.status_code == 400, r.text[:200])
    r = client.post("/api/maintenance", json=dict(weekly, days_of_week="sat,sun"), headers=admin)
    check("validation: a valid weekly window is created", r.status_code == 201, r.text[:200])
    w_id = r.json()["id"]
    r = client.put(f"/api/maintenance/{w_id}", json={"start_time": "04:00"}, headers=admin)
    check("validation: an update is checked against the whole window too", r.status_code == 400, r.text[:200])

    # Built-in records and conflicts
    with get_db_context() as db:
        generic_id = db.query(Customer).filter(Customer.code == "GENERIC").first().id
        serial_id = db.query(BatchQueue).filter(BatchQueue.name == "Single-Thread-Serial").first().id
    r = client.put(f"/api/customers/{generic_id}", json={"code": "X"}, headers=admin)
    check("built-in: the Generic folder cannot be re-coded (the server would not start again)", r.status_code == 400, r.text[:200])
    r = client.put(f"/api/queues/{serial_id}", json={"name": "Renamed"}, headers=admin)
    check("built-in: a built-in queue cannot be renamed", r.status_code == 400, r.text[:200])
    r = client.post("/api/customers", json={"name": "Dup", "code": "DUP"}, headers=admin)
    dup_id = r.json()["id"]
    r = client.post("/api/customers", json={"name": "Dup", "code": "DUP2", "is_generic": True}, headers=admin)
    check("conflict: a duplicate Client Folder name is a 409", r.status_code == 409, r.text[:200])
    r = client.post("/api/customers", json={"name": "NotGeneric", "code": "NG", "is_generic": True, "is_paused": True}, headers=admin)
    check("built-in: a new folder cannot make itself 'generic' or start paused", r.status_code == 201 and r.json()["is_generic"] is False and r.json()["is_paused"] is False, r.text[:200])
    r = client.post("/api/queues", json={"name": "StartsPaused", "max_concurrency": 1, "is_paused": True}, headers=admin)
    check("queue: one made paused is paused at once (not left active behind a 202)", r.status_code == 201 and r.json()["is_paused"] is True, r.text[:200])
    r = client.put(f"/api/customers/{dup_id}", json={"name": None}, headers=admin)
    check("conflict: an update cannot blank a required field", r.status_code in (400, 422), r.text[:200])
    r = client.put(f"/api/customers/{dup_id}", json={"default_queue_id": 98765}, headers=admin)
    check("validation: a folder cannot point at a queue that does not exist", r.status_code == 400, r.text[:200])

    # Deletes do not leave dangling references
    r = client.post("/api/queues", json={"name": "CC-Queue", "max_concurrency": 1}, headers=admin)
    q_id = r.json()["id"]
    r = client.post("/api/jobs", json=job_body("uses-queue-and-cal", queue_id=q_id, holiday_calendar_id=cal_id), headers=admin)
    user_job = r.json()["id"]
    r = client.delete(f"/api/queues/{q_id}", headers=admin)
    check("delete: a queue a job still uses cannot be deleted", r.status_code == 409 and "uses-queue-and-cal" in r.text, r.text[:200])
    r = client.delete(f"/api/holidays/{cal_id}", headers=admin)
    check("delete: a calendar a job still observes cannot be deleted", r.status_code == 409 and "uses-queue-and-cal" in r.text, r.text[:200])
    run_id = asyncio.run(JobSchedulerEngine().enqueue_job(user_job, trigger_type="manual"))
    with get_db_context() as db:
        queued_in = db.query(JobRun).filter(JobRun.id == run_id).first().queue_name
    r = client.put(f"/api/queues/{q_id}", json={"name": "CC-Queue-2"}, headers=admin)
    with get_db_context() as db:
        check("rename: a waiting run follows its queue's new name (it keeps the queue's limit)",
              r.status_code == 200 and queued_in == "CC-Queue" and db.query(JobRun).filter(JobRun.id == run_id).first().queue_name == "CC-Queue-2",
              f"{r.status_code} {queued_in}")

    # A job with an active run cannot be deleted
    r = client.delete(f"/api/jobs/{user_job}", headers=admin)
    check("delete: a job with a queued run cannot be deleted", r.status_code == 409 and "queued or running" in r.text, r.text[:200])
    with get_db_context() as db:
        db.query(JobRun).filter(JobRun.id == run_id).update({"status": "cancelled"})
    r = client.post("/api/jobs", json=job_body("chains-to-it", on_success_job_ids=[user_job]), headers=admin)
    upstream = r.json()["id"]
    r = client.delete(f"/api/jobs/{user_job}", headers=oper)
    check("delete: a job that has run logs needs the purge permission", r.status_code == 403, r.text[:200])
    r = client.delete(f"/api/jobs/{user_job}", headers=admin)
    with get_db_context() as db:
        up = db.query(Job).filter(Job.id == upstream).first()
        check("delete: a deleted job is taken out of the workflow chains that pointed at it, with a version",
              r.status_code == 204 and up.get_on_success_job_ids_list() == [] and (up.version or 1) == 2, f"{r.status_code} {up.on_success_job_ids} v{up.version}")
    r = client.get("/api/job-changes/deleted-jobs", headers=admin)
    check("history: deleted jobs can be listed", r.status_code == 200 and any(d["job_name"] == "uses-queue-and-cal" for d in r.json()), r.text[:200])
    r = client.delete(f"/api/queues/{q_id}", headers=admin)
    check("delete: the queue can go once nothing uses it", r.status_code == 204, r.text[:200])

    # Lists
    r = client.get("/api/jobs?summary=true&limit=1", headers=admin)
    check("lists: summary=true leaves out script text, with paging and a total",
          r.status_code == 200 and len(r.json()) == 1 and all(j["script_content"] is None for j in r.json())
          and int(r.headers.get("X-Total-Count", "0")) >= 2, f"{r.status_code} {r.headers.get('X-Total-Count')}")
    r = client.get(f"/api/jobs/{upstream}", headers=admin)
    check("lists: a single job still comes with its script", "v1" in (r.json().get("script_content") or ""))


def test_pause_and_overrides(client, admin, oper):
    add_user("runner", "job_runner")
    add_user("author", "job_author")
    runner, author = login(client, "runner"), login(client, "author")

    r = client.post("/api/customers", json={"name": "Pause Folder", "code": "PF"}, headers=admin)
    folder = r.json()["id"]
    r = client.post("/api/jobs", json=job_body("pause-job", customer_id=folder, parameters_schema=[
        {"name": "REGION", "label": "Region", "required": True, "options": ["east", "west"]},
        {"name": "COUNT", "type": "number"},
    ]), headers=admin)
    job_id = r.json()["id"]

    # explicit, repeatable state
    r1 = client.post(f"/api/customers/{folder}/toggle-pause", json={"paused": True, "reason": "incident 42"}, headers=runner)
    r2 = client.post(f"/api/customers/{folder}/toggle-pause", json={"paused": True}, headers=oper)
    check("pause: asking for 'paused' twice leaves the folder paused (a blind toggle would resume it)",
          r1.status_code == 200 and r2.status_code == 200 and r2.json()["is_paused"] is True, f"{r1.text[:120]} {r2.text[:120]}")
    paused = audit_rows("CUSTOMER_PAUSED")
    check("pause: audited once, with the reason and the new state", len(paused) == 1 and "incident 42" in paused[0][2] and '"is_paused"' in paused[0][2], str(paused))
    r = client.put(f"/api/customers/{folder}", json={"is_paused": False}, headers=author)
    check("pause: the general update cannot resume a folder without the 'operate' permission", r.status_code == 403, r.text[:200])
    with get_db_context() as db:
        check("pause: a pause is a version of the folder", db.query(ConfigRevision).filter(
            ConfigRevision.object_type == "customer", ConfigRevision.object_id == folder, ConfigRevision.action == "paused").count() == 1)

    # run-time parameters
    r = client.post(f"/api/jobs/{job_id}/run", json={"runtime_params": {"REGION": "east", "EXTRA": "x"}}, headers=runner)
    check("params: a name the job does not declare is refused", r.status_code == 400 and "EXTRA" in r.text, r.text[:200])
    r = client.post(f"/api/jobs/{job_id}/run", json={"runtime_params": {"REGION": "north"}}, headers=runner)
    check("params: a value outside the declared choices is refused", r.status_code == 400, r.text[:200])
    r = client.post(f"/api/jobs/{job_id}/run", json={"runtime_params": {"REGION": "east", "COUNT": "many"}}, headers=runner)
    check("params: a number parameter must be a number", r.status_code == 400, r.text[:200])
    r = client.post(f"/api/jobs/{job_id}/run", json={"runtime_params": {}}, headers=runner)
    check("params: a required parameter must be given", r.status_code == 400, r.text[:200])

    # a manual run in a paused folder
    good = {"runtime_params": {"REGION": "east", "COUNT": "3"}}
    r = client.post(f"/api/jobs/{job_id}/run", json=good, headers=runner)
    detail = r.json().get("detail") if r.status_code == 409 else {}
    check("override: a manual run in a paused folder is refused with a reason code", r.status_code == 409 and isinstance(detail, dict)
          and detail.get("code") == "folder_paused" and detail.get("window") == "Pause Folder", r.text[:200])
    r = client.post(f"/api/jobs/{job_id}/run", json=dict(good, override_blackout=True, override_reason="please"), headers=runner)
    check("override: a job_runner may not override", r.status_code == 403, r.text[:200])
    r = client.post(f"/api/jobs/{job_id}/run", json=dict(good, override_blackout=True, override_reason="no"), headers=oper)
    check("override: an override needs a real reason", r.status_code == 400, r.text[:200])
    with get_db_context() as db:
        check("override: nothing was queued by the refused calls", db.query(JobRun).filter(JobRun.job_id == job_id).count() == 0)
    client.post(f"/api/customers/{folder}/toggle-pause", json={"paused": False}, headers=oper)

    # a manual run in a blackout window
    now = datetime.now(timezone.utc)
    r = client.post("/api/maintenance", json={
        "name": "Freeze", "window_type": "one_time", "behavior": "hold",
        "start_at": (now - timedelta(hours=1)).isoformat(), "end_at": (now + timedelta(hours=1)).isoformat(),
    }, headers=admin)
    check("blackout: a one-time window is created", r.status_code == 201 and r.json()["is_currently_active"] is True, r.text[:200])
    window = r.json()["id"]
    r = client.post(f"/api/jobs/{job_id}/run", json=good, headers=oper)
    check("blackout: a manual run inside a blackout window is refused", r.status_code == 409 and r.json()["detail"].get("code") == "blackout_active"
          and r.json()["detail"].get("window") == "Freeze", r.text[:200])
    r = client.post(f"/api/jobs/{job_id}/run", json=dict(good, override_blackout=True, override_reason="payroll re-run, ticket 7"), headers=oper)
    run_id = r.json().get("run_id") if r.status_code == 200 else None
    with get_db_context() as db:
        run = db.query(JobRun).filter(JobRun.id == run_id).first() if run_id else None
        check("blackout: with an override and a reason it runs, and the run carries the reason",
              r.status_code == 200 and run is not None and "ticket 7" in (run.override_note or "") and "Freeze" in (run.override_note or ""), r.text[:200])
        if run is not None:
            run.status = "cancelled"
    over = audit_rows("BLACKOUT_OVERRIDDEN")
    check("blackout: the override is an audit event of its own", len(over) == 1 and over[0][0] == "oper" and "ticket 7" in over[0][2], str(over))
    trig = audit_rows("JOB_TRIGGERED")
    check("params: the run's audit row names the parameters and a hash of their values, not the values",
          bool(trig) and "sha256" in trig[-1][2] and "COUNT" in trig[-1][2] and "east" not in trig[-1][2], str(trig[-1:]))

    # switching a window off needs more than 'operate'
    r = client.post(f"/api/maintenance/{window}/toggle", json={"active": False}, headers=runner)
    check("blackout: a job_runner cannot switch a blackout window off", r.status_code == 403, r.text[:200])
    with get_db_context() as db:
        check("blackout: the window is still on", db.query(MaintenanceWindow).filter(MaintenanceWindow.id == window).first().is_active is True)
    r = client.post(f"/api/maintenance/{window}/toggle", json={"active": False, "reason": "freeze over"}, headers=oper)
    check("blackout: someone who manages windows can", r.status_code == 200 and r.json()["is_active"] is False, r.text[:200])
    r = client.post(f"/api/maintenance/{window}/toggle", json={"active": True}, headers=runner)
    check("blackout: a job_runner can switch one on", r.status_code == 200 and r.json()["is_active"] is True, r.text[:200])
    client.delete(f"/api/maintenance/{window}", headers=admin)

    # job pause / resume are versions
    r = client.post(f"/api/jobs/{job_id}/toggle", json={"enabled": False, "reason": "bad data"}, headers=runner)
    r2 = client.post(f"/api/jobs/{job_id}/toggle", json={"enabled": False}, headers=runner)
    check("job pause: explicit and repeatable", r.status_code == 200 and r2.status_code == 200 and r2.json()["is_enabled"] is False
          and r2.json()["version"] == r.json()["version"], f"{r.text[:100]}")
    with get_db_context() as db:
        last = db.query(JobRevision).filter(JobRevision.job_id == job_id).order_by(JobRevision.id.desc()).first()
        check("job pause: recorded as a version by the person who paused", last.action == "paused" and last.author == "runner" and last.note == "bad data",
              f"{last.action} {last.author}")

    # retention floor
    r = client.put(f"/api/jobs/{job_id}", json={"log_retention_max_runs": 1}, headers=oper)
    check("retention: an operator cannot set 'keep 1 run' (a way to erase output)", r.status_code == 403, r.text[:200])
    r = client.put(f"/api/jobs/{job_id}", json={"log_retention_max_runs": 0}, headers=oper)
    check("retention: unlimited is always allowed", r.status_code == 200, r.text[:200])
    r = client.post("/api/runs/prune", headers=oper)
    check("retention: pruning run logs by hand needs the purge permission", r.status_code == 403, r.text[:200])

    # the folder's script folder is an administrator's setting
    r = client.put(f"/api/customers/{folder}", json={"default_script_folder": "C:\\"}, headers=oper)
    check("script folder: only an administrator may point a Client Folder's script folder somewhere", r.status_code == 403, r.text[:200])
    settings.JOB_SCRIPT_ROOTS = str(Path(_TMP_DIR) / "roots")
    r = client.put(f"/api/customers/{folder}", json={"default_script_folder": str(Path(_TMP_DIR) / "elsewhere")}, headers=admin)
    check("script folder: with script roots in force it must lie inside one", r.status_code == 400, r.text[:200])
    r = client.put(f"/api/customers/{folder}", json={"default_script_folder": str(Path(_TMP_DIR) / "roots" / "pf")}, headers=admin)
    check("script folder: a folder inside a root is accepted", r.status_code == 200, r.text[:200])
    settings.JOB_SCRIPT_ROOTS = ""

    # folder delete cleans up restrictions
    r = client.post("/api/customers", json={"name": "Doomed", "code": "DOOM"}, headers=admin)
    doomed = r.json()["id"]
    add_user("only-doomed", "viewer", scope=[doomed])
    add_user("two-folders", "viewer", scope=[doomed, folder])
    r = client.post("/api/jobs", json=job_body("doomed-job", customer_id=doomed), headers=admin)
    doomed_job = r.json()["id"]
    r = client.delete(f"/api/customers/{doomed}", headers=admin)
    check("folder delete: refused while an account is restricted to that folder alone", r.status_code == 409 and "only-doomed" in r.text, r.text[:200])
    with get_db_context() as db:
        db.query(User).filter(User.username == "only-doomed").delete()
    r = client.delete(f"/api/customers/{doomed}", headers=admin)
    with get_db_context() as db:
        two = db.query(User).filter(User.username == "two-folders").first()
        moved = db.query(Job).filter(Job.id == doomed_job).first()
        rev = db.query(JobRevision).filter(JobRevision.job_id == doomed_job).order_by(JobRevision.id.desc()).first()
        check("folder delete: the folder is removed from account restrictions that named it",
              r.status_code == 204 and json.loads(two.allowed_customer_ids) == [folder], f"{r.status_code} {two.allowed_customer_ids}")
        check("folder delete: each moved job gets a version saying so", moved.customer_id != doomed and rev.action == "moved" and moved.version == 2,
              f"{rev.action} v{moved.version}")
    return folder, job_id


def test_approval_rules(client, admin, oper):
    settings.JOB_CHANGE_APPROVAL_REQUIRED = True
    add_user("alice", "operator")
    add_user("bob", "job_approver")
    add_user("carol", "admin")
    alice, bob, carol = login(client, "alice"), login(client, "bob"), login(client, "carol")
    with get_db_context() as db:
        cred_a = Credential(name="svc-low", credential_type="domain_account", domain="CORP", username="svc_low")
        cred_b = Credential(name="svc-high", credential_type="domain_account", domain="CORP", username="svc_admin")
        db.add_all([cred_a, cred_b])
        db.flush()
        cred_a_id, cred_b_id = cred_a.id, cred_b.id
        f1, f2 = Customer(name="Appr One", code="AP1"), Customer(name="Appr Two", code="AP2")
        db.add_all([f1, f2])
        db.flush()
        f1_id, f2_id = f1.id, f2.id

    # --- what the reviewer is shown
    big = "\n".join(f"print({i})" for i in range(2600)) + "\nprint('the real payload')\n"
    r = client.post("/api/jobs", json=job_body("big-script", script_content=big, run_as_credential_id=cred_b_id, customer_id=f1_id), headers=alice)
    big_req = req_id_of(r)
    detail = client.get(f"/api/job-changes/requests/{big_req}", headers=bob).json()
    script = next(c for c in detail["changes"] if c["field"] == "script_content")
    check("review: a line comparison that was cut says so and gives the full count",
          script.get("line_diff_truncated") is True and script.get("line_diff_total", 0) > 2600 and len(script["line_diff"]) == 2000, str({k: script.get(k) for k in ("line_diff_truncated", "line_diff_total")}))
    check("review: the complete text is there to be read even when the comparison is cut", "the real payload" in script["after"])
    run_as = next(c for c in detail["changes"] if c["field"] == "run_as_credential_id")
    folder_change = next(c for c in detail["changes"] if c["field"] == "customer_id")
    check("review: an id is shown with what it names (the Run-As account, the folder)",
          "svc-high" in run_as.get("after_display", "") and "svc_admin" in run_as.get("after_display", "")
          and "Appr One" in folder_change.get("after_display", ""), f"{run_as} {folder_change}")
    check("review: the request says what kind of record it is about", detail.get("object_type") == "job" and detail.get("object_name") == "big-script")
    token = detail.get("review_token")
    check("review: a pending request comes with a review token", len(token or "") == 64)

    # --- the referenced record changes after the request was made
    with get_db_context() as db:
        db.query(Credential).filter(Credential.id == cred_b_id).update({"username": "svc_other"})
    r = client.post(f"/api/job-changes/requests/{big_req}/approve", json={"review_token": token}, headers=bob)
    check("refs: approval is refused when a record the change refers to has changed since", r.status_code == 409 and "run_as_credential_id" in r.text, r.text[:250])
    stale = client.get(f"/api/job-changes/requests/{big_req}", headers=bob).json()
    check("refs: and the request is shown as out of date", stale["stale"] is True and "run_as_credential_id" in (stale.get("stale_reason") or ""))
    with get_db_context() as db:
        db.query(Credential).filter(Credential.id == cred_b_id).update({"username": "svc_admin"})

    # --- two people
    r = client.post("/api/auth/api-keys", json={"name": "approver-key", "role": "job_approver"}, headers=carol)
    check("two people: (set-up) an approver API key is created", r.status_code in (200, 201) and r.json().get("raw_api_key"), r.text[:200])
    r = approve(client, {"X-API-Key": r.json()["raw_api_key"]}, big_req)
    check("two people: an API key cannot approve", r.status_code == 403 and "API key" in r.text, r.text[:200])
    r = client.post("/api/auth/api-keys", json={"name": "author-key", "role": "job_author"}, headers=carol)
    key_headers = {"X-API-Key": r.json()["raw_api_key"]}
    r = client.post("/api/jobs", json=job_body("filed-with-a-key"), headers=key_headers)
    key_req = req_id_of(r)
    check("two people: (set-up) a change can be filed with an API key", key_req is not None, r.text[:200])
    r = approve(client, carol, key_req)
    check("two people: the person who created an API key cannot approve a change filed with it", r.status_code == 403 and "You asked" in r.text, r.text[:200])
    r = approve(client, bob, key_req)
    check("two people: someone else can approve a change filed with an API key", r.status_code == 200, r.text[:200])
    r = client.post("/api/auth/users", json={"username": "dave", "password": PW, "role": "job_approver", "must_change_password": False}, headers=carol)
    dave = login(client, "dave")
    r = client.post("/api/jobs", json=job_body("carols-job"), headers=carol)
    carol_req = req_id_of(r)
    r = approve(client, dave, carol_req)
    check("two people: an approver the requester has just created cannot approve that requester's change", r.status_code == 403 and "set up" in r.text, r.text[:250])
    check("two people: the blocked approval is audited", len(audit_rows("JOB_CHANGE_SELF_APPROVAL_BLOCKED")) >= 1)
    r = approve(client, bob, carol_req)
    check("two people: an independent approver can", r.status_code == 200, r.text[:200])

    # --- the token ties the approval to what was reviewed
    r = approve(client, bob, big_req)
    check("token: the big-script request is approved once the reference is as it was filed", r.status_code == 200, r.text[:250])
    with get_db_context() as db:
        big_id = db.query(Job).filter(Job.name == "big-script").first().id
    r = client.put(f"/api/jobs/{big_id}", json={"description": "edit one"}, headers=alice)
    edit_req = req_id_of(r)
    token = client.get(f"/api/job-changes/requests/{edit_req}", headers=bob).json()["review_token"]
    settings.JOB_CHANGE_APPROVAL_REQUIRED = False
    client.post(f"/api/jobs/{big_id}/toggle", json={"enabled": False}, headers=oper)   # the job changes after the review
    settings.JOB_CHANGE_APPROVAL_REQUIRED = True
    r = client.post(f"/api/job-changes/requests/{edit_req}/approve", json={"review_token": token}, headers=bob)
    check("token: an approval for a job that changed after it was reviewed is refused", r.status_code == 409, r.text[:200])

    # the script file is part of what was reviewed
    import tempfile as _tf
    sf = Path(_tf.mkdtemp()) / "reviewed.ps1"
    sf.write_text("Write-Output 'reviewed'", encoding="utf-8")
    r = client.put(f"/api/jobs/{big_id}", json={"script_path": str(sf), "script_content": None}, headers=alice)
    file_req = req_id_of(r) if r.status_code == 202 else None
    if file_req:
        t1 = client.get(f"/api/job-changes/requests/{file_req}", headers=bob).json()["review_token"]
        sf.write_text("Write-Output 'swapped after review'", encoding="utf-8")
        t2 = client.get(f"/api/job-changes/requests/{file_req}", headers=bob).json()["review_token"]
        check("token: editing the script file after review changes the review token", t1 != t2)
    else:
        check("token: file-backed change request could be filed", False, r.text[:200])

    # --- optimistic locking
    current = client.get(f"/api/jobs/{big_id}", headers=alice).json()["version"]
    r = client.put(f"/api/jobs/{big_id}", json={"description": "late save", "expected_version": current - 1}, headers=alice)
    check("locking: a save against an older version of the job is refused", r.status_code == 409 and "version" in r.text, r.text[:200])
    r = client.put(f"/api/jobs/{big_id}", json={"description": "fresh save", "expected_version": current}, headers=alice)
    check("locking: a save against the current version goes through", r.status_code == 202, r.text[:200])
    fresh_req = req_id_of(r)

    # --- enabling an approved-disabled job is a change
    add_user("runner2", "job_runner")
    runner = login(client, "runner2")
    r = client.post(f"/api/jobs/{big_id}/toggle", json={"enabled": True}, headers=runner)
    check("enable: resuming a job that was paused by an operator is immediate", r.status_code == 200 and r.json()["is_enabled"] is True, r.text[:200])
    with get_db_context() as db:
        check("enable: and sets aside requests written against the earlier state",
              db.query(JobChangeRequest).filter(JobChangeRequest.id == fresh_req).first().status == "superseded")
    r = client.post("/api/jobs", json=job_body("born-disabled", is_enabled=False), headers=alice)
    approve(client, bob, req_id_of(r))
    with get_db_context() as db:
        born = db.query(Job).filter(Job.name == "born-disabled").first().id
    r = client.post(f"/api/jobs/{born}/toggle", json={"enabled": True}, headers=runner)
    check("enable: a job approved as disabled cannot be enabled by a job_runner", r.status_code == 403, r.text[:200])
    r = client.post(f"/api/jobs/{born}/toggle", json={"enabled": True}, headers=alice)
    check("enable: for someone who may edit jobs it becomes a change request", r.status_code == 202, r.text[:200])
    with get_db_context() as db:
        check("enable: the job stays disabled until approved", db.query(Job).filter(Job.id == born).first().is_enabled is False)

    # --- the requester must still be entitled
    r = client.put(f"/api/jobs/{born}", json={"description": "from someone leaving"}, headers=alice)
    leaver_req = req_id_of(r)
    with get_db_context() as db:
        db.query(User).filter(User.username == "alice").update({"is_active": False})
    r = approve(client, bob, leaver_req)
    check("requester: a request from an account that has since been disabled cannot be approved", r.status_code == 409 and "no longer" in r.text, r.text[:200])
    with get_db_context() as db:
        db.query(User).filter(User.username == "alice").update({"is_active": True, "role": "viewer"})
    r = approve(client, bob, leaver_req)
    check("requester: nor from one that no longer may edit jobs", r.status_code == 409 and "manage_jobs" in r.text, r.text[:200])
    with get_db_context() as db:
        db.query(User).filter(User.username == "alice").update({"role": "operator"})
        db.query(JobChangeRequest).filter(JobChangeRequest.id == leaver_req).update(
            {"requested_at": datetime.now(timezone.utc) - timedelta(days=settings.JOB_CHANGE_REQUEST_MAX_AGE_DAYS + 1)})
    alice = login(client, "alice")
    r = approve(client, bob, leaver_req)
    check("age: a request older than the limit cannot be approved", r.status_code == 409 and "days old" in r.text, r.text[:200])

    # --- a folder-scoped approver and what reaches outside their folders
    add_user("scoped-bob", "job_approver", scope=[f1_id])
    scoped = login(client, "scoped-bob")
    r = client.put(f"/api/jobs/{big_id}", json={"run_as_credential_id": cred_a_id}, headers=alice)
    cred_req = req_id_of(r)
    r = approve(client, scoped, cred_req)
    check("scope: a folder-scoped approver cannot approve a credential they could not have picked", r.status_code == 403 and "outside your assigned" in r.text, r.text[:250])
    r = approve(client, bob, cred_req)
    check("scope: an unrestricted approver can", r.status_code == 200, r.text[:200])

    # --- deleting with an active run, through approval
    with get_db_context() as db:
        db.query(JobChangeRequest).filter(JobChangeRequest.status == "pending").update({"status": "withdrawn"})
    run_id = asyncio.run(JobSchedulerEngine().enqueue_job(born, trigger_type="scheduled"))
    r = client.delete(f"/api/jobs/{born}", headers=alice)
    check("delete: a delete request for a job with a queued run is refused at once", r.status_code == 409, r.text[:200])
    with get_db_context() as db:
        db.query(JobRun).filter(JobRun.id == run_id).update({"status": "success"})
    r = client.delete(f"/api/jobs/{born}", headers=alice)
    del_req = req_id_of(r)
    run2 = asyncio.run(JobSchedulerEngine().enqueue_job(born, trigger_type="scheduled"))
    r = approve(client, carol, del_req)
    check("delete: approving a delete is refused while a run is queued", r.status_code == 409 and "queued or running" in r.text, r.text[:200])
    with get_db_context() as db:
        db.query(JobRun).filter(JobRun.id == run2).update({"status": "success"})
    r = approve(client, bob, del_req)
    check("delete: an approver who may not purge run history cannot approve deleting a job that has run", r.status_code == 403, r.text[:200])
    r = approve(client, carol, del_req)
    check("delete: an administrator can", r.status_code == 200, r.text[:200])

    # --- restore goes through today's validation
    r = client.post("/api/jobs", json=job_body("restore-me"), headers=alice)
    approve(client, bob, req_id_of(r))
    with get_db_context() as db:
        job = db.query(Job).filter(Job.name == "restore-me").first()
        restore_id = job.id
        bad = json.loads(db.query(JobRevision).filter(JobRevision.job_id == restore_id).first().snapshot)
        bad["holiday_behavior"] = "<img src=x>"
        bad["allowed_days"] = "funday"
        db.add(JobRevision(job_id=restore_id, job_name="restore-me", version=77, action="updated", snapshot=json.dumps(bad),
                           changed_fields="[]", author="legacy"))
    r = client.post(f"/api/job-changes/jobs/{restore_id}/versions/77/restore", headers=alice)
    check("restore: an old version holding values that are no longer accepted is not brought back", r.status_code == 422 and "holiday_behavior" in r.text, r.text[:250])

    # --- history text and its removal
    add_user("vera", "viewer")
    vera = login(client, "vera")
    r = client.get(f"/api/job-changes/jobs/{big_id}/versions/1", headers=vera)
    check("history: a plain viewer sees that a script changed, not its text", r.status_code == 200 and "the real payload" not in r.text
          and "[removed; sha256" in r.json()["snapshot"]["script_content"], r.text[:200])
    r = client.get(f"/api/job-changes/jobs/{big_id}/versions/1", headers=bob)
    check("history: an approver reads it in full, and that read is audited", "the real payload" in r.json()["snapshot"]["script_content"]
          and len(audit_rows("JOB_VERSION_VIEWED")) >= 1)
    r = client.post(f"/api/job-changes/jobs/{big_id}/versions/1/redact", json={"reason": "a password was typed into the script"}, headers=bob)
    check("history: only an administrator can remove a version's text", r.status_code == 403, r.text[:200])
    r = client.post(f"/api/job-changes/jobs/{big_id}/versions/1/redact", json={"reason": "a password was typed into the script"}, headers=carol)
    after = client.get(f"/api/job-changes/jobs/{big_id}/versions/1", headers=bob).json()
    check("history: an administrator can; the text is gone, the fingerprint stays", r.status_code == 200 and "the real payload" not in json.dumps(after)
          and len(after["definition_sha256"]) == 64 and after["redacted"] is True, r.text[:200])
    r = client.post(f"/api/job-changes/requests/{big_req}/redact", json={"reason": "same password, in the request"}, headers=carol)
    with get_db_context() as db:
        stored = db.query(JobChangeRequest).filter(JobChangeRequest.id == big_req).first().payload
    check("history: a decided request's text can be removed too", r.status_code == 200 and "the real payload" not in stored and "sha256" in stored, r.text[:200])

    # --- lists
    r = client.get("/api/job-changes/requests?limit=2&offset=1", headers=bob)
    check("lists: change requests page with limit / offset and report the total", r.status_code == 200 and len(r.json()) == 2
          and int(r.headers.get("X-Total-Count", "0")) > 3, f"{len(r.json())} {r.headers.get('X-Total-Count')}")
    check("lists: an unknown status filter is refused", client.get("/api/job-changes/requests?status=nope", headers=bob).status_code == 400)
    return alice, bob, carol, f1_id


def test_governed_records(client, admin, alice, bob, carol, folder_id):
    """With approval on, the records around a job need a second person too."""
    def pending(resp):
        return resp.status_code == 202 and resp.json().get("pending_approval") is True

    # global variables
    r = client.post("/api/variables", json={"key": "CC_TARGET", "value": "server-a"}, headers=alice)
    check("variables: creating one waits for approval", pending(r) and r.json()["object_type"] == "variable", r.text[:200])
    with get_db_context() as db:
        check("variables: nothing exists until approved", db.query(GlobalVariable).filter(GlobalVariable.key == "CC_TARGET").first() is None)
    r2 = approve(client, alice, req_id_of(r))
    check("variables: the requester cannot approve it", r2.status_code == 403, r2.text[:200])
    r2 = approve(client, bob, req_id_of(r))
    check("variables: a second person can", r2.status_code == 200 and "version 1" in r2.json().get("message", ""), r2.text[:200])
    r = client.post("/api/variables", json={"key": "CC_TARGET", "value": "server-b"}, headers=alice)
    var_req = req_id_of(r)
    detail = client.get(f"/api/job-changes/requests/{var_req}", headers=bob).json()
    change = next((c for c in detail["changes"] if c["field"] == "value"), {})
    check("variables: the reviewer sees the old and the new value", change.get("before") == "server-a" and change.get("after") == "server-b"
          and detail["object_type"] == "variable" and detail["object_name"] == "CC_TARGET", str(detail)[:300])
    with get_db_context() as db:
        check("variables: the value is unchanged while the request waits", db.query(GlobalVariable).filter(GlobalVariable.key == "CC_TARGET").first().value == "server-a")
    approve(client, bob, var_req)
    with get_db_context() as db:
        gv = db.query(GlobalVariable).filter(GlobalVariable.key == "CC_TARGET").first()
        revs = db.query(ConfigRevision).filter(ConfigRevision.object_type == "variable", ConfigRevision.object_id == gv.id).order_by(ConfigRevision.id).all()
        check("variables: approved, applied, and versioned with author and approver", gv.value == "server-b" and [x.version for x in revs] == [1, 2]
              and revs[-1].author == "alice" and revs[-1].approved_by == "bob", f"{gv.value} {[(x.version, x.author, x.approved_by) for x in revs]}")
        var_id = gv.id
    approved = audit_rows("CHANGE_APPROVED")
    check("variables: the audit row carries the old and new value", bool(approved) and "server-a" in approved[-1][2] and "server-b" in approved[-1][2], str(approved[-1:])[:300])
    r = client.get(f"/api/job-changes/objects/variable/{var_id}/versions", headers=bob)
    check("variables: the history can be read", r.status_code == 200 and len(r.json()["versions"]) == 2, r.text[:200])

    # Client Folder: execution defaults are governed, the rest is not
    r = client.put(f"/api/customers/{folder_id}", json={"description": "just a note"}, headers=alice)
    check("folders: a change that does not affect what jobs do is applied directly", r.status_code == 200 and r.json()["description"] == "just a note", r.text[:200])
    r = client.put(f"/api/customers/{folder_id}", json={"default_target_server": "other-host", "default_execution_mode": "remote_ssh"}, headers=alice)
    check("folders: changing where the folder's jobs run waits for approval", pending(r) and r.json()["object_type"] == "customer", r.text[:200])
    with get_db_context() as db:
        check("folders: the folder is unchanged while it waits", db.query(Customer).filter(Customer.id == folder_id).first().default_target_server is None)
    folder_req = req_id_of(r)
    with get_db_context() as db:
        db.query(Customer).filter(Customer.id == folder_id).update({"description": "changed underneath"})
    r = approve(client, bob, folder_req)
    check("folders: a request is refused when the folder changed after it was made", r.status_code == 409, r.text[:200])
    client.post(f"/api/job-changes/requests/{folder_req}/reject", json={"note": "resubmit"}, headers=bob)
    r = client.put(f"/api/customers/{folder_id}", json={"default_target_server": "other-host"}, headers=alice)
    r = approve(client, bob, req_id_of(r))
    with get_db_context() as db:
        check("folders: approved and applied", r.status_code == 200 and db.query(Customer).filter(Customer.id == folder_id).first().default_target_server == "other-host", r.text[:200])

    # queues
    r = client.post("/api/queues", json={"name": "Gov-Queue", "max_concurrency": 1}, headers=alice)
    check("queues: a new queue (which nothing uses yet) is created directly", r.status_code == 201, r.text[:200])
    q_id = r.json()["id"]
    r = client.put(f"/api/queues/{q_id}", json={"max_concurrency": 50}, headers=alice)
    check("queues: raising a queue's limit waits for approval", pending(r), r.text[:200])
    with get_db_context() as db:
        check("queues: the limit is unchanged while it waits", db.query(BatchQueue).filter(BatchQueue.id == q_id).first().max_concurrency == 1)

    # blackout windows and holiday dates
    r = client.post("/api/maintenance", json={"name": "Gov-Window", "window_type": "weekly", "days_of_week": "all",
                                              "start_time": "00:00", "end_time": "23:59", "behavior": "skip"}, headers=alice)
    check("windows: a catch-all 'skip' window cannot be created by one person", pending(r), r.text[:200])
    with get_db_context() as db:
        check("windows: it does not exist until approved", db.query(MaintenanceWindow).filter(MaintenanceWindow.name == "Gov-Window").first() is None)
    win_req = req_id_of(r)
    r = approve(client, bob, win_req)
    with get_db_context() as db:
        win = db.query(MaintenanceWindow).filter(MaintenanceWindow.name == "Gov-Window").first()
        check("windows: approved, it exists", r.status_code == 200 and win is not None and win.behavior == "skip", r.text[:200])
        win_id = win.id
    r = client.delete(f"/api/maintenance/{win_id}", headers=alice)
    check("windows: deleting one waits for approval too", pending(r), r.text[:200])
    approve(client, bob, req_id_of(r))
    with get_db_context() as db:
        check("windows: and is gone once approved", db.query(MaintenanceWindow).filter(MaintenanceWindow.id == win_id).first() is None)

    with get_db_context() as db:
        cal = db.query(HolidayCalendar).first()
        cal_id, date_count = cal.id, len(cal.dates)
    r = client.post(f"/api/holidays/{cal_id}/dates", json={"date_str": "2028-03-03", "name": "Extra day off"}, headers=alice)
    check("holidays: adding a holiday (jobs then skip that day) waits for approval", pending(r) and r.json()["object_type"] == "holiday_calendar", r.text[:200])
    with get_db_context() as db:
        check("holidays: the calendar is unchanged while it waits", len(db.query(HolidayCalendar).filter(HolidayCalendar.id == cal_id).first().dates) == date_count)
    r = approve(client, bob, req_id_of(r))
    with get_db_context() as db:
        dates = [d.date_str for d in db.query(HolidayCalendar).filter(HolidayCalendar.id == cal_id).first().dates]
        check("holidays: approved, the date is in the calendar", r.status_code == 200 and "2028-03-03" in dates and len(dates) == date_count + 1, r.text[:200])

    kinds = {x["object_type"] for x in client.get("/api/job-changes/requests?limit=1000", headers=bob).json()}
    check("requests: the list covers every kind of governed record", {"job", "variable", "customer", "queue", "maintenance_window", "holiday_calendar"} <= kinds, str(kinds))
    r = client.get("/api/job-changes/requests?object_type=variable", headers=bob)
    check("requests: and can be filtered by kind", r.status_code == 200 and r.json() and all(x["object_type"] == "variable" for x in r.json()))

    # with approval off again, the same changes apply directly and are still versioned and audited with values
    settings.JOB_CHANGE_APPROVAL_REQUIRED = False
    r = client.post("/api/variables", json={"key": "CC_TARGET", "value": "server-c"}, headers=alice)
    upd = audit_rows("VARIABLE_UPDATED")
    check("direct: a variable change is audited with its old and new value in the same step",
          r.status_code == 201 and bool(upd) and "server-b" in upd[-1][2] and "server-c" in upd[-1][2], f"{r.status_code} {upd[-1:]}")
    r = client.put(f"/api/queues/{q_id}", json={"max_concurrency": 3}, headers=alice)
    q_upd = audit_rows("QUEUE_UPDATED")
    check("direct: a queue change is audited with values", r.status_code == 200 and bool(q_upd) and '"max_concurrency"' in q_upd[-1][2], str(q_upd[-1:]))


def test_stream_ends_with_the_session():
    """The live-output stream (SSE) re-checks the account every few seconds and ends when it is no longer allowed in."""
    from app.api import runs as runs_api
    from app.database import SessionLocal
    from app.security import Principal

    with get_db_context() as db:
        user = User(username="streamer", password_hash=hash_password(PW), role="viewer", is_active=True)
        job = Job(name="stream-job", script_type="python", script_content="print(1)", schedule_type="manual")
        db.add_all([user, job])
        db.flush()
        run = JobRun(job_id=job.id, trigger_type="manual", status="running")
        db.add(run)
        db.flush()
        user_id, run_id = user.id, run.id
    principal = Principal(id=user_id, username="streamer", role="viewer", auth_method="bearer")

    async def watch():
        db = SessionLocal()
        try:
            response = await runs_api.stream_live_run_sse(run_id, principal, db)
        finally:
            db.close()
        chunks = []
        async for chunk in response.body_iterator:
            chunks.append(chunk if isinstance(chunk, str) else chunk.decode())
            if len(chunks) == 1:
                with get_db_context() as inner:   # the account is disabled while the stream is open
                    inner.query(User).filter(User.id == user_id).update({"is_active": False})
            if len(chunks) > 40:
                break
        return chunks

    chunks = asyncio.run(watch())
    check("stream: the live-output stream ends once the account behind it is disabled",
          len(chunks) <= 40 and "session ended" in chunks[-1], f"{len(chunks)} chunk(s); last: {chunks[-1][:80] if chunks else None}")
    with get_db_context() as db:
        db.query(JobRun).filter(JobRun.id == run_id).update({"status": "cancelled"})


def use_seeded_admin():
    """The seeded administrator must choose a new password at first sign-in; these tests sign in as it directly."""
    with get_db_context() as db:
        db.query(User).filter(User.username == "admin").update({"must_change_password": False})


def main():
    init_db()
    use_seeded_admin()
    with TestClient(app) as client:
        admin = login(client, "admin", ADMIN_PW)
        add_user("oper", "operator")
        oper = login(client, "oper")
        test_validation(client, admin, oper)
        test_pause_and_overrides(client, admin, oper)
        alice, bob, carol, folder_id = test_approval_rules(client, admin, oper)
        test_governed_records(client, admin, alice, bob, carol, folder_id)
    test_stream_ends_with_the_session()
    print()
    if FAILS:
        print(f"{len(FAILS)} FAILED:")
        for f in FAILS:
            print("  - " + f)
        return 1
    print("ALL CHANGE CONTROL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
