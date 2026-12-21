"""
Offline tests for the findings an audit judged only partly fixed (C136, G54, G60, C72, C121, C73).
Temp SQLite DB, no server, no network.

Covers:
  - C136: job versions are hash-chained; an edited version is reported, a redacted snapshot is not a break
  - G54:  automatic retention reduces old decided requests and old non-current job versions to hashes, with an audit row
  - G60:  with approval on, an open-ended queue pause / blackout switch-off needs approval; one with an auto-resume
          time within the limit does not and resumes by itself; a resume never needs approval
  - C72:  alerts enabled with no mail server / no recipient are reported
  - C121: refusals from the change-control routers carry {code, message}
  - C73:  the GCE deploy script sets backups, PITR and deletion protection; the guides carry the restore test and
          the append-only database role

Usage:  python test_partly_fixed_audit.py        Exit code: 0 = all passed, 1 = failures.
"""
import json
import os
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

_TMP_DIR = tempfile.mkdtemp(prefix="nexus_test_pfa_")
os.environ["DATABASE_URL"] = "sqlite:///" + (Path(_TMP_DIR) / "test_pfa.db").as_posix()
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
from sqlalchemy import text  # noqa: E402

from app import audit, job_versions  # noqa: E402
from app.config import settings  # noqa: E402
from app.database import engine, get_db_context, init_db  # noqa: E402
from app.models import AuditLog, BatchQueue, JobChangeRequest, JobRevision, MaintenanceWindow, User  # noqa: E402
from app.security import hash_password  # noqa: E402
from app.main import app  # noqa: E402

ROOT = Path(__file__).parent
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


def add_user(username, role):
    with get_db_context() as db:
        db.add(User(username=username, password_hash=hash_password(PW), role=role, is_active=True))


def approve(client, headers, req_id):
    detail = client.get(f"/api/job-changes/requests/{req_id}", headers=headers)
    token = detail.json().get("review_token") if detail.status_code == 200 else None
    return client.post(f"/api/job-changes/requests/{req_id}/approve", json={"review_token": token}, headers=headers)


def job_body(name, script="print('v1')\n"):
    return dict(name=name, script_type="python", script_content=script, schedule_type="manual")


def test_revision_chain_and_retention(client, admin):
    r = client.post("/api/jobs", json=job_body("chain-job", "print('first secret text')\n"), headers=admin)
    job_id = r.json()["id"]
    client.put(f"/api/jobs/{job_id}", json={"script_content": "print('second secret text')\n"}, headers=admin)
    client.put(f"/api/jobs/{job_id}", json={"script_content": "print('third secret text')\n"}, headers=admin)
    audit.seal_revision_chain()
    result = audit.verify_audit_chain(full=True)
    rev = result.get("revisions") or {}
    check("C136: the job version chain is sealed and verifies", result["status"] == "ok" and (rev.get("rows_checked") or 0) >= 3,
          f"{result['status']} {rev} {result.get('problem')}")
    with get_db_context() as db:
        rows = db.query(JobRevision).filter(JobRevision.job_id == job_id).order_by(JobRevision.id).all()
        check("C136: every version row has a position and hash", all(x.chain_index and x.row_hash for x in rows), str([(x.chain_index, x.row_hash) for x in rows]))
        ids = [x.id for x in rows]

    # G54: retention
    # Nothing is backdated (the creation time is part of the chain): the purge is run as of a year and more later.
    future = datetime.now(timezone.utc) + timedelta(days=400)
    settings.JOB_VERSION_TEXT_RETENTION_DAYS = 365
    with get_db_context() as db:
        db.add(JobChangeRequest(kind="update", job_id=job_id, job_name="chain-job", status="rejected", requested_by="x",
                                payload=json.dumps({"script_content": "print('request secret')"}),
                                decided_at=datetime.now(timezone.utc), object_type="job", object_id=job_id))
    with get_db_context() as db:
        out = {"purged": job_versions.purge_old_text(db, now=future)}
        db.commit()
    check("G54: housekeeping reports what it reduced", out.get("purged", 0) >= 3, str(out))
    with get_db_context() as db:
        rows = db.query(JobRevision).filter(JobRevision.job_id == job_id).order_by(JobRevision.id).all()
        check("G54: old versions are reduced to hashes", all("secret text" not in x.snapshot for x in rows[:-1])
              and all(x.redacted_at is not None for x in rows[:-1]))
        check("G54: the current version stays in clear text", "third secret text" in rows[-1].snapshot and rows[-1].redacted_at is None)
        req = db.query(JobChangeRequest).filter(JobChangeRequest.job_name == "chain-job").first()
        check("G54: an old decided request is reduced", "request secret" not in (req.payload or "") and req.redacted_at is not None)
        n = db.query(AuditLog).filter(AuditLog.action == "CHANGE_TEXT_RETENTION_PURGE").count()
        check("G54: the purge is audited", n >= 1, str(n))
    audit.seal_revision_chain()
    result = audit.verify_audit_chain(full=True)
    check("C136/G54: reducing the text does not break the chain", result["status"] == "ok", f"{result['status']} {result.get('problem')}")
    settings.JOB_VERSION_TEXT_RETENTION_DAYS = 0

    # tamper with a version's author: reported
    # (the write-once trigger refuses this; a database owner who drops it is exactly what the chain still catches)
    from app.database import drop_revision_write_once
    with engine.begin() as conn:
        drop_revision_write_once(conn)
        conn.execute(text("UPDATE job_revisions SET author = 'mallory' WHERE id = :i"), {"i": ids[0]})
    result = audit.verify_audit_chain(full=True)
    check("C136: an edited job version is reported as a break",
          result["status"] == "broken" and any(p["chain"] == "revision" and p["kind"] == "edited" for p in result["problems"]),
          f"{result['status']} {result.get('problem')}")
    return job_id


def test_holds(client, admin, oper, approver):
    settings.JOB_CHANGE_APPROVAL_REQUIRED = True
    try:
        r = client.post("/api/queues", json={"name": "pfa-queue", "max_concurrency": 2}, headers=admin)
        qid = r.json()["id"]
        r = client.post(f"/api/queues/{qid}/toggle-pause", json={"paused": True, "reason": "freeze"}, headers=oper)
        check("G60: an open-ended queue pause needs approval", r.status_code == 202 and r.json().get("pending_approval") is True, r.text[:200])
        with get_db_context() as db:
            check("G60: ...and nothing is paused yet", db.query(BatchQueue).get(qid).is_paused is False)
        a = approve(client, approver, r.json()["change_request_id"])
        with get_db_context() as db:
            check("G60: approving it pauses the queue", a.status_code == 200 and db.query(BatchQueue).get(qid).is_paused is True, a.text[:200])
        r = client.post(f"/api/queues/{qid}/toggle-pause", json={"paused": False}, headers=oper)
        check("G60: resuming a queue never needs approval", r.status_code == 200 and r.json()["is_paused"] is False, r.text[:200])
        r = client.post(f"/api/queues/{qid}/toggle-pause", json={"paused": True, "resume_in_minutes": 30}, headers=oper)
        check("G60: a pause that resumes within the limit is an operator action", r.status_code == 200 and r.json()["is_paused"] is True, r.text[:200])
        r = client.post(f"/api/queues/{qid}/toggle-pause", json={"paused": True, "resume_in_minutes": 60 * 24 * 10}, headers=oper)
        check("G60: ...but a long one is not (already paused, so a no-op)", r.status_code == 200, r.text[:100])
        r = client.post(f"/api/queues/{qid}/toggle-pause", json={"paused": False, "resume_in_minutes": 5}, headers=oper)
        check("G60: an auto-resume time on a resume is refused", r.status_code == 400 and r.json()["detail"].get("code") == "invalid_request", r.text[:200])
        client.post(f"/api/queues/{qid}/toggle-pause", json={"paused": False}, headers=oper)
        r = client.post(f"/api/queues/{qid}/toggle-pause", json={"paused": True, "resume_in_minutes": 60 * 24 * 10}, headers=oper)
        check("G60: a pause beyond PAUSE_UNAPPROVED_MAX_HOURS needs approval", r.status_code == 202, r.text[:200])
        client.post(f"/api/queues/{qid}/toggle-pause", json={"paused": True, "resume_in_minutes": 30}, headers=oper)
        with get_db_context() as db:
            q = db.query(BatchQueue).get(qid)
            check("G60: the pause carries its auto-resume time", q.is_paused and q.state_revert_at is not None)
            q.state_revert_at = datetime.now(timezone.utc) - timedelta(minutes=1)
        n = job_versions.release_expired_holds()
        with get_db_context() as db:
            q = db.query(BatchQueue).get(qid)
            check("G60: an expired pause is released by the scheduler pass", n >= 1 and q.is_paused is False and q.state_revert_at is None, f"{n}")
            acts = [x.action for x in db.query(AuditLog).filter(AuditLog.action == "QUEUE_RESUMED").all()]
            check("G60: the auto-resume is audited", len(acts) >= 1)

        r = client.post("/api/maintenance", json={"name": "pfa-window", "window_type": "weekly", "days_of_week": "all",
                                                  "start_time": "01:00", "end_time": "02:00", "behavior": "hold"}, headers=admin)
        wid = r.json().get("id") if r.status_code in (200, 201) else None
        if wid is None and r.status_code == 202:
            wid_req = r.json()["change_request_id"]
            approve(client, approver, wid_req)
            with get_db_context() as db:
                wid = db.query(MaintenanceWindow).filter(MaintenanceWindow.name == "pfa-window").first().id
        r = client.post(f"/api/maintenance/{wid}/toggle", json={"active": False}, headers=oper)
        check("G60: switching a blackout window off with no end needs approval", r.status_code == 202, r.text[:200])
        a = approve(client, approver, r.json()["change_request_id"])
        with get_db_context() as db:
            check("G60: approving it switches the window off", a.status_code == 200 and db.query(MaintenanceWindow).get(wid).is_active is False, a.text[:200])
        r = client.post(f"/api/maintenance/{wid}/toggle", json={"active": True}, headers=oper)
        check("G60: switching a window back on needs no approval", r.status_code == 200 and r.json()["is_active"] is True, r.text[:200])
        r = client.post(f"/api/maintenance/{wid}/toggle", json={"active": False, "resume_in_minutes": 20}, headers=oper)
        check("G60: a short switch-off with an auto-resume time is immediate", r.status_code == 200 and r.json()["is_active"] is False, r.text[:200])
        with get_db_context() as db:
            db.query(MaintenanceWindow).filter(MaintenanceWindow.id == wid).update({"state_revert_at": datetime.now(timezone.utc) - timedelta(minutes=1)})
        job_versions.release_expired_holds()
        with get_db_context() as db:
            check("G60: the window switches itself back on", db.query(MaintenanceWindow).get(wid).is_active is True)
    finally:
        settings.JOB_CHANGE_APPROVAL_REQUIRED = False


def test_refusal_shape(client, approver, oper):
    # an already decided request
    with get_db_context() as db:
        rid = db.query(JobChangeRequest).filter(JobChangeRequest.status == "approved").first().id
    r = client.post(f"/api/job-changes/requests/{rid}/approve", json={"review_token": "x" * 10}, headers=approver)
    d = r.json().get("detail")
    check("C121: a refusal from the change router is {code, message}", r.status_code == 409 and isinstance(d, dict) and d.get("code") == "already_decided" and d.get("message"), r.text[:200])
    r = client.get("/api/job-changes/requests/999999", headers=approver)
    d = r.json().get("detail")
    check("C121: a not-found is structured too", r.status_code == 404 and isinstance(d, dict) and d.get("code") == "not_found", r.text[:200])
    r = client.delete("/api/queues/999999", headers=approver)
    d = r.json().get("detail")
    check("C121: queue/window/calendar/variable routers use the same shape", r.status_code == 404 and isinstance(d, dict) and d.get("code") == "not_found", r.text[:200])


def test_approval_claim(client, admin, approver):
    """C59: of two approvals of one request only the first wins; the change is applied once."""
    r = client.post("/api/jobs", json=job_body("claim-job"), headers=admin)
    jid = r.json()["id"]
    settings.JOB_CHANGE_APPROVAL_REQUIRED = True
    try:
        r = client.put(f"/api/jobs/{jid}", json={"script_content": "print('claimed')\n"}, headers=admin)
        rid = r.json().get("change_request_id")
        check("C59: the edit is saved as a request", r.status_code == 202 and rid, r.text[:150])
        detail = client.get(f"/api/job-changes/requests/{rid}", headers=approver).json()
        token = detail.get("review_token")
        # a rival decision lands after the first check but before the claim: simulate by flipping the row
        # underneath the second approval (the claim must notice and refuse, not apply the change again)
        from app.api import job_changes as jc
        real = jc._review_state

        def racing(db, req):
            state = real(db, req)
            with get_db_context() as other:
                other.query(JobChangeRequest).filter(JobChangeRequest.id == req.id).update({"status": "rejected"})
            return state
        jc._review_state = racing
        try:
            r = client.post(f"/api/job-changes/requests/{rid}/approve", json={"review_token": token}, headers=approver)
        finally:
            jc._review_state = real
        d = r.json().get("detail")
        check("C59: an approval that lost the race is refused with 409", r.status_code == 409 and isinstance(d, dict) and d.get("code") == "already_decided", r.text[:200])
        with get_db_context() as db:
            job = db.query(__import__("app.models", fromlist=["Job"]).Job).filter_by(id=jid).first()
            check("C59: and the change was not applied", "claimed" not in (job.script_content or ""))
            check("C59: the request keeps the other decision", db.query(JobChangeRequest).filter_by(id=rid).first().status == "rejected")
    finally:
        settings.JOB_CHANGE_APPROVAL_REQUIRED = False


def test_alert_delivery():
    from app.notifications import alert_delivery_problems
    saved = (settings.SMTP_ENABLED, settings.SMTP_HOST, settings.SMTP_FALLBACK_TO, settings.SECURITY_ALERT_TO)
    try:
        settings.SMTP_ENABLED, settings.SMTP_HOST, settings.SMTP_FALLBACK_TO, settings.SECURITY_ALERT_TO = True, "", "", ""
        p = alert_delivery_problems()
        check("C72: alerts on with no mail server and no recipient report both", len(p) == 2, str(p))
        settings.SMTP_HOST, settings.SMTP_FALLBACK_TO = "smtp.example.test", "ops@example.test"
        check("C72: nothing reported when both are set", alert_delivery_problems() == [])
        settings.SMTP_ENABLED = False
        settings.SMTP_HOST, settings.SMTP_FALLBACK_TO = "", ""
        check("C72: alerts switched off is not a warning", alert_delivery_problems() == [])
    finally:
        settings.SMTP_ENABLED, settings.SMTP_HOST, settings.SMTP_FALLBACK_TO, settings.SECURITY_ALERT_TO = saved
    from app.main import health_report
    check("C72: /health report builds with the warnings hook", isinstance(health_report()[0], dict))


def test_docs_and_scripts():
    gce = (ROOT / "gcp" / "deploy-gce-windows.ps1").read_text(encoding="utf-8")
    for flag in ("--backup-start-time", "--enable-point-in-time-recovery", "--deletion-protection", "--retained-backups-count"):
        check(f"C73: deploy-gce-windows.ps1 sets {flag}", flag in gce)
    cloud = (ROOT / "CLOUD_DEPLOYMENT_GUIDE_GCP_AWS.md").read_text(encoding="utf-8")
    win = (ROOT / "WINDOWS_SERVER_INSTALLATION_GUIDE.md").read_text(encoding="utf-8")
    check("C73: both guides have a restore test", "Restore test" in cloud and "Restore test" in win)
    check("C73: the cloud guide covers the GCE script", "deploy-gce-windows.ps1" in cloud and "point-in-time" in cloud)
    for name, doc in (("cloud", cloud), ("windows", win)):
        check(f"C136: the {name} guide explains an append-only database role", "REVOKE UPDATE, DELETE" in doc and "GRANT  SELECT, INSERT" in doc)


def main():
    init_db()
    with get_db_context() as db:
        db.query(User).filter(User.username == "admin").update({"must_change_password": False})
    with TestClient(app) as client:
        admin = login(client, "admin", ADMIN_PW)
        add_user("oper", "operator")
        add_user("appr", "admin")
        oper, approver = login(client, "oper"), login(client, "appr")
        test_revision_chain_and_retention(client, admin)
        test_holds(client, admin, oper, approver)
        test_refusal_shape(client, approver, oper)
        test_approval_claim(client, admin, approver)
    test_alert_delivery()
    test_docs_and_scripts()
    print()
    if FAILS:
        print(f"{len(FAILS)} FAILED:")
        for f in FAILS:
            print("  - " + f)
        return 1
    print("ALL PARTLY-FIXED AUDIT CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
