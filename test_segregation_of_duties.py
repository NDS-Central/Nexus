"""
Offline tests for job version history and change approval (code review findings F67 and F10).
Temp SQLite DB, no server, no network.

Covers:
  - every create / update / delete writes a version row with the full definition, the author and a script
    fingerprint; no-op saves write nothing; runs are stamped with the version they executed
  - version list, version detail with what changed (line comparison for scripts), restore of an earlier version
  - the history of a deleted job is kept, and a new job that reuses the id starts a fresh history
  - existing jobs get a starting version when the feature is introduced
  - approval mode: create / update / delete become change requests and nothing changes until approval; the
    requester cannot approve their own request; a different approver can; reject and withdraw; a request
    written against an older version cannot be approved; Client Folder scope applies
  - the new roles: job_runner can run but not change, job_author can change but not run, job_approver can
    only approve; operator cannot approve

Usage:  python test_segregation_of_duties.py        Exit code: 0 = all passed, 1 = failures.
"""
import asyncio
import json
import os
import sys
import tempfile
from pathlib import Path

_TMP_DIR = tempfile.mkdtemp(prefix="nexus_test_sod_")
os.environ["DATABASE_URL"] = "sqlite:///" + (Path(_TMP_DIR) / "test_sod.db").as_posix()
os.environ["SMTP_ENABLED"] = "false"
os.environ["SMS_ENABLED"] = "false"
os.environ["LICENSE_ENFORCEMENT"] = "false"
os.environ["AUTH_REQUIRED"] = "true"
os.environ["JOB_CHANGE_APPROVAL_REQUIRED"] = "false"
# A fixed admin password for the throwaway DB: otherwise init_db() generates one and overwrites the real
# .initial_admin_password.txt in the project folder.
ADMIN_PW = "Throwaway-Test-Admin-Pw-1"
os.environ["DEFAULT_ADMIN_PASSWORD"] = ADMIN_PW

from fastapi.testclient import TestClient  # noqa: E402

from app.config import settings  # noqa: E402
from app.database import _backfill_job_revisions, get_db_context, init_db  # noqa: E402
from app.models import AuditLog, Customer, Job, JobChangeRequest, JobRevision, JobRun, User  # noqa: E402
from app.scheduler import JobSchedulerEngine  # noqa: E402
from app.security import ROLE_PERMISSIONS, hash_password  # noqa: E402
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
    """Approves the way the console does: open the request, then send back the review token it returned."""
    detail = client.get(f"/api/job-changes/requests/{req_id}", headers=headers)
    token = detail.json().get("review_token") if detail.status_code == 200 else None
    body = {"review_token": token}
    if note:
        body["note"] = note
    return client.post(f"/api/job-changes/requests/{req_id}/approve", json=body, headers=headers)


def audit_actions():
    with get_db_context() as db:
        return [a.action for a in db.query(AuditLog).order_by(AuditLog.id.asc()).all()]


def test_version_history(client, admin):
    r = client.post("/api/jobs", json=job_body("hist-job", description="first"), headers=admin)
    check("history: a job is created as usual", r.status_code == 201 and r.json().get("version") == 1, r.text[:200])
    job_id = r.json()["id"]

    r = client.put(f"/api/jobs/{job_id}", json={"script_content": "print('v2')\nprint('same')\n", "timeout_seconds": 99}, headers=admin)
    check("history: an edit raises the version", r.status_code == 200 and r.json()["version"] == 2, r.text[:200])
    r = client.put(f"/api/jobs/{job_id}", json={"timeout_seconds": 99}, headers=admin)
    check("history: saving without changing anything adds no version", r.status_code == 200 and r.json()["version"] == 2, r.text[:200])

    r = client.get(f"/api/job-changes/jobs/{job_id}/versions", headers=admin)
    body = r.json()
    versions = body.get("versions", [])
    check("history: both versions are listed, newest first", r.status_code == 200 and [v["version"] for v in versions] == [2, 1], r.text[:300])
    check("history: each version names its author and action", versions and versions[0]["author"] == "admin"
          and versions[0]["action"] == "updated" and versions[1]["action"] == "created", str(versions)[:300])
    check("history: the edit lists exactly the fields that changed", versions and versions[0]["changed_fields"] == ["script_content", "timeout_seconds"],
          str(versions[0]["changed_fields"]) if versions else "")
    check("history: versions carry a script fingerprint that changes with the script",
          versions and len(versions[0]["definition_sha256"] or "") == 64 and versions[0]["definition_sha256"] != versions[1]["definition_sha256"])

    r = client.get(f"/api/job-changes/jobs/{job_id}/versions/2", headers=admin)
    detail = r.json()
    script_change = next((c for c in detail.get("changes", []) if c["field"] == "script_content"), None)
    check("history: a version shows old and new values", r.status_code == 200 and script_change is not None
          and "v1" in script_change["before"] and "v2" in script_change["after"], r.text[:300])
    check("history: scripts get a line-by-line comparison", script_change is not None and "-print('v1')" in script_change.get("line_diff", [])
          and "+print('v2')" in script_change.get("line_diff", []), str(script_change)[:300])
    check("history: a version holds the complete definition", detail.get("snapshot", {}).get("timeout_seconds") == 99
          and detail["snapshot"].get("name") == "hist-job")
    r = client.get(f"/api/job-changes/jobs/{job_id}/versions/7", headers=admin)
    check("history: an unknown version is a 404", r.status_code == 404)

    # A run records the version it executed.
    run_id = asyncio.run(JobSchedulerEngine().enqueue_job(job_id, trigger_type="manual"))
    with get_db_context() as db:
        check("history: a run is stamped with the job version it ran", db.query(JobRun).filter(JobRun.id == run_id).first().job_version == 2)
        db.query(JobRun).filter(JobRun.id == run_id).update({"status": "success"})
    r = client.get(f"/api/job-changes/jobs/{job_id}/versions", headers=admin)
    check("history: the list shows how many runs used each version", [v["runs"] for v in r.json()["versions"]] == [1, 0], r.text[:200])

    r = client.post(f"/api/job-changes/jobs/{job_id}/versions/1/restore", headers=admin)
    check("history: restoring an earlier version makes a new version", r.status_code == 200 and r.json()["version"] == 3
          and "v1" in r.json()["script_content"] and r.json()["timeout_seconds"] != 99, r.text[:300])
    r = client.get(f"/api/job-changes/jobs/{job_id}/versions", headers=admin)
    top = r.json()["versions"][0]
    check("history: the restore is recorded as a restore", top["action"] == "restored" and "version 1" in (top["note"] or ""), str(top))
    r = client.post(f"/api/job-changes/jobs/{job_id}/versions/1/restore", headers=admin)
    check("history: restoring the version already in place is refused", r.status_code == 400, r.text[:200])
    check("history: the restore is audited", "JOB_RESTORED" in audit_actions())

    r = client.delete(f"/api/jobs/{job_id}", headers=admin)
    check("history: delete still works", r.status_code == 204, r.text[:200])
    r = client.get(f"/api/job-changes/jobs/{job_id}/versions", headers=admin)
    body = r.json()
    check("history: a deleted job keeps its history", r.status_code == 200 and body["exists"] is False
          and body["versions"][0]["action"] == "deleted" and len(body["versions"]) == 4, r.text[:300])
    r = client.get(f"/api/job-changes/jobs/{job_id}/versions/3", headers=admin)
    check("history: a deleted job's script can still be read", r.status_code == 200 and "v1" in r.json()["snapshot"]["script_content"])

    # SQLite gives the id of the deleted job to the next one: its history must start fresh.
    r = client.post("/api/jobs", json=job_body("hist-job-2"), headers=admin)
    new_id = r.json()["id"]
    r2 = client.get(f"/api/job-changes/jobs/{new_id}/versions", headers=admin)
    check("history: a new job that reuses an id starts its own history", [v["version"] for v in r2.json()["versions"]] == [1]
          and r2.json()["job_name"] == "hist-job-2", f"id reused={new_id == job_id} {r2.text[:200]}")

    # Jobs that existed before the feature get a starting version.
    with get_db_context() as db:
        old = Job(name="pre-existing", script_type="python", script_content="print(0)", schedule_type="manual")
        db.add(old)
        db.flush()
        old_id = old.id
    _backfill_job_revisions()
    _backfill_job_revisions()
    r = client.get(f"/api/job-changes/jobs/{old_id}/versions", headers=admin)
    check("history: an existing job gets one starting version on upgrade", r.status_code == 200
          and [(v["version"], v["action"], v["author"]) for v in r.json()["versions"]] == [(1, "baseline", "system")], r.text[:300])
    r = client.put(f"/api/jobs/{old_id}", json={"description": "now edited"}, headers=admin)
    check("history: its first edit becomes version 2", r.status_code == 200 and r.json()["version"] == 2, r.text[:200])


def test_roles(client, admin):
    check("roles: only admin and job_approver can approve", {r for r, p in ROLE_PERMISSIONS.items() if "approve_jobs" in p} == {"admin", "job_approver"})
    check("roles: job_runner can run but not change", {"operate", "view"} == ROLE_PERMISSIONS["job_runner"])
    check("roles: job_author can change but not run", "manage_jobs" in ROLE_PERMISSIONS["job_author"] and "operate" not in ROLE_PERMISSIONS["job_author"])
    check("roles: job_approver can neither change nor run", not ({"manage_jobs", "operate"} & ROLE_PERMISSIONS["job_approver"]))

    for role in ("job_runner", "job_author", "job_approver"):
        r = client.post("/api/auth/users", json={"username": f"api-{role}", "password": PW, "role": role, "must_change_password": False}, headers=admin)
        check(f"roles: an administrator can create a {role} user", r.status_code in (200, 201), r.text[:200])

    runner, author = login(client, "api-job_runner"), login(client, "api-job_author")
    r = client.post("/api/jobs", json=job_body("role-job"), headers=runner)
    check("roles: a job_runner cannot create a job", r.status_code == 403, r.text[:120])
    r = client.post("/api/jobs", json=job_body("role-job"), headers=author)
    check("roles: a job_author can create a job", r.status_code == 201, r.text[:120])
    job_id = r.json()["id"]
    r = client.post(f"/api/jobs/{job_id}/run", headers=author)
    check("roles: a job_author cannot run a job", r.status_code == 403, r.text[:120])
    r = client.post(f"/api/jobs/{job_id}/toggle", headers=runner)
    check("roles: a job_runner can pause a job", r.status_code == 200, r.text[:120])
    r = client.put(f"/api/jobs/{job_id}", json={"description": "x"}, headers=runner)
    check("roles: a job_runner cannot edit a job", r.status_code == 403, r.text[:120])


def test_approval(client, admin):
    settings.JOB_CHANGE_APPROVAL_REQUIRED = True
    add_user("alice", "operator")
    add_user("bob", "job_approver")
    add_user("olga", "operator")
    alice, bob, olga = login(client, "alice"), login(client, "bob"), login(client, "olga")

    r = client.get("/api/job-changes/policy", headers=bob)
    check("approval: the policy endpoint says approval is on", r.status_code == 200 and r.json()["approval_required"] is True and r.json()["can_approve"] is True, r.text)
    check("approval: an operator is told they cannot approve", client.get("/api/job-changes/policy", headers=alice).json()["can_approve"] is False)

    # --- create
    r = client.post("/api/jobs", json=job_body("needs-approval"), headers=alice)
    check("approval: creating a job returns 'accepted, waiting'", r.status_code == 202 and r.json().get("pending_approval") is True, r.text[:200])
    req_id = r.json()["change_request_id"]
    with get_db_context() as db:
        check("approval: the job does not exist until approved", db.query(Job).filter(Job.name == "needs-approval").first() is None)
    r = client.post("/api/jobs", json=job_body("needs-approval"), headers=olga)
    check("approval: a second request for the same new name is refused", r.status_code == 409, r.text[:200])
    r = client.post("/api/jobs", json=job_body("bad", schedule_type="cron", schedule_value="not a cron"), headers=alice)
    check("approval: an invalid job is still refused straight away", r.status_code == 422, r.text[:200])

    r = client.get(f"/api/job-changes/requests/{req_id}", headers=bob)
    check("approval: the approver sees what the request would create", r.status_code == 200 and r.json()["kind"] == "create"
          and any(c["field"] == "script_content" and "v1" in c["after"] for c in r.json()["changes"]), r.text[:300])

    r = client.post(f"/api/job-changes/requests/{req_id}/approve", headers=alice)
    check("approval: an operator cannot approve", r.status_code == 403, r.text[:200])
    r = client.post(f"/api/job-changes/requests/{req_id}/approve", json={"note": "looks right"}, headers=bob)
    check("approval: approving without the review token is refused", r.status_code == 400 and "review_token" in r.text, r.text[:200])
    r = client.post(f"/api/job-changes/requests/{req_id}/approve", json={"review_token": "0" * 64}, headers=bob)
    check("approval: approving with a token that is not this request's is refused", r.status_code == 409, r.text[:200])
    r = approve(client, bob, req_id, "looks right")
    check("approval: a different person with approval rights can approve", r.status_code == 200 and r.json()["status"] == "approved", r.text[:300])
    with get_db_context() as db:
        job = db.query(Job).filter(Job.name == "needs-approval").first()
        job_id = job.id if job else None
        rev = db.query(JobRevision).filter(JobRevision.job_id == job_id).order_by(JobRevision.id.desc()).first() if job else None
        check("approval: the job now exists at version 1", job is not None and job.version == 1)
        check("approval: the version records author and approver separately", rev is not None and rev.author == "alice"
              and rev.approved_by == "bob" and rev.change_request_id == req_id, f"{rev and (rev.author, rev.approved_by)}")
        check("approval: the approver's account id and sign-in method are recorded", rev is not None and rev.approved_by_id is not None
              and rev.approver_auth_method == "bearer", f"{rev and (rev.approved_by_id, rev.approver_auth_method)}")
        creq = db.query(JobChangeRequest).filter(JobChangeRequest.id == req_id).first()
        check("approval: the request records who decided it and the token the approval was given for",
              creq.decided_by_id is not None and creq.decided_auth_method == "bearer" and len(creq.approved_review_token or "") == 64)
    r = client.post(f"/api/job-changes/requests/{req_id}/approve", headers=bob)
    check("approval: a request cannot be approved twice", r.status_code == 409, r.text[:200])

    # --- an administrator's own change needs someone else too
    r = client.put(f"/api/jobs/{job_id}", json={"script_content": "print('admin edit')\n"}, headers=admin)
    check("approval: an administrator's edit also waits", r.status_code == 202, r.text[:200])
    admin_req = r.json()["change_request_id"]
    with get_db_context() as db:
        check("approval: the job is unchanged while the edit waits", "v1" in db.query(Job).filter(Job.id == job_id).first().script_content)
    r = client.post(f"/api/job-changes/requests/{admin_req}/approve", headers=admin)
    check("approval: nobody can approve their own request, administrators included", r.status_code == 403, r.text[:200])
    check("approval: the blocked self-approval is audited", "JOB_CHANGE_SELF_APPROVAL_BLOCKED" in audit_actions())

    r = client.get(f"/api/job-changes/requests/{admin_req}", headers=bob)
    change = next((c for c in r.json()["changes"] if c["field"] == "script_content"), {})
    check("approval: the approver sees the script before and after", "v1" in (change.get("before") or "") and "admin edit" in (change.get("after") or "")
          and change.get("line_diff"), r.text[:300])
    r = client.get("/api/job-changes/requests?status=pending", headers=bob)
    check("approval: pending requests are listed", r.status_code == 200 and [x["id"] for x in r.json()] == [admin_req], r.text[:200])

    # A second request against the same version, then the first is approved: the second is out of date.
    r = client.put(f"/api/jobs/{job_id}", json={"description": "alice's idea"}, headers=alice)
    alice_req = r.json()["change_request_id"]
    r = approve(client, bob, admin_req)
    check("approval: the administrator's edit is applied once someone else approves", r.status_code == 200 and r.json()["result_version"] == 2, r.text[:300])
    with get_db_context() as db:
        check("approval: the job now has the new script", "admin edit" in db.query(Job).filter(Job.id == job_id).first().script_content)
        check("approval: a request written against the older version is set aside",
              db.query(JobChangeRequest).filter(JobChangeRequest.id == alice_req).first().status == "superseded")
    r = client.post(f"/api/job-changes/requests/{alice_req}/approve", headers=bob)
    check("approval: an out-of-date request cannot be approved", r.status_code == 409, r.text[:200])

    # A request that became stale without being set aside (edited directly in the database, mode toggled...).
    r = client.put(f"/api/jobs/{job_id}", json={"description": "second try"}, headers=alice)
    stale_req = r.json()["change_request_id"]
    with get_db_context() as db:
        db.query(Job).filter(Job.id == job_id).update({"version": 5})
    r = approve(client, bob, stale_req)
    check("approval: approval is refused when the job's version has moved on", r.status_code == 409 and "version" in r.text, r.text[:200])
    check("approval: the request detail flags it as out of date", client.get(f"/api/job-changes/requests/{stale_req}", headers=bob).json()["stale"] is True)

    # --- reject and withdraw
    r = client.post(f"/api/job-changes/requests/{stale_req}/reject", json={"note": "resubmit"}, headers=olga)
    check("approval: someone without approval rights cannot reject another person's request", r.status_code == 403, r.text[:200])
    r = client.post(f"/api/job-changes/requests/{stale_req}/reject", json={"note": "resubmit"}, headers=bob)
    check("approval: an approver can reject", r.status_code == 200 and r.json()["status"] == "rejected" and r.json()["decision_note"] == "resubmit", r.text[:200])
    r = client.put(f"/api/jobs/{job_id}", json={"description": "third try"}, headers=alice)
    mine = r.json()["change_request_id"]
    r = client.post(f"/api/job-changes/requests/{mine}/reject", headers=alice)
    check("approval: the requester can withdraw their own request", r.status_code == 200 and r.json()["status"] == "withdrawn", r.text[:200])

    # --- restore and delete also wait
    r = client.post(f"/api/job-changes/jobs/{job_id}/versions/1/restore", headers=alice)
    check("approval: restoring an earlier version also waits", r.status_code == 202, r.text[:200])
    restore_req = r.json()["change_request_id"]
    r = approve(client, bob, restore_req)
    with get_db_context() as db:
        rev = db.query(JobRevision).filter(JobRevision.change_request_id == restore_req).first()
        check("approval: an approved restore is recorded as a restore", r.status_code == 200 and rev is not None and rev.action == "restored"
              and "v1" in db.query(Job).filter(Job.id == job_id).first().script_content, r.text[:200])

    r = client.delete(f"/api/jobs/{job_id}", headers=alice)
    check("approval: deleting a job waits", r.status_code == 202, r.text[:200])
    del_req = r.json()["change_request_id"]
    with get_db_context() as db:
        check("approval: the job is still there while the delete waits", db.query(Job).filter(Job.id == job_id).first() is not None)
    r = approve(client, bob, del_req)
    with get_db_context() as db:
        check("approval: an approved delete removes the job", r.status_code == 200 and db.query(Job).filter(Job.id == job_id).first() is None, r.text[:200])
    r = client.get(f"/api/job-changes/jobs/{job_id}/versions", headers=bob)
    top = r.json()["versions"][0]
    check("approval: the deletion is in the history with author and approver", top["action"] == "deleted" and top["author"] == "alice" and top["approved_by"] == "bob", str(top))

    actions = audit_actions()
    check("approval: requests, approvals, rejections and withdrawals are audited",
          {"JOB_CHANGE_REQUESTED", "JOB_CHANGE_APPROVED", "JOB_CHANGE_REJECTED", "JOB_CHANGE_WITHDRAWN"} <= set(actions), str(set(actions)))

    # --- Client Folder scope
    with get_db_context() as db:
        c1, c2 = Customer(name="Folder One", code="F1"), Customer(name="Folder Two", code="F2")
        db.add_all([c1, c2])
        db.flush()
        c1_id, c2_id = c1.id, c2.id
    add_user("scoped-approver", "job_approver", scope=[c1_id])
    scoped = login(client, "scoped-approver")
    r = client.post("/api/jobs", json=job_body("folder-two-job", customer_id=c2_id), headers=alice)
    other_req = r.json()["change_request_id"]
    r = client.post(f"/api/job-changes/requests/{other_req}/approve", headers=scoped)
    check("approval: an approver cannot approve changes outside their Client Folders", r.status_code == 403, r.text[:200])
    check("approval: nor see them in the list", other_req not in [x["id"] for x in client.get("/api/job-changes/requests", headers=scoped).json()])
    r = client.post("/api/jobs", json=job_body("folder-one-job", customer_id=c1_id), headers=alice)
    r = approve(client, scoped, r.json()["change_request_id"])
    check("approval: and can approve changes inside them", r.status_code == 200, r.text[:200])

    # --- switching the mode off restores direct edits
    settings.JOB_CHANGE_APPROVAL_REQUIRED = False
    r = client.post("/api/jobs", json=job_body("direct-again"), headers=alice)
    check("approval: with the mode off, changes apply directly again", r.status_code == 201, r.text[:200])


def use_seeded_admin():
    """The seeded administrator must choose a new password at first sign-in; these tests sign in as it directly."""
    with get_db_context() as db:
        db.query(User).filter(User.username == "admin").update({"must_change_password": False})


def main():
    init_db()
    use_seeded_admin()
    with TestClient(app) as client:
        admin = login(client, "admin", ADMIN_PW)
        test_version_history(client, admin)
        test_roles(client, admin)
        test_approval(client, admin)
    print()
    if FAILS:
        print(f"{len(FAILS)} FAILED:")
        for f in FAILS:
            print("  - " + f)
        return 1
    print("ALL SEGREGATION OF DUTIES CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
