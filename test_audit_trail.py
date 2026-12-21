"""
Offline tests for the audit trail and execution evidence work (code review findings F12, F7, F71, F17).
Temp SQLite DB, no server, no network.

Covers:
  - run ledger: a finished run is recorded, and the record survives log retention, "clear history" and
    deletion of the job; scoping, filters, paging and CSV export; ledger catch-up for older databases
  - clearing run history is admin-only and audited with a count
  - job create/update/delete are audited in the same transaction, with old and new values and hashes for
    script text; manual runs record who started them and a definition fingerprint
  - every audit event carries the client address; deletes of variables and holidays are audited
  - audit log filters, paging, total count and CSV export; the read-only auditor role
  - the hash chain: intact after normal use, and detects an edited row and a removed row

Usage:  python test_audit_trail.py        Exit code: 0 = all passed, 1 = failures.
"""
import asyncio
import csv
import io
import json
import logging
import os
import sys
import tempfile
import time
from pathlib import Path

_TMP_DIR = tempfile.mkdtemp(prefix="nexus_test_audit_")
os.environ["DATABASE_URL"] = "sqlite:///" + (Path(_TMP_DIR) / "test_audit.db").as_posix()
os.environ["SMTP_ENABLED"] = "false"
os.environ["SMS_ENABLED"] = "false"
os.environ["LICENSE_ENFORCEMENT"] = "false"
os.environ["AUTH_REQUIRED"] = "true"
os.environ["JOB_CHANGE_APPROVAL_REQUIRED"] = "false"
# The outside copy of the audit trail goes to the test's own folder, not the project's logs folder.
os.environ["AUDIT_LOG_DIR"] = str(Path(_TMP_DIR) / "audit")
os.environ["AUDIT_EVENT_LOG"] = "false"
# A fixed admin password for the throwaway DB: otherwise init_db() generates one and overwrites the real
# .initial_admin_password.txt in the project folder.
ADMIN_PW = "Throwaway-Test-Admin-Pw-1"
os.environ["DEFAULT_ADMIN_PASSWORD"] = ADMIN_PW

from fastapi.testclient import TestClient  # noqa: E402

from app import audit  # noqa: E402
from app.database import Base, engine, get_db_context, init_db  # noqa: E402
from app.models import AuditLog, Customer, Job, JobRun, RunLedger, User, utcnow  # noqa: E402
from app.security import hash_password  # noqa: E402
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


def audit_rows(action=None):
    with get_db_context() as db:
        q = db.query(AuditLog)
        if action:
            q = q.filter(AuditLog.action == action)
        return [(a.id, a.actor, a.action, a.target_name, a.details, a.ip_address, a.chain_index, a.actor_id, a.auth_method)
                for a in q.order_by(AuditLog.id.asc()).all()]


def ledger_rows(**filters):
    """A run's closing rows (a run that was claimed also has a 'started' row; those are left out here)."""
    with get_db_context() as db:
        q = db.query(RunLedger).filter((RunLedger.phase.is_(None)) | (RunLedger.phase != "started"))
        for k, v in filters.items():
            q = q.filter(getattr(RunLedger, k) == v)
        return [{c.name: getattr(r, c.name) for c in RunLedger.__table__.columns} for r in q.order_by(RunLedger.id).all()]


def csv_export(text):
    """(data rows, manifest) of a CSV export: the last line is the manifest, not data."""
    rows = list(csv.DictReader(io.StringIO(text)))
    manifest = None
    if rows and rows[-1].get("id") == "#manifest":
        manifest = json.loads(list(rows[-1].values())[1])
        rows = rows[:-1]
    return rows, manifest


def verify(client, headers, **params):
    return client.post("/api/auth/audit-logs/verify", params=params or None, headers=headers)


def wait_for_run(client, headers, run_id, timeout=40):
    deadline = time.time() + timeout
    while time.time() < deadline:
        r = client.get(f"/api/runs/{run_id}", headers=headers)
        if r.status_code == 200 and r.json()["status"] not in ("queued", "running"):
            return r.json()
        time.sleep(0.3)
    return None


def test_jobs_and_ledger(client, admin, operator):
    with get_db_context() as db:
        folder = Customer(name="Acme", code="ACME")
        db.add(folder)
        db.flush()
        folder_id = folder.id

    script_v1 = "print('ledger test v1')"
    r = client.post("/api/jobs", json={"name": "ledger-job", "script_type": "python", "script_content": script_v1,
                                       "schedule_type": "manual", "customer_id": folder_id, "timeout_seconds": 60}, headers=operator)
    check("job: created by an operator", r.status_code in (200, 201), r.text[:300])
    jid = r.json()["id"]

    created = audit_rows("JOB_CREATED")
    check("audit: JOB_CREATED recorded with the actor", len(created) == 1 and created[0][1] == "oper", str(created))
    check("audit: JOB_CREATED carries the client address", bool(created) and created[0][5] == "testclient", str(created[0][5] if created else None))
    check("audit: JOB_CREATED carries actor id and sign-in method", bool(created) and created[0][7] is not None and created[0][8] == "bearer", str(created[0][7:] if created else None))
    check("audit: script text is not stored, only its hash", bool(created) and script_v1 not in (created[0][4] or "") and "sha256" in (created[0][4] or ""), (created[0][4] or "")[:200] if created else "")

    r = client.put(f"/api/jobs/{jid}", json={"timeout_seconds": 120, "script_content": "print('ledger test v2')", "description": "second"}, headers=operator)
    check("job: updated", r.status_code == 200, r.text[:300])
    upd = audit_rows("JOB_UPDATED")
    changes = {}
    if upd and "changes=" in (upd[0][4] or ""):
        changes = json.loads(upd[0][4].split("changes=", 1)[1])
    check("audit: update records old and new values", changes.get("timeout_seconds") == {"from": 60, "to": 120}, str(changes)[:300])
    check("audit: update records script change as two different hashes",
          "script_content" in changes and changes["script_content"]["from"]["sha256"] != changes["script_content"]["to"]["sha256"]
          and "ledger test" not in json.dumps(changes), str(changes.get("script_content")))
    check("audit: unchanged fields are not listed", "name" not in changes and "schedule_type" not in changes, str(list(changes)))

    r = client.put(f"/api/jobs/{jid}", json={"timeout_seconds": 0}, headers=operator)
    check("audit: a rejected update writes no audit row", r.status_code == 422 and len(audit_rows("JOB_UPDATED")) == 1)

    r = client.post(f"/api/jobs/{jid}/run", headers=operator)
    check("run: manual run queued", r.status_code == 200, r.text[:200])
    run_id = r.json().get("run_id")
    done = wait_for_run(client, admin, run_id)
    check("run: finished successfully", bool(done) and done["status"] == "success", str(done)[:300])

    led = ledger_rows(job_id=jid)
    check("ledger: the finished run is recorded once", len(led) == 1, str(len(led)))
    row = led[0] if led else {}
    check("ledger: records job, folder, status and exit code",
          row.get("job_name") == "ledger-job" and row.get("customer_name") == "Acme" and row.get("status") == "success" and row.get("exit_code") == 0, str(row))
    check("ledger: records who started the run", row.get("triggered_by") == "oper" and row.get("trigger_type") == "manual", str(row.get("triggered_by")))
    check("ledger: records start, finish and a definition fingerprint",
          bool(row.get("started_at")) and bool(row.get("finished_at")) and len(row.get("definition_sha256") or "") == 64, str(row))
    with get_db_context() as db:
        j = db.query(Job).filter(Job.id == jid).first()
        check("ledger: fingerprint matches the definition that ran", row.get("definition_sha256") == audit.job_definition_sha256(j))

    # --- clearing history
    r = client.delete("/api/runs/clear", headers=operator)
    check("clear: an operator may not clear run history", r.status_code == 403, str(r.status_code))
    with get_db_context() as db:
        check("clear: the refused call deleted nothing", db.query(JobRun).filter(JobRun.id == run_id).count() == 1)
    r = client.delete("/api/runs/clear", headers=admin)
    check("clear: an admin may", r.status_code == 204, str(r.status_code))
    with get_db_context() as db:
        check("clear: run logs are gone", db.query(JobRun).count() == 0)
    cleared = audit_rows("RUN_HISTORY_CLEARED")
    check("clear: audited with the number of runs removed", len(cleared) == 1 and "1 finished run" in (cleared[0][4] or "") and cleared[0][1] == "admin", str(cleared))
    check("ledger: the record survives clearing history", len(ledger_rows(job_id=jid)) == 1)

    # --- deleting the job
    r = client.post(f"/api/jobs/{jid}/run", headers=admin)
    run2 = r.json().get("run_id")
    wait_for_run(client, admin, run2)
    # SQLite gives the id of a deleted run to the next one; the ledger must keep both, not overwrite the first.
    check("ledger: a reused run id does not overwrite the earlier record",
          [x["triggered_by"] for x in ledger_rows(job_id=jid)] == ["oper", "admin"], str([(x["run_id"], x["triggered_by"]) for x in ledger_rows(job_id=jid)]))
    r = client.delete(f"/api/jobs/{jid}", headers=operator)
    check("job: someone who may not purge run history cannot delete a job that has run logs", r.status_code == 403 and "run log" in r.text, r.text[:200])
    r = client.delete(f"/api/jobs/{jid}", headers=admin)
    check("job: deleted", r.status_code == 204, str(r.status_code))
    deleted = audit_rows("JOB_DELETED")
    check("audit: JOB_DELETED records the run logs removed and the old definition",
          len(deleted) == 1 and "1 finished run log" in (deleted[0][4] or "") and "changes=" in (deleted[0][4] or ""), str(deleted)[:300])
    led = ledger_rows(job_id=jid)
    check("ledger: both runs survive deletion of the job, with its name", len(led) == 2 and all(x["job_name"] == "ledger-job" for x in led), str([(x["run_id"], x["job_name"]) for x in led]))

    # --- ledger API
    r = client.get("/api/runs/ledger?job_name=ledger-job", headers=admin)
    body = r.json() if r.status_code == 200 else {}
    check("ledger API: lists runs of a deleted job by name", r.status_code == 200 and body.get("total") == 2 and len(body.get("items", [])) == 2, r.text[:200])
    r = client.get("/api/runs/ledger?limit=1&offset=1", headers=admin)
    check("ledger API: pages with limit and offset", r.status_code == 200 and r.json()["total"] == 2 and len(r.json()["items"]) == 1, r.text[:200])
    r = client.get("/api/runs/ledger?format=csv", headers=admin)
    parsed, manifest = csv_export(r.text) if r.status_code == 200 else ([], None)
    finals = [p for p in parsed if p["phase"] != "started"]
    check("ledger API: CSV export has every row", r.status_code == 200 and "text/csv" in r.headers.get("content-type", "") and len(finals) == 2
          and finals[0]["job_name"] == "ledger-job" and {p["triggered_by"] for p in finals} == {"oper", "admin"}, r.text[:200])
    check("ledger API: the export carries the ledger's own row id and ends with a manifest",
          all(p["id"].isdigit() for p in parsed) and manifest is not None and manifest["rows"] == len(parsed)
          and len(manifest["body_sha256"]) == 64 and manifest["generated_by"] == "admin", str(manifest))
    check("ledger API: an export is itself audited", len(audit_rows("RUN_LEDGER_EXPORTED")) == 1)
    done = audit_rows("RUN_LEDGER_EXPORT_COMPLETED")
    check("ledger API: the end of the export records the rows really sent and the file's digest",
          len(done) == 1 and f'"rows_written": {len(parsed)}' in (done[0][4] or "") and manifest["body_sha256"] in (done[0][4] or ""), str(done)[:300])

    with get_db_context() as db:
        other = Customer(name="Other", code="OTHER")
        db.add(other)
        db.flush()
        db.add(User(username="scoped", password_hash=hash_password("Scoped-Pw-12345"), role="viewer",
                    auth_provider="local", allowed_customer_ids=json.dumps([other.id])))
    scoped = login(client, "scoped", "Scoped-Pw-12345")
    r = client.get("/api/runs/ledger", headers=scoped)
    check("ledger API: a folder-scoped user sees only their folders", r.status_code == 200 and r.json()["total"] == 0, r.text[:200])
    return folder_id


def test_ledger_catch_up():
    with get_db_context() as db:
        j = Job(name="old-job", script_type="python", script_content="print(1)", schedule_type="manual")
        db.add(j)
        db.flush()
        run = JobRun(job_id=j.id, trigger_type="scheduled", status="failed", exit_code=3, finished_at=utcnow())
        db.add(run)
        db.flush()
        rid = run.id
    with engine.begin() as conn:  # simulate a database from before the ledger existed
        conn.exec_driver_sql("DELETE FROM run_ledger WHERE job_name = 'old-job'")
        conn.exec_driver_sql(f"UPDATE job_runs SET ledger_id = NULL WHERE id = {rid}")
    check("catch-up: ledger row removed to simulate an older database", len(ledger_rows(job_name="old-job")) == 0)
    init_db()
    led = ledger_rows(job_name="old-job")
    check("catch-up: startup records runs that finished before the ledger existed",
          len(led) == 1 and led[0]["status"] == "failed" and led[0]["exit_code"] == 3 and led[0]["job_name"] == "old-job", str(led))
    init_db()
    check("catch-up: running it again adds nothing", len(ledger_rows(job_name="old-job")) == 1)
    removed = 0
    with get_db_context() as db:
        removed = audit.prune_run_ledger(db, 0)
    check("retention: 0 days keeps the ledger for ever", removed == 0)
    audit.seal_ledger_chain()
    with get_db_context() as db:
        total = db.query(RunLedger).count()
        kept_id = db.query(RunLedger.id).order_by(RunLedger.chain_index.desc()).first()[0]
    # Make everything except the newest row old, the way rows really age: from the start of the chain.
    with engine.begin() as conn:
        conn.exec_driver_sql(f"UPDATE run_ledger SET recorded_at = '2001-01-01 00:00:00.000000' WHERE id <> {kept_id}")
    with get_db_context() as db:
        removed = audit.prune_run_ledger(db, 5)
    check("retention: a retention below the minimum is raised to it, not applied as typed", removed == total - 1, f"{removed} of {total}")
    check("retention: rows older than the ledger retention are removed", len(ledger_rows(job_name="old-job")) <= 1, str(removed))
    pruned = audit_rows("RUN_LEDGER_PRUNED")
    detail = json.loads(pruned[-1][4]) if pruned else {}
    check("retention: the audit record says exactly what was removed",
          detail.get("rows") == total - 1 and detail.get("retention_days") == 400 and detail.get("configured_days") == 5
          and len(detail.get("sha256_of_removed_rows") or "") == 64 and detail.get("first_ledger_id") is not None, str(detail))
    result = audit.verify_audit_chain()
    check("retention: after a recorded prune the ledger chain still verifies (it starts where the prune left it)",
          not [p for p in result["problems"] if p["chain"] == "ledger"], str(result["problems"])[:300])


def test_other_events(client, admin):
    r = client.post("/api/variables", json={"key": "AUDIT_VAR", "value": "x"}, headers=admin)
    vid = r.json().get("id") if r.status_code in (200, 201) else None
    r = client.delete(f"/api/variables/{vid}", headers=admin)
    ev = audit_rows("VARIABLE_DELETED")
    check("audit: deleting a global variable is recorded", r.status_code == 204 and len(ev) == 1 and ev[0][3] == "AUDIT_VAR" and ev[0][5] == "testclient", f"{r.status_code} {ev}")

    r = client.post("/api/holidays", json={"name": "Audit Calendar"}, headers=admin)
    cid = r.json().get("id") if r.status_code in (200, 201) else None
    r = client.post(f"/api/holidays/{cid}/dates", json={"date_str": "2027-07-05", "name": "Observed"}, headers=admin)
    did = r.json().get("id") if r.status_code in (200, 201) else None
    r1 = client.delete(f"/api/holidays/{cid}/dates/{did}", headers=admin)
    r2 = client.delete(f"/api/holidays/{cid}", headers=admin)
    ev1, ev2 = audit_rows("HOLIDAY_DATE_REMOVED"), audit_rows("HOLIDAY_CALENDAR_DELETED")
    check("audit: removing a holiday date is recorded", r1.status_code == 204 and len(ev1) == 1 and "2027-07-05" in (ev1[0][4] or ""), f"{r1.status_code} {ev1}")
    check("audit: deleting a holiday calendar is recorded", r2.status_code == 204 and len(ev2) == 1 and ev2[0][3] == "Audit Calendar", f"{r2.status_code} {ev2}")

    r = client.post("/api/auth/login", json={"username": "admin", "password": "wrong"})
    failed = [a for a in audit_rows() if "FAIL" in a[2]]
    check("audit: a failed sign-in records the client address", r.status_code == 401 and bool(failed) and failed[-1][5] == "testclient", str(failed[-1:] ))


def test_audit_api(client, admin, operator):
    r = client.post("/api/auth/users", json={"username": "aud", "password": "Auditor-Pw-12345", "role": "auditor", "must_change_password": False}, headers=admin)
    check("auditor: role can be assigned", r.status_code in (200, 201), r.text[:200])
    auditor = login(client, "aud", "Auditor-Pw-12345")

    r = client.get("/api/auth/audit-logs", headers=operator)
    check("audit API: an operator cannot read the audit log", r.status_code == 403, str(r.status_code))
    r = client.get("/api/auth/audit-logs?limit=5", headers=auditor)
    total = int(r.headers.get("X-Total-Count", "0"))
    check("auditor: can read the audit log", r.status_code == 200 and len(r.json()) == 5 and total > 5, f"{r.status_code} total={total}")
    check("auditor: can list jobs", client.get("/api/jobs", headers=auditor).status_code == 200)
    r = client.post("/api/jobs", json={"name": "x", "script_type": "python", "script_content": "1", "schedule_type": "manual"}, headers=auditor)
    check("auditor: cannot create a job", r.status_code == 403, str(r.status_code))
    check("auditor: cannot clear run history", client.delete("/api/runs/clear", headers=auditor).status_code == 403)
    check("auditor: cannot manage users", client.get("/api/auth/users", headers=auditor).status_code == 403)

    # paging walks the whole trail with no gaps or repeats
    seen, offset = [], 0
    while True:
        page = client.get(f"/api/auth/audit-logs?limit=7&offset={offset}", headers=auditor).json()
        if not page:
            break
        seen += [p["id"] for p in page]
        offset += 7
    all_ids = [a[0] for a in audit_rows()]
    # reading the pages is not audited, so the trail did not grow while paging
    check("audit API: paging returns every row exactly once, newest first", seen == sorted(all_ids, reverse=True), f"{len(seen)} vs {len(all_ids)}")

    r = client.get("/api/auth/audit-logs?actor=oper&limit=1000", headers=auditor)
    check("audit API: filter by actor", r.status_code == 200 and r.json() and all(x["actor"] == "oper" for x in r.json()))
    r = client.get("/api/auth/audit-logs?action=JOB_*&limit=1000", headers=auditor)
    acts = {x["action"] for x in r.json()}
    check("audit API: filter by action prefix", r.status_code == 200 and acts and all(a.startswith("JOB_") for a in acts) and "JOB_CREATED" in acts, str(acts))
    r = client.get("/api/auth/audit-logs?action=JOB%25&limit=1000", headers=auditor)
    check("audit API: a % in the filter is not a wildcard", r.status_code == 200 and r.json() == [], str(len(r.json())))
    r = client.get("/api/auth/audit-logs?target=ledger-&limit=1000", headers=auditor)
    check("audit API: filter by target text", r.status_code == 200 and r.json() and all("ledger-" in (x["target_name"] or "") for x in r.json()))
    r = client.get("/api/auth/audit-logs?from=2099-01-01T00:00:00Z", headers=auditor)
    check("audit API: date filter excludes everything before it", r.status_code == 200 and r.json() == [] and r.headers.get("X-Total-Count") == "0")
    r = client.get("/api/auth/audit-logs?to=2099-01-01T00:00:00Z&limit=1", headers=auditor)
    check("audit API: date filter includes everything up to it", r.status_code == 200 and len(r.json()) == 1)

    r = client.get("/api/auth/audit-logs?action=JOB_*&format=csv", headers=auditor)
    parsed, manifest = csv_export(r.text) if r.status_code == 200 else ([], None)
    check("audit API: CSV export returns the filtered rows with hashes",
          r.status_code == 200 and len(parsed) >= 3 and all(p["action"].startswith("JOB_") for p in parsed) and all(len(p["row_hash"]) == 64 for p in parsed), r.text[:200])
    check("audit API: the export ends with a manifest naming the filters, the row count and the last hash",
          manifest is not None and manifest["rows"] == len(parsed) and manifest["filters"]["action"] == "JOB_*"
          and len(manifest.get("last_row_hash") or "") == 64, str(manifest))
    exported = audit_rows("AUDIT_LOG_EXPORTED")
    check("audit API: an export is itself audited, by the auditor", len(exported) == 1 and exported[0][1] == "aud", str(exported))
    check("audit API: unknown format is refused", client.get("/api/auth/audit-logs?format=xml", headers=auditor).status_code == 400)
    check("CSV: a cell that looks like a formula is neutralized", "".join(audit.csv_stream(["a"], [type("R", (), {"a": "=cmd|'/c calc'!A1"})()])).splitlines()[1].startswith("'="))
    return auditor


def test_chain(client, auditor, admin=None):
    rows = audit_rows()
    idx = [r[6] for r in rows]
    check("chain: every committed audit row is sealed", all(i is not None for i in idx), str([r[0] for r in rows if r[6] is None]))
    check("chain: positions are consecutive from 1", sorted(idx) == list(range(1, len(idx) + 1)), f"{min(idx)}..{max(idx)} of {len(idx)}")
    check("chain: verification is a POST (it seals rows and records itself)", client.get("/api/auth/audit-logs/verify", headers=auditor).status_code in (404, 405, 422))
    r = verify(client, auditor)
    body = r.json() if r.status_code == 200 else {}
    check("chain: verification passes on an untouched trail", body.get("status") == "ok" and body.get("rows_checked") == len(rows) and body.get("unsealed_rows") == 0, r.text[:300])
    verified = audit_rows("AUDIT_CHAIN_VERIFIED")   # the scheduler's own periodic check may have left one too
    check("chain: a passing check leaves a record of what it covered", len(verified) >= 1
          and f'"rows_checked": {len(rows)}' in (verified[-1][4] or "") and verified[-1][1] == "aud", str(verified[-1:])[:300])

    victim = rows[len(rows) // 2]
    with engine.begin() as conn:
        original = conn.exec_driver_sql(f"SELECT actor FROM audit_logs WHERE id = {victim[0]}").scalar()
        conn.exec_driver_sql(f"UPDATE audit_logs SET actor = 'someone-else' WHERE id = {victim[0]}")
    body = verify(client, auditor).json()
    check("chain: an edited row is detected and named", body.get("status") == "broken" and body["problem"]["audit_id"] == victim[0] and "edited" in body["problem"]["reason"], str(body)[:300])
    check("chain: finding a problem is itself recorded", len(audit_rows("AUDIT_CHAIN_BROKEN")) == 1)
    body = verify(client, auditor).json()
    check("chain: checking again does not record the same break a second time",
          body.get("status") == "broken" and len(audit_rows("AUDIT_CHAIN_BROKEN")) == 1, str(len(audit_rows("AUDIT_CHAIN_BROKEN"))))
    with engine.begin() as conn:
        conn.exec_driver_sql("UPDATE audit_logs SET actor = ? WHERE id = ?", (original, victim[0]))
    body = verify(client, auditor).json()
    check("chain: restoring the row makes it verify again", body.get("status") == "ok", str(body)[:300])

    # Two breaks at once: the check must report both, not stop at the first.
    later = rows[len(rows) // 2 + 3]
    with engine.begin() as conn:
        conn.exec_driver_sql(f"DELETE FROM audit_logs WHERE id = {victim[0]}")
        conn.exec_driver_sql(f"UPDATE audit_logs SET details = 'tampered' WHERE id = {later[0]}")
    body = verify(client, auditor).json()
    reasons = " | ".join(p["reason"] for p in body.get("problems", []))
    check("chain: a removed row is detected", body.get("status") == "broken" and "removed" in body["problem"]["reason"], str(body)[:300])
    check("chain: a second break after the first is reported too", len(body.get("problems", [])) >= 2 and "edited" in reasons, reasons[:300])

    # Removing the OLDEST rows is tampering like any other: nothing prunes the audit trail, so the chain must
    # begin at position 1.
    with engine.begin() as conn:
        conn.exec_driver_sql(f"DELETE FROM audit_logs WHERE id <= {victim[0]}")
    body = verify(client, auditor).json()
    start = [p for p in body.get("problems", []) if "oldest" in p["reason"]]
    check("chain: removing the oldest rows is detected", body.get("status") == "broken" and len(start) == 1, str(body.get("problems"))[:300])

    # Removing the NEWEST rows: the chain is shorter than it was last known to be.
    with engine.begin() as conn:
        newest = conn.exec_driver_sql("SELECT MAX(id) FROM audit_logs WHERE chain_index IS NOT NULL").scalar()
        conn.exec_driver_sql(f"DELETE FROM audit_logs WHERE id = {newest}")
    body = verify(client, auditor).json()
    tail = [p for p in body.get("problems", []) if p["kind"] == "tail"]
    check("chain: removing the newest rows is detected", body.get("status") == "broken" and len(tail) == 1, str(body.get("problems"))[:300])

    # An administrator records that the breaks are known; later checks then judge the rest of the trail.
    r = client.post("/api/auth/audit-logs/acknowledge-break", json={"key": tail[0]["key"], "reason": "test: rows removed on purpose"}, headers=auditor)
    check("chain: an auditor cannot acknowledge a break (administrators only)", r.status_code == 403, str(r.status_code))
    with get_db_context() as db:
        from app.security import log_audit_event
        log_audit_event(db, None, "TEST_AFTER_TAIL_REMOVAL", "test", None, None, commit=False)
    after = audit_rows("TEST_AFTER_TAIL_REMOVAL")
    check("chain: a row added after the newest rows were removed does not take a removed row's position",
          bool(after) and after[0][6] is not None and after[0][6] > tail[0]["chain_index"], f"{after[0][6] if after else None} vs {tail[0]['chain_index']}")
    if admin is not None:
        body = verify(client, auditor).json()
        for item in body.get("problems", []):
            r = client.post("/api/auth/audit-logs/acknowledge-break", json={"key": item["key"], "reason": "test: rows removed on purpose"}, headers=admin)
            check(f"chain: an administrator can acknowledge the break at {item['key']}", r.status_code == 200, r.text[:200])
        body = verify(client, auditor).json()
        check("chain: acknowledged breaks stay listed but no longer fail the check",
              body.get("status") == "ok" and len(body.get("acknowledged", [])) >= 2 and not body.get("problems"), str(body)[:400])
        check("chain: the acknowledgement is itself an audit row", len(audit_rows("AUDIT_CHAIN_BREAK_ACKNOWLEDGED")) >= 2)
        with engine.begin() as conn:
            fresh = conn.exec_driver_sql("SELECT MAX(id) FROM audit_logs WHERE action = 'AUDIT_CHAIN_VERIFIED'").scalar()
            conn.exec_driver_sql(f"UPDATE audit_logs SET details = 'changed later' WHERE id = {fresh}")
        body = verify(client, auditor).json()
        check("chain: a new break after acknowledged ones is still found", body.get("status") == "broken" and body["problem"]["audit_id"] == fresh, str(body)[:300])


def test_json_log_line():
    seen = []

    class Grab(logging.Handler):
        def emit(self, record):
            seen.append(record.getMessage())

    handler = Grab()
    audit.audit_logger.addHandler(handler)
    audit.audit_logger.setLevel(logging.INFO)
    try:
        from app.security import log_audit_event
        with get_db_context() as db:
            log_audit_event(db, None, "TEST_EVENT", "test", "target-x", "details-y", "10.1.2.3", commit=False)
            check("same transaction: nothing is announced before the commit", seen == [])
    finally:
        audit.audit_logger.removeHandler(handler)
    lines = [json.loads(s) for s in seen]
    check("JSON log: one line per audit event, after commit", len(lines) == 1 and lines[0].get("action") == "TEST_EVENT", str(seen)[:300])
    line = lines[0] if lines else {}
    check("JSON log: carries actor, target, address and the row hash",
          line.get("target_name") == "target-x" and line.get("ip_address") == "10.1.2.3" and len(line.get("row_hash") or "") == 64 and line.get("event") == "audit", str(line))

    before = len(audit_rows("TEST_ROLLED_BACK"))
    try:
        with get_db_context() as db:
            from app.security import log_audit_event
            log_audit_event(db, None, "TEST_ROLLED_BACK", "test", None, None, commit=False)
            raise RuntimeError("the change failed")
    except RuntimeError:
        pass
    check("same transaction: a failed change leaves no audit row", len(audit_rows("TEST_ROLLED_BACK")) == before == 0)


def use_seeded_admin():
    """The seeded administrator must choose a new password at first sign-in; these tests sign in as it directly."""
    with get_db_context() as db:
        db.query(User).filter(User.username == "admin").update({"must_change_password": False})


def main():
    Base.metadata.create_all(engine)
    init_db()
    use_seeded_admin()
    with get_db_context() as db:
        db.add(User(username="oper", password_hash=hash_password("Operator-Pw-12345"), role="operator", auth_provider="local"))
    with TestClient(app) as client:
        admin = login(client, "admin", ADMIN_PW)
        operator = login(client, "oper", "Operator-Pw-12345")
        test_jobs_and_ledger(client, admin, operator)
        test_other_events(client, admin)
        auditor = test_audit_api(client, admin, operator)
        test_json_log_line()
        test_chain(client, auditor, admin)
    test_ledger_catch_up()
    print()
    if FAILS:
        print(f"{len(FAILS)} FAILED: " + "; ".join(FAILS))
        return 1
    print("All checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
