"""
Offline tests for C135 (optional encryption of run output at rest) and C136 (write-once job_revisions).
Temp SQLite DB, no server, no network.

Usage:  python test_remaining_storage.py        Exit code: 0 = all passed, 1 = failures.
"""
import json
import os
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

_TMP_DIR = tempfile.mkdtemp(prefix="nexus_test_rs_")
os.environ["DATABASE_URL"] = "sqlite:///" + (Path(_TMP_DIR) / "test_rs.db").as_posix()
os.environ["SMTP_ENABLED"] = "false"
os.environ["SMS_ENABLED"] = "false"
os.environ["LICENSE_ENFORCEMENT"] = "false"
os.environ["AUTH_REQUIRED"] = "true"
os.environ["JOB_CHANGE_APPROVAL_REQUIRED"] = "false"
os.environ["AUDIT_LOG_DIR"] = str(Path(_TMP_DIR) / "audit")
os.environ["AUDIT_EVENT_LOG"] = "false"
os.environ["JOB_SCRIPT_ROOTS"] = ""
os.environ["MASTER_KEY_FILE"] = str(Path(_TMP_DIR) / ".master.key")
ADMIN_PW = "Throwaway-Test-Admin-Pw-1"
os.environ["DEFAULT_ADMIN_PASSWORD"] = ADMIN_PW

from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import text  # noqa: E402
from sqlalchemy.exc import DatabaseError  # noqa: E402

from app import audit, job_versions, output_crypto  # noqa: E402
from app.config import settings  # noqa: E402
from app.database import engine, get_db_context, init_db  # noqa: E402
from app.models import JobRevision, JobRun, User  # noqa: E402
from app.scheduler import JobSchedulerEngine  # noqa: E402
from app.main import app  # noqa: E402

FAILS = []


def check(name, cond, detail=""):
    print(("PASS  " if cond else "FAIL  ") + name + (f"  [{detail}]" if detail and not cond else ""))
    if not cond:
        FAILS.append(name)


def raw(run_id, col):
    with engine.connect() as conn:
        return conn.execute(text(f"SELECT {col} FROM job_runs WHERE id = :i"), {"i": run_id}).scalar()


def test_output_encryption(client, admin):
    r = client.post("/api/jobs", json=dict(name="enc-job", script_type="python", script_content="print(1)\n", schedule_type="manual"), headers=admin)
    job_id = r.json()["id"]

    def new_run(out, err, params):
        with get_db_context() as db:
            run = JobRun(job_id=job_id, status="success", stdout=out, stderr=err, runtime_params=params)
            db.add(run)
            db.flush()
            return run.id

    settings.RUN_OUTPUT_ENCRYPTION = False
    plain_id = new_run("plain out SECRET1", "plain err", json.dumps({"p": "v"}))
    check("C135: off by default writes plain text", raw(plain_id, "stdout") == "plain out SECRET1")

    settings.RUN_OUTPUT_ENCRYPTION = True
    enc_id = new_run("encrypted out SECRET2", "encrypted err SECRET3", json.dumps({"acct": "SECRET4"}))
    for col, needle in (("stdout", "SECRET2"), ("stderr", "SECRET3"), ("runtime_params", "SECRET4")):
        v = raw(enc_id, col)
        check(f"C135: {col} is ciphertext at rest", v.startswith(output_crypto.PREFIX) and needle not in v, str(v)[:60])
    with get_db_context() as db:
        run = db.query(JobRun).get(enc_id)
        check("C135: ORM reads plain text back", run.stdout == "encrypted out SECRET2" and run.stderr == "encrypted err SECRET3"
              and json.loads(run.runtime_params) == {"acct": "SECRET4"})
    r = client.get(f"/api/runs/{enc_id}", headers=admin)
    check("C135: API returns plain text", r.status_code == 200 and r.json().get("stdout") == "encrypted out SECRET2", r.text[:200])
    r = client.get(f"/api/runs/{plain_id}", headers=admin)
    check("C135: a plain row still reads while encryption is on", r.json().get("stdout") == "plain out SECRET1")

    # the output of one field does not decrypt in another
    token = raw(enc_id, "stdout")
    with engine.begin() as conn:
        conn.execute(text("UPDATE job_runs SET stderr = :t WHERE id = :i"), {"t": token, "i": enc_id})
    with get_db_context() as db:
        check("C135: a value moved into another column is not decrypted there",
              db.query(JobRun).get(enc_id).stderr == output_crypto.UNREADABLE)

    # off again: encrypted row still readable, new row plain
    settings.RUN_OUTPUT_ENCRYPTION = False
    with get_db_context() as db:
        check("C135: turning it off keeps encrypted rows readable", db.query(JobRun).get(enc_id).stdout == "encrypted out SECRET2")
    later = new_run("later plain", None, None)
    check("C135: ...and new rows are plain again", raw(later, "stdout") == "later plain")
    with get_db_context() as db:
        run = db.query(JobRun).get(plain_id)
        run.stdout = "plain edited"
    check("C135: an old plain row stays plain when edited while off", raw(plain_id, "stdout") == "plain edited")

    # live output: appends in SQL when off, whole rewrite when on, and a mid-run switch cannot corrupt
    live_id = new_run("", "", None)
    cursor = {}
    sched_update = JobSchedulerEngine._live_output_update
    snap1 = {"stdout": "line1\n", "stderr": ""}
    snap2 = {"stdout": "line1\nline2\n", "stderr": ""}
    snap3 = {"stdout": "line1\nline2\nline3\n", "stderr": ""}

    def apply(updates):
        with get_db_context() as db:
            db.query(JobRun).filter(JobRun.id == live_id).update(updates, synchronize_session=False)

    apply(sched_update(snap1, cursor))
    apply(sched_update(snap2, cursor))
    check("C135: off: live output appends", raw(live_id, "stdout") == "line1\nline2\n")
    settings.RUN_OUTPUT_ENCRYPTION = True
    apply(sched_update(snap3, cursor))
    v = raw(live_id, "stdout")
    check("C135: on mid-run: stored whole and encrypted", v.startswith(output_crypto.PREFIX), str(v)[:40])
    with get_db_context() as db:
        check("C135: ...and reads back complete", db.query(JobRun).get(live_id).stdout == snap3["stdout"])
    snap4 = {"stdout": snap3["stdout"] + "line4\n", "stderr": ""}
    apply(sched_update(snap4, cursor))
    with get_db_context() as db:
        check("C135: on: later syncs rewrite whole", db.query(JobRun).get(live_id).stdout == snap4["stdout"])
    settings.RUN_OUTPUT_ENCRYPTION = False
    snap5 = {"stdout": snap4["stdout"] + "line5\n", "stderr": ""}
    apply(sched_update(snap5, cursor))
    with get_db_context() as db:
        check("C135: off mid-run: no plaintext appended to a ciphertext", db.query(JobRun).get(live_id).stdout == snap5["stdout"])

    # prefix lookalike
    look = new_run("nxenc1:not really encrypted", None, None)
    with get_db_context() as db:
        check("C135: ordinary text that starts with the prefix is returned as written",
              db.query(JobRun).get(look).stdout == "nxenc1:not really encrypted")

    # CSV / assistant / notification paths read through the ORM attribute; the assistant helper is exercised here
    settings.RUN_OUTPUT_ENCRYPTION = True
    ex_id = new_run("assistant sees this", "boom", None)
    try:
        from app import assistant
        with get_db_context() as db:
            run = db.query(JobRun).get(ex_id)
            out = assistant._tail(run.stdout, 200)
        check("C135: assistant helper sees plain text", "assistant sees this" in out, out)
    except Exception as exc:
        check("C135: assistant helper sees plain text", False, repr(exc))
    settings.RUN_OUTPUT_ENCRYPTION = False


def test_revisions_write_once(client, admin):
    r = client.post("/api/jobs", json=dict(name="wo-job", script_type="python", script_content="print('first secret text')\n", schedule_type="manual"), headers=admin)
    job_id = r.json()["id"]
    client.put(f"/api/jobs/{job_id}", json={"script_content": "print('second secret text')\n"}, headers=admin)
    client.put(f"/api/jobs/{job_id}", json={"script_content": "print('third secret text')\n"}, headers=admin)
    audit.seal_revision_chain()
    with get_db_context() as db:
        ids = [x.id for x in db.query(JobRevision).filter(JobRevision.job_id == job_id).order_by(JobRevision.id)]

    def refused(sql, **params):
        try:
            with engine.begin() as conn:
                conn.execute(text(sql), params)
            return False
        except DatabaseError as exc:
            return "write-once" in str(exc)

    check("C136: DELETE of a version is refused", refused("DELETE FROM job_revisions WHERE id = :i", i=ids[0]))
    check("C136: UPDATE of the author is refused", refused("UPDATE job_revisions SET author = 'mallory' WHERE id = :i", i=ids[0]))
    check("C136: UPDATE of the definition hash is refused", refused("UPDATE job_revisions SET definition_sha256 = 'x' WHERE id = :i", i=ids[0]))
    check("C136: UPDATE of a sealed row's hash is refused", refused("UPDATE job_revisions SET row_hash = 'x' WHERE id = :i", i=ids[0]))
    check("C136: UPDATE of the chain position is refused", refused("UPDATE job_revisions SET chain_index = 999 WHERE id = :i", i=ids[0]))
    check("C136: UPDATE of the time is refused", refused("UPDATE job_revisions SET created_at = '2001-01-01' WHERE id = :i", i=ids[0]))
    with get_db_context() as db:
        rows = db.query(JobRevision).filter(JobRevision.job_id == job_id).all()
        check("C136: nothing changed", len(rows) == 3 and all(x.author != "mallory" for x in rows))

    # the allowed paths: purge (retention) and an unsealed row being sealed
    settings.JOB_VERSION_TEXT_RETENTION_DAYS = 365
    future = datetime.now(timezone.utc) + timedelta(days=400)
    with get_db_context() as db:
        n = job_versions.purge_old_text(db, now=future)
        db.commit()
    check("C136: the text purge still works", n >= 2, str(n))
    settings.JOB_VERSION_TEXT_RETENTION_DAYS = 0
    with get_db_context() as db:
        rows = db.query(JobRevision).filter(JobRevision.job_id == job_id).order_by(JobRevision.id).all()
        check("C136: purge reduced old versions", all("secret text" not in x.snapshot for x in rows[:-1]) and rows[0].redacted_at is not None)
    client.put(f"/api/jobs/{job_id}", json={"script_content": "print('fourth')\n"}, headers=admin)
    audit.seal_revision_chain()
    with get_db_context() as db:
        last = db.query(JobRevision).filter(JobRevision.job_id == job_id).order_by(JobRevision.id.desc()).first()
        check("C136: a new version is added and sealed", last.version == 4 and last.chain_index and last.row_hash, str(last.version))
    result = audit.verify_audit_chain(full=True)
    check("C136: the chain still verifies after purge and sealing", result["status"] == "ok", f"{result['status']} {result.get('problem')}")

    # the guard is re-created on start and survives init_db
    init_db()
    check("C136: guard present after a second init_db", refused("DELETE FROM job_revisions WHERE id = :i", i=ids[0]))


def main():
    init_db()
    with get_db_context() as db:
        db.query(User).filter(User.username == "admin").update({"must_change_password": False})
    with TestClient(app) as client:
        r = client.post("/api/auth/login", json={"username": "admin", "password": ADMIN_PW})
        admin = {"Authorization": f"Bearer {r.json()['access_token']}"}
        test_output_encryption(client, admin)
        test_revisions_write_once(client, admin)
    print()
    if FAILS:
        print(f"{len(FAILS)} FAILED:")
        for f in FAILS:
            print("  - " + f)
        return 1
    print("ALL REMAINING-STORAGE CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
