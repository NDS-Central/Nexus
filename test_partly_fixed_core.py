"""
Offline tests for findings that were only partly fixed: C36/C123 (ids never reused, unique job revisions, safe
upgrade of an existing database), C115 (resuming a folder does not fire catch-up runs), C121 (one 422 shape),
C24 (the definition hash covers the execution context; old hashes still verify), C8 (live output is appended).
Temp SQLite DB, no server, no network.

Usage:  python test_partly_fixed_core.py        Exit code: 0 = all passed, 1 = failures.
"""
import os
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

_TMP_DIR = tempfile.mkdtemp(prefix="nexus_test_partly_")
os.environ["DATABASE_URL"] = "sqlite:///" + (Path(_TMP_DIR) / "test_partly.db").as_posix()
os.environ["SMTP_ENABLED"] = "false"
os.environ["SMS_ENABLED"] = "false"
os.environ["LICENSE_ENFORCEMENT"] = "false"
os.environ["AUTH_REQUIRED"] = "false"
os.environ["APP_ENV"] = "development"
os.environ["TEMP_DIR"] = str(Path(_TMP_DIR) / "jobtemp")
os.environ["DEFAULT_ADMIN_PASSWORD"] = "Throwaway-Test-Admin-Pw-1"
os.environ["NEXUS_STATE_DIR"] = str(Path(_TMP_DIR) / "state")

from fastapi import HTTPException  # noqa: E402
from fastapi.exceptions import RequestValidationError  # noqa: E402
from sqlalchemy import text  # noqa: E402

from app.audit import definition_hash_matches, job_definition_sha256  # noqa: E402
from app.database import engine, get_db_context, init_db  # noqa: E402
from app.models import BatchQueue, Customer, Job, JobRevision, JobRun  # noqa: E402
from app.scheduler import JobSchedulerEngine  # noqa: E402
from app.security import Principal  # noqa: E402

FAILS = []


def check(name, cond, detail=""):
    print(("PASS  " if cond else "FAIL  ") + name + (f"  [{detail}]" if detail and not cond else ""))
    if not cond:
        FAILS.append(name)


def table_sql(name):
    with engine.connect() as c:
        return c.exec_driver_sql("SELECT sql FROM sqlite_master WHERE type='table' AND name=?", (name,)).scalar() or ""


init_db()

# ---- C36 / C123: new databases -------------------------------------------------------------------------
check("jobs/customers/job_runs/queues are AUTOINCREMENT on a new database",
      all("AUTOINCREMENT" in table_sql(t).upper() for t in ("jobs", "customers", "job_runs", "batch_queues")))
with get_db_context() as db:
    cust = Customer(name="C-A", code="CA")
    db.add(cust)
    db.flush()
    a = Job(name="j-a", script_type="python", script_content="print(1)", customer_id=cust.id)
    db.add(a)
    db.flush()
    first_id = a.id
    db.delete(a)
    db.commit()
    b = Job(name="j-b", script_type="python", script_content="print(2)")
    db.add(b)
    db.flush()
    check("a deleted job's id is not handed to the next job", b.id != first_id, f"{first_id} vs {b.id}")
    db.rollback()

with get_db_context() as db:
    db.add(Customer(id=7, name="Legacy", code="LEG"))
    db.flush()
    db.add(Job(id=9, name="legacy-job", script_type="python", script_content="1", customer_id=7, version=2))
    db.commit()

# ---- upgrade of an existing database: strip AUTOINCREMENT and the unique index, add duplicates ------------
raw = engine.raw_connection()
dbapi = raw.driver_connection
dbapi.isolation_level = None
cur = dbapi.cursor()
cur.execute("PRAGMA foreign_keys=OFF")
for tbl in ("job_revisions", "customers", "jobs"):
    sql = cur.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name=?", (tbl,)).fetchone()[0]
    idx = [r[0] for r in cur.execute("SELECT sql FROM sqlite_master WHERE type='index' AND tbl_name=? AND sql IS NOT NULL", (tbl,)).fetchall()]
    rows = cur.execute(f"SELECT * FROM {tbl}").fetchall()
    cols = [r[1] for r in cur.execute(f"PRAGMA table_info({tbl})").fetchall()]
    cur.execute(f"DROP TABLE {tbl}")
    cur.execute(sql.replace(" AUTOINCREMENT", "").replace("AUTOINCREMENT", ""))
    for stmt in idx:
        if "ux_job_revisions_job_version" in stmt:
            continue
        cur.execute(stmt)
    if rows:
        cur.executemany(f"INSERT INTO {tbl} ({','.join(cols)}) VALUES ({','.join('?' * len(cols))})", rows)
cur.execute("PRAGMA foreign_keys=ON")
now_s = datetime.now(timezone.utc).isoformat(sep=" ")
for ver, jid, note in ((1, 9, "old lifetime"), (2, 9, "old lifetime"), (1, 9, "new lifetime")):
    cur.execute("INSERT INTO job_revisions (job_id, job_name, version, action, snapshot, author, created_at, note) "
                "VALUES (?, 'legacy-job', ?, 'created', '{}', 'tester', ?, ?)", (jid, ver, now_s, note))
cur.close()
raw.close()
check("setup: legacy tables have no AUTOINCREMENT", "AUTOINCREMENT" not in table_sql("jobs").upper())

init_db()
check("upgrade: jobs rebuilt with AUTOINCREMENT", "AUTOINCREMENT" in table_sql("jobs").upper())
check("upgrade: customers rebuilt with AUTOINCREMENT", "AUTOINCREMENT" in table_sql("customers").upper())
with get_db_context() as db:
    j = db.query(Job).filter(Job.id == 9).first()
    check("upgrade: existing job kept its id, data and folder", j is not None and j.name == "legacy-job" and j.customer_id == 7)
    pairs = [(r.job_id, r.version) for r in db.query(JobRevision).all()]
    mine = db.query(JobRevision).filter(JobRevision.note.like("%lifetime%")).count()
    check("upgrade: (job_id, version) is unique after de-duplication", len(pairs) == len(set(pairs)), str(pairs))
    check("upgrade: no revision rows were lost", mine == 3)
    kept = db.query(JobRevision).filter(JobRevision.note == "new lifetime", JobRevision.job_id == 9).first()
    check("upgrade: the newest duplicate keeps its version", kept is not None and kept.version == 1)
    moved = db.query(JobRevision).filter(JobRevision.note.like("old lifetime [version renumbered%")).count()
    check("upgrade: the older duplicate is renumbered and annotated", moved == 1)
    db.add(JobRevision(job_id=9, job_name="x", version=1, action="updated", snapshot="{}", author="t"))
    try:
        db.commit()
        dup_refused = False
    except Exception:
        db.rollback()
        dup_refused = True
    check("unique (job_id, version) refuses a duplicate row", dup_refused)
    with engine.connect() as c:
        c.exec_driver_sql("DELETE FROM jobs WHERE id = 9")
        c.commit()
    n = Job(name="after-upgrade", script_type="python", script_content="1")
    db.add(n)
    db.flush()
    check("upgrade: ids continue past the highest id ever used", n.id > 9, str(n.id))
    db.rollback()
init_db()
check("running the upgrade again changes nothing and does not fail", "AUTOINCREMENT" in table_sql("jobs").upper())

# ---- C24: definition hash ------------------------------------------------------------------------------
j1 = Job(script_type="python", script_path="a.py", script_content="x", arguments="-v", target_server="s1",
         execution_mode="remote_agent", timeout_seconds=60)
h_old = job_definition_sha256(j1, version=1)
h_new = job_definition_sha256(j1)
check("hash v2 differs from v1", h_old != h_new)
j2 = Job(script_type="python", script_path="a.py", script_content="x", arguments="-v", target_server="s2",
         execution_mode="remote_agent", timeout_seconds=60)
check("v1 hash ignores the target server (the old weakness)", job_definition_sha256(j2, version=1) == h_old)
check("v2 hash changes with the target server", job_definition_sha256(j2) != h_new)
for field, value in (("run_as_credential_id", 5), ("environment_vars", '{"A":"1"}'), ("execution_mode", "local"),
                     ("timeout_seconds", 90), ("credential_ids", "[1]"), ("parameters_schema", "[]"), ("working_dir", "C:/x")):
    j3 = Job(script_type="python", script_path="a.py", script_content="x", arguments="-v", target_server="s1",
             execution_mode="remote_agent", timeout_seconds=60)
    setattr(j3, field, value)
    check(f"v2 hash covers {field}", job_definition_sha256(j3) != h_new)
check("an old (v1) stored hash still verifies", definition_hash_matches(j1, h_old))
check("a current (v2) stored hash verifies", definition_hash_matches(j1, h_new))
check("a wrong hash does not verify", not definition_hash_matches(j1, "0" * 64))

# ---- C115: resume recomputes next_run_at ---------------------------------------------------------------
from app.api import customers as customers_api  # noqa: E402

with get_db_context() as db:
    cu = Customer(name="Paused-Co", code="PC", is_paused=True)
    db.add(cu)
    db.flush()
    stale = datetime.now(timezone.utc) - timedelta(hours=3)
    jb = Job(name="hourly", script_type="python", script_content="1", schedule_type="interval", schedule_value="1h",
             customer_id=cu.id, next_run_at=stale, is_enabled=True)
    manual = Job(name="manual-one", script_type="python", script_content="1", schedule_type="manual", customer_id=cu.id)
    db.add_all([jb, manual])
    db.commit()
    who = Principal(id=1, username="op", role="admin", auth_method="bearer")
    customers_api._set_customer_pause(db, who, cu, False, None)
    db.refresh(jb)
    nxt = jb.next_run_at if jb.next_run_at.tzinfo else jb.next_run_at.replace(tzinfo=timezone.utc)
    check("resume moves an overdue schedule to its next occurrence", nxt > datetime.now(timezone.utc), str(jb.next_run_at))
    check("resume leaves a manual job alone", manual.next_run_at is None)

# ---- C121: one 422 shape ---------------------------------------------------------------------------------
from app.api.jobs import _field_error  # noqa: E402

err = _field_error("schedule_value", "bad cron", "* *")
check("string 422s are RequestValidationError with a list of objects",
      isinstance(err, RequestValidationError) and err.errors()[0]["loc"] == ("body", "schedule_value")
      and err.errors()[0]["msg"] == "bad cron")

# ---- C8: live output is appended -------------------------------------------------------------------------
upd = JobSchedulerEngine._live_output_update
cursor = {}
u1 = upd({"stdout": "hello ", "stderr": ""}, cursor)
check("first sync writes whole text", u1.get("stdout") == "hello " and "stderr" in u1 and u1["stderr"] == "")
u2 = upd({"stdout": "hello world", "stderr": ""}, cursor)
check("next sync appends only the new text as an SQL expression", "stdout" in u2 and not isinstance(u2["stdout"], str)
      and "stderr" not in u2)
u3 = upd({"stdout": "hello world", "stderr": ""}, cursor)
check("unchanged output writes nothing", u3 == {})
u4 = upd({"stdout": "[trimmed] world!", "stderr": ""}, cursor)
check("a buffer that no longer starts with what was stored is rewritten whole", u4.get("stdout") == "[trimmed] world!")

with get_db_context() as db:
    jr = Job(name="live-job", script_type="python", script_content="1")
    db.add(jr)
    db.flush()
    run = JobRun(job_id=jr.id, status="running", stdout="", stderr="")
    db.add(run)
    db.commit()
    rid = run.id
eng = JobSchedulerEngine.__new__(JobSchedulerEngine)
eng._lease = None
cur_state = {}
for chunk in ("abc", "abcdef", "abcdefghi"):
    eng._sync_live_output(rid, {"stdout": chunk, "stderr": ""}, cur_state)
with get_db_context() as db:
    check("stored output after incremental syncs equals the full output",
          db.query(JobRun).filter(JobRun.id == rid).first().stdout == "abcdefghi")

# ---- a PostgreSQL URL without a driver names the driver this server ships (SQLAlchemy 2.1 would pick psycopg 3)
from app import config as _cfg
for given, want in (("postgresql://u:p@h:5432/d", "postgresql+psycopg2://u:p@h:5432/d"),
                    ("postgres://u:p@h/d", "postgresql+psycopg2://u:p@h/d"),
                    ("postgresql+psycopg2://u:p@/d?host=/cloudsql/x", "postgresql+psycopg2://u:p@/d?host=/cloudsql/x"),
                    ("postgresql+pg8000://u:p@h/d", "postgresql+pg8000://u:p@h/d")):
    os.environ["DATABASE_URL"] = given
    check(f"database url: {given.split('@')[0].split('://')[0]}:// -> {want.split('://')[0]}://", _cfg._resolve_database_url() == want, _cfg._resolve_database_url())
os.environ.pop("DATABASE_URL", None)

print()
print("ALL PASSED" if not FAILS else f"{len(FAILS)} FAILED: {FAILS}")
sys.exit(1 if FAILS else 0)
