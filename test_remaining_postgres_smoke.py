"""
PostgreSQL smoke test (C60). Skipped (prints SKIP, exit 0) unless NEXUS_TEST_POSTGRES_URL is set, because the
rest of the offline suite is hard-wired to a temporary SQLite file.

Against the database in NEXUS_TEST_POSTGRES_URL (an EMPTY, disposable database; CI uses a service container):
creates the schema, runs init_db twice (create + upgrade path), inserts a job and a run with an exit code above
the signed 32-bit range (normalized) and NUL characters in the output (cleaned), and reads both back.

Usage:  NEXUS_TEST_POSTGRES_URL=postgresql://user:pw@localhost:5432/nexus_test python test_remaining_postgres_smoke.py
"""
import os
import sys

URL = os.environ.get("NEXUS_TEST_POSTGRES_URL", "").strip()
if not URL:
    print("SKIP  NEXUS_TEST_POSTGRES_URL is not set; the PostgreSQL smoke test did not run.")
    sys.exit(0)

os.environ["DATABASE_URL"] = URL
for _k, _v in (("SMTP_ENABLED", "false"), ("SMS_ENABLED", "false"), ("LICENSE_ENFORCEMENT", "false"),
               ("AUTH_REQUIRED", "true"), ("APP_ENV", "development")):
    os.environ[_k] = _v
os.environ.setdefault("DEFAULT_ADMIN_PASSWORD", "Throwaway-Test-Admin-Pw-1")

from app.config import settings  # noqa: E402
from app.database import get_db_context, init_db  # noqa: E402
from app.executor import clean_text, normalize_exit_code  # noqa: E402
from app.models import Job, JobRun  # noqa: E402

FAILS = []


def check(name, cond, detail=""):
    print(("PASS  " if cond else "FAIL  ") + name + (f"  [{detail}]" if detail and not cond else ""))
    if not cond:
        FAILS.append(name)


def main():
    check("the configured database is the one under test", settings.DATABASE_URL == URL)
    init_db()
    init_db()   # the upgrade path over an existing schema must also succeed
    check("init_db twice (create, then upgrade) succeeded", True)

    raw_code = 3762504530   # an unhandled .NET exception: out of range for a signed 32-bit INTEGER
    output = "line one\x00line\x00two"
    with get_db_context() as db:
        job = Job(name="pg-smoke-job", script_type="python", script_content="print(1)\n", schedule_type="manual")
        db.add(job)
        db.flush()
        run = JobRun(job_id=job.id, trigger_type="manual", status="failed",
                     exit_code=normalize_exit_code(raw_code), stdout=clean_text(output), stderr=clean_text("e\x00"))
        db.add(run)
        db.commit()
        job_id, run_id = job.id, run.id

    with get_db_context() as db:
        job = db.query(Job).filter(Job.id == job_id).first()
        run = db.query(JobRun).filter(JobRun.id == run_id).first()
        check("the job reads back", job is not None and job.name == "pg-smoke-job")
        check("the huge exit code was stored as a signed 32-bit value", run is not None and run.exit_code == raw_code - 2 ** 32,
              str(run and run.exit_code))
        check("NUL characters in the output were replaced, not stored", run is not None and "\x00" not in (run.stdout or "")
              and run.stdout == "line one\ufffdline\ufffdtwo", repr(run and run.stdout))
        db.delete(run)
        db.delete(job)
        db.commit()

    print()
    if FAILS:
        print(f"{len(FAILS)} FAILED:")
        for f in FAILS:
            print("  - " + f)
        sys.exit(1)
    print("PostgreSQL smoke test passed.")


if __name__ == "__main__":
    main()
