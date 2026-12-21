"""
Offline regression tests for the security review fixes. Temp SQLite DB, no server, no network.

Covers: job environment scrub, batch argument quoting, audit-log permission, client-scope checks on workflow
chains and the folder Run-As credential, in-use credential deletion, directory (AD/OIDC) account matching,
the OIDC state check, and the Run-As credential failing closed.

Usage:  python test_security_fixes.py        Exit code: 0 = all passed, 1 = failures.
"""
import asyncio
import os
import sys
import tempfile
from pathlib import Path

_TMP_DIR = tempfile.mkdtemp(prefix="nexus_test_secfix_")
os.environ["DATABASE_URL"] = "sqlite:///" + (Path(_TMP_DIR) / "test_secfix.db").as_posix()
os.environ["SMTP_ENABLED"] = "false"
# A fixed admin password for the throwaway DB: otherwise init_db() generates one and overwrites the real
# .initial_admin_password.txt in the project folder.
os.environ["DEFAULT_ADMIN_PASSWORD"] = "Throwaway-Test-Admin-Pw-1"
os.environ["SMS_ENABLED"] = "false"
os.environ["ENCRYPTION_MASTER_KEY"] = "test-master-key-not-a-real-secret"
os.environ["ANTHROPIC_API_KEY"] = "test-anthropic-key-not-real"

from fastapi import FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.api import auth, credentials, customers, jobs  # noqa: E402
from app.config import settings  # noqa: E402
from app.database import get_db_context, init_db  # noqa: E402
from app.executor import IS_WINDOWS, build_batch_command_line, build_job_environment, run_script  # noqa: E402
from app.models import Credential, Customer, Job, JobRun, User  # noqa: E402
from app.scheduler import scheduler_engine  # noqa: E402
from app.security import Principal, get_current_principal, vault_crypto  # noqa: E402

FAILS = []


def check(name, cond, detail=""):
    print(("PASS  " if cond else "FAIL  ") + name + (f"  [{detail}]" if detail and not cond else ""))
    if not cond:
        FAILS.append(name)


def test_executor():
    env = build_job_environment({"MY_VAR": "1"})
    check("env: server secrets are not passed to jobs",
          not any(k in env for k in ("ENCRYPTION_MASTER_KEY", "ANTHROPIC_API_KEY", "DATABASE_URL", "AUTH_SECRET_KEY")))
    check("env: job variables and PATH are passed", env.get("MY_VAR") == "1" and any(k.upper() == "PATH" for k in env))

    line = build_batch_command_line(r"C:\x\job.bat", ["plain", "a&calc&.csv", "two words", 'q"q', ""])
    check("batch: metacharacter argument is quoted", '"a&calc&.csv"' in line, line)
    check("batch: plain argument is left alone", " plain " in line, line)
    check("batch: quote is doubled, empty arg kept", '"q""q"' in line and line.endswith('""'), line)

    if IS_WINDOWS:
        marker = Path(_TMP_DIR) / "pwned.txt"
        res = asyncio.run(run_script(
            "batch", script_content='@echo off\r\necho GOT="%~1"\r\n',
            arguments=[f"a&echo.x>{marker}&.csv"], timeout_seconds=30,
        ))
        check("batch: injected command did not run", not marker.exists() and res.status == "success", f"{res.status} {res.stderr}")
        check("batch: script received the whole argument", "&.csv" in res.stdout, res.stdout)


def build_app(who):
    app = FastAPI()
    for m in (auth, credentials, customers, jobs):
        app.include_router(m.router)
    app.dependency_overrides[get_current_principal] = lambda: who["p"]
    return TestClient(app)


def test_api():
    who = {"p": None}
    c = build_app(who)
    admin = Principal(1, "admin", "admin", "bearer")

    with get_db_context() as db:
        a = Customer(name="Client A", code="CA")
        b = Customer(name="Client B", code="CB")
        db.add_all([a, b])
        db.flush()
        cred_a = Credential(name="cred-a", credential_type="domain_account", username="svc_a",
                            encrypted_secret=vault_crypto.encrypt_secret("pw-a"))
        cred_b = Credential(name="cred-b", credential_type="domain_account", username="svc_b",
                            encrypted_secret=vault_crypto.encrypt_secret("pw-b"))
        db.add_all([cred_a, cred_b])
        db.flush()
        job_a = Job(name="job-a", customer_id=a.id, script_type="python", script_content="print(1)",
                    schedule_type="manual", run_as_credential_id=cred_a.id)
        job_b = Job(name="job-b", customer_id=b.id, script_type="python", script_content="print(1)", schedule_type="manual")
        db.add_all([job_a, job_b])
        db.flush()
        a_id, b_id, cred_a_id, cred_b_id, job_a_id, job_b_id = a.id, b.id, cred_a.id, cred_b.id, job_a.id, job_b.id

    scoped = Principal(2, "op-a", "operator", "bearer", allowed_customer_ids={a_id})
    viewer = Principal(3, "viewer", "viewer", "bearer")

    # --- audit log
    who["p"] = viewer
    check("audit: viewer is refused", c.get("/api/auth/audit-logs").status_code == 403)
    who["p"] = scoped
    check("audit: operator is refused", c.get("/api/auth/audit-logs").status_code == 403)
    who["p"] = admin
    check("audit: admin can read", c.get("/api/auth/audit-logs").status_code == 200)

    # --- workflow chain scope
    who["p"] = scoped
    payload = {"name": "chain-1", "customer_id": a_id, "script_type": "python", "script_content": "print(1)",
               "schedule_type": "manual", "on_success_job_ids": [job_b_id]}
    r = c.post("/api/jobs", json=payload)
    check("chain: scoped user cannot chain to another client's job", r.status_code == 403, r.text)
    payload.update(name="chain-2", on_success_job_ids=[job_a_id])
    r = c.post("/api/jobs", json=payload)
    check("chain: scoped user can chain to own client's job", r.status_code == 201, r.text)
    r = c.put(f"/api/jobs/{job_a_id}", json={"on_failure_job_ids": [job_b_id]})
    check("chain: scoped user cannot add a foreign target on update", r.status_code == 403, r.text)
    who["p"] = admin
    r = c.put(f"/api/jobs/{job_a_id}", json={"on_failure_job_ids": [job_b_id]})
    check("chain: admin can chain across clients", r.status_code == 200, r.text)
    who["p"] = scoped
    r = c.put(f"/api/jobs/{job_a_id}", json={"description": "edited", "on_failure_job_ids": [job_b_id]})
    check("chain: target set earlier by admin may stay on edit", r.status_code == 200, r.text)

    # --- client folder default Run-As credential
    r = c.put(f"/api/customers/{a_id}", json={"default_run_as_credential_id": cred_b_id})
    check("folder: scoped user cannot adopt an unrelated Run-As credential", r.status_code == 403, r.text)
    r = c.put(f"/api/customers/{a_id}", json={"default_run_as_credential_id": cred_a_id})
    check("folder: scoped user can pick a credential already in use", r.status_code == 200, r.text)
    who["p"] = admin
    r = c.put(f"/api/customers/{a_id}", json={"default_run_as_credential_id": cred_b_id})
    check("folder: admin can set any Run-As credential", r.status_code == 200, r.text)

    # --- deleting a credential that is in use
    r = c.delete(f"/api/credentials/{cred_a_id}")
    check("vault: in-use credential cannot be deleted", r.status_code == 409 and "job-a" in r.text, r.text)
    with get_db_context() as db:
        spare = Credential(name="spare", credential_type="generic_secret", encrypted_secret=vault_crypto.encrypt_secret("x"))
        db.add(spare)
        db.flush()
        spare_id = spare.id
    check("vault: unused credential can be deleted", c.delete(f"/api/credentials/{spare_id}").status_code == 204)

    # --- directory account matching
    with get_db_context() as db:
        db.add(User(username="CORP\\jdoe", password_hash="external_ad$x", role="viewer", auth_provider="active_directory"))
        db.add(User(username="localonly", password_hash="x$y", role="admin", auth_provider="local"))
    with get_db_context() as db:
        find = auth._find_directory_user
        check("sso: AD user found case-insensitively", find(db, "active_directory", "corp\\JDOE") is not None)
        check("sso: AD identity never resolves to the local admin", find(db, "active_directory", "admin") is None)
        check("sso: OIDC identity never resolves to a local account", find(db, "oidc", "localonly") is None)
        check("sso: LIKE wildcards do not match other users", find(db, "active_directory", "CORP\\j%") is None
              and find(db, "active_directory", "CORP\\jdo_") is None)
        try:
            auth._assert_username_free(db, "LocalOnly", "OIDC")
            clash = False
        except Exception as exc:
            clash = getattr(exc, "status_code", None) == 403
        check("sso: auto-provisioning refuses a name owned by another sign-in type", clash)

    # --- OIDC state
    settings.OIDC_ENABLED, settings.OIDC_ISSUER_URL, settings.OIDC_CLIENT_ID = True, "https://idp.invalid", "client"
    try:
        r = c.get("/api/auth/oidc/callback?code=abc&state=forged")
        check("oidc: callback without the state cookie is rejected", r.status_code == 400 and "state" in r.text, r.text)
        c.cookies.set(auth.OIDC_STATE_COOKIE, "real-state")
        r = c.get("/api/auth/oidc/callback?code=abc&state=forged")
        check("oidc: callback with a mismatched state is rejected", r.status_code == 400 and "state" in r.text, r.text)
    finally:
        settings.OIDC_ENABLED = False
        c.cookies.clear()

    return a_id


async def test_run_as_fails_closed(customer_id):
    # A job whose Run-As credential row is gone. The database now enforces the link between the two, so this
    # state cannot be created through the application any more; it is what a database from before that (or one
    # edited by hand) can still contain, so it is produced here with the check off for that one statement.
    from app.database import engine
    from app.models import Credential
    with get_db_context() as db:
        cred = Credential(name="runas-gone", credential_type="domain_account", username="svc_gone")
        db.add(cred)
        db.flush()
        job = Job(name="runas-missing", customer_id=customer_id, script_type="python",
                  script_content="print('SHOULD NOT RUN')", schedule_type="manual", run_as_credential_id=cred.id)
        db.add(job)
        db.flush()
        job_id, cred_id = job.id, cred.id
    with engine.connect() as conn:
        conn.exec_driver_sql("PRAGMA foreign_keys=OFF")
        conn.exec_driver_sql("DELETE FROM credentials WHERE id = ?", (cred_id,))
        conn.commit()
        conn.exec_driver_sql("PRAGMA foreign_keys=ON")
    with get_db_context() as db:
        check("run-as: the job still names a credential that no longer exists",
              db.query(Job).filter(Job.id == job_id).first().run_as_credential_id == cred_id
              and db.query(Credential).filter(Credential.id == cred_id).first() is None)
    run_id = await scheduler_engine.enqueue_job(job_id, trigger_type="manual")
    with get_db_context() as db:
        db.query(JobRun).filter(JobRun.id == run_id).update({"status": "running"})
    await scheduler_engine._run_claimed_job(run_id, job_id, 0)
    with get_db_context() as db:
        run = db.query(JobRun).filter(JobRun.id == run_id).first()
        check("run-as: run with a missing Run-As credential fails", run.status == "failed", run.status)
        check("run-as: error explains the missing credential", "Run-As credential" in (run.error_message or ""), run.error_message)
        check("run-as: the script never ran", "SHOULD NOT RUN" not in (run.stdout or ""))


def main():
    init_db()
    test_executor()
    customer_id = test_api()
    asyncio.run(test_run_as_fails_closed(customer_id))
    print()
    if FAILS:
        print(f"{len(FAILS)} FAILED: " + "; ".join(FAILS))
        return 1
    print("All security-fix tests passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
