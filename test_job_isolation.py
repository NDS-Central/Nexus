"""
Offline tests for job isolation (code review findings F24, F62, F105, F66).
Temp SQLite DB, no server, no network. The folder lock-down part runs only on Windows, against a throwaway
folder, never the real install folder.

Covers:
  - what a job inherits: server secrets are always removed; allow-list mode passes only system variables
  - JOB_SCRIPT_ROOTS limits script files to named folders (off by default)
  - JOB_RUN_AS_REQUIRED refuses a local job that would run as the server; JOB_DEFAULT_RUN_AS_CREDENTIAL supplies
    a job account, fails closed when it names nothing, and is not handed to the script as a credential
  - the isolation report and its API (administrators only)
  - detection of wide groups on a file, and scripts/lock_down_install_folder.ps1 on a throwaway folder

Usage:  python test_job_isolation.py        Exit code: 0 = all passed, 1 = failures.
"""
import asyncio
import getpass
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace

_TMP_DIR = tempfile.mkdtemp(prefix="nexus_test_iso_")
os.environ["DATABASE_URL"] = "sqlite:///" + (Path(_TMP_DIR) / "test_iso.db").as_posix()
os.environ["SMTP_ENABLED"] = "false"
os.environ["SMS_ENABLED"] = "false"
os.environ["LICENSE_ENFORCEMENT"] = "false"
os.environ["AUTH_REQUIRED"] = "true"
for name in ("JOB_DEFAULT_RUN_AS_CREDENTIAL", "JOB_RUN_AS_REQUIRED", "JOB_ENV_MODE", "JOB_ENV_ALLOW", "JOB_SCRIPT_ROOTS"):
    os.environ.pop(name, None)
os.environ["AGENT_SECRETS"] = "worker=some-agent-secret-0123456789"
os.environ["NEXUS_TEST_CUSTOM_VAR"] = "custom-value"
# A fixed admin password for the throwaway DB: otherwise init_db() generates one and overwrites the real
# .initial_admin_password.txt in the project folder.
ADMIN_PW = "Throwaway-Test-Admin-Pw-1"
os.environ["DEFAULT_ADMIN_PASSWORD"] = ADMIN_PW

from fastapi.testclient import TestClient  # noqa: E402

from app import executor, isolation  # noqa: E402
from app.config import settings  # noqa: E402
from app.database import get_db_context, init_db  # noqa: E402
from app.models import Credential, Job, JobRun, User  # noqa: E402
from app.scheduler import JobSchedulerEngine  # noqa: E402
from app.security import hash_password, vault_crypto  # noqa: E402
from app.main import app  # noqa: E402

FAILS = []
IS_WINDOWS = os.name == "nt"
PROJECT = Path(__file__).resolve().parent


def check(name, cond, detail=""):
    print(("PASS  " if cond else "FAIL  ") + name + (f"  [{detail}]" if detail and not cond else ""))
    if not cond:
        FAILS.append(name)


def reset_settings():
    settings.JOB_DEFAULT_RUN_AS_CREDENTIAL = ""
    settings.JOB_RUN_AS_REQUIRED = False
    settings.JOB_ENV_MODE = "inherit"
    settings.JOB_ENV_ALLOW = ""
    settings.JOB_SCRIPT_ROOTS = ""


def test_environment():
    reset_settings()
    os.environ["AUTH_SECRET_KEY"] = os.environ.get("AUTH_SECRET_KEY", "x-signing-key")
    env = executor.build_job_environment({"MY_JOB_VAR": "1"})
    check("env: server secrets never reach a job", not ({"AUTH_SECRET_KEY", "DATABASE_URL", "DEFAULT_ADMIN_PASSWORD", "AGENT_SECRETS"} & set(env)), str(sorted(set(env) & {"AUTH_SECRET_KEY", "DATABASE_URL", "AGENT_SECRETS"})))
    check("env: by default other server variables are inherited, as before", env.get("NEXUS_TEST_CUSTOM_VAR") == "custom-value")
    check("env: the job's own variables are added", env.get("MY_JOB_VAR") == "1")

    settings.JOB_ENV_MODE = "allowlist"
    env = executor.build_job_environment({"MY_JOB_VAR": "1", "PATH": "job-path"})
    check("env: allow-list mode drops variables that are not on the list", "NEXUS_TEST_CUSTOM_VAR" not in env)
    check("env: allow-list mode still drops the server secrets", not ({"AUTH_SECRET_KEY", "DATABASE_URL"} & set(env)))
    upper = {k.upper() for k in env}
    check("env: allow-list mode keeps what a process needs to start", "PATH" in upper and ("SYSTEMROOT" in upper if IS_WINDOWS else True), str(sorted(upper))[:300])
    check("env: allow-list mode keeps the job's own variables, which win", env.get("MY_JOB_VAR") == "1" and env.get("PATH") == "job-path")
    settings.JOB_ENV_ALLOW = "nexus_test_custom_var, OTHER"
    check("env: JOB_ENV_ALLOW adds names to the list", executor.build_job_environment().get("NEXUS_TEST_CUSTOM_VAR") == "custom-value")
    settings.JOB_ENV_ALLOW = "AUTH_SECRET_KEY"
    check("env: a server secret cannot be added back through JOB_ENV_ALLOW", "AUTH_SECRET_KEY" not in executor.build_job_environment())
    reset_settings()


def test_script_roots():
    reset_settings()
    scripts = Path(settings.SCRIPTS_DIR)
    outside = Path(_TMP_DIR) / "elsewhere"
    outside.mkdir(exist_ok=True)
    (outside / "x.py").write_text("print(1)")
    cust = Path(_TMP_DIR) / "client_scripts"
    cust.mkdir(exist_ok=True)
    (cust / "c.py").write_text("print(1)")

    check("roots: with no setting any path is accepted, as before", executor.resolve_disk_script_path(str(outside / "x.py")) == outside / "x.py")

    settings.JOB_SCRIPT_ROOTS = str(Path(_TMP_DIR) / "approved")
    (Path(_TMP_DIR) / "approved").mkdir(exist_ok=True)
    (Path(_TMP_DIR) / "approved" / "a.py").write_text("print(1)")
    try:
        executor.resolve_disk_script_path(str(outside / "x.py"))
        check("roots: a script outside the allowed folders is refused", False)
    except PermissionError as exc:
        check("roots: a script outside the allowed folders is refused", "JOB_SCRIPT_ROOTS" in str(exc), str(exc))
    try:
        executor.resolve_disk_script_path(str(scripts / ".." / ".env"))
        check("roots: '..' cannot climb out of the scripts folder", False)
    except PermissionError:
        check("roots: '..' cannot climb out of the scripts folder", True)
    check("roots: the scripts folder is always allowed", executor.resolve_disk_script_path("sample_python.py").name == "sample_python.py")
    check("roots: the Client Folder's script folder is allowed", executor.resolve_disk_script_path("c.py", str(cust)).name == "c.py")
    check("roots: a listed folder is allowed", executor.resolve_disk_script_path(str(Path(_TMP_DIR) / "approved" / "a.py")).name == "a.py")
    reset_settings()


def test_run_as_policy():
    reset_settings()
    me = getpass.getuser()
    other = SimpleNamespace(domain="CORP", username="svc_nexus_jobs", password="x", simulate_only=False)
    same = SimpleNamespace(domain=None, username=me.upper(), password="x", simulate_only=False)
    sim = SimpleNamespace(domain="SIMULATE", username="svc_test", password="x", simulate_only=False)
    sim2 = SimpleNamespace(domain="CORP", username="svc_test", password="x", simulate_only=True)

    check("runas: no account means no change of account", isolation.will_impersonate(None) is False)
    check("runas: a simulated credential does not change the account", not isolation.will_impersonate(sim) and not isolation.will_impersonate(sim2))
    check("runas: the server's own account is not a change of account", isolation.will_impersonate(same) is False)
    check("runas: a different real account is (on Windows)", isolation.will_impersonate(other) is IS_WINDOWS)

    check("runas: with the rule off nothing is refused", isolation.local_isolation_error("local", None) is None)
    settings.JOB_RUN_AS_REQUIRED = True
    msg = isolation.local_isolation_error("local", None) or ""
    check("runas: required, and no account: refused with a way forward", "JOB_RUN_AS_REQUIRED" in msg and "JOB_DEFAULT_RUN_AS_CREDENTIAL" in msg and "not started" in msg, msg)
    check("runas: required, and a simulated account: refused", bool(isolation.local_isolation_error("local", sim)))
    check("runas: required, and the server's own account: refused", bool(isolation.local_isolation_error("local", same)))
    check("runas: required, and a real separate account: allowed (on Windows)", (isolation.local_isolation_error("local", other) is None) is IS_WINDOWS)
    check("runas: jobs on remote servers are not affected", all(isolation.local_isolation_error(m, None) is None for m in ("winrm", "ssh", "remote_agent")))
    reset_settings()

    with get_db_context() as db:
        check("default: no setting, no default account", isolation.default_run_as_credential(db) is None)
        settings.JOB_DEFAULT_RUN_AS_CREDENTIAL = "Missing Account"
        try:
            isolation.default_run_as_credential(db)
            check("default: a name that is not in the vault is an error, not a silent fall back", False)
        except RuntimeError as exc:
            check("default: a name that is not in the vault is an error, not a silent fall back", "does not exist" in str(exc), str(exc))
        db.add(Credential(name="Job Runner", credential_type="domain_account", domain="SIMULATE", username="svc_nexus_jobs",
                          encrypted_secret=vault_crypto.encrypt_secret("runner-pass-123"), encrypted_extra=vault_crypto.encrypt_json({})))
        db.flush()
        settings.JOB_DEFAULT_RUN_AS_CREDENTIAL = "Job Runner"
        check("default: the named vault credential is found", isolation.default_run_as_credential(db).name == "Job Runner")
    reset_settings()


async def run_job(job_id):
    eng = JobSchedulerEngine()
    run_id = await eng.enqueue_job(job_id, trigger_type="manual")
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        await eng._dispatch_queued_runs()
        await asyncio.sleep(0.2)
        with get_db_context() as db:
            run = db.query(JobRun).filter(JobRun.id == run_id).first()
            if run.status not in ("queued", "running") and not eng._job_tasks:
                return dict(status=run.status, error=run.error_message or "", stdout=run.stdout or "", user=run.executed_as_user)
    return dict(status="stuck", error="", stdout="", user=None)


def test_scheduler_integration():
    reset_settings()
    marker = Path(_TMP_DIR) / "ran.txt"
    code = (f"import os\nopen(r'{marker}', 'a').write('x')\n"
            "print('CRED_VARS=' + ','.join(sorted(k for k in os.environ if k.startswith('NEXUS_CRED_'))))\n")
    with get_db_context() as db:
        job = Job(name="iso-job", script_type="python", script_content=code, schedule_type="manual")
        db.add(job)
        db.flush()
        job_id = job.id

    out = asyncio.run(run_job(job_id))
    check("job: with the defaults a job runs as before", out["status"] == "success" and marker.exists(), str(out))
    marker.unlink(missing_ok=True)

    settings.JOB_RUN_AS_REQUIRED = True
    out = asyncio.run(run_job(job_id))
    check("job: required and no Run-As account: the run fails and says why", out["status"] == "failed" and "JOB_RUN_AS_REQUIRED" in (out["error"] + out["stdout"]), str(out))
    check("job: ... and the script was never started", not marker.exists())

    settings.JOB_RUN_AS_REQUIRED = False
    settings.JOB_DEFAULT_RUN_AS_CREDENTIAL = "Job Runner"   # a simulated account (see test_run_as_policy)
    out = asyncio.run(run_job(job_id))
    check("job: the default job account is applied to a job that names none", out["status"] == "success" and (out["user"] or "").endswith("svc_nexus_jobs"), str(out))
    check("job: the default account's password is not handed to the script", "CRED_VARS=\n" in out["stdout"] + "\n" or out["stdout"].strip().endswith("CRED_VARS="), out["stdout"])
    marker.unlink(missing_ok=True)

    settings.JOB_RUN_AS_REQUIRED = True
    out = asyncio.run(run_job(job_id))
    check("job: a simulated default account does not satisfy the rule", out["status"] == "failed" and not marker.exists(), str(out))

    settings.JOB_RUN_AS_REQUIRED = False
    settings.JOB_DEFAULT_RUN_AS_CREDENTIAL = "No Such Credential"
    out = asyncio.run(run_job(job_id))
    check("job: a default that names a missing credential stops the run", out["status"] == "failed" and "does not exist" in (out["error"] + out["stdout"]) and not marker.exists(), str(out))
    reset_settings()


def test_report(client):
    reset_settings()
    report = isolation.isolation_report()
    titles = {i["title"]: i for i in report["items"]}
    check("report: it names the account the scheduler runs as", report["server_account"] == getpass.getuser() and report["overall"] in ("critical", "warning", "ok"))
    check("report: every item has a level, title and detail", all(i["level"] in ("ok", "warning", "critical") and i["title"] and i["detail"] for i in report["items"]))
    if IS_WINDOWS:
        check("report: jobs running as the server are flagged", "Jobs with no Run-As account run as the scheduler's own account" in titles, str(list(titles)))
        settings.JOB_DEFAULT_RUN_AS_CREDENTIAL = "Job Runner"
        check("report: a default account without enforcement is a warning", "Jobs default to a separate account, but it is not enforced" in {i["title"] for i in isolation.isolation_report()["items"]})
        settings.JOB_RUN_AS_REQUIRED = True
        check("report: enforcement shows as in place", any(i["level"] == "ok" and "may not run as" in i["title"] for i in isolation.isolation_report()["items"]))
    else:
        check("report: on Linux it says jobs share the server's account", any("only available on Windows" in i["detail"] for i in report["items"]))
    reset_settings()
    settings.JOB_ENV_MODE = "allowlist"
    settings.JOB_SCRIPT_ROOTS = "C:/jobs"
    quiet = {i["title"] for i in isolation.isolation_report()["items"]}
    check("report: tightened settings drop their warnings", "Jobs inherit the server's environment variables" not in quiet and "A job may start a script file from any folder" not in quiet)
    reset_settings()

    with get_db_context() as db:
        db.add(User(username="op", password_hash=hash_password("Another-Throwaway-Pw-2"), role="operator", is_active=True))
    admin = {"Authorization": "Bearer " + client.post("/api/auth/login", json={"username": "admin", "password": ADMIN_PW}).json()["access_token"]}
    op = {"Authorization": "Bearer " + client.post("/api/auth/login", json={"username": "op", "password": "Another-Throwaway-Pw-2"}).json()["access_token"]}
    r = client.get("/api/auth/isolation-report", headers=admin)
    check("report: administrators can read it through the API", r.status_code == 200 and r.json().get("items"), r.text[:200])
    check("report: operators cannot", client.get("/api/auth/isolation-report", headers=op).status_code == 403)
    check("report: nor can anyone signed out", client.get("/api/auth/isolation-report").status_code in (401, 403))
    page = (PROJECT / "app" / "static" / "index.html").read_text(encoding="utf-8")
    script = (PROJECT / "app" / "static" / "app.js").read_text(encoding="utf-8")
    check("report: the Security tab has the panel and loads it", 'id="isolation-card"' in page and "loadIsolationReport()" in script)


def icacls(*args):
    return subprocess.run(["icacls", *args], capture_output=True, text=True, timeout=60)


def has_sid(path, sid):
    out = icacls(str(path), "/findsid", f"*{sid}")
    return out.returncode == 0 and "SID Found" in out.stdout


def test_folder_lockdown():
    if not IS_WINDOWS or not shutil.which("powershell"):
        print("SKIP  folder lock-down (Windows with PowerShell only)")
        return
    USERS, GUESTS = "S-1-5-32-545", "S-1-5-32-546"
    root = Path(tempfile.mkdtemp(prefix="nexus_fake_install_"))
    try:
        for d in ("app", ".venv", "scripts", "temp", "logs"):
            (root / d).mkdir()
        for f in ("run.py", ".env", ".master.key", "app/main.py", ".venv/python.txt", "scripts/job.ps1"):
            (root / f).write_text("x")
        # The usual starting point: everyone who can sign in to the server can read the folder.
        icacls(str(root), "/grant", f"*{USERS}:(OI)(CI)RX")
        check("lockdown: wide access to the folder is detected beforehand", "Users" in isolation.broad_access(root) and "Users" in isolation.broad_access(root / ".env"),
              f"{isolation.broad_access(root)} {isolation.broad_access(root / '.env')}")

        script = str(PROJECT / "scripts" / "lock_down_install_folder.ps1")
        me = subprocess.run(["whoami"], capture_output=True, text=True).stdout.strip()

        def run(*extra):
            return subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", script, "-InstallDir", str(root), *extra],
                                  capture_output=True, text=True, timeout=180)

        out = run("-ServiceAccount", "NO-SUCH-DOMAIN\\no_such_account_xyz")
        check("lockdown: an unknown account stops the script before anything changes", out.returncode != 0 and has_sid(root, USERS), (out.stdout + out.stderr)[-300:])
        out = run("-ServiceAccount", me, "-JobAccount", me)
        check("lockdown: the job account must differ from the service account", out.returncode != 0 and has_sid(root, USERS), (out.stdout + out.stderr)[-300:])
        out = run("-ServiceAccount", me, "-InstallDir", _TMP_DIR)
        check("lockdown: a folder that is not an install folder is refused", out.returncode != 0, (out.stdout + out.stderr)[-300:])
        out = run("-ServiceAccount", me, "-JobAccount", "BUILTIN\\Guests", "-WhatIf")
        check("lockdown: -WhatIf changes nothing", out.returncode == 0 and has_sid(root, USERS) and "would:" in out.stdout, (out.stdout + out.stderr)[-400:])

        out = run("-ServiceAccount", me, "-JobAccount", "BUILTIN\\Guests")
        check("lockdown: the script runs", out.returncode == 0, (out.stdout + out.stderr)[-600:])
        check("lockdown: ordinary users can no longer reach the folder or the key files",
              not isolation.broad_access(root) and not isolation.broad_access(root / ".env") and not isolation.broad_access(root / ".master.key"),
              f"{isolation.broad_access(root)} {isolation.broad_access(root / '.env')}")
        check("lockdown: the job account has no access to the folder itself or its key files", not has_sid(root, GUESTS) and not has_sid(root / ".env", GUESTS))
        check("lockdown: the job account can reach scripts, temp and the interpreter", all(has_sid(root / d, GUESTS) for d in ("scripts", "temp", ".venv")))
        check("lockdown: the job account gets nothing on the program or the logs", not has_sid(root / "app", GUESTS) and not has_sid(root / "logs", GUESTS))

        check("lockdown: the service account can still read its settings and write data", (root / ".env").read_text() == "x")
        (root / "logs" / "new.log").write_text("ok")
        (root / "scheduler.db").write_text("ok")
        try:
            (root / "app" / "planted.py").write_text("evil")
            wrote = True
        except PermissionError:
            wrote = False
        check("lockdown: the service account cannot change the program", wrote is False and (root / "app" / "main.py").read_text() == "x")
        try:
            (root / "run.py").write_text("evil")
            wrote = True
        except PermissionError:
            wrote = False
        check("lockdown: ... including run.py", wrote is False)
    finally:
        icacls(str(root), "/reset", "/T", "/C", "/Q")
        shutil.rmtree(root, ignore_errors=True)
        check("lockdown: the throwaway folder is cleaned up", not root.exists())


def main():
    init_db()
    test_environment()
    test_script_roots()
    test_run_as_policy()
    test_scheduler_integration()
    with TestClient(app) as client:
        test_report(client)
    test_folder_lockdown()
    print()
    if FAILS:
        print(f"{len(FAILS)} FAILED:")
        for f in FAILS:
            print("  - " + f)
        return 1
    print("ALL JOB ISOLATION CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
