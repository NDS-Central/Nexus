"""
Offline tests for how a job is started, watched and stopped (second-pass review findings on app/executor.py and
app/isolation.py). Temp SQLite DB and temp folders, no server, no network, no other machine.

Covers:
  - exit codes and output that PostgreSQL could not store (unsigned Windows codes, NUL characters)
  - a script that exits but leaves a helper holding its output is a finished run, not a timeout
  - a timeout or a stop ends the whole process tree; a stop is only reported when this process runs the job
  - target server values that ssh would read as options are refused; script paths cannot smuggle shell text
  - a remote agent cannot choose the run's status text; a stop reaches the agent
  - WinRM wrappers carry the remote exit code back (run locally, with Invoke-Command replaced)
  - the Run-As wrapper hands the job its variables on Windows PowerShell 5.1 and PowerShell 7 alike
  - the isolation check is on where a job really runs; environment, path and account rules

What is NOT exercised here: a real WinRM or SSH target, and starting a process as another Windows account.

Usage:  python test_execution_hardening.py        Exit code: 0 = all passed, 1 = failures.
"""
import asyncio
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

_TMP_DIR = tempfile.mkdtemp(prefix="nexus_test_exec_")
os.environ["DATABASE_URL"] = "sqlite:///" + (Path(_TMP_DIR) / "test_exec.db").as_posix()
os.environ["SMTP_ENABLED"] = "false"
os.environ["SMS_ENABLED"] = "false"
os.environ["LICENSE_ENFORCEMENT"] = "false"
os.environ["AUTH_REQUIRED"] = "true"
os.environ["TEMP_DIR"] = str(Path(_TMP_DIR) / "jobtemp")
for name in ("JOB_DEFAULT_RUN_AS_CREDENTIAL", "JOB_RUN_AS_REQUIRED", "JOB_ENV_MODE", "JOB_SCRIPT_ROOTS", "JOB_PATH_ROOTS",
             "JOB_RUN_AS_ALLOW_FALLBACK", "JOB_ENV_ALLOW", "APP_ENV"):
    os.environ.pop(name, None)
os.environ["DEFAULT_ADMIN_PASSWORD"] = "Throwaway-Test-Admin-Pw-1"
# Stand-ins for values a deployer might put into the server's environment.
os.environ["BACKUP_SERVICE_PASSWORD"] = "should-not-reach-a-job"
os.environ["HTTPS_PROXY"] = "http://proxyuser:proxypass@proxy.internal:8080"
os.environ["ORDINARY_SETTING"] = "fine-to-inherit"

import httpx  # noqa: E402

from app import executor, isolation  # noqa: E402
from app.config import PROJECT_DIR, settings  # noqa: E402
from app.executor import (  # noqa: E402
    IS_WINDOWS, OutputBuffer, RunAsAccount, cancel_live_run, find_powershell_executable, normalize_exit_code,
    run_script, target_server_problem,
)

FAILS = []
PY = sys.executable


def check(name, cond, detail=""):
    print(("PASS  " if cond else "FAIL  ") + name + (f"  [{detail}]" if detail and not cond else ""))
    if not cond:
        FAILS.append(name)


def run(coro):
    return asyncio.run(coro)


def reset_settings():
    settings.JOB_RUN_AS_REQUIRED = False
    settings.JOB_DEFAULT_RUN_AS_CREDENTIAL = ""
    settings.JOB_ENV_MODE = "inherit"
    settings.JOB_ENV_ALLOW = ""
    settings.JOB_SCRIPT_ROOTS = ""
    settings.JOB_PATH_ROOTS = ""
    settings.JOB_ALLOW_INLINE_SCRIPTS = True


# ----------------------------------------------------------------------------------------------------------
def test_storable_results():
    check("exit code: Windows 'exit -1' (4294967295) is stored as -1", normalize_exit_code(4294967295) == -1)
    check("exit code: an unhandled .NET exception code fits a signed 32-bit column",
          -2**31 <= normalize_exit_code(3762504530) < 0, str(normalize_exit_code(3762504530)))
    check("exit code: ordinary codes are unchanged", [normalize_exit_code(c) for c in (0, 1, 255, -15)] == [0, 1, 255, -15])
    check("exit code: a value that is not a number becomes -1, nothing becomes None",
          normalize_exit_code("oops") == -1 and normalize_exit_code(None) is None)

    buf = OutputBuffer()
    buf.append("before\x00after")
    check("output: a NUL character never reaches the stored text", "\x00" not in buf.text() and "before" in buf.text() and "after" in buf.text())

    res = run(run_script(script_type="python", script_content="import sys\nsys.stdout.write('a\\x00b\\n')\nsys.exit(-1)\n", timeout_seconds=60))
    check("run: a script's NUL output is stored without the NUL", "\x00" not in res.stdout and "a" in res.stdout and "b" in res.stdout, repr(res.stdout))
    check("run: 'exit -1' is a failed run with a storable exit code", res.status == "failed" and res.exit_code is not None
          and -2**31 <= res.exit_code <= 2**31 - 1 and res.exit_code != 4294967295, f"{res.status} {res.exit_code}")


def test_pipes_and_trees():
    # A script that starts a helper and exits. The helper inherits the output pipes and keeps them open.
    helper_done = Path(_TMP_DIR) / "helper_done.txt"
    code = (
        "import subprocess, sys\n"
        f"subprocess.Popen([sys.executable, '-c', \"import time; time.sleep(9); open('{helper_done.as_posix()}', 'w').write('x')\"], stdout=sys.stdout, stderr=sys.stderr)\n"
        "print('main script finished')\n"
    )
    t0 = time.monotonic()
    res = run(run_script(script_type="python", script_content=code, timeout_seconds=120))
    took = time.monotonic() - t0
    check("pipes: a script that exits while a helper holds its output is a success, not a timeout",
          res.status == "success" and res.exit_code == 0 and took < 30, f"{res.status} in {took:.1f}s: {res.error_message}")
    check("pipes: the output written before the script ended is kept", "main script finished" in res.stdout, res.stdout)
    check("pipes: the run says a helper was left running", "still running" in res.stderr, res.stderr[-200:])
    time.sleep(10)
    check("pipes: a helper the script left on purpose is not killed when the run ends normally", helper_done.exists())

    # A timeout ends everything the script started, including a grandchild.
    late = Path(_TMP_DIR) / "late_marker.txt"
    code = (
        "import subprocess, sys, time\n"
        f"subprocess.Popen([sys.executable, '-c', \"import time; time.sleep(6); open('{late.as_posix()}', 'w').write('x')\"])\n"
        "print('started', flush=True)\n"
        "time.sleep(120)\n"
    )
    t0 = time.monotonic()
    res = run(run_script(script_type="python", script_content=code, timeout_seconds=2))
    took = time.monotonic() - t0
    check("timeout: the run is recorded as a timeout, promptly", res.status == "timeout" and took < 25, f"{res.status} {took:.1f}s")
    check("timeout: output written before the timeout is kept", "started" in res.stdout, res.stdout)
    time.sleep(7)
    check("timeout: the whole process tree was ended (the grandchild never finished)", not late.exists())

    # A stop: reported only when this process is running that run; and it ends the tree.
    check("stop: a run this process is not running is NOT reported as stopped", cancel_live_run(987654321) is False)
    marker = Path(_TMP_DIR) / "stopped_marker.txt"
    code = f"import time\nprint('up', flush=True)\ntime.sleep(8)\nopen(r'{marker}', 'w').write('x')\n"

    async def stop_it():
        task = asyncio.ensure_future(run_script(script_type="python", script_content=code, timeout_seconds=120, run_id=4242))
        for _ in range(100):
            snap = executor.get_live_run_snapshot(4242)
            if snap and "up" in snap["stdout"]:
                break
            await asyncio.sleep(0.1)
        t_stop = time.monotonic()
        accepted = cancel_live_run(4242, actor="tester")
        blocked_for = time.monotonic() - t_stop
        return accepted, blocked_for, await task

    accepted, blocked_for, res = run(stop_it())
    check("stop: a running run accepts the stop", accepted is True)
    check("stop: asking does not block the caller while the kill runs", blocked_for < 1.0, f"{blocked_for:.2f}s")
    check("stop: the run is recorded as cancelled by the person who asked", res.status == "cancelled" and "tester" in (res.error_message or ""), f"{res.status} {res.error_message}")
    time.sleep(9)
    check("stop: the script's process really ended", not marker.exists())


def test_run_folder():
    reset_settings()
    seen = {}
    real_rmtree = shutil.rmtree

    def watch_rmtree(path, *a, **k):
        seen["removed"] = str(path)
        return real_rmtree(path, *a, **k)

    res = run(run_script(script_type="python", script_content="import sys\nprint(sys.argv[0])\n", timeout_seconds=60, run_id=77))
    script_file = Path(res.stdout.strip())
    check("temp: an inline script is written into a folder of its own for the run", script_file.parent.name.startswith("run77_")
          and script_file.parent.parent.resolve() == Path(settings.TEMP_DIR).resolve(), res.stdout)
    check("temp: the run's folder is removed when the run ends", not script_file.parent.exists())
    stale = Path(settings.TEMP_DIR) / "run5_leftover"
    stale.mkdir(parents=True, exist_ok=True)
    (stale / "tmp.ps1").write_text("secret in here")
    old = time.time() - 3 * 86400
    os.utime(stale, (old, old))
    fresh = Path(settings.TEMP_DIR) / "run6_inprogress"
    fresh.mkdir(exist_ok=True)
    removed = executor.purge_stale_temp_files()
    check("temp: a run folder left behind by a crash is swept, a recent one is kept", removed >= 1 and not stale.exists() and fresh.exists())
    fresh.rmdir()
    del watch_rmtree


def test_targets():
    check("target: a plain host name, an IP address and user@host (SSH) are accepted",
          all(target_server_problem(m, s) is None for m, s in (
              ("remote_ssh", "app01.corp.local"), ("remote_ssh", "svc@10.1.2.3"), ("remote_winrm", "SQL-PROD-01"),
              ("remote_ssh", "[fe80::1]"), ("local", "anything at all"), ("remote_agent", "https://agent01:8443"))))
    for bad in ("-oProxyCommand=calc.exe", "host -oProxyCommand=x", "host;rm -rf /", "a|b", "$(id)", "-l root host"):
        check(f"target: {bad!r} is refused for SSH", target_server_problem("remote_ssh", bad) is not None)
    check("target: user@host is refused for WinRM", target_server_problem("remote_winrm", "svc@host") is not None)

    marker = Path(_TMP_DIR) / "proxy_ran.txt"
    evil = f"-oProxyCommand={PY} -c \"open('{marker.as_posix()}','w').write('x')\""
    res = run(run_script(script_type="bash", script_content="echo hi", execution_mode="remote_ssh", target_server=evil, timeout_seconds=30))
    check("ssh: a target that is really an ssh option stops the run before ssh is started",
          res.status == "failed" and "not a host name" in (res.error_message or "") and not marker.exists(), f"{res.status} {res.error_message}")
    if shutil.which("ssh"):
        res = run(run_script(script_type="bash", script_path="/opt/jobs/run.sh; touch /tmp/pwned", execution_mode="remote_ssh",
                             target_server="198.51.100.250", timeout_seconds=20))
        check("ssh: a script path with shell characters stops the run", res.status == "failed" and "shell characters" in (res.error_message or ""), res.error_message)
    else:
        print("SKIP  ssh script-path check (no ssh client on this machine)")


def test_remote_agent():
    calls = []

    async def fake_post(target_server, path, payload, timeout, max_bytes):
        calls.append((path, payload.get("run_id")))
        if path == "/api/agent/cancel":
            return httpx.Response(200, json={"stopped": True})
        return httpx.Response(200, json={
            "status": "<img src=x onerror=alert(1)>", "exit_code": 4294967295, "stdout": "out\x00put",
            "stderr": "", "error_message": "x" * 5000, "executed_as_user": "agent-svc",
        })

    real = executor._agent_post
    executor._agent_post = fake_post
    try:
        res = run(run_script(script_type="python", script_content="print(1)", execution_mode="remote_agent",
                             target_server="https://agent01.corp.local", timeout_seconds=30, run_id=5001))
        check("agent: a status the agent made up is recorded as failed, never as its text",
              res.status == "failed" and "<img" not in (res.status + (res.error_message or "")), f"{res.status} {res.error_message}")
        check("agent: its exit code and output are made storable", res.exit_code == -1 and "\x00" not in res.stdout, f"{res.exit_code} {res.stdout!r}")
        check("agent: the run id travels with the request", calls and calls[0] == ("/api/agent/execute", 5001), str(calls))

        # A stop while the agent is still working must reach the agent.
        calls.clear()

        async def slow_post(target_server, path, payload, timeout, max_bytes):
            calls.append((path, payload.get("run_id")))
            if path == "/api/agent/cancel":
                return httpx.Response(200, json={"stopped": True})
            await asyncio.sleep(60)
            return httpx.Response(200, json={"status": "success", "exit_code": 0})

        executor._agent_post = slow_post

        async def stop_agent_run(confirm=True):
            task = asyncio.ensure_future(run_script(script_type="python", script_content="print(1)", execution_mode="remote_agent",
                                                    target_server="https://agent01.corp.local", timeout_seconds=300, run_id=5002))
            await asyncio.sleep(0.5)
            cancel_live_run(5002, actor="operator-a")
            return await asyncio.wait_for(task, timeout=20)

        t0 = time.monotonic()
        res = run(stop_agent_run())
        check("agent: Stop ends a remote-agent run at once instead of doing nothing",
              res.status == "cancelled" and time.monotonic() - t0 < 15, f"{res.status} {res.error_message}")
        check("agent: the agent was told to stop that run", ("/api/agent/cancel", 5002) in calls, str(calls))

        async def refusing_post(target_server, path, payload, timeout, max_bytes):
            if path == "/api/agent/cancel":
                return httpx.Response(500, text="nope")
            await asyncio.sleep(60)
            return httpx.Response(200, json={"status": "success", "exit_code": 0})

        executor._agent_post = refusing_post
        executor._LIVE_RUNS.pop(5002, None)
        res = run(stop_agent_run())
        check("agent: when the agent does not confirm, the record says the script may still be running",
              res.status == "cancelled" and "did not confirm" in (res.error_message or ""), res.error_message)
    finally:
        executor._agent_post = real


_INVOKE_COMMAND_STAND_IN = r"""
function Invoke-Command { param($ComputerName, $ScriptBlock, $ArgumentList, $Credential)
    if ($null -ne $ArgumentList) { & $ScriptBlock @ArgumentList } else { & $ScriptBlock } }
"""


def run_wrapper(ps_exe, wrapper, env_extra):
    """One of the executor's WinRM wrappers, run locally with Invoke-Command replaced by a local call."""
    script = Path(_TMP_DIR) / f"wrapper_{time.time_ns()}.ps1"
    script.write_text(_INVOKE_COMMAND_STAND_IN + wrapper, encoding="utf-8")
    env = dict(os.environ, _NEXUS_WINRM_HOST="remote-test", **env_extra)
    p = subprocess.run([ps_exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(script)],
                       capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=180)
    return p.returncode, (p.stdout or "").strip(), (p.stderr or "").strip()


def test_winrm_exit_codes():
    ps_exe = find_powershell_executable()
    if not (IS_WINDOWS and ps_exe):
        print("SKIP  WinRM wrapper exit-code tests (Windows + PowerShell only)")
        return
    pid_file = Path(_TMP_DIR) / "remote.pid"
    code = Path(_TMP_DIR) / "inline_exit.txt"
    code.write_text("'working'\nexit 3\n'never printed'\n", encoding="utf-8")
    rc, out, err = run_wrapper(ps_exe, executor._WINRM_WRAPPER_INLINE,
                               {"_NEXUS_WINRM_CODE_FILE": str(code), "_NEXUS_WINRM_ARGS_LIST": "[]", "_NEXUS_WINRM_PID_FILE": str(pid_file)})
    check("winrm inline: 'exit 3' comes back as exit code 3 (it used to be recorded as success)", rc == 3 and "working" in out and "never printed" not in out, f"rc={rc} {out} {err}")
    check("winrm inline: the marker lines are not part of the job's output", "__NEXUS_" not in out, out)
    check("winrm inline: the remote process id is noted for the stop path", pid_file.exists() and pid_file.read_text().strip().isdigit())

    code.write_text("'all good'\n", encoding="utf-8")
    rc, out, err = run_wrapper(ps_exe, executor._WINRM_WRAPPER_INLINE, {"_NEXUS_WINRM_CODE_FILE": str(code), "_NEXUS_WINRM_ARGS_LIST": "[]"})
    check("winrm inline: a script that ends normally is exit code 0", rc == 0 and "all good" in out, f"rc={rc} {out} {err}")

    code.write_text("'before'\nthrow 'it broke'\n", encoding="utf-8")
    rc, out, err = run_wrapper(ps_exe, executor._WINRM_WRAPPER_INLINE, {"_NEXUS_WINRM_CODE_FILE": str(code), "_NEXUS_WINRM_ARGS_LIST": "[]"})
    check("winrm inline: an uncaught error is a failure", rc != 0 and "it broke" in (out + err), f"rc={rc} {out} {err}")

    code.write_text("param($who)\n\"Grüße, $who\"\n", encoding="utf-8")
    rc, out, err = run_wrapper(ps_exe, executor._WINRM_WRAPPER_INLINE,
                               {"_NEXUS_WINRM_CODE_FILE": str(code), "_NEXUS_WINRM_ARGS_LIST": json.dumps(["two words"])})
    check("winrm inline: arguments and non-ASCII text survive the trip", rc == 0 and "two words" in out, f"rc={rc} {out!r} {err}")

    remote = Path(PROJECT_DIR) / "temp" / f"remote_exit_{time.time_ns()}.ps1"   # a folder where scripts may run
    remote.parent.mkdir(exist_ok=True)
    try:
        remote.write_text("'from a file'\nexit 4\n", encoding="utf-8")
        rc, out, err = run_wrapper(ps_exe, executor._WINRM_WRAPPER_REMOTE_PATH,
                                   {"_NEXUS_WINRM_REMOTE_PATH": str(remote), "_NEXUS_WINRM_ARGS_LIST": "[]"})
        check("winrm path: a script file's 'exit 4' comes back as exit code 4", rc == 4 and "from a file" in out, f"rc={rc} {out} {err}")
    finally:
        remote.unlink(missing_ok=True)

    silent = executor._WINRM_CRED_PREAMBLE + "$invokeParams = @{ ComputerName = 'x'; ScriptBlock = { 'cut off' } }\n" + executor._WINRM_LOCAL_TAIL
    rc, out, err = run_wrapper(ps_exe, silent, {})
    check("winrm: a remote run that never reports an exit code is a failure, not a success", rc == 1 and "without reporting" in err, f"rc={rc} {err}")


def test_run_as_wrapper():
    if not IS_WINDOWS:
        print("SKIP  Run-As wrapper tests (Windows only)")
        return
    shells = [p for p in (shutil.which("powershell"), shutil.which("pwsh")) if p]
    if not shells:
        print("SKIP  Run-As wrapper tests (no PowerShell)")
        return
    for shell in shells:
        label = "PowerShell 7" if "pwsh" in os.path.basename(shell).lower() else "Windows PowerShell 5.1"
        wrapper = Path(_TMP_DIR) / f"runas_{time.time_ns()}.ps1"
        wrapper.write_text(executor._RUNAS_WRAPPER, encoding="utf-8")
        pid_file = Path(_TMP_DIR) / f"job_{time.time_ns()}.pid"
        child = "import os, sys; print('VAR=' + os.environ.get('PARAM_REPORT_DATE', '(missing)')); " \
                "print('PASS=' + os.environ.get('_NEXUS_RUNAS_PASS', '(not passed on)')); sys.stderr.write('to-stderr\\n'); sys.exit(5)"
        env = dict(os.environ, PARAM_REPORT_DATE="2026-12-31", _NEXUS_RUNAS_EXE=PY, _NEXUS_RUNAS_ARGS=subprocess.list2cmdline(["-c", child]),
                   _NEXUS_RUNAS_CWD=_TMP_DIR, _NEXUS_RUNAS_USER="", _NEXUS_RUNAS_PASS="the-run-as-password", _NEXUS_RUNAS_DOMAIN="",
                   _NEXUS_RUNAS_PID_FILE=str(pid_file))
        p = subprocess.run([shell, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(wrapper)],
                           capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=120)
        check(f"run-as ({label}): the job's variables reach the job", "VAR=2026-12-31" in p.stdout, p.stdout + p.stderr)
        check(f"run-as ({label}): the Run-As password is never handed to the job", "PASS=(not passed on)" in p.stdout, p.stdout)
        check(f"run-as ({label}): the job's exit code and both output streams come back", p.returncode == 5 and "to-stderr" in p.stderr, f"{p.returncode} {p.stderr}")
        check(f"run-as ({label}): the real process id is written for the stop path", pid_file.exists() and pid_file.read_text().strip().isdigit())


def test_isolation_rules():
    reset_settings()
    check("where: local, and a 'remote' job aimed at this machine, run here",
          isolation.runs_on_this_host("local", None) and isolation.runs_on_this_host("remote_ssh", "localhost")
          and isolation.runs_on_this_host("remote_winrm", "127.0.0.1"))
    check("where: a real remote target and an agent do not", not isolation.runs_on_this_host("remote_ssh", "app01")
          and not isolation.runs_on_this_host("remote_agent", "https://agent01"))

    settings.JOB_RUN_AS_REQUIRED = True
    check("required: a 'remote' job aimed at localhost is refused like a local one (it used to slip through)",
          isolation.local_isolation_error("remote_ssh", None, "localhost") is not None)
    check("required: a real remote job is not this check's business", isolation.local_isolation_error("remote_ssh", None, "app01") is None)
    marker = Path(_TMP_DIR) / "iso_marker.txt"
    for mode, server in (("local", None), ("remote_winrm", "localhost"), ("remote_ssh", "127.0.0.1")):
        res = run(run_script(script_type="python", script_content=f"open(r'{marker}', 'w').write('x')", execution_mode=mode,
                             target_server=server, timeout_seconds=30))
        check(f"required: run_script itself refuses {mode} on {server or 'this host'} without a Run-As account",
              res.status == "failed" and "JOB_RUN_AS_REQUIRED" in (res.error_message or "") and not marker.exists(), f"{res.status} {res.error_message}")
    reset_settings()

    # Account identity: the same user name in another domain is a different account.
    me = isolation.server_account()
    same_name_elsewhere = RunAsAccount(domain="SOME-OTHER-DOMAIN", username=me, password="x")
    if IS_WINDOWS and isolation.server_account_sid():
        check("account: this process's SID is read from its token", isolation.server_account_sid().startswith("S-1-"))
        check("account: the same user name in another domain is NOT treated as the server's own account",
              isolation.is_servers_own_account(same_name_elsewhere) is False)
        own_domain = os.environ.get("USERDOMAIN") or None
        check("account: the server's own account is recognised", isolation.is_servers_own_account(RunAsAccount(domain=own_domain, username=me, password="x")) is True)

    # What a job inherits
    env = executor.build_job_environment({"JOB_OWN": "1"})
    check("env (inherit): a variable that looks like a secret is not handed to jobs", "BACKUP_SERVICE_PASSWORD" not in env)
    check("env (inherit): a proxy address with a login in it is not handed to jobs", "HTTPS_PROXY" not in env)
    check("env (inherit): ordinary settings and the job's own values still are", env.get("ORDINARY_SETTING") == "fine-to-inherit" and env.get("JOB_OWN") == "1")
    settings.JOB_ENV_ALLOW = "BACKUP_SERVICE_PASSWORD"
    check("env (inherit): a name the administrator lists is handed over", "BACKUP_SERVICE_PASSWORD" in executor.build_job_environment({}))
    settings.JOB_ENV_ALLOW = ""
    os.environ.pop("JOB_ENV_MODE", None)
    settings.JOB_RUN_AS_REQUIRED = True
    check("env: once jobs must run as a separate account the allow-list applies without being asked for", isolation.effective_env_mode() == "allowlist")
    reset_settings()
    check("env: names that change what a script loads are recognised",
          all(isolation.is_interpreter_control_name(n) for n in ("PATH", "PYTHONPATH", "PERL5OPT", "BASH_ENV", "PSModulePath", "NODE_OPTIONS", "LD_PRELOAD"))
          and not isolation.is_interpreter_control_name("REPORT_DATE"))

    # Paths the server itself may touch for a job
    problem = isolation.server_path_problem
    check("paths: the install folder and a folder above it are refused as a watch folder",
          problem(PROJECT_DIR, "watch folder") and problem(Path(PROJECT_DIR).parent, "watch folder"))
    check("paths: the server's own folders are refused", all(problem(Path(PROJECT_DIR) / d, "archive folder") for d in ("app", "logs", ".venv")))
    check("paths: the server's key and settings files are never a script",
          problem(Path(PROJECT_DIR) / ".env", "script file", is_file=True) and problem(settings.MASTER_KEY_FILE, "script file", is_file=True))
    data = Path(_TMP_DIR) / "client_data"
    data.mkdir(exist_ok=True)
    check("paths: an ordinary data folder is fine", problem(data, "watch folder") is None)
    check("paths: a job script in the scripts folder is fine", problem(Path(settings.SCRIPTS_DIR) / "sample_python.py", "script file", is_file=True) is None)
    check("paths: a working directory only has to not BE one of the server's folders",
          problem(Path(PROJECT_DIR).parent, "working directory", server_acts_on_it=False) is None
          and problem(Path(PROJECT_DIR) / "app", "working directory", server_acts_on_it=False) is not None)
    settings.JOB_PATH_ROOTS = str(data)
    check("paths: with JOB_PATH_ROOTS set, only those folders may be watched or archived to",
          problem(data / "in", "watch folder") is None and problem(Path(_TMP_DIR) / "elsewhere", "watch folder") is not None)
    reset_settings()

    # A remote job's script path that exists only on the other server is passed through, even with script roots set.
    settings.JOB_SCRIPT_ROOTS = str(Path(_TMP_DIR) / "approved")
    (Path(_TMP_DIR) / "approved").mkdir(exist_ok=True)
    remote_only = "D:\\RemoteJobs\\nightly.ps1" if IS_WINDOWS else "/opt/remote-only/nightly.sh"
    try:
        got = executor.resolve_disk_script_path(remote_only, None, for_remote=True)
        check("roots: a path that exists only on the remote server is not refused by the local folder rule", not got.exists())
    except PermissionError as exc:
        check("roots: a path that exists only on the remote server is not refused by the local folder rule", False, str(exc))
    settings.JOB_ALLOW_INLINE_SCRIPTS = False
    res = run(run_script(script_type="python", script_content="print('inline')", timeout_seconds=30))
    check("roots: with inline code switched off, a job that carries its code inline does not run",
          res.status == "failed" and "inline" in (res.error_message or ""), f"{res.status} {res.error_message}")
    reset_settings()

    report = isolation.isolation_report()
    check("report: it is produced and every item has a level", report["items"] and all(i["level"] in ("ok", "warning", "critical") for i in report["items"]))
    if IS_WINDOWS:
        real = isolation.find_powershell if hasattr(isolation, "find_powershell") else None
        del real
        rows, why = isolation.read_windows_access([Path(_TMP_DIR)])
        check("report: folder permissions are read with their SIDs", rows is not None and any(str(r.get("sid", "")).startswith("S-1-") for r in rows), str(why))
        saved = executor.find_powershell_executable
        executor.find_powershell_executable = lambda: None
        try:
            titles = [i["title"] for i in isolation.isolation_report()["items"]]
            check("report: when permissions cannot be read it says so, instead of reporting the folder as safe",
                  "Folder permissions could not be checked" in titles and "The install folder is not open to other accounts" not in titles, str(titles))
        finally:
            executor.find_powershell_executable = saved


def main():
    Path(settings.TEMP_DIR).mkdir(parents=True, exist_ok=True)
    test_storable_results()
    test_pipes_and_trees()
    test_run_folder()
    test_targets()
    test_remote_agent()
    test_winrm_exit_codes()
    test_run_as_wrapper()
    test_isolation_rules()

    shutil.rmtree(_TMP_DIR, ignore_errors=True)
    print()
    if FAILS:
        print(f"{len(FAILS)} CHECK(S) FAILED:")
        for name in FAILS:
            print("  - " + name)
        sys.exit(1)
    print("ALL EXECUTION HARDENING CHECKS PASSED")


if __name__ == "__main__":
    main()
