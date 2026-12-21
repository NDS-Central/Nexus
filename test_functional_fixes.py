"""
Offline regression tests for the scheduler/executor functional fixes. Temp SQLite DB, no server, no network.

Covers: retry count, backlog of slow interval jobs, daylight-saving-correct next-run times, file-watch restarts,
slot release after an unrecorded error, stopping running scripts at shutdown, and the WinRM wrapper scripts
(argument passing and large scripts, run locally through a stand-in for Invoke-Command).

Usage:  python test_functional_fixes.py        Exit code: 0 = all passed, 1 = failures.
"""
import asyncio
import json
import os
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

_TMP_DIR = tempfile.mkdtemp(prefix="nexus_test_func_")
os.environ["DATABASE_URL"] = "sqlite:///" + (Path(_TMP_DIR) / "test_func.db").as_posix()
os.environ["SMTP_ENABLED"] = "false"
os.environ["SMS_ENABLED"] = "false"
os.environ["LICENSE_ENFORCEMENT"] = "false"
# A fixed admin password for the throwaway DB: otherwise init_db() generates one and overwrites the real
# .initial_admin_password.txt in the project folder.
os.environ["DEFAULT_ADMIN_PASSWORD"] = "Throwaway-Test-Admin-Pw-1"

from app import executor  # noqa: E402
from app.database import get_db_context, init_db  # noqa: E402
from app.executor import IS_WINDOWS, find_powershell_executable, get_live_run_snapshot  # noqa: E402
from app.models import Job, JobRun  # noqa: E402
from app.scheduler import JobSchedulerEngine, _to_local_naive, calculate_next_run, utcnow  # noqa: E402

FAILS = []


def check(name, cond, detail=""):
    print(("PASS  " if cond else "FAIL  ") + name + (f"  [{detail}]" if detail and not cond else ""))
    if not cond:
        FAILS.append(name)


def make_job(**kw) -> int:
    defaults = dict(script_type="python", script_content="print('ok')", schedule_type="manual")
    defaults.update(kw)
    with get_db_context() as db:
        job = Job(**defaults)
        db.add(job)
        db.flush()
        return job.id


def runs_of(job_id):
    with get_db_context() as db:
        rows = db.query(JobRun).filter(JobRun.job_id == job_id).order_by(JobRun.id.asc()).all()
        return [(r.status, r.trigger_type, r.retry_attempt or 0, r.error_message or "") for r in rows]


async def drive(engine, job_id, timeout=60.0):
    """Runs the dispatcher until the job has nothing queued, running or waiting to retry."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        await engine._dispatch_queued_runs()
        await asyncio.sleep(0.2)
        busy = any(s in ("queued", "running") for s, *_ in runs_of(job_id))
        if not busy and not engine._job_tasks and not engine._retry_tasks:
            return True
    return False


# ----------------------------------------------------------------------------------------------------------
def test_daylight_saving():
    def local(y, mo, d, h, mi=0):
        return datetime(y, mo, d, h, mi).astimezone(timezone.utc)  # naive = this machine's local time

    for label, base, want in (
        ("spring forward", local(2027, 3, 13, 12), datetime(2027, 3, 14, 8, 30)),
        ("fall back", local(2027, 11, 6, 12), datetime(2027, 11, 7, 8, 30)),
    ):
        nxt = calculate_next_run("daily", "08:30", from_time=base)
        check(f"dst: daily 08:30 stays 08:30 local across {label}", nxt is not None and _to_local_naive(nxt) == want,
              str(nxt and _to_local_naive(nxt)))
        nxt = calculate_next_run("cron", "30 8 * * *", from_time=base)
        check(f"dst: cron 08:30 stays 08:30 local across {label}", nxt is not None and _to_local_naive(nxt) == want,
              str(nxt and _to_local_naive(nxt)))

    # Every half hour through the night clocks go back: the next run is always later than "now" and never
    # more than one period away (a wall-clock time must not resolve to a moment that already passed).
    t = local(2027, 11, 7, 0, 5)
    ok = True
    for _ in range(12):
        nxt = calculate_next_run("cron", "*/30 * * * *", from_time=t)
        if nxt is None or not (t < nxt <= t + timedelta(minutes=90)):
            ok = False
            break
        t = nxt
    check("dst: half-hourly cron always moves forward through the repeated hour", ok, f"{t} -> {nxt}")

    nxt = calculate_next_run("interval", "15m", from_time=local(2027, 3, 14, 1, 50))
    check("dst: intervals are exact elapsed time", nxt == local(2027, 3, 14, 1, 50) + timedelta(minutes=15))


async def test_retries():
    engine = JobSchedulerEngine()
    job_id = make_job(name="retry-3", script_content="import sys\nprint('boom')\nsys.exit(3)", max_retries=2, retry_delay_seconds=0)
    await engine.enqueue_job(job_id, trigger_type="scheduled")
    finished = await drive(engine, job_id)
    runs = runs_of(job_id)
    check("retry: max_retries=2 gives 3 attempts in total", finished and len(runs) == 3, str(runs))
    check("retry: attempts are numbered 0, 1, 2", [r[2] for r in runs] == [0, 1, 2], str(runs))
    check("retry: retries are labelled as retries", [r[1] for r in runs] == ["scheduled", "retry", "retry"], str(runs))

    job_id = make_job(name="retry-0", script_content="import sys\nsys.exit(1)", max_retries=0)
    await engine.enqueue_job(job_id, trigger_type="scheduled")
    await drive(engine, job_id)
    check("retry: max_retries=0 runs once", len(runs_of(job_id)) == 1, str(runs_of(job_id)))

    job_id = make_job(name="retry-timeout", script_content="import time\ntime.sleep(30)", max_retries=1,
                      retry_delay_seconds=0, timeout_seconds=1)
    await engine.enqueue_job(job_id, trigger_type="scheduled")
    await drive(engine, job_id)
    runs = runs_of(job_id)
    check("retry: a timeout is retried too", [r[0] for r in runs] == ["timeout", "timeout"], str(runs))

    job_id = make_job(name="retry-ok", script_content="print('fine')", max_retries=3, retry_delay_seconds=0)
    await engine.enqueue_job(job_id, trigger_type="scheduled")
    await drive(engine, job_id)
    check("retry: a successful run is not retried", [r[0] for r in runs_of(job_id)] == ["success"], str(runs_of(job_id)))


async def test_backlog():
    engine = JobSchedulerEngine()
    job_id = make_job(name="slow-interval", schedule_type="interval", schedule_value="1m")

    def make_due():
        with get_db_context() as db:
            db.query(Job).filter(Job.id == job_id).update({"next_run_at": utcnow() - timedelta(seconds=5)})

    make_due()
    await engine._check_and_run_due_jobs()
    check("backlog: a due job is queued", [r[0] for r in runs_of(job_id)] == ["queued"], str(runs_of(job_id)))
    for _ in range(3):
        make_due()
        await engine._check_and_run_due_jobs()
    rows = runs_of(job_id)
    check("backlog: only one scheduled run waits, however often it comes due", [r[0] for r in rows].count("queued") == 1, str(rows))
    check("backlog: each occurrence that was dropped is recorded as skipped, not lost",
          [(r[0], r[1]) for r in rows if r[0] != "queued"] == [("skipped", "overlap_skipped")] * 3, str(rows))
    with get_db_context() as db:
        nxt = db.query(Job).filter(Job.id == job_id).first().next_run_at
    check("backlog: the schedule still advances", nxt is not None and nxt.replace(tzinfo=timezone.utc) > utcnow())
    with get_db_context() as db:
        db.query(JobRun).filter(JobRun.job_id == job_id).update({"status": "cancelled"})


async def test_file_watch_restart():
    folder = Path(_TMP_DIR) / "incoming"
    folder.mkdir()
    f = folder / "data.csv"
    f.write_text("a,b\n")
    job_id = make_job(name="watcher", schedule_type="file_watch", watch_folder=str(folder), watch_pattern="*.csv")

    # A file is normally left alone until it has been unchanged for a while; these checks are about what
    # happens after that, so the wait is switched off.
    from app.config import settings
    settings.FILE_WATCH_SETTLE_SECONDS = 0
    engine = JobSchedulerEngine()
    await engine._check_file_triggers()
    check("watch: a new file starts a run", len(runs_of(job_id)) == 1, str(runs_of(job_id)))
    with get_db_context() as db:
        db.query(JobRun).filter(JobRun.job_id == job_id).update({"status": "success", "queued_at": utcnow() + timedelta(seconds=5)})

    restarted = JobSchedulerEngine()  # a fresh engine = the server was restarted (in-memory memory of files is gone)
    await restarted._check_file_triggers()
    check("watch: an already-processed file is not run again after a restart", len(runs_of(job_id)) == 1, str(runs_of(job_id)))

    later = time.time() + 3600
    os.utime(f, (later, later))
    await restarted._check_file_triggers()
    check("watch: a file that changed since is run again", len(runs_of(job_id)) == 2, str(runs_of(job_id)))
    with get_db_context() as db:
        db.query(JobRun).filter(JobRun.job_id == job_id).update({"status": "cancelled"})
        db.query(Job).filter(Job.id == job_id).update({"is_enabled": False})


async def test_slot_release():
    engine = JobSchedulerEngine()

    async def explode(*a, **k):
        raise RuntimeError("database went away while recording the result")

    engine._execute_claimed_job = explode
    engine._running_jobs.add(777)
    engine._active_runs_by_queue[5] = {888}
    await engine._run_claimed_job(888, 777, 5)
    check("slot: job and queue slots are released after an unrecorded error",
          777 not in engine._running_jobs and 888 not in engine._active_runs_by_queue[5] and not engine._active_run_ids)


async def test_shutdown_stops_jobs():
    engine = JobSchedulerEngine()
    marker = Path(_TMP_DIR) / "still_alive.txt"
    job_id = make_job(name="long-runner", timeout_seconds=120, script_content=(
        "import time\nprint('started', flush=True)\ntime.sleep(8)\n"
        f"open(r'{marker}', 'w').write('x')\n"))
    run_id = await engine.enqueue_job(job_id, trigger_type="scheduled")
    await engine._dispatch_queued_runs()
    for _ in range(100):
        snap = get_live_run_snapshot(run_id)
        if snap and "started" in snap["stdout"]:
            break
        await asyncio.sleep(0.1)
    engine._running = True
    t0 = time.monotonic()
    await engine.stop()
    took = time.monotonic() - t0
    runs = runs_of(job_id)
    # A run the server itself stopped is an interrupted failure (so alerts and retries apply at the next start),
    # not a cancellation: nobody asked for it to be cancelled.
    check("shutdown: the running script is stopped and recorded as an interrupted failure", runs and runs[0][0] == "failed" and took < 15, f"{runs} {took:.1f}s")
    check("shutdown: the reason is recorded", "Interrupted" in runs[0][3], runs[0][3])
    await asyncio.sleep(9)
    check("shutdown: the script's process really died", not marker.exists())


# ----------------------------------------------------------------------------------------------------------
_INVOKE_COMMAND_STAND_IN = r"""
function Invoke-Command { param($ComputerName, $ScriptBlock, $ArgumentList, $Credential)
    if ($null -ne $ArgumentList) { & $ScriptBlock @ArgumentList } else { & $ScriptBlock } }
"""


def run_wrapper(ps_exe, wrapper, env_extra):
    """Runs one of the executor's WinRM wrapper scripts locally, with Invoke-Command replaced by a local call."""
    script = Path(_TMP_DIR) / f"wrapper_{time.time_ns()}.ps1"
    script.write_text(_INVOKE_COMMAND_STAND_IN + wrapper, encoding="utf-8")
    env = dict(os.environ, _NEXUS_WINRM_HOST="remote-test", **env_extra)
    p = subprocess.run([ps_exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(script)],
                       capture_output=True, text=True, env=env, timeout=120)
    return p.returncode, p.stdout.strip(), p.stderr.strip()


def test_winrm_wrappers():
    ps_exe = find_powershell_executable()
    if not (IS_WINDOWS and ps_exe):
        print("SKIP  WinRM wrapper tests (Windows + PowerShell only)")
        return
    args = ["one", "two words", "x&y"]
    args_json = json.dumps(args)

    remote = Path(_TMP_DIR) / "remote_script.ps1"
    remote.write_text('"COUNT=" + $args.Count\n$args | ForEach-Object { "ARG=[$_]" }\n', encoding="utf-8")
    rc, out, err = run_wrapper(ps_exe, executor._WINRM_WRAPPER_REMOTE_PATH,
                               {"_NEXUS_WINRM_REMOTE_PATH": str(remote), "_NEXUS_WINRM_ARGS_LIST": args_json})
    check("winrm path: each argument arrives separately", "COUNT=3" in out and "ARG=[two words]" in out and "ARG=[x&y]" in out, out + err)
    rc, out, err = run_wrapper(ps_exe, executor._WINRM_WRAPPER_REMOTE_PATH,
                               {"_NEXUS_WINRM_REMOTE_PATH": str(remote), "_NEXUS_WINRM_ARGS_LIST": "[]"})
    check("winrm path: no arguments works", "COUNT=0" in out, out + err)

    code = Path(_TMP_DIR) / "inline.txt"
    code.write_text('param($a, $b, $c)\n"A=[$a] B=[$b] C=[$c]"\n', encoding="utf-8")
    rc, out, err = run_wrapper(ps_exe, executor._WINRM_WRAPPER_INLINE,
                               {"_NEXUS_WINRM_CODE_FILE": str(code), "_NEXUS_WINRM_ARGS_LIST": args_json})
    check("winrm inline: the script receives its arguments", "A=[one] B=[two words] C=[x&y]" in out, out + err)

    big = Path(_TMP_DIR) / "big.txt"
    big.write_text("# " + "x" * 60000 + "\n'BIG_SCRIPT_RAN'\n", encoding="utf-8")
    rc, out, err = run_wrapper(ps_exe, executor._WINRM_WRAPPER_INLINE, {"_NEXUS_WINRM_CODE_FILE": str(big), "_NEXUS_WINRM_ARGS_LIST": "[]"})
    check("winrm inline: a 60,000-character script runs", "BIG_SCRIPT_RAN" in out, (out + err)[:300])

    bat = Path(_TMP_DIR) / "inline_bat.txt"
    bat.write_text('@echo off\r\necho B=[%~1][%~2]\r\nexit /b 5\r\n', encoding="utf-8")
    rc, out, err = run_wrapper(ps_exe, executor._WINRM_WRAPPER_BATCH,
                               {"_NEXUS_WINRM_CODE_FILE": str(bat), "_NEXUS_WINRM_ARGS_LIST": json.dumps(["one", "two words"]),
                                "_NEXUS_WINRM_BLOCK": executor._WINRM_BATCH_REMOTE_BLOCK})
    check("winrm batch: arguments and exit code come back", "B=[one][two words]" in out and rc == 5, f"rc={rc} {out} {err}")


async def main_async():
    await test_retries()
    await test_backlog()
    await test_file_watch_restart()
    await test_slot_release()
    await test_shutdown_stops_jobs()


def main():
    init_db()
    test_daylight_saving()
    asyncio.run(main_async())
    test_winrm_wrappers()
    print()
    if FAILS:
        print(f"{len(FAILS)} FAILED: " + "; ".join(FAILS))
        return 1
    print("All functional-fix tests passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
