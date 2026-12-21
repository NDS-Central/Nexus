"""
Offline regression tests for the performance / operations fixes. Temp SQLite DB, no server, no network.

Covers: job and run lists that no longer load or send run output (and use a fixed number of queries),
the per-run output size limit, tail-only live console updates, SQLite WAL + busy timeout, the browser
security headers, and the first-run admin password staying out of captured logs.

Usage:  python test_performance_fixes.py        Exit code: 0 = all passed, 1 = failures.
"""
import asyncio
import contextlib
import io
import json
import os
import sys
import tempfile
import threading
import time
from pathlib import Path

_TMP_DIR = tempfile.mkdtemp(prefix="nexus_test_perf_")
os.environ["DATABASE_URL"] = "sqlite:///" + (Path(_TMP_DIR) / "test_perf.db").as_posix()
os.environ["SMTP_ENABLED"] = "false"
os.environ["SMS_ENABLED"] = "false"
os.environ["LICENSE_ENFORCEMENT"] = "false"
os.environ["AUTH_REQUIRED"] = "false"
os.environ["MAX_JOB_OUTPUT_CHARS"] = "100000"
os.environ.pop("SQLITE_WAL", None)
os.environ.pop("SECURITY_HEADERS", None)
# A fixed admin password for the throwaway DB: otherwise init_db() generates one and overwrites the real
# .initial_admin_password.txt in the project folder.
os.environ["DEFAULT_ADMIN_PASSWORD"] = "Throwaway-Test-Admin-Pw-1"

from sqlalchemy import event  # noqa: E402

from app import config as app_config  # noqa: E402
from app.config import settings  # noqa: E402
from app import database as app_database  # noqa: E402
from app import executor  # noqa: E402
from app.api import jobs as jobs_api  # noqa: E402
from app.api import runs as runs_api  # noqa: E402
from app.database import Base, SessionLocal, engine  # noqa: E402
from app.models import Customer, Job, JobRun  # noqa: E402

FAILS = []


def check(name, cond, detail=""):
    print(("PASS  " if cond else "FAIL  ") + name + (f"  [{detail}]" if detail and not cond else ""))
    if not cond:
        FAILS.append(name)


class _Unscoped:
    """Stand-in for an unscoped principal (the list endpoints only read these two)."""
    is_customer_scoped = False
    allowed_customer_ids = None


BIG = "x" * 200_000
N_JOBS = 40


def seed():
    Base.metadata.create_all(engine)
    db = SessionLocal()
    cust = Customer(name="Perf Folder", code="PRF")
    db.add(cust)
    db.flush()
    ids = []
    for i in range(N_JOBS):
        job = Job(name=f"perf-job-{i}", script_type="python", script_content="print(1)", customer_id=cust.id,
                  on_success_job_ids=json.dumps([ids[-1]]) if ids else None)
        db.add(job)
        db.flush()
        ids.append(job.id)
        for _ in range(3):
            db.add(JobRun(job_id=job.id, trigger_type="manual", status="success", stdout=BIG, stderr="err-text"))
    db.commit()
    db.close()
    return ids


def test_lists(ids):
    counter = {"n": 0}

    def _count(*_a):
        counter["n"] += 1

    event.listen(engine, "before_cursor_execute", _count)
    db = SessionLocal()
    try:
        counter["n"] = 0
        jobs = jobs_api.list_jobs(None, None, None, None, _Unscoped(), db)
        job_queries = counter["n"]
        body = json.dumps([j.model_dump(mode="json") for j in jobs])
        check("job list returns every job", len(jobs) == N_JOBS, str(len(jobs)))
        check("job list uses a fixed, small number of queries", job_queries <= 6, f"{job_queries} queries")
        check("job list carries no run output", all(j.latest_run and j.latest_run.stdout is None and j.latest_run.stderr is None for j in jobs))
        check("job list payload is small", len(body) < N_JOBS * 5000, f"{len(body)} bytes")
        newest = {jid: db.query(JobRun.id).filter(JobRun.job_id == jid).order_by(JobRun.id.desc()).first()[0] for jid in ids}
        check("latest_run is the newest run of each job", all(j.latest_run.id == newest[j.id] for j in jobs))
        check("latest_run keeps status and trigger", jobs[0].latest_run.status == "success" and jobs[0].latest_run.trigger_type == "manual")
        check("folder name still filled in", all(j.customer_name == "Perf Folder" for j in jobs))
        check("effective queue still filled in", all(j.effective_queue_name for j in jobs))
        # job i (i>0) chains to job i-1, so job i-1's upstream is job i
        by_id = {j.id: j for j in jobs}
        check("upstream names still correct", by_id[ids[0]].upstream_job_names == ["perf-job-1"] and by_id[ids[-1]].upstream_job_names == [],
              str(by_id[ids[0]].upstream_job_names))
        check("chain target names still correct", by_id[ids[1]].on_success_job_names == ["perf-job-0"])

        single = jobs_api._enrich_job_response(db, db.query(Job).filter(Job.id == ids[0]).first())
        check("single job response matches the list row", single.model_dump() == by_id[ids[0]].model_dump())

        counter["n"] = 0
        runs = runs_api.list_runs(None, None, 100, False, _Unscoped(), db)
        check("run list is one query", counter["n"] == 1, f"{counter['n']} queries")
        check("run list carries no output by default", len(runs) == 100 and all(r.stdout is None and r.stderr is None for r in runs))
        check("run list still newest first", runs[0].id > runs[-1].id)
        full = runs_api.list_runs(None, None, 2, True, _Unscoped(), db)
        check("run list include_output=true returns output", len(full[0].stdout) == len(BIG) and full[0].stderr == "err-text")
    finally:
        event.remove(engine, "before_cursor_execute", _count)
        db.close()


def test_output_buffer():
    buf = executor.OutputBuffer(1000)
    for i in range(500):
        buf.append(f"line{i:05d}\n")
    text = buf.text()
    check("buffer keeps the start of the output", text.startswith("line00000\n"))
    check("buffer keeps the end of the output", text.endswith("line00499\n"))
    check("buffer says how much was dropped", "characters of output omitted" in text and buf.truncated)
    check("buffer stays near its limit", len(text) < 1200 and buf.total_chars == 5000, str(len(text)))
    tail = buf.last(50)
    check("live tail is the end of the output", tail.endswith("line00499\n") and "showing the last 50" in tail)

    small = executor.OutputBuffer(1000)
    small.append("short")
    check("small output is untouched", small.text() == "short" and small.last(100) == "short" and not small.truncated)

    unlimited = executor.OutputBuffer(0)
    unlimited.append("a" * 5000)
    check("limit 0 keeps everything", len(unlimited.text()) == 5000)

    one_piece = executor.OutputBuffer(1000)
    one_piece.append("z" * 9000)
    check("a single huge chunk is cut too", len(one_piece.text()) < 1200)
    check("one-piece text (remote agent) is capped", len(executor.cap_output_text("q" * 300_000)) < 101_000)
    check("one-piece short text is untouched", executor.cap_output_text("hello") == "hello" and executor.cap_output_text(None) == "")


async def test_big_job():
    code = (
        "import sys\nprint('START')\n"
        "for i in range(60000): print('row %06d ' % i + 'x' * 90)\n"
        "sys.stderr.write('ERR-END\\n')\nprint('FINISH')\n"
    )
    tails = []

    async def watch():
        while True:
            await asyncio.sleep(0.05)
            snap = executor.get_live_run_snapshot(9001, tail_chars=5000)
            if snap and snap["is_live"] and snap["stdout_chars"] > 20000:
                tails.append(len(snap["stdout"]))
            if snap and not snap["is_live"]:
                return

    watcher = asyncio.create_task(watch())
    res = await executor.run_script(script_type="python", script_content=code, arguments=[], run_id=9001, job_id=1, timeout_seconds=120)
    await asyncio.wait_for(watcher, timeout=10)
    check("6 MB job still succeeds", res.status == "success", f"{res.status} {res.error_message}")
    check("stored output is capped", len(res.stdout) < 101_000, str(len(res.stdout)))
    check("stored output has first and last lines", res.stdout.startswith("START") and res.stdout.rstrip().endswith("FINISH"))
    check("stored output notes the omission", "characters of output omitted" in res.stdout)
    check("stderr still captured", "ERR-END" in res.stderr)
    check("live updates send only a tail", bool(tails) and max(tails) < 5300, str(max(tails) if tails else None))
    final = executor.get_live_run_snapshot(9001, tail_chars=5000)
    check("finished snapshot is the whole stored output", final["stdout"] == res.stdout and final["stdout_chars"] > 5_000_000)
    sess = executor.get_live_run_session(9001)
    check("live console shares the buffer (no second copy)", not hasattr(sess, "stdout_chunks") and sess.stdout_buf.total_chars == final["stdout_chars"])


def test_sqlite():
    with engine.connect() as conn:
        mode = conn.exec_driver_sql("PRAGMA journal_mode").scalar()
        busy = conn.exec_driver_sql("PRAGMA busy_timeout").scalar()
    check("SQLite uses write-ahead logging", str(mode).lower() == "wal", str(mode))
    check("SQLite waits for a lock instead of failing", int(busy) == 5000, str(busy))

    holder = SessionLocal()
    holder.add(Customer(name="Lock A", code="LKA"))
    holder.flush()  # write transaction now open
    errors = []

    def second_writer():
        other = SessionLocal()
        try:
            other.add(Customer(name="Lock B", code="LKB"))
            other.commit()
        except Exception as exc:  # noqa: BLE001
            errors.append(repr(exc)[:120])
        finally:
            other.close()

    thread = threading.Thread(target=second_writer)
    thread.start()
    time.sleep(0.8)
    reader = SessionLocal()
    try:
        reader.query(Customer).count()
        read_ok = True
    except Exception:  # noqa: BLE001
        read_ok = False
    reader.close()
    check("reads work while a write is in progress", read_ok)
    holder.commit()
    holder.close()
    thread.join(timeout=15)
    check("a second writer waits and then succeeds", not errors, "; ".join(errors))


def test_security_headers():
    from fastapi.testclient import TestClient
    from app.main import app

    client = TestClient(app)  # no lifespan: the scheduler is not started
    page = client.get("/")
    csp = page.headers.get("content-security-policy", "")
    check("page has a content security policy", "default-src 'self'" in csp and "frame-ancestors 'none'" in csp and "object-src 'none'" in csp, csp)
    check("no outside host may serve scripts", "script-src 'self' 'unsafe-inline';" in csp, csp)
    check("the policy names no outside host at all (Font Awesome is served from here)",
          "https://" not in csp and "http://" not in csp, csp)
    check("the page may only connect back to this server (no WebSocket to any host)",
          "connect-src 'self';" in csp and "ws:" not in csp and "wss:" not in csp, csp)
    check("page loads no script from another site", '<script src="http' not in page.text and "cdn.tailwindcss.com" not in page.text)
    check("page uses the local Tailwind stylesheet, after style.css",
          0 < page.text.find("/static/style.css") < page.text.find("/static/tailwind.css"))
    css = client.get("/static/tailwind.css")
    check("local Tailwind stylesheet is served", css.status_code == 200 and "text/css" in css.headers.get("content-type", "")
          and css.text.startswith("/* tailwindcss 3.4.17 |"), css.text[:80])
    check("stylesheet has classes used only from JavaScript", ".border-rose-700" in css.text and ".bg-emerald-950\\/40" in css.text)
    import hashlib
    static = Path(__file__).resolve().parent / "app" / "static"
    digest = hashlib.sha256()
    for name in ("index.html", "app.js"):  # same files, same order as tailwind.config.js "content"
        digest.update(static.joinpath(name).read_text(encoding="utf-8").replace("\r\n", "\n").encode("utf-8"))
    check("Tailwind stylesheet is up to date with index.html and app.js (if not: npm ci, then npm run build:css)",
          f"sources {digest.hexdigest()} */" in css.text.split("\n", 1)[0], css.text.split("\n", 1)[0])
    check("nosniff header", page.headers.get("x-content-type-options") == "nosniff")
    check("framing denied", page.headers.get("x-frame-options") == "DENY")
    check("referrer policy", page.headers.get("referrer-policy") == "same-origin")
    check("no HSTS over plain http", "strict-transport-security" not in page.headers)
    check("Font Awesome is loaded from this server", "/static/vendor/fontawesome/" in page.text and "cdnjs.cloudflare.com" not in page.text)
    check("the page and its assets are re-checked after an upgrade (no stale script)",
          page.headers.get("cache-control") == "no-cache" and client.get("/static/app.js").headers.get("cache-control") == "no-cache")
    import re as _re
    stamped = _re.search(r'src="/static/app\.js\?v=([0-9a-f]{12})"', page.text)
    check("asset addresses carry a content hash, not a hand-edited version", bool(stamped), page.text[-300:])
    if stamped:
        hashed = client.get(f"/static/app.js?v={stamped.group(1)}")
        check("an asset asked for by its hash may be cached for good", "immutable" in hashed.headers.get("cache-control", ""))
    check("the API explorer is not served when it is switched off", True if settings.API_DOCS_ENABLED else client.get("/docs").status_code == 404)

    api = client.get("/api/jobs")
    check("API responses carry the headers", api.status_code == 200 and api.headers.get("x-content-type-options") == "nosniff")
    check("API responses are not cached", api.headers.get("cache-control") == "no-store", str(api.headers.get("cache-control")))
    check("API list over HTTP has no run output", all((j.get("latest_run") or {}).get("stdout") is None for j in api.json()))

    docs = client.get("/docs")
    check("API explorer still loads (no CSP there)", docs.status_code == 200 and "content-security-policy" not in docs.headers
          and docs.headers.get("x-frame-options") == "DENY")

    https_client = TestClient(app, base_url="https://testserver")
    check("HSTS sent over https", "max-age=" in https_client.get("/health").headers.get("strict-transport-security", ""))


def test_admin_password_not_logged():
    real_dir = app_config.PROJECT_DIR
    app_config.PROJECT_DIR = Path(_TMP_DIR)  # never touch the real .initial_admin_password.txt
    try:
        out = io.StringIO()  # a captured (non-terminal) stream, like a service or container log
        with contextlib.redirect_stdout(out):
            app_database._announce_generated_admin_password("S3cret-Generated-Pw")
        saved = (Path(_TMP_DIR) / ".initial_admin_password.txt").read_text(encoding="utf-8")
        check("generated password is saved to the file", "S3cret-Generated-Pw" in saved)
        check("generated password is not written to captured output", "S3cret-Generated-Pw" not in out.getvalue(), out.getvalue())
        check("captured output says where to find it", ".initial_admin_password.txt" in out.getvalue())

        blocker = Path(_TMP_DIR) / "not-a-folder"
        blocker.write_text("a file, so nothing can be written beneath it", encoding="utf-8")
        app_config.PROJECT_DIR = blocker  # neither the install folder nor its data folder can be written
        os.environ.pop("NEXUS_STATE_DIR", None)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            app_database._announce_generated_admin_password("S3cret-Generated-Pw")
        check("password is shown when it could not be saved (no lock-out)", "S3cret-Generated-Pw" in out.getvalue())
    finally:
        app_config.PROJECT_DIR = real_dir


def main() -> int:
    ids = seed()
    test_lists(ids)
    test_output_buffer()
    asyncio.run(test_big_job())
    test_sqlite()
    test_security_headers()
    test_admin_password_not_logged()
    print()
    if FAILS:
        print(f"{len(FAILS)} FAILED: " + "; ".join(FAILS))
        return 1
    print("All performance-fix tests passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
