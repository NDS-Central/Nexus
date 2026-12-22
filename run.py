import logging
from logging.handlers import RotatingFileHandler
import os
import sys
import threading
import time

# Ensure working directory and import path are always anchored to the project root
# (fixes Windows Server 2016 Task Scheduler / Session 0 CWD=System32 quirk)
PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))
os.chdir(PROJECT_ROOT)
# The install folder goes at the END of the import path, after the standard library and site-packages. At the
# front, a file dropped next to run.py with the name of a library module (uvicorn.py, logging.py) was loaded
# in its place at the next start, with the server's rights.
sys.path[:] = [p for p in sys.path if os.path.abspath(p or os.getcwd()) != PROJECT_ROOT]
sys.path.append(PROJECT_ROOT)

# Ensure UTF-8 stdout/stderr in headless Windows Session 0
for stream_name in ("stdout", "stderr"):
    stream = getattr(sys, stream_name, None)
    if stream and hasattr(stream, "reconfigure"):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

# Always write startup & runtime logs to logs/nexus_server.log for easy troubleshooting
LOG_DIR = os.path.join(PROJECT_ROOT, "logs")
os.makedirs(LOG_DIR, exist_ok=True)
file_handler = RotatingFileHandler(
    os.path.join(LOG_DIR, "nexus_server.log"),
    maxBytes=10 * 1024 * 1024,
    backupCount=3,
    encoding="utf-8",
)
file_handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s"))
logging.getLogger().addHandler(file_handler)
logging.getLogger().setLevel(logging.INFO)

import uvicorn
from app.config import settings

# A file with this name in the install folder asks a running server to stop cleanly: it stops taking work,
# records the jobs it was running as interrupted (so their alerts and retries are applied at the next start),
# hands the scheduler lease back, and exits. The restart and upgrade scripts create it and wait, instead of
# killing the process. (A Windows scheduled task or service has no other clean way to be asked to stop.)
SHUTDOWN_REQUEST_FILE = os.path.join(PROJECT_ROOT, ".shutdown_request")


def _request_mtime():
    try:
        return os.path.getmtime(SHUTDOWN_REQUEST_FILE)
    except OSError:
        return None


# A request file already there at start (left by the request that stopped the previous process, which a
# locked-down folder keeps this account from deleting) is not a new request. Only a file touched after
# this point is. (A fixed "started minus 2 seconds" window stopped a fast restart straight away.)
_STALE_REQUEST_MTIME = _request_mtime()


def _shutdown_requested() -> bool:
    mtime = _request_mtime()
    return mtime is not None and (_STALE_REQUEST_MTIME is None or mtime > _STALE_REQUEST_MTIME)


def _watch_for_shutdown_request(server: "uvicorn.Server") -> None:
    while not server.should_exit:
        time.sleep(1.0)
        if _shutdown_requested():
            try:
                os.remove(SHUTDOWN_REQUEST_FILE)
            except OSError:
                pass   # read-only install folder: the script that asked removes it
            logging.getLogger("nexus.startup").warning("Shutdown requested (.shutdown_request): stopping cleanly.")
            server.should_exit = True
            return


if __name__ == "__main__":
    from app.transport import plan_listener, publish_notice

    # A request file left over from before this start must not stop the new process. It is removed when this
    # account may; when it may not (locked-down folder) it is ignored because it is older than this process.
    try:
        os.remove(SHUTDOWN_REQUEST_FILE)
    except OSError:
        pass

    # HTTPS when a certificate is configured. Without one the console is offered to this machine only, unless
    # an HTTPS proxy is declared or plain HTTP is explicitly allowed (see app/transport.py).
    plan = plan_listener(PROJECT_ROOT)
    publish_notice(plan)
    startup_log = logging.getLogger("nexus.startup")
    if plan.level == "error":
        startup_log.error(plan.notice)
    elif plan.level == "warning":
        startup_log.warning(plan.notice)

    print("=" * 60)
    print(f" Starting {settings.APP_NAME}")
    print(f" Project Dir : {PROJECT_ROOT}")
    print(f" Environment : {settings.APP_ENV}")
    print(f" Database    : {'PostgreSQL' if settings.is_postgres else 'SQLite'}")
    print(f" Listening on: {plan.scheme}://{plan.host}:{settings.PORT}")
    if settings.API_DOCS_ENABLED:
        print(f" API explorer: {plan.scheme}://{plan.host}:{settings.PORT}/docs")
    if plan.level != "ok":
        print("-" * 60)
        print(f" {'WARNING' if plan.level == 'warning' else 'ATTENTION'}: {plan.notice}")
    print("=" * 60)

    if settings.DEBUG and os.name == "nt":
        # DEBUG used to switch on uvicorn's auto-reload. On Windows that changes the event loop to one that
        # cannot start processes, so every local job failed with an unhelpful error exactly when someone was
        # trying to diagnose a problem. DEBUG now only means more logging.
        startup_log.warning("DEBUG=true: detailed logging is on. Auto-reload is not used (it stops jobs from starting on Windows).")

    config = uvicorn.Config(
        "app.main:app",
        host=plan.host,
        port=settings.PORT,
        reload=False,
        log_level="info" if not settings.DEBUG else "debug",
        ssl_certfile=plan.ssl_certfile,
        ssl_keyfile=plan.ssl_keyfile,
        # The application works out the real client address itself, and only from proxies named in
        # TRUSTED_PROXY_IPS (app/main.py RequestGuardMiddleware). uvicorn's own handling is switched off so
        # the two cannot disagree.
        proxy_headers=False,
        # Per-request lines go to the rotating server log only at DEBUG: the console polls every few seconds,
        # and the scheduled-task launcher appends everything printed here to a file that is never trimmed.
        access_log=bool(settings.DEBUG),
        # Running jobs are stopped and recorded within SHUTDOWN_GRACE_SECONDS; give that a little room.
        timeout_graceful_shutdown=settings.SHUTDOWN_GRACE_SECONDS + 10,
    )
    server = uvicorn.Server(config)
    threading.Thread(target=_watch_for_shutdown_request, args=(server,), name="shutdown-request", daemon=True).start()
    server.run()
