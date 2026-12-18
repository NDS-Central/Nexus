import logging
from logging.handlers import RotatingFileHandler
import os
import sys

# Ensure working directory and import path are always anchored to the project root
# (fixes Windows Server 2016 Task Scheduler / Session 0 CWD=System32 quirk)
PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))
os.chdir(PROJECT_ROOT)
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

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

import uvicorn
from app.config import settings

if __name__ == "__main__":
    from app.transport import plan_listener, publish_notice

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
    print(f" Docs available at: {plan.scheme}://{plan.host}:{settings.PORT}/docs")
    if plan.level != "ok":
        print("-" * 60)
        print(f" {'WARNING' if plan.level == 'warning' else 'ATTENTION'}: {plan.notice}")
    print("=" * 60)

    uvicorn.run(
        "app.main:app",
        app_dir=PROJECT_ROOT,
        host=plan.host,
        port=settings.PORT,
        reload=settings.DEBUG,
        log_level="info" if not settings.DEBUG else "debug",
        ssl_certfile=plan.ssl_certfile,
        ssl_keyfile=plan.ssl_keyfile,
    )
