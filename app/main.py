from contextlib import asynccontextmanager
import asyncio
import json
import os
import platform
import sys
import logging
from fastapi import FastAPI, Depends, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session

from app.config import settings
from app.database import init_db, get_db, get_db_context, warn_on_known_default_accounts
from app.scheduler import scheduler_engine, list_active_maintenance_window_names
from app.executor import (
    find_powershell_executable, find_bash_executable, find_perl_executable,
    get_live_run_session, get_live_run_snapshot
)
from app.models import Job, JobRun, Customer, BatchQueue, Credential, MaintenanceWindow
from app.notifications import is_smtp_ready, is_sms_ready
from app.schemas import SystemStatusResponse
from app.audit import request_client_ip
from app.security import is_auth_enforced, vault_crypto, authenticate_websocket, Principal, require_permission
from app.version import APP_VERSION, RELEASE_DATE, VERSION_HISTORY
from app.api.runs import _assert_run_scope as assert_run_scope
from app.api.jobs import router as jobs_router
from app.api.runs import router as runs_router
from app.transport import external_scheme_is_https, transport_notice
from app.api.job_changes import router as job_changes_router
from app.api.customers import router as customers_router
from app.api.queues import router as queues_router
from app.api.holidays import router as holidays_router
from app.api.maintenance import router as maintenance_router
from app.api.variables import router as variables_router
from app.api.credentials import router as credentials_router
from app.api.auth import router as auth_router, agent_router
from app.api.assistant import router as assistant_router
from app.api.license import router as license_router

logging.basicConfig(
    level=logging.INFO if not settings.DEBUG else logging.DEBUG,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)
logger = logging.getLogger("scheduler.main")


def _log_isolation_report() -> None:
    try:
        from app.isolation import isolation_report
        report = isolation_report()
        for item in report["items"]:
            if item["level"] == "critical":
                logger.error("JOB ISOLATION: %s. %s Fix: %s", item["title"], item["detail"], item["fix"])
            elif item["level"] == "warning":
                logger.warning("JOB ISOLATION: %s. %s Fix: %s", item["title"], item["detail"], item["fix"])
    except Exception as exc:
        logger.warning("Job isolation check could not run: %s", exc)


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info(f"Starting {settings.APP_NAME} in {settings.APP_ENV} mode...")
    init_db()
    warn_on_known_default_accounts()
    if settings.AGENT_MODE_ENABLED and not settings.AGENT_SHARED_SECRET:
        logger.error("AGENT_MODE_ENABLED=true but AGENT_SHARED_SECRET is unset/weak (<16 chars or placeholder): /api/agent/execute stays DISABLED.")
    if not settings.AUTH_REQUIRED and settings.HOST not in ("127.0.0.1", "localhost", "::1"):
        logger.warning(
            "SECURITY: AUTH_REQUIRED is off and the server listens on %s: unless strict mode is enabled in the console, "
            "anyone who can reach port %s is treated as an administrator and can run scripts. Set AUTH_REQUIRED=true.",
            settings.HOST, settings.PORT,
        )
    scheduler_engine.start()
    # Report, off the event loop, how well jobs are kept away from the server's own account and files.
    isolation_task = asyncio.create_task(asyncio.to_thread(_log_isolation_report))
    from app.notifications import tls_verification_warnings
    for warning in tls_verification_warnings():
        logger.warning("Alert delivery: %s", warning)
    yield
    isolation_task.cancel()
    logger.info("Stopping scheduler engine...")
    await scheduler_engine.stop()
    logger.info("Scheduler shutdown complete.")


app = FastAPI(
    title=settings.APP_NAME,
    description=(
        "Enterprise Multi-Cloud Script Orchestration & Batch Scheduling Platform supporting "
        "Customer Folders, Single/Multi-Thread Queues, Holiday Logic, Encrypted Credential Vault, "
        "Remote Execution, Downtime Misfire Recovery, Runtime Parameters, and RBAC."
    ),
    version=APP_VERSION,
    lifespan=lifespan
)

_misspelled = [k for k in os.environ if k.upper().startswith("CORS") and k != "CORS_ALLOWED_ORIGINS"]
for _k in _misspelled:
    logger.warning("Unknown setting '%s' in the environment/.env is IGNORED. Did you mean CORS_ALLOWED_ORIGINS?", _k)
logger.info("CORS allowed origins: %s", settings.CORS_ALLOWED_ORIGINS or "(none: same-origin only)")
if "*" in settings.CORS_ALLOWED_ORIGINS:
    logger.warning("CORS_ALLOWED_ORIGINS contains '*': any website may call this API from a browser. Not recommended.")
if settings.CORS_ALLOWED_ORIGINS:
    # Auth uses Authorization / X-API-Key headers (no cookies), so credentials mode is not needed.
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.CORS_ALLOWED_ORIGINS,
        allow_credentials=False,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-API-Key", "X-Require-Auth"],
    )

# The UI uses inline event handlers and inline style attributes, so scripts and styles must
# allow 'unsafe-inline'. The policy still stops the page loading scripts from any other host
# (the only outside resource is the integrity-pinned Font Awesome stylesheet and its fonts),
# stops it sending data anywhere but this server, and forbids framing.
_CONTENT_SECURITY_POLICY = "; ".join([
    "default-src 'self'",
    "script-src 'self' 'unsafe-inline'",
    "style-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com",
    "font-src 'self' data: https://cdnjs.cloudflare.com",
    "img-src 'self' data: blob:",
    "media-src 'self' blob:",
    "connect-src 'self' ws: wss:",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
])
_CSP_EXEMPT_PATHS = ("/docs", "/redoc")  # the API explorer pages load their own CDN assets


class SecurityHeadersMiddleware:
    """Adds browser hardening headers to every HTTP response. Plain ASGI (not
    BaseHTTPMiddleware) so streaming responses (SSE) pass through untouched."""

    def __init__(self, asgi_app):
        self.app = asgi_app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path = scope.get("path", "")
        # HTTPS as the browser sees it: this process terminates TLS, or a declared proxy in front does.
        is_https = external_scheme_is_https(scope.get("scheme"))

        async def send_with_headers(message):
            if message["type"] == "http.response.start":
                headers = list(message.get("headers") or [])
                present = {name.lower() for name, _ in headers}

                def add(name: bytes, value: str) -> None:
                    if name not in present:
                        headers.append((name, value.encode("latin-1")))

                add(b"x-content-type-options", "nosniff")
                add(b"x-frame-options", "DENY")
                add(b"referrer-policy", "same-origin")
                if not path.startswith(_CSP_EXEMPT_PATHS):
                    add(b"content-security-policy", _CONTENT_SECURITY_POLICY)
                if is_https:
                    add(b"strict-transport-security", "max-age=15552000")
                if path.startswith("/api/"):
                    add(b"cache-control", "no-store")
                message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, send_with_headers)


if settings.SECURITY_HEADERS:
    app.add_middleware(SecurityHeadersMiddleware)


class ClientAddressMiddleware:
    """Makes the caller's address available to audit logging for the duration of each request."""

    def __init__(self, asgi_app):
        self.app = asgi_app

    async def __call__(self, scope, receive, send):
        if scope["type"] not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return
        client = scope.get("client")
        token = request_client_ip.set(client[0] if client else None)
        try:
            await self.app(scope, receive, send)
        finally:
            request_client_ip.reset(token)


app.add_middleware(ClientAddressMiddleware)

# Include Enterprise API Routers
app.include_router(jobs_router)
app.include_router(runs_router)
app.include_router(job_changes_router)
app.include_router(customers_router)
app.include_router(queues_router)
app.include_router(holidays_router)
app.include_router(maintenance_router)
app.include_router(variables_router)
app.include_router(credentials_router)
app.include_router(auth_router)
app.include_router(agent_router)
app.include_router(assistant_router)
app.include_router(license_router)

static_dir = os.path.join(os.path.dirname(__file__), "static")
app.mount("/static", StaticFiles(directory=static_dir), name="static")


@app.get("/", include_in_schema=False)
def get_dashboard():
    return FileResponse(os.path.join(static_dir, "index.html"))


@app.get("/health", tags=["System"])
def health_check():
    # "active" = this process is the one scheduler; "standby" = another process holds the scheduler lease and
    # this one only serves the console and API; "stopped" = the engine is not running.
    return {
        "status": "ok",
        "app": settings.APP_NAME,
        "version": APP_VERSION,
        "scheduler": scheduler_engine.role,
    }


# Documentation assets live OUTSIDE the public /static mount so they can only be fetched via the
# authenticated /api/docs/* endpoints below.
docs_dir = os.path.join(os.path.dirname(__file__), "docs_assets")


@app.get("/api/docs/pdf", tags=["Documentation"])
def download_pdf_documentation(principal: Principal = Depends(require_permission("view"))):
    """Serves the complete official NexusOrchestrator User Guide & Operations Manual as a downloadable PDF (requires sign-in)."""
    pdf_path = os.path.join(docs_dir, "Job_Scheduler_User_Guide.pdf")
    if not os.path.exists(pdf_path):
        from app.docs_generator import generate_pdf_manual
        generate_pdf_manual(pdf_path)

    return FileResponse(
        pdf_path,
        media_type="application/pdf",
        filename="NexusOrchestrator_User_Guide.pdf",
        headers={
            "Content-Disposition": "attachment; filename=NexusOrchestrator_User_Guide.pdf",
            "Cache-Control": "no-cache",
        }
    )


@app.get("/api/docs/video", tags=["Documentation"])
def download_combined_overview_video(principal: Principal = Depends(require_permission("view"))):
    """Serves the combined 1080p HD voice-narrated MP4 executive showcase (requires sign-in)."""
    mp4_path = os.path.join(docs_dir, "NexusOrchestrator_Complete_Overview.mp4")
    if not os.path.exists(mp4_path):
        from app.video_generator import generate_combined_overview_mp4
        generate_combined_overview_mp4(mp4_path)

    return FileResponse(
        mp4_path,
        media_type="video/mp4",
        filename="NexusOrchestrator_Complete_Overview.mp4",
        headers={
            "Content-Disposition": "attachment; filename=NexusOrchestrator_Complete_Overview.mp4",
            "Cache-Control": "no-cache",
        }
    )


@app.get("/api/docs/sellsheet", tags=["Documentation"])
def download_sell_sheet(principal: Principal = Depends(require_permission("view"))):
    """Serves the one-page NexusOrchestrator sell sheet as a downloadable PDF (requires sign-in)."""
    pdf_path = os.path.join(docs_dir, "NexusOrchestrator_Sell_Sheet.pdf")
    if not os.path.exists(pdf_path):
        raise HTTPException(status_code=404, detail="Sell sheet not found. Regenerate it with: python scripts/make_sell_sheet.py")

    return FileResponse(
        pdf_path,
        media_type="application/pdf",
        filename="NexusOrchestrator_Sell_Sheet.pdf",
        headers={
            "Content-Disposition": "attachment; filename=NexusOrchestrator_Sell_Sheet.pdf",
            "Cache-Control": "no-cache",
        }
    )


@app.get("/help", include_in_schema=False)
def get_help_page():
    return FileResponse(os.path.join(static_dir, "index.html"))


@app.get("/api/status", response_model=SystemStatusResponse, tags=["System"])
def get_system_status(
    principal: Principal = Depends(require_permission("view")),
    db: Session = Depends(get_db),
):
    """System telemetry (inventory counts, platform, SMTP/SMS readiness). Requires 'view' permission."""
    total_jobs = db.query(Job).count()
    active_jobs = db.query(Job).filter(Job.is_enabled == True).count()
    paused_jobs = db.query(Job).filter(Job.is_enabled == False).count()
    total_runs = db.query(JobRun).count()
    queued_runs = db.query(JobRun).filter(JobRun.status == "queued").count()
    missed_or_rec = db.query(JobRun).filter(
        JobRun.trigger_type.in_(["misfire_recovery", "missed_downtime"])
    ).count()
    customers_cnt = db.query(Customer).count()
    queues_cnt = db.query(BatchQueue).count()
    creds_cnt = db.query(Credential).count()
    mw_cnt = db.query(MaintenanceWindow).count()
    active_mws = list_active_maintenance_window_names(db)

    is_windows = platform.system().lower() == "windows"
    ps_detected = find_powershell_executable() is not None

    return SystemStatusResponse(
        app_name=settings.APP_NAME,
        transport_notice=transport_notice(),
        app_version=APP_VERSION,
        release_date=RELEASE_DATE,
        version_history=VERSION_HISTORY,
        app_env=settings.APP_ENV,
        database_type="PostgreSQL" if settings.is_postgres else "SQLite",
        scheduler_running=scheduler_engine.is_running,
        active_jobs_count=active_jobs,
        paused_jobs_count=paused_jobs,
        total_jobs_count=total_jobs,
        total_runs_count=total_runs,
        queued_runs_count=queued_runs,
        missed_or_recovered_count=missed_or_rec,
        customers_count=customers_cnt,
        queues_count=queues_cnt,
        credentials_count=creds_cnt,
        strict_auth_mode=is_auth_enforced(db),
        smtp_configured=is_smtp_ready(db),
        sms_configured=is_sms_ready(db),
        default_log_retention_days=settings.LOG_RETENTION_DAYS,
        default_log_retention_max_runs=settings.LOG_RETENTION_MAX_RUNS_PER_JOB,
        maintenance_windows_count=mw_cnt,
        active_maintenance_windows=active_mws,
        ad_auth_enabled=settings.AD_AUTH_ENABLED,
        oidc_enabled=bool(settings.OIDC_ENABLED and settings.OIDC_ISSUER_URL and settings.OIDC_CLIENT_ID),
        encryption_cipher="AES-256-GCM (Envelope DEK + HKDF-SHA512)",
        key_protection=vault_crypto.key_protection_mode,
        platform=f"{platform.system()} {platform.release()} ({platform.machine()})",
        python_version=sys.version.split()[0],
        powershell_detected=ps_detected,
        batch_supported=is_windows,
        bash_detected=find_bash_executable() is not None,
        perl_detected=find_perl_executable() is not None,
    )


@app.websocket("/ws/runs/{run_id}")
async def websocket_live_run_console(websocket: WebSocket, run_id: int):
    """
    Real-time WebSocket stream pushing stdout/stderr chunks while a job executes.
    Requires the same authentication, 'view' permission and Client-Folder scope as GET /api/runs/{id}.
    Pass the session token as `?token=` (or `?api_key=`) since browsers cannot set WebSocket headers.
    """
    try:
        with get_db_context() as db:
            principal = authenticate_websocket(websocket, db)
            if not principal.has_permission("view"):
                raise HTTPException(status_code=403, detail="Access denied.")
            run_rec = db.query(JobRun).filter(JobRun.id == run_id).first()
            if run_rec is not None:
                assert_run_scope(db, principal, run_rec)
    except HTTPException as exc:
        # Closing before accept() rejects the handshake (HTTP 403); custom code conveys 401 vs 403.
        await websocket.close(code=4401 if exc.status_code == 401 else 4403)
        return
    await websocket.accept()
    last_seq = -999
    try:
        while True:
            sess = get_live_run_session(run_id)
            snap = get_live_run_snapshot(run_id, tail_chars=settings.LIVE_OUTPUT_TAIL_CHARS)
            if snap:
                if snap["seq"] != last_seq:
                    last_seq = snap["seq"]
                    await websocket.send_text(json.dumps(snap))
                    if snap["is_live"]:
                        await asyncio.sleep(0.25)  # at most ~4 updates a second for a chatty job
                if not snap["is_live"]:
                    break
                if sess is not None:
                    try:
                        await asyncio.wait_for(sess.update_event.wait(), timeout=1.0)
                    except asyncio.TimeoutError:
                        pass
                else:
                    await asyncio.sleep(0.5)
            else:
                with get_db_context() as db:
                    r = db.query(JobRun).filter(JobRun.id == run_id).first()
                    if not r:
                        await websocket.send_text(json.dumps({"error": "Run not found"}))
                        break
                    payload = {
                        "run_id": r.id,
                        "job_id": r.job_id,
                        "status": r.status,
                        "is_live": r.status in ("running", "queued"),
                        "elapsed_seconds": r.duration_seconds,
                        "exit_code": r.exit_code,
                        "stdout": r.stdout or "",
                        "stderr": r.stderr or "",
                    }
                    await websocket.send_text(json.dumps(payload))
                    if r.status not in ("running", "queued"):
                        break
                await asyncio.sleep(0.8)
    except WebSocketDisconnect:
        pass
    finally:
        try:
            await websocket.close()
        except Exception:
            pass
