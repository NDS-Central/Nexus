from contextlib import asynccontextmanager
import asyncio
import hashlib
import ipaddress
import json
import os
import platform
import re
import sys
import time
import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from fastapi import FastAPI, Depends, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.config import settings
from app import database
from app.database import init_db, get_db, get_db_context, warn_on_known_default_accounts
from app.scheduler import scheduler_engine, list_active_maintenance_window_names, schedule_zone_label
from app.executor import (
    find_powershell_executable, find_bash_executable, find_perl_executable,
    get_live_run_session, get_live_run_snapshot
)
from app.models import Job, JobRun, Customer, BatchQueue, Credential, MaintenanceWindow, SystemState, User
from app.notifications import is_smtp_ready, is_sms_ready
from app.schemas import SystemStatusResponse
from app.audit import request_client_ip
from app.security import is_auth_enforced, vault_crypto, authenticate_websocket, Principal, require_permission, log_audit_event
from app.version import APP_VERSION, RELEASE_DATE, VERSION_HISTORY, build_info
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

# run.py adds a file handler to the root logger before this module is imported, which makes basicConfig a
# no-op and leaves the root level at WARNING: ordinary INFO lines were then dropped. Set the level in so
# many words as well.
_LOG_LEVEL = logging.INFO if not settings.DEBUG else logging.DEBUG
logging.basicConfig(level=_LOG_LEVEL, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
logging.getLogger().setLevel(_LOG_LEVEL)
logger = logging.getLogger("scheduler.main")

STARTED_AT = datetime.now(timezone.utc)
_lifespan_started = False


def _log_isolation_report() -> None:
    try:
        from app.isolation import isolation_report
        report = isolation_report()
        for item in report["items"]:
            if item["level"] == "critical":
                logger.error("JOB ISOLATION: %s. %s Fix: %s", item["title"], item["detail"], item["fix"])
            elif item["level"] == "warning":
                logger.warning("JOB ISOLATION: %s. %s Fix: %s", item["title"], item["detail"], item["fix"])
        if report.get("overall") == "critical" and settings.is_production:
            with get_db_context() as db:
                log_audit_event(
                    db, None, "ISOLATION_CRITICAL", "server", None,
                    "At start the job isolation report has critical items: "
                    + "; ".join(i["title"] for i in report["items"] if i["level"] == "critical"),
                    commit=False,
                )
    except Exception as exc:
        logger.warning("Job isolation check could not run: %s", exc)


def control_settings() -> Dict[str, Any]:
    """The control settings in force. Logged and written to the audit trail at every start (with what changed
    since the last start), and shown in /api/status, so "was the control on during the period" has an answer."""
    from app import isolation
    return {
        "app_env": settings.APP_ENV,
        "sign_in_required": bool(settings.AUTH_REQUIRED),
        "job_change_approval_required": bool(settings.JOB_CHANGE_APPROVAL_REQUIRED),
        "job_run_as_required": bool(settings.JOB_RUN_AS_REQUIRED),
        "job_default_run_as_set": bool((settings.JOB_DEFAULT_RUN_AS_CREDENTIAL or "").strip()),
        "job_env_mode": isolation.effective_env_mode(),
        "job_script_roots_set": bool((settings.JOB_SCRIPT_ROOTS or "").strip()),
        "single_scheduler_lock": bool(settings.SCHEDULER_SINGLE_INSTANCE_LOCK),
        "https": bool(settings.SSL_CERTFILE) or bool(settings.TLS_TERMINATED_BY_PROXY),
        "insecure_http_allowed": bool(settings.ALLOW_INSECURE_HTTP),
        "trusted_proxies_set": bool(settings.TRUSTED_PROXY_IPS),
        "api_docs_enabled": bool(settings.API_DOCS_ENABLED),
        "license_enforcement": bool(settings.LICENSE_ENFORCEMENT),
        "run_ledger_retention_days": settings.RUN_LEDGER_RETENTION_DAYS,
        "log_retention_days": settings.LOG_RETENTION_DAYS,
        "scheduler_timezone": schedule_zone_label(),
        "security_alert_recipient_set": bool(settings.SECURITY_ALERT_TO),
        "ad_sign_in_enabled": bool(settings.AD_AUTH_ENABLED),
        "local_sign_in": getattr(settings, "LOCAL_SIGN_IN", "all"),
        "session_idle_timeout_minutes": getattr(settings, "SESSION_IDLE_TIMEOUT_MINUTES", 0),
        "master_key_dpapi_scope": getattr(settings, "MASTER_KEY_DPAPI_SCOPE", "machine"),
        "agent_legacy_header_allowed": bool(getattr(settings, "AGENT_ALLOW_LEGACY_HEADER", False)),
        "agent_unlisted_hosts_allowed": bool(getattr(settings, "AGENT_ALLOW_UNLISTED_HOSTS", False)),
    }


def control_warnings(controls: Dict[str, Any]) -> List[str]:
    """Controls that are off on a production server. Each is a deliberate setting; these lines make sure it
    is also a visible one."""
    if not settings.is_production:
        return []
    found = []
    if not controls["sign_in_required"]:
        found.append("Sign-in is switched off (AUTH_REQUIRED=false).")
    if not controls["job_change_approval_required"]:
        found.append("Job changes do not need a second person's approval (JOB_CHANGE_APPROVAL_REQUIRED=false).")
    if not controls["job_run_as_required"]:
        found.append("Jobs may run as the scheduler's own account (JOB_RUN_AS_REQUIRED=false).")
    if controls["job_env_mode"] != "allowlist":
        found.append("Jobs inherit the server's environment variables (JOB_ENV_MODE=inherit).")
    if not controls["single_scheduler_lock"]:
        found.append("The single-scheduler lock is off (SCHEDULER_SINGLE_INSTANCE_LOCK=false).")
    if controls["insecure_http_allowed"]:
        found.append("Plain HTTP to the network is allowed (ALLOW_INSECURE_HTTP=true).")
    if not controls["security_alert_recipient_set"] and not settings.SMTP_FALLBACK_TO:
        found.append("Nobody is mailed about security events or jobs without an alert address (SECURITY_ALERT_TO, SMTP_FALLBACK_TO).")
    try:
        from app.notifications import alert_delivery_problems
        found.extend(p for p in alert_delivery_problems() if "no system recipient" not in p)  # that case is the line above
    except Exception:  # pragma: no cover
        pass
    return found


def _record_server_start() -> None:
    """SERVER_STARTED in the audit trail: version, build, host, account, the control settings in force, and a
    separate CONTROL_SETTINGS_CHANGED row when they differ from the last start."""
    import socket
    from app import isolation
    controls = control_settings()
    build = build_info()
    try:
        with get_db_context() as db:
            row = db.query(SystemState).filter(SystemState.key == "control_settings").first()
            previous: Dict[str, Any] = {}
            if row and row.value:
                try:
                    previous = json.loads(row.value)
                except ValueError:
                    previous = {}
            prior_version = db.query(SystemState).filter(SystemState.key == "previous_app_version").first()
            unclean = db.query(JobRun.id).filter(JobRun.status == "running").count()
            log_audit_event(
                db, None, "SERVER_STARTED", "server", socket.gethostname(),
                json.dumps({
                    "version": APP_VERSION, "commit": build["commit"], "account": isolation.server_account(),
                    "schema_level": database.SCHEMA_VERSION,
                    "previous_version": prior_version.value if prior_version else None,
                    "runs_left_running_by_previous_stop": unclean,
                    "controls": controls,
                }, sort_keys=True),
                commit=False,
            )
            changed = {k: {"from": previous.get(k), "to": v} for k, v in controls.items() if previous and previous.get(k) != v}
            if changed:
                log_audit_event(
                    db, None, "CONTROL_SETTINGS_CHANGED", "server", socket.gethostname(),
                    json.dumps(changed, sort_keys=True), commit=False,
                )
                logger.warning("Control settings changed since the last start: %s", json.dumps(changed, sort_keys=True))
            if row is None:
                db.add(SystemState(key="control_settings", value=json.dumps(controls, sort_keys=True)))
            else:
                row.value = json.dumps(controls, sort_keys=True)
    except Exception as exc:
        logger.error("Could not record the server start in the audit trail: %s", exc)
    for line in control_warnings(controls):
        logger.error("CONTROL OFF IN PRODUCTION: %s", line)


def _record_server_stop() -> None:
    import socket
    try:
        with get_db_context() as db:
            log_audit_event(db, None, "SERVER_STOPPED", "server", socket.gethostname(),
                            f"Clean shutdown of version {APP_VERSION}.", commit=False)
    except Exception as exc:
        logger.error("Could not record the server stop in the audit trail: %s", exc)


def _database_transport_warning() -> Optional[str]:
    """A PostgreSQL connection to another host that does not ask for TLS."""
    if not settings.is_postgres:
        return None
    url = settings.DATABASE_URL
    if "host=/" in url or "@/" in url:   # a local socket (Cloud SQL connector)
        return None
    host = url.split("@", 1)[-1].split("/", 1)[0].split(":", 1)[0].lower()
    if host in ("localhost", "127.0.0.1", "::1", ""):
        return None
    if re.search(r"sslmode=(require|verify-ca|verify-full)", url):
        return None
    return ("DATABASE_URL points at another host without sslmode=require (or verify-full): the database "
            "connection, which carries the vault's ciphertext and all job data, may be unencrypted.")


@asynccontextmanager
async def lifespan(app: FastAPI):
    global _lifespan_started
    logger.info(f"Starting {settings.APP_NAME} {APP_VERSION} (build {build_info()['commit']}) in {settings.APP_ENV} mode...")
    try:
        from app import audit as audit_module
        configure = getattr(audit_module, "configure_audit_logger", None)
        if configure is not None:
            sinks = configure()
            logger.info("Audit trail copy outside the database: %s", ", ".join(sinks) if sinks else "none configured")
    except Exception as exc:
        logger.error("Could not set up the audit log copy: %s", exc)
    init_db()
    # The vault key must be the one the stored secrets were encrypted with. A missing or wrong key used to be
    # replaced by a new one without a word, leaving every credential unreadable.
    from app import security as security_module
    key_check = getattr(security_module, "assert_vault_key_usable", None)
    if key_check is not None:
        with get_db_context() as db:
            key_check(db)
    # Key files: this is the server process (never an installer or an administrator's shell), so it is the
    # right account to bind them to.
    from app.audit import protect_audit_chain_key
    from app.config import protect_auth_signing_key
    for protect in (getattr(security_module, "apply_master_key_protection", None), protect_auth_signing_key, protect_audit_chain_key):
        if protect is None:
            continue
        try:
            note = protect()
            if note:
                logger.info(note)
        except Exception as exc:
            logger.error("Key file protection step failed: %s", exc)
    warn_on_known_default_accounts()
    if settings.AGENT_MODE_ENABLED and not settings.AGENT_SHARED_SECRET:
        logger.error("AGENT_MODE_ENABLED=true but AGENT_SHARED_SECRET is unset/weak (<16 chars or placeholder): /api/agent/execute stays DISABLED.")
    if not settings.AUTH_REQUIRED:
        logger.error(
            "SECURITY: sign-in is switched off (AUTH_REQUIRED=false). Every caller is treated as an administrator, "
            "so requests are accepted only when they are addressed to this machine by a loopback name "
            "(localhost / 127.0.0.1)."
        )
    db_warning = _database_transport_warning()
    if db_warning:
        logger.warning(db_warning)
        database.startup_problems.append(db_warning) if settings.is_production else None
    await asyncio.to_thread(_record_server_start)
    scheduler_engine.start()
    _lifespan_started = True
    # Report, off the event loop, how well jobs are kept away from the server's own account and files.
    isolation_task = asyncio.create_task(asyncio.to_thread(_log_isolation_report))
    from app.notifications import tls_verification_warnings
    for warning in tls_verification_warnings():
        logger.warning("Alert delivery: %s", warning)
    yield
    isolation_task.cancel()
    logger.info("Stopping scheduler engine...")
    await scheduler_engine.stop()
    await asyncio.to_thread(_record_server_stop)
    _lifespan_started = False
    logger.info("Scheduler shutdown complete.")


# The API explorer (/docs, /redoc, /openapi.json) hands the whole API map to anyone who can reach the host and
# loads scripts from a public CDN on the console's own origin. It is off in production (API_DOCS_ENABLED).
_docs_kwargs: Dict[str, Any] = {} if settings.API_DOCS_ENABLED else {"docs_url": None, "redoc_url": None, "openapi_url": None}

app = FastAPI(
    title=settings.APP_NAME,
    description=(
        "Enterprise Multi-Cloud Script Orchestration & Batch Scheduling Platform supporting "
        "Customer Folders, Single/Multi-Thread Queues, Holiday Logic, Encrypted Credential Vault, "
        "Remote Execution, Downtime Misfire Recovery, Runtime Parameters, and RBAC."
    ),
    version=APP_VERSION,
    lifespan=lifespan,
    **_docs_kwargs,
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
        allow_headers=["Authorization", "Content-Type", "X-API-Key", "X-Require-Auth", "X-Nexus-Background"],
    )

# The UI has no inline script: handlers are data-action attributes dispatched by one delegated listener in
# app.js, so script-src is 'self' only and an HTML injection cannot run as script. style-src is 'self' only too: the
# static markup and the JS-built markup use classes (dynamic widths go through element.style, which CSP allows);
# every value written into the page is escaped as well. What this policy does: nothing is loaded from any other host
# (scripts, styles, fonts and images are all served from here), the page can only connect back to this
# server (connect-src 'self' covers the same-origin WebSocket; it used to allow a WebSocket to ANY host),
# and the page cannot be framed.
_CONTENT_SECURITY_POLICY = "; ".join([
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self'",
    "font-src 'self' data:",
    "img-src 'self' data: blob:",
    "media-src 'self' blob:",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
])
# Only when the API explorer is switched on (never in production): its pages load their own CDN assets.
_CSP_EXEMPT_PATHS: Tuple[str, ...] = ("/docs", "/redoc") if settings.API_DOCS_ENABLED else ()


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
        query = scope.get("query_string", b"") or b""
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
                if not (_CSP_EXEMPT_PATHS and path.startswith(_CSP_EXEMPT_PATHS)):
                    add(b"content-security-policy", _CONTENT_SECURITY_POLICY)
                if is_https:
                    add(b"strict-transport-security", "max-age=15552000; includeSubDomains")
                if path.startswith("/api/"):
                    add(b"cache-control", "no-store")
                elif path.startswith("/static/"):
                    # An asset asked for by its content hash (?v=<hash>, written into the page by
                    # _dashboard_html) can be kept for good; anything else is re-checked every time, so an
                    # upgrade can never leave a browser running last release's script.
                    add(b"cache-control", "public, max-age=31536000, immutable" if b"v=" in query else "no-cache")
                elif path in ("/", "/help"):
                    add(b"cache-control", "no-cache")
                message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, send_with_headers)


if settings.SECURITY_HEADERS:
    app.add_middleware(SecurityHeadersMiddleware)


_LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1", "[::1]"}


def _parse_trusted_proxies(raw: str):
    """(trust_any, networks) from TRUSTED_PROXY_IPS: addresses or CIDR ranges, comma-separated; '*' = any peer."""
    networks = []
    trust_any = False
    for part in (raw or "").replace(";", ",").split(","):
        part = part.strip()
        if not part:
            continue
        if part == "*":
            trust_any = True
            continue
        try:
            networks.append(ipaddress.ip_network(part, strict=False))
        except ValueError:
            logger.error("TRUSTED_PROXY_IPS: '%s' is not an address or CIDR range and is ignored.", part)
    return trust_any, networks


_TRUST_ANY_PROXY, _TRUSTED_PROXY_NETWORKS = _parse_trusted_proxies(settings.TRUSTED_PROXY_IPS)
_ALLOWED_HOSTS = {h.strip().lower() for h in settings.ALLOWED_HOSTS.replace(";", ",").split(",") if h.strip()}


def _is_trusted_proxy(address: Optional[str]) -> bool:
    if not address:
        return False
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    if ip.is_loopback:
        # A proxy on this machine (IIS, nginx) is believed once a proxy is declared at all. With none declared a
        # local process could otherwise put any address in X-Forwarded-For and dodge the sign-in lockout.
        return bool(settings.TLS_TERMINATED_BY_PROXY or _TRUST_ANY_PROXY or _TRUSTED_PROXY_NETWORKS)
    if _TRUST_ANY_PROXY:
        return True
    return any(ip in net for net in _TRUSTED_PROXY_NETWORKS)


def _header(scope, name: bytes) -> Optional[str]:
    for key, value in scope.get("headers") or []:
        if key.lower() == name:
            return value.decode("latin-1")
    return None


def _header_all(scope, name: bytes) -> Optional[str]:
    """Every header of this name joined in order: a proxy that appends its own X-Forwarded-For adds a second one."""
    values = [v.decode("latin-1") for k, v in scope.get("headers") or [] if k.lower() == name]
    return ",".join(values) or None


def _strip_port(hop: str) -> str:
    """IIS ARR writes 'ip:port' (and '[v6]:port'); a bare IPv6 address has several colons and is left alone."""
    hop = hop.strip()
    if hop.startswith("["):
        return hop[1:].split("]", 1)[0]
    return hop.rsplit(":", 1)[0] if hop.count(":") == 1 else hop


def _host_without_port(host_header: Optional[str]) -> str:
    host = (host_header or "").strip().lower()
    if host.startswith("["):
        return host.split("]", 1)[0] + "]"
    return host.rsplit(":", 1)[0] if ":" in host else host


class RequestGuardMiddleware:
    """
    First thing every request passes through.

    1. Who is calling. Behind a reverse proxy or load balancer the direct peer is the proxy, so the audit
       trail recorded the proxy's address on every row and the sign-in lockout treated every user as one
       client. When the peer is a proxy named in TRUSTED_PROXY_IPS (or one on this machine) the address it
       reports in X-Forwarded-For is used instead, and X-Forwarded-Proto says whether the client used HTTPS.
       From any other peer those headers are ignored: anyone can type them.
    2. The proxy is really in front. With TLS_TERMINATED_BY_PROXY the server listens on plain HTTP and trusts
       that only the proxy can reach it. Once the proxies are named, a request from anywhere else is refused
       instead of being served in clear text.
    3. The Host the request is addressed to. A web page can make a browser on this machine call the console
       through a DNS name that points here; with sign-in off that page would be an administrator. Requests
       must name a host in ALLOWED_HOSTS, and with sign-in off only loopback names.
    """

    def __init__(self, asgi_app):
        self.app = asgi_app

    async def _refuse(self, scope, send, status: int, detail: str) -> None:
        if scope["type"] == "websocket":
            await send({"type": "websocket.close", "code": 4403})
            return
        body = json.dumps({"detail": detail}).encode("utf-8")
        # This middleware sits outside SecurityHeadersMiddleware, so a refusal made here needs the headers itself.
        await send({"type": "http.response.start", "status": status,
                    "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode()),
                                (b"x-content-type-options", b"nosniff"), (b"x-frame-options", b"DENY"),
                                (b"referrer-policy", b"same-origin"), (b"cache-control", b"no-store"),
                                (b"content-security-policy", _CONTENT_SECURITY_POLICY.encode("latin-1"))]})
        await send({"type": "http.response.body", "body": body})

    async def __call__(self, scope, receive, send):
        if scope["type"] not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return
        client = scope.get("client")
        peer = client[0] if client else None
        in_process_test = peer == "testclient"   # Starlette's TestClient; no real connection has this peer
        via_proxy = _is_trusted_proxy(peer)
        # A load balancer's health probe comes from the balancer's own addresses and names the server by IP
        # address. /health carries no data and takes no input, so it is answered whoever asks and however the
        # server was named; otherwise naming the allowed hosts took the instance out of rotation.
        if scope["type"] == "http" and scope.get("method") in ("GET", "HEAD") and scope.get("path") == "/health":
            await self.app(scope, receive, send)
            return

        if (settings.TLS_TERMINATED_BY_PROXY and (_TRUSTED_PROXY_NETWORKS or _TRUST_ANY_PROXY)
                and not via_proxy and not in_process_test):
            await self._refuse(scope, send, 403, "This server only accepts connections through its HTTPS proxy.")
            return

        client_ip = peer
        if via_proxy:
            forwarded = _header_all(scope, b"x-forwarded-for")
            if forwarded:
                hops = [_strip_port(h) for h in forwarded.split(",") if h.strip()]
                chosen = None
                if _TRUST_ANY_PROXY:
                    # With "*" there is no telling how many proxies there are; the last hop is the address
                    # the nearest proxy saw, which a client cannot forge.
                    # TRUSTED_PROXY_HOPS = how many of the last hops are proxies (Cloud Run behind IAP: the load
                    # balancer's address is appended after the client's, so 2).
                    n = max(1, int(settings.TRUSTED_PROXY_HOPS or 1))
                    chosen = (hops[-n] if len(hops) >= n else hops[0]) if hops else None
                else:
                    for hop in reversed(hops):
                        if not _is_trusted_proxy(hop):
                            chosen = hop
                            break
                    chosen = chosen or (hops[0] if hops else None)
                if chosen:
                    try:
                        ipaddress.ip_address(chosen.strip("[]"))
                        client_ip = chosen.strip("[]")
                    except ValueError:
                        pass
            proto = (_header(scope, b"x-forwarded-proto") or "").split(",")[0].strip().lower()
            scope = dict(scope)
            if client_ip and client_ip != peer:
                scope["client"] = (client_ip, 0)
            if proto in ("https", "http"):
                scope["scheme"] = ("wss" if proto == "https" else "ws") if scope["type"] == "websocket" else proto

        host = _host_without_port(_header(scope, b"host"))
        host_ok = True
        if _ALLOWED_HOSTS:
            host_ok = host in _ALLOWED_HOSTS or host in _LOOPBACK_HOSTS
        elif not settings.AUTH_REQUIRED:
            host_ok = host in _LOOPBACK_HOSTS
        if not host_ok and not (in_process_test and host == "testserver"):
            await self._refuse(scope, send, 400, "This server is not reached by that host name.")
            return

        token = request_client_ip.set(client_ip)
        try:
            await self.app(scope, receive, send)
        finally:
            request_client_ip.reset(token)


app.add_middleware(RequestGuardMiddleware)
# Kept under its old name for anything that refers to it.
ClientAddressMiddleware = RequestGuardMiddleware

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

_ASSET_REF = re.compile(r'(?P<attr>href|src)="(?P<path>/static/[^"?#]+)(?:\?v=[^"#]*)?"')
_dashboard_cache: Dict[str, Any] = {"key": None, "html": ""}


def _dashboard_html() -> str:
    """
    index.html with every /static/ reference stamped with the first 12 hex digits of that file's SHA-256
    (?v=<hash>). The stamp used to be a version string edited by hand, and it was not edited across six
    releases of app.js, so browsers kept running the old script against the new server. Recomputed when
    index.html or any referenced file changes.
    """
    index_path = os.path.join(static_dir, "index.html")
    with open(index_path, "r", encoding="utf-8") as handle:
        source = handle.read()
    referenced = sorted({m.group("path") for m in _ASSET_REF.finditer(source)})
    stamps: Dict[str, str] = {}
    key_parts = [str(os.path.getmtime(index_path))]
    for ref in referenced:
        local = os.path.normpath(os.path.join(static_dir, ref[len("/static/"):]))
        if not local.startswith(os.path.normpath(static_dir)) or not os.path.isfile(local):
            continue
        stamps[ref] = local
        key_parts.append(f"{ref}:{os.path.getmtime(local)}:{os.path.getsize(local)}")
    key = "|".join(key_parts)
    if _dashboard_cache["key"] == key:
        return _dashboard_cache["html"]
    hashes: Dict[str, str] = {}
    for ref, local in stamps.items():
        digest = hashlib.sha256()
        with open(local, "rb") as asset:
            for block in iter(lambda: asset.read(1024 * 1024), b""):
                digest.update(block)
        hashes[ref] = digest.hexdigest()[:12]

    def _stamp(match) -> str:
        ref = match.group("path")
        if ref not in hashes:
            return match.group(0)
        return f'{match.group("attr")}="{ref}?v={hashes[ref]}"'

    html = _ASSET_REF.sub(_stamp, source)
    _dashboard_cache["key"], _dashboard_cache["html"] = key, html
    return html


@app.get("/", include_in_schema=False)
def get_dashboard():
    return HTMLResponse(_dashboard_html())


def health_report() -> Tuple[Dict[str, Any], List[str]]:
    """What /health answers, and the problems that make it 'degraded'."""
    problems: List[str] = []
    try:
        with get_db_context() as db:
            db.execute(text("SELECT 1"))
    except Exception as db_err:
        logger.error("Health check: database not reachable: %s", db_err)
        problems.append("database not reachable")
    role = scheduler_engine.role
    last_tick = scheduler_engine.last_tick_monotonic
    stall_after = max(60.0, 6.0 * settings.SCHEDULER_CHECK_INTERVAL_SECONDS)
    if role == "active" and last_tick is not None and time.monotonic() - last_tick > stall_after:
        problems.append("scheduler loop stalled")
    if _lifespan_started and role == "stopped":
        problems.append("scheduler is not running")
    lease = getattr(scheduler_engine, "_lease", None)
    if role == "active" and lease is not None and settings.SCHEDULER_SINGLE_INSTANCE_LOCK and not lease.is_current():
        problems.append("scheduler lease is not being renewed (no new work is started)")
    problems.extend(database.startup_problems)
    # Finished runs that have no row in the permanent run ledger (a ledger write that failed and has not been
    # made good yet). The periodic catch-up normally clears this within minutes.
    unledgered = 0
    try:
        from app import audit as audit_module
        counter = getattr(audit_module, "count_runs_without_ledger", None)
        if counter is not None and "database not reachable" not in problems:
            with get_db_context() as db:
                unledgered = int(counter(db) or 0)
    except Exception:
        unledgered = 0
    build = build_info()
    body: Dict[str, Any] = {
        "status": "degraded" if problems else "ok",
        "app": settings.APP_NAME,
        "version": APP_VERSION,
        "commit": build["commit"],
        "scheduler": role,
        "started_at": STARTED_AT.isoformat(timespec="seconds"),
        "runs_without_ledger_row": unledgered,
        # Jobs this process is running right now: a restart script waits for 0 or warns before it stops them.
        "running_jobs": len(getattr(scheduler_engine, "_running_jobs", ()) or ()),
    }
    if problems:
        body["problems"] = problems
    # Things that do not make the server unhealthy but that an operator should fix (alerts with nowhere to go).
    # Shown in production only, where an unattended failure matters; not a reason for a 503.
    try:
        if settings.is_production:
            from app.notifications import alert_delivery_problems
            with get_db_context() as db:
                warnings = alert_delivery_problems(db)
            if warnings:
                body["warnings"] = warnings
    except Exception:
        pass
    return body, problems


@app.get("/health", tags=["System"])
def health_check():
    # "active" = this process is the one scheduler; "standby" = another process holds the scheduler lease and
    # this one only serves the console and API; "stopped" = the engine is not running.
    # 503 (not 200) when the database cannot be reached, the active scheduler's loop has stopped turning, its
    # lease is not being renewed, or something failed while the database was being prepared at start: a load
    # balancer, a monitor or a restart script sees the fault instead of a process that merely still answers.
    body, problems = health_report()
    if problems:
        return JSONResponse(status_code=503, content=body)
    return body


# Documentation assets live OUTSIDE the public /static mount so they can only be fetched via the
# authenticated /api/docs/* endpoints below. They are built when a release is made and shipped as files:
# the server does not generate them on request (that pulled an ffmpeg binary and PDF / image libraries into
# the process that holds the vault key, and let any signed-in viewer start a long render).
docs_dir = os.path.join(os.path.dirname(__file__), "docs_assets")


def _docs_file(file_name: str, media_type: str, download_name: str, rebuild_hint: str) -> FileResponse:
    path = os.path.join(docs_dir, file_name)
    if not os.path.exists(path):
        raise HTTPException(status_code=404, detail=f"{download_name} is not installed on this server. {rebuild_hint}")
    return FileResponse(
        path,
        media_type=media_type,
        filename=download_name,
        headers={"Content-Disposition": f"attachment; filename={download_name}", "Cache-Control": "no-cache"},
    )


@app.get("/api/docs/pdf", tags=["Documentation"])
def download_pdf_documentation(principal: Principal = Depends(require_permission("view"))):
    """Serves the complete official NexusOrchestrator User Guide & Operations Manual as a downloadable PDF (requires sign-in)."""
    return _docs_file("Job_Scheduler_User_Guide.pdf", "application/pdf", "NexusOrchestrator_User_Guide.pdf",
                      "It is built at release time (app/docs_generator.py).")


@app.get("/api/docs/video", tags=["Documentation"])
def download_combined_overview_video(principal: Principal = Depends(require_permission("view"))):
    """Serves the combined 1080p HD voice-narrated MP4 executive showcase (requires sign-in)."""
    return _docs_file("NexusOrchestrator_Complete_Overview.mp4", "video/mp4", "NexusOrchestrator_Complete_Overview.mp4",
                      "It is built at release time (app/video_generator.py).")


@app.get("/api/docs/sellsheet", tags=["Documentation"])
def download_sell_sheet(principal: Principal = Depends(require_permission("view"))):
    """Serves the one-page NexusOrchestrator sell sheet as a downloadable PDF (requires sign-in)."""
    return _docs_file("NexusOrchestrator_Sell_Sheet.pdf", "application/pdf", "NexusOrchestrator_Sell_Sheet.pdf",
                      "Regenerate it with: python scripts/make_sell_sheet.py")


@app.get("/help", include_in_schema=False)
def get_help_page():
    return HTMLResponse(_dashboard_html())


@app.get("/api/status", response_model=SystemStatusResponse, tags=["System"])
def get_system_status(
    principal: Principal = Depends(require_permission("view")),
    db: Session = Depends(get_db),
):
    """System telemetry (inventory counts, platform, SMTP/SMS readiness). Requires 'view' permission."""
    total_jobs = db.query(Job).count()
    active_jobs = db.query(Job).filter(Job.is_enabled == True).count()  # noqa: E712
    paused_jobs = db.query(Job).filter(Job.is_enabled == False).count()  # noqa: E712
    total_runs = db.query(JobRun).count()
    queued_runs = db.query(JobRun).filter(JobRun.status == "queued").count()
    missed_or_rec = db.query(JobRun).filter(
        JobRun.trigger_type.in_(["misfire_recovery", "missed_downtime"])
    ).count()
    customers_cnt = db.query(Customer).count()
    queues_cnt = db.query(BatchQueue).count()
    creds_cnt = db.query(Credential).count()
    mw_cnt = db.query(MaintenanceWindow).count()
    active_mws = list_active_maintenance_window_names(db, principal=principal)

    is_windows = platform.system().lower() == "windows"
    ps_detected = find_powershell_executable() is not None
    controls = control_settings()
    health, _problems = health_report()

    return SystemStatusResponse(
        app_name=settings.APP_NAME,
        transport_notice=transport_notice(),
        app_version=APP_VERSION,
        release_date=RELEASE_DATE,
        version_history=VERSION_HISTORY,
        app_env=settings.APP_ENV,
        database_type="PostgreSQL" if settings.is_postgres else "SQLite",
        scheduler_running=scheduler_engine.is_running,
        scheduler_role=scheduler_engine.role,
        scheduler_timezone=schedule_zone_label(),
        build_commit=build_info()["commit"],
        health_status=health["status"],
        health_problems=health.get("problems", []),
        controls=controls,
        control_warnings=control_warnings(controls),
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


def _stream_still_allowed(principal: Principal, run_id: int) -> bool:
    """
    Whether a live-output stream that is already open may go on: the account is still active (and, for a
    signed-in session, has not signed out or had its access changed since), and the run is still one this
    principal may see. Checked every few seconds; a stream used to stay open for as long as the run lasted,
    whatever happened to the account.
    """
    try:
        with get_db_context() as db:
            from app import security as security_module
            recheck = getattr(security_module, "recheck_principal", None)
            if recheck is not None:
                if not recheck(db, principal):
                    return False
            elif getattr(principal, "auth_method", None) == "bearer" and principal.id is not None:
                user = db.query(User).filter(User.id == principal.id).first()
                if user is None or not user.is_active:
                    return False
            run_rec = db.query(JobRun).filter(JobRun.id == run_id).first()
            if run_rec is None:
                return False
            from app.api.runs import stream_view_still_allowed
            # 'view' and the folder scope are derived again from the account's record, not from the copy taken
            # when the stream opened.
            return stream_view_still_allowed(db, principal, run_rec)
    except HTTPException:
        return False
    except Exception as exc:
        logger.debug("Live stream re-check for run %s failed: %s", run_id, exc)
        return True   # a passing database error must not cut every console off


@app.websocket("/ws/runs/{run_id}")
async def websocket_live_run_console(websocket: WebSocket, run_id: int):
    """
    Real-time WebSocket stream pushing stdout/stderr chunks while a job executes.
    Requires the same authentication, 'view' permission and Client-Folder scope as GET /api/runs/{id}.
    Browsers cannot set WebSocket headers, so the page first asks POST /api/auth/ws-ticket for a one-time
    ticket and passes that as `?ticket=`. A session token or API key in the address is refused.
    """
    try:
        with get_db_context() as db:
            principal = authenticate_websocket(websocket, db)
            if not principal.has_permission("view"):
                raise HTTPException(status_code=403, detail="Access denied.")
            run_rec = db.query(JobRun).filter(JobRun.id == run_id).first()
            if run_rec is None:
                # No such run (yet). Accepting here would skip the Client Folder check below, and run ids are
                # sequential: a socket opened for the next id could then stream another client's output.
                raise HTTPException(status_code=404, detail="Run not found.")
            assert_run_scope(db, principal, run_rec)
    except HTTPException as exc:
        # Closing before accept() rejects the handshake (HTTP 403); custom code conveys 401 / 403 / 404.
        await websocket.close(code={401: 4401, 404: 4404}.get(exc.status_code, 4403))
        return
    await websocket.accept()
    last_seq = -999
    last_check = time.monotonic()
    try:
        while True:
            if time.monotonic() - last_check > 5.0:
                last_check = time.monotonic()
                if not await asyncio.to_thread(_stream_still_allowed, principal, run_id):
                    await websocket.send_text(json.dumps({"error": "This stream has ended: sign in again."}))
                    break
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
                from app.api.runs import stored_run_payload
                payload = await asyncio.to_thread(stored_run_payload, run_id)
                if payload is None:
                    await websocket.send_text(json.dumps({"error": "Run not found"}))
                    break
                await websocket.send_text(json.dumps(payload))
                if not payload["is_live"]:
                    break
                await asyncio.sleep(0.8)
    except WebSocketDisconnect:
        pass
    finally:
        try:
            await websocket.close()
        except Exception:
            pass
