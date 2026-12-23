"""
Transport security.

Two things live here:

1. The listener plan. The console carries passwords, session tokens and revealed vault secrets, so it is only
   offered to other machines over HTTPS. Without a certificate, and without a declared HTTPS proxy in front, the
   server listens on this machine only (127.0.0.1) and says why, unless ALLOW_INSECURE_HTTP=true is set. With
   sign-in switched off (AUTH_REQUIRED=false) it listens on this machine only whatever else is set, because
   every caller is then an administrator.

2. The remote-agent protocol.
   - Targets must be https:// (certificate verified). Plain http is possible only for hosts named in
     AGENT_INSECURE_HTTP_HOSTS, and every such call is logged and audited.
   - A job can only be sent to an approved agent: a host with its own secret in AGENT_SECRETS, or one listed in
     AGENT_ALLOWED_HOSTS. A made-up address is refused, so a job author cannot have decrypted credentials
     posted to a server of their choosing.
   - Requests are signed (HMAC over a timestamp, a one-time value, the agent the request is for, the path and
     the body). The secret itself is never sent, a request signed for one agent is refused by every other
     agent, and a request that was already accepted is refused again, including after the agent restarts.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import secrets
import socket
import threading
import time
from dataclasses import dataclass
from typing import Any, Dict, Mapping, Optional, Set, Tuple
from urllib.parse import urlsplit

from app.config import INSECURE_PLACEHOLDERS, settings

logger = logging.getLogger("scheduler.transport")

LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
NOTICE_ENV = "NEXUS_TRANSPORT_NOTICE"
AGENT_ERROR_BODY_CHARS = 300


def _csv(raw: str) -> Set[str]:
    return {p.strip().lower() for p in (raw or "").replace(";", ",").replace("\n", ",").split(",") if p.strip()}


# ----------------------------------------------------------------------------------------------------------
# 1. Listener plan
# ----------------------------------------------------------------------------------------------------------
@dataclass
class ListenPlan:
    host: str
    scheme: str
    ssl_certfile: Optional[str]
    ssl_keyfile: Optional[str]
    level: str      # "ok", "warning" or "error"
    notice: str     # shown at startup, in the log and (for warning/error) in the console


def _abs(path: str, root: str) -> str:
    return path if os.path.isabs(path) else os.path.join(root, path)


def _agent_http_note() -> str:
    """Said at start-up whenever agent calls may go out unencrypted, so the setting cannot be on unnoticed."""
    hosts = _csv(settings.AGENT_INSECURE_HTTP_HOSTS)
    if hosts:
        return (" Agent calls to " + ", ".join(sorted(hosts)) + " go over plain HTTP (AGENT_INSECURE_HTTP_HOSTS): "
                "the job's credentials cross the network unencrypted.")
    if settings.AGENT_ALLOW_INSECURE_HTTP and not settings.is_production:
        return (" AGENT_ALLOW_INSECURE_HTTP=true: any agent target may be plain HTTP, sending job credentials "
                "unencrypted. Name the hosts in AGENT_INSECURE_HTTP_HOSTS instead, or remove the setting.")
    return ""


def _worse(level: str, other: str) -> str:
    order = {"ok": 0, "warning": 1, "error": 2}
    return level if order[level] >= order[other] else other


def plan_listener(project_root: str) -> ListenPlan:
    plan = _plan_listener(project_root)
    note = _agent_http_note()
    if note:
        plan.notice += note
        plan.level = _worse(plan.level, "warning")
    return plan


def _plan_listener(project_root: str) -> ListenPlan:
    host = (settings.HOST or "127.0.0.1").strip()
    cert = _abs(settings.SSL_CERTFILE, project_root) if settings.SSL_CERTFILE else None
    key = _abs(settings.SSL_KEYFILE, project_root) if settings.SSL_KEYFILE else None
    cert_configured = bool(cert or key)
    cert_usable = bool(cert and key and os.path.exists(cert) and os.path.exists(key))

    if not settings.AUTH_REQUIRED:
        # Nobody has to sign in, so whoever reaches the port is an administrator who can run scripts and read
        # vault secrets. No certificate or proxy changes that; only not being reachable does.
        return ListenPlan(
            "127.0.0.1", "https" if cert_usable else "http", cert if cert_usable else None,
            key if cert_usable else None, "error",
            "Sign-in is switched off (AUTH_REQUIRED=false), so every caller is treated as an administrator. "
            "The console therefore listens on THIS MACHINE ONLY (127.0.0.1)"
            + (f", not on {host}" if host.lower() not in LOOPBACK_HOSTS else "")
            + ". Remove AUTH_REQUIRED=false to let other machines connect. Scheduled jobs are not affected.",
        )

    if cert_usable:
        return ListenPlan(host, "https", cert, key, "ok", "HTTPS is on.")

    broken = ""
    if cert_configured:
        broken = (
            f"SSL_CERTFILE / SSL_KEYFILE are set but the files were not found ({cert or 'no certificate'}, "
            f"{key or 'no key'}), so HTTPS could not be switched on. "
        )

    if host.lower() in LOOPBACK_HOSTS:
        return ListenPlan(
            host, "http", None, None, "error" if broken else "ok",
            broken + "Listening on this machine only, so plain HTTP is acceptable.",
        )
    if settings.TLS_TERMINATED_BY_PROXY:
        if (settings.TRUSTED_PROXY_IPS or "").strip():
            return ListenPlan(
                host, "http", None, None, "error" if broken else "ok",
                broken + "TLS_TERMINATED_BY_PROXY=true: plain HTTP is served to the HTTPS proxies named in "
                         f"TRUSTED_PROXY_IPS ({settings.TRUSTED_PROXY_IPS}); requests from any other address are refused.",
            )
        # The setting is only a statement that a proxy exists. Nothing here can check it, so it is not
        # reported as fine: if the port is reachable directly, passwords and vault secrets travel in clear.
        return ListenPlan(
            host, "http", None, None, "error" if broken else "warning",
            broken + f"TLS_TERMINATED_BY_PROXY=true: plain HTTP is served on {host} on the word of that setting "
                     "alone. Any machine that can reach this port directly, without going through the proxy, gets "
                     "the console unencrypted. Set TRUSTED_PROXY_IPS to the proxy's address(es) so every other "
                     "caller is refused (and so the audit trail records real client addresses), or set "
                     "HOST=127.0.0.1 when the proxy runs on this machine.",
        )
    if settings.ALLOW_INSECURE_HTTP:
        return ListenPlan(
            host, "http", None, None, "warning",
            broken + f"ALLOW_INSECURE_HTTP=true: serving plain HTTP on {host}. Passwords, session tokens and vault "
                     "secrets cross the network unencrypted. Enable HTTPS (enable_https_windows.ps1) and remove this setting.",
        )
    return ListenPlan(
        "127.0.0.1", "http", None, None, "error",
        broken + f"HTTPS is not configured, so the console is reachable from THIS MACHINE ONLY (127.0.0.1), not on {host}. "
                 "To let other machines connect, do one of: run enable_https_windows.ps1 (or set SSL_CERTFILE and "
                 "SSL_KEYFILE); put an HTTPS proxy in front and set TLS_TERMINATED_BY_PROXY=true; or, accepting the "
                 "risk, set ALLOW_INSECURE_HTTP=true. Scheduled jobs are not affected.",
    )


def publish_notice(plan: ListenPlan) -> None:
    """Hands the startup finding to the web app (same process, or a reload child) so the console can show it."""
    if plan.level in ("warning", "error"):
        os.environ[NOTICE_ENV] = plan.notice
    else:
        os.environ.pop(NOTICE_ENV, None)


def transport_notice() -> Optional[str]:
    return os.environ.get(NOTICE_ENV) or None


def external_scheme_is_https(scope_scheme: Optional[str]) -> bool:
    """
    True when the browser reached the console over HTTPS. With TRUSTED_PROXY_IPS set, the request's scheme
    already carries the trusted proxy's own statement (X-Forwarded-Proto), so that is what counts. Without it,
    TLS_TERMINATED_BY_PROXY is taken at its word, as before.
    """
    if scope_scheme == "https":
        return True
    return bool(settings.TLS_TERMINATED_BY_PROXY and not (settings.TRUSTED_PROXY_IPS or "").strip())


# ----------------------------------------------------------------------------------------------------------
# 2. Remote agents
# ----------------------------------------------------------------------------------------------------------
def _usable_secret(raw: str) -> str:
    raw = (raw or "").strip()
    return raw if raw not in INSECURE_PLACEHOLDERS and len(raw) >= 16 else ""


def parse_agent_secrets(raw: str) -> Dict[str, str]:
    """'host1=secretA;host2=secretB' (or one per line). Hosts are matched without port, case-insensitively."""
    out: Dict[str, str] = {}
    for part in (raw or "").replace("\n", ";").split(";"):
        if "=" not in part:
            continue
        host, secret = part.split("=", 1)
        host, secret = host.strip().lower(), _usable_secret(secret)
        if host and secret:
            out[host] = secret
    return out


def approved_agent_hosts() -> Set[str]:
    """The hosts a job may be dispatched to: those with their own secret, plus AGENT_ALLOWED_HOSTS."""
    return set(parse_agent_secrets(settings.AGENT_SECRETS)) | _csv(settings.AGENT_ALLOWED_HOSTS)


def agent_host_is_approved(host: str) -> bool:
    return bool(settings.AGENT_ALLOW_UNLISTED_HOSTS) or (host or "").strip().lower() in approved_agent_hosts()


def agent_secret_for(host: str) -> str:
    """
    The secret for one agent: its own entry in AGENT_SECRETS; for a host listed in AGENT_ALLOWED_HOSTS (or any
    host, with AGENT_ALLOW_UNLISTED_HOSTS=true) the shared AGENT_SHARED_SECRET; otherwise none.
    """
    host = (host or "").strip().lower()
    per_agent = parse_agent_secrets(settings.AGENT_SECRETS)
    if host in per_agent:
        return per_agent[host]
    if not settings.AGENT_ALLOW_SHARED_SECRET:
        return ""  # production default: no fleet-wide fallback, the agent needs its own AGENT_SECRETS entry
    return settings.AGENT_SHARED_SECRET if agent_host_is_approved(host) else ""


def _http_allowed_for(host: str) -> bool:
    if host in _csv(settings.AGENT_INSECURE_HTTP_HOSTS):
        return True
    # The older all-or-nothing switch is honoured outside production only.
    return bool(settings.AGENT_ALLOW_INSECURE_HTTP and not settings.is_production)


def normalize_agent_url(target_server: str) -> Tuple[str, str]:
    """
    (base URL, host) for a remote-agent target. A target with no scheme is https. The host must be an approved
    agent, and plain http is refused unless the host is named in AGENT_INSECURE_HTTP_HOSTS, because the request
    carries the job's decrypted credentials.
    """
    raw = (target_server or "").strip().rstrip("/")
    if not raw:
        raise RuntimeError("Remote agent execution needs a target server.")
    if "://" not in raw:
        raw = f"https://{raw}"
        if ":" not in raw.split("//", 1)[1]:
            raw = f"{raw}:8080"
    parts = urlsplit(raw)
    scheme = (parts.scheme or "").lower()
    host = (parts.hostname or "").lower()
    if scheme not in ("http", "https") or not host:
        raise RuntimeError(f"Remote agent target '{target_server}' is not a valid http(s) address.")
    if parts.username or parts.password or parts.query or parts.fragment or parts.path.strip("/"):
        raise RuntimeError(
            f"Remote agent target '{target_server}' must be a plain server address (https://host:port), with no "
            "user name, path or query."
        )
    if not agent_host_is_approved(host):
        raise RuntimeError(
            f"'{host}' is not an approved remote agent, so the job (and its credentials) was not sent to it. An "
            "administrator must list the host in AGENT_ALLOWED_HOSTS, or give it its own secret in AGENT_SECRETS."
        )
    if scheme == "http" and not _http_allowed_for(host):
        raise RuntimeError(
            f"Remote agent target '{target_server}' uses plain HTTP, which would send the job's credentials "
            "unencrypted. Use an https:// address for the agent (enable HTTPS on it), or, for a lab only, name "
            "the host in AGENT_INSECURE_HTTP_HOSTS."
        )
    return f"{scheme}://{parts.netloc}", host


def agent_tls_verify():
    """What httpx should verify the agent's certificate against: a private CA bundle if configured, else the system store."""
    bundle = (settings.AGENT_CA_BUNDLE or "").strip()
    return bundle if bundle else True


def agent_error_text(response) -> str:
    """An agent's error reply, shortened: whatever answered may not be an agent at all, and its reply must not
    be copied wholesale into a run record."""
    try:
        text = (response.text or "").strip()
    except Exception:
        text = ""
    return text if len(text) <= AGENT_ERROR_BODY_CHARS else text[:AGENT_ERROR_BODY_CHARS] + "... (shortened)"


def _signature(secret: str, timestamp: str, nonce: str, body: bytes,
               target: Optional[str] = None, path: Optional[str] = None) -> str:
    if target is None:
        material = f"{timestamp}.{nonce}.".encode("utf-8") + (body or b"")
    else:
        # The agent the request is for and the path it is for are signed too: the same bytes sent to another
        # agent, or to another endpoint of this one, do not verify.
        material = f"v2.{timestamp}.{nonce}.{target.lower()}.{path or ''}.".encode("utf-8") + (body or b"")
    return hmac.new(secret.encode("utf-8"), material, hashlib.sha256).hexdigest()


def sign_agent_request(secret: str, body: bytes, target_host: Optional[str] = None,
                       path: Optional[str] = None) -> Dict[str, str]:
    """
    Headers that sign one request to an agent. Pass the agent's host and the request path: an agent refuses a
    request that does not name it (unless it still allows the older forms, AGENT_ALLOW_LEGACY_HEADER).
    """
    timestamp = str(int(time.time()))
    nonce = secrets.token_hex(16)
    headers = {"X-Agent-Timestamp": timestamp, "X-Agent-Nonce": nonce}
    if target_host:
        headers["X-Agent-Target"] = target_host.lower()
        headers["X-Agent-Signature"] = _signature(secret, timestamp, nonce, body, target_host, path or "")
    else:
        headers["X-Agent-Signature"] = _signature(secret, timestamp, nonce, body)
    return headers


_own_names_cache: Dict[str, Any] = {"at": 0.0, "names": None}


def own_agent_names() -> Set[str]:
    """Cached for a minute: getfqdn() and the address lookup can block on DNS, and this runs for every signed request."""
    now = time.time()
    if _own_names_cache["names"] is None or now - _own_names_cache["at"] > 60:
        _own_names_cache.update(at=now, names=_own_agent_names())
    return set(_own_names_cache["names"]) | _csv(settings.AGENT_HOSTNAMES)


def _own_agent_names() -> Set[str]:
    """
    The names and addresses a primary may address this agent by: the machine's host name (short and full), its
    addresses, and AGENT_HOSTNAMES. 'localhost' is not among them unless listed: every server answers to it,
    so a request signed for 'localhost' would be good on all of them.
    """
    names: Set[str] = set()   # the AGENT_HOSTNAMES setting is added by own_agent_names(), uncached
    try:
        host = socket.gethostname().lower()
        names.update({host, host.split(".")[0]})
        fqdn = socket.getfqdn().lower()
        if fqdn and fqdn not in LOOPBACK_HOSTS:
            names.add(fqdn)
        for address in socket.gethostbyname_ex(host)[2]:
            if address not in LOOPBACK_HOSTS:
                names.add(address)
    except OSError:
        pass
    return names


_seen_nonces: Dict[str, float] = {}
_nonce_lock = threading.Lock()


def _nonce_is_new(nonce: str, ttl: float) -> bool:
    """One-time values are kept in the database, so a replay is refused after a restart and by any process.
    If the database cannot be reached the in-memory record still catches a replay within this process."""
    now = time.time()
    with _nonce_lock:
        for old in [n for n, exp in _seen_nonces.items() if exp < now]:
            del _seen_nonces[old]
        if nonce in _seen_nonces:
            return False
        if len(_seen_nonces) > 20000:   # bounded: the database record is what refuses a replay after this
            for old in sorted(_seen_nonces, key=_seen_nonces.get)[:10000]:
                del _seen_nonces[old]
        _seen_nonces[nonce] = now + ttl
    try:
        from app.sign_in import consume_one_time_value
        return consume_one_time_value(f"agent:{nonce}", ttl)
    except Exception as exc:
        logger.error("Agent request replay record could not be written to the database: %s", exc)
        return True


def verify_agent_request(secret: str, headers: Mapping[str, str], body: bytes,
                         path: str = "/api/agent/execute") -> Tuple[bool, str]:
    """
    Checks a request on the agent side. Returns (ok, how_or_why_not); how is "signed" for a request signed for
    this agent, or "signed-unbound" / "legacy-header" for the older forms, which are accepted only with
    AGENT_ALLOW_LEGACY_HEADER=true.
    """
    if not secret:
        return False, "agent secret not configured"

    def get(name: str) -> str:
        return headers.get(name.lower()) or headers.get(name) or ""

    signature = get("X-Agent-Signature")
    if signature:
        timestamp, nonce, target = get("X-Agent-Timestamp"), get("X-Agent-Nonce"), get("X-Agent-Target").strip().lower()
        if not timestamp.isdigit() or not nonce:
            return False, "signed request is missing its timestamp or one-time value"
        window = settings.AGENT_SIGNATURE_WINDOW_SECONDS
        if abs(time.time() - int(timestamp)) > window:
            return False, "signed request is too old or too new (check both servers' clocks)"
        if target:
            if not hmac.compare_digest(signature, _signature(secret, timestamp, nonce, body, target, path)):
                return False, "signature does not match"
            if target not in own_agent_names():
                return False, (f"request was signed for agent '{target}', which is not a name of this agent "
                               "(add it to AGENT_HOSTNAMES here if the primary really addresses this agent that way)")
            how = "signed"
        else:
            if not settings.AGENT_ALLOW_LEGACY_HEADER:
                return False, ("signed request does not name the agent it is for; upgrade the primary server, or "
                               "set AGENT_ALLOW_LEGACY_HEADER=true on this agent until it is upgraded")
            if not hmac.compare_digest(signature, _signature(secret, timestamp, nonce, body)):
                return False, "signature does not match"
            how = "signed-unbound"
        if not _nonce_is_new(nonce, 2.0 * window + 5):
            return False, "request was already used (replay)"
        return True, how

    legacy = get("X-Agent-Secret")
    if legacy:
        if not settings.AGENT_ALLOW_LEGACY_HEADER:
            return False, ("the older X-Agent-Secret header is not accepted; upgrade the primary server so its "
                           "requests are signed, or set AGENT_ALLOW_LEGACY_HEADER=true on this agent meanwhile")
        if hmac.compare_digest(legacy, secret):
            return True, "legacy-header"
    return False, "missing or wrong credentials"


def _prepare_agent_call(target_server: str, path: str, payload: Dict[str, Any]):
    base, host = normalize_agent_url(target_server)
    secret = agent_secret_for(host)
    if not secret:
        raise RuntimeError(
            f"No secret is configured for remote agent '{host}': give it an entry in AGENT_SECRETS (the fleet-wide "
            "AGENT_SHARED_SECRET is used only when AGENT_ALLOW_SHARED_SECRET=true, which is off in production)."
        )
    body = json.dumps(payload).encode("utf-8")
    headers = {"Content-Type": "application/json", **sign_agent_request(secret, body, host, path)}
    if base.startswith("http://"):
        _record_insecure_call(host, path)
    return base + path, body, headers


def _record_insecure_call(host: str, path: str) -> None:
    logger.warning("Agent call to %s%s sent over plain HTTP (the host is allowed in AGENT_INSECURE_HTTP_HOSTS); "
                   "the job's credentials were not encrypted in transit.", host, path)
    try:
        from app.database import get_db_context
        from app.security import log_audit_event
        with get_db_context() as db:
            log_audit_event(db, None, "AGENT_INSECURE_HTTP_CALL", "agent", host,
                            f"Request to {path} sent over plain HTTP; credentials in it were not encrypted in transit.",
                            commit=False, actor_name="scheduler")
    except Exception as exc:
        logger.error("Could not record the unencrypted agent call: %s", exc)


def _too_large(host_url: str, limit: int) -> RuntimeError:
    return RuntimeError(
        f"The reply from remote agent {host_url} is larger than {limit} bytes and was not read further. "
        "A real agent caps the output it returns; this may not be one."
    )


def _rebuild_response(resp, content: bytes):
    """The reply with its body already read and decoded (so the length and encoding headers no longer apply)."""
    import httpx
    headers = [(k, v) for k, v in resp.headers.items() if k.lower() not in ("content-encoding", "content-length", "transfer-encoding")]
    return httpx.Response(status_code=resp.status_code, headers=headers, content=content, request=resp.request)


async def signed_agent_post(target_server: str, path: str, payload: Dict[str, Any], timeout: float = 30.0,
                            max_response_bytes: Optional[int] = None):
    """
    POSTs a signed JSON request to an approved agent and returns the httpx response. `target_server` is the
    job's target as entered (host, host:port or https://host:port); `path` is e.g. "/api/agent/execute" or
    "/api/agent/cancel". Raises RuntimeError before anything is sent when the target is not an approved agent,
    is plain http without being allowed, or has no secret; and when the reply is larger than
    max_response_bytes (the reply is read as it arrives, so an oversized one is never held in memory).
    """
    import httpx
    url, body, headers = _prepare_agent_call(target_server, path, payload)
    async with httpx.AsyncClient(timeout=float(timeout), verify=agent_tls_verify()) as client:
        if not max_response_bytes:
            return await client.post(url, content=body, headers=headers)
        async with client.stream("POST", url, content=body, headers=headers) as resp:
            chunks, total = [], 0
            async for chunk in resp.aiter_bytes():
                total += len(chunk)
                if total > max_response_bytes:
                    raise _too_large(url, max_response_bytes)
                chunks.append(chunk)
            return _rebuild_response(resp, b"".join(chunks))


def signed_agent_post_sync(target_server: str, path: str, payload: Dict[str, Any], timeout: float = 30.0,
                           max_response_bytes: Optional[int] = None):
    """As signed_agent_post, for code that is not running on the event loop (for example a Stop request)."""
    import httpx
    url, body, headers = _prepare_agent_call(target_server, path, payload)
    with httpx.Client(timeout=float(timeout), verify=agent_tls_verify()) as client:
        if not max_response_bytes:
            return client.post(url, content=body, headers=headers)
        with client.stream("POST", url, content=body, headers=headers) as resp:
            chunks, total = [], 0
            for chunk in resp.iter_bytes():
                total += len(chunk)
                if total > max_response_bytes:
                    raise _too_large(url, max_response_bytes)
                chunks.append(chunk)
            return _rebuild_response(resp, b"".join(chunks))
