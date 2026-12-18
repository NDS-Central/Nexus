"""
Transport security (code review findings F106, F26, F37).

Two things live here:

1. The listener plan. The console carries passwords, session tokens and revealed vault secrets, so it is only
   offered to other machines over HTTPS. Without a certificate, and without a declared HTTPS proxy in front, the
   server listens on this machine only (127.0.0.1) and says why, unless ALLOW_INSECURE_HTTP=true is set.

2. The remote-agent protocol. Agent targets must be https:// (certificate verified) unless
   AGENT_ALLOW_INSECURE_HTTP=true. Each agent can have its own secret (AGENT_SECRETS), and requests are signed
   (HMAC over a timestamp, a one-time value and the body) so the secret itself is never sent.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Dict, Mapping, Optional, Tuple
from urllib.parse import urlsplit

from app.config import INSECURE_PLACEHOLDERS, settings

LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
NOTICE_ENV = "NEXUS_TRANSPORT_NOTICE"
AGENT_SIGNATURE_WINDOW_SECONDS = 300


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


def plan_listener(project_root: str) -> ListenPlan:
    host = (settings.HOST or "127.0.0.1").strip()
    cert = _abs(settings.SSL_CERTFILE, project_root) if settings.SSL_CERTFILE else None
    key = _abs(settings.SSL_KEYFILE, project_root) if settings.SSL_KEYFILE else None
    cert_configured = bool(cert or key)
    cert_usable = bool(cert and key and os.path.exists(cert) and os.path.exists(key))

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
        return ListenPlan(
            host, "http", None, None, "error" if broken else "ok",
            broken + "TLS_TERMINATED_BY_PROXY=true: an HTTPS proxy in front is expected to be the only thing that can "
                     "reach this port. Make sure the firewall enforces that.",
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
    """True when browsers reach the console over HTTPS, whether this process or a declared proxy terminates TLS."""
    return scope_scheme == "https" or bool(settings.TLS_TERMINATED_BY_PROXY)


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


def agent_secret_for(host: str) -> str:
    """The secret for one agent: its own entry in AGENT_SECRETS, otherwise the shared AGENT_SHARED_SECRET."""
    per_agent = parse_agent_secrets(settings.AGENT_SECRETS)
    return per_agent.get((host or "").strip().lower()) or settings.AGENT_SHARED_SECRET


def normalize_agent_url(target_server: str) -> Tuple[str, str]:
    """
    (base URL, host) for a remote-agent target. A target with no scheme is https. Plain http is refused unless
    AGENT_ALLOW_INSECURE_HTTP=true, because the request carries the job's decrypted credentials.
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
    if scheme == "http" and not settings.AGENT_ALLOW_INSECURE_HTTP:
        raise RuntimeError(
            f"Remote agent target '{target_server}' uses plain HTTP, which would send the job's credentials "
            "unencrypted. Use an https:// address for the agent (enable HTTPS on it), or, for a lab only, set "
            "AGENT_ALLOW_INSECURE_HTTP=true."
        )
    return raw, host


def agent_tls_verify():
    """What httpx should verify the agent's certificate against: a private CA bundle if configured, else the system store."""
    bundle = (settings.AGENT_CA_BUNDLE or "").strip()
    return bundle if bundle else True


def sign_agent_request(secret: str, body: bytes) -> Dict[str, str]:
    timestamp = str(int(time.time()))
    nonce = secrets.token_hex(16)
    return {
        "X-Agent-Timestamp": timestamp,
        "X-Agent-Nonce": nonce,
        "X-Agent-Signature": _signature(secret, timestamp, nonce, body),
    }


def _signature(secret: str, timestamp: str, nonce: str, body: bytes) -> str:
    material = f"{timestamp}.{nonce}.".encode("utf-8") + (body or b"")
    return hmac.new(secret.encode("utf-8"), material, hashlib.sha256).hexdigest()


_seen_nonces: Dict[str, float] = {}
_nonce_lock = threading.Lock()


def verify_agent_request(secret: str, headers: Mapping[str, str], body: bytes) -> Tuple[bool, str]:
    """
    Checks a request on the agent side. Accepts a signed request (preferred) or, for a primary that has not been
    upgraded yet, the older X-Agent-Secret header. Returns (ok, how_or_why_not).
    """
    if not secret:
        return False, "agent secret not configured"
    signature = headers.get("x-agent-signature") or headers.get("X-Agent-Signature") or ""
    if signature:
        timestamp = headers.get("x-agent-timestamp") or headers.get("X-Agent-Timestamp") or ""
        nonce = headers.get("x-agent-nonce") or headers.get("X-Agent-Nonce") or ""
        if not timestamp.isdigit() or not nonce:
            return False, "signed request is missing its timestamp or one-time value"
        now = time.time()
        if abs(now - int(timestamp)) > AGENT_SIGNATURE_WINDOW_SECONDS:
            return False, "signed request is too old or too new (check both servers' clocks)"
        if not hmac.compare_digest(signature, _signature(secret, timestamp, nonce, body)):
            return False, "signature does not match"
        with _nonce_lock:
            for old in [n for n, exp in _seen_nonces.items() if exp < now]:
                del _seen_nonces[old]
            if nonce in _seen_nonces:
                return False, "request was already used (replay)"
            _seen_nonces[nonce] = now + 2 * AGENT_SIGNATURE_WINDOW_SECONDS
        return True, "signed"
    legacy = headers.get("x-agent-secret") or headers.get("X-Agent-Secret") or ""
    if legacy and hmac.compare_digest(legacy, secret):
        return True, "legacy-header"
    return False, "missing or wrong credentials"
