"""
Access control: session tokens, roles and permissions, who a request is from, and the audit record.

The pieces this builds on live in their own modules and are re-exported here, because most of the code base
imports them from app.security:
  app/vault.py           the credential vault's encryption and master-key handling
  app/sign_in.py         password hashing and rules, server-side sessions, the sign-in lockout, one-time codes
  app/directory_auth.py  Active Directory / LDAPS sign-in and OpenID Connect ID-token checks
"""
import base64
import hashlib
import hmac
import json
import logging
import secrets
import sys
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Set, Tuple, overload

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.config import settings, normalize_origin
from app.database import get_db
from app import sign_in, directory_auth
from app.directory_auth import (  # noqa: F401  (re-exported)
    DirectoryResult, authenticate_active_directory, allowed_ad_domains, account_key,
)
from app.secret_files import DPAPI_PREFIX, IS_WINDOWS  # noqa: F401  (re-exported)
from app.sign_in import (  # noqa: F401  (re-exported)
    PBKDF2_ITERATIONS, hash_password, password_needs_rehash, verify_password, validate_new_password,
    login_throttle, LoginThrottle,
)
from app.vault import (  # noqa: F401  (re-exported)
    ENVELOPE_PREFIX, ENVELOPE_V3_PREFIX, CredentialVaultCrypto, VaultKeyError, vault_crypto,
    assert_vault_key_usable, apply_master_key_protection, credential_context, dpapi_protect_bytes,
    dpapi_unprotect_bytes, rekey_vault_records, wrap_env_master_key_with_dpapi,
)

logger = logging.getLogger("scheduler.security")


# ==============================================================================
# 1. API KEYS AND SESSION TOKENS
# ==============================================================================
def generate_api_key() -> tuple[str, str, str]:
    """Returns (raw_api_key, prefix_for_display, sha256_hash_for_db)."""
    raw_key = f"nxk_{secrets.token_urlsafe(32)}"
    prefix = raw_key[:12]
    key_hash = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()
    return raw_key, prefix, key_hash


def hash_api_key(raw_key: str) -> str:
    return hashlib.sha256(raw_key.strip().encode("utf-8")).hexdigest()


def _sign_payload(payload: dict) -> str:
    payload_b64 = base64.urlsafe_b64encode(json.dumps(payload).encode("utf-8")).decode("utf-8").rstrip("=")
    sig = hmac.new(
        settings.AUTH_SECRET_KEY.encode("utf-8"),
        payload_b64.encode("utf-8"),
        hashlib.sha512,
    ).hexdigest()
    return f"{payload_b64}.{sig}"


def create_access_token(user_id: int, username: str, role: str, expires_hours: Optional[int] = None,
                        token_version: int = 0, session_id: Optional[str] = None,
                        client_ip: Optional[str] = None) -> str:
    """
    Issues a session token. Every token belongs to a server-side session record (app/sign_in.py); one is
    created here unless the caller already made it and passes its id.
    """
    hours = expires_hours or settings.SESSION_LIFETIME_HOURS
    if session_id is None:
        session_id, _expires = sign_in.start_session(user_id, client_ip, hours)
    now = int(time.time())
    return _sign_payload({
        "sub": user_id,
        "username": username,
        "role": role,
        "alg": "HS512",
        "ver": int(token_version or 0),
        "sid": session_id,
        "iat": now,
        "exp": now + (hours * 3600),
    })


def verify_access_token(token: str) -> Optional[dict]:
    if not token or "." not in token:
        return None
    try:
        payload_b64, sig = token.split(".", 1)
        # HMAC-SHA512 only. The shorter SHA-256 signatures of early releases are no longer accepted: every
        # token is issued with SHA-512 now, and an accepted-for-ever fallback is one more thing to forge.
        if len(sig) != 128:
            return None
        # The current signing key, then any listed in AUTH_SECRET_KEY_PREVIOUS (kept for one session lifetime
        # after a key change). Tokens are always issued with the current key.
        keys = [settings.AUTH_SECRET_KEY] + [
            k.strip() for k in (getattr(settings, "AUTH_SECRET_KEY_PREVIOUS", "") or "").split(";") if len(k.strip()) >= 16
        ]
        if not any(
            secrets.compare_digest(sig, hmac.new(k.encode("utf-8"), payload_b64.encode("utf-8"), hashlib.sha512).hexdigest())
            for k in keys
        ):
            return None
        padding = "=" * (-len(payload_b64) % 4)
        payload = json.loads(base64.urlsafe_b64decode(payload_b64 + padding).decode("utf-8"))
        if payload.get("exp", 0) < int(time.time()):
            return None
        return payload
    except Exception:
        return None


# --- Live-output (WebSocket) tickets -------------------------------------------------------------------------
# A browser cannot send an Authorization header when it opens a WebSocket, and putting the session token in the
# address would leave it in proxy and server logs. The page instead asks for a ticket: signed, good for one
# connection and for half a minute, and useless for anything but opening a live-output stream.
WS_TICKET_SECONDS = 30


def create_ws_ticket(user_id: int, username: str, token_version: int, session_id: Optional[str] = None) -> str:
    return _sign_payload({
        "sub": user_id,
        "username": username,
        "ver": int(token_version or 0),
        "sid": session_id,
        "aud": "ws",
        "jti": secrets.token_urlsafe(12),
        "exp": int(time.time()) + WS_TICKET_SECONDS,
    })


def redeem_ws_ticket(ticket: str, db: Optional[Session] = None) -> Optional[dict]:
    """The ticket's contents if it is genuine, unexpired and has not been used before; otherwise None.
    "Used before" is recorded in the database, so it holds across processes and instances."""
    payload = verify_access_token(ticket)
    if not payload or payload.get("aud") != "ws" or not payload.get("jti"):
        return None
    if not sign_in.consume_one_time_value(f"ws:{payload['jti']}", WS_TICKET_SECONDS + 30, db=db):
        return None
    return payload


# ==============================================================================
# 2. ROLE-BASED ACCESS CONTROL (RBAC) MATRIX & DEPENDENCIES
# ==============================================================================
ROLE_PERMISSIONS: dict[str, Set[str]] = {
    "admin": {
        "view",
        "operate",
        "manage_jobs",
        "manage_customers",
        "manage_queues",
        "manage_holidays",
        "manage_variables",
        "use_credentials",
        "manage_credentials",
        "reveal_credentials",
        "rotate_passwords",
        "manage_users",
        "view_audit",
        "purge_run_history",
        "approve_jobs",
        "override_blackout",
    },
    "operator": {
        "view",
        "operate",
        "manage_jobs",
        "manage_customers",
        "manage_queues",
        "manage_holidays",
        "manage_variables",
        "use_credentials",
        # Starting a job by hand during a blackout window or a paused folder; needs a reason and is audited.
        "override_blackout",
    },
    # The three roles below split what "operator" combines, so that writing a job, approving it and running it
    # can be given to different people.
    # Runs, pauses and stops existing jobs; cannot change them.
    "job_runner": {
        "view",
        "operate",
    },
    # Writes and changes jobs and their supporting records; cannot run them.
    "job_author": {
        "view",
        "manage_jobs",
        "manage_customers",
        "manage_queues",
        "manage_holidays",
        "manage_variables",
        "use_credentials",
    },
    # Reviews and approves (or rejects) other people's job changes; cannot write or run jobs.
    "job_approver": {
        "view",
        "approve_jobs",
    },
    "credential_rotator": {
        "rotate_passwords",
    },
    "viewer": {
        "view",
    },
    # Read-only reviewer: can see everything a viewer can, plus the audit log, and can change nothing.
    # Lets someone other than the administrators being audited read and export the trail.
    "auditor": {
        "view",
        "view_audit",
    },
}


def role_permissions(role: str) -> Set[str]:
    """
    What a role may do right now. ROLE_PERMISSIONS is the table; one rule is applied on top of it: unless
    ADMIN_CAN_APPROVE_JOBS is on, the admin role does NOT approve job changes. An administrator manages users and
    API keys, so one who could also approve could approve their own change through a second account or key.
    Approval is then the job_approver role's alone (a person who cannot write, run or administer anything).
    """
    perms = ROLE_PERMISSIONS.get(role, set())
    if role == "admin" and not getattr(settings, "ADMIN_CAN_APPROVE_JOBS", False):
        return perms - {"approve_jobs"}
    return set(perms)


@dataclass
class Principal:
    id: Optional[int]
    username: str
    role: str
    auth_method: str  # "bearer", "api_key", "dev_default"
    auth_provider: str = "local"
    allowed_customer_ids: Optional[Set[int]] = None  # None = Unrestricted access to all Client Folders
    # The person behind this principal: a signed-in user's own id; for an API key, the user who created it
    # (None when that is not known). "A different person" checks compare this, not the display name.
    owner_user_id: Optional[int] = None
    # For an API key, its own id (also in `id`, kept there for older callers). Never a users.id.
    api_key_id: Optional[int] = None
    session_id: Optional[str] = None

    def has_permission(self, perm: str) -> bool:
        return perm in role_permissions(self.role)

    @property
    def is_customer_scoped(self) -> bool:
        return self.allowed_customer_ids is not None

    def can_access_customer(self, customer_id: Optional[int]) -> bool:
        if self.allowed_customer_ids is None:
            return True
        return customer_id is not None and customer_id in self.allowed_customer_ids


def parse_scope(raw_json: Optional[str]) -> Optional[Set[int]]:
    """
    Reads a stored Client Folder restriction. Nothing stored (or an empty list) means "all folders"; a list of
    folder ids means only those. Anything else - text that is not a list, or a list holding something that is
    not a folder id - raises ValueError, so a damaged value is never read as "all folders".
    """
    if raw_json is None or not str(raw_json).strip():
        return None
    parsed = json.loads(raw_json)
    if not isinstance(parsed, list):
        raise ValueError("a Client Folder restriction must be a list of folder ids")
    ids: Set[int] = set()
    for item in parsed:
        if isinstance(item, bool) or not str(item).strip().isdigit():
            raise ValueError(f"'{item}' is not a Client Folder id")
        ids.add(int(str(item).strip()))
    return ids or None


def _parse_scope_set(raw_json: Optional[str]) -> Optional[Set[int]]:
    """As parse_scope, but a damaged value gives access to no folder at all rather than failing the request."""
    try:
        return parse_scope(raw_json)
    except Exception as exc:
        logger.warning("Unreadable Client Folder restriction %r treated as 'no folders': %s", raw_json, exc)
        return set()


# ==============================================================================
# 3. DIRECTORY ROLE MAPPINGS
# ==============================================================================
class DirectoryMappingConflict(Exception):
    """The account matches mappings for roles that cannot be combined (neither includes the other)."""

    def __init__(self, roles: List[str]):
        super().__init__(
            "The account's directory groups map to roles that cannot be combined: " + ", ".join(sorted(roles))
            + ". No one of them includes the others, so no role was chosen. Remove the account from one of the "
              "groups, or change the mappings."
        )
        self.roles = sorted(roles)


def _auto_provision_grant() -> Optional[Tuple[str, Optional[List[int]]]]:
    """What AD_AUTO_PROVISION_DEFAULT_ROLE gives an authenticated directory account that matches no mapping:
    read-only access to named Client Folders, or nothing. It used to give any role on every folder."""
    role = settings.AD_AUTO_PROVISION_DEFAULT_ROLE
    if not role:
        return None
    try:
        raw = (settings.AD_AUTO_PROVISION_FOLDER_IDS or "").strip()
        folders = parse_scope(raw if raw.startswith("[") else json.dumps([p for p in raw.replace(";", ",").split(",") if p.strip()]))
    except Exception:
        folders = None
    if role != "viewer" or not folders:
        logger.warning(
            "AD_AUTO_PROVISION_DEFAULT_ROLE=%s is ignored: only 'viewer' is accepted, and only together with "
            "AD_AUTO_PROVISION_FOLDER_IDS naming the Client Folders such accounts may see.", role,
        )
        return None
    return "viewer", sorted(folders)


def resolve_directory_role_and_scope(
    db: Session,
    provider: str,
    canonical_username: str,
    groups: List[str],
    upn_or_email: Optional[str] = None,
    directory_id: Optional[str] = None,
) -> Optional[Tuple[str, Optional[List[int]]]]:
    """
    Matches an authenticated AD/OIDC account and its groups against the Directory Role Mappings.
    Returns (role, allowed_customer_ids_or_None_for_all), or None if no mapping matched.
    Raises DirectoryMappingConflict when the matching mappings name roles of which none includes the others.

    A user mapping matches the account's full name ("CORP\\jdoe", "jdoe@corp.example") or its directory
    identifier (SID, or issuer|subject). The bare account name ("jdoe") matches only for Active Directory and
    only while sign-in is limited to a single domain: with several domains, or with OIDC, "jdoe" could be a
    different person in each.
    """
    from app.models import DirectoryRoleMapping

    mappings = db.query(DirectoryRoleMapping).filter(
        DirectoryRoleMapping.provider == provider,
        DirectoryRoleMapping.is_active == True,  # noqa: E712
    ).all()

    user_candidates = {canonical_username.lower()}
    if directory_id:
        user_candidates.add(directory_id.lower())
    if upn_or_email:
        user_candidates.add(upn_or_email.lower())
    if provider == "active_directory" and "\\" in canonical_username:
        explicit_domains = [d for d in (settings.AD_ALLOWED_DOMAINS or "").replace(";", ",").split(",") if d.strip()]
        if len(explicit_domains) <= 1:
            user_candidates.add(canonical_username.split("\\", 1)[1].lower())

    group_candidates = {g.lower() for g in (groups or [])}
    # A bare group name ("SG-Ops") stands for DOMAIN\SG-Ops only when there is one domain; with several, or for OIDC,
    # it would match a same-named group of any other domain.
    explicit_group_domains = [d for d in (settings.AD_ALLOWED_DOMAINS or "").replace(";", ",").split(",") if d.strip()]
    # (CORP and corp.example are one domain under two names: counted by first label.)
    if provider == "active_directory" and len({d.strip().split(".")[0].lower() for d in explicit_group_domains}) <= 1:
        for g in list(group_candidates):
            if "\\" in g:
                group_candidates.add(g.split("\\", 1)[1])

    matched_rules: List[DirectoryRoleMapping] = []
    for m in mappings:
        val_low = m.match_value.strip().lower()
        if m.match_type == "user" and val_low in user_candidates:
            matched_rules.append(m)
        elif m.match_type == "group" and val_low in group_candidates:
            matched_rules.append(m)

    if not matched_rules:
        return _auto_provision_grant() if provider == "active_directory" else None

    # A rule whose folder restriction cannot be read is ignored rather than read as "all folders".
    usable: List[Tuple[DirectoryRoleMapping, Optional[Set[int]]]] = []
    for r in matched_rules:
        try:
            if r.role not in ROLE_PERMISSIONS:
                raise ValueError(f"unknown role '{r.role}'")
            usable.append((r, parse_scope(r.allowed_customer_ids)))
        except Exception as exc:
            logger.warning("Directory role mapping %s ('%s') ignored: %s", r.id, r.match_value, exc)
    if not usable:
        return None

    # The roles are not a ladder: an auditor can read the audit trail and a credential rotator cannot read
    # anything, so "the higher one" has no meaning for that pair. The role given is the matched role that
    # includes everything every other matched role allows; if there is none, no role is chosen.
    matched_roles = {r.role for r, _ in usable}
    everything = set().union(*(ROLE_PERMISSIONS[role] for role in matched_roles))
    covering = [role for role in matched_roles if ROLE_PERMISSIONS[role] >= everything]
    if not covering:
        raise DirectoryMappingConflict(sorted(matched_roles))
    best_role = sorted(covering)[0]

    # The role and the folders it applies to come from the same rules: only the rules that grant the chosen
    # role decide the folders. A lesser role's wider reach (for example "viewer on every folder") must not
    # turn "admin on one folder" into "admin on every folder".
    top = [(r, scope) for r, scope in usable if r.role == best_role]
    if any(scope is None for _, scope in top):
        return best_role, None
    merged_ids: Set[int] = set()
    for _, scope in top:
        merged_ids.update(scope or set())
    return best_role, sorted(merged_ids)


# ==============================================================================
# 4. WHO IS THIS REQUEST FROM
# ==============================================================================
def is_auth_enforced(db: Session) -> bool:
    if settings.AUTH_REQUIRED:
        return True
    from app.models import SystemState
    row = db.query(SystemState).filter(SystemState.key == "strict_auth_mode").first()
    return bool(row and row.value == "true")


def _origin_is_allow_listed(origin: str) -> bool:
    """Case-insensitive, default-port-insensitive match against CORS_ALLOWED_ORIGINS (entries may omit the scheme)."""
    allowed = settings.CORS_ALLOWED_ORIGINS
    if "*" in allowed:
        return True
    if not origin:
        return False
    norm = normalize_origin(origin)
    host_port = norm.split("://", 1)[-1]
    return any(norm == a or host_port == a for a in allowed)


def _origin_is_trusted(headers) -> bool:
    """
    True for non-browser clients (no Origin / Sec-Fetch-Site), allow-listed origins, and genuine same-origin
    browser requests.

    Modern browsers send `Sec-Fetch-Site`, which page scripts cannot forge and which stays correct even when a
    reverse proxy (IIS ARR, load balancer) rewrites the Host header, so it is trusted first. For older browsers
    we fall back to comparing Origin with Host / X-Forwarded-Host.
    """
    from urllib.parse import urlparse
    origin = (headers.get("Origin") or "").strip()
    if _origin_is_allow_listed(origin):
        return True
    fetch_site = (headers.get("Sec-Fetch-Site") or "").strip().lower()
    if fetch_site:
        return fetch_site in ("same-origin", "none")
    if not origin:
        return True
    if origin.lower() == "null":
        return False
    netloc = urlparse(origin).netloc.lower()
    hosts = {(headers.get("Host") or "").lower()}
    fwd = headers.get("X-Forwarded-Host") or ""
    # Only believed when a proxy is declared in front: from a direct client the header is whatever it typed.
    if fwd and (settings.TLS_TERMINATED_BY_PROXY or (settings.TRUSTED_PROXY_IPS or "").strip()):
        hosts.add(fwd.split(",")[0].strip().lower())
    return bool(netloc) and netloc in hosts


def _cross_origin_block_message(headers) -> str:
    origin = (headers.get("Origin") or "").strip() or "(none)"
    fetch_site = (headers.get("Sec-Fetch-Site") or "").strip() or "(not sent)"
    logger.warning(
        "Blocked cross-site request in unauthenticated mode: Origin=%s Host=%s Sec-Fetch-Site=%s allowed=%s",
        origin, headers.get("Host"), fetch_site, settings.CORS_ALLOWED_ORIGINS,
    )
    return (
        f"Cross-origin request blocked (browser Origin '{origin}', Sec-Fetch-Site '{fetch_site}'). "
        f"Sign in first, or set AUTH_REQUIRED=true, or add exactly '{normalize_origin(origin) if origin != '(none)' else origin}' "
        f"to CORS_ALLOWED_ORIGINS in .env and restart."
    )


@overload
def _as_utc(value: datetime) -> datetime: ...
@overload
def _as_utc(value: None) -> None: ...
@overload
def _as_utc(value: Optional[datetime]) -> Optional[datetime]: ...
def _as_utc(value: Optional[datetime]) -> Optional[datetime]:
    """SQLite hands timestamps back without a time zone; they are stored in UTC."""
    if value is not None and value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value


# What an account that must first choose a new password may still call.
_PASSWORD_CHANGE_PATHS = ("/api/auth/me", "/api/auth/change-password", "/api/auth/logout")
BACKGROUND_HEADER = "X-Nexus-Background"


_directory_recheck_cache: Dict[int, Tuple[float, Tuple[Any, ...]]] = {}
_directory_recheck_lock = threading.Lock()
_UNREACHABLE_RETRY_SECONDS = 60


def _live_directory_check(db: Session, user, payload: dict) -> None:
    """
    Live re-check of an Active Directory account (DIRECTORY_RECHECK_MINUTES, needs the LDAP service account):
    still present, still enabled, still mapped to a role. The answer is cached per user for the interval.
    Fails CLOSED only when the directory says the account is gone, disabled or no longer mapped. When the
    directory cannot be reached it fails OPEN: the session continues (DIRECTORY_SESSION_MAX_MINUTES still
    bounds it) and a warning, AD_RECHECK_UNREACHABLE, is audited once per retry window, because a directory
    outage must not lock every administrator out of the console.
    """
    minutes = int(getattr(settings, "DIRECTORY_RECHECK_MINUTES", 0) or 0)
    if not minutes or (user.auth_provider or "local") != "active_directory" or payload.get("aud"):
        return
    now = time.monotonic()
    with _directory_recheck_lock:
        cached = _directory_recheck_cache.get(user.id)
    if cached and cached[0] > now:
        result = cached[1]
        fresh = False
    else:
        result = directory_auth.recheck_active_directory_account(user.username, getattr(user, "directory_id", None))
        fresh = True
        ttl = _UNREACHABLE_RETRY_SECONDS if result[0] == "unreachable" else minutes * 60
        with _directory_recheck_lock:
            _directory_recheck_cache[user.id] = (now + min(ttl, minutes * 60), result)
    state, groups, detail = result[0], result[1], result[2]
    if state == "unsupported":
        return
    if state == "unreachable":
        if fresh:
            log_audit_event(db, None, "AD_RECHECK_UNREACHABLE", "user", user.username,
                            f"{detail} The session continues; it is checked again in {_UNREACHABLE_RETRY_SECONDS} seconds.")
        return
    reason = None
    if state in ("gone", "disabled"):
        reason = detail
    else:
        try:
            mapped = resolve_directory_role_and_scope(db, "active_directory", user.username, groups,
                                                      directory_id=getattr(user, "directory_id", None))
        except DirectoryMappingConflict as conflict:
            mapped, reason = None, f"The account's role mappings conflict: {conflict}"
        if reason:
            pass
        elif user.directory_provisioned and not mapped:
            reason = "The account no longer matches any Directory Role Mapping."
        elif mapped and mapped[0] != user.role:
            reason = "The account's mapped role changed."
        elif mapped and user.directory_provisioned and (json.dumps(mapped[1]) if mapped[1] else None) != user.allowed_customer_ids:
            reason = "The account's Client Folder scope changed."
    if reason:
        sign_in.end_session(db, payload.get("sid"), "directory_recheck")
        db.commit()
        if fresh:
            log_audit_event(db, None, "AD_RECHECK_SESSION_ENDED", "user", user.username, reason)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Your directory account was checked again and no longer has access. Sign in again to find out why.",
        )


def _recheck_directory_session(db: Session, user, payload: dict) -> None:
    """
    A directory (Active Directory / OIDC) account is confirmed against the directory only when it signs in. A
    session of such an account is therefore good for DIRECTORY_SESSION_MAX_MINUTES at most (0 = no limit); after
    that it is ended and the person signs in again, which repeats the directory check, the Role Mapping check
    and the disabled-account check. The idle and absolute session limits apply as before.
    """
    limit = int(getattr(settings, "DIRECTORY_SESSION_MAX_MINUTES", 0) or 0)
    if not limit or (user.auth_provider or "local") == "local" or payload.get("aud"):
        return
    from app.models import UserSession
    row = db.query(UserSession).filter(UserSession.id == str(payload.get("sid"))).first()
    created = _as_utc(row.created_at) if row is not None else None
    if created is not None and datetime.now(timezone.utc) - created > timedelta(minutes=limit):
        sign_in.end_session(db, payload.get("sid"), "directory_recheck")
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Your sign-in is older than {limit} minutes and must be confirmed with the directory again. Sign in again.",
        )



def _principal_from_session(db: Session, payload: dict, request=None) -> Principal:
    """Turns a verified session token (or live-output ticket) into the account it belongs to, as it is now."""
    from app.models import User
    user = db.query(User).filter(User.id == payload.get("sub"), User.is_active == True).first()  # noqa: E712
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User account disabled or not found.")
    # The numeric id alone is not enough: a database can hand a deleted account's id to a new one.
    if payload.get("username") != user.username:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired session token.")
    if int(payload.get("ver") or 0) != int(user.token_version or 0):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="This session has ended (signed out, or the account's password or access changed). Sign in again.",
        )
    # The session record: without a live one the token is worth nothing, however well it is signed. The
    # console's background refresh, and a live-output ticket, do not count as someone using the session.
    headers = getattr(request, "headers", None)
    background = bool(headers and str(headers.get(BACKGROUND_HEADER) or "").strip() in ("1", "true"))
    sign_in.check_session(db, payload.get("sid"), user.id,
                          counts_as_activity=not background and not payload.get("aud"))
    _recheck_directory_session(db, user, payload)
    _live_directory_check(db, user, payload)
    if user.must_change_password:
        path = getattr(getattr(request, "url", None), "path", "")
        if path not in _PASSWORD_CHANGE_PATHS:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Password change required: choose a new password before doing anything else.",
            )
    return Principal(
        id=user.id,
        username=user.username,
        role=user.role,
        auth_method="bearer",
        auth_provider=user.auth_provider or "local",
        allowed_customer_ids=_parse_scope_set(user.allowed_customer_ids),
        owner_user_id=user.id,
        session_id=payload.get("sid"),
    )


def _api_key_owner(db: Session, key_rec):
    """(owner user id or None, reason the key must be refused or None)."""
    from app.models import User
    owner = None
    if key_rec.owner_user_id is not None:
        owner = db.query(User).filter(User.id == key_rec.owner_user_id).first()
        if owner is None or not owner.is_active:
            return key_rec.owner_user_id, "The account that owns this API key has been disabled or removed."
        return owner.id, None
    # Keys made before ownership was recorded: tie them to their creator when that account still exists.
    if key_rec.created_by and not str(key_rec.created_by).startswith("apikey:"):
        owner = db.query(User).filter(User.username == key_rec.created_by).first()
    return (owner.id if owner else None), None


def get_current_principal(request: Request, db: Session = Depends(get_db)) -> Principal:
    from app.models import ApiKey, utcnow

    # 1. Check X-API-Key header (for automation / external password rotators / CI)
    api_key_header = request.headers.get("X-API-Key")
    if api_key_header:
        hashed = hash_api_key(api_key_header)
        key_rec = db.query(ApiKey).filter(ApiKey.key_hash == hashed, ApiKey.is_active == True).first()  # noqa: E712
        if not key_rec:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or revoked API key.")
        expires_at = _as_utc(key_rec.expires_at)
        if expires_at is None and settings.API_KEY_MAX_DAYS and key_rec.created_at is not None:
            # A key from before keys had to expire: it gets the longest lifetime a new key could have.
            expires_at = _as_utc(key_rec.created_at) + timedelta(days=settings.API_KEY_MAX_DAYS)
        if expires_at and expires_at < utcnow():
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="API key has expired.")
        if key_rec.role not in ROLE_PERMISSIONS:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="API key has an unknown role.")
        if key_rec.role == "admin" and not settings.API_KEY_ALLOW_ADMIN_ROLE:
            # Checked on every use, not only when the key is made, so older admin keys stop too.
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="API keys may not carry the admin role (API_KEY_ALLOW_ADMIN_ROLE is off). Issue a key with a narrower role.",
            )
        owner_id, refused = _api_key_owner(db, key_rec)
        if refused:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=refused)
        key_rec.last_used_at = utcnow()
        db.commit()
        return Principal(
            id=key_rec.id,
            username=f"apikey:{key_rec.name}",
            role=key_rec.role,
            auth_method="api_key",
            auth_provider="api_key",
            allowed_customer_ids=_parse_scope_set(key_rec.allowed_customer_ids),
            owner_user_id=owner_id,
            api_key_id=key_rec.id,
        )

    # 2. Check Authorization: Bearer <token>
    auth_header = request.headers.get("Authorization")
    if auth_header and auth_header.lower().startswith("bearer "):
        token = auth_header[7:].strip()
        payload = verify_access_token(token)
        # A live-output ticket is not a session: it opens one stream and nothing else.
        if not payload or payload.get("aud"):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired session token.")
        return _principal_from_session(db, payload, request)

    # 3. Check if strict authentication is enforced
    force_header = request.headers.get("X-Require-Auth", "").lower() in ("true", "1", "yes")
    if is_auth_enforced(db) or force_header:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required. Sign in via /api/auth/login or supply an X-API-Key header.",
        )

    # 4. Only when AUTH_REQUIRED=false was set in so many words (it is on by default): no token means the
    #    built-in development administrator. The server then listens on this machine only (app/transport.py)
    #    and other Host names are refused (app/main.py); on top of that, state-changing requests (and
    #    WebSocket handshakes) made by a browser on another site are refused here (CSRF).
    if getattr(request, "method", "WEBSOCKET") not in ("GET", "HEAD", "OPTIONS") and not _origin_is_trusted(request.headers):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=_cross_origin_block_message(request.headers),
        )
    return Principal(id=None, username="admin (unauthenticated-dev)", role="admin", auth_method="dev_default")


class _CaseInsensitiveHeaders(dict):
    def __init__(self, items=()):
        super().__init__((k.lower(), v) for k, v in items)

    def get(self, key, default=None):
        return super().get(key.lower(), default)

    def __setitem__(self, key, value):
        super().__setitem__(key.lower(), value)


class _ConnectionCredentials:
    """Minimal Request stand-in (exposes only `.headers`) so WebSocket handshakes reuse get_current_principal."""

    def __init__(self, headers: dict):
        self.headers = headers


def authenticate_websocket(websocket, db: Session) -> Principal:
    """
    Authenticates a WebSocket handshake. Browsers cannot set headers on WebSocket, so besides the usual
    Authorization / X-API-Key headers this accepts `?ticket=<one-time ticket>` from POST /api/auth/ws-ticket.
    Session tokens and API keys are not accepted in the address, where proxies and servers log them.
    Honors strict-auth mode exactly like REST (dev fallback only when auth is not enforced).
    Raises HTTPException (401) on failure.
    """
    headers = _CaseInsensitiveHeaders(websocket.headers.items())
    qp = websocket.query_params
    if qp.get("token") or qp.get("api_key"):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session tokens and API keys are not accepted in the address. Use a ticket from "
                   "POST /api/auth/ws-ticket, or send the Authorization / X-API-Key header.",
        )
    if qp.get("ticket"):
        payload = redeem_ws_ticket(qp.get("ticket"), db)
        if not payload:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid, expired or already used ticket.")
        return _principal_from_session(db, payload, None)
    return get_current_principal(_ConnectionCredentials(headers), db)  # type: ignore[arg-type]


def recheck_principal(db: Session, principal: Principal) -> bool:
    """
    For long-lived streams (live output over WebSocket or SSE): is the account behind this principal still
    allowed in? False once the account is disabled, its sessions were ended, or its API key was revoked.
    """
    from app.models import ApiKey, User, UserSession
    try:
        if principal.auth_method == "bearer":
            user = db.query(User).filter(User.id == principal.id, User.is_active == True).first()  # noqa: E712
            if not user or user.username != principal.username:
                return False
            if principal.session_id:
                row = db.query(UserSession).filter(UserSession.id == principal.session_id).first()
                return bool(row and row.ended_at is None and _as_utc(row.expires_at) > datetime.now(timezone.utc))
            return True
        if principal.auth_method == "api_key":
            key = db.query(ApiKey).filter(ApiKey.id == principal.api_key_id, ApiKey.is_active == True).first()  # noqa: E712
            if not key or _api_key_owner(db, key)[1] is not None:
                return False
            expires_at = _as_utc(key.expires_at)
            if expires_at is None and settings.API_KEY_MAX_DAYS and key.created_at is not None:
                expires_at = _as_utc(key.created_at) + timedelta(days=settings.API_KEY_MAX_DAYS)
            return not (expires_at and expires_at < datetime.now(timezone.utc))
        return not is_auth_enforced(db)
    except Exception:
        return False


# Refused requests are written to the audit trail, but one account hammering one door writes one row per
# ten minutes, not one per request.
_denied_reported: Dict[Tuple[str, str, str], float] = {}
_denied_lock = threading.Lock()
_DENIED_REPEAT_SECONDS = 600.0


def _audit_denied(principal: Principal, permission: str, request, reason: str, db: Optional[Session] = None) -> None:
    try:
        path = getattr(getattr(request, "url", None), "path", "") or ""
        key = (principal.username, permission, path)
        now = time.monotonic()
        with _denied_lock:
            last = _denied_reported.get(key)
            if last is not None and now - last < _DENIED_REPEAT_SECONDS:
                return
            if len(_denied_reported) > 5000:
                _denied_reported.clear()
            _denied_reported[key] = now
        detail = f"{getattr(request, 'method', '')} {path}: {reason} (repeats within 10 minutes are not listed)"
        if db is not None:
            # The request's own session: nothing else is pending on it this early, and it is the database
            # this request is really using.
            log_audit_event(db, principal, "ACCESS_DENIED", "permission", permission, detail)
        else:
            from app.database import get_db_context
            with get_db_context() as audit_db:
                log_audit_event(audit_db, principal, "ACCESS_DENIED", "permission", permission, detail, commit=False)
    except Exception as exc:
        logger.error("Could not record a refused request: %s", exc)
        try:
            if db is not None:
                db.rollback()
        except Exception:
            pass


def require_permission(permission: str):
    def _dependency(request: Request, principal: Principal = Depends(get_current_principal),
                    db: Session = Depends(get_db)) -> Principal:
        if not principal.has_permission(permission):
            _audit_denied(principal, permission, request, f"role '{principal.role}' lacks the permission", db)
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Access denied: role '{principal.role}' lacks required permission '{permission}'.",
            )
        return principal
    return _dependency


def require_global_permission(permission: str):
    """Like require_permission, but also refuses principals restricted to specific Client Folders.
    Used for items shared by every client (queues, holiday calendars, global variables): a client-scoped user
    may use them in their jobs but not change them."""
    base = require_permission(permission)

    def _dependency(request: Request, principal: Principal = Depends(base), db: Session = Depends(get_db)) -> Principal:
        if principal.is_customer_scoped:
            _audit_denied(principal, permission, request, "the account is limited to specific Client Folders", db)
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Access denied: this item is shared by all clients. Users limited to specific Client Folders can use it but not change it.",
            )
        return principal
    return _dependency


# ==============================================================================
# 5. THE AUDIT RECORD
# ==============================================================================
def _clip(value: Optional[str], length: int) -> Optional[str]:
    """Audit columns have fixed lengths. PostgreSQL refuses a longer value outright, which used to lose the
    audit row for a change that had already been saved; the end of an over-long value is dropped instead."""
    if value is None:
        return None
    text = str(value)
    return text if len(text) <= length else text[: length - 1] + "…"


def log_audit_event(
    db: Session,
    principal: Optional[Principal],
    action: str,
    target_type: str,
    target_name: Optional[str] = None,
    details: Optional[str] = None,
    ip_address: Optional[str] = None,
    *,
    commit: bool = True,
    before: Optional[dict] = None,
    after: Optional[dict] = None,
    actor_name: Optional[str] = None,
) -> None:
    """
    Records an audit event.

    commit=False adds the row to the caller's transaction instead of committing on its own: call it before the
    caller's own db.commit(), so the change and its audit record are saved together or not at all.
    before/after are the old and new values of what changed; the differences are stored with the event (large
    or possibly secret fields as a hash only).
    The client address comes from the current request when ip_address is not given.
    actor_name names who acted when there is no signed-in principal (a background part of the server).
    """
    from app import audit
    from app.models import AuditLog

    if before is not None or after is not None:
        changes = audit.describe_changes(before, after)
        if changes:
            details = ((details + " | ") if details else "") + "changes=" + json.dumps(changes, ensure_ascii=False, default=str)
    actor = principal.username if principal else (actor_name or "system")
    is_user = bool(principal and principal.auth_method == "bearer")
    entry = AuditLog(
        timestamp=datetime.now(timezone.utc),
        actor=_clip(actor, 120),
        actor_role=_clip(principal.role if principal else "system", 40),
        # A users.id only for a signed-in user. An API key's id is a different number space and goes in its
        # own column, so a join on actor_id can never name the wrong person.
        actor_id=principal.id if (is_user and principal is not None) else None,
        actor_key_id=getattr(principal, "api_key_id", None) if principal else None,
        auth_method=principal.auth_method if principal else None,
        action=_clip(action, 80),
        target_type=_clip(target_type, 50),
        target_name=_clip(target_name, 200),
        details=details,
        ip_address=_clip(ip_address or audit.request_client_ip.get(), 64),
    )
    db.add(entry)
    audit.mark_audit_pending(db)
    if commit:
        db.commit()
    try:
        from app.notifications import queue_security_alert
        queue_security_alert(action, target_name, details, actor)
    except Exception as exc:  # an alert that cannot be queued must never fail the audited action
        logger.debug("Security alert for %s not queued: %s", action, exc)


if __name__ == "__main__":
    if "--wrap-env-key" in sys.argv:
        print(wrap_env_master_key_with_dpapi())
