import csv
import io
import json
import logging
import secrets
import time
from datetime import datetime, timedelta
from typing import List, Optional
from urllib.parse import urlencode
from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse, Response, StreamingResponse
from pydantic import BaseModel, Field
import httpx
from sqlalchemy import func
from sqlalchemy.orm import Session

from app import audit, sign_in
from app.config import settings
from app.database import get_db
from app.executor import run_script
from app.models import User, ApiKey, AuditLog, SystemState, DirectoryRoleMapping, utcnow
from app.schemas import (
    LoginRequest, LoginResponse, UserCreate, UserUpdate, UserResponse,
    DirectoryRoleMappingCreate, DirectoryRoleMappingResponse,
    ApiKeyCreate, ApiKeyCreatedResponse, ApiKeyResponse, AuditLogResponse,
    RemoteAgentExecuteRequest, PasswordChangeRequest
)
from app.security import (
    Principal, ROLE_PERMISSIONS, role_permissions, get_current_principal, require_permission, require_global_permission,
    validate_new_password, create_ws_ticket, _as_utc,
    hash_password, password_needs_rehash, verify_password, create_access_token, generate_api_key,
    is_auth_enforced, log_audit_event, vault_crypto, credential_context, wrap_env_master_key_with_dpapi,
    authenticate_active_directory, resolve_directory_role_and_scope, IS_WINDOWS, login_throttle,
    DirectoryMappingConflict,
)

router = APIRouter(prefix="/api/auth", tags=["RBAC & Access Control"])
agent_router = APIRouter(prefix="/api/agent", tags=["Remote Execution Worker Agent"])
logger = logging.getLogger("nexus.agent")

OIDC_STATE_COOKIE = "nexus_oidc_state"
OIDC_TICKET_COOKIE = "nexus_oidc_ticket"
OIDC_NONCE_COOKIE = "nexus_oidc_nonce"
OIDC_VERIFIER_COOKIE = "nexus_oidc_verifier"

# One answer for every way a directory sign-in can fail: wrong password, unknown account, an account that
# authenticated but has no access here, a disabled account. Telling them apart told a caller which Windows
# passwords were right. The reason is in the audit trail.
DIRECTORY_SIGN_IN_FAILED = (
    "Sign-in failed. The user name or password is wrong, or this account has no access to NexusOrchestrator. "
    "If you believe you should have access, ask an administrator (the reason is recorded in the audit trail)."
)


def _client_ip(request: Optional[Request]) -> Optional[str]:
    return request.client.host if (request is not None and request.client) else None


def _directory_refusal() -> HTTPException:
    return HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=DIRECTORY_SIGN_IN_FAILED)


def _is_full_admin(u: User) -> bool:
    """An active administrator who is not limited to particular Client Folders."""
    return bool(u.is_active) and u.role == "admin" and not (u.allowed_customer_ids or "").strip()


def _other_full_admins(db: Session, u: User) -> List[User]:
    return [
        x for x in db.query(User).filter(User.role == "admin", User.is_active == True, User.id != u.id).all()  # noqa: E712
        if _is_full_admin(x)
    ]


def _refuse_if_last_admin(db: Session, u: User, what: str) -> None:
    """Someone must always be able to manage users: the last active, unrestricted administrator cannot be
    removed, disabled, demoted or limited to some Client Folders."""
    if not _other_full_admins(db, u):
        db.rollback()
        raise HTTPException(
            status_code=400,
            detail=f"'{u.username}' is the last active administrator with access to everything, so it cannot be "
                   f"{what}. Make another account a full administrator first.",
        )


def _end_sessions(user: User, db: Optional[Session] = None, reason: str = "access_changed") -> None:
    """Every session token already issued to this account stops working."""
    user.token_version = int(user.token_version or 0) + 1
    if db is not None and user.id is not None:
        sign_in.end_all_sessions(db, user.id, reason)


def _set_aside_pending_requests(db: Session, requester_id: Optional[int], auth_method: str, reason: str) -> int:
    """
    A change request filed by an account or key that has since lost its access is set aside in the same
    transaction, so it cannot sit there and be approved weeks later in the name of someone who no longer has
    the authority. (Approval re-checks the requester anyway; this makes it visible at once.)
    """
    try:
        from app import job_versions
        return int(job_versions.supersede_requests_of(db, requester_id, auth_method, reason) or 0)
    except Exception as exc:
        logger.error("Could not set aside the pending change requests of %s #%s: %s", auth_method, requester_id, exc)
        return 0


def _revoke_owned_api_keys(db: Session, user: User, by: str) -> int:
    """An API key acts for the person who made it; it stops when that person's account does."""
    count = 0
    for key in db.query(ApiKey).filter(ApiKey.is_active == True).all():  # noqa: E712
        owned = key.owner_user_id == user.id or (key.owner_user_id is None and key.created_by == user.username)
        if owned:
            key.is_active = False
            key.revoked_at = utcnow()
            key.revoked_by = by[:120]
            _set_aside_pending_requests(db, key.id, "api_key", "the API key that filed it was revoked with its owner's account")
            count += 1
    return count


def _revoke_unmapped_directory_user(db: Session, user: User, provider_label: str, client_ip: Optional[str]) -> None:
    """
    A directory account whose role came from a Directory Role Mapping, and that no mapping matches any more
    (the person left the mapped group, or the mapping was removed), must lose access: without this, the role
    stored at an earlier sign-in would be reused for ever. The account is disabled, which also ends its live
    sessions, and the event is audited. An administrator can re-enable it deliberately.
    The one exception is the last full administrator, which is refused this sign-in but left enabled, so a
    directory change cannot leave the console with nobody able to manage it.
    """
    old_role = user.role
    if _is_full_admin(user) and not _other_full_admins(db, user):
        log_audit_event(
            db, None, f"{provider_label}_LOGIN_DENIED_MAPPING_REMOVED", "user", user.username,
            f"No active {provider_label} Role Mapping matches this account any more (role '{old_role}'). It is the "
            "last full administrator, so it was refused this sign-in but NOT disabled.", client_ip,
        )
        raise _directory_refusal()
    user.is_active = False
    _end_sessions(user, db, "mapping_removed")
    _revoke_owned_api_keys(db, user, f"{provider_label} mapping removed")
    log_audit_event(
        db, None, f"{provider_label}_LOGIN_DENIED_MAPPING_REMOVED", "user", user.username,
        f"No active {provider_label} Role Mapping matches this account any more; it previously held role "
        f"'{old_role}' through a mapping. Account disabled.",
        client_ip, commit=False,
    )
    db.commit()
    raise _directory_refusal()


def _find_directory_user(db: Session, provider: str, *names: str):
    """
    Exact (case-insensitive) username match restricted to accounts of the SAME sign-in provider.
    An AD or OIDC identity must never resolve to a local account (or to the other directory's account) that
    merely shares its name, and LIKE wildcards (% _) in a directory name must not match other users.
    """
    for name in names:
        if not name:
            continue
        user = db.query(User).filter(
            func.lower(User.username) == name.lower(),
            User.auth_provider == provider,
        ).first()
        if user:
            return user
    return None


def _find_ad_user(db: Session, canonical: str, directory_id: Optional[str]):
    """
    The console account of an authenticated AD identity. Looked up by the directory's own identifier (SID)
    first, then by name. A name is matched in every spelling of its domain ("CORP\\jdoe", "CORP.LOCAL\\jdoe",
    "jdoe"), so an account an administrator disabled is found, and stays refused, however the domain was typed
    at sign-in; it used to be missed, and a fresh active account was created beside it.
    """
    if directory_id:
        by_id = db.query(User).filter(User.auth_provider == "active_directory", User.directory_id == directory_id).first()
        if by_id:
            return by_id

    def same_account(u: User) -> bool:
        # A row already tied to a different directory identifier is a different account that shares the name.
        return not (directory_id and u.directory_id and u.directory_id != directory_id)

    exact = _find_directory_user(db, "active_directory", canonical)
    if exact and same_account(exact):
        return exact
    short = canonical.split("\\", 1)[1].lower() if "\\" in canonical else canonical.lower()
    candidates = [
        u for u in db.query(User).filter(User.auth_provider == "active_directory").all()
        if same_account(u) and (u.username.lower() == short or u.username.lower().endswith("\\" + short))
    ]
    if not candidates:
        return None
    # A disabled (or removed) row wins, so that spelling the domain differently never gets round it.
    candidates.sort(key=lambda u: (bool(u.is_active), u.id))
    return candidates[0]


def _assert_username_free(db: Session, username: str, provider_label: str) -> None:
    """Refuses to auto-create a directory user whose name is already taken by an account of another sign-in type."""
    clash = db.query(User).filter(func.lower(User.username) == username.lower()).first()
    if clash:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                f"{provider_label} identity '{username}' authenticated, but that username already belongs to a "
                f"'{clash.auth_provider or 'local'}' account. Ask an admin to rename or remove one of them."
            ),
        )


_backfill_checked = False


def _backfill_directory_provisioned(db: Session) -> None:
    """
    One-time step after an upgrade. Accounts that Active Directory sign-in created by itself before the
    'directory_provisioned' flag existed were left looking like accounts an administrator had created by hand,
    so they kept their role after leaving the mapped group. Such rows carry the password placeholder only
    auto-provisioning wrote ('external_ad$...'); they are marked as mapping-managed once, and the fact that it
    was done is recorded so an account an administrator later chooses to keep is not marked again.
    """
    global _backfill_checked
    if _backfill_checked:
        return
    _backfill_checked = True
    try:
        if db.query(SystemState).filter(SystemState.key == "directory_provisioned_backfill").first():
            return
        changed = db.query(User).filter(
            User.auth_provider == "active_directory", User.directory_provisioned == False,  # noqa: E712
            User.password_hash.like("external\\_ad$%", escape="\\"),
        ).update({"directory_provisioned": True}, synchronize_session=False)
        db.add(SystemState(key="directory_provisioned_backfill", value=str(changed)))
        if changed:
            log_audit_event(
                db, None, "DIRECTORY_ACCOUNTS_MARKED_MAPPING_MANAGED", "user", None,
                f"{changed} Active Directory account(s) created by sign-in before mapping management existed are "
                "now tied to their Directory Role Mapping; they lose access when no mapping matches.", commit=False,
            )
        db.commit()
    except Exception as exc:
        db.rollback()
        logger.error("Directory account catch-up failed: %s", exc)


def _disable_if_dormant(db: Session, user: User, client_ip: Optional[str]) -> bool:
    """True (and the account is disabled) when it has gone unused for longer than DORMANT_ACCOUNT_DAYS."""
    days = settings.DORMANT_ACCOUNT_DAYS
    if not days:
        return False
    last = _as_utc(user.last_login_at) or _as_utc(user.created_at)
    if last is None or utcnow() - last <= timedelta(days=days):
        return False
    if _is_full_admin(user) and not _other_full_admins(db, user):
        return False
    user.is_active = False
    _end_sessions(user, db, "dormant")
    _revoke_owned_api_keys(db, user, "dormant account")
    log_audit_event(
        db, None, "ACCOUNT_DISABLED_DORMANT", "user", user.username,
        f"Not used for more than {days} days (last sign-in {last.date().isoformat()}); disabled at this sign-in attempt.",
        client_ip, commit=False,
    )
    db.commit()
    return True


def _finish_sign_in(db: Session, user: User, client_ip: Optional[str], action: str, detail: str) -> LoginResponse:
    """Records the sign-in, starts the session and builds the reply. The session and its audit row commit together."""
    user.last_login_at = utcnow()
    session_id, _expires = sign_in.start_session(user.id, client_ip, db=db)
    scope_list = user.get_allowed_customer_ids_list()
    log_audit_event(
        db,
        Principal(user.id, user.username, user.role, "bearer", user.auth_provider or "local",
                  set(scope_list) if scope_list else None, owner_user_id=user.id, session_id=session_id),
        action, "user", user.username, detail, client_ip, commit=False,
    )
    db.commit()
    db.refresh(user)
    token = create_access_token(user.id, user.username, user.role, token_version=user.token_version, session_id=session_id)
    return LoginResponse(
        access_token=token,
        username=user.username,
        full_name=user.full_name,
        role=user.role,
        auth_provider=user.auth_provider or "local",
        allowed_customer_ids=scope_list,
        permissions=sorted(list(role_permissions(user.role))),
        must_change_password=bool(user.must_change_password),
    )


def _directory_sign_in_enabled() -> bool:
    return bool(settings.AD_AUTH_ENABLED or (settings.OIDC_ENABLED and settings.OIDC_ISSUER_URL and settings.OIDC_CLIENT_ID))


def _break_glass_accounts() -> set:
    return {a.strip().lower() for a in (settings.BREAK_GLASS_ACCOUNTS or "").replace(";", ",").split(",") if a.strip()}


@router.post("/login", response_model=LoginResponse)
def login(req: LoginRequest, request: Request, db: Session = Depends(get_db)):
    uname_raw = req.username.strip()
    provider = (req.auth_provider or "local").lower().strip()
    # "DOMAIN\name" means the directory, but only where directory sign-in is switched on. Where it is off a
    # name with a backslash is just a local name that does not exist: Windows is never asked about it.
    if "\\" in uname_raw and provider == "local" and settings.AD_AUTH_ENABLED:
        provider = "active_directory"

    client_ip = _client_ip(request)
    _backfill_directory_provisioned(db)

    wait = login_throttle.retry_after(client_ip, uname_raw, db)
    if wait:
        if login_throttle.first_report(client_ip, uname_raw, db):
            log_audit_event(
                db, None, "LOGIN_THROTTLED", "user", uname_raw,
                f"Too many failed sign-ins; locked for {wait}s (further attempts during this lockout are not listed)",
                client_ip,
            )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Too many failed sign-in attempts. Try again in {wait} seconds.",
            headers={"Retry-After": str(wait)},
        )

    if provider == "active_directory":
        if not settings.AD_AUTH_ENABLED:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Active Directory authentication is disabled in .env.")

        result = authenticate_active_directory(uname_raw, req.password, explicit_domain=req.domain)
        ok, canonical_uname, display_name, ad_groups, ad_detail = result[:5]
        directory_id = getattr(result, "directory_id", None)
        if not ok:
            if getattr(result, "lookup_failed", False):
                # The password was right; what failed is reading the account's groups. Nothing is counted
                # against the account and nothing is disabled: with no groups a mapped account would look
                # as if it had left its group, and used to be disabled for a slow directory server.
                log_audit_event(db, None, "AD_LOGIN_LOOKUP_FAILED", "user", canonical_uname or uname_raw, ad_detail, client_ip)
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="Sign-in could not be completed because the directory did not answer in full. Try again shortly.",
                )
            login_throttle.record_failure(client_ip, uname_raw, db)
            log_audit_event(db, None, "AD_LOGIN_FAILED", "user", uname_raw, ad_detail, client_ip)
            raise _directory_refusal()

        login_throttle.reset(client_ip, uname_raw, db)
        user = _find_ad_user(db, canonical_uname, directory_id)

        try:
            mapped = resolve_directory_role_and_scope(db, "active_directory", canonical_uname, ad_groups,
                                                      directory_id=directory_id)
        except DirectoryMappingConflict as conflict:
            log_audit_event(db, None, "AD_LOGIN_DENIED_MAPPING_CONFLICT", "user", canonical_uname, str(conflict), client_ip)
            raise _directory_refusal()
        if not user and not mapped:
            log_audit_event(
                db, None, "AD_LOGIN_DENIED_UNMAPPED", "user", canonical_uname,
                f"AD credentials valid (groups={ad_groups}), but no AD Role Mapping or user record authorizes access.",
                client_ip,
            )
            raise _directory_refusal()

        if user and not user.is_active:
            log_audit_event(db, None, "AD_LOGIN_DENIED_DISABLED", "user", user.username,
                            f"Sign-in attempt on a disabled account (signed in as '{canonical_uname}').", client_ip)
            raise _directory_refusal()

        if user and not mapped and user.directory_provisioned:
            _revoke_unmapped_directory_user(db, user, "AD", client_ip)

        if not user:
            _assert_username_free(db, canonical_uname, "AD")
            mapped_role, mapped_scope = mapped  # type: ignore[misc]
            user = User(
                username=canonical_uname,
                full_name=display_name,
                password_hash=f"external_ad${secrets.token_hex(16)}",
                role=mapped_role,
                auth_provider="active_directory",
                allowed_customer_ids=json.dumps(mapped_scope) if mapped_scope else None,
                is_active=True,
                directory_provisioned=True,
                directory_id=directory_id,
            )
            db.add(user)
            db.flush()
        else:
            if _disable_if_dormant(db, user, client_ip):
                raise _directory_refusal()
            if mapped:
                mapped_role, mapped_scope = mapped
                new_scope = json.dumps(mapped_scope) if mapped_scope else None
                if user.role != mapped_role or user.allowed_customer_ids != new_scope:
                    # The directory now says something different: sessions issued under the old role end.
                    _end_sessions(user, db, "directory_role_changed")
                user.role = mapped_role
                user.allowed_customer_ids = new_scope
                user.directory_provisioned = True
                if display_name and not user.full_name:
                    user.full_name = display_name
            if directory_id and not user.directory_id:
                user.directory_id = directory_id

        scope_list = user.get_allowed_customer_ids_list()
        return _finish_sign_in(
            db, user, client_ip, "AD_SSO_LOGIN_SUCCESS",
            f"Active Directory sign-in (role='{user.role}', scoped_folders={scope_list or 'ALL'})",
        )

    # Local account sign-in
    restricted = settings.LOCAL_SIGN_IN == "break_glass" and _directory_sign_in_enabled()
    if restricted and uname_raw.lower() not in _break_glass_accounts():
        # Decided before the password is looked at, so the answer says nothing about the password.
        sign_in.burn_password_check(req.password)
        log_audit_event(db, None, "LOGIN_DENIED_LOCAL_SIGN_IN_OFF", "user", uname_raw,
                        "Local password sign-in is limited to the emergency (break-glass) accounts.", client_ip)
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Local password sign-in is limited to emergency accounts on this server. Use your directory sign-in.",
        )

    user = db.query(User).filter(User.username == uname_raw).first()
    eligible = bool(user and user.is_active and (user.auth_provider or "local") == "local")
    if eligible:
        password_ok = verify_password(req.password, user.password_hash)
    else:
        # Same work as for a real account, so the time the answer takes does not say which names exist.
        sign_in.burn_password_check(req.password)
        password_ok = False
    if not password_ok:
        login_throttle.record_failure(client_ip, uname_raw, db)
        log_audit_event(
            db, None, "LOGIN_FAILED", "user", uname_raw,
            "Invalid credentials, external SSO account, or inactive user",
            client_ip,
        )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid username or password.")

    if user.totp_enabled and user.totp_secret:
        try:
            secret = vault_crypto.decrypt_secret(user.totp_secret, f"user:{user.id}:totp")
        except ValueError:
            secret = None
        step = sign_in.totp_verify(secret, req.totp_code, user.totp_last_step) if secret else None
        if step is None:
            if (req.totp_code or "").strip():
                login_throttle.record_failure(client_ip, uname_raw, db)
                log_audit_event(db, None, "LOGIN_FAILED", "user", uname_raw, "Password correct; one-time code wrong or already used", client_ip)
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="A one-time code from your authenticator app is required." if not (req.totp_code or "").strip()
                else "The one-time code is not correct. Wait for a new code and try again.",
                headers={"X-Nexus-TOTP": "required"},
            )
        user.totp_last_step = step

    login_throttle.reset(client_ip, uname_raw, db)
    if _disable_if_dormant(db, user, client_ip):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid username or password.")

    if password_needs_rehash(user.password_hash):
        user.password_hash = hash_password(req.password)
    if req.password.strip().lower() in sign_in.KNOWN_DEFAULT_PASSWORDS:
        # A password that was published with an earlier release: it signs in once more, to be replaced.
        user.must_change_password = True
    elif sign_in.password_is_too_old(user):
        user.must_change_password = True

    scope_list = user.get_allowed_customer_ids_list()
    if restricted:
        log_audit_event(db, None, "BREAK_GLASS_SIGN_IN", "user", user.username,
                        "Emergency local account used while directory sign-in is the normal way in.", client_ip, commit=False)
    return _finish_sign_in(
        db, user, client_ip, "LOGIN_SUCCESS",
        f"Signed in with role '{user.role}'" + (f" (folders={scope_list})" if scope_list else ""),
    )


@router.post("/logout", status_code=204)
def logout(
    everywhere: bool = Query(False, description="true = end every session of this account, not only this one"),
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
):
    """Signs this session out on the server: its token stops working at once, instead of staying usable until
    it expires. Other devices signed in to the same account stay signed in unless everywhere=true."""
    if principal.auth_method == "bearer" and principal.id is not None:
        user = db.query(User).filter(User.id == principal.id).first()
        if user:
            if everywhere:
                _end_sessions(user, db, "signed_out_everywhere")
            else:
                sign_in.end_session(db, principal.session_id, "signed_out")
            log_audit_event(db, principal, "LOGOUT", "user", user.username,
                            "Signed out; every session of the account ended" if everywhere else "Signed out; this session ended",
                            commit=False)
            db.commit()
    return None


def _guard_secret_attempts(request: Request, user: User, db: Session) -> None:
    """Guessing the current password or a one-time code with a stolen session is limited like sign-in is (separate counters)."""
    wait = login_throttle.retry_after(_client_ip(request), "pw:" + user.username, db)
    if wait:
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                            detail=f"Too many failed attempts. Try again in {wait} seconds.", headers={"Retry-After": str(wait)})


@router.post("/change-password")
def change_own_password(
    body: PasswordChangeRequest,
    request: Request,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
):
    """Lets a signed-in local account choose a new password. Other sessions of the account end; this one
    continues with the new token that is returned."""
    user = db.query(User).filter(User.id == principal.id).first() if principal.auth_method == "bearer" else None
    if not user or (user.auth_provider or "local") != "local":
        raise HTTPException(
            status_code=400,
            detail="Only a signed-in local account has a password here. Directory accounts change theirs in the directory.",
        )
    _guard_secret_attempts(request, user, db)
    if not verify_password(body.current_password, user.password_hash):
        login_throttle.record_failure(_client_ip(request), "pw:" + user.username, db)
        log_audit_event(db, principal, "PASSWORD_CHANGE_FAILED", "user", user.username, "Current password was wrong")
        raise HTTPException(status_code=403, detail="The current password is not correct.")
    login_throttle.reset(_client_ip(request), "pw:" + user.username, db)
    if body.new_password == body.current_password:
        raise HTTPException(status_code=400, detail="The new password must differ from the current one.")
    try:
        validate_new_password(body.new_password, user.username, user=user)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    sign_in.set_user_password(user, body.new_password)
    user.must_change_password = False
    _end_sessions(user, db, "password_changed")
    session_id, _expires = sign_in.start_session(user.id, _client_ip(request), db=db)
    log_audit_event(db, principal, "PASSWORD_CHANGED", "user", user.username, "Changed own password", commit=False)
    db.commit()
    db.refresh(user)
    return {
        "access_token": create_access_token(user.id, user.username, user.role, token_version=user.token_version,
                                            session_id=session_id),
        "token_type": "bearer",
    }


@router.post("/ws-ticket")
def issue_ws_ticket(
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
):
    """A one-time, 30-second ticket the page uses to open a live-output stream, so the session token never
    appears in an address."""
    user = db.query(User).filter(User.id == principal.id).first() if principal.auth_method == "bearer" else None
    if not user:
        raise HTTPException(status_code=400, detail="Tickets are for signed-in sessions. API clients send the X-API-Key header.")
    return {"ticket": create_ws_ticket(user.id, user.username, user.token_version, principal.session_id)}


@router.get("/me")
def get_me(
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
):
    perms = sorted(list(role_permissions(principal.role)))
    me = db.query(User).filter(User.id == principal.id).first() if principal.auth_method == "bearer" else None
    return {
        "must_change_password": bool(me and me.must_change_password),
        "password_min_length": settings.PASSWORD_MIN_LENGTH,
        "idle_timeout_minutes": settings.SESSION_IDLE_TIMEOUT_MINUTES,
        "totp_enabled": bool(me and me.totp_enabled),
        "api_key_default_days": settings.API_KEY_DEFAULT_DAYS,
        "api_key_max_days": settings.API_KEY_MAX_DAYS,
        "api_key_allow_admin_role": settings.API_KEY_ALLOW_ADMIN_ROLE,
        "username": principal.username,
        "role": principal.role,
        "auth_method": principal.auth_method,
        "auth_provider": principal.auth_provider,
        "allowed_customer_ids": sorted(list(principal.allowed_customer_ids)) if principal.allowed_customer_ids is not None else [],
        "is_customer_scoped": principal.is_customer_scoped,
        "permissions": perms,
        "strict_auth_mode": is_auth_enforced(db),
        "auth_required_by_config": settings.AUTH_REQUIRED,
        "ad_auth_enabled": settings.AD_AUTH_ENABLED,
        "ad_default_domain": settings.AD_DEFAULT_DOMAIN,
        "oidc_enabled": bool(settings.OIDC_ENABLED and settings.OIDC_ISSUER_URL and settings.OIDC_CLIENT_ID),
        "local_sign_in": settings.LOCAL_SIGN_IN,
        "encryption_cipher": "AES-256-GCM (Envelope DEK + HKDF-SHA512)",
        "key_protection": vault_crypto.key_protection_mode,
        "is_windows": IS_WINDOWS,
    }


# ----------------------------------------------------------------------------------------------------------
# One-time codes (TOTP) for local accounts
# ----------------------------------------------------------------------------------------------------------
class TotpCode(BaseModel):
    code: str = Field(..., min_length=6, max_length=16)


class TotpDisable(BaseModel):
    current_password: str = Field(..., max_length=1024)


def _own_local_user(db: Session, principal: Principal) -> User:
    user = db.query(User).filter(User.id == principal.id).first() if principal.auth_method == "bearer" else None
    if not user or (user.auth_provider or "local") != "local":
        raise HTTPException(
            status_code=400,
            detail="One-time codes are for signed-in local accounts. Directory accounts get theirs from the directory.",
        )
    return user


@router.post("/totp/setup")
def totp_setup(principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    """Step 1 of switching on one-time codes: returns a new secret to add to an authenticator app. Nothing
    changes for sign-in until the first code from the app is confirmed with /totp/enable."""
    user = _own_local_user(db, principal)
    if user.totp_enabled:
        raise HTTPException(status_code=409, detail="One-time codes are already on for this account. Switch them off first to set up again.")
    secret = sign_in.totp_new_secret()
    user.totp_secret = vault_crypto.encrypt_secret(secret, f"user:{user.id}:totp")
    user.totp_last_step = None
    db.commit()
    return {"secret": secret, "otpauth_uri": sign_in.totp_uri(secret, user.username)}


@router.post("/totp/enable")
def totp_enable(body: TotpCode, request: Request, principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    user = _own_local_user(db, principal)
    if user.totp_enabled:
        raise HTTPException(status_code=409, detail="One-time codes are already on for this account.")
    if not user.totp_secret:
        raise HTTPException(status_code=400, detail="Start with /api/auth/totp/setup.")
    secret = vault_crypto.decrypt_secret(user.totp_secret, f"user:{user.id}:totp")
    _guard_secret_attempts(request, user, db)
    step = sign_in.totp_verify(secret or "", body.code)
    if step is None:
        login_throttle.record_failure(_client_ip(request), "pw:" + user.username, db)
        raise HTTPException(status_code=400, detail="That code is not correct. Check the time on your phone and try the next code.")
    user.totp_enabled = True
    user.totp_last_step = step
    log_audit_event(db, principal, "TOTP_ENABLED", "user", user.username, "One-time codes switched on for sign-in", commit=False)
    db.commit()
    return {"totp_enabled": True}


@router.post("/totp/disable")
def totp_disable(body: TotpDisable, request: Request, principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    user = _own_local_user(db, principal)
    _guard_secret_attempts(request, user, db)
    if not verify_password(body.current_password, user.password_hash):
        login_throttle.record_failure(_client_ip(request), "pw:" + user.username, db)
        log_audit_event(db, principal, "TOTP_DISABLE_FAILED", "user", user.username, "Current password was wrong")
        raise HTTPException(status_code=403, detail="The current password is not correct.")
    user.totp_enabled, user.totp_secret, user.totp_last_step = False, None, None
    log_audit_event(db, principal, "TOTP_DISABLED", "user", user.username, "One-time codes switched off by the account holder", commit=False)
    db.commit()
    return {"totp_enabled": False}


@router.post("/dpapi-wrap-key")
def protect_env_key_with_dpapi(
    request: Request,
    principal: Principal = Depends(require_global_permission("manage_users")),
    db: Session = Depends(get_db),
):
    """Wraps a plaintext ENCRYPTION_MASTER_KEY in .env on Windows Server using Machine-Bound Windows DPAPI."""
    try:
        message = wrap_env_master_key_with_dpapi()
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    log_audit_event(
        db, principal, "MASTER_KEY_DPAPI_WRAPPED", "system", "encryption_master_key",
        message, _client_ip(request),
    )
    return {"status": "ok", "message": message, "key_protection": vault_crypto.key_protection_mode}


@router.post("/strict-mode")
def set_strict_auth_mode(
    enabled: bool = Body(..., embed=True),
    request: Request = None,
    principal: Principal = Depends(require_global_permission("manage_users")),
    db: Session = Depends(get_db),
):
    """
    Switches sign-in enforcement ON for a server started with AUTH_REQUIRED=false. It cannot be switched off
    from here: whether people must sign in is decided by the server's configuration (AUTH_REQUIRED), not by a
    button that anyone who reaches an unprotected console could press.
    """
    row = db.query(SystemState).filter(SystemState.key == "strict_auth_mode").first()
    was = bool(row and row.value == "true")
    if not enabled:
        log_audit_event(
            db, principal, "STRICT_AUTH_CHANGE_REFUSED", "system", "strict_auth_mode",
            "An attempt to switch sign-in enforcement off from the console was refused", _client_ip(request),
        )
        raise HTTPException(
            status_code=400,
            detail="Sign-in enforcement cannot be switched off from the console. It is off only on a server whose "
                   "configuration says AUTH_REQUIRED=false, and such a server listens on its own machine only.",
        )
    if not row:
        db.add(SystemState(key="strict_auth_mode", value="true"))
    else:
        row.value = "true"
    log_audit_event(
        db, principal, "STRICT_AUTH_CHANGED", "system", "strict_auth_mode",
        "Sign-in enforcement switched on", _client_ip(request),
        commit=False, before={"strict_auth_mode": was}, after={"strict_auth_mode": True},
    )
    db.commit()
    return {"strict_auth_mode": is_auth_enforced(db)}


# ----------------------------------------------------------------------------------------------------------
# Users
# ----------------------------------------------------------------------------------------------------------
_USER_AUDIT_FIELDS = ("role", "is_active", "allowed_customer_ids", "auth_provider", "full_name",
                      "must_change_password", "directory_provisioned", "totp_enabled")


def _user_audit_view(u: User) -> dict:
    return {field: getattr(u, field) for field in _USER_AUDIT_FIELDS}


def _live_user(db: Session, user_id: int) -> User:
    u = db.query(User).filter(User.id == user_id, User.deleted_at.is_(None)).first()
    if not u:
        raise HTTPException(status_code=404, detail="User not found.")
    return u


@router.get("/users", response_model=List[UserResponse])
def list_users(
    include_removed: bool = Query(False, description="Also list accounts that were removed (kept for the record)"),
    principal: Principal = Depends(require_global_permission("manage_users")),
    db: Session = Depends(get_db),
):
    q = db.query(User)
    if not include_removed:
        q = q.filter(User.deleted_at.is_(None))
    return [UserResponse.model_validate(u) for u in q.order_by(User.id.asc()).all()]


@router.post("/users", response_model=UserResponse, status_code=201)
def create_user(
    u_in: UserCreate,
    request: Request,
    principal: Principal = Depends(require_global_permission("manage_users")),
    db: Session = Depends(get_db),
):
    uname = u_in.username.strip()
    existing = db.query(User).filter(func.lower(User.username) == uname.lower()).first()
    if existing:
        raise HTTPException(
            status_code=400,
            detail=f"Username '{uname}' already exists"
                   + (" (as a removed account, kept for the record). Choose another name." if existing.deleted_at else "."),
        )

    provider = (u_in.auth_provider or "local").lower().strip()
    if provider == "local":
        try:
            validate_new_password(u_in.password, uname)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=f"Local users need a password. {exc}")
        pw_hash = hash_password(u_in.password or "")    # validate_new_password above already refused an empty one
    else:
        pw_hash = f"external_{provider}${secrets.token_hex(16)}"

    u = User(
        username=uname,
        full_name=u_in.full_name,
        password_hash=pw_hash,
        role=u_in.role,
        auth_provider=provider,
        allowed_customer_ids=u_in.allowed_customer_ids,
        is_active=u_in.is_active,
        # The administrator knows this first password, so the person replaces it at first sign-in.
        must_change_password=(provider == "local" and u_in.must_change_password is not False),
        password_changed_at=utcnow() if provider == "local" else None,
    )
    db.add(u)
    db.flush()
    log_audit_event(
        db, principal, "USER_CREATED", "user", u.username,
        f"Created {provider} user with role '{u.role}' (scope={u.allowed_customer_ids or 'ALL'})",
        _client_ip(request), commit=False, before={}, after=_user_audit_view(u),
    )
    db.commit()
    db.refresh(u)
    return UserResponse.model_validate(u)


@router.put("/users/{user_id}", response_model=UserResponse)
def update_user(
    user_id: int,
    u_in: UserUpdate,
    principal: Principal = Depends(require_global_permission("manage_users")),
    db: Session = Depends(get_db),
):
    u = _live_user(db, user_id)

    updates = u_in.model_dump(exclude_unset=True)
    for required in ("role", "auth_provider", "is_active"):
        if required in updates and updates[required] is None:
            updates.pop(required)
    force_change = updates.pop("must_change_password", None)
    was_full_admin = _is_full_admin(u)
    before = _user_audit_view(u)
    access_before = (u.role, u.is_active, u.allowed_customer_ids, u.auth_provider)
    password_reset = False
    if "password" in updates:
        pw = updates.pop("password")
        if pw:
            if (updates.get("auth_provider") or u.auth_provider or "local") != "local":
                raise HTTPException(status_code=400, detail="Only local accounts have a password here.")
            try:
                validate_new_password(pw, u.username, user=u)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc))
            sign_in.set_user_password(u, pw)
            # Someone else now knows this password, so the account holder must replace it.
            u.must_change_password = principal.id != u.id or principal.auth_method != "bearer"
            password_reset = True
    if force_change is not None and (u.auth_provider or "local") == "local":
        u.must_change_password = bool(force_change)

    if updates.get("auth_provider") not in (None, "local"):
        u.must_change_password = False   # a directory account has no local password to change
    # Re-enabling a directory account that was disabled is an administrator's explicit decision to keep it, so
    # it stops being tied to a mapping until a mapping matches it again at sign-in.
    kept_by_admin = bool(updates.get("is_active")) and not u.is_active and u.directory_provisioned
    for k, v in updates.items():
        setattr(u, k, v)
    if kept_by_admin:
        u.directory_provisioned = False
    if was_full_admin and not _is_full_admin(u):
        _refuse_if_last_admin(db, u, "changed in this way")
    after = _user_audit_view(u)
    # A changed password, role, folder restriction or status takes effect now, not when old sessions expire.
    if password_reset or (u.role, u.is_active, u.allowed_customer_ids, u.auth_provider) != access_before:
        _end_sessions(u, db, "access_changed")
    if (u.role, u.is_active, u.allowed_customer_ids) != access_before[:3]:
        _set_aside_pending_requests(db, u.id, "bearer", "the account that filed it was disabled or had its role or folders changed")
    keys_revoked = _revoke_owned_api_keys(db, u, principal.username) if (access_before[1] and not u.is_active) else 0

    log_audit_event(
        db, principal, "USER_UPDATED", "user", u.username,
        f"Role={u.role}, Active={u.is_active}"
        + (" (password reset; must be changed at next sign-in)" if password_reset else "")
        + (" (re-enabled by an administrator; no longer tied to a directory mapping)" if kept_by_admin else "")
        + (f" ({keys_revoked} API key(s) owned by this account revoked)" if keys_revoked else ""),
        None, commit=False, before=before, after=after,
    )
    if before["role"] != "admin" and u.role == "admin":
        log_audit_event(db, principal, "USER_ROLE_RAISED", "user", u.username,
                        f"Made an administrator (was '{before['role']}')", None, commit=False)
    db.commit()
    db.refresh(u)
    return UserResponse.model_validate(u)


@router.post("/users/{user_id}/totp-reset", status_code=204)
def reset_user_totp(
    user_id: int,
    principal: Principal = Depends(require_global_permission("manage_users")),
    db: Session = Depends(get_db),
):
    """For someone who lost their authenticator: switches one-time codes off for the account and makes it
    choose a new password at the next sign-in."""
    u = _live_user(db, user_id)
    u.totp_enabled, u.totp_secret, u.totp_last_step = False, None, None
    if (u.auth_provider or "local") == "local":
        u.must_change_password = True
    _end_sessions(u, db, "totp_reset")
    log_audit_event(db, principal, "TOTP_RESET", "user", u.username, "One-time codes switched off by an administrator", commit=False)
    db.commit()
    return None


@router.delete("/users/{user_id}", status_code=204)
def delete_user(
    user_id: int,
    principal: Principal = Depends(require_global_permission("manage_users")),
    db: Session = Depends(get_db),
):
    """
    Removes an account. The row is kept, disabled and marked as removed: audit and version records name
    people by account, so the account that the name and id belonged to must stay knowable, and neither can be
    handed to someone else.
    """
    u = _live_user(db, user_id)
    if principal.auth_method == "bearer" and principal.id == u.id:
        raise HTTPException(status_code=400, detail="You cannot delete the account you are signed in with.")
    if _is_full_admin(u):
        _refuse_if_last_admin(db, u, "deleted")
    before = _user_audit_view(u)
    u.is_active = False
    u.deleted_at = utcnow()
    u.deleted_by = principal.username[:120]
    u.totp_enabled, u.totp_secret = False, None
    _end_sessions(u, db, "account_removed")
    _set_aside_pending_requests(db, u.id, "bearer", "the account that filed it was removed")
    keys_revoked = _revoke_owned_api_keys(db, u, principal.username)
    log_audit_event(
        db, principal, "USER_DELETED", "user", u.username,
        f"Account removed (kept for the record). It held role '{before['role']}', scope={before['allowed_customer_ids'] or 'ALL'}, "
        f"provider={before['auth_provider']}." + (f" {keys_revoked} API key(s) it owned were revoked." if keys_revoked else ""),
        None, commit=False, before=before, after=_user_audit_view(u),
    )
    db.commit()
    return None


@router.get("/access-review")
def access_review(
    export: Optional[str] = Query(None, alias="format", description="'csv' downloads the review as a file"),
    principal: Principal = Depends(require_global_permission("view_audit")),
    db: Session = Depends(get_db),
):
    """
    Everything a periodic access review needs in one place: every account (removed ones included) with its
    role, Client Folder scope, sign-in type, status and last sign-in, and every API key with its owner, role,
    expiry and last use.
    """
    rows = []
    owners = {}
    for u in db.query(User).order_by(User.id.asc()).all():
        owners[u.id] = u.username
        rows.append({
            "kind": "user", "name": u.username, "full_name": u.full_name or "", "role": u.role,
            "scope": u.allowed_customer_ids or "ALL", "sign_in": u.auth_provider or "local",
            "status": "removed" if u.deleted_at else ("active" if u.is_active else "disabled"),
            "one_time_codes": bool(u.totp_enabled), "mapping_managed": bool(u.directory_provisioned),
            "created": u.created_at, "last_used": u.last_login_at, "expires": None, "owner": "",
        })
    for k in db.query(ApiKey).order_by(ApiKey.id.asc()).all():
        rows.append({
            "kind": "api_key", "name": k.name, "full_name": "", "role": k.role,
            "scope": k.allowed_customer_ids or "ALL", "sign_in": "api_key",
            "status": "active" if k.is_active else "revoked", "one_time_codes": False, "mapping_managed": False,
            "created": k.created_at, "last_used": k.last_used_at, "expires": k.expires_at,
            "owner": owners.get(k.owner_user_id) or (k.created_by or ""),
        })
    for r in rows:
        for field in ("created", "last_used", "expires"):
            r[field] = r[field].isoformat() if r[field] else None
    log_audit_event(db, principal, "ACCESS_REVIEW_EXPORTED", "user", None,
                    f"{len(rows)} account and API key row(s), format={'csv' if export else 'json'}")
    if export is None:
        return rows
    if export.lower() != "csv":
        raise HTTPException(status_code=400, detail="format must be 'csv'.")
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=list(rows[0].keys()) if rows else ["kind"])
    writer.writeheader()
    for r in rows:
        writer.writerow({k: audit._csv_cell(v) if hasattr(audit, "_csv_cell") else v for k, v in r.items()})
    return Response(content=buf.getvalue(), media_type="text/csv",
                    headers={"Content-Disposition": 'attachment; filename="nexus_access_review.csv"'})


# ----------------------------------------------------------------------------------------------------------
# API keys
# ----------------------------------------------------------------------------------------------------------
@router.get("/api-keys", response_model=List[ApiKeyResponse])
def list_api_keys(
    principal: Principal = Depends(require_global_permission("manage_users")),
    db: Session = Depends(get_db),
):
    keys = db.query(ApiKey).order_by(ApiKey.id.desc()).all()
    return [ApiKeyResponse.model_validate(k) for k in keys]


def _api_key_audit_view(rec: ApiKey) -> dict:
    return {
        "role": rec.role, "allowed_customer_ids": rec.allowed_customer_ids, "is_active": rec.is_active,
        "expires_at": rec.expires_at.isoformat() if rec.expires_at else None, "owner_user_id": rec.owner_user_id,
    }


@router.post("/api-keys", response_model=ApiKeyCreatedResponse, status_code=201)
def create_api_key_endpoint(
    k_in: ApiKeyCreate,
    principal: Principal = Depends(require_global_permission("manage_users")),
    db: Session = Depends(get_db),
):
    existing = db.query(ApiKey).filter(ApiKey.name == k_in.name.strip()).first()
    if existing:
        raise HTTPException(
            status_code=400,
            detail=f"API Key name '{k_in.name}' already exists"
                   + (" (as a revoked key, kept for the record). Choose another name." if not existing.is_active else "."),
        )
    _check_api_key_role(k_in.role)

    raw_key, prefix, k_hash = generate_api_key()
    rec = ApiKey(
        name=k_in.name.strip(),
        key_prefix=prefix,
        key_hash=k_hash,
        role=k_in.role,
        allowed_customer_ids=k_in.allowed_customer_ids,
        is_active=True,
        expires_at=_api_key_expiry(k_in.expires_in_days),
        created_by=principal.username,
        # The key acts for the person who makes it (for a key made with another key: that key's owner).
        owner_user_id=principal.owner_user_id,
    )
    db.add(rec)
    log_audit_event(
        db, principal, "API_KEY_CREATED", "api_key", rec.name,
        f"Role='{rec.role}', scope={rec.allowed_customer_ids or 'ALL'}, "
        f"expires={rec.expires_at.isoformat() if rec.expires_at else 'never'}",
        None, commit=False, before={}, after=_api_key_audit_view(rec),
    )
    db.commit()
    db.refresh(rec)
    return _created_key_response(rec, raw_key)


def _created_key_response(rec: ApiKey, raw_key: str) -> ApiKeyCreatedResponse:
    return ApiKeyCreatedResponse(
        id=rec.id,
        name=rec.name,
        key_prefix=rec.key_prefix,
        raw_api_key=raw_key,
        role=rec.role,
        allowed_customer_ids=rec.allowed_customer_ids,
        created_at=rec.created_at,
        expires_at=rec.expires_at,
    )


def _check_api_key_role(role: str) -> None:
    if role == "admin" and not settings.API_KEY_ALLOW_ADMIN_ROLE:
        raise HTTPException(
            status_code=400,
            detail="API keys cannot carry the admin role: a key is a long-lived secret held by a program. Give it "
                   "the narrowest role that does the job, or set API_KEY_ALLOW_ADMIN_ROLE=true in .env to allow it.",
        )


def _api_key_expiry(days: Optional[int]) -> Optional[datetime]:
    """When a new or rotated key stops working. None (never) is possible only when API_KEY_MAX_DAYS=0."""
    limit = settings.API_KEY_MAX_DAYS
    if days is None:
        days = settings.API_KEY_DEFAULT_DAYS if not limit else min(settings.API_KEY_DEFAULT_DAYS, limit)
    if days == 0:
        if limit:
            raise HTTPException(
                status_code=400,
                detail=f"API keys must expire (at most {limit} days). Set API_KEY_MAX_DAYS=0 in .env to allow keys that never expire.",
            )
        return None
    if limit and days > limit:
        raise HTTPException(status_code=400, detail=f"API keys can last at most {limit} days (API_KEY_MAX_DAYS).")
    return utcnow() + timedelta(days=days)


@router.post("/api-keys/{key_id}/rotate", response_model=ApiKeyCreatedResponse)
def rotate_api_key(
    key_id: int,
    expires_in_days: Optional[int] = Body(None, embed=True, ge=0, le=3650),
    principal: Principal = Depends(require_global_permission("manage_users")),
    db: Session = Depends(get_db),
):
    """Replaces a key's secret and restarts its lifetime. The old secret stops working at once; the name, role
    and Client Folder restriction stay, so whatever uses the key only needs the new value."""
    rec = db.query(ApiKey).filter(ApiKey.id == key_id).first()
    if not rec:
        raise HTTPException(status_code=404, detail="API Key not found.")
    if not rec.is_active:
        raise HTTPException(status_code=400, detail="A revoked API key cannot be rotated. Create a new key.")
    _check_api_key_role(rec.role)
    before = _api_key_audit_view(rec)
    raw_key, prefix, k_hash = generate_api_key()
    rec.key_prefix, rec.key_hash = prefix, k_hash
    rec.expires_at = _api_key_expiry(expires_in_days)
    # Whoever holds the new secret is whoever rotated it.
    if principal.owner_user_id is not None:
        rec.owner_user_id = principal.owner_user_id
    log_audit_event(
        db, principal, "API_KEY_ROTATED", "api_key", rec.name,
        f"New secret issued; expires={rec.expires_at.isoformat() if rec.expires_at else 'never'}", None,
        commit=False, before=before, after=_api_key_audit_view(rec),
    )
    db.commit()
    db.refresh(rec)
    return _created_key_response(rec, raw_key)


@router.delete("/api-keys/{key_id}", status_code=204)
def revoke_api_key(
    key_id: int,
    principal: Principal = Depends(require_global_permission("manage_users")),
    db: Session = Depends(get_db),
):
    rec = db.query(ApiKey).filter(ApiKey.id == key_id).first()
    if not rec:
        raise HTTPException(status_code=404, detail="API Key not found.")
    if rec.is_active:
        # Kept, not deleted: the record of who held the key and when it ended stays with the audit trail.
        before = _api_key_audit_view(rec)
        rec.is_active = False
        rec.revoked_at = utcnow()
        rec.revoked_by = principal.username
        _set_aside_pending_requests(db, rec.id, "api_key", "the API key that filed it was revoked")
        log_audit_event(db, principal, "API_KEY_REVOKED", "api_key", rec.name, f"Role='{rec.role}'", None,
                        commit=False, before=before, after=_api_key_audit_view(rec))
        db.commit()
    return None


# ----------------------------------------------------------------------------------------------------------
# Directory sign-in: mappings and OpenID Connect
# ----------------------------------------------------------------------------------------------------------
@router.get("/sso/config")
def get_sso_config():
    """Public SSO capability discovery for login modal (never exposes secrets)."""
    return {
        "ad_auth_enabled": settings.AD_AUTH_ENABLED,
        "ad_default_domain": settings.AD_DEFAULT_DOMAIN,
        "oidc_enabled": bool(settings.OIDC_ENABLED and settings.OIDC_ISSUER_URL and settings.OIDC_CLIENT_ID),
        "oidc_login_url": "/api/auth/oidc/login" if (settings.OIDC_ENABLED and settings.OIDC_ISSUER_URL and settings.OIDC_CLIENT_ID) else None,
    }


@router.get("/sso/mappings", response_model=List[DirectoryRoleMappingResponse])
def list_sso_mappings(
    principal: Principal = Depends(require_global_permission("manage_users")),
    db: Session = Depends(get_db),
):
    rows = db.query(DirectoryRoleMapping).order_by(DirectoryRoleMapping.id.asc()).all()
    return [DirectoryRoleMappingResponse.model_validate(r) for r in rows]


def _mapping_audit_view(rec: DirectoryRoleMapping) -> dict:
    return {"provider": rec.provider, "match_type": rec.match_type, "match_value": rec.match_value, "role": rec.role,
            "allowed_customer_ids": rec.allowed_customer_ids, "is_active": rec.is_active}


def _end_directory_sessions(db: Session, provider: str) -> int:
    """
    After a mapping changes, the accounts whose access came through mappings of that directory are signed out,
    so the change takes effect at their next sign-in (where the mappings are read again) and not only when
    their current session happens to expire.
    """
    count = 0
    for u in db.query(User).filter(User.auth_provider == provider, User.directory_provisioned == True,  # noqa: E712
                                   User.is_active == True).all():  # noqa: E712
        _end_sessions(u, db, "mapping_changed")
        count += 1
    return count


@router.post("/sso/mappings", response_model=DirectoryRoleMappingResponse, status_code=201)
def create_sso_mapping(
    m_in: DirectoryRoleMappingCreate,
    request: Request,
    principal: Principal = Depends(require_global_permission("manage_users")),
    db: Session = Depends(get_db),
):
    provider = m_in.provider.lower().strip()
    if provider not in ("active_directory", "oidc"):
        raise HTTPException(status_code=400, detail="provider must be 'active_directory' or 'oidc'.")
    rec = DirectoryRoleMapping(
        provider=provider,
        match_type=m_in.match_type.lower().strip(),
        match_value=m_in.match_value.strip(),
        role=m_in.role.lower().strip(),
        allowed_customer_ids=m_in.allowed_customer_ids,
        description=m_in.description,
        is_active=m_in.is_active,
    )
    db.add(rec)
    db.flush()
    signed_out = _end_directory_sessions(db, provider)
    log_audit_event(
        db, principal, "SSO_MAPPING_CREATED", "sso_mapping", rec.match_value,
        f"Provider={rec.provider}, Type={rec.match_type}, Role={rec.role}, Scope={rec.allowed_customer_ids or 'ALL'}"
        + (f"; {signed_out} mapping-managed account(s) signed out to pick up the change" if signed_out else ""),
        _client_ip(request), commit=False, before={}, after=_mapping_audit_view(rec),
    )
    db.commit()
    db.refresh(rec)
    return DirectoryRoleMappingResponse.model_validate(rec)


@router.delete("/sso/mappings/{mapping_id}", status_code=204)
def delete_sso_mapping(
    mapping_id: int,
    principal: Principal = Depends(require_global_permission("manage_users")),
    db: Session = Depends(get_db),
):
    rec = db.query(DirectoryRoleMapping).filter(DirectoryRoleMapping.id == mapping_id).first()
    if not rec:
        raise HTTPException(status_code=404, detail="Directory role mapping not found.")
    before = _mapping_audit_view(rec)
    provider = rec.provider
    db.delete(rec)
    db.flush()
    signed_out = _end_directory_sessions(db, provider)
    log_audit_event(
        db, principal, "SSO_MAPPING_DELETED", "sso_mapping", before["match_value"],
        f"Removed mapping to role '{before['role']}'"
        + (f"; {signed_out} mapping-managed account(s) signed out. Each is re-checked against the remaining "
           "mappings at its next sign-in and disabled if none matches." if signed_out else ""),
        None, commit=False, before=before, after={},
    )
    db.commit()
    return None


async def _oidc_discovery(client: httpx.AsyncClient) -> dict:
    issuer = settings.OIDC_ISSUER_URL.rstrip("/")
    disc = (await client.get(f"{issuer}/.well-known/openid-configuration")).json()
    # The document must describe the provider that was configured, not one it redirects or points to.
    if str(disc.get("issuer") or "").rstrip("/") != issuer:
        raise HTTPException(
            status_code=502,
            detail="The OIDC provider's discovery document names a different issuer than OIDC_ISSUER_URL. Sign-in was not started.",
        )
    return disc


def _oidc_cookie(resp, name: str, value: str, secure: bool) -> None:
    resp.set_cookie(name, value, max_age=600, httponly=True, samesite="lax", secure=secure, path="/api/auth/oidc")


@router.get("/oidc/login")
async def oidc_login_redirect(request: Request):
    """Initiates OpenID Connect (Entra ID / Okta) authorization code redirect."""
    if not (settings.OIDC_ENABLED and settings.OIDC_ISSUER_URL and settings.OIDC_CLIENT_ID):
        raise HTTPException(status_code=400, detail="OIDC SSO is not enabled in .env.")
    from app.directory_auth import new_pkce_pair
    async with httpx.AsyncClient(timeout=10.0) as client:
        disc = await _oidc_discovery(client)
    auth_endpoint = disc["authorization_endpoint"]
    redirect_uri = settings.OIDC_REDIRECT_URI or str(request.url_for("oidc_callback"))
    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(24)
    verifier, challenge = new_pkce_pair()
    params = {
        "client_id": settings.OIDC_CLIENT_ID,
        "response_type": "code",
        "scope": "openid profile email",
        "redirect_uri": redirect_uri,
        "state": state,
        # The ID token must carry this value back, which ties it to this sign-in attempt.
        "nonce": nonce,
        # The code can only be exchanged by whoever holds the verifier (this browser's cookie).
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }
    resp = RedirectResponse(f"{auth_endpoint}?{urlencode(params)}")
    # Bind this sign-in attempt to this browser: the callback only accepts a code whose state matches the cookie.
    secure = redirect_uri.lower().startswith("https://")
    _oidc_cookie(resp, OIDC_STATE_COOKIE, state, secure)
    _oidc_cookie(resp, OIDC_NONCE_COOKIE, nonce, secure)
    _oidc_cookie(resp, OIDC_VERIFIER_COOKIE, verifier, secure)
    return resp


def _oidc_refuse(db: Session, request: Request, status_code: int, public: str, reason: str, who: Optional[str] = None):
    log_audit_event(db, None, "OIDC_LOGIN_FAILED", "user", who, reason, _client_ip(request))
    return HTTPException(status_code=status_code, detail=public)


@router.get("/oidc/callback", name="oidc_callback")
async def oidc_callback(request: Request, code: str = "", state: str = "", error: str = "", db: Session = Depends(get_db)):
    """Completes OIDC code exchange, resolves role/folder mappings, and signs the user into the console."""
    if not (settings.OIDC_ENABLED and settings.OIDC_ISSUER_URL and settings.OIDC_CLIENT_ID):
        raise HTTPException(status_code=400, detail="OIDC SSO is not enabled.")
    from app.directory_auth import verify_id_token
    client_ip = _client_ip(request)
    _backfill_directory_provisioned(db)
    if error or not code:
        # The provider sent the person back with an error (for example they declined: ?error=access_denied).
        raise _oidc_refuse(db, request, 400, "OIDC sign-in was not completed. Start the sign-in again.",
                           f"The identity provider returned an error instead of a code: {error[:80] or 'no code'}")
    # Reject a callback this browser did not start (login CSRF: an attacker's code signing the victim in as them).
    expected_state = request.cookies.get(OIDC_STATE_COOKIE, "")
    nonce = request.cookies.get(OIDC_NONCE_COOKIE, "")
    verifier = request.cookies.get(OIDC_VERIFIER_COOKIE, "")
    if not state or not expected_state or not secrets.compare_digest(state, expected_state) or not nonce or not verifier:
        raise _oidc_refuse(
            db, request, 400,
            "OIDC sign-in could not be verified (state mismatch or expired). Start the sign-in again.",
            "Callback without a matching state / one-time value: not started by this browser, or expired.",
        )
    redirect_uri = settings.OIDC_REDIRECT_URI or str(request.url_for("oidc_callback"))
    try:
        return await _oidc_exchange_and_sign_in(code, request, db, client_ip, nonce, verifier, redirect_uri)
    except httpx.HTTPError as exc:
        raise _oidc_refuse(db, request, 502, "The identity provider could not be reached. Try again shortly.",
                           f"Identity provider request failed: {type(exc).__name__}")


async def _oidc_exchange_and_sign_in(code, request, db, client_ip, nonce, verifier, redirect_uri):
    from app.directory_auth import verify_id_token
    async with httpx.AsyncClient(timeout=12.0) as client:
        disc = await _oidc_discovery(client)
        tok_resp = await client.post(
            disc["token_endpoint"],
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": redirect_uri,
                "client_id": settings.OIDC_CLIENT_ID,
                "client_secret": settings.OIDC_CLIENT_SECRET,
                "code_verifier": verifier,
            },
        )
        if tok_resp.status_code >= 300:
            raise _oidc_refuse(db, request, 401, "OIDC sign-in failed at the identity provider. Start the sign-in again.",
                               f"Token exchange failed: HTTP {tok_resp.status_code} {tok_resp.text[:200]}")
        try:
            tok_data = tok_resp.json()
            jwks = (await client.get(disc["jwks_uri"])).json()
            claims = verify_id_token(str(tok_data.get("id_token") or ""), jwks, str(disc["issuer"]),
                                     settings.OIDC_CLIENT_ID, nonce)
        except (ValueError, KeyError) as exc:
            raise _oidc_refuse(db, request, 401, "OIDC sign-in could not be verified. Start the sign-in again.",
                               f"ID token rejected: {exc}")
        userinfo = {}
        if disc.get("userinfo_endpoint") and tok_data.get("access_token"):
            try:
                info = (await client.get(disc["userinfo_endpoint"],
                                         headers={"Authorization": f"Bearer {tok_data['access_token']}"})).json()
                # Only believed when it is about the same subject as the signed ID token.
                if isinstance(info, dict) and str(info.get("sub") or "") == str(claims["sub"]):
                    userinfo = info
            except Exception:
                userinfo = {}

    # Identity is issuer + subject from the signed ID token: neither changes when someone is renamed or an
    # address is reused. The name is for display and for finding accounts created before this was recorded.
    directory_id = f"{str(claims['iss']).rstrip('/')}|{claims['sub']}"

    def claim(name: str):
        return claims.get(name) if claims.get(name) not in (None, "") else userinfo.get(name)

    email = claim("email") if (claim("email_verified") is not False) else None
    display_identity = str(claim("preferred_username") or email or claims["sub"])
    groups = claim("groups") or []
    if not isinstance(groups, list):
        groups = [groups]
    groups = [str(g) for g in groups]

    user = db.query(User).filter(User.auth_provider == "oidc", User.directory_id == directory_id).first()
    if not user:
        by_name = _find_directory_user(db, "oidc", display_identity)
        if by_name and by_name.directory_id and by_name.directory_id != directory_id:
            raise _oidc_refuse(
                db, request, 403, f"OIDC user '{display_identity}' could not be signed in. Ask an administrator.",
                f"The name '{display_identity}' already belongs to a different identity at the provider "
                f"({by_name.directory_id}); this sign-in was {directory_id}.", display_identity,
            )
        if by_name and not by_name.directory_id:
            # First sign-in on an account made before identities were recorded: a name claim alone (preferred_username
            # can be chosen by the person) is not enough; the provider must vouch for an address that matches it.
            verified = claim("email_verified") is True and bool(email)
            handle = str(email or "").lower()
            if not (verified and display_identity.lower() in (handle, handle.split("@")[0])):
                raise _oidc_refuse(
                    db, request, 403, f"OIDC user '{display_identity}' could not be signed in. Ask an administrator.",
                    f"The existing account '{by_name.username}' is not yet tied to an identity at the provider, and this "
                    f"sign-in ({directory_id}) did not carry a verified email matching it. Sign-in refused.", display_identity,
                )
        user = by_name
    try:
        mapped = resolve_directory_role_and_scope(db, "oidc", display_identity, groups,
                                                  upn_or_email=str(email or ""), directory_id=directory_id)
    except DirectoryMappingConflict as conflict:
        raise _oidc_refuse(db, request, 403, f"OIDC user '{display_identity}' has no usable NexusOrchestrator role. Ask an administrator.",
                           str(conflict), display_identity)
    if not user and not mapped:
        log_audit_event(
            db, None, "OIDC_LOGIN_DENIED_UNMAPPED", "user", display_identity,
            f"OIDC sign-in valid (groups={groups}), but no OIDC Role Mapping or user record authorizes access.", client_ip,
        )
        raise HTTPException(status_code=403, detail=f"OIDC user '{display_identity}' has no mapped NexusOrchestrator role.")
    if user and not user.is_active:
        log_audit_event(db, None, "OIDC_LOGIN_DENIED_DISABLED", "user", user.username, "Sign-in attempt on a disabled account.", client_ip)
        raise HTTPException(status_code=403, detail="User account is disabled.")
    if user and not mapped and user.directory_provisioned:
        try:
            _revoke_unmapped_directory_user(db, user, "OIDC", client_ip)
        except HTTPException:
            raise HTTPException(status_code=403, detail=f"OIDC user '{display_identity}' is no longer mapped to a NexusOrchestrator role.")
    if not user and mapped:
        _assert_username_free(db, display_identity, "OIDC")
        m_role, m_scope = mapped
        user = User(
            username=display_identity,
            full_name=claim("name") or display_identity,
            password_hash=f"external_oidc${secrets.token_hex(16)}",
            role=m_role,
            auth_provider="oidc",
            allowed_customer_ids=json.dumps(m_scope) if m_scope else None,
            is_active=True,
            directory_provisioned=True,
            directory_id=directory_id,
        )
        db.add(user)
        db.flush()
    else:
        assert user is not None
        if _disable_if_dormant(db, user, client_ip):
            raise HTTPException(status_code=403, detail="User account is disabled.")
        if mapped:
            m_role, m_scope = mapped
            new_scope = json.dumps(m_scope) if m_scope else None
            if user.role != m_role or user.allowed_customer_ids != new_scope:
                _end_sessions(user, db, "directory_role_changed")
            user.role = m_role
            user.allowed_customer_ids = new_scope
            user.directory_provisioned = True
        if not user.directory_id:
            user.directory_id = directory_id

    signed_in = _finish_sign_in(db, user, client_ip, "OIDC_SSO_LOGIN_SUCCESS", f"Role='{user.role}'")
    # No inline script (the CSP forbids it): hand the token over in a short-lived HttpOnly cookie that the page
    # redeems once from /oidc/redeem. shortcut: the cookie is cleared on redeem but is not a server-side one-time value.
    out = RedirectResponse("/?oidc=1", status_code=303)
    out.set_cookie(OIDC_TICKET_COOKIE, signed_in.access_token, max_age=120, httponly=True, samesite="lax",
                   secure=redirect_uri.lower().startswith("https://"), path="/api/auth/oidc")
    for cookie in (OIDC_STATE_COOKIE, OIDC_NONCE_COOKIE, OIDC_VERIFIER_COOKIE):
        out.delete_cookie(cookie, path="/api/auth/oidc")
    return out


@router.post("/oidc/redeem")
def oidc_redeem(request: Request):
    """Exchanges the one-shot sign-in cookie set by the OIDC callback for the session token."""
    token = request.cookies.get(OIDC_TICKET_COOKIE, "")
    if not token:
        raise HTTPException(status_code=400, detail="No OIDC sign-in is waiting.")
    out = Response(content=json.dumps({"access_token": token}), media_type="application/json")
    out.delete_cookie(OIDC_TICKET_COOKIE, path="/api/auth/oidc")
    return out


AUDIT_CSV_COLUMNS = [
    "id", "timestamp", "actor", "actor_role", "actor_id", "auth_method", "action", "target_type", "target_name",
    "details", "ip_address", "chain_index", "prev_hash", "row_hash", "chain_keyed",
]


@router.get("/audit-logs", response_model=List[AuditLogResponse])
def list_audit_logs(
    response: Response,
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0, description="Rows to skip, for paging back through the whole trail"),
    actor: Optional[str] = Query(None, description="Exact actor (username)"),
    action: Optional[str] = Query(None, description="Exact action, or a prefix ending in * (e.g. JOB_*)"),
    target_type: Optional[str] = Query(None),
    target: Optional[str] = Query(None, description="Text contained in the target name"),
    from_ts: Optional[datetime] = Query(None, alias="from", description="Earliest timestamp (ISO 8601, UTC)"),
    to_ts: Optional[datetime] = Query(None, alias="to", description="Latest timestamp (ISO 8601, UTC)"),
    export: Optional[str] = Query(None, alias="format", description="'csv' downloads every matching row"),
    principal: Principal = Depends(require_global_permission("view_audit")),
    db: Session = Depends(get_db),
):
    """
    The audit trail, newest first. Filter by actor, action, target and date range; page with limit/offset (the
    X-Total-Count header gives the number of matching rows); format=csv downloads all matching rows.
    """
    conditions = []
    if actor:
        conditions.append(AuditLog.actor == actor.strip())
    if action:
        # Actions are stored in upper case; compare that way so the filter gives the same rows on SQLite
        # (where LIKE ignores case) and PostgreSQL (where it does not).
        act = action.strip().upper()
        if act.endswith("*"):
            prefix = act[:-1].replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            conditions.append(AuditLog.action.like(prefix + "%", escape="\\"))
        else:
            conditions.append(AuditLog.action == act)
    if target_type:
        conditions.append(AuditLog.target_type == target_type.strip())
    if target:
        needle = target.strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        conditions.append(AuditLog.target_name.ilike(f"%{needle}%", escape="\\"))
    # An aware value is converted to UTC and a value with no zone is taken as UTC, on every database. Passed
    # through unchanged, '-06:00' was compared as wall-clock text on SQLite and selected the wrong window.
    if from_ts is not None:
        conditions.append(AuditLog.timestamp >= audit.filter_time(from_ts))
    if to_ts is not None:
        conditions.append(AuditLog.timestamp <= audit.filter_time(to_ts))

    if export is not None:
        fmt = export.lower()
        if fmt not in ("csv", "jsonl"):
            raise HTTPException(status_code=400, detail="format must be 'csv' or 'jsonl'.")
        filters = {
            "actor": actor, "action": action, "target_type": target_type, "target": target,
            "from": audit.to_utc_naive(from_ts), "to": audit.to_utc_naive(to_ts),
        }
        # What was asked for is recorded now; how many rows were really sent, and the digest of the file, are
        # recorded when the download ends (AUDIT_LOG_EXPORT_COMPLETED, or _ABORTED if it was cut off).
        log_audit_event(
            db, principal, "AUDIT_LOG_EXPORTED", "audit_log", None,
            json.dumps({"format": fmt, "filters": filters}, default=str),
        )
        db.close()   # the export reads in batches on sessions of its own; nothing is held while the client reads
        stamp = datetime.utcnow().strftime("%Y%m%dT%H%M%SZ")
        return StreamingResponse(
            audit.export_stream(
                model=AuditLog, columns=AUDIT_CSV_COLUMNS, conditions=conditions, fmt=fmt,
                manifest={"export": "audit_log", "generated_by": principal.username, "filters": filters},
                on_finish=audit.record_export_finished("AUDIT_LOG_EXPORT", "audit_log", principal, filters, fmt),
            ),
            media_type="text/csv" if fmt == "csv" else "application/x-ndjson",
            headers={"Content-Disposition": f'attachment; filename="nexus_audit_log_{stamp}.{fmt}"'},
        )

    query = db.query(AuditLog).filter(*conditions)
    response.headers["X-Total-Count"] = str(query.with_entities(func.count(AuditLog.id)).scalar() or 0)
    logs = query.order_by(AuditLog.id.desc()).offset(offset).limit(limit).all()
    return [AuditLogResponse.model_validate(item) for item in logs]


@router.post("/audit-logs/verify")
def verify_audit_logs(
    full: Optional[bool] = Query(None, description="true = recompute the whole chain; false = only since the last check; default: whole chain while the trail is small enough"),
    principal: Principal = Depends(require_global_permission("view_audit")),
):
    """
    Checks the hash chains of the audit trail and the run ledger and reports every place they do not hold (an
    edited, removed or inserted row, at either end or in the middle). POST, because the check seals pending
    rows and leaves a record of itself: AUDIT_CHAIN_VERIFIED with what it covered when it passes,
    AUDIT_CHAIN_BROKEN once for each new break. status is "ok", "incomplete" (rows have been waiting to be
    sealed for over a minute and are not protected yet) or "broken". One check runs at a time.
    """
    result = audit.verify_and_record(principal, full=full)
    if result.get("status") == "busy":
        raise HTTPException(status_code=409, detail=result["detail"])
    return result


class _AcknowledgeBreakBody(BaseModel):
    key: str = Field(..., min_length=3, max_length=120, description="The 'key' of a problem reported by verify")
    reason: str = Field(..., min_length=10, max_length=1000)


@router.post("/audit-logs/acknowledge-break")
def acknowledge_audit_break(
    body: _AcknowledgeBreakBody,
    principal: Principal = Depends(require_global_permission("manage_users")),
):
    """
    Records that a reported break is known and why (for example a database restore). The break stays listed
    under "acknowledged", but checks no longer report the trail as broken because of it, so a later, real
    break is not hidden behind an old one. Administrators only; the acknowledgement is an audit row.
    """
    return audit.acknowledge_break(body.key, body.reason, principal)


@router.get("/isolation-report")
def get_isolation_report(principal: Principal = Depends(require_global_permission("manage_users"))):
    """How well jobs are kept away from the server's own account and files on this host, with what to fix.
    (A plain `def`: the folder-permission checks run commands, so this stays off the event loop.)"""
    from app.isolation import isolation_report
    return isolation_report()


# ----------------------------------------------------------------------------------------------------------
# Worker agent: runs jobs sent by a primary server
# ----------------------------------------------------------------------------------------------------------
_agent_failures_reported: dict = {}
_AGENT_FAILURE_REPEAT_SECONDS = 600.0
# Names of the per-credential values a primary sends that are not secrets, so they are not masked in output.
_AGENT_PLAIN_SUFFIXES = ("_USERNAME", "_HOST", "_PORT", "_DOMAIN", "_TYPE", "_NAME")


class AgentCancelRequest(BaseModel):
    run_id: int


async def _verified_agent_body(request: Request) -> tuple:
    """
    (raw body, how the caller authenticated, caller address) for a request to an agent endpoint, or raises:
    404 when this server is not an agent (so a scanner learns nothing), 401 when the request is not from the
    primary. A rejected caller is written to the audit trail once per ten minutes, not once per request, so
    someone who can reach the port cannot use it to fill the audit trail.
    """
    if not settings.agent_endpoint_enabled:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not Found")
    from app import transport
    from app.database import get_db_context

    caller = _client_ip(request)
    body = await request.body()
    ok, how = transport.verify_agent_request(settings.AGENT_SHARED_SECRET, request.headers, body, request.url.path)
    if not ok:
        now = time.monotonic()
        last = _agent_failures_reported.get(caller)
        if last is None or now - last > _AGENT_FAILURE_REPEAT_SECONDS:
            if len(_agent_failures_reported) > 2000:
                _agent_failures_reported.clear()
            _agent_failures_reported[caller] = now
            with get_db_context() as audit_db:
                log_audit_event(
                    audit_db, None, "AGENT_AUTH_FAILED", "agent", caller,
                    f"Rejected agent request to {request.url.path}: {how} (further rejections from this address in "
                    "the next 10 minutes are not listed)", caller, commit=False,
                )
        logger.warning("Rejected agent request from %s: %s", caller, how)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Agent request rejected.")
    if how != "signed":
        logger.warning("Agent request from %s used an older form of authentication (%s). Upgrade the primary server "
                       "and set AGENT_ALLOW_LEGACY_HEADER=false here.", caller, how)
    return body, how, caller


def _agent_redaction_list(env_vars: Optional[dict], run_as_password: Optional[str]) -> List[str]:
    """What must not appear in the output or the logs of a job run for a primary: the credential values the
    primary sent with it, and the password of the agent's own job account."""
    secrets_list: List[str] = []
    for name, value in (env_vars or {}).items():
        upper = str(name).upper()
        if upper.startswith("NEXUS_CRED_") and not upper.endswith(_AGENT_PLAIN_SUFFIXES) and len(str(value or "")) >= 3:
            secrets_list.append(str(value))
    if run_as_password:
        secrets_list.append(run_as_password)
    return secrets_list


def _agent_run_as():
    """
    The account jobs run under on this agent: its own JOB_DEFAULT_RUN_AS_CREDENTIAL, exactly as on a primary. A
    job a primary sends never runs as the agent's service account just because it arrived over the network;
    with JOB_RUN_AS_REQUIRED on, run_script refuses it when there is no such account.
    """
    from app import isolation
    from app.database import get_db_context
    from app.executor import RunAsAccount
    with get_db_context() as db:
        cred = isolation.default_run_as_credential(db)
        if cred is None:
            return None
        password = vault_crypto.decrypt_secret(cred.encrypted_secret, credential_context(cred.id, "secret")) or ""
        extra = vault_crypto.decrypt_json(cred.encrypted_extra, credential_context(cred.id, "extra"))
        return RunAsAccount(
            domain=cred.domain,
            username=cred.username or cred.name,
            password=password,
            simulate_only=bool(extra.get("simulate_only", False)),
        )


@agent_router.post("/execute")
async def execute_remote_agent_task(request: Request):
    """
    Worker Agent endpoint enabling a primary NexusOrchestrator server to execute jobs on
    remote Windows or Linux servers running NexusOrchestrator in agent mode.
    """
    body, how, caller = await _verified_agent_body(request)
    from app.audit import sha256_text
    from app.database import get_db_context
    try:
        req = RemoteAgentExecuteRequest.model_validate_json(body)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=f"Agent request is not valid: {str(exc)[:300]}")

    from app import isolation
    bad_env = sorted(n for n in (req.env_vars or {}) if isolation.is_interpreter_control_name(n) and not str(n).upper().startswith(("NEXUS_CRED_", "NEXUS_RUN_AS")))
    if bad_env:
        # The primary already refuses these; an agent that took them would let one name redirect its interpreter.
        raise HTTPException(status_code=422, detail=f"Variables that control the interpreter are not accepted by an agent: {', '.join(bad_env)[:200]}")
    timeout_seconds = max(1, min(86400, int(req.timeout_seconds or 3600)))
    what = req.script_path or f"inline {req.script_type} script (sha256 {(sha256_text(req.script_content) or '')[:16]})"
    if req.run_id is not None:
        # A run is executed once. The same run id arriving again is a replayed request, or a retry of a
        # request whose answer was lost while the first copy is still running here; either way a second copy
        # of the job must not start. (The primary gives a real retry a new run id.)
        if not sign_in.consume_one_time_value(f"agentrun:{caller}:{req.run_id}", timeout_seconds + 86400):
            with get_db_context() as audit_db:
                log_audit_event(audit_db, None, "AGENT_EXECUTE_REFUSED", "agent", what[:200],
                                f"Run id {req.run_id} from {caller} was already executed here; not run again.",
                                caller, commit=False)
            raise HTTPException(status_code=409, detail=f"Run {req.run_id} was already sent to this agent; it was not run a second time.")

    try:
        run_as = _agent_run_as()
    except (RuntimeError, ValueError) as exc:
        raise HTTPException(status_code=409, detail=f"This agent's job account is not usable: {exc}")

    with get_db_context() as audit_db:
        log_audit_event(
            audit_db, None, "AGENT_EXECUTE_STARTED", "agent", what[:200],
            f"Requested by primary at {caller}; auth={how}; run id={req.run_id}; timeout={timeout_seconds}s; "
            f"job account={run_as.qualified_name if run_as else '(none configured)'}", caller, commit=False,
        )

    res = await run_script(
        script_type=req.script_type,
        script_path=req.script_path,
        script_content=req.script_content,
        arguments=req.arguments,
        working_dir=req.working_dir,
        env_vars=req.env_vars,
        timeout_seconds=timeout_seconds,
        execution_mode="local",
        run_as=run_as,
        secrets_to_redact=_agent_redaction_list(req.env_vars, run_as.password if run_as else None),
        run_id=req.run_id,
    )
    with get_db_context() as audit_db:
        log_audit_event(
            audit_db, None, "AGENT_EXECUTE_FINISHED", "agent", what[:200],
            f"run id={req.run_id}; status={res.status}; exit_code={res.exit_code}; duration={res.duration_seconds}s; "
            f"ran as {res.executed_as_user or '?'}",
            caller, commit=False,
        )
    return {
        "exit_code": res.exit_code,
        "stdout": res.stdout,
        "stderr": res.stderr,
        "status": res.status,
        "error_message": res.error_message,
        "duration_seconds": res.duration_seconds,
        "executed_as_user": res.executed_as_user,
        "run_id": req.run_id,
    }


@agent_router.post("/cancel")
async def cancel_remote_agent_task(request: Request):
    """Stops a run this agent is executing for the primary (Stop in the console, a timeout, or a shutdown there)."""
    body, how, caller = await _verified_agent_body(request)
    from app.database import get_db_context
    from app.executor import cancel_live_run
    try:
        req = AgentCancelRequest.model_validate_json(body)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=f"Agent request is not valid: {str(exc)[:300]}")
    stopped = bool(cancel_live_run(req.run_id, actor=f"primary at {caller}"))
    with get_db_context() as audit_db:
        log_audit_event(
            audit_db, None, "AGENT_CANCEL", "agent", str(req.run_id),
            f"Stop requested by primary at {caller}; auth={how}; "
            + ("the run was running here and is being stopped" if stopped else "no such run is running here"),
            caller, commit=False,
        )
    return {"stopped": stopped, "run_id": req.run_id}
