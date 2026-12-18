import json
import logging
import secrets
from datetime import datetime, timedelta
from typing import List, Optional
from urllib.parse import urlencode
from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse, Response, StreamingResponse
import httpx
from sqlalchemy import func
from sqlalchemy.orm import Session

from app import audit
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
    Principal, ROLE_PERMISSIONS, get_current_principal, require_permission, require_global_permission,
    validate_new_password, create_ws_ticket, _as_utc,
    hash_password, password_needs_rehash, verify_password, create_access_token, generate_api_key,
    is_auth_enforced, log_audit_event, vault_crypto, wrap_env_master_key_with_dpapi,
    authenticate_active_directory, resolve_directory_role_and_scope, IS_WINDOWS, login_throttle
)

router = APIRouter(prefix="/api/auth", tags=["RBAC & Access Control"])


def _revoke_unmapped_directory_user(db: Session, user: User, provider_label: str, client_ip: Optional[str]) -> None:
    """
    A directory account whose role came from a Directory Role Mapping, and that no mapping matches any more
    (the person left the mapped group, or the mapping was removed), must lose access: without this, the role
    stored at an earlier sign-in would be reused for ever. The account is disabled, which also ends its live
    sessions, and the event is audited. An administrator can re-enable it deliberately.
    """
    old_role = user.role
    user.is_active = False
    db.commit()
    log_audit_event(
        db, None, f"{provider_label}_LOGIN_DENIED_MAPPING_REMOVED", "user", user.username,
        f"No active {provider_label} Role Mapping matches this account any more; it previously held role "
        f"'{old_role}' through a mapping. Account disabled.",
        client_ip,
    )
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail=(
            f"'{user.username}' is no longer mapped to a NexusOrchestrator role, so the account has been disabled. "
            "Ask an admin to restore the directory mapping and re-enable the account."
        ),
    )

OIDC_STATE_COOKIE = "nexus_oidc_state"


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
agent_router = APIRouter(prefix="/api/agent", tags=["Remote Execution Worker Agent"])
logger = logging.getLogger("nexus.agent")


@router.post("/login", response_model=LoginResponse)
def login(req: LoginRequest, request: Request, db: Session = Depends(get_db)):
    uname_raw = req.username.strip()
    provider = (req.auth_provider or "local").lower().strip()
    if "\\" in uname_raw and provider == "local":
        provider = "active_directory"

    client_ip = request.client.host if request.client else None

    wait = login_throttle.retry_after(client_ip, uname_raw)
    if wait:
        if login_throttle.first_report(client_ip, uname_raw):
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

        ok, canonical_uname, display_name, ad_groups, ad_detail = authenticate_active_directory(
            uname_raw, req.password, explicit_domain=req.domain
        )
        if not ok:
            login_throttle.record_failure(client_ip, uname_raw)
            log_audit_event(db, None, "AD_LOGIN_FAILED", "user", uname_raw, ad_detail, client_ip)
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=f"Active Directory sign-in failed: {ad_detail}")

        login_throttle.reset(client_ip, uname_raw)

        # Check existing pre-provisioned AD user OR DirectoryRoleMapping rules
        short_sam = canonical_uname.split("\\", 1)[1] if "\\" in canonical_uname else ""
        user = _find_directory_user(db, "active_directory", canonical_uname, short_sam)

        mapped = resolve_directory_role_and_scope(db, "active_directory", canonical_uname, ad_groups)
        if not user and not mapped:
            log_audit_event(
                db, None, "AD_LOGIN_DENIED_UNMAPPED", "user", canonical_uname,
                f"AD credentials valid (groups={ad_groups}), but no AD Role Mapping or user record authorizes access.",
                client_ip,
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"AD identity '{canonical_uname}' authenticated, but is not mapped to any NexusOrchestrator role. Ask an admin to add an AD Group/User Mapping.",
            )

        if user and not user.is_active:
            log_audit_event(db, None, "AD_LOGIN_DENIED_DISABLED", "user", user.username, "Sign-in attempt on a disabled account.", client_ip)
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="User account is disabled.")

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
            )
            db.add(user)
            db.commit()
            db.refresh(user)
        elif mapped:
            mapped_role, mapped_scope = mapped
            user.role = mapped_role
            user.allowed_customer_ids = json.dumps(mapped_scope) if mapped_scope else None
            user.directory_provisioned = True
            if display_name and not user.full_name:
                user.full_name = display_name
            db.commit()
            db.refresh(user)

        token = create_access_token(user.id, user.username, user.role, token_version=user.token_version)
        perms = sorted(list(ROLE_PERMISSIONS.get(user.role, set())))
        scope_list = user.get_allowed_customer_ids_list()
        log_audit_event(
            db,
            Principal(user.id, user.username, user.role, "bearer", "active_directory", set(scope_list) if scope_list else None),
            "AD_SSO_LOGIN_SUCCESS",
            "user",
            user.username,
            f"Active Directory sign-in (role='{user.role}', scoped_folders={scope_list or 'ALL'})",
            client_ip,
        )
        return LoginResponse(
            access_token=token,
            username=user.username,
            full_name=user.full_name,
            role=user.role,
            auth_provider="active_directory",
            allowed_customer_ids=scope_list,
            permissions=perms,
        )

    # Local RBAC account login
    user = db.query(User).filter(User.username == uname_raw).first()
    if not user or not user.is_active or (user.auth_provider or "local") != "local" or not verify_password(req.password, user.password_hash):
        login_throttle.record_failure(client_ip, uname_raw)
        log_audit_event(
            db, None, "LOGIN_FAILED", "user", uname_raw,
            "Invalid credentials, external SSO account, or inactive user",
            client_ip,
        )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid username or password.")

    login_throttle.reset(client_ip, uname_raw)

    if password_needs_rehash(user.password_hash):
        user.password_hash = hash_password(req.password)
        db.commit()

    token = create_access_token(user.id, user.username, user.role, token_version=user.token_version)
    perms = sorted(list(ROLE_PERMISSIONS.get(user.role, set())))
    scope_list = user.get_allowed_customer_ids_list()

    log_audit_event(
        db,
        Principal(user.id, user.username, user.role, "bearer", "local", set(scope_list) if scope_list else None),
        "LOGIN_SUCCESS",
        "user",
        user.username,
        f"Signed in with role '{user.role}'" + (f" (folders={scope_list})" if scope_list else ""),
        client_ip,
    )
    return LoginResponse(
        access_token=token,
        username=user.username,
        full_name=user.full_name,
        role=user.role,
        auth_provider=user.auth_provider or "local",
        allowed_customer_ids=scope_list,
        permissions=perms,
        must_change_password=bool(user.must_change_password),
    )


def _end_sessions(user: User) -> None:
    """Every session token already issued to this account stops working."""
    user.token_version = int(user.token_version or 0) + 1


@router.post("/logout", status_code=204)
def logout(
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
):
    """Signs the account out on the server: the session token (and any other session of the same account)
    stops working at once, instead of staying usable until it expires."""
    if principal.auth_method == "bearer" and principal.id is not None:
        user = db.query(User).filter(User.id == principal.id).first()
        if user:
            _end_sessions(user)
            log_audit_event(db, principal, "LOGOUT", "user", user.username, "Signed out; sessions ended", commit=False)
            db.commit()
    return None


@router.post("/change-password")
def change_own_password(
    body: PasswordChangeRequest,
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
    if not verify_password(body.current_password, user.password_hash):
        log_audit_event(db, principal, "PASSWORD_CHANGE_FAILED", "user", user.username, "Current password was wrong")
        raise HTTPException(status_code=403, detail="The current password is not correct.")
    if body.new_password == body.current_password:
        raise HTTPException(status_code=400, detail="The new password must differ from the current one.")
    try:
        validate_new_password(body.new_password, user.username)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    user.password_hash = hash_password(body.new_password)
    user.must_change_password = False
    user.password_changed_at = utcnow()
    _end_sessions(user)
    log_audit_event(db, principal, "PASSWORD_CHANGED", "user", user.username, "Changed own password", commit=False)
    db.commit()
    db.refresh(user)
    return {
        "access_token": create_access_token(user.id, user.username, user.role, token_version=user.token_version),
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
    return {"ticket": create_ws_ticket(user.id, user.username, user.token_version)}


@router.get("/me")
def get_me(
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
):
    perms = sorted(list(ROLE_PERMISSIONS.get(principal.role, set())))
    me = db.query(User).filter(User.id == principal.id).first() if principal.auth_method == "bearer" else None
    return {
        "must_change_password": bool(me and me.must_change_password),
        "password_min_length": settings.PASSWORD_MIN_LENGTH,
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
        "ad_auth_enabled": settings.AD_AUTH_ENABLED,
        "ad_default_domain": settings.AD_DEFAULT_DOMAIN,
        "oidc_enabled": bool(settings.OIDC_ENABLED and settings.OIDC_ISSUER_URL and settings.OIDC_CLIENT_ID),
        "encryption_cipher": "AES-256-GCM (Envelope DEK + HKDF-SHA512)",
        "key_protection": vault_crypto.key_protection_mode,
        "is_windows": IS_WINDOWS,
    }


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
        message,
        request.client.host if request.client else None,
    )
    return {"status": "ok", "message": message, "key_protection": vault_crypto.key_protection_mode}


@router.post("/strict-mode")
def set_strict_auth_mode(
    enabled: bool = Body(..., embed=True),
    request: Request = None,
    principal: Principal = Depends(require_global_permission("manage_users")),
    db: Session = Depends(get_db),
):
    row = db.query(SystemState).filter(SystemState.key == "strict_auth_mode").first()
    if not row:
        row = SystemState(key="strict_auth_mode", value="true" if enabled else "false")
        db.add(row)
    else:
        row.value = "true" if enabled else "false"
    db.commit()

    log_audit_event(
        db, principal, "STRICT_AUTH_CHANGED", "system", "strict_auth_mode",
        f"Strict authentication requirement set to {enabled}",
        request.client.host if (request and request.client) else None
    )
    return {"strict_auth_mode": is_auth_enforced(db)}


def _is_full_admin(u: User) -> bool:
    """An active administrator who is not limited to particular Client Folders."""
    return bool(u.is_active) and u.role == "admin" and not (u.allowed_customer_ids or "").strip()


def _refuse_if_last_admin(db: Session, u: User, what: str) -> None:
    """Someone must always be able to manage users: the last active, unrestricted administrator cannot be
    removed, disabled, demoted or limited to some Client Folders."""
    others = [
        x for x in db.query(User).filter(User.role == "admin", User.is_active == True, User.id != u.id).all()
        if _is_full_admin(x)
    ]
    if not others:
        db.rollback()
        raise HTTPException(
            status_code=400,
            detail=f"'{u.username}' is the last active administrator with access to everything, so it cannot be "
                   f"{what}. Make another account a full administrator first.",
        )


@router.get("/users", response_model=List[UserResponse])
def list_users(
    principal: Principal = Depends(require_global_permission("manage_users")),
    db: Session = Depends(get_db),
):
    users = db.query(User).order_by(User.id.asc()).all()
    return [UserResponse.model_validate(u) for u in users]


@router.post("/users", response_model=UserResponse, status_code=201)
def create_user(
    u_in: UserCreate,
    request: Request,
    principal: Principal = Depends(require_global_permission("manage_users")),
    db: Session = Depends(get_db),
):
    uname = u_in.username.strip()
    if db.query(User).filter(User.username == uname).first():
        raise HTTPException(status_code=400, detail=f"Username '{uname}' already exists.")

    provider = (u_in.auth_provider or "local").lower().strip()
    if provider == "local":
        try:
            validate_new_password(u_in.password, uname)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=f"Local users need a password. {exc}")
        pw_hash = hash_password(u_in.password)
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
    db.commit()
    db.refresh(u)

    log_audit_event(
        db, principal, "USER_CREATED", "user", u.username,
        f"Created {provider} user with role '{u.role}' (scope={u.allowed_customer_ids or 'ALL'})",
        request.client.host if request.client else None
    )
    return UserResponse.model_validate(u)


@router.put("/users/{user_id}", response_model=UserResponse)
def update_user(
    user_id: int,
    u_in: UserUpdate,
    principal: Principal = Depends(require_global_permission("manage_users")),
    db: Session = Depends(get_db),
):
    u = db.query(User).filter(User.id == user_id).first()
    if not u:
        raise HTTPException(status_code=404, detail="User not found.")

    updates = u_in.model_dump(exclude_unset=True)
    for required in ("role", "auth_provider", "is_active"):
        if required in updates and updates[required] is None:
            updates.pop(required)
    force_change = updates.pop("must_change_password", None)
    was_full_admin = _is_full_admin(u)
    before = {"role": u.role, "is_active": u.is_active, "allowed_customer_ids": u.allowed_customer_ids,
              "auth_provider": u.auth_provider}
    password_reset = False
    if "password" in updates:
        pw = updates.pop("password")
        if pw:
            if (updates.get("auth_provider") or u.auth_provider or "local") != "local":
                raise HTTPException(status_code=400, detail="Only local accounts have a password here.")
            try:
                validate_new_password(pw, u.username)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc))
            u.password_hash = hash_password(pw)
            u.password_changed_at = utcnow()
            # Someone else now knows this password, so the account holder must replace it.
            u.must_change_password = principal.id != u.id or principal.auth_method != "bearer"
            password_reset = True
    if force_change is not None and (u.auth_provider or "local") == "local":
        u.must_change_password = bool(force_change)

    # Re-enabling a directory account that was disabled is an administrator's explicit decision to keep it, so
    # it stops being tied to a mapping until a mapping matches it again at sign-in.
    kept_by_admin = bool(updates.get("is_active")) and not u.is_active and u.directory_provisioned
    for k, v in updates.items():
        setattr(u, k, v)
    if kept_by_admin:
        u.directory_provisioned = False
    if was_full_admin and not _is_full_admin(u):
        _refuse_if_last_admin(db, u, "changed in this way")
    after = {"role": u.role, "is_active": u.is_active, "allowed_customer_ids": u.allowed_customer_ids,
             "auth_provider": u.auth_provider}
    # A changed password, role, folder restriction or status takes effect now, not when old sessions expire.
    if password_reset or after != before:
        _end_sessions(u)

    log_audit_event(
        db, principal, "USER_UPDATED", "user", u.username,
        f"Role={u.role}, Active={u.is_active}"
        + (" (password reset; must be changed at next sign-in)" if password_reset else "")
        + (" (re-enabled by an administrator; no longer tied to a directory mapping)" if kept_by_admin else ""),
        None, commit=False, before=before, after=after,
    )
    db.commit()
    db.refresh(u)
    return UserResponse.model_validate(u)


@router.delete("/users/{user_id}", status_code=204)
def delete_user(
    user_id: int,
    principal: Principal = Depends(require_global_permission("manage_users")),
    db: Session = Depends(get_db),
):
    u = db.query(User).filter(User.id == user_id).first()
    if not u:
        raise HTTPException(status_code=404, detail="User not found.")
    if principal.auth_method == "bearer" and principal.id == u.id:
        raise HTTPException(status_code=400, detail="You cannot delete the account you are signed in with.")
    if _is_full_admin(u):
        _refuse_if_last_admin(db, u, "deleted")
    uname = u.username
    db.delete(u)
    db.commit()
    log_audit_event(db, principal, "USER_DELETED", "user", uname, None, None)
    return None


@router.get("/api-keys", response_model=List[ApiKeyResponse])
def list_api_keys(
    principal: Principal = Depends(require_global_permission("manage_users")),
    db: Session = Depends(get_db),
):
    keys = db.query(ApiKey).order_by(ApiKey.id.desc()).all()
    return [ApiKeyResponse.model_validate(k) for k in keys]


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
    )
    db.add(rec)
    log_audit_event(
        db, principal, "API_KEY_CREATED", "api_key", rec.name,
        f"Role='{rec.role}', scope={rec.allowed_customer_ids or 'ALL'}, "
        f"expires={rec.expires_at.isoformat() if rec.expires_at else 'never'}",
        None, commit=False,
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
    raw_key, prefix, k_hash = generate_api_key()
    rec.key_prefix, rec.key_hash = prefix, k_hash
    rec.expires_at = _api_key_expiry(expires_in_days)
    log_audit_event(
        db, principal, "API_KEY_ROTATED", "api_key", rec.name,
        f"New secret issued; expires={rec.expires_at.isoformat() if rec.expires_at else 'never'}", None, commit=False,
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
        rec.is_active = False
        rec.revoked_at = utcnow()
        rec.revoked_by = principal.username
        log_audit_event(db, principal, "API_KEY_REVOKED", "api_key", rec.name, f"Role='{rec.role}'", None, commit=False)
        db.commit()
    return None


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


@router.post("/sso/mappings", response_model=DirectoryRoleMappingResponse, status_code=201)
def create_sso_mapping(
    m_in: DirectoryRoleMappingCreate,
    request: Request,
    principal: Principal = Depends(require_global_permission("manage_users")),
    db: Session = Depends(get_db),
):
    rec = DirectoryRoleMapping(
        provider=m_in.provider.lower().strip(),
        match_type=m_in.match_type.lower().strip(),
        match_value=m_in.match_value.strip(),
        role=m_in.role.lower().strip(),
        allowed_customer_ids=m_in.allowed_customer_ids,
        description=m_in.description,
        is_active=m_in.is_active,
    )
    db.add(rec)
    db.commit()
    db.refresh(rec)

    log_audit_event(
        db, principal, "SSO_MAPPING_CREATED", "sso_mapping", rec.match_value,
        f"Provider={rec.provider}, Type={rec.match_type}, Role={rec.role}, Scope={rec.allowed_customer_ids or 'ALL'}",
        request.client.host if request.client else None,
    )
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
    val = rec.match_value
    db.delete(rec)
    db.commit()
    log_audit_event(db, principal, "SSO_MAPPING_DELETED", "sso_mapping", val, None, None)
    return None


@router.get("/oidc/login")
async def oidc_login_redirect(request: Request):
    """Initiates OpenID Connect (Entra ID / Okta) authorization code redirect."""
    if not (settings.OIDC_ENABLED and settings.OIDC_ISSUER_URL and settings.OIDC_CLIENT_ID):
        raise HTTPException(status_code=400, detail="OIDC SSO is not enabled in .env.")
    issuer = settings.OIDC_ISSUER_URL.rstrip("/")
    async with httpx.AsyncClient(timeout=10.0) as client:
        disc = (await client.get(f"{issuer}/.well-known/openid-configuration")).json()
    auth_endpoint = disc["authorization_endpoint"]
    redirect_uri = settings.OIDC_REDIRECT_URI or str(request.url_for("oidc_callback"))
    state = secrets.token_urlsafe(32)
    params = {
        "client_id": settings.OIDC_CLIENT_ID,
        "response_type": "code",
        "scope": "openid profile email",
        "redirect_uri": redirect_uri,
        "state": state,
    }
    resp = RedirectResponse(f"{auth_endpoint}?{urlencode(params)}")
    # Bind this sign-in attempt to this browser: the callback only accepts a code whose state matches the cookie.
    resp.set_cookie(
        OIDC_STATE_COOKIE, state, max_age=600, httponly=True, samesite="lax",
        secure=redirect_uri.lower().startswith("https://"), path="/api/auth/oidc",
    )
    return resp


@router.get("/oidc/callback", name="oidc_callback")
async def oidc_callback(code: str, request: Request, state: str = "", db: Session = Depends(get_db)):
    """Completes OIDC code exchange, resolves role/folder mappings, and signs the user into the console."""
    if not (settings.OIDC_ENABLED and settings.OIDC_ISSUER_URL and settings.OIDC_CLIENT_ID):
        raise HTTPException(status_code=400, detail="OIDC SSO is not enabled.")
    # Reject a callback this browser did not start (login CSRF: an attacker's code signing the victim in as them).
    expected_state = request.cookies.get(OIDC_STATE_COOKIE, "")
    if not state or not expected_state or not secrets.compare_digest(state, expected_state):
        raise HTTPException(status_code=400, detail="OIDC sign-in could not be verified (state mismatch or expired). Start the sign-in again.")
    issuer = settings.OIDC_ISSUER_URL.rstrip("/")
    redirect_uri = settings.OIDC_REDIRECT_URI or str(request.url_for("oidc_callback"))
    async with httpx.AsyncClient(timeout=12.0) as client:
        disc = (await client.get(f"{issuer}/.well-known/openid-configuration")).json()
        tok_resp = await client.post(
            disc["token_endpoint"],
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": redirect_uri,
                "client_id": settings.OIDC_CLIENT_ID,
                "client_secret": settings.OIDC_CLIENT_SECRET,
            },
        )
        if tok_resp.status_code >= 300:
            raise HTTPException(status_code=401, detail=f"OIDC token exchange failed: {tok_resp.text[:200]}")
        tok_data = tok_resp.json()
        userinfo = (await client.get(
            disc["userinfo_endpoint"],
            headers={"Authorization": f"Bearer {tok_data['access_token']}"},
        )).json()

    email_or_upn = userinfo.get("preferred_username") or userinfo.get("email") or userinfo.get("sub")
    if not email_or_upn:
        raise HTTPException(status_code=403, detail="OIDC provider returned no usable identity (preferred_username, email or sub).")
    groups = userinfo.get("groups") or []
    mapped = resolve_directory_role_and_scope(db, "oidc", str(email_or_upn), groups, upn_or_email=str(email_or_upn))
    user = _find_directory_user(db, "oidc", str(email_or_upn))
    if not user and not mapped:
        log_audit_event(
            db, None, "OIDC_LOGIN_DENIED_UNMAPPED", "user", str(email_or_upn),
            f"OIDC sign-in valid (groups={groups}), but no OIDC Role Mapping or user record authorizes access.",
        )
        raise HTTPException(status_code=403, detail=f"OIDC user '{email_or_upn}' has no mapped NexusOrchestrator role.")
    if user and not user.is_active:
        log_audit_event(db, None, "OIDC_LOGIN_DENIED_DISABLED", "user", user.username, "Sign-in attempt on a disabled account.")
        raise HTTPException(status_code=403, detail="User account is disabled.")
    if user and not mapped and user.directory_provisioned:
        _revoke_unmapped_directory_user(db, user, "OIDC", request.client.host if request.client else None)
    if not user and mapped:
        _assert_username_free(db, str(email_or_upn), "OIDC")
        m_role, m_scope = mapped
        user = User(
            username=str(email_or_upn),
            full_name=userinfo.get("name") or str(email_or_upn),
            password_hash=f"external_oidc${secrets.token_hex(16)}",
            role=m_role,
            auth_provider="oidc",
            allowed_customer_ids=json.dumps(m_scope) if m_scope else None,
            is_active=True,
            directory_provisioned=True,
        )
        db.add(user)
        db.commit()
        db.refresh(user)
    elif user and mapped:
        m_role, m_scope = mapped
        user.role = m_role
        user.allowed_customer_ids = json.dumps(m_scope) if m_scope else None
        user.directory_provisioned = True
        db.commit()

    assert user is not None
    session_tok = create_access_token(user.id, user.username, user.role, token_version=user.token_version)
    oidc_scope = user.get_allowed_customer_ids_list()
    log_audit_event(
        db,
        Principal(user.id, user.username, user.role, "bearer", "oidc", set(oidc_scope) if oidc_scope else None),
        "OIDC_SSO_LOGIN_SUCCESS", "user", user.username, f"Role='{user.role}'",
    )
    html = (
        "<!DOCTYPE html><html><body><script>"
        f"localStorage.setItem('nexus_auth_token', {json.dumps(session_tok)});"
        "window.location.replace('/');"
        "</script></body></html>"
    )
    out = HTMLResponse(content=html)
    out.delete_cookie(OIDC_STATE_COOKIE, path="/api/auth/oidc")
    return out


AUDIT_CSV_COLUMNS = [
    "id", "timestamp", "actor", "actor_role", "actor_id", "auth_method", "action", "target_type", "target_name",
    "details", "ip_address", "chain_index", "prev_hash", "row_hash",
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
    query = db.query(AuditLog)
    if actor:
        query = query.filter(AuditLog.actor == actor.strip())
    if action:
        act = action.strip()
        if act.endswith("*"):
            prefix = act[:-1].replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            query = query.filter(AuditLog.action.like(prefix + "%", escape="\\"))
        else:
            query = query.filter(AuditLog.action == act)
    if target_type:
        query = query.filter(AuditLog.target_type == target_type.strip())
    if target:
        needle = target.strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        query = query.filter(AuditLog.target_name.ilike(f"%{needle}%", escape="\\"))
    if from_ts is not None:
        query = query.filter(AuditLog.timestamp >= from_ts)
    if to_ts is not None:
        query = query.filter(AuditLog.timestamp <= to_ts)

    if export is not None:
        if export.lower() != "csv":
            raise HTTPException(status_code=400, detail="format must be 'csv'.")
        log_audit_event(db, principal, "AUDIT_LOG_EXPORTED", "audit_log", None, f"CSV export ({query.count()} row(s))")
        rows = query.order_by(AuditLog.id.asc()).yield_per(1000)
        return StreamingResponse(
            audit.csv_stream(AUDIT_CSV_COLUMNS, rows),
            media_type="text/csv",
            headers={"Content-Disposition": 'attachment; filename="nexus_audit_log.csv"'},
        )

    response.headers["X-Total-Count"] = str(query.count())
    logs = query.order_by(AuditLog.id.desc()).offset(offset).limit(limit).all()
    return [AuditLogResponse.model_validate(item) for item in logs]


@router.get("/audit-logs/verify")
def verify_audit_logs(
    principal: Principal = Depends(require_global_permission("view_audit")),
):
    """Recomputes the audit trail's hash chain and reports whether any row was edited or removed."""
    result = audit.verify_audit_chain()
    if result["status"] != "ok":
        from app.database import get_db_context
        with get_db_context() as db:
            log_audit_event(
                db, principal, "AUDIT_CHAIN_BROKEN", "audit_log", None,
                json.dumps(result["problem"]), commit=False,
            )
    return result


@router.get("/isolation-report")
def get_isolation_report(principal: Principal = Depends(require_global_permission("manage_users"))):
    """How well jobs are kept away from the server's own account and files on this host, with what to fix.
    (A plain `def`: the folder-permission checks run commands, so this stays off the event loop.)"""
    from app.isolation import isolation_report
    return isolation_report()


@agent_router.post("/execute")
async def execute_remote_agent_task(
    req: RemoteAgentExecuteRequest,
    request: Request,
):
    """
    Worker Agent endpoint enabling a primary NexusOrchestrator server to execute jobs on
    remote Windows or Linux servers running NexusOrchestrator in agent mode.
    """
    if not settings.agent_endpoint_enabled:
        # Indistinguishable from a missing route so scanners learn nothing.
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not Found")
    from app import transport
    from app.audit import sha256_text
    from app.database import get_db_context

    caller = request.client.host if request.client else None
    ok, how = transport.verify_agent_request(settings.AGENT_SHARED_SECRET, request.headers, await request.body())
    if not ok:
        with get_db_context() as audit_db:
            log_audit_event(audit_db, None, "AGENT_AUTH_FAILED", "agent", caller, f"Rejected agent request: {how}", caller, commit=False)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Agent request rejected.")
    if how == "legacy-header":
        logger.warning("Agent request from %s used the older X-Agent-Secret header. Upgrade the primary server so requests are signed.", caller)

    what = req.script_path or f"inline {req.script_type} script (sha256 {(sha256_text(req.script_content) or '')[:16]})"
    with get_db_context() as audit_db:
        log_audit_event(
            audit_db, None, "AGENT_EXECUTE_STARTED", "agent", what[:200],
            f"Requested by primary at {caller}; auth={how}; timeout={req.timeout_seconds}s", caller, commit=False,
        )

    res = await run_script(
        script_type=req.script_type,
        script_path=req.script_path,
        script_content=req.script_content,
        arguments=req.arguments,
        working_dir=req.working_dir,
        env_vars=req.env_vars,
        timeout_seconds=req.timeout_seconds,
        execution_mode="local",
    )
    with get_db_context() as audit_db:
        log_audit_event(
            audit_db, None, "AGENT_EXECUTE_FINISHED", "agent", what[:200],
            f"status={res.status}; exit_code={res.exit_code}; duration={res.duration_seconds}s; ran as {res.executed_as_user or '?'}",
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
    }
