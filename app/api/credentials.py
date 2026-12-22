from typing import Dict, Iterable, List, Optional, Set
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Credential, utcnow
from app.schemas import (
    CredentialCreate, CredentialUpdate, CredentialResponse,
    CredentialRevealedResponse, PasswordRotationRequest
)
from app.security import (
    Principal, require_permission, vault_crypto, log_audit_event, credential_context, _parse_scope_set,
)

router = APIRouter(prefix="/api/credentials", tags=["Encrypted Credential Vault"])


# Keys of the encrypted "extra" blob that are safe to show back in the editor (no keys/passwords).
PUBLIC_EXTRA_KEYS = ("from_addr", "use_tls", "use_ssl", "ssh_fingerprint")
# What a credential is, without its secrets: the fields recorded (old and new) when one is changed.
_AUDITED_FIELDS = ("name", "credential_type", "description", "domain", "username", "host", "port", "allowed_customer_ids")


class RevealRequest(BaseModel):
    reason: str = Field(..., min_length=5, max_length=500, description="Why the secret is being read; kept in the audit trail")


def _public_settings(c: Credential) -> dict:
    try:
        extra = vault_crypto.decrypt_json(c.encrypted_extra, credential_context(c.id, "extra")) or {}
    except Exception:
        return {}
    return {k: extra[k] for k in PUBLIC_EXTRA_KEYS if k in extra}


def _to_cred_resp(c: Credential) -> CredentialResponse:
    return CredentialResponse(
        id=c.id,
        name=c.name,
        credential_type=c.credential_type,
        description=c.description,
        domain=c.domain,
        username=c.username,
        host=c.host,
        port=c.port,
        has_secret=bool(c.encrypted_secret),
        settings=_public_settings(c),
        allowed_customer_ids=c.allowed_customer_ids,
        password_updated_at=c.password_updated_at,
        rotated_by=c.rotated_by,
        created_at=c.created_at,
        updated_at=c.updated_at,
    )


def _audit_view(c: Credential) -> dict:
    """The credential as the audit trail records it: what it points at and who may use it, never its secrets."""
    view = {field: getattr(c, field) for field in _AUDITED_FIELDS}
    view["has_secret"] = bool(c.encrypted_secret)
    try:
        view["extra_settings"] = sorted((vault_crypto.decrypt_json(c.encrypted_extra, credential_context(c.id, "extra")) or {}).keys())
    except Exception:
        view["extra_settings"] = "(unreadable)"
    return view


# ----------------------------------------------------------------------------------------------------------
# Who may use which credential
# ----------------------------------------------------------------------------------------------------------
def credential_allowed_for_customer(cred: Credential, customer_id: Optional[int]) -> bool:
    """
    May a job in this Client Folder use this credential? A credential with no list is open to every folder; one
    with a list only to the folders on it. A list that cannot be read allows no folder.
    """
    allowed = _parse_scope_set(getattr(cred, "allowed_customer_ids", None))
    if allowed is None:
        return True
    return customer_id is not None and customer_id in allowed


def _users_of_credentials(db: Session) -> Dict[int, Set[Optional[int]]]:
    """credential id -> the Client Folders (None = a job in no folder) whose jobs or defaults use it."""
    from app.models import Job, Customer
    users: Dict[int, Set[Optional[int]]] = {}
    for cust in db.query(Customer).filter(Customer.default_run_as_credential_id.isnot(None)).all():
        users.setdefault(cust.default_run_as_credential_id, set()).add(cust.id)
    for job in db.query(Job).all():
        ids = set(job.get_credential_ids_list())
        if job.run_as_credential_id:
            ids.add(job.run_as_credential_id)
        for cid in ids:
            users.setdefault(cid, set()).add(job.customer_id)
    return users


def usable_credential_ids(db: Session, principal: Principal) -> Optional[set]:
    """
    None = every credential. For a client-scoped user: the credentials their clients' jobs or defaults already
    use, plus those an administrator has listed for one of their Client Folders.
    """
    if not principal.is_customer_scoped:
        return None
    ids: set = set()
    cids = set(principal.allowed_customer_ids or [])
    if not cids:
        return ids
    for cred_id, folders in _users_of_credentials(db).items():
        if folders & cids:
            ids.add(cred_id)
    for cred in db.query(Credential).filter(Credential.allowed_customer_ids.isnot(None)).all():
        listed = _parse_scope_set(cred.allowed_customer_ids)
        if listed and listed & cids:
            ids.add(cred.id)
    return ids


def assert_may_attach_credentials(db: Session, principal: Principal, credential_ids: Iterable[Optional[int]],
                                  customer_id: Optional[int], require_permission: bool = True) -> None:
    """
    Raises 403 unless this principal may put these credentials on a job (or Client Folder default) of the given
    Client Folder. Attaching a credential to a job hands its secret to that job's script, so this is the check
    that stands between "may write jobs" and "may read the vault". It applies to everyone, not only to users
    limited to some folders:
      - the principal must hold use_credentials;
      - each credential must be allowed for that Client Folder (its allowed_customer_ids list);
      - a user limited to some folders may only use credentials within usable_credential_ids.
    """
    wanted = sorted({int(c) for c in credential_ids if c is not None})
    if not wanted:
        return
    if require_permission and not principal.has_permission("use_credentials"):
        raise HTTPException(
            status_code=403,
            detail=f"Access denied: role '{principal.role}' may not attach vault credentials to jobs (permission 'use_credentials').",
        )
    usable = usable_credential_ids(db, principal)
    found = {c.id: c for c in db.query(Credential).filter(Credential.id.in_(wanted)).all()}
    for cred_id in wanted:
        cred = found.get(cred_id)
        if cred is None or (usable is not None and cred_id not in usable):
            # Same answer for "does not exist" and "not yours", so existence is not revealed.
            raise HTTPException(status_code=403, detail=f"Credential #{cred_id} is not available to you for this job.")
        if not credential_allowed_for_customer(cred, customer_id):
            raise HTTPException(
                status_code=403,
                detail=f"Credential '{cred.name}' may not be used by jobs in this Client Folder. An administrator "
                       "sets which Client Folders may use a credential (Vault, edit the credential).",
            )


def _scoped_credential(db: Session, principal: Principal, *, cred_id: Optional[int] = None,
                       name: Optional[str] = None, to_change: bool = False) -> Credential:
    """
    The credential named by id or name, if this principal may touch it. Someone limited to particular Client
    Folders can only reach the credentials those folders' jobs use; any other credential is reported as not
    found, exactly like one that does not exist, so its existence is not revealed either.

    to_change (reveal, edit, rotate, delete): such a principal is also refused a credential that other clients'
    folders use as well, because reading or replacing it would reach into those clients' jobs.
    """
    q = db.query(Credential)
    cred = q.filter(Credential.id == cred_id).first() if cred_id is not None else q.filter(Credential.name == name).first()
    usable = usable_credential_ids(db, principal)
    if not cred or (usable is not None and cred.id not in usable):
        label = f"Credential '{name}'" if name is not None else "Credential"
        raise HTTPException(status_code=404, detail=f"{label} not found.")
    if to_change and principal.is_customer_scoped:
        mine = set(principal.allowed_customer_ids or [])
        others = _users_of_credentials(db).get(cred.id, set()) - mine
        listed = _parse_scope_set(cred.allowed_customer_ids)
        if others or (listed is not None and listed - mine):
            raise HTTPException(
                status_code=403,
                detail=f"Credential '{cred.name}' is shared with Client Folders outside your access, so it can only "
                       "be revealed or changed by an administrator who is not limited to particular folders.",
            )
    return cred


def _client_ip(request: Request) -> Optional[str]:
    return request.client.host if request.client else None


# ----------------------------------------------------------------------------------------------------------
# Endpoints
# ----------------------------------------------------------------------------------------------------------
@router.get("", response_model=List[CredentialResponse])
def list_credentials(
    credential_type: Optional[str] = None,
    principal: Principal = Depends(require_permission("view")),
    db: Session = Depends(get_db),
):
    q = db.query(Credential)
    if credential_type:
        q = q.filter(Credential.credential_type == credential_type.lower())
    creds = q.order_by(Credential.name.asc()).all()
    usable = usable_credential_ids(db, principal)
    if usable is not None:
        creds = [c for c in creds if c.id in usable]
    return [_to_cred_resp(c) for c in creds]


@router.post("", response_model=CredentialResponse, status_code=201)
def create_credential(
    cred_in: CredentialCreate,
    request: Request,
    principal: Principal = Depends(require_permission("manage_credentials")),
    db: Session = Depends(get_db),
):
    if principal.is_customer_scoped:
        # The vault is shared by every client; a new entry belongs to no Client Folder yet.
        raise HTTPException(
            status_code=403,
            detail="Access denied: users limited to specific Client Folders cannot add credentials to the shared vault.",
        )
    if db.query(Credential).filter(Credential.name == cred_in.name.strip()).first():
        raise HTTPException(status_code=409, detail=f"Credential '{cred_in.name}' already exists.")

    cred = Credential(
        name=cred_in.name.strip(),
        credential_type=cred_in.credential_type,
        description=cred_in.description,
        domain=cred_in.domain,
        username=cred_in.username,
        host=cred_in.host,
        port=cred_in.port,
        allowed_customer_ids=cred_in.allowed_customer_ids,
        password_updated_at=utcnow(),
        rotated_by=principal.username,
    )
    db.add(cred)
    db.flush()   # the row's id is part of what its secrets are encrypted for
    cred.encrypted_secret = vault_crypto.encrypt_secret(cred_in.secret, credential_context(cred.id, "secret"))
    cred.encrypted_extra = vault_crypto.encrypt_json(cred_in.extra, credential_context(cred.id, "extra"))
    log_audit_event(
        db, principal, "CREDENTIAL_CREATED", "credential", cred.name,
        f"Stored encrypted {cred.credential_type} credential ({cred.identity_display})",
        _client_ip(request), commit=False, before={}, after=_audit_view(cred),
    )
    db.commit()
    db.refresh(cred)
    return _to_cred_resp(cred)


@router.put("/{cred_id}", response_model=CredentialResponse)
def update_credential(
    cred_id: int,
    cred_in: CredentialUpdate,
    request: Request,
    principal: Principal = Depends(require_permission("manage_credentials")),
    db: Session = Depends(get_db),
):
    cred = _scoped_credential(db, principal, cred_id=cred_id, to_change=True)
    before = _audit_view(cred)

    updates = cred_in.model_dump(exclude_unset=True)
    secret_changed = False
    if "secret" in updates:
        raw_sec = updates.pop("secret")
        if raw_sec:
            cred.encrypted_secret = vault_crypto.encrypt_secret(raw_sec, credential_context(cred.id, "secret"))
            cred.password_updated_at = utcnow()
            cred.rotated_by = principal.username
            secret_changed = True

    extra_changed: List[str] = []
    if "extra" in updates:
        # MERGE into the stored settings so an edit never wipes values the form cannot show (e.g. a private key).
        # A key sent as null is removed.
        raw_extra = updates.pop("extra")
        if raw_extra is None:
            extra_changed = ["(all removed)"] if cred.encrypted_extra else []
            cred.encrypted_extra = None
        else:
            try:
                merged = dict(vault_crypto.decrypt_json(cred.encrypted_extra, credential_context(cred.id, "extra"), strict=True) or {})
            except ValueError:
                # Merging into nothing would replace the stored key or passphrase with only what this form
                # sent, which is exactly what the merge exists to prevent.
                raise HTTPException(
                    status_code=409,
                    detail=f"The stored settings of '{cred.name}' cannot be read with the current master key, so "
                           "they were not changed. Restore the right key, or re-enter the credential in full "
                           "(delete it and create it again).",
                )
            for k, v in raw_extra.items():
                if v is None:
                    if merged.pop(k, None) is not None:
                        extra_changed.append(k)
                elif merged.get(k) != v:
                    merged[k] = v
                    extra_changed.append(k)
            cred.encrypted_extra = vault_crypto.encrypt_json(merged, credential_context(cred.id, "extra")) if merged else None

    if "allowed_customer_ids" in updates and principal.is_customer_scoped:
        raise HTTPException(status_code=403, detail="Only an administrator who is not limited to particular Client "
                                                    "Folders can change which folders may use a credential.")
    if updates.get("name") is not None:
        new_name = str(updates["name"]).strip()
        if not new_name:
            raise HTTPException(status_code=400, detail="A credential needs a name.")
        clash = db.query(Credential).filter(Credential.name == new_name, Credential.id != cred.id).first()
        if clash:
            raise HTTPException(status_code=409, detail=f"Credential '{new_name}' already exists.")
        updates["name"] = new_name
    for required in ("name", "credential_type"):
        if required in updates and updates[required] is None:
            updates.pop(required)
    for k, v in updates.items():
        setattr(cred, k, v)

    after = _audit_view(cred)
    notes = []
    if secret_changed:
        notes.append("secret replaced")
    if extra_changed:
        notes.append("settings changed: " + ", ".join(sorted(extra_changed)))
    log_audit_event(
        db, principal, "CREDENTIAL_UPDATED", "credential", cred.name,
        "Updated credential" + (" (" + "; ".join(notes) + ")" if notes else ""),
        _client_ip(request), commit=False, before=before, after=after,
    )
    if secret_changed:
        # Replacing the secret here is a rotation, however it was done; it is recorded as one.
        log_audit_event(
            db, principal, "CREDENTIAL_PASSWORD_ROTATED", "credential", cred.name,
            f"Secret replaced through the credential editor by '{principal.username}'", _client_ip(request), commit=False,
        )
    db.commit()
    db.refresh(cred)
    return _to_cred_resp(cred)


def _rotate(db: Session, principal: Principal, cred: Credential, rot_in: PasswordRotationRequest,
            request: Request, how: str) -> CredentialResponse:
    cred.encrypted_secret = vault_crypto.encrypt_secret(rot_in.new_password, credential_context(cred.id, "secret"))
    cred.password_updated_at = utcnow()
    # Who did it is the authenticated caller. The system a caller says it is acting for is a claim, kept as such.
    cred.rotated_by = principal.username
    claimed = (rot_in.rotated_by_system or "").strip()
    log_audit_event(
        db, principal, "CREDENTIAL_PASSWORD_ROTATED", "credential", cred.name,
        f"{how} by '{principal.username}'" + (f" (caller states it acts for '{claimed[:100]}')" if claimed else ""),
        _client_ip(request), commit=False,
    )
    db.commit()
    db.refresh(cred)
    return _to_cred_resp(cred)


@router.post("/{cred_id}/rotate-password", response_model=CredentialResponse)
def rotate_credential_password_by_id(
    cred_id: int,
    rot_in: PasswordRotationRequest,
    request: Request,
    principal: Principal = Depends(require_permission("rotate_passwords")),
    db: Session = Depends(get_db),
):
    """External automated password rotation endpoint by Credential ID."""
    cred = _scoped_credential(db, principal, cred_id=cred_id, to_change=True)
    return _rotate(db, principal, cred, rot_in, request, "Password rotated via API")


@router.put("/by-name/{cred_name}/rotate-password", response_model=CredentialResponse)
def rotate_credential_password_by_name(
    cred_name: str,
    rot_in: PasswordRotationRequest,
    request: Request,
    principal: Principal = Depends(require_permission("rotate_passwords")),
    db: Session = Depends(get_db),
):
    """
    External automated password rotation endpoint by Credential Name (ideal for Active Directory / CyberArk
    webhooks updating domain account passwords stored internally without modifying job IDs).
    """
    cred = _scoped_credential(db, principal, name=cred_name, to_change=True)
    return _rotate(db, principal, cred, rot_in, request, "Domain/account password rotated externally")


def _reveal(db: Session, principal: Principal, cred: Credential, reason: str, request: Request,
            how: str) -> CredentialRevealedResponse:
    if principal.auth_method == "dev_default":
        # With sign-in off there is nobody to hold to account for reading a secret.
        raise HTTPException(status_code=403, detail="Sign in to reveal a secret: this action is recorded against a named account.")
    try:
        dec_secret = vault_crypto.decrypt_secret(cred.encrypted_secret, credential_context(cred.id, "secret"))
        dec_extra = vault_crypto.decrypt_json(cred.encrypted_extra, credential_context(cred.id, "extra"))
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=f"The secret of '{cred.name}' cannot be decrypted: {exc}")
    log_audit_event(
        db, principal, "CREDENTIAL_SECRET_REVEALED", "credential", cred.name,
        f"{how} by {principal.username}. Reason given: {reason.strip()[:500]}",
        _client_ip(request), commit=False,
    )
    db.commit()
    base_data = _to_cred_resp(cred).model_dump()
    return CredentialRevealedResponse(**base_data, secret=dec_secret, extra=dec_extra)


@router.post("/{cred_id}/reveal", response_model=CredentialRevealedResponse)
def reveal_credential_secret(
    cred_id: int,
    body: RevealRequest,
    request: Request,
    principal: Principal = Depends(require_permission("reveal_credentials")),
    db: Session = Depends(get_db),
):
    """Lets an authorised administrator read a stored secret. A reason is required and kept in the audit trail."""
    cred = _scoped_credential(db, principal, cred_id=cred_id, to_change=True)
    return _reveal(db, principal, cred, body.reason, request, "Decrypted secret retrieved")


@router.get("/by-name/{cred_name}/secret", response_model=CredentialRevealedResponse)
def reveal_credential_by_name(
    cred_name: str,
    request: Request,
    reason: str = Query(..., min_length=5, max_length=500, description="Why the secret is being read; kept in the audit trail"),
    principal: Principal = Depends(require_permission("reveal_credentials")),
    db: Session = Depends(get_db),
):
    """Controlled API to pull out decrypted credentials by name for authorized automation/administrators."""
    cred = _scoped_credential(db, principal, name=cred_name, to_change=True)
    return _reveal(db, principal, cred, reason, request, "Decrypted secret pulled by name via API")


@router.delete("/{cred_id}", status_code=204)
def delete_credential(
    cred_id: int,
    request: Request,
    principal: Principal = Depends(require_permission("manage_credentials")),
    db: Session = Depends(get_db),
):
    cred = _scoped_credential(db, principal, cred_id=cred_id, to_change=True)
    from app.models import Job, Customer
    # Everything that uses it counts, in folders this person cannot see too; those are only counted, not named.
    users = [(j.customer_id, f"job '{j.name}'") for j in db.query(Job).all()
             if j.run_as_credential_id == cred.id or cred.id in j.get_credential_ids_list()]
    users += [(c.id, f"client folder '{c.name}'") for c in
              db.query(Customer).filter(Customer.default_run_as_credential_id == cred.id).all()]
    used_by = [label for cid, label in users if principal.can_access_customer(cid)]
    hidden = sum(1 for cid, _ in users if not principal.can_access_customer(cid))
    from app.config import settings as _settings
    for in_use, what in (
        (_settings.JOB_DEFAULT_RUN_AS_CREDENTIAL, "the server's default Run-As account (JOB_DEFAULT_RUN_AS_CREDENTIAL)"),
        ((_settings.SMTP_CREDENTIAL_NAME or "SMTP_RELAY") if _settings.SMTP_ENABLED else None, "the alert e-mail relay"),
        ((_settings.SMS_CREDENTIAL_NAME or "SMS_GATEWAY") if _settings.SMS_ENABLED else None, "the SMS gateway"),
    ):
        if in_use and str(in_use).strip().lower() == cred.name.strip().lower():
            used_by.append(what)
    if used_by or hidden:
        # Deleting a Run-As credential would make its jobs run as the scheduler's own service account instead.
        shown = ", ".join(used_by[:5]) + (f" and {len(used_by) - 5} more" if len(used_by) > 5 else "")
        if hidden:
            shown += (", " if shown else "") + f"{hidden} item(s) in Client Folders outside yours"
        raise HTTPException(status_code=409, detail=f"Credential '{cred.name}' is still used by {shown}. Remove it from those first.")

    log_audit_event(
        db, principal, "CREDENTIAL_DELETED", "credential", cred.name,
        "Deleted credential from encrypted vault", _client_ip(request),
        commit=False, before=_audit_view(cred), after={},
    )
    db.delete(cred)
    db.commit()
    return None
