from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Credential, utcnow
from app.schemas import (
    CredentialCreate, CredentialUpdate, CredentialResponse,
    CredentialRevealedResponse, PasswordRotationRequest
)
from app.security import Principal, require_permission, vault_crypto, log_audit_event

router = APIRouter(prefix="/api/credentials", tags=["Encrypted Credential Vault"])


# Keys of the encrypted "extra" blob that are safe to show back in the editor (no keys/passwords).
PUBLIC_EXTRA_KEYS = ("from_addr", "use_tls", "use_ssl", "ssh_fingerprint")


def _public_settings(c: Credential) -> dict:
    try:
        extra = vault_crypto.decrypt_json(c.encrypted_extra) or {}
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
        password_updated_at=c.password_updated_at,
        rotated_by=c.rotated_by,
        created_at=c.created_at,
        updated_at=c.updated_at,
    )


def usable_credential_ids(db: Session, principal: Principal) -> Optional[set]:
    """None = every credential. For a client-scoped user: only credentials their clients' jobs or defaults already use."""
    if not principal.is_customer_scoped:
        return None
    from app.models import Job, Customer
    ids: set = set()
    cids = list(principal.allowed_customer_ids or [])
    if not cids:
        return ids
    for cust in db.query(Customer).filter(Customer.id.in_(cids)).all():
        if cust.default_run_as_credential_id:
            ids.add(cust.default_run_as_credential_id)
    for job in db.query(Job).filter(Job.customer_id.in_(cids)).all():
        if job.run_as_credential_id:
            ids.add(job.run_as_credential_id)
        ids.update(job.get_credential_ids_list())
    return ids


def _scoped_credential(db: Session, principal: Principal, *, cred_id: Optional[int] = None,
                       name: Optional[str] = None) -> Credential:
    """
    The credential named by id or name, if this principal may touch it. Someone limited to particular Client
    Folders can only reach the credentials those folders' jobs use; any other credential is reported as not
    found, exactly like one that does not exist, so its existence is not revealed either.
    """
    q = db.query(Credential)
    cred = q.filter(Credential.id == cred_id).first() if cred_id is not None else q.filter(Credential.name == name).first()
    usable = usable_credential_ids(db, principal)
    if not cred or (usable is not None and cred.id not in usable):
        label = f"Credential '{name}'" if name is not None else "Credential"
        raise HTTPException(status_code=404, detail=f"{label} not found.")
    return cred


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
    if db.query(Credential).filter(Credential.name == cred_in.name).first():
        raise HTTPException(status_code=400, detail=f"Credential '{cred_in.name}' already exists.")

    enc_secret = vault_crypto.encrypt_secret(cred_in.secret)
    enc_extra = vault_crypto.encrypt_json(cred_in.extra)

    cred = Credential(
        name=cred_in.name.strip(),
        credential_type=cred_in.credential_type,
        description=cred_in.description,
        domain=cred_in.domain,
        username=cred_in.username,
        host=cred_in.host,
        port=cred_in.port,
        encrypted_secret=enc_secret,
        encrypted_extra=enc_extra,
        password_updated_at=utcnow(),
        rotated_by=principal.username,
    )
    db.add(cred)
    db.commit()
    db.refresh(cred)

    log_audit_event(
        db, principal, "CREDENTIAL_CREATED", "credential", cred.name,
        f"Stored encrypted {cred.credential_type} credential ({cred.identity_display})",
        request.client.host if request.client else None
    )
    return _to_cred_resp(cred)


@router.put("/{cred_id}", response_model=CredentialResponse)
def update_credential(
    cred_id: int,
    cred_in: CredentialUpdate,
    request: Request,
    principal: Principal = Depends(require_permission("manage_credentials")),
    db: Session = Depends(get_db),
):
    cred = _scoped_credential(db, principal, cred_id=cred_id)

    updates = cred_in.model_dump(exclude_unset=True)
    if "secret" in updates:
        raw_sec = updates.pop("secret")
        if raw_sec:
            cred.encrypted_secret = vault_crypto.encrypt_secret(raw_sec)
            cred.password_updated_at = utcnow()
            cred.rotated_by = principal.username

    if "extra" in updates:
        # MERGE into the stored settings so an edit never wipes values the form cannot show (e.g. a private key).
        # A key sent as null is removed.
        raw_extra = updates.pop("extra")
        if raw_extra is None:
            cred.encrypted_extra = None
        else:
            try:
                merged = dict(vault_crypto.decrypt_json(cred.encrypted_extra) or {})
            except Exception:
                merged = {}
            for k, v in raw_extra.items():
                if v is None:
                    merged.pop(k, None)
                else:
                    merged[k] = v
            cred.encrypted_extra = vault_crypto.encrypt_json(merged) if merged else None

    for k, v in updates.items():
        setattr(cred, k, v)

    db.commit()
    db.refresh(cred)

    log_audit_event(
        db, principal, "CREDENTIAL_UPDATED", "credential", cred.name,
        "Updated credential configuration",
        request.client.host if request.client else None
    )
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
    cred = _scoped_credential(db, principal, cred_id=cred_id)

    cred.encrypted_secret = vault_crypto.encrypt_secret(rot_in.new_password)
    cred.password_updated_at = utcnow()
    cred.rotated_by = rot_in.rotated_by_system or principal.username
    db.commit()
    db.refresh(cred)

    log_audit_event(
        db, principal, "CREDENTIAL_PASSWORD_ROTATED", "credential", cred.name,
        f"Password rotated via API by '{cred.rotated_by}'",
        request.client.host if request.client else None
    )
    return _to_cred_resp(cred)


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
    cred = _scoped_credential(db, principal, name=cred_name)

    cred.encrypted_secret = vault_crypto.encrypt_secret(rot_in.new_password)
    cred.password_updated_at = utcnow()
    cred.rotated_by = rot_in.rotated_by_system or principal.username
    db.commit()
    db.refresh(cred)

    log_audit_event(
        db, principal, "CREDENTIAL_PASSWORD_ROTATED", "credential", cred.name,
        f"Domain/account password rotated externally by '{cred.rotated_by}'",
        request.client.host if request.client else None
    )
    return _to_cred_resp(cred)


@router.post("/{cred_id}/reveal", response_model=CredentialRevealedResponse)
def reveal_credential_secret(
    cred_id: int,
    request: Request,
    principal: Principal = Depends(require_permission("reveal_credentials")),
    db: Session = Depends(get_db),
):
    """RBAC-protected endpoint allowing authorized Administrators to retrieve/decrypt a stored secret (audited)."""
    cred = _scoped_credential(db, principal, cred_id=cred_id)

    dec_secret = vault_crypto.decrypt_secret(cred.encrypted_secret)
    dec_extra = vault_crypto.decrypt_json(cred.encrypted_extra)

    log_audit_event(
        db, principal, "CREDENTIAL_SECRET_REVEALED", "credential", cred.name,
        f"Decrypted secret retrieved by {principal.username}",
        request.client.host if request.client else None
    )

    base_data = _to_cred_resp(cred).model_dump()
    return CredentialRevealedResponse(**base_data, secret=dec_secret, extra=dec_extra)


@router.get("/by-name/{cred_name}/secret", response_model=CredentialRevealedResponse)
def reveal_credential_by_name(
    cred_name: str,
    request: Request,
    principal: Principal = Depends(require_permission("reveal_credentials")),
    db: Session = Depends(get_db),
):
    """Controlled API to pull out decrypted credentials by name for authorized automation/administrators."""
    cred = _scoped_credential(db, principal, name=cred_name)

    dec_secret = vault_crypto.decrypt_secret(cred.encrypted_secret)
    dec_extra = vault_crypto.decrypt_json(cred.encrypted_extra)

    log_audit_event(
        db, principal, "CREDENTIAL_SECRET_REVEALED", "credential", cred.name,
        f"Decrypted secret pulled by name via API by {principal.username}",
        request.client.host if request.client else None
    )

    base_data = _to_cred_resp(cred).model_dump()
    return CredentialRevealedResponse(**base_data, secret=dec_secret, extra=dec_extra)


@router.delete("/{cred_id}", status_code=204)
def delete_credential(
    cred_id: int,
    request: Request,
    principal: Principal = Depends(require_permission("manage_credentials")),
    db: Session = Depends(get_db),
):
    cred = _scoped_credential(db, principal, cred_id=cred_id)
    from app.models import Job, Customer
    used_by = [f"job '{j.name}'" for j in db.query(Job).all()
               if j.run_as_credential_id == cred.id or cred.id in j.get_credential_ids_list()]
    used_by += [f"client folder '{c.name}'" for c in
                db.query(Customer).filter(Customer.default_run_as_credential_id == cred.id).all()]
    if used_by:
        # Deleting a Run-As credential would make its jobs run as the scheduler's own service account instead.
        shown = ", ".join(used_by[:5]) + (f" and {len(used_by) - 5} more" if len(used_by) > 5 else "")
        raise HTTPException(status_code=409, detail=f"Credential '{cred.name}' is still used by {shown}. Remove it from those first.")

    c_name = cred.name
    db.delete(cred)
    db.commit()

    log_audit_event(
        db, principal, "CREDENTIAL_DELETED", "credential", c_name,
        "Deleted credential from encrypted vault",
        request.client.host if request.client else None
    )
    return None
