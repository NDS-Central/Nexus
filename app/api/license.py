from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app import license as L
from app import license_service as svc
from app.config import settings
from app.database import get_db
from app.models import LicenseKey
from app.security import Principal, log_audit_event, require_global_permission, require_permission, vault_crypto
from app.vault import PLAIN_LICENSE_PREFIX

router = APIRouter(prefix="/api/license", tags=["License"])


class LicenseApply(BaseModel):
    key: str
    # Needed to apply a key that expires sooner than the one in force (it brings the stop date forward).
    confirm_shorter: bool = False


def _status_payload(db: Session) -> dict:
    st = svc.get_status(db, use_cache=False)
    lic = st.license
    return {
        "state": st.state,
        "message": st.message,
        "licensee": lic.licensee if lic else None,
        "edition": lic.edition_name if lic else None,
        "expires_on": lic.expires_on.isoformat() if lic else None,
        "perpetual": bool(lic and lic.perpetual),
        "days_left": st.days_left,
        "grace_ends_on": st.grace_ends_on.isoformat() if st.grace_ends_on else None,
        "enforced": settings.LICENSE_ENFORCEMENT,
        "automatic_runs_stopped": bool(settings.LICENSE_ENFORCEMENT and st.blocks_automatic_runs),
    }


def _describe(lic) -> str:
    return f"{lic.licensee} / {lic.edition} / expires {lic.expires_on.isoformat()}" if lic else "none"


@router.get("")
def get_license(principal: Principal = Depends(require_permission("view")), db: Session = Depends(get_db)):
    return _status_payload(db)


@router.put("")
def apply_license(
    body: LicenseApply,
    request: Request,
    # The licence is the whole server's, so someone limited to particular Client Folders cannot replace it.
    principal: Principal = Depends(require_global_permission("manage_credentials")),
    db: Session = Depends(get_db),
):
    """
    Verifies the key (signature, date, typos) and, only if genuine and usable, makes it the active key.
    A key that has already expired is refused: replacing a working key with it would stop every scheduled job
    (when licensing is enforced). A key that expires sooner than the current one needs confirm_shorter=true.
    """
    client_ip = request.client.host if request.client else None
    try:
        lic = L.parse_key(body.key)
    except L.LicenseError as exc:
        log_audit_event(db, principal, "LICENSE_REJECTED", "license", None, str(exc)[:200], client_ip)
        raise HTTPException(status_code=400, detail=str(exc))
    new_state = L.evaluate(lic).state
    current = svc.current_license(db)
    if new_state in ("expired", "grace"):
        reason = (f"The key is genuine but expired on {lic.expires_on.isoformat()}; applying it would replace "
                  f"the current licence ({_describe(current)}). It was not applied.")
        log_audit_event(db, principal, "LICENSE_REJECTED", "license", lic.licensee, reason[:400], client_ip)
        raise HTTPException(status_code=400, detail=reason + " Ask your vendor for a current key.")
    if current is not None and not body.confirm_shorter and not lic.perpetual \
            and (current.perpetual or lic.expires_on < current.expires_on):
        raise HTTPException(
            status_code=409,
            detail=f"This key expires on {lic.expires_on.isoformat()}, sooner than the licence in force "
                   f"({_describe(current)}). Send confirm_shorter=true to replace it anyway.",
        )
    canonical = "".join(body.key.split()).upper()
    db.query(LicenseKey).filter(LicenseKey.is_active == True).update({"is_active": False})  # noqa: E712
    # The key is a signed, public statement, not a secret: it is stored as it is, so that losing the vault's
    # master key cannot also read as "no licence" and stop scheduling.
    db.add(LicenseKey(
        encrypted_key=PLAIN_LICENSE_PREFIX + canonical,
        licensee=lic.licensee, edition=lic.edition, expires_on=lic.expires_on.isoformat(),
        applied_by=principal.username, is_active=True,
    ))
    log_audit_event(db, principal, "LICENSE_APPLIED", "license", lic.licensee,
                    f"edition={lic.edition} expires={lic.expires_on.isoformat()}; replaced: {_describe(current)}",
                    client_ip, commit=False)
    db.commit()
    svc.invalidate_cache()
    return _status_payload(db)


@router.post("/reactivate-previous")
def reactivate_previous_license(
    request: Request,
    principal: Principal = Depends(require_global_permission("manage_credentials")),
    db: Session = Depends(get_db),
):
    """Undoes the last change of licence: the key that was active before the current one becomes active again,
    provided it still verifies and has not expired."""
    rows = db.query(LicenseKey).order_by(LicenseKey.id.desc()).all()
    active = next((r for r in rows if r.is_active), None)
    older = [r for r in rows if not r.is_active and (active is None or r.id < active.id)]
    for row in older:
        lic = svc.license_from_row(row)
        if lic is None or L.evaluate(lic).state in ("expired", "grace"):
            continue
        if active is not None:
            active.is_active = False
        row.is_active = True
        log_audit_event(db, principal, "LICENSE_REACTIVATED", "license", lic.licensee,
                        f"Previous key made active again: {_describe(lic)}; replaced: "
                        f"{_describe(svc.license_from_row(active)) if active is not None else 'none'}",
                        request.client.host if request.client else None, commit=False)
        db.commit()
        svc.invalidate_cache()
        return _status_payload(db)
    raise HTTPException(status_code=404, detail="There is no earlier licence key that is still valid.")
