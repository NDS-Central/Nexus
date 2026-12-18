from pathlib import Path
from typing import List
from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from app.config import PROJECT_DIR
from app.database import get_db
from app.models import Customer, Job
from app.schemas import CustomerCreate, CustomerUpdate, CustomerResponse
from app.security import Principal, require_permission, log_audit_event

router = APIRouter(prefix="/api/customers", tags=["Customers & Job Folders"])


def _to_customer_resp(db: Session, cust: Customer) -> CustomerResponse:
    resp = CustomerResponse.model_validate(cust)
    resp.job_count = db.query(Job).filter(Job.customer_id == cust.id).count()
    return resp


def _ensure_local_folders(cust: Customer) -> None:
    """Auto-creates local relative customer directories if specified."""
    for folder_val in (cust.default_script_folder, cust.default_watch_folder, cust.default_archive_folder):
        if not folder_val or folder_val.startswith("\\\\") or "{{" in folder_val:
            continue
        try:
            p = Path(folder_val)
            if not p.is_absolute():
                p = PROJECT_DIR / p
            p.mkdir(parents=True, exist_ok=True)
        except Exception:
            pass


@router.get("", response_model=List[CustomerResponse])
def list_customers(
    principal: Principal = Depends(require_permission("view")),
    db: Session = Depends(get_db),
):
    # Put Generic folder first, then alphabetical; respect Client Folder RBAC scope if restricted
    query = db.query(Customer)
    if principal.is_customer_scoped:
        query = query.filter(Customer.id.in_(principal.allowed_customer_ids or set()))
    customers = query.order_by(Customer.is_generic.desc(), Customer.name.asc()).all()
    return [_to_customer_resp(db, c) for c in customers]


@router.post("", response_model=CustomerResponse, status_code=201)
def create_customer(
    cust_in: CustomerCreate,
    request: Request,
    principal: Principal = Depends(require_permission("manage_customers")),
    db: Session = Depends(get_db),
):
    if principal.is_customer_scoped:
        raise HTTPException(status_code=403, detail="Client-scoped accounts cannot create new top-level Client Folders.")
    code_upper = cust_in.code.strip().upper()
    if db.query(Customer).filter((Customer.name == cust_in.name) | (Customer.code == code_upper)).first():
        raise HTTPException(status_code=400, detail="Customer name or code already exists.")

    data = cust_in.model_dump()
    data["code"] = code_upper
    cust = Customer(**data)
    db.add(cust)
    db.commit()
    db.refresh(cust)
    _ensure_local_folders(cust)

    log_audit_event(
        db, principal, "CUSTOMER_CREATED", "customer", cust.name,
        f"Created customer folder '{cust.code}'",
        request.client.host if request.client else None
    )
    return _to_customer_resp(db, cust)


@router.put("/{customer_id}", response_model=CustomerResponse)
def update_customer(
    customer_id: int,
    cust_in: CustomerUpdate,
    request: Request,
    principal: Principal = Depends(require_permission("manage_customers")),
    db: Session = Depends(get_db),
):
    cust = db.query(Customer).filter(Customer.id == customer_id).first()
    if not cust:
        raise HTTPException(status_code=404, detail="Customer folder not found.")
    if not principal.can_access_customer(cust.id):
        raise HTTPException(status_code=403, detail="Access denied: outside your assigned Client Folder scope.")

    updates = cust_in.model_dump(exclude_unset=True)
    new_run_as = updates.get("default_run_as_credential_id")
    if principal.is_customer_scoped and new_run_as and new_run_as != cust.default_run_as_credential_id:
        # Same rule as picking a credential on a job: only ones their Client Folders already use.
        from app.api.credentials import usable_credential_ids
        if new_run_as not in (usable_credential_ids(db, principal) or set()):
            raise HTTPException(status_code=403, detail="Access denied: that credential is not available to your Client Folders. Ask an administrator.")
    if "code" in updates and updates["code"]:
        updates["code"] = updates["code"].strip().upper()

    for k, v in updates.items():
        setattr(cust, k, v)

    db.commit()
    db.refresh(cust)
    _ensure_local_folders(cust)

    log_audit_event(
        db, principal, "CUSTOMER_UPDATED", "customer", cust.name,
        f"Updated customer defaults ({', '.join(updates.keys())})",
        request.client.host if request.client else None
    )
    return _to_customer_resp(db, cust)


@router.post("/{customer_id}/toggle-pause", response_model=CustomerResponse)
def toggle_customer_pause(
    customer_id: int,
    request: Request,
    principal: Principal = Depends(require_permission("operate")),
    db: Session = Depends(get_db),
):
    cust = db.query(Customer).filter(Customer.id == customer_id).first()
    if not cust:
        raise HTTPException(status_code=404, detail="Customer folder not found.")
    if not principal.can_access_customer(cust.id):
        raise HTTPException(status_code=403, detail="Access denied: outside your assigned Client Folder scope.")
    cust.is_paused = not cust.is_paused
    db.commit()
    db.refresh(cust)

    log_audit_event(
        db, principal, "CUSTOMER_PAUSED" if cust.is_paused else "CUSTOMER_RESUMED", "customer", cust.name,
        f"Customer folder set to {'Paused' if cust.is_paused else 'Active'}",
        request.client.host if request.client else None
    )
    return _to_customer_resp(db, cust)


@router.delete("/{customer_id}", status_code=204)
def delete_customer(
    customer_id: int,
    request: Request,
    principal: Principal = Depends(require_permission("manage_customers")),
    db: Session = Depends(get_db),
):
    cust = db.query(Customer).filter(Customer.id == customer_id).first()
    if not cust:
        raise HTTPException(status_code=404, detail="Customer folder not found.")
    if not principal.can_access_customer(cust.id):
        raise HTTPException(status_code=403, detail="Access denied: outside your assigned Client Folder scope.")
    if cust.is_generic or cust.code == "GENERIC":
        raise HTTPException(status_code=400, detail="The built-in Generic support folder cannot be deleted.")

    generic_cust = db.query(Customer).filter(Customer.code == "GENERIC").first()
    if generic_cust:
        db.query(Job).filter(Job.customer_id == cust.id).update({"customer_id": generic_cust.id})

    c_name = cust.name
    db.delete(cust)
    db.commit()

    log_audit_event(
        db, principal, "CUSTOMER_DELETED", "customer", c_name,
        "Deleted customer folder; reassigned any jobs to GENERIC.",
        request.client.host if request.client else None
    )
    return None
