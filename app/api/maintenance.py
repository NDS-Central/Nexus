from datetime import timezone
from typing import List
from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Customer, MaintenanceWindow
from app.scheduler import is_maintenance_window_active_now, utcnow
from app.schemas import (
    MaintenanceWindowCreate,
    MaintenanceWindowResponse,
    MaintenanceWindowUpdate,
)
from app.security import Principal, log_audit_event, require_permission

router = APIRouter(prefix="/api/maintenance", tags=["Maintenance & Blackout Windows"])


def _enrich_window(db: Session, mw: MaintenanceWindow) -> MaintenanceWindowResponse:
    resp = MaintenanceWindowResponse.model_validate(mw)
    if mw.customer_id:
        cust = db.query(Customer).filter(Customer.id == mw.customer_id).first()
        if cust:
            resp.customer_name = cust.name
            resp.customer_code = cust.code
    resp.is_currently_active = is_maintenance_window_active_now(mw, utcnow())
    return resp


@router.get("", response_model=List[MaintenanceWindowResponse])
def list_maintenance_windows(
    principal: Principal = Depends(require_permission("view")),
    db: Session = Depends(get_db),
):
    windows = db.query(MaintenanceWindow).order_by(MaintenanceWindow.id.desc()).all()
    if principal.is_customer_scoped:
        windows = [
            w for w in windows
            if w.customer_id is None or principal.can_access_customer(w.customer_id)
        ]
    return [_enrich_window(db, w) for w in windows]


@router.post("", response_model=MaintenanceWindowResponse, status_code=201)
def create_maintenance_window(
    mw_in: MaintenanceWindowCreate,
    request: Request,
    principal: Principal = Depends(require_permission("manage_holidays")),
    db: Session = Depends(get_db),
):
    if db.query(MaintenanceWindow).filter(MaintenanceWindow.name == mw_in.name.strip()).first():
        raise HTTPException(status_code=400, detail=f"Maintenance window '{mw_in.name}' already exists.")

    if principal.is_customer_scoped:
        if mw_in.customer_id is None or not principal.can_access_customer(mw_in.customer_id):
            raise HTTPException(status_code=403, detail="Scoped operators can only create blackout windows for their assigned Client Folder(s).")

    if mw_in.window_type == "one_time" and (not mw_in.start_at or not mw_in.end_at or mw_in.end_at <= mw_in.start_at):
        raise HTTPException(status_code=400, detail="One-time maintenance windows require start_at < end_at.")

    data = mw_in.model_dump()
    data["name"] = data["name"].strip()
    if data.get("target_server_pattern"):
        data["target_server_pattern"] = data["target_server_pattern"].strip()
    mw = MaintenanceWindow(**data)
    db.add(mw)
    db.commit()
    db.refresh(mw)

    log_audit_event(
        db,
        principal,
        "MAINTENANCE_WINDOW_CREATED",
        "maintenance_window",
        mw.name,
        f"Type={mw.window_type}, Behavior={mw.behavior}",
        request.client.host if request.client else None,
    )
    return _enrich_window(db, mw)


@router.put("/{window_id}", response_model=MaintenanceWindowResponse)
def update_maintenance_window(
    window_id: int,
    mw_in: MaintenanceWindowUpdate,
    request: Request,
    principal: Principal = Depends(require_permission("manage_holidays")),
    db: Session = Depends(get_db),
):
    mw = db.query(MaintenanceWindow).filter(MaintenanceWindow.id == window_id).first()
    if not mw:
        raise HTTPException(status_code=404, detail="Maintenance window not found.")
    if principal.is_customer_scoped and (mw.customer_id is None or not principal.can_access_customer(mw.customer_id)):
        raise HTTPException(status_code=403, detail="Not permitted to modify this maintenance window.")

    updates = mw_in.model_dump(exclude_unset=True)
    # The check above covers the window as it is; this covers what it would become. Without it, someone
    # limited to one Client Folder could clear the folder and turn their window into a blackout for everyone.
    if principal.is_customer_scoped and "customer_id" in updates:
        if updates["customer_id"] is None or not principal.can_access_customer(updates["customer_id"]):
            raise HTTPException(
                status_code=403,
                detail="Scoped operators can only keep a blackout window in their assigned Client Folder(s).",
            )
    for required in ("name", "window_type", "behavior", "is_active"):
        if required in updates and updates[required] is None:
            raise HTTPException(status_code=400, detail=f"'{required}' cannot be empty.")
    if "name" in updates:
        updates["name"] = updates["name"].strip()
        clash = db.query(MaintenanceWindow).filter(
            MaintenanceWindow.name == updates["name"], MaintenanceWindow.id != mw.id
        ).first()
        if not updates["name"] or clash:
            raise HTTPException(status_code=400, detail=f"Maintenance window name '{updates['name']}' is empty or already used.")
    if updates.get("customer_id") is not None:
        if not db.query(Customer).filter(Customer.id == updates["customer_id"]).first():
            raise HTTPException(status_code=400, detail="That Client Folder does not exist.")
    merged_type = updates.get("window_type", mw.window_type)
    merged_start = updates.get("start_at", mw.start_at)
    merged_end = updates.get("end_at", mw.end_at)
    if merged_start and merged_end:
        # Stored times come back without a zone (UTC); make both comparable.
        merged_start, merged_end = (
            t.replace(tzinfo=timezone.utc) if t.tzinfo is None else t for t in (merged_start, merged_end)
        )
    if merged_type == "one_time" and (not merged_start or not merged_end or merged_end <= merged_start):
        raise HTTPException(status_code=400, detail="One-time maintenance windows require start_at < end_at.")
    for k, v in updates.items():
        setattr(mw, k, v)
    db.commit()
    db.refresh(mw)

    log_audit_event(
        db, principal, "MAINTENANCE_WINDOW_UPDATED", "maintenance_window", mw.name,
        f"Updated fields: {', '.join(updates.keys())}",
        request.client.host if request.client else None,
    )
    return _enrich_window(db, mw)


@router.post("/{window_id}/toggle", response_model=MaintenanceWindowResponse)
def toggle_maintenance_window(
    window_id: int,
    request: Request,
    principal: Principal = Depends(require_permission("operate")),
    db: Session = Depends(get_db),
):
    mw = db.query(MaintenanceWindow).filter(MaintenanceWindow.id == window_id).first()
    if not mw:
        raise HTTPException(status_code=404, detail="Maintenance window not found.")
    if principal.is_customer_scoped and (mw.customer_id is None or not principal.can_access_customer(mw.customer_id)):
        raise HTTPException(status_code=403, detail="Not permitted to toggle this maintenance window.")

    mw.is_active = not mw.is_active
    db.commit()
    db.refresh(mw)

    log_audit_event(
        db, principal, "MAINTENANCE_WINDOW_TOGGLED", "maintenance_window", mw.name,
        f"Active={mw.is_active}",
        request.client.host if request.client else None,
    )
    return _enrich_window(db, mw)


@router.delete("/{window_id}", status_code=204)
def delete_maintenance_window(
    window_id: int,
    request: Request,
    principal: Principal = Depends(require_permission("manage_holidays")),
    db: Session = Depends(get_db),
):
    mw = db.query(MaintenanceWindow).filter(MaintenanceWindow.id == window_id).first()
    if not mw:
        raise HTTPException(status_code=404, detail="Maintenance window not found.")
    if principal.is_customer_scoped and (mw.customer_id is None or not principal.can_access_customer(mw.customer_id)):
        raise HTTPException(status_code=403, detail="Not permitted to delete this maintenance window.")

    name = mw.name
    db.delete(mw)
    db.commit()
    log_audit_event(
        db, principal, "MAINTENANCE_WINDOW_DELETED", "maintenance_window", name, None,
        request.client.host if request.client else None,
    )
    return None
