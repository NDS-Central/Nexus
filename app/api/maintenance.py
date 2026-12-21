from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from fastapi import APIRouter, Body, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from app.job_versions import api_error
from app.audit import snapshot_columns
from app.database import get_db
from app.job_versions import (
    PENDING_APPROVAL_RESPONSES, GovernedType, author_of, governed_change, hold_needs_approval, is_pending_response,
    parse_revert_at, record_config_revision, register_governed_type, state_change_alert,
)
from app.models import Customer, MaintenanceWindow
from app.scheduler import is_maintenance_window_active_now, utcnow
from app.schemas import (
    MaintenanceWindowCreate,
    MaintenanceWindowResponse,
    MaintenanceWindowUpdate,
    normalize_day_list,
)
from app.security import Principal, log_audit_event, require_permission

router = APIRouter(prefix="/api/maintenance", tags=["Maintenance & Blackout Windows"])

_COLUMNS = set(MaintenanceWindow.__table__.columns.keys())


def window_snapshot(db: Session, mw: MaintenanceWindow) -> Dict[str, Any]:
    return snapshot_columns(mw, ("id", "created_at"))


def _enrich_window(db: Session, mw: MaintenanceWindow) -> MaintenanceWindowResponse:
    resp = MaintenanceWindowResponse.model_validate(mw)
    if mw.customer_id:
        cust = db.query(Customer).filter(Customer.id == mw.customer_id).first()
        if cust:
            resp.customer_name = cust.name
            resp.customer_code = cust.code
    resp.is_currently_active = is_maintenance_window_active_now(mw, utcnow())
    return resp


def _as_utc(value) -> Optional[datetime]:
    """A window time as an aware UTC value. Text (from a stored request) is parsed; no zone means UTC."""
    if value is None or value == "":
        return None
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            raise HTTPException(status_code=400, detail=api_error("invalid_request", f"'{value}' is not a date and time."))
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def _validate_window(db: Session, merged: Dict[str, Any]) -> None:
    """
    The rules a window must meet as a whole, applied to the result of a create or an update alike. Only the
    one-time times were checked before, and only on create: a weekly window with equal start and end times (or
    a time cleared by an update) was saved, shown as active and never took effect.
    """
    if merged.get("window_type") not in ("weekly", "one_time"):
        raise HTTPException(status_code=400, detail=api_error("invalid_request", "window_type must be 'weekly' or 'one_time'."))
    if merged.get("behavior") not in ("hold", "skip"):
        raise HTTPException(status_code=400, detail=api_error("invalid_request", "behavior must be 'hold' or 'skip'."))
    if merged.get("customer_id") is not None and not db.query(Customer.id).filter(Customer.id == merged["customer_id"]).first():
        raise HTTPException(status_code=400, detail=api_error("invalid_request", "That Client Folder does not exist."))
    if merged["window_type"] == "one_time":
        start, end = merged.get("start_at"), merged.get("end_at")
        if not start or not end or end <= start:
            raise HTTPException(status_code=400, detail=api_error("invalid_request", "One-time maintenance windows require start_at < end_at."))
    else:
        if not merged.get("days_of_week"):
            raise HTTPException(status_code=400, detail=api_error("invalid_request", "A weekly window must name at least one day (for example 'sat,sun', or 'all')."))
        if not merged.get("start_time") or not merged.get("end_time"):
            raise HTTPException(status_code=400, detail=api_error("invalid_request", "A weekly window needs a start time and an end time (24-hour HH:MM, server local time)."))
        if merged["start_time"] == merged["end_time"]:
            raise HTTPException(
                status_code=400,
                detail=api_error("invalid_request", "A weekly window's start and end time are the same, so it would never be active. For a whole day use 00:00 to 23:59."),
            )


def apply_window_change(db: Session, kind: str, mw: Optional[MaintenanceWindow], payload: Dict[str, Any], principal: Optional[Principal]):
    """One change to a blackout window, in the session (no commit); used directly and when a request is approved."""
    scoped = principal is not None and principal.is_customer_scoped
    data = {k: v for k, v in payload.items() if k in _COLUMNS and k not in ("id", "created_at")}
    # A switch-off saved for approval carries is_active / state_revert_at; the routes take both out of an
    # ordinary edit, so they only arrive here from such a request.
    state_change = {k: data.pop(k) for k in ("is_active", "state_revert_at") if k in data} if kind == "update" else {}
    data.pop("state_revert_at", None)
    for key in ("start_at", "end_at"):
        if key in data:
            data[key] = _as_utc(data[key])
    if "days_of_week" in data and data["days_of_week"] is not None:
        try:
            data["days_of_week"] = normalize_day_list(data["days_of_week"], "days_of_week")
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=api_error("invalid_request", str(exc)))
    if "name" in data and data["name"] is not None:
        data["name"] = str(data["name"]).strip()
    if "target_server_pattern" in data:
        data["target_server_pattern"] = (str(data["target_server_pattern"]).strip() or None) if data["target_server_pattern"] else None

    if kind == "create":
        if not data.get("name"):
            raise HTTPException(status_code=400, detail=api_error("invalid_request", "A window needs a name."))
        if db.query(MaintenanceWindow).filter(MaintenanceWindow.name == data["name"]).first():
            raise HTTPException(status_code=409, detail=api_error("conflict", f"Maintenance window '{data['name']}' already exists."))
        if scoped and (data.get("customer_id") is None or principal is None or not principal.can_access_customer(data.get("customer_id"))):
            raise HTTPException(status_code=403, detail=api_error("forbidden", "Scoped operators can only create blackout windows for their assigned Client Folder(s)."))
        data.setdefault("window_type", "weekly")
        data.setdefault("behavior", "hold")
        data.setdefault("is_active", True)
        _validate_window(db, data)
        mw = MaintenanceWindow(**data)
        db.add(mw)
        return mw

    if mw is None:
        raise HTTPException(status_code=409, detail=api_error("conflict", "The maintenance window no longer exists."))
    if scoped and (mw.customer_id is None or principal is None or not principal.can_access_customer(mw.customer_id)):
        raise HTTPException(status_code=403, detail=api_error("forbidden", "Not permitted to modify this maintenance window."))

    if kind == "update":
        data.pop("is_active", None)   # switched through the toggle, which has its own rule and audit event
        if state_change:
            mw.is_active = bool(state_change.get("is_active", mw.is_active))
            revert = state_change.get("state_revert_at")
            mw.state_revert_at = None if mw.is_active else (_as_utc(revert) if revert else None)
        # The check above covers the window as it is; this covers what it would become. Without it, someone
        # limited to one Client Folder could clear the folder and turn their window into a blackout for everyone.
        if scoped and "customer_id" in data:
            if data["customer_id"] is None or principal is None or not principal.can_access_customer(data["customer_id"]):
                raise HTTPException(
                    status_code=403,
                    detail=api_error("forbidden", "Scoped operators can only keep a blackout window in their assigned Client Folder(s)."),
                )
        for required in ("name", "window_type", "behavior"):
            if required in data and (data[required] is None or not str(data[required]).strip()):
                raise HTTPException(status_code=400, detail=api_error("invalid_request", f"'{required}' cannot be empty."))
        if "name" in data and data["name"] != mw.name:
            if db.query(MaintenanceWindow).filter(MaintenanceWindow.name == data["name"], MaintenanceWindow.id != mw.id).first():
                raise HTTPException(status_code=409, detail=api_error("conflict", f"Maintenance window name '{data['name']}' is already used."))
        merged = {c: getattr(mw, c) for c in _COLUMNS}
        merged.update(data)
        merged["start_at"], merged["end_at"] = _as_utc(merged.get("start_at")), _as_utc(merged.get("end_at"))
        _validate_window(db, merged)
        for k, v in data.items():
            setattr(mw, k, v)
        return mw

    if kind == "delete":
        db.delete(mw)
        return None
    raise HTTPException(status_code=400, detail=api_error("invalid_request", "Unknown kind of change."))


register_governed_type(GovernedType(
    name="maintenance_window", label="blackout window", permission="manage_holidays",
    load=lambda db, object_id: db.query(MaintenanceWindow).filter(MaintenanceWindow.id == object_id).first(),
    snapshot=window_snapshot, apply=apply_window_change,
    display_name=lambda mw: mw.name,
    customer_of=lambda mw: mw.customer_id,
    audit_prefix="MAINTENANCE_WINDOW",
))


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


@router.post("", response_model=MaintenanceWindowResponse, status_code=201, responses=PENDING_APPROVAL_RESPONSES)
def create_maintenance_window(
    mw_in: MaintenanceWindowCreate,
    request: Request,
    principal: Principal = Depends(require_permission("manage_holidays")),
    db: Session = Depends(get_db),
):
    result = governed_change(
        db, principal, "maintenance_window", "create", None, mw_in.model_dump(),
        audit_detail=f"Type={mw_in.window_type}, Behavior={mw_in.behavior}",
    )
    if is_pending_response(result):
        return result
    db.refresh(result)
    return _enrich_window(db, result)


@router.put("/{window_id}", response_model=MaintenanceWindowResponse, responses=PENDING_APPROVAL_RESPONSES)
def update_maintenance_window(
    window_id: int,
    mw_in: MaintenanceWindowUpdate,
    request: Request,
    principal: Principal = Depends(require_permission("manage_holidays")),
    db: Session = Depends(get_db),
):
    mw = db.query(MaintenanceWindow).filter(MaintenanceWindow.id == window_id).first()
    if not mw:
        raise HTTPException(status_code=404, detail=api_error("not_found", "Maintenance window not found."))
    if principal.is_customer_scoped and (mw.customer_id is None or not principal.can_access_customer(mw.customer_id)):
        raise HTTPException(status_code=403, detail=api_error("forbidden", "Not permitted to modify this maintenance window."))

    updates = mw_in.model_dump(exclude_unset=True)
    if "is_active" in updates:
        wanted = updates.pop("is_active")
        if wanted is None:
            raise HTTPException(status_code=400, detail=api_error("invalid_request", "'is_active' cannot be empty."))
        if bool(wanted) != bool(mw.is_active):
            pending = _switch_or_request(db, principal, mw, bool(wanted), None)
            if pending is not None:
                return pending
            db.refresh(mw)
    if not updates:
        return _enrich_window(db, mw)
    result = governed_change(db, principal, "maintenance_window", "update", mw, updates)
    if is_pending_response(result):
        return result
    db.refresh(result)
    return _enrich_window(db, result)


def _switch_or_request(db: Session, principal: Principal, mw: MaintenanceWindow, active: bool, reason: Optional[str],
                       revert_at: Optional[datetime] = None):
    """
    Switches a window, except that with change approval on, switching one OFF (lifting a blackout) with no
    auto-resume time, or one beyond PAUSE_UNAPPROVED_MAX_HOURS, is saved as a change request (the 202 response
    is returned and nothing changes yet). Switching on never needs approval. None when done directly.
    """
    if not active:
        if not principal.has_permission("manage_holidays"):
            _set_window_active(db, principal, mw, active, reason, revert_at)   # raises the permission refusal
        if hold_needs_approval(revert_at):
            result = governed_change(
                db, principal, "maintenance_window", "update", mw,
                {"is_active": False, "state_revert_at": revert_at.isoformat() if revert_at else None}, note=reason,
                audit_detail="Blackout window switch-off approved" + (f"; reason: {reason}" if reason else ""),
            )
            return result if is_pending_response(result) else None
    _set_window_active(db, principal, mw, active, reason, revert_at)
    return None


def _set_window_active(db: Session, principal: Principal, mw: MaintenanceWindow, active: bool, reason: Optional[str],
                       revert_at: Optional[datetime] = None) -> None:
    """
    Switches a window on or off, with its own audit event and an alert. Switching one OFF lifts a blackout,
    which has the same effect as deleting it, so it needs the permission that deleting needs
    (manage_holidays). Switching one on only stops things, so 'operate' is enough.
    """
    if not active and not principal.has_permission("manage_holidays"):
        raise HTTPException(
            status_code=403,
            detail=api_error("forbidden", "Switching a blackout window off lifts the blackout, which needs the 'manage_holidays' permission. "
                   "Your role may switch a window on, not off."),
        )
    before = window_snapshot(db, mw)
    mw.is_active = active
    mw.state_revert_at = None if active else revert_at
    db.flush()
    record_config_revision(
        db, "maintenance_window", mw.id, mw.name, "resumed" if active else "paused",
        before=before, after=window_snapshot(db, mw), author=author_of(principal), note=reason,
    )
    log_audit_event(
        db, principal, "MAINTENANCE_WINDOW_TOGGLED", "maintenance_window", mw.name,
        f"Active={active}" + (f"; reason: {reason}" if reason else "")
        + (f"; switches back on automatically at {revert_at.isoformat(timespec='minutes')}" if not active and revert_at else ""),
        commit=False, before={"is_active": not active}, after={"is_active": active},
    )
    db.commit()
    state_change_alert(principal, "Blackout window", mw.name, "ON" if active else "OFF (blackout lifted)", reason)


@router.post("/{window_id}/toggle", response_model=MaintenanceWindowResponse, responses=PENDING_APPROVAL_RESPONSES)
def toggle_maintenance_window(
    window_id: int,
    request: Request,
    body: Optional[dict] = Body(default=None),
    principal: Principal = Depends(require_permission("operate")),
    db: Session = Depends(get_db),
):
    """Switches a window on or off. Send {"active": true|false, "reason": "..."} to say which (safe to repeat);
    with no body it flips. Switching a window off may carry "resume_at" (ISO time) or "resume_in_minutes": it then
    switches back on by itself. With change approval on, switching off with no such time (or one beyond
    PAUSE_UNAPPROVED_MAX_HOURS) is saved as a change request (HTTP 202) instead of taking effect."""
    mw = db.query(MaintenanceWindow).filter(MaintenanceWindow.id == window_id).first()
    if not mw:
        raise HTTPException(status_code=404, detail=api_error("not_found", "Maintenance window not found."))
    if principal.is_customer_scoped and (mw.customer_id is None or not principal.can_access_customer(mw.customer_id)):
        raise HTTPException(status_code=403, detail=api_error("forbidden", "Not permitted to toggle this maintenance window."))
    wanted = (body or {}).get("active")
    if wanted is not None and not isinstance(wanted, bool):
        raise HTTPException(status_code=400, detail=api_error("invalid_request", "'active' must be true or false."))
    target = (not mw.is_active) if wanted is None else wanted
    reason = str((body or {}).get("reason") or "").strip()[:300] or None
    revert_at = parse_revert_at(body)
    if revert_at is not None and target:
        raise HTTPException(status_code=400, detail=api_error("invalid_request", "An auto-resume time only applies when switching a window off."))
    if target != bool(mw.is_active):
        pending = _switch_or_request(db, principal, mw, target, reason, revert_at)
        if pending is not None:
            return pending
        db.refresh(mw)
    return _enrich_window(db, mw)


@router.delete("/{window_id}", status_code=204, responses=PENDING_APPROVAL_RESPONSES)
def delete_maintenance_window(
    window_id: int,
    request: Request,
    principal: Principal = Depends(require_permission("manage_holidays")),
    db: Session = Depends(get_db),
):
    mw = db.query(MaintenanceWindow).filter(MaintenanceWindow.id == window_id).first()
    if not mw:
        raise HTTPException(status_code=404, detail=api_error("not_found", "Maintenance window not found."))
    if principal.is_customer_scoped and (mw.customer_id is None or not principal.can_access_customer(mw.customer_id)):
        raise HTTPException(status_code=403, detail=api_error("forbidden", "Not permitted to delete this maintenance window."))
    result = governed_change(db, principal, "maintenance_window", "delete", mw, {})
    if is_pending_response(result):
        return result
    return None
