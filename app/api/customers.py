import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
from fastapi import APIRouter, Body, Depends, HTTPException, Request
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.audit import snapshot_columns
from app.config import PROJECT_DIR, settings
from app.database import get_db
from app.job_versions import (
    PENDING_APPROVAL_RESPONSES, GovernedType, author_of, check_retention_floor, governed_change, hold_needs_approval,
    is_pending_response, job_snapshot, parse_revert_at, record_config_revision,
    record_revision, register_governed_type, state_change_alert, supersede_pending_object,
)
from app.models import (
    ApiKey, BatchQueue, Credential, Customer, DirectoryRoleMapping, HolidayCalendar, Job, MaintenanceWindow, User,
)
from app.schemas import CustomerCreate, CustomerUpdate, CustomerResponse
from app.security import Principal, require_permission, log_audit_event

router = APIRouter(prefix="/api/customers", tags=["Customers & Job Folders"])

_SNAPSHOT_SKIP = ("id", "created_at", "updated_at")

# The folder settings its jobs inherit: changing one changes what those jobs execute, where, as whom or when.
# With approval on, a change to any of these needs a second person, like a change to the job itself.
EXECUTION_DEFAULT_FIELDS = frozenset({
    "default_script_folder", "default_working_dir", "default_watch_folder", "default_archive_folder",
    "default_target_server", "default_execution_mode", "default_run_as_credential_id", "default_queue_id",
    "default_holiday_calendar_id", "default_variables",
})


def customer_snapshot(db: Session, cust: Customer) -> Dict[str, Any]:
    return snapshot_columns(cust, _SNAPSHOT_SKIP)


def _job_counts(db: Session) -> Dict[int, int]:
    return dict(db.query(Job.customer_id, func.count(Job.id)).group_by(Job.customer_id).all())


def _to_customer_resp(db: Session, cust: Customer, counts: Optional[Dict[int, int]] = None) -> CustomerResponse:
    resp = CustomerResponse.model_validate(cust)
    if counts is not None:
        resp.job_count = counts.get(cust.id, 0)
    else:
        resp.job_count = db.query(Job).filter(Job.customer_id == cust.id).count()
    return resp


def _admin_script_roots() -> List[Path]:
    roots = [Path(settings.SCRIPTS_DIR)]
    roots += [Path(p.strip()) for p in (settings.JOB_SCRIPT_ROOTS or "").split(";") if p.strip()]
    return roots


def _resolve_folder(folder_val: str) -> Optional[Path]:
    if not folder_val or "{{" in folder_val:
        return None
    try:
        p = Path(folder_val)
        if not p.is_absolute():
            p = PROJECT_DIR / p
        return p.resolve()
    except (OSError, ValueError):
        return None


def _under_any(path: Path, roots: List[Path]) -> bool:
    for root in roots:
        try:
            path.relative_to(root.resolve())
            return True
        except (ValueError, OSError):
            continue
    return False


def _ensure_local_folders(cust: Customer) -> None:
    """
    Creates the folder's local directories when they are named and missing. Only inside the scripts folder,
    an administrator's script root or the install folder: the directories are made with the server's own
    account, so a path typed by anyone who may edit a Client Folder must not be created just anywhere.
    """
    allowed = _admin_script_roots() + [PROJECT_DIR]
    for folder_val in (cust.default_script_folder, cust.default_watch_folder, cust.default_archive_folder):
        if not folder_val or folder_val.startswith("\\\\"):
            continue
        resolved = _resolve_folder(folder_val)
        if resolved is None or not _under_any(resolved, allowed):
            continue
        try:
            resolved.mkdir(parents=True, exist_ok=True)
        except Exception:
            pass


def _check_script_folder(principal: Optional[Principal], new_value: Optional[str]) -> None:
    """
    A Client Folder's script folder counts as a place jobs may run scripts from, so naming it is naming an
    execution root. That is an administrator's decision: it needs manage_users, and when JOB_SCRIPT_ROOTS is in
    force the folder must lie inside the scripts folder or one of those roots. Otherwise anyone who could edit
    a Client Folder could point it at C:\\ or the install folder and the script-root limit limited nothing.
    """
    if not new_value:
        return
    if principal is not None and not principal.has_permission("manage_users"):
        raise HTTPException(
            status_code=403,
            detail="Only an administrator may set or change a Client Folder's script folder: it decides where jobs may run scripts from.",
        )
    if (settings.JOB_SCRIPT_ROOTS or "").strip():
        resolved = _resolve_folder(new_value)
        if resolved is None or not _under_any(resolved, _admin_script_roots()):
            raise HTTPException(
                status_code=400,
                detail="The script folder must be inside the scripts folder or one of the folders listed in JOB_SCRIPT_ROOTS.",
            )


def _validate_target_server(mode, server) -> None:
    try:
        from app.executor import target_server_problem
    except ImportError:
        return
    if server and "{{" in str(server):
        return   # filled in from a variable at run time, and checked then
    problem = target_server_problem(mode, server)
    if problem:
        raise HTTPException(status_code=400, detail=problem)


def _validate_customer_references(db: Session, data: Dict[str, Any]) -> None:
    def _need(model, ident, what: str) -> None:
        if ident is not None and not db.query(model.id).filter(model.id == ident).first():
            raise HTTPException(status_code=400, detail=f"{what} ID {ident} does not exist.")
    if "default_run_as_credential_id" in data:
        _need(Credential, data.get("default_run_as_credential_id"), "Run-As credential")
    if "default_queue_id" in data:
        _need(BatchQueue, data.get("default_queue_id"), "Batch queue")
    if "default_holiday_calendar_id" in data:
        _need(HolidayCalendar, data.get("default_holiday_calendar_id"), "Holiday calendar")
    raw_vars = data.get("default_variables")
    if raw_vars not in (None, ""):
        try:
            parsed = json.loads(raw_vars) if isinstance(raw_vars, str) else raw_vars
        except ValueError:
            raise HTTPException(status_code=400, detail="default_variables must be a JSON object of name/value pairs.")
        if not isinstance(parsed, dict):
            raise HTTPException(status_code=400, detail="default_variables must be a JSON object of name/value pairs.")


def _scope_holders(db: Session, customer_id: int):
    """Users, API keys and directory mappings whose Client Folder restriction names this folder."""
    found = []
    for model, label, name_attr in ((User, "user", "username"), (ApiKey, "API key", "name"), (DirectoryRoleMapping, "directory mapping", "match_value")):
        for row in db.query(model).filter(model.allowed_customer_ids.isnot(None)).all():
            try:
                ids = json.loads(row.allowed_customer_ids)
            except ValueError:
                continue
            if isinstance(ids, list) and customer_id in [int(i) for i in ids if str(i).strip().isdigit()]:
                found.append((row, label, getattr(row, name_attr), [int(i) for i in ids if str(i).strip().isdigit()]))
    return found


def apply_customer_change(db: Session, kind: str, cust: Optional[Customer], payload: Dict[str, Any], principal: Optional[Principal]):
    """
    Validates and makes one change to a Client Folder in the session (no commit). Used for a direct change and,
    again, when a change request is approved; `principal` is the person whose rights limit it.
    """
    if kind == "create":
        data = {k: v for k, v in payload.items() if k in Customer.__table__.columns.keys() and k not in ("id", "created_at", "updated_at")}
        # Only the built-in folder is "generic", and a folder starts unpaused; neither is a client's to set.
        data["is_generic"] = False
        data["is_paused"] = False
        data["code"] = (data.get("code") or "").strip().upper()
        data["name"] = (data.get("name") or "").strip()
        if not data["name"] or not data["code"]:
            raise HTTPException(status_code=400, detail="A Client Folder needs a name and a code.")
        if db.query(Customer).filter((Customer.name == data["name"]) | (Customer.code == data["code"])).first():
            raise HTTPException(status_code=409, detail="Customer name or code already exists.")
        _validate_customer_references(db, data)
        _validate_target_server(data.get("default_execution_mode"), data.get("default_target_server"))
        check_retention_floor(principal, data.get("default_log_retention_days"), None, data.get("default_log_retention_max_runs"), None)
        _check_script_folder(principal, data.get("default_script_folder"))
        if principal is not None and data.get("default_run_as_credential_id"):
            from app.api.jobs import _assert_credentials_usable
            _assert_credentials_usable(db, principal, None, data["default_run_as_credential_id"], None, None)
        cust = Customer(**data)
        db.add(cust)
        return cust

    if cust is None:
        raise HTTPException(status_code=409, detail="The Client Folder no longer exists.")

    if kind == "update":
        updates = {k: v for k, v in payload.items() if k in Customer.__table__.columns.keys()}
        for forbidden in ("id", "is_generic", "created_at", "updated_at"):
            updates.pop(forbidden, None)
        # is_paused / state_revert_at only arrive from a pause that was saved for approval (the routes take them
        # out of an ordinary edit and handle them through _pause_or_request).
        if "is_paused" in updates:
            updates["is_paused"] = bool(updates["is_paused"])
        else:
            updates.pop("state_revert_at", None)
        if isinstance(updates.get("state_revert_at"), str):
            # Approval may come after the time passed; then the hold simply ends at the next check.
            raw = updates["state_revert_at"]
            when = datetime.fromisoformat(raw.replace("Z", "+00:00")) if raw else None
            updates["state_revert_at"] = when.replace(tzinfo=timezone.utc) if (when and when.tzinfo is None) else when
        if updates.get("is_paused") is False:
            updates["state_revert_at"] = None
        for required in ("name", "code", "default_execution_mode"):
            if required in updates and (updates[required] is None or not str(updates[required]).strip()):
                raise HTTPException(status_code=400, detail=f"'{required}' cannot be empty.")
        if "code" in updates:
            updates["code"] = updates["code"].strip().upper()
        if "name" in updates:
            updates["name"] = updates["name"].strip()
        built_in = cust.is_generic or cust.code == "GENERIC"
        if built_in and (updates.get("code", cust.code) != cust.code or updates.get("name", cust.name) != cust.name):
            # The server looks this folder up by its code at every start and re-creates it when it is missing;
            # re-coding it made that insert collide with the renamed row and the server no longer started.
            raise HTTPException(status_code=400, detail="The built-in Generic support folder cannot be renamed or re-coded.")
        if "name" in updates and updates["name"] != cust.name and db.query(Customer).filter(Customer.name == updates["name"], Customer.id != cust.id).first():
            raise HTTPException(status_code=409, detail=f"Client Folder name '{updates['name']}' already exists.")
        if "code" in updates and updates["code"] != cust.code and db.query(Customer).filter(Customer.code == updates["code"], Customer.id != cust.id).first():
            raise HTTPException(status_code=409, detail=f"Client Folder code '{updates['code']}' already exists.")
        _validate_customer_references(db, updates)
        if "default_target_server" in updates or "default_execution_mode" in updates:
            _validate_target_server(
                updates.get("default_execution_mode", cust.default_execution_mode),
                updates.get("default_target_server", cust.default_target_server),
            )
        check_retention_floor(
            principal,
            updates.get("default_log_retention_days", cust.default_log_retention_days), cust.default_log_retention_days,
            updates.get("default_log_retention_max_runs", cust.default_log_retention_max_runs), cust.default_log_retention_max_runs,
        )
        if "default_script_folder" in updates and (updates["default_script_folder"] or None) != (cust.default_script_folder or None):
            _check_script_folder(principal, updates["default_script_folder"])
        new_run_as = updates.get("default_run_as_credential_id")
        if principal is not None and new_run_as and new_run_as != cust.default_run_as_credential_id:
            # Same rule as picking a credential on a job, for the same reason: every job in the folder gets it.
            from app.api.jobs import _assert_credentials_usable
            _assert_credentials_usable(db, principal, None, new_run_as, None, cust.id)
        for k, v in updates.items():
            setattr(cust, k, v)
        return cust

    if kind == "delete":
        if cust.is_generic or cust.code == "GENERIC":
            raise HTTPException(status_code=400, detail="The built-in Generic support folder cannot be deleted.")
        generic_cust = db.query(Customer).filter(Customer.code == "GENERIC").first()
        if generic_cust is None:
            raise HTTPException(status_code=409, detail="The Generic support folder is missing, so this folder's jobs have nowhere to go.")

        # Restrictions that name this folder are cleaned up with it. Left behind, the id could be handed to
        # the next folder created and those accounts would see a different client's jobs without any grant.
        holders = _scope_holders(db, cust.id)
        only_this = [f"{label} '{name}'" for _row, label, name, ids in holders if set(ids) == {cust.id}]
        if only_this:
            raise HTTPException(
                status_code=409,
                detail="These are restricted to this Client Folder only: " + ", ".join(only_this[:20])
                       + ". Give them another folder, or remove them, first (an empty restriction would mean every folder).",
            )
        for row, _label, _name, ids in holders:
            row.allowed_customer_ids = json.dumps([i for i in ids if i != cust.id])
            if hasattr(row, "token_version"):
                row.token_version = int(row.token_version or 0) + 1   # the account's reach changed: end its sessions

        author = author_of(principal) if principal is not None else {"username": "system"}
        for job in db.query(Job).filter(Job.customer_id == cust.id).all():
            before = job_snapshot(job)
            job.customer_id = generic_cust.id
            record_revision(
                db, job, "moved", before=before, author=author,
                note=f"Client Folder '{cust.name}' was deleted; the job now inherits the Generic folder's defaults.",
            )
        for window in db.query(MaintenanceWindow).filter(MaintenanceWindow.customer_id == cust.id).all():
            supersede_pending_object(db, "maintenance_window", window.id, None, "Its Client Folder was deleted.")
            db.delete(window)
        db.delete(cust)
        return None

    raise HTTPException(status_code=400, detail="Unknown kind of change.")


register_governed_type(GovernedType(
    name="customer", label="Client Folder", permission="manage_customers",
    load=lambda db, object_id: db.query(Customer).filter(Customer.id == object_id).first(),
    snapshot=customer_snapshot, apply=apply_customer_change,
    display_name=lambda cust: cust.name,
    governed_kinds=frozenset({"update", "delete"}),
    governed_fields=EXECUTION_DEFAULT_FIELDS | {"is_paused"},
    customer_of=lambda cust: cust.id,
    audit_prefix="CUSTOMER",
))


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
    counts = _job_counts(db)
    return [_to_customer_resp(db, c, counts) for c in customers]


@router.post("", response_model=CustomerResponse, status_code=201)
def create_customer(
    cust_in: CustomerCreate,
    request: Request,
    principal: Principal = Depends(require_permission("manage_customers")),
    db: Session = Depends(get_db),
):
    if principal.is_customer_scoped:
        raise HTTPException(status_code=403, detail="Client-scoped accounts cannot create new top-level Client Folders.")
    result = governed_change(
        db, principal, "customer", "create", None, cust_in.model_dump(),
        audit_action="CUSTOMER_CREATED", audit_detail=f"Created customer folder '{cust_in.code.strip().upper()}'",
    )
    if is_pending_response(result):
        return result
    db.refresh(result)
    _ensure_local_folders(result)
    return _to_customer_resp(db, result)


@router.put("/{customer_id}", response_model=CustomerResponse, responses=PENDING_APPROVAL_RESPONSES)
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
    # Pausing is an operator's action with its own permission and its own audit event. Sent through this
    # general update it used to need neither and showed up only as "updated (is_paused)".
    wanted_pause = updates.pop("is_paused", None)
    if wanted_pause is not None and bool(wanted_pause) != bool(cust.is_paused):
        if not principal.has_permission("operate"):
            raise HTTPException(status_code=403, detail="Pausing or resuming a Client Folder needs the 'operate' permission.")
        pending = _pause_or_request(db, principal, cust, bool(wanted_pause), None, None)
        if pending is not None:
            return pending
        db.refresh(cust)
    if not updates:
        return _to_customer_resp(db, cust)

    result = governed_change(db, principal, "customer", "update", cust, updates)
    if is_pending_response(result):
        return result
    db.refresh(result)
    _ensure_local_folders(result)
    return _to_customer_resp(db, result)


def skip_catchup_after_resume(db: Session, customer_id: int) -> int:
    """
    Jobs that came due while the folder was paused would otherwise look overdue and fire a catch-up run the
    moment it resumes. Moves each to its next regular occurrence (no commit); returns how many were moved.
    """
    from app.scheduler import calculate_job_next_run
    moved = 0
    now = datetime.now(timezone.utc)
    for job in db.query(Job).filter(Job.customer_id == customer_id, Job.is_enabled == True).all():  # noqa: E712
        if job.schedule_type not in ("cron", "interval", "daily") or job.next_run_at is None:
            continue
        due = job.next_run_at if job.next_run_at.tzinfo else job.next_run_at.replace(tzinfo=timezone.utc)
        if due < now:
            job.next_run_at = calculate_job_next_run(db, job)
            moved += 1
    db.flush()
    return moved


def _pause_or_request(db: Session, principal: Principal, cust: Customer, paused: bool, reason: Optional[str],
                      revert_at: Optional[datetime]):
    """
    Pauses or resumes a Client Folder. With change approval on, a pause that has no auto-resume time (or one
    further away than PAUSE_UNAPPROVED_MAX_HOURS) is saved as a change request and nothing changes yet: the
    202 response is returned. Resuming never needs approval. Returns None when the state was set directly.
    """
    if paused and hold_needs_approval(revert_at):
        result = governed_change(
            db, principal, "customer", "update", cust,
            {"is_paused": True, "state_revert_at": revert_at.isoformat() if revert_at else None}, note=reason,
            audit_action="CUSTOMER_PAUSED", audit_detail="Client Folder pause approved" + (f"; reason: {reason}" if reason else ""),
        )
        return result if is_pending_response(result) else None
    _set_customer_pause(db, principal, cust, paused, reason, revert_at)
    return None


def _set_customer_pause(db: Session, principal: Principal, cust: Customer, paused: bool, reason: Optional[str],
                        revert_at: Optional[datetime] = None) -> None:
    before = customer_snapshot(db, cust)
    cust.is_paused = paused
    cust.state_revert_at = revert_at if paused else None
    db.flush()
    skipped_catchup = 0
    if not paused:
        skipped_catchup = skip_catchup_after_resume(db, cust.id)
    after = customer_snapshot(db, cust)
    record_config_revision(
        db, "customer", cust.id, cust.name, "paused" if paused else "resumed",
        before=before, after=after, author=author_of(principal), note=reason,
    )
    log_audit_event(
        db, principal, "CUSTOMER_PAUSED" if paused else "CUSTOMER_RESUMED", "customer", cust.name,
        f"Customer folder set to {'Paused' if paused else 'Active'}" + (f"; reason: {reason}" if reason else "")
        + (f"; {skipped_catchup} job(s) that came due while paused were moved to their next scheduled time (no catch-up run)" if skipped_catchup else "")
        + (f"; resumes automatically at {revert_at.isoformat(timespec='minutes')}" if paused and revert_at else ""),
        commit=False, before={"is_paused": not paused}, after={"is_paused": paused},
    )
    db.commit()
    state_change_alert(
        principal, "Client Folder", cust.name, "PAUSED" if paused else "active",
        (reason or "") + (f" (resumes automatically at {revert_at.isoformat(timespec='minutes')})" if paused and revert_at else "") or None,
    )


@router.post("/{customer_id}/toggle-pause", response_model=CustomerResponse, responses=PENDING_APPROVAL_RESPONSES)
def toggle_customer_pause(
    customer_id: int,
    request: Request,
    body: Optional[dict] = Body(default=None),
    principal: Principal = Depends(require_permission("operate")),
    db: Session = Depends(get_db),
):
    """
    Pauses or resumes a Client Folder. Send {"paused": true|false, "reason": "..."} to say which: asking for the
    state it is already in changes nothing, so two operators pressing Pause in an incident (or a retry after a
    timeout) no longer leave it running. With no body it flips, as before.
    """
    cust = db.query(Customer).filter(Customer.id == customer_id).first()
    if not cust:
        raise HTTPException(status_code=404, detail="Customer folder not found.")
    if not principal.can_access_customer(cust.id):
        raise HTTPException(status_code=403, detail="Access denied: outside your assigned Client Folder scope.")
    wanted = (body or {}).get("paused")
    if wanted is not None and not isinstance(wanted, bool):
        raise HTTPException(status_code=400, detail="'paused' must be true or false.")
    target = (not cust.is_paused) if wanted is None else wanted
    reason = str((body or {}).get("reason") or "").strip()[:300] or None
    revert_at = parse_revert_at(body)
    if revert_at is not None and not target:
        raise HTTPException(status_code=400, detail="An auto-resume time only applies when pausing.")
    if target != bool(cust.is_paused):
        pending = _pause_or_request(db, principal, cust, target, reason, revert_at)
        if pending is not None:
            return pending
        db.refresh(cust)
    return _to_customer_resp(db, cust)


@router.delete("/{customer_id}", status_code=204, responses=PENDING_APPROVAL_RESPONSES)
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
    job_count = db.query(func.count(Job.id)).filter(Job.customer_id == cust.id).scalar() or 0
    result = governed_change(
        db, principal, "customer", "delete", cust, {},
        audit_action="CUSTOMER_DELETED",
        audit_detail=f"Deleted customer folder; moved its {job_count} job(s) to GENERIC (each with a new version), "
                     "removed the folder from user, API key and directory-mapping restrictions and deleted its blackout windows.",
    )
    if is_pending_response(result):
        return result
    return None
