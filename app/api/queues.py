from datetime import datetime
from typing import Any, Dict, List, Optional
from fastapi import APIRouter, Body, Depends, HTTPException, Request
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.job_versions import api_error
from app.database import get_db
from app.job_versions import (
    PENDING_APPROVAL_RESPONSES, GovernedType, author_of, governed_change, hold_needs_approval, is_pending_response,
    parse_revert_at, record_config_revision, register_governed_type, state_change_alert,
)
from app.models import BatchQueue, Customer, Job, JobRun
from app.schemas import BatchQueueCreate, BatchQueueUpdate, BatchQueueResponse
from app.scheduler import scheduler_engine
from app.security import Principal, require_permission, require_global_permission, log_audit_event

router = APIRouter(prefix="/api/queues", tags=["Batch Queues"])

# The scheduler finds these two by name (the fallback queue, and the seed step that re-creates them).
BUILT_IN_QUEUES = ("Single-Thread-Serial", "Default-MultiThread")


def queue_snapshot(db: Session, q: BatchQueue) -> Dict[str, Any]:
    return {"name": q.name, "description": q.description, "max_concurrency": q.max_concurrency, "is_paused": q.is_paused,
            "state_revert_at": q.state_revert_at}


def _wake_dispatcher(_record=None) -> None:
    if scheduler_engine._queue_wakeup:
        scheduler_engine._queue_wakeup.set()


def _to_queue_resp(q: BatchQueue) -> BatchQueueResponse:
    resp = BatchQueueResponse.model_validate(q)
    running_cnt, waiting_cnt = scheduler_engine.get_queue_stats(q.id)
    resp.active_running_count = running_cnt
    resp.waiting_queued_count = waiting_cnt
    return resp


def apply_queue_change(db: Session, kind: str, q: Optional[BatchQueue], payload: Dict[str, Any], principal: Optional[Principal]):
    """One change to a batch queue, in the session (no commit); used directly and when a request is approved."""
    if kind == "create":
        name = str(payload.get("name") or "").strip()
        if not name:
            raise HTTPException(status_code=400, detail=api_error("invalid_request", "A queue needs a name."))
        if db.query(BatchQueue).filter(BatchQueue.name == name).first():
            raise HTTPException(status_code=409, detail=api_error("conflict", f"Batch queue '{name}' already exists."))
        q = BatchQueue(
            name=name, description=payload.get("description"),
            max_concurrency=int(payload.get("max_concurrency") or 1), is_paused=False,
        )
        db.add(q)
        return q
    if q is None:
        raise HTTPException(status_code=409, detail=api_error("conflict", "The batch queue no longer exists."))
    if kind == "update":
        # is_paused / state_revert_at only arrive from a pause that was saved for approval (the routes take
        # them out of an ordinary edit and handle them through _set_queue_pause).
        updates = {k: v for k, v in payload.items()
                   if k in ("name", "description", "max_concurrency", "is_paused", "state_revert_at")}
        if "state_revert_at" in updates and isinstance(updates["state_revert_at"], str):
            updates["state_revert_at"] = parse_revert_at({"resume_at": updates["state_revert_at"]}) if updates["state_revert_at"] else None
        if "is_paused" in updates:
            updates["is_paused"] = bool(updates["is_paused"])
            if not updates["is_paused"]:
                updates["state_revert_at"] = None
        if "name" in updates:
            new_name = str(updates["name"] or "").strip()
            if not new_name:
                raise HTTPException(status_code=400, detail=api_error("invalid_request", "'name' cannot be empty."))
            if new_name != q.name:
                if q.name in BUILT_IN_QUEUES:
                    raise HTTPException(status_code=400, detail=api_error("invalid_request", "Built-in system queues cannot be renamed."))
                if db.query(BatchQueue).filter(BatchQueue.name == new_name, BatchQueue.id != q.id).first():
                    raise HTTPException(status_code=409, detail=api_error("conflict", f"Batch queue '{new_name}' already exists."))
                # Waiting and running runs carry the queue's name. Left with the old name they would no longer
                # match any queue and would start outside its concurrency limit.
                db.query(JobRun).filter(
                    JobRun.queue_name == q.name, JobRun.status.in_(["queued", "running"])
                ).update({"queue_name": new_name}, synchronize_session=False)
            updates["name"] = new_name
        if "max_concurrency" in updates:
            if updates["max_concurrency"] is None or int(updates["max_concurrency"]) < 1:
                raise HTTPException(status_code=400, detail=api_error("invalid_request", "'max_concurrency' must be at least 1."))
            updates["max_concurrency"] = int(updates["max_concurrency"])
        for k, v in updates.items():
            setattr(q, k, v)
        return q
    if kind == "delete":
        if q.name in BUILT_IN_QUEUES:
            raise HTTPException(status_code=400, detail=api_error("invalid_request", "Built-in system queues cannot be deleted."))
        waiting = db.query(func.count(JobRun.id)).filter(
            JobRun.queue_name == q.name, JobRun.status.in_(["queued", "running"])
        ).scalar() or 0
        if waiting:
            raise HTTPException(
                status_code=409,
                detail=api_error("conflict", f"Queue '{q.name}' has {waiting} run(s) waiting or running. They would start outside its "
                       "concurrency limit if it were deleted now; let them finish or cancel them first."),
            )
        jobs = [n for (n,) in db.query(Job.name).filter(Job.queue_id == q.id).limit(20).all()]
        folders = [n for (n,) in db.query(Customer.name).filter(Customer.default_queue_id == q.id).limit(20).all()]
        if jobs or folders:
            raise HTTPException(
                status_code=409,
                detail=api_error("in_use", f"Queue '{q.name}' is still used"
                       + (f" by job(s): {', '.join(jobs)}" if jobs else "")
                       + (f"{' and' if jobs else ''} as the default of Client Folder(s): {', '.join(folders)}" if folders else "")
                       + ". Move them to another queue first."),
            )
        db.delete(q)
        return None
    raise HTTPException(status_code=400, detail=api_error("invalid_request", "Unknown kind of change."))


register_governed_type(GovernedType(
    name="queue", label="batch queue", permission="manage_queues",
    load=lambda db, object_id: db.query(BatchQueue).filter(BatchQueue.id == object_id).first(),
    snapshot=queue_snapshot, apply=apply_queue_change,
    display_name=lambda q: q.name,
    # A queue can only be deleted once nothing uses it, so deleting it changes no job; changing its limit does.
    governed_kinds=frozenset({"update"}),
    governed_fields=frozenset({"name", "max_concurrency", "is_paused"}),
    audit_prefix="QUEUE",
    after_commit=_wake_dispatcher,
))


@router.get("", response_model=List[BatchQueueResponse])
def list_queues(
    principal: Principal = Depends(require_permission("view")),
    db: Session = Depends(get_db),
):
    queues = db.query(BatchQueue).order_by(BatchQueue.id.asc()).all()
    return [_to_queue_resp(q) for q in queues]


@router.post("", response_model=BatchQueueResponse, status_code=201)
def create_queue(
    q_in: BatchQueueCreate,
    request: Request,
    principal: Principal = Depends(require_global_permission("manage_queues")),
    db: Session = Depends(get_db),
):
    result = governed_change(
        db, principal, "queue", "create", None, q_in.model_dump(),
        audit_action="QUEUE_CREATED", audit_detail=f"Created batch queue (max_concurrency={q_in.max_concurrency})",
    )
    if is_pending_response(result):
        return result
    db.refresh(result)
    if q_in.is_paused and principal.has_permission("operate"):
        # A queue that has just been made has no work to disrupt, so it is made paused directly. Sending the pause
        # for approval left an active queue behind and answered "202 pending" for a request that had succeeded.
        _set_queue_pause(db, principal, result, True, None, None)
        db.refresh(result)
    return _to_queue_resp(result)


@router.put("/{queue_id}", response_model=BatchQueueResponse, responses=PENDING_APPROVAL_RESPONSES)
def update_queue(
    queue_id: int,
    q_in: BatchQueueUpdate,
    request: Request,
    principal: Principal = Depends(require_global_permission("manage_queues")),
    db: Session = Depends(get_db),
):
    q = db.query(BatchQueue).filter(BatchQueue.id == queue_id).first()
    if not q:
        raise HTTPException(status_code=404, detail=api_error("not_found", "Batch queue not found."))

    updates = q_in.model_dump(exclude_unset=True)
    # Pausing has its own permission ('operate') and its own audit event; see toggle-pause.
    wanted_pause = updates.pop("is_paused", None)
    if wanted_pause is not None and bool(wanted_pause) != bool(q.is_paused):
        if not principal.has_permission("operate"):
            raise HTTPException(status_code=403, detail=api_error("forbidden", "Pausing or resuming a queue needs the 'operate' permission."))
        pending = _pause_or_request(db, principal, q, bool(wanted_pause), None, None)
        if pending is not None:
            return pending
        db.refresh(q)
    if not updates:
        return _to_queue_resp(q)
    result = governed_change(db, principal, "queue", "update", q, updates)
    if is_pending_response(result):
        return result
    db.refresh(result)
    _wake_dispatcher()
    return _to_queue_resp(result)


def _pause_or_request(db: Session, principal: Principal, q: BatchQueue, paused: bool, reason: Optional[str],
                      revert_at: Optional[datetime]):
    """
    Pauses or resumes a queue. With change approval on, a pause that has no auto-resume time (or one further
    away than PAUSE_UNAPPROVED_MAX_HOURS) is saved as a change request and nothing changes yet: the 202
    response is returned. Resuming never needs approval. Returns None when the state was set directly.
    """
    if paused and hold_needs_approval(revert_at):
        result = governed_change(
            db, principal, "queue", "update", q,
            {"is_paused": True, "state_revert_at": revert_at.isoformat() if revert_at else None}, note=reason,
            audit_action="QUEUE_PAUSED", audit_detail="Queue pause approved" + (f"; reason: {reason}" if reason else ""),
        )
        return result if is_pending_response(result) else None
    _set_queue_pause(db, principal, q, paused, reason, revert_at)
    return None


def _set_queue_pause(db: Session, principal: Principal, q: BatchQueue, paused: bool, reason: Optional[str],
                     revert_at: Optional[datetime] = None) -> None:
    before = queue_snapshot(db, q)
    q.is_paused = paused
    q.state_revert_at = revert_at if paused else None
    db.flush()
    record_config_revision(
        db, "queue", q.id, q.name, "paused" if paused else "resumed",
        before=before, after=queue_snapshot(db, q), author=author_of(principal), note=reason,
    )
    log_audit_event(
        db, principal, "QUEUE_PAUSED" if paused else "QUEUE_RESUMED", "queue", q.name,
        f"Queue state set to {'Paused' if paused else 'Active'}" + (f"; reason: {reason}" if reason else "")
        + (f"; resumes automatically at {revert_at.isoformat(timespec='minutes')}" if paused and revert_at else ""),
        commit=False, before={"is_paused": not paused}, after={"is_paused": paused},
    )
    db.commit()
    if not paused:
        _wake_dispatcher()
    state_change_alert(
        principal, "Batch queue", q.name, "PAUSED" if paused else "active",
        (reason or "") + (f" (resumes automatically at {revert_at.isoformat(timespec='minutes')})" if paused and revert_at else "") or None,
    )


@router.post("/{queue_id}/toggle-pause", response_model=BatchQueueResponse, responses=PENDING_APPROVAL_RESPONSES)
def toggle_queue_pause(
    queue_id: int,
    request: Request,
    body: Optional[dict] = Body(default=None),
    principal: Principal = Depends(require_global_permission("operate")),
    db: Session = Depends(get_db),
):
    """Pauses or resumes a queue. Send {"paused": true|false, "reason": "..."} to say which (safe to repeat);
    with no body it flips. A pause may carry "resume_at" (ISO time) or "resume_in_minutes": the queue then resumes
    by itself. With change approval on, a pause with no auto-resume time (or one beyond PAUSE_UNAPPROVED_MAX_HOURS)
    is saved as a change request (HTTP 202) instead of taking effect."""
    q = db.query(BatchQueue).filter(BatchQueue.id == queue_id).first()
    if not q:
        raise HTTPException(status_code=404, detail=api_error("not_found", "Batch queue not found."))
    wanted = (body or {}).get("paused")
    if wanted is not None and not isinstance(wanted, bool):
        raise HTTPException(status_code=400, detail=api_error("invalid_request", "'paused' must be true or false."))
    target = (not q.is_paused) if wanted is None else wanted
    reason = str((body or {}).get("reason") or "").strip()[:300] or None
    revert_at = parse_revert_at(body)
    if revert_at is not None and not target:
        raise HTTPException(status_code=400, detail=api_error("invalid_request", "An auto-resume time only applies when pausing."))
    if target != bool(q.is_paused):
        pending = _pause_or_request(db, principal, q, target, reason, revert_at)
        if pending is not None:
            return pending
        db.refresh(q)
    return _to_queue_resp(q)


@router.delete("/{queue_id}", status_code=204)
def delete_queue(
    queue_id: int,
    request: Request,
    principal: Principal = Depends(require_global_permission("manage_queues")),
    db: Session = Depends(get_db),
):
    q = db.query(BatchQueue).filter(BatchQueue.id == queue_id).first()
    if not q:
        raise HTTPException(status_code=404, detail=api_error("not_found", "Batch queue not found."))
    result = governed_change(db, principal, "queue", "delete", q, {}, audit_action="QUEUE_DELETED", audit_detail="Deleted queue")
    if is_pending_response(result):
        return result
    return None
