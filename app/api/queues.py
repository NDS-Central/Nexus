from typing import Any, Dict, List, Optional
from fastapi import APIRouter, Body, Depends, HTTPException, Request
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.database import get_db
from app.job_versions import (
    PENDING_APPROVAL_RESPONSES, GovernedType, author_of, governed_change, is_pending_response, record_config_revision, register_governed_type,
    state_change_alert,
)
from app.models import BatchQueue, Customer, Job, JobRun
from app.schemas import BatchQueueCreate, BatchQueueUpdate, BatchQueueResponse
from app.scheduler import scheduler_engine
from app.security import Principal, require_permission, require_global_permission, log_audit_event

router = APIRouter(prefix="/api/queues", tags=["Batch Queues"])

# The scheduler finds these two by name (the fallback queue, and the seed step that re-creates them).
BUILT_IN_QUEUES = ("Single-Thread-Serial", "Default-MultiThread")


def queue_snapshot(db: Session, q: BatchQueue) -> Dict[str, Any]:
    return {"name": q.name, "description": q.description, "max_concurrency": q.max_concurrency, "is_paused": q.is_paused}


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
            raise HTTPException(status_code=400, detail="A queue needs a name.")
        if db.query(BatchQueue).filter(BatchQueue.name == name).first():
            raise HTTPException(status_code=409, detail=f"Batch queue '{name}' already exists.")
        q = BatchQueue(
            name=name, description=payload.get("description"),
            max_concurrency=int(payload.get("max_concurrency") or 1), is_paused=False,
        )
        db.add(q)
        return q
    if q is None:
        raise HTTPException(status_code=409, detail="The batch queue no longer exists.")
    if kind == "update":
        updates = {k: v for k, v in payload.items() if k in ("name", "description", "max_concurrency")}
        if "name" in updates:
            new_name = str(updates["name"] or "").strip()
            if not new_name:
                raise HTTPException(status_code=400, detail="'name' cannot be empty.")
            if new_name != q.name:
                if q.name in BUILT_IN_QUEUES:
                    raise HTTPException(status_code=400, detail="Built-in system queues cannot be renamed.")
                if db.query(BatchQueue).filter(BatchQueue.name == new_name, BatchQueue.id != q.id).first():
                    raise HTTPException(status_code=409, detail=f"Batch queue '{new_name}' already exists.")
                # Waiting and running runs carry the queue's name. Left with the old name they would no longer
                # match any queue and would start outside its concurrency limit.
                db.query(JobRun).filter(
                    JobRun.queue_name == q.name, JobRun.status.in_(["queued", "running"])
                ).update({"queue_name": new_name}, synchronize_session=False)
            updates["name"] = new_name
        if "max_concurrency" in updates:
            if updates["max_concurrency"] is None or int(updates["max_concurrency"]) < 1:
                raise HTTPException(status_code=400, detail="'max_concurrency' must be at least 1.")
            updates["max_concurrency"] = int(updates["max_concurrency"])
        for k, v in updates.items():
            setattr(q, k, v)
        return q
    if kind == "delete":
        if q.name in BUILT_IN_QUEUES:
            raise HTTPException(status_code=400, detail="Built-in system queues cannot be deleted.")
        waiting = db.query(func.count(JobRun.id)).filter(
            JobRun.queue_name == q.name, JobRun.status.in_(["queued", "running"])
        ).scalar() or 0
        if waiting:
            raise HTTPException(
                status_code=409,
                detail=f"Queue '{q.name}' has {waiting} run(s) waiting or running. They would start outside its "
                       "concurrency limit if it were deleted now; let them finish or cancel them first.",
            )
        jobs = [n for (n,) in db.query(Job.name).filter(Job.queue_id == q.id).limit(20).all()]
        folders = [n for (n,) in db.query(Customer.name).filter(Customer.default_queue_id == q.id).limit(20).all()]
        if jobs or folders:
            raise HTTPException(
                status_code=409,
                detail=f"Queue '{q.name}' is still used"
                       + (f" by job(s): {', '.join(jobs)}" if jobs else "")
                       + (f"{' and' if jobs else ''} as the default of Client Folder(s): {', '.join(folders)}" if folders else "")
                       + ". Move them to another queue first.",
            )
        db.delete(q)
        return None
    raise HTTPException(status_code=400, detail="Unknown kind of change.")


register_governed_type(GovernedType(
    name="queue", label="batch queue", permission="manage_queues",
    load=lambda db, object_id: db.query(BatchQueue).filter(BatchQueue.id == object_id).first(),
    snapshot=queue_snapshot, apply=apply_queue_change,
    display_name=lambda q: q.name,
    # A queue can only be deleted once nothing uses it, so deleting it changes no job; changing its limit does.
    governed_kinds=frozenset({"update"}),
    governed_fields=frozenset({"name", "max_concurrency"}),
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
        _set_queue_pause(db, principal, result, True, None)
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
        raise HTTPException(status_code=404, detail="Batch queue not found.")

    updates = q_in.model_dump(exclude_unset=True)
    # Pausing has its own permission ('operate') and its own audit event; see toggle-pause.
    wanted_pause = updates.pop("is_paused", None)
    if wanted_pause is not None and bool(wanted_pause) != bool(q.is_paused):
        if not principal.has_permission("operate"):
            raise HTTPException(status_code=403, detail="Pausing or resuming a queue needs the 'operate' permission.")
        _set_queue_pause(db, principal, q, bool(wanted_pause), None)
        db.refresh(q)
    if not updates:
        return _to_queue_resp(q)
    result = governed_change(db, principal, "queue", "update", q, updates)
    if is_pending_response(result):
        return result
    db.refresh(result)
    _wake_dispatcher()
    return _to_queue_resp(result)


def _set_queue_pause(db: Session, principal: Principal, q: BatchQueue, paused: bool, reason: Optional[str]) -> None:
    before = queue_snapshot(db, q)
    q.is_paused = paused
    db.flush()
    record_config_revision(
        db, "queue", q.id, q.name, "paused" if paused else "resumed",
        before=before, after=queue_snapshot(db, q), author=author_of(principal), note=reason,
    )
    log_audit_event(
        db, principal, "QUEUE_PAUSED" if paused else "QUEUE_RESUMED", "queue", q.name,
        f"Queue state set to {'Paused' if paused else 'Active'}" + (f"; reason: {reason}" if reason else ""),
        commit=False, before={"is_paused": not paused}, after={"is_paused": paused},
    )
    db.commit()
    if not paused:
        _wake_dispatcher()
    state_change_alert(principal, "Batch queue", q.name, "PAUSED" if paused else "active", reason)


@router.post("/{queue_id}/toggle-pause", response_model=BatchQueueResponse)
def toggle_queue_pause(
    queue_id: int,
    request: Request,
    body: Optional[dict] = Body(default=None),
    principal: Principal = Depends(require_global_permission("operate")),
    db: Session = Depends(get_db),
):
    """Pauses or resumes a queue. Send {"paused": true|false, "reason": "..."} to say which (safe to repeat);
    with no body it flips."""
    q = db.query(BatchQueue).filter(BatchQueue.id == queue_id).first()
    if not q:
        raise HTTPException(status_code=404, detail="Batch queue not found.")
    wanted = (body or {}).get("paused")
    if wanted is not None and not isinstance(wanted, bool):
        raise HTTPException(status_code=400, detail="'paused' must be true or false.")
    target = (not q.is_paused) if wanted is None else wanted
    reason = str((body or {}).get("reason") or "").strip()[:300] or None
    if target != bool(q.is_paused):
        _set_queue_pause(db, principal, q, target, reason)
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
        raise HTTPException(status_code=404, detail="Batch queue not found.")
    result = governed_change(db, principal, "queue", "delete", q, {}, audit_action="QUEUE_DELETED", audit_detail="Deleted queue")
    if is_pending_response(result):
        return result
    return None
