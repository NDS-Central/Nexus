"""
Job version history and the approval of job changes (code review findings F67 and F10).

  GET  /api/job-changes/policy                                  is approval on, and may I approve
  GET  /api/job-changes/requests                                change requests (filter by status / job)
  GET  /api/job-changes/requests/{id}                           one request, with what it would change
  POST /api/job-changes/requests/{id}/approve                   apply it (never by the person who asked)
  POST /api/job-changes/requests/{id}/reject                    refuse it, or withdraw your own
  GET  /api/job-changes/jobs/{job_id}/versions                  version history of a job (kept after deletion)
  GET  /api/job-changes/jobs/{job_id}/versions/{version}        that version in full, and what it changed
  POST /api/job-changes/jobs/{job_id}/versions/{version}/restore   make an earlier version current again
"""
import json
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Body, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.jobs import (
    _assert_job_scope, _enrich_job_response, apply_job_create, apply_job_update, approval_required, commit_job_update,
)
from app.database import get_db
from app.job_versions import (
    JOB_COLUMNS, changed_fields, field_diffs, job_snapshot, lifetime_revisions, record_revision, supersede_pending,
)
from app.models import Job, JobChangeRequest, JobRevision, JobRun, utcnow
from app.security import Principal, log_audit_event, require_permission

router = APIRouter(prefix="/api/job-changes", tags=["Job changes"])


class DecisionBody(BaseModel):
    note: Optional[str] = Field(None, max_length=500)


def _iso(value) -> Optional[str]:
    return value.isoformat() if value is not None else None


def _same_person(principal: Principal, username: Optional[str]) -> bool:
    return (principal.username or "").strip().lower() == (username or "").strip().lower()


def _load_json(raw: Optional[str], fallback):
    if not raw:
        return fallback
    try:
        return json.loads(raw)
    except ValueError:
        return fallback


# ----------------------------------------------------------------------------------------------------------
# Change requests
# ----------------------------------------------------------------------------------------------------------
def _request_summary(req: JobChangeRequest) -> Dict[str, Any]:
    payload = _load_json(req.payload, {})
    return {
        "id": req.id, "kind": req.kind, "job_id": req.job_id, "job_name": req.job_name, "customer_id": req.customer_id,
        "base_version": req.base_version, "status": req.status, "fields": sorted(payload) if req.kind == "update" else [],
        "requested_by": req.requested_by, "requested_at": _iso(req.requested_at), "note": req.note,
        "decided_by": req.decided_by, "decided_at": _iso(req.decided_at), "decision_note": req.decision_note,
        "result_version": req.result_version,
    }


def _request_scope_ok(principal: Principal, req: JobChangeRequest) -> bool:
    if not principal.is_customer_scoped:
        return True
    payload = _load_json(req.payload, {})
    if not principal.can_access_customer(req.customer_id):
        return False
    # A request that moves a job into another Client Folder needs someone who can see that folder too.
    if "customer_id" in payload and not principal.can_access_customer(payload.get("customer_id")):
        return False
    return True


def _get_request(db: Session, principal: Principal, req_id: int) -> JobChangeRequest:
    req = db.query(JobChangeRequest).filter(JobChangeRequest.id == req_id).first()
    if not req:
        raise HTTPException(status_code=404, detail="Change request not found")
    if not _request_scope_ok(principal, req):
        raise HTTPException(status_code=403, detail="Access denied: this change belongs to a Client Folder outside your assigned RBAC scope.")
    return req


@router.get("/policy")
def change_policy(
    principal: Principal = Depends(require_permission("view")),
    db: Session = Depends(get_db),
):
    query = db.query(JobChangeRequest).filter(JobChangeRequest.status == "pending")
    pending = [r for r in query.all() if _request_scope_ok(principal, r)]
    return {
        "approval_required": approval_required(),
        "can_approve": principal.has_permission("approve_jobs"),
        "pending_count": len(pending),
        "pending_for_me_to_review": sum(1 for r in pending if not _same_person(principal, r.requested_by)),
    }


@router.get("/requests")
def list_requests(
    status: Optional[str] = Query(None, description="pending, approved, rejected, withdrawn or superseded"),
    job_id: Optional[int] = None,
    limit: int = Query(200, ge=1, le=1000),
    principal: Principal = Depends(require_permission("view")),
    db: Session = Depends(get_db),
):
    query = db.query(JobChangeRequest)
    if status:
        query = query.filter(JobChangeRequest.status == status.lower().strip())
    if job_id is not None:
        query = query.filter(JobChangeRequest.job_id == job_id)
    rows = query.order_by(JobChangeRequest.id.desc()).limit(limit).all()
    return [
        dict(_request_summary(r), is_mine=_same_person(principal, r.requested_by))
        for r in rows if _request_scope_ok(principal, r)
    ]


@router.get("/requests/{req_id}")
def get_request(
    req_id: int,
    principal: Principal = Depends(require_permission("view")),
    db: Session = Depends(get_db),
):
    req = _get_request(db, principal, req_id)
    payload = _load_json(req.payload, {})
    job = db.query(Job).filter(Job.id == req.job_id).first() if req.job_id else None
    stale = False
    if req.kind == "create":
        before, after = {}, {k: v for k, v in payload.items() if v is not None}
    elif job is None:
        before, after = {}, {}
        stale = req.status == "pending"
    elif req.kind == "delete":
        before, after = job_snapshot(job), {}
        before = {k: v for k, v in before.items() if v is not None}
    else:
        before = job_snapshot(job)
        after = dict(before, **{k: v for k, v in payload.items() if k in before})
        if req.status != "pending":  # already decided: show what was asked for, not a comparison with today's job
            before = {k: None for k in payload}
            after = dict(payload)
    if job is not None and req.status == "pending" and req.kind != "create" and (job.version or 1) != req.base_version:
        stale = True
    return dict(
        _request_summary(req),
        is_mine=_same_person(principal, req.requested_by),
        current_version=(job.version or 1) if job else None,
        stale=stale,
        changes=field_diffs(before, after),
    )


@router.post("/requests/{req_id}/approve")
def approve_request(
    req_id: int,
    body: Optional[DecisionBody] = Body(default=None),
    principal: Principal = Depends(require_permission("approve_jobs")),
    db: Session = Depends(get_db),
):
    req = _get_request(db, principal, req_id)
    if req.status != "pending":
        raise HTTPException(status_code=409, detail=f"This change request is already {req.status}.")
    if _same_person(principal, req.requested_by):
        log_audit_event(
            db, principal, "JOB_CHANGE_SELF_APPROVAL_BLOCKED", "job", req.job_name,
            f"Change request #{req.id}: the person who asked for a change may not approve it",
        )
        raise HTTPException(status_code=403, detail="You asked for this change, so you cannot approve it. A different person with approval rights must.")

    note = (body.note if body else None) or None
    author = {"username": req.requested_by, "id": req.requested_by_id, "auth_method": req.requested_auth_method}
    payload = _load_json(req.payload, {})
    before: Dict[str, Any] = {}
    after: Dict[str, Any] = {}

    if req.kind == "create":
        job = apply_job_create(db, dict(payload), None)
        record_revision(db, job, "created", before=None, author=author, approved_by=principal.username, change_request_id=req.id, note=req.note)
        after = job_snapshot(job)
        req.job_id = job.id
    else:
        job = db.query(Job).filter(Job.id == req.job_id).first()
        if job is None:
            raise HTTPException(status_code=409, detail="The job this request refers to no longer exists. Reject the request.")
        if (job.version or 1) != req.base_version:
            raise HTTPException(
                status_code=409,
                detail=f"The job has changed since this request was made (it was written against version {req.base_version}; "
                       f"the job is now at version {job.version or 1}). Reject it and ask for it to be submitted again.",
            )
        before = job_snapshot(job)
        if req.kind == "update":
            apply_job_update(db, job, dict(payload), None)
            if not changed_fields(before, job_snapshot(job)):
                raise HTTPException(status_code=409, detail="This request no longer changes anything. Reject it.")
            action = "restored" if (req.note or "").startswith("Restored version") else "updated"
            record_revision(db, job, action, before=before, author=author, approved_by=principal.username, change_request_id=req.id, note=req.note)
            after = job_snapshot(job)
        elif req.kind == "delete":
            record_revision(db, job, "deleted", before=before, author=author, approved_by=principal.username, change_request_id=req.id, note=req.note)
            db.delete(job)
        else:
            raise HTTPException(status_code=400, detail="Unknown kind of change request.")

    req.status = "approved"
    req.decided_by = principal.username
    req.decided_at = utcnow()
    req.decision_note = note
    req.result_version = job.version
    if req.job_id:
        supersede_pending(db, req.job_id, keep_id=req.id)
    log_audit_event(
        db, principal, "JOB_CHANGE_APPROVED", "job", job.name,
        f"Change request #{req.id} ({req.kind}) requested by {req.requested_by}, approved by {principal.username}; "
        f"job ID {job.id} version {job.version}" + (f"; note: {note}" if note else ""),
        commit=False, before=before, after=after,
    )
    db.commit()
    return dict(_request_summary(req), message=f"Approved. Job '{job.name}' is now at version {job.version}.")


@router.post("/requests/{req_id}/reject")
def reject_request(
    req_id: int,
    body: Optional[DecisionBody] = Body(default=None),
    principal: Principal = Depends(require_permission("view")),
    db: Session = Depends(get_db),
):
    """An approver refuses a request; the person who made a request can also take it back."""
    req = _get_request(db, principal, req_id)
    mine = _same_person(principal, req.requested_by)
    if not mine and not principal.has_permission("approve_jobs"):
        raise HTTPException(status_code=403, detail="Insufficient permissions. Role lacks 'approve_jobs'.")
    if req.status != "pending":
        raise HTTPException(status_code=409, detail=f"This change request is already {req.status}.")
    note = (body.note if body else None) or None
    req.status = "withdrawn" if mine else "rejected"
    req.decided_by = principal.username
    req.decided_at = utcnow()
    req.decision_note = note
    log_audit_event(
        db, principal, "JOB_CHANGE_WITHDRAWN" if mine else "JOB_CHANGE_REJECTED", "job", req.job_name,
        f"Change request #{req.id} ({req.kind}) requested by {req.requested_by}" + (f"; note: {note}" if note else ""),
        commit=False,
    )
    db.commit()
    return _request_summary(req)


# ----------------------------------------------------------------------------------------------------------
# Version history
# ----------------------------------------------------------------------------------------------------------
def _revision_summary(rev: JobRevision) -> Dict[str, Any]:
    return {
        "version": rev.version, "action": rev.action, "job_id": rev.job_id, "job_name": rev.job_name,
        "changed_fields": _load_json(rev.changed_fields, []), "definition_sha256": rev.definition_sha256,
        "author": rev.author, "auth_method": rev.auth_method, "approved_by": rev.approved_by,
        "change_request_id": rev.change_request_id, "note": rev.note, "created_at": _iso(rev.created_at),
    }


def _job_revisions(db: Session, principal: Principal, job_id: int) -> List[JobRevision]:
    revisions = lifetime_revisions(db, job_id).order_by(JobRevision.id.asc()).all()
    if not revisions:
        raise HTTPException(status_code=404, detail="No version history for this job.")
    job = db.query(Job).filter(Job.id == job_id).first()
    _assert_job_scope(principal, job.customer_id if job else revisions[-1].customer_id)
    return revisions


@router.get("/jobs/{job_id}/versions")
def list_versions(
    job_id: int,
    principal: Principal = Depends(require_permission("view")),
    db: Session = Depends(get_db),
):
    revisions = _job_revisions(db, principal, job_id)
    job = db.query(Job).filter(Job.id == job_id).first()
    run_counts: Dict[int, int] = {}
    for version, in db.query(JobRun.job_version).filter(JobRun.job_id == job_id, JobRun.job_version.isnot(None)).all():
        run_counts[version] = run_counts.get(version, 0) + 1
    return {
        "job_id": job_id,
        "job_name": job.name if job else revisions[-1].job_name,
        "exists": job is not None,
        "current_version": (job.version or 1) if job else None,
        "versions": [dict(_revision_summary(r), runs=run_counts.get(r.version, 0)) for r in reversed(revisions)],
    }


@router.get("/jobs/{job_id}/versions/{version}")
def get_version(
    job_id: int,
    version: int,
    principal: Principal = Depends(require_permission("view")),
    db: Session = Depends(get_db),
):
    revisions = _job_revisions(db, principal, job_id)
    index = next((i for i, r in enumerate(revisions) if r.version == version), None)
    if index is None:
        raise HTTPException(status_code=404, detail="That version does not exist for this job.")
    rev = revisions[index]
    snapshot = _load_json(rev.snapshot, {})
    previous = _load_json(revisions[index - 1].snapshot, {}) if index > 0 else {}
    if rev.action == "deleted":
        changes = []
    elif index == 0:
        changes = field_diffs({}, {k: v for k, v in snapshot.items() if v is not None})
    else:
        changes = field_diffs(previous, snapshot)
    return dict(_revision_summary(rev), snapshot=snapshot, changes=changes)


@router.post("/jobs/{job_id}/versions/{version}/restore")
def restore_version(
    job_id: int,
    version: int,
    principal: Principal = Depends(require_permission("manage_jobs")),
    db: Session = Depends(get_db),
):
    """Makes an earlier version current again. It is a change like any other: a new version, and approval if that is on."""
    job = db.query(Job).filter(Job.id == job_id).first()
    if not job:
        raise HTTPException(status_code=404, detail="Job not found. A deleted job cannot be restored from here; create it again from the version's details.")
    _assert_job_scope(principal, job.customer_id)
    rev = next((r for r in _job_revisions(db, principal, job_id) if r.version == version), None)
    if rev is None or rev.action == "deleted":
        raise HTTPException(status_code=404, detail="That version does not exist for this job.")
    snapshot = _load_json(rev.snapshot, {})
    current = job_snapshot(job)
    update_data = {k: v for k, v in snapshot.items() if k in JOB_COLUMNS and k in current and current[k] != v}
    if not update_data:
        raise HTTPException(status_code=400, detail=f"The job already matches version {version}.")
    return commit_job_update(db, principal, job, update_data, action="restored", note=f"Restored version {version}")
