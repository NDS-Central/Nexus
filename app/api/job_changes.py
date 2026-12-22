"""
Version history and the approval of changes.

  GET  /api/job-changes/policy                                  is approval on, and may I approve
  GET  /api/job-changes/requests                                change requests (filter by status / job / kind of record)
  GET  /api/job-changes/requests/{id}                           one request, with what it would change and a review token
  POST /api/job-changes/requests/{id}/approve                   apply it (never by the person who asked; needs the token)
  POST /api/job-changes/requests/{id}/reject                    refuse it, or withdraw your own
  POST /api/job-changes/requests/{id}/redact                    remove possibly secret text from a request (administrators)
  GET  /api/job-changes/deleted-jobs                            jobs that were deleted and still have a history
  GET  /api/job-changes/jobs/{job_id}/versions                  version history of a job (kept after deletion)
  GET  /api/job-changes/jobs/{job_id}/versions/{version}        that version in full, and what it changed
  POST /api/job-changes/jobs/{job_id}/versions/{version}/restore   make an earlier version current again
  POST /api/job-changes/jobs/{job_id}/versions/{version}/redact    remove possibly secret text from a version
  GET  /api/job-changes/objects/{type}/{id}/versions            history of a Client Folder, variable, queue, window or calendar
"""
import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Response
from pydantic import BaseModel, Field, ValidationError
from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from app.api.jobs import (
    _assert_credentials_usable, _assert_dag_targets_in_scope, _assert_job_scope, apply_job_create,
    apply_job_update, assert_job_deletable, commit_job_update, strip_job_from_chains,
)
from app.database import get_db
from app.job_versions import (
    GOVERNED_TYPES, pinnable_script_file, JOB_COLUMNS, approval_required, approver_set_up_by_requester, author_of, canonical_sha256,
    changed_fields, field_diffs, housekeeping, job_snapshot, lifetime_revisions, record_config_revision,
    record_revision, redact_request, redact_text_fields, reference_labels, request_age_problem, same_person,
    supersede_pending, supersede_pending_object, api_error,
)
from app.models import ApiKey, ConfigRevision, Job, JobChangeRequest, JobRevision, JobRun, User, utcnow
from app.schemas import JobUpdate
from app.security import Principal, log_audit_event, require_global_permission, require_permission

router = APIRouter(prefix="/api/job-changes", tags=["Job changes"])

# Who may read the full text of scripts, arguments and variables held in history. Anyone else who can see
# the job sees that they changed, with a hash and a length.
_FULL_TEXT_PERMISSIONS = ("manage_jobs", "approve_jobs", "view_audit")


class DecisionBody(BaseModel):
    note: Optional[str] = Field(None, max_length=500)
    review_token: Optional[str] = Field(None, max_length=64)


class RedactBody(BaseModel):
    reason: str = Field(..., min_length=5, max_length=500)


def _iso(value) -> Optional[str]:
    return value.isoformat() if value is not None else None


def _same_person(principal: Principal, req: JobChangeRequest) -> bool:
    return same_person(principal, req)


def _load_json(raw: Optional[str], fallback):
    if not raw:
        return fallback
    try:
        return json.loads(raw)
    except ValueError:
        return fallback


def _may_read_full_text(principal: Principal) -> bool:
    return any(principal.has_permission(p) for p in _FULL_TEXT_PERMISSIONS)


def _object_type(req: JobChangeRequest) -> str:
    return req.object_type or "job"


# ----------------------------------------------------------------------------------------------------------
# Change requests
# ----------------------------------------------------------------------------------------------------------
def _request_summary(req: JobChangeRequest) -> Dict[str, Any]:
    payload = _load_json(req.payload, {}) or {}
    object_type = _object_type(req)
    return {
        "id": req.id, "kind": req.kind, "object_type": object_type,
        "object_id": req.object_id if object_type != "job" else req.job_id,
        "object_name": req.object_name or req.job_name,
        "job_id": req.job_id, "job_name": req.job_name, "customer_id": req.customer_id,
        "base_version": req.base_version, "status": req.status, "fields": sorted(payload) if req.kind == "update" else [],
        "requested_by": req.requested_by, "requested_at": _iso(req.requested_at), "note": req.note,
        "decided_by": req.decided_by, "decided_at": _iso(req.decided_at), "decision_note": req.decision_note,
        "result_version": req.result_version, "redacted": req.redacted_at is not None,
    }


def _live(db: Session, req: JobChangeRequest) -> Tuple[Any, Optional[Dict[str, Any]]]:
    """The record a request is about as it is now, and its definition; (None, None) when it is gone or not yet made."""
    object_type = _object_type(req)
    if object_type == "job":
        job = db.query(Job).filter(Job.id == req.job_id).first() if req.job_id else None
        return job, (job_snapshot(job) if job is not None else None)
    spec = GOVERNED_TYPES.get(object_type)
    if spec is None or req.object_id is None:
        return None, None
    record = spec.load(db, req.object_id)
    return record, (spec.snapshot(db, record) if record is not None else None)


def _request_scope_ok(principal: Principal, req: JobChangeRequest, live=None) -> bool:
    """
    Whether a Client Folder scoped person may see or decide this request. For a job it is judged on the folder
    the job is in now (a job can have been moved since the request was made) as well as the one recorded on
    the request and any folder the change would move it to.
    """
    if not principal.is_customer_scoped:
        return True
    payload = _load_json(req.payload, {}) or {}
    object_type = _object_type(req)
    if object_type == "job":
        if not principal.can_access_customer(req.customer_id):
            return False
        if live is not None and not principal.can_access_customer(getattr(live, "customer_id", None)):
            return False
        # A request that moves a job into another Client Folder needs someone who can see that folder too.
        if "customer_id" in payload and not principal.can_access_customer(payload.get("customer_id")):
            return False
        return True
    if object_type == "customer":
        return req.object_id is not None and principal.can_access_customer(req.object_id)
    if object_type == "maintenance_window":
        if req.customer_id is None or not principal.can_access_customer(req.customer_id):
            return False
        return "customer_id" not in payload or principal.can_access_customer(payload.get("customer_id"))
    return False   # variables, queues and calendars apply to every Client Folder


def _scope_filter(query, principal: Principal):
    """The part of the scope rule that can be applied in SQL, so LIMIT is taken from rows the caller may see."""
    if not principal.is_customer_scoped:
        return query
    allowed = principal.allowed_customer_ids or set()
    return query.filter(or_(
        JobChangeRequest.customer_id.in_(allowed),
        (JobChangeRequest.object_type == "customer") & JobChangeRequest.object_id.in_(allowed),
    ))


def _get_request(db: Session, principal: Principal, req_id: int) -> JobChangeRequest:
    req = db.query(JobChangeRequest).filter(JobChangeRequest.id == req_id).first()
    if not req:
        raise HTTPException(status_code=404, detail=api_error("not_found", "Change request not found"))
    live, _ = _live(db, req)
    if not _request_scope_ok(principal, req, live):
        raise HTTPException(status_code=403, detail=api_error("outside_scope", "Access denied: this change belongs to a Client Folder outside your assigned RBAC scope."))
    return req


def _request_values(req: JobChangeRequest, live_snapshot: Optional[Dict[str, Any]]) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """
    What the request replaces and what it puts there, taken from what was stored when it was made. Only a
    request from before those values were stored falls back to today's record, and then only while pending.
    """
    payload = _load_json(req.payload, {}) or {}
    base = _load_json(req.base_values, None)
    if req.kind == "create":
        return {}, {k: v for k, v in payload.items() if v is not None}
    if req.kind == "delete":
        if base is not None:
            return base, {}
        if req.status == "pending" and live_snapshot is not None:
            return {k: v for k, v in live_snapshot.items() if v is not None}, {}
        return {}, {}
    if base is not None:
        return base, dict(payload)
    if req.status == "pending" and live_snapshot is not None:
        return {k: live_snapshot.get(k) for k in payload}, dict(payload)
    return {k: None for k in payload}, dict(payload)


def _review_state(db: Session, req: JobChangeRequest) -> Dict[str, Any]:
    """Everything an approval is tied to: whether the request still fits the record, and the token that says so."""
    live, live_snapshot = _live(db, req)
    payload = _load_json(req.payload, {}) or {}
    before, after = _request_values(req, live_snapshot)
    pending = req.status == "pending"
    stale_reason: Optional[str] = None
    if pending and req.kind != "create":
        if live is None:
            stale_reason = "The record this request refers to no longer exists. Reject the request."
        elif _object_type(req) == "job" and req.base_version is not None and (live.version or 1) != req.base_version:
            stale_reason = (
                f"The job has changed since this request was made (it was written against version {req.base_version}; "
                f"the job is now at version {live.version or 1}). Reject it and ask for it to be submitted again."
            )
        elif req.base_definition_sha256 and canonical_sha256(live_snapshot) != req.base_definition_sha256:
            stale_reason = "The record has changed since this request was made. Reject it and ask for it to be submitted again."
    filed_refs = _load_json(req.review_refs, None)
    live_refs = reference_labels(db, payload if req.kind != "delete" else before)
    if pending and stale_reason is None and filed_refs is not None and filed_refs != live_refs:
        changed = sorted(k for k in set(filed_refs) | set(live_refs) if filed_refs.get(k) != live_refs.get(k))
        stale_reason = (
            "A record this change refers to (" + ", ".join(changed) + ") was changed, renamed or deleted after the "
            "request was made, so it no longer means what was asked for. Reject it and ask for it to be submitted again."
        )
    file_hash = None
    if pending and _object_type(req) == "job":
        # The script file is part of what is approved: if it is edited after review, the token changes.
        from types import SimpleNamespace
        from app.executor import file_sha256
        eff = lambda k: payload[k] if k in payload else getattr(live, k, None)
        found = pinnable_script_file(db, SimpleNamespace(script_path=eff("script_path"), customer_id=eff("customer_id")))
        file_hash = file_sha256(found) if found else None
    token = hashlib.sha256(json.dumps(
        [req.id, req.kind, req.base_definition_sha256, req.payload_sha256, live_refs,
         canonical_sha256(live_snapshot) if live_snapshot is not None else None, file_hash],
        sort_keys=True, ensure_ascii=False, default=str,
    ).encode("utf-8")).hexdigest()
    return {
        "live": live, "live_snapshot": live_snapshot, "payload": payload, "before": before, "after": after,
        "stale_reason": stale_reason, "filed_refs": filed_refs, "live_refs": live_refs, "token": token,
    }


@router.get("/policy")
def change_policy(
    principal: Principal = Depends(require_permission("view")),
    db: Session = Depends(get_db),
):
    housekeeping(db)
    query = _scope_filter(db.query(JobChangeRequest).filter(JobChangeRequest.status == "pending"), principal)
    if principal.is_customer_scoped:
        pending = [r for r in query.all() if _request_scope_ok(principal, r)]
        total, for_me = len(pending), sum(1 for r in pending if not _same_person(principal, r))
    else:
        # Counted in the database: this is polled by every open console, and the rows carry whole scripts.
        total = query.with_entities(func.count(JobChangeRequest.id)).scalar() or 0
        mine = sum(
            1 for r in query.with_entities(
                JobChangeRequest.requested_by, JobChangeRequest.requested_by_id,
                JobChangeRequest.requested_auth_method, JobChangeRequest.requested_owner_user_id,
            ).all() if same_person(principal, r)
        )
        for_me = total - mine
    return {
        "approval_required": approval_required(),
        "can_approve": principal.has_permission("approve_jobs") and getattr(principal, "auth_method", None) != "api_key",
        "pending_count": total,
        "pending_for_me_to_review": for_me,
    }


@router.get("/requests")
def list_requests(
    response: Response,
    status: Optional[str] = Query(None, description="pending, approved, rejected, withdrawn or superseded"),
    job_id: Optional[int] = None,
    object_type: Optional[str] = Query(None, description="job, customer, variable, queue, maintenance_window or holiday_calendar"),
    limit: int = Query(200, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    principal: Principal = Depends(require_permission("view")),
    db: Session = Depends(get_db),
):
    query = _scope_filter(db.query(JobChangeRequest), principal)
    if status:
        wanted = status.lower().strip()
        if wanted not in ("pending", "approved", "rejected", "withdrawn", "superseded"):
            raise HTTPException(status_code=400, detail=api_error("invalid_request", "status must be pending, approved, rejected, withdrawn or superseded."))
        query = query.filter(JobChangeRequest.status == wanted)
    if job_id is not None:
        query = query.filter(JobChangeRequest.job_id == job_id)
    if object_type:
        query = query.filter(JobChangeRequest.object_type == object_type.lower().strip())
    response.headers["X-Total-Count"] = str(query.with_entities(func.count(JobChangeRequest.id)).scalar() or 0)
    rows = query.order_by(JobChangeRequest.id.desc()).offset(offset).limit(limit).all()
    return [
        dict(_request_summary(r), is_mine=_same_person(principal, r))
        for r in rows if _request_scope_ok(principal, r)
    ]


@router.get("/requests/{req_id}")
def get_request(
    req_id: int,
    principal: Principal = Depends(require_permission("view")),
    db: Session = Depends(get_db),
):
    req = _get_request(db, principal, req_id)
    state = _review_state(db, req)
    before, after = state["before"], state["after"]
    if not _may_read_full_text(principal):
        before = _load_json(redact_text_fields(json.dumps(before, default=str)), before)
        after = _load_json(redact_text_fields(json.dumps(after, default=str)), after)
    live = state["live"]
    return dict(
        _request_summary(req),
        is_mine=_same_person(principal, req),
        current_version=(live.version or 1) if (live is not None and _object_type(req) == "job") else None,
        stale=state["stale_reason"] is not None,
        stale_reason=state["stale_reason"],
        age_problem=request_age_problem(req) if req.status == "pending" else None,
        base_definition_sha256=req.base_definition_sha256,
        payload_sha256=req.payload_sha256,
        review_token=state["token"] if req.status == "pending" else None,
        changes=field_diffs(
            before, after,
            before_labels=reference_labels(db, before),
            after_labels=state["filed_refs"] if state["filed_refs"] is not None else state["live_refs"],
        ),
    )


def _requester_principal(db: Session, req: JobChangeRequest, permission: str) -> Optional[Principal]:
    """
    The requester as they are today, or a refusal. A request used to stay approvable for ever whatever became of
    the person who made it: disabled, deleted, moved to a role that may not edit jobs, or limited to other
    Client Folders. Approval now needs the requester to still exist, be active, be the same account and still
    hold the permission the change needs; and the change is checked again against their present scope.
    Returns None for a request made while sign-in was off (there is no account to look up).
    """
    method = req.requested_auth_method
    if method in (None, "dev_default") or req.requested_by_id is None:
        return None
    gone = HTTPException(
        status_code=409,
        detail=api_error("requester_gone", f"The account that asked for this change ('{req.requested_by}') no longer exists, is disabled or has been "
               "replaced. Reject the request; someone with current access must submit it again."),
    )
    if method == "api_key":
        key = db.query(ApiKey).filter(ApiKey.id == req.requested_by_id).first()
        if key is None or not key.is_active or key.revoked_at is not None or f"apikey:{key.name}"[:120].lower() != (req.requested_by or "").lower():
            raise gone
        if key.expires_at is not None:
            expires = key.expires_at if key.expires_at.tzinfo else key.expires_at.replace(tzinfo=timezone.utc)
            if expires < utcnow():
                raise gone
        role, raw_scope, provider, username = key.role, key.allowed_customer_ids, "api_key", f"apikey:{key.name}"
    else:
        user = db.query(User).filter(User.id == req.requested_by_id).first()
        if user is None or not user.is_active or user.username[:120].lower() != (req.requested_by or "").lower():
            raise gone
        role, raw_scope, provider, username = user.role, user.allowed_customer_ids, user.auth_provider or "local", user.username
    try:
        from app.security import _parse_scope_set
        scope = _parse_scope_set(raw_scope)
    except Exception:
        scope = set()   # an unreadable restriction means no folders, never all of them
    requester = Principal(
        id=req.requested_by_id, username=username, role=role, auth_method=method, auth_provider=provider,
        allowed_customer_ids=scope,
    )
    if req.requested_owner_user_id is not None and hasattr(requester, "owner_user_id"):
        try:
            requester.owner_user_id = req.requested_owner_user_id
        except Exception:
            pass
    if not requester.has_permission(permission):
        raise HTTPException(
            status_code=409,
            detail=api_error("requester_lost_permission", f"'{req.requested_by}' no longer has the '{permission}' permission this change needs. Reject the "
                   "request; someone who may make the change must submit it again."),
        )
    return requester


def _requested_with_my_api_key(db: Session, principal: Principal, req: JobChangeRequest) -> bool:
    """A change filed with an API key is its creator's change: the same person may not then approve it as themselves."""
    if req.requested_auth_method != "api_key" or req.requested_by_id is None:
        return False
    key = db.query(ApiKey).filter(ApiKey.id == req.requested_by_id).first()
    if key is None:
        return False
    owner_id = getattr(key, "owner_user_id", None)
    if owner_id is not None and owner_id == getattr(principal, "id", None) and getattr(principal, "auth_method", None) != "api_key":
        return True
    return bool(key.created_by) and key.created_by.strip().lower() == (principal.username or "").strip().lower()


def _assert_two_people(db: Session, principal: Principal, req: JobChangeRequest) -> None:
    refusal: Optional[str] = None
    if getattr(principal, "auth_method", None) == "api_key":
        refusal = "An API key cannot approve a change. Approval is given by a person, signed in as themselves."
    elif _same_person(principal, req) or _requested_with_my_api_key(db, principal, req):
        refusal = "You asked for this change, so you cannot approve it. A different person with approval rights must."
    else:
        refusal = approver_set_up_by_requester(db, principal, req)
    if refusal:
        log_audit_event(
            db, principal, "JOB_CHANGE_SELF_APPROVAL_BLOCKED", _object_type(req), req.object_name or req.job_name,
            f"Change request #{req.id} requested by {req.requested_by}: {refusal}",
        )
        raise HTTPException(status_code=403, detail=api_error("approver_not_independent", refusal))


def _approver_scope_checks(db: Session, principal: Principal, job: Optional[Job], payload: Dict[str, Any]) -> None:
    """
    The checks an author with this approver's scope would have had to pass. Without them a Client Folder scoped
    approver could approve a Run-As account, an attached credential or a downstream job outside their scope:
    exactly the parts of a change they have no right to look up and so could not have reviewed.
    """
    if not principal.is_customer_scoped:
        return
    try:
        customer_id = payload.get("customer_id", job.customer_id if job is not None else None)
        _assert_job_scope(principal, customer_id)
        if job is not None:
            _assert_job_scope(principal, job.customer_id)
        if "run_as_credential_id" in payload or "credential_ids" in payload:
            _assert_credentials_usable(
                db, principal, job.id if job is not None else None,
                payload.get("run_as_credential_id"), payload.get("credential_ids"), customer_id,
                reviewing=True,
            )
        if "on_success_job_ids" in payload or "on_failure_job_ids" in payload:
            _assert_dag_targets_in_scope(
                db, principal, job.id if job is not None else None,
                payload.get("on_success_job_ids", job.on_success_job_ids if job is not None else None),
                payload.get("on_failure_job_ids", job.on_failure_job_ids if job is not None else None),
            )
    except HTTPException as exc:
        if exc.status_code != 403:
            raise
        raise HTTPException(
            status_code=403,
            detail=api_error("outside_scope", "This change reaches outside your assigned Client Folders (a credential, a downstream job or a folder "
                   "you cannot see), so you cannot review it. An approver without that restriction must decide it."),
        )


@router.post("/requests/{req_id}/approve")
def approve_request(
    req_id: int,
    body: Optional[DecisionBody] = Body(default=None),
    principal: Principal = Depends(require_permission("approve_jobs")),
    db: Session = Depends(get_db),
):
    try:
        return _approve_request(req_id, body, principal, db)
    except BaseException:
        # The request is claimed (marked approved) early in the transaction; any refusal or failure after that
        # must undo the claim, or a refused approval would leave the request decided.
        db.rollback()
        try:
            # Something inside the approval may have committed on its own, taking the claim with it. A request
            # that is marked approved but was never completed (no decision time) is put back to pending.
            db.query(JobChangeRequest).filter(
                JobChangeRequest.id == req_id, JobChangeRequest.status == "approved", JobChangeRequest.decided_at.is_(None),
            ).update({"status": "pending"}, synchronize_session=False)
            db.commit()
        except Exception:
            db.rollback()
        raise


def _approve_request(req_id: int, body: Optional[DecisionBody], principal: Principal, db: Session):
    req = _get_request(db, principal, req_id)
    if req.status != "pending":
        raise HTTPException(status_code=409, detail=api_error("already_decided", f"This change request is already {req.status}."))
    _assert_two_people(db, principal, req)
    too_old = request_age_problem(req)
    if too_old:
        raise HTTPException(status_code=409, detail=api_error("request_too_old", too_old))

    # The approval is for specific content: the token names the request, what it replaces, what it puts there,
    # what the ids in it refer to and the record as it stands. It must be the one the detail view returned.
    token = (body.review_token if body else None) or ""
    if not token:
        raise HTTPException(
            status_code=400,
            detail=api_error("review_token_required", "review_token is required: open the change request (GET /api/job-changes/requests/{id}) and send back "
                   "the review_token it returns, so the approval is tied to what was reviewed."),
        )
    state = _review_state(db, req)
    if state["stale_reason"]:
        raise HTTPException(status_code=409, detail=api_error("stale_request", state["stale_reason"]))
    if token != state["token"]:
        raise HTTPException(
            status_code=409,
            detail=api_error("review_token_stale", "This request, or the record it changes, is not as it was when you opened it. Open it again and review it before approving."),
        )

    # Claim the request: of two approvals arriving together only one changes it from pending, so the change is
    # applied once. The rest of the approval is written in this same transaction.
    claimed = db.query(JobChangeRequest).filter(
        JobChangeRequest.id == req.id, JobChangeRequest.status == "pending",
    ).update({"status": "approved"}, synchronize_session=False)
    if claimed != 1:
        db.rollback()
        raise HTTPException(status_code=409, detail=api_error("already_decided", "This change request was decided by someone else while you were reviewing it."))

    note = (body.note if body else None) or None
    author = {
        "username": req.requested_by, "id": req.requested_by_id, "auth_method": req.requested_auth_method,
        "owner_user_id": req.requested_owner_user_id,
    }
    approver = author_of(principal)
    payload = dict(state["payload"])
    object_type = _object_type(req)
    before: Dict[str, Any] = {}
    after: Dict[str, Any] = {}
    # A pause saved for approval (a job, queue, Client Folder or blackout window with no or a distant auto-resume
    # time) was asked for by someone who holds 'operate'; that is the right the requester must still have, not the
    # right to edit the record.
    is_pause_request = (
        req.kind == "update" and bool(payload)
        and set(payload) <= {"is_enabled", "is_paused", "is_active", "state_revert_at"}
        and (payload.get("is_enabled") is False or payload.get("is_paused") is True or payload.get("is_active") is False)
    )

    if is_pause_request and payload.get("state_revert_at"):
        try:
            when = datetime.fromisoformat(str(payload["state_revert_at"]).replace("Z", "+00:00"))
            when = when if when.tzinfo else when.replace(tzinfo=timezone.utc)
        except ValueError:
            when = None
        if when is not None and when <= datetime.now(timezone.utc):
            raise HTTPException(status_code=409, detail=api_error(
                "pause_window_over",
                "The pause asked to end at a time that has already passed, so approving it now would hold things for good. "
                "Reject it and ask for a new pause."))
    if object_type == "job":
        requester = _requester_principal(db, req, "operate" if is_pause_request else "manage_jobs")
        if req.kind == "create":
            _approver_scope_checks(db, principal, None, payload)
            job = apply_job_create(db, payload, requester)
            record_revision(db, job, "created", before=None, author=author, approver=approver, change_request_id=req.id, note=req.note)
            after = job_snapshot(job)
            req.job_id = job.id
            req.object_id = job.id
        else:
            job = state["live"]
            before = job_snapshot(job)
            if requester is not None:
                _assert_job_scope(requester, job.customer_id)
            if req.kind == "update":
                _approver_scope_checks(db, principal, job, payload)
                apply_job_update(db, job, payload, requester)
                if not changed_fields(before, job_snapshot(job)):
                    raise HTTPException(status_code=409, detail=api_error("nothing_to_change", "This request no longer changes anything. Reject it."))
                action = "restored" if (req.note or "").startswith("Restored version") else "updated"
                record_revision(db, job, action, before=before, author=author, approver=approver, change_request_id=req.id, note=req.note)
                after = job_snapshot(job)
            elif req.kind == "delete":
                _approver_scope_checks(db, principal, job, {})
                # Deleting a job removes its run logs, so the person who makes it happen must be allowed to.
                # Deleting a job removes its run logs: someone in the decision must be allowed to purge them. In
                # production the approver role never holds that right, so the requester's right counts too.
                assert_job_deletable(db, job, requester if requester is not None and requester.has_permission("purge_run_history") else principal)
                record_revision(db, job, "deleted", before=before, author=author, approver=approver, change_request_id=req.id, note=req.note)
                strip_job_from_chains(db, job.id, author, f"Job '{job.name}' was deleted (change request #{req.id})")
                db.delete(job)
            else:
                raise HTTPException(status_code=400, detail=api_error("unknown_kind", "Unknown kind of change request."))
        result_name, result_version = job.name, job.version
        if req.job_id:
            supersede_pending(db, req.job_id, keep_id=req.id)
        message = f"Approved. Job '{job.name}' is now at version {job.version}."
    else:
        spec = GOVERNED_TYPES.get(object_type)
        if spec is None:
            raise HTTPException(status_code=400, detail=api_error("unknown_kind", f"Unknown kind of record '{object_type}'."))
        requester = _requester_principal(db, req, "operate" if is_pause_request else spec.permission)
        record = state["live"]
        before = state["live_snapshot"] or {}
        result = spec.apply(db, req.kind, record, payload, requester)
        db.flush()
        after = spec.snapshot(db, result) if req.kind != "delete" else {}
        if req.kind == "update" and not changed_fields(before, after):
            raise HTTPException(status_code=409, detail=api_error("nothing_to_change", "This request no longer changes anything. Reject it."))
        result_name = req.object_name or (spec.display_name(result) if result is not None else None)
        if req.kind == "create" and result is not None:
            req.object_id = getattr(result, "id", None)
        revision = record_config_revision(
            db, object_type, req.object_id, result_name,
            {"create": "created", "update": "updated", "delete": "deleted"}[req.kind],
            before=before, after=after, author=author, approver=approver, change_request_id=req.id, note=req.note,
        )
        result_version = revision.version
        supersede_pending_object(db, object_type, req.object_id, keep_id=req.id)
        message = f"Approved. {spec.label.capitalize()} '{result_name}' is now at version {result_version}."

    req.status = "approved"
    req.decided_by = principal.username
    req.decided_by_id = principal.id
    req.decided_auth_method = getattr(principal, "auth_method", None)
    req.decided_at = utcnow()
    req.decision_note = note
    req.result_version = result_version
    req.approved_review_token = token
    log_audit_event(
        db, principal, "JOB_CHANGE_APPROVED" if object_type == "job" else "CHANGE_APPROVED", object_type, result_name,
        f"Change request #{req.id} ({req.kind}) requested by {req.requested_by}, approved by {principal.username}; "
        f"version {result_version}; review token {token[:16]}" + (f"; note: {note}" if note else ""),
        commit=False, before=before, after=after,
    )
    db.commit()
    spec = GOVERNED_TYPES.get(object_type)
    if spec is not None and spec.after_commit is not None:
        try:
            spec.after_commit(None)
        except Exception:
            pass
    return dict(_request_summary(req), message=message)


@router.post("/requests/{req_id}/reject")
def reject_request(
    req_id: int,
    body: Optional[DecisionBody] = Body(default=None),
    principal: Principal = Depends(require_permission("view")),
    db: Session = Depends(get_db),
):
    """An approver refuses a request; the person who made a request can also take it back."""
    req = _get_request(db, principal, req_id)
    mine = _same_person(principal, req)
    if not mine and not principal.has_permission("approve_jobs"):
        raise HTTPException(status_code=403, detail=api_error("missing_permission", "Insufficient permissions. Role lacks 'approve_jobs'."))
    if req.status != "pending":
        raise HTTPException(status_code=409, detail=api_error("already_decided", f"This change request is already {req.status}."))
    note = (body.note if body else None) or None
    req.status = "withdrawn" if mine else "rejected"
    req.decided_by = principal.username
    req.decided_by_id = principal.id
    req.decided_auth_method = getattr(principal, "auth_method", None)
    req.decided_at = utcnow()
    req.decision_note = note
    object_type = _object_type(req)
    prefix = "JOB_CHANGE" if object_type == "job" else "CHANGE"
    log_audit_event(
        db, principal, f"{prefix}_WITHDRAWN" if mine else f"{prefix}_REJECTED", object_type, req.object_name or req.job_name,
        f"Change request #{req.id} ({req.kind}) requested by {req.requested_by}" + (f"; note: {note}" if note else ""),
        commit=False,
    )
    db.commit()
    return _request_summary(req)


@router.post("/requests/{req_id}/redact")
def redact_change_request(
    req_id: int,
    body: RedactBody,
    principal: Principal = Depends(require_global_permission("manage_users")),
    db: Session = Depends(get_db),
):
    """
    Removes the text of scripts, arguments and variables from a decided request, keeping a hash and length of
    each. For the case where someone typed a password into a script: history is kept on purpose, so without
    this the password would be readable there for ever. A pending request is rejected or withdrawn first.
    """
    req = db.query(JobChangeRequest).filter(JobChangeRequest.id == req_id).first()
    if not req:
        raise HTTPException(status_code=404, detail=api_error("not_found", "Change request not found"))
    if req.status == "pending":
        raise HTTPException(status_code=409, detail=api_error("pending_request", "Reject or withdraw the request first; a pending request must stay readable to its reviewer."))
    redact_request(req, principal.username)
    log_audit_event(
        db, principal, "CHANGE_REQUEST_REDACTED", _object_type(req), req.object_name or req.job_name,
        f"Change request #{req.id}: text fields reduced to hashes; reason: {body.reason}", commit=False,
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
        "approved_by_id": rev.approved_by_id, "approver_auth_method": rev.approver_auth_method,
        "change_request_id": rev.change_request_id, "note": rev.note, "created_at": _iso(rev.created_at),
        "redacted": rev.redacted_at is not None,
    }


def _job_revisions(db: Session, principal: Principal, job_id: int) -> List[JobRevision]:
    revisions = lifetime_revisions(db, job_id).order_by(JobRevision.id.asc()).all()
    if not revisions:
        raise HTTPException(status_code=404, detail=api_error("not_found", "No version history for this job."))
    job = db.query(Job).filter(Job.id == job_id).first()
    _assert_job_scope(principal, job.customer_id if job else revisions[-1].customer_id)
    return revisions


@router.get("/deleted-jobs")
def list_deleted_jobs(
    limit: int = Query(200, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    principal: Principal = Depends(require_permission("view")),
    db: Session = Depends(get_db),
):
    """Jobs that were deleted. Their version history is kept and can be opened with the job id given here."""
    query = db.query(JobRevision).filter(JobRevision.action == "deleted")
    if principal.is_customer_scoped:
        query = query.filter(JobRevision.customer_id.in_(principal.allowed_customer_ids or set()))
    rows = query.order_by(JobRevision.id.desc()).offset(offset).limit(limit).all()
    live_ids = {r[0] for r in db.query(Job.id).filter(Job.id.in_({r.job_id for r in rows} or {0})).all()}
    return [
        {
            "job_id": r.job_id, "job_name": r.job_name, "deleted_at": _iso(r.created_at), "deleted_by": r.author,
            "approved_by": r.approved_by, "last_version": r.version,
            # The database can give a deleted job's id to a new job; then the id opens the new job's history.
            "id_reused": r.job_id in live_ids,
        }
        for r in rows
    ]


@router.get("/jobs/{job_id}/versions")
def list_versions(
    job_id: int,
    principal: Principal = Depends(require_permission("view")),
    db: Session = Depends(get_db),
):
    job = db.query(Job).filter(Job.id == job_id).first()
    # Summaries only: every revision holds the whole definition, and a long history used to load all of them.
    start = (
        db.query(JobRevision.id)
        .filter(JobRevision.job_id == job_id, JobRevision.action.in_(["created", "baseline"]))
        .order_by(JobRevision.id.desc()).first()
    )
    query = db.query(
        JobRevision.version, JobRevision.action, JobRevision.job_id, JobRevision.job_name, JobRevision.changed_fields,
        JobRevision.definition_sha256, JobRevision.author, JobRevision.auth_method, JobRevision.approved_by,
        JobRevision.approved_by_id, JobRevision.approver_auth_method, JobRevision.change_request_id,
        JobRevision.note, JobRevision.created_at, JobRevision.redacted_at, JobRevision.customer_id,
    ).filter(JobRevision.job_id == job_id)
    if start:
        query = query.filter(JobRevision.id >= start[0])
    revisions = query.order_by(JobRevision.id.asc()).all()
    if not revisions:
        raise HTTPException(status_code=404, detail=api_error("not_found", "No version history for this job."))
    _assert_job_scope(principal, job.customer_id if job else revisions[-1].customer_id)
    run_counts = dict(
        db.query(JobRun.job_version, func.count(JobRun.id))
        .filter(JobRun.job_id == job_id, JobRun.job_version.isnot(None))
        .group_by(JobRun.job_version).all()
    )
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
        raise HTTPException(status_code=404, detail=api_error("not_found", "That version does not exist for this job."))
    rev = revisions[index]
    full_text = _may_read_full_text(principal)
    snapshot = _load_json(rev.snapshot if full_text else redact_text_fields(rev.snapshot), {})
    previous = {}
    if index > 0:
        raw_previous = revisions[index - 1].snapshot
        previous = _load_json(raw_previous if full_text else redact_text_fields(raw_previous), {})
    if rev.action == "deleted":
        changes = []
    elif index == 0:
        shown = {k: v for k, v in snapshot.items() if v is not None}
        changes = field_diffs({}, shown, after_labels=reference_labels(db, shown))
    else:
        changes = field_diffs(previous, snapshot, before_labels=reference_labels(db, previous), after_labels=reference_labels(db, snapshot))
    if full_text and rev.redacted_at is None:
        # Reading an old script is reading what may be someone's typed-in secret; leave a trace of who did.
        log_audit_event(
            db, principal, "JOB_VERSION_VIEWED", "job", rev.job_name,
            f"Read version {rev.version} of job ID {job_id} in full",
        )
    return dict(_revision_summary(rev), snapshot=snapshot, changes=changes, full_text=full_text)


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
        raise HTTPException(status_code=404, detail=api_error("not_found", "Job not found. A deleted job cannot be restored from here; create it again from the version's details."))
    _assert_job_scope(principal, job.customer_id)
    rev = next((r for r in _job_revisions(db, principal, job_id) if r.version == version), None)
    if rev is None or rev.action == "deleted":
        raise HTTPException(status_code=404, detail=api_error("not_found", "That version does not exist for this job."))
    if rev.redacted_at is not None:
        raise HTTPException(status_code=409, detail=api_error("text_removed", "This version's script text was removed by an administrator, so it cannot be restored."))
    snapshot = _load_json(rev.snapshot, {})
    current = job_snapshot(job)
    update_data = {k: v for k, v in snapshot.items() if k in JOB_COLUMNS and k in current and current[k] != v}
    if not update_data:
        raise HTTPException(status_code=400, detail=api_error("no_change", f"The job already matches version {version}."))
    # An old version is judged by today's rules, the same ones an edit goes through: a value that would be
    # refused if typed in now is not brought back by restoring it. (That the folder, queue, calendar and
    # credentials it points at still exist is checked when the change is applied.)
    try:
        validated = JobUpdate.model_validate(update_data)
    except ValidationError as exc:
        problems = "; ".join(f"{'.'.join(str(p) for p in e['loc'])}: {e['msg']}" for e in exc.errors()[:10])
        raise HTTPException(
            status_code=422,
            detail=api_error("restore_invalid", f"Version {version} cannot be restored as it is: it holds values that are no longer accepted ({problems})."),
        )
    clean = validated.model_dump(exclude_unset=True)
    return commit_job_update(db, principal, job, clean, action="restored", note=f"Restored version {version}")


@router.post("/jobs/{job_id}/versions/{version}/redact")
def redact_version(
    job_id: int,
    version: int,
    body: RedactBody,
    principal: Principal = Depends(require_global_permission("manage_users")),
    db: Session = Depends(get_db),
):
    """Removes the script, arguments, variables and parameter definitions from one stored version, keeping a hash
    and length of each. The version's fingerprint (definition_sha256) still ties runs to it."""
    rev = lifetime_revisions(db, job_id).filter(JobRevision.version == version).first()
    if rev is None:
        raise HTTPException(status_code=404, detail=api_error("not_found", "That version does not exist for this job."))
    job = db.query(Job).filter(Job.id == job_id).first()
    if job is not None and (job.version or 1) == version:
        raise HTTPException(status_code=409, detail=api_error("current_version", "This is the job's current version. Change the job first, then remove the text from the old version."))
    rev.snapshot = redact_text_fields(rev.snapshot)
    rev.redacted_at = utcnow()
    rev.redacted_by = principal.username[:120]
    log_audit_event(
        db, principal, "JOB_VERSION_REDACTED", "job", rev.job_name,
        f"Version {version} of job ID {job_id}: text fields reduced to hashes; reason: {body.reason}", commit=False,
    )
    db.commit()
    return _revision_summary(rev)


@router.get("/objects/{object_type}/{object_id}/versions")
def list_object_versions(
    object_type: str,
    object_id: int,
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    principal: Principal = Depends(require_permission("view")),
    db: Session = Depends(get_db),
):
    """Version history of a Client Folder, global variable, queue, blackout window or holiday calendar."""
    if object_type not in GOVERNED_TYPES:
        raise HTTPException(status_code=404, detail=api_error("unknown_kind", "Unknown kind of record."))
    if principal.is_customer_scoped and not (object_type == "customer" and principal.can_access_customer(object_id)):
        raise HTTPException(status_code=403, detail=api_error("outside_scope", "Access denied: outside your assigned Client Folder scope."))
    rows = (
        db.query(ConfigRevision)
        .filter(ConfigRevision.object_type == object_type, ConfigRevision.object_id == object_id)
        .order_by(ConfigRevision.id.desc()).offset(offset).limit(limit).all()
    )
    full_text = _may_read_full_text(principal)
    return {
        "object_type": object_type, "object_id": object_id,
        "versions": [
            {
                "version": r.version, "action": r.action, "object_name": r.object_name,
                "changed_fields": _load_json(r.changed_fields, []), "author": r.author, "auth_method": r.auth_method,
                "approved_by": r.approved_by, "change_request_id": r.change_request_id, "note": r.note,
                "created_at": _iso(r.created_at),
                "snapshot": _load_json(r.snapshot if full_text else redact_text_fields(r.snapshot), {}),
            }
            for r in rows
        ],
    }
