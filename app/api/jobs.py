import hashlib
import json
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set
from fastapi.exceptions import RequestValidationError
from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request, Response
from sqlalchemy import func
from sqlalchemy.orm import Session, defer

from app.database import get_db
from app.job_versions import (
    JOB_COLUMNS, PENDING_APPROVAL_RESPONSES, approval_required, author_of, changed_fields, check_retention_floor, hold_needs_approval, job_snapshot, parse_revert_at, record_revision,
    submit_change_request, supersede_pending,
)
from app.models import Job, JobRun, Customer, BatchQueue, Credential, HolidayCalendar, JobChangeRequest, JobRevision
from app.notifications import (
    resolve_alert_recipients, resolve_sms_recipients,
    send_test_alert_email_for_job, send_test_alert_sms_for_job
)
from app.schemas import JobCreate, JobUpdate, JobResponse, JobRunResponse, ScriptSyntaxCheckRequest, TriggerJobRequest, validate_schedule
from app.script_check import check_script_syntax
from app.scheduler import (
    scheduler_engine, calculate_job_next_run, resolve_job_log_retention, is_reserved_runtime_name,
    find_matching_maintenance_window,
)
from app.audit import snapshot_columns
from app.security import Principal, ROLE_PERMISSIONS, require_permission, log_audit_event

# Bookkeeping columns the scheduler changes on its own; not part of a job's definition.
_JOB_AUDIT_SKIP = (
    "id", "created_at", "updated_at", "next_run_at", "last_run_at", "last_status", "version",
    "last_sla_deadline_alert_date",
)

_JOB_REQUIRED_COLUMNS = tuple(c.name for c in Job.__table__.columns if not c.nullable and c.name != "id")

def _field_error(field: str, message: str, value=None) -> RequestValidationError:
    """A field problem found after schema validation, in the same 422 shape Pydantic uses (a list of objects with
    type, loc, msg and input), so clients parse one error format."""
    return RequestValidationError([{"type": "value_error", "loc": ("body", field), "msg": message, "input": value}])


router = APIRouter(prefix="/api/jobs", tags=["Jobs"])


def _assert_job_scope(principal: Principal, customer_id: Optional[int]) -> None:
    if not principal.can_access_customer(customer_id):
        raise HTTPException(
            status_code=403,
            detail="Access denied: job belongs to a Client Folder outside your assigned RBAC scope.",
        )


def _assert_credentials_usable(
    db, principal: Principal, job_id: Optional[int], run_as_id, cred_ids_raw, customer_id: Optional[int] = None,
    reviewing: bool = False,
) -> None:
    """
    Whether this person may put these credentials on a job. Checked for every principal, not only Client
    Folder scoped ones: attaching a credential hands its secret to the job's script, so "may use credentials"
    has to be decided per credential. The rule itself lives with the vault (assert_may_attach_credentials).
    Credentials already on the job are not re-checked: leaving them in place attaches nothing new.
    """
    wanted = set()
    if run_as_id:
        wanted.add(int(run_as_id))
    if cred_ids_raw:
        wanted.update(cred_ids_raw if isinstance(cred_ids_raw, list) else _parse_id_list(cred_ids_raw))
    if job_id is not None:  # unchanged values on an existing job are fine
        existing = db.query(Job).filter(Job.id == job_id).first()
        if existing:
            wanted -= ({existing.run_as_credential_id} | set(existing.get_credential_ids_list()))
            if customer_id is None:
                customer_id = existing.customer_id
    wanted.discard(None)
    if not wanted:
        return
    try:
        from app.api.credentials import assert_may_attach_credentials
    except ImportError:
        assert_may_attach_credentials = None  # type: ignore[assignment]
    if assert_may_attach_credentials is not None:
        # An approver reviews a change, they do not attach anything: they need to see the credential, not hold use_credentials.
        assert_may_attach_credentials(db, principal, sorted(wanted), customer_id, require_permission=not reviewing)
        return
    if not principal.has_permission("use_credentials"):
        raise HTTPException(status_code=403, detail="Insufficient permissions. Role lacks 'use_credentials', which attaching a credential to a job needs.")
    if principal.is_customer_scoped:
        from app.api.credentials import usable_credential_ids
        if wanted - (usable_credential_ids(db, principal) or set()):
            raise HTTPException(status_code=403, detail="Access denied: a selected credential is not available to your Client Folders. Ask an administrator.")


def _validate_references(db, data: dict) -> None:
    """
    Every record a job definition points at must exist. Nothing checked this, so a job could be saved (or a
    change request approved, or an old version restored) pointing at a folder, queue, calendar or credential
    that had been deleted; with foreign keys enforced that is a database error, without them a job that
    silently runs without what it was given.
    """
    def _need(model, ident, what: str) -> None:
        if ident is not None and not db.query(model.id).filter(model.id == ident).first():
            raise HTTPException(status_code=400, detail=f"{what} ID {ident} does not exist.")

    if "customer_id" in data:
        _need(Customer, data.get("customer_id"), "Client Folder")
    if "queue_id" in data:
        _need(BatchQueue, data.get("queue_id"), "Batch queue")
    if "holiday_calendar_id" in data:
        _need(HolidayCalendar, data.get("holiday_calendar_id"), "Holiday calendar")
    if "run_as_credential_id" in data:
        _need(Credential, data.get("run_as_credential_id"), "Run-As credential")
    if data.get("credential_ids"):
        raw = data["credential_ids"]
        try:
            ids = raw if isinstance(raw, list) else json.loads(raw)
        except ValueError:
            raise HTTPException(status_code=400, detail="credential_ids must be a list of credential ids, e.g. [3, 7].")
        if not isinstance(ids, list) or any(isinstance(i, bool) or not str(i).strip().isdigit() for i in ids):
            raise HTTPException(status_code=400, detail="credential_ids must be a list of credential ids, e.g. [3, 7].")
        for ident in ids:
            _need(Credential, int(ident), "Credential")


def _assert_dag_targets_in_scope(db, principal: Principal, job_id: Optional[int], on_success_json, on_failure_json) -> None:
    """Client-scoped users may only chain to jobs in their own Client Folders (a chain starts the downstream job)."""
    if not principal.is_customer_scoped:
        return
    wanted = set(_parse_id_list(on_success_json)) | set(_parse_id_list(on_failure_json))
    if job_id is not None:  # targets already on the job (set earlier by an administrator) may stay
        existing = db.query(Job).filter(Job.id == job_id).first()
        if existing:
            wanted -= set(existing.get_on_success_job_ids_list()) | set(existing.get_on_failure_job_ids_list())
    if not wanted:
        return
    for target in db.query(Job).filter(Job.id.in_(wanted)).all():
        if not principal.can_access_customer(target.customer_id):
            raise HTTPException(
                status_code=403,
                detail="Access denied: a downstream workflow job belongs to a Client Folder outside your assigned RBAC scope.",
            )


def _parse_id_list(raw: Optional[str]) -> List[int]:
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, list):
            return [int(x) for x in parsed if str(x).isdigit()]
    except Exception:
        pass
    return []


def _validate_no_dag_cycle(
    db: Session,
    source_job_id: Optional[int],
    on_success_json: Optional[str],
    on_failure_json: Optional[str],
) -> None:
    """Verifies downstream job IDs exist and prevents self-loops or directed cycles (A -> B -> A)."""
    direct_targets = set(_parse_id_list(on_success_json)) | set(_parse_id_list(on_failure_json))
    if not direct_targets:
        return

    all_jobs = db.query(Job).all()
    job_by_id: Dict[int, Job] = {j.id: j for j in all_jobs}

    for tid in direct_targets:
        if source_job_id is not None and tid == source_job_id:
            raise HTTPException(status_code=400, detail="Workflow error: a job cannot trigger itself.")
        if tid not in job_by_id:
            raise HTTPException(status_code=400, detail=f"Downstream workflow job ID {tid} does not exist.")

    if source_job_id is None:
        return

    adj: Dict[int, Set[int]] = {}
    for j in all_jobs:
        if j.id == source_job_id:
            adj[j.id] = set(direct_targets)
        else:
            adj[j.id] = set(j.get_on_success_job_ids_list()) | set(j.get_on_failure_job_ids_list())

    def _find_cycle_back_to_source(curr: int, path: List[int], visited: Set[int]) -> Optional[List[int]]:
        for nxt in adj.get(curr, set()):
            if nxt == source_job_id:
                return path + [nxt]
            if nxt not in visited:
                visited.add(nxt)
                found = _find_cycle_back_to_source(nxt, path + [nxt], visited)
                if found:
                    return found
        return None

    for start_target in direct_targets:
        cycle_path = _find_cycle_back_to_source(start_target, [source_job_id, start_target], {start_target})
        if cycle_path:
            names = [job_by_id[jid].name if jid in job_by_id else f"#{jid}" for jid in cycle_path]
            raise HTTPException(
                status_code=400,
                detail=f"Workflow dependency cycle detected: {' -> '.join(names)}",
            )


_RUN_OUTPUT_FIELDS = ("stdout", "stderr")
_RUN_SUMMARY_FIELDS = tuple(f for f in JobRunResponse.model_fields if f not in _RUN_OUTPUT_FIELDS)


def run_summary_response(run: JobRun) -> JobRunResponse:
    """A run without its stdout/stderr. List views never show output, and a single
    run's output can be megabytes, so lists must not load or send it."""
    return JobRunResponse.model_validate({f: getattr(run, f) for f in _RUN_SUMMARY_FIELDS})


def _run_summary_query(db: Session):
    return db.query(JobRun).options(defer(JobRun.stdout), defer(JobRun.stderr))


def _latest_runs_by_job(db: Session, job_ids: List[int]) -> Dict[int, JobRun]:
    """Newest run per job, in one query, without output columns."""
    if not job_ids:
        return {}
    latest_ids = (
        db.query(func.max(JobRun.id))
        .filter(JobRun.job_id.in_(job_ids))
        .group_by(JobRun.job_id)
    )
    return {r.job_id: r for r in _run_summary_query(db).filter(JobRun.id.in_(latest_ids)).all()}


def _upstream_names_map(jobs_map: Dict[int, Job]) -> Dict[int, List[str]]:
    """job id -> names of jobs that chain into it (one pass over all jobs)."""
    upstream: Dict[int, List[str]] = {}
    for other in jobs_map.values():
        targets = set(other.get_on_success_job_ids_list()) | set(other.get_on_failure_job_ids_list())
        for tid in targets:
            if tid != other.id:
                upstream.setdefault(tid, []).append(other.name)
    return upstream


class _ListContext:
    """Lookups shared by every row of a job list, so the list costs a fixed
    number of queries instead of several per job."""

    def __init__(self, db: Session, jobs: List[Job]):
        # Only names and chain lists are needed from the other jobs, never their script text.
        self.jobs_map: Dict[int, Job] = {j.id: j for j in db.query(Job).options(defer(Job.script_content)).all()}
        self.customers: Dict[int, Customer] = {c.id: c for c in db.query(Customer).all()}
        self.queues: Dict[int, BatchQueue] = {q.id: q for q in db.query(BatchQueue).all()}
        self.upstream = _upstream_names_map(self.jobs_map)
        self.latest_runs = _latest_runs_by_job(db, [j.id for j in jobs])


def _enrich_job_response(db: Session, job: Job, ctx: Optional[_ListContext] = None, skip_script: bool = False) -> JobResponse:
    if skip_script:
        fields = {c.name: getattr(job, c.name) for c in Job.__table__.columns if c.name != "script_content"}
        fields["script_content"] = None
        resp = JobResponse.model_validate(fields)
    else:
        resp = JobResponse.model_validate(job)
    if ctx is not None:
        latest = ctx.latest_runs.get(job.id)
    else:
        latest = _run_summary_query(db).filter(JobRun.job_id == job.id).order_by(JobRun.id.desc()).first()
    if latest is not None:
        resp.latest_run = run_summary_response(latest)

    if not job.customer_id:
        cust = None
    elif ctx is not None:
        cust = ctx.customers.get(job.customer_id)
    else:
        cust = db.query(Customer).filter(Customer.id == job.customer_id).first()
    if cust:
        resp.customer_name = cust.name
        resp.customer_code = cust.code
        resp.customer_alert_email = cust.alert_email
        resp.customer_alert_sms = cust.alert_sms

    recipients, source = resolve_alert_recipients(job.alert_email, cust.alert_email if cust else None)
    if recipients:
        resp.effective_alert_email = ", ".join(recipients)
        resp.alert_email_source = source

    sms_recipients, sms_source = resolve_sms_recipients(job.alert_sms, cust.alert_sms if cust else None)
    if sms_recipients:
        resp.effective_alert_sms = ", ".join(sms_recipients)
        resp.alert_sms_source = sms_source

    eff_days, eff_max_runs, ret_source = resolve_job_log_retention(job, cust)
    resp.effective_log_retention_days = eff_days
    resp.effective_log_retention_max_runs = eff_max_runs
    resp.log_retention_source = ret_source

    jmap = ctx.jobs_map if ctx is not None else {j.id: j for j in db.query(Job).all()}
    resp.on_success_job_names = [jmap[tid].name for tid in job.get_on_success_job_ids_list() if tid in jmap]
    resp.on_failure_job_names = [jmap[tid].name for tid in job.get_on_failure_job_ids_list() if tid in jmap]
    upstream = ctx.upstream if ctx is not None else _upstream_names_map(jmap)
    resp.upstream_job_names = list(upstream.get(job.id, []))

    eff_q_id = job.queue_id or (cust.default_queue_id if cust else None)
    if eff_q_id:
        q = ctx.queues.get(eff_q_id) if ctx is not None else db.query(BatchQueue).filter(BatchQueue.id == eff_q_id).first()
        if q:
            resp.effective_queue_name = q.name
    if not resp.effective_queue_name:
        resp.effective_queue_name = "Default-MultiThread"

    resp.effective_server = job.target_server or (cust.default_target_server if cust else None) or "localhost"
    return resp


@router.get("", response_model=List[JobResponse])
def list_jobs(
    is_enabled: Optional[bool] = None,
    script_type: Optional[str] = None,
    customer_id: Optional[int] = None,
    queue_id: Optional[int] = None,
    principal: Principal = Depends(require_permission("view")),
    db: Session = Depends(get_db),
    response: Response = None,
    summary: bool = Query(False, description="Leave out each job's inline script text (fetch GET /api/jobs/{id} for one job in full)"),
    limit: Optional[int] = Query(None, ge=1, le=5000, description="Most jobs to return (default: all)"),
    offset: int = Query(0, ge=0),
):
    # (New parameters come after the original ones, and are normalised, so code that calls this function
    # directly with the original positional arguments keeps working.)
    summary = summary is True
    limit = limit if isinstance(limit, int) else None
    offset = offset if isinstance(offset, int) else 0
    query = db.query(Job)
    if summary:
        query = query.options(defer(Job.script_content))
    if principal.is_customer_scoped:
        query = query.filter(Job.customer_id.in_(principal.allowed_customer_ids or set()))
    if is_enabled is not None:
        query = query.filter(Job.is_enabled == is_enabled)
    if script_type:
        query = query.filter(Job.script_type == script_type.lower())
    if customer_id is not None:
        query = query.filter(Job.customer_id == customer_id)
    if queue_id is not None:
        query = query.filter(Job.queue_id == queue_id)

    if response is not None:
        response.headers["X-Total-Count"] = str(query.count())
    query = query.order_by(Job.id.asc())
    if offset:
        query = query.offset(offset)
    if limit is not None:
        query = query.limit(limit)
    jobs = query.all()
    ctx = _ListContext(db, jobs)
    if not summary:
        return [_enrich_job_response(db, job, ctx) for job in jobs]
    out = []
    for job in jobs:
        # Build the response without touching script_content, which was deliberately not loaded.
        resp = _enrich_job_response(db, job, ctx, skip_script=True)
        out.append(resp)
    return out


def apply_job_create(db: Session, job_data: dict, scope_principal: Optional[Principal]) -> Job:
    """
    Validates and adds a new job to the session (no commit). scope_principal is the person whose Client Folder
    scope limits the change; None when an already-checked change request is being applied on approval.
    """
    existing = db.query(Job).filter(Job.name == job_data.get("name")).first()
    if existing:
        raise HTTPException(status_code=409, detail=f"A job with name '{job_data.get('name')}' already exists.")

    if job_data.get("customer_id") is None:
        generic_cust = db.query(Customer).filter(Customer.code == "GENERIC").first()
        if generic_cust:
            job_data["customer_id"] = generic_cust.id

    _validate_references(db, job_data)
    _target_server_problem(job_data.get("execution_mode"), job_data.get("target_server"))
    check_retention_floor(scope_principal, job_data.get("log_retention_days"), None, job_data.get("log_retention_max_runs"), None)
    if scope_principal is not None:
        _assert_job_scope(scope_principal, job_data.get("customer_id"))
        _assert_credentials_usable(
            db, scope_principal, None, job_data.get("run_as_credential_id"), job_data.get("credential_ids"),
            job_data.get("customer_id"),
        )
    _validate_no_dag_cycle(db, None, job_data.get("on_success_job_ids"), job_data.get("on_failure_job_ids"))
    if scope_principal is not None:
        _assert_dag_targets_in_scope(db, scope_principal, None, job_data.get("on_success_job_ids"), job_data.get("on_failure_job_ids"))

    job = Job(**{k: v for k, v in job_data.items() if k in JOB_COLUMNS})
    job.version = 1
    db.add(job)
    db.flush()

    if job.is_enabled and job.schedule_type in ("cron", "interval", "daily"):
        job.next_run_at = calculate_job_next_run(db, job)
    return job


def apply_job_update(db: Session, job: Job, update_data: dict, scope_principal: Optional[Principal]) -> None:
    """Validates and applies field changes to a job in the session (no commit). See apply_job_create."""
    update_data.pop("expected_version", None)
    _validate_references(db, update_data)
    if "target_server" in update_data or "execution_mode" in update_data:
        _target_server_problem(
            update_data.get("execution_mode", job.execution_mode), update_data.get("target_server", job.target_server),
        )
    check_retention_floor(
        scope_principal,
        update_data.get("log_retention_days", job.log_retention_days), job.log_retention_days,
        update_data.get("log_retention_max_runs", job.log_retention_max_runs), job.log_retention_max_runs,
    )
    if scope_principal is not None:
        if "customer_id" in update_data:
            _assert_job_scope(scope_principal, update_data["customer_id"])
        if "run_as_credential_id" in update_data or "credential_ids" in update_data:
            _assert_credentials_usable(
                db, scope_principal, job.id, update_data.get("run_as_credential_id"), update_data.get("credential_ids"),
                update_data.get("customer_id", job.customer_id),
            )

    next_succ = update_data.get("on_success_job_ids", job.on_success_job_ids)
    next_fail = update_data.get("on_failure_job_ids", job.on_failure_job_ids)
    _validate_no_dag_cycle(db, job.id, next_succ, next_fail)
    if scope_principal is not None:
        _assert_dag_targets_in_scope(db, scope_principal, job.id, next_succ, next_fail)

    if "name" in update_data and update_data["name"] != job.name:
        existing = db.query(Job).filter(Job.name == update_data["name"]).first()
        if existing:
            raise HTTPException(status_code=409, detail=f"Job name '{update_data['name']}' already exists.")

    if "schedule_type" in update_data or "schedule_value" in update_data:
        merged_type = update_data.get("schedule_type", job.schedule_type)
        merged_value = update_data.get("schedule_value", job.schedule_value)
        if merged_type is not None:
            merged_type = merged_type.lower().strip()
            if merged_type not in {"cron", "interval", "daily", "file_watch", "manual"}:
                raise _field_error("schedule_type", "schedule_type must be one of cron, interval, daily, file_watch, manual.", merged_type)
            update_data["schedule_type"] = merged_type
        sched_err = validate_schedule(merged_type, merged_value)
        if sched_err:
            raise _field_error("schedule_value", sched_err, merged_value)

    # An explicit null for a column that cannot be empty means "leave it as it is", not "clear it".
    for required in _JOB_REQUIRED_COLUMNS:
        if required in update_data and update_data[required] is None:
            del update_data[required]

    if isinstance(update_data.get("state_revert_at"), str):
        # A pause saved for approval carries its auto-resume time as text.
        update_data["state_revert_at"] = (
            datetime.fromisoformat(update_data["state_revert_at"].replace("Z", "+00:00")) if update_data["state_revert_at"] else None
        )
        if update_data["state_revert_at"] is not None and update_data["state_revert_at"].tzinfo is None:
            update_data["state_revert_at"] = update_data["state_revert_at"].replace(tzinfo=timezone.utc)

    for field, value in update_data.items():
        if field in JOB_COLUMNS and field not in ("id", "version"):
            setattr(job, field, value)
    if job.is_enabled:
        job.state_revert_at = None   # an auto-resume time only means something while the job is paused

    if job.is_enabled and job.schedule_type in ("cron", "interval", "daily"):
        job.next_run_at = calculate_job_next_run(db, job)
    else:
        job.next_run_at = None


def commit_job_update(
    db: Session, principal: Principal, job: Job, update_data: dict, *, action: str = "updated", note: Optional[str] = None,
):
    """Applies an edit (or a restore of an earlier version) directly, or turns it into a change request."""
    before_values = job_snapshot(job)
    job_id, job_name, customer_id, base_version = job.id, job.name, job.customer_id, job.version or 1
    expected = update_data.pop("expected_version", None)
    if expected is not None and int(expected) != base_version:
        # Two people had the job open; the second save would silently undo the first.
        raise HTTPException(
            status_code=409,
            detail=f"This job was changed by someone else while you were editing it (you opened version {expected}; "
                   f"it is now version {base_version}). Reload the job and make your change again.",
        )
    apply_job_update(db, job, update_data, principal)
    after_values = job_snapshot(job)
    fields = changed_fields(before_values, after_values)

    if approval_required():
        db.rollback()  # the edit above was only a validation run
        if not fields:
            return _enrich_job_response(db, db.query(Job).filter(Job.id == job_id).first())
        return submit_change_request(
            db, principal, "update", job_id=job_id, job_name=job_name, customer_id=customer_id,
            base_version=base_version, payload={k: after_values.get(k) for k in fields}, note=note,
            base_snapshot=before_values,
        )

    if fields:
        record_revision(db, job, action, before=before_values, author=author_of(principal), note=note)
        supersede_pending(db, job.id)
    log_audit_event(
        db, principal, "JOB_RESTORED" if action == "restored" else "JOB_UPDATED", "job", job.name,
        (f"{note}; " if note else "") + f"Updated job ID {job.id} to version {job.version}; fields sent: {', '.join(update_data.keys())}",
        commit=False, before=before_values, after=after_values,
    )
    db.commit()
    db.refresh(job)
    return _enrich_job_response(db, job)


@router.post("", response_model=JobResponse, status_code=201, responses=PENDING_APPROVAL_RESPONSES)
def create_job(
    job_in: JobCreate,
    request: Request,
    principal: Principal = Depends(require_permission("manage_jobs")),
    db: Session = Depends(get_db),
):
    job_data = job_in.model_dump()
    job = apply_job_create(db, job_data, principal)

    if approval_required():
        db.rollback()  # the insert above was only a validation run
        waiting = db.query(JobChangeRequest).filter(
            JobChangeRequest.kind == "create", JobChangeRequest.status == "pending", JobChangeRequest.job_name == job_data["name"],
        ).first()
        if waiting:
            raise HTTPException(status_code=409, detail=f"A new job named '{job_data['name']}' is already waiting for approval (change request #{waiting.id}).")
        return submit_change_request(
            db, principal, "create", job_id=None, job_name=job_data["name"], customer_id=job_data.get("customer_id"),
            base_version=None, payload=job_data,
        )

    record_revision(db, job, "created", before=None, author=author_of(principal))
    log_audit_event(
        db, principal, "JOB_CREATED", "job", job.name,
        f"Created {job.script_type} job ID {job.id} (schedule={job.schedule_type})",
        commit=False, before={}, after=snapshot_columns(job, _JOB_AUDIT_SKIP),
    )
    db.commit()
    db.refresh(job)
    return _enrich_job_response(db, job)


@router.get("/{job_id}", response_model=JobResponse)
def get_job(
    job_id: int,
    principal: Principal = Depends(require_permission("view")),
    db: Session = Depends(get_db),
):
    job = db.query(Job).filter(Job.id == job_id).first()
    if not job:
        raise HTTPException(status_code=404, detail="Job not found")
    _assert_job_scope(principal, job.customer_id)
    return _enrich_job_response(db, job)


@router.put("/{job_id}", response_model=JobResponse, responses=PENDING_APPROVAL_RESPONSES)
def update_job(
    job_id: int,
    job_in: JobUpdate,
    request: Request,
    principal: Principal = Depends(require_permission("manage_jobs")),
    db: Session = Depends(get_db),
):
    job = db.query(Job).filter(Job.id == job_id).first()
    if not job:
        raise HTTPException(status_code=404, detail="Job not found")
    _assert_job_scope(principal, job.customer_id)

    return commit_job_update(db, principal, job, job_in.model_dump(exclude_unset=True))


def assert_job_deletable(db: Session, job: Job, principal: Optional[Principal]) -> int:
    """
    The checks shared by both ways a job is deleted (directly, and by approving a delete request). Returns the
    number of run logs that will go with the job.

    A job with a run that is queued or running cannot be deleted: deleting it removed that run's record while
    the script kept running, with nothing left to stop it by and nothing saying it had run. Stop the run first.
    A job that has run logs takes them with it, and only someone who may purge run history may do that; the
    alternative was that anyone who could edit jobs could erase a job's output by deleting the job.
    """
    active = db.query(func.count(JobRun.id)).filter(
        JobRun.job_id == job.id, JobRun.status.in_(["queued", "running"])
    ).scalar() or 0
    if active:
        raise HTTPException(
            status_code=409,
            detail=f"Job '{job.name}' has {active} run(s) queued or running. Stop them (or wait for them to finish) "
                   "before deleting the job.",
        )
    run_count = db.query(func.count(JobRun.id)).filter(JobRun.job_id == job.id).scalar() or 0
    if run_count and principal is not None and not principal.has_permission("purge_run_history"):
        raise HTTPException(
            status_code=403,
            detail=f"Job '{job.name}' has {run_count} run log(s), which are deleted with it. Only an account that may "
                   "purge run history (an administrator) can delete or approve the deletion of a job that has run.",
        )
    return run_count


def strip_job_from_chains(db: Session, job_id: int, author: dict, note: str) -> List[str]:
    """
    Removes a job that is being deleted from the on-success / on-failure lists of the jobs that chain into it,
    with a version row for each. Left in place, the id could later belong to a different job, which those jobs
    would then start.
    """
    touched: List[str] = []
    for other in db.query(Job).filter(Job.id != job_id).all():
        succ, fail = other.get_on_success_job_ids_list(), other.get_on_failure_job_ids_list()
        if job_id not in succ and job_id not in fail:
            continue
        before = job_snapshot(other)
        other.on_success_job_ids = json.dumps([i for i in succ if i != job_id]) if [i for i in succ if i != job_id] else None
        other.on_failure_job_ids = json.dumps([i for i in fail if i != job_id]) if [i for i in fail if i != job_id] else None
        record_revision(db, other, "updated", before=before, author=author, note=note)
        # Only the chain lists changed, not the script, so the file pin still holds for the new version.
        from app.models import ScriptFilePin
        pin = db.query(ScriptFilePin).filter(ScriptFilePin.job_id == other.id).first()
        if pin is not None:
            pin.job_version = other.version
        touched.append(other.name)
    return touched


@router.delete("/{job_id}", status_code=204, responses=PENDING_APPROVAL_RESPONSES)
def delete_job(
    job_id: int,
    request: Request,
    principal: Principal = Depends(require_permission("manage_jobs")),
    db: Session = Depends(get_db),
):
    job = db.query(Job).filter(Job.id == job_id).first()
    if not job:
        raise HTTPException(status_code=404, detail="Job not found")
    _assert_job_scope(principal, job.customer_id)

    if approval_required():
        # The requester need not be able to purge history (the approver or the requester must); a running job is refused now.
        assert_job_deletable(db, job, None)
        return submit_change_request(
            db, principal, "delete", job_id=job.id, job_name=job.name, customer_id=job.customer_id,
            base_version=job.version or 1, payload=None, base_snapshot=job_snapshot(job),
        )

    run_count = assert_job_deletable(db, job, principal)
    record_revision(db, job, "deleted", before=job_snapshot(job), author=author_of(principal))
    supersede_pending(db, job.id)
    unchained = strip_job_from_chains(db, job.id, author_of(principal), f"Job '{job.name}' was deleted")
    log_audit_event(
        db, principal, "JOB_DELETED", "job", job.name,
        f"Deleted job ID {job_id} and its {run_count} finished run log(s); the run ledger keeps the record that they ran"
        + (f"; removed from the workflow chains of: {', '.join(unchained)}" if unchained else ""),
        commit=False, before=snapshot_columns(job, _JOB_AUDIT_SKIP), after={},
    )
    db.delete(job)
    db.commit()
    return None


@router.post("/check-syntax")
def check_syntax(
    body: ScriptSyntaxCheckRequest,
    principal: Principal = Depends(require_permission("manage_jobs")),
):
    """Parses an inline script and reports syntax errors. The script is never executed.
    (A plain `def`, so the parser subprocess runs in a worker thread, not on the event loop.)"""
    return check_script_syntax(body.script_type, body.script_content)


_PARAM_VALUE_MAX_CHARS = 4000
_PARAM_MAX_COUNT = 50


def validate_runtime_params(job: Job, runtime_params: Optional[Dict[str, Any]]) -> Dict[str, str]:
    """
    Run-time values are accepted only for the parameters the job declares, and each value is checked against
    its declaration. Anything else used to be accepted and merged over the job's own variables and into the
    process environment, so a person allowed only to run a job could change what it executed.
    """
    supplied = runtime_params or {}
    if not isinstance(supplied, dict):
        raise HTTPException(status_code=400, detail="runtime_params must be an object of name/value pairs.")
    if len(supplied) > _PARAM_MAX_COUNT:
        raise HTTPException(status_code=400, detail=f"Too many run-time values (at most {_PARAM_MAX_COUNT}).")
    declared = {str(d["name"]): d for d in job.get_parameters_schema_list()}
    reserved = [k for k in supplied if is_reserved_runtime_name(k)]
    if reserved:
        raise HTTPException(
            status_code=400,
            detail=f"Run-time value name(s) not allowed: {', '.join(map(str, reserved))}. These names control which "
                   "programs a script loads or belong to the scheduler; set them in the job's own settings instead.",
        )
    unknown = sorted(str(k) for k in supplied if str(k) not in declared)
    if unknown:
        raise HTTPException(
            status_code=400,
            detail=f"This job does not declare the run-time parameter(s): {', '.join(unknown)}. "
                   + (f"It accepts: {', '.join(sorted(declared))}." if declared else "It accepts none."),
        )
    clean: Dict[str, str] = {}
    for name, value in supplied.items():
        spec = declared[str(name)]
        label = spec.get("label") or name
        if isinstance(value, (dict, list)):
            raise HTTPException(status_code=400, detail=f"Run-time parameter '{label}' must be a single value.")
        text_value = "" if value is None else str(value)
        max_len = spec.get("max_length")
        max_len = int(max_len) if isinstance(max_len, int) and 0 < max_len <= _PARAM_VALUE_MAX_CHARS else _PARAM_VALUE_MAX_CHARS
        if len(text_value) > max_len:
            raise HTTPException(status_code=400, detail=f"Run-time parameter '{label}' is longer than {max_len} characters.")
        if "\x00" in text_value:
            raise HTTPException(status_code=400, detail=f"Run-time parameter '{label}' contains a character that is not allowed.")
        kind = str(spec.get("type") or "text").lower()
        options = spec.get("options") if isinstance(spec.get("options"), list) else spec.get("choices")
        if isinstance(options, list) and options and text_value != "":
            allowed = {str(o.get("value")) if isinstance(o, dict) and "value" in o else str(o) for o in options}
            if text_value not in allowed:
                raise HTTPException(status_code=400, detail=f"Run-time parameter '{label}' must be one of: {', '.join(sorted(allowed))}.")
        if kind in ("number", "integer", "int", "float") and text_value != "":
            try:
                float(text_value)
            except ValueError:
                raise HTTPException(status_code=400, detail=f"Run-time parameter '{label}' must be a number.")
        if kind in ("bool", "boolean", "checkbox") and text_value.lower() not in ("", "true", "false", "1", "0", "yes", "no"):
            raise HTTPException(status_code=400, detail=f"Run-time parameter '{label}' must be true or false.")
        pattern = spec.get("pattern")
        if isinstance(pattern, str) and pattern and text_value != "":
            try:
                matched = re.fullmatch(pattern, text_value) is not None
            except re.error:
                matched = True   # a broken pattern in the job definition must not block every run
            if not matched:
                raise HTTPException(status_code=400, detail=f"Run-time parameter '{label}' does not have the form this job requires.")
        clean[str(name)] = text_value
    for name, spec in declared.items():
        if spec.get("required") and spec.get("default") in (None, "") and clean.get(name, "").strip() == "":
            raise HTTPException(
                status_code=400,
                detail=f"Missing required runtime parameter '{name}' ({spec.get('label', name)})."
            )
    return clean


def _may_override_blackout(principal: Principal) -> bool:
    if principal.has_permission("override_blackout"):
        return True
    # Until the role table carries the permission, it belongs to the roles it is meant for.
    known = any("override_blackout" in perms for perms in ROLE_PERMISSIONS.values())
    return (not known) and principal.role in ("admin", "operator")


def blocking_window_for_manual_run(db: Session, job: Job) -> Optional[Dict[str, Any]]:
    """What, if anything, says this job should not run now: a paused Client Folder or an active blackout window."""
    from app.scheduler import utcnow as scheduler_now
    cust = db.query(Customer).filter(Customer.id == job.customer_id).first() if job.customer_id else None
    if cust is not None and cust.is_paused:
        return {
            "code": "folder_paused", "window": cust.name,
            "message": f"Client Folder '{cust.name}' is paused, so its jobs are not meant to run.",
        }
    window = find_matching_maintenance_window(db, job, cust, scheduler_now())
    if window is not None:
        return {
            "code": "blackout_active", "window": window.name,
            "message": f"Blackout window '{window.name}' ({window.behavior}) is active for this job.",
        }
    return None


@router.post("/{job_id}/run")
async def trigger_job(
    job_id: int,
    request: Request,
    trigger_req: Optional[TriggerJobRequest] = Body(default=None),
    principal: Principal = Depends(require_permission("operate")),
    db: Session = Depends(get_db),
):
    job = db.query(Job).filter(Job.id == job_id).first()
    if not job:
        raise HTTPException(status_code=404, detail="Job not found")
    _assert_job_scope(principal, job.customer_id)

    runtime_params = validate_runtime_params(job, trigger_req.runtime_params if trigger_req else None) or None

    # A manual run used to go straight through any blackout window or folder pause, with nothing on the run to
    # say so. It is now refused unless the caller says, with a reason, that it is meant, and may override.
    override_note: Optional[str] = None
    blocked = blocking_window_for_manual_run(db, job)
    if blocked is not None:
        wants_override = bool(trigger_req and trigger_req.override_blackout)
        reason = ((trigger_req.override_reason if trigger_req else None) or "").strip()
        if not wants_override:
            raise HTTPException(status_code=409, detail=dict(
                blocked, message=blocked["message"] + " To run it anyway, confirm the override and give a reason.",
            ))
        if not _may_override_blackout(principal):
            raise HTTPException(status_code=403, detail=dict(
                blocked, message=blocked["message"] + " Your role may not override it (needs 'override_blackout').",
            ))
        if len(reason) < 5:
            raise HTTPException(status_code=400, detail=dict(
                blocked, message="Give a reason of at least 5 characters for running inside the blackout.",
            ))
        override_note = f"{blocked['code']}: {blocked['window']}; reason: {reason}"[:500]

    job_name, job_ident = job.name, job.id
    run_id = await scheduler_engine.enqueue_job(
        job.id,
        trigger_type="manual",
        runtime_params=runtime_params,
        triggered_by=principal.username,
    )
    if run_id is None:
        raise HTTPException(status_code=409, detail=f"Job '{job_name}' could not be queued (it may have been deleted, or the licence does not allow runs).")
    if override_note:
        db.query(JobRun).filter(JobRun.id == run_id).update({"override_note": override_note}, synchronize_session=False)
        log_audit_event(
            db, principal, "BLACKOUT_OVERRIDDEN", "job", job_name,
            f"Manual run #{run_id} started in spite of {override_note}", commit=False,
        )
    values_hash = (
        hashlib.sha256(json.dumps(runtime_params, sort_keys=True).encode("utf-8")).hexdigest() if runtime_params else None
    )
    log_audit_event(
        db, principal, "JOB_TRIGGERED", "job", job_name,
        f"Triggered manual run #{run_id}"
        + (f" with params {sorted(runtime_params)} (sha256 of values {(values_hash or "")[:16]})" if runtime_params else "")
        + (f"; override: {override_note}" if override_note else ""),
        commit=False,
    )
    db.commit()
    return {
        "message": f"Job '{job_name}' (ID {job_ident}) queued for execution",
        "job_id": job_ident,
        "run_id": run_id,
        "override": override_note,
    }


def _last_state_revision(db: Session, job_id: int) -> Optional[JobRevision]:
    return (
        db.query(JobRevision).filter(JobRevision.job_id == job_id).order_by(JobRevision.id.desc()).first()
    )


PAUSE_REQUEST_NOTE = "Pause job"
_PAUSE_FIELDS = {"is_enabled", "state_revert_at"}


def _is_governed_pause(rev: JobRevision) -> bool:
    """True when the job's latest version is a pause made here: directly, or one approved as a change request."""
    if rev.action == "paused":
        return True
    if rev.action == "updated" and rev.approved_by and (rev.note or "").startswith(PAUSE_REQUEST_NOTE):
        try:
            return set(json.loads(rev.changed_fields or "[]")) <= _PAUSE_FIELDS
        except ValueError:
            return False
    return False


@router.post("/{job_id}/toggle", response_model=JobResponse, responses=PENDING_APPROVAL_RESPONSES)
def toggle_job(
    job_id: int,
    request: Request,
    body: Optional[dict] = Body(default=None),
    principal: Principal = Depends(require_permission("operate")),
    db: Session = Depends(get_db),
):
    """
    Pauses or resumes a job. Send {"enabled": true|false} to say which (safe to repeat); with no body it flips.
    Every pause and resume is a version of the job, so the history shows who did it, and a later edit is not
    blamed for it. Pausing is always immediate: an emergency stop must not wait for an approver. With approval
    on, resuming is immediate only when it undoes a pause made here; enabling a job whose approved definition
    is "disabled" changes what was approved, so it becomes a change request like any other edit.
    """
    job = db.query(Job).filter(Job.id == job_id).first()
    if not job:
        raise HTTPException(status_code=404, detail="Job not found")
    _assert_job_scope(principal, job.customer_id)

    wanted = (body or {}).get("enabled")
    if wanted is not None and not isinstance(wanted, bool):
        raise HTTPException(status_code=400, detail="'enabled' must be true or false.")
    target = (not job.is_enabled) if wanted is None else wanted
    reason = str((body or {}).get("reason") or "").strip()[:300] or None
    revert_at = parse_revert_at(body)
    if revert_at is not None and target:
        raise HTTPException(status_code=400, detail="An auto-resume time only applies when pausing.")
    if target == bool(job.is_enabled):
        return _enrich_job_response(db, job)   # already in the wanted state: repeating the call changes nothing

    if not target and hold_needs_approval(revert_at):
        # Same rule as queues and blackout windows: with approval on, a pause that has no auto-resume time (or
        # one beyond PAUSE_UNAPPROVED_MAX_HOURS) is a change request for a second person. Resuming never is.
        return commit_job_update(
            db, principal, job,
            {"is_enabled": False, "state_revert_at": revert_at.isoformat() if revert_at else None},
            note=PAUSE_REQUEST_NOTE + (f": {reason}" if reason else ""),
        )

    if target and approval_required():
        last = _last_state_revision(db, job.id)
        if last is None or not _is_governed_pause(last):
            if not principal.has_permission("manage_jobs"):
                raise HTTPException(
                    status_code=403,
                    detail="This job was approved as disabled. Enabling it changes its approved definition and "
                           "needs someone who may edit jobs to request it, and a second person to approve.",
                )
            return commit_job_update(db, principal, job, {"is_enabled": True}, note=reason or "Enable job")

    before = job_snapshot(job)
    job.is_enabled = target
    job.state_revert_at = None if target else revert_at
    if job.is_enabled and job.schedule_type in ("cron", "interval", "daily"):
        job.next_run_at = calculate_job_next_run(db, job)
    else:
        job.next_run_at = None
    record_revision(
        db, job, "resumed" if target else "paused", before=before, author=author_of(principal), note=reason,
    )
    supersede_pending(db, job.id)
    log_audit_event(
        db, principal, "JOB_RESUMED" if target else "JOB_PAUSED", "job", job.name,
        f"Job state set to {'Active' if target else 'Paused'} (version {job.version})" + (f"; reason: {reason}" if reason else "")
        + (f"; resumes automatically at {revert_at.isoformat(timespec='minutes')}" if revert_at and not target else ""),
        commit=False, before={"is_enabled": not target}, after={"is_enabled": target},
    )
    db.commit()
    db.refresh(job)
    return _enrich_job_response(db, job)


def _require_active_scheduler() -> None:
    """These scans act on schedules; on an instance that is only standing by they would act as if it were the scheduler."""
    role = getattr(scheduler_engine, "role", "active")
    if role == "standby":
        raise HTTPException(status_code=409, detail="This instance is on standby; the active scheduler runs these checks.")


def _refuse_if_standby(summary) -> None:
    if isinstance(summary, dict) and summary.get("standby"):
        raise HTTPException(status_code=409, detail="This instance is on standby; the active scheduler runs these checks.")


def _target_server_problem(execution_mode, target_server) -> None:
    """Refuses a target server the executor would not accept (for example one that would be read as an option)."""
    try:
        from app.executor import target_server_problem
    except ImportError:
        return
    if target_server and "{{" in str(target_server):
        return   # filled in from a variable at run time, and checked then
    problem = target_server_problem(execution_mode, target_server)
    if problem:
        raise HTTPException(status_code=400, detail=problem)


def cancel_audit_action(outcome: dict) -> str:
    """A stop that was only asked for (the job runs elsewhere, or the stop is not confirmed) is recorded as that."""
    if outcome.get("status") == "stop_requested" or outcome.get("stop_confirmed") is False:
        return "JOB_RUN_STOP_REQUESTED"
    return "JOB_RUN_CANCELLED"


def _audit_scan(principal: Principal, action: str, summary: dict) -> None:
    from app.database import get_db_context
    with get_db_context() as adb:
        log_audit_event(adb, principal, action, "scheduler", None, json.dumps(summary, default=str), commit=False)


@router.post("/check-misfires")
async def trigger_misfire_recovery_scan(
    principal: Principal = Depends(require_permission("operate")),
):
    """Triggers an immediate scan for missed/overdue jobs caused by server downtime."""
    _require_active_scheduler()
    summary = await scheduler_engine.check_and_recover_missed_jobs()
    _refuse_if_standby(summary)
    _audit_scan(principal, "MISFIRE_SCAN_RUN", summary)
    return {"status": "ok", **summary}


@router.post("/check-slas")
async def trigger_sla_watchdog_scan(
    principal: Principal = Depends(require_permission("operate")),
):
    """Evaluates Long-Running Duration and Daily Completion Deadline SLA watchdogs immediately."""
    _require_active_scheduler()
    summary = await scheduler_engine.check_sla_watchdogs_now()
    _refuse_if_standby(summary)
    _audit_scan(principal, "SLA_SCAN_RUN", summary)
    return {"status": "ok", **summary}


@router.post("/{job_id}/cancel")
async def cancel_job_active_runs(
    job_id: int,
    request: Request,
    principal: Principal = Depends(require_permission("operate")),
    db: Session = Depends(get_db),
):
    """Stops/cancels any currently running or queued execution of this job."""
    job = db.query(Job).filter(Job.id == job_id).first()
    if not job:
        raise HTTPException(status_code=404, detail="Job not found")
    _assert_job_scope(principal, job.customer_id)

    active_runs = db.query(JobRun).filter(
        JobRun.job_id == job_id,
        JobRun.status.in_(["running", "queued"]),
    ).order_by(JobRun.id.desc()).all()

    if not active_runs:
        raise HTTPException(status_code=400, detail=f"Job '{job.name}' has no active running or queued execution.")

    outcomes = []
    for r in active_runs:
        out = await scheduler_engine.cancel_run(r.id, actor=principal.username)
        outcomes.append(out)
        log_audit_event(
            db, principal, cancel_audit_action(out), "job_run", f"{job.name} (#{r.id})",
            out.get("detail"), commit=False,
        )
    db.commit()
    return {"status": "ok", "cancelled_runs": outcomes}


@router.post("/{job_id}/test-alert-email")
async def trigger_test_alert_email(
    job_id: int,
    principal: Principal = Depends(require_permission("operate")),
    db: Session = Depends(get_db),
):
    """Verifies Job -> Client fallback email resolution and sends a test alert email if SMTP is configured."""
    job = db.query(Job).filter(Job.id == job_id).first()
    if not job:
        raise HTTPException(status_code=404, detail="Job not found")
    _assert_job_scope(principal, job.customer_id)
    outcome = await send_test_alert_email_for_job(job_id)
    return outcome


@router.post("/{job_id}/test-alert-sms")
async def trigger_test_alert_sms(
    job_id: int,
    principal: Principal = Depends(require_permission("operate")),
    db: Session = Depends(get_db),
):
    """Verifies Job -> Client fallback SMS resolution and sends a test text message if SMS gateway is configured."""
    job = db.query(Job).filter(Job.id == job_id).first()
    if not job:
        raise HTTPException(status_code=404, detail="Job not found")
    _assert_job_scope(principal, job.customer_id)
    outcome = await send_test_alert_sms_for_job(job_id)
    return outcome
