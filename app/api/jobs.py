import json
from typing import Dict, List, Optional, Set
from fastapi import APIRouter, Body, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from sqlalchemy import func
from sqlalchemy.orm import Session, defer

from app.database import get_db
from app.config import settings
from app.job_versions import JOB_COLUMNS, author_of, changed_fields, job_snapshot, record_revision, supersede_pending
from app.models import Job, JobRun, Customer, BatchQueue, JobChangeRequest
from app.notifications import (
    resolve_alert_recipients, resolve_sms_recipients,
    send_test_alert_email_for_job, send_test_alert_sms_for_job
)
from app.schemas import JobCreate, JobUpdate, JobResponse, JobRunResponse, ScriptSyntaxCheckRequest, TriggerJobRequest, validate_schedule
from app.script_check import check_script_syntax
from app.scheduler import scheduler_engine, calculate_job_next_run, resolve_job_log_retention
from app.audit import snapshot_columns
from app.security import Principal, require_permission, log_audit_event

# Bookkeeping columns the scheduler changes on its own; not part of a job's definition.
_JOB_AUDIT_SKIP = ("id", "created_at", "updated_at", "next_run_at", "last_run_at", "last_status", "version")

_JOB_REQUIRED_COLUMNS = tuple(c.name for c in Job.__table__.columns if not c.nullable and c.name != "id")

router = APIRouter(prefix="/api/jobs", tags=["Jobs"])


def _assert_job_scope(principal: Principal, customer_id: Optional[int]) -> None:
    if not principal.can_access_customer(customer_id):
        raise HTTPException(
            status_code=403,
            detail="Access denied: job belongs to a Client Folder outside your assigned RBAC scope.",
        )


def _assert_credentials_usable(db, principal: Principal, job_id: Optional[int], run_as_id, cred_ids_raw) -> None:
    """Client-scoped users may only pick credentials already in use by their clients (they cannot see the rest)."""
    if not principal.is_customer_scoped:
        return
    from app.api.credentials import usable_credential_ids
    usable = usable_credential_ids(db, principal) or set()
    wanted = set()
    if run_as_id:
        wanted.add(run_as_id)
    if cred_ids_raw:
        wanted.update(cred_ids_raw if isinstance(cred_ids_raw, list) else _parse_id_list(cred_ids_raw))
    if job_id is not None:  # unchanged values on an existing job are fine
        existing = db.query(Job).filter(Job.id == job_id).first()
        if existing:
            wanted -= ({existing.run_as_credential_id} | set(existing.get_credential_ids_list()))
    if wanted - usable:
        raise HTTPException(status_code=403, detail="Access denied: a selected credential is not available to your Client Folders. Ask an administrator.")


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
        self.jobs_map: Dict[int, Job] = {j.id: j for j in db.query(Job).all()}
        self.customers: Dict[int, Customer] = {c.id: c for c in db.query(Customer).all()}
        self.queues: Dict[int, BatchQueue] = {q.id: q for q in db.query(BatchQueue).all()}
        self.upstream = _upstream_names_map(self.jobs_map)
        self.latest_runs = _latest_runs_by_job(db, [j.id for j in jobs])


def _enrich_job_response(db: Session, job: Job, ctx: Optional[_ListContext] = None) -> JobResponse:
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
):
    query = db.query(Job)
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

    jobs = query.order_by(Job.id.asc()).all()
    ctx = _ListContext(db, jobs)
    return [_enrich_job_response(db, job, ctx) for job in jobs]


def approval_required() -> bool:
    return bool(settings.JOB_CHANGE_APPROVAL_REQUIRED)


def apply_job_create(db: Session, job_data: dict, scope_principal: Optional[Principal]) -> Job:
    """
    Validates and adds a new job to the session (no commit). scope_principal is the person whose Client Folder
    scope limits the change; None when an already-checked change request is being applied on approval.
    """
    existing = db.query(Job).filter(Job.name == job_data.get("name")).first()
    if existing:
        raise HTTPException(status_code=400, detail=f"A job with name '{job_data.get('name')}' already exists.")

    if job_data.get("customer_id") is None:
        generic_cust = db.query(Customer).filter(Customer.code == "GENERIC").first()
        if generic_cust:
            job_data["customer_id"] = generic_cust.id

    if scope_principal is not None:
        _assert_job_scope(scope_principal, job_data.get("customer_id"))
        _assert_credentials_usable(db, scope_principal, None, job_data.get("run_as_credential_id"), job_data.get("credential_ids"))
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
    if scope_principal is not None:
        if "customer_id" in update_data:
            _assert_job_scope(scope_principal, update_data["customer_id"])
        if "run_as_credential_id" in update_data or "credential_ids" in update_data:
            _assert_credentials_usable(db, scope_principal, job.id, update_data.get("run_as_credential_id"), update_data.get("credential_ids"))

    next_succ = update_data.get("on_success_job_ids", job.on_success_job_ids)
    next_fail = update_data.get("on_failure_job_ids", job.on_failure_job_ids)
    _validate_no_dag_cycle(db, job.id, next_succ, next_fail)
    if scope_principal is not None:
        _assert_dag_targets_in_scope(db, scope_principal, job.id, next_succ, next_fail)

    if "name" in update_data and update_data["name"] != job.name:
        existing = db.query(Job).filter(Job.name == update_data["name"]).first()
        if existing:
            raise HTTPException(status_code=400, detail=f"Job name '{update_data['name']}' already exists.")

    if "schedule_type" in update_data or "schedule_value" in update_data:
        merged_type = update_data.get("schedule_type", job.schedule_type)
        merged_value = update_data.get("schedule_value", job.schedule_value)
        if merged_type is not None:
            merged_type = merged_type.lower().strip()
            if merged_type not in {"cron", "interval", "daily", "file_watch", "manual"}:
                raise HTTPException(status_code=422, detail="schedule_type must be one of cron, interval, daily, file_watch, manual.")
            update_data["schedule_type"] = merged_type
        sched_err = validate_schedule(merged_type, merged_value)
        if sched_err:
            raise HTTPException(status_code=422, detail=sched_err)

    # An explicit null for a column that cannot be empty means "leave it as it is", not "clear it".
    for required in _JOB_REQUIRED_COLUMNS:
        if required in update_data and update_data[required] is None:
            del update_data[required]

    for field, value in update_data.items():
        if field in JOB_COLUMNS and field not in ("id", "version"):
            setattr(job, field, value)

    if job.is_enabled and job.schedule_type in ("cron", "interval", "daily"):
        job.next_run_at = calculate_job_next_run(db, job)
    else:
        job.next_run_at = None


def submit_change_request(
    db: Session, principal: Principal, kind: str, *, job_id: Optional[int], job_name: Optional[str],
    customer_id: Optional[int], base_version: Optional[int], payload: Optional[dict], note: Optional[str] = None,
) -> JSONResponse:
    """Saves a job change for a second person to approve, instead of applying it."""
    who = author_of(principal)
    req = JobChangeRequest(
        kind=kind, job_id=job_id, job_name=job_name, customer_id=customer_id, base_version=base_version,
        payload=json.dumps(payload, ensure_ascii=False, default=str) if payload is not None else None,
        status="pending", requested_by=who["username"][:120], requested_by_id=who["id"],
        requested_auth_method=who["auth_method"], note=note,
    )
    db.add(req)
    db.flush()
    log_audit_event(
        db, principal, "JOB_CHANGE_REQUESTED", "job", job_name,
        f"Change request #{req.id} ({kind}) submitted for approval"
        + (f"; fields: {', '.join(sorted(payload))}" if kind == "update" and payload else ""),
        commit=False,
    )
    db.commit()
    return JSONResponse(status_code=202, content={
        "pending_approval": True,
        "change_request_id": req.id,
        "kind": kind,
        "job_id": job_id,
        "job_name": job_name,
        "message": "Saved as a change request. It takes effect when a different person with approval rights approves it.",
    })


def commit_job_update(
    db: Session, principal: Principal, job: Job, update_data: dict, *, action: str = "updated", note: Optional[str] = None,
):
    """Applies an edit (or a restore of an earlier version) directly, or turns it into a change request."""
    before_values = job_snapshot(job)
    job_id, job_name, customer_id, base_version = job.id, job.name, job.customer_id, job.version or 1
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


@router.post("", response_model=JobResponse, status_code=201)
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
            raise HTTPException(status_code=400, detail=f"A new job named '{job_data['name']}' is already waiting for approval (change request #{waiting.id}).")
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


@router.put("/{job_id}", response_model=JobResponse)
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


@router.delete("/{job_id}", status_code=204)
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
        return submit_change_request(
            db, principal, "delete", job_id=job.id, job_name=job.name, customer_id=job.customer_id,
            base_version=job.version or 1, payload=None,
        )

    run_count = db.query(func.count(JobRun.id)).filter(JobRun.job_id == job_id).scalar() or 0
    record_revision(db, job, "deleted", before=job_snapshot(job), author=author_of(principal))
    supersede_pending(db, job.id)
    log_audit_event(
        db, principal, "JOB_DELETED", "job", job.name,
        f"Deleted job ID {job_id} and its {run_count} run log(s); the run ledger keeps the record that they ran",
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

    runtime_params = trigger_req.runtime_params if trigger_req else None

    # Validate any required runtime prompt parameters if none provided and no default exists
    for p_def in job.get_parameters_schema_list():
        if p_def.get("required") and p_def.get("default") in (None, ""):
            p_name = p_def["name"]
            if not runtime_params or p_name not in runtime_params or str(runtime_params[p_name]).strip() == "":
                raise HTTPException(
                    status_code=400,
                    detail=f"Missing required runtime parameter '{p_name}' ({p_def.get('label', p_name)})."
                )

    run_id = await scheduler_engine.enqueue_job(
        job.id,
        trigger_type="manual",
        runtime_params=runtime_params,
        triggered_by=principal.username,
    )
    log_audit_event(
        db, principal, "JOB_TRIGGERED", "job", job.name,
        f"Triggered manual run #{run_id}" + (f" with params {list(runtime_params.keys())}" if runtime_params else ""),
        request.client.host if request.client else None
    )
    return {
        "message": f"Job '{job.name}' (ID {job.id}) queued for execution",
        "job_id": job.id,
        "run_id": run_id,
    }


@router.post("/{job_id}/toggle", response_model=JobResponse)
def toggle_job(
    job_id: int,
    request: Request,
    principal: Principal = Depends(require_permission("operate")),
    db: Session = Depends(get_db),
):
    job = db.query(Job).filter(Job.id == job_id).first()
    if not job:
        raise HTTPException(status_code=404, detail="Job not found")
    _assert_job_scope(principal, job.customer_id)

    job.is_enabled = not job.is_enabled
    if job.is_enabled and job.schedule_type in ("cron", "interval", "daily"):
        job.next_run_at = calculate_job_next_run(db, job)
    else:
        job.next_run_at = None

    db.commit()
    db.refresh(job)

    action_label = "JOB_RESUMED" if job.is_enabled else "JOB_PAUSED"
    log_audit_event(
        db, principal, action_label, "job", job.name,
        f"Job state set to {'Active' if job.is_enabled else 'Paused'}",
        request.client.host if request.client else None
    )
    return _enrich_job_response(db, job)


@router.post("/check-misfires")
async def trigger_misfire_recovery_scan(
    principal: Principal = Depends(require_permission("operate")),
):
    """Triggers an immediate scan for missed/overdue jobs caused by server downtime."""
    summary = await scheduler_engine.check_and_recover_missed_jobs()
    return {"status": "ok", **summary}


@router.post("/check-slas")
async def trigger_sla_watchdog_scan(
    principal: Principal = Depends(require_permission("operate")),
):
    """Evaluates Long-Running Duration and Daily Completion Deadline SLA watchdogs immediately."""
    summary = await scheduler_engine.check_sla_watchdogs_now()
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
            db, principal, "JOB_RUN_CANCELLED", "job_run", f"{job.name} (#{r.id})",
            out.get("detail"),
            request.client.host if request.client else None,
        )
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
