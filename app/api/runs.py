import asyncio
import json
from datetime import datetime, timezone
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from fastapi.responses import StreamingResponse
from sqlalchemy import and_, exists, func, or_
from sqlalchemy.orm import Session, aliased, defer

from app.database import get_db, get_db_context
from app.executor import get_live_run_session, get_live_run_snapshot
from app.config import settings
from app import audit
from app.models import Customer, Job, JobRun, RunLedger
from app.scheduler import prune_job_runs, scheduler_engine
from app.schemas import JobRunResponse, RunLedgerResponse
from app.api.jobs import cancel_audit_action, run_summary_response
from app.security import Principal, log_audit_event, require_permission

router = APIRouter(prefix="/api/runs", tags=["Execution Runs"])


def _assert_run_scope(db: Session, principal: Principal, run: JobRun) -> None:
    if not principal.is_customer_scoped:
        return
    job = db.query(Job).filter(Job.id == run.job_id).first()
    if not job or not principal.can_access_customer(job.customer_id):
        raise HTTPException(status_code=403, detail="Access denied: run belongs to a Client Folder outside your RBAC scope.")


def rederive_principal(db: Session, principal: Principal) -> Optional[Principal]:
    """
    The same account as it is NOW: role and Client Folder scope read again from the user or API key record, for
    a stream that has been open for a while. None when the account or key is gone, disabled, or may no longer
    hold that role. Principals that carry no record (development mode) are returned unchanged.
    """
    from app.models import ApiKey, User
    from app.security import ROLE_PERMISSIONS, _parse_scope_set
    from dataclasses import replace
    if principal.auth_method == "bearer" and principal.id is not None:
        user = db.query(User).filter(User.id == principal.id, User.is_active == True).first()  # noqa: E712
        if user is None or user.role not in ROLE_PERMISSIONS:
            return None
        return replace(principal, role=user.role, allowed_customer_ids=_parse_scope_set(user.allowed_customer_ids))
    if principal.auth_method == "api_key":
        key = db.query(ApiKey).filter(ApiKey.id == principal.api_key_id, ApiKey.is_active == True).first()  # noqa: E712
        if key is None or key.role not in ROLE_PERMISSIONS:
            return None
        if key.role == "admin" and not settings.API_KEY_ALLOW_ADMIN_ROLE:
            return None
        return replace(principal, role=key.role, allowed_customer_ids=_parse_scope_set(key.allowed_customer_ids))
    return principal


def stream_view_still_allowed(db: Session, principal: Principal, run: JobRun) -> bool:
    """For an open live-output stream: does the account, as it is now, still hold 'view' and still reach this run's Client Folder?"""
    fresh = rederive_principal(db, principal)
    if fresh is None or not fresh.has_permission("view"):
        return False
    try:
        _assert_run_scope(db, fresh, run)
    except HTTPException:
        return False
    return True


_RUN_STATUSES = ("queued", "running", "success", "failed", "timeout", "cancelled", "missed", "skipped")


@router.get("", response_model=List[JobRunResponse])
def list_runs(
    job_id: Optional[int] = None,
    status: Optional[str] = None,
    limit: int = Query(50, ge=1, le=500),
    include_output: bool = Query(
        False,
        description="Include each run's stdout/stderr. Off by default: output can be megabytes per run; "
                    "fetch GET /api/runs/{id} for one run's output.",
    ),
    principal: Principal = Depends(require_permission("view")),
    db: Session = Depends(get_db),
    response: Response = None,
    offset: int = Query(0, ge=0, description="Rows to skip, for paging back through run history"),
):
    offset = offset if isinstance(offset, int) else 0
    query = db.query(JobRun)
    if not include_output:
        query = query.options(defer(JobRun.stdout), defer(JobRun.stderr))
    if principal.is_customer_scoped:
        query = query.join(Job, Job.id == JobRun.job_id).filter(
            Job.customer_id.in_(principal.allowed_customer_ids or set())
        )
    if job_id is not None:
        query = query.filter(JobRun.job_id == job_id)
    if status:
        if status.lower() not in _RUN_STATUSES:
            raise HTTPException(status_code=400, detail=f"status must be one of: {', '.join(_RUN_STATUSES)}.")
        query = query.filter(JobRun.status == status.lower())

    if response is not None:
        response.headers["X-Total-Count"] = str(query.with_entities(func.count(JobRun.id)).scalar() or 0)
    runs = query.order_by(JobRun.id.desc()).offset(offset).limit(limit).all()
    if include_output:
        return [JobRunResponse.model_validate(r) for r in runs]
    return [run_summary_response(r) for r in runs]


@router.post("/prune")
def prune_runs_by_retention(
    request: Request,
    job_id: Optional[int] = Query(None, description="Optional job_id to prune; omit to enforce retention across all jobs"),
    principal: Principal = Depends(require_permission("purge_run_history")),
    db: Session = Depends(get_db),
):
    """
    Enforces Job -> Client -> System log retention policies (max days & max iterations) immediately.
    It deletes run output, so it needs the same permission as clearing history: with only 'operate' it was a
    way round that control (lower a folder's retention, then prune).
    """
    if principal.is_customer_scoped and job_id is None:
        raise HTTPException(status_code=403, detail="Client-scoped accounts must specify a permitted job_id to prune.")
    if job_id is not None:
        job = db.query(Job).filter(Job.id == job_id).first()
        if job and not principal.can_access_customer(job.customer_id):
            raise HTTPException(status_code=403, detail="Access denied for this Client Folder.")

    # A run's log is only removed once its permanent ledger row exists.
    audit.catch_up_run_ledger()
    summary = prune_job_runs(db, job_id=job_id)
    log_audit_event(
        db,
        principal,
        "LOGS_PRUNED_RETENTION",
        "job_runs",
        f"job:{job_id}" if job_id else "all_jobs",
        f"Pruned {summary['deleted_total']} finished log(s) ({summary['deleted_by_count']} excess iterations, {summary['deleted_by_age']} expired age)",
        commit=False,
    )
    db.commit()
    return {"status": "ok", **summary}


@router.delete("/clear", status_code=204)
def clear_completed_runs(
    principal: Principal = Depends(require_permission("purge_run_history")),
    db: Session = Depends(get_db),
):
    """
    Deletes the stored logs of every finished run. Administrators only, and audited with the number of rows:
    the person who can run a job must not be able to remove the record of it unnoticed. The run ledger keeps
    its row for each run, so the fact that a run happened survives this.
    """
    # First make sure every finished run has its ledger row, then delete only runs that do: the statement
    # "ledger rows were kept" used to be asserted without being checked.
    try:
        audit.catch_up_run_ledger()
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"The run ledger could not be brought up to date, so no history was cleared: {exc}")
    deleted = 0
    finished = [JobRun.status.notin_(["running", "queued"]), JobRun.ledger_id.isnot(None)]
    if principal.is_customer_scoped:
        scope = f"client folders {sorted(principal.allowed_customer_ids or set())}"
        permitted_job_ids = [
            r[0] for r in db.query(Job.id).filter(Job.customer_id.in_(principal.allowed_customer_ids or set())).all()
        ]
        if permitted_job_ids:
            deleted = db.query(JobRun).filter(JobRun.job_id.in_(permitted_job_ids), *finished).delete(synchronize_session=False)
    else:
        scope = "all client folders"
        deleted = db.query(JobRun).filter(*finished).delete(synchronize_session=False)
    left = audit.count_runs_without_ledger(db)
    log_audit_event(
        db, principal, "RUN_HISTORY_CLEARED", "job_runs", scope,
        f"Deleted the logs of {deleted} finished run(s) ({scope}). Each has a row in the run ledger."
        + (f" {left} finished run(s) without a ledger row were left in place." if left else ""),
        commit=False,
    )
    db.commit()
    return None


# The ledger's own id comes first: run_id is the run's id at the time and can repeat (SQLite hands the id of a
# deleted run to a new one), so it cannot serve as the key of a row.
LEDGER_CSV_COLUMNS = [
    "id", "run_id", "phase", "job_id", "job_name", "customer_id", "customer_name", "trigger_type", "triggered_by",
    "triggered_file", "status", "exit_code", "queued_at", "started_at", "finished_at", "duration_seconds",
    "executed_on_server", "executed_as_user", "retry_attempt", "parent_run_id", "definition_sha256",
    "job_version", "script_sha256", "override_note", "error_message", "recorded_at", "run_key",
    "chain_index", "prev_hash", "row_hash", "chain_keyed",
]


def _ledger_conditions(
    principal: Principal, job_id: Optional[int], job_name: Optional[str], status: Optional[str],
    from_ts: Optional[datetime], to_ts: Optional[datetime],
) -> list:
    conditions = []
    if principal.is_customer_scoped:
        # The folder id on a ledger row is the id at the time. A deleted folder's id can be given to a new
        # folder, so a restricted person only sees rows recorded since the folder they have access to was
        # created; otherwise the previous client's run history would show up under the new folder.
        conditions.append(RunLedger.customer_id.in_(principal.allowed_customer_ids or set()))
        conditions.append(exists().where(
            Customer.id == RunLedger.customer_id, Customer.created_at <= RunLedger.recorded_at
        ))
    if job_id is not None:
        conditions.append(RunLedger.job_id == job_id)
    if job_name:
        conditions.append(RunLedger.job_name == job_name.strip())
    if status:
        conditions.append(RunLedger.status == status.lower())
    # Aware values are converted to UTC and values without a zone are taken as UTC, the same on every database.
    if from_ts is not None:
        conditions.append(func.coalesce(RunLedger.finished_at, RunLedger.recorded_at) >= audit.filter_time(from_ts))
    if to_ts is not None:
        conditions.append(func.coalesce(RunLedger.finished_at, RunLedger.recorded_at) <= audit.filter_time(to_ts))
    return conditions


@router.get("/ledger")
def list_run_ledger(
    job_id: Optional[int] = None,
    job_name: Optional[str] = Query(None, description="Exact job name (also finds jobs that were deleted)"),
    status: Optional[str] = None,
    from_ts: Optional[datetime] = Query(None, alias="from", description="Earliest finish time (ISO 8601; no zone = UTC)"),
    to_ts: Optional[datetime] = Query(None, alias="to", description="Latest finish time (ISO 8601; no zone = UTC)"),
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    all_rows: bool = Query(False, description="Also list the 'started' row of runs that have a final row"),
    export: Optional[str] = Query(None, alias="format", description="'csv' or 'jsonl' downloads every matching row, with a manifest"),
    principal: Principal = Depends(require_permission("view")),
    db: Session = Depends(get_db),
):
    """
    The permanent record of every run: who or what started it, when, on which server, as which account, and
    how it ended. Unlike run logs it is not removed by log retention, by clearing history or by deleting the
    job. Rows are written once and chained like the audit trail. Kept for RUN_LEDGER_RETENTION_DAYS.
    """
    conditions = _ledger_conditions(principal, job_id, job_name, status, from_ts, to_ts)

    if export is not None:
        fmt = export.lower()
        if fmt not in ("csv", "jsonl"):
            raise HTTPException(status_code=400, detail="format must be 'csv' or 'jsonl'.")
        filters = {
            "job_id": job_id, "job_name": job_name, "status": status,
            "from": audit.to_utc_naive(from_ts), "to": audit.to_utc_naive(to_ts),
            "folder_scope": sorted(principal.allowed_customer_ids or ()) if principal.is_customer_scoped else "all",
        }
        log_audit_event(
            db, principal, "RUN_LEDGER_EXPORTED", "run_ledger", None,
            json.dumps({"format": fmt, "filters": filters}, default=str),
        )
        db.close()   # nothing below needs the request's session; the export reads on sessions of its own
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        return StreamingResponse(
            audit.export_stream(
                model=RunLedger, columns=LEDGER_CSV_COLUMNS, conditions=conditions, fmt=fmt,
                manifest={"export": "run_ledger", "generated_by": principal.username, "filters": filters},
                on_finish=audit.record_export_finished("RUN_LEDGER_EXPORT", "run_ledger", principal, filters, fmt),
            ),
            media_type="text/csv" if fmt == "csv" else "application/x-ndjson",
            headers={"Content-Disposition": f'attachment; filename="nexus_run_ledger_{stamp}.{fmt}"'},
        )

    query = db.query(RunLedger).filter(*conditions)
    if not all_rows:
        # One line per run: its final row, or its 'started' row while it has no final row (still running, or
        # an end that was never recorded).
        later = aliased(RunLedger)
        has_final = exists().where(later.run_key == RunLedger.run_key, later.phase == "final")
        query = query.filter(or_(
            RunLedger.phase.is_(None), RunLedger.phase == "final", and_(RunLedger.phase == "started", ~has_final),
        ))
    total = query.with_entities(func.count(RunLedger.id)).scalar() or 0
    rows = query.order_by(RunLedger.id.desc()).offset(offset).limit(limit).all()
    return {
        "total": total,
        "retention_days": audit.effective_ledger_retention_days(settings.RUN_LEDGER_RETENTION_DAYS),
        "items": [RunLedgerResponse.model_validate(r) for r in rows],
    }


@router.get("/{run_id}", response_model=JobRunResponse)
def get_run(
    run_id: int,
    principal: Principal = Depends(require_permission("view")),
    db: Session = Depends(get_db),
):
    run = db.query(JobRun).filter(JobRun.id == run_id).first()
    if not run:
        raise HTTPException(status_code=404, detail="Execution run record not found")
    _assert_run_scope(db, principal, run)

    resp = JobRunResponse.model_validate(run)
    # Overlay live streaming memory buffer if currently running so stdout/stderr is always up-to-the-millisecond!
    live = get_live_run_snapshot(run_id)
    if live and live.get("is_live"):
        resp.stdout = live["stdout"]
        resp.stderr = live["stderr"]
        resp.duration_seconds = live["elapsed_seconds"]
    return resp


def stored_run_payload(run_id: int) -> Optional[dict]:
    """A run that is not in memory (finished, or on another instance), as the stream sends it. Blocking: call it with asyncio.to_thread."""
    tail = settings.LIVE_OUTPUT_TAIL_CHARS
    with get_db_context() as sdb:
        r = sdb.query(JobRun).filter(JobRun.id == run_id).first()
        if not r:
            return None
        return {
            "run_id": r.id, "job_id": r.job_id, "status": r.status, "is_live": r.status in ("running", "queued"),
            "elapsed_seconds": r.duration_seconds, "exit_code": r.exit_code,
            "stdout": (r.stdout or "")[-tail:], "stderr": (r.stderr or "")[-tail:],
        }


@router.get("/{run_id}/live")
def get_live_run_console(
    run_id: int,
    principal: Principal = Depends(require_permission("view")),
    db: Session = Depends(get_db),
):
    """
    Returns live streaming stdout/stderr output for an active run (works seamlessly behind IIS ARR
    or any HTTP reverse proxy even when WebSockets are disabled).
    """
    run = db.query(JobRun).filter(JobRun.id == run_id).first()
    if not run:
        raise HTTPException(status_code=404, detail="Execution run record not found")
    _assert_run_scope(db, principal, run)

    live = get_live_run_snapshot(run_id, tail_chars=settings.LIVE_OUTPUT_TAIL_CHARS)
    if live and (live.get("is_live") or run.status == "running"):
        return {
            "run_id": run.id,
            "job_id": run.job_id,
            "status": live["status"] if not live["is_live"] else run.status,
            "is_live": live["is_live"],
            "pid": live["pid"],
            "seq": live["seq"],
            "elapsed_seconds": live["elapsed_seconds"],
            "exit_code": live["exit_code"] if live["exit_code"] is not None else run.exit_code,
            "stdout": live["stdout"],
            "stderr": live["stderr"],
            "error_message": run.error_message,
            "executed_on_server": run.executed_on_server or "localhost",
            "executed_as_user": run.executed_as_user,
        }

    return {
        "run_id": run.id,
        "job_id": run.job_id,
        "status": run.status,
        "is_live": run.status in ("running", "queued"),
        "pid": None,
        "seq": -1,
        "elapsed_seconds": run.duration_seconds,
        "exit_code": run.exit_code,
        "stdout": run.stdout or "",
        "stderr": run.stderr or "",
        "error_message": run.error_message,
        "executed_on_server": run.executed_on_server or "localhost",
        "executed_as_user": run.executed_as_user,
    }


@router.get("/{run_id}/stream")
async def stream_live_run_sse(
    run_id: int,
    principal: Principal = Depends(require_permission("view")),
    db: Session = Depends(get_db),
):
    """Server-Sent Events (SSE) live console tail stream for Run #run_id."""
    run = db.query(JobRun).filter(JobRun.id == run_id).first()
    if not run:
        raise HTTPException(status_code=404, detail="Execution run record not found")
    _assert_run_scope(db, principal, run)
    # The stream can stay open for as long as the job runs. Give the request's database connection back now:
    # held for the life of the stream, a handful of open consoles used up the pool the scheduler shares.
    db.close()

    def _still_allowed() -> bool:
        """Is the account still signed in, and still allowed to see this run? Checked on a short session of its own."""
        try:
            from app.security import recheck_principal
        except ImportError:
            return True
        with get_db_context() as cdb:
            if not recheck_principal(cdb, principal):
                return False
            current = cdb.query(JobRun).filter(JobRun.id == run_id).first()
            if current is None:
                return False
            # 'view' and the folder scope are derived again from the account's record, not from the copy taken
            # when the stream opened: a role or folder restriction changed meanwhile ends the stream.
            if not stream_view_still_allowed(cdb, principal, current):
                return False
        return True

    async def _event_gen():
        import time as _time
        last_seq = -999
        last_check = _time.monotonic()
        while True:
            # A stream can outlive the sign-in it was opened with. Every few seconds make sure the account is
            # still active, its session has not been ended and the run is still within its folders.
            if _time.monotonic() - last_check > 5.0:
                last_check = _time.monotonic()
                if not await asyncio.to_thread(_still_allowed):
                    yield "event: end\ndata: {\"reason\": \"session ended\"}\n\n"
                    break
            sess = get_live_run_session(run_id)
            snap = get_live_run_snapshot(run_id, tail_chars=settings.LIVE_OUTPUT_TAIL_CHARS)
            if snap:
                if snap["seq"] != last_seq:
                    last_seq = snap["seq"]
                    yield f"data: {json.dumps(snap)}\n\n"
                    if snap["is_live"]:
                        await asyncio.sleep(0.25)  # at most ~4 updates a second for a chatty job
                if not snap["is_live"]:
                    break
                if sess is not None:
                    try:
                        await asyncio.wait_for(sess.update_event.wait(), timeout=1.0)
                    except asyncio.TimeoutError:
                        pass
                else:
                    await asyncio.sleep(0.5)
            else:
                payload = await asyncio.to_thread(stored_run_payload, run_id)
                if payload is None:
                    break
                yield f"data: {json.dumps(payload)}\n\n"
                if not payload["is_live"]:
                    break
                await asyncio.sleep(0.8)

    return StreamingResponse(_event_gen(), media_type="text/event-stream")


@router.post("/{run_id}/cancel")
async def cancel_run_endpoint(
    run_id: int,
    request: Request,
    principal: Principal = Depends(require_permission("operate")),
    db: Session = Depends(get_db),
):
    """1-Click Stop/Cancel: terminates an active running OS process tree or cancels a queued run."""
    run = db.query(JobRun).filter(JobRun.id == run_id).first()
    if not run:
        raise HTTPException(status_code=404, detail="Execution run record not found")
    _assert_run_scope(db, principal, run)

    job = db.query(Job).filter(Job.id == run.job_id).first()
    outcome = await scheduler_engine.cancel_run(run_id, actor=principal.username)
    if not outcome.get("ok"):
        raise HTTPException(status_code=400, detail=outcome.get("detail", "Unable to cancel run."))

    log_audit_event(
        db,
        principal,
        cancel_audit_action(outcome),
        "job_run",
        f"{job.name if job else 'Job'} (#{run_id})",
        outcome.get("detail"),
    )
    return outcome
