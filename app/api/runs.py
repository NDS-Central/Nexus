import asyncio
import json
from datetime import datetime
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session, defer

from app.database import get_db, get_db_context
from app.executor import get_live_run_session, get_live_run_snapshot
from app.config import settings
from app import audit
from app.models import Job, JobRun, RunLedger
from app.scheduler import prune_job_runs, scheduler_engine
from app.schemas import JobRunResponse, RunLedgerResponse
from app.api.jobs import run_summary_response
from app.security import Principal, log_audit_event, require_permission

router = APIRouter(prefix="/api/runs", tags=["Execution Runs"])


def _assert_run_scope(db: Session, principal: Principal, run: JobRun) -> None:
    if not principal.is_customer_scoped:
        return
    job = db.query(Job).filter(Job.id == run.job_id).first()
    if not job or not principal.can_access_customer(job.customer_id):
        raise HTTPException(status_code=403, detail="Access denied: run belongs to a Client Folder outside your RBAC scope.")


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
):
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
        query = query.filter(JobRun.status == status.lower())

    runs = query.order_by(JobRun.id.desc()).limit(limit).all()
    if include_output:
        return [JobRunResponse.model_validate(r) for r in runs]
    return [run_summary_response(r) for r in runs]


@router.post("/prune")
def prune_runs_by_retention(
    request: Request,
    job_id: Optional[int] = Query(None, description="Optional job_id to prune; omit to enforce retention across all jobs"),
    principal: Principal = Depends(require_permission("operate")),
    db: Session = Depends(get_db),
):
    """Enforces Job -> Client -> System log retention policies (max days & max iterations) immediately."""
    if principal.is_customer_scoped and job_id is None:
        raise HTTPException(status_code=403, detail="Client-scoped accounts must specify a permitted job_id to prune.")
    if job_id is not None:
        job = db.query(Job).filter(Job.id == job_id).first()
        if job and not principal.can_access_customer(job.customer_id):
            raise HTTPException(status_code=403, detail="Access denied for this Client Folder.")

    summary = prune_job_runs(db, job_id=job_id)
    db.commit()
    log_audit_event(
        db,
        principal,
        "LOGS_PRUNED_RETENTION",
        "job_runs",
        f"job:{job_id}" if job_id else "all_jobs",
        f"Pruned {summary['deleted_total']} finished log(s) ({summary['deleted_by_count']} excess iterations, {summary['deleted_by_age']} expired age)",
        request.client.host if request.client else None,
    )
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
    deleted = 0
    if principal.is_customer_scoped:
        scope = f"client folders {sorted(principal.allowed_customer_ids or set())}"
        permitted_job_ids = [
            r[0] for r in db.query(Job.id).filter(Job.customer_id.in_(principal.allowed_customer_ids or set())).all()
        ]
        if permitted_job_ids:
            deleted = db.query(JobRun).filter(
                JobRun.job_id.in_(permitted_job_ids),
                JobRun.status.notin_(["running", "queued"]),
            ).delete(synchronize_session=False)
    else:
        scope = "all client folders"
        deleted = db.query(JobRun).filter(JobRun.status.notin_(["running", "queued"])).delete(synchronize_session=False)
    log_audit_event(
        db, principal, "RUN_HISTORY_CLEARED", "job_runs", scope,
        f"Deleted the logs of {deleted} finished run(s) ({scope}). Ledger rows were kept.",
        commit=False,
    )
    db.commit()
    return None


LEDGER_CSV_COLUMNS = [
    "run_id", "job_id", "job_name", "customer_id", "customer_name", "trigger_type", "triggered_by",
    "triggered_file", "status", "exit_code", "queued_at", "started_at", "finished_at", "duration_seconds",
    "executed_on_server", "executed_as_user", "retry_attempt", "parent_run_id", "definition_sha256",
    "error_message", "recorded_at",
]


@router.get("/ledger")
def list_run_ledger(
    job_id: Optional[int] = None,
    job_name: Optional[str] = Query(None, description="Exact job name (also finds jobs that were deleted)"),
    status: Optional[str] = None,
    from_ts: Optional[datetime] = Query(None, alias="from", description="Earliest finish time (ISO 8601, UTC)"),
    to_ts: Optional[datetime] = Query(None, alias="to", description="Latest finish time (ISO 8601, UTC)"),
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    export: Optional[str] = Query(None, alias="format", description="'csv' downloads every matching row"),
    principal: Principal = Depends(require_permission("view")),
    db: Session = Depends(get_db),
):
    """
    The permanent record of every finished run: who or what started it, when, on which server, as which
    account, and how it ended. Unlike run logs it is not removed by log retention, by clearing history or by
    deleting the job. Kept for RUN_LEDGER_RETENTION_DAYS.
    """
    query = db.query(RunLedger)
    if principal.is_customer_scoped:
        query = query.filter(RunLedger.customer_id.in_(principal.allowed_customer_ids or set()))
    if job_id is not None:
        query = query.filter(RunLedger.job_id == job_id)
    if job_name:
        query = query.filter(RunLedger.job_name == job_name.strip())
    if status:
        query = query.filter(RunLedger.status == status.lower())
    if from_ts is not None:
        query = query.filter(RunLedger.finished_at >= from_ts)
    if to_ts is not None:
        query = query.filter(RunLedger.finished_at <= to_ts)

    if export is not None:
        if export.lower() != "csv":
            raise HTTPException(status_code=400, detail="format must be 'csv'.")
        log_audit_event(db, principal, "RUN_LEDGER_EXPORTED", "run_ledger", None, f"CSV export ({query.count()} row(s))")
        rows = query.order_by(RunLedger.run_id.asc()).yield_per(1000)
        return StreamingResponse(
            audit.csv_stream(LEDGER_CSV_COLUMNS, rows),
            media_type="text/csv",
            headers={"Content-Disposition": 'attachment; filename="nexus_run_ledger.csv"'},
        )

    total = query.count()
    rows = query.order_by(RunLedger.run_id.desc()).offset(offset).limit(limit).all()
    return {
        "total": total,
        "retention_days": settings.RUN_LEDGER_RETENTION_DAYS,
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

    async def _event_gen():
        last_seq = -999
        while True:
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
                with get_db_context() as sdb:
                    r = sdb.query(JobRun).filter(JobRun.id == run_id).first()
                    if not r:
                        break
                    payload = {
                        "run_id": r.id,
                        "job_id": r.job_id,
                        "status": r.status,
                        "is_live": r.status in ("running", "queued"),
                        "elapsed_seconds": r.duration_seconds,
                        "exit_code": r.exit_code,
                        "stdout": r.stdout or "",
                        "stderr": r.stderr or "",
                    }
                    yield f"data: {json.dumps(payload)}\n\n"
                    if r.status not in ("running", "queued"):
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
        "JOB_RUN_CANCELLED",
        "job_run",
        f"{job.name if job else 'Job'} (#{run_id})",
        outcome.get("detail"),
        request.client.host if request.client else None,
    )
    return outcome
