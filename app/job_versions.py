"""
Version history and change requests.

Every change to a job's definition writes an immutable row to job_revisions holding the complete definition as it
stood after the change, who made it, who approved it (when approval is on) and a fingerprint of the script. The
rows have no foreign key to jobs, so the history of a deleted job is kept. The records outside the job row that
also decide what a job does or when it runs (Client Folder defaults, global variables, queues, blackout windows,
holiday calendars) get the same treatment in config_revisions.

When JOB_CHANGE_APPROVAL_REQUIRED is on, creating, changing or deleting any of these does not take effect: it is
saved as a job_change_requests row and applied only when a different person, holding the approve_jobs permission,
approves it. The request keeps what it would replace, fingerprints of that base and of the change, and the names
the ids in it referred to, so the approval can be tied to exactly what the approver was shown.
"""
from __future__ import annotations

import difflib
import hashlib
import json
import logging
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, FrozenSet, List, Optional

from fastapi.responses import JSONResponse

from app.audit import HASHED_FIELDS, job_definition_sha256, mark_revision_pending, sha256_text, snapshot_columns
from app.config import settings
from app.models import ConfigRevision, Job, JobChangeRequest, JobRevision, utcnow

logger = logging.getLogger("scheduler.job_versions")

# Bookkeeping columns the scheduler changes on its own; not part of a job's definition.
REVISION_SKIP = (
    "id", "created_at", "updated_at", "next_run_at", "last_run_at", "last_status", "version",
    "last_sla_deadline_alert_date",
)

# Shown as a line-by-line comparison rather than "old value / new value".
TEXT_FIELDS = {"script_content", "description", "environment_vars", "parameters_schema", "arguments", "value", "default_variables"}
# Most lines of a line comparison sent to the page. The complete old and new text is always sent as well, and
# a cut comparison says so, so a reviewer is never shown part of a script as if it were all of it.
LINE_DIFF_MAX_LINES = 2000

JOB_COLUMNS = {c.name for c in Job.__table__.columns}


def approval_required() -> bool:
    return bool(settings.JOB_CHANGE_APPROVAL_REQUIRED)


def job_snapshot(job: Job) -> Dict[str, Any]:
    return snapshot_columns(job, REVISION_SKIP)


def changed_fields(before: Optional[Dict[str, Any]], after: Optional[Dict[str, Any]]) -> List[str]:
    before, after = before or {}, after or {}
    return sorted(k for k in set(before) | set(after) if before.get(k) != after.get(k))


def canonical_sha256(value: Any) -> str:
    """Fingerprint of a JSON-like value that does not depend on key order."""
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False, default=str).encode("utf-8")).hexdigest()


def author_of(principal) -> Dict[str, Any]:
    return {
        "username": getattr(principal, "username", None) or "system",
        "id": getattr(principal, "id", None),
        "auth_method": getattr(principal, "auth_method", None),
        "owner_user_id": getattr(principal, "owner_user_id", None),
    }


# ----------------------------------------------------------------------------------------------------------
# What the ids in a definition refer to
# ----------------------------------------------------------------------------------------------------------
_ID_FIELDS = {
    "customer_id": "customer", "queue_id": "queue", "default_queue_id": "queue",
    "holiday_calendar_id": "calendar", "default_holiday_calendar_id": "calendar",
    "run_as_credential_id": "credential", "default_run_as_credential_id": "credential",
}
_ID_LIST_FIELDS = {"credential_ids": "credential", "on_success_job_ids": "job", "on_failure_job_ids": "job"}


def _id_list(raw: Any) -> List[int]:
    if raw is None or raw == "":
        return []
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except ValueError:
            return []
    if not isinstance(raw, list):
        return []
    return [int(x) for x in raw if not isinstance(x, bool) and str(x).strip().isdigit()]


def _label(db, kind: str, ident: int) -> str:
    from app.models import BatchQueue, Credential, Customer, HolidayCalendar
    if kind == "customer":
        row = db.query(Customer).filter(Customer.id == ident).first()
        return f"{row.name} [{row.code}]" if row else f"#{ident} (no longer exists)"
    if kind == "queue":
        row = db.query(BatchQueue).filter(BatchQueue.id == ident).first()
        return f"{row.name} (max {row.max_concurrency} at once)" if row else f"#{ident} (no longer exists)"
    if kind == "calendar":
        row = db.query(HolidayCalendar).filter(HolidayCalendar.id == ident).first()
        return row.name if row else f"#{ident} (no longer exists)"
    if kind == "credential":
        row = db.query(Credential).filter(Credential.id == ident).first()
        return f"{row.name} ({row.credential_type}: {row.identity_display})" if row else f"#{ident} (no longer exists)"
    if kind == "job":
        row = db.query(Job).filter(Job.id == ident).first()
        return f"{row.name} (job #{row.id})" if row else f"#{ident} (no longer exists)"
    return f"#{ident}"


def reference_labels(db, values: Optional[Dict[str, Any]]) -> Dict[str, str]:
    """
    For every field in `values` that holds the id of another record, what that id names today. A reviewer
    shown "run_as_credential_id: 2 -> 9" cannot judge the change; shown the account behind 9 they can.
    """
    out: Dict[str, str] = {}
    for field, value in (values or {}).items():
        if field in _ID_FIELDS and value not in (None, ""):
            try:
                out[field] = _label(db, _ID_FIELDS[field], int(value))
            except (TypeError, ValueError):
                continue
        elif field in _ID_LIST_FIELDS:
            ids = _id_list(value)
            if ids:
                out[field] = "; ".join(_label(db, _ID_LIST_FIELDS[field], i) for i in ids)
    return out


def field_diffs(
    before: Optional[Dict[str, Any]],
    after: Optional[Dict[str, Any]],
    before_labels: Optional[Dict[str, str]] = None,
    after_labels: Optional[Dict[str, str]] = None,
) -> List[Dict[str, Any]]:
    """
    Per-field old and new value for display. Multi-line text fields also get a line-by-line comparison; when
    that comparison is longer than LINE_DIFF_MAX_LINES it is cut and marked (line_diff_truncated,
    line_diff_total), and the complete `before` and `after` are always there to be read in full.
    """
    before, after = before or {}, after or {}
    out: List[Dict[str, Any]] = []
    for field in changed_fields(before, after):
        old, new = before.get(field), after.get(field)
        item: Dict[str, Any] = {"field": field, "before": old, "after": new}
        if before_labels and field in before_labels:
            item["before_display"] = before_labels[field]
        if after_labels and field in after_labels:
            item["after_display"] = after_labels[field]
        if field in TEXT_FIELDS and (isinstance(old, str) or isinstance(new, str)):
            old_lines = (old or "").splitlines()
            new_lines = (new or "").splitlines()
            if len(old_lines) > 1 or len(new_lines) > 1:
                full = list(difflib.unified_diff(old_lines, new_lines, "before", "after", lineterm="", n=3))
                item["line_diff"] = full[:LINE_DIFF_MAX_LINES]
                item["line_diff_total"] = len(full)
                item["line_diff_truncated"] = len(full) > LINE_DIFF_MAX_LINES
        out.append(item)
    return out


# ----------------------------------------------------------------------------------------------------------
# Job revisions
# ----------------------------------------------------------------------------------------------------------
def record_revision(
    db,
    job: Job,
    action: str,
    *,
    before: Optional[Dict[str, Any]],
    author: Dict[str, Any],
    approved_by: Optional[str] = None,
    change_request_id: Optional[int] = None,
    note: Optional[str] = None,
    approver: Optional[Dict[str, Any]] = None,
) -> JobRevision:
    """
    Writes the next version row for a job, in the caller's transaction.
    action: created / updated / restored / deleted / baseline / paused / resumed / moved.
    """
    after = job_snapshot(job)
    if action in ("created", "baseline"):
        job.version = job.version or 1
        fields = sorted(after) if action == "created" else []
    else:
        job.version = (job.version or 1) + 1
        fields = sorted(after) if action == "deleted" else changed_fields(before, after)
    rev = JobRevision(
        job_id=job.id,
        job_name=job.name,
        customer_id=job.customer_id,
        version=job.version,
        action=action,
        snapshot=json.dumps(after, ensure_ascii=False, default=str),
        changed_fields=json.dumps(fields),
        definition_sha256=job_definition_sha256(job),
        author=(author.get("username") or "system")[:120],
        author_id=author.get("id"),
        auth_method=author.get("auth_method"),
        approved_by=approved_by or (approver or {}).get("username"),
        approved_by_id=(approver or {}).get("id"),
        approver_auth_method=(approver or {}).get("auth_method"),
        change_request_id=change_request_id,
        note=note,
        created_at=utcnow(),
    )
    db.add(rev)
    mark_revision_pending(db)
    try:
        sync_script_file_pin(db, job, action, approved=bool(rev.approved_by))
    except Exception as exc:  # pragma: no cover - the pin must never block a version being written
        logger.warning("Could not update the script file pin of job %s: %s", job.id, exc)
    return rev


def pinnable_script_file(db, job: Job):
    """The job's script file on this server when it can be pinned (a plain path to a file that exists here), else None."""
    from app.models import Customer
    path = (job.script_path or "").strip()
    if not path or "{{" in path:
        return None
    from app.executor import _locate_disk_script
    folder = None
    if job.customer_id:
        cust = db.query(Customer).filter(Customer.id == job.customer_id).first()
        folder = cust.default_script_folder if cust else None
    if folder and "{{" in folder:
        return None
    located = _locate_disk_script(path, folder)
    return located if located.is_file() else None


def sync_script_file_pin(db, job: Job, action: str, approved: bool) -> None:
    """
    Keeps the script-file pin (hash of the file that goes with this job version) in step with the versions. An
    approved version records the file's hash as it is now; a pause, resume or move carries the pin to the new
    version; other versions leave it behind (stale), so the next run establishes it (approval off) or is
    refused (approval on).
    """
    from app.executor import file_sha256
    from app.models import ScriptFilePin
    pin = db.query(ScriptFilePin).filter(ScriptFilePin.job_id == job.id).first()
    if action == "deleted" or not (job.script_path or "").strip():
        if pin is not None:
            db.delete(pin)
        return
    if approved:
        located = pinnable_script_file(db, job)
        if located is None and "{{" in (job.script_path or ""):
            if pin is not None:
                db.delete(pin)
            return
        digest = file_sha256(located) if located is not None else None
        if pin is None:
            pin = ScriptFilePin(job_id=job.id)
            db.add(pin)
        pin.job_version, pin.script_path, pin.sha256 = job.version, (str(located) if located else None), digest
        pin.source, pin.approved_by, pin.created_at = "approved", None, utcnow()
        return
    if pin is not None and action in ("paused", "resumed", "moved"):
        pin.job_version = job.version


def lifetime_revisions(db, job_id: int):
    """
    Revisions of the job that currently has (or last had) this id. A database can hand the id of a deleted job
    to a new one, so the history starts at the most recent 'created' / 'baseline' row for the id.
    """
    start = (
        db.query(JobRevision.id)
        .filter(JobRevision.job_id == job_id, JobRevision.action.in_(["created", "baseline"]))
        .order_by(JobRevision.id.desc())
        .first()
    )
    query = db.query(JobRevision).filter(JobRevision.job_id == job_id)
    if start:
        query = query.filter(JobRevision.id >= start[0])
    return query


def supersede_pending(db, job_id: int, keep_id: Optional[int] = None) -> int:
    """A job has changed: requests written against its earlier version can no longer be approved as they stand."""
    return supersede_pending_object(db, "job", job_id, keep_id, "The job was changed after this request was made.")


def supersede_pending_object(db, object_type: str, object_id: Optional[int], keep_id: Optional[int] = None,
                             reason: str = "The record was changed after this request was made.") -> int:
    if object_id is None:
        return 0
    query = db.query(JobChangeRequest).filter(JobChangeRequest.status == "pending")
    if object_type == "job":
        query = query.filter(JobChangeRequest.job_id == object_id, JobChangeRequest.object_type == "job")
    else:
        query = query.filter(JobChangeRequest.object_type == object_type, JobChangeRequest.object_id == object_id)
    if keep_id is not None:
        query = query.filter(JobChangeRequest.id != keep_id)
    rows = query.all()
    for row in rows:
        row.status = "superseded"
        row.decided_at = utcnow()
        row.decision_note = reason
    return len(rows)


def supersede_requests_of(db, requester_id: Optional[int], auth_method: Optional[str], reason: str) -> int:
    """
    For user and API-key administration: when an account or key is disabled, deleted, demoted or re-scoped,
    its pending change requests are set aside in the same transaction (no commit here). Approval re-checks the
    requester anyway; this makes the outcome visible at once instead of at the next approval attempt.
    """
    if requester_id is None:
        return 0
    method = auth_method or "bearer"
    rows = db.query(JobChangeRequest).filter(
        JobChangeRequest.status == "pending", JobChangeRequest.requested_by_id == requester_id,
    ).all()
    count = 0
    for row in rows:
        if (row.requested_auth_method or "bearer") != method:
            continue
        row.status = "superseded"
        row.decided_at = utcnow()
        row.decision_note = reason[:500]
        count += 1
    return count


def api_error(code: str, message: str, **extra: Any) -> Dict[str, Any]:
    """The body of a refusal: {"code", "message", ...}. The console shows `message`; a script can branch on `code`."""
    return {"code": code, "message": message, **extra}


# For route decorators: any governed save can answer 202 instead of applying the change.
PENDING_APPROVAL_RESPONSES = {
    202: {
        "description": "Approval is required: the change was saved as a change request and has NOT been applied. "
                       "It takes effect when a different person with approval rights approves it.",
        "content": {"application/json": {"example": {
            "pending_approval": True, "change_request_id": 12, "request_id": 12, "kind": "update",
            "object_type": "job", "object_id": 7, "object_name": "nightly-extract", "job_id": 7,
            "job_name": "nightly-extract", "message": "Saved as a change request. ...", "detail": "Saved as a change request. ...",
        }}},
    },
}


def backfill_baselines(db) -> int:
    """Jobs that existed before version history get a starting row, so their first later change has a 'before'."""
    have = {row[0] for row in db.query(JobRevision.job_id).distinct().all()}
    count = 0
    for job in db.query(Job).order_by(Job.id.asc()).all():
        if job.id in have:
            continue
        record_revision(
            db, job, "baseline", before=None, author={"username": "system"},
            note="Definition as it stood when version history was introduced.",
        )
        count += 1
    return count


# ----------------------------------------------------------------------------------------------------------
# Revisions of the other governed records
# ----------------------------------------------------------------------------------------------------------
def record_config_revision(
    db, object_type: str, object_id: Optional[int], object_name: Optional[str], action: str, *,
    before: Optional[Dict[str, Any]], after: Optional[Dict[str, Any]], author: Dict[str, Any],
    approver: Optional[Dict[str, Any]] = None, change_request_id: Optional[int] = None, note: Optional[str] = None,
) -> ConfigRevision:
    last = (
        db.query(ConfigRevision.version)
        .filter(ConfigRevision.object_type == object_type, ConfigRevision.object_id == object_id)
        .order_by(ConfigRevision.id.desc()).first()
    )
    rev = ConfigRevision(
        object_type=object_type, object_id=object_id, object_name=(object_name or "")[:200] or None,
        version=(last[0] + 1) if last else 1, action=action,
        snapshot=json.dumps(after or {}, ensure_ascii=False, default=str),
        changed_fields=json.dumps(changed_fields(before, after)),
        author=(author.get("username") or "system")[:120], author_id=author.get("id"),
        auth_method=author.get("auth_method"),
        approved_by=(approver or {}).get("username"), approved_by_id=(approver or {}).get("id"),
        approver_auth_method=(approver or {}).get("auth_method"),
        change_request_id=change_request_id, note=note, created_at=utcnow(),
    )
    db.add(rev)
    return rev


@dataclass
class GovernedType:
    """How one kind of record takes part in change requests and version history."""
    name: str
    label: str                                           # for messages: "Client Folder", "global variable", ...
    permission: str                                      # what the requester must hold (re-checked at approval)
    load: Callable[[Any, int], Any]                      # (db, object_id) -> record or None
    snapshot: Callable[[Any, Any], Dict[str, Any]]       # (db, record) -> its definition
    apply: Callable[[Any, str, Any, Dict[str, Any], Any], Any]   # (db, kind, record, payload, scope_principal) -> record
    display_name: Callable[[Any], str]
    governed_kinds: FrozenSet[str] = frozenset({"create", "update", "delete"})
    governed_fields: Optional[FrozenSet[str]] = None      # for updates: None = any field
    customer_of: Optional[Callable[[Any], Optional[int]]] = None   # the Client Folder a record belongs to, if any
    audit_prefix: str = ""
    after_commit: Optional[Callable[[Any], None]] = None


GOVERNED_TYPES: Dict[str, GovernedType] = {}


def register_governed_type(spec: GovernedType) -> None:
    GOVERNED_TYPES[spec.name] = spec


def _ops_alert(subject: str, body: str) -> None:
    """Mails SECURITY_ALERT_TO off the request thread. Never raises; does nothing when no address is set."""
    try:
        from app.notifications import send_system_alert_sync
        threading.Thread(target=send_system_alert_sync, args=(subject, body), name="ops-alert", daemon=True).start()
    except Exception as exc:  # pragma: no cover - the alert must never fail the action
        logger.error("Could not queue an operations alert: %s", exc)


def state_change_alert(principal, what: str, name: str, new_state: str, reason: Optional[str]) -> None:
    """A pause, resume or blackout switch stops or releases processing, so the people watching are told."""
    who = getattr(principal, "username", None) or "system"
    _ops_alert(
        f"[{settings.APP_NAME}] {what} '{name}' is now {new_state}",
        f"{what}: {name}\nNew state: {new_state}\nChanged by: {who}\nReason given: {reason or '(none)'}\n"
        f"Time: {datetime.now(timezone.utc).isoformat(timespec='seconds')}\n\n"
        "Jobs covered by it are held, skipped or released accordingly. The audit trail has the full record.",
    )


def parse_revert_at(body: Optional[Dict[str, Any]]) -> Optional[datetime]:
    """
    The auto-resume time a pause may carry: {"resume_at": ISO time} or {"resume_in_minutes": n}. Returned as an
    aware UTC time, or None when neither was given. Refuses a time in the past or more than 90 days away.
    """
    from fastapi import HTTPException
    body = body or {}
    now = datetime.now(timezone.utc)
    value: Optional[datetime] = None
    if body.get("resume_in_minutes") not in (None, ""):
        try:
            value = now + timedelta(minutes=int(body["resume_in_minutes"]))
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail=api_error("invalid_request", "'resume_in_minutes' must be a whole number."))
    elif body.get("resume_at") not in (None, ""):
        try:
            value = datetime.fromisoformat(str(body["resume_at"]).replace("Z", "+00:00"))
        except ValueError:
            raise HTTPException(status_code=400, detail=api_error("invalid_request", "'resume_at' must be an ISO date and time."))
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        value = value.astimezone(timezone.utc)
    if value is None:
        return None
    if value <= now:
        raise HTTPException(status_code=400, detail=api_error("invalid_request", "The auto-resume time must be in the future."))
    if value - now > timedelta(days=90):
        raise HTTPException(status_code=400, detail=api_error("invalid_request", "The auto-resume time cannot be more than 90 days away."))
    return value


def hold_needs_approval(revert_at: Optional[datetime]) -> bool:
    """
    True when stopping or holding processing (a queue pause, a blackout window switched off) must go through a
    change request: approval is on and the hold either has no end time or ends later than
    PAUSE_UNAPPROVED_MAX_HOURS from now.
    """
    if not approval_required():
        return False
    if revert_at is None:
        return True
    when = revert_at if revert_at.tzinfo else revert_at.replace(tzinfo=timezone.utc)
    return when - datetime.now(timezone.utc) > timedelta(hours=settings.PAUSE_UNAPPROVED_MAX_HOURS)


def _release_expired_job_pauses(session, now) -> int:
    """Resumes the jobs whose pause has an auto-resume time that has come, each as a 'resumed' version of the job."""
    from sqlalchemy import update as sql_update
    from app.scheduler import calculate_job_next_run
    from app.security import log_audit_event

    released = 0
    for job in session.query(Job).filter(Job.state_revert_at.isnot(None), Job.state_revert_at <= now).all():
        job_id, job_name = job.id, job.name
        if job.is_enabled:
            job.state_revert_at = None   # already back by hand; just clear the stale timer
            session.commit()
            continue
        before = job_snapshot(job)
        claimed = session.execute(
            sql_update(Job).where(Job.id == job_id, Job.state_revert_at.isnot(None), Job.is_enabled == False)  # noqa: E712
            .values(is_enabled=True, state_revert_at=None)
        ).rowcount
        if not claimed:
            session.rollback()
            continue
        session.expire(job)
        job = session.query(Job).filter(Job.id == job_id).first()
        if job.schedule_type in ("cron", "interval", "daily"):
            job.next_run_at = calculate_job_next_run(session, job)
        record_revision(
            session, job, "resumed", before=before, author={"username": "system (auto-resume)"},
            note="Auto-resume time reached.",
        )
        supersede_pending(session, job_id)
        log_audit_event(
            session, None, "JOB_RESUMED", "job", job_name,
            f"Auto-resume time reached; job state returned to Active (version {job.version})", commit=False,
            before={"is_enabled": False}, after={"is_enabled": True}, actor_name="system (auto-resume)",
        )
        session.commit()
        released += 1
        state_change_alert(None, "Job", job_name, "active (auto-resume)", "Auto-resume time reached")
    return released


def release_expired_holds(db=None) -> int:
    """
    Ends the pauses and switched-off windows whose auto-resume time has come (state_revert_at), each with a
    version row, an audit event and an alert. Safe to call often and from several processes (the update names
    the state it expects). Never raises. Returns how many were released.
    """
    from sqlalchemy import update as sql_update
    from app.database import SessionLocal
    from app.models import BatchQueue, Customer, MaintenanceWindow
    from app.security import log_audit_event

    own = db is None
    session = SessionLocal() if own else db
    released = 0
    try:
        now = utcnow()
        for object_type, model, column, audit_action, what, label in (
            ("queue", BatchQueue, "is_paused", "QUEUE_RESUMED", "Batch queue", "active"),
            ("customer", Customer, "is_paused", "CUSTOMER_RESUMED", "Client Folder", "active"),
            ("maintenance_window", MaintenanceWindow, "is_active", "MAINTENANCE_WINDOW_TOGGLED", "Blackout window", "ON"),
        ):
            spec = GOVERNED_TYPES.get(object_type)
            if spec is None:
                continue
            wanted = False if column == "is_paused" else True
            for rec in session.query(model).filter(model.state_revert_at.isnot(None), model.state_revert_at <= now).all():
                before = spec.snapshot(session, rec)
                rec_id, rec_name = rec.id, spec.display_name(rec)
                state_now = bool(getattr(rec, column))
                if state_now == wanted:
                    rec.state_revert_at = None   # already back to normal by hand; just clear the stale timer
                    session.commit()
                    continue
                claimed = session.execute(
                    sql_update(model).where(model.id == rec_id, model.state_revert_at.isnot(None))
                    .values(**{column: wanted, "state_revert_at": None})
                ).rowcount
                if not claimed:
                    session.rollback()
                    continue
                session.expire(rec)
                if object_type == "customer":
                    from app.api.customers import skip_catchup_after_resume
                    skip_catchup_after_resume(session, rec_id)   # no catch-up burst for what came due while paused
                record_config_revision(
                    session, object_type, rec_id, rec_name, "resumed", before=before, after=spec.snapshot(session, rec),
                    author={"username": "system (auto-resume)"}, note="Auto-resume time reached.",
                )
                log_audit_event(
                    session, None, audit_action, object_type, rec_name,
                    "Auto-resume time reached; state returned to normal", commit=False,
                    before={column: not wanted}, after={column: wanted}, actor_name="system (auto-resume)",
                )
                session.commit()
                released += 1
                if spec.after_commit is not None:
                    try:
                        spec.after_commit(rec)
                    except Exception:  # pragma: no cover
                        pass
                state_change_alert(None, what, rec_name, label + " (auto-resume)", "Auto-resume time reached")
        released += _release_expired_job_pauses(session, now)
    except Exception as exc:
        try:
            session.rollback()
        except Exception:
            pass
        logger.error("Releasing expired pauses failed: %s", exc)
    finally:
        if own:
            session.close()
    return released


# ----------------------------------------------------------------------------------------------------------
# Change requests
# ----------------------------------------------------------------------------------------------------------
def submit_change_request(
    db, principal, kind: str, *, job_id: Optional[int] = None, job_name: Optional[str] = None,
    customer_id: Optional[int] = None, base_version: Optional[int] = None, payload: Optional[dict] = None,
    note: Optional[str] = None, object_type: str = "job", object_id: Optional[int] = None,
    object_name: Optional[str] = None, base_snapshot: Optional[Dict[str, Any]] = None,
) -> JSONResponse:
    """Saves a change for a second person to approve, instead of applying it."""
    from app.security import log_audit_event

    who = author_of(principal)
    if object_type == "job":
        object_id = object_id if object_id is not None else job_id
        object_name = object_name or job_name
    if kind == "update":
        base_values = {k: (base_snapshot or {}).get(k) for k in (payload or {})}
    elif kind == "delete":
        base_values = {k: v for k, v in (base_snapshot or {}).items() if v is not None}
    else:
        base_values = None
    refs = reference_labels(db, payload if kind != "delete" else base_snapshot)
    req = JobChangeRequest(
        kind=kind, job_id=job_id, job_name=(job_name or (object_name if object_type == "job" else None) or "")[:100] or None,
        customer_id=customer_id, base_version=base_version,
        payload=json.dumps(payload, ensure_ascii=False, default=str) if payload is not None else None,
        status="pending", requested_by=who["username"][:120], requested_by_id=who["id"],
        requested_auth_method=who["auth_method"], requested_owner_user_id=who["owner_user_id"], note=note,
        object_type=object_type, object_id=object_id, object_name=(object_name or "")[:200] or None,
        base_values=json.dumps(base_values, ensure_ascii=False, default=str) if base_values is not None else None,
        base_definition_sha256=canonical_sha256(base_snapshot) if base_snapshot is not None else None,
        payload_sha256=canonical_sha256(payload if payload is not None else {}),
        review_refs=json.dumps(refs, ensure_ascii=False),
    )
    db.add(req)
    db.flush()
    spec = GOVERNED_TYPES.get(object_type)
    label = "job" if object_type == "job" else (spec.label if spec else object_type)
    log_audit_event(
        db, principal, "JOB_CHANGE_REQUESTED" if object_type == "job" else "CHANGE_REQUESTED", object_type, object_name,
        f"Change request #{req.id} ({kind} {label}) submitted for approval"
        + (f"; fields: {', '.join(sorted(payload))}" if kind == "update" and payload else ""),
        commit=False,
    )
    db.commit()
    message = "Saved as a change request. It takes effect when a different person with approval rights approves it."
    return JSONResponse(status_code=202, content={
        "pending_approval": True,
        "change_request_id": req.id,
        "request_id": req.id,
        "kind": kind,
        "object_type": object_type,
        "object_id": object_id,
        "object_name": object_name,
        "job_id": job_id,
        "job_name": job_name,
        "message": message,
        "detail": message,
    })


def governed_change(db, principal, object_type: str, kind: str, record, payload: Dict[str, Any], *,
                    note: Optional[str] = None, audit_action: Optional[str] = None, audit_detail: Optional[str] = None):
    """
    Makes a change to one of the governed records (not a job): directly, with a version row and an audit row
    carrying old and new values in the same transaction; or, when approval is on and the change is one that
    alters what jobs do or when they run, as a change request for a second person.

    Returns the record (None after a delete), or the 202 response when the change was only requested.
    """
    from app.security import log_audit_event

    spec = GOVERNED_TYPES[object_type]
    before = spec.snapshot(db, record) if record is not None else {}
    object_id = getattr(record, "id", None)
    base_name = spec.display_name(record) if record is not None else None
    customer_id = spec.customer_of(record) if (spec.customer_of and record is not None) else None

    result = spec.apply(db, kind, record, dict(payload), principal)
    db.flush()
    after = spec.snapshot(db, result) if kind != "delete" else {}
    fields = changed_fields(before, after)
    name = base_name or (spec.display_name(result) if result is not None else None)
    if spec.customer_of and result is not None and kind != "delete":
        customer_id = customer_id if customer_id is not None else spec.customer_of(result)

    needs_approval = (
        approval_required() and kind in spec.governed_kinds
        and (kind != "update" or spec.governed_fields is None or bool(set(fields) & spec.governed_fields))
    )
    if needs_approval:
        db.rollback()  # the change above was only a validation run
        if kind == "update" and not fields and object_id is not None:
            return spec.load(db, object_id)
        if kind == "create":
            request_payload = {k: v for k, v in after.items() if v is not None}
        elif kind == "update":
            request_payload = {k: after.get(k) for k in fields}
        else:
            request_payload = None
        return submit_change_request(
            db, principal, kind, object_type=object_type, object_id=object_id, object_name=name,
            customer_id=customer_id, payload=request_payload, note=note,
            base_snapshot=before if kind != "create" else None,
        )

    if kind == "update" and not fields:
        db.commit()
        return result
    object_id = object_id if object_id is not None else getattr(result, "id", None)
    record_config_revision(
        db, object_type, object_id, name, {"create": "created", "update": "updated", "delete": "deleted"}[kind],
        before=before, after=after, author=author_of(principal), note=note,
    )
    supersede_pending_object(db, object_type, object_id)
    verb = {"create": "CREATED", "update": "UPDATED", "delete": "DELETED"}[kind]
    log_audit_event(
        db, principal, audit_action or f"{spec.audit_prefix}_{verb}",
        object_type, name, audit_detail or f"{kind.capitalize()}d {spec.label} (fields: {', '.join(fields) or 'none'})",
        commit=False, before=before, after=after,
    )
    db.commit()
    if spec.after_commit is not None:
        try:
            spec.after_commit(result)
        except Exception as exc:  # pragma: no cover
            logger.error("after_commit hook for %s failed: %s", object_type, exc)
    return result


def check_retention_floor(principal, new_days, old_days, new_runs, old_runs) -> None:
    """
    Refuses a run-log retention below the floor (LOG_RETENTION_MIN_DAYS / LOG_RETENTION_MIN_RUNS) unless the
    person may purge run history. Retention is applied automatically after every run, so "keep 1 run" was a way
    for anyone who could edit a job or a Client Folder to delete its output without that permission.
    """
    from fastapi import HTTPException
    if principal is None or principal.has_permission("purge_run_history"):
        return
    for label, new, old, floor in (
        ("days", new_days, old_days, settings.LOG_RETENTION_MIN_DAYS),
        ("runs", new_runs, old_runs, settings.LOG_RETENTION_MIN_RUNS),
    ):
        if new is None or new == old or int(new) == 0 or not floor:
            continue
        if int(new) < floor:
            raise HTTPException(
                status_code=403,
                detail=f"Run-log retention of {new} {label} is below the minimum of {floor}. Only an account that may "
                       "purge run history (an administrator) can set a shorter retention.",
            )


def is_pending_response(value: Any) -> bool:
    return isinstance(value, JSONResponse)


# ----------------------------------------------------------------------------------------------------------
# Two people
# ----------------------------------------------------------------------------------------------------------
def _norm(name: Optional[str]) -> str:
    return (name or "").strip().lower()


def same_person(principal, req: JobChangeRequest) -> bool:
    """
    Whether the person acting now is the person who made the request. Names are compared in full (the stored
    name is 120 characters at most, so a longer name is also compared on that part), and so are the account id
    and the person behind an API key: a change filed with an API key and approved from the session of the
    user who created that key is one person, not two.
    """
    mine, theirs = _norm(getattr(principal, "username", None)), _norm(req.requested_by)
    if mine and (mine == theirs or (len(theirs) >= 120 and mine.startswith(theirs))):
        return True
    my_method = getattr(principal, "auth_method", None)
    if (
        getattr(principal, "id", None) is not None and req.requested_by_id is not None
        and principal.id == req.requested_by_id and (my_method or "") == (req.requested_auth_method or "")
    ):
        return True
    my_owner = getattr(principal, "owner_user_id", None)
    if my_owner is None and my_method in ("bearer", None):
        my_owner = getattr(principal, "id", None)
    their_owner = req.requested_owner_user_id
    if their_owner is None and (req.requested_auth_method or "bearer") == "bearer":
        their_owner = req.requested_by_id
    return my_owner is not None and their_owner is not None and my_owner == their_owner


def approver_set_up_by_requester(db, principal, req: JobChangeRequest) -> Optional[str]:
    """
    A reason to refuse when the requester created, re-enabled or reset the approver's account or API key
    recently (JOB_CHANGE_APPROVER_COOLING_DAYS) or at any time after making the request: otherwise one
    administrator could file a change, make a second identity and approve with it. None when there is none.
    """
    from app.models import AuditLog

    days = settings.JOB_CHANGE_APPROVER_COOLING_DAYS
    if days <= 0 or not req.requested_by:
        return None
    since = (req.requested_at or utcnow()) - timedelta(days=days)
    targets = {getattr(principal, "username", None) or ""}
    name = getattr(principal, "username", "") or ""
    if name.startswith("apikey:"):
        targets.add(name[len("apikey:"):])
    hit = (
        db.query(AuditLog)
        .filter(
            AuditLog.actor == req.requested_by,
            AuditLog.action.in_(["USER_CREATED", "USER_UPDATED", "USER_PASSWORD_RESET", "USER_ROLE_RAISED", "TOTP_RESET", "SSO_MAPPING_CREATED", "API_KEY_CREATED", "API_KEY_ROTATED"]),
            AuditLog.target_name.in_([t for t in targets if t]),
            AuditLog.timestamp >= since,
        )
        .order_by(AuditLog.id.desc()).first()
    )
    if hit is None:
        return None
    return (
        f"The person who asked for this change set up or changed your account ({hit.action}, "
        f"{hit.timestamp.date().isoformat()}). Someone they have not just given access to must approve it."
    )


# ----------------------------------------------------------------------------------------------------------
# Removing possibly secret text from history
# ----------------------------------------------------------------------------------------------------------
def _redact_value(value: Any) -> Any:
    if value is None or (isinstance(value, str) and value.startswith("[removed; sha256 ")):
        return value
    text_value = str(value)
    return f"[removed; sha256 {sha256_text(text_value)}; {len(text_value)} characters]"


def redact_text_fields(raw_json: Optional[str]) -> Optional[str]:
    """The stored JSON with the script, arguments, variables and parameter definitions reduced to hash and length."""
    if not raw_json:
        return raw_json
    try:
        data = json.loads(raw_json)
    except ValueError:
        return raw_json
    if not isinstance(data, dict):
        return raw_json
    for field in list(data):
        if field in HASHED_FIELDS or field in ("value", "default_variables"):
            data[field] = _redact_value(data[field])
    return json.dumps(data, ensure_ascii=False, default=str)


def redact_request(req: JobChangeRequest, who: str) -> None:
    req.payload = redact_text_fields(req.payload)
    req.base_values = redact_text_fields(req.base_values)
    req.redacted_at = utcnow()
    req.redacted_by = who[:120]


_last_housekeeping = 0.0


def housekeeping(db, force: bool = False) -> Dict[str, int]:
    """
    Expires change requests nobody decided in time and reduces the text of long-decided rejected, withdrawn and
    superseded requests to hashes (a request refused because it held a secret should not keep that secret for
    ever). Cheap, and runs at most once an hour per process unless forced. Commits its own changes.
    """
    global _last_housekeeping
    now_mono = time.monotonic()
    if not force and now_mono - _last_housekeeping < 3600:
        return {"expired": 0, "reduced": 0}
    _last_housekeeping = now_mono
    expired = reduced = 0
    now = utcnow()
    if settings.JOB_CHANGE_REQUEST_MAX_AGE_DAYS > 0:
        cutoff = now - timedelta(days=settings.JOB_CHANGE_REQUEST_MAX_AGE_DAYS)
        for req in db.query(JobChangeRequest).filter(
            JobChangeRequest.status == "pending", JobChangeRequest.requested_at < cutoff
        ).all():
            req.status = "superseded"
            req.decided_at = now
            req.decision_note = f"Not decided within {settings.JOB_CHANGE_REQUEST_MAX_AGE_DAYS} days; submit it again."
            expired += 1
    if settings.JOB_CHANGE_REJECTED_TEXT_DAYS > 0:
        cutoff = now - timedelta(days=settings.JOB_CHANGE_REJECTED_TEXT_DAYS)
        for req in db.query(JobChangeRequest).filter(
            JobChangeRequest.status.in_(["rejected", "withdrawn", "superseded"]),
            JobChangeRequest.redacted_at.is_(None), JobChangeRequest.decided_at < cutoff,
        ).limit(500).all():
            redact_request(req, "system (retention)")
            reduced += 1
    purged = purge_old_text(db, now)
    if expired or reduced or purged:
        db.commit()
    return {"expired": expired, "reduced": reduced, "purged": purged}


def purge_old_text(db, now: Optional[datetime] = None, limit: int = 500) -> int:
    """
    Retention for the clear text kept in change history (JOB_VERSION_TEXT_RETENTION_DAYS): decided change
    requests and superseded job versions older than the limit are reduced to hashes and lengths, the same
    reduction an administrator can ask for by hand. The current version of an existing job is kept in clear
    (it is what a restore needs). Leaves one audit row for each batch. The caller commits.
    """
    days = settings.JOB_VERSION_TEXT_RETENTION_DAYS
    if days <= 0:
        return 0
    now = now or utcnow()
    cutoff = now - timedelta(days=days)
    reqs = 0
    for req in db.query(JobChangeRequest).filter(
        JobChangeRequest.status != "pending", JobChangeRequest.redacted_at.is_(None),
        JobChangeRequest.decided_at.isnot(None), JobChangeRequest.decided_at < cutoff,
    ).limit(limit).all():
        redact_request(req, "system (retention)")
        reqs += 1
    from sqlalchemy import func
    keep_ids = {
        row[0] for row in db.query(func.max(JobRevision.id))
        .filter(JobRevision.job_id.in_(db.query(Job.id))).group_by(JobRevision.job_id).all()
    }
    revs = 0
    for rev in db.query(JobRevision).filter(
        JobRevision.redacted_at.is_(None), JobRevision.created_at < cutoff,
    ).order_by(JobRevision.id.asc()).limit(limit + len(keep_ids)).all():
        if rev.id in keep_ids:
            continue
        if revs >= limit:
            break
        rev.snapshot = redact_text_fields(rev.snapshot)
        rev.redacted_at = now
        rev.redacted_by = "system (retention)"
        revs += 1
    if reqs or revs:
        from app.security import log_audit_event
        log_audit_event(
            db, None, "CHANGE_TEXT_RETENTION_PURGE", "job_change", None,
            json.dumps({"change_requests": reqs, "job_versions": revs, "retention_days": days}),
            commit=False, actor_name="system (retention)",
        )
    return reqs + revs


def request_age_problem(req: JobChangeRequest) -> Optional[str]:
    days = settings.JOB_CHANGE_REQUEST_MAX_AGE_DAYS
    if days <= 0 or req.requested_at is None:
        return None
    asked = req.requested_at if req.requested_at.tzinfo else req.requested_at.replace(tzinfo=timezone.utc)
    if datetime.now(timezone.utc) - asked > timedelta(days=days):
        return f"This request is more than {days} days old and can no longer be approved. Reject it and submit the change again."
    return None
