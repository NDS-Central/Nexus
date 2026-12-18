"""
Job version history and change requests (code review findings F67 and F10).

Every change to a job's definition writes an immutable row to job_revisions holding the complete definition as it
stood after the change, who made it, who approved it (when approval is on) and a fingerprint of the script. The
rows have no foreign key to jobs, so the history of a deleted job is kept.

When JOB_CHANGE_APPROVAL_REQUIRED is on, creating, changing or deleting a job does not take effect: it is saved as
a job_change_requests row and applied only when a different person, holding the approve_jobs permission, approves
it.
"""
from __future__ import annotations

import difflib
import json
from typing import Any, Dict, List, Optional

from app.audit import job_definition_sha256, snapshot_columns
from app.models import Job, JobChangeRequest, JobRevision, utcnow

# Bookkeeping columns the scheduler changes on its own; not part of a job's definition.
REVISION_SKIP = ("id", "created_at", "updated_at", "next_run_at", "last_run_at", "last_status", "version")

# Shown as a line-by-line comparison rather than "old value / new value".
TEXT_FIELDS = {"script_content", "description", "environment_vars", "parameters_schema", "arguments"}

JOB_COLUMNS = {c.name for c in Job.__table__.columns}


def job_snapshot(job: Job) -> Dict[str, Any]:
    return snapshot_columns(job, REVISION_SKIP)


def changed_fields(before: Optional[Dict[str, Any]], after: Optional[Dict[str, Any]]) -> List[str]:
    before, after = before or {}, after or {}
    return sorted(k for k in set(before) | set(after) if before.get(k) != after.get(k))


def author_of(principal) -> Dict[str, Any]:
    return {
        "username": getattr(principal, "username", None) or "system",
        "id": getattr(principal, "id", None),
        "auth_method": getattr(principal, "auth_method", None),
    }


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
) -> JobRevision:
    """Writes the next version row for a job, in the caller's transaction. action: created/updated/restored/deleted/baseline."""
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
        approved_by=approved_by,
        change_request_id=change_request_id,
        note=note,
        created_at=utcnow(),
    )
    db.add(rev)
    return rev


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
    query = db.query(JobChangeRequest).filter(JobChangeRequest.job_id == job_id, JobChangeRequest.status == "pending")
    if keep_id is not None:
        query = query.filter(JobChangeRequest.id != keep_id)
    rows = query.all()
    for row in rows:
        row.status = "superseded"
        row.decided_at = utcnow()
        row.decision_note = "The job was changed after this request was made."
    return len(rows)


def field_diffs(before: Optional[Dict[str, Any]], after: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Per-field old and new value for display; multi-line text fields also get a line-by-line comparison."""
    before, after = before or {}, after or {}
    out: List[Dict[str, Any]] = []
    for field in changed_fields(before, after):
        old, new = before.get(field), after.get(field)
        item: Dict[str, Any] = {"field": field, "before": old, "after": new}
        if field in TEXT_FIELDS and (isinstance(old, str) or isinstance(new, str)):
            old_lines = (old or "").splitlines()
            new_lines = (new or "").splitlines()
            if len(old_lines) > 1 or len(new_lines) > 1:
                item["line_diff"] = list(difflib.unified_diff(old_lines, new_lines, "before", "after", lineterm="", n=3))[:2000]
        out.append(item)
    return out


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
