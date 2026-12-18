"""
Audit trail and execution evidence.

Three things live here, kept out of security.py so that module stays about authentication:

1. The audit hash chain. Every audit row is "sealed" after it is committed: it gets a position in the chain
   (chain_index), the hash of the row before it (prev_hash) and its own hash (row_hash). Editing or deleting a
   sealed row breaks the chain, which verify_audit_chain() reports. Each sealed row is also written as one JSON
   line to the "nexus.audit" logger, so a log collector (Cloud Logging, Windows Event Forwarding, a SIEM agent)
   holds a copy outside the database. That outside copy is the real protection: the chain is unkeyed, so someone
   who can write to the database and knows the scheme could rebuild it, but they cannot rewrite the collector.

2. Before/after descriptions of a change, with large or possibly secret fields reduced to a hash.

3. The run ledger: one small permanent row per finished run, written by a session hook, that outlives the run's
   output (pruned by log retention), a bulk "clear history", and deletion of the job itself.
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import logging
import threading
from contextvars import ContextVar
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, Iterator, List, Optional

from sqlalchemy import event, insert, select, update
from sqlalchemy.orm.attributes import set_committed_value

from app.database import SessionLocal

logger = logging.getLogger("scheduler.audit")
audit_logger = logging.getLogger("nexus.audit")

# Address of the client of the request being handled, set by the HTTP middleware, so every audit event records
# it without each caller having to pass it.
request_client_ip: ContextVar[Optional[str]] = ContextVar("nexus_request_client_ip", default=None)

_SEAL_LOCK = threading.Lock()
_AUDIT_PENDING = "nexus_audit_pending"
_GENESIS = "0" * 64

# Job fields whose values may be long or may hold a secret someone typed in: record that they changed, with a
# hash and length, never the text.
HASHED_FIELDS = frozenset({"script_content", "arguments", "environment_vars", "parameters_schema"})
_MAX_VALUE_CHARS = 300

RUN_TERMINAL_STATUSES = frozenset({
    "success", "failed", "timeout", "cancelled", "missed", "skipped",
})
_RUN_ACTIVE_STATUSES = frozenset({"queued", "running"})


# ----------------------------------------------------------------------------------------------------------
# Small helpers
# ----------------------------------------------------------------------------------------------------------
def sha256_text(text: Optional[str]) -> Optional[str]:
    if text is None:
        return None
    return hashlib.sha256(str(text).encode("utf-8")).hexdigest()


def job_definition_sha256(job) -> str:
    """Fingerprint of what a job would execute, stamped on each run so a run can be tied to a definition."""
    parts = [job.script_type or "", job.script_path or "", job.script_content or "", job.arguments or ""]
    return hashlib.sha256("\x1f".join(parts).encode("utf-8")).hexdigest()


def _canonical_ts(value: Optional[datetime]) -> str:
    """Same text for the same instant whether the database returns it naive (SQLite) or aware (PostgreSQL)."""
    if value is None:
        return ""
    if value.tzinfo is not None:
        value = value.astimezone(timezone.utc).replace(tzinfo=None)
    return value.isoformat(timespec="microseconds")


def describe_changes(before: Optional[Dict[str, Any]], after: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """{field: {"from": old, "to": new}} for every field whose value differs."""
    before = before or {}
    after = after or {}
    out: Dict[str, Any] = {}
    for key in sorted(set(before) | set(after)):
        old, new = before.get(key), after.get(key)
        if old == new:
            continue
        if key in HASHED_FIELDS:
            out[key] = {
                "from": {"sha256": (sha256_text(old) or "")[:16] or None, "length": len(str(old)) if old is not None else 0},
                "to": {"sha256": (sha256_text(new) or "")[:16] or None, "length": len(str(new)) if new is not None else 0},
            }
        else:
            out[key] = {"from": _clip(old), "to": _clip(new)}
    return out


def _clip(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, float)):
        return value
    text = str(value)
    return text if len(text) <= _MAX_VALUE_CHARS else text[:_MAX_VALUE_CHARS] + "..."


def snapshot_columns(obj, exclude: Iterable[str] = ()) -> Dict[str, Any]:
    """Column values of an ORM object, for a before/after comparison."""
    skip = set(exclude)
    out: Dict[str, Any] = {}
    for col in obj.__table__.columns:
        if col.name in skip:
            continue
        value = getattr(obj, col.name)
        out[col.name] = value.isoformat() if isinstance(value, datetime) else value
    return out


# ----------------------------------------------------------------------------------------------------------
# Audit hash chain
# ----------------------------------------------------------------------------------------------------------
def _row_digest(prev_hash: str, chain_index: int, row) -> str:
    material = json.dumps(
        [
            prev_hash, chain_index, row.id, _canonical_ts(row.timestamp), row.actor, row.actor_role,
            row.actor_id, row.auth_method, row.action, row.target_type, row.target_name, row.details, row.ip_address,
        ],
        ensure_ascii=False, separators=(",", ":"),
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def mark_audit_pending(db) -> None:
    """Called when an audit row is added to a session; the row is sealed once that session commits."""
    db.info[_AUDIT_PENDING] = True


def seal_audit_chain() -> int:
    """
    Gives every committed, not yet sealed audit row its place in the chain. Runs after each commit that added
    audit rows. Rows are chained in the order they are sealed, which is commit order, not id order: an id is
    taken when a row is flushed and a slower transaction can commit after a faster one that started later.
    Returns the number of rows sealed. Never raises: a sealing problem must not fail the request that was audited.
    """
    from app.models import AuditLog

    sealed = 0
    try:
        with _SEAL_LOCK:
            db = SessionLocal()
            try:
                last = (
                    db.query(AuditLog).filter(AuditLog.chain_index.isnot(None))
                    .order_by(AuditLog.chain_index.desc()).first()
                )
                prev_hash = last.row_hash if last else _GENESIS
                next_index = (last.chain_index + 1) if last else 1
                fresh_after = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=1)
                to_emit: List[Dict[str, Any]] = []
                pending = db.query(AuditLog).filter(AuditLog.chain_index.is_(None)).order_by(AuditLog.id.asc())
                for row in pending.yield_per(500):
                    digest = _row_digest(prev_hash, next_index, row)
                    row.prev_hash, row.row_hash, row.chain_index = prev_hash, digest, next_index
                    prev_hash, next_index, sealed = digest, next_index + 1, sealed + 1
                    # Rows that already existed before this feature are sealed as found, but not re-announced.
                    ts = row.timestamp.astimezone(timezone.utc).replace(tzinfo=None) if row.timestamp and row.timestamp.tzinfo else row.timestamp
                    if ts and ts >= fresh_after:
                        to_emit.append({
                            "event": "audit", "id": row.id, "chain_index": row.chain_index,
                            "timestamp": _canonical_ts(row.timestamp) + "Z", "actor": row.actor,
                            "actor_role": row.actor_role, "actor_id": row.actor_id, "auth_method": row.auth_method,
                            "action": row.action, "target_type": row.target_type, "target_name": row.target_name,
                            "details": row.details, "ip_address": row.ip_address, "row_hash": row.row_hash,
                        })
                if sealed:
                    db.commit()
                    for line in to_emit:
                        audit_logger.info(json.dumps(line, ensure_ascii=False))
            finally:
                db.close()
    except Exception as exc:  # pragma: no cover - defensive
        logger.error("Could not seal the audit chain: %s", exc)
    return sealed


def verify_audit_chain() -> Dict[str, Any]:
    """
    Recomputes the chain and reports the first place it does not hold. Detects an edited row, a deleted row in
    the middle, and rows inserted with a forged position. It cannot detect removal of the newest rows; compare
    against the copy held by the log collector for that.
    """
    from app.models import AuditLog

    seal_audit_chain()
    db = SessionLocal()
    try:
        checked = 0
        expected_prev: Optional[str] = None
        expected_index: Optional[int] = None
        problem: Optional[Dict[str, Any]] = None
        rows = db.query(AuditLog).filter(AuditLog.chain_index.isnot(None)).order_by(AuditLog.chain_index.asc())
        for row in rows.yield_per(1000):
            if expected_index is None:
                # The oldest surviving row: its predecessor may have been removed by a retention policy.
                expected_prev, expected_index = row.prev_hash, row.chain_index
            if row.chain_index != expected_index:
                problem = {"audit_id": row.id, "chain_index": row.chain_index,
                           "reason": f"gap in the chain: expected position {expected_index}, found {row.chain_index} (a row was removed)"}
                break
            if row.prev_hash != expected_prev:
                problem = {"audit_id": row.id, "chain_index": row.chain_index,
                           "reason": "this row does not follow the row before it (a row was removed or replaced)"}
                break
            if _row_digest(row.prev_hash, row.chain_index, row) != row.row_hash:
                problem = {"audit_id": row.id, "chain_index": row.chain_index,
                           "reason": "the row's content does not match its recorded hash (the row was edited)"}
                break
            expected_prev, expected_index, checked = row.row_hash, row.chain_index + 1, checked + 1
        unsealed = db.query(AuditLog).filter(AuditLog.chain_index.is_(None)).count()
        return {
            "status": "ok" if problem is None else "broken",
            "rows_checked": checked,
            "unsealed_rows": unsealed,
            "last_hash": expected_prev if problem is None else None,
            "problem": problem,
        }
    finally:
        db.close()


@event.listens_for(SessionLocal, "after_commit")
def _seal_after_commit(session) -> None:
    if session.info.pop(_AUDIT_PENDING, False):
        seal_audit_chain()


# ----------------------------------------------------------------------------------------------------------
# Run ledger
# ----------------------------------------------------------------------------------------------------------
@event.listens_for(SessionLocal, "after_flush")
def _record_finished_runs(session, flush_context) -> None:
    """Copies every run that has reached a final state into the ledger, in the same transaction."""
    from app.models import JobRun

    finished = [
        obj for obj in list(session.new) + list(session.dirty)
        if isinstance(obj, JobRun) and obj.id is not None and (obj.status or "") not in _RUN_ACTIVE_STATUSES
    ]
    if not finished:
        return
    try:
        _write_ledger_rows(session.connection(), finished)
    except Exception as exc:  # the ledger must never stop a run from being recorded
        logger.error("Could not write the run ledger: %s", exc)


def _write_ledger_rows(conn, runs) -> None:
    from app.models import Customer, Job, JobRun, RunLedger

    ledger = RunLedger.__table__
    runs_table = JobRun.__table__
    jobs_cache: Dict[int, Any] = {}
    for run in runs:
        if run.job_id not in jobs_cache:
            jobs_cache[run.job_id] = conn.execute(
                select(Job.name, Job.customer_id, Customer.name)
                .select_from(Job.__table__.outerjoin(Customer.__table__, Job.customer_id == Customer.id))
                .where(Job.id == run.job_id)
            ).first()
        job_row = jobs_cache[run.job_id]
        values = {
            "job_id": run.job_id,
            "job_name": job_row[0] if job_row else None,
            "customer_id": job_row[1] if job_row else None,
            "customer_name": job_row[2] if job_row else None,
            "trigger_type": run.trigger_type,
            "triggered_by": run.triggered_by,
            "triggered_file": run.triggered_file,
            "status": run.status,
            "exit_code": run.exit_code,
            "queued_at": run.queued_at,
            "started_at": run.started_at,
            "finished_at": run.finished_at,
            "duration_seconds": run.duration_seconds,
            "executed_on_server": run.executed_on_server,
            "executed_as_user": run.executed_as_user,
            "retry_attempt": run.retry_attempt,
            "parent_run_id": run.parent_run_id,
            "definition_sha256": run.definition_sha256,
            "error_message": (run.error_message or "")[:500] or None,
        }
        if run.ledger_id is not None:
            if not job_row:  # the job is being deleted with its runs: keep the names already recorded
                for key in ("job_name", "customer_id", "customer_name"):
                    values.pop(key)
            conn.execute(update(ledger).where(ledger.c.id == run.ledger_id).values(**values))
        else:
            result = conn.execute(insert(ledger).values(run_id=run.id, recorded_at=datetime.now(timezone.utc), **values))
            ledger_id = result.inserted_primary_key[0]
            conn.execute(update(runs_table).where(runs_table.c.id == run.id).values(ledger_id=ledger_id))
            # Tell the session the run already has this value, without marking the run as changed again.
            set_committed_value(run, "ledger_id", ledger_id)


def prune_run_ledger(db, retention_days: int) -> int:
    """Removes ledger rows older than the ledger's own retention period (0 = keep for ever)."""
    from app.models import RunLedger

    if retention_days <= 0:
        return 0
    cutoff = datetime.now(timezone.utc) - timedelta(days=retention_days)
    return db.query(RunLedger).filter(RunLedger.recorded_at < cutoff).delete(synchronize_session=False)


# ----------------------------------------------------------------------------------------------------------
# CSV export
# ----------------------------------------------------------------------------------------------------------
def _csv_cell(value: Any) -> Any:
    """A cell that starts with = + - or @ is run as a formula by spreadsheet programs; neutralize it."""
    if isinstance(value, datetime):
        return _canonical_ts(value) + "Z"
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


def csv_stream(columns: List[str], rows: Iterable[Any]) -> Iterator[str]:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(columns)
    yield buf.getvalue()
    for row in rows:
        buf.seek(0)
        buf.truncate(0)
        writer.writerow([_csv_cell(getattr(row, col, None)) for col in columns])
        yield buf.getvalue()
