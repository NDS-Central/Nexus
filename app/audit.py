"""
Audit trail and execution evidence.

Four things live here, kept out of security.py so that module stays about authentication:

1. The audit hash chain. Every audit row is "sealed" after it is committed: it gets a position in the chain
   (chain_index), the hash of the row before it (prev_hash) and its own hash (row_hash). Editing or deleting a
   sealed row breaks the chain, which verification reports. The hash is an HMAC under the audit chain key
   (AUDIT_CHAIN_KEY, or .audit_chain.key beside the other key files), so someone who can write to the database
   but cannot read that key cannot rebuild the chain. The chain must start at position 1, and the position it
   last reached is remembered, so removing rows at either end shows as well as removing them in the middle.

2. The outside copy. Each sealed row is written once as a JSON line to the "nexus.audit" logger, which has its
   own handlers (a JSON-only rotating file, standard output in a container, the Windows Application event
   log) and does not mix with the application log. Delivery is at-least-once: a row is marked as delivered
   only after it was written, and anything not marked is written again. A checkpoint line (rows, last
   position, last hash) is written with every verification, so the collector can prove both ends.

3. Before/after descriptions of a change, with large or possibly secret fields reduced to a hash.

4. The run ledger: permanent, write-once rows for every run, chained the same way as the audit trail. A
   "started" row is written when a run is claimed and a "final" row when it ends, so a run that was started
   always leaves evidence, including when its job (and with it the run's log) is deleted.
"""
from __future__ import annotations

import csv
import hashlib
import hmac
import io
import json
import logging
import logging.handlers
import os
import secrets
import sys
import threading
import time
from contextvars import ContextVar
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional, Tuple

from sqlalchemy import event, func, insert, select, text, update
from sqlalchemy import inspect as sa_inspect
from sqlalchemy.exc import IntegrityError, OperationalError

from sqlalchemy.orm.attributes import set_committed_value

from app.config import PROJECT_DIR, settings
from app.database import SessionLocal

logger = logging.getLogger("scheduler.audit")
audit_logger = logging.getLogger("nexus.audit")

# Address of the client of the request being handled, set by the HTTP middleware, so every audit event records
# it without each caller having to pass it.
request_client_ip: ContextVar[Optional[str]] = ContextVar("nexus_request_client_ip", default=None)

_SEAL_LOCK = threading.Lock()
_VERIFY_LOCK = threading.Lock()
_AUDIT_PENDING = "nexus_audit_pending"
_LEDGER_PENDING = "nexus_ledger_pending"
_REVISION_PENDING = "nexus_revision_pending"
_GENESIS = "0" * 64
_SEAL_BATCH = 500
_MAX_PROBLEMS = 50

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
def sha256_text(text_value: Optional[str]) -> Optional[str]:
    if text_value is None:
        return None
    return hashlib.sha256(str(text_value).encode("utf-8")).hexdigest()


# Version 1 hashed only type, path, inline content and arguments. Version 2 also covers where and as whom the
# job runs and the settings that change what it does. The version is part of the hashed text (the column is a
# fixed 64 characters, so it cannot carry a prefix); rows stamped before version 2 keep verifying through
# definition_hash_matches(), which tries the current form first and then the original one.
DEFINITION_HASH_VERSION = 2
_DEFINITION_V2_FIELDS = (
    "script_type", "script_path", "script_content", "arguments", "working_dir", "environment_vars",
    "execution_mode", "target_server", "run_as_credential_id", "credential_ids", "parameters_schema",
    "timeout_seconds", "max_retries", "retry_delay_seconds", "queue_id",
)


def job_definition_sha256(job, version: int = DEFINITION_HASH_VERSION) -> str:
    """Fingerprint of what a job would execute, stamped on each run so a run can be tied to a definition."""
    if version == 1:
        parts = [job.script_type or "", job.script_path or "", job.script_content or "", job.arguments or ""]
        return hashlib.sha256("\x1f".join(parts).encode("utf-8")).hexdigest()
    parts = ["definition-hash-v2"]
    for name in _DEFINITION_V2_FIELDS:
        value = getattr(job, name, None)
        parts.append(f"{name}={'' if value is None else value}")
    return hashlib.sha256("\x1f".join(parts).encode("utf-8")).hexdigest()


def definition_hash_matches(job, stored: Optional[str]) -> bool:
    """True when `stored` is this job's fingerprint in the current form or in the original (version 1) form."""
    if not stored:
        return False
    return stored in (job_definition_sha256(job), job_definition_sha256(job, version=1))


def _canonical_ts(value: Optional[datetime]) -> str:
    """Same text for the same instant whether the database returns it naive (SQLite) or aware (PostgreSQL)."""
    if value is None:
        return ""
    if value.tzinfo is not None:
        value = value.astimezone(timezone.utc).replace(tzinfo=None)
    return value.isoformat(timespec="microseconds")


def to_utc_naive(value: Optional[datetime]) -> Optional[datetime]:
    """
    A date filter as the database compares it: an aware value is converted to UTC, a value with no zone is
    taken to be UTC. On SQLite the comparison is on wall-clock text, so passing '-06:00' through unchanged
    selected a window six hours off without any error.
    """
    if value is None:
        return None
    if value.tzinfo is not None:
        value = value.astimezone(timezone.utc)
    return value.replace(tzinfo=None)


def filter_time(value: Optional[datetime]) -> Optional[datetime]:
    """to_utc_naive for SQLite (which stores no zone); aware UTC for PostgreSQL."""
    naive = to_utc_naive(value)
    if naive is None:
        return None
    return naive.replace(tzinfo=timezone.utc) if settings.is_postgres else naive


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
    text_value = str(value)
    return text_value if len(text_value) <= _MAX_VALUE_CHARS else text_value[:_MAX_VALUE_CHARS] + "..."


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


def _state_get(db, key: str, fallback=None):
    from app.models import SystemState
    row = db.query(SystemState).filter(SystemState.key == key).first()
    if row is None or not row.value:
        return fallback
    try:
        return json.loads(row.value)
    except ValueError:
        return fallback


def _state_set(db, key: str, value) -> None:
    from app.models import SystemState
    payload = json.dumps(value, ensure_ascii=False, default=str)
    row = db.query(SystemState).filter(SystemState.key == key).first()
    if row is None:
        db.add(SystemState(key=key, value=payload))
    else:
        row.value = payload


# ----------------------------------------------------------------------------------------------------------
# The outside copy: the "nexus.audit" logger and its own handlers
# ----------------------------------------------------------------------------------------------------------
class _WindowsEventLogHandler(logging.Handler):
    """Writes each line to the Windows Application event log (no extra package needed), where Windows Event
    Forwarding or a SIEM agent collects it and where the scheduler's own account cannot edit it afterwards."""

    def __init__(self, source: str):
        super().__init__()
        import ctypes
        from ctypes import wintypes
        self._wintypes = wintypes
        self._advapi = ctypes.WinDLL("advapi32", use_last_error=True)  # type: ignore[attr-defined]  # Windows only
        self._advapi.RegisterEventSourceW.restype = wintypes.HANDLE
        self._advapi.RegisterEventSourceW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR]
        self._advapi.ReportEventW.restype = wintypes.BOOL
        self._advapi.ReportEventW.argtypes = [
            wintypes.HANDLE, wintypes.WORD, wintypes.WORD, wintypes.DWORD, ctypes.c_void_p, wintypes.WORD,
            wintypes.DWORD, ctypes.POINTER(wintypes.LPCWSTR), ctypes.c_void_p,
        ]
        self._handle = self._advapi.RegisterEventSourceW(None, source)
        if not self._handle:
            raise OSError("RegisterEventSourceW failed")

    def emit(self, record: logging.LogRecord) -> None:
        try:
            message = self.format(record)[:31000]
            strings = (self._wintypes.LPCWSTR * 1)(message)
            event_type = 0x0002 if record.levelno >= logging.WARNING else 0x0004
            self._advapi.ReportEventW(self._handle, event_type, 0, 1000, None, 1, 0, strings, None)
        except Exception:
            self.handleError(record)


def audit_log_file() -> Optional[Path]:
    """Where the JSON-lines copy of the audit trail is written, or None when the file is switched off."""
    raw = (settings.AUDIT_LOG_DIR or "").strip()
    if raw.lower() in ("none", "off", "false"):
        return None
    folder = Path(raw) if raw else PROJECT_DIR / "logs" / "audit"
    return folder / "nexus_audit.jsonl"


def configure_audit_logger() -> List[str]:
    """
    Gives "nexus.audit" its own level and handlers and stops it passing lines to the application log. It used
    to have neither: under run.py the root logger stays at WARNING, so the lines were dropped altogether, and
    elsewhere they were mixed into the application log with a text prefix. Returns the sinks now in place.
    """
    sinks: List[str] = []
    for handler in list(audit_logger.handlers):
        if getattr(handler, "_nexus_audit_sink", False):
            audit_logger.removeHandler(handler)
            try:
                handler.close()
            except Exception:
                pass
    audit_logger.setLevel(logging.INFO)
    audit_logger.propagate = False
    formatter = logging.Formatter("%(message)s")

    def _add(handler: logging.Handler, label: str) -> None:
        handler.setFormatter(formatter)
        handler._nexus_audit_sink = True  # type: ignore[attr-defined]
        audit_logger.addHandler(handler)
        sinks.append(label)

    path = audit_log_file()
    if path is not None:
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            _add(logging.handlers.RotatingFileHandler(
                str(path), maxBytes=50 * 1024 * 1024, backupCount=20, encoding="utf-8", delay=True,
            ), f"file:{path}")
        except OSError as exc:
            logger.error("Audit log file %s cannot be used: %s", path, exc)
    if os.name == "nt":
        if settings.AUDIT_EVENT_LOG:
            try:
                _add(_WindowsEventLogHandler(settings.APP_NAME or "NexusOrchestrator"), "windows-event-log")
            except Exception as exc:
                logger.error("The Windows event log cannot be used for the audit trail: %s", exc)
    else:
        # In a container standard output is what the platform collects (Cloud Logging); a line that is JSON
        # and nothing else is stored there as structured fields.
        _add(logging.StreamHandler(sys.stdout), "stdout")
    return sinks


AUDIT_SINKS: List[str] = configure_audit_logger()


def outside_copy_is_independent() -> bool:
    """True when at least one sink is something the scheduler's own account cannot rewrite afterwards."""
    return any(s in ("windows-event-log", "stdout") for s in AUDIT_SINKS)


def _emit(line: Dict[str, Any], level: int = logging.INFO) -> None:
    audit_logger.log(level, json.dumps(line, ensure_ascii=False, default=str))


# ----------------------------------------------------------------------------------------------------------
# The chain key
# ----------------------------------------------------------------------------------------------------------
_chain_key_cache: Dict[str, Any] = {}
_chain_key_lock = threading.Lock()


def chain_key() -> Optional[bytes]:
    """
    The HMAC key for the hash chains, or None when there is none (the chain is then plain SHA-256, as before).
    Taken from AUDIT_CHAIN_KEY; otherwise from .audit_chain.key beside the other key files, which is created
    once, atomically and readable by its owner only.
    """
    with _chain_key_lock:
        if "key" in _chain_key_cache:
            return _chain_key_cache["key"]
        key: Optional[bytes] = None
        configured = (settings.AUDIT_CHAIN_KEY or "").strip()
        if len(configured) >= 16:
            key = configured.encode("utf-8")
        else:
            if configured:
                logger.error("AUDIT_CHAIN_KEY is shorter than 16 characters and is ignored.")
            from app.config import find_state_file, state_file_candidates
            key_file = find_state_file(".audit_chain.key")
            try:
                if key_file is None:
                    # Beside run.py when this account may write there; otherwise (a locked-down install
                    # folder, a read-only image) in the server's own data folder. Without the second place a
                    # locked-down install silently ran with an unkeyed audit chain.
                    last_error: Optional[OSError] = None
                    for candidate in state_file_candidates(".audit_chain.key"):
                        try:
                            candidate.parent.mkdir(parents=True, exist_ok=True)
                            fd = os.open(str(candidate), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                                handle.write(secrets.token_urlsafe(48))
                            key_file = candidate
                        except FileExistsError:
                            key_file = candidate  # another process created it between the check and the open
                        except OSError as create_err:
                            last_error = create_err
                            continue
                        break
                    if key_file is None:
                        raise last_error or OSError("no writable place for the audit chain key")
                    try:
                        from app import secret_files
                        secret_files.restrict_to_owner(key_file)
                    except Exception:
                        pass
                from app import secret_files as _secret_files
                existing = (_secret_files.read_protected_text(key_file) or "").strip()   # plain, or DPAPI-wrapped
                if len(existing) >= 32:
                    key = existing.encode("utf-8")
                else:
                    logger.error("%s is too short to be a chain key; the audit chain is not keyed.", key_file)
            except OSError as exc:
                logger.warning("No audit chain key (%s); the audit chain is plain SHA-256 until one is set.", exc)
        _chain_key_cache["key"] = key
        return key


def protect_audit_chain_key() -> Optional[str]:
    """For the server process at start: wraps a plain .audit_chain.key the way the session signing key is (DPAPI on Windows)."""
    if (settings.AUDIT_CHAIN_KEY or "").strip():
        return None
    from app import secret_files
    from app.config import find_state_file
    key_file = find_state_file(".audit_chain.key")
    if key_file is None:
        return None
    stored = key_file.read_text(encoding="utf-8").strip()
    if not stored or secret_files.is_dpapi_token(stored):
        return None
    secret_files.write_protected_text(key_file, stored)
    reset_chain_key_cache()
    return "The audit chain key file was re-written in protected form (owner-only, DPAPI on Windows)."


def reset_chain_key_cache() -> None:
    with _chain_key_lock:
        _chain_key_cache.clear()


def _digest(material: List[Any], key: Optional[bytes]) -> str:
    data = json.dumps(material, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if key:
        return hmac.new(key, data, hashlib.sha256).hexdigest()
    return hashlib.sha256(data).hexdigest()


# ----------------------------------------------------------------------------------------------------------
# Two chains, one mechanism
# ----------------------------------------------------------------------------------------------------------
def _audit_material(prev_hash: str, chain_index: int, row) -> List[Any]:
    get = row.__getitem__ if isinstance(row, dict) or hasattr(row, "keys") else (lambda name: getattr(row, name))
    return [
        prev_hash, chain_index, get("id"), _canonical_ts(get("timestamp")), get("actor"), get("actor_role"),
        get("actor_id"), get("auth_method"), get("action"), get("target_type"), get("target_name"), get("details"),
        get("ip_address"),
    ]


_LEDGER_HASHED_COLUMNS = (
    "id", "run_id", "run_key", "phase", "job_id", "job_name", "customer_id", "customer_name", "trigger_type",
    "triggered_by", "triggered_file", "status", "exit_code", "queued_at", "started_at", "finished_at",
    "duration_seconds", "executed_on_server", "executed_as_user", "retry_attempt", "parent_run_id",
    "definition_sha256", "job_version", "script_sha256", "override_note", "error_message", "recorded_at",
)


def _ledger_material(prev_hash: str, chain_index: int, row) -> List[Any]:
    get = row.__getitem__ if isinstance(row, dict) or hasattr(row, "keys") else (lambda name: getattr(row, name))
    out: List[Any] = [prev_hash, chain_index]
    for name in _LEDGER_HASHED_COLUMNS:
        value = get(name)
        out.append(_canonical_ts(value) if isinstance(value, datetime) else value)
    return out


_REVISION_HASHED_COLUMNS = (
    "id", "job_id", "job_name", "customer_id", "version", "action", "changed_fields", "definition_sha256",
    "author", "author_id", "auth_method", "approved_by", "approved_by_id", "approver_auth_method",
    "change_request_id", "note", "created_at",
)


def _revision_material(prev_hash: str, chain_index: int, row) -> List[Any]:
    # The snapshot text is left out on purpose: an administrator may reduce it to hashes (redaction), and the
    # definition hash, which is covered, still binds the version to what it defined.
    get = row.__getitem__ if isinstance(row, dict) or hasattr(row, "keys") else (lambda name: getattr(row, name))
    out: List[Any] = [prev_hash, chain_index]
    for name in _REVISION_HASHED_COLUMNS:
        value = get(name)
        out.append(_canonical_ts(value) if isinstance(value, datetime) else value)
    return out


class _Chain:
    def __init__(self, name: str, material: Callable[[str, int, Any], List[Any]], line: Callable[[Any], Dict[str, Any]]):
        self.name = name
        self.material = material
        self.line = line
        self.head_key = f"{name}_chain_head"       # {"index", "hash"}: where the chain last ended
        self.anchor_key = f"{name}_chain_anchor"   # {"index", "prev_hash"}: first row kept after a recorded prune

    @property
    def table(self):
        from app.models import AuditLog, JobRevision, RunLedger
        return {"audit": AuditLog, "ledger": RunLedger, "revision": JobRevision}[self.name].__table__

    def digest(self, prev_hash: str, chain_index: int, row, keyed: bool) -> Optional[str]:
        key = chain_key() if keyed else None
        if keyed and key is None:
            return None
        return _digest(self.material(prev_hash, chain_index, row), key)


def _audit_line(row) -> Dict[str, Any]:
    return {
        "event": "audit", "id": row["id"], "chain_index": row["chain_index"],
        "timestamp": _canonical_ts(row["timestamp"]) + "Z", "actor": row["actor"],
        "actor_role": row["actor_role"], "actor_id": row["actor_id"], "auth_method": row["auth_method"],
        "action": row["action"], "target_type": row["target_type"], "target_name": row["target_name"],
        "details": row["details"], "ip_address": row["ip_address"], "prev_hash": row["prev_hash"],
        "row_hash": row["row_hash"], "keyed": bool(row["chain_keyed"]),
    }


def _ledger_line(row) -> Dict[str, Any]:
    out: Dict[str, Any] = {"event": "run_ledger", "chain_index": row["chain_index"]}
    for name in _LEDGER_HASHED_COLUMNS:
        value = row[name]
        out[name] = (_canonical_ts(value) + "Z") if isinstance(value, datetime) else value
    out.update(prev_hash=row["prev_hash"], row_hash=row["row_hash"], keyed=bool(row["chain_keyed"]))
    return out


AUDIT_CHAIN = _Chain("audit", _audit_material, _audit_line)
LEDGER_CHAIN = _Chain("ledger", _ledger_material, _ledger_line)
# The version history of jobs. Not copied to the outside log (job_revisions has no exported_at); it is chained
# so an edited, removed or inserted version is found by the same check as the audit trail and run ledger.
REVISION_CHAIN = _Chain("revision", _revision_material, lambda row: {})


def _row_digest(prev_hash: str, chain_index: int, row, keyed: bool = False) -> Optional[str]:
    """Hash of one audit row at a position in the chain (plain SHA-256 unless keyed)."""
    return AUDIT_CHAIN.digest(prev_hash, chain_index, row, keyed)


def mark_audit_pending(db) -> None:
    """Called when an audit row is added to a session; the row is sealed once that session commits."""
    db.info[_AUDIT_PENDING] = True


def _take_chain_lock(db, chain: _Chain) -> Dict[str, Any]:
    """
    Makes sealing one-at-a-time across processes, not just across threads: a standby instance and the active
    one (or two revisions during a rollout) used to read the same chain end and collide. PostgreSQL takes a
    transaction-level advisory lock; SQLite's first write takes the database's single write lock, which is
    held until this transaction ends. Returns where the chain last ended, as recorded.
    """
    from app.models import SystemState
    state = SystemState.__table__
    now = datetime.now(timezone.utc)
    if settings.is_postgres:
        db.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": {"audit": 7340001, "ledger": 7340002}.get(chain.name, 7340003)})
    touched = db.execute(update(state).where(state.c.key == chain.head_key).values(updated_at=now))
    if not touched.rowcount:
        db.execute(insert(state).values(key=chain.head_key, value="", updated_at=now))
    raw = db.execute(select(state.c.value).where(state.c.key == chain.head_key)).scalar()
    try:
        return json.loads(raw) if raw else {}
    except ValueError:
        return {}


def _seal_batch(chain: _Chain) -> int:
    from app.models import SystemState
    table = chain.table
    state = SystemState.__table__
    db = SessionLocal()
    try:
        head = _take_chain_lock(db, chain)
        last = db.execute(
            select(table.c.chain_index, table.c.row_hash).where(table.c.chain_index.isnot(None))
            .order_by(table.c.chain_index.desc()).limit(1)
        ).first()
        prev_hash = last[1] if last else _GENESIS
        next_index = (last[0] + 1) if last else 1
        if head.get("index") and next_index <= int(head["index"]):
            # The chain is shorter than it was when it was last sealed: its newest rows were removed. Carry on
            # after the position it had reached, so the removed positions stay missing (and reported) for
            # good instead of being quietly taken by the next rows.
            next_index, prev_hash = int(head["index"]) + 1, head.get("hash") or prev_hash
        keyed = chain_key() is not None
        rows = db.execute(
            select(table).where(table.c.chain_index.is_(None)).order_by(table.c.id.asc()).limit(_SEAL_BATCH)
        ).mappings().all()
        for row in rows:
            digest = chain.digest(prev_hash, next_index, row, keyed)
            db.execute(
                update(table).where(table.c.id == row["id"], table.c.chain_index.is_(None))
                .values(prev_hash=prev_hash, row_hash=digest, chain_index=next_index, chain_keyed=keyed)
            )
            prev_hash, next_index = digest, next_index + 1
        if rows:
            db.execute(
                update(state).where(state.c.key == chain.head_key)
                .values(value=json.dumps({"index": next_index - 1, "hash": prev_hash}), updated_at=datetime.now(timezone.utc))
            )
        db.commit()
        return len(rows)
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def _seal(chain: _Chain) -> int:
    """
    Seals every committed, not yet sealed row of a chain, in bounded batches with a commit each (so a large
    backlog after an upgrade makes progress and is not held in memory). A collision with another sealer is
    retried. Never raises: a sealing problem must not fail the request that was audited; the rows stay
    unsealed, which verification reports as "incomplete" rather than "ok".
    """
    sealed = 0
    with _SEAL_LOCK:
        for attempt in range(5):
            try:
                while True:
                    count = _seal_batch(chain)
                    sealed += count
                    if count < _SEAL_BATCH:
                        return sealed
            except (IntegrityError, OperationalError) as exc:
                if attempt == 4:
                    logger.error("Could not seal the %s chain after %d attempts: %s", chain.name, attempt + 1, exc)
                    return sealed
                time.sleep(0.05 * (attempt + 1))
            except Exception as exc:  # pragma: no cover - defensive
                logger.error("Could not seal the %s chain: %s", chain.name, exc)
                return sealed
    return sealed


def deliver_outside_copy(max_rows: int = 5000) -> int:
    """
    Writes sealed rows that have not been delivered yet to the nexus.audit logger, then marks them. The line is
    written before the mark, so a crash in between sends the row again later (a duplicate is harmless: the
    position and hash identify the row) instead of never sending it. Never raises.
    """
    delivered = 0
    try:
        for chain in (AUDIT_CHAIN, LEDGER_CHAIN):
            table = chain.table
            while delivered < max_rows:
                db = SessionLocal()
                try:
                    rows = db.execute(
                        select(table).where(table.c.chain_index.isnot(None), table.c.exported_at.is_(None))
                        .order_by(table.c.chain_index.asc()).limit(_SEAL_BATCH)
                    ).mappings().all()
                    if not rows:
                        break
                    for row in rows:
                        _emit(chain.line(row))
                    db.execute(
                        update(table).where(table.c.id.in_([r["id"] for r in rows]))
                        .values(exported_at=datetime.now(timezone.utc))
                    )
                    db.commit()
                    delivered += len(rows)
                    if len(rows) < _SEAL_BATCH:
                        break
                finally:
                    db.close()
    except Exception as exc:
        logger.error("Could not deliver audit rows to the outside copy: %s", exc)
    return delivered


def seal_audit_chain() -> int:
    """
    Gives every committed, not yet sealed audit row its place in the chain and writes it to the outside copy.
    Runs after each commit that added audit rows. Rows are chained in the order they are sealed, which is
    commit order, not id order: an id is taken when a row is flushed and a slower transaction can commit after
    a faster one that started later. Returns the number of rows sealed. Never raises.
    """
    sealed = _seal(AUDIT_CHAIN)
    deliver_outside_copy()
    return sealed


def mark_revision_pending(db) -> None:
    """Called when a job version row is added to a session; the row is sealed once that session commits."""
    db.info[_REVISION_PENDING] = True


def seal_revision_chain() -> int:
    return _seal(REVISION_CHAIN)


def seal_ledger_chain() -> int:
    sealed = _seal(LEDGER_CHAIN)
    deliver_outside_copy()
    return sealed


@event.listens_for(SessionLocal, "after_commit")
def _seal_after_commit(session) -> None:
    audit_pending = session.info.pop(_AUDIT_PENDING, False)
    ledger_pending = session.info.pop(_LEDGER_PENDING, False)
    if session.info.pop(_REVISION_PENDING, False):
        _seal(REVISION_CHAIN)
    if audit_pending:
        _seal(AUDIT_CHAIN)
    if ledger_pending:
        _seal(LEDGER_CHAIN)
    if audit_pending or ledger_pending:
        deliver_outside_copy()


@event.listens_for(SessionLocal, "after_rollback")
def _forget_after_rollback(session) -> None:
    session.info.pop(_AUDIT_PENDING, None)
    session.info.pop(_LEDGER_PENDING, None)
    session.info.pop(_REVISION_PENDING, None)


# ----------------------------------------------------------------------------------------------------------
# Verification
# ----------------------------------------------------------------------------------------------------------
def _problem(chain: _Chain, kind: str, row_id: Optional[int], chain_index: Optional[int], reason: str) -> Dict[str, Any]:
    return {
        "chain": chain.name, "kind": kind, "key": f"{chain.name}:{kind}:{chain_index}",
        f"{chain.name}_id": row_id, "chain_index": chain_index, "reason": reason,
    }


def _verify_one(db, chain: _Chain, since: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Recomputes one chain. Unlike before it does not stop at the first break: it notes the break, carries on
    from what the next row itself says, and so still checks every row after it. It reports an edited row, a
    removed row in the middle, a row placed with a forged position, removal of the oldest rows (the chain must
    begin at position 1, or at the anchor a recorded prune left) and removal of the newest ones (the chain is
    shorter than it was last known to be).
    """
    table = chain.table
    problems: List[Dict[str, Any]] = []
    checked = 0
    anchor = _state_get(db, chain.anchor_key, None)
    if since:
        expected_index, expected_prev = int(since["index"]) + 1, since["hash"]
        anchor_row = db.execute(
            select(table.c.id, table.c.row_hash).where(table.c.chain_index == int(since["index"]))
        ).first()
        if anchor_row is None or anchor_row[1] != since["hash"]:
            problems.append(_problem(
                chain, "checkpoint", anchor_row[0] if anchor_row else None, int(since["index"]),
                "the row the last check ended on has been changed or removed since",
            ))
    elif anchor:
        expected_index, expected_prev = int(anchor["index"]), anchor["prev_hash"]
    else:
        expected_index, expected_prev = 1, _GENESIS
    start_index = expected_index

    query = select(table).where(table.c.chain_index.isnot(None))
    if since:
        query = query.where(table.c.chain_index > int(since["index"]))
    rows = db.execute(query.order_by(table.c.chain_index.asc(), table.c.id.asc()).execution_options(yield_per=1000)).mappings()
    last_index: Optional[int] = int(since["index"]) if since else None
    last_hash: Optional[str] = since["hash"] if since else None
    key_missing_reported = False
    for row in rows:
        index = row["chain_index"]
        if index != expected_index:
            if len(problems) < _MAX_PROBLEMS:
                if checked == 0 and index > expected_index and not since:
                    reason = (f"the chain begins at position {index}, not {start_index}: "
                              f"the {index - start_index} oldest row(s) were removed")
                elif index > expected_index:
                    reason = f"gap in the chain: expected position {expected_index}, found {index} ({index - expected_index} row(s) removed)"
                else:
                    reason = f"position {index} appears where {expected_index} was expected (a row was inserted with a forged position)"
                problems.append(_problem(chain, "gap", row["id"], index, reason))
            expected_prev = row["prev_hash"]
        elif row["prev_hash"] != expected_prev:
            if len(problems) < _MAX_PROBLEMS:
                problems.append(_problem(chain, "link", row["id"], index,
                                         "this row does not follow the row before it (a row was removed or replaced)"))
        keyed = bool(row["chain_keyed"])
        digest = chain.digest(row["prev_hash"], index, row, keyed)
        if digest is None:
            if not key_missing_reported and len(problems) < _MAX_PROBLEMS:
                problems.append(_problem(chain, "key", row["id"], index,
                                         "this row is keyed but the audit chain key is not available, so it cannot be checked"))
                key_missing_reported = True
        elif digest != row["row_hash"]:
            if len(problems) < _MAX_PROBLEMS:
                problems.append(_problem(chain, "edited", row["id"], index,
                                         "the row's content does not match its recorded hash (the row was edited)"))
        expected_prev, expected_index, checked = row["row_hash"], index + 1, checked + 1
        last_index, last_hash = index, row["row_hash"]

    head = _state_get(db, chain.head_key, None) or {}
    if head.get("index") and (last_index or 0) < int(head["index"]):
        problems.append(_problem(
            chain, "tail", None, int(head["index"]),
            f"the chain last ended at position {head['index']} and now ends at {last_index or 0}: "
            f"the newest row(s) were removed",
        ))
    cutoff = datetime.now(timezone.utc) - timedelta(seconds=60)
    time_col = {"audit": "timestamp", "ledger": "recorded_at", "revision": "created_at"}[chain.name]
    time_col = table.c[time_col]
    unsealed = db.execute(select(func.count()).select_from(table).where(table.c.chain_index.is_(None))).scalar() or 0
    stale_unsealed = db.execute(
        select(func.count()).select_from(table).where(table.c.chain_index.is_(None), time_col < filter_time(cutoff))
    ).scalar() or 0
    return {
        "rows_checked": checked, "unsealed_rows": unsealed, "stale_unsealed_rows": stale_unsealed,
        "last_index": last_index, "last_hash": last_hash, "problems": problems,
    }


def _acknowledged(db) -> Dict[str, Any]:
    return _state_get(db, "audit_chain_acknowledged", {}) or {}


def verify_audit_chain(full: bool = True) -> Dict[str, Any]:
    """
    Checks the audit trail and the run ledger. full=True recomputes both chains from the first row; otherwise
    only the rows since the last successful check (and that the row that check ended on is unchanged).

    status: "ok"; "incomplete" when rows have been waiting to be sealed for more than a minute (they are not
    protected until they are); "broken" when any row was edited, removed or inserted. Breaks an administrator
    has acknowledged are listed separately and do not count.
    """
    _seal(AUDIT_CHAIN)
    _seal(LEDGER_CHAIN)
    _seal(REVISION_CHAIN)
    deliver_outside_copy()
    db = SessionLocal()
    try:
        checkpoint = _state_get(db, "audit_verify_checkpoint", None) if not full else None
        scope = "full"
        parts: Dict[str, Dict[str, Any]] = {}
        for chain in (AUDIT_CHAIN, LEDGER_CHAIN, REVISION_CHAIN):
            since = (checkpoint or {}).get(chain.name) if checkpoint else None
            if since and since.get("index") and since.get("hash"):
                scope = "since_last_check"
            else:
                since = None
            parts[chain.name] = _verify_one(db, chain, since)
        acknowledged = _acknowledged(db)
        problems: List[Dict[str, Any]] = []
        known: List[Dict[str, Any]] = []
        for chain_name in ("audit", "ledger", "revision"):
            for item in parts[chain_name]["problems"]:
                (known if item["key"] in acknowledged else problems).append(item)
        incomplete = any(parts[c]["stale_unsealed_rows"] for c in parts)
        status = "broken" if problems else ("incomplete" if incomplete else "ok")
        main = parts["audit"]
        return {
            "status": status,
            "scope": scope,
            "keyed": chain_key() is not None,
            "rows_checked": main["rows_checked"],
            "unsealed_rows": main["unsealed_rows"],
            "last_index": main["last_index"],
            "last_hash": main["last_hash"] if status != "broken" else None,
            "problem": problems[0] if problems else None,
            "problems": problems[:_MAX_PROBLEMS],
            "acknowledged": known,
            "ledger": {k: parts["ledger"][k] for k in ("rows_checked", "unsealed_rows", "last_index", "last_hash")},
            "revisions": {k: parts["revision"][k] for k in ("rows_checked", "unsealed_rows", "last_index", "last_hash")},
            "ledger_rows_missing": count_runs_without_ledger(db),
            "outside_copy": list(AUDIT_SINKS),
        }
    finally:
        db.close()


def record_verification(result: Dict[str, Any], principal=None) -> None:
    """
    Leaves a record of a check: AUDIT_CHAIN_VERIFIED with what it covered when it passed, AUDIT_CHAIN_INCOMPLETE
    when rows are stuck unsealed, AUDIT_CHAIN_BROKEN once for each break not reported before (not once per
    call). On a pass it stores the checkpoint the next check starts from and writes it to the outside copy.
    """
    from app.security import log_audit_event

    db = SessionLocal()
    try:
        status = result.get("status")
        if status == "broken":
            reported = set(_state_get(db, "audit_chain_reported", []) or [])
            fresh = [p for p in result.get("problems", []) if p["key"] not in reported]
            for item in fresh:
                log_audit_event(
                    db, principal, "AUDIT_CHAIN_BROKEN", {"audit": "audit_log", "ledger": "run_ledger"}.get(item["chain"], "job_revision"),
                    str(item.get("audit_id") or item.get("ledger_id") or item.get("revision_id") or ""), json.dumps(item), commit=False,
                )
                _emit({"event": "audit_chain_broken", **item}, logging.WARNING)
            if fresh:
                _state_set(db, "audit_chain_reported", sorted(reported | {p["key"] for p in fresh})[-2000:])
                db.commit()
            return
        detail = {
            "scope": result.get("scope"), "rows_checked": result.get("rows_checked"),
            "last_index": result.get("last_index"), "last_hash": result.get("last_hash"),
            "ledger": result.get("ledger"), "revisions": result.get("revisions"), "unsealed_rows": result.get("unsealed_rows"),
            "acknowledged_breaks": len(result.get("acknowledged") or []),
        }
        action = "AUDIT_CHAIN_VERIFIED" if status == "ok" else "AUDIT_CHAIN_INCOMPLETE"
        log_audit_event(db, principal, action, "audit_log", None, json.dumps(detail), commit=False)
        if status == "ok":
            _state_set(db, "audit_chain_reported", [])   # a break that comes back later is reported again
            now = datetime.now(timezone.utc).isoformat()
            previous = _state_get(db, "audit_verify_checkpoint", {}) or {}
            checkpoint = {
                "at": now,
                "last_full_at": now if result.get("scope") == "full" else previous.get("last_full_at"),
                "audit": {"index": result.get("last_index"), "hash": result.get("last_hash")},
                "ledger": {"index": (result.get("ledger") or {}).get("last_index"), "hash": (result.get("ledger") or {}).get("last_hash")},
                "revision": {"index": (result.get("revisions") or {}).get("last_index"), "hash": (result.get("revisions") or {}).get("last_hash")},
            }
            _state_set(db, "audit_verify_checkpoint", checkpoint)
            _emit({"event": "audit_checkpoint", **checkpoint, "rows_checked": result.get("rows_checked")})
        db.commit()
    except Exception as exc:
        db.rollback()
        logger.error("Could not record the audit chain check: %s", exc)
    finally:
        db.close()


def verify_and_record(principal=None, full: Optional[bool] = None) -> Dict[str, Any]:
    """One check at a time. full=None chooses: everything while the trail is small enough, else since the last check."""
    if not _VERIFY_LOCK.acquire(blocking=False):
        return {"status": "busy", "detail": "A check of the audit trail is already running."}
    try:
        if full is None:
            db = SessionLocal()
            try:
                from app.models import AuditLog
                total = db.query(func.count(AuditLog.id)).scalar() or 0
            finally:
                db.close()
            full = total <= settings.AUDIT_VERIFY_FULL_MAX_ROWS
        result = verify_audit_chain(full=full)
        record_verification(result, principal)
        return result
    finally:
        _VERIFY_LOCK.release()


def run_scheduled_verification() -> Dict[str, Any]:
    """
    The periodic check, for the scheduler to call (hourly and at start) from a worker thread. It seals anything
    left unsealed, delivers anything not yet in the outside copy, writes ledger rows that were missed, then
    verifies: from the last checkpoint normally, the whole of both chains once a day. The result is recorded
    (and a break raises a security alert through the audit row). Never raises.
    """
    try:
        try:
            catch_up_run_ledger()
        except Exception as exc:
            logger.error("Run ledger catch-up failed: %s", exc)
        _seal(AUDIT_CHAIN)
        _seal(LEDGER_CHAIN)
        _seal(REVISION_CHAIN)
        deliver_outside_copy(max_rows=50000)
        db = SessionLocal()
        try:
            checkpoint = _state_get(db, "audit_verify_checkpoint", None) or {}
        finally:
            db.close()
        full = True
        last_full = checkpoint.get("last_full_at")
        if last_full:
            try:
                age = datetime.now(timezone.utc) - datetime.fromisoformat(last_full)
                full = age > timedelta(hours=24)
            except ValueError:
                full = True
        return verify_and_record(None, full=full)
    except Exception as exc:
        logger.error("Scheduled audit chain check failed: %s", exc)
        return {"status": "error", "detail": str(exc)}


def acknowledge_break(key: str, reason: str, principal) -> Dict[str, Any]:
    """
    Records that an administrator has looked at a break and why it is accepted (a restore from backup, a
    repair). The break stays listed, but later checks no longer stop on it, so rows after it are judged on
    their own. The acknowledgement is itself an audit row.
    """
    from app.security import log_audit_event

    db = SessionLocal()
    try:
        acknowledged = _acknowledged(db)
        acknowledged[key] = {
            "reason": reason, "by": getattr(principal, "username", None), "at": datetime.now(timezone.utc).isoformat(),
        }
        _state_set(db, "audit_chain_acknowledged", acknowledged)
        log_audit_event(db, principal, "AUDIT_CHAIN_BREAK_ACKNOWLEDGED", "audit_log", key, reason, commit=False)
        db.commit()
        return acknowledged[key]
    finally:
        db.close()


# ----------------------------------------------------------------------------------------------------------
# Run ledger
# ----------------------------------------------------------------------------------------------------------
def _run_key(run) -> str:
    stamp = run.queued_at or run.started_at or run.finished_at
    return f"{run.id}:{_canonical_ts(stamp) or 'none'}"[:80]


def _write_ledger_rows(conn, runs, phase: str = "final", deleted: bool = False) -> int:
    """
    Writes one ledger row per run for the state the run is in now. Rows are never updated: a run gets a
    "started" row and a "final" row, and one more only if its recorded outcome later changes. (run_key, status)
    is unique, and an existing row is looked for first, so writing the same thing twice adds nothing. Raises on
    a database error; the session hook wraps each run in a savepoint, the catch-up lets the error stop it.
    """
    from app.models import Customer, Job, JobRun, RunLedger

    ledger = RunLedger.__table__
    runs_table = JobRun.__table__
    jobs_cache: Dict[int, Any] = {}
    written = 0
    for run in runs:
        status = "deleted" if deleted else run.status
        run_key = _run_key(run)
        existing = conn.execute(
            select(ledger.c.id).where(ledger.c.run_key == run_key, ledger.c.status == status)
        ).first()
        if existing is None and phase == "final" and not deleted and run.ledger_id is not None:
            # A run recorded before run_key existed: its row is the one ledger_id points at.
            legacy = conn.execute(select(ledger.c.id, ledger.c.status, ledger.c.run_key).where(ledger.c.id == run.ledger_id)).first()
            if legacy is not None and legacy[1] == status and legacy[2] is None:
                existing = (legacy[0],)
        if existing is None:
            if run.job_id not in jobs_cache:
                jobs_cache[run.job_id] = conn.execute(
                    select(Job.name, Job.customer_id, Customer.name)
                    .select_from(Job.__table__.outerjoin(Customer.__table__, Job.customer_id == Customer.id))
                    .where(Job.id == run.job_id)
                ).first()
            job_row = jobs_cache[run.job_id]
            if not job_row:
                # The job is being deleted with its runs: take the names an earlier row of this run recorded.
                job_row = conn.execute(
                    select(ledger.c.job_name, ledger.c.customer_id, ledger.c.customer_name)
                    .where(ledger.c.run_key == run_key).order_by(ledger.c.id.desc()).limit(1)
                ).first()
            error_message = (run.error_message or "")[:500] or None
            if deleted:
                error_message = (f"The run's record was deleted while it was '{run.status}' (its job was deleted); "
                                 "nothing further could be recorded for it.")
            result = conn.execute(insert(ledger).values(
                run_id=run.id, run_key=run_key, phase=phase, recorded_at=datetime.now(timezone.utc),
                job_id=run.job_id,
                job_name=job_row[0] if job_row else None,
                customer_id=job_row[1] if job_row else None,
                customer_name=job_row[2] if job_row else None,
                trigger_type=run.trigger_type, triggered_by=run.triggered_by, triggered_file=run.triggered_file,
                status=status, exit_code=run.exit_code, queued_at=run.queued_at, started_at=run.started_at,
                finished_at=run.finished_at, duration_seconds=run.duration_seconds,
                executed_on_server=run.executed_on_server, executed_as_user=run.executed_as_user,
                retry_attempt=run.retry_attempt, parent_run_id=run.parent_run_id,
                definition_sha256=run.definition_sha256, job_version=getattr(run, "job_version", None),
                script_sha256=getattr(run, "script_sha256", None), override_note=getattr(run, "override_note", None),
                error_message=error_message,
            ))
            ledger_id = result.inserted_primary_key[0]
            written += 1
        else:
            ledger_id = existing[0]
        if phase == "final" and not deleted and run.ledger_id != ledger_id:
            conn.execute(update(runs_table).where(runs_table.c.id == run.id).values(ledger_id=ledger_id))
            # Tell the session the run already has this value, without marking the run as changed again.
            set_committed_value(run, "ledger_id", ledger_id)
    return written


def _status_changed(obj) -> bool:
    try:
        return sa_inspect(obj).attrs.status.history.has_changes()
    except Exception:
        return True


@event.listens_for(SessionLocal, "after_flush")
def _record_run_events(session, flush_context) -> None:
    """
    Writes the ledger rows for runs whose state changed in this flush, in the same transaction: "started" for a
    run that became running, "final" for one that reached an end state, and a closing row for a run whose
    record is being deleted before it had one (its job was deleted while it was queued or running).

    Each run is written inside a savepoint. Without one, a failed ledger statement on PostgreSQL aborted the
    whole transaction, and the commit that followed silently became a rollback of the run's own result. With
    it, a ledger failure undoes only the ledger statements; the run keeps no ledger_id and the periodic
    catch-up writes the row later.
    """
    from app.models import JobRun

    work: List[Tuple[Any, str, bool]] = []
    new_objects = set(session.new)
    for obj in list(session.new) + list(session.dirty):
        if not isinstance(obj, JobRun) or obj.id is None:
            continue
        if obj not in new_objects and not _status_changed(obj):
            continue
        status = obj.status or ""
        if status == "running":
            work.append((obj, "started", False))
        elif status not in _RUN_ACTIVE_STATUSES:
            work.append((obj, "final", False))
    for obj in list(session.deleted):
        if isinstance(obj, JobRun) and obj.id is not None and obj.ledger_id is None:
            # A finished run that somehow has no ledger row yet gets its real outcome recorded; a run deleted
            # while still queued or running gets a row that says so.
            work.append((obj, "final", (obj.status or "") in _RUN_ACTIVE_STATUSES))
    if not work:
        return
    conn = session.connection()
    for run, phase, deleted in work:
        try:
            with conn.begin_nested():
                _write_ledger_rows(conn, [run], phase=phase, deleted=deleted)
            session.info[_LEDGER_PENDING] = True
        except Exception as exc:
            logger.error("Could not write the run ledger for run %s (%s); the catch-up will retry it: %s", run.id, phase, exc)


def record_run_claimed(db, run) -> None:
    """
    For the dispatcher: call right after a run has been claimed (set to 'running'). The claim is a bulk UPDATE,
    which the session hook above does not see, so the "started" ledger row is written here. Never raises.
    """
    try:
        conn = db.connection()
        with conn.begin_nested():
            _write_ledger_rows(conn, [run], phase="started")
        db.info[_LEDGER_PENDING] = True
    except Exception as exc:
        logger.error("Could not write the 'started' ledger row for run %s: %s", getattr(run, "id", "?"), exc)


def count_runs_without_ledger(db) -> int:
    """Finished runs that have no ledger row (a ledger write that failed and has not been caught up yet)."""
    from app.models import JobRun
    return db.query(func.count(JobRun.id)).filter(
        JobRun.status.notin_(list(_RUN_ACTIVE_STATUSES)), JobRun.ledger_id.is_(None)
    ).scalar() or 0


def catch_up_run_ledger(limit: int = 5000) -> int:
    """
    Writes the ledger row for finished runs that have none. It used to run only when the server started, so a
    single failed ledger write on a service that runs for months was never made good, and the run could then
    age out with no permanent record.
    """
    from sqlalchemy.orm import defer
    from app.models import JobRun

    total = 0
    db = SessionLocal()
    try:
        while total < limit:
            batch = (
                db.query(JobRun).options(defer(JobRun.stdout), defer(JobRun.stderr))
                .filter(JobRun.status.notin_(list(_RUN_ACTIVE_STATUSES)), JobRun.ledger_id.is_(None))
                .order_by(JobRun.id.asc()).limit(200).all()
            )
            if not batch:
                break
            _write_ledger_rows(db.connection(), batch)
            db.commit()
            db.expunge_all()
            total += len(batch)
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()
    if total:
        logger.info("Run ledger: recorded %d finished run(s) that had no ledger row.", total)
        _seal(LEDGER_CHAIN)
    return total


def effective_ledger_retention_days(retention_days: int) -> int:
    """The retention actually applied: never shorter than the evidence floor unless that is explicitly allowed."""
    if retention_days <= 0:
        return 0
    if settings.RUN_LEDGER_ALLOW_SHORT_RETENTION:
        return retention_days
    return max(retention_days, settings.RUN_LEDGER_MIN_RETENTION_DAYS)


def prune_run_ledger(db, retention_days: int) -> int:
    """
    Removes ledger rows older than the ledger's own retention period (0 = keep for ever), in the caller's
    transaction. A retention below RUN_LEDGER_MIN_RETENTION_DAYS is raised to it, so a mistyped (or malicious)
    setting cannot erase the evidence overnight. What was removed is recorded in a RUN_LEDGER_PRUNED audit
    row: how many rows, their id and time range and a digest of their hashes; and the position the chain now
    starts at is stored, so verification accepts this removal and no other.
    """
    from app.models import RunLedger
    from app.security import log_audit_event

    days = effective_ledger_retention_days(retention_days)
    if days <= 0:
        return 0
    if days != retention_days:
        logger.warning(
            "RUN_LEDGER_RETENTION_DAYS=%s is below the minimum of %s days; %s days is applied "
            "(set RUN_LEDGER_ALLOW_SHORT_RETENTION=true if the shorter period is intended).",
            retention_days, settings.RUN_LEDGER_MIN_RETENTION_DAYS, days,
        )
    cutoff = filter_time(datetime.now(timezone.utc) - timedelta(days=days))
    ledger = RunLedger.__table__
    # Held until the caller commits, so a sealer cannot append (or read the chain end) while rows are removed and the anchor moves.
    _take_chain_lock(db, LEDGER_CHAIN)
    # Rows are removed from the old end of the chain only: everything before the first row that is being
    # kept. (Chain order is commit order, which can differ slightly from recorded_at order; removing by date
    # alone could take a row out of the middle and that would rightly show as a break.)
    first_kept_index = db.execute(
        select(func.min(ledger.c.chain_index)).where(ledger.c.chain_index.isnot(None), ledger.c.recorded_at >= cutoff)
    ).scalar()
    doomed_query = (
        select(ledger.c.id, ledger.c.run_id, ledger.c.recorded_at, ledger.c.chain_index, ledger.c.row_hash)
        .where(ledger.c.recorded_at < cutoff)
    )
    if first_kept_index is not None:
        doomed_query = doomed_query.where((ledger.c.chain_index.is_(None)) | (ledger.c.chain_index < first_kept_index))
    doomed = db.execute(doomed_query.order_by(ledger.c.id.asc())).all()
    if not doomed:
        return 0
    digest = hashlib.sha256()
    for row in doomed:
        digest.update(f"{row[0]}:{row[3]}:{row[4] or ''}\n".encode("utf-8"))
    ids = [row[0] for row in doomed]
    for start in range(0, len(ids), 500):
        db.execute(ledger.delete().where(ledger.c.id.in_(ids[start:start + 500])))
    first_kept = db.execute(
        select(ledger.c.chain_index, ledger.c.prev_hash).where(ledger.c.chain_index.isnot(None))
        .order_by(ledger.c.chain_index.asc()).limit(1)
    ).first()
    if first_kept is not None:
        _state_set(db, LEDGER_CHAIN.anchor_key, {"index": first_kept[0], "prev_hash": first_kept[1]})
    else:
        last_index = max((row[3] or 0) for row in doomed)
        last_hash = next((row[4] for row in reversed(doomed) if row[3] == last_index), _GENESIS)
        _state_set(db, LEDGER_CHAIN.anchor_key, {"index": last_index + 1, "prev_hash": last_hash or _GENESIS})
    manifest = {
        "rows": len(doomed), "retention_days": days, "configured_days": retention_days,
        "first_ledger_id": ids[0], "last_ledger_id": ids[-1],
        "first_run_id": min(row[1] for row in doomed), "last_run_id": max(row[1] for row in doomed),
        "oldest_recorded_at": _canonical_ts(min(row[2] for row in doomed)) + "Z",
        "newest_recorded_at": _canonical_ts(max(row[2] for row in doomed)) + "Z",
        "sha256_of_removed_rows": digest.hexdigest(),
    }
    log_audit_event(db, None, "RUN_LEDGER_PRUNED", "run_ledger", None, json.dumps(manifest), commit=False)
    return len(doomed)


# Tells the scheduler that this function writes the RUN_LEDGER_PRUNED audit row itself (with the manifest).
setattr(prune_run_ledger, "records_its_own_audit", True)


# ----------------------------------------------------------------------------------------------------------
# Exports
# ----------------------------------------------------------------------------------------------------------
_FORMULA_STARTS = ("=", "+", "-", "@", "\t", "\r", "|")


def _csv_cell(value: Any) -> Any:
    """
    A cell that starts with = + - or @ is run as a formula by spreadsheet programs; neutralize it. Leading
    spaces and line breaks are looked past, because some programs trim them and still evaluate what follows.
    """
    if isinstance(value, datetime):
        return _canonical_ts(value) + "Z"
    if isinstance(value, str) and (value[:1] in _FORMULA_STARTS or value.lstrip(" \n")[:1] in _FORMULA_STARTS):
        return "'" + value
    return value


def csv_stream(columns: List[str], rows: Iterable[Any]) -> Iterator[str]:
    """The simple form: header then one line per row. Kept for callers that already hold the rows."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(columns)
    yield buf.getvalue()
    for row in rows:
        buf.seek(0)
        buf.truncate(0)
        writer.writerow([_csv_cell(getattr(row, col, None)) for col in columns])
        yield buf.getvalue()


def _raw_value(value: Any) -> Any:
    return (_canonical_ts(value) + "Z") if isinstance(value, datetime) else value


def export_stream(
    *,
    model,
    columns: List[str],
    conditions: List[Any],
    fmt: str,
    manifest: Dict[str, Any],
    on_finish: Optional[Callable[[Dict[str, Any]], None]] = None,
    batch_size: int = 1000,
) -> Iterator[str]:
    """
    Streams every matching row as CSV (for a spreadsheet; formula-like cells are escaped) or as JSON lines
    (raw values, null kept apart from empty, so the hash chain can be recomputed from the file).

    Rows are read in keyset batches, each on a session of its own that is closed before anything is sent, so
    no cursor, transaction or pooled connection is held while a client reads slowly or stops reading. Output
    goes out one batch at a time, not one row at a time. The stream ends with a manifest: who exported what
    with which filters, how many rows, the first and last chain position, the last row hash and the SHA-256 of
    everything before the manifest, so a file can be shown to be complete and unaltered. on_finish is called
    with the rows actually written and that digest, whether the download completed or was cut off.
    """
    table = model.__table__
    key_col = table.c.id
    digest = hashlib.sha256()
    written = 0
    first_chain: Optional[int] = None
    last_chain: Optional[int] = None
    last_hash: Optional[str] = None
    completed = False
    has_chain = "chain_index" in table.c

    def _out(text_value: str) -> str:
        digest.update(text_value.encode("utf-8"))
        return text_value

    try:
        if fmt == "csv":
            buf = io.StringIO()
            csv.writer(buf).writerow(columns)
            yield _out(buf.getvalue())
        last_id = 0
        while True:
            db = SessionLocal()
            try:
                rows = db.execute(
                    select(table).where(*conditions, key_col > last_id).order_by(key_col.asc()).limit(batch_size)
                ).mappings().all()
            finally:
                db.close()
            if not rows:
                break
            last_id = rows[-1]["id"]
            buf = io.StringIO()
            writer = csv.writer(buf)
            for row in rows:
                if fmt == "csv":
                    writer.writerow([_csv_cell(row.get(col)) for col in columns])
                else:
                    buf.write(json.dumps({col: _raw_value(row.get(col)) for col in columns}, ensure_ascii=False) + "\n")
                if has_chain and row.get("chain_index") is not None:
                    first_chain = row["chain_index"] if first_chain is None else min(first_chain, row["chain_index"])
                    if last_chain is None or row["chain_index"] > last_chain:
                        last_chain, last_hash = row["chain_index"], row.get("row_hash")
            written += len(rows)
            yield _out(buf.getvalue())
        full_manifest = dict(
            manifest, format=fmt, rows=written, first_chain_index=first_chain, last_chain_index=last_chain,
            last_row_hash=last_hash, body_sha256=digest.hexdigest(),
            generated_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        )
        completed = True
        if fmt == "csv":
            buf = io.StringIO()
            csv.writer(buf).writerow(["#manifest", json.dumps(full_manifest, ensure_ascii=False, default=str)])
            yield buf.getvalue()
        else:
            yield json.dumps({"manifest": full_manifest}, ensure_ascii=False, default=str) + "\n"
    finally:
        if on_finish is not None:
            try:
                on_finish({"rows": written, "body_sha256": digest.hexdigest(), "completed": completed})
            except Exception as exc:  # the record of the export must not break the export
                logger.error("Could not record the end of an export: %s", exc)


def record_export_finished(action_prefix: str, target_type: str, principal, filters: Dict[str, Any], fmt: str) -> Callable[[Dict[str, Any]], None]:
    """An on_finish for export_stream: writes <PREFIX>_COMPLETED or <PREFIX>_ABORTED with the rows really sent."""
    def _finish(outcome: Dict[str, Any]) -> None:
        from app.security import log_audit_event
        db = SessionLocal()
        try:
            log_audit_event(
                db, principal, f"{action_prefix}_{'COMPLETED' if outcome['completed'] else 'ABORTED'}", target_type, None,
                json.dumps({"format": fmt, "filters": filters, "rows_written": outcome["rows"],
                            "body_sha256": outcome["body_sha256"]}, default=str),
                commit=False,
            )
            db.commit()
        finally:
            db.close()
    return _finish


def verify_export_lines(lines: Iterable[str], key: Optional[bytes] = None) -> Dict[str, Any]:
    """
    Offline check of a JSON-lines audit export: recomputes every row hash and the links between rows, and
    compares the body digest and row count with the manifest. Usage: python -m app.audit verify-export FILE
    """
    digest = hashlib.sha256()
    rows = 0
    problems: List[str] = []
    manifest: Optional[Dict[str, Any]] = None
    previous: Optional[Dict[str, Any]] = None
    for raw in lines:
        if not raw.strip():
            continue
        obj = json.loads(raw)
        if "manifest" in obj and len(obj) == 1:
            manifest = obj["manifest"]
            continue
        digest.update(raw.encode("utf-8") if raw.endswith("\n") else (raw + "\n").encode("utf-8"))
        rows += 1
        if obj.get("chain_index") is None:
            problems.append(f"row id {obj.get('id')} is not sealed")
            continue
        row = dict(obj)
        stamp = row.get("timestamp")
        row["timestamp"] = datetime.fromisoformat(stamp[:-1]) if isinstance(stamp, str) and stamp.endswith("Z") else None
        keyed = bool(row.get("chain_keyed"))
        if keyed and not key:
            problems.append(f"row {row['chain_index']} is keyed; pass the audit chain key to check it")
        else:
            expected = _digest(_audit_material(row.get("prev_hash") or "", row["chain_index"], row), key if keyed else None)
            if expected != row.get("row_hash"):
                problems.append(f"row {row['chain_index']} (id {row.get('id')}) does not match its hash")
        if previous is not None and row["chain_index"] == previous["chain_index"] + 1 and row.get("prev_hash") != previous.get("row_hash"):
            problems.append(f"row {row['chain_index']} does not follow row {previous['chain_index']}")
        previous = row
    if manifest is None:
        problems.append("the file has no manifest: it is incomplete or was cut short")
    else:
        if manifest.get("rows") != rows:
            problems.append(f"the manifest says {manifest.get('rows')} row(s); the file has {rows}")
        if manifest.get("body_sha256") != digest.hexdigest():
            problems.append("the file's content does not match the digest in its manifest")
    return {"rows": rows, "problems": problems, "manifest": manifest, "ok": not problems}


if __name__ == "__main__":  # pragma: no cover
    if len(sys.argv) >= 3 and sys.argv[1] == "verify-export":
        key_text = os.getenv("AUDIT_CHAIN_KEY", "").strip()
        with open(sys.argv[2], "r", encoding="utf-8", newline="") as handle:
            outcome = verify_export_lines(handle, key_text.encode("utf-8") if key_text else None)
        print(json.dumps(outcome, indent=2, default=str))
        sys.exit(0 if outcome["ok"] else 1)
    print("usage: python -m app.audit verify-export <export.jsonl>")
    sys.exit(2)
