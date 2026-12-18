import asyncio
import fnmatch
import json
import os
import re
import shutil
import time
from datetime import datetime, timedelta, timezone
import logging
from pathlib import Path
from typing import Optional, Set, Dict, Tuple, List, Any
from croniter import croniter
from sqlalchemy import or_

from app.config import settings
from app.database import get_db_context
from app.models import (
    Job, JobRun, Customer, BatchQueue, HolidayCalendar, MaintenanceWindow,
    Credential, GlobalVariable, SystemState
)
from app.executor import run_script, RunAsAccount, cancel_live_run, get_live_run_snapshot
from app.audit import job_definition_sha256, prune_run_ledger
from app.leader import SchedulerLease
from app import isolation
from app.security import log_audit_event, vault_crypto
from app.license_service import automatic_runs_blocked

logger = logging.getLogger("scheduler.engine")

DAY_NAME_TO_WEEKDAY = {
    "mon": 0, "monday": 0, "0": 0,
    "tue": 1, "tues": 1, "tuesday": 1, "1": 1,
    "wed": 2, "wednesday": 2, "2": 2,
    "thu": 3, "thur": 3, "thurs": 3, "thursday": 3, "3": 3,
    "fri": 4, "friday": 4, "4": 4,
    "sat": 5, "saturday": 5, "5": 5,
    "sun": 6, "sunday": 6, "6": 6,
}


# How long one look at a watched folder may take before the scheduler stops waiting for it.
FOLDER_SCAN_TIMEOUT_SECONDS = 30


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def scan_watch_folder(folder: str, pattern: str) -> List[Tuple[str, float]]:
    """Files in a watched folder that match the pattern, as (full path, modified time). Runs on a worker thread."""
    root = Path(folder)
    if not root.exists() or not root.is_dir():
        return []
    found: List[Tuple[str, float]] = []
    for entry in root.iterdir():
        try:
            if entry.is_file() and fnmatch.fnmatch(entry.name, pattern):
                found.append((str(entry.resolve()), entry.stat().st_mtime))
        except OSError:
            continue  # the file went away between listing and reading it
    return found


def files_ready(paths: List[str]) -> List[str]:
    """Which of these files have finished being written. Runs on a worker thread."""
    return [p for p in paths if is_file_ready(Path(p))]


def ensure_utc(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _to_local_naive(dt_utc: datetime) -> datetime:
    """UTC -> local wall-clock time (no tzinfo), using the operating system's DST rules for that date."""
    return ensure_utc(dt_utc).astimezone().replace(tzinfo=None, fold=0)


def _local_naive_to_utc_after(local_naive: datetime, after_utc: datetime) -> Optional[datetime]:
    """
    Local wall-clock time -> UTC, using the UTC offset in force ON THAT DATE (so a run computed before a
    daylight-saving change still fires at the same wall-clock time after it). Returns None when the result
    would not be later than `after_utc`: during the repeated hour when clocks go back, a wall-clock time can
    map to a moment already passed, and returning it would make the job fire again and again.
    """
    for fold in (0, 1):
        cand = local_naive.replace(fold=fold).astimezone(timezone.utc)
        if cand > after_utc:
            return cand
    return None


def parse_allowed_weekdays(allowed_days: Optional[str]) -> Optional[Set[int]]:
    """
    Parses strings like 'mon,tue,wed,thu,fri', 'm-f', 'weekdays', '1,3,5' into Python weekday ints (0=Mon..6=Sun).
    Returns None if all 7 days are allowed.
    """
    if not allowed_days or not allowed_days.strip():
        return None
    raw = allowed_days.strip().lower()
    if raw in ("all", "*", "everyday", "daily"):
        return None
    if raw in ("m-f", "mon-fri", "weekdays"):
        return {0, 1, 2, 3, 4}
    if raw in ("weekends", "sat-sun"):
        return {5, 6}

    days: Set[int] = set()
    for part in re.split(r"[,\s;]+", raw):
        part = part.strip()
        if not part:
            continue
        if part in DAY_NAME_TO_WEEKDAY:
            days.add(DAY_NAME_TO_WEEKDAY[part])
    return days if days else None


def is_date_holiday(local_dt: datetime, holiday_entries: List[Tuple[str, str]]) -> Tuple[bool, Optional[str]]:
    """Checks whether local_dt matches an exact 'YYYY-MM-DD' or recurring '*-MM-DD' holiday."""
    if not holiday_entries:
        return False, None
    exact_str = local_dt.strftime("%Y-%m-%d")
    annual_str = f"*-{local_dt.strftime('%m-%d')}"
    for pattern, h_name in holiday_entries:
        if pattern == exact_str or pattern == annual_str:
            return True, h_name
    return False, None


def is_day_permitted(
    dt_utc: datetime,
    allowed_weekdays: Optional[Set[int]],
    holiday_entries: List[Tuple[str, str]],
    holiday_behavior: str = "skip",
) -> bool:
    local_dt = ensure_utc(dt_utc).astimezone()
    if allowed_weekdays is not None and local_dt.weekday() not in allowed_weekdays:
        return False
    if holiday_entries and (holiday_behavior or "skip").lower() != "ignore":
        is_hol, _ = is_date_holiday(local_dt, holiday_entries)
        if is_hol:
            return False
    return True


def parse_interval_to_seconds(val: Optional[str]) -> Optional[int]:
    """Parses intervals like '15m', '2h', '30s', '1d', '300' into integer seconds."""
    if not val:
        return None
    val_str = str(val).strip().lower()
    if val_str.isdigit():
        return int(val_str)

    match = re.match(r"^(\d+)\s*([a-z]+)$", val_str)
    if not match:
        try:
            return int(float(val_str))
        except ValueError:
            return None

    num = int(match.group(1))
    unit = match.group(2)
    if unit in ("s", "sec", "secs", "second", "seconds"):
        return num
    elif unit in ("m", "min", "mins", "minute", "minutes"):
        return num * 60
    elif unit in ("h", "hr", "hrs", "hour", "hours"):
        return num * 3600
    elif unit in ("d", "day", "days"):
        return num * 86400
    return None


def get_holiday_entries_for_job(db, job: Job) -> List[Tuple[str, str]]:
    cal_id = job.holiday_calendar_id
    if not cal_id and job.customer_id:
        cust = db.query(Customer).filter(Customer.id == job.customer_id).first()
        if cust and cust.default_holiday_calendar_id:
            cal_id = cust.default_holiday_calendar_id
    if not cal_id:
        return []
    cal = db.query(HolidayCalendar).filter(HolidayCalendar.id == cal_id).first()
    if not cal or not cal.dates:
        return []
    return [(d.date_str.strip(), d.name) for d in cal.dates]


def calculate_next_run(
    schedule_type: str,
    schedule_value: Optional[str],
    from_time: Optional[datetime] = None,
    allowed_days: Optional[str] = None,
    holiday_entries: Optional[List[Tuple[str, str]]] = None,
    holiday_behavior: str = "skip",
) -> Optional[datetime]:
    """
    Calculates next execution timestamp (UTC) respecting:
      - Intervals ('15m', '2h', '300s')
      - Daily HH:MM schedules ('08:30', '17:00')
      - Cron expressions ('0 8 * * 1-5')
      - Allowed days of the week (e.g. M-F or specific weekdays)
      - Optional Holiday Calendars ('skip', 'next_business_day', or 'ignore')
    """
    if not schedule_value or schedule_type in ("manual", "file_watch"):
        return None

    base_utc = ensure_utc(from_time) or utcnow()
    # Wall-clock arithmetic is done on naive local datetimes and converted per candidate, so each result uses
    # the UTC offset valid on its own date. (A fixed "current offset" tzinfo is an hour wrong across DST changes.)
    base_local = _to_local_naive(base_utc)
    allowed_wd = parse_allowed_weekdays(allowed_days)
    hols = holiday_entries or []
    h_behavior = (holiday_behavior or "skip").lower()

    try:
        if schedule_type == "interval":
            seconds = parse_interval_to_seconds(schedule_value)
            if not seconds or seconds <= 0:
                return None
            candidate = base_utc + timedelta(seconds=seconds)
            # Advance past disallowed weekdays or holidays
            for _ in range(400):
                if is_day_permitted(candidate, allowed_wd, hols, h_behavior):
                    return candidate
                next_midnight_local = (_to_local_naive(candidate) + timedelta(days=1)).replace(
                    hour=0, minute=0, second=0, microsecond=0
                )
                candidate = _local_naive_to_utc_after(next_midnight_local, candidate) or (candidate + timedelta(days=1))
            return candidate

        elif schedule_type == "daily":
            parts = schedule_value.strip().split(":")
            hour = int(parts[0])
            minute = int(parts[1]) if len(parts) > 1 else 0
            cand_local = base_local.replace(hour=hour, minute=minute, second=0, microsecond=0)
            if cand_local <= base_local:
                cand_local += timedelta(days=1)

            for _ in range(400):
                cand_utc = _local_naive_to_utc_after(cand_local, base_utc)
                if cand_utc is not None and is_day_permitted(cand_utc, allowed_wd, hols, h_behavior):
                    return cand_utc
                cand_local += timedelta(days=1)
            return None

        elif schedule_type == "cron":
            cron = croniter(schedule_value, base_local)
            for _ in range(500):
                next_local = cron.get_next(datetime).replace(tzinfo=None)
                next_utc = _local_naive_to_utc_after(next_local, base_utc)
                if next_utc is None:
                    continue

                if allowed_wd is not None and next_local.weekday() not in allowed_wd:
                    continue

                if hols and h_behavior != "ignore":
                    is_hol, _ = is_date_holiday(next_local, hols)
                    if is_hol:
                        if h_behavior == "next_business_day":
                            # Defer this holiday run to the same HH:MM on the next valid business day
                            deferred_local = next_local + timedelta(days=1)
                            for _ in range(30):
                                def_utc = _local_naive_to_utc_after(deferred_local, base_utc)
                                if def_utc is not None and is_day_permitted(def_utc, allowed_wd, hols, "skip"):
                                    return def_utc
                                deferred_local += timedelta(days=1)
                        # If 'skip', continue loop to next regular cron match
                        continue

                return next_utc

    except Exception as e:
        logger.error(f"Failed to calculate next run for type '{schedule_type}' value '{schedule_value}': {e}")
        return None
    return None


def calculate_job_next_run(db, job: Job, from_time: Optional[datetime] = None) -> Optional[datetime]:
    hols = get_holiday_entries_for_job(db, job)
    return calculate_next_run(
        schedule_type=job.schedule_type,
        schedule_value=job.schedule_value,
        from_time=from_time,
        allowed_days=job.allowed_days,
        holiday_entries=hols,
        holiday_behavior=job.holiday_behavior or "skip",
    )


def substitute_variables(text: Optional[str], variables: Dict[str, str]) -> Optional[str]:
    if not text or not variables:
        return text

    def _replacer(match):
        key = match.group(1).strip()
        return str(variables.get(key, match.group(0)))

    return re.sub(r"\{\{\s*([A-Za-z0-9_.:-]+)\s*\}\}", _replacer, text)


def resolve_job_log_retention(job: Job, cust: Optional[Customer] = None) -> Tuple[int, int, str]:
    """
    Resolves (effective_days, effective_max_runs, source) using Job -> Client -> System inheritance.
    A value of 0 means unlimited for that dimension; None inherits from the next tier.
    """
    if job.log_retention_days is not None:
        eff_days = max(0, int(job.log_retention_days))
    elif cust is not None and cust.default_log_retention_days is not None:
        eff_days = max(0, int(cust.default_log_retention_days))
    else:
        eff_days = max(0, int(settings.LOG_RETENTION_DAYS))

    if job.log_retention_max_runs is not None:
        eff_max_runs = max(0, int(job.log_retention_max_runs))
    elif cust is not None and cust.default_log_retention_max_runs is not None:
        eff_max_runs = max(0, int(cust.default_log_retention_max_runs))
    else:
        eff_max_runs = max(0, int(settings.LOG_RETENTION_MAX_RUNS_PER_JOB))

    if job.log_retention_days is not None or job.log_retention_max_runs is not None:
        source = "job"
    elif cust is not None and (cust.default_log_retention_days is not None or cust.default_log_retention_max_runs is not None):
        source = "client"
    else:
        source = "system"

    return eff_days, eff_max_runs, source


def prune_job_runs(db, job_id: Optional[int] = None) -> Dict[str, int]:
    """
    Prunes finished JobRun logs (never active 'running' or 'queued' runs) according to each job's
    resolved log_retention_max_runs (iteration cap) and log_retention_days (age cap).
    """
    now = utcnow()
    deleted_by_count = 0
    deleted_by_age = 0

    if job_id is not None:
        target_job = db.query(Job).filter(Job.id == job_id).first()
        jobs = [target_job] if target_job else []
    else:
        jobs = db.query(Job).all()

    if not jobs:
        return {"deleted_total": 0, "deleted_by_count": 0, "deleted_by_age": 0, "jobs_evaluated": 0}

    cust_ids = {j.customer_id for j in jobs if j.customer_id}
    cust_map = (
        {c.id: c for c in db.query(Customer).filter(Customer.id.in_(cust_ids)).all()}
        if cust_ids
        else {}
    )

    for job in jobs:
        cust = cust_map.get(job.customer_id) if job.customer_id else None
        eff_days, eff_max_runs, _ = resolve_job_log_retention(job, cust)
        if eff_days <= 0 and eff_max_runs <= 0:
            continue

        rows = (
            db.query(JobRun.id, JobRun.finished_at, JobRun.started_at, JobRun.queued_at)
            .filter(JobRun.job_id == job.id, JobRun.status.notin_(["running", "queued"]))
            .order_by(JobRun.id.desc())
            .all()
        )
        if not rows:
            continue

        count_ids: List[int] = []
        age_ids: List[int] = []
        cutoff = (now - timedelta(days=eff_days)) if eff_days > 0 else None

        for idx, (r_id, fin_dt, st_dt, q_dt) in enumerate(rows):
            if eff_max_runs > 0 and idx >= eff_max_runs:
                count_ids.append(r_id)
                continue
            if cutoff is not None:
                ref_dt = ensure_utc(fin_dt or st_dt or q_dt)
                if ref_dt is not None and ref_dt < cutoff:
                    age_ids.append(r_id)

        for id_list, kind in ((count_ids, "count"), (age_ids, "age")):
            for i in range(0, len(id_list), 500):
                chunk = id_list[i : i + 500]
                removed = (
                    db.query(JobRun)
                    .filter(JobRun.id.in_(chunk))
                    .delete(synchronize_session=False)
                )
                if kind == "count":
                    deleted_by_count += removed
                else:
                    deleted_by_age += removed

    return {
        "deleted_total": deleted_by_count + deleted_by_age,
        "deleted_by_count": deleted_by_count,
        "deleted_by_age": deleted_by_age,
        "jobs_evaluated": len(jobs),
    }


def _hhmm_to_minutes(hhmm: Optional[str]) -> Optional[int]:
    if not hhmm or ":" not in hhmm:
        return None
    try:
        h, m = hhmm.strip().split(":", 1)
        return int(h) * 60 + int(m)
    except Exception:
        return None


def is_maintenance_window_active_now(mw: MaintenanceWindow, at_utc: Optional[datetime] = None) -> bool:
    """Evaluates whether a one-time or recurring weekly Maintenance/Blackout Window is active right now."""
    if not mw or not mw.is_active:
        return False
    now_u = ensure_utc(at_utc) or utcnow()
    wtype = (mw.window_type or "weekly").lower()

    if wtype == "one_time":
        st = ensure_utc(mw.start_at)
        en = ensure_utc(mw.end_at)
        return bool(st and en and st <= now_u < en)

    # Weekly recurring window in local server time
    local_dt = now_u.astimezone()
    st_mins = _hhmm_to_minutes(mw.start_time)
    en_mins = _hhmm_to_minutes(mw.end_time)
    if st_mins is None or en_mins is None:
        return False

    allowed_wd = parse_allowed_weekdays(mw.days_of_week)
    cur_mins = local_dt.hour * 60 + local_dt.minute
    today_wd = local_dt.weekday()

    if st_mins < en_mins:
        if allowed_wd is not None and today_wd not in allowed_wd:
            return False
        return st_mins <= cur_mins < en_mins
    elif st_mins > en_mins:
        # Spans midnight (e.g. 23:00 -> 03:00)
        if cur_mins >= st_mins:
            return allowed_wd is None or today_wd in allowed_wd
        if cur_mins < en_mins:
            prev_wd = (today_wd - 1) % 7
            return allowed_wd is None or prev_wd in allowed_wd
    return False


def find_matching_maintenance_window(
    db,
    job: Job,
    cust: Optional[Customer] = None,
    at_utc: Optional[datetime] = None,
) -> Optional[MaintenanceWindow]:
    """Returns the first active MaintenanceWindow matching this job's client folder & target server, if any."""
    now_u = ensure_utc(at_utc) or utcnow()
    eff_server = (job.target_server or (cust.default_target_server if cust else None) or "localhost").strip().lower()
    active_windows = db.query(MaintenanceWindow).filter(MaintenanceWindow.is_active == True).all()
    for mw in active_windows:
        if not is_maintenance_window_active_now(mw, now_u):
            continue
        if mw.customer_id is not None and mw.customer_id != job.customer_id:
            continue
        if mw.target_server_pattern:
            pat = mw.target_server_pattern.strip().lower()
            if pat and not fnmatch.fnmatch(eff_server, pat):
                continue
        return mw
    return None


def list_active_maintenance_window_names(db, at_utc: Optional[datetime] = None) -> List[str]:
    now_u = ensure_utc(at_utc) or utcnow()
    windows = db.query(MaintenanceWindow).filter(MaintenanceWindow.is_active == True).all()
    return [w.name for w in windows if is_maintenance_window_active_now(w, now_u)]


def is_file_ready(file_path: Path) -> bool:
    """Verifies that a file is finished writing and not locked by another process."""
    if not file_path.exists():
        return False
    try:
        initial_size = file_path.stat().st_size
        time.sleep(0.25)
        if file_path.stat().st_size != initial_size:
            return False
        with open(file_path, "rb"):
            pass
        return True
    except Exception:
        return False


class JobSchedulerEngine:
    def __init__(self):
        self._running: bool = False
        self._loop_task: Optional[asyncio.Task] = None
        self._file_watcher_task: Optional[asyncio.Task] = None
        self._queue_dispatcher_task: Optional[asyncio.Task] = None

        self._running_jobs: Set[int] = set()
        # Track active running JobRun IDs per queue_id (0 = unqueued default)
        self._active_runs_by_queue: Dict[int, Set[int]] = {}
        self._processed_files: Dict[Tuple[int, str], float] = {}
        self._queue_wakeup: Optional[asyncio.Event] = None
        # Strong references to running job tasks (asyncio only keeps weak ones) + what to stop at shutdown.
        self._job_tasks: Set[asyncio.Task] = set()
        self._retry_tasks: Set[asyncio.Task] = set()
        self._active_run_ids: Set[int] = set()
        # Single-scheduler lease (app/leader.py): the three loops run only while this process holds it.
        self._lease: Optional[SchedulerLease] = None
        self._leader_task: Optional[asyncio.Task] = None
        self._is_leader: bool = False
        self._stopping: bool = False
        # Runs this process stopped itself (shutdown, or losing the lease), as opposed to an operator's Stop.
        self._interrupted_run_ids: Set[int] = set()
        self._scans_in_flight: Set[str] = set()

    @property
    def is_running(self) -> bool:
        return self._running

    @property
    def is_leader(self) -> bool:
        return self._is_leader

    @property
    def role(self) -> str:
        if not self._running:
            return "stopped"
        return "active" if self._is_leader else "standby"

    def get_queue_stats(self, queue_id: int) -> Tuple[int, int]:
        """Returns (active_running_count, waiting_queued_count) for a BatchQueue."""
        running_cnt = len(self._active_runs_by_queue.get(queue_id, set()))
        with get_db_context() as db:
            q = db.query(BatchQueue).filter(BatchQueue.id == queue_id).first()
            if not q:
                return running_cnt, 0
            waiting_cnt = db.query(JobRun).filter(
                JobRun.status == "queued",
                JobRun.queue_name == q.name
            ).count()
        return running_cnt, waiting_cnt

    def start(self):
        if self._running:
            return
        self._running = True
        self._stopping = False
        self._queue_wakeup = asyncio.Event()
        self._lease = SchedulerLease()
        self._leader_task = asyncio.create_task(self._leadership_loop())

    def _start_loops(self) -> None:
        self._loop_task = asyncio.create_task(self._scheduler_loop())
        self._file_watcher_task = asyncio.create_task(self._file_watcher_loop())
        self._queue_dispatcher_task = asyncio.create_task(self._queue_dispatcher_loop())
        logger.info("NexusOrchestrator loops (Schedule, File Watcher, Batch Queue Dispatcher, Downtime Monitor) started.")

    async def _stop_loops(self) -> None:
        for task in (self._loop_task, self._file_watcher_task, self._queue_dispatcher_task):
            if task:
                task.cancel()
                try:
                    await task
                except asyncio.CancelledError:
                    pass
        self._loop_task = self._file_watcher_task = self._queue_dispatcher_task = None

    async def _leadership_loop(self) -> None:
        """
        Runs the scheduler loops only while this process holds the single-scheduler lease. Without the lease the
        process is a standby: it serves the console and API and keeps trying to take over.
        """
        lease = self._lease
        assert lease is not None
        last_reason = None
        while self._running:
            if settings.SCHEDULER_SINGLE_INSTANCE_LOCK:
                acquired, reason = await asyncio.to_thread(lease.try_acquire)
            else:
                acquired, reason = True, "single-instance lock is disabled"
            if not acquired:
                if reason.split(";")[0] != last_reason:
                    last_reason = reason.split(";")[0]
                    logger.warning(f"Scheduler on STANDBY (no jobs will be started by this process): {reason}")
                await asyncio.sleep(min(5.0, max(1.0, lease.ttl / 6.0)))
                continue

            last_reason = None
            logger.info(f"This process is now the active scheduler ({lease.instance_id}): {reason}.")
            if settings.SCHEDULER_SINGLE_INSTANCE_LOCK:
                lease.start_heartbeat()
            self._is_leader = True
            self._start_loops()
            while self._running and not lease.lost.is_set():
                await asyncio.sleep(1.0)
            if not self._running:
                return
            # The lease was lost while running: another process is, or is about to be, the scheduler. Stop
            # everything here so the two never run the same job.
            logger.error("Scheduler lease LOST: stopping this process's schedules and running jobs; returning to standby.")
            self._is_leader = False
            await self._stop_loops()
            await self._interrupt_running_jobs("scheduler handover")
            lease.reset_after_loss()

    async def _interrupt_running_jobs(self, actor: str) -> None:
        """Stops scripts this process is running. Left alone they would keep running with nobody watching them."""
        if not self._job_tasks:
            return
        for rid in list(self._active_run_ids):
            try:
                self._interrupted_run_ids.add(rid)
                if cancel_live_run(rid, actor=actor):
                    logger.warning(f"{actor}: stopping running job (run_id={rid}).")
            except Exception as stop_err:
                logger.error(f"{actor}: could not stop run {rid}: {stop_err}")
        _, still_running = await asyncio.wait(list(self._job_tasks), timeout=30)
        if still_running:
            logger.error(f"{actor}: {len(still_running)} job(s) did not finish recording their result in time.")

    async def stop(self):
        if not self._running:
            return
        self._running = False
        self._stopping = True
        if self._queue_wakeup:
            self._queue_wakeup.set()
        if self._leader_task:
            self._leader_task.cancel()
            try:
                await self._leader_task
            except asyncio.CancelledError:
                pass
            self._leader_task = None
        await self._stop_loops()

        for retry_task in list(self._retry_tasks):
            retry_task.cancel()

        # Runs stopped here are recorded as interrupted failures; their alert, retry and on-failure chain are
        # carried out at the next start (see _recover_interrupted_runs).
        await self._interrupt_running_jobs("server shutdown")
        self._is_leader = False
        if self._lease is not None:
            await asyncio.to_thread(self._lease.release)
        logger.info("NexusOrchestrator stopped.")

    def _record_heartbeat(self, db, now: datetime) -> Optional[datetime]:
        hb = db.query(SystemState).filter(SystemState.key == "last_heartbeat_at").first()
        prev_dt: Optional[datetime] = None
        if hb and hb.value:
            try:
                prev_dt = ensure_utc(datetime.fromisoformat(hb.value))
            except Exception:
                prev_dt = None
        if not hb:
            hb = SystemState(key="last_heartbeat_at", value=now.isoformat())
            db.add(hb)
        else:
            hb.value = now.isoformat()
        return prev_dt

    async def check_and_recover_missed_jobs(self) -> Dict[str, int]:
        """
        Detects jobs that missed their scheduled execution while the server was down or offline,
        applying each job's misfire_policy ('run_once_immediately', 'run_within_grace', 'skip_and_log').
        """
        now = utcnow()
        recovered_runs = 0
        logged_missed = 0
        runs_to_enqueue: List[Tuple[int, str]] = []
        threshold = timedelta(seconds=settings.MISFIRE_THRESHOLD_SECONDS)

        with get_db_context() as db:
            prev_hb = self._record_heartbeat(db, now)
            overdue_cutoff = now - threshold

            overdue_jobs = db.query(Job).filter(
                Job.is_enabled == True,
                Job.schedule_type.in_(["cron", "interval", "daily"]),
                Job.next_run_at != None
            ).all()

            for job in overdue_jobs:
                next_dt = ensure_utc(job.next_run_at)
                if not next_dt or next_dt > overdue_cutoff:
                    continue

                # Skip if customer folder is paused
                if job.customer_id:
                    cust = db.query(Customer).filter(Customer.id == job.customer_id).first()
                    if cust and cust.is_paused:
                        continue

                overdue_seconds = (now - next_dt).total_seconds()
                policy = (job.misfire_policy or "run_once_immediately").lower()

                should_execute_recovery = False
                if policy == "run_once_immediately":
                    should_execute_recovery = True
                elif policy == "run_within_grace":
                    grace = job.misfire_grace_seconds or 14400
                    should_execute_recovery = overdue_seconds <= grace
                elif policy == "skip_and_log":
                    should_execute_recovery = False
                else:
                    should_execute_recovery = True

                # Advance next_run_at to future so we only recover/log ONCE even if multiple cycles were missed
                job.next_run_at = calculate_job_next_run(db, job, from_time=now)

                if should_execute_recovery:
                    recovered_runs += 1
                    runs_to_enqueue.append((job.id, "misfire_recovery"))
                    logger.warning(
                        f"Downtime Misfire Recovery: Job #{job.id} ('{job.name}') missed run at {next_dt.isoformat()} "
                        f"({int(overdue_seconds)}s late). Enqueueing immediate catch-up execution."
                    )
                else:
                    logged_missed += 1
                    missed_rec = JobRun(
                        job_id=job.id,
                        trigger_type="missed_downtime",
                        status="missed",
                        queued_at=now,
                        started_at=now,
                        finished_at=now,
                        duration_seconds=0.0,
                        exit_code=None,
                        error_message=(
                            f"Missed scheduled execution at {next_dt.isoformat()} ({int(overdue_seconds)}s overdue; "
                            f"policy='{policy}', last_heartbeat='{prev_hb.isoformat() if prev_hb else 'unknown'}')."
                        )
                    )
                    db.add(missed_rec)
                    job.last_status = "missed"
                    logger.warning(
                        f"Downtime Missed Run Logged: Job #{job.id} ('{job.name}') skipped per policy '{policy}'."
                    )

        for jid, trig in runs_to_enqueue:
            await self.enqueue_job(jid, trigger_type=trig)

        return {"recovered": recovered_runs, "missed_logged": logged_missed}

    async def _recover_interrupted_runs(self) -> int:
        """
        Runs that were executing when the server stopped (a crash, a restart or a deploy) are failures like any
        other: the job's status is updated, the failure alert is sent, and the job's own retry and on-failure
        settings are applied. Covers both rows still marked 'running' (unclean stop) and rows a clean shutdown
        recorded as interrupted.
        """
        interrupted: List[Dict[str, Any]] = []
        with get_db_context() as db:
            rows = db.query(JobRun).filter(
                or_(JobRun.status == "running", JobRun.recovery_pending == True)  # noqa: E712
            ).order_by(JobRun.id.asc()).all()
            for run in rows:
                if run.status == "running":
                    run.status = "failed"
                    run.finished_at = utcnow()
                    run.error_message = "Interrupted: the server stopped or restarted while this job was running."
                run.recovery_pending = False
                job = db.query(Job).filter(Job.id == run.job_id).first()
                if not job:
                    continue
                job.last_status = "failed"
                params: Dict[str, Any] = {}
                try:
                    params = json.loads(run.runtime_params) if run.runtime_params else {}
                except ValueError:
                    params = {}
                interrupted.append({
                    "job_id": job.id, "run_id": run.id, "job_name": job.name,
                    "retry_attempt": run.retry_attempt or 0, "max_retries": job.max_retries or 0,
                    "retry_delay": job.retry_delay_seconds if job.retry_delay_seconds is not None else 10, "triggered_file": run.triggered_file,
                    "runtime_params": params, "on_failure": job.get_on_failure_job_ids_list(),
                })
        for item in interrupted:
            logger.warning(
                f"Run {item['run_id']} of job #{item['job_id']} ('{item['job_name']}') was interrupted by a server stop; "
                "applying its failure alert and retry settings."
            )
            try:
                await self._handle_run_outcome(
                    job_id=item["job_id"], run_record_id=item["run_id"], status="failed",
                    retry_attempt=item["retry_attempt"], max_retries=item["max_retries"], retry_delay=item["retry_delay"],
                    triggered_file=item["triggered_file"], runtime_params=item["runtime_params"],
                    on_success_targets=[], on_failure_targets=item["on_failure"], upstream_job_name=item["job_name"],
                )
            except Exception as rec_err:
                logger.error(f"Could not apply failure handling to interrupted run {item['run_id']}: {rec_err}", exc_info=True)
        return len(interrupted)

    async def _scheduler_loop(self):
        """Startup misfire recovery followed by periodic schedule checks."""
        try:
            await self._recover_interrupted_runs()
            with get_db_context() as db:
                prune_job_runs(db)
            await self.check_and_recover_missed_jobs()
        except Exception as startup_err:
            logger.error(f"Error during startup misfire recovery check: {startup_err}", exc_info=True)

        last_prune_mono = time.monotonic()
        while self._running:
            try:
                await self._check_and_run_due_jobs()
                await self._check_sla_watchdogs()
                if time.monotonic() - last_prune_mono >= 900:
                    with get_db_context() as db:
                        prune_summary = prune_job_runs(db)
                        if prune_summary["deleted_total"] > 0:
                            logger.info(
                                f"Periodic log retention sweep pruned {prune_summary['deleted_total']} old/excess run log(s)."
                            )
                        ledger_removed = prune_run_ledger(db, settings.RUN_LEDGER_RETENTION_DAYS)
                        if ledger_removed:
                            log_audit_event(
                                db, None, "RUN_LEDGER_PRUNED", "run_ledger", None,
                                f"Removed {ledger_removed} ledger row(s) older than "
                                f"{settings.RUN_LEDGER_RETENTION_DAYS} day(s) (RUN_LEDGER_RETENTION_DAYS)",
                                commit=False,
                            )
                    last_prune_mono = time.monotonic()
            except Exception as e:
                logger.error(f"Error in scheduler tick: {e}", exc_info=True)

            await asyncio.sleep(settings.SCHEDULER_CHECK_INTERVAL_SECONDS)

    @staticmethod
    def _has_waiting_scheduled_run(db, job_id: int) -> bool:
        """True when a timer-started run of this job is already waiting in the queue."""
        return db.query(JobRun.id).filter(
            JobRun.job_id == job_id,
            JobRun.status == "queued",
            JobRun.trigger_type.in_(["scheduled", "misfire_recovery"]),
        ).first() is not None

    async def _check_and_run_due_jobs(self):
        now = utcnow()
        jobs_to_enqueue: List[Tuple[int, str]] = []

        with get_db_context() as db:
            self._record_heartbeat(db, now)

            # Initialize unscheduled jobs
            uninitialized = db.query(Job).filter(
                Job.is_enabled == True,
                Job.schedule_type.in_(["cron", "interval", "daily"]),
                Job.next_run_at == None
            ).all()
            for job in uninitialized:
                job.next_run_at = calculate_job_next_run(db, job, from_time=now)

            # Check due jobs
            candidates = db.query(Job).filter(
                Job.is_enabled == True,
                Job.schedule_type.in_(["cron", "interval", "daily"]),
                Job.next_run_at != None
            ).all()

            overdue_threshold = now - timedelta(seconds=max(settings.MISFIRE_THRESHOLD_SECONDS, 60))
            license_blocked = automatic_runs_blocked()

            for job in candidates:
                next_dt = ensure_utc(job.next_run_at)
                if not next_dt or next_dt > now:
                    continue

                # Licensing: no valid key / expired beyond the grace period -> do not start automatic runs
                if license_blocked:
                    job.next_run_at = calculate_job_next_run(db, job, from_time=now)
                    db.add(JobRun(
                        job_id=job.id,
                        trigger_type="license_skipped",
                        status="skipped",
                        queued_at=now,
                        started_at=now,
                        finished_at=now,
                        duration_seconds=0.0,
                        error_message="Scheduled execution skipped: NexusOrchestrator license is missing or expired. Apply a valid key under Vault & Access Control > License.",
                    ))
                    job.last_status = "skipped"
                    continue

                # Check if customer folder is paused
                cust: Optional[Customer] = None
                if job.customer_id:
                    cust = db.query(Customer).filter(Customer.id == job.customer_id).first()
                    if cust and cust.is_paused:
                        continue

                # Check Maintenance / Blackout Windows before misfire or normal dispatch
                active_mw = find_matching_maintenance_window(db, job, cust, now)
                if active_mw is not None:
                    if (active_mw.behavior or "hold").lower() == "skip":
                        job.next_run_at = calculate_job_next_run(db, job, from_time=now)
                        db.add(JobRun(
                            job_id=job.id,
                            trigger_type="blackout_skipped",
                            status="skipped",
                            queued_at=now,
                            started_at=now,
                            finished_at=now,
                            duration_seconds=0.0,
                            error_message=f"Scheduled execution skipped during Maintenance Window '{active_mw.name}'.",
                        ))
                        job.last_status = "skipped"
                        continue
                    else:
                        # 'hold': enqueue at most one waiting run and keep it held safely until maintenance ends
                        already_waiting = db.query(JobRun.id).filter(
                            JobRun.job_id == job.id,
                            JobRun.status == "queued",
                        ).first()
                        job.next_run_at = calculate_job_next_run(db, job, from_time=now)
                        if not already_waiting:
                            jobs_to_enqueue.append((job.id, "scheduled"))
                        continue

                # If severely overdue (e.g. host slept or DB restored), route through misfire policy
                if next_dt < overdue_threshold:
                    policy = (job.misfire_policy or "run_once_immediately").lower()
                    overdue_secs = (now - next_dt).total_seconds()
                    job.next_run_at = calculate_job_next_run(db, job, from_time=now)
                    if policy == "skip_and_log" or (policy == "run_within_grace" and overdue_secs > (job.misfire_grace_seconds or 14400)):
                        db.add(JobRun(
                            job_id=job.id,
                            trigger_type="missed_downtime",
                            status="missed",
                            queued_at=now,
                            started_at=now,
                            finished_at=now,
                            duration_seconds=0.0,
                            error_message=f"Missed scheduled execution at {next_dt.isoformat()} ({int(overdue_secs)}s late; policy={policy})."
                        ))
                        job.last_status = "missed"
                        continue
                    if not self._has_waiting_scheduled_run(db, job.id):
                        jobs_to_enqueue.append((job.id, "misfire_recovery"))
                    continue

                # Double-check holiday / allowed day at dispatch moment
                hols = get_holiday_entries_for_job(db, job)
                allowed_wd = parse_allowed_weekdays(job.allowed_days)
                if not is_day_permitted(now, allowed_wd, hols, job.holiday_behavior or "skip"):
                    job.next_run_at = calculate_job_next_run(db, job, from_time=now)
                    continue

                job.next_run_at = calculate_job_next_run(db, job, from_time=now)
                # A job that takes longer than its interval must not pile up an ever-growing backlog:
                # keep at most ONE timer-started run waiting behind the one that is still executing.
                if self._has_waiting_scheduled_run(db, job.id):
                    logger.info(f"Job #{job.id} ('{job.name}') is due again but a scheduled run is already waiting; not queueing another.")
                    continue
                jobs_to_enqueue.append((job.id, "scheduled"))

        for job_id, trig in jobs_to_enqueue:
            await self.enqueue_job(job_id, trigger_type=trig)

    async def _run_folder_scan(self, scan_key: str, func, *args) -> Optional[list]:
        """
        Runs a folder check on a worker thread and waits a limited time for it. If the folder does not answer
        (an unreachable share can hang for minutes) the check is left to finish in the background and that
        folder is not looked at again until it has.
        """
        self._scans_in_flight.add(scan_key)
        task = asyncio.ensure_future(asyncio.to_thread(func, *args))
        task.add_done_callback(lambda t, k=scan_key: (self._scans_in_flight.discard(k), t.exception() if not t.cancelled() else None))
        done, _ = await asyncio.wait({task}, timeout=FOLDER_SCAN_TIMEOUT_SECONDS)
        if not done:
            logger.warning(
                f"Watched folder did not answer within {FOLDER_SCAN_TIMEOUT_SECONDS}s and is skipped until it does: {scan_key.split('|')[0]}"
            )
            return None
        if task.exception() is not None:
            logger.debug(f"Error scanning folder {scan_key.split('|')[0]}: {task.exception()}")
            return None
        return task.result()

    async def _file_watcher_loop(self):
        """Scans watched directories (including inherited Customer default_watch_folder) for incoming files."""
        while self._running:
            try:
                await self._check_file_triggers()
            except Exception as e:
                logger.error(f"Error in file watcher tick: {e}", exc_info=True)
            await asyncio.sleep(2)

    async def _check_file_triggers(self):
        """
        Three short steps so a slow or unreachable folder (a network share, say) cannot freeze the console and
        every other schedule: read the watch settings from the database, look at the folders on worker threads,
        then go back to the database to record what was found.
        """
        now = utcnow()
        if automatic_runs_blocked():
            return  # license stopped: leave incoming files untouched; they are picked up once a valid key is applied

        # 1. Which folders to look at (database only, no file access)
        watches: List[Dict[str, Any]] = []
        with get_db_context() as db:
            enabled_jobs = db.query(Job).filter(Job.is_enabled == True).all()

            for job in enabled_jobs:
                cust: Optional[Customer] = None
                if job.customer_id:
                    cust = db.query(Customer).filter(Customer.id == job.customer_id).first()
                    if cust and cust.is_paused:
                        continue

                effective_watch = job.watch_folder
                if not effective_watch and job.schedule_type == "file_watch" and cust:
                    effective_watch = cust.default_watch_folder
                if not effective_watch:
                    continue

                # Respect allowed_days and holiday calendar if configured on the file trigger job
                hols = get_holiday_entries_for_job(db, job)
                allowed_wd = parse_allowed_weekdays(job.allowed_days)
                if not is_day_permitted(now, allowed_wd, hols, job.holiday_behavior or "skip"):
                    continue

                # Respect Maintenance / Blackout Windows on file triggers
                active_mw = find_matching_maintenance_window(db, job, cust, now)
                if active_mw is not None and (active_mw.behavior or "hold").lower() == "hold":
                    # Leave file untouched in incoming folder until blackout window ends
                    continue
                skip_window = None
                if active_mw is not None and (active_mw.behavior or "hold").lower() == "skip":
                    skip_window = active_mw.name

                watches.append({
                    "job_id": job.id, "job_name": job.name, "folder": str(effective_watch),
                    "pattern": job.watch_pattern or "*.*", "skip_window": skip_window,
                })

        # 2. Look at each folder on a worker thread, with a time limit
        to_trigger: List[Tuple[int, str]] = []
        for watch in watches:
            scan_key = f"{watch['folder']}|{watch['pattern']}"
            if scan_key in self._scans_in_flight:
                continue  # the previous look at this folder has still not come back
            found = await self._run_folder_scan(scan_key, scan_watch_folder, watch["folder"], watch["pattern"])
            if not found:
                continue

            job_id = watch["job_id"]
            candidates: List[Tuple[str, float]] = []
            unseen: List[Tuple[str, float]] = []
            for file_str, mtime in found:
                cache_key = (job_id, file_str)
                if cache_key in self._processed_files:
                    if self._processed_files[cache_key] != mtime:
                        candidates.append((file_str, mtime))
                else:
                    unseen.append((file_str, mtime))

            # First sight since the server started: if this exact file was already handled (or is waiting/running)
            # and has not changed since, do not start it again after a restart.
            if unseen:
                with get_db_context() as db:
                    for file_str, mtime in unseen:
                        prior = db.query(JobRun.queued_at).filter(
                            JobRun.job_id == job_id,
                            JobRun.triggered_file == file_str,
                            JobRun.status.in_(["success", "running", "queued"]),
                        ).order_by(JobRun.id.desc()).first()
                        prior_at = ensure_utc(prior[0]) if prior and prior[0] else None
                        if prior_at is not None and prior_at.timestamp() >= mtime:
                            self._processed_files[(job_id, file_str)] = mtime
                        else:
                            candidates.append((file_str, mtime))
            if not candidates:
                continue

            # The readiness check waits 0.25s per file and opens the file: also off the event loop.
            ready = await self._run_folder_scan(scan_key, files_ready, [c[0] for c in candidates])
            if not ready:
                continue
            ready_set = set(ready)

            # 3. Record what was found
            skipped: List[str] = []
            for file_str, mtime in candidates:
                if file_str not in ready_set:
                    continue
                self._processed_files[(job_id, file_str)] = mtime
                if watch["skip_window"]:
                    skipped.append(file_str)
                    continue
                logger.info(f"File Trigger detected for Job {job_id} ('{watch['job_name']}'): {os.path.basename(file_str)}")
                to_trigger.append((job_id, file_str))
            if skipped:
                with get_db_context() as db:
                    job = db.query(Job).filter(Job.id == job_id).first()
                    for file_str in skipped:
                        db.add(JobRun(
                            job_id=job_id,
                            trigger_type="blackout_skipped",
                            triggered_file=file_str,
                            status="skipped",
                            queued_at=now,
                            started_at=now,
                            finished_at=now,
                            duration_seconds=0.0,
                            error_message=f"File trigger skipped during Maintenance Window '{watch['skip_window']}'.",
                        ))
                    if job:
                        job.last_status = "skipped"

        for job_id, f_str in to_trigger:
            await self.enqueue_job(job_id, trigger_type="file_watch", triggered_file=f_str)

        # Forget files that are gone (archived/deleted) so this cache cannot grow without limit.
        if len(self._processed_files) > 5000:
            self._processed_files = {k: v for k, v in self._processed_files.items() if os.path.exists(k[1])}

    async def check_sla_watchdogs_now(self) -> Dict[str, int]:
        """Public wrapper allowing tests and operators to evaluate SLA watchdogs immediately."""
        return await self._check_sla_watchdogs()

    async def _check_sla_watchdogs(self) -> Dict[str, int]:
        """
        Evaluates two enterprise SLA watchdogs without killing running jobs:
          1. Long-Running Duration SLA (job.sla_max_duration_seconds)
          2. Daily Completion Deadline SLA (job.sla_deadline_time 'HH:MM')
        """
        now = utcnow()
        local_now = now.astimezone()
        today_str = local_now.strftime("%Y-%m-%d")
        local_midnight_utc = local_now.replace(hour=0, minute=0, second=0, microsecond=0).astimezone(timezone.utc)

        long_running_alerts: List[Tuple[int, int, float, int]] = []
        deadline_alerts: List[Tuple[int, str]] = []

        with get_db_context() as db:
            # 1. Check active running jobs exceeding sla_max_duration_seconds
            active_runs = db.query(JobRun).filter(
                JobRun.status == "running",
                JobRun.sla_alert_sent == False,
            ).all()
            for r in active_runs:
                if not r.started_at:
                    continue
                job = db.query(Job).filter(Job.id == r.job_id).first()
                if not job or not job.sla_max_duration_seconds or job.sla_max_duration_seconds <= 0:
                    continue
                elapsed = (now - ensure_utc(r.started_at)).total_seconds()
                if elapsed >= job.sla_max_duration_seconds:
                    r.sla_alert_sent = True
                    long_running_alerts.append((job.id, r.id, round(elapsed, 1), job.sla_max_duration_seconds))

            # 2. Check enabled jobs with a daily sla_deadline_time ('HH:MM')
            deadline_jobs = db.query(Job).filter(
                Job.is_enabled == True,
                Job.sla_deadline_time != None,
            ).all()
            for job in deadline_jobs:
                dl_str = (job.sla_deadline_time or "").strip()
                if not dl_str or job.last_sla_deadline_alert_date == today_str:
                    continue
                dl_mins = _hhmm_to_minutes(dl_str)
                if dl_mins is None:
                    continue

                cust = db.query(Customer).filter(Customer.id == job.customer_id).first() if job.customer_id else None
                if cust and cust.is_paused:
                    continue

                # Skip deadline breach if an active Maintenance Window currently covers this job
                if find_matching_maintenance_window(db, job, cust, now) is not None:
                    continue

                # Only enforce on allowed non-holiday business days for this job
                hols = get_holiday_entries_for_job(db, job)
                allowed_wd = parse_allowed_weekdays(job.allowed_days)
                if not is_day_permitted(now, allowed_wd, hols, job.holiday_behavior or "skip"):
                    continue

                deadline_local = local_now.replace(hour=dl_mins // 60, minute=dl_mins % 60, second=0, microsecond=0)
                if local_now < deadline_local:
                    continue

                # Avoid false-alerting on the day a morning job is newly created after its morning deadline
                deadline_utc = deadline_local.astimezone(timezone.utc)
                if job.created_at and ensure_utc(job.created_at) > deadline_utc:
                    job.last_sla_deadline_alert_date = today_str
                    continue

                succeeded_today = db.query(JobRun.id).filter(
                    JobRun.job_id == job.id,
                    JobRun.status == "success",
                    JobRun.finished_at >= local_midnight_utc,
                ).first()
                if not succeeded_today:
                    job.last_sla_deadline_alert_date = today_str
                    deadline_alerts.append((job.id, dl_str))

        from app.notifications import notify_sla_breach_async

        for jid, rid, elapsed_s, threshold_s in long_running_alerts:
            try:
                await notify_sla_breach_async(
                    job_id=jid,
                    breach_type="long_running",
                    headline=f"Job running for {elapsed_s}s (SLA warning threshold: {threshold_s}s)",
                    diagnostic="Process is still executing (not killed; hard timeout_seconds still governs termination).",
                    run_record_id=rid,
                    elapsed_seconds=elapsed_s,
                )
            except Exception as exc:
                logger.error(f"Long-running SLA alert error for job {jid}: {exc}")

        for jid, dl_hhmm in deadline_alerts:
            try:
                await notify_sla_breach_async(
                    job_id=jid,
                    breach_type="missed_deadline",
                    headline=f"Missed daily SLA completion deadline ({dl_hhmm} local time)",
                    diagnostic=f"No successful execution recorded on {today_str} prior to {dl_hhmm}.",
                )
            except Exception as exc:
                logger.error(f"Deadline SLA alert error for job {jid}: {exc}")

        return {"long_running_breaches": len(long_running_alerts), "deadline_breaches": len(deadline_alerts)}

    async def enqueue_job(
        self,
        job_id: int,
        trigger_type: str = "manual",
        triggered_file: Optional[str] = None,
        runtime_params: Optional[Dict[str, Any]] = None,
        parent_run_id: Optional[int] = None,
        retry_attempt: int = 0,
        triggered_by: Optional[str] = None,
        not_before: Optional[datetime] = None,
    ) -> Optional[int]:
        """
        Places a job execution into its assigned BatchQueue (Single-Thread FIFO or Multi-Thread Parallel)
        and notifies the queue dispatcher.
        """
        run_id: Optional[int] = None
        if trigger_type != "manual" and automatic_runs_blocked():
            return None  # backstop: covers retries, dependency chains and misfire recovery too
        with get_db_context() as db:
            job = db.query(Job).filter(Job.id == job_id).first()
            if not job:
                logger.error(f"Job {job_id} not found.")
                return None

            cust = db.query(Customer).filter(Customer.id == job.customer_id).first() if job.customer_id else None
            effective_q_id = job.queue_id or (cust.default_queue_id if cust else None)
            queue: Optional[BatchQueue] = None
            if effective_q_id:
                queue = db.query(BatchQueue).filter(BatchQueue.id == effective_q_id).first()
            if not queue:
                queue = db.query(BatchQueue).filter(BatchQueue.name == "Default-MultiThread").first()

            q_name = queue.name if queue else "Default-MultiThread"

            run_record = JobRun(
                job_id=job.id,
                trigger_type=trigger_type,
                triggered_file=triggered_file,
                status="queued",
                queue_name=q_name,
                runtime_params=json.dumps(runtime_params) if runtime_params else None,
                queued_at=utcnow(),
                parent_run_id=parent_run_id,
                retry_attempt=retry_attempt,
                triggered_by=triggered_by,
                definition_sha256=job_definition_sha256(job),
                job_version=job.version,
                not_before=not_before,
            )
            db.add(run_record)
            db.flush()
            run_id = run_record.id
            if job.last_status not in ("running",):
                job.last_status = "queued"

        if self._queue_wakeup:
            self._queue_wakeup.set()
        return run_id

    async def execute_job(
        self,
        job_id: int,
        trigger_type: str = "manual",
        triggered_file: Optional[str] = None,
        runtime_params: Optional[Dict[str, Any]] = None,
    ) -> Optional[int]:
        """Backward-compatible entry point that enqueues the job through the BatchQueue dispatcher."""
        return await self.enqueue_job(
            job_id=job_id,
            trigger_type=trigger_type,
            triggered_file=triggered_file,
            runtime_params=runtime_params,
        )

    async def cancel_run(self, run_id: int, actor: str = "operator") -> Dict[str, Any]:
        """
        Cancels a waiting 'queued' run immediately or terminates an active 'running' OS process tree.
        """
        with get_db_context() as db:
            run_rec = db.query(JobRun).filter(JobRun.id == run_id).first()
            if not run_rec:
                return {"ok": False, "reason": "not_found", "detail": f"Run #{run_id} not found."}

            if run_rec.status == "queued":
                now = utcnow()
                run_rec.status = "cancelled"
                run_rec.finished_at = now
                run_rec.duration_seconds = 0.0
                run_rec.error_message = f"Cancelled by {actor} while queued."
                job = db.query(Job).filter(Job.id == run_rec.job_id).first()
                if job and job.last_status == "queued":
                    job.last_status = "cancelled"
                return {
                    "ok": True,
                    "run_id": run_id,
                    "job_id": run_rec.job_id,
                    "previous_status": "queued",
                    "status": "cancelled",
                    "detail": f"Queued Run #{run_id} cancelled before execution.",
                }

            if run_rec.status != "running":
                return {
                    "ok": False,
                    "reason": "already_finished",
                    "status": run_rec.status,
                    "detail": f"Run #{run_id} is already in terminal state '{run_rec.status}'.",
                }

            target_job_id = run_rec.job_id

        killed_live = cancel_live_run(run_id, actor=actor)
        if not killed_live:
            # Fallback if process already exited or stale record
            with get_db_context() as db:
                run_rec = db.query(JobRun).filter(JobRun.id == run_id).first()
                if run_rec and run_rec.status == "running":
                    run_rec.status = "cancelled"
                    run_rec.finished_at = utcnow()
                    run_rec.error_message = f"Cancelled by {actor}."
                job = db.query(Job).filter(Job.id == target_job_id).first()
                if job and job.last_status == "running":
                    job.last_status = "cancelled"
            self._running_jobs.discard(target_job_id)

        if self._queue_wakeup:
            self._queue_wakeup.set()

        return {
            "ok": True,
            "run_id": run_id,
            "job_id": target_job_id,
            "previous_status": "running",
            "status": "cancelled",
            "detail": f"Termination signal sent to running process tree for Run #{run_id}.",
        }

    async def _queue_dispatcher_loop(self):
        """
        Continuously dispatches queued JobRuns in FIFO order while strictly enforcing each
        BatchQueue's max_concurrency (1 = Single-Thread Serial, N = Multi-Thread Concurrent)
        and global MAX_CONCURRENT_JOBS.
        """
        while self._running:
            try:
                await self._dispatch_queued_runs()
            except Exception as e:
                logger.error(f"Error in batch queue dispatcher: {e}", exc_info=True)

            if self._queue_wakeup:
                self._queue_wakeup.clear()
                try:
                    await asyncio.wait_for(self._queue_wakeup.wait(), timeout=0.5)
                except asyncio.TimeoutError:
                    pass
            else:
                await asyncio.sleep(0.5)

    async def _dispatch_queued_runs(self):
        total_active = sum(len(s) for s in self._active_runs_by_queue.values())
        if total_active >= settings.MAX_CONCURRENT_JOBS:
            return

        runs_to_launch: List[Tuple[int, int, int]] = []  # (run_id, job_id, queue_id)

        with get_db_context() as db:
            queues = {q.name: q for q in db.query(BatchQueue).all()}
            queued_runs = db.query(JobRun).filter(JobRun.status == "queued").order_by(JobRun.id.asc()).all()

            dispatch_now = utcnow()
            for run_rec in queued_runs:
                if total_active >= settings.MAX_CONCURRENT_JOBS:
                    break

                # A retry waits out its delay as a queued row, so it survives a restart.
                if run_rec.not_before is not None and ensure_utc(run_rec.not_before) > dispatch_now:
                    continue

                # Prevent the exact same job definition from colliding with an already-running instance of itself
                if run_rec.job_id in self._running_jobs:
                    continue

                job = db.query(Job).filter(Job.id == run_rec.job_id).first()
                if job and run_rec.trigger_type != "manual":
                    cust = db.query(Customer).filter(Customer.id == job.customer_id).first() if job.customer_id else None
                    active_mw = find_matching_maintenance_window(db, job, cust, utcnow())
                    if active_mw is not None and (active_mw.behavior or "hold").lower() == "hold":
                        # Keep held safely in queue until Maintenance Window ends
                        continue

                q_obj = queues.get(run_rec.queue_name or "")
                q_id = q_obj.id if q_obj else 0
                max_conc = q_obj.max_concurrency if q_obj else settings.MAX_CONCURRENT_JOBS
                is_q_paused = q_obj.is_paused if q_obj else False

                if is_q_paused:
                    continue

                active_in_q = self._active_runs_by_queue.setdefault(q_id, set())
                if len(active_in_q) >= max_conc:
                    # Queue is full (e.g., Single-Thread queue already running 1 job); wait in FIFO order!
                    continue

                # Claim the run in the database first, with a conditional update: it only succeeds if the row is
                # still 'queued', so two processes can never both start the same run.
                claim_time = utcnow()
                claimed = db.query(JobRun).filter(JobRun.id == run_rec.id, JobRun.status == "queued").update(
                    {"status": "running", "started_at": claim_time}, synchronize_session=False
                )
                if claimed != 1:
                    continue
                db.refresh(run_rec)

                self._running_jobs.add(run_rec.job_id)
                active_in_q.add(run_rec.id)
                total_active += 1
                if not job:
                    job = db.query(Job).filter(Job.id == run_rec.job_id).first()
                if job:
                    job.last_status = "running"
                    job.last_run_at = run_rec.started_at

                runs_to_launch.append((run_rec.id, run_rec.job_id, q_id))

        for r_id, j_id, q_id in runs_to_launch:
            task = asyncio.create_task(self._run_claimed_job(r_id, j_id, q_id))
            self._job_tasks.add(task)
            task.add_done_callback(self._job_tasks.discard)

    async def _run_claimed_job(self, run_record_id: int, job_id: int, queue_id: int):
        """Runs a claimed JobRun and ALWAYS releases its job/queue slot, whatever happens while running or recording it."""
        self._active_run_ids.add(run_record_id)
        try:
            await self._execute_claimed_job(run_record_id, job_id, queue_id)
        except Exception as fatal:
            logger.error(f"Run {run_record_id} of job {job_id} ended with an unrecorded error: {fatal}", exc_info=True)
        finally:
            self._active_run_ids.discard(run_record_id)
            self._running_jobs.discard(job_id)
            if queue_id in self._active_runs_by_queue:
                self._active_runs_by_queue[queue_id].discard(run_record_id)
            if self._queue_wakeup:
                self._queue_wakeup.set()

    async def _execute_claimed_job(self, run_record_id: int, job_id: int, queue_id: int):
        """Executes a claimed JobRun with full Customer inheritance, Variables, Prompt Params, and Vault Credentials."""
        watch_action = "none"
        archive_dir: Optional[str] = None
        triggered_file: Optional[str] = None
        trigger_type = "manual"
        max_retries = 0
        retry_delay = 10
        retry_attempt = 0
        runtime_params_dict: Dict[str, Any] = {}

        try:
            with get_db_context() as db:
                run_rec = db.query(JobRun).filter(JobRun.id == run_record_id).first()
                job = db.query(Job).filter(Job.id == job_id).first()
                if not run_rec or not job:
                    return

                trigger_type = run_rec.trigger_type
                triggered_file = run_rec.triggered_file
                retry_attempt = run_rec.retry_attempt or 0
                if run_rec.runtime_params:
                    try:
                        runtime_params_dict = json.loads(run_rec.runtime_params)
                    except Exception:
                        runtime_params_dict = {}

                cust = db.query(Customer).filter(Customer.id == job.customer_id).first() if job.customer_id else None

                # 1. Resolve Customer-Level Defaults (Paths, Server Names, Domain Permissions)
                effective_script_folder = cust.default_script_folder if cust else None
                effective_working_dir = job.working_dir or (cust.default_working_dir if cust else None)
                effective_exec_mode = job.execution_mode or (cust.default_execution_mode if cust else "local") or "local"
                effective_server = job.target_server or (cust.default_target_server if cust else None)
                effective_run_as_id = job.run_as_credential_id or (cust.default_run_as_credential_id if cust else None)
                watch_action = (job.watch_action or "none").lower()
                archive_dir = job.archive_folder or (cust.default_archive_folder if cust else None)

                # 2. Build Unified Variable Context (Global Vars -> Customer Vars -> Job Env -> Schema Defaults -> Runtime Prompts)
                variables: Dict[str, str] = {}
                for gv in db.query(GlobalVariable).all():
                    variables[gv.key] = gv.value

                if cust:
                    variables["CUSTOMER_NAME"] = cust.name
                    variables["CUSTOMER_CODE"] = cust.code
                    if cust.default_target_server:
                        variables["CUSTOMER_SERVER"] = cust.default_target_server
                    if cust.default_script_folder:
                        variables["CUSTOMER_SCRIPT_FOLDER"] = cust.default_script_folder
                    for k, v in cust.get_variables_dict().items():
                        variables[str(k)] = str(v)

                if effective_server:
                    variables["TARGET_SERVER"] = effective_server

                for k, v in job.get_environment_dict().items():
                    variables[str(k)] = str(v)

                # Apply default values from Job's Prompt Parameters Schema
                resolved_prompts: Dict[str, str] = {}
                for p_def in job.get_parameters_schema_list():
                    p_name = p_def.get("name")
                    if p_name and p_def.get("default") is not None:
                        resolved_prompts[p_name] = str(p_def["default"])
                        variables[p_name] = str(p_def["default"])

                # Override with interactive Runtime Prompt Parameters supplied by user
                for k, v in runtime_params_dict.items():
                    resolved_prompts[str(k)] = str(v)
                    variables[str(k)] = str(v)

                if resolved_prompts and not run_rec.runtime_params:
                    run_rec.runtime_params = json.dumps(resolved_prompts)

                # 3. Decrypt Domain Run-As & Attached Vault Credentials in memory
                secrets_to_redact: List[str] = []
                env_vars: Dict[str, str] = {k: str(v) for k, v in variables.items()}
                for pk, pv in resolved_prompts.items():
                    env_vars[f"PARAM_{pk}"] = pv

                # A local job that names no Run-As account uses the server-wide low-privilege job account, if one
                # is configured, instead of the scheduler's own account. (Remote modes use Run-As as the remote
                # login, so the default does not apply to them.)
                run_as_is_default = False
                if not effective_run_as_id and (effective_exec_mode or "local").lower() == "local":
                    default_cred = isolation.default_run_as_credential(db)
                    if default_cred is not None:
                        effective_run_as_id = default_cred.id
                        run_as_is_default = True

                run_as_account: Optional[RunAsAccount] = None
                if effective_run_as_id:
                    ra_cred = db.query(Credential).filter(Credential.id == effective_run_as_id).first()
                    if not ra_cred:
                        # Fail closed: never fall back to the scheduler's own (usually more privileged) service account.
                        raise RuntimeError(
                            f"Run-As credential #{effective_run_as_id} configured for this job or its Client Folder no longer "
                            "exists in the Vault. The run was not started. Select a valid Run-As credential or clear the setting."
                        )
                    if ra_cred:
                        dec_pw = vault_crypto.decrypt_secret(ra_cred.encrypted_secret) or ""
                        extra_meta = vault_crypto.decrypt_json(ra_cred.encrypted_extra)
                        if dec_pw:
                            secrets_to_redact.append(dec_pw)
                        run_as_account = RunAsAccount(
                            domain=ra_cred.domain,
                            username=ra_cred.username or ra_cred.name,
                            password=dec_pw,
                            simulate_only=bool(extra_meta.get("simulate_only", False)),
                        )

                # Fail closed when jobs may not run as the scheduler's own account.
                isolation_problem = isolation.local_isolation_error(effective_exec_mode, run_as_account)
                if isolation_problem:
                    raise RuntimeError(isolation_problem)

                attached_ids = set(job.get_credential_ids_list())
                if effective_run_as_id and not run_as_is_default:
                    attached_ids.add(effective_run_as_id)

                for cid in attached_ids:
                    cred = db.query(Credential).filter(Credential.id == cid).first()
                    if not cred:
                        continue
                    dec_secret = vault_crypto.decrypt_secret(cred.encrypted_secret) or ""
                    dec_extra = vault_crypto.decrypt_json(cred.encrypted_extra)
                    if dec_secret:
                        secrets_to_redact.append(dec_secret)

                    safe_key = re.sub(r"[^A-Z0-9_]", "_", cred.name.upper())
                    env_vars[f"NEXUS_CRED_{safe_key}_USERNAME"] = cred.username or ""
                    env_vars[f"NEXUS_CRED_{safe_key}_SECRET"] = dec_secret
                    env_vars[f"NEXUS_CRED_{safe_key}_PASSWORD"] = dec_secret
                    if cred.domain:
                        env_vars[f"NEXUS_CRED_{safe_key}_DOMAIN"] = cred.domain
                    if cred.host:
                        env_vars[f"NEXUS_CRED_{safe_key}_HOST"] = cred.host
                    if cred.port:
                        env_vars[f"NEXUS_CRED_{safe_key}_PORT"] = str(cred.port)
                    for ek, ev in dec_extra.items():
                        ek_upper = re.sub(r"[^A-Z0-9_]", "_", str(ek).upper())
                        env_vars[f"NEXUS_CRED_{safe_key}_{ek_upper}"] = str(ev)

                    # Support {{CRED:CredName:secret}} / {{CRED:CredName:username}} / {{CRED:CredName:host}}
                    variables[f"CRED:{cred.name}:secret"] = dec_secret
                    variables[f"CRED:{cred.name}:password"] = dec_secret
                    variables[f"CRED:{cred.name}:username"] = cred.username or ""
                    variables[f"CRED:{cred.name}:domain"] = cred.domain or ""
                    variables[f"CRED:{cred.name}:host"] = cred.host or ""

                # 4. Substitute Variables into Script Path, Arguments, Working Dir & Inline Code
                script_type = job.script_type
                raw_script_path = substitute_variables(job.script_path, variables)
                raw_script_content = substitute_variables(job.script_content, variables)
                sub_args_str = substitute_variables(job.arguments, variables)
                arguments = job.get_arguments_list(sub_args_str)
                effective_working_dir = substitute_variables(effective_working_dir, variables)
                effective_server = substitute_variables(effective_server, variables)
                archive_dir = substitute_variables(archive_dir, variables)

                timeout = job.timeout_seconds
                max_retries = job.max_retries
                retry_delay = job.retry_delay_seconds

            # 5. Inject Triggered File details if File Arrival Trigger
            if triggered_file:
                env_vars["TRIGGER_FILE_PATH"] = triggered_file
                env_vars["TRIGGER_FILE_NAME"] = os.path.basename(triggered_file)
                has_placeholder = False
                new_args = []
                for a in arguments:
                    if "{file}" in a:
                        new_args.append(a.replace("{file}", triggered_file))
                        has_placeholder = True
                    else:
                        new_args.append(a)
                if not has_placeholder:
                    new_args.append(triggered_file)
                arguments = new_args

            logger.info(f"Dispatching job {job_id} (run_id={run_record_id}, queue_id={queue_id}, trigger={trigger_type})")

            # 6. Execute locally or remotely with live streaming capture
            async def _periodic_live_db_sync():
                last_synced_seq = -1
                sync_delay = 1.5
                while True:
                    await asyncio.sleep(sync_delay)
                    snap = get_live_run_snapshot(run_record_id)
                    if not snap or not snap.get("is_live"):
                        break
                    # Each sync rewrites the whole stored output, so do it less often as it grows.
                    stored_chars = len(snap["stdout"]) + len(snap["stderr"])
                    sync_delay = 1.5 if stored_chars < 200_000 else (5.0 if stored_chars < 1_000_000 else 15.0)
                    if snap["seq"] != last_synced_seq:
                        last_synced_seq = snap["seq"]
                        try:
                            with get_db_context() as db:
                                rr = db.query(JobRun).filter(JobRun.id == run_record_id).first()
                                if rr and rr.status == "running":
                                    rr.stdout = snap["stdout"]
                                    rr.stderr = snap["stderr"]
                        except Exception:
                            pass

            sync_task = asyncio.create_task(_periodic_live_db_sync())
            try:
                result = await run_script(
                    script_type=script_type,
                    script_path=raw_script_path,
                    script_content=raw_script_content,
                    arguments=arguments,
                    working_dir=effective_working_dir,
                    env_vars=env_vars,
                    timeout_seconds=timeout,
                    execution_mode=effective_exec_mode,
                    target_server=effective_server,
                    run_as=run_as_account,
                    customer_script_folder=effective_script_folder,
                    secrets_to_redact=secrets_to_redact,
                    run_id=run_record_id,
                    job_id=job_id,
                )
            finally:
                sync_task.cancel()
                try:
                    await sync_task
                except asyncio.CancelledError:
                    pass

            # 7. Persist Run Outcome & Read Downstream DAG Targets
            on_success_targets: List[int] = []
            on_failure_targets: List[int] = []
            upstream_job_name = f"job-{job_id}"

            # A run this process stopped itself (shutdown or losing the scheduler lease) was not cancelled by
            # anyone: it is an interrupted failure.
            interrupted = result.status == "cancelled" and run_record_id in self._interrupted_run_ids
            self._interrupted_run_ids.discard(run_record_id)
            if interrupted:
                result.status = "failed"
                result.error_message = "Interrupted: the server was stopped while this job was running."

            with get_db_context() as db:
                run_rec = db.query(JobRun).filter(JobRun.id == run_record_id).first()
                target_job = db.query(Job).filter(Job.id == job_id).first()

                if interrupted and run_rec and run_rec.status != "running":
                    # Another scheduler already took this run over and recorded it; leave its record alone.
                    return

                if run_rec:
                    # On a clean shutdown the alert / retry / on-failure chain is left for the next start.
                    run_rec.recovery_pending = bool(interrupted and self._stopping)
                    run_rec.status = result.status
                    run_rec.finished_at = result.finished_at
                    run_rec.duration_seconds = result.duration_seconds
                    run_rec.exit_code = result.exit_code
                    run_rec.stdout = result.stdout
                    run_rec.stderr = result.stderr
                    run_rec.error_message = result.error_message
                    run_rec.executed_on_server = result.executed_on_server
                    run_rec.executed_as_user = result.executed_as_user

                if target_job:
                    upstream_job_name = target_job.name
                    target_job.last_status = result.status
                    on_success_targets = target_job.get_on_success_job_ids_list()
                    on_failure_targets = target_job.get_on_failure_job_ids_list()
                    if not target_job.next_run_at and target_job.is_enabled and target_job.schedule_type in ("cron", "interval", "daily"):
                        target_job.next_run_at = calculate_job_next_run(db, target_job)

            logger.info(f"Completed job {job_id} (run_id={run_record_id}, status={result.status}, duration={result.duration_seconds}s)")
            if interrupted:
                return

            # 8. Post-Execution File Archiving / Deletion
            if triggered_file and result.status == "success" and os.path.exists(triggered_file):
                try:
                    src_file = Path(triggered_file)
                    if watch_action == "archive" and archive_dir:
                        dest_folder = Path(archive_dir)
                        dest_folder.mkdir(parents=True, exist_ok=True)
                        dest_path = dest_folder / src_file.name
                        if dest_path.exists():
                            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
                            dest_path = dest_folder / f"{src_file.stem}_{timestamp}{src_file.suffix}"
                        # A move across volumes copies the whole file: keep it off the event loop.
                        await asyncio.to_thread(shutil.move, str(src_file), str(dest_path))
                        logger.info(f"Archived triggered file to: {dest_path}")
                    elif watch_action == "delete":
                        src_file.unlink()
                        logger.info(f"Deleted triggered file: {src_file}")
                except Exception as post_err:
                    logger.error(f"Failed post-action '{watch_action}' on file {triggered_file}: {post_err}")

            # 9. Retry, failure alert and downstream workflow chain
            await self._handle_run_outcome(
                job_id=job_id, run_record_id=run_record_id, status=result.status,
                retry_attempt=retry_attempt, max_retries=max_retries or 0, retry_delay=retry_delay,
                triggered_file=triggered_file, runtime_params=runtime_params_dict,
                on_success_targets=on_success_targets, on_failure_targets=on_failure_targets,
                upstream_job_name=upstream_job_name,
            )

        except Exception as e:
            logger.error(f"Unexpected error executing job {job_id} (run {run_record_id}): {e}", exc_info=True)
            with get_db_context() as db:
                rec = db.query(JobRun).filter(JobRun.id == run_record_id).first()
                t_job = db.query(Job).filter(Job.id == job_id).first()
                if rec:
                    rec.status = "failed"
                    rec.finished_at = utcnow()
                    rec.error_message = str(e)
                if t_job:
                    t_job.last_status = "failed"
            try:
                from app.notifications import notify_job_error_async
                await notify_job_error_async(job_id, run_record_id)
            except Exception as notify_err:
                logger.error(f"Error notification hook failed after exception for job {job_id}: {notify_err}")

        # 10. Enforce per-job / client / system log retention immediately so frequent file-mover logs never pile up
        try:
            with get_db_context() as db:
                prune_job_runs(db, job_id=job_id)
        except Exception as prune_err:
            logger.debug(f"Post-run log retention check warning for job {job_id}: {prune_err}")
        finally:
            self._running_jobs.discard(job_id)
            if queue_id in self._active_runs_by_queue:
                self._active_runs_by_queue[queue_id].discard(run_record_id)
            if self._queue_wakeup:
                self._queue_wakeup.set()

    async def _handle_run_outcome(
        self,
        *,
        job_id: int,
        run_record_id: int,
        status: str,
        retry_attempt: int,
        max_retries: int,
        retry_delay: int,
        triggered_file: Optional[str],
        runtime_params: Optional[Dict[str, Any]],
        on_success_targets: List[int],
        on_failure_targets: List[int],
        upstream_job_name: str,
    ) -> None:
        """
        What follows a finished run: a retry if the job allows one, the failure alert, and the downstream workflow
        chain. Used after a normal run and, at startup, for runs that a server stop interrupted.
        """
        # Retry up to max_retries times (a timeout counts as a failure). Each retry run records its attempt
        # number, so the count survives however many retries there are. The retry is a queued row that may not
        # start before its delay has passed, so a restart during the delay does not lose it.
        will_retry = status in ("failed", "timeout") and retry_attempt < (max_retries or 0)
        if will_retry:
            logger.info(
                f"Job {job_id} {status}. Scheduling retry {retry_attempt + 1} of {max_retries} in {retry_delay} seconds..."
            )
            await self.enqueue_job(
                job_id,
                trigger_type="retry",
                triggered_file=triggered_file,
                runtime_params=runtime_params or None,
                retry_attempt=retry_attempt + 1,
                parent_run_id=run_record_id,
                not_before=utcnow() + timedelta(seconds=max(0, retry_delay or 0)),
            )

        if status in ("failed", "timeout") and (not will_retry or settings.SMTP_ALERT_ON_EACH_RETRY):
            try:
                from app.notifications import notify_job_error_async
                await notify_job_error_async(job_id, run_record_id)
            except Exception as notify_err:
                logger.error(f"Error notification hook failed for job {job_id}: {notify_err}")

        # Downstream workflow chain (on success, or on failure once retries are used up)
        dag_targets: List[Tuple[int, str]] = []
        if status == "success" and on_success_targets:
            dag_targets = [(tid, "dependency_success") for tid in on_success_targets]
        elif status in ("failed", "timeout") and not will_retry and on_failure_targets:
            dag_targets = [(tid, "dependency_failure") for tid in on_failure_targets]

        if dag_targets:
            chain_params = {
                "UPSTREAM_JOB_ID": str(job_id),
                "UPSTREAM_JOB_NAME": upstream_job_name,
                "UPSTREAM_RUN_ID": str(run_record_id),
                "UPSTREAM_STATUS": status,
            }
            if triggered_file:
                chain_params["UPSTREAM_FILE"] = triggered_file
            for downstream_id, dep_trigger in dag_targets:
                with get_db_context() as db:
                    ds_job = db.query(Job).filter(Job.id == downstream_id).first()
                    if not ds_job or not ds_job.is_enabled:
                        continue
                    if ds_job.customer_id:
                        ds_cust = db.query(Customer).filter(Customer.id == ds_job.customer_id).first()
                        if ds_cust and ds_cust.is_paused:
                            continue
                logger.info(f"DAG Workflow Chain: {upstream_job_name} ({status}) -> enqueueing Job #{downstream_id} ({dep_trigger})")
                await self.enqueue_job(
                    downstream_id,
                    trigger_type=dep_trigger,
                    runtime_params=chain_params,
                    parent_run_id=run_record_id,
                )


scheduler_engine = JobSchedulerEngine()
