import asyncio
import fnmatch
import hashlib
import json
import os
import re
import shutil
import time
from datetime import datetime, timedelta, timezone, tzinfo
import logging
from pathlib import Path
from typing import Optional, Set, Dict, Tuple, List, Any, overload
from urllib.parse import urlsplit
from croniter import croniter
from sqlalchemy import func, or_
from sqlalchemy.orm import defer

from app.config import settings
from app.database import get_db_context
from app.models import (
    Job, JobRun, Customer, BatchQueue, HolidayCalendar, MaintenanceWindow,
    Credential, GlobalVariable, SystemState, ProcessedFile
)
from app.executor import run_script, RunAsAccount, cancel_live_run, get_live_run_session, get_live_run_snapshot
from app.audit import job_definition_sha256, prune_run_ledger
from app.leader import SchedulerLease
from app import isolation
from app.security import credential_context, log_audit_event, vault_crypto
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


# Names a writer uses while a file is still arriving. Such a file is not looked at until it is renamed.
PARTIAL_FILE_SUFFIXES = (".tmp", ".part", ".partial", ".filepart", ".crdownload", ".download", ".uploading")


def scan_watch_folder(folder: str, pattern: str) -> Optional[List[Tuple[str, float, float]]]:
    """
    Files in a watched folder that match the pattern, as (full path, modified time, size). Runs on a worker
    thread. None when the folder is missing or cannot be read (as opposed to an empty list: "the folder is
    there and holds nothing", which lets the caller forget files that have gone).
    """
    root = Path(folder)
    try:
        if not root.is_dir():
            return None
        entries = list(root.iterdir())
    except OSError:
        return None
    found: List[Tuple[str, float, float]] = []
    for entry in entries:
        try:
            if not entry.is_file() or not fnmatch.fnmatch(entry.name, pattern):
                continue
            if entry.name.lower().endswith(PARTIAL_FILE_SUFFIXES):
                continue
            info = entry.stat()
            found.append((str(entry.resolve()), info.st_mtime, float(info.st_size)))
        except OSError:
            continue  # the file went away between listing and reading it
    return found


def files_ready(paths: List[str]) -> List[str]:
    """Which of these files can be opened right now (not locked by a writer). Runs on a worker thread."""
    return [p for p in paths if is_file_ready(Path(p))]


@overload
def ensure_utc(dt: datetime) -> datetime: ...
@overload
def ensure_utc(dt: None) -> None: ...
@overload
def ensure_utc(dt: Optional[datetime]) -> Optional[datetime]: ...
def ensure_utc(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


_schedule_zone: Optional[tzinfo] = None
_schedule_zone_name: Optional[str] = None


def schedule_zone() -> Optional[tzinfo]:
    """
    The time zone schedules, holidays, blackout windows and SLA deadlines are read in: SCHEDULER_TIMEZONE (an
    IANA name), or None for the host's own zone. A host's zone is whatever the machine happens to be set to
    (UTC in most containers), so the same "02:00" job ran hours apart on a Windows server and on Cloud Run.
    A name that cannot be loaded is an error, not a silent fall back to the host zone.
    """
    global _schedule_zone, _schedule_zone_name
    name = (settings.SCHEDULER_TIMEZONE or "").strip()
    if name == _schedule_zone_name:
        return _schedule_zone
    if not name:
        _schedule_zone, _schedule_zone_name = None, name
        return None
    from zoneinfo import ZoneInfo
    try:
        zone = ZoneInfo(name)
    except Exception as exc:
        raise RuntimeError(
            f"SCHEDULER_TIMEZONE='{name}' is not a time zone this server knows ({exc}). Use an IANA name such as "
            "America/Chicago; on Windows the 'tzdata' Python package must be installed."
        ) from None
    _schedule_zone, _schedule_zone_name = zone, name
    return zone


def schedule_zone_label() -> str:
    """For logs and the status page: the zone in force and where it comes from."""
    name = (settings.SCHEDULER_TIMEZONE or "").strip()
    if name:
        return name
    local = datetime.now().astimezone()
    return f"{local.tzname() or 'local'} (the host's zone; set SCHEDULER_TIMEZONE to fix it)"


def to_schedule_time(dt_utc: datetime) -> datetime:
    """UTC -> the same moment in the schedule time zone (aware)."""
    return ensure_utc(dt_utc).astimezone(schedule_zone())


def _to_local_naive(dt_utc: datetime) -> datetime:
    """UTC -> wall-clock time in the schedule zone (no tzinfo), using that zone's DST rules for that date."""
    return to_schedule_time(dt_utc).replace(tzinfo=None, fold=0)


def _local_naive_to_utc_after(local_naive: datetime, after_utc: datetime) -> Optional[datetime]:
    """
    Local wall-clock time -> UTC, using the UTC offset in force ON THAT DATE (so a run computed before a
    daylight-saving change still fires at the same wall-clock time after it). Returns None when the result
    would not be later than `after_utc`: during the repeated hour when clocks go back, a wall-clock time can
    map to a moment already passed, and returning it would make the job fire again and again.
    """
    zone = schedule_zone()
    for fold in (0, 1):
        stamped = local_naive.replace(fold=fold) if zone is None else local_naive.replace(tzinfo=zone, fold=fold)
        cand = stamped.astimezone(timezone.utc)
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
    local_dt = to_schedule_time(dt_utc)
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
            # When clocks go back one wall-clock hour happens twice. A schedule that runs every hour or more
            # often (a wildcard hour field) should run through both passes; started from "now", the second
            # pass looked like the past and those runs were skipped. Starting an hour earlier and keeping the
            # first moment that is really later than now finds them. A schedule with a fixed hour is left as
            # it was, so "01:30 every day" still runs once that night.
            fields = schedule_value.split()
            every_hour = len(fields) >= 2 and fields[1].startswith("*")
            cron = croniter(schedule_value, base_local - timedelta(hours=1) if every_hour else base_local)
            for _ in range(2500 if every_hour else 500):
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


def advance_job_schedule(db, job: Job, due_at: Optional[datetime], now: datetime) -> Optional[datetime]:
    """
    The next run time after a run that was due at `due_at` has been dealt with. An interval schedule is counted
    from when the run was DUE, in whole steps, not from when the check happened to notice it: counted from
    "now", every run slipped by the few seconds the check took and a 15-minute job drifted off the clock.
    Cron and daily schedules are wall-clock times already, so they are simply the next one after now.
    """
    if job.schedule_type == "interval" and due_at is not None:
        seconds = parse_interval_to_seconds(job.schedule_value)
        if seconds and seconds > 0:
            due = ensure_utc(due_at)
            behind = (now - due).total_seconds()
            steps = int(behind // seconds) if behind > 0 else 0
            return calculate_job_next_run(db, job, from_time=due + timedelta(seconds=steps * seconds))
    return calculate_job_next_run(db, job, from_time=now)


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

        # Only runs that already have their permanent ledger row: deleting a finished run whose ledger write
        # failed would remove the last record that it ever happened.
        rows = (
            db.query(JobRun.id, JobRun.finished_at, JobRun.started_at, JobRun.queued_at)
            .filter(JobRun.job_id == job.id, JobRun.status.notin_(["running", "queued"]), JobRun.ledger_id.isnot(None))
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

    # Weekly recurring window, in the schedule time zone
    local_dt = to_schedule_time(now_u)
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


_URL_LIKE = re.compile(r"^[a-z][a-z0-9+.-]*://", re.IGNORECASE)


def target_host_of(server: Optional[str]) -> str:
    """The host name inside a target server value: 'https://sql01:8443', 'svc@sql01' and 'sql01' are all sql01."""
    value = (server or "").strip()
    if not value:
        return "localhost"
    if _URL_LIKE.match(value):
        try:
            host = urlsplit(value).hostname
            if host:
                return host.lower()
        except ValueError:
            pass
    value = value.rsplit("@", 1)[-1]
    if value.startswith("["):
        return value.split("]", 1)[0].lstrip("[").lower()
    if value.count(":") == 1:
        value = value.split(":", 1)[0]
    return value.lower()


def job_template_variables(db, job: Job, cust: Optional[Customer], global_vars: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    """The variables that are part of a job's definition (global, Client Folder, the job's own): what a
    {{NAME}} in its target server stands for before any run-time value is involved."""
    variables: Dict[str, str] = dict(global_vars) if global_vars is not None else {
        gv.key: gv.value for gv in db.query(GlobalVariable).all()
    }
    if cust:
        variables["CUSTOMER_NAME"] = cust.name
        variables["CUSTOMER_CODE"] = cust.code
        if cust.default_target_server:
            variables["CUSTOMER_SERVER"] = cust.default_target_server
        for k, v in cust.get_variables_dict().items():
            variables[str(k)] = str(v)
    for k, v in job.get_environment_dict().items():
        variables[str(k)] = str(v)
    return variables


def effective_target_host(db, job: Job, cust: Optional[Customer], global_vars: Optional[Dict[str, str]] = None) -> str:
    """
    The host a job really connects to, worked out the way the run does it: {{variables}} filled in, then the
    host taken out of a URL or user@host form. A blackout window for 'sql-prod*' used to be compared with the
    stored text, so it missed a job whose target was {{PROD_SQL_HOST}} or https://sql-prod01:8443.
    """
    raw = job.target_server or (cust.default_target_server if cust else None) or ""
    if "{{" in raw:
        raw = substitute_variables(raw, job_template_variables(db, job, cust, global_vars)) or ""
    return target_host_of(raw)


def find_matching_maintenance_windows(
    db,
    job: Job,
    cust: Optional[Customer] = None,
    at_utc: Optional[datetime] = None,
    active_windows: Optional[List[MaintenanceWindow]] = None,
    global_vars: Optional[Dict[str, str]] = None,
) -> List[MaintenanceWindow]:
    """
    Every active window that covers this job now, in a fixed order: a window for the job's own Client Folder or
    server before a general one, 'hold' before 'skip', then by id. When two windows overlap the outcome used
    to depend on the order the database happened to return them in.
    """
    now_u = ensure_utc(at_utc) or utcnow()
    if active_windows is None:
        active_windows = db.query(MaintenanceWindow).filter(MaintenanceWindow.is_active == True).all()  # noqa: E712
    matched: List[MaintenanceWindow] = []
    eff_server: Optional[str] = None
    for mw in active_windows:
        if not is_maintenance_window_active_now(mw, now_u):
            continue
        if mw.customer_id is not None and mw.customer_id != job.customer_id:
            continue
        pat = (mw.target_server_pattern or "").strip().lower()
        if pat:
            if eff_server is None:
                eff_server = effective_target_host(db, job, cust, global_vars)
            raw_server = (job.target_server or (cust.default_target_server if cust else None) or "localhost").strip().lower()
            if not (fnmatch.fnmatch(eff_server, pat) or fnmatch.fnmatch(raw_server, pat)):
                continue
        matched.append(mw)
    matched.sort(key=lambda w: (
        0 if (w.customer_id is not None or (w.target_server_pattern or "").strip()) else 1,
        0 if (w.behavior or "hold").lower() == "hold" else 1,
        w.id or 0,
    ))
    return matched


def find_matching_maintenance_window(
    db,
    job: Job,
    cust: Optional[Customer] = None,
    at_utc: Optional[datetime] = None,
    active_windows: Optional[List[MaintenanceWindow]] = None,
    global_vars: Optional[Dict[str, str]] = None,
) -> Optional[MaintenanceWindow]:
    """The window that decides what happens to this job now (see find_matching_maintenance_windows), if any."""
    matched = find_matching_maintenance_windows(db, job, cust, at_utc, active_windows, global_vars)
    return matched[0] if matched else None


def list_active_maintenance_window_names(db, at_utc: Optional[datetime] = None, principal=None) -> List[str]:
    """Names of the windows in force. With a principal limited to some Client Folders: global windows and their own folders' only."""
    now_u = ensure_utc(at_utc) or utcnow()
    windows = db.query(MaintenanceWindow).filter(MaintenanceWindow.is_active == True).all()
    return [w.name for w in windows if is_maintenance_window_active_now(w, now_u)
            and (principal is None or w.customer_id is None or principal.can_access_customer(w.customer_id))]


def is_file_ready(file_path: Path) -> bool:
    """
    True when the file can be opened for reading now (a writer that holds it locked makes this fail on
    Windows). Whether it has stopped CHANGING is decided by the watcher across several looks at the folder
    (FILE_WATCH_SETTLE_SECONDS), not here: one quarter-second pause per file treated a stalled upload as
    finished, and made a folder with a few hundred new files impossible to get through in time.
    """
    try:
        if not file_path.is_file():
            return False
        with open(file_path, "rb"):
            pass
        return True
    except Exception:
        return False


# Credential settings that are shown in the editor anyway (not secrets), so they are not masked in job output.
_PUBLIC_EXTRA_KEYS = ("from_addr", "use_tls", "use_ssl", "ssh_fingerprint", "simulate_only")

# Names a run-time value may not take: they change which programs and libraries a script loads, or belong to
# the scheduler. A job's own settings may still set them; a value typed at run time, a file name or an upstream
# job may not.
_RESERVED_RUNTIME_NAMES = ("PATH", "PATHEXT", "COMSPEC", "SYSTEMROOT", "WINDIR", "PSMODULEPATH", "BASH_ENV", "ENV",
                           "IFS", "HOME", "USERPROFILE", "TEMP", "TMP")
_RESERVED_RUNTIME_PREFIXES = ("PYTHON", "PERL5", "LD_", "DYLD_", "_NEXUS_", "NEXUS_CRED_", "NEXUS_RUN_AS", "CRED:")


def is_reserved_runtime_name(name: str) -> bool:
    upper = str(name).strip().upper()
    if upper in _RESERVED_RUNTIME_NAMES or upper.startswith(_RESERVED_RUNTIME_PREFIXES):
        return True
    return isolation.is_interpreter_control_name(upper)


# Values the scheduler itself hands to a job started by another job's outcome.
_CHAIN_PARAMETER_NAMES = ("UPSTREAM_JOB_ID", "UPSTREAM_JOB_NAME", "UPSTREAM_RUN_ID", "UPSTREAM_STATUS", "UPSTREAM_FILE")
_CRED_SECRET_PLACEHOLDER = re.compile(r"\{\{\s*CRED:[^}]*:(secret|password)\s*\}\}", re.IGNORECASE)


def sha256_text(text: Optional[str]) -> Optional[str]:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest() if text is not None else None


def sha256_file(path: Path) -> Optional[str]:
    try:
        digest = hashlib.sha256()
        with open(path, "rb") as handle:
            for block in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(block)
        return digest.hexdigest()
    except OSError:
        return None


def _secret_extra_values(extra: Optional[dict]) -> List[str]:
    """The values in a credential's extra settings that must not appear in job output (key passphrases, API
    tokens, private keys). A multi-line value is also masked line by line, as a script would print it."""
    found: List[str] = []
    for key, value in (extra or {}).items():
        if key in _PUBLIC_EXTRA_KEYS or isinstance(value, bool) or value is None:
            continue
        text = str(value)
        if len(text.strip()) < 6:
            continue
        found.append(text)
        if "\n" in text:
            found.extend(line.strip() for line in text.splitlines() if len(line.strip()) >= 12)
    return found


class RunRefused(Exception):
    """A run that must not start (a setting, a missing credential, a path the server may not touch). The
    message goes into the run record; the job's retry and on-failure settings still apply."""


class JobSchedulerEngine:
    def __init__(self):
        self._running: bool = False
        self._loop_task: Optional[asyncio.Task] = None
        self._file_watcher_task: Optional[asyncio.Task] = None
        self._queue_dispatcher_task: Optional[asyncio.Task] = None

        self._running_jobs: Set[int] = set()
        # Track active running JobRun IDs per queue_id (0 = unqueued default)
        self._active_runs_by_queue: Dict[int, Set[int]] = {}
        # File triggers: what has been dealt with (path -> modified time), and for files not dealt with yet,
        # what they looked like and since when (to tell a file that has stopped changing from one still arriving).
        self._processed_files: Dict[Tuple[int, str], float] = {}
        self._file_seen: Dict[Tuple[int, str], Tuple[float, float, float]] = {}
        self._watch_cleanup_at: Dict[int, float] = {}
        self._watch_path_warned: Set[Tuple[int, str]] = set()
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
        # When the schedule loop last went round; /health uses it to notice a loop that has stopped turning.
        self.last_tick_monotonic: Optional[float] = None
        self._scans_in_flight: Set[str] = set()
        # Runs another scheduler instance was executing when this one took over by lease expiry are not
        # touched until this time (monotonic): the other instance may still be alive and finishing them.
        self._foreign_recovery_at: Optional[float] = None
        self._credential_use_logged: Set[Tuple[int, str, str]] = set()
        self._license_alert_state: Optional[str] = None
        self._was_blocked_by_license = False

    # ------------------------------------------------------------------------------------------------
    # State
    # ------------------------------------------------------------------------------------------------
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

    @property
    def instance_id(self) -> str:
        return self._lease.instance_id if self._lease is not None else "unstarted"

    def _may_start_work(self) -> bool:
        """New work (a schedule, a file trigger, a queued run) starts only while this instance can still take
        it that it holds the lease. Asked every time, so a renewal that hangs stops new work at once."""
        if not settings.SCHEDULER_SINGLE_INSTANCE_LOCK:
            return True
        return self._lease is not None and self._lease.is_current()

    def get_queue_stats(self, queue_id: int) -> Tuple[int, int]:
        """
        Returns (active_running_count, waiting_queued_count) for a BatchQueue, read from the database so the
        answer is the same whichever instance (the active scheduler or a standby) serves the request.
        """
        with get_db_context() as db:
            q = db.query(BatchQueue).filter(BatchQueue.id == queue_id).first()
            if not q:
                return len(self._active_runs_by_queue.get(queue_id, set())), 0
            in_queue = or_(JobRun.queue_id == q.id, (JobRun.queue_id.is_(None)) & (JobRun.queue_name == q.name))
            running_cnt = db.query(JobRun).filter(JobRun.status == "running", in_queue).count()
            waiting_cnt = db.query(JobRun).filter(JobRun.status == "queued", in_queue).count()
        return running_cnt, waiting_cnt

    # ------------------------------------------------------------------------------------------------
    # Start, stop and the lease
    # ------------------------------------------------------------------------------------------------
    def start(self):
        if self._running:
            return
        schedule_zone()   # a time zone name that cannot be loaded stops the start, with a clear message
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

    def _audit_system_event(self, action: str, detail: str) -> None:
        """An audit row (and through it an alert) for something the scheduler itself did or noticed. Never raises."""
        try:
            with get_db_context() as db:
                log_audit_event(db, None, action, "scheduler", self.instance_id[:200], detail, commit=False)
        except Exception as exc:
            logger.error(f"Could not record {action}: {exc}")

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
                logger.warning(
                    "SCHEDULER_SINGLE_INSTANCE_LOCK is off: nothing stops a second server on this database from "
                    "running every job a second time."
                )
            if not acquired:
                if reason.split(";")[0] != last_reason:
                    last_reason = reason.split(";")[0]
                    logger.warning(f"Scheduler on STANDBY (no jobs will be started by this process): {reason}")
                await asyncio.sleep(min(5.0, max(1.0, lease.ttl / 6.0)))
                continue

            last_reason = None
            logger.info(f"This process is now the active scheduler ({lease.instance_id}): {reason}.")
            # After a takeover by expiry the previous scheduler may still be alive and running jobs it has not
            # been able to record. Its runs are left alone for one more lease period: by then it has either
            # recorded them or stopped them itself, and they can safely be treated as abandoned.
            self._foreign_recovery_at = (time.monotonic() + lease.ttl) if lease.acquire_kind == "expired" else None
            if settings.SCHEDULER_SINGLE_INSTANCE_LOCK:
                lease.note_progress(max(120.0, 12.0 * settings.SCHEDULER_CHECK_INTERVAL_SECONDS))
                lease.start_heartbeat()
            self._is_leader = True
            await asyncio.to_thread(
                self._audit_system_event, "SCHEDULER_BECAME_ACTIVE", f"This instance now runs the schedules: {reason}."
            )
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
            await self._interrupt_running_jobs("scheduler handover", grace_seconds=30)
            await asyncio.to_thread(
                self._audit_system_event, "SCHEDULER_LEASE_LOST",
                "This instance lost the scheduler lease. Its schedules were stopped and its running jobs were "
                "interrupted; their failure alert, retry and on-failure settings are applied by the instance that takes over.",
            )
            lease.reset_after_loss()

    async def _interrupt_running_jobs(self, actor: str, grace_seconds: float = 30) -> None:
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
        _, still_running = await asyncio.wait(list(self._job_tasks), timeout=max(1.0, grace_seconds))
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
        # carried out at the next start (see _recover_interrupted_runs). The wait is short on purpose: a
        # platform that stops the process gives it only seconds (SHUTDOWN_GRACE_SECONDS), and the lease must
        # be handed back inside that time or the next instance waits a whole lease period for it.
        await self._interrupt_running_jobs("server shutdown", grace_seconds=settings.SHUTDOWN_GRACE_SECONDS)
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

    # ------------------------------------------------------------------------------------------------
    # Rows: a queued run, a run that was deliberately not started
    # ------------------------------------------------------------------------------------------------
    def _add_queued_run(
        self,
        db,
        job: Job,
        *,
        trigger_type: str,
        cust: Optional[Customer] = None,
        triggered_file: Optional[str] = None,
        runtime_params: Optional[Dict[str, Any]] = None,
        parent_run_id: Optional[int] = None,
        retry_attempt: int = 0,
        triggered_by: Optional[str] = None,
        not_before: Optional[datetime] = None,
    ) -> JobRun:
        """
        Adds a queued run for a job INSIDE the caller's transaction. That is the point: the schedule check moves
        a job's next run time and creates its run in one commit, so a failure in between can no longer leave a
        schedule that has moved on with no run (and no record) for the time that was due.
        """
        if cust is None and job.customer_id:
            cust = db.query(Customer).filter(Customer.id == job.customer_id).first()
        effective_q_id = job.queue_id or (cust.default_queue_id if cust else None)
        queue: Optional[BatchQueue] = None
        if effective_q_id:
            queue = db.query(BatchQueue).filter(BatchQueue.id == effective_q_id).first()
        if not queue:
            queue = db.query(BatchQueue).filter(BatchQueue.name == "Default-MultiThread").first()

        run_record = JobRun(
            job_id=job.id,
            trigger_type=trigger_type,
            triggered_file=triggered_file,
            status="queued",
            queue_name=queue.name if queue else "Default-MultiThread",
            queue_id=queue.id if queue else None,
            runtime_params=json.dumps(runtime_params) if runtime_params else None,
            queued_at=utcnow(),
            parent_run_id=parent_run_id,
            retry_attempt=retry_attempt,
            triggered_by=triggered_by,
            # Provisional: both are stamped again from the definition actually used when the run starts.
            definition_sha256=job_definition_sha256(job),
            job_version=job.version,
            not_before=not_before,
        )
        db.add(run_record)
        db.flush()
        if job.last_status not in ("running",):
            job.last_status = "queued"
        return run_record

    @staticmethod
    def _add_unrun_record(
        db, job: Job, now: datetime, trigger_type: str, status: str, message: str, triggered_file: Optional[str] = None,
        set_job_status: bool = True,
    ) -> JobRun:
        """A run row for an occurrence that was due and deliberately not started (skipped, missed). It reaches
        the permanent run ledger like any finished run, so "it did not run, and why" is on record."""
        rec = JobRun(
            job_id=job.id,
            trigger_type=trigger_type,
            triggered_file=triggered_file,
            status=status,
            queued_at=now,
            started_at=now,
            finished_at=now,
            duration_seconds=0.0,
            exit_code=None,
            error_message=message,
        )
        db.add(rec)
        db.flush()
        if set_job_status:
            job.last_status = status
        return rec

    @staticmethod
    def _has_waiting_scheduled_run(db, job_id: int) -> bool:
        """True when a timer-started run of this job is already waiting in the queue."""
        return db.query(JobRun.id).filter(
            JobRun.job_id == job_id,
            JobRun.status == "queued",
            JobRun.trigger_type.in_(["scheduled", "misfire_recovery"]),
        ).first() is not None

    # ------------------------------------------------------------------------------------------------
    # Missed runs (downtime) and interrupted runs
    # ------------------------------------------------------------------------------------------------
    async def check_and_recover_missed_jobs(self) -> Dict[str, int]:
        """
        Detects jobs that missed their scheduled execution while the server was down or offline,
        applying each job's misfire_policy ('run_once_immediately', 'run_within_grace', 'skip_and_log').
        Only the active scheduler does this; a standby answers that it did nothing.
        """
        if settings.SCHEDULER_SINGLE_INSTANCE_LOCK and self._running and not self._is_leader:
            return {"recovered": 0, "missed_logged": 0, "standby": True}
        summary, missed_to_alert = await asyncio.to_thread(self._recover_missed_pass, utcnow())
        if self._queue_wakeup:
            self._queue_wakeup.set()
        await self._alert_missed_runs(missed_to_alert)
        return summary

    def _recover_missed_pass(self, now: datetime) -> Tuple[Dict[str, int], List[Tuple[int, int]]]:
        recovered_runs = 0
        logged_missed = 0
        missed_to_alert: List[Tuple[int, int]] = []
        threshold = timedelta(seconds=settings.MISFIRE_THRESHOLD_SECONDS)

        with get_db_context() as db:
            prev_hb = self._record_heartbeat(db, now)
            overdue_cutoff = now - threshold
            overdue_jobs = db.query(Job).filter(
                Job.is_enabled == True,  # noqa: E712
                Job.schedule_type.in_(["cron", "interval", "daily"]),
                Job.next_run_at != None,  # noqa: E711
                Job.next_run_at <= now,
            ).all()
            if not overdue_jobs:
                return {"recovered": 0, "missed_logged": 0}, []
            customers = {c.id: c for c in db.query(Customer).all()}
            active_windows = db.query(MaintenanceWindow).filter(MaintenanceWindow.is_active == True).all()  # noqa: E712
            global_vars = {gv.key: gv.value for gv in db.query(GlobalVariable).all()}

            for job in overdue_jobs:
                next_dt = ensure_utc(job.next_run_at)
                if not next_dt or next_dt > overdue_cutoff:
                    continue
                cust = customers.get(job.customer_id) if job.customer_id else None
                overdue_seconds = (now - next_dt).total_seconds()
                policy = (job.misfire_policy or "run_once_immediately").lower()
                try:
                    new_next = advance_job_schedule(db, job, next_dt, now)
                except Exception as calc_err:
                    logger.error(f"Job #{job.id} ('{job.name}'): could not work out its next run time: {calc_err}")
                    continue

                # Advance next_run_at to the future so we only recover/log ONCE even if multiple cycles were missed
                job.next_run_at = new_next

                # A catch-up run is still a run: it must not start in a paused Client Folder, on a day the job
                # is not allowed to run, or inside a blackout window that says to skip.
                reason = None
                if cust and cust.is_paused:
                    reason = ("folder_paused", f"Client Folder '{cust.name}' is paused")
                else:
                    hols = get_holiday_entries_for_job(db, job)
                    if not is_day_permitted(now, parse_allowed_weekdays(job.allowed_days), hols, job.holiday_behavior or "skip"):
                        reason = ("holiday_skipped", "today is a holiday or not one of the job's allowed days")
                    else:
                        window = find_matching_maintenance_window(db, job, cust, now, active_windows, global_vars)
                        if window is not None and (window.behavior or "hold").lower() == "skip":
                            reason = ("blackout_skipped", f"Maintenance Window '{window.name}' is active")
                if reason is not None:
                    logged_missed += 1
                    self._add_unrun_record(
                        db, job, now, reason[0], "skipped",
                        f"Scheduled execution at {next_dt.isoformat()} was missed while the server was down and was "
                        f"not caught up: {reason[1]}.",
                    )
                    continue

                should_execute_recovery = True
                if policy == "run_within_grace":
                    should_execute_recovery = overdue_seconds <= (job.misfire_grace_seconds or 14400)
                elif policy == "skip_and_log":
                    should_execute_recovery = False

                if should_execute_recovery:
                    recovered_runs += 1
                    if not self._has_waiting_scheduled_run(db, job.id):
                        self._add_queued_run(db, job, trigger_type="misfire_recovery", cust=cust)
                    logger.warning(
                        f"Downtime Misfire Recovery: Job #{job.id} ('{job.name}') missed run at {next_dt.isoformat()} "
                        f"({int(overdue_seconds)}s late). Enqueueing immediate catch-up execution."
                    )
                else:
                    logged_missed += 1
                    missed_rec = self._add_unrun_record(
                        db, job, now, "missed_downtime", "missed",
                        f"Missed scheduled execution at {next_dt.isoformat()} ({int(overdue_seconds)}s overdue; "
                        f"policy='{policy}', last_heartbeat='{prev_hb.isoformat() if prev_hb else 'unknown'}').",
                    )
                    missed_to_alert.append((job.id, missed_rec.id))
                    logger.warning(
                        f"Downtime Missed Run Logged: Job #{job.id} ('{job.name}') skipped per policy '{policy}'."
                    )
        return {"recovered": recovered_runs, "missed_logged": logged_missed}, missed_to_alert

    def _collect_interrupted_runs(self, include_foreign: bool) -> Tuple[List[Dict[str, Any]], int]:
        """Database half of _recover_interrupted_runs. Returns (runs to follow up, runs left for later)."""
        interrupted: List[Dict[str, Any]] = []
        deferred = 0
        me = self.instance_id
        with get_db_context() as db:
            rows = (
                db.query(JobRun)
                .options(defer(JobRun.stdout), defer(JobRun.stderr))
                .filter(or_(JobRun.status == "running", JobRun.recovery_pending == True))  # noqa: E712
                .order_by(JobRun.id.asc())
                .all()
            )
            for run in rows:
                crashed = run.status == "running"
                if crashed:
                    if run.id in self._active_run_ids:
                        continue   # this process is running it right now
                    if run.owner_instance and run.owner_instance != me and not include_foreign:
                        deferred += 1
                        continue
                job = db.query(Job).filter(Job.id == run.job_id).first()
                remote_note = ""
                allow_retry = True
                if crashed:
                    run.status = "failed"
                    run.finished_at = utcnow()
                    run.error_message = "Interrupted: the server stopped or restarted while this job was running."
                    if job is not None:
                        cust = db.query(Customer).filter(Customer.id == job.customer_id).first() if job.customer_id else None
                        mode = job.execution_mode or (cust.default_execution_mode if cust else "local") or "local"
                        server = job.target_server or (cust.default_target_server if cust else None)
                        if not isolation.runs_on_this_host(mode, server):
                            # Nobody stopped the script on the other server. Starting it again here could run it twice.
                            allow_retry = False
                            remote_note = (
                                f" The job runs on another server ({server or 'unknown'}), where the script may still be "
                                "running: it was NOT retried automatically. Check that server, then run the job again if needed."
                            )
                            run.error_message += remote_note
                elif "could not be confirmed" in (run.error_message or ""):
                    allow_retry = False
                status = run.status
                if job is None:
                    run.recovery_pending = False
                    continue
                if status in ("failed", "timeout"):
                    job.last_status = status
                params: Dict[str, Any] = {}
                try:
                    params = json.loads(run.runtime_params) if run.runtime_params else {}
                except ValueError:
                    params = {}
                interrupted.append({
                    "job_id": job.id, "run_id": run.id, "job_name": job.name, "status": status, "crashed": crashed,
                    "retry_attempt": run.retry_attempt or 0, "max_retries": job.max_retries or 0,
                    "retry_delay": job.retry_delay_seconds if job.retry_delay_seconds is not None else 10,
                    "triggered_file": run.triggered_file, "runtime_params": params,
                    "on_success": job.get_on_success_job_ids_list(), "on_failure": job.get_on_failure_job_ids_list(),
                    "allow_retry": allow_retry,
                })
        return interrupted, deferred

    async def _recover_interrupted_runs(self, include_foreign: bool = True) -> int:
        """
        Runs that were executing when the server stopped (a crash, a restart or a deploy) are failures like any
        other: the job's status is updated, the failure alert is sent, and the job's own retry and on-failure
        settings are applied. Covers rows still marked 'running' (unclean stop) and rows whose follow-up (alert,
        retry, downstream jobs) was not finished: a run interrupted by a clean shutdown or a lost lease, or a
        run whose result was saved just before the process ended.

        include_foreign=False leaves alone runs that another scheduler instance claimed and that are still
        marked running: after a takeover that instance may be alive and finishing them.
        """
        interrupted, deferred = await asyncio.to_thread(self._collect_interrupted_runs, include_foreign)
        for item in interrupted:
            if item["crashed"]:
                logger.warning(
                    f"Run {item['run_id']} of job #{item['job_id']} ('{item['job_name']}') was interrupted by a server stop; "
                    "applying its failure alert and retry settings."
                )
            try:
                await self._handle_run_outcome(
                    job_id=item["job_id"], run_record_id=item["run_id"], status=item["status"],
                    retry_attempt=item["retry_attempt"], max_retries=item["max_retries"], retry_delay=item["retry_delay"],
                    triggered_file=item["triggered_file"], runtime_params=item["runtime_params"],
                    on_success_targets=item["on_success"], on_failure_targets=item["on_failure"],
                    upstream_job_name=item["job_name"], allow_retry=item["allow_retry"],
                )
                await asyncio.to_thread(self._clear_follow_up, item["run_id"])
            except Exception as rec_err:
                logger.error(f"Could not apply failure handling to interrupted run {item['run_id']}: {rec_err}", exc_info=True)
        if deferred:
            logger.warning(
                f"{deferred} run(s) claimed by the previous scheduler instance are still marked running; they are "
                "left alone until that instance has had a full lease period to record or stop them."
            )
        return len(interrupted)

    @staticmethod
    def _clear_follow_up(run_id: int) -> None:
        with get_db_context() as db:
            db.query(JobRun).filter(JobRun.id == run_id).update({"recovery_pending": False}, synchronize_session=False)

    # ------------------------------------------------------------------------------------------------
    # The schedule loop
    # ------------------------------------------------------------------------------------------------
    async def _scheduler_loop(self):
        """Startup misfire recovery followed by periodic schedule checks."""
        self.last_tick_monotonic = time.monotonic()
        try:
            # First, before anything else can yield: the dispatcher starts alongside this loop, and a run it has
            # just claimed must not be mistaken for one that a server stop interrupted.
            await self._recover_interrupted_runs(include_foreign=self._foreign_recovery_at is None)
            await asyncio.to_thread(self._retention_pass)
            from app.executor import purge_stale_temp_files
            purged = await asyncio.to_thread(purge_stale_temp_files)
            if purged:
                logger.info(f"Removed {purged} leftover job temp file(s) from an earlier run of the server.")
            await self.check_and_recover_missed_jobs()
        except Exception as startup_err:
            logger.error(f"Error during startup misfire recovery check: {startup_err}", exc_info=True)

        last_prune_mono = time.monotonic()
        last_seal_mono = 0.0
        last_verify_mono = 0.0
        last_daily_mono = 0.0
        while self._running:
            self.last_tick_monotonic = time.monotonic()
            if self._lease is not None:
                self._lease.note_progress()
            try:
                if self._foreign_recovery_at is not None and time.monotonic() >= self._foreign_recovery_at:
                    self._foreign_recovery_at = None
                    await self._recover_interrupted_runs(include_foreign=True)
                if self._may_start_work():
                    await self._check_and_run_due_jobs()
                    await self._check_sla_watchdogs()
                mono = time.monotonic()
                if mono - last_seal_mono >= 60:
                    last_seal_mono = mono
                    await asyncio.to_thread(self._seal_pass)
                if mono - last_prune_mono >= 900:
                    last_prune_mono = mono
                    await asyncio.to_thread(self._retention_pass)
                if mono - last_verify_mono >= 3600:
                    last_verify_mono = mono
                    await asyncio.to_thread(self._verification_pass)
                if mono - last_daily_mono >= 6 * 3600:
                    last_daily_mono = mono
                    await asyncio.to_thread(self._license_watch_pass)
                    await asyncio.to_thread(self._change_request_housekeeping)
                    from app.executor import purge_stale_temp_files
                    await asyncio.to_thread(purge_stale_temp_files)
            except Exception as e:
                logger.error(f"Error in scheduler tick: {e}", exc_info=True)

            await asyncio.sleep(settings.SCHEDULER_CHECK_INTERVAL_SECONDS)

    def _retention_pass(self) -> None:
        """Run-log retention and the long-lived run ledger's own retention. Runs on a worker thread."""
        with get_db_context() as db:
            prune_summary = prune_job_runs(db)
            if prune_summary["deleted_total"] > 0:
                logger.info(f"Periodic log retention sweep pruned {prune_summary['deleted_total']} old/excess run log(s).")
        try:
            from app import audit as audit_module
            catch_up = getattr(audit_module, "catch_up_run_ledger", None)
            if catch_up is not None:
                catch_up()
        except Exception as exc:
            logger.error(f"Run ledger catch-up failed: {exc}")
        with get_db_context() as db:
            ledger_removed = prune_run_ledger(db, settings.RUN_LEDGER_RETENTION_DAYS)
            if ledger_removed and not getattr(prune_run_ledger, "records_its_own_audit", False):
                log_audit_event(
                    db, None, "RUN_LEDGER_PRUNED", "run_ledger", None,
                    f"Removed {ledger_removed} ledger row(s) older than "
                    f"{settings.RUN_LEDGER_RETENTION_DAYS} day(s) (RUN_LEDGER_RETENTION_DAYS)",
                    commit=False,
                )

    @staticmethod
    def _seal_pass() -> None:
        """Seals audit rows that an earlier attempt left unsealed (for example after two processes collided),
        without waiting for the next audited request. Runs on a worker thread."""
        try:
            from app import audit as audit_module
            audit_module.seal_audit_chain()
            for name in ("seal_ledger_chain", "deliver_outside_copy"):
                extra = getattr(audit_module, name, None)
                if extra is not None:
                    extra()
        except Exception as exc:
            logger.error(f"Audit chain sealing failed: {exc}")
        try:
            from app import job_versions
            job_versions.release_expired_holds()   # queues / blackout windows whose auto-resume time has come
        except Exception as exc:
            logger.error(f"Releasing expired pauses failed: {exc}")

    @staticmethod
    def _verification_pass() -> None:
        """Hourly: verify the audit chain (the result is recorded, and a break raises an alert)."""
        try:
            from app import audit as audit_module
            verify = getattr(audit_module, "run_scheduled_verification", None)
            if verify is not None:
                result = verify()
                if isinstance(result, dict) and result.get("status") not in (None, "ok"):
                    logger.error(f"Audit trail verification: {result.get('status')} ({result.get('problems') or result.get('problem')})")
        except Exception as exc:
            logger.error(f"Audit trail verification could not run: {exc}")

    @staticmethod
    def _change_request_housekeeping() -> None:
        """Expires change requests nobody decided in time and thins out the text of old refused ones."""
        try:
            from app import job_versions
            tidy = getattr(job_versions, "housekeeping", None)
            if tidy is not None:
                with get_db_context() as db:
                    tidy(db, force=True)
        except Exception as exc:
            logger.error(f"Change-request housekeeping failed: {exc}")

    def _license_watch_pass(self) -> None:
        """Mails SECURITY_ALERT_TO before the license runs out, so the first sign is not jobs that stop."""
        try:
            from app.license_service import get_status
            from app.notifications import send_system_alert_sync
            status = get_status(use_cache=False)
            days = status.days_left
            marker = None
            if status.state in ("expired", "none") and settings.LICENSE_ENFORCEMENT:
                marker = "blocked"
            elif status.state == "grace":
                marker = "grace"
            elif days is not None:
                for limit in (1, 7, 14, 30):
                    if days <= limit:
                        marker = f"{limit}d"
                        break
            if marker is None or marker == self._license_alert_state:
                return
            self._license_alert_state = marker
            enforced = "License enforcement is ON: scheduled and file-triggered jobs stop when the license lapses." \
                if settings.LICENSE_ENFORCEMENT else "License enforcement is off, so jobs keep running."
            send_system_alert_sync(
                f"[{settings.APP_NAME}] License: {status.state}" + (f" ({days} day(s) left)" if days is not None else ""),
                f"{status.message}\n\n{enforced}\nApply a new key under Vault & Access Control, License.",
            )
        except Exception as exc:
            logger.error(f"License watch failed: {exc}")

    async def _check_and_run_due_jobs(self):
        missed_to_alert, skipped_to_alert, queued_any = await asyncio.to_thread(self._due_jobs_pass, utcnow())
        if queued_any and self._queue_wakeup:
            self._queue_wakeup.set()
        await self._alert_missed_runs(missed_to_alert)
        if settings.ALERT_ON_SKIPPED_RUNS:
            await self._alert_missed_runs(skipped_to_alert)

    def _due_jobs_pass(self, now: datetime) -> Tuple[List[Tuple[int, int]], List[Tuple[int, int]], bool]:
        """
        One look at the schedules, as one database transaction on a worker thread: each due job's next run time
        is moved on AND its run (or the record of why it did not run) is written before the single commit. If
        anything fails the whole pass rolls back and the next pass sees the same jobs still due; nothing is
        half done.
        """
        missed_to_alert: List[Tuple[int, int]] = []
        skipped_to_alert: List[Tuple[int, int]] = []
        queued_any = False

        with get_db_context() as db:
            self._record_heartbeat(db, now)

            # Initialize unscheduled jobs
            uninitialized = db.query(Job).filter(
                Job.is_enabled == True,  # noqa: E712
                Job.schedule_type.in_(["cron", "interval", "daily"]),
                Job.next_run_at == None,  # noqa: E711
            ).all()
            for job in uninitialized:
                job.next_run_at = calculate_job_next_run(db, job, from_time=now)

            # Only the jobs that are due, asked of the database (indexed), not every job on every pass.
            due_jobs = db.query(Job).filter(
                Job.is_enabled == True,  # noqa: E712
                Job.schedule_type.in_(["cron", "interval", "daily"]),
                Job.next_run_at != None,  # noqa: E711
                Job.next_run_at <= now,
            ).order_by(Job.next_run_at.asc()).all()
            if not due_jobs:
                return missed_to_alert, skipped_to_alert, False

            customers = {c.id: c for c in db.query(Customer).all()}
            active_windows = db.query(MaintenanceWindow).filter(MaintenanceWindow.is_active == True).all()  # noqa: E712
            global_vars = {gv.key: gv.value for gv in db.query(GlobalVariable).all()}
            overdue_threshold = now - timedelta(seconds=max(settings.MISFIRE_THRESHOLD_SECONDS, 60))
            license_blocked = automatic_runs_blocked()
            if license_blocked and not self._was_blocked_by_license:
                log_audit_event(
                    db, None, "LICENSE_BLOCKING_RUNS", "license", None,
                    "Scheduled and file-triggered runs are being skipped: the license is missing or has expired.",
                    commit=False,
                )
            self._was_blocked_by_license = license_blocked

            for job in due_jobs:
                next_dt = ensure_utc(job.next_run_at)
                if not next_dt or next_dt > now:
                    continue
                cust = customers.get(job.customer_id) if job.customer_id else None
                try:
                    new_next = advance_job_schedule(db, job, next_dt, now)
                    hols = get_holiday_entries_for_job(db, job)
                    day_ok = is_day_permitted(now, parse_allowed_weekdays(job.allowed_days), hols, job.holiday_behavior or "skip")
                    active_mw = find_matching_maintenance_window(db, job, cust, now, active_windows, global_vars)
                except Exception as calc_err:
                    # One job with a bad setting must not stop the others in this pass.
                    logger.error(f"Job #{job.id} ('{job.name}'): schedule check failed, it is left as it is: {calc_err}")
                    continue

                job.next_run_at = new_next
                due_text = next_dt.isoformat()

                # Licensing: no valid key / expired beyond the grace period -> do not start automatic runs
                if license_blocked:
                    rec = self._add_unrun_record(
                        db, job, now, "license_skipped", "skipped",
                        "Scheduled execution skipped: NexusOrchestrator license is missing or expired. Apply a valid "
                        "key under Vault & Access Control > License.",
                    )
                    skipped_to_alert.append((job.id, rec.id))
                    continue

                # A paused Client Folder: the occurrence is not run, and that is recorded. (It used to be left
                # due, so everything that came due during the pause ran in a burst the moment it was resumed.)
                if cust and cust.is_paused:
                    rec = self._add_unrun_record(
                        db, job, now, "folder_paused", "skipped",
                        f"Scheduled execution at {due_text} skipped: Client Folder '{cust.name}' is paused.",
                    )
                    skipped_to_alert.append((job.id, rec.id))
                    continue

                # Maintenance / Blackout Windows before misfire or normal dispatch
                if active_mw is not None:
                    if (active_mw.behavior or "hold").lower() == "skip":
                        rec = self._add_unrun_record(
                            db, job, now, "blackout_skipped", "skipped",
                            f"Scheduled execution skipped during Maintenance Window '{active_mw.name}'.",
                        )
                        skipped_to_alert.append((job.id, rec.id))
                        continue
                    # 'hold': at most one waiting run, kept queued until the window ends
                    already_waiting = db.query(JobRun.id).filter(JobRun.job_id == job.id, JobRun.status == "queued").first()
                    if not already_waiting:
                        self._add_queued_run(db, job, trigger_type="scheduled", cust=cust)
                        queued_any = True
                    else:
                        self._add_unrun_record(
                            db, job, now, "overlap_skipped", "skipped",
                            f"Scheduled execution at {due_text} not queued: a run of this job is already waiting "
                            f"for Maintenance Window '{active_mw.name}' to end.", set_job_status=False,
                        )
                    continue

                # Not a day this job may run (a holiday, or outside its allowed days)
                if not day_ok:
                    self._add_unrun_record(
                        db, job, now, "holiday_skipped", "skipped",
                        f"Scheduled execution at {due_text} skipped: a holiday, or not one of the job's allowed days.",
                    )
                    continue

                # If severely overdue (e.g. host slept or DB restored), route through misfire policy
                if next_dt < overdue_threshold:
                    policy = (job.misfire_policy or "run_once_immediately").lower()
                    overdue_secs = (now - next_dt).total_seconds()
                    if policy == "skip_and_log" or (policy == "run_within_grace" and overdue_secs > (job.misfire_grace_seconds or 14400)):
                        missed_rec = self._add_unrun_record(
                            db, job, now, "missed_downtime", "missed",
                            f"Missed scheduled execution at {due_text} ({int(overdue_secs)}s late; policy={policy}).",
                        )
                        missed_to_alert.append((job.id, missed_rec.id))
                        continue
                    if not self._has_waiting_scheduled_run(db, job.id):
                        self._add_queued_run(db, job, trigger_type="misfire_recovery", cust=cust)
                        queued_any = True
                    continue

                # A job that takes longer than its interval must not pile up an ever-growing backlog:
                # keep at most ONE timer-started run waiting behind the one that is still executing. The
                # occurrence that is dropped is recorded, so the ledger shows it was due and why it did not run.
                if self._has_waiting_scheduled_run(db, job.id):
                    self._add_unrun_record(
                        db, job, now, "overlap_skipped", "skipped",
                        f"Scheduled execution at {due_text} not queued: an earlier scheduled run of this job is still waiting to start.",
                        set_job_status=False,
                    )
                    continue
                self._add_queued_run(db, job, trigger_type="scheduled", cust=cust)
                queued_any = True

        return missed_to_alert, skipped_to_alert, queued_any

    async def _alert_missed_runs(self, missed: List[Tuple[int, int]]) -> None:
        """A scheduled run that was missed and not caught up is told to the same people as a failure: a job
        that silently did not run is as much a problem as one that ran and failed."""
        if not missed or not settings.ALERT_ON_MISSED_RUNS:
            return
        from app.notifications import notify_job_error_async
        for job_id, run_id in missed:
            try:
                await notify_job_error_async(job_id, run_id)
            except Exception as notify_err:
                logger.error(f"Missed-run alert failed for job {job_id} (run {run_id}): {notify_err}")

    # ------------------------------------------------------------------------------------------------
    # File triggers
    # ------------------------------------------------------------------------------------------------
    async def _run_folder_scan(self, scan_key: str, func, *args) -> Optional[list]:
        """
        Runs a folder check on a worker thread and waits a limited time for it. If the folder does not answer
        (an unreachable share can hang for minutes) the check is left to finish in the background and that
        folder is not looked at again until it has.
        """
        self._scans_in_flight.add(scan_key)
        task = asyncio.ensure_future(asyncio.to_thread(func, *args))
        def _scan_finished(t, k=scan_key):
            self._scans_in_flight.discard(k)
            if not t.cancelled():
                t.exception()    # retrieved so asyncio does not warn about an unobserved failure
        task.add_done_callback(_scan_finished)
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
                if self._may_start_work():
                    await self._check_file_triggers()
            except Exception as e:
                logger.error(f"Error in file watcher tick: {e}", exc_info=True)
            await asyncio.sleep(2)

    def _collect_watches(self, now: datetime) -> List[Dict[str, Any]]:
        """Which folders to look at (database only, no file access). Runs on a worker thread."""
        watches: List[Dict[str, Any]] = []
        with get_db_context() as db:
            watch_jobs = db.query(Job).filter(
                Job.is_enabled == True,  # noqa: E712
                or_(Job.schedule_type == "file_watch", (Job.watch_folder != None) & (Job.watch_folder != "")),  # noqa: E711
            ).all()
            if not watch_jobs:
                return watches
            customers = {c.id: c for c in db.query(Customer).all()}
            active_windows = db.query(MaintenanceWindow).filter(MaintenanceWindow.is_active == True).all()  # noqa: E712
            global_vars = {gv.key: gv.value for gv in db.query(GlobalVariable).all()}

            for job in watch_jobs:
                cust = customers.get(job.customer_id) if job.customer_id else None
                if cust and cust.is_paused:
                    continue

                effective_watch = job.watch_folder
                if not effective_watch and job.schedule_type == "file_watch" and cust:
                    effective_watch = cust.default_watch_folder
                if not effective_watch:
                    continue

                # The scheduler itself reads this folder and may move or delete files in it. It must never be
                # the install folder, a folder above it, or one of the server's own folders.
                problem = isolation.server_path_problem(effective_watch, "watch folder")
                if problem:
                    if (job.id, str(effective_watch)) not in self._watch_path_warned:
                        self._watch_path_warned.add((job.id, str(effective_watch)))
                        logger.error(f"Job #{job.id} ('{job.name}') is not watched: {problem}")
                        log_audit_event(db, None, "WATCH_FOLDER_REFUSED", "job", job.name, problem, commit=False)
                    continue

                # Respect allowed_days and holiday calendar if configured on the file trigger job
                hols = get_holiday_entries_for_job(db, job)
                allowed_wd = parse_allowed_weekdays(job.allowed_days)
                if not is_day_permitted(now, allowed_wd, hols, job.holiday_behavior or "skip"):
                    continue

                # Respect Maintenance / Blackout Windows on file triggers
                active_mw = find_matching_maintenance_window(db, job, cust, now, active_windows, global_vars)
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
        return watches

    def _known_file_times(self, job_id: int, files: List[Tuple[str, float, float]]) -> Dict[str, Tuple[float, bool]]:
        """
        For files this process has not seen yet: what the database remembers. Returns path -> (modified time
        that was handled, whether a run for it is still queued or running). Runs on a worker thread.

        The memory is the processed_files table, which log retention never touches. For files handled before
        that table existed, the permanent run ledger (and the run log, for runs still in progress) is asked,
        and the answer is copied into the table.
        """
        from app.models import RunLedger
        known: Dict[str, Tuple[float, bool]] = {}
        paths = [f[0] for f in files]
        mtimes = {f[0]: f[1] for f in files}
        with get_db_context() as db:
            for i in range(0, len(paths), 400):
                chunk = paths[i:i + 400]
                for row in db.query(ProcessedFile).filter(ProcessedFile.job_id == job_id, ProcessedFile.file_path.in_(chunk)).all():
                    active = False
                    if row.run_id:
                        active = db.query(JobRun.id).filter(
                            JobRun.id == row.run_id, JobRun.job_id == job_id, JobRun.status.in_(["queued", "running"])
                        ).first() is not None
                    known[row.file_path] = (row.file_mtime, active)
            for path in paths:
                if path in known:
                    continue
                mtime = mtimes[path]
                live = db.query(JobRun.id, JobRun.queued_at).filter(
                    JobRun.job_id == job_id, JobRun.triggered_file == path, JobRun.status.in_(["success", "running", "queued"]),
                ).order_by(JobRun.id.desc()).first()
                prior_at = ensure_utc(live[1]) if live and live[1] else None
                run_id = live[0] if live else None
                if prior_at is None:
                    past = db.query(RunLedger.run_id, RunLedger.queued_at).filter(
                        RunLedger.job_id == job_id, RunLedger.triggered_file == path, RunLedger.status == "success",
                    ).order_by(RunLedger.id.desc()).first()
                    prior_at = ensure_utc(past[1]) if past and past[1] else None
                if prior_at is not None and prior_at.timestamp() >= mtime:
                    db.add(ProcessedFile(job_id=job_id, file_path=path, file_mtime=mtime, outcome="triggered", run_id=run_id))
                    known[path] = (mtime, False)
        return known

    def _record_file_triggers(
        self, job_id: int, ready: List[Tuple[str, float, float]], skip_window: Optional[str], now: datetime,
    ) -> List[Tuple[str, float]]:
        """
        Starts (or, in a 'skip' window, records as skipped) one run per ready file and remembers the file, all
        in one transaction. Returns the files that were recorded; the caller marks them handled in memory only
        then, so a database error can no longer leave files that look handled with no run. Worker thread.
        """
        recorded: List[Tuple[str, float]] = []
        with get_db_context() as db:
            job = db.query(Job).filter(Job.id == job_id).first()
            if not job or not job.is_enabled:
                return recorded
            for file_str, mtime, size in ready:
                if skip_window:
                    self._add_unrun_record(
                        db, job, now, "blackout_skipped", "skipped",
                        f"File trigger skipped during Maintenance Window '{skip_window}'.", triggered_file=file_str,
                    )
                    run_id = None
                    outcome = "skipped"
                else:
                    run_id = self._add_queued_run(db, job, trigger_type="file_watch", triggered_file=file_str).id
                    outcome = "triggered"
                row = db.query(ProcessedFile).filter(ProcessedFile.job_id == job_id, ProcessedFile.file_path == file_str).first()
                if row is None:
                    db.add(ProcessedFile(job_id=job_id, file_path=file_str, file_mtime=mtime, file_size=size, outcome=outcome, run_id=run_id))
                else:
                    row.file_mtime, row.file_size, row.outcome, row.run_id, row.recorded_at = mtime, size, outcome, run_id, now
                recorded.append((file_str, mtime))
        return recorded

    def _forget_absent_files(self, job_id: int, present: Set[str]) -> None:
        """Drops the memory of files that are no longer in the watched folder (archived, deleted), in memory
        and in the table, so neither grows without limit. Uses the folder listing that was just read: no
        extra file-system calls. Worker thread."""
        for key in [k for k in self._processed_files if k[0] == job_id and k[1] not in present]:
            self._processed_files.pop(key, None)
        for key in [k for k in self._file_seen if k[0] == job_id and k[1] not in present]:
            self._file_seen.pop(key, None)
        with get_db_context() as db:
            stale = [row_id for row_id, path in db.query(ProcessedFile.id, ProcessedFile.file_path).filter(ProcessedFile.job_id == job_id).all()
                     if path not in present]
            for i in range(0, len(stale), 500):
                db.query(ProcessedFile).filter(ProcessedFile.id.in_(stale[i:i + 500])).delete(synchronize_session=False)

    async def _check_file_triggers(self):
        """
        Short steps so a slow or unreachable folder (a network share, say) cannot freeze the console and every
        other schedule: read the watch settings from the database, look at the folders on worker threads, then
        go back to the database to record what was found.
        """
        now = utcnow()
        if automatic_runs_blocked():
            return  # license stopped: leave incoming files untouched; they are picked up once a valid key is applied

        watches = await asyncio.to_thread(self._collect_watches, now)
        settle = float(settings.FILE_WATCH_SETTLE_SECONDS)
        triggered_any = False

        for watch in watches:
            scan_key = f"{watch['folder']}|{watch['pattern']}"
            if scan_key in self._scans_in_flight:
                continue  # the previous look at this folder has still not come back
            found = await self._run_folder_scan(scan_key, scan_watch_folder, watch["folder"], watch["pattern"])
            if found is None:
                continue   # the folder could not be read: nothing is known, nothing is forgotten

            job_id = watch["job_id"]
            mono = time.monotonic()
            present = {f[0] for f in found}
            if mono - self._watch_cleanup_at.get(job_id, 0.0) > 60:
                self._watch_cleanup_at[job_id] = mono
                await asyncio.to_thread(self._forget_absent_files, job_id, present)
            if not found:
                continue

            # 1. Which files are new or changed since they were last dealt with
            candidates: List[Tuple[str, float, float]] = []
            unseen: List[Tuple[str, float, float]] = []
            for item in found:
                handled = self._processed_files.get((job_id, item[0]))
                if handled is None:
                    unseen.append(item)
                elif abs(handled - item[1]) > 1e-6:
                    candidates.append(item)
            if unseen:
                # First sight since this process started: ask the database before treating the file as new.
                known = await asyncio.to_thread(self._known_file_times, job_id, unseen)
                for item in unseen:
                    remembered = known.get(item[0])
                    if remembered is not None and abs(remembered[0] - item[1]) <= 1e-6:
                        self._processed_files[(job_id, item[0])] = item[1]
                    elif remembered is not None and remembered[1]:
                        continue   # it changed, but the run for it has not finished: do not start another
                    else:
                        candidates.append(item)
            if not candidates:
                continue

            # 2. Which of those have stopped changing. A file counts as complete once its size and time have
            #    stayed the same for FILE_WATCH_SETTLE_SECONDS across looks at the folder.
            stable: List[Tuple[str, float, float]] = []
            for item in candidates:
                key = (job_id, item[0])
                seen = self._file_seen.get(key)
                if seen is None or abs(seen[0] - item[1]) > 1e-6 or seen[1] != item[2]:
                    self._file_seen[key] = (item[1], item[2], mono)
                    if settle <= 0:
                        stable.append(item)
                elif mono - seen[2] >= settle:
                    stable.append(item)
            if not stable:
                continue
            # A bounded batch per pass: a folder that receives thousands of files at once is worked through
            # over several passes instead of failing the whole check every time.
            stable = stable[: settings.FILE_WATCH_BATCH_SIZE]

            # 3. Not locked by a writer (opened on a worker thread)
            ready_paths = await self._run_folder_scan(scan_key, files_ready, [c[0] for c in stable])
            if not ready_paths:
                continue
            ready_set = set(ready_paths)
            ready = [item for item in stable if item[0] in ready_set]

            # 4. Record: the run and the memory of the file in one transaction, then the in-memory note
            recorded = await asyncio.to_thread(self._record_file_triggers, job_id, ready, watch["skip_window"], now)
            for file_str, mtime in recorded:
                self._processed_files[(job_id, file_str)] = mtime
                self._file_seen.pop((job_id, file_str), None)
                if not watch["skip_window"]:
                    triggered_any = True
                    logger.info(f"File Trigger detected for Job {job_id} ('{watch['job_name']}'): {os.path.basename(file_str)}")

        if triggered_any and self._queue_wakeup:
            self._queue_wakeup.set()

    # ------------------------------------------------------------------------------------------------
    # SLA watchdogs
    # ------------------------------------------------------------------------------------------------
    async def check_sla_watchdogs_now(self) -> Dict[str, int]:
        """Public wrapper allowing tests and operators to evaluate SLA watchdogs immediately."""
        return await self._check_sla_watchdogs()

    def _sla_pass(self, now: datetime):
        """Database half of the SLA check. Runs on a worker thread."""
        local_now = to_schedule_time(now)
        today_str = local_now.strftime("%Y-%m-%d")
        local_midnight = local_now.replace(hour=0, minute=0, second=0, microsecond=0)
        local_midnight_utc = local_midnight.astimezone(timezone.utc)

        long_running_alerts: List[Tuple[int, int, float, int]] = []
        deadline_alerts: List[Tuple[int, str, str, str]] = []   # job id, deadline HH:MM, the day it was for, why

        with get_db_context() as db:
            # 1. Check active running jobs exceeding sla_max_duration_seconds (no output columns loaded)
            active_runs = db.query(JobRun.id, JobRun.job_id, JobRun.started_at).filter(
                JobRun.status == "running",
                JobRun.sla_alert_sent == False,  # noqa: E712
            ).all()
            if active_runs:
                limits = {
                    j.id: j.sla_max_duration_seconds
                    for j in db.query(Job.id, Job.sla_max_duration_seconds).filter(Job.id.in_({r.job_id for r in active_runs})).all()
                }
                for run_id, job_id, started_at in active_runs:
                    limit = limits.get(job_id)
                    if not started_at or not limit or limit <= 0:
                        continue
                    elapsed = (now - ensure_utc(started_at)).total_seconds()
                    if elapsed >= limit:
                        db.query(JobRun).filter(JobRun.id == run_id).update({"sla_alert_sent": True}, synchronize_session=False)
                        long_running_alerts.append((job_id, run_id, round(elapsed, 1), limit))

            # 2. Check enabled jobs with a daily sla_deadline_time ('HH:MM')
            deadline_jobs = db.query(Job).filter(
                Job.is_enabled == True,  # noqa: E712
                Job.sla_deadline_time != None,  # noqa: E711
            ).all()
            if deadline_jobs:
                customers = {c.id: c for c in db.query(Customer).all()}
                active_windows = db.query(MaintenanceWindow).filter(MaintenanceWindow.is_active == True).all()  # noqa: E712
                global_vars = {gv.key: gv.value for gv in db.query(GlobalVariable).all()}
            for job in deadline_jobs:
                dl_str = (job.sla_deadline_time or "").strip()
                dl_mins = _hhmm_to_minutes(dl_str) if dl_str else None
                if dl_mins is None:
                    continue
                cust = customers.get(job.customer_id) if job.customer_id else None
                deferred_key = f"sla_deferred:{job.id}"

                # A day whose check was put off by a 'hold' window is judged now, even if midnight has passed
                # since: the missed deadline is reported for the day it belonged to, not dropped.
                deferred = db.query(SystemState).filter(SystemState.key == deferred_key).first()
                holding = any(
                    (w.behavior or "hold").lower() == "hold"
                    for w in find_matching_maintenance_windows(db, job, cust, now, active_windows, global_vars)
                )
                if deferred is not None and deferred.value and deferred.value != today_str and not holding:
                    try:
                        day_start = datetime.strptime(deferred.value, "%Y-%m-%d").replace(tzinfo=local_now.tzinfo)
                        ok = db.query(JobRun.id).filter(
                            JobRun.job_id == job.id, JobRun.status == "success",
                            JobRun.finished_at >= day_start.astimezone(timezone.utc),
                            JobRun.finished_at < (day_start + timedelta(days=1)).astimezone(timezone.utc),
                        ).first()
                        if not ok:
                            deadline_alerts.append((job.id, dl_str, deferred.value, "a maintenance window held the job that day"))
                    except ValueError:
                        pass
                    db.delete(deferred)
                    deferred = None

                if job.last_sla_deadline_alert_date == today_str:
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

                # While a 'hold' window keeps the job back the answer is not known yet: note the day and
                # judge it when the window ends. Nothing else puts the check off. In particular a paused
                # Client Folder or a 'skip' window is exactly what makes a job miss its deadline, so the
                # alert says so instead of staying silent.
                if holding:
                    if deferred is None:
                        db.add(SystemState(key=deferred_key, value=today_str))
                    continue
                if deferred is not None:
                    db.delete(deferred)

                succeeded_today = db.query(JobRun.id).filter(
                    JobRun.job_id == job.id,
                    JobRun.status == "success",
                    JobRun.finished_at >= local_midnight_utc,
                ).first()
                if not succeeded_today:
                    job.last_sla_deadline_alert_date = today_str
                    why = ""
                    if cust and cust.is_paused:
                        why = f"Client Folder '{cust.name}' is paused"
                    else:
                        skipping = [w.name for w in find_matching_maintenance_windows(db, job, cust, now, active_windows, global_vars)]
                        if skipping:
                            why = f"Maintenance Window '{skipping[0]}' is skipping its runs"
                    deadline_alerts.append((job.id, dl_str, today_str, why))
        return long_running_alerts, deadline_alerts

    async def _check_sla_watchdogs(self) -> Dict[str, int]:
        """
        Evaluates two enterprise SLA watchdogs without killing running jobs:
          1. Long-Running Duration SLA (job.sla_max_duration_seconds)
          2. Daily Completion Deadline SLA (job.sla_deadline_time 'HH:MM')
        """
        if settings.SCHEDULER_SINGLE_INSTANCE_LOCK and self._running and not self._is_leader:
            return {"long_running_breaches": 0, "deadline_breaches": 0, "standby": True}
        long_running_alerts, deadline_alerts = await asyncio.to_thread(self._sla_pass, utcnow())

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

        for jid, dl_hhmm, day, why in deadline_alerts:
            try:
                await notify_sla_breach_async(
                    job_id=jid,
                    breach_type="missed_deadline",
                    headline=f"Missed daily SLA completion deadline ({dl_hhmm}, {schedule_zone_label()})",
                    diagnostic=f"No successful execution recorded on {day} prior to {dl_hhmm}."
                               + (f" Reason: {why}." if why else ""),
                )
            except Exception as exc:
                logger.error(f"Deadline SLA alert error for job {jid}: {exc}")

        return {"long_running_breaches": len(long_running_alerts), "deadline_breaches": len(deadline_alerts)}

    # ------------------------------------------------------------------------------------------------
    # Queueing and stopping runs
    # ------------------------------------------------------------------------------------------------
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
            run_id = self._add_queued_run(
                db, job, trigger_type=trigger_type, triggered_file=triggered_file, runtime_params=runtime_params,
                parent_run_id=parent_run_id, retry_attempt=retry_attempt, triggered_by=triggered_by, not_before=not_before,
            ).id

        if self._queue_wakeup:
            self._queue_wakeup.set()
        return run_id

    async def cancel_run(self, run_id: int, actor: str = "operator") -> Dict[str, Any]:
        """
        Cancels a waiting 'queued' run, or asks for a 'running' one to be stopped.

        Every change of state here is a conditional update on the state it expects, so a stop can never write
        "cancelled" over a run the dispatcher started in the same moment. And nothing is recorded as cancelled
        by a process that is not running the job: an instance that does not own the run (a standby serving the
        console) leaves a request on the row, and the instance that owns it acts on it.
        """
        with get_db_context() as db:
            run_rec = db.query(JobRun).filter(JobRun.id == run_id).first()
            if not run_rec:
                return {"ok": False, "reason": "not_found", "detail": f"Run #{run_id} not found."}
            target_job_id = run_rec.job_id
            status_before = run_rec.status

            if status_before == "queued":
                now = utcnow()
                changed = db.query(JobRun).filter(JobRun.id == run_id, JobRun.status == "queued").update({
                    "status": "cancelled", "finished_at": now, "duration_seconds": 0.0,
                    "error_message": f"Cancelled by {actor} while queued.",
                }, synchronize_session=False)
                if changed == 1:
                    job = db.query(Job).filter(Job.id == target_job_id).first()
                    if job and job.last_status == "queued":
                        job.last_status = "cancelled"
                    return {
                        "ok": True,
                        "run_id": run_id,
                        "job_id": target_job_id,
                        "previous_status": "queued",
                        "status": "cancelled",
                        "detail": f"Queued Run #{run_id} cancelled before execution.",
                    }
                status_before = "running"   # the dispatcher started it in the same moment: stop it instead

            elif status_before != "running":
                return {
                    "ok": False,
                    "reason": "already_finished",
                    "status": status_before,
                    "detail": f"Run #{run_id} is already in terminal state '{status_before}'.",
                }

        if cancel_live_run(run_id, actor=actor):
            if self._queue_wakeup:
                self._queue_wakeup.set()
            return {
                "ok": True, "run_id": run_id, "job_id": target_job_id, "previous_status": "running",
                "status": "cancelled", "stop_confirmed": False,
                "detail": f"Stop requested for Run #{run_id}. It is recorded as cancelled once its processes have ended; "
                          "if the work runs on another server and the stop cannot be confirmed there, the run record says so.",
            }

        # This process is not running that run.
        owns_scheduling = self._is_leader or not settings.SCHEDULER_SINGLE_INSTANCE_LOCK
        with get_db_context() as db:
            if owns_scheduling and run_id not in self._active_run_ids:
                # A stale record: the active scheduler has no such run in progress. Close it, and only if it is
                # still marked running.
                closed = db.query(JobRun).filter(JobRun.id == run_id, JobRun.status == "running").update({
                    "status": "cancelled", "finished_at": utcnow(),
                    "error_message": f"Cancelled by {actor}: no process for this run was running on the scheduler.",
                }, synchronize_session=False)
                if closed == 1:
                    job = db.query(Job).filter(Job.id == target_job_id).first()
                    if job and job.last_status == "running":
                        job.last_status = "cancelled"
                    return {
                        "ok": True, "run_id": run_id, "job_id": target_job_id, "previous_status": "running",
                        "status": "cancelled",
                        "detail": f"Run #{run_id} had no running process on this scheduler; its record was closed as cancelled.",
                    }
                return {"ok": False, "reason": "already_finished", "detail": f"Run #{run_id} has already finished."}
            # Another instance is running it. Leave the request for that instance.
            db.query(JobRun).filter(JobRun.id == run_id, JobRun.status.in_(["running", "queued"])).update({
                "cancel_requested_at": utcnow(), "cancel_requested_by": (actor or "operator")[:120],
            }, synchronize_session=False)
        return {
            "ok": True, "run_id": run_id, "job_id": target_job_id, "previous_status": "running",
            "status": "stop_requested", "stop_confirmed": False,
            "detail": f"Run #{run_id} is running on the active scheduler instance. The stop request was passed to it; "
                      "the run is recorded as cancelled when that instance has stopped it.",
        }

    # ------------------------------------------------------------------------------------------------
    # Dispatcher
    # ------------------------------------------------------------------------------------------------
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

    def _claim_pass(
        self, running_jobs: Set[int], active_by_queue: Dict[int, Set[int]], total_active: int,
    ) -> List[Tuple[int, int, int]]:
        """
        Database half of a dispatch pass, on a worker thread. Works on COPIES of the in-memory slot tables and
        returns the runs it claimed; the caller takes the real slots only after this has committed, so a
        failed commit cannot leave a job or a queue slot marked busy for a run that was never started.
        """
        claims: List[Tuple[int, int, int]] = []
        me = self.instance_id
        with get_db_context() as db:
            queued_runs = (
                db.query(JobRun)
                .options(defer(JobRun.stdout), defer(JobRun.stderr))
                .filter(JobRun.status == "queued")
                .order_by(JobRun.id.asc())
                .all()
            )
            if not queued_runs:
                return claims
            all_queues = db.query(BatchQueue).all()
            queues_by_id = {q.id: q for q in all_queues}
            queues_by_name = {q.name: q for q in all_queues}
            jobs = {j.id: j for j in db.query(Job).filter(Job.id.in_({r.job_id for r in queued_runs})).all()}
            customers = {c.id: c for c in db.query(Customer).all()}
            active_windows = db.query(MaintenanceWindow).filter(MaintenanceWindow.is_active == True).all()  # noqa: E712
            global_vars: Optional[Dict[str, str]] = None
            dispatch_now = utcnow()

            for run_rec in queued_runs:
                if total_active >= settings.MAX_CONCURRENT_JOBS:
                    break

                # A stop asked for on another instance while the run was still waiting.
                if run_rec.cancel_requested_at is not None:
                    db.query(JobRun).filter(JobRun.id == run_rec.id, JobRun.status == "queued").update({
                        "status": "cancelled", "finished_at": dispatch_now, "duration_seconds": 0.0,
                        "error_message": f"Cancelled by {run_rec.cancel_requested_by or 'operator'} while queued.",
                    }, synchronize_session=False)
                    continue

                # A retry waits out its delay as a queued row, so it survives a restart.
                if run_rec.not_before is not None and ensure_utc(run_rec.not_before) > dispatch_now:
                    continue

                # Prevent the exact same job definition from colliding with an already-running instance of itself
                if run_rec.job_id in running_jobs:
                    continue

                job = jobs.get(run_rec.job_id)
                if job is not None and run_rec.trigger_type != "manual":
                    cust = customers.get(job.customer_id) if job.customer_id else None
                    # Pausing a job or its Client Folder holds what is already waiting too (a queued run, a
                    # retry counting down), not only what would be scheduled next.
                    if not job.is_enabled or (cust is not None and cust.is_paused):
                        continue
                    if active_windows:
                        if global_vars is None:
                            global_vars = {gv.key: gv.value for gv in db.query(GlobalVariable).all()}
                        active_mw = find_matching_maintenance_window(db, job, cust, dispatch_now, active_windows, global_vars)
                        if active_mw is not None:
                            if (active_mw.behavior or "hold").lower() == "hold":
                                continue   # kept in the queue until the window ends
                            # 'skip' applies to every automatic run, not only to the timer: a catch-up run,
                            # a retry or a chained job must not start inside the blackout either.
                            skipped = db.query(JobRun).filter(JobRun.id == run_rec.id, JobRun.status == "queued").update({
                                "status": "skipped", "started_at": dispatch_now, "finished_at": dispatch_now,
                                "duration_seconds": 0.0,
                                "error_message": f"Not started: Maintenance Window '{active_mw.name}' is active "
                                                 f"(this was a '{run_rec.trigger_type}' run).",
                            }, synchronize_session=False)
                            if skipped == 1 and job.last_status == "queued":
                                job.last_status = "skipped"
                            continue

                # By id first: a queue that has been renamed keeps its waiting runs and its limit.
                q_obj = queues_by_id.get(run_rec.queue_id) if run_rec.queue_id else None
                if q_obj is None:
                    q_obj = queues_by_name.get(run_rec.queue_name or "")
                q_id = q_obj.id if q_obj else 0
                max_conc = q_obj.max_concurrency if q_obj else settings.MAX_CONCURRENT_JOBS
                if q_obj is not None and q_obj.is_paused:
                    continue

                active_in_q = active_by_queue.setdefault(q_id, set())
                if len(active_in_q) >= max_conc:
                    # Queue is full (e.g., Single-Thread queue already running 1 job); wait in FIFO order!
                    continue

                # Claim the run in the database first, with a conditional update: it only succeeds if the row is
                # still 'queued', so two processes can never both start the same run. The claim names this
                # instance; every later write for the run is conditional on that.
                claim_time = utcnow()
                claimed = db.query(JobRun).filter(JobRun.id == run_rec.id, JobRun.status == "queued").update(
                    {"status": "running", "started_at": claim_time, "owner_instance": me}, synchronize_session=False
                )
                if claimed != 1:
                    continue
                db.refresh(run_rec)
                try:
                    from app import audit as audit_module
                    note_claim = getattr(audit_module, "record_run_claimed", None)
                    if note_claim is not None:
                        note_claim(db, run_rec)
                except Exception as ledger_err:
                    logger.error(f"Could not note the start of run {run_rec.id} in the ledger: {ledger_err}")

                running_jobs.add(run_rec.job_id)
                active_in_q.add(run_rec.id)
                claims.append((run_rec.id, run_rec.job_id, q_id))
                total_active += 1
                if job is not None:
                    job.last_status = "running"
                    job.last_run_at = run_rec.started_at
        return claims

    async def _dispatch_queued_runs(self):
        if not self._may_start_work() and self._running:
            return
        total_active = sum(len(s) for s in self._active_runs_by_queue.values())
        if total_active >= settings.MAX_CONCURRENT_JOBS:
            return

        # The pass works on copies and commits before anything here is marked busy (see _claim_pass).
        claims = await asyncio.to_thread(
            self._claim_pass,
            set(self._running_jobs),
            {q: set(ids) for q, ids in self._active_runs_by_queue.items()},
            total_active,
        )
        for r_id, j_id, q_id in claims:
            self._running_jobs.add(j_id)
            self._active_runs_by_queue.setdefault(q_id, set()).add(r_id)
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

    # ------------------------------------------------------------------------------------------------
    # One run: prepare, execute, record, follow up
    # ------------------------------------------------------------------------------------------------
    def _prepare_run(self, run_record_id: int, job_id: int) -> Optional[Dict[str, Any]]:
        """
        Everything a run needs, read and decided in one transaction on a worker thread: the job as it stands
        NOW (and its hash and version, stamped on the run from this same read), inherited Client Folder
        settings, variables, run-time values, vault credentials. Returns None when the run or job is gone.
        Raises RunRefused when the run must not start.
        """
        with get_db_context() as db:
            run_rec = db.query(JobRun).filter(JobRun.id == run_record_id).first()
            job = db.query(Job).filter(Job.id == job_id).first()
            if not run_rec or not job:
                return None

            prep: Dict[str, Any] = {
                "trigger_type": run_rec.trigger_type,
                "triggered_file": run_rec.triggered_file,
                "retry_attempt": run_rec.retry_attempt or 0,
                "max_retries": job.max_retries or 0,
                "retry_delay": job.retry_delay_seconds if job.retry_delay_seconds is not None else 10,
                "job_name": job.name,
                "on_success": job.get_on_success_job_ids_list(),
                "on_failure": job.get_on_failure_job_ids_list(),
                "runtime_params": {},
                "cancelled_by": run_rec.cancel_requested_by if run_rec.cancel_requested_at is not None else None,
            }
            runtime_params_dict: Dict[str, Any] = {}
            if run_rec.runtime_params:
                try:
                    loaded = json.loads(run_rec.runtime_params)
                    runtime_params_dict = loaded if isinstance(loaded, dict) else {}
                except Exception:
                    runtime_params_dict = {}
            prep["runtime_params"] = runtime_params_dict

            # The record names the definition that really runs: read here, at the start, not when the run was
            # queued (a job edited or approved while its run waited ran the new script under the old hash).
            run_rec.definition_sha256 = job_definition_sha256(job)
            run_rec.job_version = job.version

            cust = db.query(Customer).filter(Customer.id == job.customer_id).first() if job.customer_id else None

            # 1. Resolve Customer-Level Defaults (Paths, Server Names, Domain Permissions)
            effective_script_folder = cust.default_script_folder if cust else None
            effective_working_dir = job.working_dir or (cust.default_working_dir if cust else None)
            effective_exec_mode = job.execution_mode or (cust.default_execution_mode if cust else "local") or "local"
            effective_server = job.target_server or (cust.default_target_server if cust else None)
            effective_run_as_id = job.run_as_credential_id or (cust.default_run_as_credential_id if cust else None)
            prep["watch_action"] = (job.watch_action or "none").lower()
            prep["watch_folder"] = job.watch_folder or (cust.default_watch_folder if cust else None)
            archive_dir = job.archive_folder or (cust.default_archive_folder if cust else None)

            # 2. Variables. Two sets are kept apart:
            #    definition_vars  what the job's own definition supplies (global, Client Folder, the job)
            #    variables        the same plus the values given for this run
            #    Where the job runs and which file it runs (script path, target server, working directory) are
            #    filled in from the definition only: a value typed at run time may fill a declared parameter in
            #    the script or its arguments, but may not redirect the job.
            definition_vars: Dict[str, str] = {}
            env_vars: Dict[str, str] = {}
            confined = bool((settings.JOB_SCRIPT_ROOTS or "").strip()) or isolation.effective_env_mode() == "allowlist"

            def _define(name: str, value: Any, from_job_itself: bool = False) -> None:
                name, value = str(name), str(value)
                definition_vars[name] = value
                # A name that changes which programs or libraries a script loads is not handed to the process
                # from a global or Client Folder variable (those are not part of the approved job), nor from
                # the job when the server confines what jobs may run. It can still be used as {{NAME}}.
                if isolation.is_interpreter_control_name(name) and (confined or not from_job_itself):
                    return
                env_vars[name] = value

            for gv in db.query(GlobalVariable).all():
                _define(gv.key, gv.value)
            if cust:
                _define("CUSTOMER_NAME", cust.name)
                _define("CUSTOMER_CODE", cust.code)
                if cust.default_target_server:
                    _define("CUSTOMER_SERVER", cust.default_target_server)
                if cust.default_script_folder:
                    _define("CUSTOMER_SCRIPT_FOLDER", cust.default_script_folder)
                for k, v in cust.get_variables_dict().items():
                    _define(k, v)
            if effective_server:
                _define("TARGET_SERVER", effective_server)
            for k, v in job.get_environment_dict().items():
                _define(k, v, from_job_itself=True)

            # Declared Prompt Parameters: their defaults, then the values given for this run
            resolved_prompts: Dict[str, str] = {}
            declared = set()
            for p_def in job.get_parameters_schema_list():
                p_name = p_def.get("name")
                if not p_name:
                    continue
                declared.add(str(p_name))
                if p_def.get("default") is not None:
                    resolved_prompts[str(p_name)] = str(p_def["default"])

            # Only names the job declares are accepted from whoever started the run. A job started by another
            # job's outcome also gets the UPSTREAM_* values the scheduler itself supplies. Anything else is
            # ignored and noted, so a person who may only run jobs cannot change what an approved job does.
            manual = (run_rec.trigger_type or "manual") == "manual"
            ignored: List[str] = []
            for k, v in runtime_params_dict.items():
                name = str(k)
                if name in declared and not is_reserved_runtime_name(name):
                    resolved_prompts[name] = str(v)
                elif not manual and name in _CHAIN_PARAMETER_NAMES:
                    resolved_prompts[name] = str(v)
                else:
                    ignored.append(name)
            if ignored:
                logger.warning(
                    f"Run {run_record_id}: run-time value(s) {', '.join(sorted(ignored))} ignored "
                    "(not declared by the job, or a reserved name)."
                )

            variables: Dict[str, str] = dict(definition_vars)
            for name, value in resolved_prompts.items():
                variables[name] = value
                if not is_reserved_runtime_name(name):
                    env_vars[name] = value
                env_vars[f"PARAM_{name}"] = value
            if resolved_prompts:
                run_rec.runtime_params = json.dumps(resolved_prompts)

            # 3. Decrypt Domain Run-As & Attached Vault Credentials in memory
            secrets_to_redact: List[str] = []
            runs_here = isolation.runs_on_this_host(effective_exec_mode, effective_server)

            # A job that runs on this host and names no Run-As account uses the server-wide low-privilege job
            # account, if one is configured, instead of the scheduler's own account. "Runs on this host" is
            # decided by where it really runs: a "remote" job aimed at localhost runs here. (Real remote modes
            # use Run-As as the remote login, so the default does not apply to them.)
            run_as_is_default = False
            if not effective_run_as_id and runs_here:
                try:
                    default_cred = isolation.default_run_as_credential(db)
                except RuntimeError as cfg_err:
                    raise RunRefused(str(cfg_err)) from None
                if default_cred is not None:
                    effective_run_as_id = default_cred.id
                    run_as_is_default = True

            try:
                from app.api.credentials import credential_allowed_for_customer
            except Exception:
                credential_allowed_for_customer = None  # type: ignore[assignment]

            def _check_allowed(cred: Credential) -> None:
                if credential_allowed_for_customer is not None and not credential_allowed_for_customer(cred, job.customer_id):
                    raise RunRefused(
                        f"The vault credential '{cred.name}' may not be used by jobs in this Client Folder. The run "
                        "was not started. Ask an administrator to allow it for this folder, or remove it from the job."
                    )

            run_as_account: Optional[RunAsAccount] = None
            used_names: List[str] = []
            if effective_run_as_id:
                ra_cred = db.query(Credential).filter(Credential.id == effective_run_as_id).first()
                if not ra_cred:
                    # Fail closed: never fall back to the scheduler's own (usually more privileged) service account.
                    raise RunRefused(
                        f"Run-As credential #{effective_run_as_id} configured for this job or its Client Folder no longer "
                        "exists in the Vault. The run was not started. Select a valid Run-As credential or clear the setting."
                    )
                if not run_as_is_default:
                    _check_allowed(ra_cred)
                dec_pw = vault_crypto.decrypt_secret(ra_cred.encrypted_secret, credential_context(ra_cred.id, "secret")) or ""
                extra_meta = vault_crypto.decrypt_json(ra_cred.encrypted_extra, credential_context(ra_cred.id, "extra")) or {}
                if dec_pw:
                    secrets_to_redact.append(dec_pw)
                secrets_to_redact.extend(_secret_extra_values(extra_meta))
                run_as_account = RunAsAccount(
                    domain=ra_cred.domain,
                    username=ra_cred.username or "",
                    password=dec_pw,
                    simulate_only=bool(extra_meta.get("simulate_only", False)),
                    ssh_private_key=(str(extra_meta["private_key"]) if extra_meta.get("private_key") else None),
                )
                if not run_as_account.username:
                    raise RunRefused(
                        f"The Run-As credential '{ra_cred.name}' has no user name. The run was not started. "
                        "Enter the account's user name on the credential."
                    )
                used_names.append(ra_cred.name)

            # Fail closed when jobs may not run as the scheduler's own account.
            isolation_problem = isolation.local_isolation_error(effective_exec_mode, run_as_account, effective_server)
            if isolation_problem:
                raise RunRefused(isolation_problem)

            attached_ids = set(job.get_credential_ids_list())
            if effective_run_as_id and not run_as_is_default:
                attached_ids.add(effective_run_as_id)

            for cid in sorted(attached_ids):
                cred = db.query(Credential).filter(Credential.id == cid).first()
                if not cred:
                    continue
                _check_allowed(cred)
                dec_secret = vault_crypto.decrypt_secret(cred.encrypted_secret, credential_context(cred.id, "secret")) or ""
                dec_extra = vault_crypto.decrypt_json(cred.encrypted_extra, credential_context(cred.id, "extra")) or {}
                if dec_secret:
                    secrets_to_redact.append(dec_secret)
                secrets_to_redact.extend(_secret_extra_values(dec_extra))
                if cred.name not in used_names:
                    used_names.append(cred.name)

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
                for target in (variables, definition_vars):
                    target[f"CRED:{cred.name}:username"] = cred.username or ""
                    target[f"CRED:{cred.name}:domain"] = cred.domain or ""
                    target[f"CRED:{cred.name}:host"] = cred.host or ""
                variables[f"CRED:{cred.name}:secret"] = dec_secret
                variables[f"CRED:{cred.name}:password"] = dec_secret

            # Which credentials this run was handed is part of its record, and the first time a job definition
            # uses a set of credentials is an audit event: a script that receives a secret can also print it.
            if used_names:
                run_rec.credentials_used = ", ".join(used_names)[:1000]
                use_key = (job.id, run_rec.definition_sha256 or "", ",".join(sorted(used_names)))
                if use_key not in self._credential_use_logged:
                    self._credential_use_logged.add(use_key)
                    log_audit_event(
                        db, None, "CREDENTIAL_USED_BY_JOB", "job", job.name,
                        f"Run #{run_record_id} (job version {job.version}, started by "
                        f"{run_rec.triggered_by or run_rec.trigger_type}) was given vault credential(s): "
                        f"{', '.join(used_names)}.",
                        commit=False,
                    )

            # 4. Substitute Variables into Script Path, Arguments, Working Dir & Inline Code
            if not settings.JOB_ALLOW_SECRETS_IN_ARGUMENTS:
                for label, text_value in (("arguments", job.arguments), ("script path", job.script_path),
                                          ("inline script content", job.script_content)):
                    if text_value and _CRED_SECRET_PLACEHOLDER.search(text_value):
                        raise RunRefused(
                            f"This job puts a vault secret into its {label} ({{{{CRED:...:secret}}}}). A value there "
                            "ends up on a command line or in a clear-text script file, where process listings, audit tools and "
                            "other job accounts can read it. The run was "
                            "not started. Read the secret in the script from the NEXUS_CRED_<NAME>_SECRET environment "
                            "variable instead (or set JOB_ALLOW_SECRETS_IN_ARGUMENTS=true to allow it)."
                        )
            raw_script_path = substitute_variables(job.script_path, definition_vars)
            raw_script_content = substitute_variables(job.script_content, variables)
            sub_args_str = substitute_variables(job.arguments, variables)
            arguments = job.get_arguments_list(sub_args_str)
            effective_working_dir = substitute_variables(effective_working_dir, definition_vars)
            effective_server = substitute_variables(effective_server, definition_vars)
            archive_dir = substitute_variables(archive_dir, definition_vars)

            # The script text that will actually run, fingerprinted: the file's bytes for a script on disk, the
            # filled-in text for inline code. The definition hash alone only covers the path.
            script_hash: Optional[str] = None
            located_file: Optional[Path] = None
            if raw_script_path:
                # The executor runs the file when there is a path, whatever else the job carries.
                try:
                    from app.executor import _locate_disk_script
                    located = _locate_disk_script(raw_script_path, effective_script_folder)
                    if located.is_file():
                        located_file = located
                        script_hash = sha256_file(located)
                except Exception:
                    script_hash = None
            if script_hash is None and raw_script_content and not raw_script_path:
                script_hash = sha256_text(raw_script_content)
            run_rec.script_sha256 = script_hash

            # Script file pin (JOB_SCRIPT_FILE_PIN): the file must be the one approved for this job version (or,
            # with approval off, the one the version's first run saw). Paths built from {{variables}} and files
            # that are not on this server are not pinned. The executor checks the hash again as it starts.
            expected_file_hash: Optional[str] = None
            # Remote modes count too: remote_agent, remote_winrm and remote_ssh read a script that is on this
            # server's disk and send it (with the job's secrets) to the other machine.
            if (settings.JOB_SCRIPT_FILE_PIN and located_file is not None
                    and "{{" not in (job.script_path or "")):
                from app.models import ScriptFilePin
                pin = db.query(ScriptFilePin).filter(ScriptFilePin.job_id == job.id).first()
                current = pin is not None and pin.job_version == job.version and pin.script_path == str(located_file)
                if settings.JOB_CHANGE_APPROVAL_REQUIRED:
                    if pin is None and settings.JOB_SCRIPT_PIN_ADOPT_UNPINNED and script_hash:
                        # Upgrade escape hatch (JOB_SCRIPT_PIN_ADOPT_UNPINNED): a job approved before pinning existed
                        # has no pin row; trust the file as it is now, once, and record that in the audit trail.
                        pin = ScriptFilePin(job_id=job.id)
                        db.add(pin)
                        pin.job_version, pin.script_path, pin.sha256 = job.version, str(located_file), script_hash
                        pin.source, pin.approved_by, pin.created_at = "adopted", None, datetime.now(timezone.utc)
                        log_audit_event(
                            db, None, "SCRIPT_PIN_ADOPTED", "job", str(job.id),
                            f"Job '{job.name}' version {job.version} had no approved script-file fingerprint; the file "
                            f"'{located_file}' (SHA-256 {script_hash}) was recorded as it is now (JOB_SCRIPT_PIN_ADOPT_UNPINNED).",
                            commit=False,
                        )
                        current = True
                    if not current or not pin.sha256:
                        raise RunRefused(
                            "The script file has no approved fingerprint for this version of the job (JOB_SCRIPT_FILE_PIN). "
                            "The run was not started. Have the job approved again (any approved change records the file as it is now), "
                            "or, for jobs approved before the upgrade, set JOB_SCRIPT_PIN_ADOPT_UNPINNED=true for one pass."
                        )
                    expected_file_hash = pin.sha256
                elif current and pin.sha256:
                    expected_file_hash = pin.sha256
                elif script_hash:
                    if pin is None:
                        pin = ScriptFilePin(job_id=job.id)
                        db.add(pin)
                    pin.job_version, pin.script_path, pin.sha256 = job.version, str(located_file), script_hash
                    pin.source, pin.approved_by, pin.created_at = "first_run", None, datetime.now(timezone.utc)
                    expected_file_hash = script_hash
                if expected_file_hash and script_hash != expected_file_hash:
                    raise RunRefused(
                        "The script file is not the one that was approved for this version of the job (its SHA-256 "
                        f"is {script_hash[:16] if script_hash else 'unreadable'}..., expected {expected_file_hash[:16]}...). "
                        "The run was not started. Save and approve the job again to accept the new file."
                    )
            prep["expected_script_sha256"] = expected_file_hash

            # 5. Inject Triggered File details if File Arrival Trigger
            triggered_file = run_rec.triggered_file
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

            prep.update({
                "script_type": job.script_type, "script_path": raw_script_path, "script_content": raw_script_content,
                "arguments": arguments, "working_dir": effective_working_dir, "env_vars": env_vars,
                "timeout": job.timeout_seconds, "exec_mode": effective_exec_mode, "server": effective_server,
                "run_as": run_as_account, "script_folder": effective_script_folder, "secrets": secrets_to_redact,
                "archive_dir": archive_dir,
            })
            return prep

    def _save_result(self, run_record_id: int, job_id: int, result, interrupted: bool, follow_up: bool) -> Optional[Dict[str, Any]]:
        """
        Writes what happened to a run. Only if the row is still this instance's running run: when another
        scheduler has taken the run over (and recorded it), or a stop closed it, that record stands and None
        is returned. Worker thread.
        """
        me = self.instance_id
        with get_db_context() as db:
            run_rec = db.query(JobRun).filter(JobRun.id == run_record_id).first()
            target_job = db.query(Job).filter(Job.id == job_id).first()
            if run_rec is None:
                return {"job_name": f"job-{job_id}", "on_success": [], "on_failure": [], "gone": True}
            if run_rec.status != "running" or (run_rec.owner_instance and run_rec.owner_instance != me):
                return None

            # recovery_pending marks a run whose follow-up (alert, retry, downstream jobs) is still to do. It
            # is saved in the same commit as the result and cleared when the follow-up is done, so a process
            # that ends in between does not lose the follow-up: the next start carries it out.
            run_rec.recovery_pending = bool(interrupted or follow_up)
            run_rec.status = result.status
            run_rec.finished_at = result.finished_at
            run_rec.duration_seconds = result.duration_seconds
            run_rec.exit_code = result.exit_code
            run_rec.stdout = result.stdout
            run_rec.stderr = result.stderr
            run_rec.error_message = result.error_message
            run_rec.executed_on_server = result.executed_on_server
            run_rec.executed_as_user = result.executed_as_user
            if getattr(result, "script_file_sha256", None):
                run_rec.script_sha256 = result.script_file_sha256   # the file as hashed when the run started

            info = {"job_name": f"job-{job_id}", "on_success": [], "on_failure": []}
            if target_job:
                info["job_name"] = target_job.name
                target_job.last_status = result.status
                info["on_success"] = target_job.get_on_success_job_ids_list()
                info["on_failure"] = target_job.get_on_failure_job_ids_list()
                if not target_job.next_run_at and target_job.is_enabled and target_job.schedule_type in ("cron", "interval", "daily"):
                    target_job.next_run_at = calculate_job_next_run(db, target_job)
            return info

    def _record_refused(self, run_record_id: int, job_id: int, message: str) -> bool:
        """Marks a run that could not be started as failed. Conditional, like every other write for a run."""
        with get_db_context() as db:
            changed = db.query(JobRun).filter(JobRun.id == run_record_id, JobRun.status == "running").update({
                "status": "failed", "finished_at": utcnow(), "error_message": message[:8000], "recovery_pending": True,
            }, synchronize_session=False)
            if changed == 1:
                t_job = db.query(Job).filter(Job.id == job_id).first()
                if t_job:
                    t_job.last_status = "failed"
            return changed == 1

    @staticmethod
    def _post_file_action(triggered_file: str, watch_action: str, watch_folder: Optional[str], archive_dir: Optional[str]) -> None:
        """
        Archive or delete the file that started a run. The scheduler does this itself, as its own account, so
        the paths are checked: the file must really be inside the folder that is watched (links and junctions
        followed), and the archive folder must not be one of the server's own folders. Worker thread.
        """
        src_file = Path(triggered_file)
        if not src_file.is_file():
            return
        real_src = src_file.resolve()
        if watch_folder:
            problem = isolation.server_path_problem(watch_folder, "watch folder")
            if problem:
                raise PermissionError(problem)
            if Path(watch_folder).resolve() not in real_src.parents:
                raise PermissionError(
                    f"'{triggered_file}' is not inside the watched folder once links are followed; it was left where it is."
                )
        if watch_action == "archive" and archive_dir:
            problem = isolation.server_path_problem(archive_dir, "archive folder")
            if problem:
                raise PermissionError(problem)
            dest_folder = Path(archive_dir)
            dest_folder.mkdir(parents=True, exist_ok=True)
            dest_path = dest_folder / src_file.name
            if dest_path.exists():
                timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
                dest_path = dest_folder / f"{src_file.stem}_{timestamp}{src_file.suffix}"
            shutil.move(str(src_file), str(dest_path))
            logger.info(f"Archived triggered file to: {dest_path}")
        elif watch_action == "delete":
            src_file.unlink()
            logger.info(f"Deleted triggered file: {src_file}")

    @staticmethod
    def _live_output_update(snap: Dict[str, Any], cursor: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        """
        The column updates that bring the stored output up to `snap`. With a cursor (what the previous sync wrote)
        only the new text is appended, so a long run no longer rewrites megabytes every few seconds. When the
        buffer no longer starts with what was stored (it was trimmed, or earlier text changed), the column is
        rewritten whole, which is always correct. The cursor is updated to match what these updates will store.
        """
        updates: Dict[str, Any] = {}
        # With RUN_OUTPUT_ENCRYPTION on the stored value is one encrypted blob, which SQL cannot append to:
        # always rewrite it whole. A change of the setting mid-run also forces one whole rewrite.
        encrypting = bool(settings.RUN_OUTPUT_ENCRYPTION)
        if cursor is not None and cursor.get("_enc") != encrypting:
            cursor.clear()
            cursor["_enc"] = encrypting
        for key, column in (("stdout", JobRun.stdout), ("stderr", JobRun.stderr)):
            text = snap[key] or ""
            prev = cursor.get(key) if cursor is not None and not encrypting else None
            if prev is not None and len(text) >= prev[0] and (prev[0] == 0 or text[max(0, prev[0] - len(prev[1])):prev[0]] == prev[1]):
                if len(text) > prev[0]:
                    updates[key] = func.coalesce(column, "") + text[prev[0]:]
            else:
                updates[key] = text
            if cursor is not None:
                cursor[key] = (len(text), text[-64:])
        return updates

    def _sync_live_output(self, run_record_id: int, snap: Optional[Dict[str, Any]], cursor: Optional[Dict[str, Any]] = None) -> Optional[str]:
        """Stores the output so far and returns who asked for a stop on another instance, if anyone. Worker thread."""
        me = self.instance_id
        with get_db_context() as db:
            row = db.query(JobRun.status, JobRun.owner_instance, JobRun.cancel_requested_at, JobRun.cancel_requested_by).filter(
                JobRun.id == run_record_id
            ).first()
            if row is None or row[0] != "running" or (row[1] and row[1] != me):
                return None
            if snap is not None:
                updates = self._live_output_update(snap, cursor)
                if updates:
                    db.query(JobRun).filter(JobRun.id == run_record_id, JobRun.status == "running").update(
                        updates, synchronize_session=False
                    )
            return (row[3] or "operator") if row[2] is not None else None

    async def _execute_claimed_job(self, run_record_id: int, job_id: int, queue_id: int):
        """Executes a claimed JobRun with full Customer inheritance, Variables, Prompt Params, and Vault Credentials."""
        prep: Optional[Dict[str, Any]] = None
        result = None        # set once the script has actually been run
        result_saved = False

        try:
            # 1-5. Read the job, decide, decrypt (one transaction, off the event loop)
            try:
                prep = await asyncio.to_thread(self._prepare_run, run_record_id, job_id)
            except RunRefused as refused:
                logger.error(f"Run {run_record_id} of job {job_id} was not started: {refused}")
                if await asyncio.to_thread(self._record_refused, run_record_id, job_id, str(refused)):
                    await self._follow_up_refused(run_record_id, job_id)
                return
            if prep is None:
                return

            logger.info(f"Dispatching job {job_id} (run_id={run_record_id}, queue_id={queue_id}, trigger={prep['trigger_type']})")

            # 6. Execute locally or remotely with live streaming capture
            async def _periodic_live_db_sync():
                last_synced_seq = -1
                output_cursor: Dict[str, Any] = {}
                sync_delay = 1.5
                stop_passed_on = False
                while True:
                    await asyncio.sleep(sync_delay)
                    snap = get_live_run_snapshot(run_record_id)
                    if not snap or not snap.get("is_live"):
                        break
                    # Output is appended, but a rewrite is still possible (trimmed buffer), so back off as it grows.
                    stored_chars = len(snap["stdout"]) + len(snap["stderr"])
                    sync_delay = 1.5 if stored_chars < 200_000 else (5.0 if stored_chars < 1_000_000 else 15.0)
                    changed = snap["seq"] != last_synced_seq
                    last_synced_seq = snap["seq"]
                    try:
                        asked_by = await asyncio.to_thread(self._sync_live_output, run_record_id, snap if changed else None, output_cursor)
                    except Exception as sync_err:
                        logger.debug(f"Live output sync for run {run_record_id} failed: {sync_err}")
                        output_cursor.clear()  # what was stored is unknown now: rewrite whole next time
                        continue
                    if asked_by and not stop_passed_on:
                        # A stop that reached a standby instance: this instance owns the run, so it stops it.
                        stop_passed_on = True
                        cancel_live_run(run_record_id, actor=asked_by)

            if prep.get("cancelled_by"):
                # Stopped (on another instance) between being claimed and being started.
                from app.executor import ExecutionResult
                result = ExecutionResult()
                result.started_at = result.finished_at = utcnow()
                result.status = "cancelled"
                result.exit_code = -15
                result.error_message = f"Execution cancelled by {prep['cancelled_by']} before launch."
            else:
                sync_task = asyncio.create_task(_periodic_live_db_sync())
                try:
                    result = await run_script(
                        script_type=prep["script_type"],
                        script_path=prep["script_path"],
                        script_content=prep["script_content"],
                        arguments=prep["arguments"],
                        working_dir=prep["working_dir"],
                        env_vars=prep["env_vars"],
                        timeout_seconds=prep["timeout"],
                        execution_mode=prep["exec_mode"],
                        target_server=prep["server"],
                        run_as=prep["run_as"],
                        customer_script_folder=prep["script_folder"],
                        secrets_to_redact=prep["secrets"],
                        run_id=run_record_id,
                        job_id=job_id,
                        expected_script_sha256=prep.get("expected_script_sha256"),
                    )
                finally:
                    sync_task.cancel()
                    try:
                        await sync_task
                    except asyncio.CancelledError:
                        pass

            session = get_live_run_session(run_record_id)
            stop_confirmed = session.stop_confirmed if session is not None else True

            # 7. Persist Run Outcome & Read Downstream DAG Targets
            # A run this process stopped itself (shutdown or losing the scheduler lease) was not cancelled by
            # anyone: it is an interrupted failure.
            interrupted = result.status == "cancelled" and run_record_id in self._interrupted_run_ids
            self._interrupted_run_ids.discard(run_record_id)
            if interrupted:
                result.status = "failed"
                result.error_message = "Interrupted: the server was stopped while this job was running." + (
                    "" if stop_confirmed else " The stop could not be confirmed where the work was running."
                )

            follow_up = result.status in ("failed", "timeout") or (result.status == "success" and bool(prep["on_success"]))

            # The script has finished. Saving what happened is retried: a busy database or a dropped connection
            # at this moment must not turn a finished run into a "failed" one.
            info: Optional[Dict[str, Any]] = None
            for save_attempt in range(4):
                try:
                    info = await asyncio.to_thread(self._save_result, run_record_id, job_id, result, interrupted, follow_up)
                    result_saved = True
                    break
                except Exception as save_err:
                    logger.error(
                        f"Could not save the result of run {run_record_id} (attempt {save_attempt + 1} of 4): {save_err}"
                    )
                    await asyncio.sleep(1 + 2 * save_attempt)
            if not result_saved:
                logger.critical(
                    f"Run {run_record_id} of job {job_id} finished with status '{result.status}' "
                    f"(exit code {result.exit_code}) but its result could not be saved. The run stays 'running' "
                    "in the database until the next start, which will record it as interrupted."
                )
                return
            if info is None:
                # Another scheduler took this run over, or a stop closed its record, before it finished here.
                logger.error(
                    f"Run {run_record_id} of job {job_id} ended here as '{result.status}' (exit code {result.exit_code}), "
                    "but its record was already closed by another scheduler instance or a stop. That record was left as it is."
                )
                result_saved = False
                return

            logger.info(f"Completed job {job_id} (run_id={run_record_id}, status={result.status}, duration={result.duration_seconds}s)")
            if interrupted:
                # Its alert, retry and on-failure jobs are applied by the next start, or by the instance that
                # has taken over (recovery_pending was saved with the result).
                return

            # 8. Post-Execution File Archiving / Deletion
            triggered_file = prep["triggered_file"]
            if triggered_file and result.status == "success" and prep["watch_action"] in ("archive", "delete"):
                try:
                    # A move across volumes copies the whole file: keep it off the event loop.
                    await asyncio.to_thread(
                        self._post_file_action, triggered_file, prep["watch_action"], prep["watch_folder"], prep["archive_dir"]
                    )
                except Exception as post_err:
                    logger.error(f"Failed post-action '{prep['watch_action']}' on file {triggered_file}: {post_err}")

            # 9. Retry, failure alert and downstream workflow chain
            await self._handle_run_outcome(
                job_id=job_id, run_record_id=run_record_id, status=result.status,
                retry_attempt=prep["retry_attempt"], max_retries=prep["max_retries"], retry_delay=prep["retry_delay"],
                triggered_file=triggered_file, runtime_params=prep["runtime_params"],
                on_success_targets=info["on_success"], on_failure_targets=info["on_failure"],
                upstream_job_name=info["job_name"], allow_retry=stop_confirmed,
            )
            if follow_up:
                await asyncio.to_thread(self._clear_follow_up, run_record_id)

        except Exception as e:
            if result is not None and result_saved:
                # The script ran and its result is recorded. What failed is a follow-up step (retry, alert,
                # downstream job): say so, and leave the recorded outcome exactly as it is. The run keeps its
                # "follow-up still to do" mark, so the next start tries the follow-up again.
                logger.error(
                    f"Run {run_record_id} of job {job_id} is recorded as '{result.status}', but a follow-up step "
                    f"failed: {e}", exc_info=True,
                )
                try:
                    with get_db_context() as db:
                        log_audit_event(
                            db, None, "RUN_FOLLOW_UP_FAILED", "job_run", str(run_record_id),
                            f"Job #{job_id}: run recorded as '{result.status}'; a retry, alert or downstream job "
                            f"could not be started: {e}", commit=False,
                        )
                except Exception as audit_err:
                    logger.error(f"Could not record the follow-up failure for run {run_record_id}: {audit_err}")
                return
            logger.error(f"Unexpected error executing job {job_id} (run {run_record_id}): {e}", exc_info=True)
            try:
                if await asyncio.to_thread(self._record_refused, run_record_id, job_id, str(e)):
                    await self._follow_up_refused(run_record_id, job_id)
            except Exception as record_err:
                logger.error(f"Could not record the failure of run {run_record_id}: {record_err}")

        # 10. Enforce per-job / client / system log retention immediately so frequent file-mover logs never pile up
        try:
            await asyncio.to_thread(self._prune_one_job, job_id)
        except Exception as prune_err:
            logger.debug(f"Post-run log retention check warning for job {job_id}: {prune_err}")

    @staticmethod
    def _prune_one_job(job_id: int) -> None:
        with get_db_context() as db:
            prune_job_runs(db, job_id=job_id)

    def _refused_run_details(self, run_record_id: int, job_id: int) -> Optional[Dict[str, Any]]:
        with get_db_context() as db:
            run = db.query(JobRun).filter(JobRun.id == run_record_id).first()
            job = db.query(Job).filter(Job.id == job_id).first()
            if not run or not job:
                return None
            try:
                params = json.loads(run.runtime_params) if run.runtime_params else {}
            except ValueError:
                params = {}
            return {
                "retry_attempt": run.retry_attempt or 0, "max_retries": job.max_retries or 0,
                "retry_delay": job.retry_delay_seconds if job.retry_delay_seconds is not None else 10,
                "triggered_file": run.triggered_file, "runtime_params": params if isinstance(params, dict) else {},
                "on_failure": job.get_on_failure_job_ids_list(), "job_name": job.name,
            }

    async def _follow_up_refused(self, run_record_id: int, job_id: int) -> None:
        """A run that failed before its script started is still a failed run: the job's retries, its failure
        alert and its on-failure jobs apply (they used to be skipped, with only the alert sent)."""
        details = await asyncio.to_thread(self._refused_run_details, run_record_id, job_id)
        if details is None:
            return
        try:
            await self._handle_run_outcome(
                job_id=job_id, run_record_id=run_record_id, status="failed",
                retry_attempt=details["retry_attempt"], max_retries=details["max_retries"], retry_delay=details["retry_delay"],
                triggered_file=details["triggered_file"], runtime_params=details["runtime_params"],
                on_success_targets=[], on_failure_targets=details["on_failure"], upstream_job_name=details["job_name"],
            )
            await asyncio.to_thread(self._clear_follow_up, run_record_id)
        except Exception as follow_err:
            logger.error(f"Follow-up for run {run_record_id}, which was not started, failed: {follow_err}", exc_info=True)

    @staticmethod
    def _existing_children(parent_run_id: int) -> Set[Tuple[int, str]]:
        """(job id, trigger type) of runs already created as a consequence of this run."""
        with get_db_context() as db:
            return {
                (job_id, trigger) for job_id, trigger in
                db.query(JobRun.job_id, JobRun.trigger_type).filter(JobRun.parent_run_id == parent_run_id).all()
            }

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
        allow_retry: bool = True,
    ) -> None:
        """
        What follows a finished run: a retry if the job allows one, the failure alert, and the downstream workflow
        chain. Used after a normal run and, at startup, for runs whose follow-up was not finished. It can be
        called again for the same run without doing anything twice: a retry or downstream run that already
        exists for this run is not created again.

        allow_retry=False: the work may still be running somewhere a stop could not be confirmed (another
        server). Starting it again could run it twice, so no automatic retry is queued; the alert says why.
        """
        children = await asyncio.to_thread(self._existing_children, run_record_id)

        # Retry up to max_retries times (a timeout counts as a failure). Each retry run records its attempt
        # number, so the count survives however many retries there are. The retry is a queued row that may not
        # start before its delay has passed, so a restart during the delay does not lose it.
        will_retry = allow_retry and status in ("failed", "timeout") and retry_attempt < (max_retries or 0)
        if will_retry and (job_id, "retry") not in children:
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
            chain_errors: List[str] = []
            for downstream_id, dep_trigger in dag_targets:
                if (downstream_id, dep_trigger) in children:
                    continue
                with get_db_context() as db:
                    ds_job = db.query(Job).filter(Job.id == downstream_id).first()
                    if not ds_job or not ds_job.is_enabled:
                        continue
                    if ds_job.customer_id:
                        ds_cust = db.query(Customer).filter(Customer.id == ds_job.customer_id).first()
                        if ds_cust and ds_cust.is_paused:
                            continue
                logger.info(f"DAG Workflow Chain: {upstream_job_name} ({status}) -> enqueueing Job #{downstream_id} ({dep_trigger})")
                try:
                    await self.enqueue_job(
                        downstream_id,
                        trigger_type=dep_trigger,
                        runtime_params=chain_params,
                        parent_run_id=run_record_id,
                    )
                except Exception as chain_err:
                    # One downstream job that cannot be queued must not stop the others.
                    logger.error(f"Could not queue downstream job #{downstream_id} after run {run_record_id}: {chain_err}")
                    chain_errors.append(f"job #{downstream_id}: {chain_err}")
            if chain_errors:
                raise RuntimeError("downstream job(s) could not be queued: " + "; ".join(chain_errors))


scheduler_engine = JobSchedulerEngine()
