from typing import Any, Dict, List, Optional
from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from app.job_versions import api_error
from app.database import get_db
from app.job_versions import PENDING_APPROVAL_RESPONSES, GovernedType, governed_change, is_pending_response, register_governed_type
from app.models import Customer, HolidayCalendar, HolidayDate, Job
from app.schemas import (
    HolidayCalendarCreate, HolidayCalendarResponse,
    HolidayDateCreate, HolidayDateResponse, normalize_holiday_date,
)
from app.security import Principal, require_permission, require_global_permission

router = APIRouter(prefix="/api/holidays", tags=["Holiday Calendars"])


def _date_key(date_str: str, name: str) -> str:
    return f"{date_str}|{name}"


def calendar_snapshot(db: Session, cal: HolidayCalendar) -> Dict[str, Any]:
    dates = db.query(HolidayDate).filter(HolidayDate.calendar_id == cal.id).order_by(HolidayDate.date_str.asc(), HolidayDate.id.asc()).all()
    return {"name": cal.name, "description": cal.description, "dates": [_date_key(d.date_str, d.name) for d in dates]}


def _parse_dates(raw: Any) -> List[tuple]:
    """Dates as (date_str, name) pairs from either form a payload can hold; every date is checked and normalised."""
    out: List[tuple] = []
    seen = set()
    for item in raw or []:
        if isinstance(item, dict):
            date_str, name = item.get("date_str"), item.get("name")
        else:
            date_str, _, name = str(item).partition("|")
        try:
            date_str = normalize_holiday_date(date_str)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=api_error("invalid_request", str(exc)))
        name = str(name or "").strip()[:120]
        if not name:
            raise HTTPException(status_code=400, detail=api_error("invalid_request", f"The holiday on {date_str} needs a name."))
        if date_str in seen:
            raise HTTPException(status_code=409, detail=api_error("conflict", f"{date_str} is in this calendar more than once."))
        seen.add(date_str)
        out.append((date_str, name))
    return out


def apply_calendar_change(db: Session, kind: str, cal: Optional[HolidayCalendar], payload: Dict[str, Any], principal: Optional[Principal]):
    """
    One change to a holiday calendar, in the session (no commit). The dates in a calendar decide on which days
    the jobs that observe it do not run, so adding or removing one is a change to those jobs' schedules.
    """
    if kind == "create":
        name = str(payload.get("name") or "").strip()
        if not name:
            raise HTTPException(status_code=400, detail=api_error("invalid_request", "A calendar needs a name."))
        if db.query(HolidayCalendar).filter(HolidayCalendar.name == name).first():
            raise HTTPException(status_code=409, detail=api_error("conflict", f"Holiday calendar '{name}' already exists."))
        cal = HolidayCalendar(name=name, description=payload.get("description"))
        db.add(cal)
        db.flush()
        for date_str, date_name in _parse_dates(payload.get("dates")):
            db.add(HolidayDate(calendar_id=cal.id, date_str=date_str, name=date_name))
        return cal
    if cal is None:
        raise HTTPException(status_code=409, detail=api_error("conflict", "The holiday calendar no longer exists."))
    if kind == "update":
        if "name" in payload:
            name = str(payload["name"] or "").strip()
            if not name:
                raise HTTPException(status_code=400, detail=api_error("invalid_request", "'name' cannot be empty."))
            if name != cal.name and db.query(HolidayCalendar).filter(HolidayCalendar.name == name, HolidayCalendar.id != cal.id).first():
                raise HTTPException(status_code=409, detail=api_error("conflict", f"Holiday calendar '{name}' already exists."))
            cal.name = name
        if "description" in payload:
            cal.description = payload["description"]
        if "dates" in payload:
            wanted = dict(_parse_dates(payload["dates"]))
            existing = db.query(HolidayDate).filter(HolidayDate.calendar_id == cal.id).all()
            kept = set()
            for row in existing:
                if row.date_str in wanted and row.date_str not in kept:
                    row.name = wanted[row.date_str]
                    kept.add(row.date_str)
                else:
                    db.delete(row)
            for date_str, date_name in wanted.items():
                if date_str not in kept:
                    db.add(HolidayDate(calendar_id=cal.id, date_str=date_str, name=date_name))
        return cal
    if kind == "delete":
        # Deleting a calendar jobs still observe made them run on holidays (their calendar became "none", or a
        # dangling id that could later mean a different calendar) with nothing listing which jobs were hit.
        jobs = [n for (n,) in db.query(Job.name).filter(Job.holiday_calendar_id == cal.id).limit(20).all()]
        folders = [n for (n,) in db.query(Customer.name).filter(Customer.default_holiday_calendar_id == cal.id).limit(20).all()]
        if jobs or folders:
            raise HTTPException(
                status_code=409,
                detail=api_error("in_use", f"Calendar '{cal.name}' is still observed"
                       + (f" by job(s): {', '.join(jobs)}" if jobs else "")
                       + (f"{' and' if jobs else ''} as the default of Client Folder(s): {', '.join(folders)}" if folders else "")
                       + ". Give them another calendar (or none) first."),
            )
        db.delete(cal)
        return None
    raise HTTPException(status_code=400, detail=api_error("invalid_request", "Unknown kind of change."))


register_governed_type(GovernedType(
    name="holiday_calendar", label="holiday calendar", permission="manage_holidays",
    load=lambda db, object_id: db.query(HolidayCalendar).filter(HolidayCalendar.id == object_id).first(),
    snapshot=calendar_snapshot, apply=apply_calendar_change,
    display_name=lambda cal: cal.name,
    # A new calendar is observed by nothing, and one can only be deleted once nothing observes it.
    governed_kinds=frozenset({"update"}),
    audit_prefix="HOLIDAY_CALENDAR",
))


@router.get("", response_model=List[HolidayCalendarResponse])
def list_holiday_calendars(
    principal: Principal = Depends(require_permission("view")),
    db: Session = Depends(get_db),
):
    cals = db.query(HolidayCalendar).order_by(HolidayCalendar.name.asc()).all()
    return [HolidayCalendarResponse.model_validate(c) for c in cals]


@router.post("", response_model=HolidayCalendarResponse, status_code=201)
def create_holiday_calendar(
    cal_in: HolidayCalendarCreate,
    request: Request,
    principal: Principal = Depends(require_global_permission("manage_holidays")),
    db: Session = Depends(get_db),
):
    result = governed_change(
        db, principal, "holiday_calendar", "create", None,
        {"name": cal_in.name, "description": cal_in.description,
         "dates": [{"date_str": d.date_str, "name": d.name} for d in (cal_in.dates or [])]},
    )
    if is_pending_response(result):
        return result
    db.refresh(result)
    return HolidayCalendarResponse.model_validate(result)


@router.post("/{calendar_id}/dates", response_model=HolidayDateResponse, status_code=201, responses=PENDING_APPROVAL_RESPONSES)
def add_holiday_date(
    calendar_id: int,
    date_in: HolidayDateCreate,
    principal: Principal = Depends(require_global_permission("manage_holidays")),
    db: Session = Depends(get_db),
):
    cal = db.query(HolidayCalendar).filter(HolidayCalendar.id == calendar_id).first()
    if not cal:
        raise HTTPException(status_code=404, detail=api_error("not_found", "Holiday calendar not found."))
    current = calendar_snapshot(db, cal)["dates"]
    if any(item.partition("|")[0] == date_in.date_str for item in current):
        raise HTTPException(status_code=409, detail=api_error("conflict", f"{date_in.date_str} is already in calendar '{cal.name}'."))
    result = governed_change(
        db, principal, "holiday_calendar", "update", cal,
        {"dates": current + [_date_key(date_in.date_str, date_in.name.strip())]},
        audit_action="HOLIDAY_DATE_ADDED", audit_detail=f"{date_in.date_str} ({date_in.name})",
    )
    if is_pending_response(result):
        return result
    hd = db.query(HolidayDate).filter(HolidayDate.calendar_id == calendar_id, HolidayDate.date_str == date_in.date_str).first()
    return HolidayDateResponse.model_validate(hd)


@router.delete("/{calendar_id}/dates/{date_id}", status_code=204, responses=PENDING_APPROVAL_RESPONSES)
def remove_holiday_date(
    calendar_id: int,
    date_id: int,
    principal: Principal = Depends(require_global_permission("manage_holidays")),
    db: Session = Depends(get_db),
):
    hd = db.query(HolidayDate).filter(HolidayDate.id == date_id, HolidayDate.calendar_id == calendar_id).first()
    if not hd:
        raise HTTPException(status_code=404, detail=api_error("not_found", "Holiday date not found."))
    cal = db.query(HolidayCalendar).filter(HolidayCalendar.id == calendar_id).first()
    removed = _date_key(hd.date_str, hd.name)
    remaining = [item for item in calendar_snapshot(db, cal)["dates"] if item != removed]
    result = governed_change(
        db, principal, "holiday_calendar", "update", cal, {"dates": remaining},
        audit_action="HOLIDAY_DATE_REMOVED", audit_detail=f"{hd.date_str} ({hd.name})",
    )
    if is_pending_response(result):
        return result
    return None


@router.delete("/{calendar_id}", status_code=204)
def delete_holiday_calendar(
    calendar_id: int,
    principal: Principal = Depends(require_global_permission("manage_holidays")),
    db: Session = Depends(get_db),
):
    cal = db.query(HolidayCalendar).filter(HolidayCalendar.id == calendar_id).first()
    if not cal:
        raise HTTPException(status_code=404, detail=api_error("not_found", "Holiday calendar not found."))
    date_count = db.query(HolidayDate).filter(HolidayDate.calendar_id == calendar_id).count()
    result = governed_change(
        db, principal, "holiday_calendar", "delete", cal, {},
        audit_detail=f"Deleted calendar ID {calendar_id} with {date_count} date(s)",
    )
    if is_pending_response(result):
        return result
    return None
