from typing import List
from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import HolidayCalendar, HolidayDate
from app.schemas import (
    HolidayCalendarCreate, HolidayCalendarResponse,
    HolidayDateCreate, HolidayDateResponse
)
from app.security import Principal, require_permission, require_global_permission, log_audit_event

router = APIRouter(prefix="/api/holidays", tags=["Holiday Calendars"])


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
    if db.query(HolidayCalendar).filter(HolidayCalendar.name == cal_in.name).first():
        raise HTTPException(status_code=400, detail=f"Holiday calendar '{cal_in.name}' already exists.")

    cal = HolidayCalendar(name=cal_in.name, description=cal_in.description)
    db.add(cal)
    db.flush()

    if cal_in.dates:
        for d in cal_in.dates:
            db.add(HolidayDate(calendar_id=cal.id, date_str=d.date_str.strip(), name=d.name))

    db.commit()
    db.refresh(cal)
    log_audit_event(db, principal, "HOLIDAY_CALENDAR_CREATED", "holiday_calendar", cal.name, None, None)
    return HolidayCalendarResponse.model_validate(cal)


@router.post("/{calendar_id}/dates", response_model=HolidayDateResponse, status_code=201)
def add_holiday_date(
    calendar_id: int,
    date_in: HolidayDateCreate,
    principal: Principal = Depends(require_global_permission("manage_holidays")),
    db: Session = Depends(get_db),
):
    cal = db.query(HolidayCalendar).filter(HolidayCalendar.id == calendar_id).first()
    if not cal:
        raise HTTPException(status_code=404, detail="Holiday calendar not found.")

    hd = HolidayDate(calendar_id=cal.id, date_str=date_in.date_str.strip(), name=date_in.name)
    db.add(hd)
    db.commit()
    db.refresh(hd)
    log_audit_event(db, principal, "HOLIDAY_DATE_ADDED", "holiday_calendar", cal.name, f"{hd.date_str} ({hd.name})", None)
    return HolidayDateResponse.model_validate(hd)


@router.delete("/{calendar_id}/dates/{date_id}", status_code=204)
def remove_holiday_date(
    calendar_id: int,
    date_id: int,
    principal: Principal = Depends(require_global_permission("manage_holidays")),
    db: Session = Depends(get_db),
):
    hd = db.query(HolidayDate).filter(HolidayDate.id == date_id, HolidayDate.calendar_id == calendar_id).first()
    if not hd:
        raise HTTPException(status_code=404, detail="Holiday date not found.")
    cal = db.query(HolidayCalendar).filter(HolidayCalendar.id == calendar_id).first()
    log_audit_event(
        db, principal, "HOLIDAY_DATE_REMOVED", "holiday_calendar", cal.name if cal else f"calendar:{calendar_id}",
        f"{hd.date_str} ({hd.name})", commit=False,
    )
    db.delete(hd)
    db.commit()
    return None


@router.delete("/{calendar_id}", status_code=204)
def delete_holiday_calendar(
    calendar_id: int,
    principal: Principal = Depends(require_global_permission("manage_holidays")),
    db: Session = Depends(get_db),
):
    cal = db.query(HolidayCalendar).filter(HolidayCalendar.id == calendar_id).first()
    if not cal:
        raise HTTPException(status_code=404, detail="Holiday calendar not found.")
    date_count = db.query(HolidayDate).filter(HolidayDate.calendar_id == calendar_id).count()
    log_audit_event(
        db, principal, "HOLIDAY_CALENDAR_DELETED", "holiday_calendar", cal.name,
        f"Deleted calendar ID {calendar_id} with {date_count} date(s)", commit=False,
    )
    db.delete(cal)
    db.commit()
    return None
