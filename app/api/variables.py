from typing import List
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import GlobalVariable
from app.schemas import GlobalVariableCreate, GlobalVariableResponse
from app.security import Principal, require_permission, require_global_permission, log_audit_event

router = APIRouter(prefix="/api/variables", tags=["Pre-Setup Global Variables"])


@router.get("", response_model=List[GlobalVariableResponse])
def list_variables(
    principal: Principal = Depends(require_permission("view")),
    db: Session = Depends(get_db),
):
    items = db.query(GlobalVariable).order_by(GlobalVariable.key.asc()).all()
    return [GlobalVariableResponse.model_validate(v) for v in items]


@router.post("", response_model=GlobalVariableResponse, status_code=201)
def upsert_variable(
    var_in: GlobalVariableCreate,
    principal: Principal = Depends(require_global_permission("manage_variables")),
    db: Session = Depends(get_db),
):
    clean_key = var_in.key.strip()
    existing = db.query(GlobalVariable).filter(GlobalVariable.key == clean_key).first()
    if existing:
        existing.value = var_in.value
        if var_in.description is not None:
            existing.description = var_in.description
        db.commit()
        db.refresh(existing)
        log_audit_event(db, principal, "VARIABLE_UPDATED", "variable", clean_key, None, None)
        return GlobalVariableResponse.model_validate(existing)

    gv = GlobalVariable(key=clean_key, value=var_in.value, description=var_in.description)
    db.add(gv)
    db.commit()
    db.refresh(gv)
    log_audit_event(db, principal, "VARIABLE_CREATED", "variable", clean_key, None, None)
    return GlobalVariableResponse.model_validate(gv)


@router.delete("/{var_id}", status_code=204)
def delete_variable(
    var_id: int,
    principal: Principal = Depends(require_global_permission("manage_variables")),
    db: Session = Depends(get_db),
):
    gv = db.query(GlobalVariable).filter(GlobalVariable.id == var_id).first()
    if not gv:
        raise HTTPException(status_code=404, detail="Global variable not found.")
    log_audit_event(db, principal, "VARIABLE_DELETED", "variable", gv.key, f"Deleted global variable ID {var_id}", commit=False)
    db.delete(gv)
    db.commit()
    return None
