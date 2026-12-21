from typing import Any, Dict, List, Optional
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.job_versions import api_error
from app.database import get_db
from app.job_versions import PENDING_APPROVAL_RESPONSES, GovernedType, governed_change, is_pending_response, register_governed_type
from app.models import GlobalVariable
from app.schemas import GlobalVariableCreate, GlobalVariableResponse
from app.security import Principal, require_permission, require_global_permission

router = APIRouter(prefix="/api/variables", tags=["Pre-Setup Global Variables"])


def variable_snapshot(db: Session, gv: GlobalVariable) -> Dict[str, Any]:
    return {"key": gv.key, "value": gv.value, "description": gv.description}


def apply_variable_change(db: Session, kind: str, gv: Optional[GlobalVariable], payload: Dict[str, Any], principal: Optional[Principal]):
    """
    One change to a global variable, in the session (no commit). A variable's value is substituted into script
    text, arguments, paths and target servers of every job that uses {{NAME}}, so changing it changes what
    those jobs execute: it is versioned, audited with old and new value, and needs approval when that is on.
    """
    if kind == "create":
        key = str(payload.get("key") or "").strip()
        if not key:
            raise HTTPException(status_code=400, detail=api_error("invalid_request", "A variable needs a name."))
        if db.query(GlobalVariable).filter(GlobalVariable.key == key).first():
            raise HTTPException(status_code=409, detail=api_error("conflict", f"Global variable '{key}' already exists."))
        value = payload.get("value")
        if value is None:
            raise HTTPException(status_code=400, detail=api_error("invalid_request", "A variable needs a value (it may be empty text)."))
        gv = GlobalVariable(key=key, value=str(value), description=payload.get("description"))
        db.add(gv)
        return gv
    if gv is None:
        raise HTTPException(status_code=409, detail=api_error("conflict", "The global variable no longer exists."))
    if kind == "update":
        if "value" in payload:
            if payload["value"] is None:
                raise HTTPException(status_code=400, detail=api_error("invalid_request", "A variable's value cannot be removed; delete the variable instead."))
            gv.value = str(payload["value"])
        if "description" in payload:
            gv.description = payload["description"]
        return gv
    if kind == "delete":
        db.delete(gv)
        return None
    raise HTTPException(status_code=400, detail=api_error("invalid_request", "Unknown kind of change."))


register_governed_type(GovernedType(
    name="variable", label="global variable", permission="manage_variables",
    load=lambda db, object_id: db.query(GlobalVariable).filter(GlobalVariable.id == object_id).first(),
    snapshot=variable_snapshot, apply=apply_variable_change,
    display_name=lambda gv: gv.key,
    audit_prefix="VARIABLE",
))


@router.get("", response_model=List[GlobalVariableResponse])
def list_variables(
    principal: Principal = Depends(require_permission("view")),
    db: Session = Depends(get_db),
):
    items = db.query(GlobalVariable).order_by(GlobalVariable.key.asc()).all()
    return [GlobalVariableResponse.model_validate(v) for v in items]


@router.post("", response_model=GlobalVariableResponse, status_code=201, responses=PENDING_APPROVAL_RESPONSES)
def upsert_variable(
    var_in: GlobalVariableCreate,
    principal: Principal = Depends(require_global_permission("manage_variables")),
    db: Session = Depends(get_db),
):
    clean_key = var_in.key.strip()
    existing = db.query(GlobalVariable).filter(GlobalVariable.key == clean_key).first()
    if existing:
        payload: Dict[str, Any] = {"value": var_in.value}
        if var_in.description is not None:
            payload["description"] = var_in.description
        result = governed_change(db, principal, "variable", "update", existing, payload)
    else:
        result = governed_change(
            db, principal, "variable", "create", None,
            {"key": clean_key, "value": var_in.value, "description": var_in.description},
        )
    if is_pending_response(result):
        return result
    db.refresh(result)
    return GlobalVariableResponse.model_validate(result)


@router.delete("/{var_id}", status_code=204, responses=PENDING_APPROVAL_RESPONSES)
def delete_variable(
    var_id: int,
    principal: Principal = Depends(require_global_permission("manage_variables")),
    db: Session = Depends(get_db),
):
    gv = db.query(GlobalVariable).filter(GlobalVariable.id == var_id).first()
    if not gv:
        raise HTTPException(status_code=404, detail=api_error("not_found", "Global variable not found."))
    result = governed_change(db, principal, "variable", "delete", gv, {})
    if is_pending_response(result):
        return result
    return None
