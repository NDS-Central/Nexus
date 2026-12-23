from typing import Optional
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.assistant import RateLimitExceeded, assistant_service, build_run_prompt
from app.config import settings
from app.api.runs import _assert_run_scope
from app.database import get_db
from app.models import Job, JobRun
from app.security import Principal, credential_context, log_audit_event, require_permission

router = APIRouter(prefix="/api/assistant", tags=["Help Assistant"])


class ChatRequest(BaseModel):
    message: str
    conversation_id: Optional[str] = None


class ChatResponse(BaseModel):
    conversation_id: str
    reply: str
    answered: bool


def _user_key(principal: Principal) -> str:
    return f"{principal.auth_method}:{principal.username}"


def _vault_values_for(db: Session, job, run=None) -> list:
    """
    The vault values a job's runs are given (its Run-As password, its attached credentials and their extra
    settings). Used only to remove them, exactly, from run output before it is sent to the model provider:
    the pattern-based masking cannot recognise a secret that does not look like one.
    """
    if job is None and run is None:
        return []
    values = []
    try:
        from app.models import Credential, Customer
        from app.scheduler import _secret_extra_values
        from app.security import vault_crypto
        ids = set(job.get_credential_ids_list()) if job is not None else set()
        # What the run actually used may since have been detached from the job; its recorded names still count.
        used = [n.strip() for n in (getattr(run, "credentials_used", None) or "").split(",") if n.strip()]
        if used:
            ids.update(i for (i,) in db.query(Credential.id).filter(Credential.name.in_(used)).all())
        cust = db.query(Customer).filter(Customer.id == job.customer_id).first() if job is not None and job.customer_id else None
        for cid in (job.run_as_credential_id if job is not None else None, cust.default_run_as_credential_id if cust else None):
            if cid:
                ids.add(cid)
        for cred in db.query(Credential).filter(Credential.id.in_(ids)).all() if ids else []:
            try:
                secret = vault_crypto.decrypt_secret(cred.encrypted_secret, credential_context(cred.id, "secret")) or ""
                if secret:
                    values.append(secret)
                values.extend(_secret_extra_values(vault_crypto.decrypt_json(cred.encrypted_extra, credential_context(cred.id, "extra")) or {}))
            except Exception:
                continue
    except Exception:
        return values
    return values


@router.get("/status")
def assistant_status(principal: Principal = Depends(require_permission("view"))):
    return {"enabled": settings.assistant_configured,
            "run_logs_enabled": bool(settings.assistant_configured and settings.ASSISTANT_SEND_RUN_LOGS)}


@router.post("/chat", response_model=ChatResponse)
async def assistant_chat(
    body: ChatRequest,
    principal: Principal = Depends(require_permission("view")),
    db: Session = Depends(get_db),
):
    if not settings.assistant_configured:
        raise HTTPException(status_code=503, detail="The help assistant is not configured on this server.")
    message = (body.message or "").strip()
    if not message:
        raise HTTPException(status_code=422, detail="Message is empty.")
    if len(message) > settings.ASSISTANT_MAX_MESSAGE_CHARS:
        raise HTTPException(status_code=413, detail=f"Message is too long (max {settings.ASSISTANT_MAX_MESSAGE_CHARS} characters).")
    try:
        result = await assistant_service.chat(_user_key(principal), body.conversation_id, message)
    except RateLimitExceeded as exc:
        raise HTTPException(status_code=429, detail=str(exc), headers={"Retry-After": str(exc.retry_after)})
    # Metadata only: message text is never stored or logged.
    log_audit_event(db, principal, "ASSISTANT_QUERY", "assistant", result["category"], f"chars={len(message)} answered={result['answered']}", None)
    return ChatResponse(conversation_id=result["conversation_id"], reply=result["reply"], answered=result["answered"])


@router.post("/explain-run/{run_id}", response_model=ChatResponse)
async def assistant_explain_run(
    run_id: int,
    principal: Principal = Depends(require_permission("view")),
    db: Session = Depends(get_db),
):
    """Explains a finished run. The log text is read from the database here, never accepted from the browser."""
    if not settings.assistant_configured:
        raise HTTPException(status_code=503, detail="The help assistant is not configured on this server.")
    if not settings.ASSISTANT_SEND_RUN_LOGS:
        raise HTTPException(status_code=403, detail="Sending run output to the assistant is disabled by the administrator (ASSISTANT_SEND_RUN_LOGS).")
    run = db.query(JobRun).filter(JobRun.id == run_id).first()
    if not run:
        raise HTTPException(status_code=404, detail="Execution run record not found")
    _assert_run_scope(db, principal, run)  # same Client Folder RBAC as viewing the log
    if run.status in ("running", "queued"):
        raise HTTPException(status_code=409, detail="This run has not finished yet.")
    job = db.query(Job).filter(Job.id == run.job_id).first()
    try:
        result = await assistant_service.explain_run(_user_key(principal), build_run_prompt(run, job, _vault_values_for(db, job, run)))
    except RateLimitExceeded as exc:
        raise HTTPException(status_code=429, detail=str(exc), headers={"Retry-After": str(exc.retry_after)})
    log_audit_event(db, principal, "ASSISTANT_RUN_EXPLAINED", "job_run", str(run_id), f"status={run.status} answered={result['answered']}", None)
    return ChatResponse(conversation_id=result["conversation_id"], reply=result["reply"], answered=result["answered"])


@router.delete("/conversations/{conversation_id}", status_code=204)
def assistant_clear(conversation_id: str, principal: Principal = Depends(require_permission("view"))):
    assistant_service.clear_conversation(_user_key(principal), conversation_id)
    return None
