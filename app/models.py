from datetime import datetime, timezone
import json
import shlex
from sqlalchemy import (
    Column, Integer, String, Text, Boolean, DateTime, Float, ForeignKey
)
from sqlalchemy.orm import relationship
from app.database import Base


def utcnow():
    return datetime.now(timezone.utc)


class SystemState(Base):
    """Stores persistent engine state such as last heartbeat timestamp (for downtime detection) and runtime flags."""
    __tablename__ = "system_state"

    key = Column(String(100), primary_key=True)
    value = Column(Text, nullable=True)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)


class LicenseKey(Base):
    """Applied NexusOrchestrator license keys (the key text is stored AES-256-GCM encrypted, like Vault secrets).
    Only the newest active row counts; older rows are kept as history."""
    __tablename__ = "license_keys"

    id = Column(Integer, primary_key=True, index=True)
    encrypted_key = Column(Text, nullable=False)
    licensee = Column(String(20), nullable=False)
    edition = Column(String(10), nullable=False)
    expires_on = Column(String(10), nullable=False)  # YYYY-MM-DD
    applied_by = Column(String(120), nullable=True)
    applied_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)


class User(Base):
    """Scheduler user accounts for Role-Based Access Control (RBAC)."""
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(80), unique=True, nullable=False, index=True)
    full_name = Column(String(120), nullable=True)
    password_hash = Column(String(255), nullable=False)
    # role: "admin", "operator", "viewer", "credential_rotator"
    role = Column(String(30), nullable=False, default="viewer")
    # auth_provider: "local", "active_directory", "oidc"
    auth_provider = Column(String(30), nullable=False, default="local")
    # True when this AD/OIDC account gets its role from a Directory Role Mapping (auto-provisioned, or matched by
    # a mapping at sign-in). Such an account is denied and disabled when no mapping matches any more, so removing
    # someone from the mapped directory group really removes their access.
    directory_provisioned = Column(Boolean, default=False, nullable=False)
    # Optional JSON list of Customer IDs restricting visibility/operations to specific Client Folders (None = All)
    allowed_customer_ids = Column(Text, nullable=True)
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    # Raised whenever this account's sessions must end (sign-out, password change, role or scope change,
    # deactivation). A session token carries the value it was issued with and stops working when they differ.
    token_version = Column(Integer, default=0, nullable=False)
    # Set when an administrator sets or resets the password: the person must choose their own at next sign-in.
    must_change_password = Column(Boolean, default=False, nullable=False)
    password_changed_at = Column(DateTime(timezone=True), nullable=True)

    def get_allowed_customer_ids_list(self) -> list[int]:
        if not self.allowed_customer_ids:
            return []
        try:
            parsed = json.loads(self.allowed_customer_ids)
            if isinstance(parsed, list):
                return [int(x) for x in parsed if str(x).isdigit()]
        except Exception:
            pass
        return []


class ApiKey(Base):
    """API keys for external integrations, CI/CD, and automated domain password rotation."""
    __tablename__ = "api_keys"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(100), unique=True, nullable=False)
    key_prefix = Column(String(20), nullable=False)
    key_hash = Column(String(128), unique=True, nullable=False, index=True)
    # role: "admin", "operator", "viewer", "credential_rotator"
    role = Column(String(30), nullable=False, default="credential_rotator")
    allowed_customer_ids = Column(Text, nullable=True)
    is_active = Column(Boolean, default=True, nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=True)
    last_used_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    created_by = Column(String(120), nullable=True)
    # A revoked key is kept (is_active=False) so the record of who held it and when it ended is not lost.
    revoked_at = Column(DateTime(timezone=True), nullable=True)
    revoked_by = Column(String(120), nullable=True)


class AuditLog(Base):
    """Immutable audit log tracking security actions, credential reveals/rotations, and job changes."""
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)
    actor = Column(String(120), nullable=False)
    actor_role = Column(String(40), nullable=False)
    action = Column(String(80), nullable=False, index=True)
    target_type = Column(String(50), nullable=False)
    target_name = Column(String(200), nullable=True)
    details = Column(Text, nullable=True)
    ip_address = Column(String(64), nullable=True)
    actor_id = Column(Integer, nullable=True)
    # auth_method: "bearer", "api_key", "dev_default" (None for events with no signed-in principal)
    auth_method = Column(String(30), nullable=True)
    # Tamper evidence (see app/audit.py): position in the hash chain, the previous row's hash, this row's hash.
    chain_index = Column(Integer, nullable=True, unique=True, index=True)
    prev_hash = Column(String(64), nullable=True)
    row_hash = Column(String(64), nullable=True)


class Credential(Base):
    """Encrypted Credential Vault for Domain Accounts, FTP/SFTP Sites, File Encryption Keys, and Secrets."""
    __tablename__ = "credentials"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(100), unique=True, nullable=False, index=True)
    # credential_type: "domain_account", "ftp_sftp", "encryption_key", "generic_secret"
    credential_type = Column(String(40), nullable=False, default="domain_account")
    description = Column(Text, nullable=True)

    domain = Column(String(120), nullable=True)      # e.g. "NELNET" or "CORP"
    username = Column(String(200), nullable=True)    # Account username, FTP user, or Key ID
    host = Column(String(255), nullable=True)        # FTP / SFTP hostname or server
    port = Column(Integer, nullable=True)            # e.g. 22 for SFTP, 21 for FTP

    # Encrypted at rest using Fernet (AES-128-CBC + HMAC-SHA256)
    encrypted_secret = Column(Text, nullable=True)   # Encrypted password / passphrase / secret
    encrypted_extra = Column(Text, nullable=True)    # Encrypted JSON (e.g. ssh_host_key_fingerprint, private_key)

    password_updated_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    rotated_by = Column(String(120), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    @property
    def identity_display(self) -> str:
        if self.domain and self.username:
            return f"{self.domain}\\{self.username}"
        return self.username or self.name


class BatchQueue(Base):
    """Named execution queues supporting single-threaded (serial FIFO) and multi-threaded concurrency."""
    __tablename__ = "batch_queues"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(100), unique=True, nullable=False, index=True)
    description = Column(Text, nullable=True)
    # 1 = strict single-threaded FIFO queue; >1 = multi-threaded concurrent limit
    max_concurrency = Column(Integer, nullable=False, default=1)
    is_paused = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class HolidayCalendar(Base):
    """Named holiday calendars (e.g. US Federal & Business Holidays) that jobs can optionally observe."""
    __tablename__ = "holiday_calendars"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(100), unique=True, nullable=False, index=True)
    description = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    dates = relationship("HolidayDate", back_populates="calendar", cascade="all, delete-orphan", order_by="HolidayDate.date_str.asc()")


class HolidayDate(Base):
    """Specific YYYY-MM-DD or recurring *-MM-DD holiday dates within a HolidayCalendar."""
    __tablename__ = "holiday_dates"

    id = Column(Integer, primary_key=True, index=True)
    calendar_id = Column(Integer, ForeignKey("holiday_calendars.id", ondelete="CASCADE"), nullable=False, index=True)
    # Supports exact "2026-12-25" or recurring annual "*-12-25"
    date_str = Column(String(15), nullable=False, index=True)
    name = Column(String(120), nullable=False)

    calendar = relationship("HolidayCalendar", back_populates="dates")


class MaintenanceWindow(Base):
    """Scheduled or ad-hoc server patching / blackout windows that hold or skip due jobs without false error alerts."""
    __tablename__ = "maintenance_windows"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(120), unique=True, nullable=False, index=True)
    description = Column(Text, nullable=True)
    # window_type: "one_time" (start_at..end_at) or "weekly" (days_of_week + start_time..end_time)
    window_type = Column(String(20), nullable=False, default="weekly")
    start_at = Column(DateTime(timezone=True), nullable=True)
    end_at = Column(DateTime(timezone=True), nullable=True)
    days_of_week = Column(String(50), nullable=True)  # e.g. "sun" or "sat,sun"
    start_time = Column(String(10), nullable=True)    # 24h "HH:MM" e.g. "02:00"
    end_time = Column(String(10), nullable=True)      # 24h "HH:MM" e.g. "04:00"

    # Optional scoping (None = All Client Folders / All Servers)
    customer_id = Column(Integer, ForeignKey("customers.id", ondelete="CASCADE"), nullable=True, index=True)
    target_server_pattern = Column(String(255), nullable=True)  # e.g. "helmsdev02*" or "sql-prod*"

    # behavior: "hold" (defer queued/due runs cleanly until window ends) or "skip" (log blackout_skipped)
    behavior = Column(String(20), nullable=False, default="hold")
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class DirectoryRoleMapping(Base):
    """Maps Active Directory Security Groups / Users or OIDC Claims to RBAC Roles and optional Client Folder Scopes."""
    __tablename__ = "directory_role_mappings"

    id = Column(Integer, primary_key=True, index=True)
    provider = Column(String(30), nullable=False, default="active_directory")  # "active_directory" or "oidc"
    # match_type: "group" (AD group CN / DOMAIN\Group / OIDC group) or "user" (DOMAIN\user / UPN / email)
    match_type = Column(String(20), nullable=False, default="group")
    match_value = Column(String(255), nullable=False, index=True)
    role = Column(String(30), nullable=False, default="operator")
    allowed_customer_ids = Column(Text, nullable=True)  # JSON list of Customer IDs (None = Unrestricted)
    description = Column(Text, nullable=True)
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    def get_allowed_customer_ids_list(self) -> list[int]:
        if not self.allowed_customer_ids:
            return []
        try:
            parsed = json.loads(self.allowed_customer_ids)
            if isinstance(parsed, list):
                return [int(x) for x in parsed if str(x).isdigit()]
        except Exception:
            pass
        return []


class GlobalVariable(Base):
    """Pre-setup global variables (such as server names, endpoints, environment codes) usable via {{VAR_NAME}}."""
    __tablename__ = "global_variables"

    id = Column(Integer, primary_key=True, index=True)
    key = Column(String(100), unique=True, nullable=False, index=True)
    value = Column(Text, nullable=False)
    description = Column(Text, nullable=True)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)


class Customer(Base):
    """Customer Job Folders (plus built-in 'Generic / Internal Support' folder) with inheritable defaults."""
    __tablename__ = "customers"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(120), unique=True, nullable=False, index=True)
    code = Column(String(50), unique=True, nullable=False, index=True)
    description = Column(Text, nullable=True)
    is_generic = Column(Boolean, default=False, nullable=False)
    is_paused = Column(Boolean, default=False, nullable=False)

    # Customer-level defaults inherited by jobs unless overridden on the job
    default_script_folder = Column(String(500), nullable=True)
    default_working_dir = Column(String(500), nullable=True)
    default_watch_folder = Column(String(500), nullable=True)
    default_archive_folder = Column(String(500), nullable=True)
    default_target_server = Column(String(255), nullable=True)
    default_execution_mode = Column(String(30), default="local", nullable=False)
    default_run_as_credential_id = Column(Integer, ForeignKey("credentials.id", ondelete="SET NULL"), nullable=True)
    default_queue_id = Column(Integer, ForeignKey("batch_queues.id", ondelete="SET NULL"), nullable=True)
    default_holiday_calendar_id = Column(Integer, ForeignKey("holiday_calendars.id", ondelete="SET NULL"), nullable=True)
    default_variables = Column(Text, nullable=True)  # JSON key-value object
    alert_email = Column(String(500), nullable=True)  # Client-level fallback email(s) on job error
    alert_sms = Column(String(500), nullable=True)    # Client-level fallback SMS number(s) on job error
    default_log_retention_days = Column(Integer, nullable=True)      # Client default max log age in days (None = System default, 0 = Unlimited)
    default_log_retention_max_runs = Column(Integer, nullable=True)  # Client default max finished runs kept per job (None = System default, 0 = Unlimited)

    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    jobs = relationship("Job", back_populates="customer")

    def get_variables_dict(self) -> dict:
        if not self.default_variables:
            return {}
        try:
            parsed = json.loads(self.default_variables)
            return parsed if isinstance(parsed, dict) else {}
        except Exception:
            return {}


class Job(Base):
    __tablename__ = "jobs"

    id = Column(Integer, primary_key=True, index=True)
    # Counts definition changes; each value has a row in job_revisions.
    version = Column(Integer, default=1, nullable=True)
    name = Column(String(100), unique=True, nullable=False, index=True)
    description = Column(Text, nullable=True)

    # Customer / Job Folder association
    customer_id = Column(Integer, ForeignKey("customers.id", ondelete="SET NULL"), nullable=True, index=True)

    # Batch Queue association
    queue_id = Column(Integer, ForeignKey("batch_queues.id", ondelete="SET NULL"), nullable=True, index=True)

    # Script details (can live on hard drive via script_path without storing code in DB, or inline)
    # script_type: "powershell", "batch", "python", "shell"
    script_type = Column(String(20), nullable=False, default="powershell")
    script_path = Column(String(500), nullable=True)
    script_content = Column(Text, nullable=True)
    arguments = Column(Text, nullable=True)
    working_dir = Column(String(500), nullable=True)
    environment_vars = Column(Text, nullable=True)

    # Remote / Local Execution & Domain Permissions
    # execution_mode: None (inherit customer) or "local", "remote_winrm", "remote_ssh", "remote_agent"
    execution_mode = Column(String(30), nullable=True)
    target_server = Column(String(255), nullable=True)
    run_as_credential_id = Column(Integer, ForeignKey("credentials.id", ondelete="SET NULL"), nullable=True)
    # JSON list of credential IDs (e.g. FTP credentials, encryption keys) to inject into job environment
    credential_ids = Column(Text, nullable=True)

    # Runtime Prompt Parameters Schema (JSON array of parameter prompts)
    parameters_schema = Column(Text, nullable=True)

    # Schedule configuration
    # schedule_type: "cron", "interval", "daily", "file_watch", "manual"
    schedule_type = Column(String(20), nullable=False, default="manual")
    schedule_value = Column(String(100), nullable=True)
    # Day-of-week filter: comma-separated e.g. "mon,tue,wed,thu,fri" or None/empty for all days
    allowed_days = Column(String(50), nullable=True)

    # Holiday Logic (opt-in per job or inherited from customer; e.g. Software 1 can ignore holidays)
    holiday_calendar_id = Column(Integer, ForeignKey("holiday_calendars.id", ondelete="SET NULL"), nullable=True)
    # holiday_behavior: "ignore", "skip", "next_business_day"
    holiday_behavior = Column(String(30), default="skip", nullable=False)

    # Downtime / Missed Job Recovery Policy
    # misfire_policy: "run_once_immediately", "run_within_grace", "skip_and_log"
    misfire_policy = Column(String(30), default="run_once_immediately", nullable=False)
    misfire_grace_seconds = Column(Integer, default=14400, nullable=False)

    # File Watcher Configuration
    watch_folder = Column(String(500), nullable=True)
    watch_pattern = Column(String(100), nullable=True)
    watch_action = Column(String(50), default="none")
    archive_folder = Column(String(500), nullable=True)

    # Execution controls & Pause support (is_enabled=False pauses the job)
    timeout_seconds = Column(Integer, default=3600, nullable=False)
    is_enabled = Column(Boolean, default=True, nullable=False)
    max_retries = Column(Integer, default=0, nullable=False)
    retry_delay_seconds = Column(Integer, default=10, nullable=False)
    alert_email = Column(String(500), nullable=True)  # Job-level error email(s); falls back to Customer.alert_email if blank
    alert_sms = Column(String(500), nullable=True)    # Job-level error SMS number(s); falls back to Customer.alert_sms if blank
    log_retention_days = Column(Integer, nullable=True)      # Job override max log age in days (None = Inherit Client/System, 0 = Unlimited)
    log_retention_max_runs = Column(Integer, nullable=True)  # Job override max finished runs kept (None = Inherit Client/System, 0 = Unlimited)

    # DAG / Multi-Step Job Workflow Dependencies (JSON lists of downstream Job IDs)
    on_success_job_ids = Column(Text, nullable=True)
    on_failure_job_ids = Column(Text, nullable=True)

    # SLA Watchdog Thresholds (warn via Email/SMS without necessarily killing the job)
    sla_max_duration_seconds = Column(Integer, nullable=True)       # Warn if still running past N seconds
    sla_deadline_time = Column(String(10), nullable=True)           # Daily 24h "HH:MM" completion deadline
    last_sla_deadline_alert_date = Column(String(15), nullable=True)  # Tracks "YYYY-MM-DD" to alert once/day

    # Runtime tracking
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)
    last_run_at = Column(DateTime(timezone=True), nullable=True)
    next_run_at = Column(DateTime(timezone=True), nullable=True)
    last_status = Column(String(20), nullable=True)

    # Relationships
    customer = relationship("Customer", back_populates="jobs")
    runs = relationship("JobRun", back_populates="job", cascade="all, delete-orphan", order_by="desc(JobRun.id)")

    def get_environment_dict(self) -> dict:
        if not self.environment_vars:
            return {}
        try:
            parsed = json.loads(self.environment_vars)
            return parsed if isinstance(parsed, dict) else {}
        except Exception:
            return {}

    def get_credential_ids_list(self) -> list[int]:
        if not self.credential_ids:
            return []
        try:
            parsed = json.loads(self.credential_ids)
            if isinstance(parsed, list):
                return [int(x) for x in parsed if str(x).isdigit()]
        except Exception:
            pass
        return []

    def get_on_success_job_ids_list(self) -> list[int]:
        if not self.on_success_job_ids:
            return []
        try:
            parsed = json.loads(self.on_success_job_ids)
            if isinstance(parsed, list):
                return [int(x) for x in parsed if str(x).isdigit()]
        except Exception:
            pass
        return []

    def get_on_failure_job_ids_list(self) -> list[int]:
        if not self.on_failure_job_ids:
            return []
        try:
            parsed = json.loads(self.on_failure_job_ids)
            if isinstance(parsed, list):
                return [int(x) for x in parsed if str(x).isdigit()]
        except Exception:
            pass
        return []

    def get_parameters_schema_list(self) -> list[dict]:
        if not self.parameters_schema:
            return []
        try:
            parsed = json.loads(self.parameters_schema)
            if isinstance(parsed, list):
                return [item for item in parsed if isinstance(item, dict) and item.get("name")]
        except Exception:
            pass
        return []

    def get_arguments_list(self, raw_args: str | None = None) -> list[str]:
        arg_source = raw_args if raw_args is not None else self.arguments
        if not arg_source:
            return []
        try:
            parsed = json.loads(arg_source)
            if isinstance(parsed, list):
                return [str(item) for item in parsed]
        except Exception:
            pass
        try:
            return shlex.split(arg_source, posix=False) if "\\" in arg_source else shlex.split(arg_source)
        except Exception:
            return arg_source.split()


class JobRevision(Base):
    """
    One immutable row per change to a job's definition: the complete definition after the change, who made it
    and who approved it. No foreign key to jobs on purpose, so the history of a deleted job is kept.
    """
    __tablename__ = "job_revisions"

    id = Column(Integer, primary_key=True, index=True)
    job_id = Column(Integer, nullable=False, index=True)
    job_name = Column(String(100), nullable=True, index=True)
    customer_id = Column(Integer, nullable=True, index=True)
    version = Column(Integer, nullable=False)
    action = Column(String(20), nullable=False)          # created / updated / restored / deleted / baseline
    snapshot = Column(Text, nullable=False)              # JSON: every definition column after the change
    changed_fields = Column(Text, nullable=True)         # JSON list
    definition_sha256 = Column(String(64), nullable=True)
    author = Column(String(120), nullable=False)
    author_id = Column(Integer, nullable=True)
    auth_method = Column(String(30), nullable=True)
    approved_by = Column(String(120), nullable=True)
    change_request_id = Column(Integer, nullable=True)
    note = Column(String(500), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)


class JobChangeRequest(Base):
    """A job create / update / delete waiting for a second person's approval (JOB_CHANGE_APPROVAL_REQUIRED)."""
    __tablename__ = "job_change_requests"

    id = Column(Integer, primary_key=True, index=True)
    kind = Column(String(10), nullable=False)            # create / update / delete
    job_id = Column(Integer, nullable=True, index=True)  # empty for a create
    job_name = Column(String(100), nullable=True)
    customer_id = Column(Integer, nullable=True, index=True)
    base_version = Column(Integer, nullable=True)        # the job's version the request was written against
    payload = Column(Text, nullable=True)                # JSON: new job (create) or the fields to change (update)
    status = Column(String(15), default="pending", nullable=False, index=True)  # pending/approved/rejected/withdrawn/superseded
    requested_by = Column(String(120), nullable=False)
    requested_by_id = Column(Integer, nullable=True)
    requested_auth_method = Column(String(30), nullable=True)
    requested_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    note = Column(String(500), nullable=True)
    decided_by = Column(String(120), nullable=True)
    decided_at = Column(DateTime(timezone=True), nullable=True)
    decision_note = Column(String(500), nullable=True)
    result_version = Column(Integer, nullable=True)


class RunLedger(Base):
    """
    Permanent record that a run happened: one small row per finished run, with no output. It has no foreign key
    to jobs or job_runs on purpose, so it survives log retention, a bulk "clear history" and deletion of the job.
    Written by a session hook in app/audit.py; pruned only by RUN_LEDGER_RETENTION_DAYS.
    """
    __tablename__ = "run_ledger"

    id = Column(Integer, primary_key=True, index=True)
    # The run's id at the time. Not unique: after run logs are deleted SQLite can give the same id to a new run.
    run_id = Column(Integer, nullable=False, index=True)
    job_id = Column(Integer, nullable=True, index=True)
    job_name = Column(String(100), nullable=True, index=True)
    customer_id = Column(Integer, nullable=True, index=True)
    customer_name = Column(String(200), nullable=True)
    trigger_type = Column(String(30), nullable=True)
    triggered_by = Column(String(120), nullable=True)
    triggered_file = Column(String(500), nullable=True)
    status = Column(String(20), nullable=True, index=True)
    exit_code = Column(Integer, nullable=True)
    queued_at = Column(DateTime(timezone=True), nullable=True)
    started_at = Column(DateTime(timezone=True), nullable=True)
    finished_at = Column(DateTime(timezone=True), nullable=True)
    duration_seconds = Column(Float, nullable=True)
    executed_on_server = Column(String(255), nullable=True)
    executed_as_user = Column(String(200), nullable=True)
    retry_attempt = Column(Integer, nullable=True)
    parent_run_id = Column(Integer, nullable=True)
    definition_sha256 = Column(String(64), nullable=True)
    error_message = Column(String(500), nullable=True)
    recorded_at = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)

class JobRun(Base):
    __tablename__ = "job_runs"

    id = Column(Integer, primary_key=True, index=True)
    job_id = Column(Integer, ForeignKey("jobs.id", ondelete="CASCADE"), nullable=False, index=True)

    # trigger_type: "scheduled", "manual", "file_watch", "retry", "misfire_recovery", "missed_downtime", "holiday_skipped"
    trigger_type = Column(String(30), default="manual", nullable=False)
    triggered_file = Column(String(500), nullable=True)
    # status: "queued", "running", "success", "failed", "timeout", "cancelled", "missed", "skipped"
    status = Column(String(20), default="queued", nullable=False, index=True)

    queue_name = Column(String(100), nullable=True)
    executed_on_server = Column(String(255), nullable=True)
    executed_as_user = Column(String(200), nullable=True)
    runtime_params = Column(Text, nullable=True)  # JSON object of resolved prompt parameters

    queued_at = Column(DateTime(timezone=True), nullable=True)
    started_at = Column(DateTime(timezone=True), nullable=True)
    finished_at = Column(DateTime(timezone=True), nullable=True)
    duration_seconds = Column(Float, nullable=True)

    exit_code = Column(Integer, nullable=True)
    stdout = Column(Text, nullable=True)
    stderr = Column(Text, nullable=True)
    error_message = Column(Text, nullable=True)
    sla_alert_sent = Column(Boolean, default=False, nullable=False)
    parent_run_id = Column(Integer, nullable=True, index=True)
    retry_attempt = Column(Integer, default=0, nullable=True)  # 0 = first attempt, 1 = first retry, ...
    # Who started a manual run (username), and a fingerprint of the job definition this run executed.
    triggered_by = Column(String(120), nullable=True)
    definition_sha256 = Column(String(64), nullable=True)
    # The run_ledger row that records this run. The link goes this way round because a run id is not unique
    # over time: SQLite hands out the id of a deleted run again.
    ledger_id = Column(Integer, nullable=True)
    # The job's version (job_revisions.version) this run executed.
    job_version = Column(Integer, nullable=True)
    # A queued run is not started before this time (used for the delay before a retry, so a pending retry is a
    # row in the database and survives a restart).
    not_before = Column(DateTime(timezone=True), nullable=True)
    # Set when a run was cut short by a server shutdown: the alert / retry / on-failure chain for it has not
    # been carried out yet and is applied at the next start.
    recovery_pending = Column(Boolean, default=False, nullable=True)

    job = relationship("Job", back_populates="runs")
