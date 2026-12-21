from datetime import datetime, timezone
import json
import shlex
from sqlalchemy import (
    Column, Integer, String, Text, Boolean, DateTime, Float, ForeignKey
)
from sqlalchemy import schema as sa_schema
from sqlalchemy.orm import relationship
from app.database import Base
from app.output_crypto import EncryptedRunText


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
    # The directory's own, unchanging identifier for an AD / OIDC account (the Windows SID, or "issuer|subject").
    # Names can be respelt, renamed and reused; this cannot. Empty until the account next signs in.
    directory_id = Column(String(255), nullable=True, index=True)
    last_login_at = Column(DateTime(timezone=True), nullable=True)
    # A removed account is kept (inactive) so audit and version records still say who it was, and its id and
    # name are never handed to someone else.
    deleted_at = Column(DateTime(timezone=True), nullable=True)
    deleted_by = Column(String(120), nullable=True)
    # JSON list of the hashes of the last few passwords, so an old one cannot be chosen again.
    password_history = Column(Text, nullable=True)
    # One-time codes (TOTP) for local accounts: the secret is stored encrypted like a vault secret.
    totp_secret = Column(Text, nullable=True)
    totp_enabled = Column(Boolean, default=False, nullable=False)
    totp_last_step = Column(Integer, nullable=True)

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
    # The user who created (or last rotated) the key. A key counts as that person for "a different person must
    # approve", and stops working when that account is disabled or removed.
    owner_user_id = Column(Integer, nullable=True, index=True)


class UserSession(Base):
    """
    One row per signed-in session. A session token names its row; a token with no live row is refused, so a
    token cannot be forged from the signing key alone, one session can be ended without ending the others,
    and a session left idle expires. No foreign key: the row is evidence and outlives the account.
    """
    __tablename__ = "user_sessions"

    id = Column(String(40), primary_key=True)
    user_id = Column(Integer, nullable=False, index=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    last_seen_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    ended_at = Column(DateTime(timezone=True), nullable=True)
    ended_reason = Column(String(40), nullable=True)
    ip_address = Column(String(64), nullable=True)


class LoginThrottleState(Base):
    """Failed sign-in counters, kept in the database so a lockout survives a restart and is shared by every
    process. key is "pair:<address>|<account>", "addr:<address>" or "acct:<account>"."""
    __tablename__ = "login_throttle"

    key = Column(String(200), primary_key=True)
    failures = Column(Integer, default=0, nullable=False)
    last_failure_at = Column(DateTime(timezone=True), nullable=True)
    reported_at = Column(DateTime(timezone=True), nullable=True)


class AgentNonce(Base):
    """One-time values of signed agent requests already accepted, so a captured request cannot be replayed,
    including after the agent restarts."""
    __tablename__ = "agent_nonces"

    nonce = Column(String(80), primary_key=True)
    expires_at = Column(DateTime(timezone=True), nullable=False, index=True)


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
    # actor_id is a users.id and only that. An API key's own id goes here, so the two are never confused.
    actor_key_id = Column(Integer, nullable=True)
    # Tamper evidence (see app/audit.py): position in the hash chain, the previous row's hash, this row's hash.
    chain_index = Column(Integer, nullable=True, unique=True, index=True)
    prev_hash = Column(String(64), nullable=True)
    row_hash = Column(String(64), nullable=True)
    # True when row_hash is an HMAC under the audit chain key (rows sealed before the key existed are plain
    # SHA-256 and still verify as such).
    chain_keyed = Column(Boolean, nullable=True)
    # When this sealed row was written to the outside copy (the nexus.audit log); empty = not yet delivered.
    exported_at = Column(DateTime(timezone=True), nullable=True)


class Credential(Base):
    """Encrypted Credential Vault for Domain Accounts, FTP/SFTP Sites, File Encryption Keys, and Secrets."""
    __tablename__ = "credentials"
    # Never hand the id of a deleted row to a new one (SQLite otherwise reuses the highest id).
    __table_args__ = {"sqlite_autoincrement": True}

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
    # JSON list of the Client Folders whose jobs may use this credential (None = any folder).
    allowed_customer_ids = Column(Text, nullable=True)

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
    # Never hand the id of a deleted row to a new one (SQLite otherwise reuses the highest id).
    __table_args__ = {"sqlite_autoincrement": True}

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(100), unique=True, nullable=False, index=True)
    description = Column(Text, nullable=True)
    # 1 = strict single-threaded FIFO queue; >1 = multi-threaded concurrent limit
    max_concurrency = Column(Integer, nullable=False, default=1)
    is_paused = Column(Boolean, default=False, nullable=False)
    # When set while paused, the queue resumes by itself at this time (see job_versions.release_expired_holds).
    state_revert_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class HolidayCalendar(Base):
    """Named holiday calendars (e.g. US Federal & Business Holidays) that jobs can optionally observe."""
    __tablename__ = "holiday_calendars"
    # Never hand the id of a deleted row to a new one (SQLite otherwise reuses the highest id).
    __table_args__ = {"sqlite_autoincrement": True}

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
    # When set while the window is switched off, it switches itself back on at this time.
    state_revert_at = Column(DateTime(timezone=True), nullable=True)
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
    # Never hand the id of a deleted row to a new one (SQLite otherwise reuses the highest id).
    __table_args__ = {"sqlite_autoincrement": True}

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(120), unique=True, nullable=False, index=True)
    code = Column(String(50), unique=True, nullable=False, index=True)
    description = Column(Text, nullable=True)
    is_generic = Column(Boolean, default=False, nullable=False)
    is_paused = Column(Boolean, default=False, nullable=False)
    # When set while paused, the folder resumes by itself at this time (see job_versions.release_expired_holds).
    state_revert_at = Column(DateTime(timezone=True), nullable=True)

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
    # Never hand the id of a deleted row to a new one (SQLite otherwise reuses the highest id).
    __table_args__ = {"sqlite_autoincrement": True}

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
    # When set while paused, the job resumes by itself at this time (see job_versions.release_expired_holds).
    state_revert_at = Column(DateTime(timezone=True), nullable=True)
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
    # Indexed: the schedule check asks the database for the jobs that are due instead of loading every job.
    next_run_at = Column(DateTime(timezone=True), nullable=True, index=True)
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
    # One row per (job, version). A duplicate from a concurrent save or approval is refused by the database.
    __table_args__ = (
        sa_schema.Index("ux_job_revisions_job_version", "job_id", "version", unique=True),
        {"sqlite_autoincrement": True},
    )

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
    approved_by_id = Column(Integer, nullable=True)
    approver_auth_method = Column(String(30), nullable=True)
    change_request_id = Column(Integer, nullable=True)
    note = Column(String(500), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)
    # Set when an administrator has removed the text of possibly secret fields from this version (hashes stay).
    redacted_at = Column(DateTime(timezone=True), nullable=True)
    redacted_by = Column(String(120), nullable=True)
    # Tamper evidence, the same scheme as the audit trail and run ledger (see app/audit.py REVISION_CHAIN). The
    # snapshot text is not hashed (an administrator may redact it); the definition hash, author, approver and
    # position are.
    chain_index = Column(Integer, nullable=True, index=True)
    prev_hash = Column(String(64), nullable=True)
    row_hash = Column(String(64), nullable=True)
    chain_keyed = Column(Boolean, nullable=True)


class ScriptFilePin(Base):
    """
    The hash of a job's script FILE that goes with one version of the job (JOB_SCRIPT_FILE_PIN). Written when a
    version with a script_path is approved (or, with approval off, by the version's first run); a run whose file
    differs is refused. One row per job.
    """
    __tablename__ = "script_file_pins"

    id = Column(Integer, primary_key=True)
    job_id = Column(Integer, nullable=False, unique=True, index=True)
    job_version = Column(Integer, nullable=False)
    script_path = Column(String(1000), nullable=True)   # the file's resolved path when the hash was taken
    sha256 = Column(String(64), nullable=True)          # None: the file could not be read when it was approved
    source = Column(String(20), nullable=False, default="approved")   # approved / first_run
    approved_by = Column(String(120), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class ConfigRevision(Base):
    """
    Version history for the records, other than the job itself, that decide what a job does or when it runs:
    Client Folder defaults, global variables, queues, blackout windows and holiday calendars. One immutable row
    per change, holding the record as it stood afterwards. No foreign keys, so history outlives the record.
    """
    __tablename__ = "config_revisions"

    id = Column(Integer, primary_key=True, index=True)
    object_type = Column(String(30), nullable=False, index=True)   # customer / variable / queue / maintenance_window / holiday_calendar
    object_id = Column(Integer, nullable=True, index=True)
    object_name = Column(String(200), nullable=True, index=True)
    version = Column(Integer, nullable=False)
    action = Column(String(20), nullable=False)          # created / updated / deleted / paused / resumed
    snapshot = Column(Text, nullable=False)              # JSON: the record after the change ({} once deleted)
    changed_fields = Column(Text, nullable=True)         # JSON list
    author = Column(String(120), nullable=False)
    author_id = Column(Integer, nullable=True)
    auth_method = Column(String(30), nullable=True)
    approved_by = Column(String(120), nullable=True)
    approved_by_id = Column(Integer, nullable=True)
    approver_auth_method = Column(String(30), nullable=True)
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
    # What the request is about. "job" (the default) uses job_id; the other kinds (customer, variable, queue,
    # maintenance_window, holiday_calendar) use object_id / object_name.
    object_type = Column(String(30), default="job", nullable=False, index=True)
    object_id = Column(Integer, nullable=True, index=True)
    object_name = Column(String(200), nullable=True)
    # The person behind the requester (a user's own id; for an API key, the user who created it) and behind
    # the decision, so one person cannot ask with one identity and approve with another.
    requested_owner_user_id = Column(Integer, nullable=True)
    decided_by_id = Column(Integer, nullable=True)
    decided_auth_method = Column(String(30), nullable=True)
    # Evidence of what was asked for and against what: the values the change would replace (as they stood when
    # the request was made), fingerprints of that base and of the payload, and the names the ids in the
    # payload referred to. A decided request is shown from these, never from today's record.
    base_values = Column(Text, nullable=True)
    base_definition_sha256 = Column(String(64), nullable=True)
    payload_sha256 = Column(String(64), nullable=True)
    review_refs = Column(Text, nullable=True)
    # The review token the approver sent back: proof of which content the approval was given for.
    approved_review_token = Column(String(64), nullable=True)
    redacted_at = Column(DateTime(timezone=True), nullable=True)
    redacted_by = Column(String(120), nullable=True)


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
    # Rows are written once and never changed. "started" is written when a run is claimed, "final" when it
    # ends, so a run that was started always has evidence even if its end is never recorded. run_key names
    # the run without relying on run_id alone (an id can be reused); (run_key, status) is unique, which makes
    # the write safe to repeat.
    phase = Column(String(10), nullable=True, index=True)
    run_key = Column(String(80), nullable=True, index=True)
    job_version = Column(Integer, nullable=True)
    script_sha256 = Column(String(64), nullable=True)
    override_note = Column(String(500), nullable=True)
    # Tamper evidence, the same scheme as the audit trail (see app/audit.py).
    chain_index = Column(Integer, nullable=True, index=True)
    prev_hash = Column(String(64), nullable=True)
    row_hash = Column(String(64), nullable=True)
    chain_keyed = Column(Boolean, nullable=True)
    exported_at = Column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        # One row per run and status: repeating a ledger write (two sessions ending the same run, the catch-up
        # running twice) cannot add a second row. Rows from before run_key existed have none and are exempt.
        sa_schema.Index("ux_run_ledger_run_key_status", "run_key", "status", unique=True),
    )


class JobRun(Base):
    __tablename__ = "job_runs"
    # Never hand the id of a deleted row to a new one (SQLite otherwise reuses the highest id).
    __table_args__ = {"sqlite_autoincrement": True}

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
    runtime_params = Column(EncryptedRunText("runtime_params"), nullable=True)  # JSON object of resolved prompt parameters

    queued_at = Column(DateTime(timezone=True), nullable=True)
    started_at = Column(DateTime(timezone=True), nullable=True)
    finished_at = Column(DateTime(timezone=True), nullable=True)
    duration_seconds = Column(Float, nullable=True)

    exit_code = Column(Integer, nullable=True)
    # Encrypted at rest when RUN_OUTPUT_ENCRYPTION is on (app/output_crypto.py); plain text to every caller.
    stdout = Column(EncryptedRunText("stdout"), nullable=True)
    stderr = Column(EncryptedRunText("stderr"), nullable=True)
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
    # Why a manual run was allowed to start inside a blackout window or a paused Client Folder.
    override_note = Column(String(500), nullable=True)

    # Which scheduler instance claimed this run (app/leader.py instance id). Every later write by that instance
    # is conditional on it, so a scheduler that has been replaced cannot overwrite the record of a run the new
    # one has taken over, and the new one knows which 'running' rows are not its own.
    owner_instance = Column(String(120), nullable=True)
    # A stop asked for on an instance that is not running this run (a standby serving the console). The
    # instance that owns the run acts on it; nothing is marked cancelled until the process has really ended.
    cancel_requested_at = Column(DateTime(timezone=True), nullable=True)
    cancel_requested_by = Column(String(120), nullable=True)
    # SHA-256 of the script text that actually ran: the file's content for a script on disk, the text after
    # variables were filled in for an inline script. The job's definition hash only covers the path.
    script_sha256 = Column(String(64), nullable=True)
    # The queue by id as well as by name, so renaming a queue does not take its waiting runs out of its limit.
    queue_id = Column(Integer, nullable=True)
    # Names of the vault credentials handed to this run (comma-separated).
    credentials_used = Column(String(1000), nullable=True)

    job = relationship("Job", back_populates="runs")


class ProcessedFile(Base):
    """
    One row per file a file-trigger job has already dealt with (started a run for, or skipped in a blackout
    window). Kept apart from job_runs on purpose: run logs are pruned by retention, and when the memory of a
    handled file lived only there, a routine restart re-processed every file older than the retention.
    A row is removed when its file is no longer in the watched folder.
    """
    __tablename__ = "processed_files"

    id = Column(Integer, primary_key=True)
    job_id = Column(Integer, nullable=False, index=True)
    file_path = Column(String(1000), nullable=False, index=True)
    file_mtime = Column(Float, nullable=False)
    file_size = Column(Float, nullable=True)   # bytes; a float so files over 2 GB fit on every database
    outcome = Column(String(20), nullable=False, default="triggered")   # triggered / skipped
    run_id = Column(Integer, nullable=True)
    recorded_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
