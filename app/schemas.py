from datetime import datetime
import json
import re
from typing import Optional, List, Dict, Any, Union
from pydantic import BaseModel, Field, field_validator, model_validator


_DAILY_TIME_RE = re.compile(r"^(\d{1,2})(?::(\d{2}))?$")


def validate_schedule(schedule_type: Optional[str], schedule_value: Optional[str]) -> Optional[str]:
    """
    Validates a job schedule definition. Returns None when valid, otherwise a human-readable error.
    'manual' and 'file_watch' jobs ignore schedule_value; cron/interval/daily require a parseable one.
    """
    stype = (schedule_type or "manual").lower().strip()
    if stype in ("manual", "file_watch"):
        return None
    value = (schedule_value or "").strip()
    if not value:
        return f"schedule_value is required for schedule_type '{stype}'."

    if stype == "interval":
        from app.scheduler import parse_interval_to_seconds
        seconds = parse_interval_to_seconds(value)
        if seconds is None or seconds < 1:
            return f"Invalid interval '{value}': use a positive duration like '30s', '15m', '2h', '1d' or a number of seconds."
        return None

    if stype == "daily":
        m = _DAILY_TIME_RE.match(value)
        if not m or int(m.group(1)) > 23 or (m.group(2) is not None and int(m.group(2)) > 59):
            return f"Invalid daily time '{value}': use 24-hour HH:MM between 00:00 and 23:59."
        return None

    if stype == "cron":
        from croniter import croniter
        if not croniter.is_valid(value):
            return f"Invalid cron expression '{value}': expected 5 fields, e.g. '0 8 * * 1-5'."
        return None

    return f"Unsupported schedule_type '{stype}'."


_EMAIL_TOKEN_RE = re.compile(r"^[^@\s,;]+@[^@\s,;]+\.[^@\s,;]+$")


def normalize_email_list(raw: Optional[str]) -> Optional[str]:
    """Validates and normalizes one or multiple comma/semicolon-separated email addresses; blank returns None."""
    if raw is None:
        return None
    cleaned = raw.strip()
    if not cleaned:
        return None
    parts = [p.strip() for p in re.split(r"[,;]+", cleaned) if p.strip()]
    if not parts:
        return None
    for addr in parts:
        if not _EMAIL_TOKEN_RE.match(addr):
            raise ValueError(f"Invalid email address format: '{addr}'")
    return ", ".join(parts)


def normalize_sms_list(raw: Optional[str]) -> Optional[str]:
    """Validates and normalizes one or multiple comma/semicolon-separated phone numbers (E.164 / 10-digit) or SMS gateways."""
    if raw is None:
        return None
    cleaned = raw.strip()
    if not cleaned:
        return None
    parts = [p.strip() for p in re.split(r"[,;]+", cleaned) if p.strip()]
    if not parts:
        return None
    normalized: List[str] = []
    for item in parts:
        if "@" in item:
            if not _EMAIL_TOKEN_RE.match(item):
                raise ValueError(f"Invalid SMS gateway address: '{item}'")
            normalized.append(item)
            continue
        digits_plus = re.sub(r"[\s().-]+", "", item)
        if re.match(r"^\d{10}$", digits_plus):
            normalized.append(f"+1{digits_plus}")
        elif re.match(r"^1\d{10}$", digits_plus):
            normalized.append(f"+{digits_plus}")
        elif re.match(r"^\+\d{7,15}$", digits_plus):
            normalized.append(digits_plus)
        else:
            raise ValueError(f"Invalid SMS phone number format: '{item}' (use e.g. +14025550199 or 402-555-0199)")
    return ", ".join(normalized)


def _normalize_id_list_json(val: Optional[Union[str, List[int]]]) -> Optional[str]:
    """
    A Client Folder restriction as stored: None (or an empty list) means every folder, otherwise a JSON list of
    folder ids. Anything that is not a list of ids is refused; it used to be read as "every folder", which
    turned a typing mistake into unrestricted access.
    """
    if val is None:
        return None
    if isinstance(val, str):
        s = val.strip()
        if not s:
            return None
        try:
            val = json.loads(s)
        except ValueError:
            raise ValueError("Client Folder restriction must be a list of folder ids, e.g. [1, 2]")
        if val is None:
            return None
    if not isinstance(val, list):
        raise ValueError("Client Folder restriction must be a list of folder ids, e.g. [1, 2]")
    cleaned: List[int] = []
    for item in val:
        if isinstance(item, bool) or not str(item).strip().isdigit():
            raise ValueError(f"'{item}' is not a Client Folder id")
        if int(str(item).strip()) not in cleaned:
            cleaned.append(int(str(item).strip()))
    return json.dumps(cleaned) if cleaned else None


def _normalize_hhmm(raw: Optional[str]) -> Optional[str]:
    if raw is None:
        return None
    cleaned = raw.strip()
    if not cleaned:
        return None
    m = re.match(r"^(\d{1,2}):(\d{2})$", cleaned)
    if not m:
        raise ValueError(f"Invalid 24-hour HH:MM time format: '{raw}' (expected e.g. '06:30' or '18:00')")
    hh, mm = int(m.group(1)), int(m.group(2))
    if not (0 <= hh <= 23 and 0 <= mm <= 59):
        raise ValueError(f"Hour must be 00-23 and minute 00-59: '{raw}'")
    return f"{hh:02d}:{mm:02d}"


_DAY_LIST_WORDS = ("all", "*", "everyday", "daily", "m-f", "mon-fri", "weekdays", "weekends", "sat-sun")


def normalize_day_list(raw: Optional[str], field: str, required: bool = False) -> Optional[str]:
    """
    A list of week days ('mon,tue,wed', 'weekdays', 'sat,sun') in which every word must be a day. A word that
    was not recognised used to be dropped without a word, and a list with nothing recognisable in it then
    meant "every day": 'mon-thu' made a job run seven days a week, 'sundy' made a Sunday blackout nightly.
    """
    if raw is None:
        return None
    cleaned = str(raw).strip().lower()
    if not cleaned:
        if required:
            raise ValueError(f"{field} must name at least one day, e.g. 'sat,sun'")
        return None
    if cleaned in _DAY_LIST_WORDS:
        return cleaned
    from app.scheduler import DAY_NAME_TO_WEEKDAY
    parts = [p for p in re.split(r"[,\s;]+", cleaned) if p]
    unknown = [p for p in parts if p not in DAY_NAME_TO_WEEKDAY]
    if unknown or not parts:
        raise ValueError(
            f"{field}: '{', '.join(unknown) or cleaned}' is not a day. Use day names separated by commas "
            "(mon, tue, wed, thu, fri, sat, sun) or one of: weekdays, weekends, all."
        )
    return ",".join(parts)


def normalize_holiday_date(raw: Optional[str]) -> str:
    """
    A holiday as it is matched at run time: 'YYYY-MM-DD' for one date or '*-MM-DD' for every year, zero-padded,
    and a real date. '12/25/2026' or '2026-12-5' used to be stored and shown in the calendar and never matched,
    so the job ran on the holiday.
    """
    cleaned = (raw or "").strip()
    m = re.fullmatch(r"(\d{4}|\*)-(\d{1,2})-(\d{1,2})", cleaned)
    if not m:
        raise ValueError(f"'{raw}' is not a date this calendar understands. Use YYYY-MM-DD (2026-12-25) or *-MM-DD for every year (*-12-25).")
    year, month, day = m.group(1), int(m.group(2)), int(m.group(3))
    try:
        datetime(2024 if year == "*" else int(year), month, day)   # 2024: a leap year, so *-02-29 is allowed
    except ValueError:
        raise ValueError(f"'{raw}' is not a real date.")
    return f"{year}-{month:02d}-{day:02d}"


def normalize_parameters_schema(val: Any) -> Optional[str]:
    """Run-time parameter definitions as stored: a JSON list of objects, each with a usable name."""
    if val is None:
        return None
    if isinstance(val, str):
        if not val.strip():
            return None
        try:
            val = json.loads(val)
        except ValueError:
            raise ValueError("parameters_schema must be a JSON list of parameter definitions")
    if not isinstance(val, list):
        raise ValueError("parameters_schema must be a list of parameter definitions")
    if len(val) > 50:
        raise ValueError("parameters_schema: at most 50 parameters")
    seen = set()
    for item in val:
        name = item.get("name") if isinstance(item, dict) else None
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", name.strip()):
            raise ValueError("parameters_schema: every parameter needs a name made of letters, digits and underscores")
        if name.strip().lower() in seen:
            raise ValueError(f"parameters_schema: parameter '{name}' is defined twice")
        seen.add(name.strip().lower())
    return json.dumps(val) if val else None


def normalize_credential_id_list(val: Any) -> Optional[str]:
    """Attached credentials as stored: a JSON list of credential ids. Any other text used to be stored as it came."""
    try:
        return _normalize_id_list_json(val)
    except ValueError:
        raise ValueError("credential_ids must be a list of credential ids, e.g. [3, 7]")


# ==============================================================================
# AUTHENTICATION, SSO, USERS, API KEYS & AUDIT SCHEMAS
# ==============================================================================
ROLE_NAMES = {"admin", "operator", "viewer", "auditor", "credential_rotator", "job_runner", "job_author", "job_approver"}
AUTH_PROVIDERS = {"local", "active_directory", "oidc"}


def _check_role(v: Optional[str]) -> Optional[str]:
    if v is None:
        return None
    v = v.lower().strip()
    if v not in ROLE_NAMES:
        raise ValueError(f"role must be one of {sorted(ROLE_NAMES)}")
    return v


class PasswordChangeRequest(BaseModel):
    current_password: str = Field(..., max_length=1024)
    new_password: str = Field(..., max_length=1024)


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=256)
    password: str = Field(..., max_length=1024)
    auth_provider: str = Field("local", description="'local' or 'active_directory'")
    domain: Optional[str] = Field(None, max_length=255, description="Optional Active Directory domain (e.g. 'NELNET')")
    totp_code: Optional[str] = Field(None, max_length=16, description="One-time code, for a local account that has one-time codes switched on")


class LoginResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    username: str
    full_name: Optional[str] = None
    role: str
    auth_provider: str = "local"
    allowed_customer_ids: List[int] = []
    permissions: List[str]
    must_change_password: bool = False


class UserCreate(BaseModel):
    username: str = Field(..., min_length=2, max_length=80)
    full_name: Optional[str] = None
    password: Optional[str] = Field(None, description="Required for local users; optional for pre-provisioned AD/OIDC accounts")
    role: str = Field("viewer", description="'admin', 'operator', 'viewer', 'credential_rotator'")
    auth_provider: str = Field("local", description="'local', 'active_directory', or 'oidc'")
    allowed_customer_ids: Optional[Union[str, List[int]]] = Field(None, description="Optional Client Folder ID scope (empty/None = All Folders)")
    is_active: bool = True
    must_change_password: Optional[bool] = Field(None, description="Local accounts must choose a new password at first sign-in unless this is false")

    @field_validator("role")
    @classmethod
    def validate_role(cls, v: str) -> str:
        v = v.lower().strip()
        allowed = {"admin", "operator", "viewer", "auditor", "credential_rotator", "job_runner", "job_author", "job_approver"}
        if v not in allowed:
            raise ValueError(f"role must be one of {allowed}")
        return v

    @field_validator("auth_provider")
    @classmethod
    def validate_provider(cls, v: str) -> str:
        v = (v or "local").lower().strip()
        allowed = {"local", "active_directory", "oidc"}
        if v not in allowed:
            raise ValueError(f"auth_provider must be one of {allowed}")
        return v

    @field_validator("allowed_customer_ids")
    @classmethod
    def validate_user_cust_scope(cls, v):
        return _normalize_id_list_json(v)


class UserUpdate(BaseModel):
    full_name: Optional[str] = None
    password: Optional[str] = None
    role: Optional[str] = None
    auth_provider: Optional[str] = None
    allowed_customer_ids: Optional[Union[str, List[int]]] = None
    is_active: Optional[bool] = None
    must_change_password: Optional[bool] = None

    @field_validator("role")
    @classmethod
    def validate_user_update_role(cls, v):
        return _check_role(v)

    @field_validator("auth_provider")
    @classmethod
    def validate_user_update_provider(cls, v):
        if v is None:
            return None
        v = v.lower().strip()
        if v not in AUTH_PROVIDERS:
            raise ValueError(f"auth_provider must be one of {sorted(AUTH_PROVIDERS)}")
        return v

    @field_validator("allowed_customer_ids")
    @classmethod
    def validate_user_update_cust_scope(cls, v):
        return _normalize_id_list_json(v)


class UserResponse(BaseModel):
    id: int
    username: str
    full_name: Optional[str] = None
    role: str
    auth_provider: str = "local"
    allowed_customer_ids: Optional[str] = None
    is_active: bool
    directory_provisioned: bool = False
    must_change_password: bool = False
    created_at: datetime
    last_login_at: Optional[datetime] = None
    totp_enabled: bool = False

    class Config:
        from_attributes = True


class DirectoryRoleMappingCreate(BaseModel):
    provider: str = Field("active_directory", description="'active_directory' or 'oidc'")
    match_type: str = Field("group", description="'group' (AD Security Group / OIDC Group) or 'user' (DOMAIN\\user / UPN / email)")
    match_value: str = Field(..., min_length=1, max_length=255, description="e.g. 'SG-Nexus-Operators', 'NELNET\\SG-Admins', or 'NELNET\\jdoe'")
    role: str = Field("operator", description="'admin', 'operator', 'viewer', 'credential_rotator'")
    allowed_customer_ids: Optional[Union[str, List[int]]] = Field(None, description="Optional Client Folder scope (None/empty = All Folders)")
    description: Optional[str] = None
    is_active: bool = True

    @field_validator("role")
    @classmethod
    def validate_map_role(cls, v: str) -> str:
        v = v.lower().strip()
        allowed = {"admin", "operator", "viewer", "auditor", "credential_rotator", "job_runner", "job_author", "job_approver"}
        if v not in allowed:
            raise ValueError(f"role must be one of {allowed}")
        return v

    @field_validator("match_type")
    @classmethod
    def validate_match_type(cls, v: str) -> str:
        v = v.lower().strip()
        if v not in {"group", "user"}:
            raise ValueError("match_type must be 'group' or 'user'")
        return v

    @field_validator("allowed_customer_ids")
    @classmethod
    def validate_map_scope(cls, v):
        return _normalize_id_list_json(v)


class DirectoryRoleMappingResponse(BaseModel):
    id: int
    provider: str
    match_type: str
    match_value: str
    role: str
    allowed_customer_ids: Optional[str] = None
    description: Optional[str] = None
    is_active: bool
    created_at: datetime

    class Config:
        from_attributes = True


class ApiKeyCreate(BaseModel):
    name: str = Field(..., min_length=2, max_length=100)
    role: str = Field("credential_rotator", description="Any role; 'admin' only when API_KEY_ALLOW_ADMIN_ROLE is set")
    allowed_customer_ids: Optional[Union[str, List[int]]] = None
    expires_in_days: Optional[int] = Field(
        None, ge=0, le=3650,
        description="Days until the key stops working. Omitted = API_KEY_DEFAULT_DAYS; 0 = never (only when API_KEY_MAX_DAYS=0)",
    )

    @field_validator("role")
    @classmethod
    def validate_ak_role(cls, v: str) -> str:
        return _check_role(v) or v

    @field_validator("allowed_customer_ids")
    @classmethod
    def validate_ak_scope(cls, v):
        return _normalize_id_list_json(v)


class ApiKeyCreatedResponse(BaseModel):
    id: int
    name: str
    key_prefix: str
    raw_api_key: str
    role: str
    allowed_customer_ids: Optional[str] = None
    created_at: datetime
    expires_at: Optional[datetime] = None


class ApiKeyResponse(BaseModel):
    id: int
    name: str
    key_prefix: str
    role: str
    allowed_customer_ids: Optional[str] = None
    is_active: bool
    last_used_at: Optional[datetime] = None
    created_at: datetime
    expires_at: Optional[datetime] = None
    created_by: Optional[str] = None
    revoked_at: Optional[datetime] = None
    revoked_by: Optional[str] = None
    owner_user_id: Optional[int] = None

    class Config:
        from_attributes = True


class AuditLogResponse(BaseModel):
    id: int
    timestamp: datetime
    actor: str
    actor_role: str
    action: str
    target_type: str
    target_name: Optional[str] = None
    details: Optional[str] = None
    ip_address: Optional[str] = None
    actor_id: Optional[int] = None
    auth_method: Optional[str] = None
    chain_index: Optional[int] = None
    row_hash: Optional[str] = None

    class Config:
        from_attributes = True


class RunLedgerResponse(BaseModel):
    id: int
    run_id: int
    job_id: Optional[int] = None
    job_name: Optional[str] = None
    customer_id: Optional[int] = None
    customer_name: Optional[str] = None
    trigger_type: Optional[str] = None
    triggered_by: Optional[str] = None
    triggered_file: Optional[str] = None
    status: Optional[str] = None
    exit_code: Optional[int] = None
    queued_at: Optional[datetime] = None
    started_at: Optional[datetime] = None
    finished_at: Optional[datetime] = None
    duration_seconds: Optional[float] = None
    executed_on_server: Optional[str] = None
    executed_as_user: Optional[str] = None
    retry_attempt: Optional[int] = None
    parent_run_id: Optional[int] = None
    definition_sha256: Optional[str] = None
    error_message: Optional[str] = None
    recorded_at: datetime
    phase: Optional[str] = None
    job_version: Optional[int] = None
    script_sha256: Optional[str] = None
    override_note: Optional[str] = None
    chain_index: Optional[int] = None
    row_hash: Optional[str] = None

    class Config:
        from_attributes = True


# ==============================================================================
# ENCRYPTED CREDENTIAL VAULT SCHEMAS
# ==============================================================================
# 'smtp_relay' = outbound mail server for job-failure alert emails (name it SMTP_RELAY).
CREDENTIAL_TYPES = {"domain_account", "ftp_sftp", "encryption_key", "generic_secret", "smtp_relay"}


class CredentialCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=100)
    credential_type: str = Field("domain_account", description="'domain_account', 'ftp_sftp', 'encryption_key', 'generic_secret'")
    description: Optional[str] = None
    domain: Optional[str] = None
    username: Optional[str] = None
    host: Optional[str] = None
    port: Optional[int] = None
    secret: str = Field(..., description="Password, passphrase, or secret value (encrypted immediately with AES/Fernet)")
    extra: Optional[Dict[str, Any]] = Field(None, description="Optional SSH host key fingerprint, private key, or metadata")
    allowed_customer_ids: Optional[Union[str, List[int]]] = Field(None, description="Client Folders whose jobs may use this credential (empty/None = any folder)")

    @field_validator("allowed_customer_ids")
    @classmethod
    def validate_cred_scope(cls, v):
        return _normalize_id_list_json(v)

    @field_validator("credential_type")
    @classmethod
    def validate_cred_type(cls, v: str) -> str:
        v = v.lower().strip()
        if v not in CREDENTIAL_TYPES:
            raise ValueError(f"credential_type must be one of {sorted(CREDENTIAL_TYPES)}")
        return v


class CredentialUpdate(BaseModel):
    name: Optional[str] = None
    credential_type: Optional[str] = None
    description: Optional[str] = None
    domain: Optional[str] = None
    username: Optional[str] = None
    host: Optional[str] = None
    port: Optional[int] = None
    secret: Optional[str] = None
    extra: Optional[Dict[str, Any]] = None
    allowed_customer_ids: Optional[Union[str, List[int]]] = None

    @field_validator("allowed_customer_ids")
    @classmethod
    def validate_cred_update_scope(cls, v):
        return _normalize_id_list_json(v)

    @field_validator("credential_type")
    @classmethod
    def validate_cred_type(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return v
        v = v.lower().strip()
        if v not in CREDENTIAL_TYPES:
            raise ValueError(f"credential_type must be one of {sorted(CREDENTIAL_TYPES)}")
        return v


class PasswordRotationRequest(BaseModel):
    new_password: str = Field(..., min_length=1, description="New password or secret to encrypt and store")
    rotated_by_system: Optional[str] = Field(None, description="External rotation source identifier, e.g. 'CyberArk' or 'AD-Sync'")


class CredentialResponse(BaseModel):
    id: int
    name: str
    credential_type: str
    description: Optional[str] = None
    domain: Optional[str] = None
    username: Optional[str] = None
    host: Optional[str] = None
    port: Optional[int] = None
    has_secret: bool = True
    # Non-secret settings only (SMTP From address / TLS flags, SSH host-key fingerprint). Never keys or passwords.
    settings: Dict[str, Any] = {}
    # JSON list of the Client Folders whose jobs may use this credential (None = any folder).
    allowed_customer_ids: Optional[str] = None
    password_updated_at: datetime
    rotated_by: Optional[str] = None
    created_at: datetime
    updated_at: datetime

    class Config:
        from_attributes = True


class CredentialRevealedResponse(CredentialResponse):
    secret: Optional[str] = None
    extra: Dict[str, Any] = {}


# ==============================================================================
# BATCH QUEUES, HOLIDAY CALENDARS, CUSTOMERS & VARIABLES SCHEMAS
# ==============================================================================
class BatchQueueCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=100)
    description: Optional[str] = None
    max_concurrency: int = Field(1, ge=1, le=200, description="1 = Single-Threaded Serial FIFO; >1 = Multi-Threaded Parallel")
    is_paused: bool = False


class BatchQueueUpdate(BaseModel):
    name: Optional[str] = Field(None, min_length=1, max_length=100)
    description: Optional[str] = None
    max_concurrency: Optional[int] = Field(None, ge=1, le=200)
    is_paused: Optional[bool] = None


class BatchQueueResponse(BaseModel):
    id: int
    name: str
    description: Optional[str] = None
    max_concurrency: int
    is_paused: bool
    state_revert_at: Optional[datetime] = None   # when a pause ends by itself
    active_running_count: int = 0
    waiting_queued_count: int = 0
    created_at: datetime

    class Config:
        from_attributes = True


class HolidayDateCreate(BaseModel):
    date_str: str = Field(..., max_length=15, description="YYYY-MM-DD (e.g. '2026-12-25') or recurring '*-MM-DD' (e.g. '*-12-25')")
    name: str = Field(..., min_length=1, max_length=120)

    @field_validator("date_str")
    @classmethod
    def validate_holiday_date(cls, v: str) -> str:
        return normalize_holiday_date(v)


class HolidayDateResponse(BaseModel):
    id: int
    calendar_id: int
    date_str: str
    name: str

    class Config:
        from_attributes = True


class HolidayCalendarCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=100)
    description: Optional[str] = None
    dates: Optional[List[HolidayDateCreate]] = None


class HolidayCalendarResponse(BaseModel):
    id: int
    name: str
    description: Optional[str] = None
    created_at: datetime
    dates: List[HolidayDateResponse] = []

    class Config:
        from_attributes = True


class MaintenanceWindowCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    description: Optional[str] = None
    window_type: str = Field("weekly", description="'weekly' or 'one_time'")
    start_at: Optional[datetime] = None
    end_at: Optional[datetime] = None
    days_of_week: Optional[str] = Field("sun", description="e.g. 'sun' or 'sat,sun' for weekly windows")
    start_time: Optional[str] = Field("02:00", description="24h HH:MM start time for weekly windows")
    end_time: Optional[str] = Field("04:00", description="24h HH:MM end time for weekly windows")
    customer_id: Optional[int] = Field(None, description="Optional Customer Folder ID (None = All Clients)")
    target_server_pattern: Optional[str] = Field(None, description="Optional wildcard server filter e.g. 'helmsdev02*'")
    behavior: str = Field("hold", description="'hold' (defer until end) or 'skip' (skip and log)")
    is_active: bool = True

    @field_validator("window_type")
    @classmethod
    def validate_mw_type(cls, v: str) -> str:
        v = v.lower().strip()
        if v not in {"weekly", "one_time"}:
            raise ValueError("window_type must be 'weekly' or 'one_time'")
        return v

    @field_validator("behavior")
    @classmethod
    def validate_mw_behavior(cls, v: str) -> str:
        v = v.lower().strip()
        if v not in {"hold", "skip"}:
            raise ValueError("behavior must be 'hold' or 'skip'")
        return v

    @field_validator("start_time", "end_time")
    @classmethod
    def validate_mw_times(cls, v: Optional[str]) -> Optional[str]:
        return _normalize_hhmm(v)

    @field_validator("days_of_week")
    @classmethod
    def validate_mw_days(cls, v: Optional[str]) -> Optional[str]:
        return normalize_day_list(v, "days_of_week")


class MaintenanceWindowUpdate(BaseModel):
    name: Optional[str] = None
    description: Optional[str] = None
    window_type: Optional[str] = None
    start_at: Optional[datetime] = None
    end_at: Optional[datetime] = None
    days_of_week: Optional[str] = None
    start_time: Optional[str] = None
    end_time: Optional[str] = None
    customer_id: Optional[int] = None
    target_server_pattern: Optional[str] = None
    behavior: Optional[str] = None
    is_active: Optional[bool] = None

    @field_validator("start_time", "end_time")
    @classmethod
    def validate_mw_upd_times(cls, v: Optional[str]) -> Optional[str]:
        return _normalize_hhmm(v)

    @field_validator("days_of_week")
    @classmethod
    def validate_mw_upd_days(cls, v: Optional[str]) -> Optional[str]:
        return normalize_day_list(v, "days_of_week")

    @field_validator("window_type")
    @classmethod
    def validate_mw_upd_type(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        v = v.lower().strip()
        if v not in {"weekly", "one_time"}:
            raise ValueError("window_type must be 'weekly' or 'one_time'")
        return v

    @field_validator("behavior")
    @classmethod
    def validate_mw_upd_behavior(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        v = v.lower().strip()
        if v not in {"hold", "skip"}:
            raise ValueError("behavior must be 'hold' or 'skip'")
        return v


class MaintenanceWindowResponse(BaseModel):
    id: int
    name: str
    description: Optional[str] = None
    window_type: str
    start_at: Optional[datetime] = None
    end_at: Optional[datetime] = None
    days_of_week: Optional[str] = None
    start_time: Optional[str] = None
    end_time: Optional[str] = None
    customer_id: Optional[int] = None
    customer_name: Optional[str] = None
    customer_code: Optional[str] = None
    target_server_pattern: Optional[str] = None
    behavior: str
    is_active: bool
    state_revert_at: Optional[datetime] = None   # when a switch-off ends by itself
    is_currently_active: bool = False
    created_at: datetime

    class Config:
        from_attributes = True


class GlobalVariableCreate(BaseModel):
    key: str = Field(..., min_length=1, max_length=100)
    value: str = Field(..., max_length=20000)
    description: Optional[str] = Field(None, max_length=2000)

    @field_validator("key")
    @classmethod
    def validate_variable_key(cls, v: str) -> str:
        cleaned = v.strip()
        if not cleaned or any(ch in cleaned for ch in "{}\r\n\x00") or cleaned != cleaned.strip():
            raise ValueError("A variable name cannot be empty or contain braces or line breaks")
        return cleaned


class GlobalVariableResponse(BaseModel):
    id: int
    key: str
    value: str
    description: Optional[str] = None
    updated_at: datetime

    class Config:
        from_attributes = True


class CustomerCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    code: str = Field(..., min_length=1, max_length=50)
    description: Optional[str] = None
    is_generic: bool = False
    is_paused: bool = False
    default_script_folder: Optional[str] = None
    default_working_dir: Optional[str] = None
    default_watch_folder: Optional[str] = None
    default_archive_folder: Optional[str] = None
    default_target_server: Optional[str] = None
    default_execution_mode: str = "local"
    default_run_as_credential_id: Optional[int] = None
    default_queue_id: Optional[int] = None
    default_holiday_calendar_id: Optional[int] = None
    default_variables: Optional[Union[str, Dict[str, Any]]] = None
    alert_email: Optional[str] = Field(None, description="Client-level fallback email address(es) notified when a job errors")
    alert_sms: Optional[str] = Field(None, description="Client-level fallback SMS number(s) notified when a job errors")
    default_log_retention_days: Optional[int] = Field(None, ge=0, le=3650, description="Client default max log age in days (None=System default, 0=Unlimited)")
    default_log_retention_max_runs: Optional[int] = Field(None, ge=0, le=100000, description="Client default max finished runs kept per job (None=System default, 0=Unlimited)")

    @field_validator("default_variables")
    @classmethod
    def normalize_vars(cls, v):
        if isinstance(v, dict):
            return json.dumps(v)
        return v

    @field_validator("alert_email")
    @classmethod
    def validate_cust_email(cls, v: Optional[str]) -> Optional[str]:
        return normalize_email_list(v)

    @field_validator("alert_sms")
    @classmethod
    def validate_cust_sms(cls, v: Optional[str]) -> Optional[str]:
        return normalize_sms_list(v)

    @field_validator("default_execution_mode")
    @classmethod
    def validate_cust_exec_mode(cls, v):
        # A misspelt mode used to be accepted and its jobs then ran on the scheduler's own host.
        return _one_of(v, JOB_EXECUTION_MODES, "default_execution_mode", blank="local")


class CustomerUpdate(BaseModel):
    name: Optional[str] = Field(None, min_length=1, max_length=120)
    code: Optional[str] = Field(None, min_length=1, max_length=50)
    description: Optional[str] = None
    is_paused: Optional[bool] = None
    default_script_folder: Optional[str] = None
    default_working_dir: Optional[str] = None
    default_watch_folder: Optional[str] = None
    default_archive_folder: Optional[str] = None
    default_target_server: Optional[str] = None
    default_execution_mode: Optional[str] = None
    default_run_as_credential_id: Optional[int] = None
    default_queue_id: Optional[int] = None
    default_holiday_calendar_id: Optional[int] = None
    default_variables: Optional[Union[str, Dict[str, Any]]] = None
    alert_email: Optional[str] = None
    alert_sms: Optional[str] = None
    default_log_retention_days: Optional[int] = Field(None, ge=0, le=3650)
    default_log_retention_max_runs: Optional[int] = Field(None, ge=0, le=100000)

    @field_validator("default_variables")
    @classmethod
    def normalize_vars(cls, v):
        if isinstance(v, dict):
            return json.dumps(v)
        return v

    @field_validator("alert_email")
    @classmethod
    def validate_cust_update_email(cls, v: Optional[str]) -> Optional[str]:
        return normalize_email_list(v)

    @field_validator("alert_sms")
    @classmethod
    def validate_cust_update_sms(cls, v: Optional[str]) -> Optional[str]:
        return normalize_sms_list(v)

    @field_validator("default_execution_mode")
    @classmethod
    def validate_cust_update_exec_mode(cls, v):
        return _one_of(v, JOB_EXECUTION_MODES, "default_execution_mode", blank="local")


class CustomerResponse(BaseModel):
    id: int
    name: str
    code: str
    description: Optional[str] = None
    is_generic: bool
    is_paused: bool
    state_revert_at: Optional[datetime] = None   # when a pause ends by itself
    default_script_folder: Optional[str] = None
    default_working_dir: Optional[str] = None
    default_watch_folder: Optional[str] = None
    default_archive_folder: Optional[str] = None
    default_target_server: Optional[str] = None
    default_execution_mode: str
    default_run_as_credential_id: Optional[int] = None
    default_queue_id: Optional[int] = None
    default_holiday_calendar_id: Optional[int] = None
    default_variables: Optional[str] = None
    alert_email: Optional[str] = None
    alert_sms: Optional[str] = None
    default_log_retention_days: Optional[int] = None
    default_log_retention_max_runs: Optional[int] = None
    job_count: int = 0
    created_at: datetime
    updated_at: datetime

    class Config:
        from_attributes = True


# ==============================================================================
# JOB & JOB RUN SCHEMAS
# ==============================================================================
JOB_SCRIPT_TYPES = frozenset({"powershell", "batch", "python", "bash", "perl", "shell"})
JOB_EXECUTION_MODES = frozenset({"local", "remote_winrm", "remote_ssh", "remote_agent"})
JOB_HOLIDAY_BEHAVIORS = frozenset({"ignore", "skip", "next_business_day"})
JOB_MISFIRE_POLICIES = frozenset({"run_once_immediately", "run_within_grace", "skip_and_log"})
JOB_WATCH_ACTIONS = frozenset({"none", "archive", "delete"})

_BLANK_IS_ERROR = object()


def _one_of(value, allowed: frozenset, field: str, blank=_BLANK_IS_ERROR):
    """Normalizes a fixed-choice job field. None means 'not supplied' and passes through."""
    if value is None:
        return None
    text = str(value).strip().lower()
    if not text:
        if blank is _BLANK_IS_ERROR:
            raise ValueError(f"{field} must be one of: {', '.join(sorted(allowed))}")
        return blank
    if text not in allowed:
        raise ValueError(f"{field} must be one of: {', '.join(sorted(allowed))}")
    return text


class _JobInputRules(BaseModel):
    """
    Rules for job fields that arrive from a client, shared by JobCreate and JobUpdate so an update cannot store
    a value that creation would have refused. They are deliberately not on JobBase: JobResponse derives from it,
    and reading back an older row that holds an unexpected value must not fail.
    """

    @field_validator("script_type", check_fields=False)
    @classmethod
    def _rule_script_type(cls, v):
        return _one_of(v, JOB_SCRIPT_TYPES, "script_type")

    @field_validator("execution_mode", check_fields=False)
    @classmethod
    def _rule_execution_mode(cls, v):
        return _one_of(v, JOB_EXECUTION_MODES, "execution_mode", blank=None)

    @field_validator("holiday_behavior", check_fields=False)
    @classmethod
    def _rule_holiday_behavior(cls, v):
        return _one_of(v, JOB_HOLIDAY_BEHAVIORS, "holiday_behavior")

    @field_validator("misfire_policy", check_fields=False)
    @classmethod
    def _rule_misfire_policy(cls, v):
        return _one_of(v, JOB_MISFIRE_POLICIES, "misfire_policy")

    @field_validator("watch_action", check_fields=False)
    @classmethod
    def _rule_watch_action(cls, v):
        return _one_of(v, JOB_WATCH_ACTIONS, "watch_action", blank="none")

    @field_validator("allowed_days", check_fields=False)
    @classmethod
    def _rule_allowed_days(cls, v):
        return normalize_day_list(v, "allowed_days")

    @field_validator("credential_ids", check_fields=False)
    @classmethod
    def _rule_credential_ids(cls, v):
        return normalize_credential_id_list(v)

    @field_validator("parameters_schema", check_fields=False)
    @classmethod
    def _rule_parameters_schema(cls, v):
        return normalize_parameters_schema(v)

    @field_validator("script_content", check_fields=False)
    @classmethod
    def _rule_script_content(cls, v):
        if v is not None and len(v) > 2_000_000:
            raise ValueError("script_content is longer than 2,000,000 characters; keep large scripts in a file and use script_path")
        return v

    @field_validator("description", "arguments", "environment_vars", "script_path", "working_dir", "target_server",
                     "watch_folder", "archive_folder", "watch_pattern", check_fields=False)
    @classmethod
    def _rule_text_lengths(cls, v, info):
        limits = {"description": 4000, "arguments": 8000, "environment_vars": 20000, "script_path": 500,
                  "working_dir": 500, "target_server": 255, "watch_folder": 500, "archive_folder": 500, "watch_pattern": 100}
        limit = limits.get(info.field_name, 8000)
        if isinstance(v, str) and len(v) > limit:
            raise ValueError(f"{info.field_name} is longer than {limit} characters")
        return v

    @field_validator("environment_vars", check_fields=False)
    @classmethod
    def _rule_environment_vars(cls, v):
        if v is None or not str(v).strip():
            return None
        try:
            parsed = json.loads(v)
        except (TypeError, ValueError):
            raise ValueError("environment_vars must be a JSON object of name/value pairs")
        if not isinstance(parsed, dict):
            raise ValueError("environment_vars must be a JSON object of name/value pairs")
        return v


class JobBase(BaseModel):
    name: str = Field(..., min_length=1, max_length=100, description="Unique job identifier name")
    description: Optional[str] = Field(None, description="Optional description of the job")
    customer_id: Optional[int] = Field(None, description="Customer job folder ID (or None for Generic/Unassigned)")
    queue_id: Optional[int] = Field(None, description="Batch Queue ID (inherits from Customer if omitted)")

    script_type: str = Field("powershell", description="Type of script: 'powershell', 'batch', 'python', 'shell'")
    script_path: Optional[str] = Field(None, description="Path to script file on disk (relative, customer folder, or absolute/UNC)")
    script_content: Optional[str] = Field(None, description="Inline script content to execute directly")
    arguments: Optional[str] = Field(None, description="Command line arguments supporting {{VAR}} and {file} tokens")
    working_dir: Optional[str] = Field(None, description="Working directory (inherits from Customer if blank)")
    environment_vars: Optional[str] = Field(None, description="JSON string of key-value environment variables")

    execution_mode: Optional[str] = Field(None, description="'local', 'remote_winrm', 'remote_ssh', 'remote_agent', or None to inherit")
    target_server: Optional[str] = Field(None, description="Remote server hostname/IP (inherits from Customer if blank)")
    run_as_credential_id: Optional[int] = Field(None, description="Domain account credential ID (inherits from Customer if blank)")
    credential_ids: Optional[Union[str, List[int]]] = Field(None, description="JSON list of Credential IDs for FTP/Encryption secrets")
    parameters_schema: Optional[Union[str, List[Dict[str, Any]]]] = Field(None, description="Runtime prompt parameter definitions")

    schedule_type: str = Field("manual", description="'cron', 'interval', 'daily', 'file_watch', or 'manual'")
    schedule_value: Optional[str] = Field(None, max_length=100, description="Cron expression, interval ('15m', '2h'), or daily HH:MM ('08:30')")
    allowed_days: Optional[str] = Field(None, max_length=50, description="Allowed days of week, e.g. 'mon,tue,wed,thu,fri'")

    holiday_calendar_id: Optional[int] = Field(None, description="Holiday Calendar ID (None = ignore holidays)")
    holiday_behavior: str = Field("skip", description="'ignore', 'skip', or 'next_business_day'")

    misfire_policy: str = Field("run_once_immediately", description="'run_once_immediately', 'run_within_grace', or 'skip_and_log'")
    misfire_grace_seconds: int = Field(14400, ge=60, le=604800, description="Grace window in seconds for missed runs")

    watch_folder: Optional[str] = Field(None, description="Folder path to monitor for file arrival triggers")
    watch_pattern: Optional[str] = Field("*.csv", description="File pattern to match, e.g. '*.csv', '*.txt', '*.*'")
    watch_action: Optional[str] = Field("none", description="Action after processing: 'none', 'archive', 'delete'")
    archive_folder: Optional[str] = Field(None, description="Folder where processed files are moved")

    timeout_seconds: int = Field(3600, ge=1, le=86400, description="Execution timeout limit in seconds")
    is_enabled: bool = Field(True, description="Whether schedule is active (False = Paused)")
    max_retries: int = Field(0, ge=0, le=10, description="Number of retries on failure")
    retry_delay_seconds: int = Field(10, ge=1, le=3600, description="Delay before retry in seconds")
    alert_email: Optional[str] = Field(
        None,
        description="Job-level error alert email(s); if blank, falls back to the Client Folder's alert_email",
    )
    alert_sms: Optional[str] = Field(
        None,
        description="Job-level error SMS phone number(s); if blank, falls back to the Client Folder's alert_sms",
    )
    log_retention_days: Optional[int] = Field(
        None,
        ge=0,
        le=3650,
        description="Job override max log age in days (None=Inherit Client/System default, 0=Unlimited)",
    )
    log_retention_max_runs: Optional[int] = Field(
        None,
        ge=0,
        le=100000,
        description="Job override max finished runs kept (None=Inherit Client/System default, 0=Unlimited)",
    )
    on_success_job_ids: Optional[Union[str, List[int]]] = Field(
        None,
        description="Downstream Job IDs automatically triggered when this job succeeds",
    )
    on_failure_job_ids: Optional[Union[str, List[int]]] = Field(
        None,
        description="Downstream rollback/cleanup Job IDs triggered when this job fails/times out",
    )
    sla_max_duration_seconds: Optional[int] = Field(
        None,
        ge=1,
        le=604800,
        description="SLA warning threshold in seconds (alerts via Email/SMS if job runs longer, without killing it)",
    )
    sla_deadline_time: Optional[str] = Field(
        None,
        description="Daily 24h HH:MM SLA completion deadline (alerts via Email/SMS if job has not succeeded today by HH:MM)",
    )

    @field_validator("on_success_job_ids", "on_failure_job_ids")
    @classmethod
    def validate_dag_ids(cls, v):
        return _normalize_id_list_json(v)

    @field_validator("sla_deadline_time")
    @classmethod
    def validate_job_sla_deadline(cls, v: Optional[str]) -> Optional[str]:
        return _normalize_hhmm(v)

    @field_validator("alert_email")
    @classmethod
    def validate_job_email(cls, v: Optional[str]) -> Optional[str]:
        return normalize_email_list(v)

    @field_validator("alert_sms")
    @classmethod
    def validate_job_sms(cls, v: Optional[str]) -> Optional[str]:
        return normalize_sms_list(v)

    @field_validator("script_type")
    @classmethod
    def validate_script_type(cls, v: str) -> str:
        v = v.lower().strip()
        allowed = {"powershell", "batch", "python", "bash", "perl", "shell"}
        if v not in allowed:
            raise ValueError(f"script_type must be one of {allowed}")
        return v

    @field_validator("schedule_type")
    @classmethod
    def validate_schedule_type(cls, v: str) -> str:
        v = v.lower()
        allowed = {"cron", "interval", "daily", "file_watch", "manual"}
        if v not in allowed:
            raise ValueError(f"schedule_type must be one of {allowed}")
        return v

    @model_validator(mode="after")
    def validate_schedule_definition(self):
        err = validate_schedule(self.schedule_type, self.schedule_value)
        if err:
            raise ValueError(err)
        return self

    @field_validator("credential_ids")
    @classmethod
    def normalize_cred_ids(cls, v):
        if isinstance(v, list):
            return json.dumps(v)
        return v

    @field_validator("parameters_schema")
    @classmethod
    def normalize_params_schema(cls, v):
        if isinstance(v, list):
            return json.dumps(v)
        return v


class JobCreate(_JobInputRules, JobBase):
    pass


class JobUpdate(_JobInputRules):
    name: Optional[str] = Field(None, min_length=1, max_length=100)
    description: Optional[str] = None
    customer_id: Optional[int] = None
    queue_id: Optional[int] = None
    script_type: Optional[str] = None
    script_path: Optional[str] = None
    script_content: Optional[str] = None
    arguments: Optional[str] = None
    working_dir: Optional[str] = None
    environment_vars: Optional[str] = None
    execution_mode: Optional[str] = None
    target_server: Optional[str] = None
    run_as_credential_id: Optional[int] = None
    credential_ids: Optional[Union[str, List[int]]] = None
    parameters_schema: Optional[Union[str, List[Dict[str, Any]]]] = None
    schedule_type: Optional[str] = None
    schedule_value: Optional[str] = None
    allowed_days: Optional[str] = None
    holiday_calendar_id: Optional[int] = None
    holiday_behavior: Optional[str] = None
    misfire_policy: Optional[str] = None
    misfire_grace_seconds: Optional[int] = Field(None, ge=60, le=604800)
    watch_folder: Optional[str] = None
    watch_pattern: Optional[str] = None
    watch_action: Optional[str] = None
    archive_folder: Optional[str] = None
    timeout_seconds: Optional[int] = Field(None, ge=1, le=86400)
    is_enabled: Optional[bool] = None
    max_retries: Optional[int] = Field(None, ge=0, le=10)
    retry_delay_seconds: Optional[int] = Field(None, ge=1, le=3600)
    alert_email: Optional[str] = None
    alert_sms: Optional[str] = None
    log_retention_days: Optional[int] = Field(None, ge=0, le=3650)
    log_retention_max_runs: Optional[int] = Field(None, ge=0, le=100000)
    on_success_job_ids: Optional[Union[str, List[int]]] = None
    on_failure_job_ids: Optional[Union[str, List[int]]] = None
    sla_max_duration_seconds: Optional[int] = Field(None, ge=1, le=604800)
    sla_deadline_time: Optional[str] = None
    # The version the editor opened. When sent and the job has moved on since, the save is refused (409)
    # instead of silently undoing someone else's change.
    expected_version: Optional[int] = Field(None, ge=1)

    @field_validator("on_success_job_ids", "on_failure_job_ids")
    @classmethod
    def validate_upd_dag_ids(cls, v):
        return _normalize_id_list_json(v)

    @field_validator("sla_deadline_time")
    @classmethod
    def validate_upd_sla_deadline(cls, v: Optional[str]) -> Optional[str]:
        return _normalize_hhmm(v)

    @field_validator("alert_email")
    @classmethod
    def validate_job_update_email(cls, v: Optional[str]) -> Optional[str]:
        return normalize_email_list(v)

    @field_validator("alert_sms")
    @classmethod
    def validate_job_update_sms(cls, v: Optional[str]) -> Optional[str]:
        return normalize_sms_list(v)

    @field_validator("credential_ids")
    @classmethod
    def normalize_cred_ids(cls, v):
        if isinstance(v, list):
            return json.dumps(v)
        return v

    @field_validator("parameters_schema")
    @classmethod
    def normalize_params_schema(cls, v):
        if isinstance(v, list):
            return json.dumps(v)
        return v


class ScriptSyntaxCheckRequest(BaseModel):
    script_type: str = Field(..., description="powershell, batch, python, bash, perl or shell")
    script_content: str = Field("", max_length=2_000_000, description="The script text to parse (it is never executed)")


class TriggerJobRequest(BaseModel):
    runtime_params: Optional[Dict[str, Any]] = Field(
        None, max_length=50,
        description="Values for the run-time parameters this job declares (other names are refused)",
    )
    override_blackout: bool = Field(False, description="Run even though a blackout window or folder pause covers the job")
    override_reason: Optional[str] = Field(None, max_length=300, description="Why (required with override_blackout)")


class JobRunResponse(BaseModel):
    id: int
    job_id: int
    trigger_type: str
    triggered_file: Optional[str] = None
    status: str
    queue_name: Optional[str] = None
    executed_on_server: Optional[str] = None
    executed_as_user: Optional[str] = None
    runtime_params: Optional[str] = None
    queued_at: Optional[datetime] = None
    started_at: Optional[datetime] = None
    finished_at: Optional[datetime] = None
    duration_seconds: Optional[float] = None
    exit_code: Optional[int] = None
    stdout: Optional[str] = None
    stderr: Optional[str] = None
    error_message: Optional[str] = None
    sla_alert_sent: bool = False
    parent_run_id: Optional[int] = None
    retry_attempt: Optional[int] = 0

    class Config:
        from_attributes = True


class JobResponse(JobBase):
    id: int
    version: Optional[int] = None
    created_at: datetime
    updated_at: datetime
    last_run_at: Optional[datetime] = None
    next_run_at: Optional[datetime] = None
    state_revert_at: Optional[datetime] = None   # when a pause ends by itself
    last_status: Optional[str] = None
    latest_run: Optional[JobRunResponse] = None
    customer_name: Optional[str] = None
    customer_code: Optional[str] = None
    customer_alert_email: Optional[str] = None
    effective_alert_email: Optional[str] = None
    alert_email_source: Optional[str] = None
    customer_alert_sms: Optional[str] = None
    effective_alert_sms: Optional[str] = None
    alert_sms_source: Optional[str] = None
    effective_log_retention_days: int = 30
    effective_log_retention_max_runs: int = 200
    log_retention_source: str = "system"
    on_success_job_names: List[str] = []
    on_failure_job_names: List[str] = []
    upstream_job_names: List[str] = []
    effective_queue_name: Optional[str] = None
    effective_server: Optional[str] = None

    class Config:
        from_attributes = True


class RemoteAgentExecuteRequest(BaseModel):
    script_type: str
    script_path: Optional[str] = None
    script_content: Optional[str] = None
    arguments: Optional[List[str]] = None
    working_dir: Optional[str] = None
    env_vars: Optional[Dict[str, str]] = None
    timeout_seconds: int = 3600   # the agent keeps it within 1 second .. 24 hours
    # The primary's own id for this run. The agent refuses to run the same id twice and uses it for cancel.
    run_id: Optional[int] = None


class SystemStatusResponse(BaseModel):
    app_name: str
    # Set when the server started without HTTPS to the network (see app/transport.py); shown as a banner.
    transport_notice: Optional[str] = None
    app_version: str = "2.1.0"
    release_date: str = "2026-12-03"
    version_history: List[Dict[str, Any]] = []
    app_env: str
    database_type: str
    scheduler_running: bool
    # active (this process runs the schedules) / standby (another process does) / stopped
    scheduler_role: Optional[str] = None
    # The time zone schedules, holidays, blackout windows and SLA deadlines are read in.
    scheduler_timezone: Optional[str] = None
    build_commit: Optional[str] = None
    health_status: Optional[str] = None
    health_problems: List[str] = []
    # The control settings in force (approval, Run-As enforcement, sign-in, ...) and, on a production
    # server, the ones that are switched off.
    controls: Dict[str, Any] = {}
    control_warnings: List[str] = []
    active_jobs_count: int
    paused_jobs_count: int = 0
    total_jobs_count: int
    total_runs_count: int
    queued_runs_count: int = 0
    missed_or_recovered_count: int = 0
    customers_count: int = 0
    queues_count: int = 0
    credentials_count: int = 0
    strict_auth_mode: bool = False
    smtp_configured: bool = False
    sms_configured: bool = False
    default_log_retention_days: int = 30
    default_log_retention_max_runs: int = 200
    maintenance_windows_count: int = 0
    active_maintenance_windows: List[str] = []
    ad_auth_enabled: bool = True
    oidc_enabled: bool = False
    encryption_cipher: str = "AES-256-GCM (Envelope DEK + HKDF-SHA512)"
    key_protection: str = "256-bit Master Key"
    platform: str
    python_version: str
    powershell_detected: bool
    batch_supported: bool
    bash_detected: bool = False
    perl_detected: bool = False
