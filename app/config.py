import os
import sys
from pathlib import Path
from dotenv import load_dotenv

# Base paths
APP_DIR = Path(__file__).resolve().parent
PROJECT_DIR = APP_DIR.parent
ENV_FILE = PROJECT_DIR / ".env"

if ENV_FILE.exists():
    load_dotenv(ENV_FILE)
else:
    load_dotenv()


def _resolve_database_url() -> str:
    raw = os.getenv("DATABASE_URL", "").strip()
    if not raw:
        return f"sqlite:///{(PROJECT_DIR / 'scheduler.db').as_posix()}"
    if raw.startswith("sqlite:///") and not raw.startswith("sqlite:///:memory:"):
        rel_part = raw[len("sqlite:///"):]
        p = Path(rel_part)
        if not p.is_absolute():
            return f"sqlite:///{(PROJECT_DIR / p).resolve().as_posix()}"
    return raw


# Publicly-known placeholder values (shipped in older releases, .env.example, docs). Never trusted.
INSECURE_PLACEHOLDERS = {
    "",
    "nexus-orchestrator-hmac-signing-key-change-in-prod",
    "change-this-secret-signing-key-in-production",
    "nexus-remote-agent-secret",
    "change-this-remote-agent-secret",
}
INSECURE_ADMIN_PASSWORDS = {"", "admin123!", "admin", "password", "changeme"}


def normalize_origin(value: str) -> str:
    """
    Canonical form of a browser origin for comparison: lower-case, no trailing slash or path, and no default
    port (:80 for http, :443 for https), matching how browsers send the Origin header. Entries without a
    scheme (e.g. 'server01:8090') are lower-cased and returned as-is (matched against the origin's host:port).
    """
    v = (value or "").strip().strip('"').strip("'").lower()
    if "://" not in v:
        return v.rstrip("/")
    scheme, rest = v.split("://", 1)
    netloc = rest.split("/", 1)[0]
    if (scheme == "https" and netloc.endswith(":443")) or (scheme == "http" and netloc.endswith(":80")):
        netloc = netloc.rsplit(":", 1)[0]
    return f"{scheme}://{netloc}"


def _resolve_auth_secret_key() -> str:
    """
    Returns AUTH_SECRET_KEY from the environment unless it is unset or a publicly-known placeholder,
    in which case a random 512-bit signing key is generated once and persisted to .auth_signing.key
    (so sessions survive restarts, but no two installs share a forgeable key).
    """
    import secrets as _secrets
    raw = os.getenv("AUTH_SECRET_KEY", "").strip()
    if raw not in INSECURE_PLACEHOLDERS and len(raw) >= 16:
        return raw
    key_file = PROJECT_DIR / ".auth_signing.key"
    try:
        if key_file.exists():
            existing = key_file.read_text(encoding="utf-8").strip()
            if len(existing) >= 32:
                return existing
        new_key = _secrets.token_urlsafe(64)
        key_file.write_text(new_key, encoding="utf-8")
        try:
            os.chmod(key_file, 0o600)
        except OSError:
            pass
        return new_key
    except OSError:
        # Read-only filesystem (e.g. some containers): fall back to a per-process random key.
        return _secrets.token_urlsafe(64)


def _resolve_agent_secret() -> str:
    raw = os.getenv("AGENT_SHARED_SECRET", "").strip()
    # Placeholders / short values are treated as "not configured" => agent endpoint stays disabled.
    return raw if raw not in INSECURE_PLACEHOLDERS and len(raw) >= 16 else ""


class Settings:
    # Project & Server
    APP_NAME: str = os.getenv("APP_NAME", "NexusOrchestrator")
    APP_ENV: str = os.getenv("APP_ENV", "development")
    HOST: str = os.getenv("HOST", "0.0.0.0")
    PORT: int = int(os.getenv("PORT", "8080"))
    DEBUG: bool = os.getenv("DEBUG", "false").lower() in ("true", "1", "yes")
    SSL_CERTFILE: str = os.getenv("SSL_CERTFILE", "").strip()
    SSL_KEYFILE: str = os.getenv("SSL_KEYFILE", "").strip()
    # Transport security (see app/transport.py). Without a certificate the server listens on 127.0.0.1 only,
    # unless one of these says otherwise:
    #   TLS_TERMINATED_BY_PROXY  an HTTPS proxy / load balancer in front is the only thing that can reach the port
    #   ALLOW_INSECURE_HTTP      serve plain HTTP to the network anyway (not for production)
    TLS_TERMINATED_BY_PROXY: bool = os.getenv("TLS_TERMINATED_BY_PROXY", "false").lower() in ("true", "1", "yes")
    ALLOW_INSECURE_HTTP: bool = os.getenv("ALLOW_INSECURE_HTTP", "false").lower() in ("true", "1", "yes")

    # Database
    # Recommended for production: postgresql://user:password@host:5432/dbname
    # Supports Google Cloud SQL: postgresql+psycopg2://user:password@/dbname?host=/cloudsql/INSTANCE_CONNECTION_NAME
    DATABASE_URL: str = _resolve_database_url()

    # Directories
    SCRIPTS_DIR: Path = Path(os.getenv("SCRIPTS_DIR", str(PROJECT_DIR / "scripts")))
    TEMP_DIR: Path = Path(os.getenv("TEMP_DIR", str(PROJECT_DIR / "temp")))

    # Execution paths
    POWERSHELL_PATH: str = os.getenv("POWERSHELL_PATH", "")
    PYTHON_PATH: str = os.getenv("PYTHON_PATH", sys.executable)
    BASH_PATH: str = os.getenv("BASH_PATH", "")
    PERL_PATH: str = os.getenv("PERL_PATH", "")
    WINSCP_PATH: str = os.getenv("WINSCP_PATH", "")

    # Security, Credential Encryption & RBAC
    ENCRYPTION_MASTER_KEY: str = os.getenv("ENCRYPTION_MASTER_KEY", "")
    MASTER_KEY_FILE: Path = PROJECT_DIR / ".master.key"
    AUTH_SECRET_KEY: str = _resolve_auth_secret_key()
    # Sign-in is required unless explicitly turned off. When AUTH_REQUIRED is not set at all it defaults to
    # ON for APP_ENV=production (every cloud/server deploy path) and OFF for local development.
    AUTH_REQUIRED: bool = (
        os.getenv("AUTH_REQUIRED", "").strip().lower()
        or ("true" if os.getenv("APP_ENV", "development").strip().lower() == "production" else "false")
    ) in ("true", "1", "yes")
    # If unset or a well-known value, a random initial admin password is generated on first run.
    DEFAULT_ADMIN_PASSWORD: str = os.getenv("DEFAULT_ADMIN_PASSWORD", "")
    # Worker-agent mode (POST /api/agent/execute). Disabled unless explicitly enabled AND a strong
    # (>=16 char, non-placeholder) AGENT_SHARED_SECRET is configured. Outbound calls to remote agents
    # also use this secret.
    AGENT_MODE_ENABLED: bool = os.getenv("AGENT_MODE_ENABLED", "false").lower() in ("true", "1", "yes")
    AGENT_SHARED_SECRET: str = _resolve_agent_secret()
    # Per-agent secrets on the primary: "host1=secretA;host2=secretB". An agent not listed uses AGENT_SHARED_SECRET.
    # Each agent's own AGENT_SHARED_SECRET must equal the value listed for it here.
    AGENT_SECRETS: str = os.getenv("AGENT_SECRETS", "").strip()
    # Agent targets must be https:// with a certificate this server trusts. For an internal CA, point
    # AGENT_CA_BUNDLE at its PEM file. AGENT_ALLOW_INSECURE_HTTP=true permits http:// targets (labs only).
    AGENT_CA_BUNDLE: str = os.getenv("AGENT_CA_BUNDLE", "").strip()
    AGENT_ALLOW_INSECURE_HTTP: bool = os.getenv("AGENT_ALLOW_INSECURE_HTTP", "false").lower() in ("true", "1", "yes")
    # Cross-origin browser access. The bundled UI is served same-origin and needs none of this.
    # Comma-separated exact origins (e.g. https://portal.corp.local:8443) allowed to call the API from
    # another site / reverse-proxy hostname. Empty (default) = no cross-origin access.
    CORS_ALLOWED_ORIGINS: list = [
        normalize_origin(o) for o in os.getenv("CORS_ALLOWED_ORIGINS", "").split(",") if o.strip()
    ]
    # Login brute-force protection
    LOGIN_MAX_FAILURES: int = max(1, int(os.getenv("LOGIN_MAX_FAILURES", "5")))
    LOGIN_LOCKOUT_SECONDS: int = max(1, int(os.getenv("LOGIN_LOCKOUT_SECONDS", "900")))
    # How long a sign-in lasts before the person must sign in again.
    SESSION_LIFETIME_HOURS: int = max(1, int(os.getenv("SESSION_LIFETIME_HOURS", "12")))
    # Shortest password accepted for a local account, when it is created, reset or changed.
    PASSWORD_MIN_LENGTH: int = max(8, int(os.getenv("PASSWORD_MIN_LENGTH", "12")))
    # API keys: lifetime given when none is asked for, the longest lifetime that may be asked for
    # (0 = no limit, which also allows keys that never expire), and whether a key may carry the admin role.
    API_KEY_DEFAULT_DAYS: int = max(1, int(os.getenv("API_KEY_DEFAULT_DAYS", "90")))
    API_KEY_MAX_DAYS: int = max(0, int(os.getenv("API_KEY_MAX_DAYS", "365")))
    API_KEY_ALLOW_ADMIN_ROLE: bool = os.getenv("API_KEY_ALLOW_ADMIN_ROLE", "false").lower() in ("true", "1", "yes")

    # Active Directory (Windows Domain / LDAP) & Entra ID / OIDC Single Sign-On
    AD_AUTH_ENABLED: bool = os.getenv("AD_AUTH_ENABLED", "true").lower() in ("true", "1", "yes")
    AD_DEFAULT_DOMAIN: str = os.getenv("AD_DEFAULT_DOMAIN", "").strip()
    AD_LDAP_URL: str = os.getenv("AD_LDAP_URL", "").strip()
    AD_AUTO_PROVISION_DEFAULT_ROLE: str = os.getenv("AD_AUTO_PROVISION_DEFAULT_ROLE", "").strip().lower()
    OIDC_ENABLED: bool = os.getenv("OIDC_ENABLED", "false").lower() in ("true", "1", "yes")
    OIDC_ISSUER_URL: str = os.getenv("OIDC_ISSUER_URL", "").strip()
    OIDC_CLIENT_ID: str = os.getenv("OIDC_CLIENT_ID", "").strip()
    OIDC_CLIENT_SECRET: str = os.getenv("OIDC_CLIENT_SECRET", "").strip()
    OIDC_REDIRECT_URI: str = os.getenv("OIDC_REDIRECT_URI", "").strip()

    # Scheduler & Execution Log Retention settings
    SCHEDULER_CHECK_INTERVAL_SECONDS: int = int(os.getenv("SCHEDULER_CHECK_INTERVAL_SECONDS", "5"))
    MAX_CONCURRENT_JOBS: int = int(os.getenv("MAX_CONCURRENT_JOBS", "10"))
    # Job isolation (see app/isolation.py). A job script is operator-written code; these keep it away from the
    # server's own account and files.
    #   JOB_DEFAULT_RUN_AS_CREDENTIAL  name of a vault credential (a low-privilege Windows account) used for local
    #                                  jobs that name no Run-As account
    #   JOB_RUN_AS_REQUIRED            refuse to start a local job that would run as the server's own account
    #   JOB_ENV_MODE                   inherit (server environment minus known secrets) or allowlist (a short list
    #                                  of system variables, plus JOB_ENV_ALLOW)
    #   JOB_SCRIPT_ROOTS               ';'-separated folders script files may be run from, in addition to the scripts
    #                                  folder and each Client Folder's script folder. Empty = any path.
    JOB_DEFAULT_RUN_AS_CREDENTIAL: str = os.getenv("JOB_DEFAULT_RUN_AS_CREDENTIAL", "").strip()
    JOB_RUN_AS_REQUIRED: bool = os.getenv("JOB_RUN_AS_REQUIRED", "false").lower() in ("true", "1", "yes")
    JOB_ENV_MODE: str = os.getenv("JOB_ENV_MODE", "inherit").strip().lower()
    JOB_ENV_ALLOW: str = os.getenv("JOB_ENV_ALLOW", "").strip()
    JOB_SCRIPT_ROOTS: str = os.getenv("JOB_SCRIPT_ROOTS", "").strip()
    # Segregation of duties: when true, creating, changing or deleting a job is saved as a change request and takes
    # effect only after a different person with the approve_jobs permission approves it. Set in the environment
    # on purpose, so it cannot be switched off from the console by the people it applies to.
    JOB_CHANGE_APPROVAL_REQUIRED: bool = os.getenv("JOB_CHANGE_APPROVAL_REQUIRED", "false").lower() in ("true", "1", "yes")
    # Only one process may schedule against a database. The scheduler holds a lease row and renews it; any other
    # process stays on standby (web console and API only) and takes over after the lease has gone unrenewed for
    # this many seconds. Turn the lock off only for a throwaway test setup.
    SCHEDULER_SINGLE_INSTANCE_LOCK: bool = os.getenv("SCHEDULER_SINGLE_INSTANCE_LOCK", "true").lower() == "true"
    SCHEDULER_LEASE_TTL_SECONDS: int = max(10, int(os.getenv("SCHEDULER_LEASE_TTL_SECONDS", "60")))
    DEFAULT_JOB_TIMEOUT_SECONDS: int = int(os.getenv("DEFAULT_JOB_TIMEOUT_SECONDS", "3600"))
    # Browser security headers (CSP, nosniff, no framing, referrer policy; HSTS on https).
    # Turn off only if a reverse proxy in front already sets them.
    SECURITY_HEADERS: bool = os.getenv("SECURITY_HEADERS", "true").strip().lower() not in ("0", "false", "no", "off")
    # SQLite only. WAL keeps two side files next to the database (<name>-wal, <name>-shm);
    # back up or copy all three together, or stop the service first. Set SQLITE_WAL=false
    # if the database file is on a network share (WAL needs a local disk).
    SQLITE_WAL: bool = os.getenv("SQLITE_WAL", "true").strip().lower() not in ("0", "false", "no", "off")
    SQLITE_BUSY_TIMEOUT_MS: int = max(0, int(os.getenv("SQLITE_BUSY_TIMEOUT_MS", "5000")))
    # Most characters of stdout (and, separately, stderr) kept per run. Beyond this the
    # start and the end of the output are kept and the middle is dropped. 0 = no limit.
    MAX_JOB_OUTPUT_CHARS: int = max(0, int(os.getenv("MAX_JOB_OUTPUT_CHARS", "2000000")))
    # While a run is still going, live console updates carry only this much of the end of the output.
    LIVE_OUTPUT_TAIL_CHARS: int = max(1000, int(os.getenv("LIVE_OUTPUT_TAIL_CHARS", "200000")))
    MISFIRE_THRESHOLD_SECONDS: int = int(os.getenv("MISFIRE_THRESHOLD_SECONDS", "30"))
    # Default log retention (overridable per Client Folder and per Job; 0 = keep unlimited)
    LOG_RETENTION_DAYS: int = max(0, int(os.getenv("LOG_RETENTION_DAYS", "30")))
    LOG_RETENTION_MAX_RUNS_PER_JOB: int = max(0, int(os.getenv("LOG_RETENTION_MAX_RUNS_PER_JOB", "200")))
    # The run ledger is the permanent "this run happened" record (no output). It is kept much longer than run
    # logs so a full audit period can be evidenced. 0 = keep for ever.
    RUN_LEDGER_RETENTION_DAYS: int = max(0, int(os.getenv("RUN_LEDGER_RETENTION_DAYS", "800")))

    # SMTP / Job Error Email Alerting Settings
    SMTP_ENABLED: bool = os.getenv("SMTP_ENABLED", "true").lower() in ("true", "1", "yes")
    SMTP_HOST: str = os.getenv("SMTP_HOST", "").strip()
    SMTP_PORT: int = int(os.getenv("SMTP_PORT", "25"))
    SMTP_FROM: str = os.getenv("SMTP_FROM", "nexus-alerts@localhost").strip()
    SMTP_USERNAME: str = os.getenv("SMTP_USERNAME", "").strip()
    SMTP_PASSWORD: str = os.getenv("SMTP_PASSWORD", "")
    # Optional: name of a Credential in the Encrypted Vault to use for SMTP auth instead of plaintext .env
    SMTP_CREDENTIAL_NAME: str = os.getenv("SMTP_CREDENTIAL_NAME", "").strip()
    SMTP_USE_TLS: bool = os.getenv("SMTP_USE_TLS", "false").lower() in ("true", "1", "yes")
    SMTP_USE_SSL: bool = os.getenv("SMTP_USE_SSL", "false").lower() in ("true", "1", "yes")
    # The mail server's certificate is checked by default. For an internal certificate authority point
    # SMTP_CA_BUNDLE at its PEM file rather than turning the check off.
    SMTP_VERIFY_CERT: bool = os.getenv("SMTP_VERIFY_CERT", "true").lower() in ("true", "1", "yes")
    SMTP_CA_BUNDLE: str = os.getenv("SMTP_CA_BUNDLE", "").strip()
    # A mail login is sent only over an encrypted connection unless this is set.
    SMTP_ALLOW_PLAINTEXT_AUTH: bool = os.getenv("SMTP_ALLOW_PLAINTEXT_AUTH", "false").lower() in ("true", "1", "yes")
    SMTP_TIMEOUT_SECONDS: int = int(os.getenv("SMTP_TIMEOUT_SECONDS", "15"))
    SMTP_FALLBACK_TO: str = os.getenv("SMTP_FALLBACK_TO", "").strip()
    SMTP_ALERT_ON_EACH_RETRY: bool = os.getenv("SMTP_ALERT_ON_EACH_RETRY", "false").lower() in ("true", "1", "yes")
    DASHBOARD_BASE_URL: str = os.getenv("DASHBOARD_BASE_URL", "").strip()

    # SMS / Text Message Error Alerting Settings (Twilio, REST Webhook, or Carrier Email-to-SMS Gateway)
    SMS_ENABLED: bool = os.getenv("SMS_ENABLED", "true").lower() in ("true", "1", "yes")
    # SMS_PROVIDER: 'twilio', 'webhook', or 'smtp_gateway'
    SMS_PROVIDER: str = os.getenv("SMS_PROVIDER", "twilio").strip().lower()
    SMS_TWILIO_ACCOUNT_SID: str = os.getenv("SMS_TWILIO_ACCOUNT_SID", "").strip()
    SMS_TWILIO_AUTH_TOKEN: str = os.getenv("SMS_TWILIO_AUTH_TOKEN", "")
    SMS_TWILIO_FROM: str = os.getenv("SMS_TWILIO_FROM", "").strip()
    SMS_WEBHOOK_URL: str = os.getenv("SMS_WEBHOOK_URL", "").strip()
    SMS_WEBHOOK_TOKEN: str = os.getenv("SMS_WEBHOOK_TOKEN", "")
    SMS_WEBHOOK_VERIFY_CERT: bool = os.getenv("SMS_WEBHOOK_VERIFY_CERT", "true").lower() in ("true", "1", "yes")
    SMS_WEBHOOK_CA_BUNDLE: str = os.getenv("SMS_WEBHOOK_CA_BUNDLE", "").strip()
    SMS_GATEWAY_DOMAIN: str = os.getenv("SMS_GATEWAY_DOMAIN", "").strip()
    # Optional: name of a Credential in the Encrypted Vault storing SMS API credentials (default 'SMS_GATEWAY')
    SMS_CREDENTIAL_NAME: str = os.getenv("SMS_CREDENTIAL_NAME", "").strip()
    SMS_FALLBACK_TO: str = os.getenv("SMS_FALLBACK_TO", "").strip()
    SMS_TIMEOUT_SECONDS: int = int(os.getenv("SMS_TIMEOUT_SECONDS", "15"))

    # License enforcement. OFF by default so upgrading never stops existing installs. When true: with no valid key,
    # or after expiry + grace period (see app/license.py), NEW automatic runs stop starting (manual runs, sign-in,
    # logs and applying a key keep working; running jobs are never killed). Status banners show either way.
    LICENSE_ENFORCEMENT: bool = os.getenv("LICENSE_ENFORCEMENT", "false").lower() in ("true", "1", "yes")

    # In-app help assistant (Claude). Off until ANTHROPIC_API_KEY is set. See app/assistant.py.
    ASSISTANT_ENABLED: bool = os.getenv("ASSISTANT_ENABLED", "true").lower() in ("true", "1", "yes")
    ANTHROPIC_API_KEY: str = os.getenv("ANTHROPIC_API_KEY", "").strip()
    ASSISTANT_MODEL: str = os.getenv("ASSISTANT_MODEL", "claude-opus-5-5").strip()
    # Small/cheap model that decides whether a question is on-topic BEFORE the answering model sees it.
    ASSISTANT_GATE_MODEL: str = os.getenv("ASSISTANT_GATE_MODEL", "claude-haiku-5-5").strip()
    ASSISTANT_MAX_MESSAGE_CHARS: int = max(100, int(os.getenv("ASSISTANT_MAX_MESSAGE_CHARS", "6000")))
    ASSISTANT_MAX_TURNS: int = max(2, int(os.getenv("ASSISTANT_MAX_TURNS", "12")))
    ASSISTANT_RATE_PER_MINUTE: int = max(1, int(os.getenv("ASSISTANT_RATE_PER_MINUTE", "6")))
    ASSISTANT_DAILY_LIMIT_PER_USER: int = max(1, int(os.getenv("ASSISTANT_DAILY_LIMIT_PER_USER", "100")))

    # "Ask about this failed run" sends the run's output (secrets and obvious PII masked) to the Claude API.
    # OFF by default: logs can contain customer data, so enable only after your data-handling review.
    ASSISTANT_SEND_RUN_LOGS: bool = os.getenv("ASSISTANT_SEND_RUN_LOGS", "false").lower() in ("true", "1", "yes")
    ASSISTANT_RUN_LOG_CHARS: int = max(500, int(os.getenv("ASSISTANT_RUN_LOG_CHARS", "6000")))

    @property
    def assistant_configured(self) -> bool:
        return bool(self.ASSISTANT_ENABLED and self.ANTHROPIC_API_KEY)

    @property
    def agent_endpoint_enabled(self) -> bool:
        return bool(self.AGENT_MODE_ENABLED and self.AGENT_SHARED_SECRET)

    @property
    def is_smtp_configured(self) -> bool:
        return bool(self.SMTP_ENABLED and self.SMTP_HOST)

    @property
    def is_postgres(self) -> bool:
        return self.DATABASE_URL.startswith("postgresql") or self.DATABASE_URL.startswith("postgres")


settings = Settings()
settings.SCRIPTS_DIR.mkdir(parents=True, exist_ok=True)
settings.TEMP_DIR.mkdir(parents=True, exist_ok=True)
