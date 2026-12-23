import os
import sys
from pathlib import Path
from typing import List, Optional
from dotenv import load_dotenv

# Base paths
APP_DIR = Path(__file__).resolve().parent
PROJECT_DIR = APP_DIR.parent
ENV_FILE = PROJECT_DIR / ".env"

if ENV_FILE.exists():
    load_dotenv(ENV_FILE)
else:
    load_dotenv()


_TRUE_WORDS = ("true", "1", "yes", "on")
_FALSE_WORDS = ("false", "0", "no", "off")


def env_bool(name: str, default: bool) -> bool:
    """
    One way to read an on/off setting: true/1/yes/on or false/0/no/off, any case, spaces ignored. Unset or empty
    gives the default. Anything else stops the start with a clear message, because a mistyped security switch
    that silently reads as "off" is worse than a server that says what is wrong.
    """
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    word = raw.strip().strip('"').strip("'").lower()
    if word in _TRUE_WORDS:
        return True
    if word in _FALSE_WORDS:
        return False
    raise ValueError(f"Setting {name}={raw!r} is not a yes/no value. Use true or false.")


def env_int(name: str, default: int, minimum: int | None = None, maximum: int | None = None) -> int:
    """A whole-number setting, with a clear message (not a bare traceback) when the value is not a number."""
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        value = default
    else:
        try:
            value = int(raw.strip())
        except ValueError:
            raise ValueError(f"Setting {name}={raw!r} is not a whole number.") from None
    if minimum is not None:
        value = max(minimum, value)
    if maximum is not None:
        value = min(maximum, value)
    return value


IS_PRODUCTION = os.getenv("APP_ENV", "development").strip().lower() == "production"


def _resolve_database_url() -> str:
    raw = os.getenv("DATABASE_URL", "").strip()
    if not raw:
        return f"sqlite:///{(PROJECT_DIR / 'scheduler.db').as_posix()}"
    if raw.startswith("sqlite:///") and not raw.startswith("sqlite:///:memory:"):
        rel_part = raw[len("sqlite:///"):]
        p = Path(rel_part)
        if not p.is_absolute():
            return f"sqlite:///{(PROJECT_DIR / p).resolve().as_posix()}"
    # A PostgreSQL URL without a driver ("postgresql://", or Heroku-style "postgres://") means psycopg 2 to SQLAlchemy
    # 2.0 but psycopg 3 from SQLAlchemy 2.1, and only psycopg 2 is installed. Name the driver this server ships.
    for bare in ("postgresql://", "postgres://"):
        if raw.startswith(bare):
            return "postgresql+psycopg2://" + raw[len(bare):]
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


def state_dir() -> Path:
    """
    The folder the server may always write to. Once the install folder is locked down (the service account
    can read it but not change it) or the container image is read-only, files the server creates for itself
    cannot go beside run.py any more; they go here. NEXUS_STATE_DIR overrides; the default is data/.
    """
    raw = os.getenv("NEXUS_STATE_DIR", "").strip()
    if raw:
        chosen = Path(raw)
        return chosen if chosen.is_absolute() else PROJECT_DIR / chosen
    return PROJECT_DIR / "data"


def state_file_candidates(name: str) -> List[Path]:
    """Where a file the server creates for itself may be: the install folder (older installs), then state_dir()."""
    return [PROJECT_DIR / name, state_dir() / name]


def find_state_file(name: str) -> Optional[Path]:
    for candidate in state_file_candidates(name):
        try:
            if candidate.is_file():
                return candidate
        except OSError:
            continue
    return None


def _resolve_auth_secret_key() -> str:
    """
    Returns AUTH_SECRET_KEY from the environment unless it is unset or a publicly-known placeholder,
    in which case a random 512-bit signing key is generated once and persisted to .auth_signing.key
    (so sessions survive restarts, but no two installs share a forgeable key).

    The file is written in one step, readable by its owner only, and DPAPI-wrapped on Windows (it used to be
    plain text with whatever permissions the folder gave it: whoever could read it could sign an administrator
    session). A file left in plain text by an older release is still read; the server re-writes it protected
    at its next start (see protect_auth_signing_key).
    """
    import secrets as _secrets
    raw = os.getenv("AUTH_SECRET_KEY", "").strip()
    if raw not in INSECURE_PLACEHOLDERS and len(raw) >= 16:
        return raw
    key_file = find_state_file(".auth_signing.key") or PROJECT_DIR / ".auth_signing.key"
    try:
        from app import secret_files
        existing = secret_files.read_protected_text(key_file)
        if existing and len(existing) >= 32:
            return existing
        new_key = _secrets.token_urlsafe(64)
        try:
            secret_files.write_protected_text(key_file, new_key)
        except OSError:
            # The install folder is read-only for this account (locked down, or a read-only image).
            key_file = state_dir() / ".auth_signing.key"
            key_file.parent.mkdir(parents=True, exist_ok=True)
            secret_files.write_protected_text(key_file, new_key)
        return new_key
    except Exception as exc:
        # The key file cannot be read or written (a read-only filesystem in some containers). A key that
        # lives only in this process still works, but every restart ends every session and a second
        # instance cannot verify this one's sessions: say so where the operator will see it.
        print(
            f"WARNING: the session signing key could not be loaded from or saved to {key_file} ({exc}). "
            "A temporary key is used for this process only. Set AUTH_SECRET_KEY (at least 16 characters) "
            "from a secret store.",
            file=sys.stderr, flush=True,
        )
        return _secrets.token_urlsafe(64)


def protect_auth_signing_key() -> Optional[str]:
    """
    For the server process at start: re-writes a .auth_signing.key that an older release left in plain text
    in the protected form. Returns a line for the log, or None when there was nothing to do.
    """
    if os.getenv("AUTH_SECRET_KEY", "").strip() not in INSECURE_PLACEHOLDERS:
        return None
    key_file = find_state_file(".auth_signing.key")
    if key_file is None:
        return None
    try:
        from app import secret_files
        stored = key_file.read_text(encoding="utf-8").strip()
        if not stored or secret_files.is_dpapi_token(stored):
            if stored:
                secret_files.restrict_to_owner(key_file)
            return None
        secret_files.write_protected_text(key_file, stored)
        return "The session signing key file was re-written in protected form (owner-only, DPAPI on Windows)."
    except Exception as exc:
        return f"The session signing key file could not be re-written in protected form: {exc}"


def _resolve_agent_secret() -> str:
    raw = os.getenv("AGENT_SHARED_SECRET", "").strip()
    # Placeholders / short values are treated as "not configured" => agent endpoint stays disabled.
    return raw if raw not in INSECURE_PLACEHOLDERS and len(raw) >= 16 else ""


def _job_run_as_required() -> bool:
    """
    JOB_RUN_AS_REQUIRED, with one platform rule: on Cloud Run (K_SERVICE is set) the container has a single
    identity, so a local job can read the vault master key, the database URL and the service account's token. Turning
    the refusal off there therefore takes a SECOND, separate acknowledgment (LOCAL_JOBS_NO_ISOLATION_ACK=true); with
    JOB_RUN_AS_REQUIRED=false alone the refusal stays on. The supported path is a worker with its own identity: a
    remote_agent / remote_ssh / remote_winrm target (see gcp/README.md).
    """
    wanted = env_bool("JOB_RUN_AS_REQUIRED", IS_PRODUCTION)
    if wanted:
        return True
    if os.getenv("K_SERVICE", "").strip() and not env_bool("LOCAL_JOBS_NO_ISOLATION_ACK", False):
        return True
    return False


class Settings:
    # Project & Server
    APP_NAME: str = os.getenv("APP_NAME", "NexusOrchestrator")
    APP_ENV: str = os.getenv("APP_ENV", "development")
    HOST: str = os.getenv("HOST", "0.0.0.0")
    PORT: int = int(os.getenv("PORT", "8080"))
    DEBUG: bool = env_bool("DEBUG", False)
    SSL_CERTFILE: str = os.getenv("SSL_CERTFILE", "").strip()
    SSL_KEYFILE: str = os.getenv("SSL_KEYFILE", "").strip()
    # Transport security (see app/transport.py). Without a certificate the server listens on 127.0.0.1 only,
    # unless one of these says otherwise:
    #   TLS_TERMINATED_BY_PROXY  an HTTPS proxy / load balancer in front is the only thing that can reach the port
    #   ALLOW_INSECURE_HTTP      serve plain HTTP to the network anyway (not for production)
    TLS_TERMINATED_BY_PROXY: bool = env_bool("TLS_TERMINATED_BY_PROXY", False)
    ALLOW_INSECURE_HTTP: bool = env_bool("ALLOW_INSECURE_HTTP", False)
    # Addresses (or CIDR ranges, comma-separated; "*" = any) of the reverse proxies / load balancers in front
    # of this server. Only these are believed when they say who the real client is (X-Forwarded-For) and that
    # the client used HTTPS (X-Forwarded-Proto). Needed for a true client address in the audit trail and the
    # sign-in lockout whenever TLS_TERMINATED_BY_PROXY is on. A proxy on this machine (127.0.0.1) is always trusted.
    TRUSTED_PROXY_IPS: str = os.getenv("TRUSTED_PROXY_IPS", os.getenv("FORWARDED_ALLOW_IPS", "")).strip()
    # With TRUSTED_PROXY_IPS=*, the client is the Nth hop from the END of X-Forwarded-For (1 = the last, the default). Cloud Run behind IAP: 2.
    TRUSTED_PROXY_HOPS: int = max(1, int(os.getenv("TRUSTED_PROXY_HOPS", "1") or 1))
    # Host names this console is reached by (comma-separated), e.g. nexus.corp.local. A request for any other
    # Host is refused, which stops a web page from reaching the console through a DNS name that points here.
    # Empty = accept any Host when sign-in is required; with sign-in off only loopback names are accepted.
    ALLOWED_HOSTS: str = os.getenv("ALLOWED_HOSTS", "").strip()
    # /docs, /redoc and /openapi.json (the API explorer). Off in production.
    API_DOCS_ENABLED: bool = env_bool("API_DOCS_ENABLED", not IS_PRODUCTION)
    # On shutdown, how long running jobs get to record their result before the process ends. Keep it below
    # the platform's own limit (Cloud Run kills the container about 10 seconds after asking it to stop).
    SHUTDOWN_GRACE_SECONDS: int = env_int("SHUTDOWN_GRACE_SECONDS", 8, 1, 600)
    # The time zone schedules, holidays, blackout windows and SLA deadlines are read in (an IANA name such as
    # America/Chicago). Empty = the host's own zone, which on Cloud Run and most containers is UTC.
    SCHEDULER_TIMEZONE: str = os.getenv("SCHEDULER_TIMEZONE", "").strip()
    # Database connection limits (PostgreSQL). A hung connection must fail, not block the scheduler for ever.
    DB_CONNECT_TIMEOUT_SECONDS: int = env_int("DB_CONNECT_TIMEOUT_SECONDS", 10, 1, 300)
    DB_STATEMENT_TIMEOUT_SECONDS: int = env_int("DB_STATEMENT_TIMEOUT_SECONDS", 120, 0, 86400)
    DB_POOL_TIMEOUT_SECONDS: int = env_int("DB_POOL_TIMEOUT_SECONDS", 30, 1, 600)
    # At start, keep trying to reach the database for this long before giving up (a database that is still
    # coming back after patching should not leave the scheduler down for good).
    DB_STARTUP_RETRY_SECONDS: int = env_int("DB_STARTUP_RETRY_SECONDS", 300, 0, 3600)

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
    # Earlier master keys still accepted for reading (';'-separated), while `python -m app.vault_admin rotate-key`
    # moves every stored secret to the current key. Remove once the rotation has finished.
    ENCRYPTION_MASTER_KEY_PREVIOUS: str = os.getenv("ENCRYPTION_MASTER_KEY_PREVIOUS", "")
    # How the on-disk master key is wrapped on Windows: "machine" (any account on this server can unwrap it;
    # the folder permissions are then the only protection) or "user" (only the service account can).
    MASTER_KEY_DPAPI_SCOPE: str = (os.getenv("MASTER_KEY_DPAPI_SCOPE", "machine").strip().lower() or "machine")
    AUTH_SECRET_KEY: str = _resolve_auth_secret_key()
    # When the signing key is changed, the old one(s) can be listed here (';'-separated) for as long as a
    # session lasts, so people are not all signed out at the moment of the change. Remove afterwards.
    AUTH_SECRET_KEY_PREVIOUS: str = os.getenv("AUTH_SECRET_KEY_PREVIOUS", "").strip()
    # Sign-in is required unless AUTH_REQUIRED=false is set explicitly. With sign-in off every caller is an
    # administrator, so the server then refuses to listen on anything but this machine (see app/transport.py).
    AUTH_REQUIRED: bool = env_bool("AUTH_REQUIRED", True)
    # If unset or a well-known value, a random initial admin password is generated on first run.
    DEFAULT_ADMIN_PASSWORD: str = os.getenv("DEFAULT_ADMIN_PASSWORD", "")
    # A first administrator password supplied this way sits in a secret store or an environment file that
    # other people and processes can read, so on a production server the administrator must replace it at
    # first sign-in (a generated password must always be replaced). Set false only for automated set-ups
    # that sign in with the supplied password themselves.
    DEFAULT_ADMIN_FORCE_CHANGE: bool = env_bool("DEFAULT_ADMIN_FORCE_CHANGE", IS_PRODUCTION)
    # Worker-agent mode (POST /api/agent/execute). Disabled unless explicitly enabled AND a strong
    # (>=16 char, non-placeholder) AGENT_SHARED_SECRET is configured. Outbound calls to remote agents
    # also use this secret.
    AGENT_MODE_ENABLED: bool = env_bool("AGENT_MODE_ENABLED", False)
    AGENT_SHARED_SECRET: str = _resolve_agent_secret()
    # Per-agent secrets on the primary: "host1=secretA;host2=secretB". An agent not listed uses AGENT_SHARED_SECRET.
    # Each agent's own AGENT_SHARED_SECRET must equal the value listed for it here.
    AGENT_SECRETS: str = os.getenv("AGENT_SECRETS", "").strip()
    # Agent targets must be https:// with a certificate this server trusts. For an internal CA, point
    # AGENT_CA_BUNDLE at its PEM file. AGENT_ALLOW_INSECURE_HTTP=true permits http:// targets (labs only).
    AGENT_CA_BUNDLE: str = os.getenv("AGENT_CA_BUNDLE", "").strip()
    AGENT_ALLOW_INSECURE_HTTP: bool = env_bool("AGENT_ALLOW_INSECURE_HTTP", False)
    # The only agent hosts that may be sent over plain http:// (comma-separated). Replaces the all-or-nothing
    # switch above: each such call is logged and audited, and the start-up notice says the list is in use.
    AGENT_INSECURE_HTTP_HOSTS: str = os.getenv("AGENT_INSECURE_HTTP_HOSTS", "").strip()
    # On the primary: the hosts a job may be dispatched to (comma-separated). Hosts listed in AGENT_SECRETS are
    # always allowed. A job naming any other host is refused, so decrypted credentials cannot be posted to an
    # address a job author made up. AGENT_ALLOW_UNLISTED_HOSTS=true restores "any host, shared secret".
    AGENT_ALLOWED_HOSTS: str = os.getenv("AGENT_ALLOWED_HOSTS", "").strip()
    AGENT_ALLOW_UNLISTED_HOSTS: bool = env_bool("AGENT_ALLOW_UNLISTED_HOSTS", False)
    # On the primary: may one fleet-wide AGENT_SHARED_SECRET stand in for an agent that has no entry of its own in
    # AGENT_SECRETS? Off by default in production (every agent then needs its own secret, so one agent's .env
    # cannot call the others); on elsewhere so existing set-ups keep working. Set true to accept the risk.
    AGENT_ALLOW_SHARED_SECRET: bool = env_bool("AGENT_ALLOW_SHARED_SECRET", not IS_PRODUCTION)
    # On an agent: the names the primary may address this agent by (comma-separated), in addition to the
    # machine's own host name and addresses. A request signed for any other name is refused, so a request
    # captured on its way to one agent cannot be replayed to another that shares the secret.
    AGENT_HOSTNAMES: str = os.getenv("AGENT_HOSTNAMES", "").strip()
    # On an agent: accept the older forms of request (the secret itself in the X-Agent-Secret header, or a
    # signature that does not name the target). Only while a primary that has not been upgraded still calls it.
    AGENT_ALLOW_LEGACY_HEADER: bool = env_bool("AGENT_ALLOW_LEGACY_HEADER", False)
    # How far apart the two servers' clocks may be, and how long a signed request stays acceptable.
    AGENT_SIGNATURE_WINDOW_SECONDS: int = env_int("AGENT_SIGNATURE_WINDOW_SECONDS", 90, 15, 900)
    # Cross-origin browser access. The bundled UI is served same-origin and needs none of this.
    # Comma-separated exact origins (e.g. https://portal.corp.local:8443) allowed to call the API from
    # another site / reverse-proxy hostname. Empty (default) = no cross-origin access.
    CORS_ALLOWED_ORIGINS: list = [
        normalize_origin(o) for o in os.getenv("CORS_ALLOWED_ORIGINS", "").split(",") if o.strip()
    ]
    # Login brute-force protection
    LOGIN_MAX_FAILURES: int = max(1, int(os.getenv("LOGIN_MAX_FAILURES", "5")))
    LOGIN_LOCKOUT_SECONDS: int = max(1, int(os.getenv("LOGIN_LOCKOUT_SECONDS", "900")))
    # A job whose Run-As account cannot be applied on this host (not Windows, or a simulated credential in
    # production) is refused; this lets it run as the server's own account instead, recorded as such.
    JOB_RUN_AS_ALLOW_FALLBACK: bool = env_bool("JOB_RUN_AS_ALLOW_FALLBACK", False)
    # Alert (like a failure) when a scheduled run was missed and not caught up.
    ALERT_ON_MISSED_RUNS: bool = env_bool("ALERT_ON_MISSED_RUNS", True)
    # How long a sign-in lasts before the person must sign in again.
    SESSION_LIFETIME_HOURS: int = max(1, int(os.getenv("SESSION_LIFETIME_HOURS", "12")))
    # Shortest password accepted for a local account, when it is created, reset or changed.
    PASSWORD_MIN_LENGTH: int = max(8, int(os.getenv("PASSWORD_MIN_LENGTH", "12")))
    # API keys: lifetime given when none is asked for, the longest lifetime that may be asked for
    # (0 = no limit, which also allows keys that never expire), and whether a key may carry the admin role.
    API_KEY_DEFAULT_DAYS: int = max(1, int(os.getenv("API_KEY_DEFAULT_DAYS", "90")))
    API_KEY_MAX_DAYS: int = max(0, int(os.getenv("API_KEY_MAX_DAYS", "365")))
    API_KEY_ALLOW_ADMIN_ROLE: bool = env_bool("API_KEY_ALLOW_ADMIN_ROLE", False)
    # A session left unused for this many minutes ends (0 = no idle limit). The console's own background
    # refresh does not count as use.
    # A session of a directory (Active Directory / OIDC) account ends after this many minutes whatever its activity,
    # so the person signs in again and the directory is asked again (disabled or removed from the mapped group =
    # no access). 0 = no limit. Local accounts are not affected.
    DIRECTORY_SESSION_MAX_MINUTES: int = env_int("DIRECTORY_SESSION_MAX_MINUTES", 60 if IS_PRODUCTION else 0, 0, 1440)
    SESSION_IDLE_TIMEOUT_MINUTES: int = env_int("SESSION_IDLE_TIMEOUT_MINUTES", 30, 0, 1440)
    # Failed sign-ins for one account from ANY address before the account itself is locked for
    # LOGIN_LOCKOUT_SECONDS (0 = no per-account lock; the per-address limits still apply).
    LOGIN_ACCOUNT_MAX_FAILURES: int = env_int("LOGIN_ACCOUNT_MAX_FAILURES", 20, 0, 100000)
    # Local passwords: how many earlier passwords may not be chosen again, and the age (days) after which a
    # password must be changed at the next sign-in (0 = never).
    PASSWORD_HISTORY_COUNT: int = env_int("PASSWORD_HISTORY_COUNT", 5, 0, 50)
    PASSWORD_MAX_AGE_DAYS: int = env_int("PASSWORD_MAX_AGE_DAYS", 0, 0, 3650)
    # LOCAL_SIGN_IN=break_glass: once directory sign-in (AD or OIDC) is on, only the accounts named in
    # BREAK_GLASS_ACCOUNTS may still sign in with a local password, and each such sign-in is audited and alerted.
    LOCAL_SIGN_IN: str = (os.getenv("LOCAL_SIGN_IN", "all").strip().lower() or "all")
    BREAK_GLASS_ACCOUNTS: str = os.getenv("BREAK_GLASS_ACCOUNTS", "admin").strip()
    # An account that has not signed in for this many days is disabled at its next attempt (0 = never).
    DORMANT_ACCOUNT_DAYS: int = env_int("DORMANT_ACCOUNT_DAYS", 0, 0, 3650)

    # Active Directory (Windows Domain / LDAP) & Entra ID / OIDC Single Sign-On
    # Off unless switched on: with it on, the sign-in page tests passwords against Windows accounts.
    AD_AUTH_ENABLED: bool = env_bool("AD_AUTH_ENABLED", False)
    AD_DEFAULT_DOMAIN: str = os.getenv("AD_DEFAULT_DOMAIN", "").strip()
    # The domains whose accounts may sign in (comma-separated NetBIOS or DNS names). Empty = the domain this
    # server is joined to, plus AD_DEFAULT_DOMAIN. The server's own local accounts are never accepted.
    AD_ALLOWED_DOMAINS: str = os.getenv("AD_ALLOWED_DOMAINS", "").strip()
    AD_LDAP_URL: str = os.getenv("AD_LDAP_URL", "").strip()
    # LDAP sign-in needs ldaps:// (or AD_LDAP_ALLOW_INSECURE=true) and checks the directory server's
    # certificate against the system store or AD_LDAP_CA_BUNDLE. AD_LDAP_BASE_DN is where accounts are
    # searched for (default: derived from the domain, corp.local -> DC=corp,DC=local).
    AD_LDAP_ALLOW_INSECURE: bool = env_bool("AD_LDAP_ALLOW_INSECURE", False)
    AD_LDAP_CA_BUNDLE: str = os.getenv("AD_LDAP_CA_BUNDLE", "").strip()
    AD_LDAP_BASE_DN: str = os.getenv("AD_LDAP_BASE_DN", "").strip()
    # Live re-check of a signed-in Active Directory account (needs AD_LDAP_URL and a read-only service account):
    # every DIRECTORY_RECHECK_MINUTES the directory is asked whether the account still exists, is enabled and
    # still maps to a role, without its password. Gone / disabled / unmapped ends the session (reason
    # directory_recheck). An unreachable directory does NOT end it (fail open, audited as AD_RECHECK_UNREACHABLE);
    # DIRECTORY_SESSION_MAX_MINUTES still bounds the session. 0 = off (the default outside production).
    AD_LDAP_BIND_USER: str = os.getenv("AD_LDAP_BIND_USER", "").strip()
    AD_LDAP_BIND_PASSWORD: str = os.getenv("AD_LDAP_BIND_PASSWORD", "")
    DIRECTORY_RECHECK_MINUTES: int = env_int("DIRECTORY_RECHECK_MINUTES", 15 if IS_PRODUCTION else 0, 0, 1440)
    # A role given to any directory account that authenticates but matches no mapping. Only "viewer" is
    # accepted, and only together with AD_AUTO_PROVISION_FOLDER_IDS (the Client Folders it may see).
    AD_AUTO_PROVISION_DEFAULT_ROLE: str = os.getenv("AD_AUTO_PROVISION_DEFAULT_ROLE", "").strip().lower()
    AD_AUTO_PROVISION_FOLDER_IDS: str = os.getenv("AD_AUTO_PROVISION_FOLDER_IDS", "").strip()
    OIDC_ENABLED: bool = env_bool("OIDC_ENABLED", False)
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
    # Production profile: with APP_ENV=production these controls are ON unless the setting says otherwise in
    # so many words (JOB_RUN_AS_REQUIRED=false, JOB_ENV_MODE=inherit, JOB_CHANGE_APPROVAL_REQUIRED=false). The
    # values in force are logged and written to the audit trail at every start.
    JOB_RUN_AS_REQUIRED: bool = _job_run_as_required()
    # True when this is Cloud Run and the operator has acknowledged, in so many words, that local jobs run with the
    # server's own identity there. Shown in the isolation report as a critical finding.
    LOCAL_JOBS_NO_ISOLATION_ACK: bool = env_bool("LOCAL_JOBS_NO_ISOLATION_ACK", False)
    JOB_ENV_MODE: str = (os.getenv("JOB_ENV_MODE", "").strip().lower() or ("allowlist" if IS_PRODUCTION else "inherit"))
    JOB_ENV_ALLOW: str = os.getenv("JOB_ENV_ALLOW", "").strip()
    JOB_SCRIPT_ROOTS: str = os.getenv("JOB_SCRIPT_ROOTS", "").strip()
    # With JOB_SCRIPT_ROOTS set, false also refuses jobs whose code is typed into the job (inline), so that
    # only files in the approved folders can run. Inline code is still versioned and approved like the rest
    # of the job, which is why this is a separate choice.
    JOB_ALLOW_INLINE_SCRIPTS: bool = env_bool("JOB_ALLOW_INLINE_SCRIPTS", True)
    # ';'-separated folders the SERVER itself may read, watch, move files in or delete from on a job's behalf
    # (working directory, watch folder, archive folder). Empty = anywhere except the install folder, its
    # parents, and the server's own key, database, log and program folders, which are always refused.
    JOB_PATH_ROOTS: str = os.getenv("JOB_PATH_ROOTS", "").strip()
    # A vault secret templated as {{CRED:name:secret}} into a job's arguments or script path ends up on a
    # command line, where process listings and audit tools record it. Refused unless this is true; scripts
    # read the secret from the NEXUS_CRED_<NAME>_SECRET environment variable instead.
    JOB_ALLOW_SECRETS_IN_ARGUMENTS: bool = env_bool("JOB_ALLOW_SECRETS_IN_ARGUMENTS", False)
    # Limits for one job's whole process tree (0 = no limit). Windows: a Job Object; Linux: resource limits.
    JOB_MAX_MEMORY_MB: int = env_int("JOB_MAX_MEMORY_MB", 0, 0)
    JOB_MAX_PROCESSES: int = env_int("JOB_MAX_PROCESSES", 0, 0)
    # Job processes start below normal priority (Windows BELOW_NORMAL class, POSIX nice +5) so a heavy job cannot
    # starve the scheduler and the web server of CPU.
    JOB_LOWER_PRIORITY: bool = env_bool("JOB_LOWER_PRIORITY", True)
    # A script FILE is hashed when the run starts. With change approval on, the run is refused unless the hash
    # equals the one recorded when the current job version was approved; with approval off the version's first
    # run records it and later runs must match. Default on in production.
    JOB_SCRIPT_FILE_PIN: bool = env_bool("JOB_SCRIPT_FILE_PIN", IS_PRODUCTION)
    # Upgrade escape hatch. A job that has no recorded file hash at all (it was last approved before pinning
    # existed) is refused while change approval is on, until it is approved again. With this on, such a job's
    # next run records the file as it is NOW as its approved hash (audited as SCRIPT_PIN_ADOPTED) and later runs
    # must match. It applies only to jobs with no pin row, never to a job whose pin exists but does not match.
    # Turn it on for the upgrade, let the jobs run once, then turn it off. Default off.
    JOB_SCRIPT_PIN_ADOPT_UNPINNED: bool = env_bool("JOB_SCRIPT_PIN_ADOPT_UNPINNED", False)
    # SSH jobs. Host keys: "yes" refuses a server whose key is not already in the known-hosts file (add it
    # with ssh-keyscan after checking the fingerprint); "accept-new" trusts a server the first time it is seen.
    # Production defaults to yes. SSH_KNOWN_HOSTS_FILE names a managed file; empty = the service account's own.
    SSH_HOST_KEY_POLICY: str = (os.getenv("SSH_HOST_KEY_POLICY", "").strip().lower() or ("yes" if IS_PRODUCTION else "accept-new"))
    SSH_KNOWN_HOSTS_FILE: str = os.getenv("SSH_KNOWN_HOSTS_FILE", "").strip()
    # File triggers: a file counts as complete once its size and time have not changed for this long, and at
    # most this many new files are checked per folder per pass (the rest wait for the next pass).
    FILE_WATCH_SETTLE_SECONDS: int = env_int("FILE_WATCH_SETTLE_SECONDS", 10, 0, 86400)
    FILE_WATCH_BATCH_SIZE: int = env_int("FILE_WATCH_BATCH_SIZE", 200, 1, 100000)
    # Job failure alerts: include the end of the job's output in the e-mail (it can hold customer data), and
    # which e-mail domains alerts may be sent to (comma-separated; empty = any).
    ALERT_INCLUDE_OUTPUT: bool = env_bool("ALERT_INCLUDE_OUTPUT", not IS_PRODUCTION)
    # Also send the job's alert when a scheduled run was deliberately not started (a blackout window that
    # skips, a paused Client Folder, a lapsed license). Every such run is in the run ledger either way, and a
    # job with a daily deadline still raises its deadline alert; this adds one alert per skipped run.
    ALERT_ON_SKIPPED_RUNS: bool = env_bool("ALERT_ON_SKIPPED_RUNS", False)
    ALERT_ALLOWED_DOMAINS: str = os.getenv("ALERT_ALLOWED_DOMAINS", "").strip()
    # Segregation of duties: when true, creating, changing or deleting a job is saved as a change request and takes
    # effect only after a different person with the approve_jobs permission approves it. Set in the environment
    # on purpose, so it cannot be switched off from the console by the people it applies to.
    JOB_CHANGE_APPROVAL_REQUIRED: bool = env_bool("JOB_CHANGE_APPROVAL_REQUIRED", IS_PRODUCTION)
    # May the admin role approve job changes? Off in production: an administrator who can create users and API keys
    # could approve their own change through a second account, so approval belongs to the job_approver role (create
    # at least one such user). Elsewhere it stays on so a single-administrator test install can still work.
    ADMIN_CAN_APPROVE_JOBS: bool = env_bool("ADMIN_CAN_APPROVE_JOBS", not IS_PRODUCTION)
    # A change request not decided within this many days can no longer be approved (0 = no limit).
    JOB_CHANGE_REQUEST_MAX_AGE_DAYS: int = env_int("JOB_CHANGE_REQUEST_MAX_AGE_DAYS", 30, 0, 3650)
    # An approver whose account or API key the requester created, re-enabled or reset within this many days
    # (or at any time after the request was made) may not approve that requester's change (0 = not checked).
    JOB_CHANGE_APPROVER_COOLING_DAYS: int = env_int("JOB_CHANGE_APPROVER_COOLING_DAYS", 7, 0, 3650)
    # The text of scripts, arguments and variables in a rejected, withdrawn or superseded change request is
    # reduced to hashes after this many days (0 = kept).
    JOB_CHANGE_REJECTED_TEXT_DAYS: int = env_int("JOB_CHANGE_REJECTED_TEXT_DAYS", 30, 0, 3650)
    # The clear text of scripts, arguments and variables in decided change requests and in job versions that
    # are no longer the current one is reduced to hashes and lengths after this many days (0 = kept for ever).
    # The hash of each version and its who/when/why stay. The current version of a job is never reduced.
    JOB_VERSION_TEXT_RETENTION_DAYS: int = env_int("JOB_VERSION_TEXT_RETENTION_DAYS", 365, 0, 36500)
    # Encrypts run output (stdout/stderr) and prompt values (runtime_params) in job_runs with the vault key
    # (app/output_crypto.py). Off by default. Rows written before and after a change of this setting both stay
    # readable. While on, the database cannot search that text, and live output is rewritten whole, not appended.
    RUN_OUTPUT_ENCRYPTION: bool = env_bool("RUN_OUTPUT_ENCRYPTION", False)
    # With change approval on, pausing a queue or switching a blackout window off is an operator action only
    # when it ends by itself within this many hours (an auto-resume time is given); an open-ended or longer
    # one is saved as a change request for a second person (0 = always needs approval).
    PAUSE_UNAPPROVED_MAX_HOURS: int = env_int("PAUSE_UNAPPROVED_MAX_HOURS", 24, 0, 8760)
    # Only one process may schedule against a database. The scheduler holds a lease row and renews it; any other
    # process stays on standby (web console and API only) and takes over after the lease has gone unrenewed for
    # this many seconds. Turn the lock off only for a throwaway test setup.
    SCHEDULER_SINGLE_INSTANCE_LOCK: bool = env_bool("SCHEDULER_SINGLE_INSTANCE_LOCK", True)
    SCHEDULER_LEASE_TTL_SECONDS: int = max(10, int(os.getenv("SCHEDULER_LEASE_TTL_SECONDS", "60")))
    DEFAULT_JOB_TIMEOUT_SECONDS: int = int(os.getenv("DEFAULT_JOB_TIMEOUT_SECONDS", "3600"))
    # Browser security headers (CSP, nosniff, no framing, referrer policy; HSTS on https).
    # Turn off only if a reverse proxy in front already sets them.
    SECURITY_HEADERS: bool = env_bool("SECURITY_HEADERS", True)
    # SQLite only. WAL keeps two side files next to the database (<name>-wal, <name>-shm);
    # back up or copy all three together, or stop the service first. Set SQLITE_WAL=false
    # if the database file is on a network share (WAL needs a local disk).
    SQLITE_WAL: bool = env_bool("SQLITE_WAL", True)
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
    # A job's or Client Folder's own retention may not be set below these (0 = unlimited is always allowed)
    # except by someone who may purge run history. Without a floor, anyone who could edit a job could erase
    # its output by setting "keep 1 run".
    LOG_RETENTION_MIN_DAYS: int = env_int("LOG_RETENTION_MIN_DAYS", 7, 0, 3650)
    LOG_RETENTION_MIN_RUNS: int = env_int("LOG_RETENTION_MIN_RUNS", 10, 0, 100000)
    # The run ledger is the permanent "this run happened" record (no output). It is kept much longer than run
    # logs so a full audit period can be evidenced. 0 = keep for ever.
    RUN_LEDGER_RETENTION_DAYS: int = max(0, int(os.getenv("RUN_LEDGER_RETENTION_DAYS", "800")))
    # The ledger is evidence, so a retention shorter than this is not applied (the longer of the two is used)
    # unless RUN_LEDGER_ALLOW_SHORT_RETENTION=true says the short value is meant.
    RUN_LEDGER_MIN_RETENTION_DAYS: int = env_int("RUN_LEDGER_MIN_RETENTION_DAYS", 400, 0, 36500)
    RUN_LEDGER_ALLOW_SHORT_RETENTION: bool = env_bool("RUN_LEDGER_ALLOW_SHORT_RETENTION", False)
    # Audit trail tamper evidence (see app/audit.py). The hash chain is keyed (HMAC) with AUDIT_CHAIN_KEY, or
    # with a key generated once into .audit_chain.key beside the other key files. Every sealed row is also
    # written as one JSON line to AUDIT_LOG_DIR/nexus_audit.jsonl ("none" = no file) and, with
    # AUDIT_EVENT_LOG on (the default in production on Windows), to the Windows Application event log, which
    # is where a log collector picks it up.
    AUDIT_CHAIN_KEY: str = os.getenv("AUDIT_CHAIN_KEY", "").strip()
    AUDIT_LOG_DIR: str = os.getenv("AUDIT_LOG_DIR", "").strip()
    AUDIT_EVENT_LOG: bool = env_bool("AUDIT_EVENT_LOG", IS_PRODUCTION)
    # A full re-check of the whole chain is done on request while the trail has at most this many rows;
    # beyond that an on-request check covers the rows since the last check and the full one runs daily.
    AUDIT_VERIFY_FULL_MAX_ROWS: int = env_int("AUDIT_VERIFY_FULL_MAX_ROWS", 500000, 0)

    # SMTP / Job Error Email Alerting Settings
    SMTP_ENABLED: bool = env_bool("SMTP_ENABLED", True)
    SMTP_HOST: str = os.getenv("SMTP_HOST", "").strip()
    SMTP_PORT: int = int(os.getenv("SMTP_PORT", "25"))
    SMTP_FROM: str = os.getenv("SMTP_FROM", "nexus-alerts@localhost").strip()
    SMTP_USERNAME: str = os.getenv("SMTP_USERNAME", "").strip()
    SMTP_PASSWORD: str = os.getenv("SMTP_PASSWORD", "")
    # Optional: name of a Credential in the Encrypted Vault to use for SMTP auth instead of plaintext .env
    SMTP_CREDENTIAL_NAME: str = os.getenv("SMTP_CREDENTIAL_NAME", "").strip()
    # STARTTLS for alert mail. On by default with APP_ENV=production: alerts say which jobs failed on which
    # servers (and, with ALERT_INCLUDE_OUTPUT, part of their output). A relay that cannot do STARTTLS needs
    # SMTP_USE_TLS=false said in so many words, and the server then warns about it at every start.
    SMTP_USE_TLS: bool = env_bool("SMTP_USE_TLS", IS_PRODUCTION)
    SMTP_USE_SSL: bool = env_bool("SMTP_USE_SSL", False)
    # The mail server's certificate is checked by default. For an internal certificate authority point
    # SMTP_CA_BUNDLE at its PEM file rather than turning the check off.
    SMTP_VERIFY_CERT: bool = env_bool("SMTP_VERIFY_CERT", True)
    SMTP_CA_BUNDLE: str = os.getenv("SMTP_CA_BUNDLE", "").strip()
    # A mail login is sent only over an encrypted connection unless this is set.
    SMTP_ALLOW_PLAINTEXT_AUTH: bool = env_bool("SMTP_ALLOW_PLAINTEXT_AUTH", False)
    SMTP_TIMEOUT_SECONDS: int = int(os.getenv("SMTP_TIMEOUT_SECONDS", "15"))
    SMTP_FALLBACK_TO: str = os.getenv("SMTP_FALLBACK_TO", "").strip()
    # Where security and operations events are mailed as they happen (a broken audit chain, a revealed secret,
    # a sign-in lockout, sign-in enforcement switched off, the scheduler stopping or losing its lease, ...).
    SECURITY_ALERT_TO: str = os.getenv("SECURITY_ALERT_TO", "").strip()
    SMTP_ALERT_ON_EACH_RETRY: bool = env_bool("SMTP_ALERT_ON_EACH_RETRY", False)
    DASHBOARD_BASE_URL: str = os.getenv("DASHBOARD_BASE_URL", "").strip()

    # SMS / Text Message Error Alerting Settings (Twilio, REST Webhook, or Carrier Email-to-SMS Gateway)
    SMS_ENABLED: bool = env_bool("SMS_ENABLED", True)
    # SMS_PROVIDER: 'twilio', 'webhook', or 'smtp_gateway'
    SMS_PROVIDER: str = os.getenv("SMS_PROVIDER", "twilio").strip().lower()
    SMS_TWILIO_ACCOUNT_SID: str = os.getenv("SMS_TWILIO_ACCOUNT_SID", "").strip()
    SMS_TWILIO_AUTH_TOKEN: str = os.getenv("SMS_TWILIO_AUTH_TOKEN", "")
    SMS_TWILIO_FROM: str = os.getenv("SMS_TWILIO_FROM", "").strip()
    SMS_WEBHOOK_URL: str = os.getenv("SMS_WEBHOOK_URL", "").strip()
    SMS_WEBHOOK_TOKEN: str = os.getenv("SMS_WEBHOOK_TOKEN", "")
    SMS_WEBHOOK_VERIFY_CERT: bool = env_bool("SMS_WEBHOOK_VERIFY_CERT", True)
    SMS_WEBHOOK_CA_BUNDLE: str = os.getenv("SMS_WEBHOOK_CA_BUNDLE", "").strip()
    SMS_GATEWAY_DOMAIN: str = os.getenv("SMS_GATEWAY_DOMAIN", "").strip()
    # Optional: name of a Credential in the Encrypted Vault storing SMS API credentials (default 'SMS_GATEWAY')
    SMS_CREDENTIAL_NAME: str = os.getenv("SMS_CREDENTIAL_NAME", "").strip()
    SMS_FALLBACK_TO: str = os.getenv("SMS_FALLBACK_TO", "").strip()
    SMS_TIMEOUT_SECONDS: int = int(os.getenv("SMS_TIMEOUT_SECONDS", "15"))

    # License enforcement. OFF by default so upgrading never stops existing installs. When true: with no valid key,
    # or after expiry + grace period (see app/license.py), NEW automatic runs stop starting (manual runs, sign-in,
    # logs and applying a key keep working; running jobs are never killed). Status banners show either way.
    LICENSE_ENFORCEMENT: bool = env_bool("LICENSE_ENFORCEMENT", False)

    # In-app help assistant (Claude). Off until ANTHROPIC_API_KEY is set. See app/assistant.py.
    ASSISTANT_ENABLED: bool = env_bool("ASSISTANT_ENABLED", True)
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
    # The most requests the whole installation may send to the model provider in one day (all users together).
    ASSISTANT_DAILY_LIMIT_TOTAL: int = env_int("ASSISTANT_DAILY_LIMIT_TOTAL", 2000, 1)
    ASSISTANT_SEND_RUN_LOGS: bool = env_bool("ASSISTANT_SEND_RUN_LOGS", False)
    ASSISTANT_RUN_LOG_CHARS: int = max(500, int(os.getenv("ASSISTANT_RUN_LOG_CHARS", "6000")))

    @property
    def is_production(self) -> bool:
        return (self.APP_ENV or "").strip().lower() == "production"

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
