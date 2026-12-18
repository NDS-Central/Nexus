import logging
import secrets
import sys
from contextlib import contextmanager
from typing import Generator
from sqlalchemy import create_engine, event
from sqlalchemy.orm import declarative_base, sessionmaker, Session
from app.config import settings, INSECURE_ADMIN_PASSWORDS

logger = logging.getLogger("scheduler.database")

connect_args = {}
if "sqlite" in settings.DATABASE_URL:
    connect_args["check_same_thread"] = False

engine = create_engine(
    settings.DATABASE_URL,
    pool_pre_ping=True,
    pool_size=10 if settings.is_postgres else 5,
    max_overflow=20 if settings.is_postgres else 10,
    connect_args=connect_args,
    echo=False
)

if "sqlite" in settings.DATABASE_URL:
    @event.listens_for(engine, "connect")
    def _configure_sqlite_connection(dbapi_conn, _record):
        """Scheduler, API requests and live-log syncs all write to the one file. Without
        these, a reader blocks writers and a second writer fails at once with
        'database is locked'."""
        cur = dbapi_conn.cursor()
        try:
            cur.execute(f"PRAGMA busy_timeout={settings.SQLITE_BUSY_TIMEOUT_MS}")
            if settings.SQLITE_WAL:
                # WAL: readers no longer block the writer. Persistent per file; a no-op for
                # in-memory databases. synchronous=NORMAL is the safe setting for WAL.
                cur.execute("PRAGMA journal_mode=WAL")
                cur.execute("PRAGMA synchronous=NORMAL")
        except Exception as pragma_err:  # e.g. read-only media: keep SQLite defaults
            logger.warning(f"Could not apply SQLite tuning: {pragma_err}")
        finally:
            cur.close()

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency for database session."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


@contextmanager
def get_db_context() -> Generator[Session, None, None]:
    """Context manager for database sessions outside of request lifecycle."""
    db = SessionLocal()
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def _ensure_column(conn, table_name: str, col_name: str, col_def_sql: str, existing_cols: set[str]) -> None:
    if settings.is_postgres:
        conn.exec_driver_sql(f"ALTER TABLE {table_name} ADD COLUMN IF NOT EXISTS {col_name} {col_def_sql}")
    else:
        if col_name not in existing_cols:
            conn.exec_driver_sql(f"ALTER TABLE {table_name} ADD COLUMN {col_name} {col_def_sql}")


def _seed_defaults() -> None:
    """Seeds built-in queues, Generic support folder, US Federal holiday calendar, variables, and RBAC accounts."""
    from app.models import (
        BatchQueue, HolidayCalendar, HolidayDate, Customer, User, GlobalVariable
    )
    from app.security import hash_password

    with get_db_context() as db:
        # 1. Seed Default Batch Queues (Single-Threaded & Multi-Threaded)
        serial_q = db.query(BatchQueue).filter(BatchQueue.name == "Single-Thread-Serial").first()
        if not serial_q:
            serial_q = BatchQueue(
                name="Single-Thread-Serial",
                description="Strict single-threaded FIFO batch queue (concurrency=1). Prevents resource overload and job collisions.",
                max_concurrency=1,
                is_paused=False
            )
            db.add(serial_q)

        multi_q = db.query(BatchQueue).filter(BatchQueue.name == "Default-MultiThread").first()
        if not multi_q:
            multi_q = BatchQueue(
                name="Default-MultiThread",
                description="Concurrent multi-threaded execution queue for parallel jobs that must not wait behind single-thread bottlenecks.",
                max_concurrency=10,
                is_paused=False
            )
            db.add(multi_q)
        db.flush()

        # 2. Seed Default Holiday Calendar (Migrate legacy calendar name if present)
        legacy_cal = db.query(HolidayCalendar).filter(HolidayCalendar.name.like("%US Federal Holidays%")).first()
        if legacy_cal and legacy_cal.name != "US Federal & Business Holidays":
            legacy_cal.name = "US Federal & Business Holidays"
            legacy_cal.description = "Standard US Federal & business holiday calendar (optional per customer or job; e.g. Software 1 jobs can ignore holidays)."
            db.flush()

        fed_cal = db.query(HolidayCalendar).filter(HolidayCalendar.name == "US Federal & Business Holidays").first()
        if not fed_cal:
            fed_cal = HolidayCalendar(
                name="US Federal & Business Holidays",
                description="Standard US Federal & business holiday calendar (optional per customer or job; e.g. Software 1 jobs can ignore holidays)."
            )
            db.add(fed_cal)
            db.flush()

            default_holidays = [
                ("*-01-01", "New Year's Day (Annual)"),
                ("*-07-04", "Independence Day (Annual)"),
                ("*-11-11", "Veterans Day (Annual)"),
                ("*-12-25", "Christmas Day (Annual)"),
                ("2026-01-19", "Martin Luther King Jr. Day 2026"),
                ("2026-05-25", "Memorial Day 2026"),
                ("2026-09-07", "Labor Day 2026"),
                ("2026-11-26", "Thanksgiving Day 2026"),
                ("2026-11-27", "Day After Thanksgiving 2026"),
                ("2027-01-18", "Martin Luther King Jr. Day 2027"),
                ("2027-05-31", "Memorial Day 2027"),
                ("2027-09-06", "Labor Day 2027"),
                ("2027-11-25", "Thanksgiving Day 2027"),
            ]
            for d_str, h_name in default_holidays:
                db.add(HolidayDate(calendar_id=fed_cal.id, date_str=d_str, name=h_name))

        # 3. Seed Built-In "Generic / Internal Support" Job Folder
        generic_cust = db.query(Customer).filter(Customer.code == "GENERIC").first()
        if not generic_cust:
            generic_cust = Customer(
                name="Generic / Internal Support",
                code="GENERIC",
                description="Default shared folder for internal IT, operational maintenance, and non-customer support jobs.",
                is_generic=True,
                is_paused=False,
                default_script_folder=str(settings.SCRIPTS_DIR),
                default_working_dir=str(settings.SCRIPTS_DIR),
                default_execution_mode="local",
                default_queue_id=multi_q.id,
                default_variables='{"ENVIRONMENT": "Internal-Support"}'
            )
            db.add(generic_cust)

        # 4. Seed the initial administrator (no hardcoded operator/viewer accounts are created;
        #    admins create additional users via /api/auth/users).
        if db.query(User).count() == 0:
            admin_pw = settings.DEFAULT_ADMIN_PASSWORD
            generated = False
            if admin_pw.strip().lower() in INSECURE_ADMIN_PASSWORDS or len(admin_pw) < 10:
                admin_pw = secrets.token_urlsafe(18)
                generated = True
            db.add(User(
                username="admin",
                full_name="Platform Administrator",
                password_hash=hash_password(admin_pw),
                role="admin",
                is_active=True,
                # A generated password sits in a file on disk, so it is replaced at first sign-in.
                must_change_password=generated,
            ))
            if generated:
                _announce_generated_admin_password(admin_pw)

        # 5. Seed Sample Pre-Setup Global Variables
        if db.query(GlobalVariable).count() == 0:
            db.add_all([
                GlobalVariable(
                    key="PRIMARY_FTP_HOST",
                    value="sftp.partner-example.com",
                    description="Default SFTP/FTP endpoint usable in scripts/arguments as {{PRIMARY_FTP_HOST}}"
                ),
                GlobalVariable(
                    key="APP_ENVIRONMENT",
                    value=settings.APP_ENV,
                    description="Active deployment environment name ({{APP_ENVIRONMENT}})"
                ),
            ])


def _announce_generated_admin_password(password: str) -> None:
    """Saves the one-time generated admin password to a local file. It is echoed to the
    console only when someone is watching one: a service or container has its output
    captured into log files / cloud logging, where a password must not end up."""
    from app.config import PROJECT_DIR
    pw_file = PROJECT_DIR / ".initial_admin_password.txt"
    try:
        pw_file.write_text(
            "username: admin\n"
            f"password: {password}\n"
            "(Delete this file after signing in and changing the password.)\n",
            encoding="utf-8",
        )
        where = str(pw_file)
        saved = True
    except OSError:
        where = "(could not write file)"
        saved = False
    try:
        interactive = bool(sys.stdout and sys.stdout.isatty())
    except Exception:
        interactive = False
    print("=" * 70, flush=True)
    print(" FIRST RUN: generated initial admin credentials", flush=True)
    if interactive or not saved:
        # Not saved anywhere else: showing it is the only way anyone can sign in.
        print(f"   username: admin  password: {password}", flush=True)
    else:
        print("   username: admin  password: (in the file below; not written to logs)", flush=True)
    print(f" Saved to: {where}  - change it after first login.", flush=True)
    print(" To choose the password yourself, set DEFAULT_ADMIN_PASSWORD before first start.", flush=True)
    print("=" * 70, flush=True)


def warn_on_known_default_accounts() -> None:
    """Startup check for upgraded installs that still carry the old seeded default passwords."""
    from app.models import User
    from app.security import verify_password
    known = {"admin": "Admin123!", "operator": "Operator123!", "viewer": "Viewer123!"}
    try:
        with get_db_context() as db:
            for u in db.query(User).filter(User.username.in_(list(known)), User.is_active == True).all():  # noqa: E712
                if (u.auth_provider or "local") == "local" and verify_password(known[u.username], u.password_hash):
                    logger.warning(
                        "SECURITY: account '%s' still uses its publicly-known default password. Change it or disable the account.",
                        u.username,
                    )
    except Exception as exc:  # never block startup
        logger.debug("Default-account check skipped: %s", exc)


def _backfill_job_revisions() -> None:
    """One-time catch-up after upgrading: every existing job gets a starting row in its version history."""
    from app.job_versions import backfill_baselines
    try:
        with get_db_context() as db:
            count = backfill_baselines(db)
        if count:
            logger.info(f"Job version history: recorded a starting version for {count} existing job(s).")
    except Exception as exc:
        logger.error(f"Job version history catch-up failed: {exc}")


def _backfill_run_ledger() -> None:
    """
    One-time catch-up after upgrading: runs that finished before the ledger existed get a ledger row, and audit
    rows written before the hash chain existed are sealed. Both are no-ops once done.
    """
    from app import audit
    from app.models import JobRun
    try:
        with get_db_context() as db:
            missing = (
                db.query(JobRun)
                .filter(JobRun.status.notin_(["queued", "running"]), JobRun.ledger_id.is_(None))
                .order_by(JobRun.id.asc())
            )
            total = 0
            while True:
                batch = missing.limit(500).all()
                if not batch:
                    break
                audit._write_ledger_rows(db.connection(), batch)
                db.commit()
                total += len(batch)
            if total:
                logger.info("Run ledger: recorded %d run(s) that finished before the ledger existed.", total)
        sealed = audit.seal_audit_chain()
        if sealed:
            logger.info("Audit chain: sealed %d existing audit row(s).", sealed)
    except Exception as exc:  # never block startup
        logger.error("Run ledger / audit chain catch-up failed: %s", exc)


def _upgrade_legacy_vault_encryption() -> None:
    """
    Transparently upgrades any legacy v1 Fernet ('gAAAAA...') credential records in the database
    to v2 AES-256-GCM per-secret Envelope Encryption on startup.
    If a credential was encrypted under a different/previous machine's master key, logs a warning
    and skips it instead of blocking server startup (can be re-keyed via Rotate in the Vault UI).
    """
    from app.models import Credential
    from app.security import vault_crypto

    upgraded_count = 0
    skipped_count = 0
    with get_db_context() as db:
        vault_crypto._ensure_initialized()
        for cred in db.query(Credential).all():
            changed = False
            try:
                if cred.encrypted_secret and not vault_crypto.is_current_format(cred.encrypted_secret):
                    plain_sec = vault_crypto.decrypt_secret(cred.encrypted_secret)
                    cred.encrypted_secret = vault_crypto.encrypt_secret(plain_sec)
                    changed = True
                if cred.encrypted_extra and not vault_crypto.is_current_format(cred.encrypted_extra):
                    extra_dict = vault_crypto.decrypt_json(cred.encrypted_extra)
                    cred.encrypted_extra = vault_crypto.encrypt_json(extra_dict)
                    changed = True
                if changed:
                    upgraded_count += 1
            except ValueError:
                skipped_count += 1
                logger.warning(
                    f"Skipped Vault credential '{cred.name}' during AES-256-GCM migration: "
                    "encrypted under a previous or foreign master key. Use 'Rotate' in the Vault UI to re-key it."
                )

    if upgraded_count:
        logger.info(f"Upgraded {upgraded_count} legacy Vault credential(s) to AES-256-GCM Envelope Encryption.")
    if skipped_count:
        logger.warning(f"{skipped_count} Vault credential(s) need password re-entry/rotation under the current master key.")


def init_db() -> None:
    """Initialize database schemas/tables, apply automatic column migrations, and seed defaults."""
    try:
        from app import models  # noqa: F401
        logger.info(f"Connecting to database ({'PostgreSQL' if settings.is_postgres else 'SQLite'})...")
        Base.metadata.create_all(bind=engine)

        user_columns = [
            ("auth_provider", "VARCHAR(30) DEFAULT 'local'"),
            ("allowed_customer_ids", "TEXT"),
            ("directory_provisioned", "BOOLEAN NOT NULL DEFAULT FALSE"),
            ("token_version", "INTEGER NOT NULL DEFAULT 0"),
            ("must_change_password", "BOOLEAN NOT NULL DEFAULT FALSE"),
            ("password_changed_at", "TIMESTAMP"),
        ]

        apikey_columns = [
            ("allowed_customer_ids", "TEXT"),
            ("created_by", "VARCHAR(120)"),
            ("revoked_at", "TIMESTAMP"),
            ("revoked_by", "VARCHAR(120)"),
        ]

        customer_columns = [
            ("alert_email", "VARCHAR(500)"),
            ("alert_sms", "VARCHAR(500)"),
            ("default_log_retention_days", "INTEGER"),
            ("default_log_retention_max_runs", "INTEGER"),
        ]

        job_columns = [
            ("customer_id", "INTEGER"),
            ("queue_id", "INTEGER"),
            ("execution_mode", "VARCHAR(30)"),
            ("target_server", "VARCHAR(255)"),
            ("run_as_credential_id", "INTEGER"),
            ("credential_ids", "TEXT"),
            ("parameters_schema", "TEXT"),
            ("allowed_days", "VARCHAR(50)"),
            ("holiday_calendar_id", "INTEGER"),
            ("holiday_behavior", "VARCHAR(30) DEFAULT 'skip'"),
            ("misfire_policy", "VARCHAR(30) DEFAULT 'run_once_immediately'"),
            ("misfire_grace_seconds", "INTEGER DEFAULT 14400"),
            ("watch_folder", "VARCHAR(500)"),
            ("watch_pattern", "VARCHAR(100)"),
            ("watch_action", "VARCHAR(50) DEFAULT 'none'"),
            ("archive_folder", "VARCHAR(500)"),
            ("alert_email", "VARCHAR(500)"),
            ("alert_sms", "VARCHAR(500)"),
            ("log_retention_days", "INTEGER"),
            ("log_retention_max_runs", "INTEGER"),
            ("on_success_job_ids", "TEXT"),
            ("on_failure_job_ids", "TEXT"),
            ("sla_max_duration_seconds", "INTEGER"),
            ("sla_deadline_time", "VARCHAR(10)"),
            ("last_sla_deadline_alert_date", "VARCHAR(15)"),
        ]

        run_columns = [
            ("triggered_file", "VARCHAR(500)"),
            ("queue_name", "VARCHAR(100)"),
            ("executed_on_server", "VARCHAR(255)"),
            ("executed_as_user", "VARCHAR(200)"),
            ("runtime_params", "TEXT"),
            ("queued_at", "TIMESTAMP"),
            ("sla_alert_sent", "BOOLEAN DEFAULT FALSE"),
            ("parent_run_id", "INTEGER"),
            ("retry_attempt", "INTEGER DEFAULT 0"),
            ("triggered_by", "VARCHAR(120)"),
            ("definition_sha256", "VARCHAR(64)"),
            ("ledger_id", "INTEGER"),
            ("not_before", "TIMESTAMP"),
            ("recovery_pending", "BOOLEAN DEFAULT FALSE"),
            ("job_version", "INTEGER"),
        ]

        audit_columns = [
            ("actor_id", "INTEGER"),
            ("auth_method", "VARCHAR(30)"),
            ("chain_index", "INTEGER"),
            ("prev_hash", "VARCHAR(64)"),
            ("row_hash", "VARCHAR(64)"),
        ]

        with engine.connect() as conn:
            existing_user_cols: set[str] = set()
            existing_apikey_cols: set[str] = set()
            existing_cust_cols: set[str] = set()
            existing_job_cols: set[str] = set()
            existing_run_cols: set[str] = set()
            existing_audit_cols: set[str] = set()
            if not settings.is_postgres:
                existing_user_cols = {r[1] for r in conn.exec_driver_sql("PRAGMA table_info(users)").fetchall()}
                existing_apikey_cols = {r[1] for r in conn.exec_driver_sql("PRAGMA table_info(api_keys)").fetchall()}
                existing_cust_cols = {r[1] for r in conn.exec_driver_sql("PRAGMA table_info(customers)").fetchall()}
                existing_job_cols = {r[1] for r in conn.exec_driver_sql("PRAGMA table_info(jobs)").fetchall()}
                existing_run_cols = {r[1] for r in conn.exec_driver_sql("PRAGMA table_info(job_runs)").fetchall()}
                existing_audit_cols = {r[1] for r in conn.exec_driver_sql("PRAGMA table_info(audit_logs)").fetchall()}

            for col_name, col_def in user_columns:
                _ensure_column(conn, "users", col_name, col_def, existing_user_cols)

            for col_name, col_def in apikey_columns:
                _ensure_column(conn, "api_keys", col_name, col_def, existing_apikey_cols)

            for col_name, col_def in customer_columns:
                _ensure_column(conn, "customers", col_name, col_def, existing_cust_cols)

            for col_name, col_def in job_columns:
                _ensure_column(conn, "jobs", col_name, col_def, existing_job_cols)

            for col_name, col_def in run_columns:
                _ensure_column(conn, "job_runs", col_name, col_def, existing_run_cols)

            for col_name, col_def in audit_columns:
                _ensure_column(conn, "audit_logs", col_name, col_def, existing_audit_cols)
            conn.exec_driver_sql(
                "CREATE UNIQUE INDEX IF NOT EXISTS ix_audit_logs_chain_index ON audit_logs (chain_index)"
            )

            conn.commit()

        _seed_defaults()
        _backfill_run_ledger()
        _backfill_job_revisions()
        _upgrade_legacy_vault_encryption()
        logger.info("Database tables, migrations, and enterprise defaults verified successfully.")
    except Exception as e:
        logger.error(f"Failed to initialize database: {e}")
        raise
