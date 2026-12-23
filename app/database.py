import logging
import secrets
import sys
import time
from contextlib import contextmanager
from typing import Any, Dict, Generator, List, Optional
from sqlalchemy import create_engine, event, inspect as sa_inspect
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import declarative_base, sessionmaker, Session
from sqlalchemy.sql import sqltypes
from app.config import settings, INSECURE_ADMIN_PASSWORDS

logger = logging.getLogger("scheduler.database")

# Raised by one whenever a release changes the schema in a way older code cannot work with. The value a
# database was last brought to is kept in system_state; a database newer than the code refuses to start.
SCHEMA_VERSION = 3

# Things that went wrong while the database was being prepared but did not stop the start. /health reports
# them (status "degraded"), so a restart script or monitor sees them instead of a green light.
startup_problems: List[str] = []

connect_args: Dict[str, Any] = {}
if "sqlite" in settings.DATABASE_URL:
    connect_args["check_same_thread"] = False
elif settings.is_postgres:
    # A connection that hangs (failover, a dropped network path) must fail, not block the scheduler and the
    # lease heartbeat for ever.
    connect_args["connect_timeout"] = settings.DB_CONNECT_TIMEOUT_SECONDS
    connect_args.update({"keepalives": 1, "keepalives_idle": 30, "keepalives_interval": 10, "keepalives_count": 3})
    if settings.DB_STATEMENT_TIMEOUT_SECONDS:
        _ms = settings.DB_STATEMENT_TIMEOUT_SECONDS * 1000
        connect_args["options"] = f"-c statement_timeout={_ms} -c lock_timeout={min(_ms, 30000)}"

engine = create_engine(
    settings.DATABASE_URL,
    pool_pre_ping=True,
    pool_size=10 if settings.is_postgres else 5,
    max_overflow=20 if settings.is_postgres else 10,
    pool_timeout=settings.DB_POOL_TIMEOUT_SECONDS,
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
            # Without this SQLite ignores every foreign key: ON DELETE rules do nothing and a row can point
            # at a record that no longer exists.
            cur.execute("PRAGMA foreign_keys=ON")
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


def _column_default_sql(col) -> Optional[str]:
    """The model's fixed default for a column as SQL text, or None when it has none (or a computed one)."""
    default = col.default
    if default is None or not getattr(default, "is_scalar", False):
        return None
    value = default.arg
    if isinstance(value, bool):
        return "TRUE" if value else "FALSE"
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, str):
        return "'" + value.replace("'", "''") + "'"
    return None


def sync_schema_with_models(conn) -> List[str]:
    """
    Brings an existing database up to the models and then proves it: every column a model maps must exist.

    create_all() only creates missing tables; it never alters one. A column added to a model therefore used to
    need a hand-written ALTER in init_db, and forgetting it (jobs.version) broke every query on an upgraded
    database while the server still started. This adds whatever is missing straight from the model (type,
    fixed default), creates missing indexes, converts PostgreSQL timestamp columns that were added without a
    time zone, and raises if anything mapped is still absent, so a mismatch stops the start instead of
    surfacing later as failed queries.
    """
    changes: List[str] = []
    inspector = sa_inspect(conn)
    for table in Base.metadata.sorted_tables:
        if not inspector.has_table(table.name):
            continue
        live = {c["name"]: c for c in inspector.get_columns(table.name)}
        for col in table.columns:
            if col.name not in live:
                ddl = f"ALTER TABLE {table.name} ADD COLUMN {col.name} {col.type.compile(dialect=conn.dialect)}"
                default_sql = _column_default_sql(col)
                if default_sql is not None:
                    ddl += f" DEFAULT {default_sql}"
                    if not col.nullable:
                        ddl += " NOT NULL"
                conn.exec_driver_sql(ddl)
                changes.append(f"added {table.name}.{col.name}")
            elif (
                settings.is_postgres
                and isinstance(col.type, sqltypes.DateTime) and col.type.timezone
                and isinstance(live[col.name]["type"], sqltypes.DateTime) and not live[col.name]["type"].timezone
            ):
                # Added by an older release as a plain TIMESTAMP; the values were always written as UTC.
                try:
                    with conn.begin_nested():
                        conn.exec_driver_sql(
                            f"ALTER TABLE {table.name} ALTER COLUMN {col.name} TYPE TIMESTAMP WITH TIME ZONE "
                            f"USING {col.name} AT TIME ZONE 'UTC'"
                        )
                    changes.append(f"converted {table.name}.{col.name} to a time-zone-aware timestamp")
                except Exception as exc:
                    logger.warning("Could not convert %s.%s to a time-zone-aware timestamp: %s", table.name, col.name, exc)

        live_indexes = {i["name"] for i in inspector.get_indexes(table.name)}
        for index in table.indexes:
            if not index.name or index.name in live_indexes:
                continue
            try:
                with conn.begin_nested():
                    index.create(bind=conn)
                changes.append(f"created index {index.name}")
            except Exception as exc:  # e.g. a unique index over rows that are not unique yet
                logger.warning("Could not create index %s on %s: %s", index.name, table.name, exc)

    inspector = sa_inspect(conn)
    missing = [
        f"{table.name}.{col.name}"
        for table in Base.metadata.sorted_tables if inspector.has_table(table.name)
        for col in table.columns
        if col.name not in {c["name"] for c in inspector.get_columns(table.name)}
    ]
    if missing:
        raise RuntimeError(
            "The database does not match this version of the application; missing column(s): "
            + ", ".join(missing) + ". The server will not start against it."
        )
    return changes


def _check_and_record_schema_version() -> None:
    """Refuses a database that a newer release has already changed, then records this release's level."""
    from app.models import SystemState
    from app.version import APP_VERSION
    with get_db_context() as db:
        row = db.query(SystemState).filter(SystemState.key == "schema_version").first()
        stored = int(row.value) if row and (row.value or "").strip().isdigit() else 0
        if stored > SCHEMA_VERSION:
            raise RuntimeError(
                f"This database was last used by a newer release (schema level {stored}; this build understands "
                f"{SCHEMA_VERSION}). Install the newer release or restore the database backup taken before the upgrade."
            )
        if row is None:
            db.add(SystemState(key="schema_version", value=str(SCHEMA_VERSION)))
        elif stored != SCHEMA_VERSION:
            row.value = str(SCHEMA_VERSION)
        ver = db.query(SystemState).filter(SystemState.key == "app_version").first()
        if ver is None:
            db.add(SystemState(key="app_version", value=APP_VERSION))
        elif ver.value != APP_VERSION:
            db.add(SystemState(key="previous_app_version", value=ver.value)) if not db.query(SystemState).filter(
                SystemState.key == "previous_app_version").first() else db.query(SystemState).filter(
                SystemState.key == "previous_app_version").update({"value": ver.value})
            ver.value = APP_VERSION


def _wait_for_database() -> None:
    """Keeps trying to reach the database for DB_STARTUP_RETRY_SECONDS before letting the start fail."""
    deadline = time.monotonic() + settings.DB_STARTUP_RETRY_SECONDS
    delay = 2.0
    while True:
        try:
            with engine.connect() as conn:
                conn.exec_driver_sql("SELECT 1")
            return
        except OperationalError as exc:
            if settings.is_postgres is False or time.monotonic() + delay > deadline:
                raise
            logger.warning("Database not reachable yet (%s); trying again in %.0fs.", str(exc).splitlines()[0][:200], delay)
            time.sleep(delay)
            delay = min(delay * 1.5, 20.0)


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
            too_weak = admin_pw.strip().lower() in INSECURE_ADMIN_PASSWORDS or len(admin_pw) < settings.PASSWORD_MIN_LENGTH
            if not too_weak:
                try:
                    from app.security import validate_new_password
                    validate_new_password(admin_pw)
                except Exception:
                    too_weak = True
            if too_weak:
                if admin_pw.strip():
                    logger.warning(
                        "DEFAULT_ADMIN_PASSWORD does not meet the password rule (at least %d characters, not a "
                        "known default); a random password was generated instead.", settings.PASSWORD_MIN_LENGTH,
                    )
                admin_pw = secrets.token_urlsafe(18)
                generated = True
            db.add(User(
                username="admin",
                full_name="Platform Administrator",
                password_hash=hash_password(admin_pw),
                role="admin",
                is_active=True,
                # A generated password sits in a file on disk, so it is always replaced at first sign-in. One
                # supplied at deploy time sits in a secret store or environment file that others can read, so
                # on a production server it is replaced too (DEFAULT_ADMIN_FORCE_CHANGE).
                must_change_password=bool(generated or settings.DEFAULT_ADMIN_FORCE_CHANGE),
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
    from app.config import state_file_candidates
    content = (
        "username: admin\n"
        f"password: {password}\n"
        "(Delete this file after signing in and changing the password.)\n"
    )
    where = "(could not write file)"
    saved = False
    # Beside run.py when this account may write there; otherwise (a locked-down install folder, a read-only
    # image) in the server's data folder. Without the second place the password of a locked-down install
    # could only be printed, and what a service prints ends up in a log file.
    for index, pw_file in enumerate(state_file_candidates(".initial_admin_password.txt")):
        try:
            if index > 0:   # the data folder may not exist yet; the install folder is never created here
                pw_file.parent.mkdir(parents=True, exist_ok=True)
            try:
                from app import secret_files
                secret_files.write_secret_file(pw_file, content)   # this account, SYSTEM and Administrators only
            except ImportError:
                pw_file.write_text(content, encoding="utf-8")
            where = str(pw_file)
            saved = True
            break
        except Exception:
            continue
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
    """
    Startup check for upgraded installs that still carry the old seeded default passwords. Those passwords were
    published (older releases, this repository's history), so logging a warning was not enough: the account is
    made to choose a new password at its next sign-in and every session it has open is ended.
    """
    from app.models import User
    from app.security import log_audit_event, verify_password
    known = {"admin": "Admin123!", "operator": "Operator123!", "viewer": "Viewer123!"}
    try:
        with get_db_context() as db:
            for u in db.query(User).filter(User.username.in_(list(known)), User.is_active == True).all():  # noqa: E712
                if (u.auth_provider or "local") == "local" and verify_password(known[u.username], u.password_hash):
                    logger.warning(
                        "SECURITY: account '%s' still uses its publicly-known default password. It must choose a new "
                        "one at its next sign-in, and its open sessions were ended.",
                        u.username,
                    )
                    if not u.must_change_password:
                        u.must_change_password = True
                        u.token_version = int(u.token_version or 0) + 1
                        log_audit_event(
                            db, None, "DEFAULT_PASSWORD_FLAGGED", "user", u.username,
                            "The account still had a publicly known default password: a password change is now "
                            "required at next sign-in and its sessions were ended.", commit=False,
                        )
    except Exception as exc:  # never block startup
        logger.debug("Default-account check skipped: %s", exc)


def _backfill_job_revisions() -> None:
    """One-time catch-up after upgrading: every existing job gets a starting row in its version history."""
    from app.job_versions import backfill_baselines
    # Not swallowed: this is the first query on the jobs table after an upgrade, and an error here means the
    # database does not match the code. Starting anyway would leave a server that answers but runs nothing.
    with get_db_context() as db:
        count = backfill_baselines(db)
    if count:
        logger.info(f"Job version history: recorded a starting version for {count} existing job(s).")


def _backfill_run_ledger() -> None:
    """
    One-time catch-up after upgrading: runs that finished before the ledger existed get a ledger row, and audit
    rows written before the hash chain existed are sealed. Both are no-ops once done.
    """
    from sqlalchemy.orm import defer
    from app import audit
    from app.models import JobRun
    try:
        with get_db_context() as db:
            # The ledger needs neither stdout nor stderr; loading them (up to megabytes per run) made the
            # first start after an upgrade slow and memory-hungry.
            missing = (
                db.query(JobRun)
                .options(defer(JobRun.stdout), defer(JobRun.stderr))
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
                db.expunge_all()
                total += len(batch)
            if total:
                logger.info("Run ledger: recorded %d run(s) that finished before the ledger existed.", total)
    except Exception as exc:
        logger.error("Run ledger catch-up failed: %s", exc)
        startup_problems.append(f"run ledger catch-up failed: {exc}")
    # Separate from the ledger step, so a ledger error does not also skip sealing the audit trail.
    try:
        sealed = audit.seal_audit_chain()
        if sealed:
            logger.info("Audit chain: sealed %d existing audit row(s).", sealed)
    except Exception as exc:
        logger.error("Audit chain catch-up failed: %s", exc)
        startup_problems.append(f"audit chain sealing failed: {exc}")


def _upgrade_legacy_vault_encryption() -> None:
    """
    Transparently upgrades any legacy v1 Fernet ('gAAAAA...') credential records in the database
    to v2 AES-256-GCM per-secret Envelope Encryption on startup.
    If a credential was encrypted under a different/previous machine's master key, logs a warning
    and skips it instead of blocking server startup (can be re-keyed via Rotate in the Vault UI).
    """
    from app.models import Credential
    from app.security import credential_context, vault_crypto

    upgraded_count = 0
    skipped_count = 0
    with get_db_context() as db:
        vault_crypto._ensure_initialized()
        for cred in db.query(Credential).all():
            changed = False
            try:
                if cred.encrypted_secret and not vault_crypto.is_current_format(cred.encrypted_secret):
                    plain_sec = vault_crypto.decrypt_secret(cred.encrypted_secret, credential_context(cred.id, "secret"))
                    cred.encrypted_secret = vault_crypto.encrypt_secret(plain_sec, credential_context(cred.id, "secret"))
                    changed = True
                if cred.encrypted_extra and not vault_crypto.is_current_format(cred.encrypted_extra):
                    extra_dict = vault_crypto.decrypt_json(cred.encrypted_extra, credential_context(cred.id, "extra"))
                    cred.encrypted_extra = vault_crypto.encrypt_json(extra_dict, credential_context(cred.id, "extra"))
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


_AUTOINCREMENT_TABLES = ("customers", "jobs", "job_runs", "batch_queues", "holiday_calendars", "credentials")


# job_revisions is write-once (C136): rows are never deleted, and only the text-reduction columns (snapshot,
# redacted_at, redacted_by) may change after insert. The chain columns may be set once, when the row is sealed.
# This is enforced by the database itself, so a bug in application code or an UPDATE from a job script that
# holds the app's login is refused. It is not a defence against a database owner, who can drop the trigger:
# the INSERT/SELECT-only role in the deployment guides is what closes that.
_REVISION_FIXED_COLUMNS = (
    "id", "job_id", "job_name", "customer_id", "version", "action", "changed_fields", "definition_sha256",
    "author", "author_id", "auth_method", "approved_by", "approved_by_id", "approver_auth_method",
    "change_request_id", "note", "created_at",
)
_REVISION_CHAIN_COLUMNS = ("chain_index", "prev_hash", "row_hash", "chain_keyed")
_REVISION_REFUSAL = "job_revisions is write-once: only snapshot text may be reduced"


def drop_revision_write_once(conn) -> None:
    if settings.is_postgres:
        if sa_inspect(conn).has_table("job_revisions"):
            conn.exec_driver_sql("DROP TRIGGER IF EXISTS trg_job_revisions_write_once ON job_revisions")
    else:
        conn.exec_driver_sql("DROP TRIGGER IF EXISTS trg_job_revisions_no_update")
        conn.exec_driver_sql("DROP TRIGGER IF EXISTS trg_job_revisions_no_delete")


def ensure_revision_write_once(conn) -> None:
    """(Re)creates the write-once guard on job_revisions. Idempotent; runs on every start after migrations."""
    if not sa_inspect(conn).has_table("job_revisions"):
        return
    if settings.is_postgres:
        # Creating a trigger needs the table's owner. A server that runs under a restricted role (see the
        # append-only role in the deployment guides) leaves this to the owner's upgrade run, and only checks.
        has_trigger = bool(conn.exec_driver_sql(
            "SELECT 1 FROM pg_trigger WHERE tgname = 'trg_job_revisions_write_once' AND NOT tgisinternal"
        ).first())
        fixed_old = ", ".join(f"OLD.{c}" for c in _REVISION_FIXED_COLUMNS)
        fixed_new = ", ".join(f"NEW.{c}" for c in _REVISION_FIXED_COLUMNS)
        chain_old = ", ".join(f"OLD.{c}" for c in _REVISION_CHAIN_COLUMNS)
        chain_new = ", ".join(f"NEW.{c}" for c in _REVISION_CHAIN_COLUMNS)
        body = f"""
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION '{_REVISION_REFUSAL} (delete refused)';
  END IF;
  IF ROW({fixed_old}) IS DISTINCT FROM ROW({fixed_new})
     OR (OLD.chain_index IS NOT NULL AND ROW({chain_old}) IS DISTINCT FROM ROW({chain_new})) THEN
    RAISE EXCEPTION '{_REVISION_REFUSAL} (update refused)';
  END IF;
  RETURN NEW;
END
"""
        stored = conn.exec_driver_sql("SELECT prosrc FROM pg_proc WHERE proname = 'job_revisions_write_once'").scalar()
        if has_trigger and stored == body:
            return
        conn.exec_driver_sql(f"CREATE OR REPLACE FUNCTION job_revisions_write_once() RETURNS trigger AS $fn${body}$fn$ LANGUAGE plpgsql")
        if has_trigger:
            return   # the function is refreshed above (a release that adds a column to the fixed list changes it)
        conn.exec_driver_sql("DROP TRIGGER IF EXISTS trg_job_revisions_write_once ON job_revisions")
        conn.exec_driver_sql(
            "CREATE TRIGGER trg_job_revisions_write_once BEFORE UPDATE OR DELETE ON job_revisions "
            "FOR EACH ROW EXECUTE FUNCTION job_revisions_write_once()"
        )
        return
    changed_fixed = " OR ".join(f"OLD.{c} IS NOT NEW.{c}" for c in _REVISION_FIXED_COLUMNS)
    changed_chain = " OR ".join(f"OLD.{c} IS NOT NEW.{c}" for c in _REVISION_CHAIN_COLUMNS)
    drop_revision_write_once(conn)
    conn.exec_driver_sql(
        "CREATE TRIGGER trg_job_revisions_no_update BEFORE UPDATE ON job_revisions "
        f"WHEN {changed_fixed} OR (OLD.chain_index IS NOT NULL AND ({changed_chain})) "
        f"BEGIN SELECT RAISE(ABORT, '{_REVISION_REFUSAL} (update refused)'); END"
    )
    conn.exec_driver_sql(
        "CREATE TRIGGER trg_job_revisions_no_delete BEFORE DELETE ON job_revisions "
        f"BEGIN SELECT RAISE(ABORT, '{_REVISION_REFUSAL} (delete refused)'); END"
    )


def dedupe_job_revisions(conn) -> int:
    """
    Makes (job_id, version) unique in job_revisions so the unique index can be created on an existing database.
    Duplicates come from reused job ids (an older job and a newer one with the same id) or from two writers
    saving at once. The newest row (highest id) keeps its version; each older duplicate is renumbered above the
    job's highest version, with the original recorded in its note. Returns the number of rows renumbered.
    """
    if not sa_inspect(conn).has_table("job_revisions"):
        return 0
    ph = "%s" if settings.is_postgres else "?"
    groups = conn.exec_driver_sql(
        "SELECT job_id, version FROM job_revisions GROUP BY job_id, version HAVING COUNT(*) > 1"
    ).fetchall()
    changed = 0
    if groups:
        drop_revision_write_once(conn)   # the one repair that must rewrite old rows; init_db re-creates the guard
    for job_id, version in groups:
        top = conn.exec_driver_sql(
            f"SELECT MAX(version) FROM job_revisions WHERE job_id = {ph}", (job_id,)
        ).scalar() or version
        rows = conn.exec_driver_sql(
            f"SELECT id, note FROM job_revisions WHERE job_id = {ph} AND version = {ph} ORDER BY id ASC",
            (job_id, version),
        ).fetchall()
        for row_id, note in rows[:-1]:
            top += 1
            new_note = ((note or "") + f" [version renumbered from {version}: duplicate of a later row]").strip()[:500]
            conn.exec_driver_sql(
                f"UPDATE job_revisions SET version = {ph}, note = {ph} WHERE id = {ph}", (top, new_note, row_id)
            )
            changed += 1
    return changed


def rebuild_tables_with_autoincrement() -> List[str]:
    """
    SQLite only: gives existing tables AUTOINCREMENT so the id of a deleted row is never handed to a new one
    (a new job would otherwise inherit the old job's chain links, a new client folder its scoped users).
    create_all() cannot alter a table, so each table is rebuilt: renamed aside, recreated from the model, rows
    copied with their ids, old table dropped, all in one transaction. A table with columns the model does not
    know is left alone rather than losing data. Returns the tables rebuilt.
    """
    if settings.is_postgres:
        return []
    from sqlalchemy.dialects import sqlite as sqlite_dialect
    from sqlalchemy.schema import CreateIndex, CreateTable
    dialect = sqlite_dialect.dialect()
    rebuilt: List[str] = []
    raw = engine.raw_connection()
    try:
        dbapi = raw.driver_connection
        dbapi.isolation_level = None  # manual BEGIN/COMMIT so the PRAGMAs below take effect
        cur = dbapi.cursor()
        cur.execute("PRAGMA foreign_keys=OFF")
        cur.execute("PRAGMA legacy_alter_table=ON")
        try:
            for name in _AUTOINCREMENT_TABLES:
                table = Base.metadata.tables.get(name)
                if table is None:
                    continue
                row = cur.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone()
                if not row or not row[0] or "AUTOINCREMENT" in row[0].upper():
                    continue
                old_cols = [r[1] for r in cur.execute(f'PRAGMA table_info("{name}")').fetchall()]
                model_cols = {c.name for c in table.columns}
                if any(c not in model_cols for c in old_cols):
                    logger.warning("Not rebuilding %s for AUTOINCREMENT: it has columns this release does not know.", name)
                    continue
                index_names = [r[0] for r in cur.execute(
                    "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name=? AND sql IS NOT NULL", (name,)
                ).fetchall()]
                try:
                    cur.execute("BEGIN")
                    cur.execute(f'ALTER TABLE "{name}" RENAME TO "{name}__old"')
                    for idx in index_names:
                        cur.execute(f'DROP INDEX IF EXISTS "{idx}"')
                    cur.execute(str(CreateTable(table).compile(dialect=dialect)))
                    cols = ", ".join(f'"{c}"' for c in old_cols)
                    cur.execute(f'INSERT INTO "{name}" ({cols}) SELECT {cols} FROM "{name}__old"')
                    cur.execute(f'DROP TABLE "{name}__old"')
                    for index in table.indexes:
                        cur.execute(str(CreateIndex(index).compile(dialect=dialect)))
                    cur.execute("COMMIT")
                    rebuilt.append(name)
                except Exception as exc:
                    logger.error("Could not rebuild %s with AUTOINCREMENT (left as it was): %s", name, exc)
                    try:
                        cur.execute("ROLLBACK")
                    except Exception:
                        pass
        finally:
            cur.execute("PRAGMA legacy_alter_table=OFF")
            cur.execute("PRAGMA foreign_keys=ON")
            cur.close()
    finally:
        # The connection goes back to the pool: leaving it in autocommit mode made every later rollback on it a
        # silent no-op (a change request's validation run stayed committed).
        try:
            raw.driver_connection.isolation_level = ""
        except Exception:
            pass
        raw.close()
    return rebuilt


def init_db() -> None:
    """Initialize database schemas/tables, apply automatic column migrations, and seed defaults."""
    try:
        from app import models  # noqa: F401
        logger.info(f"Connecting to database ({'PostgreSQL' if settings.is_postgres else 'SQLite'})...")
        del startup_problems[:]
        _wait_for_database()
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
            ("version", "INTEGER DEFAULT 1"),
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
            conn.exec_driver_sql("UPDATE jobs SET version = 1 WHERE version IS NULL")
            conn.commit()

        # Order matters. Duplicates go first (the unique index made below would refuse them); then every model
        # column is added; only then are tables rebuilt. A rebuild copies the old table's columns into a table made
        # from the model, so a NOT NULL column the old table lacked would fail that copy and silently leave the
        # table without AUTOINCREMENT.
        with engine.connect() as conn:
            renumbered = dedupe_job_revisions(conn)
            conn.commit()
            if renumbered:
                logger.warning("Schema upgrade: renumbered %d duplicate job_revisions row(s) so (job_id, version) is unique", renumbered)

        # The lists above are the columns older releases added by hand. From here on a new column only has to
        # be added to its model: this adds it, and stops the start if the database still does not match.
        with engine.connect() as conn:
            for change in sync_schema_with_models(conn):
                logger.info("Schema upgrade: %s", change)
            conn.commit()

        for table_name in rebuild_tables_with_autoincrement():
            logger.info("Schema upgrade: rebuilt %s with AUTOINCREMENT (ids are no longer reused)", table_name)

        # The write-once guard goes on last: the repairs above (and the table rebuilds) legitimately rewrite rows.
        try:
            with engine.connect() as conn:
                ensure_revision_write_once(conn)
                conn.commit()
        except Exception as exc:
            logger.warning("Could not create the write-once guard on job_revisions (a restricted database role "
                           "cannot; run the server once as the table owner): %s", exc)

        _check_and_record_schema_version()
        _seed_defaults()
        _backfill_run_ledger()
        _backfill_job_revisions()
        _upgrade_legacy_vault_encryption()
        logger.info("Database tables, migrations, and enterprise defaults verified successfully.")
    except Exception as e:
        logger.error(f"Failed to initialize database: {e}")
        raise
