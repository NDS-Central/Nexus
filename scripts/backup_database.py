#!/usr/bin/env python
"""
Takes one consistent backup of the NexusOrchestrator database into a folder.

    python scripts/backup_database.py --dest D:\\Backups\\nexus [--project-dir DIR]
    python scripts/backup_database.py --dest DIR --sqlite-file path\\to\\scheduler.db      (no .env needed)

SQLite      Uses SQLite's own online backup routine, which gives a complete, consistent copy even while the
            server is writing. Copying scheduler.db by hand is NOT safe: in WAL mode recent changes live in
            scheduler.db-wal, and a file-by-file copy of a live database can be unusable.
PostgreSQL  Runs pg_dump (custom format, restore with pg_restore). The password is handed to pg_dump through
            its environment, never on the command line. pg_dump must be installed and on PATH, or named with
            --pg-dump.

The database holds the audit trail, the run ledger, every job definition and the encrypted credential vault.
A backup is only useful together with the vault master key (python -m app.vault_admin export-key), which is
NOT in the database.

Exit code: 0 = backup written (its path is printed), 2 = bad arguments, 3 = pg_dump not found,
1 = the backup failed.
"""
import argparse
import os
import shutil
import sqlite3
import subprocess
import sys
from datetime import datetime
from pathlib import Path


def backup_sqlite(source: Path, dest_dir: Path, stamp: str) -> Path:
    """A consistent copy of a (possibly live, WAL-mode) SQLite database, verified before it is reported."""
    if not source.exists():
        raise FileNotFoundError(f"SQLite database not found: {source}")
    target = dest_dir / f"{source.stem}-{stamp}.db"
    src = sqlite3.connect(f"file:{source.as_posix()}?mode=ro", uri=True, timeout=30)
    try:
        dst = sqlite3.connect(str(target))
        try:
            src.backup(dst)
            result = dst.execute("PRAGMA integrity_check").fetchone()
            if not result or result[0] != "ok":
                raise RuntimeError(f"The copy failed its integrity check: {result}")
        finally:
            dst.close()
    finally:
        src.close()
    return target


def _postgres_parts(database_url: str) -> dict:
    """Host, port, user, password, database and SSL mode from a SQLAlchemy PostgreSQL URL."""
    from sqlalchemy.engine import make_url
    url = make_url(database_url)
    query = dict(url.query)
    host = url.host or query.get("host") or "localhost"   # Cloud SQL style: ?host=/cloudsql/INSTANCE
    if isinstance(host, (list, tuple)):
        host = host[0]
    return {
        "host": host,
        "port": str(url.port or 5432),
        "user": url.username or "",
        "password": url.password or "",
        "database": url.database or "",
        "sslmode": query.get("sslmode") or "",
    }


def backup_postgres(database_url: str, dest_dir: Path, stamp: str, pg_dump: str = "") -> Path:
    exe = pg_dump or shutil.which("pg_dump")
    if not exe:
        raise FileNotFoundError(
            "pg_dump was not found. Install the PostgreSQL client tools (same major version as the server or "
            "newer) and put pg_dump on PATH, or pass --pg-dump <path>."
        )
    parts = _postgres_parts(database_url)
    target = dest_dir / f"{parts['database'] or 'database'}-{stamp}.dump"
    env = dict(os.environ)
    env["PGPASSWORD"] = parts["password"]          # in pg_dump's environment, not on its command line
    if parts["sslmode"]:
        env["PGSSLMODE"] = parts["sslmode"]
    cmd = [exe, "--host", parts["host"], "--port", parts["port"], "--username", parts["user"],
           "--dbname", parts["database"], "--format", "custom", "--no-password", "--file", str(target)]
    done = subprocess.run(cmd, env=env, capture_output=True, text=True)
    if done.returncode != 0:
        target.unlink(missing_ok=True)
        raise RuntimeError(f"pg_dump failed (exit {done.returncode}): {(done.stderr or '').strip()[:1000]}")
    if not target.exists() or target.stat().st_size == 0:
        raise RuntimeError("pg_dump reported success but wrote no data.")
    return target


def main() -> int:
    ap = argparse.ArgumentParser(description="Back up the NexusOrchestrator database (see module docstring).")
    ap.add_argument("--dest", required=True, help="Folder the backup file is written to (created if missing)")
    ap.add_argument("--project-dir", default=str(Path(__file__).resolve().parent.parent),
                    help="Install folder whose .env names the database (default: the folder above this script)")
    ap.add_argument("--sqlite-file", default="", help="Back up this SQLite file instead of the configured database")
    ap.add_argument("--pg-dump", default="", help="Path to pg_dump when it is not on PATH")
    args = ap.parse_args()

    dest_dir = Path(args.dest)
    try:
        dest_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        print(f"ERROR: cannot create {dest_dir}: {exc}", file=sys.stderr)
        return 2
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")

    try:
        if args.sqlite_file:
            target = backup_sqlite(Path(args.sqlite_file), dest_dir, stamp)
        else:
            project = Path(args.project_dir).resolve()
            os.chdir(project)
            sys.path.insert(0, str(project))
            from app.config import settings  # reads .env the same way the server does
            url = settings.DATABASE_URL
            if settings.is_postgres:
                target = backup_postgres(url, dest_dir, stamp, args.pg_dump)
            elif url.startswith("sqlite:///") and ":memory:" not in url:
                target = backup_sqlite(Path(url[len("sqlite:///"):]), dest_dir, stamp)
            else:
                print(f"ERROR: do not know how to back up this kind of database ({url.split(':', 1)[0]}).", file=sys.stderr)
                return 2
    except FileNotFoundError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 3 if "pg_dump" in str(exc) else 1
    except Exception as exc:
        print(f"ERROR: database backup failed: {exc}", file=sys.stderr)
        return 1

    print(f"Database backup written: {target} ({target.stat().st_size:,} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
