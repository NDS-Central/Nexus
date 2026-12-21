#!/usr/bin/env python
"""
One-time hardening of an EXISTING NexusOrchestrator install after upgrading to the security release.

New installs are secure by default; an upgraded install keeps its old database and .env, so this script
fixes what the upgrade cannot:

  .env
    * AUTH_SECRET_KEY blank/placeholder        -> generates a strong random key (invalidates old sessions)
    * AGENT_SHARED_SECRET strong, agent mode unset -> sets AGENT_MODE_ENABLED=true (keeps remote agents working)
    * AGENT_SHARED_SECRET weak/placeholder     -> leaves agent mode OFF and tells you to set a real secret
    * DEFAULT_ADMIN_PASSWORD=Admin123! (or other weak value) -> blanked (it only affects first-run seeding)
    * AUTH_REQUIRED not true                   -> warning only (changing it would lock out unauthenticated tooling)

  Database (users)
    * 'admin' / 'operator' / 'viewer' still using their publicly-known default password
        -> password rotated to a random one, or with --disable-operator-viewer the operator/viewer accounts
           are deactivated instead. Either way, in the same transaction:
             - every session of that account ends (sessions opened with the published password stop working),
             - a rotated account must choose its own password at the next sign-in,
             - an audit row records the change and the Windows account that ran this script.
           The new passwords are shown once on the console, or, with --passwords-file, written to that file
           and NOT shown (point it at an Administrators-only folder outside the install folder).
    * API keys and other accounts that were created by one of those default-password accounts are listed,
      because whoever knew the published password could have created them. Review and revoke as needed.

Usage:
    python scripts/harden_existing_install.py [--project-dir DIR] [--dry-run] [--disable-operator-viewer]
                                              [--passwords-file PATH]

Run it with the project's own interpreter (.venv) and with the server STOPPED. Back up .env and the
database first (scripts/upgrade_server_security.ps1 does this for you). Exit code 0 = ok, 1 = error.
"""
import argparse
import getpass
import os
import re
import secrets
import socket
import sys
from datetime import datetime, timezone
from pathlib import Path

KNOWN_DEFAULTS = {"admin": "Admin123!", "operator": "Operator123!", "viewer": "Viewer123!"}


def read_env(path: Path):
    if not path.exists():
        return [], "\n"
    with open(path, "r", encoding="utf-8", newline="") as fh:  # open() (not Path.read_text) works on Python < 3.13
        text = fh.read()
    nl = "\r\n" if "\r\n" in text else "\n"
    return text.splitlines(), nl


def get_env(lines, key):
    pat = re.compile(r"^\s*" + re.escape(key) + r"\s*=(.*)$")
    for ln in lines:
        m = pat.match(ln)
        if m:
            return m.group(1).strip().strip('"').strip("'")
    return None


def set_env(lines, key, value):
    pat = re.compile(r"^\s*" + re.escape(key) + r"\s*=")
    for i, ln in enumerate(lines):
        if pat.match(ln):
            lines[i] = f"{key}={value}"
            return
    lines.append(f"{key}={value}")


def main() -> int:
    ap = argparse.ArgumentParser(description="Harden an existing NexusOrchestrator install (see module docstring).")
    ap.add_argument("--project-dir", default=str(Path(__file__).resolve().parent.parent))
    ap.add_argument("--dry-run", action="store_true", help="Report what would change; modify nothing")
    ap.add_argument("--disable-operator-viewer", action="store_true",
                    help="Deactivate default-password operator/viewer accounts instead of rotating them")
    ap.add_argument("--passwords-file", default="",
                    help="Write new passwords to this file instead of showing them (use an Administrators-only folder)")
    args = ap.parse_args()

    project = Path(args.project_dir).resolve()
    if not (project / "app" / "security.py").exists():
        print(f"ERROR: {project} does not look like a NexusOrchestrator folder.", file=sys.stderr)
        return 1
    if "LoginThrottle" not in (project / "app" / "security.py").read_text(encoding="utf-8", errors="replace"):
        print("ERROR: the new security code is not installed in this folder yet. Copy the update over it first.", file=sys.stderr)
        return 1

    os.chdir(project)
    sys.path.insert(0, str(project))
    # Importing app.config must not generate a signing-key file as a side effect while we are still editing .env.
    os.environ.setdefault("AUTH_SECRET_KEY", "hardening-script-placeholder-not-used-0000")
    from app.config import INSECURE_PLACEHOLDERS  # noqa: E402

    tag = "[DRY RUN] " if args.dry_run else ""
    changes, warnings = [], []

    # ------------------------------------------------------------------ .env
    env_path = project / ".env"
    lines, nl = read_env(env_path)
    if not env_path.exists():
        warnings.append(".env not found: defaults apply (random signing key is auto-generated; agent endpoint is off).")

    auth_key = get_env(lines, "AUTH_SECRET_KEY")
    if env_path.exists() and ((auth_key or "") in INSECURE_PLACEHOLDERS or len(auth_key or "") < 16):
        set_env(lines, "AUTH_SECRET_KEY", secrets.token_urlsafe(64))
        changes.append("AUTH_SECRET_KEY was blank/weak/placeholder -> set to a new random key (all existing sessions are signed out)")

    agent_secret = get_env(lines, "AGENT_SHARED_SECRET") or ""
    agent_mode = (get_env(lines, "AGENT_MODE_ENABLED") or "").lower()
    if env_path.exists() and agent_secret:
        strong = agent_secret not in INSECURE_PLACEHOLDERS and len(agent_secret) >= 16
        if strong and agent_mode not in ("true", "1", "yes", "false", "0", "no"):
            set_env(lines, "AGENT_MODE_ENABLED", "true")
            changes.append("AGENT_MODE_ENABLED=true added (a strong AGENT_SHARED_SECRET was already set)")
        elif not strong:
            warnings.append("AGENT_SHARED_SECRET is a placeholder/too short: the agent endpoint stays DISABLED and remote-agent "
                            "jobs will fail. If you use remote agents, set a real secret (python -c \"import secrets;"
                            "print(secrets.token_urlsafe(32))\") on BOTH servers, then AGENT_MODE_ENABLED=true.")

    admin_pw = get_env(lines, "DEFAULT_ADMIN_PASSWORD")
    if env_path.exists() and admin_pw is not None and admin_pw.strip().lower() in {"admin123!", "admin", "password", "changeme"}:
        set_env(lines, "DEFAULT_ADMIN_PASSWORD", "")
        changes.append("DEFAULT_ADMIN_PASSWORD held a well-known value -> blanked (only used when seeding a brand-new database)")

    if env_path.exists() and (get_env(lines, "AUTH_REQUIRED") or "false").lower() not in ("true", "1", "yes"):
        warnings.append("AUTH_REQUIRED is not 'true': any client that can reach the server is treated as admin. "
                        "Set AUTH_REQUIRED=true once users/API keys are in place.")

    if changes and env_path.exists() and not args.dry_run:
        with open(env_path, "w", encoding="utf-8", newline="") as fh:
            fh.write(nl.join(lines) + nl)

    # -------------------------------------------------------------- database
    rotated = []
    affected = []
    ran_by = f"upgrade script run by {getpass.getuser()} on {socket.gethostname()}"
    try:
        from app.database import get_db_context
        from app.models import ApiKey, User
        from app.security import verify_password, hash_password, log_audit_event

        def audit(db, action, username, details):
            # Same transaction as the change: either both are saved or neither is.
            try:
                log_audit_event(db, None, action, "user", username, details, commit=False, actor_name="upgrade-script")
            except TypeError:   # an older log_audit_event without actor_name
                log_audit_event(db, None, action, "user", username, details, commit=False)

        with get_db_context() as db:
            users = db.query(User).filter(User.username.in_(list(KNOWN_DEFAULTS))).all()
            for u in users:
                if (u.auth_provider or "local") != "local":
                    continue
                if not verify_password(KNOWN_DEFAULTS[u.username], u.password_hash):
                    continue
                affected.append(u.username)
                if args.disable_operator_viewer and u.username in ("operator", "viewer"):
                    if not u.is_active:
                        continue   # already deactivated by an earlier run: nothing more to do
                    changes.append(f"account '{u.username}' still had its default password -> {'would be ' if args.dry_run else ''}deactivated")
                    if not args.dry_run:
                        u.is_active = False
                        # Ends every session of the account: a token carries the version it was issued with.
                        u.token_version = int(u.token_version or 0) + 1
                        audit(db, "USER_DISABLED_BY_UPGRADE", u.username,
                              f"The account still used its publicly-known default password and was deactivated ({ran_by}).")
                else:
                    new_pw = secrets.token_urlsafe(18)
                    changes.append(f"account '{u.username}' still had its default password -> {'would be ' if args.dry_run else ''}rotated; "
                                   "its sessions end and it must choose a new password at next sign-in")
                    if not args.dry_run:
                        u.password_hash = hash_password(new_pw)
                        u.token_version = int(u.token_version or 0) + 1
                        u.must_change_password = True
                        u.password_changed_at = datetime.now(timezone.utc)
                        audit(db, "USER_PASSWORD_RESET_BY_UPGRADE", u.username,
                              "The account still used its publicly-known default password. The password was replaced, "
                              f"its sessions were ended and a change is required at next sign-in ({ran_by}).")
                        rotated.append((u.username, new_pw))

            # Whoever knew a published password could have created other ways in. List them for review.
            if affected:
                for key in db.query(ApiKey).filter(ApiKey.created_by.in_(affected), ApiKey.is_active == True).all():  # noqa: E712
                    warnings.append(f"API key '{key.name}' (role {key.role}) was created by '{key.created_by}', an account that "
                                    "still had its default password: confirm it is yours, or revoke it.")
                if "admin" in affected:
                    others = db.query(User).filter(User.username.notin_(list(KNOWN_DEFAULTS)), User.is_active == True).count()  # noqa: E712
                    if others:
                        warnings.append(f"{others} other active account(s) exist. 'admin' still had its published password, so "
                                        "review the user list and the audit trail for accounts or role changes you do not recognise.")
            if args.dry_run:
                db.rollback()
    except Exception as exc:
        print(f"ERROR: could not read/update users: {exc}", file=sys.stderr)
        return 1

    passwords_file = None
    if rotated and args.passwords_file:
        passwords_file = Path(args.passwords_file)
        try:
            passwords_file.parent.mkdir(parents=True, exist_ok=True)
            passwords_file.write_text(
                "\n".join(f"username: {u}\npassword: {p}\n" for u, p in rotated)
                + "(Give each person their password, then DELETE this file. Each account must choose a new one at sign-in.)\n",
                encoding="utf-8",
            )
        except OSError as exc:
            print(f"WARNING: could not write {passwords_file}: {exc}. The passwords are shown below instead.", file=sys.stderr)
            passwords_file = None

    # ---------------------------------------------------------------- report
    print(f"{tag}Hardening report for {project}")
    print("-" * 70)
    for c in changes or ["(no changes needed)"]:
        print(f"  * {c}")
    for w in warnings:
        print(f"  ! {w}")
    if rotated and passwords_file:
        print(f"\nNEW PASSWORDS for {', '.join(u for u, _ in rotated)} were written to: {passwords_file}")
        print("  -> Hand them over, then delete that file. They are not shown here and not stored anywhere else.")
    elif rotated:
        print("\nNEW PASSWORDS (shown once; they are not stored anywhere):")
        for u, p in rotated:
            print(f"    {u}: {p}")
        print("  -> Each account must choose its own password at the next sign-in.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
