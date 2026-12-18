"""
Job isolation (code review findings F24, F62, F105, F66).

A job script is code written by an operator. Run under the server's own account it can read the vault master key,
the session signing key, .env and the database, which defeats the "reveal secret" permission, Client Folder scope
and the audit trail. This module holds the controls that keep jobs away from the server's own identity and files:

  - JOB_DEFAULT_RUN_AS_CREDENTIAL  a low-privilege account used for local jobs that name no Run-As account
  - JOB_RUN_AS_REQUIRED            refuse to start a local job that would run as the server's own account
  - JOB_ENV_MODE=allowlist         pass jobs a short list of system variables instead of the server's environment
  - JOB_SCRIPT_ROOTS               limit script files on disk to named folders
  - isolation_report()             what an administrator still has to fix on this server (account, folder
                                   permissions, key protection), shown in the Security tab and logged at startup

Changing the account a process runs as is done by the existing Windows Run-As mechanism (app/executor.py); it does
not exist on Linux, where the answer is a separate worker host or container.
"""
from __future__ import annotations

import getpass
import os
import stat
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.config import PROJECT_DIR, settings

IS_WINDOWS = os.name == "nt"

# Windows groups that mean "more or less anyone who can sign in to this server".
_BROAD_SIDS = {
    "S-1-5-32-545": "Users",
    "S-1-5-11": "Authenticated Users",
    "S-1-1-0": "Everyone",
    "S-1-5-4": "Interactive users",
}

# System variables a job legitimately needs. Everything else in the server's environment stays behind when
# JOB_ENV_MODE=allowlist (add names with JOB_ENV_ALLOW).
_ENV_ALLOW = frozenset({
    "PATH", "PATHEXT", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC", "TEMP", "TMP", "TMPDIR",
    "USERPROFILE", "USERNAME", "USERDOMAIN", "USERDNSDOMAIN", "COMPUTERNAME", "HOMEDRIVE", "HOMEPATH",
    "APPDATA", "LOCALAPPDATA", "PROGRAMDATA", "PROGRAMFILES", "PROGRAMFILES(X86)", "PROGRAMW6432",
    "COMMONPROGRAMFILES", "COMMONPROGRAMFILES(X86)", "COMMONPROGRAMW6432", "ALLUSERSPROFILE", "PUBLIC",
    "PSMODULEPATH", "PROCESSOR_ARCHITECTURE", "NUMBER_OF_PROCESSORS", "OS",
    "HOME", "USER", "LOGNAME", "SHELL", "LANG", "LANGUAGE", "TZ", "TERM", "PYTHONIOENCODING", "PYTHONUTF8",
})


# ----------------------------------------------------------------------------------------------------------
# Which account a local job runs as
# ----------------------------------------------------------------------------------------------------------
def server_account() -> str:
    try:
        return getpass.getuser()
    except Exception:
        return "unknown"


def will_impersonate(run_as) -> bool:
    """True when a local job will really be started under the Run-As account rather than the server's own."""
    if not IS_WINDOWS or run_as is None:
        return False
    if getattr(run_as, "simulate_only", False):
        return False
    if (getattr(run_as, "domain", None) or "").upper() in ("SIMULATE", "TEST_SIMULATE"):
        return False
    return (run_as.username or "").lower() != server_account().lower()


def default_run_as_credential(db):
    """
    The vault credential named by JOB_DEFAULT_RUN_AS_CREDENTIAL, or None when the setting is empty. A name that
    is set but not in the vault is an error: silently running as the server instead would undo the setting.
    """
    name = (settings.JOB_DEFAULT_RUN_AS_CREDENTIAL or "").strip()
    if not name:
        return None
    from app.models import Credential
    cred = db.query(Credential).filter(Credential.name == name).first()
    if cred is None:
        raise RuntimeError(
            f"JOB_DEFAULT_RUN_AS_CREDENTIAL names the vault credential '{name}', which does not exist. The run was not "
            "started. Create that credential (a low-privilege Windows account) or correct the setting."
        )
    return cred


def local_isolation_error(execution_mode: Optional[str], run_as) -> Optional[str]:
    """Why a local job may not start under JOB_RUN_AS_REQUIRED, or None if it may."""
    if not settings.JOB_RUN_AS_REQUIRED:
        return None
    if (execution_mode or "local").lower() != "local":
        return None
    if will_impersonate(run_as):
        return None
    if not IS_WINDOWS:
        why = "running a job as a different account is only available on Windows"
    elif run_as is None:
        why = "the job has no Run-As account and JOB_DEFAULT_RUN_AS_CREDENTIAL is not set"
    elif getattr(run_as, "simulate_only", False) or (getattr(run_as, "domain", None) or "").upper() in ("SIMULATE", "TEST_SIMULATE"):
        why = "its Run-As account is a simulated (test) credential"
    else:
        why = f"its Run-As account is the server's own account ({server_account()})"
    return (
        "JOB_RUN_AS_REQUIRED is on, so a job may not run on this server under the scheduler's own account, and "
        f"{why}. The run was not started. Give the job (or its Client Folder) a Run-As account, set "
        "JOB_DEFAULT_RUN_AS_CREDENTIAL to a low-privilege account, or run the job on a remote server."
    )


# ----------------------------------------------------------------------------------------------------------
# What a job process inherits and which script files it may start
# ----------------------------------------------------------------------------------------------------------
def filter_server_environment(environ: Dict[str, str], secret_names) -> Dict[str, str]:
    """The part of the server's environment a job inherits."""
    if (settings.JOB_ENV_MODE or "inherit").lower() == "allowlist":
        extra = {n.strip().upper() for n in (settings.JOB_ENV_ALLOW or "").split(",") if n.strip()}
        allowed = _ENV_ALLOW | extra
        return {k: v for k, v in environ.items()
                if (k.upper() in allowed or k.upper().startswith("LC_")) and k.upper() not in secret_names}
    return {k: v for k, v in environ.items() if k.upper() not in secret_names}


def script_roots(customer_script_folder: Optional[str] = None) -> List[Path]:
    roots = [Path(settings.SCRIPTS_DIR)]
    if customer_script_folder:
        roots.append(Path(customer_script_folder))
    for part in (settings.JOB_SCRIPT_ROOTS or "").split(";"):
        if part.strip():
            roots.append(Path(part.strip()))
    return roots


def assert_script_path_allowed(resolved: Path, customer_script_folder: Optional[str] = None) -> None:
    """With JOB_SCRIPT_ROOTS set, a script file must sit under the scripts folder, the Client Folder's script
    folder or one of the listed folders. Without the setting any path is accepted, as before."""
    if not (settings.JOB_SCRIPT_ROOTS or "").strip():
        return
    try:
        target = Path(resolved).resolve()
    except OSError:
        target = Path(resolved)
    for root in script_roots(customer_script_folder):
        try:
            target.relative_to(root.resolve())
            return
        except (ValueError, OSError):
            continue
    raise PermissionError(
        f"Script file '{resolved}' is outside the folders jobs may run scripts from (JOB_SCRIPT_ROOTS). "
        "Move the script into an allowed folder or ask an administrator to add its folder."
    )


# ----------------------------------------------------------------------------------------------------------
# What is still open on this server
# ----------------------------------------------------------------------------------------------------------
def _is_elevated() -> Optional[bool]:
    try:
        if IS_WINDOWS:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
        return os.geteuid() == 0  # type: ignore[attr-defined]
    except Exception:
        return None


def broad_access(path: Path) -> List[str]:
    """Wide groups that can reach a file or folder (Windows ACL, or the POSIX 'other' bits). Empty if none."""
    path = Path(path)
    if not path.exists():
        return []
    found: List[str] = []
    if IS_WINDOWS:
        for sid, label in _BROAD_SIDS.items():
            try:
                out = subprocess.run(
                    ["icacls", str(path), "/findsid", f"*{sid}"], capture_output=True, text=True, timeout=15,
                )
            except Exception:
                continue
            if out.returncode == 0 and "SID Found" in (out.stdout or ""):
                found.append(label)
    else:
        try:
            mode = path.stat().st_mode
            if mode & (stat.S_IROTH | stat.S_IWOTH):
                found.append("other users on this host")
        except OSError:
            pass
    return found


def _sensitive_paths() -> List[Path]:
    paths = [PROJECT_DIR, PROJECT_DIR / ".env", Path(settings.MASTER_KEY_FILE), PROJECT_DIR / ".auth_signing.key",
             PROJECT_DIR / ".initial_admin_password.txt"]
    if not settings.is_postgres and settings.DATABASE_URL.startswith("sqlite:///"):
        paths.append(Path(settings.DATABASE_URL[len("sqlite:///"):]))
    return paths


def isolation_report() -> Dict[str, Any]:
    """Findings an administrator should act on. Each item: level (ok / warning / critical), title, detail, fix."""
    items: List[Dict[str, str]] = []
    account = server_account()
    elevated = _is_elevated()
    is_system = IS_WINDOWS and (account.lower() == "system" or account.endswith("$"))

    def add(level: str, title: str, detail: str, fix: str = "") -> None:
        items.append({"level": level, "title": title, "detail": detail, "fix": fix})

    # 1. The server's own account
    if is_system or elevated:
        add("critical", "The scheduler runs with administrator rights",
            f"The service runs as '{account}'" + (" (SYSTEM)" if is_system else " with administrator / root rights")
            + ". Any job that runs under the server's account has the same rights over this whole machine.",
            "Run the service under a dedicated low-privilege account (a domain service account or gMSA): "
            "setup_windows_startup.ps1 -ServiceAccount DOMAIN\\svc-nexus, or set the account on the Windows service.")
    else:
        add("ok", "The scheduler runs under an ordinary account", f"The service runs as '{account}' without administrator rights.")

    # 2. Which account jobs run as
    default_name = (settings.JOB_DEFAULT_RUN_AS_CREDENTIAL or "").strip()
    if not IS_WINDOWS:
        add("warning" if not (settings.JOB_RUN_AS_REQUIRED or default_name) else "critical",
            "Jobs on this server run as the scheduler's own account",
            "Starting a job under a different account is only available on Windows. On this host every local job shares "
            "the server's account and can read its files and environment."
            + (" JOB_RUN_AS_REQUIRED is on, so local jobs will be refused." if settings.JOB_RUN_AS_REQUIRED else ""),
            "Run jobs on a separate worker (remote agent, SSH or WinRM target) rather than on the scheduler host.")
    elif settings.JOB_RUN_AS_REQUIRED:
        add("ok", "Jobs may not run as the scheduler's own account",
            "JOB_RUN_AS_REQUIRED is on: a local job without a real Run-As account is refused"
            + (f"; jobs that name none use the vault credential '{default_name}'." if default_name else "."))
    elif default_name:
        add("warning", "Jobs default to a separate account, but it is not enforced",
            f"Local jobs that name no Run-As account use the vault credential '{default_name}'. A job whose Run-As "
            "account is the server's own account or a simulated credential still runs as the server.",
            "Set JOB_RUN_AS_REQUIRED=true once every job has a real Run-As account.")
    else:
        add("critical", "Jobs with no Run-As account run as the scheduler's own account",
            f"Such a job runs as '{account}' and can read the vault master key, the session signing key, .env and the "
            "database, whatever the role of the person who wrote it.",
            "Create a low-privilege Windows account, store it in the Vault, and set JOB_DEFAULT_RUN_AS_CREDENTIAL to "
            "its name; then set JOB_RUN_AS_REQUIRED=true.")

    # 3. Who can read the server's own files
    exposed: List[str] = []
    for path in _sensitive_paths():
        groups = broad_access(path)
        if groups:
            exposed.append(f"{path.name or path} ({', '.join(groups)})")
    if exposed:
        add("critical", "The install folder is readable by ordinary accounts",
            "These can be read by wide groups on this server: " + "; ".join(exposed) + ". A job running under any "
            "account, and any other user of the server, can read the keys and the database.",
            "Run scripts\\lock_down_install_folder.ps1 as Administrator (it limits the folder to Administrators, "
            "SYSTEM and the service account, and gives the job account only the scripts and temp folders)."
            if IS_WINDOWS else "Restrict the files to the service user (chmod 600 on the key files and .env, 700 on the folder).")
    else:
        add("ok", "The install folder is not open to ordinary accounts",
            "No wide group (Users, Authenticated Users, Everyone) has access to the install folder, .env, the key files or the database.")

    # 4. How the master key is protected at rest
    try:
        from app.security import vault_crypto
        mode = vault_crypto.key_protection_mode or ""
    except Exception:
        mode = ""
    if "DPAPI" in mode.upper():
        add("warning", "The vault master key is protected for the machine, not for one account",
            f"Key protection: {mode}. Machine-scope DPAPI can be unwrapped by any account that can read the key on this "
            "server, so the folder permissions above are what actually protect it.",
            "Keep the install folder locked down. For stronger protection keep the key in a secret store "
            "(Secret Manager, a KMS or an HSM) instead of a file.")

    # 5. What jobs inherit
    if (settings.JOB_ENV_MODE or "inherit").lower() != "allowlist":
        add("warning", "Jobs inherit the server's environment variables",
            "Known secret names are removed, but any other variable set for the service is passed to every job.",
            "Set JOB_ENV_MODE=allowlist (add names jobs need with JOB_ENV_ALLOW).")
    if not (settings.JOB_SCRIPT_ROOTS or "").strip():
        add("warning", "A job may start a script file from any folder",
            "Script paths are not limited to the scripts folder and the Client Folders' script folders.",
            "Set JOB_SCRIPT_ROOTS to the folders that hold job scripts (separate with ';').")

    worst = "critical" if any(i["level"] == "critical" for i in items) else ("warning" if any(i["level"] == "warning" for i in items) else "ok")
    return {"server_account": account, "platform": "Windows" if IS_WINDOWS else "Linux/Unix", "overall": worst, "items": items}
