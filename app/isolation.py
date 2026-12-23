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
import json
import logging
import os
import re
import stat
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from app.config import PROJECT_DIR, settings, state_dir

_SELF_CREATED_FILES = (".auth_signing.key", ".audit_chain.key", ".initial_admin_password.txt")

IS_WINDOWS = os.name == "nt"
logger = logging.getLogger("scheduler.isolation")
LOCAL_HOSTS = ("localhost", "127.0.0.1", "::1", "[::1]")

# Accounts that are the machine itself: Local System, Local Service, Network Service.
_MACHINE_SIDS = {"S-1-5-18": "SYSTEM", "S-1-5-19": "LOCAL SERVICE", "S-1-5-20": "NETWORK SERVICE"}
# Who may hold rights on the install folder without it counting as exposed.
_TRUSTED_SIDS = {"S-1-5-18", "S-1-5-32-544", "S-1-3-0", "S-1-3-4", "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"}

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
    """The account this process runs as, asked of the operating system (not read from USERNAME, which anything
    that sets the service's environment can change)."""
    if IS_WINDOWS:
        try:
            import ctypes
            size = ctypes.c_ulong(512)
            buf = ctypes.create_unicode_buffer(size.value)
            if ctypes.windll.advapi32.GetUserNameW(buf, ctypes.byref(size)):  # type: ignore[attr-defined]
                return buf.value
        except Exception:
            pass
    else:
        try:
            import pwd
            return pwd.getpwuid(os.geteuid()).pw_name  # type: ignore[attr-defined]
        except Exception:
            pass
    try:
        return getpass.getuser()
    except Exception:
        return "unknown"


_sid_cache: Dict[str, Optional[str]] = {}


def account_sid(username: Optional[str], domain: Optional[str] = None) -> Optional[str]:
    """The Windows security identifier of an account name, or None when it cannot be resolved (or not Windows)."""
    if not IS_WINDOWS or not username:
        return None
    name = f"{domain}\\{username}" if domain and "\\" not in username and "@" not in username else username
    key = name.lower()
    if key in _sid_cache:
        return _sid_cache[key]
    sid_text: Optional[str] = None
    try:
        import ctypes
        from ctypes import wintypes
        advapi = ctypes.WinDLL("advapi32", use_last_error=True)
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        sid_size = wintypes.DWORD(0)
        dom_size = wintypes.DWORD(0)
        use = wintypes.DWORD(0)
        advapi.LookupAccountNameW(None, name, None, ctypes.byref(sid_size), None, ctypes.byref(dom_size), ctypes.byref(use))
        if sid_size.value:
            sid_buf = ctypes.create_string_buffer(sid_size.value)
            dom_buf = ctypes.create_unicode_buffer(max(1, dom_size.value))
            if advapi.LookupAccountNameW(None, name, sid_buf, ctypes.byref(sid_size), dom_buf, ctypes.byref(dom_size), ctypes.byref(use)):
                text_ptr = wintypes.LPWSTR()
                if advapi.ConvertSidToStringSidW(sid_buf, ctypes.byref(text_ptr)):
                    sid_text = text_ptr.value
                    kernel.LocalFree.argtypes = [ctypes.c_void_p]
                    kernel.LocalFree(text_ptr)
    except Exception as exc:
        logger.debug("Could not resolve the SID of %s: %s", name, exc)
    _sid_cache[key] = sid_text
    return sid_text


def server_account_sid() -> Optional[str]:
    """The SID of the account this process runs as (from its own token), or None when not on Windows."""
    if not IS_WINDOWS:
        return None
    if "\x00self" in _sid_cache:
        return _sid_cache["\x00self"]
    sid_text: Optional[str] = None
    try:
        import ctypes
        from ctypes import wintypes
        advapi = ctypes.WinDLL("advapi32", use_last_error=True)
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.GetCurrentProcess.restype = wintypes.HANDLE
        token = wintypes.HANDLE()
        advapi.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
        if advapi.OpenProcessToken(kernel.GetCurrentProcess(), 0x0008, ctypes.byref(token)):  # TOKEN_QUERY
            try:
                needed = wintypes.DWORD(0)
                advapi.GetTokenInformation(token, 1, None, 0, ctypes.byref(needed))  # TokenUser
                buf = ctypes.create_string_buffer(needed.value)
                if advapi.GetTokenInformation(token, 1, buf, needed, ctypes.byref(needed)):
                    sid_ptr = ctypes.cast(buf, ctypes.POINTER(ctypes.c_void_p))[0]
                    text_ptr = wintypes.LPWSTR()
                    advapi.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
                    if advapi.ConvertSidToStringSidW(sid_ptr, ctypes.byref(text_ptr)):
                        sid_text = text_ptr.value
                        kernel.LocalFree.argtypes = [ctypes.c_void_p]
                        kernel.LocalFree(text_ptr)
            finally:
                kernel.CloseHandle.argtypes = [wintypes.HANDLE]
                kernel.CloseHandle(token)
    except Exception as exc:
        logger.debug("Could not read this process's SID: %s", exc)
    _sid_cache["\x00self"] = sid_text
    return sid_text


def _is_simulated(run_as) -> bool:
    return bool(getattr(run_as, "simulate_only", False)) or \
        (getattr(run_as, "domain", None) or "").upper() in ("SIMULATE", "TEST_SIMULATE")


def is_servers_own_account(run_as) -> bool:
    """
    True when a Run-As account IS the account the scheduler runs as. Compared by security identifier: the same
    user name in another domain (CORP\\svc-nexus against a local .\\svc-nexus) is a different account, and
    used to be treated as the server's own, so the job silently ran as the scheduler.
    """
    if run_as is None:
        return False
    username = (getattr(run_as, "username", None) or "").strip()
    domain = (getattr(run_as, "domain", None) or "").strip()
    mine = server_account_sid()
    theirs = account_sid(username, domain or None)
    if mine and theirs:
        return mine.upper() == theirs.upper()
    # Could not resolve one of them: fall back to names, and only call it the same account when the domain
    # does not say otherwise.
    if username.lower() != server_account().lower():
        return False
    my_domain = (os.environ.get("USERDOMAIN") or "").lower()
    return not domain or domain in (".",) or not my_domain or domain.lower() == my_domain


def runs_on_this_host(execution_mode: Optional[str], target_server: Optional[str]) -> bool:
    """Whether a job with this mode and target really executes on the scheduler's own host."""
    mode = (execution_mode or "local").strip().lower()
    server = (target_server or "").strip().lower()
    if mode == "local":
        return True
    return mode in ("remote_winrm", "remote_ssh") and server in LOCAL_HOSTS


def will_impersonate(run_as) -> bool:
    """True when a local job will really be started under the Run-As account rather than the server's own."""
    if not IS_WINDOWS or run_as is None:
        return False
    if _is_simulated(run_as):
        return False
    return not is_servers_own_account(run_as)


def run_as_not_applied_reason(run_as) -> Optional[str]:
    """
    Why a job that runs on this host cannot start under its Run-As account, or None when it can (or when the
    Run-As account is the server's own). Starting it anyway would run it as the server while the run record
    named the Run-As account. JOB_RUN_AS_ALLOW_FALLBACK lets such a job run as the server, recorded as such;
    simulated (test) credentials are always allowed outside production.
    """
    if run_as is None or will_impersonate(run_as):
        return None
    simulated = _is_simulated(run_as)
    if simulated:
        if (settings.APP_ENV or "").strip().lower() != "production" or settings.JOB_RUN_AS_ALLOW_FALLBACK:
            return None
        why = "its Run-As account is a simulated (test) credential, which a production server does not accept"
    elif not IS_WINDOWS:
        if settings.JOB_RUN_AS_ALLOW_FALLBACK:
            return None
        why = "running a job as a different account is only available on Windows"
    else:
        return None   # the Run-As account is the server's own account
    return (
        f"This job has a Run-As account ({getattr(run_as, 'qualified_name', run_as.username)}) but {why}. The run "
        f"was not started: it would have run as the server's own account ({server_account()}). Run the job on a "
        "remote server, remove the Run-As account, or set JOB_RUN_AS_ALLOW_FALLBACK=true to let it run as the "
        "server (the run record then names the server's account)."
    )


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


def local_isolation_error(execution_mode: Optional[str], run_as, target_server: Optional[str] = None) -> Optional[str]:
    """
    Why a job that executes on this host may not start under JOB_RUN_AS_REQUIRED, or None if it may. The test is
    where the job really runs, not the mode it names: a "remote" job aimed at localhost runs here, and used to
    pass this check and then run as the scheduler's own account.
    """
    if not settings.JOB_RUN_AS_REQUIRED:
        return None
    if not runs_on_this_host(execution_mode, target_server):
        return None
    if will_impersonate(run_as):
        return None
    if not IS_WINDOWS:
        why = "running a job as a different account is only available on Windows"
    elif run_as is None:
        why = "the job has no Run-As account and JOB_DEFAULT_RUN_AS_CREDENTIAL is not set"
    elif _is_simulated(run_as):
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
# Names that look like they hold a secret. In "inherit" mode the fixed list of the server's own secrets is not
# enough: anything a deployer adds to .env (a proxy URL with a password, a cloud key, a database login) would
# otherwise be handed to every job. JOB_ENV_ALLOW names a variable that jobs really need.
_SECRET_NAME_PATTERN = re.compile(
    r"(PASSWORD|PASSWD|SECRET|TOKEN|CREDENTIAL|PRIVATE|APIKEY|API_KEY|ACCESS_KEY|SIGNING|_KEY$|^KEY_|_PWD$|_PASS$|CONNECTION_STRING|CONNSTR)",
    re.IGNORECASE,
)
_URL_WITH_LOGIN = re.compile(r"^[a-z][a-z0-9+.-]*://[^/\s:@]+:[^/\s@]+@", re.IGNORECASE)
# Server settings that are not secrets but that a job has no business with (database and cloud identity).
_SERVER_ONLY_PREFIXES = ("PG", "AWS_", "GOOGLE_", "GCP_", "AZURE_", "NEXUS_BUILD_", "K_")


def _extra_allowed_names() -> set:
    return {n.strip().upper() for n in (settings.JOB_ENV_ALLOW or "").split(",") if n.strip()}


def effective_env_mode() -> str:
    """inherit or allowlist. Once jobs run as a separate account the server's environment is not theirs to
    read, so allowlist applies then even if the setting was left at inherit by an older .env."""
    mode = (settings.JOB_ENV_MODE or "inherit").lower()
    if mode != "allowlist" and settings.JOB_RUN_AS_REQUIRED and "JOB_ENV_MODE" not in os.environ:
        return "allowlist"
    return mode


def filter_server_environment(environ: Dict[str, str], secret_names) -> Dict[str, str]:
    """The part of the server's environment a job inherits."""
    extra = _extra_allowed_names()
    if effective_env_mode() == "allowlist":
        allowed = _ENV_ALLOW | extra
        return {k: v for k, v in environ.items()
                if (k.upper() in allowed or k.upper().startswith("LC_")) and k.upper() not in secret_names}
    kept: Dict[str, str] = {}
    for k, v in environ.items():
        upper = k.upper()
        if upper in secret_names:
            continue
        if upper not in extra and upper not in _ENV_ALLOW:
            if _SECRET_NAME_PATTERN.search(upper) or upper.startswith(_SERVER_ONLY_PREFIXES) or _URL_WITH_LOGIN.match(v or ""):
                continue
        kept[k] = v
    return kept


# Names that change which programs and libraries a script loads. A value from a place that is not part of the
# approved job (a global variable, a Client Folder variable, something typed at run time) may not set them.
_INTERPRETER_CONTROL_NAMES = frozenset({
    "PATH", "PATHEXT", "COMSPEC", "SYSTEMROOT", "WINDIR", "PSMODULEPATH", "BASH_ENV", "ENV", "IFS", "HOME",
    "USERPROFILE", "TEMP", "TMP", "TMPDIR", "NODE_OPTIONS", "NODE_PATH", "RUBYOPT", "RUBYLIB", "CLASSPATH",
    "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "PROMPT_COMMAND", "SHELLOPTS", "BASHOPTS", "CDPATH", "GLOBIGNORE",
})
_INTERPRETER_CONTROL_PREFIXES = ("PYTHON", "COR_", "CORECLR_", "DOTNET_", "OPENSSL_", "SSH_", "PERL5", "PERL_", "LD_", "DYLD_", "GIT_", "_NEXUS_", "NEXUS_CRED_", "NEXUS_RUN_AS")


def is_interpreter_control_name(name: str) -> bool:
    upper = str(name).strip().upper()
    if upper in _extra_allowed_names():
        return False
    return upper in _INTERPRETER_CONTROL_NAMES or upper.startswith(_INTERPRETER_CONTROL_PREFIXES)


def _configured_roots(setting_value: str) -> List[Path]:
    return [Path(part.strip()) for part in (setting_value or "").split(";") if part.strip()]


def _is_under(target: Path, root: Path) -> bool:
    try:
        target.relative_to(root)
        return True
    except ValueError:
        return False


def _safe_resolve(path) -> Path:
    try:
        return Path(path).resolve()
    except OSError:
        return Path(os.path.abspath(str(path)))


def script_roots(customer_script_folder: Optional[str] = None) -> List[Path]:
    """
    Folders a script file may be run from when JOB_SCRIPT_ROOTS is set: the scripts folder and the listed
    folders. A Client Folder's script folder counts only when it sits inside one of those: it is a field a job
    author can edit, so on its own it must not be able to add a root (pointing it at C:\\ undid the limit).
    """
    admin_roots = [Path(settings.SCRIPTS_DIR)] + _configured_roots(settings.JOB_SCRIPT_ROOTS)
    roots = list(admin_roots)
    if customer_script_folder:
        candidate = _safe_resolve(customer_script_folder)
        if any(_is_under(candidate, _safe_resolve(r)) for r in admin_roots):
            roots.append(Path(customer_script_folder))
    return roots


def protected_server_paths() -> List[Path]:
    """Folders and files that belong to the server itself. No job path may be, contain or sit inside one."""
    protected = [
        PROJECT_DIR / "app", PROJECT_DIR / ".venv", PROJECT_DIR / "logs", PROJECT_DIR / "certs",
        PROJECT_DIR / "backups", PROJECT_DIR / ".git", PROJECT_DIR / "node_modules", Path(settings.TEMP_DIR),
        PROJECT_DIR / ".env", Path(settings.MASTER_KEY_FILE), PROJECT_DIR / ".auth_signing.key",
        PROJECT_DIR / ".audit_chain.key", PROJECT_DIR / ".initial_admin_password.txt",
        PROJECT_DIR / ".rotated_passwords.txt", PROJECT_DIR / "run.py",
    ]
    # Files the server creates for itself go to its data folder when the install folder is read-only for it.
    protected.extend(state_dir() / name for name in _SELF_CREATED_FILES)
    # The whole state folder (key files, database) and the vault's next / retired master keys, not three names in it.
    protected.append(state_dir())
    protected.append(PROJECT_DIR / ".master.key.next")
    protected.extend(PROJECT_DIR.glob(".master.key.retired.*"))
    for name in (settings.SSL_KEYFILE, settings.SSL_CERTFILE):
        if name:
            protected.append(Path(name) if Path(name).is_absolute() else PROJECT_DIR / name)
    if not settings.is_postgres and settings.DATABASE_URL.startswith("sqlite:///"):
        db_file = Path(settings.DATABASE_URL[len("sqlite:///"):])
        protected += [db_file, Path(str(db_file) + "-wal"), Path(str(db_file) + "-shm")]
    return protected


def server_path_problem(path, purpose: str, is_file: bool = False, server_acts_on_it: bool = True) -> Optional[str]:
    """
    Why the SERVER may not touch this path on a job's behalf (read a script to send to another host, watch a
    folder, move or delete files in it, use it as a working directory), or None when it may.

    A job's Run-As account does not help here: these are things the scheduler does itself, as its own account.
    Without a limit a job author could name the install folder as a watch folder and have the scheduler move
    the key files somewhere readable, or name .env as a "script" for a remote host and read it in the output.

    server_acts_on_it=False is for a working directory: the job merely starts there (as its own account), so
    it only may not be one of the server's own folders; a folder that happens to contain them is fine.
    """
    if not path or not str(path).strip():
        return None
    target = _safe_resolve(path)
    install = _safe_resolve(PROJECT_DIR)
    scripts = _safe_resolve(settings.SCRIPTS_DIR)

    for item in protected_server_paths():
        item_resolved = _safe_resolve(item)
        if target == item_resolved or _is_under(target, item_resolved):
            return f"The {purpose} '{path}' is part of the server's own files ({item.name}). The run was not started."
        if not is_file and server_acts_on_it and _is_under(item_resolved, target):
            return (f"The {purpose} '{path}' contains the server's own files ({item.name}). The run was not "
                    "started. Use a folder that holds only job data.")
    if not server_acts_on_it:
        return None
    if is_file and target.parent == install:
        return f"The {purpose} '{path}' is in the server's install folder. The run was not started."
    if not is_file and (target == install or _is_under(install, target)):
        return (f"The {purpose} '{path}' is the server's install folder or a folder above it. The run was not "
                "started. Use a folder that holds only job data.")

    roots = _configured_roots(settings.JOB_PATH_ROOTS)
    if roots and not is_file:
        allowed = [_safe_resolve(r) for r in roots] + [scripts]
        if not any(target == r or _is_under(target, r) for r in allowed):
            return (f"The {purpose} '{path}' is outside the folders the server may work in for jobs "
                    "(JOB_PATH_ROOTS). The run was not started.")
    return None


def assert_server_path_allowed(path, purpose: str, is_file: bool = False, server_acts_on_it: bool = True) -> None:
    problem = server_path_problem(path, purpose, is_file=is_file, server_acts_on_it=server_acts_on_it)
    if problem:
        raise PermissionError(problem)


def assert_script_path_allowed(resolved: Path, customer_script_folder: Optional[str] = None) -> None:
    """
    A script file the server starts or reads must not be one of the server's own files, and with
    JOB_SCRIPT_ROOTS set it must sit under the scripts folder or one of the listed folders (a Client Folder's
    script folder counts when it is inside one of them).
    """
    target = _safe_resolve(resolved)
    assert_server_path_allowed(target, "script file", is_file=True)
    if not (settings.JOB_SCRIPT_ROOTS or "").strip():
        return
    for root in script_roots(customer_script_folder):
        if _is_under(target, _safe_resolve(root)):
            return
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


# One PowerShell call that prints the access list of every path as JSON, with each entry's SID. Reading the
# SIDs avoids parsing icacls text, which is translated on non-English Windows and looked "clean" when the
# tool failed.
_ACL_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$rows = New-Object System.Collections.ArrayList
foreach ($p in ($env:_NEXUS_ACL_PATHS -split '\|')) {
    if (-not $p -or -not (Test-Path -LiteralPath $p)) { continue }
    try {
        foreach ($a in (Get-Acl -LiteralPath $p).Access) {
            $sid = try { $a.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { [string]$a.IdentityReference }
            [void]$rows.Add(@{ path = $p; sid = $sid; name = [string]$a.IdentityReference; rights = [int64][int]$a.FileSystemRights; allow = ($a.AccessControlType -eq 'Allow') })
        }
    } catch {
        [void]$rows.Add(@{ path = $p; error = $_.Exception.Message })
    }
}
'JSON:' + (ConvertTo-Json -InputObject @($rows) -Compress -Depth 3)
"""

_READ_BITS = 0x1 | 0x80000000 | 0x10000000 | 0x02000000          # read data, generic read, generic all, maximum allowed
_WRITE_BITS = 0x2 | 0x4 | 0x40 | 0x10000 | 0x40000 | 0x80000 | 0x40000000 | 0x10000000


def read_windows_access(paths: List[Path]) -> Tuple[Optional[List[Dict[str, Any]]], Optional[str]]:
    """(entries, None) with every access entry of the given paths, or (None, reason) when they could not be read."""
    from app.executor import find_powershell_executable
    ps_exe = find_powershell_executable()
    if not ps_exe:
        return None, "PowerShell was not found, so folder permissions could not be read"
    env = dict(os.environ, _NEXUS_ACL_PATHS="|".join(str(p) for p in paths))
    try:
        done = subprocess.run(
            [ps_exe, "-NoProfile", "-NonInteractive", "-Command", _ACL_SCRIPT],
            capture_output=True, text=True, timeout=60, env=env,
        )
    except Exception as exc:
        return None, f"reading folder permissions failed ({exc})"
    marker = (done.stdout or "").rfind("JSON:")
    if done.returncode != 0 or marker < 0:
        return None, f"reading folder permissions failed ({(done.stderr or done.stdout or '').strip()[:200]})"
    try:
        rows = json.loads(done.stdout[marker + 5:].strip() or "[]")
    except ValueError as exc:
        return None, f"the permission listing could not be understood ({exc})"
    if isinstance(rows, dict):
        rows = [rows]
    return rows, None


def broad_access(path: Path) -> List[str]:
    """
    Accounts and groups, other than Administrators, SYSTEM and the server's own account, that can read a file
    or folder (Windows), or the POSIX 'other' bits. Empty if none. Raises RuntimeError when it cannot be
    checked: "could not check" must never be mistaken for "nobody has access".
    """
    path = Path(path)
    if not path.exists():
        return []
    if not IS_WINDOWS:
        mode = path.stat().st_mode
        return ["other users on this host"] if mode & (stat.S_IROTH | stat.S_IWOTH) else []
    rows, problem = read_windows_access([path])
    if rows is None:
        raise RuntimeError(problem or "folder permissions could not be read")
    return sorted({str(who) for r in _untrusted_entries(rows, _READ_BITS) if (who := r.get("name") or r.get("sid"))})


def _untrusted_entries(rows: List[Dict[str, Any]], bits: int) -> List[Dict[str, Any]]:
    trusted = set(_TRUSTED_SIDS)
    mine = server_account_sid()
    if mine:
        trusted.add(mine)
    found = []
    for row in rows:
        if row.get("error") or not row.get("allow"):
            continue
        if str(row.get("sid") or "").upper() in {t.upper() for t in trusted}:
            continue
        if int(row.get("rights") or 0) & bits:
            found.append(row)
    return found


def _sensitive_paths() -> List[Path]:
    paths = [PROJECT_DIR, PROJECT_DIR / ".env", Path(settings.MASTER_KEY_FILE), PROJECT_DIR / ".auth_signing.key",
             PROJECT_DIR / ".audit_chain.key", PROJECT_DIR / ".initial_admin_password.txt",
             PROJECT_DIR / ".rotated_passwords.txt", Path(settings.TEMP_DIR), PROJECT_DIR / "logs",
             PROJECT_DIR / "backups", PROJECT_DIR / "certs"]
    paths.extend(state_dir() / name for name in _SELF_CREATED_FILES)
    if settings.SSL_KEYFILE:
        key = Path(settings.SSL_KEYFILE)
        paths.append(key if key.is_absolute() else PROJECT_DIR / key)
    if not settings.is_postgres and settings.DATABASE_URL.startswith("sqlite:///"):
        db_file = Path(settings.DATABASE_URL[len("sqlite:///"):])
        paths += [db_file, Path(str(db_file) + "-wal"), Path(str(db_file) + "-shm")]
    return paths


def _program_paths() -> List[Path]:
    return [PROJECT_DIR / "app", PROJECT_DIR / ".venv", PROJECT_DIR / "run.py"]


def _default_job_account():
    """The Run-As account JOB_DEFAULT_RUN_AS_CREDENTIAL names, as (account, problem). Either may be None."""
    name = (settings.JOB_DEFAULT_RUN_AS_CREDENTIAL or "").strip()
    if not name:
        return None, None
    try:
        from app.database import get_db_context
        from app.executor import RunAsAccount
        from app.models import Credential
        from app.security import credential_context, vault_crypto
        with get_db_context() as db:
            cred = db.query(Credential).filter(Credential.name == name).first()
            if cred is None:
                return None, f"the vault has no credential named '{name}'"
            try:
                extra = vault_crypto.decrypt_json(cred.encrypted_extra, credential_context(cred.id, "extra")) or {}
            except Exception:
                extra = {}
            return RunAsAccount(domain=cred.domain, username=cred.username or "", password="",
                                simulate_only=bool(extra.get("simulate_only"))), None
    except Exception as exc:
        return None, f"it could not be read ({exc})"


def isolation_report() -> Dict[str, Any]:
    """Findings an administrator should act on. Each item: level (ok / warning / critical), title, detail, fix."""
    items: List[Dict[str, str]] = []
    account = server_account()
    elevated = _is_elevated()
    # By security identifier, not by name: a group managed service account (DOMAIN\svc$) also ends in "$" but
    # is an ordinary low-privilege account, and is the recommended choice.
    machine_label = _MACHINE_SIDS.get((server_account_sid() or "").upper()) if IS_WINDOWS else None
    is_system = machine_label == "SYSTEM"

    def add(level: str, title: str, detail: str, fix: str = "") -> None:
        items.append({"level": level, "title": title, "detail": detail, "fix": fix})

    # 1. The server's own account
    if is_system or elevated:
        add("critical", "The scheduler runs with administrator rights",
            f"The service runs as '{account}'" + (" (SYSTEM)" if is_system else " with administrator / root rights")
            + ". Any job that runs under the server's account has the same rights over this whole machine.",
            "Run the service under a dedicated low-privilege account (a domain service account or gMSA): "
            "install_windows_server.ps1 -ServiceAccount DOMAIN\\svc-nexus, or set the account on the Windows service.")
    else:
        add("ok", "The scheduler runs under an ordinary account", f"The service runs as '{account}' without administrator rights.")

    # 2. Which account jobs run as
    default_name = (settings.JOB_DEFAULT_RUN_AS_CREDENTIAL or "").strip()
    default_account, default_problem = _default_job_account()
    if not IS_WINDOWS:
        if settings.JOB_RUN_AS_REQUIRED:
            add("ok", "Jobs may not run on the scheduler's own host",
                "Starting a job under a different account is only available on Windows, and JOB_RUN_AS_REQUIRED is on, "
                "so local jobs are refused here. Jobs run on separate workers (remote agent, SSH or WinRM).")
        else:
            add("critical", "Jobs on this server run as the scheduler's own account",
                "Starting a job under a different account is only available on Windows. On this host every local job "
                "shares the server's account: it can read the server's environment (the vault master key and the "
                "database address among it), rewrite the application's files and use the server's cloud identity.",
                "Set JOB_RUN_AS_REQUIRED=true and run jobs on a separate worker (remote agent, SSH or WinRM target) "
                "that has no access to the scheduler's secrets.")
    elif default_name and default_problem:
        add("critical", "The default job account cannot be used",
            f"JOB_DEFAULT_RUN_AS_CREDENTIAL names '{default_name}', but {default_problem}. Jobs that name no Run-As "
            "account will be refused" + ("." if settings.JOB_RUN_AS_REQUIRED else ", or run as the scheduler's own account."),
            "Create that vault credential (a low-privilege Windows account) or correct the setting.")
    elif default_name and default_account is not None and not will_impersonate(default_account):
        add("critical", "The default job account does not separate jobs from the scheduler",
            f"The vault credential '{default_name}' is " + ("a simulated (test) credential" if _is_simulated(default_account)
                                                              else "the scheduler's own account")
            + ", so a job that uses it still runs as the scheduler.",
            "Point JOB_DEFAULT_RUN_AS_CREDENTIAL at a real, separate low-privilege Windows account.")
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

    # 3. Who can read the server's own files, and who can change the program
    lockdown_fix = (
        "Run scripts\\lock_down_install_folder.ps1 as Administrator (it limits the folder to Administrators, "
        "SYSTEM and the service account, and gives job accounts only what they need)."
        if IS_WINDOWS else "Restrict the files to the service user (chmod 600 on the key files and .env, 700 on the folder)."
    )
    if IS_WINDOWS:
        rows, problem = read_windows_access(_sensitive_paths() + _program_paths())
        if rows is None:
            add("warning", "Folder permissions could not be checked",
                f"Who can read the install folder, .env, the key files and the database is not known: {problem}.",
                "Check the permissions by hand (icacls on the install folder), or run the lock-down script.")
        else:
            unreadable = [f"{Path(r['path']).name}: {r['error']}" for r in rows if r.get("error")]
            program = {str(p).lower() for p in _program_paths()}
            exposed: Dict[str, set] = {}
            writable: Dict[str, set] = {}
            for row in _untrusted_entries([r for r in rows if str(r.get("path", "")).lower() not in program], _READ_BITS):
                exposed.setdefault(Path(row["path"]).name or str(row["path"]), set()).add(str(row.get("name") or row.get("sid")))
            for row in _untrusted_entries([r for r in rows if str(r.get("path", "")).lower() in program], _WRITE_BITS):
                writable.setdefault(Path(row["path"]).name, set()).add(str(row.get("name") or row.get("sid")))
            if exposed:
                add("critical", "The install folder is readable by other accounts",
                    "These can be read by accounts other than Administrators, SYSTEM and the service account: "
                    + "; ".join(f"{k} ({', '.join(sorted(v))})" for k, v in sorted(exposed.items()))
                    + ". A job running under such an account, or another user of the server, can read the keys and "
                    "the database.", lockdown_fix)
            else:
                add("ok", "The install folder is not open to other accounts",
                    "Only Administrators, SYSTEM and the service account can read the install folder, .env, the key "
                    "files, the database, the temp and log folders.")
            if writable:
                add("critical", "The program can be changed by other accounts",
                    "These can be written by accounts other than Administrators and SYSTEM: "
                    + "; ".join(f"{k} ({', '.join(sorted(v))})" for k, v in sorted(writable.items()))
                    + ". Code placed there runs as the scheduler at its next start.", lockdown_fix)
            if unreadable:
                add("warning", "Some permissions could not be read", "; ".join(unreadable[:6]), "Check them by hand.")
    else:
        exposed_posix: List[str] = []
        for path in _sensitive_paths():
            try:
                groups = broad_access(path)
            except Exception:
                groups = []
            if groups:
                exposed_posix.append(f"{path.name or path} ({', '.join(groups)})")
        if exposed_posix:
            add("critical", "The install folder is readable by ordinary accounts",
                "These can be read by other users on this host: " + "; ".join(exposed_posix) + ".", lockdown_fix)
        else:
            add("ok", "The install folder is not open to ordinary accounts",
                "No other user on this host can read the install folder, .env, the key files or the database.")
    try:
        program_writable = [p.name for p in _program_paths() if p.exists() and os.access(p, os.W_OK)]
    except Exception:
        program_writable = []
    if program_writable and not (is_system or elevated):
        add("warning", "The scheduler's own account can change the program",
            "The service account can write to: " + ", ".join(program_writable) + ". A job that runs as the service "
            "account could alter the application, which then runs changed at the next start.",
            lockdown_fix if IS_WINDOWS else "Make the application folder owned by root and read-only for the service user.")

    # 4. How the master key is protected at rest
    try:
        from app.security import vault_crypto
        mode = vault_crypto.key_protection_mode or ""
    except Exception:
        mode = ""
    if "DPAPI" in mode.upper() and "USER" not in mode.upper():
        add("warning", "The vault master key is protected for the machine, not for one account",
            f"Key protection: {mode}. Machine-scope DPAPI can be unwrapped by any account that can read the key on this "
            "server, so the folder permissions above are what actually protect it.",
            "Keep the install folder locked down. For stronger protection keep the key in a secret store "
            "(Secret Manager, a KMS or an HSM) instead of a file.")

    # 5. What jobs inherit
    separate_account = bool(settings.JOB_RUN_AS_REQUIRED or default_name)
    if effective_env_mode() != "allowlist":
        add("critical" if separate_account else "warning", "Jobs inherit the server's environment variables",
            "Names that look like secrets are removed, but every other variable set for the service is passed to "
            "every job" + (", including jobs that run under the separate job account." if separate_account else "."),
            "Set JOB_ENV_MODE=allowlist (add names jobs need with JOB_ENV_ALLOW).")
    if not (settings.JOB_SCRIPT_ROOTS or "").strip():
        add("warning", "A job may start a script file from any folder",
            "Script files are refused only when they are the server's own files; they are not limited to the "
            "scripts folder.",
            "Set JOB_SCRIPT_ROOTS to the folders that hold job scripts (separate with ';').")
    elif settings.JOB_ALLOW_INLINE_SCRIPTS:
        add("warning", "Script folders are limited, but code typed into a job is not",
            "JOB_SCRIPT_ROOTS limits script files on disk. A job may still carry its code inline; that code is "
            "versioned and goes through approval like the rest of the job.",
            "Set JOB_ALLOW_INLINE_SCRIPTS=false if only files in the approved folders may run.")

    worst = "critical" if any(i["level"] == "critical" for i in items) else ("warning" if any(i["level"] == "warning" for i in items) else "ok")
    return {"server_account": account, "platform": "Windows" if IS_WINDOWS else "Linux/Unix", "overall": worst, "items": items}
