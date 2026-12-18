import asyncio
from collections import deque
from dataclasses import dataclass
import getpass
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
import signal
from typing import Any, Dict, List, Optional
import httpx
import json
import logging

from app.config import settings

logger = logging.getLogger("scheduler.executor")
IS_WINDOWS = platform.system().lower() == "windows"


class OutputBuffer:
    """Job output with a size limit: keeps the first quarter and the last three quarters
    of the allowance and drops the middle, so a runaway job cannot exhaust memory or
    write gigabytes to the database. max_chars <= 0 means unlimited."""

    def __init__(self, max_chars: Optional[int] = None):
        self.max_chars = settings.MAX_JOB_OUTPUT_CHARS if max_chars is None else max_chars
        self.head_limit = self.max_chars // 4
        self.tail_limit = self.max_chars - self.head_limit
        self._head: List[str] = []
        self._head_len = 0
        self._tail: deque = deque()
        self._tail_len = 0
        self.total_chars = 0

    def append(self, text: str) -> None:
        if not text:
            return
        self.total_chars += len(text)
        if self.max_chars <= 0:
            self._head.append(text)
            self._head_len += len(text)
            return
        if self._head_len < self.head_limit:
            take = text[: self.head_limit - self._head_len]
            self._head.append(take)
            self._head_len += len(take)
            text = text[len(take):]
        if text:
            self._tail.append(text)
            self._tail_len += len(text)
            while len(self._tail) > 1 and self._tail_len - len(self._tail[0]) >= self.tail_limit:
                self._tail_len -= len(self._tail.popleft())

    def _tail_text(self) -> str:
        tail = "".join(self._tail)
        return tail[-self.tail_limit:] if len(tail) > self.tail_limit else tail

    @property
    def truncated(self) -> bool:
        return self.max_chars > 0 and self.total_chars > self.max_chars

    def text(self) -> str:
        head = "".join(self._head)
        tail = self._tail_text()
        omitted = self.total_chars - len(head) - len(tail)
        if omitted <= 0:
            return head + tail
        return (
            f"{head}\n[NexusOrchestrator] ... {omitted:,} characters of output omitted here "
            f"(limit is {self.max_chars:,} per stream, MAX_JOB_OUTPUT_CHARS) ...\n{tail}"
        )

    def last(self, n: int) -> str:
        """The final n characters, with a note when earlier output is left out."""
        if self.total_chars <= n:
            return self.text()
        if self._tail_len >= n:
            parts: List[str] = []
            got = 0
            for piece in reversed(self._tail):
                parts.append(piece)
                got += len(piece)
                if got >= n:
                    break
            end = "".join(reversed(parts))[-n:]
        else:
            end = self.text()[-n:]
        return (
            f"[NexusOrchestrator] ... showing the last {len(end):,} of {self.total_chars:,} characters "
            f"while the job runs; the stored log is shown when it finishes ...\n{end}"
        )


def cap_output_text(text: Optional[str]) -> str:
    """Apply the per-run output limit to text that arrived in one piece (remote agent, WinRM)."""
    if not text:
        return text or ""
    if settings.MAX_JOB_OUTPUT_CHARS <= 0 or len(text) <= settings.MAX_JOB_OUTPUT_CHARS:
        return text
    buf = OutputBuffer()
    buf.append(text)
    return buf.text()


class LiveRunSession:
    """Tracks live streaming stdout/stderr buffers and process handle for an active JobRun."""

    def __init__(self, run_id: int, job_id: Optional[int] = None):
        self.run_id = run_id
        self.job_id = job_id
        self.started_at = datetime.now(timezone.utc)
        self.finished_at: Optional[datetime] = None
        self.process: Optional[asyncio.subprocess.Process] = None
        self.pid: Optional[int] = None
        self.stdout_buf = OutputBuffer()
        self.stderr_buf = OutputBuffer()
        self.seq: int = 0
        self.cancel_requested: bool = False
        self.cancelled_by: Optional[str] = None
        self.finished: bool = False
        self.status: str = "running"
        self.exit_code: Optional[int] = None
        self.update_event: asyncio.Event = asyncio.Event()

    @property
    def stdout_text(self) -> str:
        return self.stdout_buf.text()

    @property
    def stderr_text(self) -> str:
        return self.stderr_buf.text()

    def notify_update(self) -> None:
        self.seq += 1
        self.update_event.set()
        self.update_event = asyncio.Event()


_LIVE_RUNS: Dict[int, LiveRunSession] = {}


def get_live_run_session(run_id: int) -> Optional[LiveRunSession]:
    return _LIVE_RUNS.get(run_id)


def get_live_run_snapshot(run_id: int, tail_chars: Optional[int] = None) -> Optional[Dict[str, Any]]:
    """tail_chars: while the run is still going, return only that much of the end of each
    stream (for consoles that refresh several times a second). A finished run always
    returns its whole stored output."""
    sess = _LIVE_RUNS.get(run_id)
    if not sess:
        return None
    if tail_chars and not sess.finished:
        out_text, err_text = sess.stdout_buf.last(tail_chars), sess.stderr_buf.last(tail_chars)
    else:
        out_text, err_text = sess.stdout_text, sess.stderr_text
    end_ref = sess.finished_at or datetime.now(timezone.utc)
    elapsed = round(max(0.0, (end_ref - sess.started_at).total_seconds()), 2)
    return {
        "run_id": sess.run_id,
        "job_id": sess.job_id,
        "pid": sess.pid,
        "status": sess.status,
        "is_live": not sess.finished,
        "cancel_requested": sess.cancel_requested,
        "cancelled_by": sess.cancelled_by,
        "exit_code": sess.exit_code,
        "elapsed_seconds": elapsed,
        "seq": sess.seq,
        "stdout": out_text,
        "stderr": err_text,
        "stdout_chars": sess.stdout_buf.total_chars,
        "stderr_chars": sess.stderr_buf.total_chars,
    }


def terminate_process_tree(process: Optional[asyncio.subprocess.Process]) -> None:
    if not process or process.returncode is not None:
        return
    try:
        if IS_WINDOWS and process.pid:
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(process.pid)],
                capture_output=True,
                check=False,
                timeout=20,
            )
        elif not IS_WINDOWS and process.pid:
            try:
                os.killpg(os.getpgid(process.pid), signal.SIGKILL)
            except Exception:
                process.kill()
        else:
            process.kill()
    except Exception as kill_err:
        logger.warning(f"Process tree termination warning (pid={ getattr(process, 'pid', None) }): {kill_err}")


def cancel_live_run(run_id: int, actor: str = "operator") -> bool:
    """Signals an active running script to stop immediately and terminates its OS process tree."""
    sess = _LIVE_RUNS.get(run_id)
    if not sess or sess.finished:
        return False
    sess.cancel_requested = True
    sess.cancelled_by = actor
    sess.status = "cancelled"
    sess.stderr_buf.append(f"\n[NexusOrchestrator] Stop/Cancel requested by {actor} — terminating process tree...\n")
    sess.notify_update()
    if sess.process is not None:
        terminate_process_tree(sess.process)
    return True


def _prune_finished_live_sessions(max_keep: int = 40) -> None:
    if len(_LIVE_RUNS) <= max_keep:
        return
    finished_ids = [rid for rid, s in _LIVE_RUNS.items() if s.finished]
    for rid in sorted(finished_ids)[: max(0, len(_LIVE_RUNS) - max_keep)]:
        _LIVE_RUNS.pop(rid, None)


@dataclass
class RunAsAccount:
    domain: Optional[str]
    username: str
    password: str
    simulate_only: bool = False

    @property
    def qualified_name(self) -> str:
        if self.domain and self.domain.upper() not in ("SIMULATE", "LOCAL"):
            return f"{self.domain}\\{self.username}"
        return self.username


# Runs ON the remote Windows server for an inline/uploaded .bat: writes the text to a temp .bat, runs it with
# cmd, deletes it, and returns the output plus a final marker line carrying the batch file's exit code.
_WINRM_BATCH_REMOTE_BLOCK = r"""
param($code, [string[]]$batchArgs)
$f = Join-Path $env:TEMP ('nexus_' + [guid]::NewGuid().ToString('N') + '.bat')
try {
    [IO.File]::WriteAllText($f, $code, [Text.Encoding]::Default)
    $line = '"' + $f + '"'
    foreach ($a in @($batchArgs)) {
        if ($a -eq '' -or $a -match '[\s"&|<>^()]') { $line += ' "' + ($a -replace '"', '""') + '"' } else { $line += ' ' + $a }
    }
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $(if ($env:ComSpec) { $env:ComSpec } else { 'cmd.exe' })
    $psi.Arguments = '/d /s /c "' + $line + '"'
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $p = [System.Diagnostics.Process]::Start($psi)
    $so = $p.StandardOutput.ReadToEndAsync()
    $se = $p.StandardError.ReadToEndAsync()
    $p.WaitForExit()
    foreach ($t in @($so.Result, $se.Result)) {
        if ($t) { foreach ($l in ($t -split "`r?`n")) { if ($l -ne '') { $l } } }
    }
    "__NEXUS_EXIT__:" + $p.ExitCode
} finally {
    Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue
}
"""


_WINRM_CRED_PREAMBLE = r"""
$ErrorActionPreference = 'Stop'
$cred = $null
if ($env:_NEXUS_WINRM_USER -and $env:_NEXUS_WINRM_PASS) {
    $sec = ConvertTo-SecureString $env:_NEXUS_WINRM_PASS -AsPlainText -Force
    $cred = New-Object System.Management.Automation.PSCredential($env:_NEXUS_WINRM_USER, $sec)
}
# The script text is read from a temp file: an environment variable is limited to about 32,000 characters.
$code = $null
if ($env:_NEXUS_WINRM_CODE_FILE) { $code = [IO.File]::ReadAllText($env:_NEXUS_WINRM_CODE_FILE) }
# Arguments arrive as a JSON list so each one stays a separate argument on the remote side.
# (Assign first, then loop: Windows PowerShell 5.1 emits the whole JSON array as ONE pipeline object, so
#  wrapping the pipeline in @() would give a single nested element and every argument would be glued together.)
$jobArgs = @()
if ($env:_NEXUS_WINRM_ARGS_LIST) {
    $parsedArgs = ConvertFrom-Json -InputObject $env:_NEXUS_WINRM_ARGS_LIST
    foreach ($oneArg in $parsedArgs) { $jobArgs += [string]$oneArg }
}
"""

# Inline / uploaded .bat text: runs under cmd on the remote (see _WINRM_BATCH_REMOTE_BLOCK).
_WINRM_WRAPPER_BATCH = _WINRM_CRED_PREAMBLE + r"""
$sb = [ScriptBlock]::Create($env:_NEXUS_WINRM_BLOCK)
$invokeParams = @{
    ComputerName = $env:_NEXUS_WINRM_HOST
    ScriptBlock  = $sb
    ArgumentList = @($code, [string[]]$jobArgs)
}
if ($cred) { $invokeParams['Credential'] = $cred }
$lines = @(Invoke-Command @invokeParams)
$exitCode = 0
if ($lines.Count -gt 0 -and ([string]$lines[-1]) -like '__NEXUS_EXIT__:*') {
    $exitCode = [int](([string]$lines[-1]) -replace '__NEXUS_EXIT__:', '')
    $lines = if ($lines.Count -gt 1) { $lines[0..($lines.Count - 2)] } else { @() }
}
$lines | ForEach-Object { Write-Output $_ }
exit $exitCode
"""

# Inline / uploaded PowerShell text: runs as a script block on the remote, with the job's arguments.
_WINRM_WRAPPER_INLINE = _WINRM_CRED_PREAMBLE + r"""
$invokeParams = @{
    ComputerName = $env:_NEXUS_WINRM_HOST
    ScriptBlock  = [ScriptBlock]::Create($code)
}
if ($jobArgs.Count -gt 0) { $invokeParams['ArgumentList'] = [object[]]$jobArgs }
if ($cred) { $invokeParams['Credential'] = $cred }
Invoke-Command @invokeParams
"""

# A script that already exists on the remote server: called by path with each argument passed separately.
_WINRM_WRAPPER_REMOTE_PATH = _WINRM_CRED_PREAMBLE + r"""
$invokeParams = @{
    ComputerName = $env:_NEXUS_WINRM_HOST
    ScriptBlock  = { param($p, [string[]]$a) & $p @a }
    ArgumentList = @($env:_NEXUS_WINRM_REMOTE_PATH, [string[]]$jobArgs)
}
if ($cred) { $invokeParams['Credential'] = $cred }
Invoke-Command @invokeParams
"""

# Starts the job's process as another Windows account. Both output streams are read at the same time:
# reading stdout to the end before stderr deadlocks as soon as the job fills the stderr pipe.
_RUNAS_WRAPPER = r"""
$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = $env:_NEXUS_RUNAS_EXE
$psi.Arguments = $env:_NEXUS_RUNAS_ARGS
$psi.WorkingDirectory = $env:_NEXUS_RUNAS_CWD
$psi.UseShellExecute = $false
$psi.RedirectStandardOutput = $true
$psi.RedirectStandardError = $true
if ($env:_NEXUS_RUNAS_DOMAIN) { $psi.Domain = $env:_NEXUS_RUNAS_DOMAIN }
$psi.UserName = $env:_NEXUS_RUNAS_USER
$sec = ConvertTo-SecureString $env:_NEXUS_RUNAS_PASS -AsPlainText -Force
$psi.Password = $sec
if ($PSVersionTable.PSVersion.Major -ge 6) {
    # PowerShell 7 hands this process's environment to the child: never include the Run-As password in it.
    foreach ($n in @('_NEXUS_RUNAS_PASS', '_NEXUS_RUNAS_USER', '_NEXUS_RUNAS_DOMAIN', '_NEXUS_RUNAS_EXE', '_NEXUS_RUNAS_ARGS', '_NEXUS_RUNAS_CWD')) {
        [void]$psi.Environment.Remove($n)
    }
}
$proc = [System.Diagnostics.Process]::Start($psi)
$outTask = $proc.StandardOutput.ReadToEndAsync()
$errTask = $proc.StandardError.ReadToEndAsync()
$proc.WaitForExit()
$stdout = $outTask.Result
$stderr = $errTask.Result
if ($stdout) { [Console]::Out.Write($stdout) }
if ($stderr) { [Console]::Error.Write($stderr) }
exit $proc.ExitCode
"""


def find_powershell_executable() -> Optional[str]:
    """Detect available PowerShell executable (pwsh or powershell)."""
    if settings.POWERSHELL_PATH and os.path.exists(settings.POWERSHELL_PATH):
        return settings.POWERSHELL_PATH

    candidates = ["pwsh", "powershell"] if IS_WINDOWS else ["pwsh"]
    for candidate in candidates:
        path = shutil.which(candidate)
        if path:
            return path

    if IS_WINDOWS:
        win_ps = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
        if os.path.exists(win_ps):
            return win_ps
    return None


def find_winscp_executable() -> Optional[str]:
    """Detect WinSCP CLI/COM executable if installed on Windows."""
    if settings.WINSCP_PATH and os.path.exists(settings.WINSCP_PATH):
        return settings.WINSCP_PATH
    found = shutil.which("WinSCP.com") or shutil.which("WinSCP.exe")
    if found:
        return found
    common_paths = [
        r"C:\Program Files (x86)\WinSCP\WinSCP.com",
        r"C:\Program Files\WinSCP\WinSCP.com",
    ]
    for p in common_paths:
        if os.path.exists(p):
            return p
    return None


def find_bash_executable() -> Optional[str]:
    """Detect available Bash executable (Git Bash / MSYS2 / Cygwin on Windows, or native /bin/bash on Linux/macOS)."""
    if settings.BASH_PATH and os.path.exists(settings.BASH_PATH):
        return settings.BASH_PATH

    if IS_WINDOWS:
        local_app = os.getenv("LOCALAPPDATA", "")
        win_candidates = [
            r"C:\Program Files\Git\bin\bash.exe",
            r"C:\Program Files\Git\usr\bin\bash.exe",
            r"C:\Program Files (x86)\Git\bin\bash.exe",
            os.path.join(local_app, r"Programs\Git\bin\bash.exe") if local_app else "",
            os.path.join(local_app, r"Programs\Git\usr\bin\bash.exe") if local_app else "",
            r"C:\msys64\usr\bin\bash.exe",
            r"C:\cygwin64\bin\bash.exe",
        ]
        for candidate in win_candidates:
            if candidate and os.path.exists(candidate):
                return candidate

        which_bash = shutil.which("bash")
        # Avoid Windows System32\bash.exe WSL launcher stub if no WSL distribution is configured
        if which_bash and "system32\\bash.exe" not in which_bash.lower():
            return which_bash
        return None

    for unix_path in ("/bin/bash", "/usr/bin/bash", "/usr/local/bin/bash"):
        if os.path.exists(unix_path):
            return unix_path
    return shutil.which("bash") or shutil.which("sh")


def find_perl_executable() -> Optional[str]:
    """Detect available Perl interpreter (Strawberry Perl, ActivePerl, or Git/MSYS2 Perl on Windows; /usr/bin/perl on Unix)."""
    if settings.PERL_PATH and os.path.exists(settings.PERL_PATH):
        return settings.PERL_PATH

    which_perl = shutil.which("perl")
    if which_perl and os.path.exists(which_perl):
        return which_perl

    if IS_WINDOWS:
        local_app = os.getenv("LOCALAPPDATA", "")
        win_candidates = [
            r"C:\Strawberry\perl\bin\perl.exe",
            r"C:\Perl64\bin\perl.exe",
            r"C:\Perl\bin\perl.exe",
            r"C:\Program Files\Git\usr\bin\perl.exe",
            os.path.join(local_app, r"Programs\Git\usr\bin\perl.exe") if local_app else "",
            r"C:\msys64\usr\bin\perl.exe",
            r"C:\cygwin64\bin\perl.exe",
        ]
        for candidate in win_candidates:
            if candidate and os.path.exists(candidate):
                return candidate
        return None

    for unix_path in ("/usr/bin/perl", "/usr/local/bin/perl", "/bin/perl"):
        if os.path.exists(unix_path):
            return unix_path
    return None


class ExecutionResult:
    def __init__(self):
        self.exit_code: Optional[int] = None
        self.stdout: str = ""
        self.stderr: str = ""
        self.started_at: Optional[datetime] = None
        self.finished_at: Optional[datetime] = None
        self.duration_seconds: float = 0.0
        self.status: str = "queued"
        self.error_message: Optional[str] = None
        self.executed_on_server: str = "localhost"
        self.executed_as_user: str = getpass.getuser()


# The server's own secrets (loaded from .env into os.environ). Job scripts must never inherit these: a script
# that could read AUTH_SECRET_KEY could forge an administrator session, and ENCRYPTION_MASTER_KEY opens the vault.
_SERVER_SECRET_ENV_NAMES = frozenset({
    "ENCRYPTION_MASTER_KEY", "AUTH_SECRET_KEY", "AGENT_SHARED_SECRET", "AGENT_SECRETS", "DEFAULT_ADMIN_PASSWORD",
    "DATABASE_URL", "ANTHROPIC_API_KEY", "OIDC_CLIENT_SECRET",
    "SMTP_USERNAME", "SMTP_PASSWORD", "SMS_TWILIO_ACCOUNT_SID", "SMS_TWILIO_AUTH_TOKEN", "SMS_WEBHOOK_TOKEN",
})


def build_job_environment(overrides: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    """
    What a job process starts with: the scheduler's environment minus its own secrets (or, with
    JOB_ENV_MODE=allowlist, only a short list of system variables), plus the job's variables/credentials (which win).
    """
    from app.isolation import filter_server_environment
    env = filter_server_environment(dict(os.environ), _SERVER_SECRET_ENV_NAMES)
    env.update(overrides or {})
    return env


_CMD_NEEDS_QUOTING = re.compile(r'[\s"&|<>^()]')


def build_batch_command_line(target_script: str, args_list: List[str]) -> str:
    """
    Command line for running a .bat/.cmd through cmd.exe with every argument that contains whitespace or a cmd
    metacharacter (& | < > ^ ( ) ") wrapped in double quotes, so the text stays one literal argument.
    subprocess.list2cmdline only quotes on whitespace, which let a value such as 'a&calc.csv' (for example the
    name of a file dropped into a watched folder) run a second command.
    """
    parts = ['"' + target_script.replace('"', '') + '"']
    for a in args_list:
        a = str(a)
        if a == "" or _CMD_NEEDS_QUOTING.search(a):
            parts.append('"' + a.replace('"', '""') + '"')
        else:
            parts.append(a)
    return " ".join(parts)


def _redact_secrets(text: str, secrets_list: Optional[List[str]]) -> str:
    if not text or not secrets_list:
        return text
    redacted = text
    for s in secrets_list:
        if s and len(s) >= 3:
            redacted = redacted.replace(s, "***REDACTED***")
    return redacted


def resolve_disk_script_path(
    script_path: str,
    customer_script_folder: Optional[str] = None
) -> Path:
    """Where a script file is on disk, refused if it is outside the folders jobs may run scripts from (JOB_SCRIPT_ROOTS)."""
    from app.isolation import assert_script_path_allowed
    resolved = _locate_disk_script(script_path, customer_script_folder)
    assert_script_path_allowed(resolved, customer_script_folder)
    return resolved


def _locate_disk_script(
    script_path: str,
    customer_script_folder: Optional[str] = None
) -> Path:
    """
    Resolves a script stored on disk (supports absolute/UNC paths, relative to Customer's
    default_script_folder, or relative to global SCRIPTS_DIR).
    """
    p = Path(script_path)
    if p.is_absolute():
        return p
    if customer_script_folder:
        cust_candidate = Path(customer_script_folder) / p
        if cust_candidate.exists():
            return cust_candidate.resolve()
    return (settings.SCRIPTS_DIR / p).resolve()


async def _execute_via_remote_agent(
    target_server: str,
    script_type: str,
    script_path: Optional[str],
    script_content: Optional[str],
    arguments: List[str],
    working_dir: Optional[str],
    env_vars: Dict[str, str],
    timeout_seconds: int,
    result: ExecutionResult,
) -> ExecutionResult:
    from app import transport

    # https only (certificate verified) unless explicitly allowed: the request carries decrypted credentials.
    url_base, agent_host = transport.normalize_agent_url(target_server)

    endpoint = f"{url_base}/api/agent/execute"
    payload = {
        "script_type": script_type,
        "script_path": script_path,
        "script_content": script_content,
        "arguments": arguments,
        "working_dir": working_dir,
        "env_vars": env_vars,
        "timeout_seconds": timeout_seconds,
    }
    agent_secret = transport.agent_secret_for(agent_host)
    if not agent_secret:
        raise RuntimeError(
            "Remote Nexus Worker Agent execution requires a secret for this agent: an entry in AGENT_SECRETS, or "
            "AGENT_SHARED_SECRET (>=16 chars, not a placeholder) in .env."
        )
    # The secret is never sent: the request is signed with it (timestamp + one-time value + body).
    body = json.dumps(payload).encode("utf-8")
    headers = {"Content-Type": "application/json", **transport.sign_agent_request(agent_secret, body)}

    async with httpx.AsyncClient(timeout=float(timeout_seconds + 15), verify=transport.agent_tls_verify()) as client:
        resp = await client.post(endpoint, content=body, headers=headers)
        if resp.status_code != 200:
            raise RuntimeError(f"Remote agent {url_base} returned HTTP {resp.status_code}: {resp.text}")
        data = resp.json()
        result.exit_code = data.get("exit_code", -1)
        result.stdout = cap_output_text(data.get("stdout", ""))
        result.stderr = cap_output_text(data.get("stderr", ""))
        result.status = data.get("status", "failed")
        result.error_message = data.get("error_message")
        result.executed_on_server = target_server
        if data.get("executed_as_user"):
            result.executed_as_user = data["executed_as_user"]
    return result


def _build_base_command(script_type_lower: str, target_script: str, args_list: List[str]) -> List[str]:
    if script_type_lower == "powershell":
        ps_exe = find_powershell_executable()
        if not ps_exe:
            raise RuntimeError("PowerShell executable ('pwsh' or 'powershell.exe') was not found on this system.")
        return [
            ps_exe,
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy", "Bypass",
            "-File", target_script
        ] + args_list

    elif script_type_lower == "batch":
        if not IS_WINDOWS:
            wine = shutil.which("wine")
            if wine:
                return ["wine", "cmd.exe", "/c", target_script] + args_list
            raise RuntimeError("Batch (.bat/.cmd) scripts require a Windows environment or remote Windows target.")
        comspec = os.getenv("COMSPEC", r"C:\Windows\System32\cmd.exe")
        return [comspec, "/c", target_script] + args_list

    elif script_type_lower == "python":
        python_exe = settings.PYTHON_PATH if (settings.PYTHON_PATH and os.path.exists(settings.PYTHON_PATH)) else sys.executable
        return [python_exe, "-u", target_script] + args_list

    elif script_type_lower in ("bash", "shell"):
        sh_exe = find_bash_executable()
        if not sh_exe and script_type_lower == "shell":
            sh_exe = shutil.which("sh") or ("/bin/sh" if not IS_WINDOWS else None)
        if not sh_exe:
            if IS_WINDOWS:
                raise RuntimeError(
                    "Bash interpreter not found on this Windows host. Install Git for Windows (Git Bash) "
                    "or set BASH_PATH in .env (or target a Linux host via Remote SSH)."
                )
            sh_exe = "/bin/bash" if os.path.exists("/bin/bash") else "/bin/sh"
        return [sh_exe, target_script] + args_list

    elif script_type_lower == "perl":
        perl_exe = find_perl_executable()
        if not perl_exe:
            raise RuntimeError(
                "Perl interpreter ('perl') not found on this host. Install Strawberry Perl / Perl 5 "
                "or set PERL_PATH in .env."
            )
        return [perl_exe, target_script] + args_list

    raise ValueError(f"Unsupported script type: {script_type_lower}")


async def run_script(
    script_type: str,
    script_path: Optional[str] = None,
    script_content: Optional[str] = None,
    arguments: Optional[List[str]] = None,
    working_dir: Optional[str] = None,
    env_vars: Optional[Dict[str, str]] = None,
    timeout_seconds: int = 3600,
    execution_mode: str = "local",
    target_server: Optional[str] = None,
    run_as: Optional[RunAsAccount] = None,
    customer_script_folder: Optional[str] = None,
    secrets_to_redact: Optional[List[str]] = None,
    run_id: Optional[int] = None,
    job_id: Optional[int] = None,
) -> ExecutionResult:
    """
    Executes a script locally or on a remote server (WinRM, SSH, or Remote Agent),
    with live streaming stdout/stderr capture, 1-click process-tree cancellation,
    optional Windows Domain Run-As credentials, and automatic secret redaction.
    """
    result = ExecutionResult()
    result.started_at = datetime.now(timezone.utc)
    result.status = "running"
    temp_script_path: Optional[Path] = None
    temp_wrapper_path: Optional[Path] = None
    shell_line: Optional[str] = None  # set only for a local Windows batch job (launched through cmd /c)

    live_session: Optional[LiveRunSession] = None
    if run_id is not None:
        _prune_finished_live_sessions()
        live_session = _LIVE_RUNS.get(run_id)
        if live_session is None:
            live_session = LiveRunSession(run_id=run_id, job_id=job_id)
            _LIVE_RUNS[run_id] = live_session

    redaction_list = list(secrets_to_redact or [])
    if run_as and run_as.password:
        redaction_list.append(run_as.password)

    try:
        mode = (execution_mode or "local").lower().strip()
        server = (target_server or "").strip()
        args_list = arguments or []
        merged_env_overrides = dict(env_vars or {})

        winscp_exe = find_winscp_executable()
        if winscp_exe and "WINSCP_PATH" not in merged_env_overrides:
            merged_env_overrides["WINSCP_PATH"] = winscp_exe

        if run_as:
            result.executed_as_user = run_as.qualified_name
            merged_env_overrides["NEXUS_RUN_AS_USER"] = run_as.qualified_name

        # ----------------------------------------------------------------------
        # MODE A: REMOTE NEXUS AGENT (HTTP/HTTPS DISPATCH)
        # ----------------------------------------------------------------------
        if mode == "remote_agent" and server:
            # If script is on local disk and not an inline script, optionally read or pass path
            effective_content = script_content
            effective_path = script_path
            if script_path and not script_content:
                local_candidate = resolve_disk_script_path(script_path, customer_script_folder)
                if local_candidate.exists():
                    effective_content = local_candidate.read_text(encoding="utf-8")
                    effective_path = None

            await _execute_via_remote_agent(
                target_server=server,
                script_type=script_type,
                script_path=effective_path,
                script_content=effective_content,
                arguments=args_list,
                working_dir=working_dir,
                env_vars=merged_env_overrides,
                timeout_seconds=timeout_seconds,
                result=result,
            )
            result.stdout = _redact_secrets(result.stdout, redaction_list)
            result.stderr = _redact_secrets(result.stderr, redaction_list)
            return result

        # Resolve working directory
        if working_dir and os.path.exists(working_dir):
            cwd = working_dir
        elif customer_script_folder and os.path.exists(customer_script_folder):
            cwd = customer_script_folder
        else:
            cwd = str(settings.SCRIPTS_DIR)

        execution_env = build_job_environment(merged_env_overrides)

        stdin_payload: Optional[bytes] = None
        stype_low = script_type.lower().strip()

        # ----------------------------------------------------------------------
        # MODE B: REMOTE WINRM (POWERSHELL REMOTING INVOKE-COMMAND)
        # ----------------------------------------------------------------------
        if mode == "remote_winrm" and server and server.lower() not in ("localhost", "127.0.0.1"):
            ps_exe = find_powershell_executable()
            if not ps_exe:
                raise RuntimeError("PowerShell is required for WinRM remote execution.")
            result.executed_on_server = server

            # Load script content from disk if script_path was specified locally
            remote_script_body = script_content
            if not remote_script_body and script_path:
                local_file = resolve_disk_script_path(script_path, customer_script_folder)
                if local_file.exists():
                    remote_script_body = local_file.read_text(encoding="utf-8")

            import json as _json
            execution_env["_NEXUS_WINRM_HOST"] = server
            execution_env["_NEXUS_WINRM_ARGS_LIST"] = _json.dumps([str(a) for a in args_list])
            if run_as:
                execution_env["_NEXUS_WINRM_USER"] = run_as.qualified_name
                execution_env["_NEXUS_WINRM_PASS"] = run_as.password

            if remote_script_body:
                # Hand the script text to the wrapper through a temp file (deleted in the finally block below).
                cf = tempfile.NamedTemporaryFile(
                    mode="w", suffix=".winrm.txt", dir=settings.TEMP_DIR, delete=False, encoding="utf-8", newline=""
                )
                cf.write(remote_script_body)
                cf.close()
                temp_script_path = Path(cf.name)
                execution_env["_NEXUS_WINRM_CODE_FILE"] = str(temp_script_path.resolve())
                if stype_low == "batch":
                    # Inline / uploaded .bat text must run under cmd on the remote, not as a PowerShell script block.
                    execution_env["_NEXUS_WINRM_BLOCK"] = _WINRM_BATCH_REMOTE_BLOCK
                    wrapper_code = _WINRM_WRAPPER_BATCH
                else:
                    wrapper_code = _WINRM_WRAPPER_INLINE
            else:
                execution_env["_NEXUS_WINRM_REMOTE_PATH"] = script_path or ""
                wrapper_code = _WINRM_WRAPPER_REMOTE_PATH
            wf = tempfile.NamedTemporaryFile(mode="w", suffix=".ps1", dir=settings.TEMP_DIR, delete=False, encoding="utf-8")
            wf.write(wrapper_code)
            wf.close()
            temp_wrapper_path = Path(wf.name)
            cmd = [ps_exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(temp_wrapper_path)]

        # ----------------------------------------------------------------------
        # MODE C: REMOTE OPENSSH (SSH TO LINUX OR WINDOWS SERVER)
        # ----------------------------------------------------------------------
        elif mode == "remote_ssh" and server and server.lower() not in ("localhost", "127.0.0.1"):
            ssh_exe = shutil.which("ssh")
            if not ssh_exe:
                raise RuntimeError("OpenSSH client ('ssh') not found on scheduler host.")
            result.executed_on_server = server
            ssh_target = f"{run_as.username}@{server}" if (run_as and run_as.username) else server

            # Determine whether script content should be streamed over SSH stdin (inline or local disk file)
            ssh_inline_body = script_content
            if not ssh_inline_body and script_path:
                local_cand = resolve_disk_script_path(script_path, customer_script_folder)
                if local_cand.exists():
                    ssh_inline_body = local_cand.read_text(encoding="utf-8")

            import shlex as _shlex
            quoted_args = " ".join(_shlex.quote(a) for a in args_list)
            if ssh_inline_body is not None:
                stdin_payload = ssh_inline_body.replace("\r\n", "\n").encode("utf-8")
                if stype_low == "perl":
                    remote_cmd = f"perl - {quoted_args}".strip()
                elif stype_low == "python":
                    remote_cmd = f"python3 - {quoted_args}".strip()
                elif stype_low == "bash":
                    remote_cmd = f"bash -s -- {quoted_args}".strip() if quoted_args else "bash -s"
                else:
                    remote_cmd = f"sh -s -- {quoted_args}".strip() if quoted_args else "sh -s"
            else:
                interp = {"perl": "perl ", "python": "python3 ", "bash": "bash ", "shell": "sh "}.get(stype_low, "")
                remote_cmd = f"{interp}{script_path} {quoted_args}".strip()
            cmd = [ssh_exe, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new", ssh_target, remote_cmd]

        # ----------------------------------------------------------------------
        # MODE D: LOCAL EXECUTION (WITH OPTIONAL WINDOWS DOMAIN RUN-AS)
        # ----------------------------------------------------------------------
        else:
            result.executed_on_server = server or "localhost"
            target_script = ""
            if script_path:
                resolved = resolve_disk_script_path(script_path, customer_script_folder)
                if not resolved.exists():
                    raise FileNotFoundError(f"Script file not found on disk: {resolved}")
                target_script = str(resolved)
            elif script_content:
                suffix_map = {
                    "powershell": ".ps1",
                    "batch": ".bat",
                    "python": ".py",
                    "bash": ".sh",
                    "perl": ".pl",
                    "shell": ".sh",
                }
                suffix = suffix_map.get(stype_low, ".txt")
                use_unix_lf = stype_low in ("bash", "shell", "perl", "python")
                normalized_code = script_content.replace("\r\n", "\n") if use_unix_lf else script_content
                temp_file = tempfile.NamedTemporaryFile(
                    mode="w",
                    suffix=suffix,
                    dir=settings.TEMP_DIR,
                    delete=False,
                    encoding="utf-8",
                    newline="\n" if use_unix_lf else None,
                )
                temp_file.write(normalized_code)
                temp_file.flush()
                temp_file.close()
                temp_script_path = Path(temp_file.name)
                target_script = str(temp_script_path.resolve())
            else:
                raise ValueError("Either script_path or script_content must be provided.")

            base_cmd = _build_base_command(stype_low, target_script, args_list)
            # Windows batch: hand cmd.exe a command line we quoted ourselves (see build_batch_command_line).
            batch_line: Optional[str] = (
                build_batch_command_line(target_script, args_list) if (stype_low == "batch" and IS_WINDOWS) else None
            )

            # Check if real Windows Domain Account impersonation is requested
            from app.isolation import will_impersonate
            should_impersonate = will_impersonate(run_as)

            if should_impersonate and run_as is not None:
                ps_exe = find_powershell_executable()
                if not ps_exe:
                    raise RuntimeError("PowerShell is required for Windows Domain Run-As process invocation.")
                execution_env["_NEXUS_RUNAS_DOMAIN"] = run_as.domain or ""
                execution_env["_NEXUS_RUNAS_USER"] = run_as.username
                execution_env["_NEXUS_RUNAS_PASS"] = run_as.password
                execution_env["_NEXUS_RUNAS_EXE"] = base_cmd[0]
                execution_env["_NEXUS_RUNAS_ARGS"] = (
                    f'/d /s /c "{batch_line}"' if batch_line is not None else subprocess.list2cmdline(base_cmd[1:])
                )
                execution_env["_NEXUS_RUNAS_CWD"] = cwd

                wf = tempfile.NamedTemporaryFile(mode="w", suffix=".ps1", dir=settings.TEMP_DIR, delete=False, encoding="utf-8")
                wf.write(_RUNAS_WRAPPER)
                wf.close()
                temp_wrapper_path = Path(wf.name)
                cmd = [ps_exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(temp_wrapper_path)]
            else:
                cmd = base_cmd
                shell_line = batch_line

        safe_cmd_log = _redact_secrets(" ".join(cmd), redaction_list)
        logger.info(f"Executing ({mode} on {result.executed_on_server} as {result.executed_as_user}): {safe_cmd_log}")

        if live_session and live_session.cancel_requested:
            result.status = "cancelled"
            result.exit_code = -15
            result.error_message = f"Execution cancelled by {live_session.cancelled_by or 'operator'} before launch."
            return result

        popen_kwargs: Dict[str, Any] = {}
        if not IS_WINDOWS:
            popen_kwargs["start_new_session"] = True

        spawn_kwargs: Dict[str, Any] = dict(
            stdin=asyncio.subprocess.PIPE if stdin_payload is not None else None,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            cwd=cwd,
            env=execution_env,
            **popen_kwargs,
        )
        if shell_line is not None:
            # Runs as: %ComSpec% /c "<shell_line>"  (cmd strips that outer pair of quotes)
            process = await asyncio.create_subprocess_shell(shell_line, **spawn_kwargs)
        else:
            process = await asyncio.create_subprocess_exec(*cmd, **spawn_kwargs)

        if live_session is not None:
            live_session.process = process
            live_session.pid = process.pid
            live_session.notify_update()
            if live_session.cancel_requested:
                terminate_process_tree(process)

        if stdin_payload is not None and process.stdin is not None:
            try:
                process.stdin.write(stdin_payload)
                await process.stdin.drain()
            except Exception:
                pass
            finally:
                try:
                    process.stdin.close()
                except Exception:
                    pass

        # One buffer per stream, shared with the live console when there is one.
        out_buf = live_session.stdout_buf if live_session is not None else OutputBuffer()
        err_buf = live_session.stderr_buf if live_session is not None else OutputBuffer()

        async def _pump_stream(stream: Optional[asyncio.StreamReader], is_err: bool) -> None:
            if stream is None:
                return
            while True:
                chunk = await stream.read(2048)
                if not chunk:
                    break
                decoded = _redact_secrets(chunk.decode("utf-8", errors="replace"), redaction_list)
                (err_buf if is_err else out_buf).append(decoded)
                if live_session is not None:
                    live_session.notify_update()

        try:
            await asyncio.wait_for(
                asyncio.gather(
                    _pump_stream(process.stdout, False),
                    _pump_stream(process.stderr, True),
                    process.wait(),
                ),
                timeout=float(timeout_seconds),
            )
            result.exit_code = process.returncode
            result.stdout = out_buf.text()
            result.stderr = err_buf.text()

            if live_session and live_session.cancel_requested:
                result.status = "cancelled"
                result.error_message = f"Execution cancelled/stopped by {live_session.cancelled_by or 'operator'}."
                result.stderr = live_session.stderr_text
            elif result.exit_code == 0:
                result.status = "success"
            else:
                result.status = "failed"
                result.error_message = f"Process exited with non-zero exit code {result.exit_code}"

        except asyncio.TimeoutError:
            terminate_process_tree(process)
            result.stdout = out_buf.text()
            if live_session and live_session.cancel_requested:
                result.status = "cancelled"
                result.error_message = f"Execution cancelled/stopped by {live_session.cancelled_by or 'operator'}."
                result.stderr = live_session.stderr_text
                result.exit_code = -15
            else:
                result.status = "timeout"
                result.error_message = f"Job timed out after {timeout_seconds} seconds. Terminating process tree..."
                result.stderr = err_buf.text()
                logger.warning(result.error_message)
                result.exit_code = -1

    except Exception as e:
        logger.error(f"Error during job execution: {e}", exc_info=True)
        if live_session and live_session.cancel_requested:
            result.status = "cancelled"
            result.error_message = f"Execution cancelled/stopped by {live_session.cancelled_by or 'operator'}."
            result.exit_code = -15
        else:
            result.status = "failed"
            result.error_message = _redact_secrets(str(e), redaction_list)
            result.exit_code = -1

    finally:
        result.finished_at = datetime.now(timezone.utc)
        if result.started_at:
            result.duration_seconds = round(
                (result.finished_at - result.started_at).total_seconds(), 3
            )
        if live_session is not None:
            live_session.finished = True
            live_session.finished_at = result.finished_at
            live_session.status = result.status
            live_session.exit_code = result.exit_code
            live_session.process = None
            live_session.notify_update()
        for tmp in (temp_script_path, temp_wrapper_path):
            if tmp and tmp.exists():
                try:
                    tmp.unlink()
                except Exception:
                    pass

    return result
