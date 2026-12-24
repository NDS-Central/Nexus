import asyncio
import codecs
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

from app.config import settings, PROJECT_DIR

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
        if "\x00" in text:
            # PostgreSQL text cannot hold a NUL character: one in the output (a UTF-16 file printed by a batch
            # job, for example) would make the whole run result unsaveable.
            text = text.replace("\x00", "\ufffd")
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


def normalize_exit_code(code: Any) -> Optional[int]:
    """
    An exit code as a signed 32-bit number. Windows reports them unsigned, so `exit -1` arrives as 4294967295
    and an unhandled .NET exception as 3762504530: both are out of range for an INTEGER column on PostgreSQL.
    A value that is not a number at all (a faulty remote agent) becomes -1.
    """
    if code is None:
        return None
    try:
        value = int(code)
    except (TypeError, ValueError):
        return -1
    value &= 0xFFFFFFFF
    return value - 0x100000000 if value > 0x7FFFFFFF else value


def clean_text(text: Optional[str]) -> Optional[str]:
    """Text that is safe to store: no NUL characters."""
    if text and "\x00" in text:
        return text.replace("\x00", "\ufffd")
    return text


def cap_output_text(text: Optional[str]) -> str:
    """Apply the per-run output limit to text that arrived in one piece (remote agent, WinRM)."""
    if not text:
        return text or ""
    text = clean_text(str(text)) or ""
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
        # Set when a stop is asked for, so a run that has no local process (a remote agent call) can react.
        self.cancel_event: asyncio.Event = asyncio.Event()
        # Windows Job Object holding the job's whole process tree (None elsewhere, or if it could not be made).
        self.job_object: Optional["WindowsJobObject"] = None
        # Called (in a worker thread) to stop work that runs somewhere this process cannot reach with a signal:
        # the script on a WinRM / SSH target, or the real process behind a Run-As wrapper.
        self.remote_stop: Optional[Any] = None
        # False when a stop was asked for but nothing could confirm the work really stopped.
        self.stop_confirmed: bool = True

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


class WindowsJobObject:
    """
    A Windows Job Object around one run's process tree.

    The scheduler holds the only handle and the job is created kill-on-close, so if the scheduler dies (a
    crash, a forced restart) Windows ends the job's processes with it instead of leaving them running with
    nobody watching. It also lets a stop end the whole tree at once, including grandchildren whose parent has
    already exited (which taskkill /T cannot find), and carries the optional memory and process-count limits.
    Everything here is best effort: when a call fails the run goes on without the job object.
    """

    _KILL_ON_JOB_CLOSE = 0x2000
    _LIMIT_ACTIVE_PROCESS = 0x0008
    _LIMIT_JOB_MEMORY = 0x0200
    _EXTENDED_LIMIT_INFORMATION = 9

    def __init__(self) -> None:
        self.handle = None
        if not IS_WINDOWS:
            return
        try:
            import ctypes
            from ctypes import wintypes
            self._ctypes = ctypes
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.CreateJobObjectW.restype = wintypes.HANDLE
            k32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
            k32.OpenProcess.restype = wintypes.HANDLE
            k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            k32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
            k32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
            k32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
            k32.CloseHandle.argtypes = [wintypes.HANDLE]
            self._k32 = k32

            class _Basic(ctypes.Structure):
                _fields_ = [
                    ("PerProcessUserTimeLimit", ctypes.c_int64), ("PerJobUserTimeLimit", ctypes.c_int64),
                    ("LimitFlags", wintypes.DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t),
                    ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", wintypes.DWORD),
                    ("Affinity", ctypes.c_size_t), ("PriorityClass", wintypes.DWORD), ("SchedulingClass", wintypes.DWORD),
                ]

            class _IoCounters(ctypes.Structure):
                _fields_ = [(name, ctypes.c_uint64) for name in (
                    "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
                    "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]

            class _Extended(ctypes.Structure):
                _fields_ = [
                    ("BasicLimitInformation", _Basic), ("IoInfo", _IoCounters),
                    ("ProcessMemoryLimit", ctypes.c_size_t), ("JobMemoryLimit", ctypes.c_size_t),
                    ("PeakProcessMemoryUsed", ctypes.c_size_t), ("PeakJobMemoryUsed", ctypes.c_size_t),
                ]

            self._Extended = _Extended
            handle = k32.CreateJobObjectW(None, None)
            if not handle:
                return
            self.handle = handle
            if not self._set_limits(kill_on_close=True):
                self._k32.CloseHandle(handle)
                self.handle = None
        except Exception as exc:  # no job object: the run still works, with taskkill as the fallback
            logger.debug("Job object not available: %s", exc)
            self.handle = None

    def _set_limits(self, kill_on_close: bool) -> bool:
        info = self._Extended()
        flags = self._KILL_ON_JOB_CLOSE if kill_on_close else 0
        if settings.JOB_MAX_MEMORY_MB > 0:
            flags |= self._LIMIT_JOB_MEMORY
            info.JobMemoryLimit = settings.JOB_MAX_MEMORY_MB * 1024 * 1024
        if settings.JOB_MAX_PROCESSES > 0:
            flags |= self._LIMIT_ACTIVE_PROCESS
            info.BasicLimitInformation.ActiveProcessLimit = settings.JOB_MAX_PROCESSES
        info.BasicLimitInformation.LimitFlags = flags
        return bool(self._k32.SetInformationJobObject(
            self.handle, self._EXTENDED_LIMIT_INFORMATION, self._ctypes.byref(info), self._ctypes.sizeof(info)))

    def assign(self, pid: Optional[int]) -> bool:
        if not self.handle or not pid:
            return False
        try:
            # PROCESS_SET_QUOTA | PROCESS_TERMINATE
            proc = self._k32.OpenProcess(0x0100 | 0x0001, False, int(pid))
            if not proc:
                return False
            try:
                return bool(self._k32.AssignProcessToJobObject(self.handle, proc))
            finally:
                self._k32.CloseHandle(proc)
        except Exception as exc:
            logger.debug("Could not put pid %s in a job object: %s", pid, exc)
            return False

    def terminate(self) -> bool:
        """Ends every process in the job. True when Windows accepted the request."""
        if not self.handle:
            return False
        try:
            return bool(self._k32.TerminateJobObject(self.handle, 1))
        except Exception:
            return False

    def release(self, kill: bool) -> None:
        """
        Lets go of the job at the end of a run. After a normal end the processes still in it are left alone (a
        script may start a long-lived helper on purpose); after a timeout or a stop they are ended.
        """
        if not self.handle:
            return
        try:
            if kill:
                self._k32.TerminateJobObject(self.handle, 1)
            else:
                self._set_limits(kill_on_close=False)
            self._k32.CloseHandle(self.handle)
        except Exception:
            pass
        self.handle = None


# JOB_LOWER_PRIORITY: how much lower than the server a job process runs (POSIX nice increment).
JOB_NICE_INCREMENT = 5


def job_spawn_priority_kwargs(is_windows: bool) -> Dict[str, Any]:
    """Process-creation arguments that start a job below normal priority (see JOB_LOWER_PRIORITY)."""
    if not settings.JOB_LOWER_PRIORITY:
        return {}
    if is_windows:
        return {"creationflags": getattr(subprocess, "BELOW_NORMAL_PRIORITY_CLASS", 0x00004000)}
    return {"preexec_fn": _posix_resource_limits}


def file_sha256(path: Path) -> Optional[str]:
    """SHA-256 of a file's bytes, or None when it cannot be read."""
    import hashlib
    try:
        digest = hashlib.sha256()
        with open(path, "rb") as handle:
            for block in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(block)
        return digest.hexdigest()
    except OSError:
        return None


def _posix_resource_limits() -> None:
    """Runs in the child before the job starts (POSIX): lower priority and the optional memory and process-count limits."""
    if settings.JOB_LOWER_PRIORITY:
        try:
            os.nice(JOB_NICE_INCREMENT)
        except Exception:
            pass
    try:
        import resource
        if settings.JOB_MAX_MEMORY_MB > 0:
            limit = settings.JOB_MAX_MEMORY_MB * 1024 * 1024
            resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
        if settings.JOB_MAX_PROCESSES > 0:
            resource.setrlimit(resource.RLIMIT_NPROC, (settings.JOB_MAX_PROCESSES, settings.JOB_MAX_PROCESSES))
    except Exception:
        pass


def terminate_process_tree(process: Optional[asyncio.subprocess.Process], job_object: Optional[WindowsJobObject] = None) -> bool:
    """
    Stops a job's process tree. Returns True when the stop could be confirmed (the job object accepted it, or
    the kill command reported success), False when it was only attempted. This call can block for up to 20
    seconds (taskkill), so async callers run it in a worker thread.
    """
    confirmed = False
    if job_object is not None and job_object.terminate():
        confirmed = True
    if not process or process.returncode is not None:
        return confirmed or process is not None
    try:
        if IS_WINDOWS and process.pid:
            done = subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(process.pid)],
                capture_output=True,
                check=False,
                timeout=20,
            )
            confirmed = confirmed or done.returncode == 0
        elif not IS_WINDOWS and process.pid:
            try:
                os.killpg(os.getpgid(process.pid), signal.SIGKILL)
                confirmed = True
            except Exception:
                process.kill()
                confirmed = True
        else:
            process.kill()
            confirmed = True
    except Exception as kill_err:
        logger.warning(f"Process tree termination warning (pid={ getattr(process, 'pid', None) }): {kill_err}")
    return confirmed


def _stop_session_work(sess: "LiveRunSession") -> None:
    """Worker-thread half of a stop: end the local process tree, then whatever runs out of reach of a signal."""
    confirmed = True
    if sess.process is not None or sess.job_object is not None:
        confirmed = terminate_process_tree(sess.process, sess.job_object)
    stopper = sess.remote_stop
    if stopper is not None:
        try:
            confirmed = bool(stopper()) and confirmed
        except Exception as exc:
            logger.warning("Run %s: the remote side of the stop failed: %s", sess.run_id, exc)
            confirmed = False
    if not confirmed:
        sess.stop_confirmed = False
        sess.stderr_buf.append(
            "\n[NexusOrchestrator] The stop was requested but could not be confirmed: the work may still be "
            "running where it was started. Check the target server.\n"
        )


def cancel_live_run(run_id: int, actor: str = "operator") -> bool:
    """
    Asks an active run to stop. Returns False when this process is not running that run (so the caller does
    not report a stop that never happened). The kill itself runs in a worker thread: taskkill can take many
    seconds and this is called from the event loop that also serves the console.
    """
    sess = _LIVE_RUNS.get(run_id)
    if not sess or sess.finished:
        return False
    sess.cancel_requested = True
    sess.cancelled_by = actor
    sess.status = "cancelled"
    sess.stderr_buf.append(f"\n[NexusOrchestrator] Stop/Cancel requested by {actor} — terminating process tree...\n")
    sess.notify_update()
    try:
        sess.cancel_event.set()
    except Exception:
        pass
    if sess.job_object is not None:
        # Immediate and cheap: ends the whole tree before the slower taskkill pass in the thread below.
        sess.job_object.terminate()
    import threading
    threading.Thread(target=_stop_session_work, args=(sess,), name=f"stop-run-{run_id}", daemon=True).start()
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
    # For SSH jobs: a private key held in the vault credential's extra settings ("private_key"). Used for this
    # run only, so the login does not depend on a key file kept in the service account's own profile.
    ssh_private_key: Optional[str] = None

    @property
    def qualified_name(self) -> str:
        if self.domain and self.domain.upper() not in ("SIMULATE", "LOCAL"):
            return f"{self.domain}\\{self.username}"
        return self.username


# Runs ON the remote Windows server for an inline/uploaded .bat: writes the text to a temp .bat, runs it with
# cmd, deletes it, and returns the output plus a final marker line carrying the batch file's exit code.
_WINRM_BATCH_REMOTE_BLOCK = r"""
param($code, [string[]]$batchArgs, $jobEnv)
"__NEXUS_PID__:$PID"
if ($jobEnv) { foreach ($k in @($jobEnv.Keys)) { [Environment]::SetEnvironmentVariable([string]$k, [string]$jobEnv[$k], 'Process') } }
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
    foreach ($pair in @(@($so.Result, ''), @($se.Result, '__NEXUS_ERR__:'))) {
        if ($pair[0]) { foreach ($l in ($pair[0] -split "`r?`n")) { if ($l -ne '') { $pair[1] + $l } } }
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
# The job's variables (NEXUS_CRED_*, PARAM_*, TRIGGER_FILE_*, its own) travel in a private file, never on a command line.
$jobEnv = @{}
if ($env:_NEXUS_WINRM_ENV_FILE) {
    $envObj = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($env:_NEXUS_WINRM_ENV_FILE))
    foreach ($p in $envObj.PSObject.Properties) { $jobEnv[$p.Name] = [string]$p.Value }
}
"""

# Runs ON the remote Windows server for PowerShell text or a script that already exists there. The script is
# run the way a local job is: under its own powershell.exe process. That is what makes `exit 3` come back as
# exit code 3; a script block run inside the remoting session loses it, and the run was recorded as a success.
# Inline text is handed to that process on its standard input (as one base64 line, so any characters and any
# length survive); nothing is written to disk on the target, where policy often forbids running scripts from
# a profile or temp folder. The first line reports the remote host process, so a stop or a timeout here can
# end the work there; the last line carries the exit code.
_WINRM_PS_REMOTE_BLOCK = r"""
param([string]$kind, [string]$text, [string[]]$scriptArgs, $jobEnv)
$ErrorActionPreference = 'Continue'
"__NEXUS_PID__:$PID"
if ($jobEnv) { foreach ($k in @($jobEnv.Keys)) { [Environment]::SetEnvironmentVariable([string]$k, [string]$jobEnv[$k], 'Process') } }
$exe = if ($PSVersionTable.PSEdition -eq 'Core') { Join-Path $PSHOME 'pwsh' } else { Join-Path $PSHOME 'powershell.exe' }
$global:LASTEXITCODE = 0
if ($kind -eq 'inline') {
    $codeB64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($text))
    $argB64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject @($scriptArgs) -Compress)))
    $boot = "`$nxA=@(); foreach(`$nxI in (ConvertFrom-Json ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('$argB64'))))){`$nxA+=[string]`$nxI}; " +
            "& ([ScriptBlock]::Create([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('$codeB64')))) @nxA; exit 0"
    $boot | & $exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command - 2>&1 | ForEach-Object { if ($_ -is [System.Management.Automation.ErrorRecord]) { "__NEXUS_ERR__:" + $_ } else { "$_" } }
} elseif ($text -match '\.ps1$') {
    & $exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $text @scriptArgs 2>&1 | ForEach-Object { if ($_ -is [System.Management.Automation.ErrorRecord]) { "__NEXUS_ERR__:" + $_ } else { "$_" } }
} else {
    & $text @scriptArgs 2>&1 | ForEach-Object { if ($_ -is [System.Management.Automation.ErrorRecord]) { "__NEXUS_ERR__:" + $_ } else { "$_" } }
}
$code = 0
if ($null -ne $LASTEXITCODE) { $code = [int]$LASTEXITCODE }
"__NEXUS_EXIT__:" + $code
"""

# Local end of every WinRM wrapper: passes the remote output through as it arrives, keeps the two marker
# lines out of it, notes the remote process id in a file for the stop path, and exits with the remote exit
# code. A remote run that never reported an exit code did not finish, so it is a failure, not a success.
_WINRM_LOCAL_TAIL = r"""
if ($cred) { $invokeParams['Credential'] = $cred }
$script:nexusExit = $null
Invoke-Command @invokeParams | ForEach-Object {
    $line = [string]$_
    if ($line -like '__NEXUS_PID__:*') {
        if ($env:_NEXUS_WINRM_PID_FILE) {
            try { [IO.File]::WriteAllText($env:_NEXUS_WINRM_PID_FILE, ($line -replace '__NEXUS_PID__:', '')) } catch { }
        }
    } elseif ($line -like '__NEXUS_EXIT__:*') {
        $script:nexusExit = [int]($line -replace '__NEXUS_EXIT__:', '')
    } elseif ($line.StartsWith('__NEXUS_ERR__:')) {
        [Console]::Error.WriteLine($line.Substring(14))   # the remote's stderr stays on stderr
    } else {
        Write-Output $line
    }
}
if ($null -eq $script:nexusExit) {
    [Console]::Error.WriteLine('[NexusOrchestrator] The remote script ended without reporting an exit code (it was interrupted or the session was lost). Recorded as a failure.')
    exit 1
}
exit $script:nexusExit
"""

# Inline / uploaded .bat text: runs under cmd on the remote (see _WINRM_BATCH_REMOTE_BLOCK).
_WINRM_WRAPPER_BATCH = _WINRM_CRED_PREAMBLE + r"""
$sb = [ScriptBlock]::Create($env:_NEXUS_WINRM_BLOCK)
$invokeParams = @{
    ComputerName = $env:_NEXUS_WINRM_HOST
    ScriptBlock  = $sb
    ArgumentList = @($code, [string[]]$jobArgs, $jobEnv)
}
""" + _WINRM_LOCAL_TAIL

# Inline / uploaded PowerShell text: written to a temp .ps1 on the remote and run there as a script file.
_WINRM_WRAPPER_INLINE = _WINRM_CRED_PREAMBLE + r"""
$invokeParams = @{
    ComputerName = $env:_NEXUS_WINRM_HOST
    ScriptBlock  = {""" + _WINRM_PS_REMOTE_BLOCK + r"""}
    ArgumentList = @('inline', $code, [string[]]$jobArgs, $jobEnv)
}
""" + _WINRM_LOCAL_TAIL

# A script that already exists on the remote server: called by path with each argument passed separately.
_WINRM_WRAPPER_REMOTE_PATH = _WINRM_CRED_PREAMBLE + r"""
$invokeParams = @{
    ComputerName = $env:_NEXUS_WINRM_HOST
    ScriptBlock  = {""" + _WINRM_PS_REMOTE_BLOCK + r"""}
    ArgumentList = @('path', $env:_NEXUS_WINRM_REMOTE_PATH, [string[]]$jobArgs, $jobEnv)
}
""" + _WINRM_LOCAL_TAIL

# Ends the remote host process (and everything it started) that a WinRM job reported. Used by Stop and on a
# timeout: killing only the local wrapper leaves the script running on the target server.
_WINRM_KILL_WRAPPER = _WINRM_CRED_PREAMBLE + r"""
$invokeParams = @{
    ComputerName = $env:_NEXUS_WINRM_HOST
    ScriptBlock  = { param($p) & taskkill.exe /F /T /PID $p 2>&1 | Out-Null; "__NEXUS_KILL__:$LASTEXITCODE" }
    ArgumentList = @([int]$env:_NEXUS_WINRM_KILL_PID)
}
if ($cred) { $invokeParams['Credential'] = $cred }
$lines = @(Invoke-Command @invokeParams)
if (($lines | Where-Object { ([string]$_) -eq '__NEXUS_KILL__:0' })) { exit 0 }
exit 1
"""

# Starts the job's process as another Windows account.
#  - The child's environment is built here, the same way on Windows PowerShell 5.1 and PowerShell 7. Left to
#    the defaults, 5.1 gives the child none of the job's variables (NEXUS_CRED_*, PARAM_*, TRIGGER_FILE_*) and
#    7 gives it the SERVICE account's profile and temp folders.
#  - The other account gets its own profile folders when its profile exists, and a temp folder of its own.
#  - Output is copied through as it is produced (a live console, and nothing lost on a timeout) instead of
#    being held in memory until the job ends.
#  - The real process id is written to a file so a stop can end it, not only this wrapper.
# With no Run-As user name (tests only) the process is started as the current account.
_RUNAS_WRAPPER = r"""
$ErrorActionPreference = 'Stop'
$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = $env:_NEXUS_RUNAS_EXE
$psi.Arguments = $env:_NEXUS_RUNAS_ARGS
$psi.WorkingDirectory = $env:_NEXUS_RUNAS_CWD
$psi.UseShellExecute = $false
$psi.RedirectStandardOutput = $true
$psi.RedirectStandardError = $true
$psi.CreateNoWindow = $true
# Plain assignment on purpose: taking this value from an 'if' expression makes PowerShell unroll the
# collection into a list of pairs, and every removal below then silently does nothing.
$envBlock = $psi.EnvironmentVariables
foreach ($n in @($envBlock.Keys)) { if ($n -like '_NEXUS_RUNAS_*') { [void]$envBlock.Remove($n) } }
# This process runs with the server's own search paths; the job's values go to the job's process only.
foreach ($n in @('PSModulePath', 'PATH', 'PATHEXT', 'COMSPEC')) {
    $v = [Environment]::GetEnvironmentVariable('_NEXUS_RUNAS_JOB_' + $n)
    if ($null -ne $v) { $envBlock[$n] = $v }
}
if ($env:_NEXUS_RUNAS_USER) {
    if ($env:_NEXUS_RUNAS_DOMAIN) { $psi.Domain = $env:_NEXUS_RUNAS_DOMAIN }
    $psi.UserName = $env:_NEXUS_RUNAS_USER
    $psi.Password = ConvertTo-SecureString $env:_NEXUS_RUNAS_PASS -AsPlainText -Force
    $psi.LoadUserProfile = $true
    foreach ($n in @('USERPROFILE', 'APPDATA', 'LOCALAPPDATA', 'HOMEDRIVE', 'HOMEPATH', 'USERNAME', 'USERDOMAIN', 'USERDNSDOMAIN', 'TEMP', 'TMP')) {
        if ($envBlock.ContainsKey($n)) { [void]$envBlock.Remove($n) }
    }
    $envBlock['USERNAME'] = $env:_NEXUS_RUNAS_USER
    if ($env:_NEXUS_RUNAS_DOMAIN) { $envBlock['USERDOMAIN'] = $env:_NEXUS_RUNAS_DOMAIN }
    try {
        $acct = if ($env:_NEXUS_RUNAS_DOMAIN) { New-Object System.Security.Principal.NTAccount($env:_NEXUS_RUNAS_DOMAIN, $env:_NEXUS_RUNAS_USER) }
                else { New-Object System.Security.Principal.NTAccount($env:_NEXUS_RUNAS_USER) }
        $sid = $acct.Translate([System.Security.Principal.SecurityIdentifier]).Value
        $prof = (Get-ItemProperty -LiteralPath ("HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\" + $sid) -ErrorAction Stop).ProfileImagePath
        if ($prof -and (Test-Path -LiteralPath $prof)) {
            $envBlock['USERPROFILE'] = $prof
            $envBlock['APPDATA'] = Join-Path $prof 'AppData\Roaming'
            $envBlock['LOCALAPPDATA'] = Join-Path $prof 'AppData\Local'
            $envBlock['HOMEDRIVE'] = [IO.Path]::GetPathRoot($prof).TrimEnd('\')
            $envBlock['HOMEPATH'] = $prof.Substring([IO.Path]::GetPathRoot($prof).TrimEnd('\').Length)
        }
    } catch { }
    if ($env:_NEXUS_RUNAS_TEMP) { $envBlock['TEMP'] = $env:_NEXUS_RUNAS_TEMP; $envBlock['TMP'] = $env:_NEXUS_RUNAS_TEMP }
}
$proc = [System.Diagnostics.Process]::Start($psi)
if ($env:_NEXUS_RUNAS_PID_FILE) {
    try { [IO.File]::WriteAllText($env:_NEXUS_RUNAS_PID_FILE, [string]$proc.Id) } catch { }
}
$stdout = [Console]::OpenStandardOutput()
$stderr = [Console]::OpenStandardError()
$outTask = $proc.StandardOutput.BaseStream.CopyToAsync($stdout, 4096)
$errTask = $proc.StandardError.BaseStream.CopyToAsync($stderr, 4096)
$proc.WaitForExit()
# A helper the job left running can keep the pipes open; do not wait for it for ever.
try { [void][System.Threading.Tasks.Task]::WaitAll(@($outTask, $errTask), 5000) } catch { }
$stdout.Flush(); $stderr.Flush()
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
        # Hash of the script FILE as read when the run started (None for inline code or a file not read here).
        self.script_file_sha256: Optional[str] = None


# The server's own secrets (loaded from .env into os.environ). Job scripts must never inherit these: a script
# that could read AUTH_SECRET_KEY could forge an administrator session, and ENCRYPTION_MASTER_KEY opens the vault.
_SERVER_SECRET_ENV_NAMES = frozenset({
    "ENCRYPTION_MASTER_KEY", "AUTH_SECRET_KEY", "AGENT_SHARED_SECRET", "AGENT_SECRETS", "DEFAULT_ADMIN_PASSWORD",
    "DATABASE_URL", "ANTHROPIC_API_KEY", "OIDC_CLIENT_SECRET", "ENCRYPTION_MASTER_KEY_PREVIOUS", "AD_LDAP_BIND_PASSWORD",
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
        if "%" in a:
            # cmd expands %NAME% even inside double quotes (an argument could read NEXUS_CRED_* from the
            # environment); ^% outside the quotes is a literal percent sign.
            parts.append("^%".join('"' + piece.replace('"', '""') + '"' for piece in a.split("%")))
        elif a == "" or _CMD_NEEDS_QUOTING.search(a):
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


class StreamRedactor:
    """
    Masks secrets in a stream of output that arrives in pieces.

    Masking each piece on its own misses a secret that happens to be cut in two by a read boundary (and breaks a
    multi-byte character cut the same way). This decodes incrementally and holds back the end of the text only
    while it could still be the start of a secret, so ordinary output reaches the live console without delay.
    """

    def __init__(self, secrets_list: Optional[List[str]]):
        self._secrets = sorted({s for s in (secrets_list or []) if s and len(s) >= 3}, key=len, reverse=True)
        self._decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        self._pending = ""

    def _held_length(self, text: str) -> int:
        """Length of the longest ending of `text` that is the beginning (but not the whole) of some secret."""
        held = 0
        for secret in self._secrets:
            window = min(len(secret) - 1, len(text))
            if window <= held:
                continue
            start = len(text) - window
            pos = text.find(secret[0], start)
            while pos != -1:
                size = len(text) - pos
                if size <= held:
                    break
                if secret.startswith(text[pos:]):
                    held = size
                    break
                pos = text.find(secret[0], pos + 1)
        return held

    def feed(self, chunk: bytes) -> str:
        text = _redact_secrets(self._pending + self._decoder.decode(chunk), self._secrets)
        held = self._held_length(text)
        self._pending = text[len(text) - held:] if held else ""
        return text[:len(text) - held] if held else text

    def flush(self) -> str:
        """Whatever is still held, once the stream has ended (or the job was stopped)."""
        text = _redact_secrets(self._pending + self._decoder.decode(b"", final=True), self._secrets)
        self._pending = ""
        return text


JOB_EXECUTION_MODES = ("local", "remote_agent", "remote_winrm", "remote_ssh")
# What a remote agent may report as a run's outcome. Anything else is recorded as failed: the value is stored
# and shown in the console, so it must never be free text chosen by another machine.
AGENT_RUN_STATUSES = ("success", "failed", "timeout", "cancelled")
_LOCAL_HOSTS = ("localhost", "127.0.0.1", "::1", "[::1]")
# A host name, an IP address (v4 or bracketed / bare v6), optionally "user@" in front for SSH. It cannot start
# with "-" (ssh would read it as an option, and -oProxyCommand=... runs a program on the scheduler) and cannot
# hold spaces or shell characters.
_HOST_RE = re.compile(r"^[A-Za-z0-9_\[][A-Za-z0-9_.\-:\[\]]*$")
_SSH_USER_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.\-\\$]*$")
_SHELL_META = re.compile(r"[;|&$`<>\r\n\"']")


def target_server_problem(execution_mode: Optional[str], target_server: Optional[str]) -> Optional[str]:
    """Why a target server value is not acceptable for a mode, or None when it is. Used when a job is saved
    and again when it runs (the value can come from a {{variable}})."""
    mode = (execution_mode or "local").strip().lower()
    server = (target_server or "").strip()
    if not server or mode in ("local", "remote_agent"):
        return None   # an agent target is a URL and is checked by app.transport
    if len(server) > 255:
        return "The target server name is too long."
    user, sep, host = server.rpartition("@")
    if sep and mode != "remote_ssh":
        return f"The target server '{server}' may not contain '@' for {mode}."
    if sep and not _SSH_USER_RE.match(user):
        return f"The login name in target server '{server}' is not a valid account name."
    if not _HOST_RE.match(host) or host.startswith("-"):
        return (f"The target server '{server}' is not a host name or IP address. It may hold letters, digits, "
                "dots and hyphens only, and may not start with a hyphen.")
    return None


def purge_stale_temp_files(max_age_hours: float = 26.0) -> int:
    """
    Removes leftover job temp files and per-run folders (inline scripts, wrappers). They are deleted when a
    run ends, but a crash or a killed service leaves them behind, and an inline script can contain a templated
    secret. Only items older than the longest possible run are removed, so a job that is still running keeps
    its script.
    """
    removed = 0
    cutoff = time.time() - max_age_hours * 3600
    try:
        entries = list(Path(settings.TEMP_DIR).iterdir())
    except OSError:
        return 0
    for entry in entries:
        try:
            if entry.stat().st_mtime >= cutoff:
                continue
            if entry.is_file() and entry.name.startswith("tmp"):
                entry.unlink()
                removed += 1
            elif entry.is_dir() and entry.name.startswith("run"):
                shutil.rmtree(entry, ignore_errors=True)
                removed += 1
        except OSError:
            continue
    return removed


def _make_run_dir(run_id: Optional[int]) -> Path:
    """
    A folder for one run's temp files that only the server's account can open. (mkdtemp creates it owner-only
    on POSIX and, since Python 3.12.4, on Windows too.) One shared temp folder let any job account read every
    other job's inline script, including scripts with a templated vault secret in them.
    """
    run_dir = Path(tempfile.mkdtemp(prefix=f"run{run_id if run_id is not None else 0}_", dir=settings.TEMP_DIR))
    if not IS_WINDOWS:
        try:
            os.chmod(run_dir, 0o700)
        except OSError:
            pass
    return run_dir


def _grant_run_dir(run_dir: Path, run_as: "RunAsAccount") -> None:
    """Lets the Run-As account (and nobody else) use this run's folder: it reads its script there and uses it
    as its temp folder."""
    if not IS_WINDOWS:
        return
    done = subprocess.run(
        ["icacls", str(run_dir), "/grant", f"{run_as.qualified_name}:(OI)(CI)M"],
        capture_output=True, text=True, timeout=30,
    )
    if done.returncode != 0:
        raise RuntimeError(
            f"Could not give the Run-As account {run_as.qualified_name} access to this run's temp folder: "
            f"{(done.stdout or done.stderr or '').strip()[:300]}. The run was not started."
        )


def _private_temp_file(directory: Optional[Path] = None, **kwargs):
    """A job temp file that only the server's account can read (plus the run's own account, see _grant_run_dir)."""
    handle = tempfile.NamedTemporaryFile(dir=str(directory or settings.TEMP_DIR), delete=False, **kwargs)
    if not IS_WINDOWS:
        try:
            os.chmod(handle.name, 0o600)
        except OSError:
            pass
    return handle


class _OnceStopper:
    """Runs a blocking 'stop the far end' action at most once, however many callers ask, and gives them all the
    same answer. A Stop and the run's own clean-up can both reach for it."""

    def __init__(self, action):
        import threading
        self._action = action
        self._lock = threading.Lock()
        self._result: Optional[bool] = None

    def __call__(self) -> bool:
        with self._lock:
            if self._result is None:
                try:
                    self._result = bool(self._action())
                except Exception as exc:
                    logger.warning("Stopping the remote side of a run failed: %s", exc)
                    self._result = False
            return self._result


def _read_pid_file(path: Path) -> Optional[int]:
    try:
        text = Path(path).read_text(encoding="utf-8", errors="ignore").strip().lstrip("\ufeff")
        return int(text) if text.isdigit() else None
    except (OSError, ValueError):
        return None


def _powershell_encoded(script: str) -> str:
    import base64
    return base64.b64encode(script.encode("utf-16-le")).decode("ascii")


def _winrm_remote_stop(ps_exe: str, env: Dict[str, str], pid_file: Path) -> bool:
    """Ends the remote host process a WinRM job reported, and everything under it."""
    pid = _read_pid_file(pid_file)
    if pid is None:
        return False   # the remote side never reported in: nothing known to stop
    kill_env = dict(env, _NEXUS_WINRM_KILL_PID=str(pid))
    done = subprocess.run(
        [ps_exe, "-NoProfile", "-NonInteractive", "-EncodedCommand", _powershell_encoded(_WINRM_KILL_WRAPPER)],
        capture_output=True, text=True, timeout=60, env=kill_env,
    )
    return done.returncode == 0


def _ssh_remote_stop(base_cmd: List[str], holder: Dict[str, Any]) -> bool:
    """Ends the process group of the remote shell an SSH job reported."""
    pid = holder.get("pid")
    if not pid:
        return False
    remote = (
        f"g=$(ps -o pgid= -p {int(pid)} 2>/dev/null | tr -d ' '); "
        f"if [ -n \"$g\" ]; then kill -TERM -- -$g 2>/dev/null; sleep 2; kill -KILL -- -$g 2>/dev/null; fi; "
        f"kill -KILL {int(pid)} 2>/dev/null; true"
    )
    done = subprocess.run(base_cmd + [remote], capture_output=True, text=True, timeout=45)
    return done.returncode == 0


def _local_pid_stop(pid_file: Path) -> bool:
    """Ends the real job process behind a Run-As wrapper (the wrapper itself is ended separately)."""
    pid = _read_pid_file(pid_file)
    if pid is None:
        return True   # the wrapper never started the job
    done = subprocess.run(["taskkill", "/F", "/T", "/PID", str(pid)], capture_output=True, text=True, timeout=30)
    # 128: the process is already gone.
    return done.returncode in (0, 128)


class _LeadingMarkerFilter:
    """Takes one '__NEXUS_PID__:<n>' line off the front of a stream (the remote shell's process id) and passes
    everything else through unchanged."""

    PREFIX = "__NEXUS_PID__:"

    def __init__(self, holder: Dict[str, Any]):
        self._holder = holder
        self._buffer = ""
        self._done = False

    def feed(self, text: str) -> str:
        if self._done:
            return text
        self._buffer += text
        probe = self._buffer[: len(self.PREFIX)]
        if not self.PREFIX.startswith(probe) and not probe.startswith(self.PREFIX):
            self._done = True
            out, self._buffer = self._buffer, ""
            return out
        if "\n" not in self._buffer:
            if len(self._buffer) > 200:
                self._done = True
                out, self._buffer = self._buffer, ""
                return out
            return ""
        line, _, rest = self._buffer.partition("\n")
        self._done = True
        self._buffer = ""
        digits = line[len(self.PREFIX):].strip()
        if line.startswith(self.PREFIX) and digits.isdigit():
            self._holder["pid"] = int(digits)
            return rest
        return line + "\n" + rest

    def flush(self) -> str:
        out, self._buffer = self._buffer, ""
        self._done = True
        return out


def resolve_disk_script_path(
    script_path: str,
    customer_script_folder: Optional[str] = None,
    for_remote: bool = False,
) -> Path:
    """
    Where a script file is on disk, refused if it is one of the server's own files or outside the folders jobs
    may run scripts from (JOB_SCRIPT_ROOTS).

    for_remote: the job runs on another server, where the path may exist only there. Such a path is passed
    through untouched; the checks apply when the file exists HERE, because then the scheduler reads it and
    sends its text to the other server.
    """
    from app.isolation import assert_script_path_allowed
    resolved = _locate_disk_script(script_path, customer_script_folder)
    if for_remote and not resolved.exists():
        return resolved
    assert_script_path_allowed(resolved, customer_script_folder)
    return resolved


def _locate_disk_script(
    script_path: str,
    customer_script_folder: Optional[str] = None
) -> Path:
    """
    Resolves a script stored on disk (supports absolute/UNC paths, relative to Customer's
    default_script_folder, or relative to global SCRIPTS_DIR). The result is fully resolved (links and
    junctions followed), so the path that is checked is the path that is run.
    """
    p = Path(script_path)
    if p.is_absolute():
        try:
            return p.resolve()
        except OSError:
            return p
    if customer_script_folder:
        cust_candidate = Path(customer_script_folder) / p
        if cust_candidate.exists():
            return cust_candidate.resolve()
    return (settings.SCRIPTS_DIR / p).resolve()


async def _agent_post(target_server: str, path: str, payload: Dict[str, Any], timeout: float, max_bytes: int):
    """
    One signed call to a remote agent. Uses app.transport.signed_agent_post when it exists (it binds the
    signature to the agent and the path); otherwise signs with the older helpers. The reply is refused when it
    is larger than max_bytes, before it is held in memory in full.
    """
    import inspect
    from app import transport

    sender = getattr(transport, "signed_agent_post", None)
    if sender is not None:
        try:
            reply = sender(target_server, path, payload, timeout, max_response_bytes=max_bytes)
        except TypeError:
            reply = sender(target_server, path, payload, timeout)
        if inspect.isawaitable(reply):
            reply = await reply
        return reply

    url_base, agent_host = transport.normalize_agent_url(target_server)
    agent_secret = transport.agent_secret_for(agent_host)
    if not agent_secret:
        raise RuntimeError(
            "Remote Nexus Worker Agent execution requires a secret for this agent: an entry in AGENT_SECRETS (or, "
            "with AGENT_ALLOW_SHARED_SECRET=true, AGENT_SHARED_SECRET of >=16 chars, not a placeholder)."
        )
    body = json.dumps(payload).encode("utf-8")
    headers = {"Content-Type": "application/json", **transport.sign_agent_request(agent_secret, body)}
    async with httpx.AsyncClient(timeout=timeout, verify=transport.agent_tls_verify()) as client:
        async with client.stream("POST", f"{url_base}{path}", content=body, headers=headers) as resp:
            chunks: List[bytes] = []
            size = 0
            async for chunk in resp.aiter_bytes():
                size += len(chunk)
                if size > max_bytes:
                    raise RuntimeError(
                        f"Remote agent {agent_host} sent a reply larger than {max_bytes:,} bytes; it was refused."
                    )
                chunks.append(chunk)
            return httpx.Response(resp.status_code, content=b"".join(chunks))


def _agent_reply_limit() -> int:
    if settings.MAX_JOB_OUTPUT_CHARS <= 0:
        return 512 * 1024 * 1024
    return max(8 * 1024 * 1024, settings.MAX_JOB_OUTPUT_CHARS * 10 + 1024 * 1024)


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
    run_id: Optional[int] = None,
) -> ExecutionResult:
    payload = {
        "script_type": script_type,
        "script_path": script_path,
        "script_content": script_content,
        "arguments": arguments,
        "working_dir": working_dir,
        "env_vars": env_vars,
        "timeout_seconds": timeout_seconds,
        # Lets the agent refuse to run the same run twice and lets a stop here reach the run there.
        "run_id": run_id,
    }
    resp = await _agent_post(target_server, "/api/agent/execute", payload, float(timeout_seconds + 15), _agent_reply_limit())
    if resp.status_code != 200:
        # Only the start of the reply: it is stored in the run record, and an arbitrary host chose its text.
        raise RuntimeError(f"Remote agent {target_server} returned HTTP {resp.status_code}: {clean_text(resp.text[:500])}")
    try:
        data = resp.json()
    except ValueError:
        raise RuntimeError(f"Remote agent {target_server} did not reply with JSON.") from None
    if not isinstance(data, dict):
        raise RuntimeError(f"Remote agent {target_server} sent a reply that is not a run result.")

    status = str(data.get("status") or "failed").strip().lower()
    result.exit_code = normalize_exit_code(data.get("exit_code", -1))
    result.stdout = cap_output_text(str(data.get("stdout") or ""))
    result.stderr = cap_output_text(str(data.get("stderr") or ""))
    error_text = data.get("error_message")
    result.error_message = clean_text(str(error_text)[:2000]) if error_text else None
    if status not in AGENT_RUN_STATUSES:
        result.error_message = (
            f"The remote agent reported a status that is not one of {', '.join(AGENT_RUN_STATUSES)}; "
            "the run is recorded as failed."
        )
        status = "failed"
    result.status = status
    result.executed_on_server = target_server
    if data.get("executed_as_user"):
        result.executed_as_user = clean_text(str(data["executed_as_user"])[:200]) or result.executed_as_user
    return result


async def _cancel_on_remote_agent(target_server: str, run_id: Optional[int]) -> bool:
    """Asks the agent to stop a run it is executing for us. True only when the agent says it stopped it."""
    if run_id is None:
        return False
    try:
        resp = await _agent_post(target_server, "/api/agent/cancel", {"run_id": run_id}, 20.0, 1024 * 1024)
        if resp.status_code != 200:
            return False
        try:
            data = resp.json()
        except ValueError:
            return True
        return bool(data.get("stopped", data.get("cancelled", True))) if isinstance(data, dict) else True
    except Exception as exc:
        logger.warning("Could not ask agent %s to stop run %s: %s", target_server, run_id, exc)
        return False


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
    expected_script_sha256: Optional[str] = None,
) -> ExecutionResult:
    """
    Executes a script locally or on a remote server (WinRM, SSH, or Remote Agent),
    with live streaming stdout/stderr capture, 1-click process-tree cancellation,
    optional Windows Domain Run-As credentials, and automatic secret redaction.
    """
    result = ExecutionResult()
    result.started_at = datetime.now(timezone.utc)
    result.status = "running"
    run_dir: Optional[Path] = None
    shell_line: Optional[str] = None  # set only for a local Windows batch job (launched through cmd /c)
    target_script = ""                # the script file or temp file a local run executes
    job_object: Optional[WindowsJobObject] = None
    stopper: Optional[_OnceStopper] = None
    force_kill_leftovers = False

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

    def _cancelled_by() -> str:
        return (live_session.cancelled_by if live_session else None) or "operator"

    try:
        mode = (execution_mode or "local").lower().strip()
        server = (target_server or "").strip()
        args_list = arguments or []
        merged_env_overrides = dict(env_vars or {})

        winscp_exe = find_winscp_executable()
        if winscp_exe and "WINSCP_PATH" not in merged_env_overrides:
            merged_env_overrides["WINSCP_PATH"] = winscp_exe

        from app.isolation import (
            assert_server_path_allowed, local_isolation_error, run_as_not_applied_reason, server_account, will_impersonate,
        )

        # Fail closed instead of quietly running somewhere, or as someone, the job did not name.
        if mode not in JOB_EXECUTION_MODES:
            raise ValueError(
                f"Unknown execution mode '{execution_mode}'. The run was not started. "
                f"Use one of: {', '.join(JOB_EXECUTION_MODES)}."
            )
        if mode != "local" and not server:
            raise RuntimeError(
                f"This job runs remotely ({mode}) but has no target server, on the job or its Client Folder. "
                "The run was not started: it would otherwise have run on the scheduler's own host."
            )
        host_problem = target_server_problem(mode, server)
        if host_problem:
            raise ValueError(host_problem + " The run was not started.")
        runs_here = mode == "local" or (mode in ("remote_winrm", "remote_ssh") and server.lower() in _LOCAL_HOSTS)

        # The run record states the account that really ran the job, not the one that was asked for.
        result.executed_as_user = server_account()
        if run_as:
            merged_env_overrides["NEXUS_RUN_AS_USER"] = run_as.qualified_name
            if runs_here:
                not_applied = run_as_not_applied_reason(run_as)
                if not_applied:
                    raise RuntimeError(not_applied)
        if runs_here:
            # Checked here as well as by the scheduler, on where the job really runs: this is the one place every
            # caller goes through (the scheduler, the worker-agent endpoint, a "remote" job aimed at localhost).
            isolation_problem = local_isolation_error("local", run_as)
            if isolation_problem:
                raise RuntimeError(isolation_problem)

        # ----------------------------------------------------------------------
        # MODE A: REMOTE NEXUS AGENT (HTTP/HTTPS DISPATCH)
        # ----------------------------------------------------------------------
        if mode == "remote_agent":
            # The agent runs the script under its own account and reports it; until it does, say so.
            result.executed_as_user = f"remote agent on {server}"
            result.executed_on_server = server
            # If script is on local disk and not an inline script, optionally read or pass path
            effective_content = script_content
            effective_path = script_path
            if script_path and not script_content:
                local_candidate = resolve_disk_script_path(script_path, customer_script_folder, for_remote=True)
                if local_candidate.exists():
                    effective_content = local_candidate.read_text(encoding="utf-8")
                    effective_path = None

            agent_call = asyncio.ensure_future(_execute_via_remote_agent(
                target_server=server,
                script_type=script_type,
                script_path=effective_path,
                script_content=effective_content,
                arguments=args_list,
                working_dir=working_dir,
                env_vars=merged_env_overrides,
                timeout_seconds=timeout_seconds,
                result=result,
                run_id=run_id,
            ))
            waiters: "set[asyncio.Future[Any]]" = {agent_call}
            stop_wait = None
            if live_session is not None:
                stop_wait = asyncio.ensure_future(live_session.cancel_event.wait())
                waiters.add(stop_wait)
            try:
                # The agent enforces the job's own time limit; the extra time here is for its reply to arrive.
                done, _pending = await asyncio.wait(
                    waiters, timeout=float(timeout_seconds + 30), return_when=asyncio.FIRST_COMPLETED
                )
            finally:
                if stop_wait is not None and not stop_wait.done():
                    stop_wait.cancel()
            if agent_call in done:
                agent_call.result()   # raises what the call raised
                result.stdout = _redact_secrets(result.stdout, redaction_list)
                result.stderr = _redact_secrets(result.stderr, redaction_list)
                return result

            # A stop was asked for, or the agent never answered. Either way tell the agent to stop the run:
            # otherwise the script goes on there while it is recorded here as stopped or timed out.
            stopped = await _cancel_on_remote_agent(server, run_id)
            agent_call.cancel()
            try:
                await agent_call
            except BaseException:
                pass
            unconfirmed = "" if stopped else (
                " The agent did not confirm that the script stopped: it may still be running on "
                f"{server}. Check that server before running the job again."
            )
            if live_session is not None:
                live_session.stop_confirmed = stopped
            if live_session is not None and live_session.cancel_requested:
                result.status = "cancelled"
                result.exit_code = -15
                result.error_message = f"Execution cancelled/stopped by {_cancelled_by()}." + unconfirmed
            else:
                result.status = "timeout"
                result.exit_code = -1
                result.error_message = f"The remote agent did not finish within {timeout_seconds} seconds." + unconfirmed
            return result

        # Resolve working directory
        if working_dir and os.path.exists(working_dir):
            cwd = working_dir
        elif working_dir and runs_here:
            # Running in some other folder would point the script's relative paths at the wrong files.
            raise FileNotFoundError(
                f"Working directory not found: {working_dir}. The run was not started. "
                "Fix the folder on the job or its Client Folder (a network share may be unavailable)."
            )
        elif customer_script_folder and os.path.exists(customer_script_folder):
            cwd = customer_script_folder
        else:
            cwd = str(settings.SCRIPTS_DIR)
        if runs_here and working_dir:
            assert_server_path_allowed(cwd, "working directory", server_acts_on_it=False)

        execution_env = build_job_environment(merged_env_overrides)
        run_dir = await asyncio.to_thread(_make_run_dir, run_id)

        stdin_payload: Optional[bytes] = None
        stderr_filter: Optional[_LeadingMarkerFilter] = None
        stype_low = script_type.lower().strip()

        # ----------------------------------------------------------------------
        # MODE B: REMOTE WINRM (POWERSHELL REMOTING INVOKE-COMMAND)
        # ----------------------------------------------------------------------
        if mode == "remote_winrm" and not runs_here:
            ps_exe = find_powershell_executable()
            if not ps_exe:
                raise RuntimeError("PowerShell is required for WinRM remote execution.")
            result.executed_on_server = server
            if run_as:
                result.executed_as_user = run_as.qualified_name

            # Load script content from disk if script_path was specified locally
            remote_script_body = script_content
            if not remote_script_body and script_path:
                local_file = resolve_disk_script_path(script_path, customer_script_folder, for_remote=True)
                if local_file.exists():
                    remote_script_body = local_file.read_text(encoding="utf-8")

            import json as _json
            execution_env["_NEXUS_WINRM_HOST"] = server
            execution_env["_NEXUS_WINRM_ARGS_LIST"] = _json.dumps([str(a) for a in args_list])
            pid_file = run_dir / "remote.pid"
            execution_env["_NEXUS_WINRM_PID_FILE"] = str(pid_file)
            if run_as:
                execution_env["_NEXUS_WINRM_USER"] = run_as.qualified_name
                execution_env["_NEXUS_WINRM_PASS"] = run_as.password
            winrm_stop_env = dict(execution_env)
            ef = _private_temp_file(run_dir, mode="w", suffix=".winrm-env.json", encoding="utf-8", newline="")
            ef.write(_json.dumps({str(k): str(v) for k, v in merged_env_overrides.items() if v is not None}))
            ef.close()
            execution_env["_NEXUS_WINRM_ENV_FILE"] = str(Path(ef.name).resolve())
            stopper = _OnceStopper(lambda: _winrm_remote_stop(ps_exe, winrm_stop_env, pid_file))

            if remote_script_body:
                # Hand the script text to the wrapper through a temp file (removed with the run's folder).
                cf = _private_temp_file(run_dir, mode="w", suffix=".winrm.txt", encoding="utf-8", newline="")
                cf.write(remote_script_body)
                cf.close()
                execution_env["_NEXUS_WINRM_CODE_FILE"] = str(Path(cf.name).resolve())
                if stype_low == "batch":
                    # Inline / uploaded .bat text must run under cmd on the remote, not as a PowerShell script block.
                    execution_env["_NEXUS_WINRM_BLOCK"] = _WINRM_BATCH_REMOTE_BLOCK
                    wrapper_code = _WINRM_WRAPPER_BATCH
                else:
                    wrapper_code = _WINRM_WRAPPER_INLINE
            else:
                execution_env["_NEXUS_WINRM_REMOTE_PATH"] = script_path or ""
                wrapper_code = _WINRM_WRAPPER_REMOTE_PATH
            wf = _private_temp_file(run_dir, mode="w", suffix=".ps1", encoding="utf-8")
            wf.write(wrapper_code)
            wf.close()
            cmd = [ps_exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", wf.name]

        # ----------------------------------------------------------------------
        # MODE C: REMOTE OPENSSH (SSH TO LINUX OR WINDOWS SERVER)
        # ----------------------------------------------------------------------
        elif mode == "remote_ssh" and not runs_here:
            ssh_exe = shutil.which("ssh")
            if not ssh_exe:
                raise RuntimeError("OpenSSH client ('ssh') not found on scheduler host.")
            result.executed_on_server = server
            if run_as and run_as.username and "@" not in server:
                if not _SSH_USER_RE.match(run_as.username):
                    raise ValueError(
                        f"The Run-As user name '{run_as.username}' is not usable as an SSH login. The run was not started."
                    )
                ssh_target = f"{run_as.username}@{server}"
            else:
                ssh_target = server
            # The remote login is the Run-As user name (the scheduler's own SSH key signs in), or SSH's default.
            result.executed_as_user = (
                run_as.username if (run_as and run_as.username) else f"{server_account()} (SSH default login)"
            )

            policy = settings.SSH_HOST_KEY_POLICY if settings.SSH_HOST_KEY_POLICY in ("yes", "accept-new") else "yes"
            ssh_base = [ssh_exe, "-o", "BatchMode=yes", "-o", f"StrictHostKeyChecking={policy}"]
            if settings.SSH_KNOWN_HOSTS_FILE:
                ssh_base += ["-o", f"UserKnownHostsFile={settings.SSH_KNOWN_HOSTS_FILE}"]
            private_key = getattr(run_as, "ssh_private_key", None) if run_as else None
            if private_key:
                # The key comes from the vault for this run only, in a file nobody else can read.
                kf = _private_temp_file(run_dir, mode="w", suffix=".key", encoding="utf-8", newline="\n")
                kf.write(private_key.replace("\r\n", "\n").rstrip("\n") + "\n")
                kf.close()
                ssh_base += ["-i", kf.name, "-o", "IdentitiesOnly=yes"]
                redaction_list.extend(line.strip() for line in private_key.splitlines() if len(line.strip()) >= 12)
            # "--" ends ssh's own options: whatever the target is, it can only ever be read as a destination.
            ssh_base += ["--", ssh_target]

            # Determine whether script content should be streamed over SSH stdin (inline or local disk file)
            ssh_inline_body = script_content
            if not ssh_inline_body and script_path:
                local_cand = resolve_disk_script_path(script_path, customer_script_folder, for_remote=True)
                if local_cand.exists():
                    ssh_inline_body = local_cand.read_text(encoding="utf-8")

            import base64 as _b64
            import shlex as _shlex
            quoted_args = " ".join(_shlex.quote(a) for a in args_list)
            # The job's variables (NEXUS_CRED_*, PARAM_*, TRIGGER_FILE_*, its own) are not carried by ssh, so they go
            # to the remote shell as the first line of its standard input, never on a command line. shortcut: assumes
            # a POSIX remote shell with base64 (the same assumption bash/shell jobs already made); a Windows
            # OpenSSH target without sh only works for jobs that carry no variables.
            env_exports = "".join(
                f"export {k}={_shlex.quote(str(v))}\n" for k, v in merged_env_overrides.items()
                if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", str(k)) and v is not None
            )
            if ssh_inline_body is not None or env_exports or stype_low in ("bash", "shell"):
                remote_path = (script_path or "").strip()
                if ssh_inline_body is None:
                    if _SHELL_META.search(remote_path):
                        raise ValueError(
                            "The script path for an SSH job may not contain quotes or shell characters "
                            "(; | & $ ` < >). The run was not started."
                        )
                    if " " in remote_path:
                        remote_path = f'"{remote_path}"'
                feeds_body = ssh_inline_body is not None
                inner = {
                    "perl": "perl -" if feeds_body else f"perl {remote_path}",
                    "python": "python3 -" if feeds_body else f"python3 {remote_path}",
                    "bash": 'bash -s --' if feeds_body else f"bash {remote_path}",
                    "shell": 'sh -s --' if feeds_body else f"sh {remote_path}",
                }.get(stype_low, "sh -s --" if feeds_body else remote_path)
                stdin_payload = _b64.b64encode(env_exports.encode("utf-8")) + b"\n"
                if feeds_body:
                    stdin_payload += ssh_inline_body.replace("\r\n", "\n").encode("utf-8")
                # The remote shell reports its process id first (taken out of the output again), so that a stop or a
                # timeout here can end the script there instead of only the local ssh.
                remote_cmd = (
                    f"sh -c 'echo {_LeadingMarkerFilter.PREFIX}$$ >&2; read -r nx_e; "
                    f"eval \"$(printf %s \"$nx_e\" | base64 -d)\"; exec {inner} \"$@\"' nexus {quoted_args}"
                ).strip()
                holder: Dict[str, Any] = {}
                stderr_filter = _LeadingMarkerFilter(holder)
                ssh_stop_base = list(ssh_base)
                stopper = _OnceStopper(lambda: _ssh_remote_stop(ssh_stop_base, holder))
            else:
                remote_path = (script_path or "").strip()
                if _SHELL_META.search(remote_path):
                    raise ValueError(
                        "The script path for an SSH job may not contain quotes or shell characters "
                        "(; | & $ ` < >). The run was not started."
                    )
                if " " in remote_path:
                    remote_path = f'"{remote_path}"'
                interp = {"perl": "perl ", "python": "python3 ", "bash": "bash ", "shell": "sh "}.get(stype_low, "")
                remote_cmd = f"{interp}{remote_path} {quoted_args}".strip()
            cmd = ssh_base + [remote_cmd]

        # ----------------------------------------------------------------------
        # MODE D: LOCAL EXECUTION (WITH OPTIONAL WINDOWS DOMAIN RUN-AS)
        # ----------------------------------------------------------------------
        else:
            result.executed_on_server = server or "localhost"
            should_impersonate = will_impersonate(run_as)
            if should_impersonate and run_as is not None:
                await asyncio.to_thread(_grant_run_dir, run_dir, run_as)
            target_script = ""
            if script_path:
                resolved = resolve_disk_script_path(script_path, customer_script_folder)
                if not resolved.exists():
                    raise FileNotFoundError(f"Script file not found on disk: {resolved}")
                target_script = str(resolved)
            elif script_content:
                if (settings.JOB_SCRIPT_ROOTS or "").strip() and not settings.JOB_ALLOW_INLINE_SCRIPTS:
                    raise PermissionError(
                        "This server only runs script files from its approved folders (JOB_SCRIPT_ROOTS with "
                        "JOB_ALLOW_INLINE_SCRIPTS=false), and this job carries its code inline. The run was not started."
                    )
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
                temp_file = _private_temp_file(
                    run_dir,
                    mode="w",
                    suffix=suffix,
                    encoding="utf-8",
                    newline="\n" if use_unix_lf else None,
                )
                temp_file.write(normalized_code)
                temp_file.flush()
                temp_file.close()
                target_script = str(Path(temp_file.name).resolve())
            else:
                raise ValueError("Either script_path or script_content must be provided.")

            base_cmd = _build_base_command(stype_low, target_script, args_list)
            # Windows batch: hand cmd.exe a command line we quoted ourselves (see build_batch_command_line).
            batch_line: Optional[str] = (
                build_batch_command_line(target_script, args_list) if (stype_low == "batch" and IS_WINDOWS) else None
            )

            if should_impersonate and run_as is not None:
                result.executed_as_user = run_as.qualified_name
                ps_exe = find_powershell_executable()
                if not ps_exe:
                    raise RuntimeError("PowerShell is required for Windows Domain Run-As process invocation.")
                job_temp = run_dir / "tmp"
                job_temp.mkdir(exist_ok=True)
                runas_pid_file = run_dir / "job.pid"
                execution_env["_NEXUS_RUNAS_DOMAIN"] = run_as.domain or ""
                execution_env["_NEXUS_RUNAS_USER"] = run_as.username
                execution_env["_NEXUS_RUNAS_PASS"] = run_as.password
                execution_env["_NEXUS_RUNAS_EXE"] = base_cmd[0]
                execution_env["_NEXUS_RUNAS_ARGS"] = (
                    f'/d /s /c "{batch_line}"' if batch_line is not None else subprocess.list2cmdline(base_cmd[1:])
                )
                execution_env["_NEXUS_RUNAS_CWD"] = cwd
                execution_env["_NEXUS_RUNAS_TEMP"] = str(job_temp)
                execution_env["_NEXUS_RUNAS_PID_FILE"] = str(runas_pid_file)
                stopper = _OnceStopper(lambda: _local_pid_stop(runas_pid_file))

                wf = _private_temp_file(run_dir, mode="w", suffix=".ps1", encoding="utf-8")
                wf.write(_RUNAS_WRAPPER)
                wf.close()
                cmd = [ps_exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", wf.name]
            else:
                cmd = base_cmd
                shell_line = batch_line

        safe_cmd_log = _redact_secrets(" ".join(cmd), redaction_list)
        logger.info(f"Executing ({mode} on {result.executed_on_server} as {result.executed_as_user}): {safe_cmd_log}")

        if live_session and live_session.cancel_requested:
            result.status = "cancelled"
            result.exit_code = -15
            result.error_message = f"Execution cancelled by {_cancelled_by()} before launch."
            return result

        # The script file is hashed here, as close to starting it as this process can get. A pinned job
        # (JOB_SCRIPT_FILE_PIN) is refused when the file is not the one that was approved.
        if script_path and mode == "local" and target_script:
            actual_hash = await asyncio.to_thread(file_sha256, Path(target_script))
            result.script_file_sha256 = actual_hash
            if expected_script_sha256 and actual_hash != expected_script_sha256:
                raise PermissionError(
                    "The script file changed after the job version was approved or first run "
                    f"(expected SHA-256 {expected_script_sha256[:16]}..., found {(actual_hash or 'unreadable')[:16]}...). "
                    "The run was not started. Save and approve the job again to accept the new file."
                )

        popen_kwargs: Dict[str, Any] = {}
        if not IS_WINDOWS:
            popen_kwargs["start_new_session"] = True
            if settings.JOB_MAX_MEMORY_MB > 0 or settings.JOB_MAX_PROCESSES > 0 or settings.JOB_LOWER_PRIORITY:
                popen_kwargs["preexec_fn"] = _posix_resource_limits
        else:
            popen_kwargs.update(job_spawn_priority_kwargs(True))

        wrapper_spawn = "_NEXUS_RUNAS_EXE" in execution_env or "_NEXUS_WINRM_HOST" in execution_env
        if wrapper_spawn:
            # The wrapper runs as the scheduler: it must not start from a folder or search path the job chose.
            runas_wrapper = "_NEXUS_RUNAS_EXE" in execution_env
            for name in ("PSModulePath", "PATH", "PATHEXT", "COMSPEC"):
                key = next((k for k in execution_env if k.upper() == name.upper()), None)
                if key is None:
                    continue
                if runas_wrapper:
                    execution_env["_NEXUS_RUNAS_JOB_" + name] = execution_env[key]
                if name.upper() in {k.upper() for k in os.environ}:
                    execution_env[key] = next(v for k, v in os.environ.items() if k.upper() == name.upper())
                else:
                    del execution_env[key]
            cwd = str(PROJECT_DIR)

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

        if IS_WINDOWS:
            job_object = WindowsJobObject()
            if not job_object.assign(process.pid):
                job_object.release(kill=False)
                job_object = None

        if live_session is not None:
            live_session.process = process
            live_session.pid = process.pid
            live_session.job_object = job_object
            live_session.remote_stop = stopper
            live_session.notify_update()
            if live_session.cancel_requested:
                await asyncio.to_thread(terminate_process_tree, process, job_object)

        # One buffer per stream, shared with the live console when there is one.
        out_buf = live_session.stdout_buf if live_session is not None else OutputBuffer()
        err_buf = live_session.stderr_buf if live_session is not None else OutputBuffer()

        redactors = {False: StreamRedactor(redaction_list), True: StreamRedactor(redaction_list)}
        last_output = [time.monotonic()]

        async def _feed_stdin() -> None:
            if stdin_payload is None or process.stdin is None:
                return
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

        async def _pump_stream(stream: Optional[asyncio.StreamReader], is_err: bool) -> None:
            if stream is None:
                return
            while True:
                chunk = await stream.read(2048)
                if not chunk:
                    break
                last_output[0] = time.monotonic()
                decoded = redactors[is_err].feed(chunk)
                if is_err and stderr_filter is not None and decoded:
                    decoded = stderr_filter.feed(decoded)
                if decoded:
                    (err_buf if is_err else out_buf).append(decoded)
                    if live_session is not None:
                        live_session.notify_update()

        def _flush_streams() -> None:
            """Releases text held back while it might have been the start of a secret."""
            for is_err, redactor in redactors.items():
                tail = redactor.flush()
                if is_err and stderr_filter is not None:
                    tail = (stderr_filter.feed(tail) if tail else "") + stderr_filter.flush()
                if tail:
                    (err_buf if is_err else out_buf).append(tail)

        # The script text for an SSH job goes down stdin; that write is part of the run and inside its time limit.
        pump_tasks = [asyncio.ensure_future(_pump_stream(process.stdout, False)),
                      asyncio.ensure_future(_pump_stream(process.stderr, True)),
                      asyncio.ensure_future(_feed_stdin())]

        timed_out = False
        try:
            # Wait for the PROCESS, not for its output pipes to close. A script that exits but leaves a helper
            # running (start /b, nohup ... &) keeps the pipes open; waiting on them turned a finished job into
            # a "timeout" an hour later. process.wait() itself only returns once the pipes are closed, so poll
            # returncode, which asyncio sets the moment the process exits.
            async def _exited() -> None:
                while process.returncode is None:
                    await asyncio.sleep(0.1)
            await asyncio.wait_for(_exited(), timeout=float(timeout_seconds))
        except asyncio.TimeoutError:
            timed_out = True
            await asyncio.to_thread(terminate_process_tree, process, job_object)
            try:
                await asyncio.wait_for(process.wait(), timeout=15)
            except Exception:
                pass

        stop_requested = bool(live_session and live_session.cancel_requested)
        force_kill_leftovers = timed_out or stop_requested
        if force_kill_leftovers and stopper is not None:
            # The local process is gone; now end what it was driving on the other server (or behind Run-As).
            confirmed = await asyncio.to_thread(stopper)
            if not confirmed and live_session is not None:
                live_session.stop_confirmed = False
        elif force_kill_leftovers and mode == "remote_ssh" and not runs_here and live_session is not None:
            # Python, Perl and remote-file runs have no remote stopper: killing the local ssh does not end the
            # script on the other server, so the stop is not confirmed and no retry may start beside it.
            live_session.stop_confirmed = False

        # Collect what is left in the pipes. They normally close with the process; give up once nothing has
        # arrived for a few seconds, which means something the script started is holding them open.
        last_output[0] = time.monotonic()
        idle_limit = 1.5 if force_kill_leftovers else 4.0
        pipes_left_open = False
        while True:
            _done, pending = await asyncio.wait(pump_tasks, timeout=0.25)
            if not pending:
                break
            if time.monotonic() - last_output[0] > idle_limit:
                pipes_left_open = True
                for task in pending:
                    task.cancel()
                await asyncio.gather(*pending, return_exceptions=True)
                break
        _flush_streams()
        if pipes_left_open and not force_kill_leftovers:
            err_buf.append(
                "\n[NexusOrchestrator] The script has ended, but a program it started is still running and holds "
                "its output open. Output after this point is not captured.\n"
            )

        result.exit_code = normalize_exit_code(process.returncode)
        result.stdout = out_buf.text()
        result.stderr = err_buf.text()

        if stop_requested:
            result.status = "cancelled"
            result.error_message = f"Execution cancelled/stopped by {_cancelled_by()}."
            if live_session is not None and not live_session.stop_confirmed:
                result.error_message += " The stop could not be confirmed where the work was running; check the target server."
            if timed_out or result.exit_code is None:
                result.exit_code = -15
        elif timed_out:
            result.status = "timeout"
            result.error_message = f"Job timed out after {timeout_seconds} seconds. Terminating process tree..."
            if live_session is not None and not live_session.stop_confirmed:
                result.error_message += " The stop could not be confirmed on the target server; the script may still be running there."
            logger.warning(result.error_message)
            result.exit_code = -1
        elif result.exit_code == 0:
            result.status = "success"
        else:
            result.status = "failed"
            result.error_message = f"Process exited with non-zero exit code {result.exit_code}"

    except Exception as e:
        force_kill_leftovers = True
        safe_error = clean_text(_redact_secrets(str(e), redaction_list)) or ""
        logger.error(f"Error during job execution: {type(e).__name__}: {safe_error}")
        logger.debug("Job execution traceback", exc_info=True)
        if live_session and live_session.cancel_requested:
            result.status = "cancelled"
            result.error_message = f"Execution cancelled/stopped by {_cancelled_by()}."
            result.exit_code = -15
        else:
            result.status = "failed"
            result.error_message = safe_error
            result.exit_code = -1

    finally:
        result.finished_at = datetime.now(timezone.utc)
        if result.started_at:
            result.duration_seconds = round(
                (result.finished_at - result.started_at).total_seconds(), 3
            )
        if job_object is not None:
            # After a normal end, helpers the script left running on purpose are left alone; after a stop, a
            # timeout or an error everything it started is ended.
            job_object.release(kill=force_kill_leftovers)
        if live_session is not None:
            live_session.finished = True
            live_session.finished_at = result.finished_at
            live_session.status = result.status
            live_session.exit_code = result.exit_code
            live_session.process = None
            live_session.job_object = None
            live_session.remote_stop = None
            live_session.notify_update()
        if run_dir is not None:
            await asyncio.to_thread(shutil.rmtree, run_dir, True)

    return result
