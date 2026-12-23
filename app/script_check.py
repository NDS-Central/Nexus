"""
Syntax check for scripts typed into the job editor. Parses only - nothing here ever runs
the script, so it is safe to call on every save.

  PowerShell  the language's own parser (reports every error with line and column)
  Python      compile(), in a short-lived child process
  Bash/shell  `bash -n` (parse without executing)
  Batch       cmd.exe has no parse-only mode, so this is a set of common-mistake checks
              that produce warnings, never errors
  Perl        not checked: `perl -c` runs BEGIN blocks and `use` lines, i.e. it executes code

What a pass means: the text is well-formed for the interpreter on THIS server. It does not
prove paths, modules, credentials or logic are right, and a remote target may run a
different interpreter version.
"""
import base64
import json
import logging
import os
import re
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.config import settings

logger = logging.getLogger("scheduler.script_check")

MAX_CHECK_CHARS = 1_000_000
CHECK_TIMEOUT_SECONDS = 30
# At most this many checks at once (each holds a worker thread and a parser process for up to
# CHECK_TIMEOUT_SECONDS). Further requests are told the checker is busy instead of queueing up.
_CHECK_SLOTS = threading.BoundedSemaphore(2)
_PLACEHOLDER = re.compile(r"\{\{[^{}\r\n]+\}\}")


def _issue(line: Optional[int], column: Optional[int], message: str, severity: str = "error") -> Dict[str, Any]:
    return {"line": line, "column": column, "message": message.strip(), "severity": severity}


def _result(status: str, checker: str, issues: Optional[List[Dict[str, Any]]] = None, notes: Optional[List[str]] = None) -> Dict[str, Any]:
    return {"status": status, "checker": checker, "issues": issues or [], "notes": notes or []}


def _mask_placeholders(text: str) -> str:
    """{{NAME}} placeholders are replaced with real values before a run. Swap each for a plain
    word of the same length so the parser sees something valid and columns stay correct."""
    return _PLACEHOLDER.sub(lambda m: "V" * len(m.group(0)), text)


def _write_temp(text: str, suffix: str, unix_newlines: bool = False) -> Path:
    handle = tempfile.NamedTemporaryFile(
        mode="w", suffix=suffix, prefix="syntaxcheck_", dir=settings.TEMP_DIR, delete=False,
        encoding="utf-8", newline="\n" if unix_newlines else None,
    )
    try:
        handle.write(text.replace("\r\n", "\n") if unix_newlines else text)
    finally:
        handle.close()
    return Path(handle.name)


def _remove(path: Optional[Path]) -> None:
    if path is not None:
        try:
            path.unlink()
        except OSError:
            pass


# ------------------------------------------------------------------ Python
# Runs in a short-lived child process, isolated from the environment (-I) and from this folder. The text was
# compiled inside the scheduler process itself before; compile() never runs the script, but CPython warns that
# sufficiently large or deeply nested source can crash the interpreter, and that would have been the scheduler
# and every running job.
_PY_CHECKER = r"""
import json, sys, warnings
with open(sys.argv[1], 'r', encoding='utf-8', newline='') as handle:
    source = handle.read()
out = {"ok": True}
try:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        compile(source, "<script>", "exec", dont_inherit=True)
except SyntaxError as exc:
    out = {"ok": False, "line": exc.lineno, "column": exc.offset, "message": exc.msg or "invalid syntax"}
except (ValueError, RecursionError, MemoryError) as exc:
    out = {"ok": False, "line": None, "column": None, "message": str(exc) or type(exc).__name__}
print("NEXUS_CHECK_RESULT=" + json.dumps(out))
"""


def _check_python(text: str) -> Dict[str, Any]:
    from app.executor import build_job_environment

    checker = f"Python {sys.version_info.major}.{sys.version_info.minor} parser on the scheduler server"
    python_exe = settings.PYTHON_PATH if (settings.PYTHON_PATH and os.path.exists(settings.PYTHON_PATH)) else sys.executable
    temp_path = _write_temp(text, ".txt")
    try:
        proc = subprocess.run(
            [python_exe, "-I", "-c", _PY_CHECKER, str(temp_path.resolve())],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=CHECK_TIMEOUT_SECONDS, env=build_job_environment({}), stdin=subprocess.DEVNULL,
        )
    except subprocess.TimeoutExpired:
        return _result("unavailable", checker, notes=["The Python parser did not answer in time."])
    except OSError as exc:
        return _result("unavailable", checker, notes=[f"The Python parser could not be started: {exc}"])
    finally:
        _remove(temp_path)
    payload = None
    for line in (proc.stdout or "").splitlines():
        if line.startswith("NEXUS_CHECK_RESULT="):
            payload = line.split("=", 1)[1]
    if payload is None:
        # The parser process ended without an answer: the source brought it down. That is a finding about the
        # script, and the scheduler itself was never at risk.
        return _result("errors", checker, [_issue(None, None, "The Python parser could not get through this script (it is too large or too deeply nested).")])
    try:
        found = json.loads(payload)
    except ValueError:
        return _result("unavailable", checker, notes=["The Python parser returned an unreadable answer."])
    if found.get("ok"):
        return _result("ok", checker)
    return _result("errors", checker, [_issue(found.get("line"), found.get("column"), str(found.get("message") or "invalid syntax"))])


# -------------------------------------------------------------- PowerShell
_PS_CHECKER = r"""
$ErrorActionPreference = 'Stop'
$text = [System.IO.File]::ReadAllText($env:_NEXUS_CHECK_FILE)
$tokens = $null; $errs = $null
[void][System.Management.Automation.Language.Parser]::ParseInput($text, [ref]$tokens, [ref]$errs)
$found = @()
foreach ($e in $errs) {
    $found += [pscustomobject]@{ line = $e.Extent.StartLineNumber; column = $e.Extent.StartColumnNumber; message = [string]$e.Message }
}
Write-Output ('NEXUS_CHECK_VERSION=' + $PSVersionTable.PSVersion.ToString())
Write-Output ('NEXUS_CHECK_RESULT=' + (ConvertTo-Json -InputObject $found -Compress))
"""


# `using module <path>` and `using assembly <path>` are resolved by PowerShell's parser WHILE it parses: it
# opens the named module or assembly (a path the script author chooses, including a network path) as the
# account the check runs under, which is the scheduler's own. Those lines are blanked out, keeping line and
# column numbers, before the text reaches the parser. `using namespace` loads nothing and is left alone.
# Matched anywhere, not only at a line start: `;using module \\host\share` and `<#c#>using module ...` load just the
# same. The word is changed to "usxng" (same length, so line and column numbers stay), which parses as an ordinary
# command and loads nothing. `$using:x` and `-using` are not the keyword and are left alone.
_PS_USING_LOAD = re.compile(r"(?<![\$\w-])using(?=(?:[ \t]|`\r?\n|<#.*?#>)+(?:module|assembly|namespace))", re.IGNORECASE)
_PS_USING_LOADING = re.compile(r"(?<![\$\w-])using(?:[ \t]|`\r?\n|<#.*?#>)+(?:module|assembly)\b", re.IGNORECASE)


def _neutralise_using_lines(text: str) -> tuple:
    count = len(_PS_USING_LOADING.findall(text))
    return _PS_USING_LOAD.sub(lambda m: "usxng" if m.group(0).islower() else "USXNG", text), count


def _check_powershell(text: str) -> Dict[str, Any]:
    from app.executor import build_job_environment, find_powershell_executable

    ps_exe = find_powershell_executable()
    if not ps_exe:
        return _result("unavailable", "PowerShell", notes=["PowerShell was not found on the scheduler server, so the script could not be checked."])
    text, using_lines = _neutralise_using_lines(text)
    temp_path = _write_temp(text, ".txt")
    try:
        env = build_job_environment({"_NEXUS_CHECK_FILE": str(temp_path.resolve())})
        encoded = base64.b64encode(_PS_CHECKER.encode("utf-16-le")).decode("ascii")
        proc = subprocess.run(
            [ps_exe, "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=CHECK_TIMEOUT_SECONDS, env=env, stdin=subprocess.DEVNULL,
        )
    except subprocess.TimeoutExpired:
        return _result("unavailable", "PowerShell", notes=["The PowerShell parser did not answer in time."])
    finally:
        _remove(temp_path)

    version, payload = "", None
    for line in (proc.stdout or "").splitlines():
        if line.startswith("NEXUS_CHECK_VERSION="):
            version = line.split("=", 1)[1].strip()
        elif line.startswith("NEXUS_CHECK_RESULT="):
            payload = line.split("=", 1)[1].strip()
    checker = f"PowerShell {version} parser on the scheduler server".replace("  ", " ")
    if payload is None:
        logger.warning("PowerShell syntax check produced no result (exit %s): %s", proc.returncode, (proc.stderr or "")[:400])
        return _result("unavailable", checker, notes=["The PowerShell parser could not be started on the scheduler server."])
    try:
        found = json.loads(payload) if payload else []
    except ValueError:
        return _result("unavailable", checker, notes=["The PowerShell parser returned an unreadable answer."])
    if isinstance(found, dict):
        found = [found]
    issues = [_issue(f.get("line"), f.get("column"), str(f.get("message") or "syntax error")) for f in (found or [])]
    notes = []
    if using_lines:
        notes.append(f"{using_lines} 'using module' / 'using assembly' line(s) were left out of the check: checking "
                     "them would load the named module or assembly on the scheduler server.")
    return _result("errors" if issues else "ok", checker, issues, notes)


# -------------------------------------------------------------- Bash / sh
_SH_ERROR = re.compile(r":\s*line\s+(\d+):\s*(.*)$")


def _check_shell(text: str, script_type: str) -> Dict[str, Any]:
    from app.executor import IS_WINDOWS, build_job_environment, find_bash_executable
    import shutil

    sh_exe = find_bash_executable()
    if not sh_exe and script_type == "shell":
        sh_exe = shutil.which("sh") or ("/bin/sh" if not IS_WINDOWS and os.path.exists("/bin/sh") else None)
    if not sh_exe and not IS_WINDOWS:
        sh_exe = "/bin/bash" if os.path.exists("/bin/bash") else ("/bin/sh" if os.path.exists("/bin/sh") else None)
    name = "Bash" if script_type == "bash" else "Shell"
    if not sh_exe:
        return _result("unavailable", name, notes=[
            "No bash interpreter was found on the scheduler server, so the script could not be checked "
            "(it can still run on a remote Linux target)."
        ])
    temp_path = _write_temp(text, ".sh", unix_newlines=True)
    try:
        proc = subprocess.run(
            [sh_exe, "-n", str(temp_path.resolve())],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=CHECK_TIMEOUT_SECONDS, env=build_job_environment({}), stdin=subprocess.DEVNULL,
        )
    except subprocess.TimeoutExpired:
        return _result("unavailable", name, notes=["The shell did not answer in time."])
    except OSError as exc:
        return _result("unavailable", name, notes=[f"The shell could not be started: {exc}"])
    finally:
        _remove(temp_path)

    checker = f"{os.path.basename(sh_exe)} -n (parse only) on the scheduler server"
    issues: List[Dict[str, Any]] = []
    for line in (proc.stderr or "").splitlines():
        match = _SH_ERROR.search(line)
        if match:
            message = match.group(2).strip()
            # bash repeats the offending source line as a second message: `<text>'
            if message.startswith("`") and issues:
                continue
            issues.append(_issue(int(match.group(1)), None, message))
    if proc.returncode != 0 and not issues:
        issues.append(_issue(None, None, (proc.stderr or "syntax error").strip()[:500]))
    return _result("errors" if issues else "ok", checker, issues)


# ------------------------------------------------------------------ Batch
_BATCH_LABEL = re.compile(r"^\s*:([^\s:+&|<>=,;]+)")
_BATCH_GOTO = re.compile(r"(?i)(?:^|[\s&|(@])goto\s+:?([^\s&|()]+)")
_BATCH_CALL = re.compile(r"(?i)(?:^|[\s&|(@])call\s+:([^\s&|()]+)")
_BATCH_COMMENT = re.compile(r"(?i)^\s*@?(rem(\s|$)|::)")


def _strip_batch_quoted(line: str) -> str:
    """Drop "quoted text" and ^-escaped characters, leaving only structure."""
    out, in_quote, i = [], False, 0
    while i < len(line):
        ch = line[i]
        if ch == "^" and not in_quote:
            i += 2
            continue
        if ch == '"':
            in_quote = not in_quote
        elif not in_quote:
            out.append(ch)
        i += 1
    return "".join(out)


def _check_batch(text: str) -> Dict[str, Any]:
    checker = "Common-mistake checks (cmd.exe cannot check syntax without running the script)"
    lines = text.splitlines()
    labels = set()
    for raw in lines:
        match = _BATCH_LABEL.match(raw)
        if match and not raw.lstrip().startswith("::"):
            labels.add(match.group(1).lower())

    issues: List[Dict[str, Any]] = []
    depth = 0
    first_open_line: Optional[int] = None
    for number, raw in enumerate(lines, start=1):
        if _BATCH_COMMENT.match(raw):
            continue
        if raw.count('"') % 2 == 1:
            issues.append(_issue(number, None, 'Odd number of " quote marks on this line.', "warning"))
        bare = _strip_batch_quoted(raw)
        for ch in bare:
            if ch == "(":
                if depth == 0:
                    first_open_line = number
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth < 0:
                    issues.append(_issue(number, None, "A ')' here has no matching '(' before it.", "warning"))
                    depth = 0
        for pattern, kind in ((_BATCH_GOTO, "goto"), (_BATCH_CALL, "call")):
            for match in pattern.finditer(bare):
                target = match.group(1).lower()
                if "%" in target or "!" in target or target == "eof":
                    continue  # computed at run time, or the built-in :eof
                if target not in labels:
                    issues.append(_issue(number, None, f"'{kind}' refers to label :{match.group(1)}, which is not defined in this script.", "warning"))
    if depth > 0:
        issues.append(_issue(first_open_line, None, f"{depth} '(' never closed (block opened here has no matching ')').", "warning"))

    notes = ["Batch files have no real syntax checker. These checks catch unbalanced brackets, unbalanced quotes "
             "and jumps to missing labels only; run the job once to be sure."]
    return _result("warnings" if issues else "ok", checker, issues, notes)


# ------------------------------------------------------------------ entry
def check_script_syntax(script_type: str, script_content: Optional[str]) -> Dict[str, Any]:
    stype = (script_type or "").lower().strip()
    text = script_content or ""
    if not text.strip():
        return _result("errors", "none", [_issue(None, None, "The script is empty.")])
    if len(text) > MAX_CHECK_CHARS:
        return _result("unavailable", "none", notes=[f"Script is larger than {MAX_CHECK_CHARS:,} characters; not checked."])

    notes: List[str] = []
    if _PLACEHOLDER.search(text):
        notes.append("{{VARIABLE}} placeholders were treated as plain words; their real values are filled in at run time.")
    masked = _mask_placeholders(text)

    if not _CHECK_SLOTS.acquire(timeout=5):
        return _result("unavailable", stype or "none", notes=[
            "The syntax checker is busy with other checks. Try again in a moment (the job can be saved without it)."
        ])
    try:
        if stype == "python":
            result = _check_python(masked)
        elif stype == "powershell":
            result = _check_powershell(masked)
        elif stype in ("bash", "shell"):
            result = _check_shell(masked, stype)
        elif stype == "batch":
            result = _check_batch(masked)
        elif stype == "perl":
            result = _result("unavailable", "Perl", notes=[
                "Perl scripts are not checked: Perl's own check (perl -c) runs parts of the script, "
                "and this check must never execute anything."
            ])
        else:
            result = _result("unavailable", "none", notes=[f"No syntax check exists for script type '{script_type}'."])
    except Exception as exc:  # a broken checker must never block saving a job
        logger.warning("Syntax check failed for a %s script: %s", stype, exc, exc_info=True)
        result = _result("unavailable", stype or "none", notes=["The syntax check itself failed; the script was not checked."])
    finally:
        _CHECK_SLOTS.release()

    result["issues"].sort(key=lambda i: (i["line"] is None, i["line"] or 0, i["column"] or 0))
    result["notes"] = notes + result["notes"]
    return result
