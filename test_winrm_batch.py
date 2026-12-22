"""
Tests the remote-side runner used for inline .bat jobs over WinRM (Windows only; no remote server needed:
the same script block is executed locally). Checks output, arguments, exit code, stderr, temp-file cleanup.

Usage:  python test_winrm_batch.py        Exit code: 0 = all passed, 1 = failures.
"""
import os
import subprocess
import sys
import tempfile
import uuid

from app.executor import _WINRM_BATCH_REMOTE_BLOCK

FAILS = []


def check(name, cond, detail=""):
    print(("PASS  " if cond else "FAIL  ") + name + (f"  [{detail}]" if detail and not cond else ""))
    if not cond:
        FAILS.append(name)


def run_block(bat_text, args):
    env = dict(os.environ, _NX_BLOCK=_WINRM_BATCH_REMOTE_BLOCK, _NX_CODE=bat_text, _NX_ARGS="\x1f".join(args))
    ps = ("$sb=[ScriptBlock]::Create($env:_NX_BLOCK); $a=@(); if($env:_NX_ARGS){$a=@($env:_NX_ARGS -split [char]31)}; "
          "& $sb $env:_NX_CODE ([string[]]$a)")
    r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps], capture_output=True, text=True, env=env, timeout=60)
    lines = [l for l in r.stdout.splitlines()]
    return lines, r.stderr


def main():
    if os.name != "nt":
        print("SKIP  Windows only")
        return
    tag = uuid.uuid4().hex[:8]
    before = {f for f in os.listdir(tempfile.gettempdir()) if f.startswith("nexus_") and f.endswith(".bat")}

    lines, err = run_block(f"@echo off\r\necho host=%COMPUTERNAME%\r\necho arg1=%~1 arg2=%~2\r\nexit /b 0\r\n", ["hello", "two words"])
    check("output is returned", any(l.startswith("host=") for l in lines), lines)
    check("arguments reach the batch file (including one with a space)", any("arg1=hello" in l and "arg2=two words" in l for l in lines), lines)
    check("exit code 0 reported in the marker line", lines and lines[-1] == "__NEXUS_EXIT__:0", lines[-2:])

    lines, err = run_block("@echo off\r\necho failing\r\nexit /b 7\r\n", [])
    check("non-zero exit code is carried back", lines and lines[-1] == "__NEXUS_EXIT__:7", lines)

    lines, err = run_block("@echo off\r\necho to-stderr 1>&2\r\nexit /b 0\r\n", [])
    check("stderr text is captured, marked as stderr", any(l.startswith("__NEXUS_ERR__:") and "to-stderr" in l for l in lines), lines)

    lines, err = run_block(f"@echo off\r\necho tag-{tag}\r\nexit /b 3\r\n", [])
    after = {f for f in os.listdir(tempfile.gettempdir()) if f.startswith("nexus_") and f.endswith(".bat")}
    check("temporary .bat is deleted afterwards", after == before, after - before)

    print(f"\n{len(FAILS)} failure(s)" if FAILS else "\nAll WinRM batch tests passed.")
    sys.exit(1 if FAILS else 0)


if __name__ == "__main__":
    main()
