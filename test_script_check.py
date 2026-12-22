"""
Offline tests for the job editor's "Check syntax" feature. Temp SQLite DB, no server, no network.

Covers: good and bad scripts for each script type, line numbers, {{VARIABLE}} placeholders,
the batch common-mistake checks, script types that are not checked, the HTTP endpoint and its
permission, and - most important - that checking a script never runs it.

PowerShell and bash cases are skipped (reported as SKIP) when that interpreter is not installed.

Usage:  python test_script_check.py        Exit code: 0 = all passed, 1 = failures.
"""
import os
import sys
import tempfile
from pathlib import Path

_TMP_DIR = tempfile.mkdtemp(prefix="nexus_test_syntax_")
os.environ["DATABASE_URL"] = "sqlite:///" + (Path(_TMP_DIR) / "test_syntax.db").as_posix()
os.environ["SMTP_ENABLED"] = "false"
os.environ["SMS_ENABLED"] = "false"
os.environ["LICENSE_ENFORCEMENT"] = "false"
os.environ["AUTH_REQUIRED"] = "false"
# A fixed admin password for the throwaway DB: otherwise init_db() generates one and overwrites the real
# .initial_admin_password.txt in the project folder.
os.environ["DEFAULT_ADMIN_PASSWORD"] = "Throwaway-Test-Admin-Pw-1"

from app.config import settings  # noqa: E402
from app.executor import find_bash_executable, find_powershell_executable  # noqa: E402
from app.script_check import MAX_CHECK_CHARS, check_script_syntax  # noqa: E402

FAILS = []
MARKER = (Path(_TMP_DIR) / "script_was_executed.txt")
MARKER_PATH = MARKER.as_posix()


def check(name, cond, detail=""):
    print(("PASS  " if cond else "FAIL  ") + name + (f"  [{detail}]" if detail and not cond else ""))
    if not cond:
        FAILS.append(name)


def skip(name, why):
    print(f"SKIP  {name}  [{why}]")


def lines_of(result):
    return [i["line"] for i in result["issues"]]


def temp_leftovers():
    return [p.name for p in Path(settings.TEMP_DIR).glob("syntaxcheck_*")]


def test_python():
    good = check_script_syntax("python", "import os\nfor i in range(3):\n    print(i)\n")
    check("python: valid script passes", good["status"] == "ok" and not good["issues"], str(good))
    bad = check_script_syntax("python", "import os\n\ndef f(:\n    pass\n")
    check("python: syntax error is reported", bad["status"] == "errors" and lines_of(bad) == [3], str(bad))
    check("python: error has a column and a message", bool(bad["issues"][0]["column"]) and bool(bad["issues"][0]["message"]))
    indent = check_script_syntax("python", "if True:\nprint('x')\n")
    check("python: indentation error is reported", indent["status"] == "errors" and lines_of(indent) == [2], str(indent))
    crlf = check_script_syntax("python", "import os\r\nprint('ok')\r\n")
    check("python: Windows line endings are fine", crlf["status"] == "ok")
    never = check_script_syntax("python", f"open(r'{MARKER_PATH}', 'w').write('ran')\n")
    check("python: checking does not run the script", never["status"] == "ok" and not MARKER.exists())


def test_powershell():
    if not find_powershell_executable():
        skip("powershell cases", "PowerShell not installed")
        none = check_script_syntax("powershell", "Get-Date")
        check("powershell: reported as not checked when missing", none["status"] == "unavailable")
        return
    good = check_script_syntax("powershell", "param([string]$Name)\nif ($Name) {\n    Write-Host \"Hi $Name\"\n}\n")
    check("powershell: valid script passes", good["status"] == "ok" and not good["issues"], str(good))
    check("powershell: says which parser was used", "PowerShell" in good["checker"] and "scheduler server" in good["checker"], good["checker"])
    bad = check_script_syntax("powershell", "Write-Host 'x'\nif ($a) {\n  Get-Date\nWrite-Host \"unterminated\n")
    check("powershell: errors are reported", bad["status"] == "errors" and len(bad["issues"]) >= 2, str(bad))
    check("powershell: errors carry line numbers, in order", lines_of(bad) == sorted(lines_of(bad)) and 2 in lines_of(bad) and 4 in lines_of(bad), str(lines_of(bad)))
    check("powershell: messages are readable", any("terminator" in i["message"] for i in bad["issues"]), str(bad["issues"]))
    one = check_script_syntax("powershell", "foreach ($x in 1..3 {\n}\n")
    check("powershell: a single error still comes back as a list", one["status"] == "errors" and isinstance(one["issues"], list) and one["issues"][0]["line"] == 1, str(one))
    never = check_script_syntax("powershell", f"Set-Content -Path '{MARKER_PATH}' -Value 'ran'\n")
    check("powershell: checking does not run the script", never["status"] == "ok" and not MARKER.exists())
    uni = check_script_syntax("powershell", "Write-Host 'café ✓'\n")
    check("powershell: non-ASCII text is fine", uni["status"] == "ok", str(uni))


def test_shell():
    if not find_bash_executable():
        skip("bash cases", "bash not installed")
        none = check_script_syntax("bash", "echo hi")
        check("bash: reported as not checked when missing", none["status"] in ("unavailable", "ok"))
        return
    good = check_script_syntax("bash", "#!/bin/bash\nset -e\nif [ -f x ]; then\n  echo hi\nfi\n")
    check("bash: valid script passes", good["status"] == "ok" and not good["issues"], str(good))
    crlf = check_script_syntax("bash", "#!/bin/bash\r\nif [ -f x ]; then\r\n  echo hi\r\nfi\r\n")
    check("bash: Windows line endings are fine (as at run time)", crlf["status"] == "ok", str(crlf))
    bad = check_script_syntax("bash", "if [ -f x ]; then\n  echo hi\n")
    check("bash: unterminated 'if' is reported", bad["status"] == "errors" and bad["issues"][0]["line"], str(bad))
    check("bash: message has no temp file path", "syntaxcheck_" not in bad["issues"][0]["message"], bad["issues"][0]["message"])
    sh = check_script_syntax("shell", "for i in 1 2; do echo $i\n")
    check("shell: unterminated loop is reported", sh["status"] == "errors", str(sh))
    never = check_script_syntax("bash", f"echo ran > '{MARKER_PATH}'\n")
    check("bash: checking does not run the script", never["status"] == "ok" and not MARKER.exists())


def test_batch():
    good = check_script_syntax("batch", "@echo off\nrem a comment with ( and \"\nif exist x (\n  echo \"hi\" ^(note^)\n) else (\n  goto done\n)\ncall :sub arg\n:done\ngoto :eof\n:sub\nexit /b 0\n")
    check("batch: tidy script passes", good["status"] == "ok" and not good["issues"], str(good))
    check("batch: says it is not a real syntax check", any("no real syntax checker" in n for n in good["notes"]))
    bad = check_script_syntax("batch", "@echo off\nif exist x (\n  echo \"hi\ngoto missing\ncall :nosub\ngoto %TARGET%\ngoto :EOF\n")
    msgs = " | ".join(i["message"] for i in bad["issues"])
    check("batch: problems are warnings, never errors", bad["status"] == "warnings" and all(i["severity"] == "warning" for i in bad["issues"]), str(bad))
    check("batch: unclosed bracket found, with the line it opened on", any("never closed" in i["message"] and i["line"] == 2 for i in bad["issues"]), msgs)
    check("batch: unbalanced quote found", any('quote' in i["message"] and i["line"] == 3 for i in bad["issues"]), msgs)
    check("batch: jump to a missing label found", ":missing" in msgs and ":nosub" in msgs, msgs)
    check("batch: computed labels and :eof are not flagged", "TARGET" not in msgs and "eof" not in msgs.lower(), msgs)
    extra = check_script_syntax("batch", "echo done)\n")
    check("batch: stray ')' found", extra["status"] == "warnings" and "no matching" in extra["issues"][0]["message"], str(extra))
    labels = check_script_syntax("batch", "GOTO Done\n:DONE\n")
    check("batch: labels are case-insensitive", labels["status"] == "ok", str(labels))


def test_general():
    perl = check_script_syntax("perl", "print 1;\n")
    check("perl: reported as not checked, with the reason", perl["status"] == "unavailable" and "perl -c" in perl["notes"][0], str(perl))
    odd = check_script_syntax("cobol", "DISPLAY 'x'.")
    check("unknown type: not checked", odd["status"] == "unavailable")
    empty = check_script_syntax("python", "   \n ")
    check("empty script is an error", empty["status"] == "errors" and "empty" in empty["issues"][0]["message"])
    huge = check_script_syntax("python", "x = 1\n" * (MAX_CHECK_CHARS // 6 + 10))
    check("oversized script is not checked", huge["status"] == "unavailable")

    ph = check_script_syntax("python", "host = '{{PRIMARY_FTP_HOST}}'\nport = {{PORT}}\nprint(host, port)\n")
    check("{{VARIABLE}} placeholders do not cause false errors", ph["status"] == "ok", str(ph))
    check("placeholders are mentioned in the result", any("placeholders" in n for n in ph["notes"]))
    ph_bad = check_script_syntax("python", "port = {{PORT}}\nprint(port\n\nx = (1,\n")
    check("real errors next to placeholders are still found", ph_bad["status"] == "errors", str(ph_bad))
    col = check_script_syntax("python", "a = '{{LONG_VARIABLE_NAME}}'; b = (\n")
    plain = check_script_syntax("python", "a = 'VVVVVVVVVVVVVVVVVVVVVV'; b = (\n")
    check("placeholders keep error columns unchanged", col["issues"][0]["column"] == plain["issues"][0]["column"], f"{col['issues']} vs {plain['issues']}")

    check("no temp files left behind", temp_leftovers() == [], str(temp_leftovers()))
    check("nothing was ever executed", not MARKER.exists())


def test_endpoint():
    from fastapi.testclient import TestClient
    from app.database import Base, engine
    from app.main import app
    from app.security import ROLE_PERMISSIONS

    Base.metadata.create_all(engine)  # the permission check reads settings from the (temp) database
    client = TestClient(app)  # no lifespan: the scheduler is not started
    ok = client.post("/api/jobs/check-syntax", json={"script_type": "python", "script_content": "print('ok')\n"})
    check("endpoint: valid script", ok.status_code == 200 and ok.json()["status"] == "ok", ok.text[:200])
    check("endpoint: response shape", set(ok.json()) == {"status", "checker", "issues", "notes"}, str(ok.json()))
    bad = client.post("/api/jobs/check-syntax", json={"script_type": "python", "script_content": "def f(:\n"})
    body = bad.json()
    check("endpoint: syntax error is a normal 200 answer", bad.status_code == 200 and body["status"] == "errors" and body["issues"][0]["line"] == 1, bad.text[:200])
    check("endpoint: issue fields", set(body["issues"][0]) == {"line", "column", "message", "severity"})
    missing = client.post("/api/jobs/check-syntax", json={"script_content": "x"})
    check("endpoint: script_type is required", missing.status_code == 422)
    too_big = client.post("/api/jobs/check-syntax", json={"script_type": "python", "script_content": "x" * 2_000_001})
    check("endpoint: refuses an over-long body", too_big.status_code == 422)
    not_a_job = client.get("/api/jobs/check-syntax")
    check("endpoint: does not collide with /api/jobs/{id}", not_a_job.status_code in (405, 422), str(not_a_job.status_code))

    # Same permission as creating or editing a job.
    import inspect
    from app.api import jobs as jobs_api

    def needed_permission(endpoint):
        dep = inspect.signature(endpoint).parameters["principal"].default.dependency
        return [str(c.cell_contents) for c in (dep.__closure__ or ())]

    check("endpoint: needs the same permission as saving a job",
          "manage_jobs" in needed_permission(jobs_api.check_syntax)
          and needed_permission(jobs_api.check_syntax) == needed_permission(jobs_api.create_job),
          str(needed_permission(jobs_api.check_syntax)))
    check("viewers do not have that permission", "manage_jobs" not in ROLE_PERMISSIONS.get("viewer", ()))


def test_using_load_bypass():
    from app.script_check import _neutralise_using_lines
    for text in ("a;using module \\\\h\\s\\m", "<#c#>using module x", "using`\nmodule x", "USING ASSEMBLY y"):
        out, n = _neutralise_using_lines(text)
        check(f"using-load: {text!r} cannot reach the parser", n == 1 and "using" not in out.lower(), out)
    check("using-load: $using:x is untouched", _neutralise_using_lines("$using:x")[0] == "$using:x")


def main() -> int:
    test_using_load_bypass()
    test_python()
    test_powershell()
    test_shell()
    test_batch()
    test_general()
    test_endpoint()
    print()
    if FAILS:
        print(f"{len(FAILS)} FAILED: " + "; ".join(FAILS))
        return 1
    print("All syntax-check tests passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
