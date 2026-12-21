"""
Runs every test script and reports one overall result.

    python run_tests.py              offline tests (no server needed; safe to run anywhere, e.g. in CI)
    python run_tests.py --live       also the tests that call a running server on http://localhost:8080
    python run_tests.py vault scope  only scripts whose file name contains one of these words
    python run_tests.py --list       show which scripts would run, without running them

Test scripts are discovered (test_*.py, *_tests.py); none has to be registered. Online ones go in LIVE below.

Each test is its own script that prints PASS/FAIL lines and exits non-zero on failure; this
runs them one after another in separate processes and exits 1 if any failed.

The offline tests use temporary databases. The --live tests create and delete records on the
server they are pointed at, so do not aim them at a production server.
"""
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent

# Scripts that need a running server (or a browser) on http://localhost:8080. Everything else named test_*.py or
# *_tests.py in this folder is discovered automatically and runs offline, so a new test file cannot be forgotten.
# To keep a new online script out of the default run, add its file name here.
LIVE = [
    "battery_tests.py",
    "test_new_features.py",
    "test_enterprise_features.py",
    "test_accessibility.py",
]


# Helper modules and this runner match the file patterns but are not tests.
NOT_TESTS = ["run_tests.py", "test_cleanup.py"]


def discover_offline() -> list:
    found = sorted(p.name for pattern in ("test_*.py", "*_tests.py") for p in ROOT.glob(pattern))
    return [name for name in dict.fromkeys(found) if name not in LIVE and name not in NOT_TESTS]


OFFLINE = discover_offline()
PER_SCRIPT_TIMEOUT_SECONDS = 900


def main() -> int:
    args = [a for a in sys.argv[1:] if not a.startswith("-")]
    scripts = OFFLINE + (LIVE if "--live" in sys.argv else [])
    if args:
        scripts = [s for s in scripts if any(word.lower() in s.lower() for word in args)]
    if not scripts:
        print("No test script matches.")
        return 1
    if "--list" in sys.argv:
        print("\n".join(scripts))
        return 0

    results = []
    for name in scripts:
        path = ROOT / name
        if not path.exists():
            results.append((name, "MISSING", 0.0, ""))
            continue
        print(f"=== {name} " + "=" * max(4, 66 - len(name)), flush=True)
        started = time.time()
        try:
            proc = subprocess.run(
                [sys.executable, str(path)], cwd=str(ROOT),
                capture_output=True, text=True, encoding="utf-8", errors="replace",
                timeout=PER_SCRIPT_TIMEOUT_SECONDS,
            )
            output, code = (proc.stdout or "") + (proc.stderr or ""), proc.returncode
        except subprocess.TimeoutExpired as exc:
            output, code = (exc.stdout or "") if isinstance(exc.stdout, str) else "", "timeout"
        took = time.time() - started
        failed_lines = [ln for ln in output.splitlines() if ln.lstrip().startswith(("FAIL", "[FAIL]"))]
        ok = code == 0 and not failed_lines
        if not ok:
            print(output.rstrip()[-6000:])
        print(f"--> {'ok' if ok else 'FAILED'} ({took:.1f}s, exit {code})", flush=True)
        results.append((name, "ok" if ok else "FAILED", took, "; ".join(failed_lines[:3])))

    print("\n" + "=" * 72)
    for name, status, took, detail in results:
        print(f"  {status:8} {name:34} {took:6.1f}s  {detail[:80]}")
    bad = [r for r in results if r[1] != "ok"]
    print(f"\n{len(results) - len(bad)} of {len(results)} test scripts passed.")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
