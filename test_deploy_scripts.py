"""
Offline tests for the install, upgrade, restart, packaging and deploy scripts, the container and dependency
files, and the two operations helpers written in Python (database backup, hardening of an existing install).

Nothing here installs anything, registers a service, changes permissions on a real folder or talks to a cloud
account. PowerShell scripts are parsed with PowerShell's own parser, small pure functions are run against text
or throwaway folders, and the rest is checked by reading the files. The folder lock-down script is exercised
for real only in an elevated session, on a throwaway folder; otherwise that part prints SKIP.

Usage:  python test_deploy_scripts.py        Exit code: 0 = all passed, 1 = failures.
"""
import importlib.metadata as md
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
FAILS = []
IS_WINDOWS = os.name == "nt"
POWERSHELL = shutil.which("pwsh") or shutil.which("powershell")
PYTHON = sys.executable


def check(name, cond, detail=""):
    print(("PASS  " if cond else "FAIL  ") + name + (f"  [{detail}]" if detail and not cond else ""))
    if not cond:
        FAILS.append(name)


def skip(name, why):
    print(f"SKIP  {name} ({why})")


def read(rel):
    return (ROOT / rel).read_text(encoding="utf-8-sig")


def ps(command, timeout=180, cwd=None):
    """Runs a PowerShell command line and returns (exit code, stdout + stderr)."""
    done = subprocess.run([POWERSHELL, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", command],
                          capture_output=True, text=True, timeout=timeout, cwd=cwd)
    return done.returncode, (done.stdout or "") + (done.stderr or "")


def ps_file(script, *args, timeout=180):
    done = subprocess.run([POWERSHELL, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(script), *args],
                          capture_output=True, text=True, timeout=timeout)
    return done.returncode, (done.stdout or "") + (done.stderr or "")


def ps_scripts():
    skip_dirs = {".venv", "node_modules", "dist", ".git"}
    return sorted(p for p in ROOT.rglob("*.ps1") if not (set(p.relative_to(ROOT).parts) & skip_dirs))


def code_lines(text, comment="#"):
    """Lines that are not comments (good enough for these scripts: no block-comment bodies are matched)."""
    out, in_block = [], False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("<#"):
            in_block = True
        if not in_block and stripped and not stripped.startswith(comment) and not stripped.lower().startswith("rem "):
            out.append(line)
        if "#>" in stripped:
            in_block = False
    return out


# ----------------------------------------------------------------------------------------------------------
def test_script_syntax():
    scripts = ps_scripts()
    check("syntax: PowerShell scripts were found", len(scripts) >= 10, str(len(scripts)))
    if POWERSHELL:
        listing = Path(tempfile.mkdtemp(prefix="nexus_psparse_")) / "files.txt"
        listing.write_text("\n".join(str(p) for p in scripts), encoding="utf-8")
        code, out = ps(
            "$bad = 0; foreach ($f in Get-Content -LiteralPath '" + str(listing) + "') { $t = $null; $e = $null; "
            "[void][System.Management.Automation.Language.Parser]::ParseFile($f, [ref]$t, [ref]$e); "
            "if ($e -and $e.Count) { $bad++; Write-Output ('PARSE ERROR ' + $f + ' line ' + $e[0].Extent.StartLineNumber + ': ' + $e[0].Message) } }; exit $bad")
        shutil.rmtree(listing.parent, ignore_errors=True)
        check("syntax: every PowerShell script parses", code == 0, out[-800:])
    else:
        skip("syntax: every PowerShell script parses", "PowerShell is not installed here")

    # Windows PowerShell 5.1 reads a script without a byte-order mark as ANSI: a UTF-8 dash or quote inside a
    # string can then end the string early. Scripts are plain ASCII, or carry a BOM.
    bad = []
    for p in scripts + sorted(ROOT.glob("*.cmd")) + sorted(ROOT.glob("*.bat")):
        raw = p.read_bytes()
        if not raw.startswith(b"\xef\xbb\xbf") and any(b > 127 for b in raw):
            bad.append(p.name)
    check("syntax: scripts are ASCII (or have a byte-order mark), so PowerShell 5.1 reads them correctly", not bad, str(bad))

    bash = shutil.which("bash")
    shells = sorted((ROOT / "gcp").glob("*.sh"))
    if bash and shells:
        failed = [s.name for s in shells if subprocess.run([bash, "-n", str(s)], capture_output=True).returncode != 0]
        check("syntax: the shell deploy scripts parse (bash -n)", not failed, str(failed))
        crlf = [s.name for s in shells if b"\r\n" in s.read_bytes()]
        check("syntax: shell scripts use LF line endings", not crlf, str(crlf))
    else:
        skip("syntax: the shell deploy scripts parse", "bash is not installed here")


# ----------------------------------------------------------------------------------------------------------
def test_dependencies():
    req = [ln.strip() for ln in read("requirements.txt").splitlines() if ln.strip() and not ln.strip().startswith("#")]
    names = [re.split(r"[<>=\[!~ ]", ln, maxsplit=1)[0].lower() for ln in req]
    check("deps: apscheduler (imported by nothing) is not a requirement", "apscheduler" not in names, str(names))
    check("deps: document / video tooling is not a server requirement",
          not ({"reportlab", "pillow", "imageio-ffmpeg"} & set(names)), str(names))
    docs = read("requirements-docs.txt").lower()
    check("deps: the document tooling has its own file", all(n in docs for n in ("reportlab", "pillow", "imageio-ffmpeg")))
    check("deps: tzdata is required (time zones on Windows)", "tzdata" in names)
    dev = read("requirements-dev.txt")
    check("deps: the dev file pulls in both", "-r requirements.txt" in dev and "-r requirements-docs.txt" in dev)
    check("deps: ldap3 is optional (its own file), not a server requirement", "ldap3" in read("requirements-ldap.txt") and "ldap3" not in names)

    def norm(n):
        return re.sub(r"[-_.]+", "-", n).lower()

    pins = {}
    for ln in read("constraints.txt").splitlines():
        ln = ln.strip()
        if ln and not ln.startswith("#"):
            m = re.fullmatch(r"([A-Za-z0-9_.\-]+)==([^\s]+)", ln)
            check(f"deps: constraints line is an exact pin ({ln})", bool(m))
            if m:
                pins[norm(m.group(1))] = m.group(2)
    check("deps: every package requirements.txt names is pinned", all(norm(n) in pins for n in names),
          str([n for n in names if norm(n) not in pins]))
    unrelated = {"apscheduler", "edge-tts", "aiohttp", "tabulate", "reportlab", "pillow", "imageio-ffmpeg", "tzlocal", "yarl", "multidict"}
    check("deps: constraints.txt holds no package the server does not install", not (unrelated & set(pins)), str(unrelated & set(pins)))

    # The pinned set must be exactly what requirements.txt pulls in, worked out from the installed packages.
    try:
        from pip._vendor.packaging.requirements import Requirement
    except Exception:
        skip("deps: constraints.txt matches the dependency closure", "pip's packaging module is not importable")
        return
    seen, stack, missing = {}, [Requirement(r) for r in req], []
    while stack:
        r = stack.pop()
        n, extras = norm(r.name), set(r.extras)
        if n in seen and extras <= seen[n]:
            continue
        seen.setdefault(n, set()).update(extras)
        try:
            dist = md.distribution(r.name)
        except md.PackageNotFoundError:
            missing.append(n)
            continue
        for raw in dist.requires or []:
            child = Requirement(raw)
            if child.marker:
                env = {"sys_platform": sys.platform, "platform_system": "Windows" if IS_WINDOWS else "Linux",
                       "os_name": os.name}
                if not any(child.marker.evaluate(dict(env, extra=e)) for e in (extras or {""})):
                    continue
            stack.append(child)
    closure = set(seen) - set(missing)
    if len(closure) < len(names):
        skip("deps: constraints.txt matches the dependency closure", "the server's packages are not installed in this interpreter")
        return
    check("deps: every installed runtime package is pinned in constraints.txt", closure <= set(pins), str(sorted(closure - set(pins))))
    check("deps: constraints.txt pins nothing outside the runtime set", set(pins) <= closure | set(missing), str(sorted(set(pins) - closure)))
    wrong = {n: (pins[n], md.version(n)) for n in closure & set(pins) if pins[n] != md.version(n)}
    check("deps: the pins are the versions the tests run with", not wrong, str(wrong))

    lic = [ln.strip() for ln in read("licensing_service/src/requirements.txt").splitlines() if ln.strip() and not ln.strip().startswith("#")]
    check("deps: the licensing Lambda's dependencies are exact pins", lic and all("==" in ln for ln in lic), str(lic))


def test_no_unpinned_installs():
    """Every place that installs packages uses the pinned versions; nothing upgrades pip to an unpinned latest."""
    offenders, upgrades = [], []
    files = ps_scripts() + [ROOT / "gcp" / "Dockerfile", ROOT / "gcp" / "cloudbuild.yaml", ROOT / ".github" / "workflows" / "ci.yml"]
    files += [ROOT / n for n in ("WINDOWS_SERVER_INSTALLATION_GUIDE.md", "CLOUD_DEPLOYMENT_GUIDE_GCP_AWS.md", "README.md")]
    files += sorted((ROOT / "gcp").glob("*.md")) + sorted((ROOT / "gcp").glob("*.sh"))
    for f in files:
        if not f.exists():
            continue
        for i, line in enumerate(f.read_text(encoding="utf-8-sig").splitlines(), 1):
            low = line.lower()
            if "install" in low and "pip" in low and re.search(r"-r\s+\S*requirements", low):
                if "constraints.txt" not in low:
                    offenders.append(f"{f.name}:{i}")
            if re.search(r"pip(\.exe)?[\"'`]*\s+install\s+--upgrade\s+pip", low):
                upgrades.append(f"{f.name}:{i}")
    check("pins: no script or guide installs requirements without -c constraints.txt", not offenders, str(offenders))
    check("pins: nothing upgrades pip to an unpinned latest", not upgrades, str(upgrades))


# ----------------------------------------------------------------------------------------------------------
def test_container():
    docker = read("gcp/Dockerfile")
    lines = code_lines(docker)
    body = "\n".join(lines)
    check("container: started through run.py, not uvicorn directly", 'CMD ["python", "run.py"]' in body and "uvicorn app.main" not in body)
    check("container: sign-in required and production profile are baked into the image",
          re.search(r"APP_ENV=production", body) and re.search(r"AUTH_REQUIRED=true", body))
    check("container: run.py is copied into the image", re.search(r"^COPY run\.py", body, re.M) is not None)
    final_stage = body.split("FROM ${PYTHON_IMAGE}")[-1]
    check("container: no compiler or build headers in the runtime stage", not re.search(r"\bgcc\b|libpq-dev|\bgnupg\b|\bcurl\b", final_stage), final_stage[:300])
    check("container: the program is root-owned and read-only for the runtime user",
          "chown -R root:root /app" in body and "USER nexus" in body and "chown -R nexus:nexus /app/temp" in body)
    check("container: only sample scripts are copied, not the vendor tooling", "COPY scripts/sample_*" in body and "COPY scripts/ " not in body)
    check("container: the base image can be pinned by digest and the commit is recorded",
          "ARG PYTHON_IMAGE" in docker and "ARG BUILD_COMMIT" in docker and "NEXUS_BUILD_COMMIT" in docker)
    check("container: packages are installed with the pinned versions", "-r requirements.txt -c constraints.txt" in body)

    compose = read("gcp/docker-compose.yml")
    compose_code = "\n".join(code_lines(compose))
    check("compose: the application port is published on this machine only", '"127.0.0.1:8080:8080"' in compose_code and "NEXUS_BIND" not in compose_code)
    check("compose: the transport choice is stated explicitly", "ALLOW_INSECURE_HTTP:" in compose_code and "TLS_TERMINATED_BY_PROXY:" in compose_code)
    check("compose: scripts are mounted read-only", "../scripts:/app/scripts:ro" in compose_code)
    check("compose: local jobs are refused unless the risk is accepted in so many words", "JOB_RUN_AS_REQUIRED: ${NEXUS_JOB_RUN_AS_REQUIRED:-true}" in compose_code)
    check("compose: the time zone is set", "SCHEDULER_TIMEZONE:" in compose_code)

    ignore = read(".dockerignore")
    for pattern in (".env.*", "*.pem", "*.sqlite3", "licensing_service", ".rotated_passwords.txt", "backups"):
        check(f"dockerignore: {pattern} is kept out of the build context", pattern in ignore.splitlines())
    gitignore = read(".gitignore").splitlines()
    for pattern in (".rotated_passwords.txt", "backups/", "app/build_info.json", ".shutdown_request", "*.pem"):
        check(f"gitignore: {pattern} is ignored", pattern in gitignore)


def test_deploy_scripts():
    for name in ("gcp/deploy-cloud-run.ps1", "gcp/deploy-gce-windows.ps1"):
        text = read(name)
        lines = code_lines(text)
        check(f"{name}: stops on errors", '$ErrorActionPreference = "Stop"' in text)
        # Every gcloud call goes through a wrapper that checks the exit code. The only bare "& gcloud" lines
        # are inside those wrappers (and the serial-console poll, whose result is examined).
        bare = [ln.strip() for ln in lines if re.match(r"\s*(&\s*)?gcloud\s", ln)]
        allowed = [ln for ln in bare if ln.startswith("& gcloud @args") or ln.startswith("$out = & gcloud @args")]
        check(f"{name}: no gcloud call runs unchecked", bare == allowed, str([b for b in bare if b not in allowed][:3]))
        check(f"{name}: no error output is thrown away on a step that changes something",
              not re.search(r"(create|deploy|submit|update|add-iam-policy-binding)[^\n]*2>\$null", "\n".join(lines)))
        check(f"{name}: never deploys a ':latest' image", ":latest" not in "\n".join(lines))
        check(f"{name}: the database is created with backups, recovery and deletion protection",
              all(flag in text for flag in ("--backup-start-time", "--enable-point-in-time-recovery", "--deletion-protection", "--availability-type=REGIONAL")))
        check(f"{name}: no password is a plain-text parameter", not re.search(r"\[string\]\s*\$\w*Password", text))

    run_ps = read("gcp/deploy-cloud-run.ps1")
    run_sh = read("gcp/deploy-cloud-run.sh")
    check("cloud run (sh): stops on errors, unset variables and failed pipes", "set -euo pipefail" in run_sh)
    for label, text in (("ps1", run_ps), ("sh", run_sh)):
        code = "\n".join(code_lines(text))
        check(f"cloud run ({label}): built from a commit and deployed by digest", "rev-parse HEAD" in code and "image_summary.digest" in code and ":latest" not in code)
        check(f"cloud run ({label}): no secret is read as 'latest' and no password is a command-line argument",
              "access latest" not in code and not re.search(r"--password[= ]", code) and "--prompt-for-password" in code)
        check(f"cloud run ({label}): Artifact Registry, not the retired gcr.io", "docker.pkg.dev" in code and "gcr.io" not in code)
        check(f"cloud run ({label}): local jobs are refused unless explicitly allowed", "JOB_RUN_AS_REQUIRED" in code and re.search(r"ALLOW_LOCAL_JOBS|AllowLocalJobs", code))
        check(f"cloud run ({label}): the proxy is trusted for the client address and the time zone is set", "TRUSTED_PROXY_IPS=*" in code and "SCHEDULER_TIMEZONE" in code)
        check(f"cloud run ({label}): secrets are bound to a version, and the first-admin password is detached after the first deploy",
              re.search(r"pinned_secret|Get-PinnedSecret", code) and "--remove-secrets=DEFAULT_ADMIN_PASSWORD" in code)
        check(f"cloud run ({label}): a default service account is refused", "compute@developer" in code)
        check(f"cloud run ({label}): PORT (reserved by Cloud Run) is not set", not re.search(r"[,\"]PORT=8080", code))

    gce = read("gcp/deploy-gce-windows.ps1")
    check("gce: the VM's account is given read access to the deploy bucket", "roles/storage.objectViewer" in gce)
    check("gce: the bucket is checked to belong to this project and is private", "does not belong to project" in gce and "--public-access-prevention" in gce and "--uniform-bucket-level-access" in gce)
    check("gce: the package comes from a commit and its checksum is passed to the VM", "prepare_server_copy.ps1" in gce and "package-sha256=" in gce)
    check("gce: firewall rules are created or UPDATED, on a dedicated tag", "firewall-rules update" in gce and '$VmTag = "nexus-scheduler"' in gce and "--tags=http-server" not in gce)
    check("gce: no public address by default; RDP only through IAP", "--no-address" in gce and "35.235.240.0/20" in gce)
    check("gce: success is reported only after the VM says the server came up", "NEXUS-BOOTSTRAP-RESULT" in gce and "exit 1" in gce)
    check("gce: the closing message no longer points at plain http", "http://${ExternalIp}" not in gce and "/docs" not in gce)

    boot = read("gcp/windows-bootstrap.ps1")
    boot_code = "\n".join(code_lines(boot))
    check("bootstrap: stops at the first failure", '$ErrorActionPreference = "Stop"' in boot and '$ErrorActionPreference = "Continue"' not in boot_code)
    check("bootstrap: runs once (a reboot does not reinstall or re-register)", "bootstrap.done" in boot_code and boot_code.index("Test-Path $Marker") < boot_code.index("Start-Transcript"))
    check("bootstrap: downloads are verified before they are run or unpacked",
          "Get-FileHash" in boot_code and "Get-AuthenticodeSignature" in boot_code and boot_code.count("Get-VerifiedDownload -Url") >= 3
          and "Invoke-WebRequest -Uri $PythonInstallerUrl" not in boot_code)
    check("bootstrap: the scheduler is not registered as SYSTEM", 'UserId "NT AUTHORITY\\SYSTEM"' not in boot_code and "install_windows_server.ps1" in boot_code)
    check("bootstrap: the database password is never read from instance metadata", "db-password\"" not in boot_code and "$MetadataBase/db-password" not in boot_code)

    build = read("gcp/cloudbuild.yaml")
    steps = [m.group(1) for m in re.finditer(r"^\s+id:\s*'([^']+)'", build, re.M)]
    order = [steps.index(i) if i in steps else -1 for i in ("pin-check", "test", "dependency-audit", "build", "image-scan", "push", "deploy")]
    check("cloud build: digest pin check, tests, dependency audit, build, image scan, then push and deploy, in that order",
          order == sorted(order) and -1 not in order, str(steps))
    check("cloud build: the image scan fails the build on fixable HIGH/CRITICAL and the build refuses an unpinned base",
          "--severity CRITICAL,HIGH" in build and "--exit-code 1" in build and "REQUIRE_DIGEST_PIN=true" in build and "@sha256:" in build)
    check("cloud build: a lint step (ruff) runs before the tests", build.index("ruff check") < build.index("run_tests.py"))
    dockerfile = read("gcp/Dockerfile")
    check("dockerfile: an unpinned base fails the build when REQUIRE_DIGEST_PIN=true", "REQUIRE_DIGEST_PIN" in dockerfile and "@sha256:" in dockerfile and "exit 1" in dockerfile)
    owners = read("CODEOWNERS")
    check("codeowners: security-sensitive paths and the release pipeline have owners",
          all(path in owners for path in ("/app/vault.py", "/app/sign_in.py", "/.github/", "/gcp/", "/constraints")))
    check("cloud build: the image is tagged and deployed by commit only", ":latest" not in "\n".join(code_lines(build)) and "$COMMIT_SHA" in build)
    ci = read(".github/workflows/ci.yml")
    check("ci: a workflow runs the test suite, a dependency audit, a secret scan and an image scan",
          all(word in ci for word in ("run_tests.py", "pip-audit", "gitleaks", "trivy", "bandit", "ruff check")))
    rt = read("run_tests.py")
    check("run_tests: test scripts are discovered by file name, not kept in a hand-made list", "def discover_offline" in rt and 'glob(pattern)' in rt and "OFFLINE = [" not in rt)


# ----------------------------------------------------------------------------------------------------------
def test_windows_scripts():
    installer = read("install_windows_server.ps1")
    startup = read("setup_windows_startup.ps1")
    restart = read("restart_nexus.ps1")
    upgrade = read("upgrade_nexus.ps1")
    control = read("scripts/NexusServerControl.ps1")
    https = read("enable_https_windows.ps1")
    pack = read("prepare_server_copy.ps1")
    check("package: the zip is built from the package folder, not its contents", "Compress-Archive -Path $OutDir " in pack and 'Join-Path $OutDir "*"' not in pack)

    all_ps = {p.relative_to(ROOT).as_posix(): p.read_text(encoding="utf-8-sig") for p in ps_scripts()}
    plain = [n for n, t in all_ps.items() if re.search(r"\[string\]\s*\$\w*(Password|Secret)\b", t)]
    check("passwords: no script takes a password as a plain-text parameter", not plain, str(plain))
    trust_all = [n for n, t in all_ps.items() if "TrustAllCertsPolicy" in t or re.search(r"ServerCertificateValidationCallback\s*=\s*\{\s*\$true\s*\}", t)]
    check("tls: no script switches certificate checking off for the whole session", not trust_all, str(trust_all))
    check("tls: the health check removes its certificate rule again", "finally" in control and "ServerCertificateValidationCallback = $previous" in control)

    check("installer: a service account is required; SYSTEM only with -AllowSystem", "-ServiceAccount is required" in installer and "AllowSystem" in installer)
    check("installer: an existing registration keeps its account", "$ExistingAccount" in installer and "is KEPT" in installer)
    check("installer: the service password never reaches a command line", "ObjectName" not in "\n".join(code_lines(installer)) and "Invoke-CimMethod" in installer)
    check("installer: the server is stopped before packages or the database are touched",
          installer.index("Stop-NexusServer") < installer.index("pip install -r") < installer.index("init_db()"))
    check("installer: locks the folder down itself and records the accounts for upgrades", "lock_down_install_folder.ps1" in installer and "Write-NexusInstallState" in installer)
    check("installer: writes the production controls into a new .env",
          all(f'"{k}" "{v}"' in installer for k, v in (("JOB_CHANGE_APPROVAL_REQUIRED", "true"), ("JOB_RUN_AS_REQUIRED", "true"), ("JOB_ENV_MODE", "allowlist"), ("APP_ENV", "production"))))
    check("installer: the RAW master key is escrowed, not the machine-bound value", "MASTER-KEY-ESCROW" in installer and "app.vault_admin export-key" in installer)
    check("installer: reports success only after /health passes, and exits 1 otherwise", "Wait-NexusHealthy" in installer and "exit 1" in installer)
    check("installer: a leftover scheduled task is removed when the service is registered", "Unregister-ScheduledTask" in installer)
    check("installer: registers the event-log source for the audit copy", 'New-EventLog -LogName Application -Source "NexusOrchestrator"' in installer)

    check("startup task: no default of SYSTEM, and an existing task is left alone", '$ServiceAccount = ""' in startup and "left unchanged" in startup and "-Force" in startup)
    check("startup task: restarts for as long as it takes", "-RestartCount 999" in startup)
    check("startup task: the console log is not appended to for ever", "start_nexus_task.cmd" in startup and ">>" not in read("start_nexus_task.cmd"))

    check("stop: the server is asked to finish, then its whole process tree is ended",
          ".shutdown_request" in control and "taskkill.exe /F /T /PID" in control and "Stop-Process" not in "\n".join(code_lines(control)))
    check("stop: a request the server never picked up is removed before the next start", control.count("Remove-Item $request") + control.count('".shutdown_request") -Force') >= 2)
    check("restart: works for the Windows service and the scheduled task", "Get-NexusServerRegistration" in restart and "Stop-NexusServer" in restart)
    check("restart: packages are installed after the stop, pinned, with the old list kept",
          restart.index("Stop-NexusServer -ProjectDir") < restart.index("pip install -r") and "pip freeze" in restart and "constraints.txt" in restart)
    check("health: /health with status, version, start time and scheduler role decides success",
          "/health" in control and "/api/license" not in control + restart and all(w in control for w in ("$health.status", "$health.version", "$health.scheduler", "started_at")))

    check("upgrade: verifies the manifest, stops, backs up, then applies", upgrade.index("MANIFEST.sha256") < upgrade.index("Stop-NexusServer -ProjectDir $InstallDir -Name $ServiceName)) { throw \"The server could not be stopped. Nothing was changed.\" }\n\nStep \"Backing up") < upgrade.index("Applying the release files"))
    check("upgrade: app\\ is mirrored so files a release dropped are removed", '"/MIR"' in upgrade)
    check("upgrade: a failure puts the previous release back, and a rollback exists", "Restore-Code $Backup" in upgrade and "[switch]$Rollback" in upgrade and "-RestoreDatabase" in upgrade)
    check("upgrade: the lock-down is re-applied and the service account is not touched", "Invoke-NexusLockDown" in upgrade and "Register-ScheduledTask" not in upgrade and "nssm" not in upgrade.lower())
    check("upgrade: -AllowSystem reaches the lock-down on every path, and a refused lock-down is explained, not a bare stack trace",
          "[switch]$AllowSystem" in upgrade and upgrade.count("Invoke-NexusLockDown -ProjectDir $InstallDir -AllowSystem:$AllowSystem") == 3
          and '$lockArgs["AllowSystem"]' in control and "the lock-down failed" in upgrade)
    check("backup: written outside the install folder, Administrators only, with a real database backup",
          "NexusOrchestratorBackups" in control and "S-1-5-32-544:(OI)(CI)F" in control and "backup_database.py" in control)

    # Backup-NexusInstall RETURNS the backup folder. Anything a native command prints inside it would join the return
    # value (found on a real upgrade: the helper's "Database backup written" line turned the folder into an array).
    fn = control[control.index("function Backup-NexusInstall"):control.index("function Read-NexusInstallState")]
    native = [ln for ln in code_lines(fn) if re.match(r"\s*&\s+(\$py|\$helper|robocopy)", ln)]
    check("backup: every native command inside Backup-NexusInstall is kept out of its return value",
          bool(native) and all("Out-Host" in ln or "Out-Null" in ln or "Set-Content" in ln for ln in native), str(native))

    check("https: only an ACTIVE setting counts, and the result is verified", "Set-EnvSetting" in https and '-notmatch "SSL_CERTFILE="' not in https and "plan_listener" in https)
    check("https: the service account is given read access to the key", "$ServiceSid" in https and "(OI)(CI)RX" in https)

    check("package: built from a commit, with build identity and a manifest", "archive --format=zip" in pack and "build_info.json" in pack and "MANIFEST.sha256" in pack and "robocopy" not in "\n".join(code_lines(pack)))
    check("package: refuses a dirty tree unless told otherwise, and leaves tests and vendor tooling out",
          "-AllowDirty" in pack and all(w in pack for w in ('"test_*.py"', '"run_tests.py"', '"licensing_service"', '"gcp"', '"make_license_key.py"')))

    sec = read("scripts/upgrade_server_security.ps1")
    check("hardening script: stops the server before it backs up, and backs up outside the install folder",
          sec.index("Stop-NexusServer") < sec.index("Backup-NexusInstall") and 'Join-Path $ProjectDir ("backups' not in sec)

    rotate = read("scripts/rotate_domain_password.ps1")
    check("rotation script: SecureString or stdin, https, an API key, an escaped name",
          "[System.Security.SecureString]$NewPassword" in rotate and "PasswordFromStdin" in rotate and "EscapeDataString($CredentialName)" in rotate
          and 'SchedulerUrl = "https://' in rotate and "The request is not sent without one" in rotate)
    seed = read("scripts/seed_sample_clients.ps1")
    check("seed script: no probing of hosts and no silent unauthenticated fallback", "helmsdev02" not in seed and "Proceeding without Bearer" not in seed and "Mandatory = $true" in seed)
    winscp = read("scripts/sample_winscp_ftp_poll.ps1")
    check("winscp sample: the password is not on the command line; SFTP needs a fingerprint; the log is per run",
          "${FtpUser}:${FtpPass}@" not in winscp and "%${passwordVariable}%" in winscp and "Refusing to connect to an unverified SFTP server" in winscp
          and "winscp_poll.log" not in winscp)


def test_env_setting_functions():
    """The functions that edit .env text, run for real against sample text."""
    if not POWERSHELL:
        skip("env edit: functions run against sample text", "PowerShell is not installed here")
        return
    work = Path(tempfile.mkdtemp(prefix="nexus_env_edit_"))
    try:
        # 1. enable_https_windows.ps1: the template ships the two SSL lines commented out. That comment used to
        #    count as "already set", so nothing was written and the script still reported success.
        src = read("enable_https_windows.ps1")
        func = src[src.index("function Set-EnvSetting"):]
        func = func[:func.index("\n}\n") + 3] if "\n}\n" in func else func[:func.index("\r\n}\r\n") + 5]
        (work / "func.ps1").write_text(func, encoding="ascii")
        sample = "APP_ENV=production\r\n# HTTPS\r\n# SSL_CERTFILE=certs/server.crt\r\n# SSL_KEYFILE=certs/server.key\r\nPORT=8080\r\n"
        (work / "sample.env").write_text(sample, encoding="ascii", newline="")
        code, out = ps(f". '{work / 'func.ps1'}'; $t = Get-Content -Raw '{work / 'sample.env'}'; "
                       "$t = Set-EnvSetting $t 'SSL_CERTFILE' 'certs/server.crt'; $t = Set-EnvSetting $t 'SSL_KEYFILE' 'certs/server.key'; "
                       "$t = Set-EnvSetting $t 'SSL_KEYFILE' 'D:\\keys\\$erver.key'; $t = Set-EnvSetting $t 'NEW_SETTING' 'x'; Write-Output $t")
        active = [ln.strip() for ln in out.splitlines() if ln.strip() and not ln.strip().startswith("#")]
        check("https: a commented template line is turned into an active setting",
              code == 0 and "SSL_CERTFILE=certs/server.crt" in active, out)
        check("https: an existing setting is replaced, '$' in a value survives, a missing one is appended",
              "SSL_KEYFILE=D:\\keys\\$erver.key" in active and active.count("SSL_KEYFILE=certs/server.key") == 0 and "NEW_SETTING=x" in active
              and "# SSL_CERTFILE" not in out and "PORT=8080" in active, out)

        # 2. Upgrade safety: controls that are now ON by default are written out with their old values when the
        #    existing .env does not mention them, exactly once, and never when it already does.
        install = work / "install"
        install.mkdir()
        (install / ".env").write_text("APP_ENV=production\r\nAUTH_REQUIRED=true\r\nJOB_ENV_MODE=allowlist\r\n", encoding="ascii", newline="")
        cmd = f". '{ROOT / 'scripts' / 'NexusServerControl.ps1'}'; $n = Set-NexusLegacyControlValues -ProjectDir '{install}' 3>$null; Write-Output ('ADDED=' + ($n -join ','))"
        code, out = ps(cmd)
        text = (install / ".env").read_text(encoding="utf-8-sig")
        check("upgrade: controls the old .env did not mention are kept off explicitly",
              code == 0 and "ADDED=JOB_CHANGE_APPROVAL_REQUIRED,JOB_RUN_AS_REQUIRED" in out
              and "JOB_CHANGE_APPROVAL_REQUIRED=false" in text and "JOB_RUN_AS_REQUIRED=false" in text, out + text)
        check("upgrade: a control the .env already sets is left exactly as it was", text.count("JOB_ENV_MODE=") == 1 and "JOB_ENV_MODE=allowlist" in text, text)
        check("upgrade: AD sign-in, now off by default, is kept on for a server that never set it",
              "AD_AUTH_ENABLED" in out and text.count("AD_AUTH_ENABLED=true") == 1, out + text)
        code, out = ps(cmd)
        again = (install / ".env").read_text(encoding="utf-8-sig")
        check("upgrade: running it again changes nothing", code == 0 and "ADDED=" in out and again == text, out)

        # 3. Reading one setting, and the expected build of a folder.
        (install / "app").mkdir()
        (install / "app" / "version.py").write_text('APP_VERSION = "9.8.7"\n', encoding="ascii")
        (install / "app" / "build_info.json").write_text('{"commit": "abc123", "version": "9.8.7"}', encoding="ascii")
        code, out = ps(f". '{ROOT / 'scripts' / 'NexusServerControl.ps1'}'; $b = Get-NexusExpectedBuild -ProjectDir '{install}'; "
                       f"Write-Output ($b.Version + '|' + $b.Commit + '|' + (Get-NexusEnvValue -ProjectDir '{install}' -Name 'JOB_ENV_MODE') + '|' + (Get-NexusHealthUrl -ProjectDir '{install}'))")
        check("control: version, commit, a setting and the health URL are read from an install folder",
              code == 0 and "9.8.7|abc123|allowlist|http://localhost:8080/health" in out, out)
    finally:
        shutil.rmtree(work, ignore_errors=True)


# ----------------------------------------------------------------------------------------------------------
def test_database_backup():
    sys.path.insert(0, str(ROOT / "scripts"))
    import backup_database
    work = Path(tempfile.mkdtemp(prefix="nexus_backup_"))
    live = None
    try:
        db = work / "scheduler.db"
        live = sqlite3.connect(str(db))
        live.execute("PRAGMA journal_mode=WAL")
        live.execute("CREATE TABLE runs (id INTEGER PRIMARY KEY, note TEXT)")
        live.executemany("INSERT INTO runs (note) VALUES (?)", [(f"row {i}",) for i in range(500)])
        live.commit()   # committed rows now sit in scheduler.db-wal; the connection stays open, as on a live server
        wal = db.with_name(db.name + "-wal")
        check("backup: the test database really has pending rows in its WAL file", wal.exists() and wal.stat().st_size > 0)

        out_dir = work / "out"
        out_dir.mkdir()
        target = backup_database.backup_sqlite(db, out_dir, "stamp")
        copy = sqlite3.connect(str(target))
        rows = copy.execute("SELECT COUNT(*) FROM runs").fetchone()[0]
        copy.close()
        check("backup: a live WAL-mode SQLite database is copied completely", rows == 500, str(rows))
        naive = work / "naive.db"
        shutil.copyfile(db, naive)
        try:
            c = sqlite3.connect(str(naive))
            naive_rows = c.execute("SELECT COUNT(*) FROM runs").fetchone()[0]
            c.close()
        except sqlite3.DatabaseError:
            naive_rows = -1
        check("backup: (for contrast) copying scheduler.db alone loses those rows", naive_rows != 500, str(naive_rows))

        done = subprocess.run([PYTHON, str(ROOT / "scripts" / "backup_database.py"), "--dest", str(out_dir / "cli"), "--sqlite-file", str(db)],
                              capture_output=True, text=True)
        check("backup: the command-line form writes a file and exits 0",
              done.returncode == 0 and any((out_dir / "cli").glob("scheduler-*.db")), done.stdout + done.stderr)
        done = subprocess.run([PYTHON, str(ROOT / "scripts" / "backup_database.py"), "--dest", str(out_dir / "cli"), "--sqlite-file", str(work / "missing.db")],
                              capture_output=True, text=True)
        check("backup: a missing database is an error, not an empty backup", done.returncode == 1 and "not found" in done.stderr, done.stderr)

        parts = backup_database._postgres_parts("postgresql+psycopg2://app_user:s3cret@db.example.internal:6543/scheduler_db?sslmode=verify-full")
        check("backup: a PostgreSQL URL is split for pg_dump (password kept out of the arguments)",
              (parts["host"], parts["port"], parts["user"], parts["database"], parts["sslmode"]) == ("db.example.internal", "6543", "app_user", "scheduler_db", "verify-full"), str(parts))
        parts = backup_database._postgres_parts("postgresql+psycopg2://u:p@/scheduler_db?host=/cloudsql/proj:region:inst")
        check("backup: a Cloud SQL socket URL is understood", parts["host"] == "/cloudsql/proj:region:inst", str(parts))
        try:
            backup_database.backup_postgres("postgresql://u:p@h/db", out_dir, "s", pg_dump=str(work / "no-such-pg_dump.exe"))
            failed = False
        except Exception:
            failed = True
        check("backup: a pg_dump that cannot run is a failure", failed)
    finally:
        if live is not None:
            live.close()
        shutil.rmtree(work, ignore_errors=True)


def test_harden_existing_install():
    """
    Runs scripts/harden_existing_install.py for real against a throwaway copy of the application code and a
    throwaway database (never this folder's .env or database): the published default password is replaced,
    the account's sessions end, a change is forced, and the change is in the audit trail.
    """
    work = Path(tempfile.mkdtemp(prefix="nexus_harden_"))
    try:
        project = work / "install"
        shutil.copytree(ROOT / "app", project / "app", ignore=shutil.ignore_patterns("__pycache__", "docs_assets", "static", "*.pyc"))
        (project / "scripts").mkdir()
        shutil.copy(ROOT / "scripts" / "harden_existing_install.py", project / "scripts")
        env = dict(os.environ)
        env.update({
            "DATABASE_URL": f"sqlite:///{(work / 'test.db').as_posix()}", "APP_ENV": "development", "AUTH_REQUIRED": "true",
            "AUTH_SECRET_KEY": "test-signing-key-for-the-harden-script-0123456789", "ENCRYPTION_MASTER_KEY": "",
            "DEFAULT_ADMIN_PASSWORD": "", "PYTHONIOENCODING": "utf-8",
        })
        setup = (
            "from app.database import init_db, get_db_context\n"
            "from app.models import User, ApiKey\n"
            "from app.security import hash_password\n"
            "init_db()\n"
            "with get_db_context() as db:\n"
            "    u = db.query(User).filter(User.username == 'admin').first()\n"
            "    u.password_hash = hash_password('Admin123!'); u.must_change_password = False; u.token_version = 4\n"
            "    db.add(User(username='operator', password_hash=hash_password('Operator123!'), role='operator', is_active=True))\n"
            "    db.add(User(username='carol', password_hash=hash_password('a-perfectly-fine-password'), role='viewer', is_active=True))\n"
            "    db.add(ApiKey(name='made-by-admin', key_prefix='nxk_x', key_hash='h' * 64, role='operator', created_by='admin'))\n"
        )
        done = subprocess.run([PYTHON, "-c", setup], cwd=str(project), env=env, capture_output=True, text=True, timeout=180)
        if done.returncode != 0:
            check("harden: the throwaway install could be prepared", False, (done.stdout + done.stderr)[-600:])
            return

        pw_file = work / "admins-only" / "rotated-passwords.txt"
        helper = [PYTHON, str(project / "scripts" / "harden_existing_install.py"), "--project-dir", str(project)]
        dry = subprocess.run(helper + ["--dry-run"], cwd=str(project), env=env, capture_output=True, text=True, timeout=180)
        check("harden: a dry run reports the accounts and changes nothing", dry.returncode == 0 and "would be rotated" in dry.stdout and not pw_file.exists(), dry.stdout + dry.stderr)

        done = subprocess.run(helper + ["--disable-operator-viewer", "--passwords-file", str(pw_file)], cwd=str(project), env=env,
                              capture_output=True, text=True, timeout=180)
        check("harden: the script runs", done.returncode == 0, (done.stdout + done.stderr)[-600:])
        probe = (
            "import json\n"
            "from app.database import get_db_context\n"
            "from app.models import User, AuditLog\n"
            "from app.security import verify_password\n"
            "with get_db_context() as db:\n"
            "    a = db.query(User).filter(User.username == 'admin').first()\n"
            "    o = db.query(User).filter(User.username == 'operator').first()\n"
            "    c = db.query(User).filter(User.username == 'carol').first()\n"
            "    acts = [(r.action, r.target_name) for r in db.query(AuditLog).all()]\n"
            "    print('RESULT=' + json.dumps({'old_works': verify_password('Admin123!', a.password_hash), 'ver': a.token_version,\n"
            "        'must': bool(a.must_change_password), 'changed_at': a.password_changed_at is not None, 'op_active': bool(o.is_active),\n"
            "        'op_ver': o.token_version, 'carol_ver': c.token_version, 'carol_must': bool(c.must_change_password), 'acts': acts}))\n"
        )
        got = subprocess.run([PYTHON, "-c", probe], cwd=str(project), env=env, capture_output=True, text=True, timeout=180)
        line = next((ln for ln in got.stdout.splitlines() if ln.startswith("RESULT=")), None)
        if not line:
            check("harden: the result could be read back", False, (got.stdout + got.stderr)[-600:])
            return
        r = json.loads(line[len("RESULT="):])
        check("harden: the published default password no longer works", r["old_works"] is False, str(r))
        check("harden: sessions opened with it are ended (token version raised)", r["ver"] == 5, str(r))
        check("harden: the account must choose its own password at next sign-in", r["must"] is True and r["changed_at"] is True, str(r))
        check("harden: the default-password operator is deactivated and its sessions ended", r["op_active"] is False and r["op_ver"] >= 1, str(r))
        check("harden: an account with its own password is not touched", r["carol_ver"] in (0, None) and r["carol_must"] is False, str(r))
        actions = {tuple(a) for a in r["acts"]}
        check("harden: both changes are in the audit trail",
              ("USER_PASSWORD_RESET_BY_UPGRADE", "admin") in actions and ("USER_DISABLED_BY_UPGRADE", "operator") in actions, str(sorted(actions)))
        new_pw = None
        if pw_file.exists():
            m = re.search(r"username: admin\npassword: (\S+)", pw_file.read_text(encoding="utf-8"))
            new_pw = m.group(1) if m else None
        check("harden: the new password goes to the named file and is not shown on the console",
              bool(new_pw) and new_pw not in done.stdout + done.stderr and str(pw_file) in done.stdout, done.stdout)
        check("harden: nothing is left in the install folder", not (project / ".rotated_passwords.txt").exists())
        check("harden: an API key created by the default-password account is pointed out", "made-by-admin" in done.stdout, done.stdout)
        again = subprocess.run(helper + ["--disable-operator-viewer", "--passwords-file", str(pw_file)], cwd=str(project), env=env,
                               capture_output=True, text=True, timeout=180)
        check("harden: running it again changes nothing", again.returncode == 0 and "(no changes needed)" in again.stdout, again.stdout)
    finally:
        shutil.rmtree(work, ignore_errors=True)


# ----------------------------------------------------------------------------------------------------------
def _icacls(*args):
    return subprocess.run(["icacls", *args], capture_output=True, text=True)


def _has_sid(path, sid):
    out = _icacls(str(path), "/findsid", f"*{sid}")
    return out.returncode == 0 and "SID Found" in out.stdout


def test_folder_lockdown():
    text = read("scripts/lock_down_install_folder.ps1")
    code = "\n".join(code_lines(text))
    check("lockdown: it stops, not warns, when the session is not elevated", "This session is not elevated. Run PowerShell as Administrator. Nothing was changed." in code)
    check("lockdown: the service account gets read-only on the folder, write only where it writes",
          '"*${ServiceSid}:(OI)(CI)RX"' in code and '"*${ServiceSid}:(OI)(CI)M"' in code and "(OI)(CI)M\" }" not in code.split("# 3.")[0])
    check("lockdown: job accounts get scripts and the interpreter, not temp", 'foreach ($Item in @("scripts", ".venv"))' in code)
    check("lockdown: every other grant is removed, and Administrators become the owner", '"/reset", "/T"' in code and '"/setowner"' in code and "RemoveAccessRuleAll" in code)
    check("lockdown: certs and backups are covered", '"certs"' in code and '"backups"' in code)

    if not IS_WINDOWS or not POWERSHELL:
        skip("lockdown: the script's refusals and a real run", "Windows with PowerShell only")
        return
    import ctypes
    elevated = bool(ctypes.windll.shell32.IsUserAnAdmin())
    script = ROOT / "scripts" / "lock_down_install_folder.ps1"
    me = subprocess.run(["whoami"], capture_output=True, text=True).stdout.strip()
    root = Path(tempfile.mkdtemp(prefix="nexus_fake_install_"))
    try:
        for d in ("app", ".venv", "scripts", "temp", "logs", "certs", "data"):
            (root / d).mkdir()
        for f in ("run.py", ".env", ".master.key", "app/main.py", ".venv/python.txt", "scripts/job.ps1", "certs/server.key", "install.ps1"):
            (root / f).write_text("x")

        def run(*extra):
            return ps_file(script, "-InstallDir", str(root), *extra)

        # These all stop before anything is changed (and before any permission tool is run).
        rc, out = run("-ServiceAccount", "NO-SUCH-DOMAIN\\no_such_account_xyz")
        check("lockdown: an unknown account stops the script before anything changes", rc != 0 and "was not found" in out, out[-300:])
        rc, out = run("-ServiceAccount", me, "-JobAccount", me, "-WhatIf")
        check("lockdown: the job account must differ from the service account", rc != 0 and "must be different" in out, out[-300:])
        rc, out = ps_file(script, "-InstallDir", tempfile.gettempdir(), "-ServiceAccount", me, "-WhatIf")
        check("lockdown: a folder that is not an install folder is refused", rc != 0 and "does not look like" in out, out[-300:])
        rc, out = run("-ServiceAccount", "NT AUTHORITY\\SYSTEM", "-WhatIf")
        check("lockdown: SYSTEM as the service account is refused unless explicitly allowed", rc != 0 and "-AllowSystem" in out, out[-300:])
        rc, out = run("-ServiceAccount", me, "-JobAccount", "BUILTIN\\Guests", "-JobWritableFolder", str(root / "app"), "-WhatIf")
        check("lockdown: jobs cannot be given write access to the program folder", rc != 0 and "must not be given write access" in out, out[-300:])
        rc, out = run("-ServiceAccount", me, "-JobAccount", "BUILTIN\\Guests", "-WhatIf")
        check("lockdown: -WhatIf lists what it would do and changes nothing", rc == 0 and "would:" in out and "done:" not in out, out[-400:])
        if not elevated:
            rc, out = run("-ServiceAccount", me, "-JobAccount", "BUILTIN\\Guests")
            check("lockdown: without elevation the script refuses to run", rc != 0 and "not elevated" in out, out[-300:])
            skip("lockdown: a real run against a throwaway folder", "this session is not elevated")
            return

        USERS, GUESTS = "S-1-5-32-545", "S-1-5-32-546"
        _icacls(str(root), "/grant", f"*{USERS}:(OI)(CI)RX")          # the usual starting point: every user can read it
        _icacls(str(root / ".env"), "/grant", "*S-1-1-0:R")           # and something granted directly on a file
        service = "NT AUTHORITY\\LOCAL SERVICE"                         # a real, non-administrator account to stand in
        service_sid = "S-1-5-19"
        rc, out = run("-ServiceAccount", service, "-JobAccount", "BUILTIN\\Guests")
        check("lockdown: the script runs", rc == 0, out[-600:])
        check("lockdown: ordinary users can no longer reach the folder or the key files",
              not _has_sid(root, USERS) and not _has_sid(root / ".env", USERS) and not _has_sid(root / ".env", "S-1-1-0") and not _has_sid(root / ".master.key", USERS))
        acl = lambda p: _icacls(str(p)).stdout
        check("lockdown: the service account can read the folder but not change the program or .env",
              re.search(r"LOCAL SERVICE:\(OI\)\(CI\)\(RX\)", acl(root)) is not None
              and not re.search(r"LOCAL SERVICE:.*\((M|F)\)", acl(root / "app")) and not re.search(r"LOCAL SERVICE:.*\((M|F)\)", acl(root / ".env"))
              and not re.search(r"LOCAL SERVICE:.*\((M|F)\)", acl(root / "run.py")) and not re.search(r"LOCAL SERVICE:.*\((M|F)\)", acl(root / "install.ps1")),
              acl(root) + acl(root / "app"))
        check("lockdown: the service account can write logs, temp and data",
              all(re.search(r"LOCAL SERVICE:\(OI\)\(CI\)\(M\)", acl(root / d)) for d in ("logs", "temp", "data")), acl(root / "logs"))
        check("lockdown: the job account can reach scripts and the interpreter", _has_sid(root / "scripts", GUESTS) and _has_sid(root / ".venv", GUESTS))
        check("lockdown: the job account gets nothing on the folder, its key files, temp, logs, certs or the program",
              not any(_has_sid(root / p, GUESTS) for p in (".", ".env", ".master.key", "temp", "logs", "certs", "app")))
        check("lockdown: the HTTPS key is readable by the service account and nobody else",
              _has_sid(root / "certs", service_sid) and not _has_sid(root / "certs", USERS) and not _has_sid(root / "certs", GUESTS))
    finally:
        if elevated:
            _icacls(str(root), "/reset", "/T", "/C", "/Q")
        shutil.rmtree(root, ignore_errors=True)
        check("lockdown: the throwaway folder is cleaned up", not root.exists())


def test_packaging():
    """Builds a real package from the current commit into a throwaway folder (git archive only reads the repository)."""
    git = shutil.which("git")
    if not (POWERSHELL and git and (ROOT / ".git").exists()):
        skip("package: built from the current commit", "needs PowerShell, git and a git checkout")
        return
    # Under this folder's own dist\ (ignored by git) rather than %TEMP%: endpoint protection on some workstations
    # blocks reading freshly extracted scripts in the temp folder, which is not what this test is about.
    (ROOT / "dist").mkdir(exist_ok=True)
    out_root = Path(tempfile.mkdtemp(prefix="_pkgtest_", dir=str(ROOT / "dist")))
    try:
        rc, out = ps_file(ROOT / "prepare_server_copy.ps1", "-AllowDirty", "-OutputRoot", str(out_root), timeout=600)
        check("package: the packaging script runs", rc == 0, out[-800:])
        if rc != 0:
            return
        packages = [p for p in out_root.iterdir() if p.is_dir()]
        check("package: one folder named after the version and the commit", len(packages) == 1 and re.fullmatch(r"NexusOrchestrator_[\w.]+_[0-9a-f]{12}", packages[0].name) is not None,
              str([p.name for p in packages]))
        pkg = packages[0]
        head = subprocess.run([git, "rev-parse", "HEAD"], cwd=str(ROOT), capture_output=True, text=True).stdout.strip()
        info = json.loads((pkg / "app" / "build_info.json").read_text(encoding="utf-8"))
        check("package: build_info.json names the commit and the version", info.get("commit") == head and bool(info.get("version")) and bool(info.get("built_at")), str(info))
        manifest = {}
        for ln in (pkg / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines():
            digest, rel = ln.split("  ", 1)
            manifest[rel] = digest
        on_disk = {p.relative_to(pkg).as_posix() for p in pkg.rglob("*") if p.is_file()} - {"MANIFEST.sha256"}
        check("package: the manifest lists exactly the files in the package", set(manifest) == on_disk, str(sorted(set(manifest) ^ on_disk)[:5]))
        import hashlib
        sample = sorted(manifest)[:25] + ["app/build_info.json"]
        check("package: manifest hashes are right", all(hashlib.sha256((pkg / rel).read_bytes()).hexdigest() == manifest[rel] for rel in sample))
        names = {p.name for p in pkg.rglob("*") if p.is_file()}
        unwanted = [n for n in names if n.startswith("test_") or n in ("run_tests.py", "battery_tests.py", "make_license_key.py", "LICENSING_RUNBOOK.md", "test.txt")
                    or n.endswith((".key", ".db", ".pem")) or n == ".env" or "CODE_REVIEW" in n.upper()]
        check("package: no tests, vendor tooling, review notes, secrets or databases", not unwanted, str(unwanted))
        check("package: vendor-only and build-only folders are left out", not any((pkg / d).exists() for d in ("licensing_service", "gcp", ".github", "tailwind", "node_modules")))
        # The zip: one top-level folder named after the package, so extracting it anywhere cannot spill loose files.
        import zipfile
        zips = list(out_root.glob("*.zip"))
        check("package: a zip is written next to the folder, with its SHA-256", len(zips) == 1 and (out_root / (zips[0].name + ".sha256")).exists(), str([z.name for z in zips]))
        if zips:
            with zipfile.ZipFile(zips[0]) as zf:
                zip_names = [n for n in zf.namelist() if not n.endswith("/")]
            tops = {n.replace("\\", "/").split("/")[0] for n in zip_names}
            check("package: the zip has exactly one top-level folder, named after the package", tops == {pkg.name}, str(sorted(tops)[:5]))
            check("package: upgrade_nexus.ps1 and the manifest are inside that folder",
                  f"{pkg.name}/upgrade_nexus.ps1" in {n.replace("\\", "/") for n in zip_names} and f"{pkg.name}/MANIFEST.sha256" in {n.replace("\\", "/") for n in zip_names})
        check("package: the server code is there", (pkg / "run.py").exists() and (pkg / "app" / "main.py").exists() and (pkg / "requirements.txt").exists() and (pkg / "constraints.txt").exists())
    finally:
        shutil.rmtree(out_root, ignore_errors=True)


def test_guides():
    win = read("WINDOWS_SERVER_INSTALLATION_GUIDE.md")
    cloud = read("CLOUD_DEPLOYMENT_GUIDE_GCP_AWS.md")
    vm = read("gcp/WINDOWS_VM_DEPLOYMENT_GUIDE.md")
    gcp = read("gcp/README.md")
    check("guide: upgrades use the release package and upgrade_nexus.ps1, not 'git pull' on the server",
          "upgrade_nexus.ps1" in win and "git pull origin main" not in win and "-Rollback" in win)
    check("guide: the raw master key is what gets escrowed, with a restore-to-new-server procedure",
          "app.vault_admin export-key" in win and "app.vault_admin check" in win and "new server" in win.lower())
    check("guide: backup and restore are a procedure with a restore test, not a checklist", "backup_database.py" in win and "restore test" in win.lower() and "RPO" in win)
    check("guide: no password is shown as a command-line argument", "-ServicePassword" not in win + cloud + vm + gcp and "ObjectName CORP" not in win.replace("ObjectName CORP\\svc_nexus_orch` is NOT", ""))
    check("guide: the new settings are documented", all(s in win + cloud for s in ("TRUSTED_PROXY_IPS", "SCHEDULER_TIMEZONE", "SECURITY_ALERT_TO", "JOB_CHANGE_APPROVAL_REQUIRED", "SHUTDOWN_GRACE_SECONDS")))
    check("guide: the cloud guide says plainly that containers give no job isolation", "no job isolation" in cloud.lower())
    check("guide: the AWS path uses an application database user, TLS to the database and an authenticated front door",
          "scheduler_admin:${DB_PASS}" not in cloud and "sslmode=verify-full" in cloud and "--storage-encrypted" in cloud and "authenticate-oidc" in cloud)
    check("guide: no deploy guide points at a plain-http console or a literal database password",
          "http://<VM_EXTERNAL_IP>:8080" not in vm and "scheduler_user:password@" not in gcp and "-AllowedSourceRanges" in vm and "-AllowedSourceRanges" in gcp)
    for name, text in (("windows guide", win), ("cloud guide", cloud)):
        check(f"guide: the {name} installs with the pinned versions", "constraints.txt" in text)


def main():
    test_script_syntax()
    test_dependencies()
    test_no_unpinned_installs()
    test_container()
    test_deploy_scripts()
    test_windows_scripts()
    test_env_setting_functions()
    test_database_backup()
    test_harden_existing_install()
    test_folder_lockdown()
    test_packaging()
    test_guides()
    print(f"\n{len(FAILS)} failure(s)" if FAILS else "\nAll deploy script tests passed.")
    sys.exit(1 if FAILS else 0)


if __name__ == "__main__":
    main()
