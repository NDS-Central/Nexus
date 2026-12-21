<#
.SYNOPSIS
    Brings an EXISTING NexusOrchestrator server up to the security-hardened release.
.DESCRIPTION
    Run this ON THE SERVER after copying the update over the install folder
    (create the package with prepare_server_copy.ps1 -> dist\NexusOrchestrator_Update).

    Steps: verify new code -> stop the service/task (running jobs are recorded, their processes ended) ->
    back up .env, key files and the database OUTSIDE the install folder (Administrators only) -> run
    scripts\harden_existing_install.py (.env secrets, agent mode, default-password accounts) ->
    list jobs with invalid schedules -> restart -> health check (/health must report ok and an active scheduler).

    To install a new release use upgrade_nexus.ps1 from the release package; this script only hardens the
    settings and accounts of an install that is already on the new code.

    Re-runnable: nothing is changed when everything is already hardened.
.PARAMETER ProjectDir
    Install folder (default: the folder above this script).
.PARAMETER ServiceName
    NSSM service / Scheduled Task name (default NexusOrchestrator).
.PARAMETER DisableOperatorViewer
    Deactivate (instead of rotating) operator/viewer accounts that still use their default password.
.PARAMETER DryRun
    Report what would change; modify, stop and restart nothing.
.PARAMETER NoRestart
    Do not stop/start the server (stop it yourself first).
.PARAMETER PythonExe
    Interpreter to use (default: <ProjectDir>\.venv\Scripts\python.exe).
.PARAMETER BackupRoot
    Where the backup is written (default: %ProgramData%\NexusOrchestratorBackups, Administrators only).
.EXAMPLE
    .\scripts\upgrade_server_security.ps1 -DryRun
    .\scripts\upgrade_server_security.ps1
    .\scripts\upgrade_server_security.ps1 -DisableOperatorViewer
#>
param(
    [string]$ProjectDir = (Split-Path -Parent $PSScriptRoot),
    [string]$ServiceName = "NexusOrchestrator",
    [switch]$DisableOperatorViewer,
    [switch]$DryRun,
    [switch]$NoRestart,
    [string]$PythonExe = "",
    [string]$BackupRoot = ""
)

# Native tools (python) may write warnings to stderr; under Windows PowerShell 5.1 + Stop that becomes a
# terminating NativeCommandError. Use Continue and check $LASTEXITCODE explicitly instead.
$ErrorActionPreference = "Continue"
$ProjectDir = (Resolve-Path $ProjectDir).Path
if (-not $PythonExe) { $PythonExe = Join-Path $ProjectDir ".venv\Scripts\python.exe" }

function Step($msg) { Write-Host "`n== $msg" -ForegroundColor Cyan }
function Fail($msg) { Write-Host "ERROR: $msg" -ForegroundColor Red; exit 1 }

Step "Checking install at $ProjectDir"
if (-not (Test-Path $PythonExe)) { Fail "Python not found at $PythonExe (use -PythonExe)." }
$SecurityPy = Join-Path $ProjectDir "app\security.py"
if (-not (Test-Path $SecurityPy)) { Fail "app\security.py not found: wrong -ProjectDir?" }
if (-not (Select-String -Path $SecurityPy -Pattern "LoginThrottle" -Quiet)) {
    Fail "The new security code is not in this folder yet. Copy dist\NexusOrchestrator_Update over it first."
}
$Helper = Join-Path $ProjectDir "scripts\harden_existing_install.py"
if (-not (Test-Path $Helper)) { Fail "scripts\harden_existing_install.py is missing from the update." }

# ---- Detect how the server runs (Windows service or scheduled task); stop / start / health are shared code
. (Join-Path $PSScriptRoot "NexusServerControl.ps1")
$Registration = Get-NexusServerRegistration -Name $ServiceName
if ($Registration.Kind -eq "none") {
    Write-Host "No service/task named '$ServiceName' found: restart steps will be skipped." -ForegroundColor Yellow
    $NoRestart = $true
} else {
    Write-Host "Server runs as a $($Registration.Kind) named '$ServiceName' under '$($Registration.Account)'."
}
if (-not $DryRun -and -not (Test-NexusAdministrator)) { Fail "Run this from an Administrator PowerShell." }

# ---- Stop first, so the helper edits the database with nothing else writing to it, and the backup is
#      taken of a database at rest.
$Backup = "(no backup: dry run)"
if (-not $DryRun -and -not $NoRestart) {
    Step "Stopping server"
    if (-not (Stop-NexusServer -ProjectDir $ProjectDir -Name $ServiceName)) {
        Fail "The server could not be stopped (python processes from $ProjectDir are still running). Nothing was changed."
    }
}

# ---- Backup: outside the install folder, readable by Administrators only. The database is copied with
#      SQLite's own backup routine (or pg_dump), not file by file.
if (-not $DryRun) {
    Step "Backing up .env, key files and the database"
    $ErrorActionPreference = "Stop"
    try {
        $Backup = Backup-NexusInstall -ProjectDir $ProjectDir -Label "pre-hardening" -BackupRoot $BackupRoot -SkipCode
    } catch {
        Write-Host "Backup failed: $($_.Exception.Message)" -ForegroundColor Red
        if (-not $NoRestart) { Write-Host "Nothing was changed. Starting the server again..."; Start-NexusServer -ProjectDir $ProjectDir -Name $ServiceName }
        exit 1
    } finally {
        $ErrorActionPreference = "Continue"
    }
}

# ---- Harden
Step "Hardening .env and default accounts"
$HArgs = @($Helper, "--project-dir", $ProjectDir)
if ($DryRun) { $HArgs += "--dry-run" }
# New passwords go into the Administrators-only backup folder, never into the install folder or the console.
else { $HArgs += @("--passwords-file", (Join-Path $Backup "rotated-passwords.txt")) }
if ($DisableOperatorViewer) { $HArgs += "--disable-operator-viewer" }
& $PythonExe @HArgs
$HelperExit = $LASTEXITCODE
if ($HelperExit -ne 0) {
    Write-Host "Hardening helper failed (exit $HelperExit). Your backup is in $Backup." -ForegroundColor Red
    if (-not $DryRun -and -not $NoRestart) { Write-Host "Restarting the server on its previous configuration..."; Start-NexusServer -ProjectDir $ProjectDir -Name $ServiceName }
    exit 1
}

# ---- Schedules
Step "Checking job schedules (read-only)"
$DbFile = Join-Path $ProjectDir "scheduler.db"
if (Test-Path $DbFile) {
    & $PythonExe (Join-Path $ProjectDir "scripts\check_job_schedules.py") $DbFile
    if ($LASTEXITCODE -eq 1) { Write-Host "Fix or delete the jobs listed above in the dashboard (they never run)." -ForegroundColor Yellow }
} else {
    Write-Host "No local scheduler.db (PostgreSQL?): skipped. Re-create such jobs through the UI/API to validate them."
}

# ---- Restart + health check
if (-not $DryRun -and -not $NoRestart) {
    Step "Starting server"
    $Started = Get-Date
    Start-NexusServer -ProjectDir $ProjectDir -Name $ServiceName
    $Check = Wait-NexusHealthy -ProjectDir $ProjectDir -StartedAfter $Started
    if ($Check.Ok) {
        Write-Host "Health: $($Check.Detail)" -ForegroundColor Green
    } else {
        Write-Host "The server did NOT pass its health check: $($Check.Detail). Log: $ProjectDir\logs\nexus_server.log" -ForegroundColor Red
        Write-Host "Backup taken before the change: $Backup" -ForegroundColor Yellow
        exit 1
    }
}

Step "Done"
if ($DryRun) { Write-Host "Dry run only: nothing was changed. Re-run without -DryRun to apply." -ForegroundColor Yellow }
else {
    Write-Host "Backup (Administrators only): $Backup" -ForegroundColor Cyan
    Write-Host "New passwords, if any were set, are in the Administrators-only file named above under NEW PASSWORDS: store them, then delete that file. Each account must choose its own password at the next sign-in." -ForegroundColor Yellow
    Write-Host "If the report above says AUTH_SECRET_KEY was replaced, everyone must sign in again."
}
