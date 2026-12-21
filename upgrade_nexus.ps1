<#
.SYNOPSIS
    Upgrades an existing NexusOrchestrator server from a release package, with a backup and a way back.

.DESCRIPTION
    Run it FROM THE PACKAGE (the folder prepare_server_copy.ps1 built, copied to the server but NOT into the
    install folder), in an Administrator PowerShell:

        D:\Staging\NexusOrchestrator_2.5.0_ab12cd34ef56\upgrade_nexus.ps1 -InstallDir C:\NexusOrchestrator

    In this order, and stopping at the first step that fails:
      1. Verifies the package against its MANIFEST.sha256 (every file present, every hash right, nothing extra).
      2. Stops the server: asks it to finish, waits for running jobs to be recorded, then ends what is left
         including the job processes it started. Code, packages and the database are never changed under a
         running server.
      3. Backs up OUTSIDE the install folder (Administrators only): .env and key files, the database
         (a consistent copy), the current app\ code and the exact installed package versions.
      4. Applies the release: app\ becomes exactly the release's app\ (files a release dropped are removed, so
         a fix that works by deleting a file really takes effect); other release files are copied over; files
         the previous release shipped and this one does not are removed. .env, key files, the database, certs,
         logs, scripts you added and .venv are not touched.
      5. Installs the pinned package versions (requirements.txt with constraints.txt).
      6. Keeps any control this release turns on by default at the value the server was running with
         (see Set-NexusLegacyControlValues), then upgrades the database schema.
      7. Re-applies the install-folder lock-down with the accounts recorded at install time. The service
         account is NOT changed.
      8. Starts the server and proves it: /health reports ok, the new version and commit, an active scheduler.

    If steps 4-6 fail, the code and packages are put back automatically and the old server is started again.
    After that point use the rollback:

        <package>\upgrade_nexus.ps1 -InstallDir C:\NexusOrchestrator -Rollback -BackupDir <folder printed in step 3> [-RestoreDatabase]

    -RestoreDatabase is needed when the new release changed the database (the old release refuses to start on
    a newer database): SQLite is restored from the backup copy; for PostgreSQL the script prints the
    pg_restore command to run.

.PARAMETER InstallDir
    The server's install folder, e.g. C:\NexusOrchestrator.
.PARAMETER BackupRoot
    Where backups are written. Default: %ProgramData%\NexusOrchestratorBackups (created Administrators-only).
.PARAMETER SkipDatabaseBackup
    Do not back up the database here (you took a backup yourself, e.g. a PostgreSQL snapshot).
.PARAMETER SkipLockDown
    Do not re-apply the folder lock-down (not recommended).
.PARAMETER AllowSystem
    The server runs as SYSTEM and you accept that: the lock-down then protects the folder against OTHER accounts only
    (jobs that run as the service still own it). Without this switch a SYSTEM server is refused by the lock-down.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$InstallDir,
    [string]$ServiceName = "NexusOrchestrator",
    [string]$BackupRoot = "",
    [switch]$SkipDatabaseBackup,
    [switch]$SkipLockDown,
    [switch]$AllowSystem,
    [switch]$Rollback,
    [string]$BackupDir = "",
    [switch]$RestoreDatabase
)

$ErrorActionPreference = "Stop"
$PackageDir = $PSScriptRoot.TrimEnd('\')
. (Join-Path $PackageDir "scripts\NexusServerControl.ps1")

function Step([string]$Message) { Write-Host "`n== $Message" -ForegroundColor Cyan }

if (-not (Test-NexusAdministrator)) { throw "Run this from an Administrator PowerShell." }
if (-not (Test-Path $InstallDir)) { throw "Install folder not found: $InstallDir" }
$InstallDir = (Resolve-Path $InstallDir).Path.TrimEnd('\')
foreach ($Needed in @("run.py", "app", ".env", ".venv\Scripts\python.exe")) {
    if (-not (Test-Path (Join-Path $InstallDir $Needed))) {
        throw "'$InstallDir' does not look like an installed NexusOrchestrator ($Needed not found). For a new server use install_windows_server.ps1."
    }
}
if ($InstallDir -ieq $PackageDir) {
    throw "Run this script from the release package, not from the install folder: the package must not be copied over the install by hand (the old code could then not be backed up)."
}
$Python = Join-Path $InstallDir ".venv\Scripts\python.exe"

function Invoke-Robocopy([string]$Source, [string]$Destination, [string[]]$Options, [string]$What) {
    & robocopy.exe $Source $Destination @Options /NFL /NDL /NJH /NJS /NC /NS /R:2 /W:2 | Out-Null
    # robocopy: 0-7 are degrees of success, 8 and above mean something was not copied.
    if ($LASTEXITCODE -ge 8) { throw "Copy failed while trying to $What (robocopy exit $LASTEXITCODE)." }
}

function Invoke-Python([string[]]$Arguments, [string]$What) {
    # Through cmd.exe so that warnings Python writes to stderr never become PowerShell errors; the exit code decides.
    $Quoted = ($Arguments | ForEach-Object { '"' + $_ + '"' }) -join ' '
    Push-Location $InstallDir
    try {
        & cmd.exe /c "`"$Python`" $Quoted 2>&1" | Out-Host
        $Code = $LASTEXITCODE
    } finally { Pop-Location }
    if ($Code -ne 0) { throw "$What failed (exit $Code)." }
}

function Get-SqliteDatabasePath {
    <# The live SQLite file of this install, or $null when the database is PostgreSQL. #>
    Push-Location $InstallDir
    try {
        $ErrorActionPreference = "Continue"
        $Url = (& $Python -c "from app.config import settings; print(settings.DATABASE_URL if not settings.is_postgres else '')" 2>$null | Select-Object -Last 1)
    } finally { $ErrorActionPreference = "Stop"; Pop-Location }
    if ($Url -and "$Url".StartsWith("sqlite:///")) { return ("$Url".Substring(10)).Replace('/', '\') }
    return $null
}

function Restore-Code([string]$From) {
    <# Puts app\, run.py, the requirements files and the packages back as they were in a backup. #>
    $Code = Join-Path $From "code"
    if (-not (Test-Path (Join-Path $Code "app"))) { throw "The backup $From holds no copy of the code (code\app)." }
    Invoke-Robocopy (Join-Path $Code "app") (Join-Path $InstallDir "app") @("/MIR", "/XD", "__pycache__") "restore app\"
    foreach ($f in @("run.py", "requirements.txt", "constraints.txt")) {
        if (Test-Path (Join-Path $Code $f)) { Copy-Item (Join-Path $Code $f) $InstallDir -Force }
    }
    foreach ($f in @(".env", "MANIFEST.sha256")) {
        $Saved = Join-Path $From "settings\$f"
        if (Test-Path $Saved) { Copy-Item $Saved $InstallDir -Force }
        elseif ($f -eq "MANIFEST.sha256") { Remove-Item (Join-Path $InstallDir $f) -Force -ErrorAction SilentlyContinue }
    }
    $Freeze = Join-Path $From "pip-freeze.txt"
    if (Test-Path $Freeze) {
        Write-Host "Putting the previous package versions back..."
        Invoke-Python @("-m", "pip", "install", "--quiet", "-r", $Freeze) "Restoring the previous packages"
    }
}

function Restore-Database([string]$From) {
    $DbBackup = @(Get-ChildItem -Path (Join-Path $From "database") -File -ErrorAction SilentlyContinue)
    if (-not $DbBackup.Count) { throw "The backup $From holds no database copy." }
    $Live = Get-SqliteDatabasePath
    $SqliteCopy = $DbBackup | Where-Object { $_.Extension -eq ".db" } | Select-Object -First 1
    if ($Live -and $SqliteCopy) {
        foreach ($Side in @("-wal", "-shm", "-journal")) { Remove-Item ($Live + $Side) -Force -ErrorAction SilentlyContinue }
        Copy-Item $SqliteCopy.FullName $Live -Force
        Write-Host "Database restored from $($SqliteCopy.FullName)" -ForegroundColor Green
    } else {
        $Dump = $DbBackup | Select-Object -First 1
        Write-Warning ("PostgreSQL is not restored automatically. With the server stopped, restore the dump taken before the upgrade:`n" +
                       "    pg_restore --clean --if-exists --no-owner --host <host> --username <user> --dbname <database> `"$($Dump.FullName)`"`n" +
                       "then start the server (.\restart_nexus.ps1).")
    }
}

# ======================================================================================================
# Rollback
# ======================================================================================================
if ($Rollback) {
    if (-not $BackupDir -or -not (Test-Path $BackupDir)) { throw "-Rollback needs -BackupDir <the folder the upgrade printed>." }
    $BackupDir = (Resolve-Path $BackupDir).Path
    Step "Rolling back $InstallDir to the state saved in $BackupDir"
    if (-not (Stop-NexusServer -ProjectDir $InstallDir -Name $ServiceName)) { throw "The server could not be stopped. Nothing was changed." }
    Restore-Code $BackupDir
    if ($RestoreDatabase) { Restore-Database $BackupDir }
    else { Write-Host "The database was left as it is. If the old release refuses to start on it, run the rollback again with -RestoreDatabase." -ForegroundColor Yellow }
    if (-not $SkipLockDown) { [void](Invoke-NexusLockDown -ProjectDir $InstallDir -AllowSystem:$AllowSystem) }
    $Started = Get-Date
    Start-NexusServer -ProjectDir $InstallDir -Name $ServiceName
    $Check = Wait-NexusHealthy -ProjectDir $InstallDir -StartedAfter $Started
    if ($Check.Ok) { Write-Host "Rollback complete: $($Check.Detail)." -ForegroundColor Green; exit 0 }
    Write-Host "Rolled back, but the server did not pass its health check: $($Check.Detail)." -ForegroundColor Red
    Write-Host "Log: $InstallDir\logs\nexus_server.log" -ForegroundColor Yellow
    exit 1
}

# ======================================================================================================
# 1. Verify the package
# ======================================================================================================
Step "Verifying the release package ($PackageDir)"
$ManifestPath = Join-Path $PackageDir "MANIFEST.sha256"
if (-not (Test-Path $ManifestPath)) {
    throw "MANIFEST.sha256 is missing: this is not a package built by prepare_server_copy.ps1. A plain copy of a source folder is not installed."
}
$NewFiles = @{}
foreach ($Line in (Get-Content $ManifestPath)) {
    if ($Line -match '^([0-9a-f]{64})\s+(.+)$') { $NewFiles[$Matches[2].Trim()] = $Matches[1] }
}
if ($NewFiles.Count -eq 0) { throw "MANIFEST.sha256 lists no files." }
$Problems = @()
foreach ($Rel in $NewFiles.Keys) {
    $File = Join-Path $PackageDir ($Rel.Replace('/', '\'))
    if (-not (Test-Path $File)) { $Problems += "missing: $Rel"; continue }
    if ((Get-FileHash -Path $File -Algorithm SHA256).Hash.ToLower() -ne $NewFiles[$Rel]) { $Problems += "changed: $Rel" }
}
foreach ($File in (Get-ChildItem -Path $PackageDir -Recurse -File -Force)) {
    $Rel = $File.FullName.Substring($PackageDir.Length + 1).Replace('\', '/')
    if ($Rel -ne "MANIFEST.sha256" -and -not $NewFiles.ContainsKey($Rel)) { $Problems += "not in the manifest: $Rel" }
}
if ($Problems.Count) {
    $Problems | Select-Object -First 20 | ForEach-Object { Write-Host "  $_" -ForegroundColor Red }
    $Hint = ""
    if (@($Problems | Where-Object { $_ -like "not in the manifest:*" }).Count) {
        $Hint = " Files that are not in the manifest usually mean the zip was extracted into a folder that holds other files (for example the zip itself): extract it into a folder of its own and run the script from there."
    }
    throw "The package does not match its manifest ($($Problems.Count) problem(s)). Nothing was changed. Copy the package again and compare the zip's SHA-256 with the published one.$Hint"
}
$NewBuild = Get-NexusExpectedBuild -ProjectDir $PackageDir
$OldBuild = Get-NexusExpectedBuild -ProjectDir $InstallDir
Write-Host "Package is intact: $($NewFiles.Count) files, version $($NewBuild.Version), commit $($NewBuild.Commit)." -ForegroundColor Green
Write-Host "Installed now   : version $($OldBuild.Version), commit $(if ($OldBuild.Commit) { $OldBuild.Commit } else { '(not recorded)' })."

$Registration = Get-NexusServerRegistration -Name $ServiceName
if ($Registration.Kind -eq "none") { throw "No Windows service or scheduled task named '$ServiceName' was found. Pass -ServiceName, or use install_windows_server.ps1." }
Write-Host "Server runs as a $($Registration.Kind) under '$($Registration.Account)'; that account is kept."

# ======================================================================================================
# 2. Stop   3. Back up
# ======================================================================================================
Step "Stopping the server"
if (-not (Stop-NexusServer -ProjectDir $InstallDir -Name $ServiceName)) { throw "The server could not be stopped. Nothing was changed." }

Step "Backing up (settings, database, current code, installed packages)"
try {
    $Backup = Backup-NexusInstall -ProjectDir $InstallDir -Label ("pre-upgrade-to-" + $NewBuild.Version) -BackupRoot $BackupRoot -SkipDatabase:$SkipDatabaseBackup
} catch {
    Write-Host "Backup failed: $($_.Exception.Message)" -ForegroundColor Red
    Write-Host "Nothing was changed. Starting the server again..." -ForegroundColor Yellow
    Start-NexusServer -ProjectDir $InstallDir -Name $ServiceName
    exit 1
}
$RollbackHint = "`"$PackageDir\upgrade_nexus.ps1`" -InstallDir `"$InstallDir`" -Rollback -BackupDir `"$Backup`""

# ======================================================================================================
# 4-6. Apply the release, packages, settings, database. Any failure here is undone automatically.
# ======================================================================================================
$DatabaseTouched = $false
try {
    Step "Applying the release files"
    # app\ becomes exactly the release's app\: anything the release no longer contains is removed.
    Invoke-Robocopy (Join-Path $PackageDir "app") (Join-Path $InstallDir "app") @("/MIR", "/XD", "__pycache__") "replace app\"
    # Everything else is copied over without deleting: the folder also holds .env, keys, the database, logs,
    # certs and your own scripts, none of which are in a package.
    Invoke-Robocopy $PackageDir $InstallDir @("/E", "/XD", (Join-Path $PackageDir "app")) "copy the other release files"
    # Files the previous release shipped and this one does not (outside app\, which was mirrored above).
    $OldManifest = Join-Path $Backup "settings\MANIFEST.sha256"
    if (Test-Path $OldManifest) {
        $Removed = 0
        foreach ($Line in (Get-Content $OldManifest)) {
            if ($Line -match '^[0-9a-f]{64}\s+(.+)$') {
                $Rel = $Matches[1].Trim()
                if (-not $NewFiles.ContainsKey($Rel) -and $Rel -ne "MANIFEST.sha256" -and $Rel -notmatch '(^|/)\.\.(/|$)') {
                    $Stale = Join-Path $InstallDir ($Rel.Replace('/', '\'))
                    if (Test-Path $Stale -PathType Leaf) { Remove-Item $Stale -Force; $Removed++ }
                }
            }
        }
        if ($Removed) { Write-Host "Removed $Removed file(s) that this release no longer contains." }
    } else {
        Write-Host "No manifest from the previous release: app\ was made identical to the release; other folders may still hold files an older release left behind." -ForegroundColor Yellow
    }

    Step "Installing the pinned Python packages"
    Invoke-Python @("-m", "pip", "install", "--quiet", "-r", (Join-Path $InstallDir "requirements.txt"), "-c", (Join-Path $InstallDir "constraints.txt")) "pip install"

    Step "Settings and database"
    [void](Set-NexusLegacyControlValues -ProjectDir $InstallDir)
    $DatabaseTouched = $true
    Invoke-Python @("-c", "from app.database import init_db; init_db()") "The database upgrade"
    Write-Host "Database schema is at this release's level." -ForegroundColor Green
} catch {
    Write-Host "`nUPGRADE FAILED: $($_.Exception.Message)" -ForegroundColor Red
    Write-Host "Putting the previous release back..." -ForegroundColor Yellow
    try {
        Restore-Code $Backup
        if ($DatabaseTouched -and -not $SkipDatabaseBackup) { Restore-Database $Backup }
        if (-not $SkipLockDown) { [void](Invoke-NexusLockDown -ProjectDir $InstallDir -AllowSystem:$AllowSystem) }
        Start-NexusServer -ProjectDir $InstallDir -Name $ServiceName
        $Check = Wait-NexusHealthy -ProjectDir $InstallDir
        Write-Host "Previous release restored and started: $($Check.Detail)." -ForegroundColor $(if ($Check.Ok) { "Green" } else { "Red" })
    } catch {
        Write-Host "The automatic restore also failed: $($_.Exception.Message)" -ForegroundColor Red
        Write-Host "The server is STOPPED. Backup: $Backup" -ForegroundColor Red
        Write-Host "Restore by hand with: $RollbackHint -RestoreDatabase" -ForegroundColor Yellow
    }
    exit 1
}

# ======================================================================================================
# 7. Lock-down   8. Start and verify
# ======================================================================================================
if ($SkipLockDown) {
    Write-Warning "-SkipLockDown: new files keep whatever permissions they were copied with. Run scripts\lock_down_install_folder.ps1."
} else {
    Step "Re-applying the install-folder lock-down"
    try {
        [void](Invoke-NexusLockDown -ProjectDir $InstallDir -AllowSystem:$AllowSystem)
    } catch {
        # The release is already installed and the database upgraded, so this is not rolled back. The server stays
        # stopped rather than start with the folder unprotected.
        Write-Host "`nThe new release is installed, but the lock-down failed: $($_.Exception.Message)" -ForegroundColor Red
        Write-Host "The server is STOPPED. Either fix the cause and run scripts\lock_down_install_folder.ps1, then .\restart_nexus.ps1;" -ForegroundColor Yellow
        Write-Host "or run this upgrade again with -AllowSystem (SYSTEM server) or -SkipLockDown. Backup of the previous state: $Backup" -ForegroundColor Yellow
        exit 1
    }
}

Step "Starting the server and checking it"
$Started = Get-Date
Start-NexusServer -ProjectDir $InstallDir -Name $ServiceName
$Check = Wait-NexusHealthy -ProjectDir $InstallDir -StartedAfter $Started
if ($Check.Ok) {
    Write-Host "`nUpgrade complete: $($Check.Detail)." -ForegroundColor Green
    Write-Host "Backup of the previous state: $Backup" -ForegroundColor Cyan
    Write-Host "To go back:  $RollbackHint -RestoreDatabase" -ForegroundColor DarkGray
    exit 0
}
Write-Host "`nThe new release was installed but did NOT pass its health check: $($Check.Detail)." -ForegroundColor Red
Write-Host "Log: $InstallDir\logs\nexus_server.log" -ForegroundColor Yellow
Write-Host "To go back to the previous release:  $RollbackHint -RestoreDatabase" -ForegroundColor Yellow
exit 1
