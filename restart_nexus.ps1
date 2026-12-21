<#
.SYNOPSIS
    One-step restart of NexusOrchestrator on this server (run in an ADMINISTRATOR PowerShell).
.DESCRIPTION
    Works for both ways the server is registered: the NSSM Windows service or the boot-time scheduled task.

    1. Asks the server to stop and waits (up to 45 seconds) for it to record the jobs that were running.
    2. Ends whatever is left, INCLUDING the job processes it started (process tree), so no job keeps running
       unwatched while the new server records it as failed and starts it again. Other Python programs on the
       machine are left alone.
    3. Starts it again.
    4. Waits until /health reports status "ok", this install's version and an active scheduler, and reports
       success or what to look at. "Something answered on the port" is not counted as success.

    Optional:  -InstallRequirements   installs the pinned packages (requirements.txt with constraints.txt)
                                      AFTER the server has stopped, keeping the previous package list in
                                      logs\pip-freeze-before-<time>.txt so it can be put back.
    Run:       powershell -ExecutionPolicy Bypass -File .\restart_nexus.ps1
#>
param(
    [string]$TaskName = "NexusOrchestrator",
    [int]$WaitSeconds = 150,
    [int]$StopGraceSeconds = 45,
    [switch]$InstallRequirements,
    [switch]$Force
)

$ErrorActionPreference = "Stop"
$ProjectDir = $PSScriptRoot
. (Join-Path $ProjectDir "scripts\NexusServerControl.ps1")

if (-not (Test-NexusAdministrator)) { throw "Please run this from an Administrator PowerShell (right-click PowerShell, Run as administrator)." }

$Registration = Get-NexusServerRegistration -Name $TaskName
if ($Registration.Kind -eq "none") {
    throw "No Windows service or scheduled task named '$TaskName' was found. Check the name (Get-Service / Get-ScheduledTask) or pass -TaskName."
}
Write-Host "Server is registered as a $(if ($Registration.Kind -eq 'service') { 'Windows service' } else { 'scheduled task' }) named '$TaskName', running as '$($Registration.Account)'." -ForegroundColor Cyan
if ($Registration.Both) {
    Write-Warning "Both a Windows service and a scheduled task named '$TaskName' exist; they compete for the port. Remove one (re-running install_windows_server.ps1 does this)."
}

$py = Join-Path $ProjectDir ".venv\Scripts\python.exe"
if ($InstallRequirements) {
    foreach ($f in @("requirements.txt", "constraints.txt")) {
        if (-not (Test-Path (Join-Path $ProjectDir $f))) { throw "$f not found in $ProjectDir. Nothing was changed." }
    }
}

# What the old server was, to tell it apart from the new one afterwards.
$Before = Invoke-NexusHealthRequest -Url (Get-NexusHealthUrl -ProjectDir $ProjectDir) -ProjectDir $ProjectDir
if ($Before -and -not $Force) {
    try {
        $h = $Before.Body | ConvertFrom-Json
        if ($h.running_jobs -gt 0) {
            Write-Warning "$($h.running_jobs) job(s) are running. They will be stopped and recorded as interrupted (their retry and alert rules then apply)."
        }
    } catch {}
}

$RestartTime = Get-Date
if (-not (Stop-NexusServer -ProjectDir $ProjectDir -Name $TaskName -GraceSeconds $StopGraceSeconds)) {
    throw "The server could not be stopped (processes from $ProjectDir are still running). Nothing was started."
}

if ($InstallRequirements) {
    # Packages are replaced only now that nothing has them loaded. The list of what was installed is kept
    # first: if the install fails part-way, 'pip install -r <that file>' puts the old set back.
    New-Item -ItemType Directory -Path (Join-Path $ProjectDir "logs") -Force | Out-Null
    $FreezeFile = Join-Path $ProjectDir ("logs\pip-freeze-before-{0}.txt" -f (Get-Date -Format "yyyyMMdd-HHmmss"))
    $ErrorActionPreference = "Continue"
    & $py -m pip freeze 2>$null | Set-Content -Path $FreezeFile -Encoding ASCII
    $ErrorActionPreference = "Stop"
    Write-Host "Installing the pinned packages (previous versions listed in $FreezeFile)..." -ForegroundColor Cyan
    & cmd.exe /c "`"$py`" -m pip install -r `"$ProjectDir\requirements.txt`" -c `"$ProjectDir\constraints.txt`" 2>&1" | Out-Host
    if ($LASTEXITCODE -ne 0) {
        Write-Host "pip install failed (exit $LASTEXITCODE). Putting the previous packages back..." -ForegroundColor Red
        & cmd.exe /c "`"$py`" -m pip install -r `"$FreezeFile`" 2>&1" | Out-Host
        $Restored = ($LASTEXITCODE -eq 0)
        Start-NexusServer -ProjectDir $ProjectDir -Name $TaskName
        throw "pip install failed. The previous packages were $(if ($Restored) { 'restored' } else { 'NOT fully restored (see above)' }) and the server was started again. Previous versions: $FreezeFile"
    }
}

Write-Host "Starting '$TaskName'..." -ForegroundColor Cyan
Start-NexusServer -ProjectDir $ProjectDir -Name $TaskName

$Check = Wait-NexusHealthy -ProjectDir $ProjectDir -WaitSeconds $WaitSeconds -StartedAfter $RestartTime
if ($Check.Ok) {
    Write-Host "NexusOrchestrator is back up: $($Check.Detail)." -ForegroundColor Green
} else {
    Write-Host "The restart did NOT complete cleanly: $($Check.Detail)." -ForegroundColor Red
    Write-Host "Look at: $ProjectDir\logs\nexus_server.log  and  $ProjectDir\logs\task_startup.log (scheduled task) or logs\service-stderr.log (service)" -ForegroundColor Yellow
    exit 1
}
