<#
.SYNOPSIS
    Registers NexusOrchestrator in Windows Task Scheduler for automatic background startup.
.DESCRIPTION
    Supports both headless Windows Server boot startup (-InstallMode AtStartup, running under SYSTEM
    or a Domain Service Account before any user logs in) and workstation logon (-InstallMode AtLogOn).
#>
param(
    [ValidateSet("AtStartup", "AtLogOn")]
    [string]$InstallMode = "AtStartup",

    [string]$TaskName = "NexusOrchestrator",
    [string]$ServiceAccount = "SYSTEM",
    [string]$ServicePassword = ""
)

$ErrorActionPreference = "Stop"
$ProjectDir = $PSScriptRoot
$PythonExe = Join-Path $ProjectDir ".venv\Scripts\python.exe"

if (-not (Test-Path $PythonExe)) {
    throw "Python virtual environment not found at $PythonExe. Run install_windows_server.ps1 or 'python -m venv .venv' first."
}

Write-Host "Registering Windows Scheduled Task '$TaskName' ($InstallMode) for $ProjectDir..." -ForegroundColor Cyan
New-Item -ItemType Directory -Path "$ProjectDir\logs" -Force | Out-Null

$CmdExe = "$env:SystemRoot\System32\cmd.exe"
$CmdArgs = "/c `"`"$PythonExe`" `"$ProjectDir\run.py`" >> `"$ProjectDir\logs\task_startup.log`" 2>&1`""

$Action = New-ScheduledTaskAction `
    -Execute $CmdExe `
    -Argument $CmdArgs `
    -WorkingDirectory $ProjectDir

$Settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -RestartCount 3 `
    -RestartInterval (New-TimeSpan -Minutes 1) `
    -StartWhenAvailable

if ($ServiceAccount -eq "SYSTEM") {
    Write-Warning "The scheduler will run as SYSTEM. Any job that runs under the service account then has full control of this server. Prefer a dedicated account: -ServiceAccount 'DOMAIN\svc_nexus_orch' -ServicePassword '...' (see 'Job isolation' in WINDOWS_SERVER_INSTALLATION_GUIDE.md)."
}

if ($InstallMode -eq "AtStartup") {
    $Trigger = New-ScheduledTaskTrigger -AtStartup
    if ($ServiceAccount -eq "SYSTEM") {
        $Principal = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\SYSTEM" -LogonType ServiceAccount -RunLevel Highest
        Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Principal $Principal -Settings $Settings -Force | Out-Null
    } else {
        Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Settings $Settings -User $ServiceAccount -Password $ServicePassword -RunLevel Highest -Force | Out-Null
    }
    Write-Host "Registered '$TaskName' to start automatically at Windows Server boot (no user login required)!" -ForegroundColor Green
} else {
    $Trigger = New-ScheduledTaskTrigger -AtLogOn
    $Principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Highest
    Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Principal $Principal -Settings $Settings -Force | Out-Null
    Write-Host "Registered '$TaskName' to start automatically at user logon!" -ForegroundColor Green
}

Write-Host "Start immediately via: Start-ScheduledTask -TaskName '$TaskName'" -ForegroundColor Yellow
