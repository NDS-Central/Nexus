<#
.SYNOPSIS
    Registers NexusOrchestrator in Windows Task Scheduler for automatic background startup.
.DESCRIPTION
    Supports both headless Windows Server boot startup (-InstallMode AtStartup, running under a dedicated
    service account before any user logs in) and workstation logon (-InstallMode AtLogOn).

    The service account is REQUIRED for a server install. The scheduler runs operator-written job scripts;
    under SYSTEM every such job owns the whole machine, so SYSTEM is refused unless -AllowSystem is given.

    An existing task is left exactly as it is (its account is never replaced) unless -Force is given, so
    re-running the installer during an upgrade cannot quietly move the scheduler back to SYSTEM.
.PARAMETER ServiceAccount
    Account the scheduler runs as:
      CORP\svc_nexus_orch      a domain or local account; its password is asked for (never typed on the command line)
      CORP\gmsa-nexus$         a group managed service account (name ends in $): no password is needed or asked for
      SYSTEM                   only together with -AllowSystem
.PARAMETER ServiceCredential
    The account and password as a credential object (Get-Credential), for unattended installs. Do not pass a
    password as plain text: it would be kept in PowerShell history, transcripts and process-creation logs.
.PARAMETER Force
    Replace an existing task registration (and its account) with what is given here.
.EXAMPLE
    .\setup_windows_startup.ps1 -ServiceAccount "CORP\svc_nexus_orch"          # asks for the password
    .\setup_windows_startup.ps1 -ServiceAccount 'CORP\gmsa-nexus$'             # group managed service account
#>
param(
    [ValidateSet("AtStartup", "AtLogOn")]
    [string]$InstallMode = "AtStartup",

    [string]$TaskName = "NexusOrchestrator",
    [string]$ServiceAccount = "",
    [System.Management.Automation.PSCredential]$ServiceCredential,
    [switch]$AllowSystem,
    [switch]$Force
)

$ErrorActionPreference = "Stop"
$ProjectDir = $PSScriptRoot
$PythonExe = Join-Path $ProjectDir ".venv\Scripts\python.exe"
$Launcher = Join-Path $ProjectDir "start_nexus_task.cmd"

if (-not (Test-Path $PythonExe)) {
    throw "Python virtual environment not found at $PythonExe. Run install_windows_server.ps1 or 'python -m venv .venv' first."
}
if (-not (Test-Path $Launcher)) {
    throw "start_nexus_task.cmd is missing from $ProjectDir (it is part of the release package)."
}

$Existing = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
if ($Existing -and -not $Force) {
    # Upgrades re-run the installer. The task, and above all the account it runs as, stays as it was set up.
    Write-Host "Scheduled task '$TaskName' already exists and runs as '$($Existing.Principal.UserId)': left unchanged." -ForegroundColor Green
    Write-Host "(Use -Force together with -ServiceAccount to register it again under a different account.)" -ForegroundColor DarkGray
    if ($Existing.Principal.UserId -match '^(NT AUTHORITY\\)?SYSTEM$|^S-1-5-18$') {
        Write-Warning "It runs as SYSTEM: every job that runs as the service has full control of this server. Move it to a dedicated account: .\setup_windows_startup.ps1 -ServiceAccount 'DOMAIN\svc_nexus_orch' -Force"
    }
    return
}

Write-Host "Registering Windows Scheduled Task '$TaskName' ($InstallMode) for $ProjectDir..." -ForegroundColor Cyan
New-Item -ItemType Directory -Path "$ProjectDir\logs" -Force | Out-Null

# The launcher starts run.py and keeps only the current and the previous start's console output
# (logs\task_startup.log / task_startup.previous.log), instead of appending to one file for ever.
$CmdExe = "$env:SystemRoot\System32\cmd.exe"
$CmdArgs = "/c `"`"$Launcher`"`""

$Action = New-ScheduledTaskAction `
    -Execute $CmdExe `
    -Argument $CmdArgs `
    -WorkingDirectory $ProjectDir

# Restart for as long as it takes: three tries one minute apart used to leave the scheduler down for good when
# the database was still unreachable a few minutes after a reboot. (The server also retries the database itself.)
$Settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -RestartCount 999 `
    -RestartInterval (New-TimeSpan -Minutes 1) `
    -MultipleInstances IgnoreNew `
    -StartWhenAvailable

if ($InstallMode -eq "AtLogOn") {
    $Trigger = New-ScheduledTaskTrigger -AtLogOn
    $Principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Limited
    Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Principal $Principal -Settings $Settings -Force | Out-Null
    Write-Host "Registered '$TaskName' to start automatically at user logon!" -ForegroundColor Green
    Write-Host "Start immediately via: Start-ScheduledTask -TaskName '$TaskName'" -ForegroundColor Yellow
    return
}

if ($ServiceCredential -and -not $ServiceAccount) { $ServiceAccount = $ServiceCredential.UserName }
if (-not $ServiceAccount) {
    throw ("-ServiceAccount is required: the account the scheduler runs as, e.g. -ServiceAccount 'CORP\svc_nexus_orch' " +
           "(its password is asked for) or a group managed service account -ServiceAccount 'CORP\gmsa-nexus$'. " +
           "SYSTEM is possible only with -AllowSystem and is not recommended. Nothing was registered.")
}

$Trigger = New-ScheduledTaskTrigger -AtStartup
$IsSystem = $ServiceAccount -match '^(NT AUTHORITY\\)?SYSTEM$|^LocalSystem$'
$IsGmsa = $ServiceAccount.EndsWith('$')

if ($IsSystem) {
    if (-not $AllowSystem) {
        throw ("Refusing to register the scheduler as SYSTEM: any job that runs as the service would have full control " +
               "of this server and could read the vault key and the database. Use a dedicated account, or pass " +
               "-AllowSystem to accept that. Nothing was registered.")
    }
    Write-Warning "The scheduler will run as SYSTEM (-AllowSystem). Any job that runs under the service account then has full control of this server. See 'Job isolation' in WINDOWS_SERVER_INSTALLATION_GUIDE.md."
    $Principal = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\SYSTEM" -LogonType ServiceAccount -RunLevel Highest
    Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Principal $Principal -Settings $Settings -Force | Out-Null
} elseif ($IsGmsa) {
    # A group managed service account: Windows fetches its password from the domain. Nothing to type or store.
    $Principal = New-ScheduledTaskPrincipal -UserId $ServiceAccount -LogonType Password -RunLevel Limited
    Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Principal $Principal -Settings $Settings -Force | Out-Null
} else {
    if (-not $ServiceCredential) {
        $ServiceCredential = Get-Credential -UserName $ServiceAccount -Message "Password for the account the NexusOrchestrator scheduler runs as"
    }
    if (-not $ServiceCredential) { throw "No password was given for $ServiceAccount. Nothing was registered." }
    # The password goes straight from the credential object to Task Scheduler inside this process. It is never
    # part of a command line, so it does not reach PowerShell history, transcripts or process-creation logs.
    # RunLevel Limited: the scheduler needs no administrator token, and a job that runs as the service gets none.
    Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Settings $Settings `
        -User $ServiceCredential.UserName -Password $ServiceCredential.GetNetworkCredential().Password `
        -RunLevel Limited -Force | Out-Null
}
Write-Host "Registered '$TaskName' to start automatically at Windows Server boot as '$ServiceAccount' (no user login required)!" -ForegroundColor Green
Write-Host "The account needs the 'Log on as a batch job' right (Local Security Policy > User Rights Assignment)." -ForegroundColor Yellow
Write-Host "Start immediately via: Start-ScheduledTask -TaskName '$TaskName'" -ForegroundColor Yellow
