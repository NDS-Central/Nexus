<#
.SYNOPSIS
    Automated Windows Server Production Installer for NexusOrchestrator
.DESCRIPTION
    Supports Windows Server 2016, 2019, 2022, and 2025 with Python 3.11, 3.12, or 3.13.

    A NEW install: builds .venv with the pinned package versions, writes .env with the production controls ON
    (sign-in, second-person approval of job changes, jobs refused unless they run as a separate job account,
    jobs get only a short list of environment variables), generates the vault master key and puts a copy of the
    RAW key in an Administrators-only escrow file, opens the firewall port, registers the service under the
    dedicated account you name, locks the install folder down and checks that the server really came up.

    An EXISTING install (re-run after copying a new release; prefer upgrade_nexus.ps1, which also keeps a copy
    of the old code): stops the server first, backs up the database outside the install folder, keeps the
    service account exactly as it is, never switches on a control that was off (the three job controls are
    written into .env with the values the server was really running with, and a warning says so), re-applies
    the folder lock-down and verifies the restart.

.PARAMETER ServiceAccount
    The account the scheduler runs as. Required for a new install: 'CORP\svc_nexus_orch' (its password is
    asked for) or a group managed service account 'CORP\gmsa-nexus$' (no password). Never an administrator.
.PARAMETER ServiceCredential
    The service account and its password as a credential object, for unattended installs.
.PARAMETER AllowSystem
    Run the scheduler as SYSTEM. Not recommended: every job that runs as the service then owns the server.
.PARAMETER JobAccount
    Low-privilege Windows account(s) that jobs run as, e.g. 'CORP\svc_nexus_jobs'. Gets read access to
    scripts\ and the Python interpreter only.
.PARAMETER JobAccountCredentialName
    Name of the Vault credential that holds the job account (written to JOB_DEFAULT_RUN_AS_CREDENTIAL). Create
    that credential in the console (Vault, type Domain Account) after the first sign-in.
.PARAMETER JobWritableFolder
    Folders the job account may write to (outside the program folders).
.PARAMETER DatabaseUrl
    PostgreSQL URL. It contains the database password, and a command line is kept in PowerShell history and
    process-creation logs: prefer -PromptDatabaseUrl, which asks for it without echoing.
.PARAMETER SchedulerTimezone
    IANA time zone schedules are read in, e.g. America/Chicago. Default: the server's own time zone.
.EXAMPLE
    .\install_windows_server.ps1 -ServiceAccount 'CORP\svc_nexus_orch' -JobAccount 'CORP\svc_nexus_jobs' -JobAccountCredentialName 'Job Runner'
.EXAMPLE
    .\install_windows_server.ps1 -ServiceAccount 'CORP\gmsa-nexus$' -PromptDatabaseUrl
#>
param(
    [int]$Port = 8080,
    [string]$DatabaseUrl = "",
    [switch]$PromptDatabaseUrl,
    [string]$ServiceAccount = "",
    [System.Management.Automation.PSCredential]$ServiceCredential,
    [switch]$AllowSystem,
    [string[]]$JobAccount = @(),
    [string]$JobAccountCredentialName = "",
    [string[]]$JobWritableFolder = @(),
    [string]$SchedulerTimezone = "",
    [string]$BackupRoot = "",
    [switch]$SkipFirewall,
    [switch]$SkipServiceRegistration,
    [switch]$SkipLockDown,
    [switch]$SkipDatabaseBackup
)

$ErrorActionPreference = "Stop"
# Ensure TLS 1.2 is enabled on Windows Server 2016 PowerShell 5.1
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$ProjectDir = $PSScriptRoot
Set-Location $ProjectDir
. (Join-Path $ProjectDir "scripts\NexusServerControl.ps1")
$ServiceName = "NexusOrchestrator"

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host " NexusOrchestrator - Windows Server Production Installer" -ForegroundColor Cyan
Write-Host " Target Directory : $ProjectDir"
Write-Host "============================================================" -ForegroundColor Cyan

if (-not (Test-NexusAdministrator)) {
    throw "Run this installer from an Administrator PowerShell (right-click PowerShell, Run as administrator)."
}

$EnvPath = "$ProjectDir\.env"
$IsUpgrade = Test-Path $EnvPath
$Registration = Get-NexusServerRegistration -Name $ServiceName
if ($ServiceCredential -and -not $ServiceAccount) { $ServiceAccount = $ServiceCredential.UserName }

# Which account will the scheduler run as? Decided before anything is changed.
#   - An account that is already registered is KEPT (an upgrade must never move the scheduler back to SYSTEM).
#   - A new registration needs -ServiceAccount; SYSTEM only with -AllowSystem.
$ExistingAccount = $Registration.Account
$ChangeAccount = [bool]$ServiceAccount -and $ExistingAccount -and ($ServiceAccount -ine $ExistingAccount)
$EffectiveAccount = if ($ServiceAccount) { $ServiceAccount } elseif ($ExistingAccount) { $ExistingAccount } elseif ($AllowSystem) { "NT AUTHORITY\SYSTEM" } else { "" }
if (-not $SkipServiceRegistration -and -not $EffectiveAccount) {
    throw ("-ServiceAccount is required: the dedicated, non-administrator account the scheduler runs as, e.g. " +
           "-ServiceAccount 'CORP\svc_nexus_orch' (its password is asked for) or a group managed service account " +
           "-ServiceAccount 'CORP\gmsa-nexus$'. Under SYSTEM every job that runs as the service owns this server; " +
           "pass -AllowSystem only if you accept that. Nothing was changed.")
}
$EffectiveIsSystem = $EffectiveAccount -match '^(NT AUTHORITY\\)?SYSTEM$|^LocalSystem$'
if ($EffectiveIsSystem -and -not $AllowSystem -and -not $ExistingAccount) {
    throw "Refusing to install the scheduler as SYSTEM without -AllowSystem. Nothing was changed."
}
if ($EffectiveIsSystem) {
    Write-Warning "The scheduler runs as SYSTEM. Any job that runs as the service has full control of this server. Move it to a dedicated account: re-run with -ServiceAccount 'DOMAIN\svc_nexus_orch'."
}
if ($DatabaseUrl) {
    Write-Warning "-DatabaseUrl puts the database password on the command line (PowerShell history, transcripts, process-creation logs). Use -PromptDatabaseUrl next time, and clear this session's history: Clear-History; Remove-Item (Get-PSReadLineOption).HistorySavePath"
}
if ($PromptDatabaseUrl -and -not $DatabaseUrl) {
    $SecureUrl = Read-Host "PostgreSQL URL (postgresql+psycopg2://user:password@host:5432/db?sslmode=require)" -AsSecureString
    $DatabaseUrl = (New-Object System.Management.Automation.PSCredential("x", $SecureUrl)).GetNetworkCredential().Password
}

# Refresh PATH in case Python was just installed in the current session
$MachinePath = [System.Environment]::GetEnvironmentVariable("Path", "Machine")
$UserPath = [System.Environment]::GetEnvironmentVariable("Path", "User")
$env:Path = "$MachinePath;$UserPath"

# 1. Locate Installed System Python (3.11, 3.12, or 3.13 - 64-bit)
$BasePythonExe = $null
$PyCmd = Get-Command python.exe -ErrorAction SilentlyContinue
if ($PyCmd -and (Test-Path $PyCmd.Source) -and ($PyCmd.Source -notmatch "WindowsApps")) {
    $BasePythonExe = $PyCmd.Source
}
if (-not $BasePythonExe) {
    $CandidatePaths = @(
        "C:\Program Files\Python312\python.exe",
        "C:\Program Files\Python313\python.exe",
        "C:\Program Files\Python311\python.exe",
        "C:\Program Files\Python310\python.exe"
    )
    $BasePythonExe = $CandidatePaths | Where-Object { Test-Path $_ } | Select-Object -First 1
}
if (-not $BasePythonExe) {
    throw "Python 3.11+ (64-bit) was not found on PATH or under C:\Program Files\Python3xx. Please install 64-bit Python first."
}
Write-Host "[1/7] Using System Python: $BasePythonExe ($(& $BasePythonExe --version))" -ForegroundColor Green

foreach ($Needed in @("requirements.txt", "constraints.txt")) {
    if (-not (Test-Path (Join-Path $ProjectDir $Needed))) { throw "$Needed is missing from $ProjectDir. The release package is incomplete." }
}

# 2. An existing server is stopped BEFORE packages or the database are touched, and backed up.
$VenvPython = "$ProjectDir\.venv\Scripts\python.exe"
$RestartTime = Get-Date
$BackupDir = $null
if ($Registration.Kind -ne "none" -or @(Get-NexusServerProcess -ProjectDir $ProjectDir).Count -gt 0) {
    Write-Host "[2/7] Existing server found: stopping it before anything is changed..." -ForegroundColor Cyan
    if (-not (Stop-NexusServer -ProjectDir $ProjectDir -Name $ServiceName)) {
        throw "The running server could not be stopped. Nothing was changed."
    }
} else {
    Write-Host "[2/7] No running server found." -ForegroundColor Green
}
if ($IsUpgrade -and (Test-Path $VenvPython)) {
    Write-Host "      Backing up settings and the database (outside the install folder)..." -ForegroundColor Cyan
    $BackupDir = Backup-NexusInstall -ProjectDir $ProjectDir -Label "pre-install" -BackupRoot $BackupRoot -SkipCode -SkipDatabase:$SkipDatabaseBackup
}

# 3. Validate or Rebuild Virtual Environment (.venv), then install the PINNED package versions
$NeedsVenvRebuild = $true
if (Test-Path $VenvPython) {
    # Verify .venv is actually runnable on THIS machine (catches .venv copied from another workstation with Python313!)
    try {
        $null = & $VenvPython -c "import sys; print(sys.version)" 2>&1
        if ($LASTEXITCODE -eq 0) {
            $NeedsVenvRebuild = $false
        }
    } catch {
        $NeedsVenvRebuild = $true
    }

    if ($NeedsVenvRebuild) {
        Write-Host "[3/7] Detected stale/copied .venv pointing to a missing Python path. Rebuilding .venv cleanly..." -ForegroundColor Yellow
        Remove-Item -Recurse -Force "$ProjectDir\.venv"
    }
}

if ($NeedsVenvRebuild) {
    Write-Host "[3/7] Creating fresh Python virtual environment (.venv) using $BasePythonExe..." -ForegroundColor Cyan
    & $BasePythonExe -m venv "$ProjectDir\.venv"
    if ($LASTEXITCODE -ne 0) { throw "Creating the virtual environment failed (exit $LASTEXITCODE)." }
}

# constraints.txt pins every package to the versions the tests passed with. Installing without it would take
# whatever PyPI serves today, including releases nobody tested. pip itself is left at the version that came
# with Python rather than upgraded to an unpinned latest.
Write-Host "[3/7] Installing the pinned Python packages (requirements.txt with constraints.txt)..." -ForegroundColor Cyan
& cmd.exe /c "`"$VenvPython`" -m pip install -r `"$ProjectDir\requirements.txt`" -c `"$ProjectDir\constraints.txt`" --quiet 2>&1" | Out-Host
if ($LASTEXITCODE -ne 0) {
    throw "pip install failed with exit code $LASTEXITCODE. The server was left stopped$(if ($BackupDir) { "; backup: $BackupDir" })."
}

# Sets NAME=VALUE in .env text: replaces the active line, else the commented template line, else appends.
function Set-EnvLine([string]$Text, [string]$Name, [string]$Value) {
    $Line = ("$Name=$Value").Replace('$', '$$')
    $Active = "(?m)^[ \t]*" + [regex]::Escape($Name) + "[ \t]*=[^\r\n]*"
    $Commented = "(?m)^[ \t]*#[ \t]*" + [regex]::Escape($Name) + "[ \t]*=[^\r\n]*"
    if ([regex]::IsMatch($Text, $Active)) { return ([regex]$Active).Replace($Text, $Line, 1) }
    if ([regex]::IsMatch($Text, $Commented)) { return ([regex]$Commented).Replace($Text, $Line, 1) }
    return $Text.TrimEnd() + "`r`n$Name=$Value`r`n"
}
function Test-EnvLine([string]$Text, [string]$Name) {
    return [regex]::IsMatch($Text, "(?m)^[ \t]*" + [regex]::Escape($Name) + "[ \t]*=")
}

# 4. Production .env
$EscrowFile = $null
if (-not $IsUpgrade) {
    Write-Host "[4/7] Writing .env with the production controls on and a new vault master key..." -ForegroundColor Cyan
    Copy-Item "$ProjectDir\.env.example" $EnvPath

    $AuthBytes = New-Object byte[] 48
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($AuthBytes)
    $AuthSecret = [Convert]::ToBase64String($AuthBytes).Replace('+', '-').Replace('/', '_').TrimEnd('=')

    # The master key is written to .env wrapped with Windows DPAPI, which only THIS server can open. A copy of
    # the RAW key therefore goes into an Administrators-only escrow file: that copy, not the DPAPI value, is
    # what restores the vault on a rebuilt or replacement server. Python writes it straight to the file, so
    # the key never appears on the screen, in a transcript or on a command line.
    $EscrowDir = Get-NexusBackupRoot -BackupRoot $BackupRoot
    $EscrowFile = Join-Path $EscrowDir ("MASTER-KEY-ESCROW-{0}-{1}.txt" -f $env:COMPUTERNAME, (Get-Date -Format "yyyyMMdd-HHmmss"))
    $KeyScript = @"
import base64, secrets, sys
from app.security import dpapi_protect_bytes
raw = base64.urlsafe_b64encode(secrets.token_bytes(32))
with open(sys.argv[1], 'w', encoding='ascii') as fh:
    fh.write('NexusOrchestrator vault master key (RAW). Move this value to your password vault, then delete this file.\n')
    fh.write('To restore on another server set it as ENCRYPTION_MASTER_KEY in .env, then run: python -m app.vault_admin check\n\n')
    fh.write(raw.decode('ascii') + '\n')
print(dpapi_protect_bytes(raw))
"@
    $env:AUTH_SECRET_KEY = $AuthSecret   # so importing the app does not create a signing-key file as a side effect
    try {
        $MasterKey = & $VenvPython -c $KeyScript $EscrowFile
        if ($LASTEXITCODE -ne 0 -or -not $MasterKey) { throw "Generating the vault master key failed." }
    } finally {
        Remove-Item Env:\AUTH_SECRET_KEY -ErrorAction SilentlyContinue
    }

    $EnvContent = Get-Content $EnvPath -Raw
    $EnvContent = Set-EnvLine $EnvContent "APP_ENV" "production"
    $EnvContent = Set-EnvLine $EnvContent "ENCRYPTION_MASTER_KEY" ("$MasterKey".Trim())
    $EnvContent = Set-EnvLine $EnvContent "AUTH_SECRET_KEY" $AuthSecret
    $EnvContent = Set-EnvLine $EnvContent "PORT" "$Port"
    # A server install is reachable by other machines: always require sign-in.
    $EnvContent = Set-EnvLine $EnvContent "AUTH_REQUIRED" "true"
    # The production controls, written out so nobody has to know what the defaults are:
    #   a job change needs a second person; a local job must run as a separate job account, not as the service;
    #   a job receives a short list of system variables, not the server's environment.
    $EnvContent = Set-EnvLine $EnvContent "JOB_CHANGE_APPROVAL_REQUIRED" "true"
    $EnvContent = Set-EnvLine $EnvContent "JOB_RUN_AS_REQUIRED" "true"
    $EnvContent = Set-EnvLine $EnvContent "JOB_ENV_MODE" "allowlist"
    if ($JobAccountCredentialName) {
        $EnvContent = Set-EnvLine $EnvContent "JOB_DEFAULT_RUN_AS_CREDENTIAL" $JobAccountCredentialName
    }
    if ($SchedulerTimezone) {
        $EnvContent = Set-EnvLine $EnvContent "SCHEDULER_TIMEZONE" $SchedulerTimezone
    }
    if ($DatabaseUrl) {
        $EnvContent = Set-EnvLine $EnvContent "DATABASE_URL" $DatabaseUrl
    } else {
        # SQLite lives in data\, not in the install folder itself, so the service account needs no right to
        # create files next to run.py (see scripts\lock_down_install_folder.ps1).
        New-Item -ItemType Directory -Path "$ProjectDir\data" -Force | Out-Null
        $EnvContent = Set-EnvLine $EnvContent "DATABASE_URL" "sqlite:///data/scheduler.db"
    }
    Set-Content -Path $EnvPath -Value $EnvContent -Encoding UTF8
    Write-Host "      Sign-in is REQUIRED. First login: user 'admin', password in $ProjectDir\.initial_admin_password.txt (you must choose a new one at once; then delete the file)." -ForegroundColor Yellow
    if (-not $JobAccountCredentialName) {
        Write-Host "      JOB_RUN_AS_REQUIRED=true: local jobs are refused until a job names a Run-As account, or you store the job" -ForegroundColor Yellow
        Write-Host "      account in the Vault and set JOB_DEFAULT_RUN_AS_CREDENTIAL=<its name> in .env (guide section 4a)." -ForegroundColor Yellow
    }
} else {
    $EnvContent = Get-Content $EnvPath -Raw
    if ($PSBoundParameters.ContainsKey("Port")) {
        Write-Host "[4/7] Existing .env found at $EnvPath - setting PORT=$Port..." -ForegroundColor Green
        $EnvContent = Set-EnvLine $EnvContent "PORT" "$Port"
    } elseif ($EnvContent -match "(?m)^PORT=(\d+)") {
        $Port = [int]$Matches[1]
        Write-Host "[4/7] Existing .env found at $EnvPath - preserving configured PORT=$Port..." -ForegroundColor Green
    }
    if ($DatabaseUrl) {
        $EnvContent = Set-EnvLine $EnvContent "DATABASE_URL" $DatabaseUrl
    }
    if ($SchedulerTimezone) {
        $EnvContent = Set-EnvLine $EnvContent "SCHEDULER_TIMEZONE" $SchedulerTimezone
    }
    if ($JobAccountCredentialName) {
        $EnvContent = Set-EnvLine $EnvContent "JOB_DEFAULT_RUN_AS_CREDENTIAL" $JobAccountCredentialName
    }

    Set-Content -Path $EnvPath -Value $EnvContent -Encoding UTF8
    # Controls that this release switches on by default are written out with their OLD values when .env does
    # not mention them, so the upgrade does not change what the server does (see the function's own notes).
    [void](Set-NexusLegacyControlValues -ProjectDir $ProjectDir)
}

# 5. Database schema, with the server stopped (merge stderr via cmd.exe so PowerShell never throws NativeCommandError on Python warnings)
Write-Host "[5/7] Preparing the database (schema upgrade and defaults)..." -ForegroundColor Cyan
& cmd.exe /c "`"$VenvPython`" -c `"from app.database import init_db; init_db()`" 2>&1" | Out-Host
$InitExit = $LASTEXITCODE
if ($InitExit -ne 0) {
    throw "Database initialization failed with exit code $InitExit. The server was left stopped$(if ($BackupDir) { "; the backup taken before this step is in $BackupDir" })."
}
Write-Host "      Database schema & seed defaults verified." -ForegroundColor Green

# 6. Configure Windows Defender Firewall Rule
if (-not $SkipFirewall) {
    $RuleName = "NexusOrchestrator Web & API (TCP $Port)"
    if (-not (Get-NetFirewallRule -DisplayName $RuleName -ErrorAction SilentlyContinue)) {
        Write-Host "[6/7] Opening Windows Firewall inbound TCP port $Port (Domain and Private networks)..." -ForegroundColor Cyan
        New-NetFirewallRule -DisplayName $RuleName -Direction Inbound -Protocol TCP -LocalPort $Port -Action Allow -Profile Domain,Private | Out-Null
    } else {
        Write-Host "[6/7] Firewall rule '$RuleName' already exists." -ForegroundColor Green
    }
}

# The audit trail's copy outside the database goes to logs\audit and, when this source exists, to the Windows
# Application event log, where an event forwarder / SIEM agent can collect it.
try {
    if (-not [System.Diagnostics.EventLog]::SourceExists("NexusOrchestrator")) {
        New-EventLog -LogName Application -Source "NexusOrchestrator"
        Write-Host "      Registered the 'NexusOrchestrator' source in the Application event log (audit copy)." -ForegroundColor Green
    }
} catch {
    Write-Warning "Could not register the 'NexusOrchestrator' event log source: $($_.Exception.Message). The audit copy is still written to logs\audit."
}

# 7. Register Persistent Windows Service (NSSM preferred, fallback to Boot Scheduled Task)
$ServiceKind = $Registration.Kind
if (-not $SkipServiceRegistration) {
    $NssmCmd = Get-Command nssm -ErrorAction SilentlyContinue
    $UseService = ($Registration.Kind -eq "service") -or ($Registration.Kind -eq "none" -and $NssmCmd)
    New-Item -ItemType Directory -Path "$ProjectDir\logs" -Force | Out-Null

    if ($UseService) {
        if (-not $NssmCmd) { throw "The server is registered as a Windows service but nssm is not on PATH. Install NSSM or restore PATH, then re-run." }
        if ($Registration.Kind -ne "service") {
            Write-Host "[7/7] Registering native Windows Service '$ServiceName' via NSSM..." -ForegroundColor Cyan
            & nssm install $ServiceName $VenvPython "$ProjectDir\run.py" | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "nssm install failed (exit $LASTEXITCODE)." }
            $SetServiceAccount = -not $EffectiveIsSystem
        } else {
            Write-Host "[7/7] Windows Service '$ServiceName' already registered (runs as '$ExistingAccount')." -ForegroundColor Green
            $SetServiceAccount = $ChangeAccount -and -not $EffectiveIsSystem
        }
        & nssm set $ServiceName AppDirectory $ProjectDir | Out-Null
        & nssm set $ServiceName DisplayName "NexusOrchestrator Automation Platform" | Out-Null
        & nssm set $ServiceName Start SERVICE_AUTO_START | Out-Null
        & nssm set $ServiceName AppStdout "$ProjectDir\logs\service-stdout.log" | Out-Null
        & nssm set $ServiceName AppStderr "$ProjectDir\logs\service-stderr.log" | Out-Null
        # Rotate the captured console output instead of letting two files grow for the life of the install.
        & nssm set $ServiceName AppRotateFiles 1 | Out-Null
        & nssm set $ServiceName AppRotateOnline 1 | Out-Null
        & nssm set $ServiceName AppRotateBytes 10485760 | Out-Null
        # On stop: give the server 35 seconds to record running jobs before it is ended; restart it a minute after a crash.
        & nssm set $ServiceName AppStopMethodConsole 35000 | Out-Null
        & nssm set $ServiceName AppExit Default Restart | Out-Null
        & nssm set $ServiceName AppRestartDelay 60000 | Out-Null

        if ($SetServiceAccount) {
            $IsGmsa = $EffectiveAccount.EndsWith('$')
            $PlainPassword = $null
            if (-not $IsGmsa) {
                if (-not $ServiceCredential) {
                    $ServiceCredential = Get-Credential -UserName $EffectiveAccount -Message "Password for the account the NexusOrchestrator service runs as"
                }
                if (-not $ServiceCredential) { throw "No password was given for $EffectiveAccount." }
                $PlainPassword = $ServiceCredential.GetNetworkCredential().Password
            }
            # Set through the service manager's own API, inside this process: the password is never an argument
            # of nssm.exe or sc.exe, so it does not reach process-creation logs or PowerShell history.
            $Svc = Get-CimInstance Win32_Service -Filter "Name='$ServiceName'"
            $Result = Invoke-CimMethod -InputObject $Svc -MethodName Change -Arguments @{ StartName = $EffectiveAccount; StartPassword = $PlainPassword }
            $PlainPassword = $null
            if ($Result.ReturnValue -ne 0) {
                throw "Could not set the service account to $EffectiveAccount (Win32_Service.Change returned $($Result.ReturnValue)). Check the name, the password and the 'Log on as a service' right."
            }
            Write-Host "      Service account set to $EffectiveAccount. It needs the 'Log on as a service' right (Local Security Policy)." -ForegroundColor Yellow
        }
        # Two launchers for one server fight over the port at every start: remove a leftover scheduled task.
        if (Get-ScheduledTask -TaskName $ServiceName -ErrorAction SilentlyContinue) {
            Unregister-ScheduledTask -TaskName $ServiceName -Confirm:$false
            Write-Host "      Removed the older scheduled task '$ServiceName' (the Windows service replaces it)." -ForegroundColor Yellow
        }
        $ServiceKind = "service"
    } else {
        Write-Host "[7/7] Boot-time Windows Scheduled Task..." -ForegroundColor Cyan
        # An existing task keeps its account: setup_windows_startup.ps1 only registers when there is none, or
        # when a different -ServiceAccount was asked for explicitly.
        $TaskArgs = @{ InstallMode = "AtStartup"; TaskName = $ServiceName }
        if ($Registration.Kind -eq "task" -and -not $ChangeAccount) {
            # nothing to pass: the script reports the existing registration and leaves it alone
        } else {
            $TaskArgs["ServiceAccount"] = $EffectiveAccount
            if ($ServiceCredential) { $TaskArgs["ServiceCredential"] = $ServiceCredential }
            if ($EffectiveIsSystem) { $TaskArgs["AllowSystem"] = $true }
            if ($ChangeAccount) { $TaskArgs["Force"] = $true }
        }
        & "$ProjectDir\setup_windows_startup.ps1" @TaskArgs
        $ServiceKind = "task"
    }
}

# Remember WHICH accounts this install uses (names only), so an upgrade can re-apply the lock-down unprompted.
if ($EffectiveAccount) {
    $PreviousState = Read-NexusInstallState -ProjectDir $ProjectDir
    if (-not $JobAccount.Count -and $PreviousState -and $PreviousState.job_accounts) { $JobAccount = @($PreviousState.job_accounts) }
    if (-not $JobWritableFolder.Count -and $PreviousState -and $PreviousState.job_writable_folders) { $JobWritableFolder = @($PreviousState.job_writable_folders) }
    Write-NexusInstallState -ProjectDir $ProjectDir -ServiceAccount $EffectiveAccount -JobAccount $JobAccount -JobWritableFolder $JobWritableFolder -ServiceKind $ServiceKind
}

# Lock the folder down BEFORE the server is started under its account: only Administrators, SYSTEM and
# (read-only, except logs\, temp\, data\) the service account; job accounts get scripts\ and .venv\ only.
$LockedDown = $false
if ($SkipLockDown) {
    Write-Warning "-SkipLockDown: the install folder keeps the permissions it inherited. Every user of this server may be able to read .env, the vault key and the database. Run scripts\lock_down_install_folder.ps1."
} elseif ($EffectiveAccount) {
    Write-Host "Locking down the install folder..." -ForegroundColor Cyan
    $LockArgs = @{ ServiceAccount = $(if ($EffectiveIsSystem) { "NT AUTHORITY\SYSTEM" } else { $EffectiveAccount }); InstallDir = $ProjectDir }
    if ($JobAccount.Count) { $LockArgs["JobAccount"] = $JobAccount }
    if ($JobWritableFolder.Count) { $LockArgs["JobWritableFolder"] = $JobWritableFolder }
    if ($EffectiveIsSystem) { $LockArgs["AllowSystem"] = $true }
    & "$ProjectDir\scripts\lock_down_install_folder.ps1" @LockArgs
    $LockedDown = $true
}

# Start, and prove it: /health must say ok, with this release's version and an active scheduler.
$Verified = $false
if (-not $SkipServiceRegistration) {
    $RestartTime = Get-Date
    Start-NexusServer -ProjectDir $ProjectDir -Name $ServiceName
    Write-Host "Server started; waiting for /health to report ok (this can take up to a minute after an unclean stop)..." -ForegroundColor Cyan
    $Check = Wait-NexusHealthy -ProjectDir $ProjectDir -StartedAfter $RestartTime
    if ($Check.Ok) {
        $Verified = $true
        Write-Host "      VERIFIED: $($Check.Detail)" -ForegroundColor Green
    } else {
        Write-Host "      NOT VERIFIED: $($Check.Detail)" -ForegroundColor Red
        foreach ($Log in @("logs\nexus_server.log", "logs\task_startup.log", "logs\service-stderr.log")) {
            $LogPath = Join-Path $ProjectDir $Log
            if (Test-Path $LogPath) { Write-Host "--- last lines of $Log ---" -ForegroundColor Yellow; Get-Content $LogPath -Tail 25 }
        }
        Write-Host "Tip: stop the service/task and run '.\.venv\Scripts\python.exe run.py' in PowerShell to see the start-up output directly." -ForegroundColor Yellow
    }
}

$BannerColor = if ($Verified -or $SkipServiceRegistration) { "Green" } else { "Red" }
Write-Host "============================================================" -ForegroundColor $BannerColor
if ($Verified) {
    Write-Host " Installation complete and verified. Dashboard (on this server): http://localhost:$Port" -ForegroundColor Green
} elseif ($SkipServiceRegistration) {
    Write-Host " Files, packages and database are ready. No service was registered (-SkipServiceRegistration)." -ForegroundColor Green
} else {
    Write-Host " Installation finished but the server did NOT pass its health check. See the messages above." -ForegroundColor Red
}
Write-Host "============================================================" -ForegroundColor $BannerColor

if ($EscrowFile) {
    Write-Host ""
    Write-Host " ACTION REQUIRED - VAULT MASTER KEY ESCROW" -ForegroundColor Yellow
    Write-Host " The raw vault master key was written to (Administrators only):" -ForegroundColor Yellow
    Write-Host "   $EscrowFile" -ForegroundColor Yellow
    Write-Host " Move its contents to your password vault NOW, then delete the file. The ENCRYPTION_MASTER_KEY value in" -ForegroundColor Yellow
    Write-Host " .env is tied to this machine and CANNOT restore the vault on a rebuilt or replacement server; the raw" -ForegroundColor Yellow
    Write-Host " key can. Show it again later with:  .\.venv\Scripts\python.exe -m app.vault_admin export-key" -ForegroundColor Yellow
}
if ($BackupDir) {
    Write-Host ""
    Write-Host " Backup taken before this run: $BackupDir" -ForegroundColor Cyan
}
if (-not $LockedDown -and -not $SkipLockDown) {
    Write-Host ""
    Write-Host " The install folder was NOT locked down (the service account is not known). Run:" -ForegroundColor Yellow
    Write-Host "   .\scripts\lock_down_install_folder.ps1 -ServiceAccount '<service account>' -JobAccount '<job account>'" -ForegroundColor Yellow
}
$EnvNow = if (Test-Path "$ProjectDir\.env") { Get-Content "$ProjectDir\.env" -Raw } else { "" }
if ($EnvNow -notmatch "(?m)^[ \t]*SSL_CERTFILE[ \t]*=[ \t]*\S" -and $EnvNow -notmatch "(?m)^[ \t]*TLS_TERMINATED_BY_PROXY[ \t]*=[ \t]*true" -and $EnvNow -notmatch "(?m)^[ \t]*ALLOW_INSECURE_HTTP[ \t]*=[ \t]*true") {
    Write-Host ""
    Write-Host " NEXT STEP - HTTPS: until HTTPS is on, the console answers on THIS SERVER ONLY (http://localhost:$Port)." -ForegroundColor Yellow
    Write-Host " Scheduled jobs run normally. To let other machines connect, run:  .\enable_https_windows.ps1" -ForegroundColor Yellow
    Write-Host " (or put an HTTPS proxy in front and set TLS_TERMINATED_BY_PROXY=true and TRUSTED_PROXY_IPS in .env)." -ForegroundColor Yellow
}
if (-not $Verified -and -not $SkipServiceRegistration) { exit 1 }
exit 0
