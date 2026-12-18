<#
.SYNOPSIS
    Automated Windows Server Production Installer for NexusOrchestrator
.DESCRIPTION
    Supports Windows Server 2016, 2019, 2022, and 2025 with Python 3.11, 3.12, or 3.13.
    Automatically refreshes PATH, detects copied/stale .venv folders from other machines
    (e.g. pointing to a missing Python313 path), rebuilds .venv cleanly with the server's
    installed Python, generates a 256-bit Fernet key, opens firewall port, and registers service.
#>
param(
    [int]$Port = 8080,
    [string]$DatabaseUrl = "",
    [switch]$SkipFirewall,
    [switch]$SkipServiceRegistration
)

$ErrorActionPreference = "Stop"
# Ensure TLS 1.2 is enabled on Windows Server 2016 PowerShell 5.1
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$ProjectDir = $PSScriptRoot
Set-Location $ProjectDir

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host " NexusOrchestrator — Windows Server Production Installer" -ForegroundColor Cyan
Write-Host " Target Directory : $ProjectDir"
Write-Host "============================================================" -ForegroundColor Cyan

# Refresh PATH in case Python was just installed in the current session
$MachinePath = [System.Environment]::GetEnvironmentVariable("Path", "Machine")
$UserPath = [System.Environment]::GetEnvironmentVariable("Path", "User")
$env:Path = "$MachinePath;$UserPath"

# 1. Locate Installed System Python (3.11, 3.12, or 3.13 — 64-bit)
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
Write-Host "[1/5] Using System Python: $BasePythonExe ($(& $BasePythonExe --version))" -ForegroundColor Green

# 2. Validate or Rebuild Virtual Environment (.venv)
$VenvPython = "$ProjectDir\.venv\Scripts\python.exe"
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
        Write-Host "[2/5] Detected stale/copied .venv pointing to a missing Python path. Rebuilding .venv cleanly..." -ForegroundColor Yellow
        Remove-Item -Recurse -Force "$ProjectDir\.venv"
    }
}

if ($NeedsVenvRebuild) {
    Write-Host "[2/5] Creating fresh Python virtual environment (.venv) using $BasePythonExe..." -ForegroundColor Cyan
    & $BasePythonExe -m venv "$ProjectDir\.venv"
}

Write-Host "[2/5] Installing Python dependencies from requirements.txt..." -ForegroundColor Cyan
& cmd.exe /c "`"$VenvPython`" -m pip install --upgrade pip --quiet 2>&1" | Out-Host
& cmd.exe /c "`"$ProjectDir\.venv\Scripts\pip.exe`" install -r `"$ProjectDir\requirements.txt`" --quiet 2>&1" | Out-Host
if ($LASTEXITCODE -ne 0) {
    throw "pip install failed with exit code $LASTEXITCODE"
}

# 3. Initialize Production .env & Encryption Key if not present
$EnvPath = "$ProjectDir\.env"
if (-not (Test-Path $EnvPath)) {
    Write-Host "[3/5] Generating .env with Windows DPAPI-protected 256-bit Master Key..." -ForegroundColor Cyan
    Copy-Item "$ProjectDir\.env.example" $EnvPath
    $MasterKey = & $VenvPython -c "import secrets, base64; from app.security import dpapi_protect_bytes; print(dpapi_protect_bytes(base64.urlsafe_b64encode(secrets.token_bytes(32))))"
    $AuthSecret = & $VenvPython -c "import secrets; print(secrets.token_urlsafe(48))"

    $EnvContent = Get-Content $EnvPath -Raw
    $EnvContent = $EnvContent -replace "# ENCRYPTION_MASTER_KEY=", "ENCRYPTION_MASTER_KEY=$MasterKey"
    $EnvContent = $EnvContent -replace "(?m)^AUTH_SECRET_KEY=\s*$", "AUTH_SECRET_KEY=$AuthSecret"
    $EnvContent = $EnvContent -replace "PORT=8080", "PORT=$Port"
    # A server install is reachable by other machines: always require sign-in.
    if ($EnvContent -match "(?m)^AUTH_REQUIRED=") {
        $EnvContent = $EnvContent -replace "(?m)^AUTH_REQUIRED=.*$", "AUTH_REQUIRED=true"
    } else {
        $EnvContent = $EnvContent.TrimEnd() + "`r`nAUTH_REQUIRED=true`r`n"
    }
    if ($DatabaseUrl) {
        $EnvContent = $EnvContent -replace "DATABASE_URL=sqlite:///scheduler.db", "DATABASE_URL=$DatabaseUrl"
    }
    Set-Content -Path $EnvPath -Value $EnvContent -Encoding UTF8
    Write-Host "      IMPORTANT: Back up ENCRYPTION_MASTER_KEY from $EnvPath in your password vault!" -ForegroundColor Yellow
    Write-Host "      Sign-in is REQUIRED (AUTH_REQUIRED=true). First login: user 'admin', password in $ProjectDir\.initial_admin_password.txt after first start." -ForegroundColor Yellow
} else {
    $EnvContent = Get-Content $EnvPath -Raw
    if ($PSBoundParameters.ContainsKey("Port")) {
        Write-Host "[3/5] Existing .env found at $EnvPath — setting PORT=$Port..." -ForegroundColor Green
        $EnvContent = $EnvContent -replace "(?m)^PORT=\d+", "PORT=$Port"
    } elseif ($EnvContent -match "(?m)^PORT=(\d+)") {
        $Port = [int]$Matches[1]
        Write-Host "[3/5] Existing .env found at $EnvPath — preserving configured PORT=$Port..." -ForegroundColor Green
    }
    if ($DatabaseUrl) {
        $EnvContent = $EnvContent -replace "(?m)^DATABASE_URL=.*", "DATABASE_URL=$DatabaseUrl"
    }
    Set-Content -Path $EnvPath -Value $EnvContent -Encoding UTF8
}

# Verify database schema initialization (merge stderr via cmd.exe so PowerShell ISE never throws NativeCommandError on Python warnings)
& cmd.exe /c "`"$VenvPython`" -c `"from app.database import init_db; init_db()`" 2>&1" | Out-Host
$InitExit = $LASTEXITCODE
if ($InitExit -ne 0) {
    throw "Database initialization failed with exit code $InitExit"
}
Write-Host "      Database schema & seed defaults verified." -ForegroundColor Green

# 4. Configure Windows Defender Firewall Rule
if (-not $SkipFirewall) {
    $RuleName = "NexusOrchestrator Web & API (TCP $Port)"
    if (-not (Get-NetFirewallRule -DisplayName $RuleName -ErrorAction SilentlyContinue)) {
        Write-Host "[4/5] Opening Windows Firewall inbound TCP port $Port..." -ForegroundColor Cyan
        New-NetFirewallRule -DisplayName $RuleName -Direction Inbound -Protocol TCP -LocalPort $Port -Action Allow -Profile Domain,Private | Out-Null
    } else {
        Write-Host "[4/5] Firewall rule '$RuleName' already exists." -ForegroundColor Green
    }
}

# 5. Register Persistent Windows Service (NSSM preferred, fallback to Boot Scheduled Task)
if (-not $SkipServiceRegistration) {
    $NssmCmd = Get-Command nssm -ErrorAction SilentlyContinue
    if ($NssmCmd) {
        Write-Host "[5/5] Registering native Windows Service 'NexusOrchestrator' via NSSM..." -ForegroundColor Cyan
        New-Item -ItemType Directory -Path "$ProjectDir\logs" -Force | Out-Null
        & nssm install NexusOrchestrator $VenvPython "$ProjectDir\run.py"
        & nssm set NexusOrchestrator AppDirectory $ProjectDir
        & nssm set NexusOrchestrator DisplayName "NexusOrchestrator Automation Platform"
        & nssm set NexusOrchestrator Start SERVICE_AUTO_START
        & nssm set NexusOrchestrator AppStdout "$ProjectDir\logs\service-stdout.log"
        & nssm set NexusOrchestrator AppStderr "$ProjectDir\logs\service-stderr.log"
        Restart-Service NexusOrchestrator -Force -ErrorAction SilentlyContinue
        Start-Service NexusOrchestrator -ErrorAction SilentlyContinue
        Write-Host "      Windows Service 'NexusOrchestrator' is RUNNING!" -ForegroundColor Green
    } else {
        Write-Host "[5/5] NSSM not detected; registering Boot-Time Windows Scheduled Task..." -ForegroundColor Cyan
        if (Get-ScheduledTask -TaskName "NexusOrchestrator" -ErrorAction SilentlyContinue) {
            Stop-ScheduledTask -TaskName "NexusOrchestrator" -ErrorAction SilentlyContinue
            Start-Sleep -Seconds 2
        }
        & "$ProjectDir\setup_windows_startup.ps1" -InstallMode AtStartup
        Start-ScheduledTask -TaskName "NexusOrchestrator"
        Write-Host "      Scheduled Task 'NexusOrchestrator' triggered! Verifying port $Port..." -ForegroundColor Cyan
    }

    # Wait briefly and verify health endpoint responds
    $Healthy = $false
    for ($i = 1; $i -le 8; $i++) {
        Start-Sleep -Seconds 1
        try {
            $Resp = Invoke-RestMethod -Uri "http://127.0.0.1:$Port/health" -TimeoutSec 2 -ErrorAction Stop
            if ($Resp.status -eq "ok") {
                $Healthy = $true
                break
            }
        } catch {}
    }

    if ($Healthy) {
        Write-Host "      VERIFIED: NexusOrchestrator is UP and responding at http://localhost:$Port" -ForegroundColor Green
    } else {
        Write-Warning "Service did not respond on port $Port within 8 seconds. Checking startup logs:"
        if (Test-Path "$ProjectDir\logs\task_startup.log") {
            Get-Content "$ProjectDir\logs\task_startup.log" -Tail 25
        }
        if (Test-Path "$ProjectDir\logs\service-stderr.log") {
            Get-Content "$ProjectDir\logs\service-stderr.log" -Tail 25
        }
        Write-Host "Tip: Run '.\.venv\Scripts\python.exe run.py' directly in PowerShell to inspect foreground output." -ForegroundColor Yellow
    }
}

Write-Host "============================================================" -ForegroundColor Green
Write-Host " Installation Complete! Dashboard: http://localhost:$Port" -ForegroundColor Green
Write-Host "============================================================" -ForegroundColor Green
Write-Host ""
Write-Host " NEXT STEP - JOB ISOLATION: jobs currently run as the service account and the install folder has default" -ForegroundColor Yellow
Write-Host " permissions. See 'Job isolation' in WINDOWS_SERVER_INSTALLATION_GUIDE.md (section 4a), starting with:" -ForegroundColor Yellow
Write-Host "   .\scripts\lock_down_install_folder.ps1 -ServiceAccount '<service account>' -JobAccount '<job account>'" -ForegroundColor Yellow
Write-Host " The console shows what is still open under Vault & Access Control > Job isolation." -ForegroundColor Yellow
$EnvNow = if (Test-Path "$ProjectDir\.env") { Get-Content "$ProjectDir\.env" -Raw } else { "" }
if ($EnvNow -notmatch "(?m)^SSL_CERTFILE=\S" -and $EnvNow -notmatch "(?m)^TLS_TERMINATED_BY_PROXY=true" -and $EnvNow -notmatch "(?m)^ALLOW_INSECURE_HTTP=true") {
    Write-Host ""
    Write-Host " NEXT STEP - HTTPS: until HTTPS is on, the console answers on THIS SERVER ONLY (http://localhost:$Port)." -ForegroundColor Yellow
    Write-Host " Scheduled jobs run normally. To let other machines connect, run:  .\enable_https_windows.ps1" -ForegroundColor Yellow
    Write-Host " (or put an HTTPS proxy in front and set TLS_TERMINATED_BY_PROXY=true in .env)." -ForegroundColor Yellow
}
