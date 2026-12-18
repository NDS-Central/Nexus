# ==============================================================================
# Google Compute Engine Windows VM Automated Bootstrap Script
# This script executes automatically upon VM first-boot via GCP Instance Metadata
# ==============================================================================

$ErrorActionPreference = "Continue"
$ProgressPreference = "SilentlyContinue"

$LogFile = "C:\bootstrap.log"
Start-Transcript -Path $LogFile -Append

Write-Host "=========================================================="
Write-Host "   Cloud Job Scheduler - Windows VM First-Boot Setup      "
Write-Host "   Timestamp: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')   "
Write-Host "=========================================================="

# 1. Enable TLS 1.2 for web downloads
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

# 2. Allow Port 8080 through Windows Defender Firewall
Write-Host "[1/6] Configuring Windows Defender Firewall for Port 8080..."
New-NetFirewallRule -DisplayName "Cloud Job Scheduler (Port 8080)" `
    -Direction Inbound `
    -LocalPort 8080 `
    -Protocol TCP `
    -Action Allow `
    -ErrorAction SilentlyContinue

# 3. Install Python 3.13 silently
Write-Host "[2/6] Downloading and installing Python 3.13..."
$PythonInstallerUrl = "https://www.python.org/ftp/python/3.13.1/python-3.13.1-amd64.exe"
$InstallerPath = "$env:TEMP\python-installer.exe"

Invoke-WebRequest -Uri $PythonInstallerUrl -OutFile $InstallerPath
Start-Process -FilePath $InstallerPath -ArgumentList "/quiet InstallAllUsers=1 PrependPath=1 Include_test=0" -Wait
Remove-Item $InstallerPath -Force -ErrorAction SilentlyContinue

# Refresh Path
$env:Path = [System.Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [System.Environment]::GetEnvironmentVariable("Path","User")
$PythonExe = "C:\Program Files\Python313\python.exe"

if (-not (Test-Path $PythonExe)) {
    # Fallback search
    $PythonExe = (Get-Command python.exe -ErrorAction SilentlyContinue).Source
}
Write-Host "Python installed at: $PythonExe"

# 4. Download Google Cloud SQL Auth Proxy for Windows (64-bit)
Write-Host "[3/6] Setting up Google Cloud SQL Auth Proxy..."
$ProxyDir = "C:\CloudSQLProxy"
New-Item -ItemType Directory -Force -Path $ProxyDir | Out-Null
$ProxyExe = "$ProxyDir\cloud-sql-proxy.exe"

if (-not (Test-Path $ProxyExe)) {
    $ProxyUrl = "https://storage.googleapis.com/cloud-sql-connectors/cloud-sql-proxy/v2.14.0/cloud-sql-proxy.x64.exe"
    Invoke-WebRequest -Uri $ProxyUrl -OutFile $ProxyExe
}

# 5. Extract/Deploy JobScheduler Application
Write-Host "[4/6] Setting up Job Scheduler project directory..."
$TargetDir = "C:\JobScheduler"
New-Item -ItemType Directory -Force -Path $TargetDir | Out-Null

# If a package zip was passed via GCP metadata or storage, expand it:
$ZipSource = "C:\JobScheduler.zip"
if (Test-Path $ZipSource) {
    Expand-Archive -Path $ZipSource -DestinationPath $TargetDir -Force
    Remove-Item $ZipSource -Force
}

Set-Location $TargetDir

# Create virtual environment
Write-Host "[5/6] Creating Python virtual environment & installing dependencies..."
& $PythonExe -m venv "$TargetDir\.venv"
& "$TargetDir\.venv\Scripts\pip.exe" install --upgrade pip
if (Test-Path "$TargetDir\requirements.txt") {
    & "$TargetDir\.venv\Scripts\pip.exe" install -r "$TargetDir\requirements.txt"
}

# 6. Read Instance Metadata for Cloud SQL and Environment Configuration
Write-Host "[6/6] Reading Cloud SQL and Project metadata..."
$MetadataBase = "http://metadata.google.internal/computeMetadata/v1/instance/attributes"
$Header = @{"Metadata-Flavor" = "Google"}

$CloudSqlInstance = ""
$DbUser = "scheduler_user"
$DbPassword = ""
$DbName = "scheduler_db"

try {
    $CloudSqlInstance = (Invoke-RestMethod -Uri "$MetadataBase/cloud-sql-instance" -Headers $Header -ErrorAction SilentlyContinue).Trim()
    # The password is read from Secret Manager with the VM's service account (attribute 'db-password-secret').
    $DbPasswordSecret = ""
    try { $DbPasswordSecret = (Invoke-RestMethod -Uri "$MetadataBase/db-password-secret" -Headers $Header -ErrorAction Stop).Trim() } catch { }
    if ($DbPasswordSecret) {
        $MetaRoot = "http://metadata.google.internal/computeMetadata/v1"
        $GcpProject = (Invoke-RestMethod -Uri "$MetaRoot/project/project-id" -Headers $Header).Trim()
        $GcpToken = (Invoke-RestMethod -Uri "$MetaRoot/instance/service-accounts/default/token" -Headers $Header).access_token
        $SecretResp = Invoke-RestMethod -Uri "https://secretmanager.googleapis.com/v1/projects/$GcpProject/secrets/$DbPasswordSecret/versions/latest:access" -Headers @{ "Authorization" = "Bearer $GcpToken" }
        $DbPassword = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($SecretResp.payload.data)).Trim()
    } else {
        # Older deployments passed the password directly as instance metadata.
        $DbPassword = (Invoke-RestMethod -Uri "$MetadataBase/db-password" -Headers $Header -ErrorAction SilentlyContinue).Trim()
    }
    $DbNameAttr = (Invoke-RestMethod -Uri "$MetadataBase/db-name" -Headers $Header -ErrorAction SilentlyContinue)
    if ($DbNameAttr) { $DbName = $DbNameAttr.Trim() }
} catch {
    Write-Warning "Could not read instance attributes: $_"
}

# If Cloud SQL instance attribute is provided, register Cloud SQL Proxy service/task
if ($CloudSqlInstance) {
    Write-Host "Registering Cloud SQL Auth Proxy background service for: $CloudSqlInstance"
    $ProxyAction = New-ScheduledTaskAction -Execute $ProxyExe -Argument "$CloudSqlInstance --port 5432"
    $ProxyTrigger = New-ScheduledTaskTrigger -AtStartup
    $ProxyPrincipal = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\SYSTEM" -LogonType ServiceAccount -RunLevel Highest
    Register-ScheduledTask -TaskName "CloudSQLProxy" -Action $ProxyAction -Trigger $ProxyTrigger -Principal $ProxyPrincipal -Force
    Start-ScheduledTask -TaskName "CloudSQLProxy"
    Start-Sleep -Seconds 3

    # Database URL connects to 127.0.0.1:5432 forwarded securely by the proxy
    $DbUrl = "postgresql+psycopg2://${DbUser}:${DbPassword}@127.0.0.1:5432/${DbName}"
} else {
    # Default local fallback
    $DbUrl = "sqlite:///C:/JobScheduler/scheduler.db"
}

# Write .env file
$EnvContent = @"
APP_NAME=Cloud Job Scheduler
APP_ENV=production
AUTH_REQUIRED=true
HOST=0.0.0.0
PORT=8080
DATABASE_URL=$DbUrl
SCHEDULER_CHECK_INTERVAL_SECONDS=5
MAX_CONCURRENT_JOBS=10
DEFAULT_JOB_TIMEOUT_SECONDS=3600
"@
# This script runs on EVERY boot. Only write .env the first time, so later hardening or settings made on the
# server (keys, sign-in options, SMTP...) are never overwritten by a reboot.
if (Test-Path "$TargetDir\.env") {
    Write-Host "Existing $TargetDir\.env found - leaving it unchanged."
} else {
    Set-Content -Path "$TargetDir\.env" -Value $EnvContent -Encoding UTF8
}

# 7. Register Job Scheduler as an automatic Windows Task (SYSTEM level)
Write-Host "Registering CloudJobScheduler Windows Scheduled Task..."
$SchedulerAction = New-ScheduledTaskAction -Execute "$TargetDir\.venv\Scripts\python.exe" -Argument "run.py" -WorkingDirectory $TargetDir
$SchedulerTrigger = New-ScheduledTaskTrigger -AtStartup
$SchedulerPrincipal = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$TaskSettings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 5 -RestartInterval (New-TimeSpan -Minutes 1)

Register-ScheduledTask -TaskName "CloudJobScheduler" `
    -Action $SchedulerAction `
    -Trigger $SchedulerTrigger `
    -Principal $SchedulerPrincipal `
    -Settings $TaskSettings `
    -Force

Start-ScheduledTask -TaskName "CloudJobScheduler"

Write-Host "=========================================================="
Write-Host "   Bootstrap completed! Service running on Port 8080     "
Write-Host "   Until HTTPS is on, the console answers on this VM only "
Write-Host "   (http://localhost:8080). Run enable_https_windows.ps1  "
Write-Host "   in the install folder, then restart the CloudJobScheduler"
Write-Host "   scheduled task, to let other machines connect.         "
Write-Host "=========================================================="
Stop-Transcript
