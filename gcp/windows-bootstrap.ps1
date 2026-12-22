# ==============================================================================
# Google Compute Engine Windows VM Automated Bootstrap Script
# Passed to the VM as its startup script by gcp/deploy-gce-windows.ps1.
#
# Runs ONCE. GCE runs a startup script on every boot; after a successful first run this script only prints
# a line and exits, so a reboot can never re-install Python, roll the application back to the package that
# was first uploaded, change package versions or re-register the scheduler under a different account.
#
# Nothing downloaded is run or unpacked before its integrity is checked, and the first failure stops the
# script: no half-installed server is registered. The last line written to the serial console is
#     NEXUS-BOOTSTRAP-RESULT: OK ...      or      NEXUS-BOOTSTRAP-RESULT: FAILED ...
# which the deploy script waits for.
# ==============================================================================

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

$TargetDir = "C:\JobScheduler"
$Marker = "C:\ProgramData\NexusOrchestrator\bootstrap.done"
if (Test-Path $Marker) {
    Write-Host "NexusOrchestrator bootstrap already completed on $(Get-Content $Marker -TotalCount 1). Nothing to do."
    Write-Host "NEXUS-BOOTSTRAP-RESULT: OK (already installed)"
    exit 0
}

$LogFile = "C:\bootstrap.log"
Start-Transcript -Path $LogFile -Append | Out-Null

function Get-Metadata([string]$Name, [switch]$Required) {
    try {
        $value = Invoke-RestMethod -Uri "http://metadata.google.internal/computeMetadata/v1/instance/attributes/$Name" -Headers @{ "Metadata-Flavor" = "Google" } -TimeoutSec 15
        return "$value".Trim()
    } catch {
        if ($Required) { throw "Instance metadata '$Name' is missing. Deploy with gcp/deploy-gce-windows.ps1." }
        return ""
    }
}

function Get-AccessToken {
    return (Invoke-RestMethod -Uri "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token" -Headers @{ "Metadata-Flavor" = "Google" } -TimeoutSec 15).access_token
}

# Downloads a file and refuses it unless it is what was expected:
#   -Sha256            the file's SHA-256 must equal this value (a pin from the deploy command), and/or
#   -SignerMustContain the file must carry a VALID Authenticode signature whose signer name contains this text.
# At least one of the two must hold; a file with neither a matching pin nor a valid expected signature is deleted.
function Get-VerifiedDownload([string]$Url, [string]$OutFile, [string]$Sha256 = "", [string]$SignerMustContain = "", [hashtable]$Headers = @{}) {
    Invoke-WebRequest -Uri $Url -OutFile $OutFile -Headers $Headers -UseBasicParsing
    $actual = (Get-FileHash -Path $OutFile -Algorithm SHA256).Hash.ToLower()
    $proven = $false
    if ($Sha256) {
        if ($actual -ne $Sha256.ToLower()) {
            Remove-Item $OutFile -Force -ErrorAction SilentlyContinue
            throw "Integrity check failed for $Url : SHA-256 is $actual, expected $Sha256. The file was deleted."
        }
        $proven = $true
    }
    if ($SignerMustContain) {
        $sig = Get-AuthenticodeSignature -FilePath $OutFile
        $signer = if ($sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { "(unsigned)" }
        if ($sig.Status -eq "Valid" -and $signer -like "*$SignerMustContain*") { $proven = $true }
        elseif (-not $Sha256) {
            Remove-Item $OutFile -Force -ErrorAction SilentlyContinue
            throw "Integrity check failed for $Url : signature status '$($sig.Status)', signer '$signer' (expected a valid signature by '$SignerMustContain'). The file was deleted. Pin its SHA-256 on the deploy command instead."
        }
    }
    if (-not $proven) {
        Remove-Item $OutFile -Force -ErrorAction SilentlyContinue
        throw "No integrity check was possible for $Url (no SHA-256 pin and no expected signer). The file was deleted."
    }
    Write-Host "  verified $([System.IO.Path]::GetFileName($OutFile)) (sha256 $actual)"
}

try {
    Write-Host "=========================================================="
    Write-Host "   NexusOrchestrator - Windows VM First-Boot Setup         "
    Write-Host "   Timestamp: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')   "
    Write-Host "=========================================================="

    # 1. TLS 1.2 for web downloads
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

    # What the deploy script passed in (names and checksums only; no secret is ever placed in metadata).
    $PackageBucket = Get-Metadata "package-bucket" -Required
    $PackageObject = Get-Metadata "package-object" -Required
    $PackageSha256 = Get-Metadata "package-sha256" -Required
    $CloudSqlInstance = Get-Metadata "cloud-sql-instance"
    $DbPasswordSecret = Get-Metadata "db-password-secret"
    $DbName = Get-Metadata "db-name"; if (-not $DbName) { $DbName = "scheduler_db" }
    $DbUser = Get-Metadata "db-user"; if (-not $DbUser) { $DbUser = "scheduler_user" }
    $AllowedRanges = Get-Metadata "allowed-source-ranges"
    $Timezone = Get-Metadata "scheduler-timezone"
    $PythonVersion = Get-Metadata "python-version"; if (-not $PythonVersion) { $PythonVersion = "3.13.1" }
    $PythonSha256 = Get-Metadata "python-installer-sha256"
    $ProxyVersion = Get-Metadata "sql-proxy-version"; if (-not $ProxyVersion) { $ProxyVersion = "v2.14.0" }
    $ProxySha256 = Get-Metadata "sql-proxy-sha256"

    # 2. Windows Firewall: the console port, from the networks named at deploy time only.
    Write-Host "[1/6] Windows Defender Firewall rule for port 8080..."
    $RuleName = "NexusOrchestrator Web & API (TCP 8080)"
    if (-not (Get-NetFirewallRule -DisplayName $RuleName -ErrorAction SilentlyContinue)) {
        $RuleArgs = @{ DisplayName = $RuleName; Direction = "Inbound"; LocalPort = 8080; Protocol = "TCP"; Action = "Allow" }
        if ($AllowedRanges) { $RuleArgs["RemoteAddress"] = @($AllowedRanges -split "[,;]" | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
        New-NetFirewallRule @RuleArgs | Out-Null
    }

    # 3. Python, from python.org: must be signed by the Python Software Foundation (and match the pin, if one was given).
    Write-Host "[2/6] Installing Python $PythonVersion..."
    $PythonMajorMinor = ($PythonVersion -split "\.")[0..1] -join ""
    $PythonExe = "C:\Program Files\Python$PythonMajorMinor\python.exe"
    if (-not (Test-Path $PythonExe)) {
        $InstallerPath = "$env:TEMP\python-installer.exe"
        Get-VerifiedDownload -Url "https://www.python.org/ftp/python/$PythonVersion/python-$PythonVersion-amd64.exe" -OutFile $InstallerPath `
            -Sha256 $PythonSha256 -SignerMustContain "Python Software Foundation"
        $proc = Start-Process -FilePath $InstallerPath -ArgumentList "/quiet InstallAllUsers=1 PrependPath=1 Include_test=0" -Wait -PassThru
        Remove-Item $InstallerPath -Force -ErrorAction SilentlyContinue
        if ($proc.ExitCode -ne 0) { throw "The Python installer failed (exit code $($proc.ExitCode))." }
    }
    if (-not (Test-Path $PythonExe)) { throw "Python was not found at $PythonExe after installation." }
    $env:Path = [System.Environment]::GetEnvironmentVariable("Path", "Machine") + ";" + [System.Environment]::GetEnvironmentVariable("Path", "User")
    Write-Host "Python installed at: $PythonExe"

    # 4. Cloud SQL Auth Proxy: must match the pinned SHA-256, or carry a valid Google signature.
    $DatabaseUrl = ""
    if ($CloudSqlInstance) {
        Write-Host "[3/6] Setting up the Cloud SQL Auth Proxy $ProxyVersion..."
        $ProxyDir = "C:\CloudSQLProxy"
        New-Item -ItemType Directory -Force -Path $ProxyDir | Out-Null
        $ProxyExe = "$ProxyDir\cloud-sql-proxy.exe"
        if (-not (Test-Path $ProxyExe)) {
            Get-VerifiedDownload -Url "https://storage.googleapis.com/cloud-sql-connectors/cloud-sql-proxy/$ProxyVersion/cloud-sql-proxy.x64.exe" -OutFile $ProxyExe `
                -Sha256 $ProxySha256 -SignerMustContain "Google LLC"
        }
        # The proxy needs no rights on this machine: it runs as LOCAL SERVICE, not SYSTEM, and listens on 127.0.0.1 only.
        $ProxyAction = New-ScheduledTaskAction -Execute $ProxyExe -Argument "$CloudSqlInstance --address 127.0.0.1 --port 5432"
        $ProxyTrigger = New-ScheduledTaskTrigger -AtStartup
        $ProxyPrincipal = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\LOCAL SERVICE" -LogonType ServiceAccount -RunLevel Limited
        $ProxySettings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1)
        Register-ScheduledTask -TaskName "CloudSQLProxy" -Action $ProxyAction -Trigger $ProxyTrigger -Principal $ProxyPrincipal -Settings $ProxySettings -Force | Out-Null
        Start-ScheduledTask -TaskName "CloudSQLProxy"
        Start-Sleep -Seconds 5

        if (-not $DbPasswordSecret) { throw "Instance metadata 'db-password-secret' is missing: the database password is read from Secret Manager, never from metadata." }
        $MetaRoot = "http://metadata.google.internal/computeMetadata/v1"
        $GcpProject = (Invoke-RestMethod -Uri "$MetaRoot/project/project-id" -Headers @{ "Metadata-Flavor" = "Google" }).Trim()
        $SecretResp = Invoke-RestMethod -Uri "https://secretmanager.googleapis.com/v1/projects/$GcpProject/secrets/$DbPasswordSecret/versions/latest:access" -Headers @{ "Authorization" = "Bearer $(Get-AccessToken)" }
        $DbPassword = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($SecretResp.payload.data)).Trim()
        # 127.0.0.1:5432 is the proxy, which encrypts the connection to Cloud SQL.
        $DatabaseUrl = "postgresql+psycopg2://${DbUser}:${DbPassword}@127.0.0.1:5432/${DbName}"
    } else {
        Write-Host "[3/6] No Cloud SQL instance was named: the server will use SQLite in $TargetDir\data."
    }

    # 5. The application package: downloaded with the VM's own service account and checked against the
    #    SHA-256 the deploy script recorded when it built the package.
    Write-Host "[4/6] Downloading and verifying the application package ($PackageObject)..."
    New-Item -ItemType Directory -Force -Path $TargetDir | Out-Null
    $ZipPath = "C:\NexusOrchestrator-package.zip"
    $ObjectUrl = "https://storage.googleapis.com/storage/v1/b/$PackageBucket/o/$([uri]::EscapeDataString($PackageObject))?alt=media"
    try {
        Get-VerifiedDownload -Url $ObjectUrl -OutFile $ZipPath -Sha256 $PackageSha256 -Headers @{ "Authorization" = "Bearer $(Get-AccessToken)" }
    } catch {
        throw "The application package could not be downloaded or did not match its checksum: $($_.Exception.Message) (The VM's service account needs roles/storage.objectViewer on gs://$PackageBucket; the deploy script grants it.)"
    }
    Expand-Archive -Path $ZipPath -DestinationPath $TargetDir -Force
    Remove-Item $ZipPath -Force
    # A package made from a release folder holds one wrapper folder (NexusOrchestrator_<version>_<commit>\); the
    # installer expects run.py directly in $TargetDir, so the contents are moved up one level.
    if (-not (Test-Path (Join-Path $TargetDir "run.py"))) {
        $Wrapper = @(Get-ChildItem -Path $TargetDir -Directory -Force | Where-Object { Test-Path (Join-Path $_.FullName "run.py") })
        if ($Wrapper.Count -eq 1) {
            Get-ChildItem -Path $Wrapper[0].FullName -Force | Move-Item -Destination $TargetDir -Force
            Remove-Item -LiteralPath $Wrapper[0].FullName -Recurse -Force
        }
    }
    foreach ($Needed in @("run.py", "install_windows_server.ps1", "requirements.txt", "constraints.txt")) {
        if (-not (Test-Path (Join-Path $TargetDir $Needed))) { throw "The package is incomplete: $Needed is missing." }
    }

    # 6. A dedicated local account for the scheduler: not an administrator, and never SYSTEM. Its password is
    #    random, used once to register the scheduled task, and not stored anywhere.
    Write-Host "[5/6] Creating the service account 'nexus_svc'..."
    $SvcName = "nexus_svc"
    $PwBytes = New-Object byte[] 30
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($PwBytes)
    $SvcPassword = ConvertTo-SecureString -String ([Convert]::ToBase64String($PwBytes) + "aA1!") -AsPlainText -Force
    if (Get-LocalUser -Name $SvcName -ErrorAction SilentlyContinue) {
        Set-LocalUser -Name $SvcName -Password $SvcPassword
    } else {
        New-LocalUser -Name $SvcName -Password $SvcPassword -PasswordNeverExpires -UserMayNotChangePassword `
            -Description "NexusOrchestrator scheduler service account (not an administrator)" | Out-Null
    }
    # Member of the built-in Users group (by SID, so it works on any display language) and of nothing else:
    # enough to read Python under Program Files, with no administrative rights.
    $UsersGroup = Get-LocalGroup -SID "S-1-5-32-545"
    if (-not (Get-LocalGroupMember -Group $UsersGroup -Member $SvcName -ErrorAction SilentlyContinue)) {
        Add-LocalGroupMember -Group $UsersGroup -Member $SvcName
    }
    $SvcCredential = New-Object System.Management.Automation.PSCredential("$env:COMPUTERNAME\$SvcName", $SvcPassword)

    # 7. The product's own installer does the rest, exactly as on any Windows Server: pinned packages, .env with
    #    the production controls on, the vault master key and its escrow copy, the database, the scheduled task
    #    under the service account, the install-folder lock-down, and a health check that must pass.
    Write-Host "[6/6] Running install_windows_server.ps1..."
    $InstallArgs = @{ Port = 8080; ServiceCredential = $SvcCredential; SkipFirewall = $true }
    if ($DatabaseUrl) { $InstallArgs["DatabaseUrl"] = $DatabaseUrl }
    if ($Timezone) { $InstallArgs["SchedulerTimezone"] = $Timezone }
    & (Join-Path $TargetDir "install_windows_server.ps1") @InstallArgs
    if ($LASTEXITCODE -ne 0) { throw "install_windows_server.ps1 reported that the server did not come up healthy (exit code $LASTEXITCODE). See $TargetDir\logs." }

    New-Item -ItemType Directory -Force -Path (Split-Path $Marker) | Out-Null
    Set-Content -Path $Marker -Value (Get-Date -Format "yyyy-MM-dd HH:mm:ss") -Encoding ASCII

    Write-Host "=========================================================="
    Write-Host " Bootstrap completed. The scheduler runs as $env:COMPUTERNAME\$SvcName."
    Write-Host " Until HTTPS is on, the console answers on this VM only (http://localhost:8080)."
    Write-Host " Next, over RDP (through IAP):"
    Write-Host "   1. Move the vault master key escrow file out of C:\ProgramData\NexusOrchestratorBackups into your password vault."
    Write-Host "   2. Sign in as 'admin' with the password in $TargetDir\.initial_admin_password.txt and choose a new one."
    Write-Host "   3. Run $TargetDir\enable_https_windows.ps1, then $TargetDir\restart_nexus.ps1."
    Write-Host "   4. Local jobs are refused until a job account is configured (installation guide, section 4a)."
    Write-Host "=========================================================="
    Write-Host "NEXUS-BOOTSTRAP-RESULT: OK"
    Stop-Transcript | Out-Null
} catch {
    Write-Host "BOOTSTRAP FAILED: $($_.Exception.Message)"
    Write-Host "Nothing further was installed or registered. Full log: $LogFile"
    Write-Host "NEXUS-BOOTSTRAP-RESULT: FAILED $($_.Exception.Message)"
    try { Stop-Transcript | Out-Null } catch {}
    exit 1
}
