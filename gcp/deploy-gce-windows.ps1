<#
.SYNOPSIS
    Automated Deployment of Job Scheduler to GCP Compute Engine Windows VM with Cloud SQL PostgreSQL.
.DESCRIPTION
    1. Checks/provisions Google Cloud SQL for PostgreSQL (backups, point-in-time recovery, deletion protection).
    2. Builds the release package FROM A COMMIT (prepare_server_copy.ps1) and uploads it to a private bucket,
       recording its SHA-256.
    3. Provisions a Windows Server 2022 VM with its own least-privilege service account, WITHOUT a public IP
       address (administration over IAP; outbound downloads through Cloud NAT).
    4. Attaches the bootstrap script, which verifies everything it downloads, installs the product with its own
       installer under a dedicated non-administrator account, and runs once.
    5. Creates or UPDATES the firewall rules (console port from your ranges only; RDP from IAP only).
    6. Waits for the VM to report that the server really came up; a VM that failed to install is reported as
       a failure, not as success.

    Every gcloud call is checked: the script stops at the first failure.

.PARAMETER AllowedSourceRanges
    Required. Networks allowed to reach the console port 8080, comma-separated CIDR ranges: your VPN / office
    range, the range of an internal load balancer, or 35.235.240.0/20 to reach it through an IAP tunnel.
.PARAMETER ExternalIp
    Give the VM a public IP address. Not recommended: the scheduler holds credentials for other systems.
    Without it the VM is reached through Identity-Aware Proxy and a Cloud NAT is created for outbound traffic.
.PARAMETER SqlProxySha256
    SHA-256 of the Cloud SQL Auth Proxy Windows binary for -SqlProxyVersion (from Google's release page). The VM
    refuses the download unless it matches this value or carries a valid Google signature.
.PARAMETER PythonInstallerSha256
    Optional SHA-256 of the Python installer for -PythonVersion (python.org lists it). The installer must in any
    case carry a valid Python Software Foundation signature.
#>

param (
    [string]$ProjectId = $(gcloud config get-value project 2>$null),
    [string]$Zone = "us-central1-a",
    [string]$Region = "us-central1",
    [string]$InstanceName = "jobscheduler-win-server",
    [string]$MachineType = "e2-standard-2",
    [string]$Network = "default",
    [string]$Subnet = "",
    [string]$SqlInstanceName = "scheduler-postgres",
    [string]$DbName = "scheduler_db",
    [string]$DbUser = "scheduler_user",
    # Who may reach port 8080, as comma-separated CIDR ranges (e.g. "10.20.0.0/16" for your VPN).
    # Required: the console can run scripts on the VM, so it is never opened to the whole internet by default.
    [string]$AllowedSourceRanges = "",
    # IANA time zone schedules are read in, e.g. America/Chicago. Empty = the VM's own zone (UTC on GCE images).
    [string]$SchedulerTimezone = "",
    [string]$PythonVersion = "3.13.1",
    [string]$PythonInstallerSha256 = "",
    [string]$SqlProxyVersion = "v2.14.0",
    [string]$SqlProxySha256 = "",
    [switch]$DbPilot,
    [switch]$ExternalIp,
    [switch]$AllowDirty,
    [int]$BootstrapWaitMinutes = 30
)

$ErrorActionPreference = "Stop"

if (-not $AllowedSourceRanges) {
    Write-Error "Pass -AllowedSourceRanges with the network(s) allowed to reach the console, e.g. -AllowedSourceRanges '10.20.0.0/16'. (Use '0.0.0.0/0' only if you really intend to expose it to the internet.)"
    exit 1
}

if (-not $ProjectId) {
    Write-Error "GCP Project ID not found. Set it with: gcloud config set project YOUR_PROJECT_ID"
    exit 1
}

# Runs gcloud and stops the script when it fails; Test-Gcloud answers "does it exist?"; Get-Gcloud returns output.
function Invoke-Gcloud {
    & gcloud @args
    if ($LASTEXITCODE -ne 0) { throw "gcloud $($args -join ' ') failed (exit code $LASTEXITCODE). Nothing after this step was done." }
}

# For commands that read a secret from standard input (a password on the command line shows in process listings).
function Invoke-GcloudStdin([string]$Stdin) {
    $Stdin | & gcloud @args
    if ($LASTEXITCODE -ne 0) { throw "gcloud $($args -join ' ') failed (exit code $LASTEXITCODE)." }
}
function Test-Gcloud {
    $ErrorActionPreference = "Continue"   # gcloud writes its messages to stderr; that is not an error here
    & gcloud @args 2>$null | Out-Null
    return ($LASTEXITCODE -eq 0)
}
function Get-Gcloud {
    $out = & gcloud @args
    if ($LASTEXITCODE -ne 0) { throw "gcloud $($args -join ' ') failed (exit code $LASTEXITCODE)." }
    return ("$($out -join "`n")").Trim()
}
function New-RandomHex([int]$Bytes) {
    $buf = New-Object byte[] $Bytes
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($buf)
    return -join ($buf | ForEach-Object { $_.ToString("x2") })
}

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host " Deploying Job Scheduler to GCP Windows Server VM         " -ForegroundColor Cyan
Write-Host " Project: $ProjectId | Region: $Region | Zone: $Zone     " -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan

if (Test-Gcloud compute instances describe $InstanceName "--zone=$Zone" "--project=$ProjectId") {
    throw "A VM named '$InstanceName' already exists in $Zone. This script creates a new server; upgrade an existing one with upgrade_nexus.ps1 (see the installation guide), or pass a different -InstanceName."
}

# 1. Enable Required GCP APIs
Write-Host "[1/6] Enabling Google Cloud APIs..." -ForegroundColor Yellow
Invoke-Gcloud services enable `
    compute.googleapis.com `
    sqladmin.googleapis.com `
    storage.googleapis.com `
    secretmanager.googleapis.com `
    iap.googleapis.com `
    "--project=$ProjectId"

$DbPasswordSecret = "scheduler-db-password"

# 2. Check / Provision Cloud SQL PostgreSQL Instance
Write-Host "[2/6] Cloud SQL PostgreSQL instance '$SqlInstanceName'..." -ForegroundColor Yellow
if (-not (Test-Gcloud sql instances describe $SqlInstanceName "--project=$ProjectId")) {
    if ($DbPilot) {
        Write-Host "Creating a PILOT Cloud SQL instance: shared-core, single zone. Not for production." -ForegroundColor Yellow
        $SizeFlags = @("--tier=db-f1-micro", "--availability-type=ZONAL")
    } else {
        Write-Host "Creating Cloud SQL instance: dedicated core, regional standby..." -ForegroundColor Yellow
        $SizeFlags = @("--tier=db-custom-2-7680", "--availability-type=REGIONAL")
    }
    # Daily backups kept 14 days, point-in-time recovery, encrypted connections only, protection against an
    # accidental delete. The database holds the audit trail, the run ledger and the credential vault.
    Invoke-Gcloud sql instances create $SqlInstanceName `
        "--database-version=POSTGRES_15" `
        @SizeFlags `
        "--region=$Region" `
        "--storage-auto-increase" `
        "--backup-start-time=03:00" `
        "--retained-backups-count=14" `
        "--enable-point-in-time-recovery" `
        "--retained-transaction-log-days=7" `
        "--ssl-mode=ENCRYPTED_ONLY" `
        "--deletion-protection" `
        "--project=$ProjectId"
} else {
    Write-Host "Cloud SQL instance '$SqlInstanceName' already exists." -ForegroundColor Green
}
if (-not (Test-Gcloud sql databases describe $DbName "--instance=$SqlInstanceName" "--project=$ProjectId")) {
    Invoke-Gcloud sql databases create $DbName "--instance=$SqlInstanceName" "--project=$ProjectId"
}

# The database password is generated here (nobody types one) and kept in Secret Manager; the VM reads it at
# first boot with its own service account. The secret is written only AFTER the database user has that
# password, so a run that stopped half-way cannot leave a secret that does not match the database.
if (-not (Test-Gcloud secrets describe $DbPasswordSecret "--project=$ProjectId")) {
    $DbPassword = New-RandomHex 24   # hex: safe inside a database URL
    $Users = @((Get-Gcloud sql users list "--instance=$SqlInstanceName" "--project=$ProjectId" "--format=value(name)") -split "\s+")
    if ($Users -contains $DbUser) {
        Invoke-GcloudStdin $DbPassword sql users set-password $DbUser "--instance=$SqlInstanceName" "--prompt-for-password" "--project=$ProjectId"
    } else {
        Invoke-GcloudStdin $DbPassword sql users create $DbUser "--instance=$SqlInstanceName" "--prompt-for-password" "--project=$ProjectId"
    }
    $SecretTmp = [System.IO.Path]::GetTempFileName()
    try {
        [System.IO.File]::WriteAllText($SecretTmp, $DbPassword, (New-Object System.Text.UTF8Encoding($false)))
        Invoke-Gcloud secrets create $DbPasswordSecret "--data-file=$SecretTmp" "--project=$ProjectId" | Out-Null
    } finally {
        Remove-Item $SecretTmp -Force -ErrorAction SilentlyContinue
        $DbPassword = $null
    }
}

# The VM runs as its own service account, never the project's default Compute Engine account: job scripts on
# the VM can use whatever identity it has, and the default account is usually a project Editor.
# This one may connect to Cloud SQL, read the database password secret, read the deploy bucket, and write logs
# and metrics.
$VmServiceAccount = "nexus-scheduler-vm@$ProjectId.iam.gserviceaccount.com"
if (-not (Test-Gcloud iam service-accounts describe $VmServiceAccount "--project=$ProjectId")) {
    Write-Host "Creating service account $VmServiceAccount..." -ForegroundColor Yellow
    Invoke-Gcloud iam service-accounts create nexus-scheduler-vm "--display-name=NexusOrchestrator Windows VM" "--project=$ProjectId"
    Start-Sleep -Seconds 15  # a new service account takes a few seconds to become usable in IAM bindings
}
foreach ($Role in @("roles/cloudsql.client", "roles/logging.logWriter", "roles/monitoring.metricWriter")) {
    Invoke-Gcloud projects add-iam-policy-binding $ProjectId "--member=serviceAccount:$VmServiceAccount" "--role=$Role" "--condition=None" | Out-Null
}
Invoke-Gcloud secrets add-iam-policy-binding $DbPasswordSecret "--member=serviceAccount:$VmServiceAccount" "--role=roles/secretmanager.secretAccessor" "--project=$ProjectId" | Out-Null

$ConnectionName = Get-Gcloud sql instances describe $SqlInstanceName "--format=value(connectionName)" "--project=$ProjectId"
if (-not $ConnectionName) { throw "Could not read the connection name of $SqlInstanceName." }
Write-Host "Cloud SQL Connection String: $ConnectionName" -ForegroundColor Green

# 3. Build the release package from a commit (never from whatever is in the working folder)
Write-Host "[3/6] Building the release package from the current commit..." -ForegroundColor Yellow
$ProjectRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$PackArgs = @{}
if ($AllowDirty) { $PackArgs["AllowDirty"] = $true }
& (Join-Path $ProjectRoot "prepare_server_copy.ps1") @PackArgs
$ZipFile = Get-ChildItem -Path (Join-Path $ProjectRoot "dist") -Filter "NexusOrchestrator_*.zip" | Sort-Object LastWriteTime -Descending | Select-Object -First 1
if (-not $ZipFile) { throw "prepare_server_copy.ps1 did not produce a package zip." }
$PackageSha256 = (Get-FileHash -Path $ZipFile.FullName -Algorithm SHA256).Hash.ToLower()
$PackageObject = $ZipFile.Name
Write-Host "Package: $PackageObject (sha256 $PackageSha256)" -ForegroundColor Green

# A private bucket in THIS project. The name is predictable, so before anything is uploaded the script
# checks that the bucket really belongs to this project (someone else could have created a bucket of that
# name), and it is created with uniform access and public access prevention.
$BucketName = "${ProjectId}-nexus-deploy"
$OwnBuckets = @((Get-Gcloud storage buckets list "--project=$ProjectId" "--format=value(name)") -split "\s+")
if ($OwnBuckets -notcontains $BucketName) {
    if (Test-Gcloud storage buckets describe "gs://$BucketName") {
        throw "A bucket named gs://$BucketName exists but does not belong to project $ProjectId. Refusing to upload the package to it."
    }
    Invoke-Gcloud storage buckets create "gs://$BucketName" "--project=$ProjectId" "--location=$Region" "--uniform-bucket-level-access" "--public-access-prevention"
}
# Packages are removed from the bucket automatically after a day: the VM installs once, at first boot.
$LifecycleTmp = [System.IO.Path]::GetTempFileName()
try {
    [System.IO.File]::WriteAllText($LifecycleTmp, '{"rule":[{"action":{"type":"Delete"},"condition":{"age":1}}]}', (New-Object System.Text.UTF8Encoding($false)))
    Invoke-Gcloud storage buckets update "gs://$BucketName" "--lifecycle-file=$LifecycleTmp" | Out-Null
} finally {
    Remove-Item $LifecycleTmp -Force -ErrorAction SilentlyContinue
}
# The VM's account may READ this one bucket (it downloads the package with its own token) and nothing else in storage.
Invoke-Gcloud storage buckets add-iam-policy-binding "gs://$BucketName" "--member=serviceAccount:$VmServiceAccount" "--role=roles/storage.objectViewer" | Out-Null
Write-Host "Uploading the package to gs://$BucketName/$PackageObject..." -ForegroundColor Yellow
Invoke-Gcloud storage cp $ZipFile.FullName "gs://$BucketName/$PackageObject"

# 4. Firewall: a dedicated tag (not the shared http-server tag), rules created OR UPDATED, errors not hidden.
Write-Host "[4/6] Firewall rules..." -ForegroundColor Yellow
$VmTag = "nexus-scheduler"
function Set-FirewallRule([string]$Name, [string]$Rules, [string]$SourceRanges, [string]$Description) {
    if (Test-Gcloud compute firewall-rules describe $Name "--project=$ProjectId") {
        # Re-running with a narrower range must narrow the rule, not silently leave the old, wider one.
        Invoke-Gcloud compute firewall-rules update $Name "--project=$ProjectId" "--rules=$Rules" "--source-ranges=$SourceRanges" "--target-tags=$VmTag" | Out-Null
        Write-Host "  updated $Name -> $SourceRanges" -ForegroundColor Green
    } else {
        Invoke-Gcloud compute firewall-rules create $Name "--project=$ProjectId" "--direction=INGRESS" "--priority=1000" "--network=$Network" "--action=ALLOW" "--rules=$Rules" "--source-ranges=$SourceRanges" "--target-tags=$VmTag" "--description=$Description" | Out-Null
        Write-Host "  created $Name -> $SourceRanges" -ForegroundColor Green
    }
}
Set-FirewallRule "allow-nexus-scheduler-console" "tcp:8080" $AllowedSourceRanges "NexusOrchestrator console (HTTPS on 8080) from approved networks"
# RDP only through Identity-Aware Proxy's forwarding range, never from the internet.
Set-FirewallRule "allow-nexus-scheduler-rdp-iap" "tcp:3389" "35.235.240.0/20" "RDP to the NexusOrchestrator VM through IAP TCP forwarding only"
if (Test-Gcloud compute firewall-rules describe "allow-jobscheduler-8080" "--project=$ProjectId") {
    Write-Warning "The older rule 'allow-jobscheduler-8080' still exists. It opens port 8080 to every VM tagged 'http-server' and may be wider than you intend. If nothing else needs it: gcloud compute firewall-rules delete allow-jobscheduler-8080 --project=$ProjectId"
}

# Outbound access without a public address: Cloud NAT (the first boot downloads Python and the packages).
$AddressFlags = @()
if ($ExternalIp) {
    Write-Warning "-ExternalIp: the VM gets a public IP address. The stock 'default-allow-rdp' rule of a default network then exposes RDP to the internet; delete that rule or use a dedicated network."
} else {
    $AddressFlags = @("--no-address")
    $Router = "nexus-nat-router-$Region"
    if (-not (Test-Gcloud compute routers describe $Router "--region=$Region" "--project=$ProjectId")) {
        Invoke-Gcloud compute routers create $Router "--network=$Network" "--region=$Region" "--project=$ProjectId" | Out-Null
    }
    if (-not (Test-Gcloud compute routers nats describe "nexus-nat" "--router=$Router" "--region=$Region" "--project=$ProjectId")) {
        Invoke-Gcloud compute routers nats create "nexus-nat" "--router=$Router" "--region=$Region" "--auto-allocate-nat-external-ips" "--nat-all-subnet-ip-ranges" "--project=$ProjectId" | Out-Null
    }
}

# 5. Provision the VM. Names and checksums go into metadata; no secret does.
# --scopes=cloud-platform stays because Secret Manager has no narrower access scope. What the VM can actually
# do is limited by the roles granted to its dedicated service account above, which is Google's recommended setup.
Write-Host "[5/6] Provisioning Compute Engine Windows Server 2022 VM ($InstanceName)..." -ForegroundColor Yellow
$Metadata = "cloud-sql-instance=$ConnectionName,db-password-secret=$DbPasswordSecret,db-name=$DbName,db-user=$DbUser"
$Metadata += ",package-bucket=$BucketName,package-object=$PackageObject,package-sha256=$PackageSha256"
$Metadata += ",python-version=$PythonVersion,sql-proxy-version=$SqlProxyVersion"
if ($PythonInstallerSha256) { $Metadata += ",python-installer-sha256=$PythonInstallerSha256" }
if ($SqlProxySha256) { $Metadata += ",sql-proxy-sha256=$SqlProxySha256" }
if ($SchedulerTimezone) { $Metadata += ",scheduler-timezone=$SchedulerTimezone" }
# The ranges contain commas, so this one value uses ";" in metadata and the bootstrap accepts both.
$Metadata += ",allowed-source-ranges=$($AllowedSourceRanges.Replace(',', ';'))"
$SubnetFlags = @()
if ($Subnet) { $SubnetFlags = @("--subnet=$Subnet") } else { $SubnetFlags = @("--network=$Network") }
Invoke-Gcloud compute instances create $InstanceName `
    "--project=$ProjectId" `
    "--zone=$Zone" `
    "--machine-type=$MachineType" `
    "--image-family=windows-2022" `
    "--image-project=windows-cloud" `
    "--boot-disk-size=80GB" `
    "--boot-disk-type=pd-balanced" `
    "--tags=$VmTag" `
    @SubnetFlags `
    @AddressFlags `
    "--shielded-secure-boot" "--shielded-vtpm" "--shielded-integrity-monitoring" `
    "--service-account=$VmServiceAccount" `
    "--scopes=cloud-platform" `
    "--metadata-from-file=windows-startup-script-ps1=$(Join-Path $PSScriptRoot 'windows-bootstrap.ps1')" `
    "--metadata=$Metadata"

# 6. Do not report success until the VM says the server came up.
Write-Host "[6/6] Waiting for the first boot to finish (up to $BootstrapWaitMinutes minutes; installs Python, the packages and the server)..." -ForegroundColor Yellow
$Deadline = (Get-Date).AddMinutes($BootstrapWaitMinutes)
$Result = $null
while ((Get-Date) -lt $Deadline -and -not $Result) {
    Start-Sleep -Seconds 45
    $ErrorActionPreference = "Continue"
    $Serial = (& gcloud compute instances get-serial-port-output $InstanceName "--zone=$Zone" "--project=$ProjectId" 2>$null) -join "`n"
    $ErrorActionPreference = "Stop"
    $Match = [regex]::Match($Serial, "NEXUS-BOOTSTRAP-RESULT: (OK|FAILED)([^\r\n]*)")
    if ($Match.Success) { $Result = $Match }
}

Write-Host ""
if (-not $Result) {
    Write-Host "NOT CONFIRMED: the VM did not report a result within $BootstrapWaitMinutes minutes." -ForegroundColor Red
    Write-Host "Check: gcloud compute instances get-serial-port-output $InstanceName --zone=$Zone --project=$ProjectId" -ForegroundColor Yellow
    exit 1
}
if ($Result.Groups[1].Value -ne "OK") {
    Write-Host "DEPLOYMENT FAILED on the VM:$($Result.Groups[2].Value)" -ForegroundColor Red
    Write-Host "Full log on the VM: C:\bootstrap.log. Serial output: gcloud compute instances get-serial-port-output $InstanceName --zone=$Zone --project=$ProjectId" -ForegroundColor Yellow
    exit 1
}

$InternalIp = Get-Gcloud compute instances describe $InstanceName "--zone=$Zone" "--project=$ProjectId" "--format=value(networkInterfaces[0].networkIP)"
Write-Host "==========================================================" -ForegroundColor Green
Write-Host "  WINDOWS VM DEPLOYED: the server is installed and passed its health check" -ForegroundColor Green
Write-Host "==========================================================" -ForegroundColor Green
Write-Host "VM Name       : $InstanceName ($Zone)"
Write-Host "Internal IP   : $InternalIp"
Write-Host "Cloud SQL     : $ConnectionName"
Write-Host "----------------------------------------------------------"
Write-Host "The console is NOT reachable from other machines yet: it answers on the VM itself only"
Write-Host "until HTTPS is switched on. Next steps:"
Write-Host "  1. Get a Windows login:   gcloud compute reset-windows-password $InstanceName --zone=$Zone --project=$ProjectId"
Write-Host "  2. RDP through IAP:       gcloud compute start-iap-tunnel $InstanceName 3389 --local-host-port=localhost:13389 --zone=$Zone --project=$ProjectId"
Write-Host "                            then connect Remote Desktop to localhost:13389"
Write-Host "  3. On the VM: move the vault master key escrow file out of C:\ProgramData\NexusOrchestratorBackups into your"
Write-Host "     password vault; read C:\JobScheduler\.initial_admin_password.txt; run C:\JobScheduler\enable_https_windows.ps1"
Write-Host "     and then C:\JobScheduler\restart_nexus.ps1."
Write-Host "  4. Browse to https://${InternalIp}:8080 from a network in $AllowedSourceRanges (VPN / internal load balancer),"
Write-Host "     or tunnel: gcloud compute start-iap-tunnel $InstanceName 8080 --local-host-port=localhost:8443 --zone=$Zone"
Write-Host "     (add 35.235.240.0/20 to -AllowedSourceRanges for the tunnel)."
Write-Host "  5. Local jobs are refused until a job account is configured (installation guide, section 4a)."
Write-Host "==========================================================" -ForegroundColor Green
