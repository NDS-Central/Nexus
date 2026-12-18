<#
.SYNOPSIS
    Automated Deployment of Job Scheduler to GCP Compute Engine Windows VM with Cloud SQL PostgreSQL.
.DESCRIPTION
    1. Checks/provisions Google Cloud SQL for PostgreSQL.
    2. Packages the JobScheduler project files.
    3. Provisions a Windows Server 2022 Compute Engine VM with IAM Cloud SQL access.
    4. Attaches the automated bootstrap script to install Python 3.13, Cloud SQL Auth Proxy,
       and registers the Scheduler as a 24/7 background Windows Task.
    5. Configures VPC firewall rules for port 8080.
#>

param (
    [string]$ProjectId = $(gcloud config get-value project 2>$null),
    [string]$Zone = "us-central1-a",
    [string]$Region = "us-central1",
    [string]$InstanceName = "jobscheduler-win-server",
    [string]$MachineType = "e2-medium",
    [string]$SqlInstanceName = "scheduler-postgres",
    [string]$DbName = "scheduler_db",
    [string]$DbUser = "scheduler_user",
    [string]$DbPassword = "",
    # Who may reach port 8080, as comma-separated CIDR ranges (e.g. "203.0.113.0/24" for your office).
    # Required: the console can run scripts on the VM, so it is never opened to the whole internet by default.
    [string]$AllowedSourceRanges = ""
)

if (-not $AllowedSourceRanges) {
    Write-Error "Pass -AllowedSourceRanges with the network(s) allowed to reach the console, e.g. -AllowedSourceRanges '203.0.113.0/24'. (Use '0.0.0.0/0' only if you really intend to expose it to the internet.)"
    exit 1
}

if (-not $ProjectId) {
    Write-Error "GCP Project ID not found. Set it with: gcloud config set project YOUR_PROJECT_ID"
    exit 1
}

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host " Deploying Job Scheduler to GCP Windows Server VM         " -ForegroundColor Cyan
Write-Host " Project: $ProjectId | Region: $Region | Zone: $Zone     " -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan

# 1. Enable Required GCP APIs
Write-Host "[1/5] Enabling Google Cloud APIs (Compute & Cloud SQL)..." -ForegroundColor Yellow
gcloud services enable `
    compute.googleapis.com `
    sqladmin.googleapis.com `
    storage.googleapis.com `
    secretmanager.googleapis.com `
    --project=$ProjectId

$DbPasswordSecret = "scheduler-db-password"

# 2. Check / Provision Cloud SQL PostgreSQL Instance
Write-Host "[2/5] Checking Cloud SQL PostgreSQL instance '$SqlInstanceName'..." -ForegroundColor Yellow
$sqlDescribe = gcloud sql instances describe $SqlInstanceName --project=$ProjectId 2>&1
if ($LASTEXITCODE -ne 0) {
    Write-Host "Creating new Cloud SQL PostgreSQL instance '$SqlInstanceName'..." -ForegroundColor Yellow
    gcloud sql instances create $SqlInstanceName `
        --database-version=POSTGRES_15 `
        --tier=db-f1-micro `
        --region=$Region `
        --project=$ProjectId

    if (-not $DbPassword) {
        $DbPassword = [System.Guid]::NewGuid().ToString("N").Substring(0, 16) + "A1!"
    }
    Write-Host "Creating database '$DbName' and user '$DbUser'..." -ForegroundColor Yellow
    gcloud sql databases create $DbName --instance=$SqlInstanceName --project=$ProjectId
    gcloud sql users create $DbUser --instance=$SqlInstanceName --password=$DbPassword --project=$ProjectId
} else {
    Write-Host "Cloud SQL instance '$SqlInstanceName' already exists." -ForegroundColor Green
    if (-not $DbPassword) {
        $DbPassword = (gcloud secrets versions access latest --secret=$DbPasswordSecret --project=$ProjectId 2>$null)
        if ($LASTEXITCODE -ne 0 -or -not $DbPassword) {
            $DbPassword = Read-Host "Enter the PostgreSQL password for '$DbUser'"
        }
        $DbPassword = "$DbPassword".Trim()
    }
}

# Keep the database password in Secret Manager. The VM reads it at first boot with its own service account;
# it is no longer placed in instance metadata (readable by every project viewer and every process on the VM).
gcloud secrets describe $DbPasswordSecret --project=$ProjectId 2>$null | Out-Null
if ($LASTEXITCODE -ne 0) {
    $SecretTmp = [System.IO.Path]::GetTempFileName()
    try {
        [System.IO.File]::WriteAllText($SecretTmp, $DbPassword, (New-Object System.Text.UTF8Encoding($false)))
        gcloud secrets create $DbPasswordSecret --data-file=$SecretTmp --project=$ProjectId
    } finally {
        Remove-Item $SecretTmp -Force -ErrorAction SilentlyContinue
    }
}
# The VM runs as its own service account, never the project's default Compute Engine account: job scripts on
# the VM can use whatever identity it has, and the default account is usually a project Editor.
# This one may connect to Cloud SQL, read the database password secret, and write logs and metrics.
$VmServiceAccount = "nexus-scheduler-vm@$ProjectId.iam.gserviceaccount.com"
gcloud iam service-accounts describe $VmServiceAccount --project=$ProjectId 2>$null | Out-Null
if ($LASTEXITCODE -ne 0) {
    Write-Host "Creating service account $VmServiceAccount..." -ForegroundColor Yellow
    gcloud iam service-accounts create nexus-scheduler-vm `
        --display-name="NexusOrchestrator Windows VM" `
        --project=$ProjectId
    if ($LASTEXITCODE -ne 0) { throw "Could not create service account $VmServiceAccount." }
    Start-Sleep -Seconds 15  # a new service account takes a few seconds to become usable in IAM bindings
}
foreach ($Role in @("roles/cloudsql.client", "roles/logging.logWriter", "roles/monitoring.metricWriter")) {
    gcloud projects add-iam-policy-binding $ProjectId `
        --member="serviceAccount:$VmServiceAccount" `
        --role=$Role `
        --condition=None | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Could not grant $Role to $VmServiceAccount." }
}
gcloud secrets add-iam-policy-binding $DbPasswordSecret `
    --member="serviceAccount:$VmServiceAccount" `
    --role="roles/secretmanager.secretAccessor" `
    --project=$ProjectId | Out-Null

$ConnectionName = (gcloud sql instances describe $SqlInstanceName --format="value(connectionName)" --project=$ProjectId).Trim()
Write-Host "Cloud SQL Connection String: $ConnectionName" -ForegroundColor Green

# 3. Package Project Files
Write-Host "[3/5] Packaging Job Scheduler source code..." -ForegroundColor Yellow
$ProjectRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$ZipPath = Join-Path $env:TEMP "JobScheduler.zip"
if (Test-Path $ZipPath) { Remove-Item $ZipPath -Force }

# Archive only essential code (exclude local .venv and __pycache__)
$TempStaging = Join-Path $env:TEMP "JobSchedulerStaging"
if (Test-Path $TempStaging) { Remove-Item $TempStaging -Recurse -Force }
New-Item -ItemType Directory -Path $TempStaging | Out-Null

Copy-Item -Path (Join-Path $ProjectRoot "app") -Destination $TempStaging -Recurse
Copy-Item -Path (Join-Path $ProjectRoot "scripts") -Destination $TempStaging -Recurse
Copy-Item -Path (Join-Path $ProjectRoot "requirements.txt") -Destination $TempStaging
Copy-Item -Path (Join-Path $ProjectRoot "run.py") -Destination $TempStaging
# Needed on the VM to switch HTTPS on; without it the console answers on the VM only.
Copy-Item -Path (Join-Path $ProjectRoot "enable_https_windows.ps1") -Destination $TempStaging
Copy-Item -Path (Join-Path $ProjectRoot "README.md") -Destination $TempStaging

Compress-Archive -Path "$TempStaging\*" -DestinationPath $ZipPath -Force
Remove-Item $TempStaging -Recurse -Force

# Upload package to Google Cloud Storage temporary bucket
$BucketName = "${ProjectId}-jobscheduler-deploy"
$gcsUri = "gs://${BucketName}/JobScheduler.zip"

Write-Host "Uploading package to Google Cloud Storage ($gcsUri)..." -ForegroundColor Yellow
gsutil mb -p $ProjectId -c STANDARD -l $Region "gs://${BucketName}" 2>$null
gsutil cp $ZipPath $gcsUri
Remove-Item $ZipPath -Force

# 4. Prepare Bootstrap Script with GCS Download
$BootstrapScript = (Get-Content -Path (Join-Path $PSScriptRoot "windows-bootstrap.ps1") -Raw)
# Inject the GCS download of JobScheduler.zip before extraction
$GcsDownloadCode = @"
Write-Host "Downloading JobScheduler package from $gcsUri..."
try {
    # Download using gsutil (bundled with GCP Windows agent) or curl with metadata auth
    `$token = (Invoke-RestMethod -Uri "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token" -Headers @{"Metadata-Flavor"="Google"}).access_token
    Invoke-WebRequest -Uri "https://storage.googleapis.com/storage/v1/b/${BucketName}/o/JobScheduler.zip?alt=media" -Headers @{"Authorization"="Bearer `$token"} -OutFile "C:\JobScheduler.zip"
} catch {
    Write-Warning "Failed GCS direct download: `$_"
}
"@
$FullBootstrap = $BootstrapScript.Replace('# If a package zip was passed via GCP metadata or storage, expand it:', $GcsDownloadCode + "`n# If a package zip was passed via GCP metadata or storage, expand it:")
$BootstrapTempFile = Join-Path $env:TEMP "final-bootstrap.ps1"
Set-Content -Path $BootstrapTempFile -Value $FullBootstrap -Encoding UTF8

# 5. Create Firewall Rule & Provision Windows VM
Write-Host "[4/5] Ensuring firewall rule for port 8080 exists..." -ForegroundColor Yellow
gcloud compute firewall-rules create allow-jobscheduler-8080 `
    --project=$ProjectId `
    --direction=INGRESS `
    --priority=1000 `
    --network=default `
    --action=ALLOW `
    --rules=tcp:8080 `
    --source-ranges=$AllowedSourceRanges `
    --target-tags=http-server 2>$null

# --scopes=cloud-platform stays because Secret Manager has no narrower access scope. What the VM can actually
# do is limited by the roles granted to its dedicated service account above, which is Google's recommended setup.
Write-Host "[5/5] Provisioning Compute Engine Windows Server 2022 VM ($InstanceName)..." -ForegroundColor Yellow
gcloud compute instances create $InstanceName `
    --project=$ProjectId `
    --zone=$Zone `
    --machine-type=$MachineType `
    --image-family=windows-2022 `
    --image-project=windows-cloud `
    --boot-disk-size=50GB `
    --boot-disk-type=pd-balanced `
    --tags=http-server,https-server `
    --service-account=$VmServiceAccount `
    --scopes=cloud-platform `
    --metadata-from-file=windows-startup-script-ps1=$BootstrapTempFile `
    --metadata=cloud-sql-instance=$ConnectionName,db-password-secret=$DbPasswordSecret,db-name=$DbName,db-user=$DbUser

Remove-Item $BootstrapTempFile -Force -ErrorAction SilentlyContinue

# Fetch Public IP
$ExternalIp = (gcloud compute instances describe $InstanceName --zone=$Zone --project=$ProjectId --format="value(networkInterfaces[0].accessConfigs[0].natIP)").Trim()

Write-Host ""
Write-Host "==========================================================" -ForegroundColor Green
Write-Host "  WINDOWS VM DEPLOYMENT INITIATED SUCCESSFULLY!           " -ForegroundColor Green
Write-Host "==========================================================" -ForegroundColor Green
Write-Host "VM Name       : $InstanceName"
Write-Host "Zone          : $Zone"
Write-Host "External IP   : $ExternalIp"
Write-Host "Cloud SQL     : $ConnectionName"
Write-Host "Database Name : $DbName"
Write-Host "Database User : $DbUser"
Write-Host "----------------------------------------------------------"
Write-Host "The Windows VM is now booting and running the automated"
Write-Host "first-boot bootstrap script to install Python 3.13,"
Write-Host "Cloud SQL Proxy, and start the Job Scheduler."
Write-Host ""
Write-Host "Dashboard will be live at: http://${ExternalIp}:8080" -ForegroundColor Cyan
Write-Host "API Docs will be live at : http://${ExternalIp}:8080/docs" -ForegroundColor Cyan
Write-Host "----------------------------------------------------------"
Write-Host "To monitor bootstrap progress on the VM:"
Write-Host "gcloud compute instances get-serial-port-output $InstanceName --zone=$Zone --project=$ProjectId" -ForegroundColor Gray
Write-Host "==========================================================" -ForegroundColor Green
