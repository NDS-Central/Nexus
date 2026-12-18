<#
.SYNOPSIS
    Deploys the Job Scheduler to Google Cloud Run and provisions Cloud SQL PostgreSQL.
.DESCRIPTION
    Automates GCP service enablement, Cloud SQL instance creation, container build,
    and Cloud Run deployment.
#>

param (
    [string]$ProjectId = $(gcloud config get-value project 2>$null),
    [string]$Region = "us-central1",
    [string]$InstanceName = "scheduler-postgres",
    [string]$DbName = "scheduler_db",
    [string]$DbUser = "scheduler_user",
    [string]$ServiceName = "cloud-job-scheduler",
    # Members allowed through Identity-Aware Proxy, e.g. "group:nexus-users@example.com","user:a@example.com"
    [string[]]$IapAccessMembers = @(),
    # Explicit opt-out: publish the URL to the internet with no IAP in front of it (not recommended).
    [switch]$AllowPublic
)

if (-not $ProjectId) {
    Write-Error "GCP Project ID not found. Run 'gcloud config set project YOUR_PROJECT_ID' or pass -ProjectId"
    exit 1
}

Write-Host "==================================================" -ForegroundColor Cyan
Write-Host " Deploying Job Scheduler to Google Cloud Run      " -ForegroundColor Cyan
Write-Host " Project: $ProjectId | Region: $Region            " -ForegroundColor Cyan
Write-Host "==================================================" -ForegroundColor Cyan

# 1. Enable APIs
Write-Host "Enabling Google Cloud APIs..." -ForegroundColor Yellow
gcloud services enable `
    run.googleapis.com `
    sqladmin.googleapis.com `
    cloudbuild.googleapis.com `
    secretmanager.googleapis.com `
    iap.googleapis.com `
    --project=$ProjectId

# Who can reach the console. By default it sits behind Google Identity-Aware Proxy (IAP): only the Google
# accounts or groups you allow get as far as the application's own sign-in page. The console runs scripts with
# stored credentials, so it should not be open to the whole internet behind a password alone.
if ($AllowPublic) {
    Write-Warning "-AllowPublic: the console will be reachable by anyone on the internet."
    $AccessFlags = @("--allow-unauthenticated", "--no-iap")
} else {
    $AccessFlags = @("--no-allow-unauthenticated", "--iap")
}

function New-RandomHex([int]$Bytes) {
    $buf = New-Object byte[] $Bytes
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($buf)
    return -join ($buf | ForEach-Object { $_.ToString("x2") })
}

# Creates a Secret Manager secret only if it does not exist yet (re-running never replaces a key).
# The value goes through a temp file so it never appears on a command line and gets no trailing newline.
function Confirm-Secret([string]$Name, [string]$Value) {
    gcloud secrets describe $Name --project=$ProjectId 2>$null | Out-Null
    if ($LASTEXITCODE -eq 0) { return }
    $tmp = [System.IO.Path]::GetTempFileName()
    try {
        [System.IO.File]::WriteAllText($tmp, $Value, (New-Object System.Text.UTF8Encoding($false)))
        gcloud secrets create $Name --data-file=$tmp --project=$ProjectId
    } finally {
        Remove-Item $tmp -Force -ErrorAction SilentlyContinue
    }
}

# 2. Check / Create Cloud SQL Instance
$sqlCheck = gcloud sql instances describe $InstanceName --project=$ProjectId 2>&1
if ($LASTEXITCODE -ne 0) {
    Write-Host "Creating Cloud SQL PostgreSQL instance '$InstanceName'..." -ForegroundColor Yellow
    gcloud sql instances create $InstanceName `
        --database-version=POSTGRES_15 `
        --tier=db-f1-micro `
        --region=$Region `
        --project=$ProjectId

    $DbPassword = New-RandomHex 24   # hex: safe inside a database URL
    gcloud sql databases create $DbName --instance=$InstanceName --project=$ProjectId
    gcloud sql users create $DbUser --instance=$InstanceName --password=$DbPassword --project=$ProjectId
    Confirm-Secret "scheduler-db-password" $DbPassword
} else {
    Write-Host "Cloud SQL instance '$InstanceName' already exists." -ForegroundColor Green
    $DbPassword = (gcloud secrets versions access latest --secret=scheduler-db-password --project=$ProjectId 2>$null)
    if ($LASTEXITCODE -ne 0 -or -not $DbPassword) {
        $DbPassword = Read-Host "Enter the PostgreSQL password for $DbUser"
        Confirm-Secret "scheduler-db-password" $DbPassword
    }
    $DbPassword = "$DbPassword".Trim()
}

$ConnectionName = (gcloud sql instances describe $InstanceName --format="value(connectionName)" --project=$ProjectId).Trim()
Write-Host "Cloud SQL Connection: $ConnectionName" -ForegroundColor Green

# 3. Build container with Cloud Build
$ImageName = "gcr.io/$ProjectId/${ServiceName}:latest"
Write-Host "Building Docker image with Cloud Build..." -ForegroundColor Yellow
$ProjectRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
Push-Location $ProjectRoot
try {
    gcloud builds submit --config gcp/cloudbuild.build.yaml --substitutions "_IMAGE=$ImageName" --project=$ProjectId .
} finally {
    Pop-Location
}

# 4. Deploy to Cloud Run
Write-Host "Deploying service to Cloud Run..." -ForegroundColor Yellow
$DatabaseUrl = "postgresql+psycopg2://${DbUser}:${DbPassword}@/${DbName}?host=/cloudsql/${ConnectionName}"

# Secrets live in Secret Manager, never in plain environment variables:
#  - scheduler-master-key : Credential Vault master key. Without a fixed key every container restart would
#                           generate a new one and every stored credential / license key becomes unreadable.
#  - scheduler-auth-key   : session signing key (otherwise everyone is signed out on each restart).
#  - scheduler-database-url
#  - scheduler-admin-password : first admin sign-in (used only when the database has no users yet).
#                               Read it with: gcloud secrets versions access latest --secret=scheduler-admin-password
$KeyBytes = New-Object byte[] 32
[System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($KeyBytes)
$MasterKey = [Convert]::ToBase64String($KeyBytes).Replace('+', '-').Replace('/', '_')
Confirm-Secret "scheduler-database-url" $DatabaseUrl
Confirm-Secret "scheduler-master-key" $MasterKey
Confirm-Secret "scheduler-auth-key" (New-RandomHex 48)
Confirm-Secret "scheduler-admin-password" (New-RandomHex 16)

# The service runs as its own service account, never the project's default Compute Engine account: job scripts
# can use whatever identity the container has, and the default account is usually a project Editor.
# This one gets two things only: connect to Cloud SQL, and read the four secrets below.
# Set CLOUD_RUN_SERVICE_ACCOUNT to use an account you created yourself (it needs roles/cloudsql.client).
if ($env:CLOUD_RUN_SERVICE_ACCOUNT) {
    $RunServiceAccount = $env:CLOUD_RUN_SERVICE_ACCOUNT
} else {
    $RunServiceAccount = "nexus-scheduler@$ProjectId.iam.gserviceaccount.com"
    gcloud iam service-accounts describe $RunServiceAccount --project=$ProjectId 2>$null | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Write-Host "Creating service account $RunServiceAccount..." -ForegroundColor Yellow
        gcloud iam service-accounts create nexus-scheduler `
            --display-name="NexusOrchestrator Cloud Run runtime" `
            --project=$ProjectId
        if ($LASTEXITCODE -ne 0) { throw "Could not create service account $RunServiceAccount." }
        Start-Sleep -Seconds 15  # a new service account takes a few seconds to become usable in IAM bindings
    }
    gcloud projects add-iam-policy-binding $ProjectId `
        --member="serviceAccount:$RunServiceAccount" `
        --role="roles/cloudsql.client" `
        --condition=None | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Could not grant roles/cloudsql.client to $RunServiceAccount." }
}
foreach ($Secret in @("scheduler-database-url", "scheduler-master-key", "scheduler-auth-key", "scheduler-admin-password")) {
    gcloud secrets add-iam-policy-binding $Secret `
        --member="serviceAccount:$RunServiceAccount" `
        --role="roles/secretmanager.secretAccessor" `
        --project=$ProjectId | Out-Null
}

# The scheduler runs inside the web process: exactly ONE always-on instance with CPU always allocated.
# More than one instance runs every job twice; scale-to-zero or CPU throttling stops schedules from firing.
gcloud run deploy $ServiceName `
    --image=$ImageName `
    --region=$Region `
    --platform="managed" `
    @AccessFlags `
    --add-cloudsql-instances=$ConnectionName `
    --service-account=$RunServiceAccount `
    --set-env-vars="APP_ENV=production,AUTH_REQUIRED=true,TLS_TERMINATED_BY_PROXY=true,PORT=8080" `
    --set-secrets="DATABASE_URL=scheduler-database-url:latest,ENCRYPTION_MASTER_KEY=scheduler-master-key:latest,AUTH_SECRET_KEY=scheduler-auth-key:latest,DEFAULT_ADMIN_PASSWORD=scheduler-admin-password:latest" `
    --min-instances=1 `
    --max-instances=1 `
    --no-cpu-throttling `
    --memory="1Gi" `
    --cpu="1" `
    --project=$ProjectId

if ($LASTEXITCODE -ne 0) { throw "Cloud Run deployment failed." }

if (-not $AllowPublic) {
    # IAP itself must be allowed to call the service, and each person or group must be allowed through IAP.
    $ProjectNumber = (gcloud projects describe $ProjectId --format="value(projectNumber)").Trim()
    $IapAgent = "serviceAccount:service-$ProjectNumber@gcp-sa-iap.iam.gserviceaccount.com"
    gcloud run services add-iam-policy-binding $ServiceName --region=$Region --project=$ProjectId `
        --member=$IapAgent --role="roles/run.invoker" | Out-Null
    if ($LASTEXITCODE -ne 0) {
        # The IAP service agent does not exist until it is first needed in a project; create it and try again.
        gcloud beta services identity create --service=iap.googleapis.com --project=$ProjectId
        Start-Sleep -Seconds 15
        gcloud run services add-iam-policy-binding $ServiceName --region=$Region --project=$ProjectId `
            --member=$IapAgent --role="roles/run.invoker" | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Could not let Identity-Aware Proxy call the service (roles/run.invoker for $IapAgent)." }
    }
    $Members = @($IapAccessMembers | ForEach-Object { $_ -split "," } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    foreach ($Member in $Members) {
        gcloud iap web add-iam-policy-binding --project=$ProjectId --region=$Region `
            --resource-type=cloud-run --service=$ServiceName `
            --member=$Member --role="roles/iap.httpsResourceAccessor" | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Could not grant IAP access to $Member." }
        Write-Host "IAP access granted to $Member" -ForegroundColor Green
    }
    if (-not $Members) {
        Write-Host "NOTE: nobody can open the console yet. Allow a person or group through IAP with:" -ForegroundColor Yellow
        Write-Host "  gcloud iap web add-iam-policy-binding --project=$ProjectId --region=$Region --resource-type=cloud-run --service=$ServiceName --member=group:YOUR_GROUP@YOUR_DOMAIN --role=roles/iap.httpsResourceAccessor" -ForegroundColor Yellow
    }
}

Write-Host "==================================================" -ForegroundColor Green
Write-Host " Deployment completed successfully!               " -ForegroundColor Green
$ServiceUrl = (gcloud run services describe $ServiceName --region=$Region --format="value(status.url)").Trim()
Write-Host " Open your Dashboard: $ServiceUrl" -ForegroundColor Cyan
Write-Host " First sign-in: user 'admin'. Read the password with:" -ForegroundColor Cyan
Write-Host "   gcloud secrets versions access latest --secret=scheduler-admin-password --project=$ProjectId" -ForegroundColor Cyan
Write-Host " (Applies only to a brand-new database. Change it after signing in.)" -ForegroundColor Cyan
Write-Host "==================================================" -ForegroundColor Green
