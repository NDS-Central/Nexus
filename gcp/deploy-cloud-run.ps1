<#
.SYNOPSIS
    Deploys the Job Scheduler to Google Cloud Run and provisions Cloud SQL PostgreSQL.
.DESCRIPTION
    Automates GCP service enablement, Cloud SQL instance creation, container build,
    and Cloud Run deployment.

    Safe to re-run. Every gcloud call is checked: the script stops at the first failure and never reports
    success for a deploy that did not happen. The image is built from a commit, tagged with that commit and
    deployed by its digest, so a failed build can never fall back to an older image.
.PARAMETER DbPilot
    Create a small shared-core database with no standby (evaluation only). Default is a production size.
.PARAMETER AllowLocalJobs
    Let jobs run inside the server's container. Cloud Run cannot run a job under another account, so such a
    job can read the vault master key and the database URL. Off by default: jobs run on remote workers.
.PARAMETER AllowDirty
    Build from a working tree with uncommitted changes (never for production).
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
    # IANA time zone that schedules, holidays and blackout windows are read in, e.g. America/Chicago.
    [string]$SchedulerTimezone = "UTC",
    # Mailbox for security / operations alerts (optional; several separated by ";").
    [string]$SecurityAlertTo = "",
    [switch]$DbPilot,
    [switch]$AllowLocalJobs,
    [switch]$AllowDirty,
    # Explicit opt-out: publish the URL to the internet with no IAP in front of it (not recommended).
    [switch]$AllowPublic
)

$ErrorActionPreference = "Stop"

if (-not $ProjectId) {
    Write-Error "GCP Project ID not found. Run 'gcloud config set project YOUR_PROJECT_ID' or pass -ProjectId"
    exit 1
}

# Runs gcloud and stops the script when it fails. Every step goes through this (or Test-Gcloud / Get-Gcloud),
# so a failed build or a failed database step can never be followed by "Deployment completed successfully".
function Invoke-Gcloud {
    & gcloud @args
    if ($LASTEXITCODE -ne 0) { throw "gcloud $($args -join ' ') failed (exit code $LASTEXITCODE). Nothing after this step was done." }
}

# Same, with a value passed on standard input: a secret never goes on the command line, where any local user
# could read it from the process list.
function Invoke-GcloudStdin([string]$Stdin) {
    $Stdin | & gcloud @args
    if ($LASTEXITCODE -ne 0) { throw "gcloud $($args -join ' ') failed (exit code $LASTEXITCODE). Nothing after this step was done." }
}

# For "does it exist?" questions: returns $true / $false, shows nothing, never throws.
function Test-Gcloud {
    $ErrorActionPreference = "Continue"   # gcloud writes its messages to stderr; that is not an error here
    & gcloud @args 2>$null | Out-Null
    return ($LASTEXITCODE -eq 0)
}

# Runs gcloud for its output (one trimmed string) and stops the script when it fails.
function Get-Gcloud {
    $out = & gcloud @args
    if ($LASTEXITCODE -ne 0) { throw "gcloud $($args -join ' ') failed (exit code $LASTEXITCODE)." }
    return ("$($out -join "`n")").Trim()
}

Write-Host "==================================================" -ForegroundColor Cyan
Write-Host " Deploying Job Scheduler to Google Cloud Run      " -ForegroundColor Cyan
Write-Host " Project: $ProjectId | Region: $Region            " -ForegroundColor Cyan
Write-Host "==================================================" -ForegroundColor Cyan

# What is being deployed: a commit, not whatever happens to be in the folder.
$ProjectRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Push-Location $ProjectRoot
$ErrorActionPreference = "Continue"   # git's messages on stderr are not script errors; the exit code is checked
try {
    $BuildCommit = (& git rev-parse HEAD 2>$null)
    $GitExit = $LASTEXITCODE
    $Dirty = (& git status --porcelain 2>$null)
} finally {
    $ErrorActionPreference = "Stop"
    Pop-Location
}
if ($GitExit -ne 0 -or -not $BuildCommit) { throw "This folder is not a git checkout, so the build cannot be tied to a commit." }
$BuildCommit = "$BuildCommit".Trim()
$ImageTag = $BuildCommit.Substring(0, 12)
if ($Dirty) {
    if (-not $AllowDirty) {
        throw "The working tree has uncommitted changes. Commit them (and have them reviewed), or pass -AllowDirty for a throwaway test deploy. Production is deployed from a commit."
    }
    $ImageTag = "$ImageTag-dirty-$(Get-Date -Format 'yyyyMMddHHmmss')"
    $BuildCommit = "$BuildCommit-dirty"
    Write-Warning "-AllowDirty: building uncommitted changes as $ImageTag. Not for production."
}
$ArRepository = "nexus"
$ImageRepo = "$Region-docker.pkg.dev/$ProjectId/$ArRepository/$ServiceName"
$ImageName = "${ImageRepo}:$ImageTag"
Write-Host "Commit: $BuildCommit" -ForegroundColor Green
Write-Host "Image : $ImageName" -ForegroundColor Green

# 1. Enable APIs
Write-Host "Enabling Google Cloud APIs..." -ForegroundColor Yellow
Invoke-Gcloud services enable `
    run.googleapis.com `
    sqladmin.googleapis.com `
    cloudbuild.googleapis.com `
    artifactregistry.googleapis.com `
    secretmanager.googleapis.com `
    iap.googleapis.com `
    "--project=$ProjectId"

# Who can reach the console. By default it sits behind Google Identity-Aware Proxy (IAP): only the Google
# accounts or groups you allow get as far as the application's own sign-in page. The console runs scripts with
# stored credentials, so it should not be open to the whole internet behind a password alone.
if ($AllowPublic) {
    Write-Warning "-AllowPublic: the console will be reachable by anyone on the internet."
    $AccessFlags = @("--allow-unauthenticated", "--no-iap")
} else {
    $AccessFlags = @("--no-allow-unauthenticated", "--iap")
}

# Jobs inside the container run as the server's own identity: they can read the vault master key and the
# database URL from the server's environment and use the runtime service account. Cloud Run has no second
# account to run them under, so by default local jobs are REFUSED (JOB_RUN_AS_REQUIRED=true) and jobs run on
# remote workers (agent, SSH, WinRM). -AllowLocalJobs accepts the risk in so many words.
if ($AllowLocalJobs) {
    Write-Warning "-AllowLocalJobs: jobs will run inside the server's container with NO isolation. Anyone who may write or approve a job can read every vault secret. Use remote workers instead."
    $JobRunAsRequired = "false"; $LocalJobsAck = "true"
} else {
    $JobRunAsRequired = "true"; $LocalJobsAck = "false"
}

function New-RandomHex([int]$Bytes) {
    $buf = New-Object byte[] $Bytes
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($buf)
    return -join ($buf | ForEach-Object { $_.ToString("x2") })
}

function Test-Secret([string]$Name) { return (Test-Gcloud secrets describe $Name "--project=$ProjectId") }

# Writes a secret value through a temp file, so it never appears on a command line and gets no trailing newline.
# -NewVersion adds a version to an existing secret; otherwise an existing secret is left alone
# (re-running never replaces a key).
function Set-Secret([string]$Name, [string]$Value, [switch]$NewVersion) {
    $exists = Test-Secret $Name
    if ($exists -and -not $NewVersion) { return }
    $tmp = [System.IO.Path]::GetTempFileName()
    try {
        [System.IO.File]::WriteAllText($tmp, $Value, (New-Object System.Text.UTF8Encoding($false)))
        if ($exists) {
            Invoke-Gcloud secrets versions add $Name "--data-file=$tmp" "--project=$ProjectId" | Out-Null
            Write-Host "Added a new version to secret $Name" -ForegroundColor Green
        } else {
            Invoke-Gcloud secrets create $Name "--data-file=$tmp" "--project=$ProjectId" | Out-Null
            Write-Host "Created secret $Name" -ForegroundColor Green
        }
    } finally {
        Remove-Item $tmp -Force -ErrorAction SilentlyContinue
    }
}

# NAME:VERSION of the newest enabled version, so the service is bound to a known version instead of "latest"
# (a restart can then never pick up a different value than the one that was deployed).
function Get-PinnedSecret([string]$Name) {
    $version = Get-Gcloud secrets versions list $Name "--project=$ProjectId" "--filter=state=ENABLED" "--sort-by=~createTime" "--limit=1" "--format=value(name)"
    if (-not $version) { throw "Secret $Name has no enabled version." }
    return "${Name}:$version"
}

# 2. Cloud SQL instance, database and application user
if (-not (Test-Gcloud sql instances describe $InstanceName "--project=$ProjectId")) {
    if ($DbPilot) {
        Write-Host "Creating a PILOT Cloud SQL instance '$InstanceName': shared-core, single zone. Not for production." -ForegroundColor Yellow
        $SizeFlags = @("--tier=db-f1-micro", "--availability-type=ZONAL")
    } else {
        Write-Host "Creating Cloud SQL PostgreSQL instance '$InstanceName': dedicated core, regional standby..." -ForegroundColor Yellow
        $SizeFlags = @("--tier=db-custom-2-7680", "--availability-type=REGIONAL")
    }
    # Daily backups kept 14 days, point-in-time recovery, encrypted connections only, and protection against
    # an accidental delete. The database holds the audit trail, the run ledger and the credential vault.
    Invoke-Gcloud sql instances create $InstanceName `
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
    Write-Host "Cloud SQL instance '$InstanceName' already exists." -ForegroundColor Green
}

if (-not (Test-Gcloud sql databases describe $DbName "--instance=$InstanceName" "--project=$ProjectId")) {
    Invoke-Gcloud sql databases create $DbName "--instance=$InstanceName" "--project=$ProjectId"
}

# The password secret is written only AFTER the database user really has that password. If an earlier run
# stopped half-way (instance created, user or secret not), this sets a fresh generated password instead of
# leaving a secret that does not match the database. Nobody types a database password.
$DbPasswordChanged = $false
if (Test-Secret "scheduler-db-password") {
    $DbVersion = (Get-PinnedSecret "scheduler-db-password").Split(":")[-1]
    $DbPassword = Get-Gcloud secrets versions access $DbVersion "--secret=scheduler-db-password" "--project=$ProjectId"
} else {
    $DbPassword = New-RandomHex 24   # hex: safe inside a database URL
    $Users = @((Get-Gcloud sql users list "--instance=$InstanceName" "--project=$ProjectId" "--format=value(name)") -split "\s+")
    if ($Users -contains $DbUser) {
        Invoke-GcloudStdin $DbPassword sql users set-password $DbUser "--instance=$InstanceName" "--prompt-for-password" "--project=$ProjectId"
    } else {
        Invoke-GcloudStdin $DbPassword sql users create $DbUser "--instance=$InstanceName" "--prompt-for-password" "--project=$ProjectId"
    }
    Set-Secret "scheduler-db-password" $DbPassword
    $DbPasswordChanged = $true
}

$ConnectionName = Get-Gcloud sql instances describe $InstanceName "--format=value(connectionName)" "--project=$ProjectId"
if (-not $ConnectionName) { throw "Could not read the connection name of $InstanceName." }
Write-Host "Cloud SQL Connection: $ConnectionName" -ForegroundColor Green

# 3. Build the container with Cloud Build into Artifact Registry
if (-not (Test-Gcloud artifacts repositories describe $ArRepository "--location=$Region" "--project=$ProjectId")) {
    Write-Host "Creating Artifact Registry repository $ArRepository..." -ForegroundColor Yellow
    Invoke-Gcloud artifacts repositories create $ArRepository "--repository-format=docker" "--location=$Region" "--description=NexusOrchestrator images" "--project=$ProjectId"
}
Write-Host "Building Docker image with Cloud Build..." -ForegroundColor Yellow
Push-Location $ProjectRoot
try {
    Invoke-Gcloud builds submit "--config" "gcp/cloudbuild.build.yaml" "--substitutions" "_IMAGE=$ImageName,_BUILD_COMMIT=$BuildCommit" "--project=$ProjectId" "."
} finally {
    Pop-Location
}

# Deploy by digest: the exact bytes that were just built, whatever happens to the tag later.
$ImageDigest = Get-Gcloud artifacts docker images describe $ImageName "--project=$ProjectId" "--format=value(image_summary.digest)"
if (-not $ImageDigest) { throw "The image $ImageName was not found after the build. Nothing was deployed." }
$ImageRef = "$ImageRepo@$ImageDigest"
Write-Host "Built $ImageRef" -ForegroundColor Green

# 4. Secrets
# Secrets live in Secret Manager, never in plain environment variables:
#  - scheduler-master-key : Credential Vault master key. It must stay the same for the life of the database.
#                           ESCROW IT (see the end of this script): if it is lost, stored credentials are gone.
#  - scheduler-auth-key   : session signing key (otherwise everyone is signed out on each restart).
#  - scheduler-database-url
#  - scheduler-admin-password : first admin sign-in. Used only by the very first deploy, while the database
#                               has no users; later deploys no longer hand it to the service.
$DatabaseUrl = "postgresql+psycopg2://${DbUser}:${DbPassword}@/${DbName}?host=/cloudsql/${ConnectionName}"
Set-Secret "scheduler-database-url" $DatabaseUrl -NewVersion:$DbPasswordChanged
$KeyBytes = New-Object byte[] 32
[System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($KeyBytes)
$MasterKey = [Convert]::ToBase64String($KeyBytes).Replace('+', '-').Replace('/', '_')
Set-Secret "scheduler-master-key" $MasterKey
Set-Secret "scheduler-auth-key" (New-RandomHex 48)

$FirstDeploy = -not (Test-Gcloud run services describe $ServiceName "--region=$Region" "--project=$ProjectId")
if ($FirstDeploy) { Set-Secret "scheduler-admin-password" (New-RandomHex 16) }

# The service runs as its own service account, never the project's default Compute Engine account: job scripts
# can use whatever identity the container has, and the default account is usually a project Editor.
# This one gets two things only: connect to Cloud SQL, and read its secrets.
# Set CLOUD_RUN_SERVICE_ACCOUNT to use an account you created yourself (it needs roles/cloudsql.client).
if ($env:CLOUD_RUN_SERVICE_ACCOUNT) {
    $RunServiceAccount = $env:CLOUD_RUN_SERVICE_ACCOUNT
    if ($RunServiceAccount -match '-compute@developer\.gserviceaccount\.com$' -or $RunServiceAccount -match '@appspot\.gserviceaccount\.com$') {
        throw "$RunServiceAccount is a default service account (usually a project Editor). Job scripts would inherit it. Use a dedicated account with roles/cloudsql.client only."
    }
    if (-not (Test-Gcloud iam service-accounts describe $RunServiceAccount "--project=$ProjectId")) {
        throw "Service account $RunServiceAccount was not found."
    }
} else {
    $RunServiceAccount = "nexus-scheduler@$ProjectId.iam.gserviceaccount.com"
    if (-not (Test-Gcloud iam service-accounts describe $RunServiceAccount "--project=$ProjectId")) {
        Write-Host "Creating service account $RunServiceAccount..." -ForegroundColor Yellow
        Invoke-Gcloud iam service-accounts create nexus-scheduler "--display-name=NexusOrchestrator Cloud Run runtime" "--project=$ProjectId"
        Start-Sleep -Seconds 15  # a new service account takes a few seconds to become usable in IAM bindings
    }
    Invoke-Gcloud projects add-iam-policy-binding $ProjectId "--member=serviceAccount:$RunServiceAccount" "--role=roles/cloudsql.client" "--condition=None" | Out-Null
}
$RuntimeSecrets = @("scheduler-database-url", "scheduler-master-key", "scheduler-auth-key")
if ($FirstDeploy) { $RuntimeSecrets += "scheduler-admin-password" }
foreach ($Secret in $RuntimeSecrets) {
    Invoke-Gcloud secrets add-iam-policy-binding $Secret "--member=serviceAccount:$RunServiceAccount" "--role=roles/secretmanager.secretAccessor" "--project=$ProjectId" | Out-Null
}

$SecretBindings = "DATABASE_URL=$(Get-PinnedSecret 'scheduler-database-url'),ENCRYPTION_MASTER_KEY=$(Get-PinnedSecret 'scheduler-master-key'),AUTH_SECRET_KEY=$(Get-PinnedSecret 'scheduler-auth-key')"
$SecretFlags = @()
if ($FirstDeploy) {
    $SecretBindings += ",DEFAULT_ADMIN_PASSWORD=$(Get-PinnedSecret 'scheduler-admin-password')"
} else {
    # The first-admin password is only read while the database has no users. After the first deploy the
    # service no longer receives it and its account can no longer read it.
    $SecretFlags += "--remove-secrets=DEFAULT_ADMIN_PASSWORD"
    if (Test-Secret "scheduler-admin-password") {
        Test-Gcloud secrets remove-iam-policy-binding "scheduler-admin-password" "--member=serviceAccount:$RunServiceAccount" "--role=roles/secretmanager.secretAccessor" "--project=$ProjectId" | Out-Null
    }
}

# 5. Deploy to Cloud Run
# TRUSTED_PROXY_IPS=*  : only Google's front end can reach the container, so its X-Forwarded-For is believed
#                        (true client addresses in the audit trail and the sign-in lockout).
# SHUTDOWN_GRACE_SECONDS=8 : Cloud Run ends the container about 10 seconds after asking it to stop.
# --update-env-vars changes only these; settings added to the service by hand (SMTP, ...) are kept.
# PORT is not set: Cloud Run provides it (8080) and refuses it as a user setting.
$EnvVars = "APP_ENV=production,AUTH_REQUIRED=true,TLS_TERMINATED_BY_PROXY=true,TRUSTED_PROXY_IPS=*"
$EnvVars += ",SCHEDULER_TIMEZONE=$SchedulerTimezone,JOB_RUN_AS_REQUIRED=$JobRunAsRequired,LOCAL_JOBS_NO_ISOLATION_ACK=$LocalJobsAck"
$EnvVars += ",SHUTDOWN_GRACE_SECONDS=8,NEXUS_BUILD_COMMIT=$BuildCommit"
if ($SecurityAlertTo) {
    # Several addresses are separated with ";" here, because "," separates the settings themselves.
    $EnvVars += ",SECURITY_ALERT_TO=$($SecurityAlertTo.Replace(',', ';'))"
}

Write-Host "Deploying service to Cloud Run (time zone $SchedulerTimezone; local jobs $(if ($AllowLocalJobs) { 'ALLOWED' } else { 'refused' }))..." -ForegroundColor Yellow
# The scheduler runs inside the web process: exactly ONE always-on instance with CPU always allocated.
# More than one instance runs every job twice; scale-to-zero or CPU throttling stops schedules from firing.
Invoke-Gcloud run deploy $ServiceName `
    "--image=$ImageRef" `
    "--region=$Region" `
    "--platform=managed" `
    @AccessFlags `
    "--add-cloudsql-instances=$ConnectionName" `
    "--service-account=$RunServiceAccount" `
    "--update-env-vars=$EnvVars" `
    "--update-secrets=$SecretBindings" `
    @SecretFlags `
    "--min-instances=1" `
    "--max-instances=1" `
    "--no-cpu-throttling" `
    "--memory=1Gi" `
    "--cpu=1" `
    "--project=$ProjectId"

# Prove the service now runs the image that was just built.
$DeployedImage = Get-Gcloud run services describe $ServiceName "--region=$Region" "--project=$ProjectId" "--format=value(spec.template.spec.containers[0].image)"
if ($DeployedImage -ne $ImageRef) {
    throw "The service is running $DeployedImage, not $ImageRef. The deploy did not take effect."
}

if (-not $AllowPublic) {
    # IAP itself must be allowed to call the service, and each person or group must be allowed through IAP.
    $ProjectNumber = Get-Gcloud projects describe $ProjectId "--format=value(projectNumber)"
    $IapAgent = "serviceAccount:service-$ProjectNumber@gcp-sa-iap.iam.gserviceaccount.com"
    $IapArgs = @("run", "services", "add-iam-policy-binding", $ServiceName, "--region=$Region", "--project=$ProjectId", "--member=$IapAgent", "--role=roles/run.invoker")
    if (-not (Test-Gcloud @IapArgs)) {
        # The IAP service agent does not exist until it is first needed in a project; create it and try again.
        Invoke-Gcloud beta services identity create "--service=iap.googleapis.com" "--project=$ProjectId"
        Start-Sleep -Seconds 15
        Invoke-Gcloud @IapArgs | Out-Null
    }
    $Members = @($IapAccessMembers | ForEach-Object { $_ -split "," } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    foreach ($Member in $Members) {
        Invoke-Gcloud iap web add-iam-policy-binding "--project=$ProjectId" "--region=$Region" "--resource-type=cloud-run" "--service=$ServiceName" "--member=$Member" "--role=roles/iap.httpsResourceAccessor" | Out-Null
        Write-Host "IAP access granted to $Member" -ForegroundColor Green
    }
    if (-not $Members) {
        Write-Host "NOTE: nobody can open the console yet. Allow a person or group through IAP with:" -ForegroundColor Yellow
        Write-Host "  gcloud iap web add-iam-policy-binding --project=$ProjectId --region=$Region --resource-type=cloud-run --service=$ServiceName --member=group:YOUR_GROUP@YOUR_DOMAIN --role=roles/iap.httpsResourceAccessor" -ForegroundColor Yellow
    }
}

$ServiceUrl = Get-Gcloud run services describe $ServiceName "--region=$Region" "--project=$ProjectId" "--format=value(status.url)"
Write-Host "==================================================" -ForegroundColor Green
Write-Host " Deployment completed: $ImageRef" -ForegroundColor Green
Write-Host " Commit: $BuildCommit" -ForegroundColor Green
Write-Host " Open your Dashboard: $ServiceUrl" -ForegroundColor Cyan
if ($FirstDeploy) {
    Write-Host " First sign-in: user 'admin'. Read the password with:" -ForegroundColor Cyan
    Write-Host "   gcloud secrets versions access 1 --secret=scheduler-admin-password --project=$ProjectId" -ForegroundColor Cyan
    Write-Host " You are asked to choose a new password at once. Then delete the secret (it is not used again):" -ForegroundColor Cyan
    Write-Host "   gcloud secrets delete scheduler-admin-password --project=$ProjectId" -ForegroundColor Cyan
    Write-Host " ESCROW THE VAULT MASTER KEY NOW, outside this project (password vault / HSM-backed store):" -ForegroundColor Yellow
    Write-Host "   gcloud secrets versions access 1 --secret=scheduler-master-key --project=$ProjectId" -ForegroundColor Yellow
    Write-Host " Without it, stored credentials cannot be read if the secret is ever deleted." -ForegroundColor Yellow
}
if (-not $AllowLocalJobs) {
    Write-Host " Jobs that run inside the container are refused (no isolation on Cloud Run). Point jobs at a remote" -ForegroundColor Yellow
    Write-Host " worker (agent, SSH, WinRM), or re-run with -AllowLocalJobs to accept the risk." -ForegroundColor Yellow
}
Write-Host "==================================================" -ForegroundColor Green
