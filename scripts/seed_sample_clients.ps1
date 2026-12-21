<#
.SYNOPSIS
    Seeds (or cleans up) sample Client / Customer folders and sample jobs on a NexusOrchestrator instance
    so you can preview how the UI wraps and scales with 10+ clients. FOR A TEST SERVER ONLY.
.DESCRIPTION
    -BaseUrl is required: the script never probes a list of hosts for "whichever answers" (the administrator
    password would be sent to it). The server's certificate is verified like any other; for a test server with
    an untrusted certificate, trust that certificate on this machine instead of switching the check off.
    The password is asked for without echo (or taken from a credential object); it is never a plain parameter.
.EXAMPLE
    # Seed 8 sample clients + sample jobs:
    .\scripts\seed_sample_clients.ps1 -BaseUrl "https://nexus-test.corp.local:8443"

    # Remove only the seeded sample clients & sample jobs when finished testing:
    .\scripts\seed_sample_clients.ps1 -BaseUrl "https://nexus-test.corp.local:8443" -Cleanup
#>
param(
    [Parameter(Mandatory = $true)]
    [string]$BaseUrl,
    [string]$Username = "admin",
    [System.Management.Automation.PSCredential]$Credential,
    [switch]$Cleanup
)

$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$Target = [System.Uri]$BaseUrl
if ($Target.Scheme -ne "https" -and -not ($Target.Scheme -eq "http" -and $Target.IsLoopback)) {
    throw "Refusing to sign in to $BaseUrl : use https:// (plain http is accepted only for localhost)."
}
if (-not $Credential) {
    $Credential = Get-Credential -UserName $Username -Message "NexusOrchestrator administrator on $BaseUrl"
}
if (-not $Credential) { throw "No credential was given." }

$Url = $BaseUrl.TrimEnd("/")

# Sign in. A failed sign-in stops the script: it does not carry on unauthenticated.
$Headers = @{ "Content-Type" = "application/json" }
$LoginBody = @{ username = $Credential.UserName; password = $Credential.GetNetworkCredential().Password } | ConvertTo-Json
$AuthResp = Invoke-RestMethod -Uri "$Url/api/auth/login" -Method Post -Headers $Headers -Body $LoginBody -ErrorAction Stop
$LoginBody = $null
if (-not $AuthResp.access_token) { throw "Sign-in to $Url did not return a session." }
$Headers["Authorization"] = "Bearer $($AuthResp.access_token)"

$SampleClients = @(
    @{ name = "Acme Financial Services";   code = "SMP_ACME";    server = "batch-acme01.corp.local";    mode = "local" },
    @{ name = "Midwest State Education";   code = "SMP_MWEDU";   server = "batch-mwedu01.corp.local";   mode = "local" },
    @{ name = "NorthStar Banking Group";   code = "SMP_NSTAR";   server = "batch-nstar01.corp.local";   mode = "local" },
    @{ name = "Pacific Coast Healthcare";  code = "SMP_PACHEAL"; server = "batch-pacheal01.corp.local"; mode = "local" },
    @{ name = "Summit Student Servicing";  code = "SMP_SUMMIT";  server = "batch-summit01.corp.local";  mode = "local" },
    @{ name = "Great Lakes Credit Union";  code = "SMP_GLCU";    server = "batch-glcu01.corp.local";    mode = "local" },
    @{ name = "Metro University System";   code = "SMP_METROU";  server = "batch-metrou01.corp.local";  mode = "local" },
    @{ name = "Apex Municipal Partners";   code = "SMP_APEX";    server = "batch-apex01.corp.local";    mode = "local" }
)

if ($Cleanup) {
    Write-Host "Cleaning up sample jobs and sample client folders from $Url..." -ForegroundColor Cyan
    $Jobs = Invoke-RestMethod -Uri "$Url/api/jobs" -Method Get -Headers $Headers
    foreach ($j in $Jobs) {
        if ($j.name -like "sample-*") {
            Invoke-RestMethod -Uri "$Url/api/jobs/$($j.id)" -Method Delete -Headers $Headers | Out-Null
            Write-Host "  Removed sample job: $($j.name)" -ForegroundColor Gray
        }
    }
    $Customers = Invoke-RestMethod -Uri "$Url/api/customers" -Method Get -Headers $Headers
    foreach ($c in $Customers) {
        if ($c.code -like "SMP_*") {
            Invoke-RestMethod -Uri "$Url/api/customers/$($c.id)" -Method Delete -Headers $Headers | Out-Null
            Write-Host "  Removed sample client folder: $($c.name) ($($c.code))" -ForegroundColor Gray
        }
    }
    Write-Host "Cleanup complete!" -ForegroundColor Green
    exit 0
}

Write-Host "Seeding 8 sample Client Folders and sample jobs onto $Url..." -ForegroundColor Cyan
$ExistingCusts = Invoke-RestMethod -Uri "$Url/api/customers" -Method Get -Headers $Headers

foreach ($sc in $SampleClients) {
    $Match = $ExistingCusts | Where-Object { $_.code -eq $sc.code } | Select-Object -First 1
    if (-not $Match) {
        $Body = @{
            name                   = $sc.name
            code                   = $sc.code
            description            = "[Sample Client] Demo folder to preview multi-client UI layout & defaults"
            default_script_folder  = "scripts/customers/$($sc.code.ToLower())"
            default_target_server  = $sc.server
            default_execution_mode = $sc.mode
            default_variables      = @{ CLIENT_CODE = $sc.code; REGION = "US-Central" }
        } | ConvertTo-Json
        $Match = Invoke-RestMethod -Uri "$Url/api/customers" -Method Post -Headers $Headers -Body $Body
        Write-Host "  + Created Client Folder: $($Match.name) [$($Match.code)]" -ForegroundColor Green
    } else {
        Write-Host "  = Client Folder already exists: $($Match.name)" -ForegroundColor DarkGray
    }

    # Add 2 paused sample jobs per client so job counts populate without running unwanted tasks
    $JobSlug = $sc.code.ToLower().Replace("smp_", "")
    foreach ($jobDef in @(
        @{ name = "sample-$JobSlug-sftp-poll"; type = "interval"; val = "15m"; days = "mon,tue,wed,thu,fri"; desc = "Sample M-F 15m SFTP poll (Paused)" },
        @{ name = "sample-$JobSlug-nightly-extract"; type = "daily"; val = "21:30"; days = "mon,tue,wed,thu,fri"; desc = "Sample Nightly Extract (Paused)" }
    )) {
        try {
            $JobBody = @{
                name           = $jobDef.name
                description    = $jobDef.desc
                customer_id    = $Match.id
                script_type    = "powershell"
                script_content = "Write-Host 'Sample job for $($sc.name)'"
                schedule_type  = $jobDef.type
                schedule_value = $jobDef.val
                allowed_days   = $jobDef.days
                is_enabled     = $false
            } | ConvertTo-Json
            Invoke-RestMethod -Uri "$Url/api/jobs" -Method Post -Headers $Headers -Body $JobBody -ErrorAction Stop | Out-Null
            Write-Host "      -> Added paused sample job: $($jobDef.name)" -ForegroundColor Cyan
        } catch {}
    }
}

Write-Host "Done! Refresh your NexusOrchestrator browser tab to view all Client Folders." -ForegroundColor Green
