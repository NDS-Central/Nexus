<#
.SYNOPSIS
    External Automated Domain Account Password Rotation Script
.DESCRIPTION
    Allows external password management systems (Active Directory rotation scripts, CyberArk,
    BeyondTrust, AWS Secrets Manager) to automatically update an encrypted Domain Account password
    inside NexusOrchestrator without touching individual job configurations.

    The new password is NEVER taken as plain text on the command line: a command line is kept in PowerShell
    history, transcripts, script-block logs and process-creation events, which would log every rotated domain
    password. Give it one of these ways instead:

      -NewPassword <SecureString>     from another script:  -NewPassword $secure
      piped on standard input         "the-password" | .\rotate_domain_password.ps1 -CredentialName X -PasswordFromStdin
      (neither)                       you are asked for it, without echo

    The API key comes from the NEXUS_ROTATOR_API_KEY environment variable (a key with the credential_rotator
    role). The server must be reached over https; http is accepted only for localhost.
.EXAMPLE
    $secure = Read-Host -AsSecureString
    .\rotate_domain_password.ps1 -CredentialName "CORP svc_batch" -NewPassword $secure -SchedulerUrl https://nexus.corp.local:8080
#>
param(
    [Parameter(Mandatory=$true)]
    [string]$CredentialName,

    [System.Security.SecureString]$NewPassword,

    [switch]$PasswordFromStdin,

    [string]$SchedulerUrl = "https://localhost:8080",
    [string]$SourceSystem = "AD-Automated-Rotation"
)

$ErrorActionPreference = "Stop"
# Ensure TLS 1.2 is enabled for Windows Server 2016 PowerShell 5.1 compatibility
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$ApiKey = $env:NEXUS_ROTATOR_API_KEY
if (-not $ApiKey) {
    throw "Set the NEXUS_ROTATOR_API_KEY environment variable to an API key with the credential_rotator role. The request is not sent without one."
}

$Base = $SchedulerUrl.TrimEnd('/')
$Uri = [System.Uri]$Base
if ($Uri.Scheme -ne "https" -and -not ($Uri.Scheme -eq "http" -and $Uri.IsLoopback)) {
    throw "Refusing to send a password to $Base : use https:// (plain http is accepted only for localhost)."
}

if ($PasswordFromStdin) {
    $Plain = [Console]::In.ReadLine()
} else {
    if (-not $NewPassword) { $NewPassword = Read-Host -AsSecureString "New password for '$CredentialName'" }
    $Plain = (New-Object System.Management.Automation.PSCredential("x", $NewPassword)).GetNetworkCredential().Password
}
if (-not $Plain) { throw "No password was given. Nothing was changed." }

$Headers = @{
    "Content-Type" = "application/json"
    "X-API-Key"    = $ApiKey
}

$Body = @{
    new_password      = $Plain
    rotated_by_system = $SourceSystem
} | ConvertTo-Json
$Plain = $null

# The name is part of the URL path: escape it, so a name with a space, slash or '?' reaches the right credential.
$Endpoint = "$Base/api/credentials/by-name/$([System.Uri]::EscapeDataString($CredentialName))/rotate-password"
$Response = Invoke-RestMethod -Uri $Endpoint -Method Put -Headers $Headers -Body $Body
$Body = $null

Write-Host "Successfully rotated encrypted password for credential '$($Response.name)' ($($Response.domain)\$($Response.username)) at $($Response.password_updated_at)."
