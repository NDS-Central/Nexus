<#
.SYNOPSIS
    Restricts the NexusOrchestrator install folder so only Administrators, SYSTEM and the service account can
    read it, and gives the job account(s) only what a job needs.

.DESCRIPTION
    By default a folder such as C:\NexusOrchestrator inherits the permissions of C:\, which let every user of
    the server read .env, the vault master key, the session signing key and the database. A job script running
    under any account could do the same. This script:

      1. Stops the install folder inheriting permissions from its parent.
      2. Grants Full control to Administrators and SYSTEM, and Modify to the service account, and removes any
         access granted directly to Users, Authenticated Users, Everyone or Interactive.
      3. Makes the program itself (app\, .venv\, run.py) read-only for the service account, so a job that runs
         as the service cannot change the application.
      4. Gives each job account Read & Execute on scripts\, temp\ and .venv\ only (the script, inline scripts
         written to temp, and the Python interpreter). Job accounts get no access to the folder itself, so they
         cannot read .env, the key files or the database.

    Nothing is deleted. Run it again after an upgrade that replaces files. To undo:
        icacls <InstallDir> /reset /T /C

.PARAMETER ServiceAccount
    The account the NexusOrchestrator service or scheduled task runs as, e.g. CORP\svc_nexus_orch or
    "NT AUTHORITY\SYSTEM".

.PARAMETER JobAccount
    One or more low-privilege accounts that jobs run as (the account in JOB_DEFAULT_RUN_AS_CREDENTIAL and any
    other Run-As accounts). Optional.

.PARAMETER JobWritableFolder
    Folders (inside or outside the install folder) job accounts may write to, e.g. a data or output folder.

.EXAMPLE
    .\scripts\lock_down_install_folder.ps1 -ServiceAccount "CORP\svc_nexus_orch" -JobAccount "CORP\svc_nexus_jobs"

.EXAMPLE
    .\scripts\lock_down_install_folder.ps1 -ServiceAccount "NT AUTHORITY\SYSTEM" -WhatIf
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true)]
    [string]$ServiceAccount,

    [string[]]$JobAccount = @(),

    [string[]]$JobWritableFolder = @(),

    [string]$InstallDir = (Split-Path -Parent $PSScriptRoot)
)

$ErrorActionPreference = "Stop"

function Resolve-Sid([string]$Account) {
    try {
        return (New-Object System.Security.Principal.NTAccount($Account)).Translate([System.Security.Principal.SecurityIdentifier]).Value
    } catch {
        throw "Account '$Account' was not found. Nothing was changed."
    }
}

function Invoke-Icacls([string[]]$Arguments, [string]$What) {
    if ($PSCmdlet.ShouldProcess($Arguments[0], $What)) {
        & icacls @Arguments | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "icacls failed ($LASTEXITCODE) while trying to: $What" }
        Write-Host "  done: $What"
    } else {
        Write-Host "  would: $What   [icacls $($Arguments -join ' ')]"
    }
}

$InstallDir = (Resolve-Path $InstallDir).Path
if (-not (Test-Path (Join-Path $InstallDir "run.py")) -or -not (Test-Path (Join-Path $InstallDir "app"))) {
    throw "'$InstallDir' does not look like a NexusOrchestrator install folder (run.py and app\ not found). Nothing was changed."
}

# Resolve every account before changing anything, so a typo cannot leave the folder half done.
$AdminSid = "S-1-5-32-544"
$SystemSid = "S-1-5-18"
$ServiceSid = Resolve-Sid $ServiceAccount
$JobSids = @($JobAccount | Where-Object { $_ } | ForEach-Object { Resolve-Sid $_ })
$ServiceIsSystem = ($ServiceSid -eq $SystemSid)
if ($JobSids -contains $ServiceSid) {
    throw "The job account must be different from the service account ($ServiceAccount). Nothing was changed."
}

$Elevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $Elevated) {
    Write-Warning "This session is not elevated. Run PowerShell as Administrator, or you may lock yourself out of the folder."
}

Write-Host "Locking down $InstallDir" -ForegroundColor Cyan
Write-Host "  service account : $ServiceAccount"
Write-Host "  job account(s)  : $(if ($JobAccount.Count) { $JobAccount -join ', ' } else { '(none given)' })"

# 1 + 2. The folder itself: no inherited permissions; Administrators, SYSTEM, service account.
$RootGrants = @("*${AdminSid}:(OI)(CI)F", "*${SystemSid}:(OI)(CI)F")
if (-not $ServiceIsSystem) { $RootGrants += "*${ServiceSid}:(OI)(CI)M" }
Invoke-Icacls (@($InstallDir, "/inheritance:r", "/grant:r") + $RootGrants) "limit the install folder to Administrators, SYSTEM and the service account"

# Wide groups may also have been granted access directly (not through inheritance), on the folder or on files
# inside it. Remove those grants everywhere: Users, Authenticated Users, Everyone, Interactive.
Invoke-Icacls @($InstallDir, "/remove:g", "*S-1-5-32-545", "*S-1-5-11", "*S-1-1-0", "*S-1-5-4", "/T", "/C", "/Q") "remove access granted directly to Users, Authenticated Users, Everyone and Interactive"

# 3. The program is read-only for the service account.
if (-not $ServiceIsSystem) {
    foreach ($Item in @("app", ".venv", "run.py")) {
        $Path = Join-Path $InstallDir $Item
        if (-not (Test-Path $Path)) { continue }
        $IsDir = (Get-Item $Path -Force).PSIsContainer
        $Flags = if ($IsDir) { "(OI)(CI)" } else { "" }
        Invoke-Icacls @($Path, "/inheritance:r", "/grant:r", "*${AdminSid}:${Flags}F", "*${SystemSid}:${Flags}F", "*${ServiceSid}:${Flags}RX") "make $Item read-only for the service account"
    }
}

# 4. Job accounts: only what a job needs.
foreach ($Sid in $JobSids) {
    foreach ($Item in @("scripts", "temp", ".venv")) {
        $Path = Join-Path $InstallDir $Item
        if (-not (Test-Path $Path)) { continue }
        Invoke-Icacls @($Path, "/grant:r", "*${Sid}:(OI)(CI)RX") "let the job account read and run $Item"
    }
    foreach ($Folder in $JobWritableFolder) {
        if (-not (Test-Path $Folder)) { Write-Warning "Folder not found, skipped: $Folder"; continue }
        Invoke-Icacls @((Resolve-Path $Folder).Path, "/grant:r", "*${Sid}:(OI)(CI)M") "let the job account write to $Folder"
    }
}

Write-Host ""
Write-Host "Permissions on the install folder now:" -ForegroundColor Cyan
& icacls $InstallDir
Write-Host ""
Write-Host "Next: restart NexusOrchestrator and open Vault & Access Control > Job isolation to confirm." -ForegroundColor Green
Write-Host "To undo: icacls `"$InstallDir`" /reset /T /C" -ForegroundColor DarkGray
