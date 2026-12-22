<#
.SYNOPSIS
    Restricts the NexusOrchestrator install folder so only Administrators, SYSTEM and the service account can
    read it, makes the program and its configuration READ-ONLY for the service account, and gives the job
    account(s) only what a job needs.

.DESCRIPTION
    By default a folder such as C:\NexusOrchestrator inherits the permissions of C:\, which let every user of
    the server read .env, the vault master key, the session signing key and the database. A job script running
    under any account could do the same. This script:

      1. Makes Administrators the owner and stops the folder inheriting permissions from its parent.
      2. Leaves exactly three entries on the folder: Administrators and SYSTEM (Full control) and the service
         account (Read & Execute). Every other grant, on the folder or on anything inside it (Users,
         Authenticated Users, Everyone, Domain Users, a named person...), is removed.
      3. Gives the service account Modify only where the server really writes: logs\ (including logs\audit),
         temp\, temp_incoming\, temp_archive\, data\ and the SQLite database files. Everything else is
         read-only for it: app\, .venv\, run.py, .env, the *.ps1 / *.cmd scripts, requirements and constraints
         files and scripts\. A job that runs as the service therefore cannot change the program, switch a
         control off in .env, plant a module next to run.py, or edit a script an administrator later runs.
      4. Restricts certs\ (the HTTPS private key) to Administrators, SYSTEM and read access for the service, and
         backups\ to Administrators and SYSTEM.
      5. Gives each job account Read & Execute on scripts\ and .venv\ only (the script files and the Python
         interpreter). Job accounts get nothing on the folder itself, on temp\ or on logs\, so they cannot read
         .env, the key files, the database, the audit copy or another job's inline script. The server gives
         each run its own temp folder that only that run's account can read.

    Nothing is deleted. The installer and upgrade_nexus.ps1 run this for you; run it again after any change
    that replaces files. To undo:
        icacls <InstallDir> /reset /T /C

    If the SQLite database sits directly in the install folder (scheduler.db, the old default), SQLite must be
    able to create its side files there, so the service keeps the right to create files in that one folder and
    the script says so. Move the database to data\ to close that (see the installation guide, section 4a).

.PARAMETER ServiceAccount
    The account the NexusOrchestrator service or scheduled task runs as, e.g. CORP\svc_nexus_orch or a group
    managed service account CORP\gmsa-nexus$. SYSTEM is refused unless -AllowSystem is given.

.PARAMETER JobAccount
    One or more low-privilege accounts that jobs run as (the account in JOB_DEFAULT_RUN_AS_CREDENTIAL and any
    other Run-As accounts). Optional.

.PARAMETER JobWritableFolder
    Folders job accounts may write to, e.g. a data or output folder. Must not be the install folder, app\,
    .venv\ or scripts\.

.PARAMETER AllowSystem
    Proceed although the service runs as SYSTEM. SYSTEM cannot be made read-only, so steps 3 and 4 protect
    nothing against a job that runs as the service; use a dedicated account instead.

.PARAMETER AllowNotElevated
    For the automated test on a throwaway folder only: run without an elevated session (the ownership step is
    skipped, since only an elevated session can make Administrators the owner). Never use it on a real install.

.EXAMPLE
    .\scripts\lock_down_install_folder.ps1 -ServiceAccount "CORP\svc_nexus_orch" -JobAccount "CORP\svc_nexus_jobs"

.EXAMPLE
    .\scripts\lock_down_install_folder.ps1 -ServiceAccount "CORP\svc_nexus_orch" -WhatIf
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true)]
    [string]$ServiceAccount,

    [string[]]$JobAccount = @(),

    [string[]]$JobWritableFolder = @(),

    [string]$InstallDir = (Split-Path -Parent $PSScriptRoot),

    [switch]$AllowSystem,

    [switch]$AllowNotElevated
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

function Test-IsInside([string]$Path, [string]$Parent) {
    $p = $Path.TrimEnd('\') + '\'
    $q = $Parent.TrimEnd('\') + '\'
    return $p.StartsWith($q, [StringComparison]::OrdinalIgnoreCase)
}

$InstallDir = (Resolve-Path $InstallDir).Path.TrimEnd('\')
if (-not (Test-Path (Join-Path $InstallDir "run.py")) -or -not (Test-Path (Join-Path $InstallDir "app"))) {
    throw "'$InstallDir' does not look like a NexusOrchestrator install folder (run.py and app\ not found). Nothing was changed."
}

# Resolve every account and check every folder before changing anything, so a typo cannot leave the folder half done.
$AdminSid = "S-1-5-32-544"
$SystemSid = "S-1-5-18"
$ServiceSid = Resolve-Sid $ServiceAccount
$JobSids = @($JobAccount | Where-Object { $_ } | ForEach-Object { Resolve-Sid $_ })
$ServiceIsSystem = ($ServiceSid -eq $SystemSid)
if ($JobSids -contains $ServiceSid) {
    throw "The job account must be different from the service account ($ServiceAccount). Nothing was changed."
}
if ($JobSids -contains $AdminSid -or $JobSids -contains $SystemSid) {
    throw "A job account must not be Administrators or SYSTEM. Nothing was changed."
}
if ($ServiceIsSystem -and -not $AllowSystem) {
    throw ("The service account is SYSTEM. SYSTEM cannot be made read-only, so a job that runs as the service would " +
           "still own this folder and the whole server. Run the service under a dedicated account (see " +
           "setup_windows_startup.ps1 -ServiceAccount, or the installer's -ServiceAccount), or pass -AllowSystem to " +
           "lock the folder against OTHER accounts only. Nothing was changed.")
}

$ProtectedFromJobs = @($InstallDir, (Join-Path $InstallDir "app"), (Join-Path $InstallDir ".venv"), (Join-Path $InstallDir "scripts"),
                       (Join-Path $InstallDir "logs"), (Join-Path $InstallDir "certs"), (Join-Path $InstallDir "backups"))
$WritableForJobs = @()
foreach ($Folder in $JobWritableFolder) {
    if (-not $Folder) { continue }
    if (-not (Test-Path $Folder)) { throw "Job-writable folder not found: $Folder. Nothing was changed." }
    $Full = (Resolve-Path $Folder).Path.TrimEnd('\')
    foreach ($Protected in $ProtectedFromJobs) {
        if ($Full -ieq $Protected -or (($Protected -ne $InstallDir) -and (Test-IsInside $Full $Protected))) {
            throw "Jobs must not be given write access to '$Full' (the install folder, app\, .venv\, scripts\, logs\, certs\ or backups\). Nothing was changed."
        }
    }
    $WritableForJobs += $Full
}

# Changing ownership and permissions needs an elevated session. Half-applied permissions can lock the
# service (or you) out of the folder, so this stops instead of trying.
$Elevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $Elevated -and -not $WhatIfPreference) {
    if (-not $AllowNotElevated) {
        throw "This session is not elevated. Run PowerShell as Administrator. Nothing was changed."
    }
    Write-Warning "Not elevated (-AllowNotElevated): ownership is left as it is. For a throwaway test folder only."
}

Write-Host "Locking down $InstallDir" -ForegroundColor Cyan
Write-Host "  service account : $ServiceAccount"
Write-Host "  job account(s)  : $(if ($JobAccount.Count) { $JobAccount -join ', ' } else { '(none given)' })"

# 1. Administrators own everything, so the service account cannot re-grant itself what step 3 takes away.
if ($Elevated -or $WhatIfPreference) {
    Invoke-Icacls @($InstallDir, "/setowner", "*$AdminSid", "/T", "/L", "/C", "/Q") "make Administrators the owner of the install folder and everything in it"
}

# 2. The folder itself: no inherited permissions; Administrators and SYSTEM full control, the service account
#    read and run. /grant:r replaces whatever these three had before.
$RootGrants = @("*${AdminSid}:(OI)(CI)F", "*${SystemSid}:(OI)(CI)F")
if (-not $ServiceIsSystem) { $RootGrants += "*${ServiceSid}:(OI)(CI)RX" }
Invoke-Icacls (@($InstallDir, "/inheritance:r", "/grant:r") + $RootGrants) "limit the install folder to Administrators, SYSTEM and (read-only) the service account"

#    Entries for anyone else on the folder itself are removed one by one (icacls cannot say "everyone but").
if ($PSCmdlet.ShouldProcess($InstallDir, "remove every other account's access to the folder itself")) {
    $Keep = @($AdminSid, $SystemSid, $ServiceSid)
    $Acl = Get-Acl -Path $InstallDir
    $Removed = @()
    foreach ($Rule in @($Acl.Access)) {
        $RuleSid = $null
        try { $RuleSid = $Rule.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { $RuleSid = $Rule.IdentityReference.Value }
        if ($Keep -notcontains $RuleSid) {
            [void]$Acl.RemoveAccessRuleAll($Rule)
            $Removed += $Rule.IdentityReference.Value
        }
    }
    if ($Removed.Count) {
        Set-Acl -Path $InstallDir -AclObject $Acl
        Write-Host "  done: removed access for $((@($Removed | Select-Object -Unique)) -join ', ')"
    }
}

#    Everything inside: drop every explicit grant (to anyone) so it carries exactly the folder's three entries.
if (@(Get-ChildItem -LiteralPath $InstallDir -Force).Count -gt 0) {
    Invoke-Icacls @((Join-Path $InstallDir "*"), "/reset", "/T", "/L", "/C", "/Q") "remove every other grant from the files and folders inside (Users, Everyone, Domain Users, named accounts...)"
}

# 3. Where the server writes. Nothing else is writable for the service account.
if (-not $ServiceIsSystem) {
    foreach ($Item in @("logs", "logs\audit", "temp", "temp_incoming", "temp_archive", "data")) {
        $Path = Join-Path $InstallDir $Item
        if (-not (Test-Path $Path)) {
            if ($PSCmdlet.ShouldProcess($Path, "create folder")) { New-Item -ItemType Directory -Path $Path -Force | Out-Null }
            else { continue }
        }
        Invoke-Icacls @($Path, "/grant:r", "*${ServiceSid}:(OI)(CI)M") "let the service account write to $Item"
    }

    # SQLite database in the install folder itself (the old default location).
    $RootDbFiles = @(Get-ChildItem -LiteralPath $InstallDir -Force -File | Where-Object { $_.Name -match '\.(db|sqlite|sqlite3)(-wal|-shm|-journal)?$' })
    if ($RootDbFiles.Count) {
        foreach ($File in $RootDbFiles) {
            Invoke-Icacls @($File.FullName, "/grant:r", "*${ServiceSid}:M") "let the service account write to $($File.Name)"
        }
        # SQLite creates and deletes <name>-wal / -shm / -journal next to the database, so the service must be
        # able to create files in this one folder (this folder only, not inherited).
        Invoke-Icacls @($InstallDir, "/grant", "*${ServiceSid}:(WD)") "let the service account create SQLite's side files in the install folder"
        Write-Warning ("The SQLite database is in the install folder itself, so the service account can still CREATE files " +
                       "there (it cannot change existing ones). A job that runs as the service could plant a file next to " +
                       "run.py. To close this: stop the server, move scheduler.db* to data\, set " +
                       "DATABASE_URL=sqlite:///data/scheduler.db in .env, and run this script again. Or use PostgreSQL.")
    }

    # Key and first-password files the server may have created itself: it must keep read access (inherited),
    # and needs no write access once they exist.
}

# 4. The HTTPS private key and any backups left inside the folder by older releases.
$CertDir = Join-Path $InstallDir "certs"
if (Test-Path $CertDir) {
    $CertGrants = @("*${AdminSid}:(OI)(CI)F", "*${SystemSid}:(OI)(CI)F")
    if (-not $ServiceIsSystem) { $CertGrants += "*${ServiceSid}:(OI)(CI)RX" }
    Invoke-Icacls (@($CertDir, "/inheritance:r", "/grant:r") + $CertGrants) "limit certs\ (the HTTPS private key) to Administrators, SYSTEM and read access for the service account"
}
$BackupDir = Join-Path $InstallDir "backups"
if (Test-Path $BackupDir) {
    Invoke-Icacls @($BackupDir, "/inheritance:r", "/grant:r", "*${AdminSid}:(OI)(CI)F", "*${SystemSid}:(OI)(CI)F") "limit backups\ to Administrators and SYSTEM (new backups are written outside the install folder)"
}
foreach ($Leftover in @(".rotated_passwords.txt")) {
    $Path = Join-Path $InstallDir $Leftover
    if (Test-Path $Path) {
        Invoke-Icacls @($Path, "/inheritance:r", "/grant:r", "*${AdminSid}:F", "*${SystemSid}:F") "limit $Leftover to Administrators and SYSTEM"
        Write-Warning "$Leftover still holds passwords in clear text. Store them, then delete the file."
    }
}

# 5. Job accounts: only what a job needs. Nothing on the folder itself, on temp\ or on logs\.
foreach ($Sid in $JobSids) {
    foreach ($Item in @("scripts", ".venv")) {
        $Path = Join-Path $InstallDir $Item
        if (-not (Test-Path $Path)) { continue }
        Invoke-Icacls @($Path, "/grant:r", "*${Sid}:(OI)(CI)RX") "let the job account read and run $Item"
    }
    foreach ($Folder in $WritableForJobs) {
        Invoke-Icacls @($Folder, "/grant:r", "*${Sid}:(OI)(CI)M") "let the job account write to $Folder"
    }
}

Write-Host ""
if (-not $WhatIfPreference) {
    Write-Host "Permissions on the install folder now:" -ForegroundColor Cyan
    & icacls $InstallDir
    Write-Host ""
}
if ($ServiceIsSystem) {
    Write-Warning "The service runs as SYSTEM: the program is NOT read-only for it. Move the service to a dedicated account."
}
Write-Host "Next: restart NexusOrchestrator and open Vault & Access Control > Job isolation to confirm." -ForegroundColor Green
Write-Host "To undo: icacls `"$InstallDir`" /reset /T /C" -ForegroundColor DarkGray
