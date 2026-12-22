<#
.SYNOPSIS
    Shared functions for stopping, starting, backing up and health-checking a NexusOrchestrator install.
    Dot-source it:  . "$PSScriptRoot\scripts\NexusServerControl.ps1"

.DESCRIPTION
    Used by restart_nexus.ps1, upgrade_nexus.ps1, install_windows_server.ps1 and
    scripts\upgrade_server_security.ps1, so that all of them stop the server the same way (ask it to finish,
    then end what is left INCLUDING the job processes it started), start it the same way, and judge
    "it is back" by the same test (/health says ok, the expected version, a scheduler that is active).

    Works for both ways the server is registered: an NSSM Windows service or a boot-time scheduled task.
    Defines functions only; nothing runs when the file is dot-sourced.
#>

# Windows PowerShell 5.1 defaults to old TLS versions for web calls.
try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch {}

function Test-NexusAdministrator {
    return ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-NexusEnvValue {
    <# The value of one setting in <ProjectDir>\.env (uncommented line only), or $null. #>
    param([Parameter(Mandatory = $true)][string]$ProjectDir, [Parameter(Mandatory = $true)][string]$Name)
    $envFile = Join-Path $ProjectDir ".env"
    if (-not (Test-Path $envFile)) { return $null }
    $m = Select-String -Path $envFile -Pattern ("^\s*" + [regex]::Escape($Name) + "\s*=\s*(.*)$") | Select-Object -First 1
    if (-not $m) { return $null }
    return $m.Matches[0].Groups[1].Value.Trim().Trim('"').Trim("'")
}

function Get-NexusServerRegistration {
    <#
        How the server is registered on this machine.
        Returns an object: Kind = 'service' | 'task' | 'none', Name, Account (as registered), Both ($true when a
        service AND a task of that name exist, which makes two launchers fight over the port).
    #>
    param([string]$Name = "NexusOrchestrator")
    $svc = Get-CimInstance Win32_Service -Filter "Name='$Name'" -ErrorAction SilentlyContinue
    $task = Get-ScheduledTask -TaskName $Name -ErrorAction SilentlyContinue
    $kind = "none"; $account = $null
    if ($svc) { $kind = "service"; $account = $svc.StartName }
    elseif ($task) { $kind = "task"; $account = $task.Principal.UserId }
    return [pscustomobject]@{ Kind = $kind; Name = $Name; Account = $account; Both = [bool]($svc -and $task) }
}

function Get-NexusServerProcess {
    <#
        The server's own processes: python started from this install's .venv, or running this install's run.py,
        and the cmd.exe wrapper the scheduled task starts them through. Other Python programs are not touched.
    #>
    param([Parameter(Mandatory = $true)][string]$ProjectDir)
    $dir = $ProjectDir.TrimEnd('\')
    $likeDir = [WildcardPattern]::Escape($dir)   # [ ] * ? in a folder name are not wildcards here
    $venv = Join-Path $dir ".venv"
    return @(Get-CimInstance Win32_Process -Filter "Name like 'python%' or Name = 'cmd.exe'" -ErrorAction SilentlyContinue | Where-Object {
        if ($_.Name -like "python*") {
            ($_.ExecutablePath -and $_.ExecutablePath.StartsWith($venv, [StringComparison]::OrdinalIgnoreCase)) -or
            ($_.CommandLine -and $_.CommandLine -like "*$likeDir*run.py*")
        } else {
            $_.CommandLine -and ($_.CommandLine -like "*$likeDir*run.py*" -or $_.CommandLine -like "*$likeDir*start_nexus_task.cmd*")
        }
    })
}

function Stop-NexusServer {
    <#
        Stops the server the gentle way first.

        1. Asks it to finish: a scheduled-task install is told through the file .shutdown_request in the install
           folder (run.py watches for it, stops taking work, records the jobs that were running and exits); a
           Windows service is stopped through the service manager, which signals the process the same way.
        2. Waits up to -GraceSeconds for the process to end by itself.
        3. Ends whatever is left WITH ITS WHOLE PROCESS TREE (taskkill /F /T). Killing only python used to leave
           the job scripts it had started running with nobody watching them, while the next start recorded
           them as failed and started them again.

        Returns $true when no server process is left.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$ProjectDir,
        [string]$Name = "NexusOrchestrator",
        [int]$GraceSeconds = 45
    )
    $reg = Get-NexusServerRegistration -Name $Name
    $request = Join-Path $ProjectDir ".shutdown_request"

    if ($reg.Kind -eq "service") {
        Write-Host "Stopping Windows service '$Name' (waits for running jobs to be recorded)..." -ForegroundColor Cyan
        try { Stop-Service -Name $Name -Force -ErrorAction Stop } catch { Write-Warning "Stop-Service: $($_.Exception.Message)" }
    } else {
        if (@(Get-NexusServerProcess -ProjectDir $ProjectDir).Count -gt 0) {
            Write-Host "Asking the server to stop (waits up to $GraceSeconds s for running jobs to be recorded)..." -ForegroundColor Cyan
            try { Set-Content -Path $request -Value ("requested " + (Get-Date).ToString("o")) -Encoding ASCII } catch { Write-Warning "Could not write $request : $($_.Exception.Message)" }
        }
    }

    $deadline = (Get-Date).AddSeconds($GraceSeconds)
    while ((Get-Date) -lt $deadline -and @(Get-NexusServerProcess -ProjectDir $ProjectDir).Count -gt 0) {
        Start-Sleep -Seconds 1
    }

    if ($reg.Kind -eq "task" -or $reg.Both) {
        Stop-ScheduledTask -TaskName $Name -ErrorAction SilentlyContinue
    }

    $left = @(Get-NexusServerProcess -ProjectDir $ProjectDir)
    if ($left.Count -gt 0) {
        Write-Warning "The server did not stop by itself within $GraceSeconds seconds; ending it and the job processes it started."
        foreach ($p in $left) {
            Write-Host "  ending process tree of PID $($p.ProcessId) ($($p.Name))"
            & taskkill.exe /F /T /PID $p.ProcessId 2>&1 | Out-Null
        }
        Start-Sleep -Seconds 2
    }

    # A request the server never picked up must not be left behind: the next start would stop at once.
    Remove-Item $request -Force -ErrorAction SilentlyContinue
    return (@(Get-NexusServerProcess -ProjectDir $ProjectDir).Count -eq 0)
}

function Start-NexusServer {
    param([Parameter(Mandatory = $true)][string]$ProjectDir, [string]$Name = "NexusOrchestrator")
    Remove-Item (Join-Path $ProjectDir ".shutdown_request") -Force -ErrorAction SilentlyContinue
    $reg = Get-NexusServerRegistration -Name $Name
    if ($reg.Both) {
        Write-Warning "Both a Windows service and a scheduled task named '$Name' exist. Two launchers fight over the port; remove one (the installer does this when it registers the other)."
    }
    if ($reg.Kind -eq "service") { Start-Service -Name $Name }
    elseif ($reg.Kind -eq "task") { Start-ScheduledTask -TaskName $Name }
    else { throw "No Windows service or scheduled task named '$Name' was found. Register one with install_windows_server.ps1." }
}

function Get-NexusExpectedBuild {
    <# The version (app\version.py) and commit (app\build_info.json, when the package wrote one) of the code on disk. #>
    param([Parameter(Mandatory = $true)][string]$ProjectDir)
    $version = $null; $commit = $null
    $versionFile = Join-Path $ProjectDir "app\version.py"
    if (Test-Path $versionFile) {
        $m = Select-String -Path $versionFile -Pattern '^\s*APP_VERSION\s*=\s*["'']([^"'']+)["'']' | Select-Object -First 1
        if ($m) { $version = $m.Matches[0].Groups[1].Value }
    }
    $buildFile = Join-Path $ProjectDir "app\build_info.json"
    if (Test-Path $buildFile) {
        try { $commit = (Get-Content $buildFile -Raw | ConvertFrom-Json).commit } catch {}
    }
    return [pscustomobject]@{ Version = $version; Commit = $commit }
}

function Get-NexusHealthUrl {
    param([Parameter(Mandatory = $true)][string]$ProjectDir)
    $port = Get-NexusEnvValue -ProjectDir $ProjectDir -Name "PORT"
    if (-not $port) { $port = "8080" }
    $scheme = if (Get-NexusEnvValue -ProjectDir $ProjectDir -Name "SSL_CERTFILE") { "https" } else { "http" }
    return "${scheme}://localhost:$port/health"
}

function Invoke-NexusHealthRequest {
    <#
        One GET of /health. Returns @{ StatusCode; Body } (Body is the JSON text, also for a 503), or $null when
        nothing answered.

        HTTPS: the server's certificate is often self-signed or issued for the server's name, not "localhost".
        The check accepts exactly ONE certificate that fails normal validation: the server's own
        (certs\server.crt, compared by thumbprint). On Windows PowerShell 5.1 that rule is installed for this
        one call and removed again in a finally block, so nothing else in the session is affected. PowerShell 7
        ignores that hook, so there the check is skipped for this one loopback request (-SkipCertificateCheck).
    #>
    param([Parameter(Mandatory = $true)][string]$Url, [string]$ProjectDir = "", [int]$TimeoutSec = 5)

    $isHttps = $Url -like "https:*"
    if ($PSVersionTable.PSVersion.Major -ge 6) {
        $params = @{ Uri = $Url; UseBasicParsing = $true; TimeoutSec = $TimeoutSec; SkipHttpErrorCheck = $true; ErrorAction = "Stop" }
        if ($isHttps) { $params["SkipCertificateCheck"] = $true }
        try {
            $r = Invoke-WebRequest @params
            return @{ StatusCode = [int]$r.StatusCode; Body = [string]$r.Content }
        } catch { return $null }
    }

    $previous = [System.Net.ServicePointManager]::ServerCertificateValidationCallback
    try {
        if ($isHttps) {
            if (-not ("NexusOwnCertificateCheck" -as [type])) {
                Add-Type -TypeDefinition @"
using System;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
public static class NexusOwnCertificateCheck {
    public static string Thumbprint;
    public static bool Validate(object sender, X509Certificate certificate, X509Chain chain, SslPolicyErrors errors) {
        if (errors == SslPolicyErrors.None) return true;
        if (certificate == null || String.IsNullOrEmpty(Thumbprint)) return false;
        return String.Equals(new X509Certificate2(certificate).Thumbprint, Thumbprint, StringComparison.OrdinalIgnoreCase);
    }
    public static RemoteCertificateValidationCallback Callback {
        get { return new RemoteCertificateValidationCallback(Validate); }
    }
}
"@
            }
            $thumb = $null
            $certFile = if ($ProjectDir) { Get-NexusEnvValue -ProjectDir $ProjectDir -Name "SSL_CERTFILE" } else { $null }
            if ($certFile) {
                if (-not [System.IO.Path]::IsPathRooted($certFile)) { $certFile = Join-Path $ProjectDir $certFile }
                try { $thumb = (New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 $certFile).Thumbprint } catch {}
            }
            [NexusOwnCertificateCheck]::Thumbprint = $thumb
            [System.Net.ServicePointManager]::ServerCertificateValidationCallback = [NexusOwnCertificateCheck]::Callback
        }
        try {
            $r = Invoke-WebRequest -Uri $Url -UseBasicParsing -TimeoutSec $TimeoutSec -ErrorAction Stop
            return @{ StatusCode = [int]$r.StatusCode; Body = [string]$r.Content }
        } catch {
            $resp = $_.Exception.Response
            if (-not $resp) { return $null }
            $body = ""
            try {
                $reader = New-Object System.IO.StreamReader($resp.GetResponseStream())
                $body = $reader.ReadToEnd()
                $reader.Dispose()
            } catch {}
            return @{ StatusCode = [int]$resp.StatusCode; Body = $body }
        }
    } finally {
        [System.Net.ServicePointManager]::ServerCertificateValidationCallback = $previous
    }
}

function Wait-NexusHealthy {
    <#
        Waits until the server really is back, not merely until something answers:
          * /health says status "ok" (it answers 503 / "degraded" when the database cannot be reached, a start-up
            step failed or the scheduler loop has stopped);
          * the version (and commit, when the package recorded one) is the one on disk, so an old process that
            survived the restart is not mistaken for the new one;
          * the process started after -StartedAfter;
          * the scheduler is "active". A single server can report "standby" for up to the lease time
            (SCHEDULER_LEASE_TTL_SECONDS, 60 by default) after an unclean stop, so that is waited for.

        Returns an object: Ok, Detail (what was wrong, or a one-line summary), Health (the parsed answer).
    #>
    param(
        [Parameter(Mandatory = $true)][string]$ProjectDir,
        [int]$WaitSeconds = 150,
        [datetime]$StartedAfter = [datetime]::MinValue,
        [switch]$AllowStandby
    )
    $url = Get-NexusHealthUrl -ProjectDir $ProjectDir
    $expected = Get-NexusExpectedBuild -ProjectDir $ProjectDir
    $deadline = (Get-Date).AddSeconds($WaitSeconds)
    $detail = "nothing answered at $url"
    $health = $null
    while ((Get-Date) -lt $deadline) {
        Start-Sleep -Seconds 3
        $answer = Invoke-NexusHealthRequest -Url $url -ProjectDir $ProjectDir
        if (-not $answer) { $detail = "nothing answered at $url"; continue }
        try { $health = $answer.Body | ConvertFrom-Json } catch { $detail = "$url answered HTTP $($answer.StatusCode) with something that is not the health report"; continue }

        if ($expected.Version -and $health.version -and $health.version -ne $expected.Version) {
            return [pscustomobject]@{ Ok = $false; Health = $health; Detail = "the server answering is version $($health.version), but the code on disk is $($expected.Version): an older process is still running" }
        }
        if ($expected.Commit -and $health.commit -and $health.commit -ne "unknown" -and $health.commit -ne $expected.Commit) {
            return [pscustomobject]@{ Ok = $false; Health = $health; Detail = "the server answering was built from commit $($health.commit), but the code on disk is $($expected.Commit)" }
        }
        if ($StartedAfter -ne [datetime]::MinValue -and $health.started_at) {
            try {
                $started = ([datetime]::Parse($health.started_at, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal))
                if ($started -lt $StartedAfter.ToUniversalTime().AddSeconds(-5)) {
                    $detail = "the process answering started at $($health.started_at), before this restart: the old server is still the one listening"
                    continue
                }
            } catch {}
        }
        if ($health.status -ne "ok") {
            $problems = if ($health.problems) { ($health.problems -join "; ") } else { "status $($health.status)" }
            $detail = "the server answers but reports: $problems"
            continue
        }
        if ($health.scheduler -eq "active" -or ($AllowStandby -and $health.scheduler -eq "standby")) {
            return [pscustomobject]@{ Ok = $true; Health = $health; Detail = "status ok, version $($health.version), scheduler $($health.scheduler)" }
        }
        $detail = "the server answers but its scheduler is '$($health.scheduler)' (waiting for it to become active; another instance may hold the scheduler lease)"
    }
    return [pscustomobject]@{ Ok = $false; Health = $health; Detail = $detail }
}

function Get-NexusBackupRoot {
    <#
        Where backups go: OUTSIDE the install folder (job accounts and the service must not be able to read
        copies of the vault key and the database), readable by Administrators and SYSTEM only.
    #>
    param([string]$BackupRoot = "")
    if (-not $BackupRoot) { $BackupRoot = Join-Path $env:ProgramData "NexusOrchestratorBackups" }
    if (-not (Test-Path $BackupRoot)) { New-Item -ItemType Directory -Path $BackupRoot -Force | Out-Null }
    # Locked down every time, not only when created: a folder pre-made by a local user (BUILTIN\Users may create
    # folders under ProgramData) would otherwise keep its owner and ACEs while the key escrow is written into it.
    if ((Get-Item -LiteralPath $BackupRoot -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "$BackupRoot is a junction or symbolic link. No backup was written."
    }
    & icacls.exe $BackupRoot /setowner "*S-1-5-32-544" /T /L /C /Q | Out-Null
    if ($LASTEXITCODE -eq 0) { & icacls.exe $BackupRoot /reset /T /L /C /Q | Out-Null }
    if ($LASTEXITCODE -eq 0) { & icacls.exe $BackupRoot /inheritance:r /grant:r "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F" | Out-Null }
    if ($LASTEXITCODE -ne 0) { throw "Could not restrict $BackupRoot to Administrators and SYSTEM. No backup was written." }
    return $BackupRoot
}

function Backup-NexusInstall {
    <#
        Takes the backup an upgrade can be undone with. Run it with the server STOPPED.
          settings\   .env and the key files
          database\   the database (SQLite: a consistent copy made with SQLite's own backup routine; PostgreSQL: pg_dump)
          code\       app\, run.py and the requirements / constraints files as they were
          pip-freeze.txt   the exact package versions that were installed
        Returns the backup folder. Throws when the database could not be backed up (unless -SkipDatabase).
    #>
    param(
        [Parameter(Mandatory = $true)][string]$ProjectDir,
        [string]$Label = "backup",
        [string]$BackupRoot = "",
        [switch]$SkipDatabase,
        [switch]$SkipCode
    )
    $root = Get-NexusBackupRoot -BackupRoot $BackupRoot
    $dest = Join-Path $root ("{0}-{1}" -f (Get-Date -Format "yyyyMMdd-HHmmss"), $Label)
    New-Item -ItemType Directory -Path $dest -Force | Out-Null
    $py = Join-Path $ProjectDir ".venv\Scripts\python.exe"

    $settingsDir = Join-Path $dest "settings"
    New-Item -ItemType Directory -Path $settingsDir -Force | Out-Null
    foreach ($f in @(".env", ".master.key", ".auth_signing.key", ".audit_chain.key", "install_state.json", "MANIFEST.sha256")) {
        $p = Join-Path $ProjectDir $f
        if (Test-Path $p) { Copy-Item $p $settingsDir -Force }
    }
    # Keys kept in data\ (the state folder) and the retired / next vault keys: without them an audit chain can
    # not be verified, sessions are re-keyed, and rows under the previous master key stay unreadable.
    $stateKeys = @(Get-ChildItem -Path (Join-Path $ProjectDir "data") -Force -File -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -in @(".audit_chain.key", ".auth_signing.key") })
    if ($stateKeys.Count) {
        $dataDest = Join-Path $settingsDir "data"
        New-Item -ItemType Directory -Path $dataDest -Force | Out-Null
        $stateKeys | ForEach-Object { Copy-Item $_.FullName $dataDest -Force }
    }
    Get-ChildItem -Path $ProjectDir -Force -File -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -like ".master.key.retired.*" -or $_.Name -eq ".master.key.next" } |
        ForEach-Object { Copy-Item $_.FullName $settingsDir -Force }

    if (Test-Path $py) {
        $ErrorActionPreferenceBefore = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        try { & $py -m pip freeze 2>$null | Set-Content -Path (Join-Path $dest "pip-freeze.txt") -Encoding ASCII } finally { $ErrorActionPreference = $ErrorActionPreferenceBefore }
    }

    if (-not $SkipCode) {
        $codeDir = Join-Path $dest "code"
        New-Item -ItemType Directory -Path $codeDir -Force | Out-Null
        if (Test-Path (Join-Path $ProjectDir "app")) {
            & robocopy.exe (Join-Path $ProjectDir "app") (Join-Path $codeDir "app") /E /XD __pycache__ /XF *.pyc /NFL /NDL /NJH /NJS /NC /NS | Out-Null
            if ($LASTEXITCODE -ge 8) { throw "Copying app\ to the backup failed (robocopy exit $LASTEXITCODE)." }
        }
        foreach ($f in @("run.py", "requirements.txt", "constraints.txt")) {
            $p = Join-Path $ProjectDir $f
            if (Test-Path $p) { Copy-Item $p $codeDir -Force }
        }
    }

    if (-not $SkipDatabase) {
        $dbDir = Join-Path $dest "database"
        New-Item -ItemType Directory -Path $dbDir -Force | Out-Null
        $helper = Join-Path $ProjectDir "scripts\backup_database.py"
        if (-not (Test-Path $helper)) { $helper = Join-Path $PSScriptRoot "backup_database.py" }
        if (-not (Test-Path $py) -or -not (Test-Path $helper)) {
            throw "Cannot back up the database: $py or scripts\backup_database.py is missing. Take a database backup yourself and re-run with -SkipDatabaseBackup."
        }
        Push-Location $ProjectDir
        try {
            # Out-Host: the helper's message must not become part of this function's return value (the backup folder).
            & $py $helper --project-dir $ProjectDir --dest $dbDir | Out-Host
            $code = $LASTEXITCODE
        } finally { Pop-Location }
        if ($code -ne 0) {
            throw "The database backup failed (exit $code; see the message above). Nothing was changed. Fix it, or take a backup yourself and re-run with -SkipDatabaseBackup."
        }
    }
    Write-Host "Backup written to $dest" -ForegroundColor Green
    return $dest
}

function Read-NexusInstallState {
    <# What the installer recorded about this install (service account, job accounts, folders jobs may write to). #>
    param([Parameter(Mandatory = $true)][string]$ProjectDir)
    $p = Join-Path $ProjectDir "install_state.json"
    if (-not (Test-Path $p)) { return $null }
    try { return (Get-Content $p -Raw | ConvertFrom-Json) } catch { return $null }
}

function Write-NexusInstallState {
    param(
        [Parameter(Mandatory = $true)][string]$ProjectDir,
        [string]$ServiceAccount, [string[]]$JobAccount = @(), [string[]]$JobWritableFolder = @(), [string]$ServiceKind = ""
    )
    # No secrets in here: account NAMES and folder paths only, so the lock-down can be re-applied after an upgrade.
    $state = [ordered]@{
        service_account     = $ServiceAccount
        service_kind        = $ServiceKind
        job_accounts        = @($JobAccount | Where-Object { $_ })
        job_writable_folders = @($JobWritableFolder | Where-Object { $_ })
        recorded_at         = (Get-Date).ToString("o")
    }
    $state | ConvertTo-Json | Set-Content -Path (Join-Path $ProjectDir "install_state.json") -Encoding UTF8
}

function Invoke-NexusLockDown {
    <# Re-applies scripts\lock_down_install_folder.ps1 with the accounts recorded at install time (or given here). #>
    param(
        [Parameter(Mandatory = $true)][string]$ProjectDir,
        [string]$ServiceAccount = "", [string[]]$JobAccount = @(), [string[]]$JobWritableFolder = @(),
        [switch]$AllowSystem
    )
    $state = Read-NexusInstallState -ProjectDir $ProjectDir
    if (-not $ServiceAccount -and $state) { $ServiceAccount = $state.service_account }
    if (-not $JobAccount.Count -and $state -and $state.job_accounts) { $JobAccount = @($state.job_accounts) }
    if (-not $JobWritableFolder.Count -and $state -and $state.job_writable_folders) { $JobWritableFolder = @($state.job_writable_folders) }
    if (-not $ServiceAccount) {
        $reg = Get-NexusServerRegistration
        $ServiceAccount = $reg.Account
    }
    if (-not $ServiceAccount) {
        Write-Warning "The service account is not known, so the install folder was NOT locked down. Run: .\scripts\lock_down_install_folder.ps1 -ServiceAccount '<account>' -JobAccount '<job account>'"
        return $false
    }
    if ($ServiceAccount -eq "LocalSystem" -or $ServiceAccount -eq "SYSTEM") { $ServiceAccount = "NT AUTHORITY\SYSTEM" }
    $lockArgs = @{ ServiceAccount = $ServiceAccount; InstallDir = $ProjectDir }
    if ($JobAccount.Count) { $lockArgs["JobAccount"] = $JobAccount }
    if ($JobWritableFolder.Count) { $lockArgs["JobWritableFolder"] = $JobWritableFolder }
    if ($AllowSystem) { $lockArgs["AllowSystem"] = $true }
    & (Join-Path $ProjectDir "scripts\lock_down_install_folder.ps1") @lockArgs
    return $true
}

function Set-NexusLegacyControlValues {
    <#
        Upgrade safety for .env. This release turns three job controls ON by default when APP_ENV=production
        (second-person approval of job changes, local jobs refused unless they run as a separate account, jobs
        get a short list of environment variables). An upgrade must not change how a running server behaves
        without anyone deciding it: jobs with no Run-As account would simply stop running. So any of the three
        that .env does not mention is written out with the value the server was really running with until now
        (off), under a comment that says so. Turning them on is then a deliberate edit of that file.

        Returns the names that were added (empty when .env already states all three).
    #>
    param([Parameter(Mandatory = $true)][string]$ProjectDir)
    $envFile = Join-Path $ProjectDir ".env"
    if (-not (Test-Path $envFile)) { return @() }
    $text = Get-Content $envFile -Raw
    $legacy = [ordered]@{ "JOB_CHANGE_APPROVAL_REQUIRED" = "false"; "JOB_RUN_AS_REQUIRED" = "false"; "JOB_ENV_MODE" = "inherit" }
    $missing = @()
    foreach ($name in $legacy.Keys) {
        if (-not [regex]::IsMatch($text, "(?m)^[ \t]*" + [regex]::Escape($name) + "[ \t]*=")) { $missing += $name }
    }
    # Windows / Active Directory sign-in used to be ON unless switched off; it is now OFF unless switched on.
    # A server whose .env never mentioned it may have people signing in that way, so it is kept on, visibly.
    if (-not [regex]::IsMatch($text, "(?m)^[ \t]*AD_AUTH_ENABLED[ \t]*=")) {
        $adBlock = "`r`n# --- Added on $(Get-Date -Format 'yyyy-MM-dd') during an upgrade ---`r`n" +
                   "# Windows / Active Directory sign-in is now OFF unless switched on. It was not set in this file, so it was`r`n" +
                   "# ON; it is kept ON here so nobody who signs in with a domain account is locked out by the upgrade.`r`n" +
                   "# If nobody signs in that way, set it to false. If they do, also set AD_ALLOWED_DOMAINS to your domain(s).`r`n" +
                   "AD_AUTH_ENABLED=true`r`n"
        $text = $text.TrimEnd() + "`r`n" + $adBlock
        Set-Content -Path $envFile -Value $text -Encoding UTF8
        Write-Warning ("Upgrade: AD_AUTH_ENABLED was not set in .env. AD sign-in is now off by default; it was written as true to " +
                       "keep existing domain sign-ins working. Set it to false if unused, or set AD_ALLOWED_DOMAINS.")
        $missing += "AD_AUTH_ENABLED"
    }
    $controls = @($missing | Where-Object { $legacy.Contains($_) })
    if (-not $controls.Count) { return $missing }
    $block = "`r`n# --- Added on $(Get-Date -Format 'yyyy-MM-dd') during an upgrade ---`r`n" +
             "# This release switches these controls ON by default in production. They were not set in this file, so the`r`n" +
             "# server was running with them OFF. They are kept OFF here so the upgrade does not change behaviour (jobs`r`n" +
             "# without a Run-As account would stop running). TURN THEM ON: see 'Job isolation' (section 4a) and`r`n" +
             "# 'Second-person approval' in WINDOWS_SERVER_INSTALLATION_GUIDE.md. Secure values: true / true / allowlist.`r`n"
    foreach ($name in $controls) { $block += "$name=$($legacy[$name])`r`n" }
    $text = $text.TrimEnd() + "`r`n" + $block
    Set-Content -Path $envFile -Value $text -Encoding UTF8
    Write-Warning ("Upgrade: " + ($controls -join ", ") + " were not set in .env. They are now ON by default in production; " +
                   "to keep this server behaving as before they were written to .env with their old values (OFF). " +
                   "Review them and turn them on (installation guide, section 4a). The console shows them as open findings until you do.")
    if (-not [regex]::IsMatch($text, "(?m)^[ \t]*AUTH_REQUIRED[ \t]*=")) {
        Write-Warning "AUTH_REQUIRED is not set in .env. Sign-in is now REQUIRED unless AUTH_REQUIRED=false is written explicitly; tooling that called the API without a key must be given an API key."
    }
    return $missing
}
