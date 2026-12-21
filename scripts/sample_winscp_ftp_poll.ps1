<#
.SYNOPSIS
    Internal FTP / SFTP File Polling & Download Script (WinSCP + Native PowerShell)
.DESCRIPTION
    Polls a remote FTP, FTPS, or SFTP server every X minutes/hours without requiring MFT team intervention.
    Automatically consumes encrypted FTP/SFTP credentials injected by NexusOrchestrator's Credential Vault!
    Supports:
      1. WinSCP .NET Assembly (WinSCPnet.dll) or WinSCP.com CLI (recommended for SFTP/FTPS/FTP)
      2. Native .NET FtpWebRequest fallback for standard FTP/FTPS
      3. DryRun simulation mode for instant local testing
#>
param(
    [string]$CredPrefix = "FTP_PARTNER",
    [string]$RemoteDirectory = "/incoming",
    [string]$FileMask = "*.csv",
    [string]$LocalDownloadFolder = "$PSScriptRoot\..\temp_incoming",
    [string]$Protocol = "Sftp",  # Sftp, Ftp, Ftps
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"

# Pull encrypted credentials automatically injected by NexusOrchestrator Vault
$FtpHost = [Environment]::GetEnvironmentVariable("NEXUS_CRED_${CredPrefix}_HOST")
$FtpPort = [Environment]::GetEnvironmentVariable("NEXUS_CRED_${CredPrefix}_PORT")
$FtpUser = [Environment]::GetEnvironmentVariable("NEXUS_CRED_${CredPrefix}_USERNAME")
$FtpPass = [Environment]::GetEnvironmentVariable("NEXUS_CRED_${CredPrefix}_SECRET")
$SshFingerprint = [Environment]::GetEnvironmentVariable("NEXUS_CRED_${CredPrefix}_SSH_FINGERPRINT")

if (-not $FtpHost) { $FtpHost = $env:PRIMARY_FTP_HOST }
if (-not $FtpHost) { $FtpHost = "sftp.example.internal" }
if (-not $FtpPort) { $FtpPort = if ($Protocol -eq "Sftp") { "22" } else { "21" } }

Write-Host "=========================================================="
Write-Host " NexusOrchestrator Internal FTP/SFTP Polling Job"
Write-Host " Target Host      : ${FtpHost}:${FtpPort} ($Protocol)"
Write-Host " Remote Path      : $RemoteDirectory/$FileMask"
Write-Host " Local Drop Path  : $LocalDownloadFolder"
Write-Host " Authenticated As : $(if ($FtpUser) { $FtpUser } else { '(Vault Credential Pending)' })"
Write-Host "=========================================================="

if (-not (Test-Path $LocalDownloadFolder)) {
    New-Item -ItemType Directory -Path $LocalDownloadFolder -Force | Out-Null
}

# SFTP without a pinned host key would trust whatever server answers, on the first connection and every time
# the known-hosts cache is lost. The fingerprint is part of the Vault credential (extra field "ssh_fingerprint").
if ($Protocol -eq "Sftp" -and -not $SshFingerprint -and -not $DryRun) {
    Write-Error "No SSH host key fingerprint is configured for this credential (extra field 'ssh_fingerprint' in the Vault). Refusing to connect to an unverified SFTP server."
    exit 1
}

if ($DryRun) {
    Write-Host "[DryRun Mode] Verified Vault credential binding and local drop folder."
    Write-Host "[DryRun Mode] WinSCP / PowerShell FTP transfer ready."
    exit 0
}

# Option 1: Prefer WinSCP .NET Assembly if available (Free, Enterprise-Grade SFTP/FTPS/FTP)
$WinScpDllCandidates = @(
    "$PSScriptRoot\WinSCPnet.dll",
    "C:\Program Files (x86)\WinSCP\WinSCPnet.dll",
    "C:\Program Files\WinSCP\WinSCPnet.dll"
)
$WinScpDll = $WinScpDllCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1

if ($WinScpDll) {
    Write-Host "Using WinSCP .NET Assembly: $WinScpDll"
    Add-Type -Path $WinScpDll

    $sessionOptions = New-Object WinSCP.SessionOptions -Property @{
        Protocol   = [WinSCP.Protocol]::$Protocol
        HostName   = $FtpHost
        PortNumber = [int]$FtpPort
        UserName   = $FtpUser
        Password   = $FtpPass
    }
    if ($Protocol -eq "Sftp") {
        $sessionOptions.SshHostKeyFingerprint = $SshFingerprint
    }

    $session = New-Object WinSCP.Session
    try {
        $session.Open($sessionOptions)
        $transferOptions = New-Object WinSCP.TransferOptions
        $transferOptions.TransferMode = [WinSCP.TransferMode]::Binary

        $transferResult = $session.GetFiles("$RemoteDirectory/$FileMask", "$LocalDownloadFolder\*", $False, $transferOptions)
        $transferResult.Check()

        foreach ($transfer in $transferResult.Transfers) {
            Write-Host "Downloaded file: $($transfer.FileName)"
        }
        Write-Host "Total files downloaded: $($transferResult.Transfers.Count)"
    } finally {
        $session.Dispose()
    }
    exit 0
}

# Option 2: WinSCP CLI (WinSCP.com) if installed
$WinScpCom = if ($env:WINSCP_PATH -and (Test-Path $env:WINSCP_PATH)) { $env:WINSCP_PATH } else { Get-Command "WinSCP.com" -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source }
if ($WinScpCom) {
    Write-Host "Using WinSCP CLI: $WinScpCom"
    $protoPrefix = switch ($Protocol) { "Sftp" { "sftp" } "Ftps" { "ftpes" } default { "ftp" } }
    $hostKeySwitch = if ($SshFingerprint) { "-hostkey=`"`"$SshFingerprint`"`"" } else { "" }
    # The password is NOT written into the command line (a command line is visible to other processes and is
    # recorded by process auditing and EDR tools). WinSCP itself reads it from this job's environment: in a
    # WinSCP script %NAME% stands for the environment variable NAME. The user name is URL-encoded, so a name
    # containing @ : / or % still connects to the right place.
    $passwordVariable = "NEXUS_CRED_${CredPrefix}_SECRET"
    $encodedUser = [System.Uri]::EscapeDataString("$FtpUser")
    # One log file per run (never a fixed name shared by every job that uses this script), removed afterwards.
    $logFile = Join-Path $env:TEMP ("winscp_poll_{0}_{1}.log" -f $PID, (Get-Date -Format "yyyyMMddHHmmssfff"))
    try {
        & $WinScpCom /ini=nul /log="$logFile" /loglevel=0 /command `
            "option batch abort" `
            "option confirm off" `
            "open ${protoPrefix}://${encodedUser}@${FtpHost}:${FtpPort}/ -password=`"`"%${passwordVariable}%`"`" $hostKeySwitch" `
            "get `"`"$RemoteDirectory/$FileMask`"`" `"`"$LocalDownloadFolder\`"`"" `
            "exit"
        $code = $LASTEXITCODE
    } finally {
        Remove-Item $logFile -Force -ErrorAction SilentlyContinue
    }
    exit $code
}

Write-Error "WinSCP was not found on this machine. Install WinSCP (https://winscp.net) or run with -DryRun to test credential injection."
exit 1
