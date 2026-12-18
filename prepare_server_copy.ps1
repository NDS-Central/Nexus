<#
.SYNOPSIS
    Creates a clean server-update folder (dist\NexusOrchestrator_Update) ready to copy to a Windows Server
    WITHOUT overwriting the server's .venv, .env, .master.key, scheduler.db, certs, or logs.
#>
$ErrorActionPreference = "Stop"
$ProjectDir = $PSScriptRoot
$OutDir = Join-Path $ProjectDir "dist\NexusOrchestrator_Update"

if (Test-Path $OutDir) {
    Remove-Item -Recurse -Force $OutDir
}
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null

$ExcludeDirs = @(".git", "licensing_service", ".venv", "__pycache__", "dist", "logs", "temp", "certs", ".pytest_cache", "node_modules", ".claude")
$ExcludeFiles = @(".env", ".master.key", ".auth_signing.key", "license_private.key", "LICENSING_RUNBOOK.md", "LICENSING_PHASE2_DESIGN.md", ".initial_admin_password.txt", "scheduler.db", "scheduler.db-journal", "scheduler.db-wal", "scheduler.db-shm", "*.pyc", "*.log")

& robocopy $ProjectDir $OutDir /E /XD $ExcludeDirs /XF $ExcludeFiles /NFL /NDL /NJH /NJS /NC /NS | Out-Null

Write-Host "Clean update package created at: $OutDir" -ForegroundColor Green
Write-Host "Safe to copy over an existing server folder (preserves server .venv, .env, .master.key, and scheduler.db)." -ForegroundColor Cyan
