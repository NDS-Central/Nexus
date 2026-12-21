<#
.SYNOPSIS
    Builds the release package that is copied to a Windows Server: dist\NexusOrchestrator_<version>_<commit>\
    (and a .zip of it), made from a COMMIT, with a manifest of every file's SHA-256.

.DESCRIPTION
    The package is what `git archive` gives for the commit, not a copy of the working folder, so it cannot
    contain uncommitted edits, untracked files, review notes or local secrets, and everybody can tell which
    commit a server runs:

      app\build_info.json   {"version", "commit", "built_at"}: the server reports it in /health
      MANIFEST.sha256       one "<sha256>  <relative path>" line per file; upgrade_nexus.ps1 verifies it before
                            applying the package and uses it to remove files a release no longer contains

    Left out on purpose: tests and the test runner, gcp\, licensing_service\ and the licence tooling and
    runbooks, the UI build tooling, editor / CI folders and review documents. The package never contains
    .env, key files, the database, certs, logs or .venv (they are not in git).

    Apply it on the server with the script inside the package:
        <package>\upgrade_nexus.ps1 -InstallDir C:\NexusOrchestrator        (existing server)
        copy the package to C:\NexusOrchestrator and run install_windows_server.ps1   (new server)

.PARAMETER Ref
    The commit, tag or branch to package. Default HEAD. Use a release tag for production.
.PARAMETER AllowDirty
    Package although the working tree has uncommitted changes (they are NOT included; the package is still the
    commit). Without it the script stops, so nobody ships a build believing it contains edits that it does not.
.PARAMETER NoZip
    Do not also write the .zip file.
.PARAMETER OutputRoot
    Folder the package is written to. Default: dist\ in this folder.
#>
param(
    [string]$Ref = "HEAD",
    [switch]$AllowDirty,
    [switch]$NoZip,
    [string]$OutputRoot = ""
)

$ErrorActionPreference = "Stop"
$ProjectDir = $PSScriptRoot
Set-Location $ProjectDir

function Get-Sha256([string]$Path) {
    # A real-time virus scanner can hold a just-extracted script for a moment; try a few times before giving up.
    for ($attempt = 1; ; $attempt++) {
        try {
            $stream = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
            try {
                $sha = [System.Security.Cryptography.SHA256]::Create()
                try { return ([System.BitConverter]::ToString($sha.ComputeHash($stream))).Replace("-", "").ToLower() } finally { $sha.Dispose() }
            } finally { $stream.Dispose() }
        } catch {
            if ($attempt -ge 8) { throw "Cannot read $Path to compute its checksum: $($_.Exception.Message)" }
            Start-Sleep -Milliseconds 750
        }
    }
}

function Invoke-Git {
    # git writes progress to stderr; only the exit code decides.
    $ErrorActionPreference = "Continue"
    $out = & git @args 2>$null
    if ($LASTEXITCODE -ne 0) { throw "git $($args -join ' ') failed (exit $LASTEXITCODE)." }
    return $out
}

if (-not (Get-Command git -ErrorAction SilentlyContinue)) { throw "git is required: the package is built from a commit." }
$Commit = ("$(Invoke-Git rev-parse --verify "$Ref^{commit}")").Trim()
$Short = $Commit.Substring(0, 12)
$Dirty = Invoke-Git status --porcelain
if ($Dirty) {
    if (-not $AllowDirty) {
        throw ("The working tree has uncommitted changes. They would NOT be in the package (it is built from commit $Short). " +
               "Commit them and have them reviewed, or pass -AllowDirty to package the commit as it is.")
    }
    Write-Warning "Uncommitted changes exist and are NOT included: the package is commit $Short exactly."
}

$VersionLine = Invoke-Git show "${Commit}:app/version.py" | Select-String -Pattern '^\s*APP_VERSION\s*=\s*["'']([^"'']+)["'']' | Select-Object -First 1
if (-not $VersionLine) { throw "APP_VERSION was not found in app/version.py of commit $Short." }
$Version = $VersionLine.Matches[0].Groups[1].Value

# Antivirus scans each file as it is extracted and holds it open for a moment, so deleting a file that was
# just written can fail with "being used by another process". Try a few times before giving up.
function Remove-PackagePath([string]$Path, [switch]$Recurse) {
    for ($Try = 1; $Try -le 10; $Try++) {
        if (-not (Test-Path -LiteralPath $Path)) { return }
        try {
            Remove-Item -LiteralPath $Path -Recurse:$Recurse -Force -ErrorAction Stop
            return
        } catch [System.IO.IOException] {
            if ($Try -eq 10) { throw }
            Start-Sleep -Milliseconds (300 * $Try)
        }
    }
}

$DistDir = if ($OutputRoot) { $OutputRoot } else { Join-Path $ProjectDir "dist" }
New-Item -ItemType Directory -Path $DistDir -Force | Out-Null
$DistDir = (Resolve-Path $DistDir).Path
$PackageName = "NexusOrchestrator_${Version}_$Short"
$OutDir = Join-Path $DistDir $PackageName
Remove-PackagePath $OutDir -Recurse
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null

# 1. The commit's files, exactly.
$ArchiveZip = Join-Path $DistDir "$PackageName.source.zip"
if (Test-Path $ArchiveZip) { Remove-Item -Force $ArchiveZip }
Invoke-Git archive --format=zip "--output=$ArchiveZip" $Commit | Out-Null
Expand-Archive -Path $ArchiveZip -DestinationPath $OutDir -Force
Remove-Item -Force $ArchiveZip

# 2. What does not belong on a production server.
$RemoveDirs = @("licensing_service", "gcp", ".github", ".claude", ".vscode", "tailwind", "node_modules", "dist",
                "temp", "temp_incoming", "temp_archive", "scripts\vendor")
$RemoveFiles = @("test_*.py", "battery_tests.py", "run_tests.py", "test.txt",
                 "LICENSING_RUNBOOK.md", "LICENSING_PHASE2_DESIGN.md", "FUTURE_ENHANCEMENTS.md",
                 "*CODE_REVIEW*", "*Code_Review*",
                 "requirements-dev.txt", "requirements-docs.txt", "constraints-dev.txt",
                 "package.json", "package-lock.json", "tailwind.config.js",
                 ".gitignore", ".gitattributes", ".dockerignore", "prepare_server_copy.ps1")
$RemoveScripts = @("make_license_key.py", "make_sell_sheet.py", "build_assistant_kb.py", "seed_sample_clients.ps1")
foreach ($d in $RemoveDirs) {
    $p = Join-Path $OutDir $d
    Remove-PackagePath $p -Recurse
}
foreach ($pattern in $RemoveFiles) {
    Get-ChildItem -Path $OutDir -Filter $pattern -File -Force -ErrorAction SilentlyContinue | ForEach-Object { Remove-PackagePath $_.FullName }
}
foreach ($f in $RemoveScripts) {
    $p = Join-Path $OutDir "scripts\$f"
    Remove-PackagePath $p
}
# Belt and braces: nothing that looks like a secret or local state may be in a package, whatever git contains.
$Forbidden = @(Get-ChildItem -Path $OutDir -Recurse -File -Force | Where-Object {
    $_.Name -match '^\.env$|^\.env\.(?!example$)|\.key$|\.pem$|\.pfx$|\.p12$|\.db$|\.db-(wal|shm|journal)$|\.sqlite3?$|^\.initial_admin_password\.txt$|^\.rotated_passwords\.txt$'
})
if ($Forbidden.Count) {
    throw "The commit contains files that must never be shipped: $(($Forbidden | ForEach-Object { $_.FullName.Substring($OutDir.Length + 1) }) -join ', '). Remove them from the repository first."
}

# 3. Build identity.
$BuildInfo = [ordered]@{
    version  = $Version
    commit   = $Commit
    built_at = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    ref      = $Ref
}
$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText((Join-Path $OutDir "app\build_info.json"), ($BuildInfo | ConvertTo-Json), $Utf8NoBom)

# 4. Manifest: SHA-256 of every file, relative paths with forward slashes, sorted.
$Lines = @(Get-ChildItem -Path $OutDir -Recurse -File -Force | Sort-Object FullName | ForEach-Object {
    $rel = $_.FullName.Substring($OutDir.Length + 1).Replace('\', '/')
    "{0}  {1}" -f (Get-Sha256 $_.FullName), $rel
})
[System.IO.File]::WriteAllText((Join-Path $OutDir "MANIFEST.sha256"), (($Lines -join "`n") + "`n"), $Utf8NoBom)

Write-Host "Release package: $OutDir" -ForegroundColor Green
Write-Host "  version $Version, commit $Commit, $($Lines.Count) files" -ForegroundColor Green

if (-not $NoZip) {
    $ZipPath = Join-Path $DistDir "$PackageName.zip"
    if (Test-Path $ZipPath) { Remove-Item -Force $ZipPath }
    # The package FOLDER goes in (not its contents), so the zip has one top-level folder named after the package:
    # Expand-Archive into any folder, even a shared staging folder, creates <package>\ and cannot spill loose files,
    # which upgrade_nexus.ps1 would then refuse as "not in the manifest".
    Compress-Archive -Path $OutDir -DestinationPath $ZipPath
    $ZipHash = Get-Sha256 $ZipPath
    [System.IO.File]::WriteAllText("$ZipPath.sha256", "$ZipHash  $PackageName.zip`n", $Utf8NoBom)
    Write-Host "  zip: $ZipPath" -ForegroundColor Green
    Write-Host "  sha256: $ZipHash   (publish this with the release; check it on the server with Get-FileHash)" -ForegroundColor Green
}

Write-Host ""
Write-Host "Existing server: copy the package to the server (NOT into the install folder) and run, as Administrator:" -ForegroundColor Cyan
Write-Host "    <package>\upgrade_nexus.ps1 -InstallDir C:\NexusOrchestrator" -ForegroundColor Cyan
Write-Host "It verifies the manifest, stops the server, backs up, applies the files, upgrades the database, re-applies the" -ForegroundColor Cyan
Write-Host "folder lock-down and proves the new version is running. Never copy a workstation's .env, key files or .venv to a server." -ForegroundColor Cyan
