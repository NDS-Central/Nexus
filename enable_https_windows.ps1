<#
.SYNOPSIS
    Enables Native HTTPS (TLS) on NexusOrchestrator on Windows Server
.DESCRIPTION
    Exports an existing trusted Windows Server certificate (if exportable in Cert:\LocalMachine\My)
    or generates a SAN TLS certificate covering the server's hostname, FQDN, and IP addresses,
    and configures SSL_CERTFILE and SSL_KEYFILE. Restart NexusOrchestrator afterwards to serve HTTPS.

    A certificate issued by your corporate CA for this server's name is the better choice: request one into
    Cert:\LocalMachine\My (certreq / AD CS auto-enrolment) with an exportable key and this script picks it up.
    The self-signed fallback makes browsers warn until the certificate is trusted by Group Policy.
.PARAMETER ServiceAccount
    The account the NexusOrchestrator service or scheduled task runs as. It is given READ access to certs\
    (the service must be able to read the private key). Default: the account the service / task is
    registered with. Without that grant a dedicated service account cannot read the key and the server
    quietly stays on localhost.
#>
param(
    [string]$ServiceAccount = ""
)
$ErrorActionPreference = "Stop"
$ProjectDir = $PSScriptRoot
Set-Location $ProjectDir
. (Join-Path $ProjectDir "scripts\NexusServerControl.ps1")

if (-not (Test-NexusAdministrator)) { throw "Run this from an Administrator PowerShell: it changes folder permissions and .env." }
$EnvFile = Join-Path $ProjectDir ".env"
if (-not (Test-Path $EnvFile)) { throw ".env not found in $ProjectDir. Run install_windows_server.ps1 first." }

# Who must be able to read the private key: the account the server really runs as.
if (-not $ServiceAccount) { $ServiceAccount = (Get-NexusServerRegistration).Account }
if (-not $ServiceAccount) {
    $State = Read-NexusInstallState -ProjectDir $ProjectDir
    if ($State) { $ServiceAccount = $State.service_account }
}
$ServiceSid = $null
if ($ServiceAccount -and $ServiceAccount -notmatch '^(NT AUTHORITY\\)?SYSTEM$|^LocalSystem$') {
    try {
        $ServiceSid = (New-Object System.Security.Principal.NTAccount($ServiceAccount)).Translate([System.Security.Principal.SecurityIdentifier]).Value
    } catch {
        throw "Service account '$ServiceAccount' was not found. Pass -ServiceAccount with the account the server runs as. Nothing was changed."
    }
}

$CertDir = Join-Path $ProjectDir "certs"
New-Item -ItemType Directory -Path $CertDir -Force | Out-Null
$VenvPython = Join-Path $ProjectDir ".venv\Scripts\python.exe"

$Hostname = $env:COMPUTERNAME.ToLower()
$Fqdn = ([System.Net.Dns]::GetHostEntry($env:COMPUTERNAME).HostName).ToLower()
$ExportedExisting = $false

# 1. Try to reuse an existing trusted corporate SSL certificate on this Windows Server if exportable
#    Only a certificate issued for THIS server's own name (hostname or FQDN) is used. A wildcard or another
#    system's certificate is never picked up: exporting it would copy that private key into this folder.
$ServerAuthOid = "1.3.6.1.5.5.7.3.1"
$ExistingCert = Get-ChildItem Cert:\LocalMachine\My |
    Where-Object {
        $names = @($_.DnsNameList | ForEach-Object { $_.Unicode.ToLower() })
        $_.HasPrivateKey -and $_.NotAfter -gt (Get-Date) -and $_.NotBefore -le (Get-Date) -and
        (($names -contains $Hostname) -or ($names -contains $Fqdn)) -and
        ((-not $_.EnhancedKeyUsageList) -or (@($_.EnhancedKeyUsageList | ForEach-Object { $_.ObjectId }) -contains $ServerAuthOid))
    } |
    Sort-Object NotAfter -Descending |
    Select-Object -First 1

if ($ExistingCert) {
    try {
        $TempPfx = Join-Path $CertDir "temp_export.pfx"
        # One-time random password for the short-lived temporary PFX (handed to Python via the environment).
        $PfxBytes = New-Object byte[] 24
        [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($PfxBytes)
        $PfxPlain = [Convert]::ToBase64String($PfxBytes)
        $env:_NEXUS_PFX_PASS = $PfxPlain
        $PfxPass = ConvertTo-SecureString -String $PfxPlain -Force -AsPlainText
        Export-PfxCertificate -Cert $ExistingCert -FilePath $TempPfx -Password $PfxPass -ErrorAction Stop | Out-Null

        $PyConvert = @"
import os
from cryptography.hazmat.primitives.serialization import pkcs12, Encoding, PrivateFormat, NoEncryption
data = open(r'$TempPfx', 'rb').read()
key, cert, addl = pkcs12.load_key_and_certificates(data, os.environ['_NEXUS_PFX_PASS'].encode())
with open(r'$CertDir\server.crt', 'wb') as cf:
    cf.write(cert.public_bytes(Encoding.PEM))
    if addl:
        for c in addl:
            cf.write(c.public_bytes(Encoding.PEM))
with open(r'$CertDir\server.key', 'wb') as kf:
    kf.write(key.private_bytes(Encoding.PEM, PrivateFormat.TraditionalOpenSSL, NoEncryption()))
"@
        & $VenvPython -c $PyConvert
        if ($LASTEXITCODE -ne 0) { throw "PFX to PEM conversion failed." }
        Remove-Item $TempPfx -Force -ErrorAction SilentlyContinue
        $ExportedExisting = $true
        Write-Host "Exported existing trusted server certificate: $($ExistingCert.Subject)" -ForegroundColor Green
    } catch {
        Remove-Item (Join-Path $CertDir "temp_export.pfx") -Force -ErrorAction SilentlyContinue
        Remove-Item Env:\_NEXUS_PFX_PASS -ErrorAction SilentlyContinue
        Write-Host "Existing server cert private key is non-exportable; generating SAN TLS certificate..." -ForegroundColor Yellow
    }
}

# 2. Fallback: Generate a 13-month SAN X.509 TLS certificate (run this script again to renew) covering Hostname, FQDN, localhost & IPs
if (-not $ExportedExisting) {
    $PyGen = @"
import datetime, ipaddress, socket
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
host = '$Hostname'
fqdn = '$Fqdn'
sans = [x509.DNSName(host), x509.DNSName('localhost')]
if fqdn and fqdn != host:
    sans.append(x509.DNSName(fqdn))
sans.append(x509.IPAddress(ipaddress.IPv4Address('127.0.0.1')))
try:
    for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
        sans.append(x509.IPAddress(ipaddress.IPv4Address(info[4][0])))
except Exception:
    pass

subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, fqdn or host)])
now = datetime.datetime.now(datetime.timezone.utc)
cert = (
    x509.CertificateBuilder()
    .subject_name(subject)
    .issuer_name(issuer)
    .public_key(key.public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before(now - datetime.timedelta(minutes=5))
    .not_valid_after(now + datetime.timedelta(days=397))
    .add_extension(x509.SubjectAlternativeName(sans), critical=False)
    .sign(key, hashes.SHA256())
)
open(r'$CertDir\server.crt', 'wb').write(cert.public_bytes(serialization.Encoding.PEM))
open(r'$CertDir\server.key', 'wb').write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
print('Generated self-signed SAN certificate for:', fqdn or host, '- valid for 397 days; run this script again before then to renew')
"@
    & $VenvPython -c $PyGen
    if ($LASTEXITCODE -ne 0) { throw "TLS certificate generation failed." }
}
Remove-Item Env:\_NEXUS_PFX_PASS -ErrorAction SilentlyContinue

# The private key is stored unencrypted (uvicorn needs it that way), so lock the folder down: SYSTEM and
# Administrators have full control, the service account may READ it, and nobody else has any access.
$CertGrants = @("*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F")
if ($ServiceSid) { $CertGrants += "*${ServiceSid}:(OI)(CI)RX" }
& icacls $CertDir /inheritance:r /grant:r @CertGrants | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Could not restrict permissions on $CertDir. HTTPS was NOT switched on; fix the folder's permissions and run this script again." }
& icacls (Join-Path $CertDir "*") /reset /T /L /C /Q | Out-Null
if (-not $ServiceSid -and $ServiceAccount) {
    Write-Host "The server runs as $ServiceAccount, which already has access to $CertDir." -ForegroundColor DarkGray
} elseif (-not $ServiceAccount) {
    Write-Warning "No service or scheduled task is registered yet, so no service account was given access to $CertDir. After registering it, run this script again with -ServiceAccount (or run scripts\lock_down_install_folder.ps1)."
}

# 3. Switch HTTPS on in .env. Only an ACTIVE setting counts: the template ships these two lines commented
#    out ("# SSL_CERTFILE=..."), and treating that comment as "already set" used to leave HTTPS off while
#    this script reported success.
function Set-EnvSetting([string]$Text, [string]$Name, [string]$Value) {
    $Line = ("$Name=$Value").Replace('$', '$$')
    $Active = "(?m)^[ \t]*" + [regex]::Escape($Name) + "[ \t]*=[^\r\n]*"
    $Commented = "(?m)^[ \t]*#[ \t]*" + [regex]::Escape($Name) + "[ \t]*=[^\r\n]*"
    if ([regex]::IsMatch($Text, $Active)) { return ([regex]$Active).Replace($Text, $Line, 1) }
    if ([regex]::IsMatch($Text, $Commented)) { return ([regex]$Commented).Replace($Text, $Line, 1) }
    return $Text.TrimEnd() + "`r`n$Name=$Value`r`n"
}
$EnvText = Get-Content $EnvFile -Raw
$EnvText = Set-EnvSetting $EnvText "SSL_CERTFILE" "certs/server.crt"
$EnvText = Set-EnvSetting $EnvText "SSL_KEYFILE" "certs/server.key"
Set-Content -Path $EnvFile -Value $EnvText -Encoding UTF8

# 4. Prove it: ask the application itself how it will listen with these settings. Anything but https means
#    the next start would still answer on localhost only.
$PlanCheck = "from app.transport import plan_listener; import sys; p = plan_listener(sys.argv[1]); print(p.scheme + '|' + str(p.host) + '|' + str(p.notice or ''))"
$ErrorActionPreference = "Continue"
$Plan = (& $VenvPython -c $PlanCheck $ProjectDir 2>$null | Select-Object -Last 1)
$PlanExit = $LASTEXITCODE
$ErrorActionPreference = "Stop"
if ($PlanExit -ne 0 -or -not $Plan -or -not "$Plan".StartsWith("https|")) {
    Write-Host "HTTPS is NOT on: with the settings just written the server would still listen as '$Plan'." -ForegroundColor Red
    Write-Host "Check that certs\server.crt and certs\server.key exist and that SSL_CERTFILE / SSL_KEYFILE in .env are not commented out." -ForegroundColor Yellow
    exit 1
}

Write-Host "HTTPS certificate ready in $CertDir and switched on in .env." -ForegroundColor Green
Write-Host "Restart NexusOrchestrator to start serving HTTPS:  .\restart_nexus.ps1" -ForegroundColor Yellow
Write-Host "Users then browse to https://${Fqdn}:<port> instead of http://." -ForegroundColor Yellow
