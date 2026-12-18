<#
.SYNOPSIS
    Enables Native HTTPS (TLS) on NexusOrchestrator on Windows Server
.DESCRIPTION
    Exports an existing trusted Windows Server certificate (if exportable in Cert:\LocalMachine\My)
    or generates a SAN TLS certificate covering the server's hostname, FQDN, and IP addresses,
    and configures SSL_CERTFILE and SSL_KEYFILE. Restart NexusOrchestrator afterwards to serve HTTPS.
#>
$ErrorActionPreference = "Stop"
$ProjectDir = $PSScriptRoot
Set-Location $ProjectDir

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

# The private key is stored unencrypted (uvicorn needs it that way), so lock the folder down:
# only SYSTEM, Administrators and the account running this script (normally the service installer) can read it.
$Me = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
& icacls $CertDir /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "${Me}:(OI)(CI)F" | Out-Null
if ($LASTEXITCODE -ne 0) { Write-Warning "Could not restrict permissions on $CertDir. Restrict access to server.key manually." }

# 3. Ensure run.py supports SSL_CERTFILE / SSL_KEYFILE & configure .env
$EnvFile = Join-Path $ProjectDir ".env"
$EnvText = Get-Content $EnvFile -Raw
if ($EnvText -notmatch "SSL_CERTFILE=") {
    $EnvText += "`nSSL_CERTFILE=certs/server.crt`nSSL_KEYFILE=certs/server.key`n"
    Set-Content -Path $EnvFile -Value $EnvText -Encoding UTF8
}

Write-Host "HTTPS certificate ready in $CertDir!" -ForegroundColor Green
Write-Host "Restart NexusOrchestrator to start serving HTTPS:  .\restart_nexus.ps1  (or restart its Windows service / scheduled task)." -ForegroundColor Yellow
Write-Host "Users then browse to https://${Fqdn}:<port> instead of http://." -ForegroundColor Yellow
