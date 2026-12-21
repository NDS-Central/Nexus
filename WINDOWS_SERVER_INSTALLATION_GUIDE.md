# Windows Server Enterprise Installation Guide
**NexusOrchestrator Enterprise Automation & Batch Scheduling Platform**
*On-Premises, VMware / Hyper-V, and Dedicated Windows Server 2016 / 2019 / 2022 / 2025 Deployment*

---

## Table of Contents
1. [Architecture & Server Sizing](#1-architecture--server-sizing)
2. [Pre-Installation Prerequisites Checklist](#2-pre-installation-prerequisites-checklist)
3. [Step-by-Step Production Installation](#3-step-by-step-production-installation)
   - [Step 1: Install Prerequisite Runtimes](#step-1-install-prerequisite-runtimes)
   - [Step 2: Deploy Application Files to C:\NexusOrchestrator](#step-2-deploy-application-files-to-cnexusorchestrator)
   - [Step 3: Build Virtual Environment & Install Packages](#step-3-build-virtual-environment--install-packages)
   - [Step 4: Configure Production .env, PostgreSQL & Master Encryption Key](#step-4-configure-production-env-postgresql--master-encryption-key)
   - [Step 5: Open Windows Defender Firewall Port](#step-5-open-windows-defender-firewall-port)
   - [Step 6: Register as a Persistent Windows Service (Auto-Start on Boot)](#step-6-register-as-a-persistent-windows-service-auto-start-on-boot)
4. [HTTPS (required for access from other machines)](#4-https-required-for-access-from-other-machines)
4a. [Job isolation (keep jobs away from the server's keys)](#4a-job-isolation-keep-jobs-away-from-the-servers-keys)
5. [Post-Installation Verification, Backups & Upgrades](#5-post-installation-verification-backups--upgrades)

---

## 1. Architecture & Server Sizing

Running **NexusOrchestrator** directly on Windows Server provides native access to **Windows PowerShell 5.1 & PowerShell 7 (`pwsh`)**, **Windows Command Prompt (`cmd.exe` / `.bat`)**, **Python 3**, **Bash (`.sh` via Git Bash)**, **Perl (`.pl` via Strawberry/Git Perl)**, **WinSCP** `.NET/COM assemblies, **Windows DPAPI (`Crypt32.dll`) Master Key Protection**, **Active Directory `LogonUserW` Single Sign-On**, **WinRM Remote Execution**, and corporate **SMB/UNC network shares** (`\\fileserver\incoming`).

```
  [Corporate Browser / API Client]
                 │
                 ▼  HTTPS :8080 (built in) or HTTPS :443 (IIS Reverse Proxy)
  ┌──────────────────────────────────────────────────────────────────┐
  │            WINDOWS SERVER 2019 / 2022 / 2025 HOST                │
  │                                                                  │
  │  Windows Service: NexusOrchestrator (AD Service Account)         │
  │   ├── FastAPI / Uvicorn Web & REST Control Plane                 │
  │   ├── Cron, Interval, M-F Weekday & Holiday Scheduler Loop       │
  │   ├── Local & UNC Folder File Arrival Watcher                    │
  │   ├── Single-Thread & Multi-Thread Batch Queue Dispatcher        │
  │   └── Subprocess & Remote Executor (PS, WinSCP, Batch, Python)   │
  └──────────────┬───────────────────────────────────┬───────────────┘
                 │                                   │
                 ▼                                   ▼
  [PostgreSQL 16 / SQLite DB]         [SMB Shares / Remote WinRM Hosts]
  (AES-Fernet Encrypted Vault)        (\\corp-nas\drops, App Servers)
```

### Recommended Server Sizing
| Environment Tier | Scheduled Jobs | vCPU / RAM | Disk Storage | Database |
| :--- | :--- | :--- | :--- | :--- |
| **Departmental / Pilot** | 1 – 30 jobs | 2 vCPU, 4 GB RAM | 40 GB SSD | Local SQLite or PostgreSQL 16 |
| **Standard Production** | 30 – 200 jobs | 4 vCPU, 8 GB RAM | 80 GB SSD | PostgreSQL 16 (Dedicated or Local) |
| **Enterprise Heavy** | 200+ jobs / heavy file ETL | 8 vCPU, 16 GB RAM | 150+ GB NVMe/SSD | High-Availability PostgreSQL 16 |

---

## 2. Pre-Installation Prerequisites Checklist

Verify that all of the following prerequisites exist **prior to starting deployment**:

### A. Operating System & Administrative Access
- [ ] **Windows Server 2016, 2019, 2022, or 2025** (64-bit Standard or Datacenter) with latest cumulative updates applied.
- [ ] **Microsoft Visual C++ 2015–2022 Redistributable (x64)** (`vc_redist.x64.exe`) — especially important on **Windows Server 2016** for Python 3.11/3.12+, `cryptography`, and `psycopg2`.
- [ ] Local **Administrator** privileges on the server to install runtimes, configure firewall rules, and register the Windows Service.

### B. Required Software Runtimes on the Host
- [ ] **Python 3.11 – 3.13 (64-bit Windows Installer):**
  - Install for **All Users** into `C:\Program Files\Python313` (check *"Add python.exe to PATH"*).
  - Verify in PowerShell: `python --version`
- [ ] **PowerShell:**
  - Windows PowerShell 5.1 is built into Windows Server; **PowerShell 7+ (`pwsh`)** is also supported and recommended (`msiexec` or `winget install Microsoft.PowerShell`).
- [ ] **WinSCP (Required for internal FTP / FTPS / SFTP polling jobs):**
  - Install standard free **WinSCP** (`https://winscp.net`) to `C:\Program Files (x86)\WinSCP\` so both `WinSCP.com` and `WinSCPnet.dll` are available to PowerShell jobs.
- [ ] The **release package** for the version you are installing (built with `prepare_server_copy.ps1` from a tagged commit; it carries a `MANIFEST.sha256` and the commit it was built from). Servers are installed and upgraded from packages, not from a `git clone`.
- [ ] **NSSM (`nssm.exe` — Non-Sucking Service Manager)** *(Recommended)*:
  - Lightweight service wrapper used to run Python/Uvicorn as a native resilient Windows Service in `services.msc` with automatic restart-on-failure and stdout/stderr log rotation.

### C. Active Directory Service Account & Windows Rights
- [ ] Provision a dedicated Active Directory domain service account (e.g., `CORP\svc_nexus_orch`) with a non-expiring or managed password.
- [ ] Grant `CORP\svc_nexus_orch` the following rights in **Local Security Policy (`secpol.msc` &rarr; Local Policies &rarr; User Rights Assignment)**:
  - **Log on as a service** (`SeServiceLogonRight`) — required for running the Windows Service headless at boot without an interactive user login.
  - **Log on as a batch job** (`SeBatchLogonRight`) — required if using Windows Task Scheduler boot mode or Domain Run-As child jobs.
  - **Adjust memory quotas for a process** & **Replace a process level token** — recommended if jobs impersonate secondary domain accounts via Run-As credentials.
- [ ] Provision a **second, low-privilege account for jobs** (e.g., `CORP\svc_nexus_jobs`): not an administrator, with **Log on as a batch job**, and rights only on the folders and systems jobs need. Jobs run as this account, not as the service (section 4a).
- [ ] NTFS permissions on `C:\NexusOrchestrator` are set for you: the installer runs `scripts\lock_down_install_folder.ps1` (section 4a). Do not grant the folder to Users, and do not make the service account an administrator or give it Modify on the install folder. The service account additionally needs **Modify / Read & Execute** on:
  - Customer script directories (e.g., `D:\Jobs\...`)
  - Any watched corporate UNC network shares (e.g., `\\fileserver\incoming` and `\\fileserver\archive`).

### D. Database Backend Prerequisite
- [ ] **Production Recommended — PostgreSQL 15 or 16+:**
  - Either an existing enterprise PostgreSQL server/cluster or PostgreSQL 16 installed on Windows.
  - Pre-create an empty database and dedicated application user:
    ```sql
    CREATE USER scheduler_app WITH PASSWORD 'YourStrongDbPassword!';
    CREATE DATABASE scheduler_db OWNER scheduler_app;
    ```
- [ ] **Alternative — Built-In SQLite (Single-Server Turnkey):**
  - Requires zero external database installation; automatically creates `C:\NexusOrchestrator\scheduler.db`.

### E. Network & Firewall Clearances
- [ ] **Inbound TCP `8080`** (dashboard/API over HTTPS, see section 4) or **Inbound TCP `443`** (when using IIS Reverse Proxy with SSL).
- [ ] **Outbound TCP `5432`** to PostgreSQL host (if database is on a separate server).
- [ ] **Outbound TCP `21` / `22` / `990`** to partner FTP/FTPS/SFTP servers (if running internal FTP polling jobs).
- [ ] **Outbound TCP `5985` / `5986`** (WinRM) or **`22`** (SSH) to target internal servers (if dispatching remote server jobs).

---

## 3. Step-by-Step Production Installation

**Recommended: the installer.** After Step 1 (runtimes) and Step 2 (copy the release package), one command in an **Elevated PowerShell (Run as Administrator)** does Steps 3 to 6, the job-isolation steps of section 4a and a health check:

```powershell
cd C:\NexusOrchestrator
.\install_windows_server.ps1 `
    -ServiceAccount 'CORP\svc_nexus_orch' `
    -JobAccount 'CORP\svc_nexus_jobs' -JobAccountCredentialName 'Job Runner' `
    -SchedulerTimezone 'America/Chicago' -PromptDatabaseUrl
```

| What the installer does | Why |
| :--- | :--- |
| Requires `-ServiceAccount` (asks for its password without echo; a group managed service account such as `'CORP\gmsa-nexus$'` needs none). SYSTEM is refused unless `-AllowSystem` | Under SYSTEM, every job that runs as the service owns the server |
| Installs the packages with the pinned versions (`-r requirements.txt -c constraints.txt`) | So production runs what the tests ran, not whatever is newest today |
| Writes `.env` with `APP_ENV=production`, `AUTH_REQUIRED=true`, `JOB_CHANGE_APPROVAL_REQUIRED=true`, `JOB_RUN_AS_REQUIRED=true`, `JOB_ENV_MODE=allowlist` | The controls are on from the first start |
| Generates the vault master key, stores it in `.env` wrapped with Windows DPAPI, and writes the **raw** key to an Administrators-only escrow file | The DPAPI value only opens on this server; the raw key is what restores the vault elsewhere (section 5) |
| Registers the Windows service (NSSM) or the boot-time scheduled task under the service account, with a graceful stop and automatic restart | |
| Runs `scripts\lock_down_install_folder.ps1` and records the account names in `install_state.json` | Section 4a; upgrades re-apply it |
| Starts the server and waits for `/health` to report `ok`, this version and an active scheduler; exits with an error otherwise | "Installation complete" means verified |

`-PromptDatabaseUrl` asks for the PostgreSQL URL without echo (it contains a password; do not pass it as `-DatabaseUrl`, which leaves it in PowerShell history). Leave it out to use SQLite in `data\scheduler.db`.

When it finishes, do the three things it prints: **move the escrow file to your password vault**, sign in as `admin` with the password in `.initial_admin_password.txt` and choose a new one, and store the job account in the Vault as the credential named by `-JobAccountCredentialName` (until then local jobs are refused). Then switch HTTPS on (section 4).

The manual steps below do the same by hand and explain each part.

### Step 1: Install Prerequisite Runtimes

#### On Windows Server 2016 / 2019 (Direct Silent Installers - No `winget` Required)
Windows Server 2016 and 2019 do not include `winget` out of the box, and PowerShell 5.1 defaults to older TLS unless TLS 1.2 is enabled. Run the following in **Elevated PowerShell** (or run the `.exe` installers manually):
```powershell
# 1. Enable TLS 1.2 for PowerShell 5.1 downloads & enable Win32 Long Paths (>260 chars)
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem" -Name "LongPathsEnabled" -Value 1

# 2. Install Microsoft Visual C++ 2015-2022 Redistributable (x64) - required on Server 2016
Invoke-WebRequest -Uri "https://aka.ms/vs/17/release/vc_redist.x64.exe" -OutFile "$env:TEMP\vc_redist.x64.exe"
Start-Process -FilePath "$env:TEMP\vc_redist.x64.exe" -ArgumentList "/install /quiet /norestart" -Wait

# 3. Install 64-bit Python 3.12 for All Users + Add to PATH. Check the installer's signature before running it.
Invoke-WebRequest -Uri "https://www.python.org/ftp/python/3.12.8/python-3.12.8-amd64.exe" -OutFile "$env:TEMP\python-installer.exe"
Get-AuthenticodeSignature "$env:TEMP\python-installer.exe" | Format-List Status, SignerCertificate   # Status must be Valid, signer Python Software Foundation
Start-Process -FilePath "$env:TEMP\python-installer.exe" -ArgumentList "/quiet InstallAllUsers=1 PrependPath=1 Include_test=0" -Wait
```
*(Also install WinSCP and optional `nssm.exe` via their standard installers, then close and reopen Administrative PowerShell so `PATH` refreshes).*

#### On Windows Server 2022 / 2025 (`winget` Available)
```powershell
winget install --id Python.Python.3.12 -e --scope machine
winget install --id WinSCP.WinSCP -e --scope machine
winget install --id NSSM.NSSM -e --scope machine
```
*(Close and reopen Administrative PowerShell so updated `PATH` variables load).*

---

### Step 2: Deploy Application Files to `C:\NexusOrchestrator`
Build the release package on a workstation, from the tagged commit you are installing:
```powershell
.\prepare_server_copy.ps1 -Ref v2.5.0        # writes dist\NexusOrchestrator_<version>_<commit>\ and a .zip with its SHA-256
```
Copy the zip to the server, compare its SHA-256 with the published one (`Get-FileHash`), and extract it to `C:\NexusOrchestrator`. The package contains only what a server needs (no tests, no vendor tooling) plus `MANIFEST.sha256` and `app\build_info.json`, which is how `/health` can say which commit a server runs. Never copy a workstation's `.env`, key files or `.venv` to a server.

---

### Step 3: Build Virtual Environment & Install Packages
```powershell
cd C:\NexusOrchestrator

# Create isolated virtual environment
python -m venv .venv

# Install the PINNED production dependencies (constraints.txt holds the exact versions the tests passed with)
.\.venv\Scripts\python.exe -m pip install -r requirements.txt -c constraints.txt
```
*(For air-gapped Windows Servers without internet access: build a `wheels\` folder on a connected workstation using `pip download -r requirements.txt -c constraints.txt -d wheels` and install offline via `.\.venv\Scripts\python.exe -m pip install --no-index --find-links=wheels -r requirements.txt -c constraints.txt`).*

---

### Step 4: Configure Production `.env`, PostgreSQL & Master Encryption Key
1. Copy the template configuration file:
   ```powershell
   Copy-Item C:\NexusOrchestrator\.env.example C:\NexusOrchestrator\.env
   ```
2. Generate a dedicated 256-bit **Vault Encryption Master Key** and a signing secret:
   ```powershell
   .\.venv\Scripts\python.exe -c "from cryptography.fernet import Fernet; import secrets; print('ENCRYPTION_MASTER_KEY=' + Fernet.generate_key().decode()); print('AUTH_SECRET_KEY=' + secrets.token_urlsafe(48))"
   ```
   > **IMPORTANT:** Put this raw `ENCRYPTION_MASTER_KEY` value in your corporate password vault **now**. It encrypts every password stored in NexusOrchestrator, and it is the only thing that can restore them on another server. (The installer does the same automatically and wraps the copy in `.env` with DPAPI; the wrapped value is *not* a backup.)
3. Edit `C:\NexusOrchestrator\.env` in Notepad or VS Code with your production values:
   ```ini
   APP_NAME=NexusOrchestrator
   APP_ENV=production
   HOST=0.0.0.0
   PORT=8080
   DEBUG=false
   # HTTPS: section 4 adds SSL_CERTFILE / SSL_KEYFILE. Until then the console answers on this server only.

   # The time zone schedules, holidays, blackout windows and SLA deadlines are read in (IANA name).
   # Empty = this server's own time zone.
   SCHEDULER_TIMEZONE=America/Chicago

   # PostgreSQL Production Connection String (sslmode=verify-full encrypts the connection AND checks the server's
   # certificate; sslmode=require only encrypts). Leave DATABASE_URL=sqlite:///data/scheduler.db for SQLite.
   DATABASE_URL=postgresql+psycopg2://scheduler_app:<DB_PASSWORD>@postgres-host.corp.local:5432/scheduler_db?sslmode=verify-full

   # Security & RBAC Enforcement:
   ENCRYPTION_MASTER_KEY=<PASTE_GENERATED_KEY>
   AUTH_REQUIRED=true
   AUTH_SECRET_KEY=<PASTE_GENERATED_AUTH_SECRET>
   # Leave blank to have a random admin password generated on first start (saved to
   # .initial_admin_password.txt in the install folder; it is not written to the service log). A new password must be
   # chosen at the first sign-in. No operator/viewer accounts are seeded; create them in Users.
   DEFAULT_ADMIN_PASSWORD=

   # Production controls (these are the defaults with APP_ENV=production; written out so nobody has to guess):
   #   a job change takes effect only after a second person approves it
   JOB_CHANGE_APPROVAL_REQUIRED=true
   #   a local job must run as a separate job account, never as the service (section 4a)
   JOB_RUN_AS_REQUIRED=true
   JOB_DEFAULT_RUN_AS_CREDENTIAL=Job Runner
   #   jobs receive a short list of system variables, not the server's environment
   JOB_ENV_MODE=allowlist

   # Windows / Active Directory sign-in is OFF unless switched on; name the domains it may accept.
   AD_AUTH_ENABLED=false
   # AD_ALLOWED_DOMAINS=CORP

   # Where security and operations events are mailed at once, and who gets alerts for jobs with no recipient:
   SECURITY_ALERT_TO=secops@corp.local
   SMTP_FALLBACK_TO=batch-ops@corp.local

   # Only if this server runs jobs for a primary scheduler (or dispatches to agents). The agent endpoint is
   # DISABLED unless AGENT_MODE_ENABLED=true and the secret is >=16 chars (use secrets.token_urlsafe(32)).
   # Agents must have HTTPS on (section 4): the primary contacts them over https:// and verifies the certificate.
   # On the primary, AGENT_SECRETS=host1=secretA;host2=secretB gives each agent its own secret.
   AGENT_MODE_ENABLED=false
   AGENT_SHARED_SECRET=<SET_SHARED_AGENT_SECRET>

   # Optional explicit executable paths:
   WINSCP_PATH=C:\Program Files (x86)\WinSCP\WinSCP.com

   # SMTP Relay for Job & Client Error Alert Emails:
   SMTP_HOST=smtp.corp.local
   SMTP_PORT=587
   SMTP_USE_TLS=true
   SMTP_FROM=nexus-alerts@corp.local
   ```
4. Initialize and verify database connectivity before registering the service:
   ```powershell
   .\.venv\Scripts\python.exe -c "from app.database import init_db; init_db(); print('Database initialized successfully!')"
   ```

---

### Step 5: Open Windows Defender Firewall Port
Allow inbound corporate network traffic to reach port `8080` (skip if binding `HOST=127.0.0.1` behind local IIS Reverse Proxy on port `443`). The port only answers other machines once HTTPS is on (section 4):
```powershell
New-NetFirewallRule `
  -DisplayName "NexusOrchestrator Web & API (TCP 8080)" `
  -Direction Inbound `
  -Protocol TCP `
  -LocalPort 8080 `
  -Action Allow `
  -Profile Domain,Private
```

---

### Step 6: Register as a Persistent Windows Service (Auto-Start on Boot)

Choose **Option A (NSSM Windows Service - Recommended)** or **Option B (Windows Boot Scheduled Task)**. Register one, not both: two launchers for one server fight over the port. In both cases the server runs under the **dedicated service account**, never SYSTEM.

#### Option A (Recommended): Native Windows Service via NSSM (`services.msc`)
Runs continuously in the background from server boot, restarts if the process ever crashes, and rotates the captured console output:
```powershell
New-Item -ItemType Directory -Path "C:\NexusOrchestrator\logs" -Force | Out-Null

# Register service
nssm install NexusOrchestrator "C:\NexusOrchestrator\.venv\Scripts\python.exe" "C:\NexusOrchestrator\run.py"
nssm set NexusOrchestrator AppDirectory "C:\NexusOrchestrator"
nssm set NexusOrchestrator DisplayName "NexusOrchestrator Automation Platform"
nssm set NexusOrchestrator Description "Enterprise Script Orchestration, File Triggers, and Batch Queue Engine"
nssm set NexusOrchestrator Start SERVICE_AUTO_START

# Rotating service logs (10 MB), also while the service is running
nssm set NexusOrchestrator AppStdout "C:\NexusOrchestrator\logs\service-stdout.log"
nssm set NexusOrchestrator AppStderr "C:\NexusOrchestrator\logs\service-stderr.log"
nssm set NexusOrchestrator AppRotateFiles 1
nssm set NexusOrchestrator AppRotateOnline 1
nssm set NexusOrchestrator AppRotateBytes 10485760

# On stop, give the server 35 seconds to record the jobs that were running; restart it a minute after a crash
nssm set NexusOrchestrator AppStopMethodConsole 35000
nssm set NexusOrchestrator AppExit Default Restart
nssm set NexusOrchestrator AppRestartDelay 60000

# Run it under the dedicated service account. The password is asked for and handed to the service manager inside
# PowerShell; it is never an argument of nssm.exe or sc.exe, so it does not reach history or process-creation logs.
$cred = Get-Credential -UserName 'CORP\svc_nexus_orch' -Message 'NexusOrchestrator service account'
Get-CimInstance Win32_Service -Filter "Name='NexusOrchestrator'" |
    Invoke-CimMethod -MethodName Change -Arguments @{ StartName = $cred.UserName; StartPassword = $cred.GetNetworkCredential().Password }
# (A group managed service account needs no password: StartName = 'CORP\gmsa-nexus$'; StartPassword = $null.)

# Start the Windows Service
Start-Service NexusOrchestrator
Get-Service NexusOrchestrator
```

#### Option B: Built-In Windows Boot Scheduled Task (Zero Third-Party Tools)
If NSSM is not installed, run the included PowerShell registration script to register an automatic boot-time task:
```powershell
cd C:\NexusOrchestrator
.\setup_windows_startup.ps1 -InstallMode AtStartup -ServiceAccount 'CORP\svc_nexus_orch'     # asks for the password
Start-ScheduledTask -TaskName "NexusOrchestrator"
```
The script refuses SYSTEM unless `-AllowSystem` is given, leaves an existing task (and its account) unchanged unless `-Force` is given, and keeps only the current and previous start's console output (`logs\task_startup.log`, `logs\task_startup.previous.log`).

---

## 4. HTTPS (required for access from other machines)

The console carries passwords, session tokens and vault secrets, so NexusOrchestrator only answers other machines over HTTPS. **Until one of the options below is in place, the service listens on `127.0.0.1` only**: scheduled jobs run normally and you can open `http://localhost:8080` on the server itself, where a red *Connection security* banner (and `logs\nexus_server.log`) explains what to do.

### Option A: HTTPS built into the service (recommended, about one minute)

Run as Administrator in the install folder:
```powershell
.\enable_https_windows.ps1
```
The script:
1. Uses a trusted certificate from the server's certificate store (`Cert:\LocalMachine\My`) if one with an exportable key matches the server name; otherwise it creates a self-signed certificate valid for 397 days that covers the host name, FQDN and IP addresses. Run the script again to renew.
2. Writes `certs\server.crt` and `certs\server.key`, restricts the folder to SYSTEM and Administrators plus **read access for the service account** (the account the service or task is registered with, or `-ServiceAccount`), and switches `SSL_CERTFILE` / `SSL_KEYFILE` on in `.env` (the template's commented-out lines are replaced, not mistaken for an existing setting).
3. Asks the application how it will listen with those settings and **stops with an error unless the answer is HTTPS**.
4. Tells you to restart: run `.\restart_nexus.ps1`. Users then browse to **`https://<SERVER_FQDN>:8080`**.

A certificate issued by your corporate CA for the server's name is the better choice: request it into `Cert:\LocalMachine\My` (certreq or AD CS auto-enrolment) with an exportable key and the script uses it.

With a self-signed certificate, browsers warn until the certificate is trusted (import `certs\server.crt` into *Trusted Root Certification Authorities* by Group Policy, or use a certificate from your corporate CA). Remote worker agents verify certificates: give agents a CA-issued certificate, or set `AGENT_CA_BUNDLE` on the primary to the PEM file that signed them.

### Option B: IIS reverse proxy on port 443

Use this for a friendly name on port 443 with a corporate certificate. Set `HOST=127.0.0.1`, `TLS_TERMINATED_BY_PROXY=true` and `TRUSTED_PROXY_IPS=127.0.0.1` in `.env`. The second setting tells the app that browsers arrive over HTTPS (so it sends the HSTS header); the third names the only proxy it believes about the client's address, so the audit trail and the sign-in lockout see the real client rather than IIS. `HOST=127.0.0.1` matters: with `TLS_TERMINATED_BY_PROXY=true` the app itself serves plain HTTP, so nothing but the proxy may be able to reach its port.

### Not recommended: plain HTTP

`ALLOW_INSECURE_HTTP=true` in `.env` makes the service answer the network over plain HTTP, as versions before this one did. Passwords and session tokens then cross the network unencrypted, and the console shows a permanent warning. Use it only on an isolated lab network.

> **Upgrading an existing install:** servers installed before this version served plain HTTP on port 8080. After upgrading they answer on `localhost` only until you run `enable_https_windows.ps1` (users then use `https://` instead of `http://`), configure Option B, or set `ALLOW_INSECURE_HTTP=true`. Scheduled jobs are not interrupted.

### Option B steps

To serve NexusOrchestrator on **`https://scheduler.yourcompany.com` (Port 443)** using a corporate TLS certificate:
1. Install **IIS** on the Windows Server along with the **IIS URL Rewrite** and **Application Request Routing (ARR)** modules.
2. In `.env`, set these three lines, then restart the server (`.\restart_nexus.ps1`):
   ```
   HOST=127.0.0.1
   TLS_TERMINATED_BY_PROXY=true
   TRUSTED_PROXY_IPS=127.0.0.1
   ```
   `HOST=127.0.0.1` keeps Uvicorn reachable from this machine only while IIS handles external TLS. `TLS_TERMINATED_BY_PROXY=true` tells the app that browsers arrive over HTTPS (it then sends the HSTS header). `TRUSTED_PROXY_IPS=127.0.0.1` names the only proxy the app serves: a request that reaches the port from any other address is refused instead of being answered in clear text. A proxy on this same machine is always believed about the client's address and scheme, so the audit trail and the sign-in lockout see the real client either way. Do not set `SSL_CERTFILE` / `SSL_KEYFILE` (see below). If `HOST` is left at `0.0.0.0` with no certificate, the server logs a start-up error and listens on `127.0.0.1` only: that still works behind a local proxy, but it is the setting above that says so on purpose.
3. In **IIS Manager**:
   - Open **Application Request Routing Cache** &rarr; *Server Proxy Settings* &rarr; check **Enable proxy**.
   - Create an IIS Site bound to `https` (`443` or custom HTTPS port such as `8090`) with your server's FQDN SSL certificate. **Give the site a folder of its own that holds only `web.config` (for example `C:\inetpub\nexus-proxy`). Do not use the install folder as the site's physical path.** The install folder is locked down to Administrators and the service account (section 3), so IIS cannot read a `web.config` there and answers every request with `HTTP 500.19 ... Cannot read configuration file due to insufficient permissions`. Opening the folder to IIS to make that error go away would also open `.env`, the vault key and the database to the IIS worker identity. The lock-down is re-applied by every installer and upgrade run, so a site that pointed at the install folder stops working the first time one of them runs.
   - Add an Inbound URL Rewrite Rule forwarding `(.*)` to `http://127.0.0.1:8080/{R:1}` (or `http://127.0.0.1:8091/{R:1}` if running behind custom ports).
   - The proxy needs no certificate settings in Nexus: leave `SSL_CERTFILE` and `SSL_KEYFILE` out of `.env`. If they are set, the app serves TLS itself, and IIS (which forwards plain `http://127.0.0.1:<port>`) is answered with a dropped connection. Do not run `enable_https_windows.ps1` on a server that uses the proxy.
   - **Important:** When opening a custom HTTPS port in a browser (e.g. `:8090`), always include **`https://`** and the server's full FQDN (`https://server.domain.com:8090/`)—browsers default custom ports without `https://` to plain `http://`, which IIS `HTTP.sys` resets on an SSL-bound port.

---

## 4a. Job isolation (keep jobs away from the server's keys)

A job is code written by whoever is allowed to edit jobs. If it runs under the service's own account, or if the install folder is readable by ordinary users, a job can read `.env`, the vault master key, the sign-in signing key and the database, and so reach every stored credential regardless of the author's role. **The installer puts all four protections below in place** (section 3); this section explains them and shows how to apply them by hand to a server installed before this release. **Vault & Access Control > Job isolation** in the console shows which are still open, and the same findings are logged at each start.

1. **Run the service under its own account, not SYSTEM, and not an administrator.**
   ```powershell
   .\setup_windows_startup.ps1 -ServiceAccount 'CORP\svc_nexus_orch' -Force     # asks for the password; -Force replaces the existing task
   ```
   (For the NSSM service, set the account with the `Invoke-CimMethod ... Change` lines in section 3, step 6.) The password is never typed on a command line. A group managed service account (`'CORP\gmsa-nexus$'`) needs no password at all. With SYSTEM, every job that runs as the service owns the whole machine. An upgrade keeps whatever account is registered; it never moves the scheduler back to SYSTEM.

2. **Lock down the install folder.** As Administrator:
   ```powershell
   .\scripts\lock_down_install_folder.ps1 -ServiceAccount "CORP\svc_nexus_orch" -JobAccount "CORP\svc_nexus_jobs"
   ```
   After it:
   - the folder no longer inherits permissions from `C:\`, Administrators own it, and it carries exactly three entries: Administrators and SYSTEM (Full control) and the service account (**Read & Execute**). Every other grant, on the folder or anything inside it, is removed;
   - the service account can write only to `logs\` (including the audit copy in `logs\audit`), `temp\`, `temp_incoming\`, `temp_archive\` and `data\`. The program (`app\`, `.venv\`, `run.py`), `.env`, the `*.ps1` / `*.cmd` scripts, `requirements.txt`, `constraints.txt` and `scripts\` are **read-only** for it, so a job that runs as the service cannot change the program, switch a control off in `.env`, plant a module next to `run.py` or edit a script an administrator later runs;
   - `certs\` (the HTTPS private key) is readable by the service account and nobody else; `backups\` is Administrators-only;
   - the job account gets Read & Execute on `scripts\` and `.venv\` only. It has nothing on the folder itself, on `temp\` or on `logs\`; the server gives each run a private temp folder that only that run's account can read.

   Add `-JobWritableFolder D:\Jobs\Out` for folders jobs write to (never the install folder, `app\`, `.venv\` or `scripts\`), `-WhatIf` to preview. The script stops, without changing anything, when the session is not elevated or an account name is wrong. The installer and `upgrade_nexus.ps1` re-apply it for you. Undo with `icacls C:\NexusOrchestrator /reset /T /C`.

   **SQLite in the install folder.** Servers installed before this release keep `scheduler.db` directly in `C:\NexusOrchestrator`. SQLite must be able to create its side files next to the database, so the script then leaves the service account the right to *create* files in that one folder and prints a warning. To close that gap: stop the server, move `scheduler.db*` into `data\`, set `DATABASE_URL=sqlite:///data/scheduler.db` in `.env`, run the lock-down script again and start the server (`.\restart_nexus.ps1`). New installs already use `data\`.

3. **Give jobs their own account.** Store `CORP\svc_nexus_jobs` in the Vault as a *Domain Account* credential (say `Job Runner`), then in `.env`:
   ```ini
   JOB_DEFAULT_RUN_AS_CREDENTIAL=Job Runner
   ```
   Local jobs that name no Run-As account now run as that account. A job or Client Folder can still name a different Run-As account.

4. **Enforce it.** These are the defaults with `APP_ENV=production`, and the installer writes them into a new `.env`:
   ```ini
   JOB_RUN_AS_REQUIRED=true
   JOB_ENV_MODE=allowlist
   JOB_SCRIPT_ROOTS=D:\Jobs;E:\ClientScripts
   JOB_PATH_ROOTS=D:\Jobs;E:\Incoming;E:\Archive
   ```
   `JOB_RUN_AS_REQUIRED` refuses any local job that would still run as the service (no Run-As account, a simulated one, or the service's own account); the run fails with the reason instead of starting. `JOB_ENV_MODE=allowlist` passes jobs only standard system variables (add more with `JOB_ENV_ALLOW`). `JOB_SCRIPT_ROOTS` limits script files to those folders plus `scripts\`; `JOB_PATH_ROOTS` limits the working, watch and archive folders the server itself touches on a job's behalf. A watch or archive folder may never be the install folder or a folder above it. `JOB_ALLOW_INLINE_SCRIPTS=false` additionally refuses scripts typed into the job, and `JOB_MAX_MEMORY_MB` / `JOB_MAX_PROCESSES` cap what one job may use.

> **Servers upgraded from an earlier release.** These controls, and second-person approval of job changes (`JOB_CHANGE_APPROVAL_REQUIRED`), are now on by default in production. So that an upgrade does not silently stop jobs that have no Run-As account, the upgrade writes any of `JOB_RUN_AS_REQUIRED`, `JOB_ENV_MODE` and `JOB_CHANGE_APPROVAL_REQUIRED` that your `.env` did not mention into it **with the old value (off)**, under a dated comment, and prints a warning. Work through steps 1 to 3, then change those lines to `true` / `allowlist` / `true` and restart. Until you do, the console lists them as open findings. See "What changes when you upgrade to 2.5.0" in section 5 for the rest.

> **Second-person approval.** With `JOB_CHANGE_APPROVAL_REQUIRED=true`, creating, changing or deleting a job is saved as a change request and takes effect only when a different person with the `approve_jobs` permission approves it. You need at least two people (an author and an approver) before turning it on. The setting lives in `.env`, which after the lock-down only an Administrator of the server can edit, and its value is recorded in the audit trail at every start.

> **Limits.** Jobs that run on the scheduler host under Linux or in a container always share the server's account; run those on a separate worker instead. The master key in `.env` is wrapped with DPAPI. With the default machine scope any account that can read the file can unwrap it, so step 2 is what protects it; `MASTER_KEY_DPAPI_SCOPE=user` ties it to the service account instead (the key must then be wrapped while running as that account). A job can always use the credentials attached to it: attach only what it needs.

---

## 5. Post-Installation Verification, Backups & Upgrades

### Verify Service Health
```powershell
Invoke-RestMethod -Uri "http://localhost:8080/health"    # before HTTPS is on
# After enable_https_windows.ps1 (use the server's name so the certificate matches):
# Invoke-RestMethod -Uri "https://<SERVER_FQDN>:8080/health"
```
Expected response (HTTP 200):
```json
{"status": "ok", "app": "NexusOrchestrator", "version": "2.5.0", "commit": "ab12cd34...", "scheduler": "active", "started_at": "2026-12-21T14:03:11Z"}
```
`status` is `degraded` and the answer is **HTTP 503**, with a `problems` list, when the database cannot be reached, a start-up step failed or the scheduler loop has stopped turning. `scheduler` is `active` on the one server that schedules (`standby` for up to a minute after an unclean stop, while the old lease runs out). `version` and `commit` say which build is running. Point your monitoring at this address and alert on anything but 200 / `ok` / `active`.

Then open **`https://<SERVER_FQDN>:8080`** (or `http://localhost:8080` on the server itself if HTTPS is not on yet, section 4), sign in with `admin` (the random password saved to `.initial_admin_password.txt` in the install folder on first start; you must choose a new one at once, then delete the file), create your other users under **Vault & Access Control**, and generate a `credential_rotator` API key if connecting external AD password rotation.

### Restarting
```powershell
.\restart_nexus.ps1
```
Works for the Windows service and the scheduled task. It asks the server to stop, waits up to 45 seconds for running jobs to be recorded, ends whatever is left **including the job processes the server started**, starts it again and reports success only when `/health` says `ok`, the version on disk and an active scheduler. Do not stop the server by killing `python.exe`: job scripts it started would keep running unwatched while the next start records them as failed and may start them again.

### Logs and the audit trail's outside copy
| File / place | What |
| :--- | :--- |
| `logs\nexus_server.log` | The server's own log, rotating (10 MB x 3) |
| `logs\audit\nexus_audit.jsonl` | One JSON line per sealed audit row: the copy of the audit trail outside the database. Rotating; **forward it** |
| Windows *Application* event log, source `NexusOrchestrator` | The same audit lines (the installer registers the source). Collect it with Windows Event Forwarding or your SIEM agent |
| `logs\task_startup.log`, `task_startup.previous.log` | Console output of the current and the previous start (scheduled task) |
| `logs\service-stdout.log`, `service-stderr.log` | The same for the NSSM service, rotated at 10 MB |

The copy in the database can be rewritten by anyone who can write to the database; the forwarded copy is what makes tampering visible. Forwarding it to a collector the service account cannot write to is part of a production install, not an option. Set `SECURITY_ALERT_TO` so a broken audit chain, a revealed secret, a sign-in lockout or a stopped scheduler is mailed at once.

### Backup and restore
**What to back up, and where each lives:**

| What | Where | How |
| :--- | :--- | :--- |
| The database: jobs, audit trail, run ledger, encrypted vault | PostgreSQL, or `data\scheduler.db` (older installs: `scheduler.db` in the install folder) | `scripts\backup_database.py` (below), nightly |
| The **raw** vault master key | Your password vault (from the installer's escrow file) | Once, at install; again after a key rotation. Show it with `.\.venv\Scripts\python.exe -m app.vault_admin export-key` |
| `.env` and `install_state.json` | Install folder | With the database backup (the upgrade and hardening scripts copy them too) |
| Script files on disk | `scripts\` and customer script folders (`D:\Jobs\...`) | Your file backup |

Not a backup: the `ENCRYPTION_MASTER_KEY=dpapi:...` value in `.env`. It can only be opened on the server that created it. A database restored anywhere else is useless without the raw key.

**Nightly database backup.** As a scheduled task under an administrative account (not the service account), to a folder outside the install folder that only Administrators can read:
```powershell
C:\NexusOrchestrator\.venv\Scripts\python.exe C:\NexusOrchestrator\scripts\backup_database.py --dest E:\Backups\Nexus
```
For SQLite it uses SQLite's own online backup, which gives a complete, consistent copy while the server runs. **Do not copy `scheduler.db` by hand**: with write-ahead logging the latest changes are in `scheduler.db-wal`, and a file-by-file copy of a live database can be incomplete or unusable. For PostgreSQL it runs `pg_dump` (custom format; the password goes through the environment, never the command line). Copy the result off the server and apply your retention.

**Recovery objectives to plan for** (adjust to your backup frequency): RPO = time since the last database backup (24 hours with a nightly backup; minutes with PostgreSQL point-in-time recovery). RTO = about 2 hours to rebuild on a new server with the steps below.

**Restore to a new server (disaster recovery).**
1. Install the same release on the new server with `install_windows_server.ps1` (section 3). Let it finish, then stop the server (`Stop-Service NexusOrchestrator` or `Stop-ScheduledTask NexusOrchestrator`).
2. Restore the database: PostgreSQL `pg_restore --clean --if-exists --no-owner --dbname <url> <file>.dump`; SQLite: copy the backup file to `data\scheduler.db` (delete any `scheduler.db-wal` / `-shm` beside it first).
3. Put the escrowed **raw** master key into `.env` as `ENCRYPTION_MASTER_KEY=<raw key>` (replacing the value the new install generated), then check it against the restored database:
   ```powershell
   .\.venv\Scripts\python.exe -m app.vault_admin check
   ```
   It must report that every stored credential decrypts. The server refuses to start when encrypted credentials exist and the key is missing or does not match; it never quietly generates a new one over them.
4. Run `.\scripts\lock_down_install_folder.ps1` with your accounts, then `.\restart_nexus.ps1`, and verify `/health`.

**Restore test.** A backup that has never been restored is a hope, not a control. Before go-live and at least once a year, do steps 1 to 4 on a spare server with every Client Folder paused (so no job runs against real targets), confirm `app.vault_admin check` passes and the audit chain verifies in the console, and record the date, who did it and how long it took.

**Append-only audit tables at the database (PostgreSQL).** The application's hash chains detect an edited or removed audit, run-ledger or job-version row; a database role that cannot change those rows at all prevents it. The table owner and superusers can always change a table, so the account the server connects with must NOT own these tables. Run once as an administrator, after the server has started once against the database (it creates the tables) and with the table owner being a separate, rarely used role (here `nexus_owner`; if the tables were created by `<runtime_role>`, run `ALTER TABLE ... OWNER TO nexus_owner` for each table first, and run upgrades with the owner role):
```sql
-- The server's runtime role: can add rows and read them; cannot delete, and can change only the columns the
-- application itself must fill in afterwards (the chain position and hash, the outside-copy mark).
REVOKE UPDATE, DELETE, TRUNCATE ON audit_logs, run_ledger, job_revisions, config_revisions FROM <runtime_role>;
GRANT  SELECT, INSERT ON audit_logs, run_ledger, job_revisions, config_revisions TO <runtime_role>;
GRANT  UPDATE (chain_index, prev_hash, row_hash, chain_keyed, exported_at) ON audit_logs, run_ledger TO <runtime_role>;
GRANT  UPDATE (chain_index, prev_hash, row_hash, chain_keyed, redacted_at, redacted_by, snapshot) ON job_revisions TO <runtime_role>;
```
Limits to plan for: pruning the run ledger after `RUN_LEDGER_RETENTION_DAYS` deletes rows, so run that with a separate maintenance role that has `DELETE` on `run_ledger` (set `RUN_LEDGER_RETENTION_DAYS=0` for the server and prune on a schedule with that role), and administrators' *redact* actions on job versions need the `snapshot` column grant above. Give your security team, not the application account, ownership of these tables, and send PostgreSQL's own audit log (pgAudit) to the SIEM. Test the grants on the restore-test copy first.

**Rotating the master key** (after a suspected exposure, or on your key-rotation schedule): with the server stopped, `.\.venv\Scripts\python.exe -m app.vault_admin rotate-key` re-wraps every stored secret under a new key (the old one stays readable through `ENCRYPTION_MASTER_KEY_PREVIOUS` until the run completes). Escrow the new raw key afterwards. The session signing key rotates the same way: set the new `AUTH_SECRET_KEY` and keep the old one in `AUTH_SECRET_KEY_PREVIOUS` for one session lifetime.

### Upgrades (release package, with a backup and a way back)
Servers are upgraded from a release package. Do **not** pull from git on a server or copy a source folder over the install: files a release removed would stay behind, code would change under a running server, and nobody could say which commit is running.

1. On a workstation, build the package from the release tag: `.\prepare_server_copy.ps1 -Ref v2.5.0`. Copy the zip to the server (**not** into the install folder), check its SHA-256 against the published one and extract it, for example to `D:\Staging\NexusOrchestrator_2.5.0_ab12cd34ef56`. A zip built by this version holds one top-level folder named after the package, so `Expand-Archive <zip> -DestinationPath D:\Staging` creates that folder by itself. **Always extract into a folder that holds nothing else:** `upgrade_nexus.ps1` refuses a package folder that contains files that are not in its manifest, such as the zip itself. (Zips built by earlier versions have no top-level folder: extract those with `-DestinationPath D:\Staging\NexusOrchestrator_2.5.0_ab12cd34ef56`.)
2. On the server, in an Administrator PowerShell:
   ```powershell
   D:\Staging\NexusOrchestrator_2.5.0_ab12cd34ef56\upgrade_nexus.ps1 -InstallDir C:\NexusOrchestrator
   ```

`upgrade_nexus.ps1`, in order, stopping at the first failure:
1. verifies the package against its manifest;
2. stops the server (running jobs are recorded, their processes ended);
3. backs up, outside the install folder (`C:\ProgramData\NexusOrchestratorBackups\<time>-pre-upgrade-to-<version>`, Administrators only): `.env` and key files, a consistent copy of the database, the current `app\` code and the exact installed package versions;
4. applies the release: `app\` becomes exactly the release's `app\`, and files the previous release shipped and this one does not are removed;
5. installs the pinned packages (`-r requirements.txt -c constraints.txt`);
6. keeps settings whose default changed in this release at the value the server was running with (below), then upgrades the database schema;
7. re-applies the folder lock-down with the recorded accounts. **The service account is not changed**;
8. starts the server and proves it through `/health` (status `ok`, the new version and commit, an active scheduler).

If the server runs as `LocalSystem`, the lock-down in step 7 is refused (SYSTEM cannot be made read-only). The release is then installed but **the server stays stopped**; run the upgrade again with `-AllowSystem` to lock the folder against other accounts only, accepting that jobs running as the service still own the server (moving the service to a dedicated account is the real fix), or `-SkipLockDown` and lock the folder yourself before you start it.

If steps 4 to 6 fail, the previous code and packages are put back and the old server is started again automatically. The start and the end of every run of the server, with its version and commit, are also recorded in the audit trail.

**Rollback** (after a completed upgrade that you want to undo):
```powershell
D:\Staging\NexusOrchestrator_2.5.0_ab12cd34ef56\upgrade_nexus.ps1 -InstallDir C:\NexusOrchestrator -Rollback `
    -BackupDir "C:\ProgramData\NexusOrchestratorBackups\<time>-pre-upgrade-to-2.5.0" -RestoreDatabase
```
`-RestoreDatabase` puts the database back as it was before the upgrade (SQLite automatically; for PostgreSQL the script prints the `pg_restore` command). It is needed whenever the new release changed the database: an older release refuses to start on a newer database. Runs recorded since the upgrade are lost with it, so roll back soon or not at all.

Re-running `install_windows_server.ps1` on an existing install is still safe (it stops the server first, backs up the database, keeps the service account, keeps changed defaults at their old values and verifies the restart), but it cannot keep a copy of the old code, so prefer `upgrade_nexus.ps1`.

### What changes when you upgrade to 2.5.0

Read this before the upgrade. The first group is **kept as it was** by the upgrade scripts (they write the old value into `.env` when it was not set, under a dated comment, and print a warning); the second group **does change** and may need a setting or a one-time action.

**Kept at the old value until you change it**

| Setting | Was | New default | What to do |
| :--- | :--- | :--- | :--- |
| `JOB_CHANGE_APPROVAL_REQUIRED` | off | on in production | Name an approver, then set `true` |
| `JOB_RUN_AS_REQUIRED` | off | on in production | Section 4a steps 1 to 3, then set `true` |
| `JOB_ENV_MODE` | `inherit` | `allowlist` in production | Add variables jobs need to `JOB_ENV_ALLOW`, then set `allowlist` |
| `AD_AUTH_ENABLED` | on | **off** | If nobody signs in with a Windows / AD account, set `false`. If they do, keep `true` and set `AD_ALLOWED_DOMAINS` to your domain(s) |

**Changes that take effect with the upgrade**

| Change | Effect | If you need the old behaviour |
| :--- | :--- | :--- |
| Sessions | Every signed-in session ends once; people sign in again. Sessions now also end after `SESSION_IDLE_TIMEOUT_MINUTES` (30) without activity | Raise `SESSION_IDLE_TIMEOUT_MINUTES` |
| Sign-in | Required unless `AUTH_REQUIRED=false` is written explicitly. An account is locked after `LOGIN_ACCOUNT_MAX_FAILURES` (20) failures from any address | Give API clients an API key |
| Remote agents | A job is sent only to hosts listed in `AGENT_ALLOWED_HOSTS` or `AGENT_SECRETS`. An upgraded agent refuses a primary that still sends the old plain header | List your agents; upgrade the primary first, or set `AGENT_ALLOW_LEGACY_HEADER=true` on agents for the transition |
| SSH jobs | In production the target's host key must already be in the known-hosts file (`SSH_HOST_KEY_POLICY=yes`, `SSH_KNOWN_HOSTS_FILE`) | Add each target's key (`ssh-keyscan`, verified out of band), or `SSH_HOST_KEY_POLICY=accept-new` |
| Secrets in arguments | A job that puts `{{CRED:name:secret}}` in its arguments or script path is refused (a command line is visible to other processes) | Read `NEXUS_CRED_<NAME>_SECRET` from the environment in the script; or `JOB_ALLOW_SECRETS_IN_ARGUMENTS=true` |
| File triggers | A file must be unchanged for `FILE_WATCH_SETTLE_SECONDS` (10) before it triggers; at most `FILE_WATCH_BATCH_SIZE` (200) files per pass | Lower the settle time |
| Watch / archive folders | May not be the install folder or a folder above it; with `JOB_PATH_ROOTS` set, only below those roots | Move the folder |
| Failure e-mails | No longer include job output in production (`ALERT_INCLUDE_OUTPUT=false`); recipients can be limited with `ALERT_ALLOWED_DOMAINS` | `ALERT_INCLUDE_OUTPUT=true` |
| First administrator | A password supplied in `DEFAULT_ADMIN_PASSWORD` must be replaced at the first sign-in (`DEFAULT_ADMIN_FORCE_CHANGE`) | |
| API explorer | `/docs` is off in production | `API_DOCS_ENABLED=true` |

**Other new settings** (all optional): `PASSWORD_HISTORY_COUNT` (5), `PASSWORD_MAX_AGE_DAYS` (0 = no maximum), `LOCAL_SIGN_IN` (`all`; restrict local passwords to the accounts in `BREAK_GLASS_ACCOUNTS`, default `admin`, when everyone else signs in through the directory), `DORMANT_ACCOUNT_DAYS` (0 = never disable unused accounts), `AD_LDAP_CA_BUNDLE` / `AD_LDAP_BASE_DN` / `AD_LDAP_ALLOW_INSECURE` (LDAP sign-in on non-Windows hosts; needs the optional `ldap3` package: `pip install -r requirements-ldap.txt -c constraints.txt`), `AGENT_HOSTNAMES`, `AGENT_INSECURE_HTTP_HOSTS`, `AGENT_ALLOW_UNLISTED_HOSTS` (false), `AGENT_SIGNATURE_WINDOW_SECONDS` (90), `ALERT_ON_SKIPPED_RUNS` (false), `SCHEDULER_TIMEZONE`, `TRUSTED_PROXY_IPS`, `ALLOWED_HOSTS`, `SHUTDOWN_GRACE_SECONDS`, `SECURITY_ALERT_TO`. `.env.example` describes each.
