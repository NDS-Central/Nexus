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
- [ ] **Git for Windows** (if cloning/updating directly from corporate GitLab) **OR** access to copy the release ZIP package.
- [ ] **NSSM (`nssm.exe` — Non-Sucking Service Manager)** *(Recommended)*:
  - Lightweight service wrapper used to run Python/Uvicorn as a native resilient Windows Service in `services.msc` with automatic restart-on-failure and stdout/stderr log rotation.

### C. Active Directory Service Account & Windows Rights
- [ ] Provision a dedicated Active Directory domain service account (e.g., `CORP\svc_nexus_orch`) with a non-expiring or managed password.
- [ ] Grant `CORP\svc_nexus_orch` the following rights in **Local Security Policy (`secpol.msc` &rarr; Local Policies &rarr; User Rights Assignment)**:
  - **Log on as a service** (`SeServiceLogonRight`) — required for running the Windows Service headless at boot without an interactive user login.
  - **Log on as a batch job** (`SeBatchLogonRight`) — required if using Windows Task Scheduler boot mode or Domain Run-As child jobs.
  - **Adjust memory quotas for a process** & **Replace a process level token** — recommended if jobs impersonate secondary domain accounts via Run-As credentials.
- [ ] Provision a **second, low-privilege account for jobs** (e.g., `CORP\svc_nexus_jobs`): not an administrator, with **Log on as a batch job**, and rights only on the folders and systems jobs need. Jobs run as this account, not as the service (section 4a).
- [ ] NTFS permissions on `C:\NexusOrchestrator` are set for you by `scripts\lock_down_install_folder.ps1` (section 4a). Do not grant the folder to Users. The service account additionally needs **Modify / Read & Execute** on:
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

Open an **Elevated PowerShell (Run as Administrator)** window on the Windows Server and complete the steps below (or run the automated installer script `.\install_windows_server.ps1`).

### Step 1: Install Prerequisite Runtimes

#### On Windows Server 2016 / 2019 (Direct Silent Installers — No `winget` Required)
Windows Server 2016 and 2019 do not include `winget` out of the box, and PowerShell 5.1 defaults to older TLS unless TLS 1.2 is enabled. Run the following in **Elevated PowerShell** (or run the `.exe` installers manually):
```powershell
# 1. Enable TLS 1.2 for PowerShell 5.1 downloads & enable Win32 Long Paths (>260 chars)
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem" -Name "LongPathsEnabled" -Value 1

# 2. Install Microsoft Visual C++ 2015-2022 Redistributable (x64) — required on Server 2016
Invoke-WebRequest -Uri "https://aka.ms/vs/17/release/vc_redist.x64.exe" -OutFile "$env:TEMP\vc_redist.x64.exe"
Start-Process -FilePath "$env:TEMP\vc_redist.x64.exe" -ArgumentList "/install /quiet /norestart" -Wait

# 3. Install 64-bit Python 3.12 for All Users + Add to PATH
Invoke-WebRequest -Uri "https://www.python.org/ftp/python/3.12.8/python-3.12.8-amd64.exe" -OutFile "$env:TEMP\python-installer.exe"
Start-Process -FilePath "$env:TEMP\python-installer.exe" -ArgumentList "/quiet InstallAllUsers=1 PrependPath=1 Include_test=0" -Wait
```
*(Also install Git for Windows, WinSCP, and optional `nssm.exe` via their standard installers, then close and reopen Administrative PowerShell so `PATH` refreshes).*

#### On Windows Server 2022 / 2025 (`winget` Available)
```powershell
winget install --id Python.Python.3.12 -e --scope machine
winget install --id Git.Git -e --scope machine
winget install --id WinSCP.WinSCP -e --scope machine
winget install --id NSSM.NSSM -e --scope machine
```
*(Close and reopen Administrative PowerShell so updated `PATH` variables load).*

---

### Step 2: Deploy Application Files to `C:\NexusOrchestrator`
Clone from GitLab (or extract your deployment archive into `C:\NexusOrchestrator`):
```powershell
git clone git@gitlab.com:nelnet-group3/nexus-orchestrator.git C:\NexusOrchestrator
Set-Location C:\NexusOrchestrator
```

---

### Step 3: Build Virtual Environment & Install Packages
```powershell
cd C:\NexusOrchestrator

# Create isolated virtual environment
python -m venv .venv

# Upgrade pip and install locked production dependencies
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\pip.exe install -r requirements.txt
```
*(For air-gapped Windows Servers without internet access: build a `wheels\` folder on a connected workstation using `pip download -r requirements.txt -d wheels` and install offline via `.\.venv\Scripts\pip.exe install --no-index --find-links=wheels -r requirements.txt`).*

---

### Step 4: Configure Production `.env`, PostgreSQL & Master Encryption Key
1. Copy the template configuration file:
   ```powershell
   Copy-Item C:\NexusOrchestrator\.env.example C:\NexusOrchestrator\.env
   ```
2. Generate a dedicated 256-bit **Vault Encryption Master Key** and strong signing secrets:
   ```powershell
   .\.venv\Scripts\python.exe -c "from cryptography.fernet import Fernet; import secrets; print('ENCRYPTION_MASTER_KEY=' + Fernet.generate_key().decode()); print('AUTH_SECRET_KEY=' + secrets.token_urlsafe(48))"
   ```
   > **IMPORTANT:** Back up your `ENCRYPTION_MASTER_KEY` in your corporate password vault! It encrypts and decrypts all passwords stored inside the NexusOrchestrator database.
3. Edit `C:\NexusOrchestrator\.env` in Notepad or VS Code with your production values:
   ```ini
   APP_NAME=NexusOrchestrator
   APP_ENV=production
   HOST=0.0.0.0
   PORT=8080
   DEBUG=false
   # HTTPS: section 4 adds SSL_CERTFILE / SSL_KEYFILE. Until then the console answers on this server only.

   # PostgreSQL Production Connection String (sslmode=require encrypts the connection to the database server):
   DATABASE_URL=postgresql+psycopg2://scheduler_app:YourStrongDbPassword!@postgres-host.corp.local:5432/scheduler_db?sslmode=require

   # Security & RBAC Enforcement:
   ENCRYPTION_MASTER_KEY=<PASTE_GENERATED_FERNET_KEY>
   AUTH_REQUIRED=true
   AUTH_SECRET_KEY=<PASTE_GENERATED_AUTH_SECRET>
   # Leave blank to have a random admin password generated on first start (saved to
   # .initial_admin_password.txt in the install folder; it is not written to the service log). No operator/viewer accounts are seeded; create them in Users.
   DEFAULT_ADMIN_PASSWORD=<SET_INITIAL_ADMIN_PASSWORD>
   # Only if this server runs jobs for a primary scheduler (or dispatches to agents). The agent endpoint is
   # DISABLED unless AGENT_MODE_ENABLED=true and the secret is >=16 chars (use secrets.token_urlsafe(32)).
   # Agents must have HTTPS on (section 4): the primary contacts them over https:// and verifies the certificate.
   # On the primary, AGENT_SECRETS=host1=secretA;host2=secretB gives each agent its own secret.
   AGENT_MODE_ENABLED=false
   AGENT_SHARED_SECRET=<SET_SHARED_AGENT_SECRET>

   # Optional explicit executable paths:
   WINSCP_PATH=C:\Program Files (x86)\WinSCP\WinSCP.com

   # Optional SMTP Relay for Job & Client Error Alert Emails:
   SMTP_HOST=smtp.corp.local
   SMTP_PORT=25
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

Choose **Option A (NSSM Windows Service — Recommended)** or **Option B (Windows Boot Scheduled Task)**:

#### Option A (Recommended): Native Windows Service via NSSM (`services.msc`)
Runs continuously in the background from server boot, automatically restarts if the process ever crashes, and rotates service stdout/stderr logs:
```powershell
New-Item -ItemType Directory -Path "C:\NexusOrchestrator\logs" -Force | Out-Null

# Register service
nssm install NexusOrchestrator "C:\NexusOrchestrator\.venv\Scripts\python.exe" "C:\NexusOrchestrator\run.py"
nssm set NexusOrchestrator AppDirectory "C:\NexusOrchestrator"
nssm set NexusOrchestrator DisplayName "NexusOrchestrator Automation Platform"
nssm set NexusOrchestrator Description "Enterprise Script Orchestration, File Triggers, and Batch Queue Engine"
nssm set NexusOrchestrator Start SERVICE_AUTO_START

# Configure Rotating Service Logs (10 MB rotation)
nssm set NexusOrchestrator AppStdout "C:\NexusOrchestrator\logs\service-stdout.log"
nssm set NexusOrchestrator AppStderr "C:\NexusOrchestrator\logs\service-stderr.log"
nssm set NexusOrchestrator AppRotateFiles 1
nssm set NexusOrchestrator AppRotateBytes 10485760

# Optional: Run under dedicated Active Directory Domain Service Account
# nssm set NexusOrchestrator ObjectName "CORP\svc_nexus_orch" "ServiceAccountPasswordHere"

# Start the Windows Service
Start-Service NexusOrchestrator
Get-Service NexusOrchestrator
```

#### Option B: Built-In Windows Boot Scheduled Task (Zero Third-Party Tools)
If NSSM is not installed, run the included PowerShell registration script to register an automatic boot-time task (`-AtStartup`):
```powershell
cd C:\NexusOrchestrator
.\setup_windows_startup.ps1 -InstallMode AtStartup
Start-ScheduledTask -TaskName "NexusOrchestrator"
```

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
2. Writes `certs\server.crt` and `certs\server.key`, restricts the folder to SYSTEM, Administrators and the installing account, and sets `SSL_CERTFILE` / `SSL_KEYFILE` in `.env`.
3. Tells you to restart the service: run `.\restart_nexus.ps1` (or restart the Windows service). Users then browse to **`https://<SERVER_FQDN>:8080`**.

With a self-signed certificate, browsers warn until the certificate is trusted (import `certs\server.crt` into *Trusted Root Certification Authorities* by Group Policy, or use a certificate from your corporate CA). Remote worker agents verify certificates: give agents a CA-issued certificate, or set `AGENT_CA_BUNDLE` on the primary to the PEM file that signed them.

### Option B: IIS reverse proxy on port 443

Use this for a friendly name on port 443 with a corporate certificate. Set `HOST=127.0.0.1` and `TLS_TERMINATED_BY_PROXY=true` in `.env` (the second setting tells the app that browsers arrive over HTTPS, so it sends the HSTS header).

### Not recommended: plain HTTP

`ALLOW_INSECURE_HTTP=true` in `.env` makes the service answer the network over plain HTTP, as versions before this one did. Passwords and session tokens then cross the network unencrypted, and the console shows a permanent warning. Use it only on an isolated lab network.

> **Upgrading an existing install:** servers installed before this version served plain HTTP on port 8080. After upgrading they answer on `localhost` only until you run `enable_https_windows.ps1` (users then use `https://` instead of `http://`), configure Option B, or set `ALLOW_INSECURE_HTTP=true`. Scheduled jobs are not interrupted.

### Option B steps

To serve NexusOrchestrator on **`https://scheduler.yourcompany.com` (Port 443)** using a corporate TLS certificate:
1. Install **IIS** on the Windows Server along with the **IIS URL Rewrite** and **Application Request Routing (ARR)** modules.
2. In `.env`, set `HOST=127.0.0.1` so Uvicorn listens only locally while IIS handles external TLS.
3. In **IIS Manager**:
   - Open **Application Request Routing Cache** &rarr; *Server Proxy Settings* &rarr; check **Enable proxy**.
   - Create an IIS Site bound to `https` (`443` or custom HTTPS port such as `8090`) with your server's FQDN SSL certificate.
   - Add an Inbound URL Rewrite Rule forwarding `(.*)` to `http://127.0.0.1:8080/{R:1}` (or `http://127.0.0.1:8091/{R:1}` if running behind custom ports).
   - **Important:** When opening a custom HTTPS port in a browser (e.g. `:8090`), always include **`https://`** and the server's full FQDN (`https://server.domain.com:8090/`)—browsers default custom ports without `https://` to plain `http://`, which IIS `HTTP.sys` resets on an SSL-bound port.

---

## 4a. Job isolation (keep jobs away from the server's keys)

A job is code written by whoever is allowed to edit jobs. If it runs under the service's own account, or if the install folder is readable by ordinary users, a job can read `.env`, the vault master key, the sign-in signing key and the database, and so reach every stored credential regardless of the author's role. Do all four steps on a production server. **Vault & Access Control > Job isolation** in the console shows which are still open, and the same findings are logged at each start.

1. **Run the service under its own account, not SYSTEM.**
   ```powershell
   .\setup_windows_startup.ps1 -ServiceAccount "CORP\svc_nexus_orch" -ServicePassword "<password>"
   ```
   (or set the account on the Windows service: `nssm set NexusOrchestrator ObjectName CORP\svc_nexus_orch <password>`). With SYSTEM, every job that runs as the service owns the whole machine.

2. **Lock down the install folder.** As Administrator:
   ```powershell
   .\scripts\lock_down_install_folder.ps1 -ServiceAccount "CORP\svc_nexus_orch" -JobAccount "CORP\svc_nexus_jobs"
   ```
   The folder stops inheriting permissions from `C:\`; Administrators and SYSTEM get Full control and the service account Modify; the program (`app\`, `.venv\`, `run.py`) becomes read-only for the service account; the job account gets Read & Execute on `scripts\`, `temp\` and `.venv\` only, and nothing on the folder itself. Add `-JobWritableFolder D:\Jobs\Out` for folders jobs write to, `-WhatIf` to preview. Run it again after an upgrade that replaces files. Undo with `icacls C:\NexusOrchestrator /reset /T /C`.

3. **Give jobs their own account.** Store `CORP\svc_nexus_jobs` in the Vault as a *Domain Account* credential (say `Job Runner`), then in `.env`:
   ```ini
   JOB_DEFAULT_RUN_AS_CREDENTIAL=Job Runner
   ```
   Local jobs that name no Run-As account now run as that account. A job or Client Folder can still name a different Run-As account.

4. **Enforce it.** Once jobs run correctly:
   ```ini
   JOB_RUN_AS_REQUIRED=true
   JOB_ENV_MODE=allowlist
   JOB_SCRIPT_ROOTS=D:\Jobs;E:\ClientScripts
   ```
   `JOB_RUN_AS_REQUIRED` refuses any local job that would still run as the service (no Run-As account, a simulated one, or the service's own account); the run fails with the reason instead of starting. `JOB_ENV_MODE=allowlist` passes jobs only standard system variables (add more with `JOB_ENV_ALLOW`). `JOB_SCRIPT_ROOTS` limits script files to those folders plus `scripts\` and each Client Folder's script folder.

> **Limits.** Jobs that run on the scheduler host under Linux or in a container always share the server's account; run those on a separate worker instead. The master key file is protected by machine-scope DPAPI, which any account that can read the file can unwrap, so step 2 is what protects it. A job can always use the credentials attached to it: attach only what it needs.

---

## 5. Post-Installation Verification, Backups & Upgrades

### Verify Service Health
```powershell
Invoke-RestMethod -Uri "http://localhost:8080/health"    # before HTTPS is on
# After enable_https_windows.ps1 (use the server's name so the certificate matches):
# Invoke-RestMethod -Uri "https://<SERVER_FQDN>:8080/health"
```
Expected response:
```json
{"status": "ok", "app": "NexusOrchestrator", "version": "2.4.0"}
```
Then open **`https://<SERVER_FQDN>:8080`** (or `http://localhost:8080` on the server itself if HTTPS is not on yet, section 4), sign in with `admin` (the password you set in `DEFAULT_ADMIN_PASSWORD`, or the random one saved to `.initial_admin_password.txt` in the install folder on first start; delete that file afterwards), create your other users under **Vault & Access Control**, and generate a `credential_rotator` API key if connecting external AD password rotation.

### Backup Checklist
1. **Encryption Master Key:** Store `ENCRYPTION_MASTER_KEY` (from `.env` or `.master.key`) in your enterprise secret vault — without it, encrypted credentials in the DB cannot be decrypted during disaster recovery.
2. **Database:** Enable automated nightly `pg_dump` backups for PostgreSQL (or snapshot `scheduler.db` if using SQLite).
3. **Disk Scripts:** Back up `C:\NexusOrchestrator\scripts` and any Customer script directories (`D:\Jobs\...`).

### Zero-Friction Upgrade Procedure (Git Pull or Clean File Copy)
* **Via Git on Server:**
  ```powershell
  cd C:\NexusOrchestrator
  git pull origin main
  .\install_windows_server.ps1
  ```
* **Via File Copy from Workstation (Preserving Server `.env`, `.master.key` & `scheduler.db`):**
  Run `.\prepare_server_copy.ps1` on your workstation first, then copy ONLY `dist\NexusOrchestrator_Update\*` into `C:\NexusOrchestrator` (or `D:\NexusOrchestrator`) and run `.\install_windows_server.ps1`. Never copy a workstation's `.master.key`, `.env`, or `.venv` onto a production server.
*(Database schema migrations run automatically on startup without overwriting existing jobs, queues, customers, or encrypted credentials).*
