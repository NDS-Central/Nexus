# NexusOrchestrator FAQ (generated from the Help tab; do not edit by hand)

## [operations] Why do some job rows appear dimmed/dark with a PAUSED tag?

Jobs whose schedule is paused (`is_enabled = false`) render at reduced brightness so operators can immediately distinguish paused jobs from active schedules. You can still click the job name or the **Edit ()** button to inspect/modify settings, click **Run** to trigger a one-off manual run while keeping the schedule paused, or click the amber **Resume ()** icon under Actions to activate the schedule at full brightness.

## [operations] How do I filter by one or multiple Client Short Codes, and can I sort the table columns?

Yes! Every job displays its Client **Short Code** in the first column. To filter:

• **Pick 1 or Multiple Short Codes:** Open the **Short Codes** dropdown in the toolbar to check one or several client codes (or click one or multiple Client Folder pills along the top bar; click **All Folders** to reset).

• **Sort Any Column:** Click any column header (Short Code, Job, Type & Target, Batch Queue, Schedule & Days, Next Run, or Status) to toggle ascending/descending sort. Sorting by **Status** places `RUNNING` and `WAITING (QUEUED)` jobs right at the top.

## [operations] How do Error Alert Emails and SMS Text Messages work when both a Client Folder and a Job have recipients?

NexusOrchestrator uses automatic **Job → Client Fallback** routing independently for both **Email** and **SMS Text Messages** whenever a job fails or times out (after any configured retries):

1. **Job-Level Override First:** If the job itself has an Error Alert Email or Error Alert SMS Number configured (comma-separated for multiple), that channel notifies the job's recipient(s).

2. **Client-Level Fallback Second:** If either field is left blank on the job, that channel automatically falls back to the **Client Folder's Error Alert Email / SMS Number(s)**.

Configure Email via `SMTP_HOST` in `.env` or Vault credential `SMTP_RELAY`. Configure SMS via `SMS_PROVIDER` (`twilio`, `webhook`, or `smtp_gateway` carrier Email-to-SMS) in `.env` or Vault credential `SMS_GATEWAY`. Click the Email or SMS badge on any job row to test routing and delivery.

## [operations] How do I prevent frequent file-mover or FTP-polling jobs from piling up thousands of execution logs?

Every job enforces automatic **Execution Log Retention** across two dimensions—**Keep Logs (Days)** and **Max Log Runs Kept (Iterations)**—using **Job Override → Client Folder Default → System Default** (`30 days / 200 runs` in `.env`):

• **High-Frequency File Movers:** Edit the job and set Max Log Runs Kept to e.g. `50` (and/or Keep Logs (Days) to `3`). Immediately after each run finishes, any finished logs beyond the newest 50 iterations are pruned automatically—never touching active `RUNNING` or `WAITING (QUEUED)` runs.

• **Client-Wide or Unlimited:** Set defaults for an entire Client Folder in Customers & Defaults, click **Enforce Retention** in Execution History at any time, or enter `0` for unlimited retention.

## [scheduling] How do Multi-Step Job Workflows (DAG Chains) and SLA Watchdog Alerts work?

• **Multi-Step Workflows (DAG):** In any job's modal, select downstream jobs under **On Success** (e.g. SFTP Poll → Import → Archive) or **On Failure/Timeout** (e.g. rollback/cleanup). Downstream jobs receive `$env:PARAM_UPSTREAM_JOB_NAME`, `$env:PARAM_UPSTREAM_RUN_ID`, and `$env:PARAM_UPSTREAM_FILE` automatically, and saving a job validates against circular loops.

• **SLA Watchdogs:** Set Long-Running SLA Warning (Sec) to receive an Email/SMS alert when a job runs longer than expected **without killing it**, and/or set Daily SLA Completion Deadline (HH:MM) (e.g. `06:30`) to alert if no `SUCCESS` run has finished by that time on an allowed business day.

## [scheduling] Can I build a job flow, so one job runs after another finishes (job chaining / dependencies)?

Yes. NexusOrchestrator supports **job flows** (also called job chains, dependencies or workflows) with **On Success** and **On Failure** links:

1. Open the **upstream** job (the one that runs first) and click **Edit**.

2. Find the **Multi-Step Workflow Chains (DAG) & SLA Watchdog Alerts** section.

3. Under **On-Success Workflow Chain**, check the jobs to start automatically when this job exits with code `0` (e.g. SFTP Poll → Import → Archive).

4. Under **On-Failure Workflow Chain**, check the cleanup or recovery jobs to start if this job fails or times out (after its retries are used up).

5. Save. Repeat on the next job to extend the flow (A → B → C). Downstream jobs can also have their own schedule, or be set to manual so they run only as part of the flow.

**What downstream jobs receive:** the upstream job's id, name, run id and final status (`success`, `failed` or `timeout`), plus the triggering file if there was one, as `PARAM_UPSTREAM_JOB_ID`, `PARAM_UPSTREAM_JOB_NAME`, `PARAM_UPSTREAM_RUN_ID`, `PARAM_UPSTREAM_STATUS` and `PARAM_UPSTREAM_FILE` (PowerShell: `$env:PARAM_UPSTREAM_JOB_NAME`).

**Good to know:** saving a job is rejected if the chain would loop back on itself (A → B → A) or points to a job that does not exist. Each job lists its own downstream jobs; there is no single screen that draws the whole flow, so keep a note of your chains. A downstream job is skipped if it is paused/disabled or its Client Folder is paused, a run you cancel by hand triggers nothing, and each downstream job still goes through its own Batch Queue.

## [operations] Can I watch live console output, kill a stuck job, schedule Maintenance Blackouts, or sign in with Active Directory?

Yes—all four are built into v2.3.0:

• **Live Tail & 1-Click Stop:** Click **Live** / **Live Tail** on any running job to stream real-time `stdout`/`stderr` (via WebSocket + HTTP fallback compatible with IIS Reverse Proxy), or click the red **Stop** button to terminate the entire OS process tree immediately. While a job is still running the console shows the most recent 200,000 characters; the full stored log appears when it finishes.

• **Maintenance Blackout Windows:** Add Weekly or One-Time blackout windows in Queues, Holidays, Blackouts & Vars to hold due jobs during server patching and release them automatically when maintenance ends.

• **Active Directory / OIDC SSO & Client Scopes:** Map AD groups/users in Vault & Access Control to roles and optional **Client Folder Scopes** so teams only access their own client folders.

## [remote_scripts] If NexusOrchestrator is installed on "Server 1", can it run jobs on "Server 2"? How does that work?

Yes—only **Server 1** needs the database, web dashboard, and scheduler service. Set **Target Server = Server2** (either as the Client Folder's default server or per job) and pick one of three built-in execution modes:

• **Remote WinRM (Agentless Windows-to-Windows):** Uses native PowerShell Remoting (`Invoke-Command -ComputerName Server2` over Kerberos/HTTPS). Nothing needs to be installed on Server 2—just standard Windows Remoting enabled.

• **Remote Nexus Agent (HTTP/HTTPS Worker):** Runs PowerShell, Batch, Python, Bash, or Perl on Server 2 via an authenticated `X-Agent-Secret` worker call—ideal across non-domain subnets or firewalls. **Disabled by default:** on Server 2 set `AGENT_MODE_ENABLED=true` and a strong `AGENT_SHARED_SECRET` (16+ characters, not a placeholder) in `.env`, and put the same secret in Server 1's `.env`. Generate one with `python -c "import secrets; print(secrets.token_urlsafe(32))"`.

• **Remote OpenSSH:** Runs Bash, Perl, Python, or shell scripts over SSH (`TCP 22`) on remote Linux/Unix or OpenSSH-enabled Windows hosts.

## [remote_scripts] Which scripting languages and file transfer tools are supported?

Six native script types are supported out of the box:

• **PowerShell (`.ps1`)** — Windows PowerShell 5.1 & PowerShell 7 (`pwsh`), including internal **WinSCP** FTP/FTPS/SFTP polling (`scripts/sample_winscp_ftp_poll.ps1`).

• **Windows Batch (`.bat / .cmd`)** — Native `cmd.exe` batch processing. Arguments containing spaces or symbols are quoted for you; read them in the script as `"%~1"`, `"%~2"`.

• **Python (`.py`)** — Unbuffered Python 3 execution.

• **Bash (`.sh / .bash`)** — Auto-detects Git Bash / MSYS2 on Windows and `/bin/bash` on Linux, with automatic CRLF-to-LF line-ending normalization.

• **Perl (`.pl`)** — Auto-detects Strawberry Perl, ActivePerl, Git/MSYS2 Perl, or `/usr/bin/perl`.

• **POSIX Shell (`.sh`)** — Standard Bourne/POSIX shell scripts.

## [remote_scripts] Do scripts have to be stored inside the database, or can they stay on the hard drive / network share?

Your choice per job! Selecting **Hard Drive File Path** stores zero script code in the database—the scheduler executes your `.ps1`, `.bat`, `.py`, `.sh`, or `.pl` file directly from the Client's default script folder, local drive (e.g. `D:\\Jobs\\ClientA\\sync.ps1`), or corporate UNC share (`\\\\fileserver\\scripts\\import.ps1`). Selecting **Inline Code** stores the script body inside the database for self-contained portable jobs.

## [security] What level of encryption is used to protect Domain Account passwords, FTP logins, and keys?

The Credential Vault uses federal/enterprise-grade cryptography:

• **Vault Cipher:** **AES-256-GCM Envelope Encryption** (NIST SP 800-38D). Every stored secret generates its own unique random **256-bit Data Encryption Key (DEK)** + 96-bit nonce, and each DEK is wrapped with AES-256-GCM under a 256-bit `HKDF-SHA512` Key-Encryption-Key.

• **OS Master Key Protection (Windows DPAPI):** On Windows Server, the Master Key is wrapped using `Crypt32.dll` Machine-Bound **Windows DPAPI** (`dpapi:...`), so even if both the database and key file were copied off the server, secrets cannot be decrypted on another machine.

• **User Passwords & Tokens:** `600,000`-iteration `PBKDF2-HMAC-SHA256` password hashes, `SHA-256` hashed API keys, `HMAC-SHA512` session tokens, and automatic `***REDACTED***` scrubbing of secrets from job console logs.

## [security] How do we update Windows Domain Account passwords automatically when Active Directory or CyberArk rotates them?

Generate a least-privilege `credential_rotator` API Key in **Vault & Access Control** (which can only rotate passwords and cannot view jobs or reveal secrets), then call:

`PUT /api/credentials/by-name/{CredentialName}/rotate-password` or run `.\\scripts\\rotate_domain_password.ps1`. Every customer folder and job referencing that Vault credential immediately uses the new password on its very next run without editing a single job.

## [security] How do I create authorized users, and what can each role do?

An **admin** creates users in **Vault & Access Control** (Scheduler Access Control & API Keys): enter a username, password (at least 12 characters; use a long passphrase), a role, and optionally limit the user to one **Client Folder**. Via API: `POST /api/auth/users` with `{"username": "jsmith", "password": "...", "role": "operator", "allowed_customer_ids": [3]}`.

• **admin:** everything, including users, credentials (reveal/manage) and the audit log.

• **operator:** run, create and edit jobs, queues, customers, holidays and variables, and use credentials—but cannot reveal or manage them.

• **viewer:** read-only (also required to open the PDF manual and overview video, which need sign-in).

• **auditor:** read-only like a viewer, plus the audit log: can filter it, export it as CSV, export the run ledger and verify that no entry was edited or removed. Cannot change anything.

• **credential_rotator:** only the password-rotation API; meant for automation.

• **job_author:** creates and edits jobs, queues, customers, holidays and variables, but cannot run jobs.

• **job_runner:** runs, pauses and stops existing jobs, but cannot change them. Running a job through an active blackout window or a paused Client Folder is refused unless the role also has the `override_blackout` permission (admin and operator), and then a reason is asked for and recorded.

• **job_approver:** reviews and approves or rejects other people's changes; cannot write or run jobs.

The console shows each person only the buttons their role can use; the server checks every request again whatever the page shows.

The last three split what **operator** combines, so writing, approving and running a job can be given to different people (see “How do I see who changed a job, and require a second person to approve changes?”).

**Domain users:** choose provider `active_directory` with no password; they sign in as `DOMAIN\\user`. You can also map AD groups to roles under SSO mappings. **Automation:** create an API key on the same screen and send it as an `X-API-Key` header.


**Is sign-in on?** Yes, unless `.env` says `AUTH_REQUIRED=false` in so many words. With sign-in off anyone who can reach the server is treated as an administrator, so the server then listens on this machine only and logs a warning at startup. Admins and auditors can open the audit log.

## [security] Can a job read the server's own passwords and keys, and how do I stop it?

A job is code written by whoever may edit jobs. If it runs under the scheduler's own Windows account, or the install folder is readable by ordinary users, it can read `.env`, the vault master key, the sign-in signing key and the database. Administrators see the current state under **Vault & Access Control → Job isolation** (each item says what to do), and the same findings are logged at every start.


**On a Windows server, in this order:**

1. **Service account:** run the scheduler under its own account, not SYSTEM (`.\\setup_windows_startup.ps1 -ServiceAccount "CORP\\svc_nexus_orch" -ServicePassword "..."`).

2. **Folder permissions:** as Administrator run `.\\scripts\\lock_down_install_folder.ps1 -ServiceAccount "CORP\\svc_nexus_orch" -JobAccount "CORP\\svc_nexus_jobs"`. Only Administrators, SYSTEM and the service account can then read the folder; the program files become read-only for the service; the job account gets only `scripts`, `temp` and the Python interpreter. Add `-WhatIf` to preview.

3. **Job account:** store a low-privilege account in the Vault and set `JOB_DEFAULT_RUN_AS_CREDENTIAL=<its name>`. Local jobs that name no Run-As account then run as it.

4. **Enforce:** `JOB_RUN_AS_REQUIRED=true` refuses any local job that would still run as the service (the run fails with the reason and the script is not started). `JOB_ENV_MODE=allowlist` passes jobs only standard system variables. `JOB_SCRIPT_ROOTS=D:\\Jobs;E:\\Scripts` limits script files to those folders.


All four settings are off by default so that an upgrade changes nothing until you choose to. **Limits:** running a job as another account exists only on Windows; on Linux or in a container, local jobs share the server's account, so run them on a separate worker (remote agent, SSH or WinRM). A job can always use the credentials attached to it, so attach only what it needs.

## [operations] Why was a run refused with "The run was not started"?

The scheduler stops a run rather than quietly doing something other than what the job says. The run fails at once, the script is not started, and the reason is in the run's error message:


**No target server:** the job runs remotely (WinRM, SSH or remote agent) but neither it nor its Client Folder names a server. It used to run on the scheduler's own host instead. Enter the server, or set the job to run locally.

**Unknown execution mode:** a misspelt mode. Choose local, remote_winrm, remote_ssh or remote_agent.

**Working directory not found:** the folder on the job or its Client Folder does not exist or cannot be reached (for example a network share that is down). The script used to run in another folder, where its relative paths pointed at the wrong files.

**Run-As account cannot be applied:** the job has a Run-As account but this host cannot start a program as another account (Linux, containers, Cloud Run), or the credential is a simulated test one on a production server. Run the job on a remote server, remove the Run-As account, or set `JOB_RUN_AS_ALLOW_FALLBACK=true` to let it run as the server's own account.


**"Ran as" in the run record** is the account that really ran the job, not the one that was asked for. **Missed runs** (a schedule that passed while the server was down and was not caught up) send the same alert as a failure; turn that off with `ALERT_ON_MISSED_RUNS=false`. If a job fails or is missed and nobody is set to be told, the audit trail records `JOB_ERROR_ALERT_NO_RECIPIENT`. `/health` answers 503 when the database cannot be reached or the scheduler has stopped checking schedules.

## [security] How do passwords, sign-out, sessions and API keys behave?

**Passwords (local accounts):** at least 12 characters (`PASSWORD_MIN_LENGTH`), the same rule when an account is created, reset or changed. When an administrator sets or resets a password, the person must choose their own at the next sign-in; until then nothing else works. Anyone signed in with a local account can change their password from the user button in the top bar (**Change my password**). Directory (AD / OIDC) accounts change theirs in the directory.


**Sessions:** a sign-in lasts 12 hours (`SESSION_LIFETIME_HOURS`). **Sign Out** ends the session on the server, not just in the browser, and ends that account's sessions in other browsers too. Changing an account's password, role, Client Folder restriction or active status also ends its sessions at once. A session that is not used is ended after the idle time the server sets (shown in the sign-in dialog); the page's own background refresh does not count as use. The page keeps the session only for the browser tab it was opened in, and when a session ends (sign-out, expiry, inactivity) everything the previous user had on screen is cleared.


**The last administrator:** the last active administrator who can see every Client Folder cannot be deleted, disabled, demoted or restricted, so the console can always be managed. The built-in `admin` account can be disabled or removed once another full administrator exists.


**API keys:** a new key expires after 90 days unless you enter another number of days (at most 365; `API_KEY_DEFAULT_DAYS`, `API_KEY_MAX_DAYS`). **Rotate** gives a key a new secret and a fresh lifetime while keeping its name, role and restriction; the old secret stops working immediately. **Revoke** stops a key for good; it stays in the list, greyed out, as a record, and its name cannot be reused. Keys cannot carry the admin role unless `API_KEY_ALLOW_ADMIN_ROLE=true`. Send a key in the `X-API-Key` header only; keys and session tokens are not accepted in a web address. Keys created before this version keep working and have no expiry until rotated.


**Client Folder restrictions:** people limited to particular Client Folders cannot manage users, API keys, directory mappings or read the audit trail, and can only reach the credentials their own folders' jobs use. With directory mappings, the folders come from the rules that grant the person's highest role; a lower role's wider reach does not widen it.

## [security] Why can I only open the console on the server itself (localhost), and how do I turn on HTTPS?

The console carries passwords, session tokens and revealed vault secrets, so it is offered to other machines **only over HTTPS**. If the server has no certificate and no HTTPS proxy is declared, it listens on `127.0.0.1` only: it still runs every scheduled job and you can open it on the server itself at `http://localhost:8080`, where a red **Connection security** banner explains this. The same message is written to `logs/nexus_server.log` at startup.


**To let other machines connect, do one of these, then restart the service:**

1. **Turn on HTTPS in the app (simplest on Windows):** run `.\enable_https_windows.ps1` as Administrator. It uses a trusted certificate from the server's certificate store if one can be exported, otherwise it creates a self-signed one valid for about 13 months (run the script again to renew), and sets `SSL_CERTFILE` / `SSL_KEYFILE` in `.env`. Restart the service afterwards (`.\\restart_nexus.ps1`). Users then browse to `https://SERVER:8080`.

2. **Put an HTTPS proxy in front** (IIS with ARR, a load balancer, Cloud Run): keep the app on `HOST=127.0.0.1` where the proxy is on the same server, and set `TLS_TERMINATED_BY_PROXY=true` so the app knows browsers arrive over HTTPS.

3. **Accept plain HTTP (not for production):** set `ALLOW_INSECURE_HTTP=true`. The banner stays as a warning.


**Remote worker agents** follow the same rule: an agent target with no scheme is contacted over `https://` and its certificate is verified (set `AGENT_CA_BUNDLE` to your internal CA's PEM file if needed). An `http://` target fails with a clear error unless `AGENT_ALLOW_INSECURE_HTTP=true`. Requests to agents are signed, so the agent secret itself is never sent, and you can give each agent its own secret with `AGENT_SECRETS=host1=secretA;host2=secretB` on the primary (each agent keeps its own value in `AGENT_SHARED_SECRET`). Upgrade agents before the primary: a new agent still accepts an older primary, but an older agent does not understand signed requests. Every execution and every rejected request is written to the agent's own audit log.


**PostgreSQL:** add `?sslmode=require` (or `verify-full` with a CA file) to `DATABASE_URL` when the database is on another server.

## [security] How do I see who changed a job, and require a second person to approve changes?

**Version history (always on).** Every create, edit, restore and delete of a job is kept as a numbered version with the complete definition, who made the change, when, and a SHA-256 fingerprint of the script. On the **Jobs** tab click the **history** button (clock icon) on a job to list its versions, view exactly what changed (scripts are shown line by line) and **Restore** an earlier version. A restore is itself a new version; nothing is ever removed, and the history of a deleted job is kept. Every run records the version it used. Via API: `GET /api/job-changes/jobs/{id}/versions`.


**Approval by a second person.** On by default when `APP_ENV=production`; set `JOB_CHANGE_APPROVAL_REQUIRED=true` or `false` in `.env` to choose, and restart. While it is on, creating, editing, restoring or deleting a job does **not** take effect: it is saved as a **change request**, and a banner on the Jobs tab shows how many are waiting. The **Change requests** button on the Jobs tab opens the list at any time, including requests already approved, rejected or withdrawn, and the history of deleted jobs. A different person with the `approve_jobs` permission (roles **admin** and **job_approver**) opens a request, sees the before and after (credentials, folders, queues and downstream jobs are shown by name), and clicks **Approve and apply** or **Reject**. If a script comparison is too long to show in full, the dialog says so and the approver must read the complete before and after text and tick a box before approving. The approval is tied to what was shown: if the request or the job changed since it was opened, it is refused and shown again. Nobody can approve their own request, administrators included, and the attempt is audited. The person who made a request can withdraw it. If the job changes while a request is waiting, the request is set aside and must be submitted again. The version history then shows both the author and the approver.


**Separating duties.** Give authors the **job_author** role (change, not run), operators-on-shift the **job_runner** role (run, not change) and reviewers **job_approver**. The existing **operator** role still does both writing and running; it cannot approve.


**Limits to know.** The setting is in `.env` on purpose so it cannot be switched off from the console. Changes to Client Folders, variables, queues, blackout windows and holiday calendars can be held for approval in the same way; when one is, the console says “sent for approval” and the request appears in the same list. Script files on disk are not held for approval. You need at least two people who can sign in, one of them able to approve; with sign-in switched off everyone is the same user and nothing can be approved.

## [security] What is the first-run admin password, and what happens after repeated failed sign-ins?

**First run:** a brand-new install creates only the `admin` account with a **random password**, saved to `.initial_admin_password.txt` in the install folder (delete that file after signing in). It is also shown on screen when the server is started by hand in a console window, but it is never written to service or container logs. On Google Cloud Run the deploy script keeps it in the `scheduler-admin-password` secret. Set `DEFAULT_ADMIN_PASSWORD` in `.env` to choose your own; well-known values such as `Admin123!` are ignored. No operator or viewer accounts are created for you.

**Lockout:** 5 failed sign-ins for the same IP address and username lock that pair out for 15 minutes (HTTP 429), even with the correct password. Tune with `LOGIN_MAX_FAILURES` and `LOGIN_LOCKOUT_SECONDS`. Other users are not affected.

**Other protections:** `AUTH_SECRET_KEY` is generated automatically if unset; the live-log WebSocket requires sign-in; browsers on other websites are blocked unless listed in `CORS_ALLOWED_ORIGINS`.

**Upgrading an existing server?** Its old database keeps the old accounts. Run `.\\scripts\\upgrade_server_security.ps1 -DryRun` on the server first (it backs up, rotates default passwords and fixes `.env`), then run it without `-DryRun`.

## [operations] Why was my schedule rejected, and how can I find jobs that never run?

Schedules are checked when a job is created or edited, and invalid ones are rejected with a message instead of silently never firing:

• **Cron:** a valid 5-field expression, e.g. `0 8 * * 1-5` (`61 * * * *` is rejected).

• **Interval:** a positive duration such as `30s`, `15m`, `2h`, `1d`, or plain seconds (`0m` and `-5m` are rejected).

• **Daily:** 24-hour `HH:MM` from `00:00` to `23:59` (`25:99` is rejected).

• A value is required for cron, interval and daily jobs; manual and file-watch jobs need none.

To audit an existing database for jobs that were saved before this check, run `python scripts/check_job_schedules.py path/to/scheduler.db` (read-only).

## [scheduling] How do Single-Thread vs. Multi-Thread Batch Queues prevent jobs from overloading a server?

Assigning resource-heavy jobs to **Single-Thread-Serial** (`max_concurrency = 1`) enforces strict First-In-First-Out (FIFO) execution—if 5 jobs trigger at once, 1 runs and 4 wait cleanly as `WAITING (QUEUED)` without overloading CPU/database locks. Fast polling or independent jobs assigned to **Default-MultiThread** run concurrently in parallel without waiting behind long batch jobs. You can also create custom queues per target server or per client.

## [scheduling] Can Software 1 jobs run on holidays while Software 2 jobs skip holidays or move to the next business day?

Yes—Holiday Calendars are opt-in per Client Folder or per Job:

• **Software 1 workflows:** Set Holiday Calendar to **None (Ignore Holidays)** so jobs continue running on holidays.

• **Software 2 workflows:** Attach **US Federal & Business Holidays** (or a custom calendar) and choose either **Skip Run on Holiday** or **Defer to Next Business Day**.

Combine this with the **M–F Weekdays** preset (or specific day checkboxes like `Mon, Wed, Fri`) for exact business-day scheduling.

## [scheduling] What happens to a once-a-day job if the Windows Server is rebooting or offline at its scheduled run time?

NexusOrchestrator records a persistent engine heartbeat in the database. As soon as the service starts back up, it detects the offline window and applies each overdue job's **Server Downtime / Missed Policy**:

• **Catch Up: Run Once Immediately** (default — ideal for critical daily extracts/imports so a missed run executes once right on recovery).

• **Catch Up Only Within 4h Grace** (runs if recovery is within the grace window; skips if stale).

• **Skip & Log as 'Missed' Run** (records an audited `MISSED` entry without executing late).


**Planned stop or restart:** stopping the service ends any job that is still running and records that run as **Cancelled** (server shutdown). It is not re-run automatically, so restart the service when nothing important is in flight.

## [scheduling] How do Customer Default Inheritance, {{VARIABLES}}, and Interactive Runtime Prompts work together?

Define default server names, script/watch/archive folders, domain accounts, queues, error emails, and JSON variables once on the **Client Folder**—any job in that folder inherits them automatically when left blank. Use `{{VAR_NAME}}` tokens in script paths, arguments, or inline code. If you also add **Interactive Runtime Prompt Parameters** on a job, clicking **Run** pops up an input modal asking the operator for values (such as `RunDate` or `BatchMode`), while scheduled runs use the parameter's default value.

## [deployment] How do I run over HTTPS on Windows Server (including Windows Server 2016 or servers with HSTS)?

Two supported options:

1. **IIS Reverse Proxy (Recommended when sharing a Windows Server with existing IIS/HSTS sites):** Keep NexusOrchestrator listening locally on HTTP (e.g. `127.0.0.1:8091`) and add an IIS HTTPS site binding (e.g. port `443` or custom port `8090`) using your server's domain certificate with IIS URL Rewrite + Application Request Routing (ARR) forwarding to `http://127.0.0.1:8091`. Tip: When using a non-443 HTTPS port like `8090`, always include `https://` explicitly in the browser URL. Give the IIS site its own folder that holds only `web.config` (for example `C:\inetpub\nexus-proxy`), not the install folder: the install folder is locked down, so IIS cannot read a `web.config` there and shows `HTTP 500.19` (insufficient permissions). Do not set `SSL_CERTFILE`/`SSL_KEYFILE` when a proxy is in front: the app would then serve TLS itself and IIS's plain-HTTP forwarding would be dropped.

2. **Direct Native TLS:** Set `SSL_CERTFILE` and `SSL_KEYFILE` in `.env` (helper script: `enable_https_windows.ps1`).

## [deployment] Can we switch from SQLite to PostgreSQL or move between Windows Server, GCP, and AWS?

Yes! Local SQLite works out of the box for pilots and single-server deployments, and switching to enterprise **PostgreSQL 15/16** (on-prem Windows/Linux, Google Cloud SQL, or AWS RDS) only requires updating `DATABASE_URL=postgresql+psycopg2://...` in `.env`—startup creates and migrates all tables automatically.


**Backing up SQLite:** while the service runs, the database is three files (`scheduler.db`, `scheduler.db-wal`, `scheduler.db-shm`). Stop the service before copying it, or copy all three together. If the file must live on a network share, set `SQLITE_WAL=false`.

## [remote_scripts] How do I run a .bat file on another server, step by step?

Use **Remote WinRM** (nothing to install on the other server). Example: run `D:\\Scripts\\nightly.bat` on `Server2`.
1. **Prepare Server2 once:** in an administrator PowerShell run `Enable-PSRemoting -Force`. Make sure the account that will run the job is a local administrator there, or a member of **Remote Management Users**. Confirm the batch file exists on Server2.
2. **Check the connection from the scheduler server:** run `Test-WSMan Server2`. If it returns details, the path works (ports 5985/5986 must be open). Use the full server name (FQDN) if the short name fails.
3. **Add the account to the Vault:** Vault & Access Control, add a credential of type **Domain Account** (domain, username, password). This is the "Run As" account.
4. **Create the job:** Script type **Batch**, Execution mode **Remote WinRM**, Target server **Server2**, Run-as credential = the account from step 3. Choose a Client Folder that has no conflicting defaults (see below).
5. **Script:** either give the **path as it is on Server2** (`D:\\Scripts\\nightly.bat`, not a `\\\\Server2\\d$\\...` share path), or paste the batch text into the job. Pasted text is copied to a temporary file on Server2, run with `cmd`, and deleted afterwards. Exit codes and output come back, so a failing batch file shows as Failed.
6. **Test:** click the job's run button. The Execution Log shows which server it ran on. A handy test batch file: `@echo off` then `echo Running on %COMPUTERNAME% at %DATE% %TIME%`.
**Gotchas:** (a) A job inherits the Client Folder's default execution mode, target server and Run-As account unless you set its own. If a run fails with a message about the wrong server or an account, check the Client Folder defaults. (b) Without a Run-As account the job runs as the scheduler's service account, which usually is not allowed on the other server. (c) Set the script type to **Batch** for .bat files, not PowerShell.

## [security] How do I limit a user to certain Client Folders?

Open **Vault & Access Control → Users**. When adding a user, open **Client folders** and tick each client they may work with (tick none for all clients). For an existing user click the pencil icon to change their role, turn the account off, or change their folders. The same picker is on the Active Directory / OIDC mappings, so AD groups get the folders automatically at sign-in.
A folder-limited user can do everything in their own folders: create, edit, run and pause jobs, view logs. Items shared by every client (batch queues, holiday calendars, global variables) are use-only: they can pick them for their jobs but cannot change them. They only see credentials already used by their folders' jobs, and cannot pick any other credential. In job chains they can only pick downstream jobs from their own folders. These limits only apply once sign-in is required (strict authentication).

## [security] How do I edit a credential in the Vault, and how do I set up the email (SMTP) relay?

In **Vault & Access Control**, each credential has an **Edit** (pencil) button. Leave the password blank to keep the current one. To configure email alerts, add a credential of type **SMTP Mail Relay**: host, port (587 with "Use STARTTLS" ticked is typical), login, password, and the From address. The From address must be one the login is allowed to send as. Use **Test email** on a job's email badge to verify. A credential that is still used by a job or a Client Folder cannot be deleted; the message lists what uses it.

## [operations] How do I see the log of a job's current or last run?

On the Jobs page, click the job's **status badge** (Success, Failed, Running, ...). The Execution Log opens for the latest run.


**Very large output is trimmed.** Each run keeps up to 2,000,000 characters of standard output and the same of error output: the start and the end are kept, with a note where the middle was dropped. Raise `MAX_JOB_OUTPUT_CHARS` in `.env` to keep more (0 = no limit).

## [remote_scripts] Can I check a script for syntax errors before it runs?

Yes, for scripts typed into the job (**Inline Code**). Click **Check syntax** under the script box. The script is only read, never run. Problems are listed with their line number; click one to jump to that line. The same check runs when you save, and if it finds errors you are asked whether to save anyway.


• **PowerShell, Python, Bash / Shell:** a real syntax check by the language itself.

• **Windows Batch:** warnings only (unclosed brackets, unbalanced quotes, `goto` or `call` to a label that does not exist), because `cmd.exe` cannot check a file without running it.

• **Perl:** not checked.


**Good to know:** a pass means the script is well-formed, not that its paths, modules or credentials are right, so still do a test run. The check uses the interpreter on the scheduler server; a job that runs on another server may meet a different version there. Scripts kept as files on disk are not checked.

## [security] How does licensing work and how do I apply a license key?

Open **Vault & Access Control → License** and click **Apply / Replace key**, then paste the key from your vendor. The key contains the licensee, the last valid date (or "never expires" for a perpetual license) and the edition, and is digitally signed, so it cannot be altered. A mistyped character is reported by block number. A banner appears 30 days before expiry. After the expiry date there is a 14-day grace period; if enforcement is switched on, scheduled runs then stop until a new key is applied (manual runs still work).
