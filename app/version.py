"""
Single canonical version source of truth for NexusOrchestrator.
Increment APP_VERSION (Semantic Versioning: MAJOR.MINOR.PATCH) and prepend to VERSION_HISTORY on each release.
"""

APP_VERSION = "2.5.3"
RELEASE_DATE = "2026-12-24"


def build_info() -> dict:
    """
    Which build this is: the commit it was made from and when. The packaging step writes app/build_info.json
    (prepare_server_copy.ps1, the Docker build); NEXUS_BUILD_COMMIT in the environment overrides it. A server
    run straight from a working folder has neither and says "unknown", which is itself worth knowing.
    """
    import json
    import os
    from pathlib import Path

    info = {"version": APP_VERSION, "commit": "unknown", "built_at": None}
    try:
        stamp = Path(__file__).resolve().parent / "build_info.json"
        if stamp.is_file():
            loaded = json.loads(stamp.read_text(encoding="utf-8-sig"))
            if isinstance(loaded, dict):
                info["commit"] = str(loaded.get("commit") or "unknown")[:64]
                info["built_at"] = loaded.get("built_at")
    except Exception:
        pass
    env_commit = os.getenv("NEXUS_BUILD_COMMIT", "").strip()
    if env_commit:
        info["commit"] = env_commit[:64]
    return info


VERSION_HISTORY = [
    {
        "version": "2.5.3",
        "date": "2026-12-24",
        "highlights": [
            "A job whose script exits while a program it started keeps running, holding the job's output open, now ends as soon as the script ends. Before, the run stayed open until that program finished or the job's time limit passed, and was then recorded as a timeout. The run now shows a note that a program was left running",
        ],
    },
    {
        "version": "2.5.2",
        "date": "2026-12-23",
        "highlights": [
            "Documentation only, no change to how the server runs: the PDF manual, the overview video and the sell sheet are rebuilt for the 2.5 line. New manual sections cover HTTPS and the IIS reverse proxy (two ports: public HTTPS in front, Nexus on a local-only port), change control with script pinning and write-once revisions, and start-up troubleshooting; the video gains a change-control chapter",
            "The release date shown in the About screen and on the manual cover now matches the release (it still showed the 2.5.0 date)",
        ],
    },
    {
        "version": "2.5.1",
        "date": "2026-12-22",
        "highlights": [
            "Upgrade note: behind a proxy on the same machine (IIS), set TRUSTED_PROXY_IPS or TLS_TERMINATED_BY_PROXY or forwarded client addresses are ignored; behind Cloud Run with IAP set TRUSTED_PROXY_HOPS=2. Windows OpenSSH targets without sh cannot run jobs that carry variables",
            "Sign-in and sessions: OIDC sign-in hands the token over in a short-lived cookie (no inline script); an existing account binds to an OIDC identity only with a verified matching email; password, TOTP and API-key attempts are throttled; sessions are re-checked for key expiry, folder scope and directory changes; Active Directory lookups refuse ambiguous matches",
            "Change control: approvals are tied to the script file as reviewed, a timed pause whose end has passed cannot be approved, new queues are created paused through the normal path, and deleting a credential checks every place it is used",
            "Jobs and secrets: remote runs receive the job's variables, Run-As and WinRM wrapper processes no longer start from job-chosen search paths or folders, the agent endpoint refuses interpreter-control variables, vault credentials are bound to their record, and key and state files are protected on disk",
            "Console: live logs follow the run without duplicate or stale output, the print view shows the current view, sign-out clears help media and status text, and accessibility is improved (tab semantics, dialogs make the page behind them inert, labelled groups, focus is kept when a row is removed, 24 px targets, contrast)",
            "Database: missing columns are added before SQLite tables are rebuilt for AUTOINCREMENT, and the PostgreSQL write-once trigger function is refreshed when it changes",
            "Licensing service: the signing key is reloaded after a rotation, one signing key is enforced in the template, and duplicate or out-of-order payment events cannot shorten or double a licence",
            "Build: CI actions are pinned to commit SHAs, the Docker build verifies the Microsoft package key and requires a pinned base image digest",
        ],
    },
    {
        "version": "2.5.0",
        "date": "2026-12-21",
        "highlights": [
            "Upgrade safety: the database is brought up to the models automatically and checked at start (a missing column now stops the start instead of failing every job query); the schema level and version are recorded, and a database newer than the code is refused",
            "Scheduler: one scheduler is enforced with run ownership (a replaced scheduler cannot overwrite a run the new one took over), a database outage no longer kills running jobs on a single server, schedules and their runs are written in one transaction, interval jobs no longer drift, and SCHEDULER_TIMEZONE sets the time zone schedules are read in",
            "Runs: Stop reaches remote agents, WinRM and SSH targets and Run-As jobs; WinRM PowerShell jobs report their real exit code; a script that leaves a helper running is no longer recorded as a timeout; exit codes and output are stored safely on PostgreSQL; each run records the hash of the script text that actually ran",
            "File triggers: handled files are remembered in their own table (a restart no longer re-processes old files), a file must stop changing for FILE_WATCH_SETTLE_SECONDS, large drops are worked through in batches, and watch / archive folders may not be the server's own folders",
            "Job isolation: the check is on where a job really runs, script folders cannot be widened from a Client Folder, each run gets a private temp folder, Windows jobs run in a Job Object, SSH targets are validated and host keys can be required",
            "Security defaults: sign-in is required unless switched off explicitly; with APP_ENV=production second-person approval, Run-As enforcement and the environment allow-list are on unless the setting says otherwise; the API explorer is off in production; proxy addresses must be named to be believed (TRUSTED_PROXY_IPS)",
            "Evidence: server start and stop, the control settings in force, credential use by jobs, blackout overrides and skipped occurrences are recorded; missed, skipped and license-blocked runs are in the run ledger; /health reports degraded states with HTTP 503",
        ],
    },
    {
        "version": "2.4.0",
        "date": "2026-12-04",
        "highlights": [
            "Security hardening: the remote worker-agent endpoint is now OFF by default (requires AGENT_MODE_ENABLED=true and a strong AGENT_SHARED_SECRET); AUTH_SECRET_KEY is auto-generated when unset; no operator/viewer accounts are seeded and the first-run admin password is random",
            "Added sign-in lockout (5 failures per IP + username = 15 minutes), authentication and folder-scope checks on the live-log WebSocket, opt-in CORS (CORS_ALLOWED_ORIGINS), cross-site request blocking in dev mode, and sign-in required for /api/status and the PDF/video downloads",
            "Job schedules are now validated on create and update (cron, interval, daily) instead of silently never running; scripts/check_job_schedules.py audits existing databases",
            "Added upgrade tooling for existing servers: scripts/upgrade_server_security.ps1 (backup, rotate default passwords, fix .env, restart, health check) and scripts/harden_existing_install.py",
            "Updated PDF manual and FAQ (users and roles, sign-in security, schedule validation); removed the planned-enhancements panel from the About screen; test scripts now run isolated and always delete their test records",
        ],
    },
    {
        "version": "2.3.2",
        "date": "2026-12-04",
        "highlights": [
            "Hardened install_windows_server.ps1 native command execution via cmd.exe 2>&1 stream merging so Windows PowerShell ISE never halts on Python stderr migration warnings",
        ],
    },
    {
        "version": "2.3.1",
        "date": "2026-12-04",
        "highlights": [
            "Updated downloadable PDF User Manual, 10-Chapter Interactive Video Walkthrough Simulator, and 1080p HD Voice-Narrated MP4 Video to cover all v2.1–v2.3 enterprise capabilities",
            "Updated Windows Server Installation Guide & README with IIS custom-port HTTPS guidance, AD/OIDC SSO setup, SMS/Email alerting, Log Retention, DAGs, SLAs, Live Tail/Stop, and Blackout Windows",
        ],
    },
    {
        "version": "2.3.0",
        "date": "2026-12-04",
        "highlights": [
            "Added Multi-Step DAG Job Workflows (On-Success & On-Failure downstream job chains with automatic cycle validation and upstream context variables)",
            "Added SLA Watchdog Alerts (Long-Running Duration Warnings without killing the job + Daily HH:MM Completion Deadline Watchdogs via Email & SMS)",
            "Added Active Directory (Windows LogonUserW / LDAP) & OIDC Single Sign-On + AD Group/User Role Mappings + Client Folder-Scoped RBAC permissions",
            "Added Live Streaming Console Output (WebSocket + SSE + IIS-compatible live tail) and 1-click Stop / Cancel Running or Queued Job button",
            "Added Maintenance / Blackout Windows (Weekly & One-Time windows per Client or Server that hold or skip due jobs without false error alerts)",
        ],
    },
    {
        "version": "2.2.0",
        "date": "2026-12-04",
        "highlights": [
            "Added SMS / Text Message Error Notifications with Job-level override -> Client-level fallback across Twilio, REST Webhook, and Carrier Email-to-SMS Gateways (plus SMS_GATEWAY Vault secret support and 1-click Test SMS badge)",
            "Added configurable Execution Log Retention by Max Days and Max Run Iterations (Job Override -> Client Folder Default -> System Default) with automatic post-run & periodic pruning to prevent frequent file-mover log buildup",
            "Pinned right-hand Actions column (sticky right-0) and widened dashboard layout so Run, Pause, Edit, and Delete buttons stay reachable at all times",
        ],
    },
    {
        "version": "2.1.3",
        "date": "2026-12-04",
        "highlights": [
            "Guarded install_windows_server.ps1 against Windows PowerShell 5.1 stderr NativeCommandError when Python logs migration notices",
        ],
    },
    {
        "version": "2.1.2",
        "date": "2026-12-04",
        "highlights": [
            "Hardened startup Vault AES-256-GCM migration to gracefully skip credentials encrypted under a foreign/previous master key instead of blocking server startup",
            "Added prepare_server_copy.ps1 packaging helper to exclude local .venv, .env, .master.key, and scheduler.db when copying updates to servers",
        ],
    },
    {
        "version": "2.1.1",
        "date": "2026-12-04",
        "highlights": [
            "Preserved custom PORT in existing .env when running install_windows_server.ps1 without -Port",
            "Added clean Scheduled Task / Windows Service stop-before-start handling during upgrades",
        ],
    },
    {
        "version": "2.1.0",
        "date": "2026-12-03",
        "highlights": [
            "Upgraded Credential Vault to AES-256-GCM per-secret Envelope Encryption + Windows DPAPI Master Key binding + 600k PBKDF2 / HMAC-SHA512",
            "Added native Bash (.sh / .bash) and Perl (.pl) script execution engines alongside PowerShell, Batch, and Python",
            "Added Job-level override and Client-level fallback Error Alert Email notifications via SMTP / Vault relay",
            "Added dedicated Client Short Code column, single/multi-select Short Code filtering, and clickable sortable column headers",
            "Added searchable categorized Enterprise FAQ and centralized About / Version tracking",
        ],
    },
    {
        "version": "2.0.0",
        "date": "2026-12-02",
        "highlights": [
            "Enterprise Customer Job Folders with inherited server, path, queue, holiday, and domain-permission defaults",
            "Single-Thread FIFO and Multi-Thread Batch Queues, M-F weekday filters, Holiday Calendars, and Downtime Misfire Recovery",
            "Remote Server Execution (WinRM PowerShell, Nexus Remote Agent, OpenSSH), RBAC + Audit Logs, and Multi-Cloud / Windows Server installers",
        ],
    },
]
