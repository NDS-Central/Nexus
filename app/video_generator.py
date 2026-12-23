from app.version import APP_VERSION
import math
import os
import shutil
import struct
import subprocess
import tempfile
import textwrap
import wave
from pathlib import Path
from typing import List, Dict, Any

import imageio_ffmpeg
from PIL import Image, ImageDraw, ImageFont

VIDEO_OUTPUT_PATH = os.path.join(
    os.path.dirname(__file__), "docs_assets", "NexusOrchestrator_Complete_Overview.mp4"
)

WIDTH = 1920
HEIGHT = 1080
SPOKEN_VERSION = APP_VERSION.replace(".", " point ")  # the synthesized voice reads "2.5.1" badly
FPS = 2  # Crisp UI showcase framerate keeping 1080p MP4 compact (~5-8 MB) for Outlook/Teams email sharing
SAMPLE_RATE = 22050


def _load_font(candidates: List[str], size: int) -> ImageFont.FreeTypeFont:
    win_fonts = Path(r"C:\Windows\Fonts")
    for name in candidates:
        p = win_fonts / name
        if p.exists():
            try:
                return ImageFont.truetype(str(p), size=size)
            except Exception:
                pass
    return ImageFont.load_default()


FONT_BOLD_XL = _load_font(["segoeuib.ttf", "arialbd.ttf"], 50)
FONT_BOLD_LG = _load_font(["segoeuib.ttf", "arialbd.ttf"], 34)
FONT_BOLD_MD = _load_font(["segoeuib.ttf", "arialbd.ttf"], 25)
FONT_BOLD_SM = _load_font(["segoeuib.ttf", "arialbd.ttf"], 20)
FONT_REG_MD = _load_font(["segoeui.ttf", "arial.ttf"], 25)
FONT_REG_SM = _load_font(["segoeui.ttf", "arial.ttf"], 21)
FONT_MONO_MD = _load_font(["consolab.ttf", "consola.ttf", "courbd.ttf"], 22)
FONT_MONO_SM = _load_font(["consola.ttf", "cour.ttf"], 19)


SCENES: List[Dict[str, Any]] = [
    {
        "chapter": "EXECUTIVE OVERVIEW",
        "step_badge": f"INTRO • PLATFORM SUMMARY (v{APP_VERSION})",
        "title": "NexusOrchestrator Enterprise Automation Platform",
        "narration": (
            f"Welcome to the executive overview of Nexus Orchestrator version {SPOKEN_VERSION}. "
            "Nexus Orchestrator is a unified, cloud-agnostic enterprise batch scheduling and workflow orchestration platform. "
            "It consolidates PowerShell, Windows Batch, Python, Bash, Perl, and POSIX Shell automation into one control plane, "
            "with Customer Folders, Batch Queues, Multi-Step DAG Workflows, SLA Watchdogs, Live Console Streaming, "
            "Email and SMS Alerting, Log Retention, an AES 256 GCM Encrypted Vault, and Active Directory Single Sign-On. "
            "It is secure by default, with required sign-in, role-based users, login lockout, validated schedules, "
            "and change control that needs a second person to approve every job change."
        ),
        "bullets": [
            "6 Native Script Runtimes: PowerShell, Batch, Python, Bash, Perl & Shell",
            "Enterprise Orchestration: DAG Chains, SLA Watchdogs, Live Tail/Stop & Blackouts",
            "Proactive Governance: Email & SMS Alerts, Auto Log Retention & AD / OIDC SSO",
            "Secure by Default: Encrypted Vault, Role-Based Users, Login Lockout & Valid Schedules",
            "Change Control: Second-Person Approval, Script Pinning & Write-Once Revisions",
        ],
        "window_title": f"NexusOrchestrator v{APP_VERSION} — Enterprise Control Plane",
        "code_lines": [
            ("header", f"NEXUSORCHESTRATOR v{APP_VERSION} ARCHITECTURE"),
            ("ok",     "✓ Script Engines     : PowerShell, Batch, Python, Bash, Perl, sh"),
            ("ok",     "✓ DAG & SLA Engine   : On-Success/Failure Chains + SLA Watchdogs"),
            ("ok",     "✓ Live Operations    : Live Console Stream + 1-Click Process Stop"),
            ("ok",     "✓ Alerting & Logs    : Email + SMS Routing & Auto Log Retention"),
            ("info",   "✓ Security & SSO     : Vault, Roles, Lockout & AD / OIDC SSO"),
            ("amber",  "✓ Deployment Targets : Windows Server (IIS SSL), GCP & AWS Cloud"),
        ],
    },
    {
        "chapter": "CHAPTER 1 OF 11",
        "step_badge": "VIDEO 1 • 6 SCRIPT RUNTIMES & INTERNAL FTP",
        "title": "Multi-Language Disk Scripts & WinSCP FTP Polling",
        "narration": (
            "Chapter One: Multi-Language Disk Scripts and Self-Service FTP Polling. "
            "Nexus Orchestrator executes PowerShell, Windows Batch, Python, Bash, Perl, and POSIX Shell scripts directly from disk or network shares, "
            "storing zero code inside the database. "
            "Built-in PowerShell and WinSCP integration polls remote FTP and SFTP sites internally using AES 256 GCM Vault credentials. "
            "For scripts typed straight into a job, the Check Syntax button finds typing mistakes before the job is saved, without running anything."
        ),
        "bullets": [
            "Keep .ps1, .bat, .py, .sh, and .pl scripts on local disk or UNC network shares",
            "Check Syntax catches typos in inline scripts before a job is saved or run",
            "Self-service WinSCP FTP/FTPS/SFTP polling without external MFT team bottlenecks",
            "Vault secrets inject into process memory and auto-redact from console logs",
        ],
        "window_title": "Job Config — Multi-Runtime Disk Script & SFTP Poll",
        "code_lines": [
            ("info",   "Customer Folder : Software 1 Production [SOFTWARE1]"),
            ("info",   "Supported Types : .ps1 | .bat/.cmd | .py | .sh/.bash | .pl"),
            ("ok",     "Script Path     : D:\\Jobs\\Software1\\sample_winscp_ftp_poll.ps1"),
            ("amber",  "Vault Secret    : FTP_PARTNER_SFTP (AES-256-GCM + DPAPI)"),
            ("plain",  "Schedule        : Repeat Every 15 Minutes (Mon–Fri Only)"),
            ("plain",  "----------------------------------------------------------"),
            ("ok",     "[STDOUT] Connected via WinSCP SFTP to sftp.partner.com:22"),
            ("ok",     "[STDOUT] Downloaded 3 partner files -> Exit Code 0"),
            ("ok",     "✓ Check Syntax: No syntax errors found (nothing was run)"),
        ],
    },
    {
        "chapter": "CHAPTER 2 OF 11",
        "step_badge": "VIDEO 2 • SCHEDULING & HOLIDAYS",
        "title": "M–F Weekdays, Intervals, Daily Schedules & Holiday Logic",
        "narration": (
            "Chapter Two: Flexible Business Scheduling and Optional Holiday Logic. "
            "Operators schedule jobs every X minutes, every X hours, daily at an exact wall-clock time, or with Cron expressions, "
            "restricted to Monday through Friday or custom weekdays. "
            "Holiday calendars are opt-in: Software 1 workflows can ignore holidays, while Software 2 workflows skip or defer to the next business day."
        ),
        "bullets": [
            "One-click Monday–Friday filter or custom weekday checkboxes (e.g., Tue & Thu)",
            "Human-friendly intervals (Every 15m, Every 2h) and Daily HH:MM schedules",
            "Opt-in Holiday Calendars: Ignore, Skip Holiday, or Defer to Next Business Day",
            "Instant Pause and Resume at the Job, Queue, or Customer Folder level",
        ],
        "window_title": "Schedule & Holiday Calendar Engine",
        "code_lines": [
            ("header", "BUSINESS SCHEDULE EXAMPLES"),
            ("ok",     "1. Software 1 Export  : Every 30m | Days: M-F | Hol: Ignore"),
            ("info",   "2. Software 2 Settle  : Daily 18:30 | Days: M-F | Next Bus Day"),
            ("amber",  "3. Partner Sync       : Every 2h | Tue,Thu | Hol: Skip"),
            ("plain",  "----------------------------------------------------------"),
            ("info",   "Holiday Calendar: US Federal & Business Holidays"),
            ("plain",  "  * *-01-01 New Year's Day    * *-07-04 Independence Day"),
            ("plain",  "  * *-11-26 Thanksgiving Day  * *-12-25 Christmas Day"),
        ],
    },
    {
        "chapter": "CHAPTER 3 OF 11",
        "step_badge": "VIDEO 3 • FILE ARRIVAL TRIGGERS",
        "title": "Automated File Arrival Triggers & Safe Archiving",
        "narration": (
            "Chapter Three: Event-Driven File Arrival Triggers. "
            "Nexus Orchestrator monitors local folders and SMB network shares for incoming files matching wildcard patterns. "
            "Before launching a script, the engine verifies file size stability and write-lock release so large files are never read mid-copy, "
            "then archives processed files cleanly on Exit Code zero."
        ),
        "bullets": [
            "Watches local folders or corporate UNC shares (*.csv, *.edi, invoice_*.pdf)",
            "Write-lock stability check prevents reading partially uploaded files",
            "Injects incoming file path via {file} token and $env:TRIGGER_FILE_PATH",
            "Post-run archival moves processed files into Customer Archive folders",
        ],
        "window_title": "File Watcher Engine — Safe Copy Lock & Auto-Archival",
        "code_lines": [
            ("info",   "Watched Directory : D:\\Jobs\\Software1\\Incoming"),
            ("amber",  "Wildcard Pattern  : *.csv"),
            ("ok",     "Lock Verification : Size stable & unlocked -> READY"),
            ("plain",  "Injected Env Var  : $env:TRIGGER_FILE_PATH = batch_01.csv"),
            ("plain",  "----------------------------------------------------------"),
            ("ok",     "✓ Script Execution Succeeded (Duration: 1.8s, Exit Code: 0)"),
            ("info",   "✓ Archived to D:\\Jobs\\Software1\\Archive\\batch_01.csv"),
        ],
    },
    {
        "chapter": "CHAPTER 4 OF 11",
        "step_badge": "VIDEO 4 • FOLDERS, QUEUES & DEFAULTS",
        "title": "Customer Job Folders, Inherited Defaults & Batch Queues",
        "narration": (
            "Chapter Four: Customer Job Folders and Batch Queue Concurrency. "
            "Each client has a dedicated Job Folder with a Short Code filter alongside Generic Support. "
            "Default paths, target servers, domain accounts, alert contacts, and log retention policies inherit automatically. "
            "Single-Thread FIFO queues prevent job collisions while Multi-Thread queues run independent workloads in parallel."
        ),
        "bullets": [
            "Dedicated Client Folders + Short Code multi-filter & sortable table columns",
            "Automatic inheritance for Server, Paths, Domain Account, Alerts & Retention",
            "Single-Thread-Serial Queue (max 1): Strict FIFO prevents server overload",
            "Default-MultiThread Queue (max N): Parallel execution + sticky Actions bar",
        ],
        "window_title": "Customer Inheritance & Batch Queue Dispatcher",
        "code_lines": [
            ("header", "CLIENT FOLDER DEFAULTS (INHERITED AUTOMATICALLY)"),
            ("info",   "Folder: Software 1 [SOFTWARE1] | Generic [GENERIC]"),
            ("plain",  "  * Default Script Path : D:\\Jobs\\Software1\\Scripts"),
            ("plain",  "  * Default Permission  : CORP\\svc_software1_batch"),
            ("plain",  "  * Default Server Name : app-batch01.corp.internal"),
            ("header", "ACTIVE BATCH QUEUES"),
            ("amber",  "  * Single-Thread-Serial (Max 1) : 1 Running | 4 Waiting"),
            ("ok",     "  * Default-MultiThread  (Max 10): 6 Running | 0 Waiting"),
        ],
    },
    {
        "chapter": "CHAPTER 5 OF 11",
        "step_badge": "VIDEO 5 • VAULT, ROTATION & PROMPTS",
        "title": "AES-256-GCM + DPAPI Vault, Rotation & Runtime Prompts",
        "narration": (
            "Chapter Five: Federal-Grade Credential Security and Interactive Runtime Prompts. "
            "Every secret in the Vault is protected with per-secret AES 256 GCM Envelope Encryption and machine-bound Windows D P A P I master key protection. "
            "External CyberArk or Active Directory tools rotate domain passwords via REST API, "
            "while Interactive Runtime Prompts ask operators for input values when running jobs on demand."
        ),
        "bullets": [
            "Per-secret AES-256-GCM Envelope Encryption + Windows Crypt32 DPAPI binding",
            "External Password Rotation API updates stored AD service passwords seamlessly",
            "600,000-iteration PBKDF2-SHA256 hashes, HMAC-SHA512 tokens & Audit Trail",
            "Pre-setup {{VARIABLES}} + Interactive Runtime Prompts when clicking Run",
        ],
        "window_title": "AES-256-GCM + DPAPI Vault & Runtime Prompt Dialog",
        "code_lines": [
            ("ok",     "Vault Cipher    : AES-256-GCM Envelope (Unique 256-bit DEK)"),
            ("ok",     "Master Key Bind : Windows Crypt32 DPAPI Machine-Bound Key"),
            ("info",   "Auto-Rotation   : PUT /api/credentials/by-name/SVC/rotate-password"),
            ("plain",  "----------------------------------------------------------"),
            ("header", "INTERACTIVE RUNTIME PARAMETER PROMPT"),
            ("info",   "Prompt Question : 'Settlement Date (YYYY-MM-DD)' -> 2026-12-04"),
            ("ok",     "Injected Token  : --date {{SettlementDate}} & $env:PARAM_*"),
        ],
    },
    {
        "chapter": "CHAPTER 6 OF 11",
        "step_badge": "VIDEO 6 • RECOVERY & REMOTE SERVERS",
        "title": "Downtime Missed-Job Recovery & Remote Server Execution",
        "narration": (
            "Chapter Six: Server Downtime Recovery and Remote Server Execution. "
            "Continuous engine heartbeats detect if a server was offline during a scheduled window and trigger configurable catch-up runs on startup. "
            "Jobs execute locally on Server 1 or remotely on Server 2 via agentless Windows WinRM, OpenSSH, or the Nexus Remote Agent."
        ),
        "bullets": [
            "Downtime Protection catches up missed daily jobs automatically upon recovery",
            "Misfire Policies: Catch Up Once, 4-Hour Grace Window, or Skip & Log Missed",
            "Remote Execution on Server 2 via WinRM, OpenSSH, or Nexus HTTP/S Agent",
            "Automatic retry intervals and process-tree timeout termination",
        ],
        "window_title": "Downtime Recovery & Remote Execution Telemetry",
        "code_lines": [
            ("amber",  "[RECOVERY] Offline 01:45-02:15 -> 02:00 job caught up once!"),
            ("info",   "Trigger Badge   : DOWNTIME CATCH-UP (misfire_recovery)"),
            ("plain",  "Target Server   : remote-batch-02.corp.internal (WinRM)"),
            ("plain",  "Executed As     : CORP\\svc_software1_batch"),
            ("plain",  "----------------------------------------------------------"),
            ("ok",     "[STDOUT] Connected to SQL Server & processed 14,820 rows."),
            ("ok",     "[STATUS] SUCCESS | Duration: 4.2s | Exit Code: 0"),
        ],
    },
    {
        "chapter": "CHAPTER 7 OF 11",
        "step_badge": "VIDEO 7 • DAG WORKFLOWS, SLAS & LIVE STOP",
        "title": "Multi-Step DAG Workflows, SLA Watchdogs, Live Tail & Blackouts",
        "narration": (
            "Chapter Seven: Enterprise DAG Workflows, SLA Watchdogs, Live Streaming, and Blackout Windows. "
            "Chain multi-step pipelines with On-Success and On-Failure downstream triggers and automatic cycle detection. "
            "Configure non-destructive long-running SLA warnings and daily completion deadlines, "
            "watch real-time console output with one-click process stop, and hold jobs cleanly during maintenance blackout windows."
        ),
        "bullets": [
            "Multi-Step DAG Chains: Trigger downstream jobs On-Success or On-Failure",
            "SLA Watchdogs: Long-running duration warnings & Daily HH:MM deadline alerts",
            "Live Console Tail (WebSocket/SSE/HTTP) + 1-Click Stop / Process Tree Kill",
            "Maintenance Blackout Windows hold or skip due jobs during server patching",
        ],
        "window_title": "DAG Pipelines, SLA Watchdogs & Live Console Control",
        "code_lines": [
            ("info",   "DAG Chain       : sftp-poll -> validate-csv -> sql-import"),
            ("amber",  "SLA Watchdogs   : Max 900s Warning | Daily Deadline 06:30"),
            ("ok",     "Live Console    : ● STREAMING Run #412 (IIS & WS Ready)"),
            ("amber",  "1-Click Control : POST /api/runs/412/cancel -> Tree Killed"),
            ("plain",  "----------------------------------------------------------"),
            ("info",   "Blackout Window : Sun 01:00-04:00 Patching (Mode: HOLD)"),
            ("ok",     "✓ Held jobs auto-release cleanly when maintenance ends"),
        ],
    },
    {
        "chapter": "CHAPTER 8 OF 11",
        "step_badge": "VIDEO 8 • EMAIL/SMS, LOG RETENTION & AD SSO",
        "title": "Email & SMS Alerting, Log Retention & Active Directory SSO",
        "narration": (
            "Chapter Eight: Email and Text Message Alerting, Log Retention, and Active Directory Single Sign-On. "
            "Failure, timeout, and SLA alerts route automatically via Email and SMS text message using Job Override with Client Folder fallback. "
            "Configurable Log Retention caps both max days and max run iterations so frequent file-mover jobs never bloat the database, "
            "while Active Directory and OIDC Single Sign-On enforce Client Folder-scoped permissions. "
            "Administrators create users with a role of admin, operator, viewer, or credential rotator, and repeated failed sign-ins trigger a temporary lockout."
        ),
        "bullets": [
            "Email & SMS Text Alerts (Twilio, Webhook, Carrier Gateway) with Client fallback",
            "Auto Log Retention by Max Days & Max Run Count for frequent file movers",
            "Active Directory (Windows LogonUserW / LDAP) & OIDC Single Sign-On",
            "Role-based users, folder-scoped access & lockout after repeated failed sign-ins",
        ],
        "window_title": "Email/SMS Routing, Log Retention & Directory SSO",
        "code_lines": [
            ("ok",     "Email & SMS     : Job Override -> Client Folder Fallback"),
            ("info",   "SMS Providers   : Twilio API | REST Webhook | Carrier Gateway"),
            ("amber",  "Log Retention   : Keep 7 Days & Max 50 Runs (Auto-Pruned)"),
            ("plain",  "----------------------------------------------------------"),
            ("header", "ACTIVE DIRECTORY & OIDC SINGLE SIGN-ON"),
            ("info",   "AD Group Map    : SG-Batch-Ops -> operator [SOFTWARE1]"),
            ("ok",     "✓ Domain Login Verified via Win32 LogonUserW / OIDC"),
        ],
    },
    {
        "chapter": "CHAPTER 9 OF 11",
        "step_badge": "VIDEO 9 • CHANGE CONTROL & RUN EVIDENCE",
        "title": "Change Control: Approval, Script Pinning & Run Evidence",
        "narration": (
            "Chapter Nine: Change Control and Run Evidence. "
            "In production, a change to a job, or to a folder default, variable, queue, blackout window or holiday date, "
            "does not take effect until a different person with the approve jobs permission approves it. Nobody approves their own change. "
            "The script file is hashed when a run starts, and a run is refused if the file is not the one that was approved, "
            "so editing a script means approving the job again. "
            "Every change is kept as a write-once revision, and local jobs run as a separate low-privilege account "
            "with only a short list of environment variables. Optionally, run output can be encrypted in the database."
        ),
        "bullets": [
            "Second-person approval: a change applies only when a different approver signs off",
            "Script-file pinning: an edited script is refused until the job is approved again",
            "Write-once revisions of every job and the settings it depends on, even after delete",
            "Jobs run as a separate job account with an environment allow-list",
        ],
        "window_title": "Change Requests, Approvals & the Run Ledger",
        "code_lines": [
            ("header", "CHANGE CONTROL (APP_ENV=production)"),
            ("info",   "JOB_CHANGE_APPROVAL_REQUIRED = true   # 2nd person approves"),
            ("info",   "JOB_SCRIPT_FILE_PIN          = true   # hash checked at run"),
            ("amber",  "JOB_RUN_AS_REQUIRED          = true   # not the service"),
            ("plain",  "----------------------------------------------------------"),
            ("ok",     "✓ Every change kept as an immutable revision"),
            ("ok",     "✓ Missed, skipped & license-blocked runs in the run ledger"),
        ],
    },
    {
        "chapter": "CHAPTER 10 OF 11",
        "step_badge": "VIDEO 10 • CLOUD DEPLOYMENT (GCP & AWS)",
        "title": "Multi-Cloud Portability: Google Cloud & AWS",
        "narration": (
            "Chapter Ten: Multi-Cloud Portability on Google Cloud and Amazon Web Services. "
            "Built on open standards with FastAPI, SQLAlchemy, and PostgreSQL 16, "
            "Nexus Orchestrator deploys cleanly to Google Cloud Run and Cloud SQL, or to AWS ECS Fargate, "
            "EC2 Windows Server, and Amazon RDS PostgreSQL with zero vendor lock-in."
        ),
        "bullets": [
            "Google Cloud (GCP): Cloud Run or GCE Windows VM + Cloud SQL PostgreSQL 16",
            "Amazon Web Services (AWS): ECS Fargate or EC2 Windows + RDS PostgreSQL 16",
            "12-Factor Config: Environment-driven DATABASE_URL, SMTP, SMS & SSO",
            "Universal Docker Support: Single-command docker compose up deployment",
        ],
        "window_title": "Cloud Deployment Targets — GCP & AWS",
        "code_lines": [
            ("header", "CLOUD DEPLOYMENT OPTIONS"),
            ("info",   "* Google Cloud : Cloud Run / GCE VM + Cloud SQL Postgres 16"),
            ("amber",  "* AWS Cloud    : ECS Fargate / EC2 + Amazon RDS Postgres 16"),
            ("ok",     "* Containers   : Docker Compose with PowerShell Core pwsh"),
            ("plain",  "----------------------------------------------------------"),
            ("ok",     "✓ Zero Proprietary Cloud Lock-In"),
            ("ok",     "✓ Portable Across On-Premises & Cloud in Minutes"),
        ],
    },
    {
        "chapter": "CHAPTER 11 OF 11",
        "step_badge": "VIDEO 11 • WINDOWS SERVER & IIS HTTPS",
        "title": "Windows Server Installation, IIS HTTPS & Safe Upgrades",
        "narration": (
            "Chapter Eleven: Dedicated Windows Server Installation and Safe Upgrades. "
            "On Windows Server 2016 through 2025, copy the release package to the server and run install windows server dot P S 1 "
            "with a dedicated service account. It builds the virtual environment from pinned packages, protects the encryption key, "
            "locks down the install folder, registers the service, and checks that the server is healthy. "
            "For HTTPS, put IIS in front as a reverse proxy on one port and run Nexus on a different, local-only port. "
            "Use upgrade nexus dot P S 1 for safe upgrades. "
            "Thank you for watching this complete overview of Nexus Orchestrator."
        ),
        "bullets": [
            "Supports Windows Server 2016, 2019, 2022 & 2025 (NSSM service or boot task)",
            "IIS + ARR reverse proxy: public HTTPS port in front, Nexus on a local-only port",
            "install_windows_server.ps1: dedicated service account, folder lock-down, health check",
            "prepare_server_copy.ps1 builds the release package; upgrade_nexus.ps1 upgrades safely",
        ],
        "window_title": "Windows Server 2016–2025 Production Setup & Upgrade",
        "code_lines": [
            ("header", "TURNKEY WINDOWS SERVER INSTALL & SAFE UPGRADE"),
            ("info",   "PS> .\\prepare_server_copy.ps1   # Release package + SHA-256"),
            ("ok",     "PS> .\\install_windows_server.ps1 -ServiceAccount CORP\\svc"),
            ("amber",  "IIS HTTPS Proxy : https://server.corp.internal:8090 -> :8091"),
            ("plain",  "----------------------------------------------------------"),
            ("ok",     "✓ Service Active under a dedicated non-admin account"),
            ("ok",     f"✓ NexusOrchestrator v{APP_VERSION} • Enterprise Production Ready"),
        ],
    },
]


def _synthesize_speech_wav(text: str, raw_wav_path: Path) -> None:
    """Uses Windows built-in System.Speech.Synthesis to render clean spoken narration to WAV."""
    ps_script = r"""
Add-Type -AssemblyName System.Speech
$synth = New-Object System.Speech.Synthesis.SpeechSynthesizer
$voices = $synth.GetInstalledVoices() | ForEach-Object { $_.VoiceInfo }
$preferred = $voices | Where-Object { $_.Name -match 'Zira|David|Mark|Aria|Natural' } | Select-Object -First 1
if ($preferred) {
    $synth.SelectVoice($preferred.Name)
}
$synth.Rate = 0
$synth.Volume = 100
$format = New-Object System.Speech.AudioFormat.SpeechAudioFormatInfo(22050, [System.Speech.AudioFormat.AudioBitsPerSample]::Sixteen, [System.Speech.AudioFormat.AudioChannel]::Mono)
$synth.SetOutputToWaveFile($env:TTS_OUT_WAV, $format)
$synth.Speak($env:TTS_SPEAK_TEXT)
$synth.Dispose()
"""
    with tempfile.NamedTemporaryFile(mode="w", suffix=".ps1", delete=False, encoding="utf-8") as tf:
        tf.write(ps_script)
        ps_path = tf.name

    try:
        env = os.environ.copy()
        env["TTS_OUT_WAV"] = str(raw_wav_path)
        env["TTS_SPEAK_TEXT"] = text
        res = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", ps_path],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        if not raw_wav_path.exists():
            raise RuntimeError(f"TTS WAV was not created: {res.stderr}")
    finally:
        try:
            os.unlink(ps_path)
        except Exception:
            pass


def _build_scene_audio_with_chime(speech_wav: Path, final_wav: Path) -> float:
    """Prepends a soft harmonic transition chime + speech + 0.65s tail pause, returning exact duration in seconds."""
    chime_dur = 0.28
    pad_before = 0.12
    pad_after = 0.65

    samples: List[int] = []

    # 1. Soft two-note harmonic chime (D5 -> A5)
    chime_samples = int(SAMPLE_RATE * chime_dur)
    for i in range(chime_samples):
        t = i / SAMPLE_RATE
        freq = 587.33 if t < (chime_dur * 0.45) else 880.0
        env = math.exp(-t * 10.0)
        val = int(32767 * 0.14 * env * math.sin(2.0 * math.pi * freq * t))
        samples.append(val)

    # 2. Short silence before voice starts
    samples.extend([0] * int(SAMPLE_RATE * pad_before))

    # 3. Read synthesized speech samples
    with wave.open(str(speech_wav), "rb") as wf:
        n_frames = wf.getnframes()
        raw_bytes = wf.readframes(n_frames)
        speech_ints = struct.unpack(f"<{n_frames}h", raw_bytes)
        samples.extend(speech_ints)

    # 4. Comfortable breathing pause after scene finishes
    samples.extend([0] * int(SAMPLE_RATE * pad_after))

    with wave.open(str(final_wav), "wb") as out_wf:
        out_wf.setnchannels(1)
        out_wf.setsampwidth(2)
        out_wf.setframerate(SAMPLE_RATE)
        out_wf.writeframes(struct.pack(f"<{len(samples)}h", *samples))

    return len(samples) / float(SAMPLE_RATE)


def _draw_rounded_box(draw: ImageDraw.ImageDraw, xy, radius: int, fill, outline=None, width: int = 2):
    draw.rounded_rectangle(xy, radius=radius, fill=fill, outline=outline, width=width)


def _render_scene_frame(
    scene_idx: int,
    total_scenes: int,
    scene: Dict[str, Any],
    global_elapsed: float,
    global_total: float,
    scene_progress: float,
) -> Image.Image:
    img = Image.new("RGB", (WIDTH, HEIGHT), (15, 23, 42))  # slate-900 (#0f172a)
    draw = ImageDraw.Draw(img)

    # Subtle top header bar
    draw.rectangle((0, 0, WIDTH, 92), fill=(30, 41, 59))  # slate-800
    draw.line((0, 92, WIDTH, 92), fill=(51, 65, 85), width=2)

    # Brand badge in header
    _draw_rounded_box(draw, (48, 20, 102, 72), radius=12, fill=(79, 70, 229))
    draw.text((63, 27), "N", font=FONT_BOLD_LG, fill=(255, 255, 255))
    draw.text((120, 20), "NexusOrchestrator", font=FONT_BOLD_LG, fill=(255, 255, 255))
    draw.text((122, 57), "Enterprise Script Orchestration & Batch Scheduling Platform", font=FONT_REG_SM, fill=(148, 163, 184))

    # Top-right badges
    _draw_rounded_box(draw, (1340, 26, 1595, 66), radius=18, fill=(6, 78, 59), outline=(16, 185, 129), width=2)
    draw.text((1365, 34), "● Zero Vendor Lock-In", font=FONT_BOLD_SM, fill=(110, 231, 183))

    _draw_rounded_box(draw, (1615, 26, 1872, 66), radius=18, fill=(49, 46, 129), outline=(99, 102, 241), width=2)
    draw.text((1634, 34), scene["chapter"], font=FONT_BOLD_SM, fill=(199, 210, 254))

    # Left Column: Kicker, Title, Executive Summary Bullets
    _draw_rounded_box(draw, (56, 132, 545, 174), radius=10, fill=(30, 41, 59), outline=(79, 70, 229), width=2)
    draw.text((74, 141), scene["step_badge"], font=FONT_BOLD_SM, fill=(129, 140, 248))

    # Wrap Title cleanly
    wrapped_title = textwrap.wrap(scene["title"], width=32)
    y_cursor = 198
    for line in wrapped_title[:3]:
        draw.text((56, y_cursor), line, font=FONT_BOLD_XL, fill=(255, 255, 255))
        y_cursor += 62

    y_cursor += 20
    draw.line((56, y_cursor, 880, y_cursor), fill=(51, 65, 85), width=2)
    y_cursor += 28

    # Bullets with progressive highlight animation
    num_bullets = len(scene["bullets"])
    for b_idx, b_text in enumerate(scene["bullets"]):
        is_active_bullet = scene_progress >= (b_idx / max(1, num_bullets)) * 0.75
        box_bg = (30, 41, 59) if is_active_bullet else (20, 30, 48)
        box_border = (99, 102, 241) if is_active_bullet else (51, 65, 85)
        b_lines = textwrap.wrap(b_text, width=50)
        box_h = 34 + len(b_lines) * 30
        _draw_rounded_box(draw, (56, y_cursor, 900, y_cursor + box_h), radius=14, fill=box_bg, outline=box_border, width=2)

        # Draw crisp vector checkmark badge instead of font-dependent Unicode glyph
        badge_bg = (6, 78, 59) if is_active_bullet else (30, 41, 59)
        check_color = (52, 211, 153) if is_active_bullet else (100, 116, 139)
        cx, cy_icon = 84, y_cursor + 30
        draw.ellipse((cx - 13, cy_icon - 13, cx + 13, cy_icon + 13), fill=badge_bg, outline=check_color, width=2)
        draw.line([(cx - 6, cy_icon), (cx - 2, cy_icon + 5), (cx + 6, cy_icon - 5)], fill=check_color, width=3)
        ty = y_cursor + 15
        for bl in b_lines:
            draw.text((112, ty), bl, font=FONT_REG_MD, fill=(241, 245, 249) if is_active_bullet else (148, 163, 184))
            ty += 30
        y_cursor += box_h + 16

    # Right Column: Simulated Dashboard / Terminal Showcase Card
    win_x1, win_y1, win_x2, win_y2 = 945, 136, 1864, 910
    _draw_rounded_box(draw, (win_x1, win_y1, win_x2, win_y2), radius=20, fill=(9, 14, 26), outline=(71, 85, 105), width=3)

    # Window top chrome
    _draw_rounded_box(draw, (win_x1 + 3, win_y1 + 3, win_x2 - 3, win_y1 + 60), radius=18, fill=(30, 41, 59))
    draw.ellipse((win_x1 + 24, win_y1 + 22, win_x1 + 42, win_y1 + 40), fill=(244, 63, 94))
    draw.ellipse((win_x1 + 52, win_y1 + 22, win_x1 + 70, win_y1 + 40), fill=(245, 158, 11))
    draw.ellipse((win_x1 + 80, win_y1 + 22, win_x1 + 98, win_y1 + 40), fill=(16, 185, 129))
    draw.text((win_x1 + 118, win_y1 + 19), scene["window_title"], font=FONT_BOLD_SM, fill=(203, 213, 225))

    # Code / Console Lines inside Right Window
    cy = win_y1 + 92
    color_map = {
        "header": (129, 140, 248),  # indigo-400
        "ok":     (52, 211, 153),   # emerald-400
        "info":   (56, 189, 248),   # cyan-400
        "amber":  (251, 191, 36),   # amber-400
        "plain":  (203, 213, 225),  # slate-300
    }
    for style_key, line_str in scene["code_lines"]:
        font_to_use = FONT_BOLD_MD if style_key == "header" else FONT_MONO_MD
        if style_key == "header":
            cy += 8
            _draw_rounded_box(draw, (win_x1 + 28, cy - 6, win_x2 - 28, cy + 36), radius=8, fill=(30, 41, 59))
            draw.text((win_x1 + 42, cy), line_str, font=FONT_BOLD_SM, fill=color_map[style_key])
            cy += 52
        else:
            wrapped_code = textwrap.wrap(line_str.replace("✓", "[OK]"), width=62) or [""]
            for wc in wrapped_code:
                draw.text((win_x1 + 36, cy), wc, font=font_to_use, fill=color_map.get(style_key, (203, 213, 225)))
                cy += 36
            cy += 8

    # Callout footer inside right card
    _draw_rounded_box(draw, (win_x1 + 30, win_y2 - 108, win_x2 - 30, win_y2 - 28), radius=12, fill=(15, 23, 42), outline=(51, 65, 85), width=2)
    caption_lines = textwrap.wrap(scene["narration"], width=78)
    cap_idx = min(len(caption_lines) - 1, int(scene_progress * len(caption_lines)))
    active_caption = caption_lines[cap_idx] if caption_lines else ""
    draw.text((win_x1 + 48, win_y2 - 92), "VOICEOVER CAPTION:", font=FONT_BOLD_SM, fill=(99, 102, 241))
    draw.text((win_x1 + 48, win_y2 - 64), active_caption, font=FONT_REG_SM, fill=(226, 232, 240))

    # Bottom Chapter Timeline & Master Scrubber Bar
    draw.rectangle((0, 955, WIDTH, HEIGHT), fill=(15, 23, 42))
    draw.line((0, 955, WIDTH, 955), fill=(51, 65, 85), width=2)

    # Chapter Pills Row (12 pills: Intro + 11 Chapters). One pill per scene, in SCENES order.
    pill_labels = [
        "Intro", "1. Scripts", "2. M-F/Hol", "3. FileDrop",
        "4. Queues", "5. Vault", "6. Recovery", "7. DAG/SLA",
        "8. SMS/SSO", "9. Change", "10. Cloud", "11. WinSrv"
    ]
    px = 56
    pill_w = 141
    for idx, plabel in enumerate(pill_labels):
        is_curr = idx == scene_idx
        is_done = idx < scene_idx
        p_fill = (79, 70, 229) if is_curr else ((6, 78, 59) if is_done else (30, 41, 59))
        p_border = (129, 140, 248) if is_curr else ((16, 185, 129) if is_done else (51, 65, 85))
        _draw_rounded_box(draw, (px, 972, px + pill_w, 1012), radius=10, fill=p_fill, outline=p_border, width=2)
        draw.text((px + 12, 980), plabel, font=FONT_BOLD_SM, fill=(255, 255, 255) if (is_curr or is_done) else (148, 163, 184))
        px += pill_w + 10

    # Progress Scrubber Bar
    bar_x1, bar_y1, bar_x2, bar_y2 = 56, 1032, 1680, 1048
    _draw_rounded_box(draw, (bar_x1, bar_y1, bar_x2, bar_y2), radius=8, fill=(30, 41, 59))
    pct = max(0.01, min(1.0, global_elapsed / max(1.0, global_total)))
    fill_x2 = int(bar_x1 + (bar_x2 - bar_x1) * pct)
    _draw_rounded_box(draw, (bar_x1, bar_y1, fill_x2, bar_y2), radius=8, fill=(99, 102, 241))

    def _fmt(sec: float) -> str:
        m = int(sec // 60)
        s = int(sec % 60)
        return f"{m}:{s:02d}"

    time_txt = f"{_fmt(global_elapsed)} / {_fmt(global_total)}"
    draw.text((1705, 1025), time_txt, font=FONT_MONO_MD, fill=(203, 213, 225))

    return img


def generate_combined_overview_mp4(output_path: str = VIDEO_OUTPUT_PATH) -> str:
    """Renders the complete 11-scene (Intro + 10 chapters) narrated 1080p HD MP4 executive video."""
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    ffmpeg_exe = imageio_ffmpeg.get_ffmpeg_exe()
    work_dir = Path(tempfile.mkdtemp(prefix="nexus_video_build_"))

    try:
        scene_wavs: List[Path] = []
        scene_durations: List[float] = []

        # Step 1: Synthesize spoken voiceover + transition chime for every chapter
        for idx, sc in enumerate(SCENES):
            raw_wav = work_dir / f"raw_{idx}.wav"
            padded_wav = work_dir / f"scene_{idx}.wav"
            _synthesize_speech_wav(sc["narration"], raw_wav)
            dur = _build_scene_audio_with_chime(raw_wav, padded_wav)
            scene_wavs.append(padded_wav)
            scene_durations.append(dur)

        # Concatenate all scene WAVs into one continuous master audio track
        master_wav = work_dir / "master_audio.wav"
        with wave.open(str(master_wav), "wb") as out_wf:
            out_wf.setnchannels(1)
            out_wf.setsampwidth(2)
            out_wf.setframerate(SAMPLE_RATE)
            for sw in scene_wavs:
                with wave.open(str(sw), "rb") as in_wf:
                    out_wf.writeframes(in_wf.readframes(in_wf.getnframes()))

        total_duration = sum(scene_durations)

        # Step 2: Stream 1920x1080 RGB frames directly into FFmpeg pipe alongside master_audio.wav
        cmd = [
            ffmpeg_exe,
            "-y",
            "-f", "rawvideo",
            "-vcodec", "rawvideo",
            "-s", f"{WIDTH}x{HEIGHT}",
            "-pix_fmt", "rgb24",
            "-r", str(FPS),
            "-i", "-",
            "-i", str(master_wav),
            "-c:v", "libx264",
            "-preset", "medium",
            "-tune", "stillimage",
            "-crf", "22",
            "-pix_fmt", "yuv420p",
            "-c:a", "aac",
            "-b:a", "128k",
            "-movflags", "+faststart",
            "-shortest",
            str(output_path),
        ]

        proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        assert proc.stdin is not None

        elapsed_before_scene = 0.0
        for idx, (sc, dur) in enumerate(zip(SCENES, scene_durations)):
            n_frames = max(1, int(round(dur * FPS)))
            for f_i in range(n_frames):
                sc_prog = f_i / float(max(1, n_frames - 1))
                g_elapsed = elapsed_before_scene + (f_i / float(FPS))
                frame_img = _render_scene_frame(
                    scene_idx=idx,
                    total_scenes=len(SCENES),
                    scene=sc,
                    global_elapsed=g_elapsed,
                    global_total=total_duration,
                    scene_progress=sc_prog,
                )
                proc.stdin.write(frame_img.tobytes())
            elapsed_before_scene += dur

        proc.stdin.close()
        stderr_bytes = proc.stderr.read() if proc.stderr else b""
        ret = proc.wait()
        if ret != 0:
            raise RuntimeError(f"FFmpeg encoding failed (exit {ret}): {stderr_bytes.decode('utf-8', errors='replace')}")

        return output_path
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)


if __name__ == "__main__":
    out = generate_combined_overview_mp4()
    size_mb = os.path.getsize(out) / (1024 * 1024)
    print(f"Generated Combined HD MP4 Video: {out} ({size_mb:.2f} MB)")
