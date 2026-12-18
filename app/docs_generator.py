import os
from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.lib.units import inch
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak, KeepTogether, HRFlowable
)
from reportlab.pdfgen import canvas

try:
    from app.version import APP_VERSION, RELEASE_DATE
except ImportError:  # run directly as a script from inside app/
    import sys
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from app.version import APP_VERSION, RELEASE_DATE

PDF_OUTPUT_PATH = os.path.join(os.path.dirname(__file__), "docs_assets", "Job_Scheduler_User_Guide.pdf")


class NumberedCanvas(canvas.Canvas):
    """Canvas that performs a two-pass calculation to print 'Page X of Y' in the footer."""
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._saved_page_states = []

    def showPage(self):
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        num_pages = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self.draw_page_decorations(num_pages)
            super().showPage()
        super().save()

    def draw_page_decorations(self, page_count):
        if self._pageNumber == 1:
            return  # Suppress headers/footers on cover page

        self.saveState()
        self.setFont("Helvetica", 8)
        self.setFillColor(colors.HexColor("#64748b"))

        # Running Header
        self.drawString(54, 11 * inch - 36, "NexusOrchestrator — Enterprise Operations & User Manual")
        self.setStrokeColor(colors.HexColor("#cbd5e1"))
        self.setLineWidth(0.5)
        self.line(54, 11 * inch - 42, 8.5 * inch - 54, 11 * inch - 42)

        # Running Footer
        page_str = f"Page {self._pageNumber} of {page_count}"
        self.drawRightString(8.5 * inch - 54, 36, page_str)
        self.drawString(54, 36, "Confidential & Proprietary — Automated Operations")
        self.line(54, 46, 8.5 * inch - 54, 46)
        self.restoreState()


def generate_pdf_manual(output_path: str = PDF_OUTPUT_PATH) -> str:
    """Generates the official Job Scheduler User Guide & Operations Manual."""
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    doc = SimpleDocTemplate(
        output_path,
        pagesize=letter,
        leftMargin=54,
        rightMargin=54,
        topMargin=54,
        bottomMargin=54
    )

    styles = getSampleStyleSheet()

    # Custom styles
    title_style = ParagraphStyle(
        'CoverTitle',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=28,
        leading=34,
        textColor=colors.HexColor('#1e293b'),
        alignment=0,
        spaceAfter=12
    )

    subtitle_style = ParagraphStyle(
        'CoverSubtitle',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=14,
        leading=18,
        textColor=colors.HexColor('#4f46e5'),
        alignment=0,
        spaceAfter=24
    )

    meta_style = ParagraphStyle(
        'CoverMeta',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=10,
        leading=14,
        textColor=colors.HexColor('#64748b')
    )

    h1_style = ParagraphStyle(
        'SectionH1',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=18,
        leading=22,
        textColor=colors.HexColor('#1e1b4b'),
        spaceBefore=18,
        spaceAfter=8,
        keepWithNext=True
    )

    h2_style = ParagraphStyle(
        'SectionH2',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=12,
        leading=16,
        textColor=colors.HexColor('#4338ca'),
        spaceBefore=12,
        spaceAfter=6,
        keepWithNext=True
    )

    body_style = ParagraphStyle(
        'BodyDark',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=9.5,
        leading=13.5,
        textColor=colors.HexColor('#334155'),
        spaceAfter=8
    )

    bullet_style = ParagraphStyle(
        'BulletDark',
        parent=body_style,
        leftIndent=15,
        firstLineIndent=-10,
        spaceAfter=4
    )

    code_style = ParagraphStyle(
        'CodeCallout',
        parent=styles['Normal'],
        fontName='Courier',
        fontSize=8.5,
        leading=11,
        textColor=colors.HexColor('#0f172a'),
        backColor=colors.HexColor('#f1f5f9'),
        borderColor=colors.HexColor('#cbd5e1'),
        borderWidth=1,
        borderPadding=6,
        spaceBefore=6,
        spaceAfter=10
    )

    callout_style = ParagraphStyle(
        'TipCallout',
        parent=styles['Normal'],
        fontName='Helvetica-Oblique',
        fontSize=9,
        leading=12.5,
        textColor=colors.HexColor('#1e3a8a'),
        backColor=colors.HexColor('#eff6ff'),
        borderColor=colors.HexColor('#bfdbfe'),
        borderWidth=1,
        borderPadding=8,
        spaceBefore=6,
        spaceAfter=10
    )

    table_header_style = ParagraphStyle(
        'TableHeader',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=8.5,
        leading=11,
        textColor=colors.white
    )

    table_cell_style = ParagraphStyle(
        'TableCell',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=8,
        leading=10.5,
        textColor=colors.HexColor('#1e293b')
    )

    table_cell_code = ParagraphStyle(
        'TableCellCode',
        parent=styles['Normal'],
        fontName='Courier-Bold',
        fontSize=8,
        leading=10,
        textColor=colors.HexColor('#4f46e5')
    )

    story = []

    # =========================================================================
    # COVER PAGE
    # =========================================================================
    story.append(Spacer(1, 40))
    story.append(Paragraph("NEXUSORCHESTRATOR", subtitle_style))
    story.append(Paragraph("Enterprise Operations &amp; User Manual", title_style))
    story.append(HRFlowable(width="100%", thickness=3, color=colors.HexColor('#4f46e5'), spaceBefore=8, spaceAfter=20))
    story.append(Paragraph(
        "An enterprise multi-cloud task automation and batch orchestration platform supporting native PowerShell (.ps1), "
        "Windows Batch (.bat / .cmd), Python (.py), Bash (.sh / .bash), Perl (.pl), and POSIX Shell workflows with "
        "Customer Job Folders, DAG Workflow Chains, SLA Watchdogs, Live Console Streaming, Maintenance Blackout Windows, "
        "Email &amp; SMS Error Alerting, AES-256-GCM + Windows DPAPI Vault Security, Active Directory / OIDC SSO, and PostgreSQL persistence.",
        body_style
    ))
    story.append(Spacer(1, 85))

    meta_text = f"""
    <b>Document Version:</b> {APP_VERSION} ({RELEASE_DATE})<br/>
    <b>Target Environments:</b> Windows Server (2016/2019/2022/2025), Linux, Google Cloud (GCP), Amazon Web Services (AWS), Docker<br/>
    <b>Supported Script Runtimes:</b> PowerShell 5.1/7+ (pwsh), Windows Batch (cmd.exe), Python 3.11+, Bash (.sh/.bash), Perl (.pl), POSIX Shell<br/>
    <b>Vault Cryptography:</b> AES-256-GCM Per-Secret Envelope Encryption + HKDF-SHA512 + Windows DPAPI + 600k PBKDF2-HMAC-SHA256<br/>
    <b>Web Interface &amp; API Docs:</b> https://&lt;server-fqdn&gt;:8090/ (IIS HTTPS) or http://localhost:8080/ &bull; /docs
    """
    story.append(Paragraph(meta_text, meta_style))
    story.append(PageBreak())

    # =========================================================================
    # CHAPTER 1: SYSTEM OVERVIEW & ARCHITECTURE
    # =========================================================================
    story.append(Paragraph("1. System Overview &amp; Architecture", h1_style))
    story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor('#e2e8f0'), spaceAfter=10))
    story.append(Paragraph(
        "NexusOrchestrator provides a centralized, robust engine to automate scripts without relying on "
        "fragmented local schedulers. It consists of three decoupled layers:",
        body_style
    ))
    story.append(Paragraph("• <b>FastAPI Asynchronous Web &amp; Streaming Layer:</b> Exposes RESTful CRUD endpoints, WebSocket/SSE/HTTP live console output streaming, 1-click process-tree cancellation, and interactive OpenAPI docs.", bullet_style))
    story.append(Paragraph("• <b>Orchestration, SLA &amp; Blackout Loops:</b> Asynchronous loops handling Cron/Interval/Daily M–F &amp; Holiday schedules, File Arrival Watchers, FIFO/Parallel Batch Queues, Multi-Step DAG Workflows, SLA Watchdogs, Maintenance Blackout Windows, and Automatic Log Retention.", bullet_style))
    story.append(Paragraph("• <b>6-Language Local &amp; Remote Execution Engine:</b> Executes PowerShell, Batch, Python, Bash, Perl, and POSIX Shell locally or remotely (WinRM, OpenSSH, or Nexus Agent) with live secret-redacted stdout/stderr streaming.", bullet_style))
    story.append(Paragraph("• <b>AES-256-GCM Vault, AD/OIDC SSO &amp; Relational Persistence:</b> Per-secret AES-256-GCM Envelope Encryption with Windows DPAPI Master Key protection, Active Directory / OIDC SSO + Client Folder-Scoped RBAC, backed by PostgreSQL 16 or SQLite.", bullet_style))

    story.append(Spacer(1, 10))

    # Architecture Table
    arch_data = [
        [Paragraph("Component", table_header_style), Paragraph("Technology", table_header_style), Paragraph("Purpose / Capability", table_header_style)],
        [Paragraph("Web Server", table_cell_code), Paragraph("Uvicorn / FastAPI", table_cell_style), Paragraph("High throughput asynchronous REST API and UI host", table_cell_style)],
        [Paragraph("Scheduler Loop", table_cell_code), Paragraph("Asyncio Worker", table_cell_style), Paragraph("Evaluates cron intervals, minutes, and hours triggers", table_cell_style)],
        [Paragraph("File Watcher", table_cell_code), Paragraph("Directory Scanner", table_cell_style), Paragraph("Monitors folders, validates file readiness, executes scripts", table_cell_style)],
        [Paragraph("Execution Engine", table_cell_code), Paragraph("Subprocess Worker", table_cell_style), Paragraph("Launches pwsh, cmd.exe, python.exe with argument injection", table_cell_style)],
        [Paragraph("Database", table_cell_code), Paragraph("PostgreSQL / SQLite", table_cell_style), Paragraph("Stores jobs, schedule settings, and historical execution logs", table_cell_style)],
    ]
    t = Table(arch_data, colWidths=[1.4*inch, 1.8*inch, 3.8*inch])
    t.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#1e293b')),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#cbd5e1')),
        ('PADDING', (0, 0), (-1, -1), 4),
        ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f8fafc')])
    ]))
    story.append(t)

    # =========================================================================
    # CHAPTER 2: FIELD-BY-FIELD CONFIGURATION REFERENCE
    # =========================================================================
    story.append(Spacer(1, 15))
    story.append(Paragraph("2. Field-by-Field Configuration Reference", h1_style))
    story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor('#e2e8f0'), spaceAfter=10))
    story.append(Paragraph(
        "Each scheduled job is defined by specific configuration properties accessible through the web dashboard modal:",
        body_style
    ))

    fields_data = [
        [Paragraph("Field Label", table_header_style), Paragraph("Type", table_header_style), Paragraph("Description &amp; Practical Examples", table_header_style)],
        [Paragraph("Job Name *", table_cell_code), Paragraph("String", table_cell_style), Paragraph("Unique identifier. e.g. <i>daily-db-backup</i>, <i>file-processor-hourly</i>.", table_cell_style)],
        [Paragraph("Script Type *", table_cell_code), Paragraph("Select", table_cell_style), Paragraph("Target interpreter: <b>powershell</b> (.ps1), <b>batch</b> (.bat/.cmd), <b>python</b> (.py), <b>bash</b> (.sh/.bash), <b>perl</b> (.pl), or <b>shell</b> (.sh).", table_cell_style)],
        [Paragraph("Script Source", table_cell_code), Paragraph("Radio", table_cell_style), Paragraph("Choose between an external file path or storing inline code directly in the database.", table_cell_style)],
        [Paragraph("Inline Script", table_cell_code), Paragraph("Text", table_cell_style), Paragraph("Script text stored with the job. <b>Check syntax</b> parses it without running it (PowerShell, Python, Bash/Shell; Batch gets common-mistake warnings; Perl is not checked). The same check runs on save and asks before saving a script with errors.", table_cell_style)],
        [Paragraph("Script Path", table_cell_code), Paragraph("Path", table_cell_style), Paragraph("Path relative to scripts/ folder or absolute path. e.g. <i>C:\\neldevsrc\\scripts\\process.ps1</i>.", table_cell_style)],
        [Paragraph("Arguments", table_cell_code), Paragraph("String", table_cell_style), Paragraph("Command-line arguments. Supports <i>{file}</i> token replacement during file triggers.", table_cell_style)],
        [Paragraph("Working Directory", table_cell_code), Paragraph("Path", table_cell_style), Paragraph("Execution working directory (CWD). Defaults to project root if left blank.", table_cell_style)],
        [Paragraph("Environment Variables", table_cell_code), Paragraph("JSON", table_cell_style), Paragraph("Custom environment variables in JSON format. e.g. <i>{\"ENV\": \"prod\", \"DEBUG\": \"1\"}</i>.", table_cell_style)],
        [Paragraph("Trigger Mode", table_cell_code), Paragraph("Select", table_cell_style), Paragraph("<b>Minutes</b>, <b>Hours</b>, <b>Cron</b>, <b>File Watch</b>, or <b>Manual</b>.", table_cell_style)],
        [Paragraph("Interval Value", table_cell_code), Paragraph("Number", table_cell_style), Paragraph("Numeric interval for minutes or hours (e.g. <i>15</i> for 15 minutes, <i>2</i> for 2 hours).", table_cell_style)],
        [Paragraph("Cron Expression", table_cell_code), Paragraph("Cron", table_cell_style), Paragraph("Standard 5-part cron syntax: <i>min hour day month weekday</i>. e.g. <i>0 8 * * 1-5</i>.", table_cell_style)],
        [Paragraph("Watch Folder", table_cell_code), Paragraph("Path", table_cell_style), Paragraph("Directory to monitor for incoming files. e.g. <i>C:\\Drops\\Incoming</i>.", table_cell_style)],
        [Paragraph("Watch Pattern", table_cell_code), Paragraph("Wildcard", table_cell_style), Paragraph("File pattern to match. e.g. <i>*.csv</i>, <i>*.txt</i>, <i>data_*.xlsx</i>.", table_cell_style)],
        [Paragraph("Post Action", table_cell_code), Paragraph("Select", table_cell_style), Paragraph("Action after successful run: <b>archive</b> (move to folder), <b>delete</b>, or <b>none</b>.", table_cell_style)],
        [Paragraph("Archive Folder", table_cell_code), Paragraph("Path", table_cell_style), Paragraph("Target folder for processed files when post action is set to archive.", table_cell_style)],
        [Paragraph("Timeout (Seconds)", table_cell_code), Paragraph("Integer", table_cell_style), Paragraph("Maximum allowable runtime before killing process tree. Default: 3600 (1 hour).", table_cell_style)],
        [Paragraph("Retries", table_cell_code), Paragraph("Count / Sec", table_cell_style), Paragraph("<b>Max Retries</b> and <b>Retry Delay</b>. A run that fails or times out is retried up to this many times; alerts and On-Failure chains fire only after the last attempt.", table_cell_style)],
        [Paragraph("Log Retention", table_cell_code), Paragraph("Days / Runs", table_cell_style), Paragraph("<b>Keep Logs (Days)</b> &amp; <b>Max Log Runs Kept</b> (Job &rarr; Client &rarr; System default 30d / 200 runs; 0 = Unlimited). Prevents frequent file-mover log buildup.", table_cell_style)],
        [Paragraph("DAG Workflows", table_cell_code), Paragraph("Job List", table_cell_style), Paragraph("<b>On-Success</b> and <b>On-Failure</b> downstream job chains with cycle validation and <i>UPSTREAM_*</i> context variables.", table_cell_style)],
        [Paragraph("SLA Watchdogs", table_cell_code), Paragraph("Sec / HH:MM", table_cell_style), Paragraph("<b>Long-Running SLA Warn (Sec)</b> (alerts without killing) and <b>Daily Completion Deadline (HH:MM)</b>.", table_cell_style)],
        [Paragraph("Error Email &amp; SMS", table_cell_code), Paragraph("Override/Inherit", table_cell_style), Paragraph("Job-level alert Email &amp; SMS numbers; if blank, automatically falls back to Client Folder Email &amp; SMS (Twilio, Webhook, or SMTP Gateway).", table_cell_style)],
        [Paragraph("Active Schedule", table_cell_code), Paragraph("Boolean", table_cell_style), Paragraph("Enables or pauses automatic timer/file execution.", table_cell_style)]
    ]
    t_fields = Table(fields_data, colWidths=[1.5*inch, 0.8*inch, 4.7*inch])
    t_fields.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#1e293b')),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#cbd5e1')),
        ('PADDING', (0, 0), (-1, -1), 3.5),
        ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f8fafc')])
    ]))
    story.append(t_fields)

    story.append(PageBreak())

    # =========================================================================
    # CHAPTER 3: SCHEDULING MODES & CRON GUIDE
    # =========================================================================
    story.append(Paragraph("3. Scheduling Modes &amp; Cron Reference", h1_style))
    story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor('#e2e8f0'), spaceAfter=10))

    story.append(Paragraph("Mode 1: Every X Minutes / Hours (Interval Schedules)", h2_style))
    story.append(Paragraph(
        "For periodic polling and recurring maintenance, select <b>Repeat Every X Minutes</b> or <b>Repeat Every X Hours</b>. "
        "The engine calculates the next execution timestamp as exactly <i>now + interval</i>, and recalculates after every completion.",
        body_style
    ))
    story.append(Paragraph("• <b>Every 15 Minutes:</b> Set Repeat Every (Minutes) = <code>15</code>", bullet_style))
    story.append(Paragraph("• <b>Every 2 Hours:</b> Set Repeat Every (Hours) = <code>2</code>", bullet_style))

    story.append(Paragraph("Mode 2: Cron Expressions", h2_style))
    story.append(Paragraph(
        "Standard 5-part cron syntax allows scheduling at specific times, days of the week, or calendar intervals:",
        body_style
    ))

    cron_data = [
        [Paragraph("Expression", table_header_style), Paragraph("Human Description", table_header_style), Paragraph("Use Case", table_header_style)],
        [Paragraph("*/15 * * * *", table_cell_code), Paragraph("Every 15 minutes", table_cell_style), Paragraph("Frequent health checks or queue drain", table_cell_style)],
        [Paragraph("0 * * * *", table_cell_code), Paragraph("At the start of every hour", table_cell_style), Paragraph("Hourly metric aggregation", table_cell_style)],
        [Paragraph("0 8 * * 1-5", table_cell_code), Paragraph("Weekdays at 8:00 AM", table_cell_style), Paragraph("Morning business reports and digests", table_cell_style)],
        [Paragraph("0 0 * * *", table_cell_code), Paragraph("Every night at midnight", table_cell_style), Paragraph("Database backup and log rotation", table_cell_style)],
        [Paragraph("0 22 * * 0", table_cell_code), Paragraph("Every Sunday at 10:00 PM", table_cell_style), Paragraph("Weekly maintenance window", table_cell_style)],
        [Paragraph("0 6 1 * *", table_cell_code), Paragraph("1st of every month at 6:00 AM", table_cell_style), Paragraph("Monthly billing and accounting reconciliation", table_cell_style)],
    ]
    t_cron = Table(cron_data, colWidths=[1.8*inch, 2.4*inch, 2.8*inch])
    t_cron.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#1e293b')),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#cbd5e1')),
        ('PADDING', (0, 0), (-1, -1), 4),
        ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f8fafc')])
    ]))
    story.append(t_cron)

    story.append(Paragraph("Schedule Validation", h2_style))
    story.append(Paragraph(
        "Schedules are validated when a job is created or edited. An invalid schedule is rejected with an explanatory "
        "message (HTTP 422) instead of being saved as a job that silently never runs:",
        body_style
    ))
    story.append(Paragraph("• <b>Cron:</b> must be a valid expression, e.g. <code>0 8 * * 1-5</code>. Values such as <code>61 * * * *</code> or free text are rejected.", bullet_style))
    story.append(Paragraph("• <b>Interval:</b> must be a positive duration: <code>30s</code>, <code>15m</code>, <code>2h</code>, <code>1d</code>, or a plain number of seconds. <code>0m</code> and <code>-5m</code> are rejected.", bullet_style))
    story.append(Paragraph("• <b>Daily:</b> 24-hour <code>HH:MM</code> from <code>00:00</code> to <code>23:59</code>. <code>25:99</code> is rejected.", bullet_style))
    story.append(Paragraph("• A schedule value is required for cron, interval and daily jobs. Manual and file-watch jobs need none.", bullet_style))
    story.append(Paragraph(
        "To audit jobs saved before this check existed, run <code>python scripts/check_job_schedules.py path/to/scheduler.db</code>. "
        "It is read-only and lists every job whose schedule is invalid or that is enabled but has no next run time.",
        body_style
    ))

    # =========================================================================
    # CHAPTER 4: FILE ARRIVAL TRIGGERS
    # =========================================================================
    story.append(Spacer(1, 15))
    story.append(Paragraph("4. File Arrival Triggers &amp; Data Pipeline Automation", h1_style))
    story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor('#e2e8f0'), spaceAfter=10))
    story.append(Paragraph(
        "File arrival triggers turn scripts into event-driven processing pipelines. Whenever a file matching the "
        "configured pattern lands in the watched folder, the scheduler fires the job immediately.",
        body_style
    ))
    story.append(Paragraph(
        "<b>File Copy Safety Protection:</b> Before launching a script, the engine inspects the file size twice over a time window "
        "and checks for active OS write locks. This prevents scripts from processing partially transferred or locked files.",
        callout_style
    ))

    story.append(Paragraph("Variables Automatically Injected Into Your Script:", h2_style))
    story.append(Paragraph("• <b>Environment Variables:</b>", bullet_style))
    story.append(Paragraph("&nbsp;&nbsp;&nbsp;&nbsp;PowerShell: <code>$env:TRIGGER_FILE_PATH</code> and <code>$env:TRIGGER_FILE_NAME</code><br/>"
                           "&nbsp;&nbsp;&nbsp;&nbsp;Windows Batch: <code>%TRIGGER_FILE_PATH%</code> and <code>%TRIGGER_FILE_NAME%</code><br/>"
                           "&nbsp;&nbsp;&nbsp;&nbsp;Python: <code>os.environ.get('TRIGGER_FILE_PATH')</code>", code_style))
    story.append(Paragraph("• <b>Command Line Argument Substitution:</b> If you specify <code>--input {file}</code> in the arguments field, <code>{file}</code> is replaced with the full file path. If omitted, the file path is automatically appended as the final parameter.", body_style))

    story.append(Paragraph("Post-Processing Actions:", h2_style))
    story.append(Paragraph("• <b>Archive:</b> Moves the file into your configured <code>archive_folder</code> upon exit code 0. If a file with the same name exists, it automatically appends a timestamp to prevent overwrites.", bullet_style))
    story.append(Paragraph("• <b>Delete:</b> Permanently removes the file after successful processing.", bullet_style))
    story.append(Paragraph("• <b>None:</b> Keeps the file in place and tracks its timestamp to avoid duplicate loops.", bullet_style))

    story.append(PageBreak())

    # =========================================================================
    # CHAPTER 5: LOGGING & TROUBLESHOOTING
    # =========================================================================
    story.append(Paragraph("5. Execution Logs, Exit Codes &amp; Diagnostics", h1_style))
    story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor('#e2e8f0'), spaceAfter=10))
    story.append(Paragraph(
        "Every single execution is logged to the database with millisecond timestamps, duration, exit code, and its stdout/stderr streams. "
        "Each stream is kept up to 2,000,000 characters; for larger output the start and the end are kept and a note marks where the middle was dropped "
        "(change with <code>MAX_JOB_OUTPUT_CHARS</code>, 0 = no limit). While a job runs, the live console shows the most recent 200,000 characters.",
        body_style
    ))

    story.append(Paragraph("Exit Code Meaning:", h2_style))
    story.append(Paragraph("• <b>Exit Code 0:</b> Success. The script finished cleanly without errors.", bullet_style))
    story.append(Paragraph("• <b>Exit Code > 0 (e.g. 1, 42, 255):</b> Failure. The script raised an unhandled exception or returned a non-zero exit code. Inspect Stderr in the log viewer.", bullet_style))
    story.append(Paragraph("• <b>Exit Code -1 (Status: timeout):</b> The script exceeded its configured <code>timeout_seconds</code>. The scheduler terminated the runaway process tree using Windows <code>taskkill /F /T</code>. A timeout is retried like a failure when the job has retries.", bullet_style))
    story.append(Paragraph("• <b>Status: cancelled:</b> Stopped by an operator, or by a planned stop or restart of the service (running jobs are ended and recorded, not re-run).", bullet_style))

    story.append(Spacer(1, 10))
    story.append(Paragraph("Sample PowerShell Script Template with Robust Error Handling:", h2_style))
    sample_code = """param (
    [string]$InputFile = $env:TRIGGER_FILE_PATH
)
try {
    Write-Host "Processing input file: $InputFile"
    if (-not (Test-Path $InputFile)) {
        throw "Input file not found: $InputFile"
    }
    # Perform automated work here...
    Write-Host "Task completed successfully."
    exit 0
} catch {
    Write-Error "Execution failed: $_"
    exit 1
}"""
    story.append(Paragraph(sample_code.replace('\n', '<br/>').replace(' ', '&nbsp;'), code_style))

    # =========================================================================
    # CHAPTER 6: PRODUCTION DEPLOYMENT & REST API
    # =========================================================================
    story.append(Spacer(1, 15))
    story.append(Paragraph("6. Production Deployment &amp; REST API Integration", h1_style))
    story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor('#e2e8f0'), spaceAfter=10))

    story.append(Paragraph("Automatic Windows Startup (Boot on Restart):", h2_style))
    story.append(Paragraph(
        "To ensure the scheduler starts automatically when the Windows machine boots, run the included setup script:",
        body_style
    ))
    story.append(Paragraph("powershell -ExecutionPolicy Bypass -File C:\\neldevsrc\\AntiGravity\\JobScheduler\\setup_windows_startup.ps1", code_style))

    story.append(Paragraph("PostgreSQL Database Configuration:", h2_style))
    story.append(Paragraph(
        "To switch from SQLite to PostgreSQL (such as Google Cloud SQL or local PostgreSQL):",
        body_style
    ))
    story.append(Paragraph("Edit <code>C:\\neldevsrc\\AntiGravity\\JobScheduler\\.env</code>:<br/>"
                           "<code>DATABASE_URL=postgresql+psycopg2://username:password@localhost:5432/scheduler_db</code>", code_style))
    story.append(Paragraph(
        "<b>Backing up SQLite.</b> While the service runs, the SQLite database is three files: <code>scheduler.db</code>, "
        "<code>scheduler.db-wal</code> and <code>scheduler.db-shm</code>. Stop the service before copying it, or copy all three together. "
        "Keep the file on a local disk; if it must be on a network share, set <code>SQLITE_WAL=false</code>.",
        body_style
    ))

    story.append(Paragraph("REST API Quick Reference:", h2_style))
    api_data = [
        [Paragraph("Method &amp; Endpoint", table_header_style), Paragraph("Description", table_header_style)],
        [Paragraph("GET /health", table_cell_code), Paragraph("Unauthenticated liveness check (status, app name, version) for monitors and installers", table_cell_style)],
        [Paragraph("GET /api/status", table_cell_code), Paragraph("System telemetry, active jobs count, and platform detection (requires sign-in)", table_cell_style)],
        [Paragraph("POST /api/auth/login", table_cell_code), Paragraph("Sign in (local or Active Directory) and receive a session token; repeated failures trigger a temporary lockout (HTTP 429)", table_cell_style)],
        [Paragraph("POST /api/auth/users", table_cell_code), Paragraph("Create a user with a role and optional Client Folder scope (admin only)", table_cell_style)],
        [Paragraph("GET /api/docs/pdf, /api/docs/video", table_cell_code), Paragraph("Download this manual and the overview video (requires sign-in)", table_cell_style)],
        [Paragraph("GET /api/jobs", table_cell_code), Paragraph("List all configured jobs with latest run status (run output is not included)", table_cell_style)],
        [Paragraph("POST /api/jobs", table_cell_code), Paragraph("Create a new scheduled job", table_cell_style)],
        [Paragraph("POST /api/jobs/check-syntax", table_cell_code), Paragraph("Parse an inline script and report syntax errors without running it", table_cell_style)],
        [Paragraph("POST /api/jobs/{id}/run", table_cell_code), Paragraph("Trigger immediate manual execution of a job (supports runtime_params)", table_cell_style)],
        [Paragraph("POST /api/jobs/{id}/cancel", table_cell_code), Paragraph("1-click Stop/Cancel any active running or queued execution of a job", table_cell_style)],
        [Paragraph("POST /api/jobs/{id}/toggle", table_cell_code), Paragraph("Toggle enabled/disabled state of a job schedule", table_cell_style)],
        [Paragraph("POST /api/jobs/{id}/test-alert-email", table_cell_code), Paragraph("Verify Job -> Client email routing and send test SMTP alert", table_cell_style)],
        [Paragraph("POST /api/jobs/{id}/test-alert-sms", table_cell_code), Paragraph("Verify Job -> Client SMS routing and send test text message", table_cell_style)],
        [Paragraph("GET /api/runs", table_cell_code), Paragraph("Query execution history with status and job filters. Output is left out unless <code>include_output=true</code>; use <code>GET /api/runs/{id}</code> for one run's full log", table_cell_style)],
        [Paragraph("GET /api/runs/{id}/live", table_cell_code), Paragraph("Live streaming stdout/stderr tail snapshot (plus SSE /stream &amp; /ws/runs/{id}; the WebSocket requires sign-in: a one-time ticket from POST /api/auth/ws-ticket passed as ?ticket=, or the Authorization / X-API-Key header)", table_cell_style)],
        [Paragraph("POST /api/runs/{id}/cancel", table_cell_code), Paragraph("Terminate active OS process tree or cancel queued run immediately", table_cell_style)],
        [Paragraph("POST /api/runs/prune", table_cell_code), Paragraph("Enforce Job -> Client -> System log retention (days &amp; max iterations) now", table_cell_style)],
        [Paragraph("GET / POST /api/maintenance", table_cell_code), Paragraph("Manage Weekly &amp; One-Time Maintenance / Patching Blackout Windows", table_cell_style)],
        [Paragraph("POST /api/auth/sso/mappings", table_cell_code), Paragraph("Map Active Directory / OIDC groups &amp; users to roles and Client Folder scopes", table_cell_style)],
        [Paragraph("GET /docs", table_cell_code), Paragraph("Interactive Swagger / OpenAPI live documentation", table_cell_style)]
    ]
    t_api = Table(api_data, colWidths=[2.2*inch, 4.8*inch])
    t_api.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#1e293b')),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#cbd5e1')),
        ('PADDING', (0, 0), (-1, -1), 3.5),
        ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f8fafc')])
    ]))
    story.append(t_api)

    # =========================================================================
    # CHAPTER 7: ENTERPRISE MULTI-CLOUD DEPLOYMENT (GCP & AWS)
    # =========================================================================
    story.append(PageBreak())
    story.append(Paragraph("7. Multi-Cloud Enterprise Deployment: GCP &amp; AWS", h1_style))
    story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor('#e2e8f0'), spaceAfter=10))

    story.append(Paragraph(
        "The Job Scheduler contains zero proprietary vendor dependencies. It is completely portable across "
        "<b>Google Cloud Platform (GCP)</b>, <b>Amazon Web Services (AWS)</b>, and on-premises datacenters.",
        body_style
    ))

    story.append(Paragraph("A. Google Cloud Platform (GCP) Deployment", h2_style))
    story.append(Paragraph("<b>Prerequisites:</b> Active GCP billing project, gcloud CLI authenticated, and APIs enabled "
                           "(<code>run.googleapis.com</code>, <code>sqladmin.googleapis.com</code>, <code>artifactregistry.googleapis.com</code>).", body_style))
    gcp_steps = """# 1. Provision Managed Cloud SQL PostgreSQL 16
gcloud sql instances create scheduler-db --database-version=POSTGRES_16 --tier=db-custom-2-7680 --region=us-central1
gcloud sql databases create scheduler_db --instance=scheduler-db

# 2. Build Container Image with PowerShell pwsh & Python 3.13
gcloud builds submit --tag us-central1-docker.pkg.dev/PROJECT_ID/repo/scheduler:latest -f gcp/Dockerfile .

# 3. Or do all of the above and deploy in one step with the bundled script
#    (Windows: .\\gcp\\deploy-cloud-run.ps1)
GCP_PROJECT_ID=PROJECT_ID ./gcp/deploy-cloud-run.sh"""
    story.append(Paragraph(gcp_steps.replace('\n', '<br/>').replace(' ', '&nbsp;'), code_style))
    story.append(Paragraph(
        "<b>Use the script for the deploy step.</b> The scheduler runs inside the web process, so the script deploys exactly one always-on "
        "instance (<code>--min-instances=1 --max-instances=1 --no-cpu-throttling</code>): only one process schedules against a database. A second instance pointed at the same database stays on standby (console and API only) and takes over if the first stops renewing its lease. "
        "It sets <code>AUTH_REQUIRED=true</code> and keeps the database URL, the vault master key, the session signing key and the first "
        "admin password in Secret Manager. Read the first password with "
        "<code>gcloud secrets versions access latest --secret=scheduler-admin-password</code>. The container runs as an unprivileged user. "
        "For a GCE Windows VM, <code>gcp/deploy-gce-windows.ps1</code> requires <code>-AllowedSourceRanges</code> (the networks allowed to reach it).",
        body_style
    ))

    story.append(Spacer(1, 10))
    story.append(Paragraph("B. Amazon Web Services (AWS) Deployment", h2_style))
    story.append(Paragraph("<b>Prerequisites:</b> AWS CLI v2 configured, Docker Desktop, and IAM permissions for "
                           "<code>AmazonECS_FullAccess</code>, <code>AmazonEC2ContainerRegistryFullAccess</code>, and <code>AmazonRDSFullAccess</code>.", body_style))
    aws_steps = """# 1. Provision Managed Amazon RDS PostgreSQL 16
aws rds create-db-instance --db-instance-identifier scheduler-db --db-instance-class db.t4g.small --engine postgres --allocated-storage 20

# 2. Build & Push Multi-Language Container Image to AWS ECR
aws ecr get-login-password | docker login --username AWS --password-stdin <ACCOUNT>.dkr.ecr.us-east-1.amazonaws.com
docker build -t jobscheduler:latest -f gcp/Dockerfile .
docker tag jobscheduler:latest <ACCOUNT>.dkr.ecr.us-east-1.amazonaws.com/jobscheduler:latest
docker push <ACCOUNT>.dkr.ecr.us-east-1.amazonaws.com/jobscheduler:latest

# 3. Launch Serverless Fargate Task on ECS Cluster (desired-count=1)
aws ecs create-service --cluster scheduler-cluster --service-name scheduler-app \\
  --task-definition scheduler-task --desired-count 1 --launch-type FARGATE"""
    story.append(Paragraph(aws_steps.replace('\n', '<br/>').replace(' ', '&nbsp;'), code_style))
    story.append(Paragraph(
        "<b>Run exactly one task.</b> Set <code>APP_ENV=production</code> (sign-in is then required) and supply <code>DATABASE_URL</code>, "
        "<code>ENCRYPTION_MASTER_KEY</code>, <code>AUTH_SECRET_KEY</code> and <code>DEFAULT_ADMIN_PASSWORD</code> from AWS Secrets Manager. "
        "Without a fixed master key, stored credentials become unreadable after the task restarts.",
        body_style
    ))

    story.append(Spacer(1, 10))
    story.append(Paragraph("C. On-Premises &amp; Dedicated Windows Server Installation (2019 / 2022 / 2025)", h2_style))
    story.append(Paragraph(
        "<b>Prerequisites:</b> Windows Server 2019/2022/2025 (64-bit, local Admin), 64-bit Python 3.11–3.13 on PATH, "
        "PowerShell 5.1/7, WinSCP (for internal FTP/SFTP jobs), NSSM (recommended service wrapper), PostgreSQL 16 (or local SQLite), "
        "inbound TCP port 8080/443, and an Active Directory Service Account (e.g. <code>CORP\\svc_nexus_orch</code>) granted "
        "<b>Log on as a service</b> (<code>SeServiceLogonRight</code>) plus Modify NTFS/SMB access to <code>C:\\NexusOrchestrator</code> "
        "and watched UNC shares (<code>\\\\fileshare\\incoming</code>).",
        body_style
    ))
    win_steps = """# 1. Clone or extract repository into C:\\NexusOrchestrator (Elevated PowerShell)
git clone git@gitlab.com:nelnet-group3/nexus-orchestrator.git C:\\NexusOrchestrator
cd C:\\NexusOrchestrator

# 2. Run Turnkey Production Installer (creates .venv, generates the vault master key, requires sign-in, opens firewall & registers service)
.\\install_windows_server.ps1 -Port 8080 -DatabaseUrl "postgresql+psycopg2://scheduler_app:Pass!@pg-host:5432/scheduler_db"

# 3. Verify Windows Service & Health Endpoint (Optional: front with IIS Reverse Proxy for HTTPS :443)
Get-Service NexusOrchestrator
Invoke-RestMethod -Uri "http://localhost:8080/health" """
    story.append(Paragraph(win_steps.replace('\n', '<br/>').replace(' ', '&nbsp;'), code_style))

    # =========================================================================
    # CHAPTER 8: ENTERPRISE V2.0 ORCHESTRATION, VAULT, QUEUES & RBAC
    # =========================================================================
    story.append(PageBreak())
    story.append(Paragraph("8. Enterprise Orchestration: Folders, Queues, Vault &amp; RBAC", h1_style))
    story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor('#e2e8f0'), spaceAfter=10))

    story.append(Paragraph("A. Customer Job Folders &amp; Inherited Customer Defaults", h2_style))
    story.append(Paragraph(
        "Jobs are organized into dedicated Customer Folders alongside a built-in <b>Generic / Internal Support</b> folder "
        "(<code>GENERIC</code>) for internal IT and non-customer support automation. Each Customer Folder defines inheritable "
        "defaults: Default Script Folder, Default Working Directory, Default Watch &amp; Archive Folders, Default Target Server, "
        "Default Domain Account Permission, Default Batch Queue, Default Holiday Calendar, and Pre-Setup Variables.",
        body_style
    ))

    story.append(Paragraph("B. Batch Queues (Single-Threaded Serial vs. Multi-Threaded Parallel)", h2_style))
    story.append(Paragraph("• <b>Single-Thread-Serial (max_concurrency=1):</b> Strict FIFO serial execution preventing job collisions and resource overload.", bullet_style))
    story.append(Paragraph("• <b>Default-MultiThread (max_concurrency=N):</b> Runs non-blocking jobs concurrently in parallel.", bullet_style))
    story.append(Paragraph("• <b>Pause Controls:</b> Operators can pause/resume individual jobs, entire Batch Queues, or entire Customer Folders.", bullet_style))

    story.append(Paragraph("C. M–F Weekday Filters, Holiday Logic &amp; Downtime Missed-Job Recovery", h2_style))
    story.append(Paragraph("• <b>Weekday Filtering:</b> Restrict any interval (every X mins/hours), daily HH:MM schedule, cron, or file trigger to Monday–Friday or custom days.", bullet_style))
    story.append(Paragraph("• <b>Holiday Calendars:</b> Optional per job/customer (e.g. Software 1 jobs can ignore holidays while Software 2 workflows attach the US Federal &amp; Business Holiday Calendar to Skip or Defer to Next Business Day).", bullet_style))
    story.append(Paragraph("• <b>Downtime Recovery:</b> Persistent engine heartbeats detect missed schedules while the server was down and apply per-job recovery policies (<code>run_once_immediately</code>, <code>run_within_grace</code>, or <code>skip_and_log</code>). A planned stop or restart of the service ends jobs that are still running and records them as cancelled.", bullet_style))

    story.append(Paragraph("D. Internal WinSCP FTP/SFTP Polling &amp; Local/Remote Server Execution", h2_style))
    story.append(Paragraph(
        "Includes <code>scripts/sample_winscp_ftp_poll.ps1</code> for internal FTP/FTPS/SFTP file polling using WinSCP or PowerShell "
        "without external MFT dependencies. Jobs can run locally or remotely via <b>WinRM PowerShell Remoting</b>, <b>OpenSSH</b>, or <b>Nexus Remote Agent</b> (opt-in; see section G), "
        "and scripts can reside purely on the hard drive (<code>script_path</code>) with zero script code stored inside the database.",
        body_style
    ))

    story.append(Paragraph("E. AES-256-GCM Credential Vault, Password Rotation, AD/OIDC SSO &amp; Scoped RBAC", h2_style))
    story.append(Paragraph("• <b>AES-256-GCM Envelope Encryption + Windows DPAPI:</b> Every stored secret uses a unique 256-bit DEK wrapped by a 256-bit HKDF-SHA512 KEK, with machine-bound Windows DPAPI Master Key protection on Windows Server.", bullet_style))
    story.append(Paragraph("• <b>Automated External Domain Password Rotation:</b> External systems call <code>PUT /api/credentials/by-name/{name}/rotate-password</code> using a least-privilege <code>credential_rotator</code> API Key (see <code>scripts/rotate_domain_password.ps1</code>).", bullet_style))
    story.append(Paragraph("• <b>Active Directory &amp; OIDC Single Sign-On:</b> Native Windows <code>LogonUserW</code> / LDAP Active Directory authentication and OIDC SSO with AD Group-to-Role mappings.", bullet_style))
    story.append(Paragraph("• <b>Client Folder-Scoped RBAC:</b> Restrict operators, viewers, or API keys to specific Client Folder(s), backed by an immutable Security Audit Trail (admins only). Folder-limited users can chain only to jobs in their own folders and can use only credentials already used there.", bullet_style))
    story.append(Paragraph("• <b>Secrets stay with the server:</b> Job scripts do not inherit the server's own secrets (vault master key, signing key, database URL, mail and SMS passwords). A credential still used by a job or Client Folder cannot be deleted. If a job's Run-As credential is missing, the run fails instead of running as the service account.", bullet_style))

    story.append(Paragraph("F. DAG Workflows, SLA Watchdogs, Live Console Tail/Kill, Blackout Windows &amp; Log Retention", h2_style))
    story.append(Paragraph("• <b>Multi-Step DAG Job Chains:</b> Trigger downstream jobs automatically <b>On Success</b> or <b>On Failure/Timeout</b> with built-in cycle detection and <code>$env:PARAM_UPSTREAM_*</code> variables.", bullet_style))
    story.append(Paragraph("• <b>Email &amp; SMS Error + SLA Alerting:</b> Concurrent Email and SMS text alerts (Twilio, REST Webhook, or Carrier Email-to-SMS Gateway) using <b>Job Override &rarr; Client Folder Fallback</b>, including non-destructive <b>Long-Running SLA</b> and <b>Daily HH:MM Completion Deadline</b> watchdogs.", bullet_style))
    story.append(Paragraph("• <b>Live Streaming Console &amp; 1-Click Stop:</b> Watch real-time secret-redacted <code>stdout</code>/<code>stderr</code> output while scripts execute and terminate stuck local/remote process trees with one click.", bullet_style))
    story.append(Paragraph("• <b>Maintenance Blackout Windows &amp; Log Retention:</b> Schedule Weekly or One-Time patching windows that hold or skip due jobs without false alerts, and cap high-frequency file-mover logs by both <b>Max Days</b> and <b>Max Iterations Kept</b>.", bullet_style))

    story.append(Paragraph("G. Users, Roles &amp; Sign-In Security", h2_style))
    story.append(Paragraph(
        "<b>First run.</b> A new install creates only the <code>admin</code> account with a random password, saved to "
        "<code>.initial_admin_password.txt</code> in the install folder (delete the file after signing in). It is shown on screen only when "
        "the server is started by hand in a console; it is never written to service or container logs. Set "
        "<code>DEFAULT_ADMIN_PASSWORD</code> to choose your own; well-known values such as <code>Admin123!</code> are ignored. "
        "No operator or viewer accounts are created for you.",
        body_style
    ))
    story.append(Paragraph(
        "<b>Creating users.</b> An admin opens <i>Vault &amp; Access Control</i> and fills in the add-user form (username, password of at "
        "least 6 characters&mdash;a long passphrase is recommended, role, optional Client Folder limit), or calls "
        "<code>POST /api/auth/users</code> with <code>{\"username\": \"jsmith\", \"password\": \"...\", \"role\": \"operator\", "
        "\"allowed_customer_ids\": [3]}</code>. Active Directory users are created with provider <code>active_directory</code> and no "
        "password, and sign in as <code>DOMAIN\\user</code>; AD groups can also be mapped to roles. Automation uses an API key sent as an "
        "<code>X-API-Key</code> header.",
        body_style
    ))
    roles_data = [
        [Paragraph("Role", table_header_style), Paragraph("Permissions", table_header_style)],
        [Paragraph("admin", table_cell_code), Paragraph("Everything, including users, credentials (manage and reveal), password rotation, the audit log and clearing run history", table_cell_style)],
        [Paragraph("operator", table_cell_code), Paragraph("View, run, create and edit jobs, queues, customers, holidays and variables; use credentials (cannot reveal or manage them)", table_cell_style)],
        [Paragraph("viewer", table_cell_code), Paragraph("Read-only, including the PDF manual and overview video", table_cell_style)],
        [Paragraph("auditor", table_cell_code), Paragraph("Read-only like a viewer, plus the audit log: filter, CSV export, run ledger export and integrity check. Cannot change anything", table_cell_style)],
        [Paragraph("credential_rotator", table_cell_code), Paragraph("Only the password-rotation API; intended for external automation", table_cell_style)],
        [Paragraph("job_author", table_cell_code), Paragraph("Create and edit jobs, queues, customers, holidays and variables; cannot run jobs", table_cell_style)],
        [Paragraph("job_runner", table_cell_code), Paragraph("Run, pause and stop existing jobs; cannot change them", table_cell_style)],
        [Paragraph("job_approver", table_cell_code), Paragraph("Review and approve or reject other people's job changes; cannot write or run jobs", table_cell_style)],
    ]
    t_roles = Table(roles_data, colWidths=[1.6*inch, 5.4*inch])
    t_roles.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#1e293b')),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#cbd5e1')),
        ('PADDING', (0, 0), (-1, -1), 3.5),
        ('VALIGN', (0, 0), (-1, -1), 'TOP'),
        ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f8fafc')])
    ]))
    story.append(Spacer(1, 4))
    story.append(t_roles)
    story.append(Spacer(1, 8))
    story.append(Paragraph(
        "<b>Lockout.</b> After 5 failed sign-ins for the same IP address and username, that pair is locked out for 15 minutes (HTTP 429), "
        "even with the correct password. Other users are unaffected. Behind a reverse proxy all clients share the proxy's address, so "
        "forward the client address or raise the limit.",
        body_style
    ))
    env_heading = Paragraph("Security and operations settings in <code>.env</code>", h2_style)
    env_data = [
        [Paragraph("Setting", table_header_style), Paragraph("Purpose", table_header_style)],
        [Paragraph("AUTH_REQUIRED", table_cell_code), Paragraph("Require sign-in for every request. Defaults to <code>true</code> when <code>APP_ENV=production</code>, and the installer and cloud deploy scripts set it. When false, any client that can reach the server is treated as an administrator (development only; a warning is logged at startup). Cross-site browser requests are still blocked.", table_cell_style)],
        [Paragraph("AUTH_SECRET_KEY", table_cell_code), Paragraph("Signs session tokens. Leave blank to auto-generate a persistent random key (<code>.auth_signing.key</code>). Placeholder values are ignored.", table_cell_style)],
        [Paragraph("DEFAULT_ADMIN_PASSWORD", table_cell_code), Paragraph("Initial admin password for a brand-new database. Blank = generate a random one. Used only when seeding.", table_cell_style)],
        [Paragraph("AGENT_MODE_ENABLED", table_cell_code), Paragraph("Enables the worker-agent endpoint (<code>/api/agent/execute</code>) on a server that runs jobs for another scheduler. Default <code>false</code>.", table_cell_style)],
        [Paragraph("AGENT_SHARED_SECRET", table_cell_code), Paragraph("Shared secret between the scheduler and its agents: 16+ characters, not a placeholder, identical on both servers. Without it the agent endpoint stays disabled and remote-agent jobs fail.", table_cell_style)],
        [Paragraph("CORS_ALLOWED_ORIGINS", table_cell_code), Paragraph("Comma-separated exact origins allowed to call the API from another website. Empty (default) = none. The bundled UI is same-origin and needs nothing here.", table_cell_style)],
        [Paragraph("LOGIN_MAX_FAILURES / LOGIN_LOCKOUT_SECONDS", table_cell_code), Paragraph("Failed sign-ins before lockout (default 5) and lockout length in seconds (default 900).", table_cell_style)],
        [Paragraph("SECURITY_HEADERS", table_cell_code), Paragraph("Browser protection headers (content security policy, no framing, no sniffing; HSTS over https). Default <code>true</code>; turn off only if a reverse proxy already sets them.", table_cell_style)],
        [Paragraph("MAX_JOB_OUTPUT_CHARS / LIVE_OUTPUT_TAIL_CHARS", table_cell_code), Paragraph("Most characters kept per output stream of a run (default 2,000,000; 0 = no limit), and how much of the end the live console shows while a job runs (default 200,000).", table_cell_style)],
        [Paragraph("SQLITE_WAL / SQLITE_BUSY_TIMEOUT_MS", table_cell_code), Paragraph("SQLite only. Write-ahead logging (default <code>true</code>; set <code>false</code> for a database on a network share) and how long a writer waits for a lock (default 5000 ms).", table_cell_style)],
    ]
    t_env = Table(env_data, colWidths=[2.2*inch, 4.8*inch])
    t_env.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#1e293b')),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#cbd5e1')),
        ('PADDING', (0, 0), (-1, -1), 3.5),
        ('VALIGN', (0, 0), (-1, -1), 'TOP'),
        ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f8fafc')])
    ]))
    story.append(KeepTogether([env_heading, t_env]))

    story.append(Paragraph("H. Hardening an Existing Server After an Upgrade", h2_style))
    story.append(Paragraph(
        "A new install is secure by default, but an upgraded server keeps its old database and <code>.env</code>, so accounts created by "
        "earlier versions may still use publicly known default passwords. After copying the update over the install folder "
        "(build it with <code>prepare_server_copy.ps1</code>), run on the server:",
        body_style
    ))
    story.append(Paragraph("powershell -ExecutionPolicy Bypass -File .\\scripts\\upgrade_server_security.ps1 -DryRun", code_style))
    story.append(Paragraph(
        "The dry run reports what would change and modifies nothing. Run it again without <code>-DryRun</code> to apply. The script backs up "
        "<code>.env</code> and the SQLite database, stops and restarts the service or scheduled task, replaces a placeholder signing key, "
        "keeps remote agents working when a strong agent secret is already set, rotates default-password accounts (new passwords are shown once "
        "and saved to <code>.rotated_passwords.txt</code>&mdash;store them, then delete the file; add <code>-DisableOperatorViewer</code> to "
        "deactivate operator/viewer accounts instead), and lists jobs with invalid schedules. It is safe to re-run. PostgreSQL deployments "
        "should take their own database backup first.",
        body_style
    ))

    doc.build(story, canvasmaker=NumberedCanvas)
    return output_path


if __name__ == "__main__":
    out = generate_pdf_manual()
    print(f"Generated PDF Manual at: {out} ({os.path.getsize(out)} bytes)")
