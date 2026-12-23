"""Generate the one-page NexusOrchestrator sell sheet (PDF).

Usage:  python scripts/make_sell_sheet.py [output.pdf]
Default output: app/docs_assets/NexusOrchestrator_Sell_Sheet.pdf (served by the Help tab).
"""
import sys
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from app.version import APP_VERSION  # noqa: E402

NAVY = colors.HexColor("#0f2a47")
TEAL = colors.HexColor("#0e8a8a")
LIGHT = colors.HexColor("#eef4f8")
GRAY = colors.HexColor("#44505c")

W, H = letter
M = 40

HEADLINE = "One place to schedule, run and watch every script you depend on."
SUB = ("PowerShell, Batch, Python and Bash jobs, scheduled and monitored from a single secure web console, "
       "organized by customer, with no per-job licensing.")

PAIN = [
    "Scripts scattered across servers, Task Scheduler entries and cron files",
    "Passwords sitting in script files and nobody sure who can run what",
    "A job silently missed while a server was rebooting",
    "No single view of what ran, what failed and why",
]

FEATURES = [
    ("Flexible scheduling", "Every N minutes/hours, daily times, Mon-Fri or chosen weekdays, full cron, "
                            "file-arrival triggers, holiday calendars and blackout windows."),
    ("Missed-job recovery", "Heartbeats detect downtime. Per-job policy: catch up now, catch up in a "
                            "grace window, or skip and log."),
    ("Batch queues", "Serial queues for jobs that must not collide, parallel queues for those that "
                     "shouldn't wait. Pause a job, queue or whole customer."),
    ("Customer folders", "Set paths, servers, accounts, queue and holiday calendar once per customer; "
                         "every job inherits them."),
    ("Local or remote", "Run in place or dispatch over WinRM, OpenSSH or the optional Nexus agent. "
                        "Scripts stay on disk or UNC shares."),
    ("Live console", "Watch output stream in the browser with secrets redacted, and stop a stuck run "
                     "with one click."),
    ("Workflows and alerts", "Chain jobs on success or failure; email and SMS alerts on errors and SLA "
                             "breaches with per-customer routing."),
    ("Prompts and variables", "Global and customer variables, plus runtime questions an operator answers "
                              "when clicking Run."),
]

SECURITY = [
    "AES-256-GCM encrypted credential vault with Windows DPAPI binding",
    "Role-based access: admin, operator, viewer, credential rotator, scoped by customer",
    "Active Directory / OIDC sign-in with group-to-role mapping",
    "Sign-in lockout, authenticated WebSockets, cross-site request protection",
    "Password-rotation API for CyberArk, BeyondTrust or AD scripts",
    "Change control: a second person approves job changes; edited scripts are refused until re-approved; every change kept",
]

FACTS = [
    ("Runs on", "Windows Server 2016-2025, or Linux / cloud (GCP, AWS guide included)"),
    ("Database", "SQLite out of the box, PostgreSQL supported"),
    ("Interface", "Browser dashboard, REST API, in-app help, PDF manual and narrated video"),
    ("Setup", "Scripted Windows install; runs as a service behind IIS or any reverse proxy"),
]


def wrap(c, text, font, size, width):
    words, lines, cur = text.split(), [], ""
    for w in words:
        t = (cur + " " + w).strip()
        if c.stringWidth(t, font, size) <= width:
            cur = t
        else:
            lines.append(cur)
            cur = w
    if cur:
        lines.append(cur)
    return lines


def para(c, text, x, y, width, font="Helvetica", size=9, color=GRAY, lead=11.5):
    c.setFillColor(color)
    c.setFont(font, size)
    for line in wrap(c, text, font, size, width):
        c.drawString(x, y, line)
        y -= lead
    return y


def build(out):
    c = canvas.Canvas(str(out), pagesize=letter)
    c.setTitle("NexusOrchestrator Sell Sheet")

    # Header band
    c.setFillColor(NAVY)
    c.rect(0, H - 118, W, 118, stroke=0, fill=1)
    c.setFillColor(TEAL)
    c.rect(0, H - 122, W, 4, stroke=0, fill=1)
    c.setFillColor(colors.white)
    c.setFont("Helvetica-Bold", 26)
    c.drawString(M, H - 52, "NexusOrchestrator")
    c.setFont("Helvetica", 10)
    c.setFillColor(colors.HexColor("#9fd6d6"))
    c.drawString(M, H - 68, "Enterprise script orchestration and batch job scheduling")
    y = para(c, HEADLINE, M, H - 92, W - 2 * M, "Helvetica-Bold", 13, colors.white, 15)

    # Intro
    y = H - 122 - 24
    y = para(c, SUB, M, y, W - 2 * M, size=10.5, lead=13.5)

    # Pain points
    y -= 8
    c.setFillColor(NAVY)
    c.setFont("Helvetica-Bold", 11.5)
    c.drawString(M, y, "Sound familiar?")
    y -= 15
    for p in PAIN:
        c.setFillColor(TEAL)
        c.circle(M + 3, y + 3, 2, stroke=0, fill=1)
        y = para(c, p, M + 12, y, W - 2 * M - 12, size=9.5)

    # Feature grid, two columns
    y -= 8
    c.setFillColor(NAVY)
    c.setFont("Helvetica-Bold", 11.5)
    c.drawString(M, y, "What it does")
    y -= 8
    colw = (W - 2 * M - 14) / 2
    top = y
    cell_h = 62
    for i, (title, body) in enumerate(FEATURES):
        col, row = i % 2, i // 2
        x = M + col * (colw + 14)
        cy = top - row * (cell_h + 6)
        c.setFillColor(LIGHT)
        c.roundRect(x, cy - cell_h, colw, cell_h, 4, stroke=0, fill=1)
        c.setFillColor(TEAL)
        c.rect(x, cy - cell_h, 3, cell_h, stroke=0, fill=1)
        c.setFillColor(NAVY)
        c.setFont("Helvetica-Bold", 9.5)
        c.drawString(x + 11, cy - 14, title)
        para(c, body, x + 11, cy - 27, colw - 20, size=8.4, lead=10.2)
    y = top - 4 * (cell_h + 6) - 6

    # Security + facts side by side
    c.setFillColor(NAVY)
    c.setFont("Helvetica-Bold", 11.5)
    c.drawString(M, y, "Built to be trusted with credentials")
    c.drawString(M + colw + 14, y, "At a glance")
    y -= 14
    ys = y
    for s in SECURITY:
        c.setFillColor(TEAL)
        c.circle(M + 3, ys + 3, 2, stroke=0, fill=1)
        ys = para(c, s, M + 12, ys, colw - 12, size=8.6, lead=10.4) - 1.5
    yf = y
    x2 = M + colw + 14
    for k, v in FACTS:
        c.setFillColor(NAVY)
        c.setFont("Helvetica-Bold", 8.6)
        c.drawString(x2, yf, k)
        yf = para(c, v, x2 + 52, yf, colw - 52, size=8.6, lead=10.4) - 3.5

    # Footer
    c.setFillColor(NAVY)
    c.rect(0, 0, W, 46, stroke=0, fill=1)
    c.setFillColor(colors.white)
    c.setFont("Helvetica-Bold", 10.5)
    c.drawString(M, 27, "See it running: ask for a 20-minute walkthrough.")
    c.setFont("Helvetica", 8.5)
    c.setFillColor(colors.HexColor("#9fd6d6"))
    c.drawString(M, 14, f"NexusOrchestrator v{APP_VERSION}   |   Contact: ______________________")
    c.showPage()
    c.save()


if __name__ == "__main__":
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "app" / "docs_assets" / "NexusOrchestrator_Sell_Sheet.pdf"
    build(out)
    print("Wrote", out)
