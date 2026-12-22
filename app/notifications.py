import asyncio
from datetime import datetime
from email.message import EmailMessage
import html
import logging
import re
import smtplib
import socket
import ssl
from typing import Any, Dict, List, Optional, Tuple
import httpx

from app.config import settings
from app.database import get_db_context
from app.models import AuditLog, Credential, Customer, Job, JobRun
from app.security import credential_context, vault_crypto

logger = logging.getLogger("scheduler.notifications")


# ==============================================================================
# 1. RECIPIENT PARSING & JOB -> CLIENT FALLBACK RESOLUTION (EMAIL & SMS)
# ==============================================================================
def parse_email_addresses(raw: Optional[str]) -> List[str]:
    """Splits comma- or semicolon-delimited email strings into a deduplicated list."""
    if not raw:
        return []
    seen = set()
    result: List[str] = []
    for part in re.split(r"[,;]+", raw):
        addr = part.strip()
        if addr and "@" in addr and addr.lower() not in seen:
            seen.add(addr.lower())
            result.append(addr)
    return result


def parse_sms_numbers(raw: Optional[str]) -> List[str]:
    """Splits comma- or semicolon-delimited phone numbers or SMS gateways into a deduplicated list."""
    if not raw:
        return []
    seen = set()
    result: List[str] = []
    for part in re.split(r"[,;]+", raw):
        item = part.strip()
        if not item:
            continue
        if "@" in item:
            key = item.lower()
            if key not in seen:
                seen.add(key)
                result.append(item)
            continue
        digits_plus = re.sub(r"[\s().-]+", "", item)
        if re.match(r"^\d{10}$", digits_plus):
            digits_plus = f"+1{digits_plus}"
        elif re.match(r"^1\d{10}$", digits_plus):
            digits_plus = f"+{digits_plus}"
        if digits_plus and digits_plus not in seen:
            seen.add(digits_plus)
            result.append(digits_plus)
    return result


def _one_line(value: Any, limit: int = 200) -> str:
    """Text that is safe in a mail header or a one-line summary: no line breaks or other control characters.
    A job or Client Folder name with a line break in it used to make building the message fail, and the
    alert was dropped without a trace."""
    return re.sub(r"[\x00-\x1f\x7f]+", " ", str(value if value is not None else "")).strip()[:limit]


def allowed_alert_domains() -> List[str]:
    return [d.strip().lower().lstrip("@") for d in (settings.ALERT_ALLOWED_DOMAINS or "").replace(";", ",").split(",") if d.strip()]


def split_allowed_recipients(addresses: List[str]) -> Tuple[List[str], List[str]]:
    """(allowed, refused) by ALERT_ALLOWED_DOMAINS. With no list configured every address is allowed."""
    domains = allowed_alert_domains()
    if not domains:
        return list(addresses), []
    allowed: List[str] = []
    refused: List[str] = []
    for addr in addresses:
        domain = addr.rsplit("@", 1)[-1].lower()
        (allowed if any(domain == d or domain.endswith("." + d) for d in domains) else refused).append(addr)
    return allowed, refused


def resolve_alert_recipients(
    job_alert_email: Optional[str],
    customer_alert_email: Optional[str],
    fallback_email: Optional[str] = None,
) -> Tuple[List[str], Optional[str]]:
    """
    Resolves error email recipients with strict Job -> Client -> System Fallback precedence:
      1. Job's alert_email (if configured)
      2. Client / Customer Folder's alert_email (if job's alert_email is blank)
      3. Optional system-wide SMTP_FALLBACK_TO (if neither job nor client has an address)
    """
    # An address typed on a job or a Client Folder must be in a domain the administrator allows (when a list
    # is set): otherwise anyone who may edit a job could have its failures, and with them its output, mailed
    # to an outside mailbox. The system fallback address is the administrator's own setting.
    job_addrs, job_refused = split_allowed_recipients(parse_email_addresses(job_alert_email))
    cust_addrs, cust_refused = split_allowed_recipients(parse_email_addresses(customer_alert_email))
    for refused in (job_refused, cust_refused):
        if refused:
            logger.warning("Alert address(es) outside ALERT_ALLOWED_DOMAINS were not used: %s", ", ".join(refused))
    if job_addrs:
        return job_addrs, "job"
    if cust_addrs:
        return cust_addrs, "client"

    fb_addrs = parse_email_addresses(fallback_email if fallback_email is not None else settings.SMTP_FALLBACK_TO)
    if fb_addrs:
        return fb_addrs, "system_fallback"

    return [], None


def alert_delivery_problems(db=None) -> List[str]:
    """
    Why alerts (failures, missed runs, security events) could not reach anyone, for a production server where
    alerting is switched on: no mail server configured, or no address to send to when a job or folder has none
    (neither SMTP_FALLBACK_TO nor SECURITY_ALERT_TO). Empty when alerting is off or everything is in place.
    """
    if not settings.SMTP_ENABLED:
        return []
    problems: List[str] = []
    if not is_smtp_ready(db):
        problems.append("Alerts are enabled (SMTP_ENABLED) but no mail server is configured (SMTP_HOST or the SMTP_RELAY credential), so no alert e-mail can be sent.")
    if not settings.SMTP_FALLBACK_TO and not settings.SECURITY_ALERT_TO:
        problems.append("Alerts are enabled but there is no system recipient (SMTP_FALLBACK_TO, SECURITY_ALERT_TO): a job or Client Folder without its own alert address alerts nobody.")
    return problems


def resolve_sms_recipients(
    job_alert_sms: Optional[str],
    customer_alert_sms: Optional[str],
    fallback_sms: Optional[str] = None,
) -> Tuple[List[str], Optional[str]]:
    """
    Resolves error SMS/text recipients with strict Job -> Client -> System Fallback precedence:
      1. Job's alert_sms (if configured)
      2. Client / Customer Folder's alert_sms (if job's alert_sms is blank)
      3. Optional system-wide SMS_FALLBACK_TO (if neither job nor client has a number)
    """
    job_nums = parse_sms_numbers(job_alert_sms)
    if job_nums:
        return job_nums, "job"

    cust_nums = parse_sms_numbers(customer_alert_sms)
    if cust_nums:
        return cust_nums, "client"

    fb_nums = parse_sms_numbers(fallback_sms if fallback_sms is not None else settings.SMS_FALLBACK_TO)
    if fb_nums:
        return fb_nums, "system_fallback"

    return [], None


# ==============================================================================
# 2. RUNTIME CONFIG LOADERS (ENV + ENCRYPTED VAULT CREDENTIALS)
# ==============================================================================
def is_smtp_ready(db=None) -> bool:
    if not settings.SMTP_ENABLED:
        return False
    if settings.SMTP_HOST:
        return True
    if db is not None:
        cred_name = settings.SMTP_CREDENTIAL_NAME or "SMTP_RELAY"
        cred = db.query(Credential).filter(Credential.name == cred_name).first()
        if cred and cred.host:
            return True
    return False


def _load_smtp_runtime_config(db) -> Dict[str, Any]:
    cfg: Dict[str, Any] = {
        "enabled": settings.SMTP_ENABLED,
        "host": settings.SMTP_HOST,
        "port": settings.SMTP_PORT,
        "from_addr": settings.SMTP_FROM,
        "username": settings.SMTP_USERNAME,
        "password": settings.SMTP_PASSWORD,
        "use_tls": settings.SMTP_USE_TLS,
        "use_ssl": settings.SMTP_USE_SSL,
        "verify_cert": settings.SMTP_VERIFY_CERT,
        "ca_bundle": settings.SMTP_CA_BUNDLE,
        "timeout": settings.SMTP_TIMEOUT_SECONDS,
    }

    cred_name = settings.SMTP_CREDENTIAL_NAME or "SMTP_RELAY"
    cred = db.query(Credential).filter(Credential.name == cred_name).first()
    if cred and cred.host and cfg["host"] and cred.host.strip().lower() != str(cfg["host"]).strip().lower():
        # The mail server comes from .env but the vault credential is for another one: its password must not be
        # sent to a server it was not stored for.
        logger.warning("The %s credential is for %s but SMTP_HOST is %s; the credential's login is not used.", cred_name, cred.host, cfg["host"])
        cred = None
    if cred:
        try:
            dec_pw = vault_crypto.decrypt_secret(cred.encrypted_secret, credential_context(cred.id, "secret")) or ""
            extra = vault_crypto.decrypt_json(cred.encrypted_extra, credential_context(cred.id, "extra"))
        except ValueError:
            dec_pw, extra = "", {}
        if cred.host and not cfg["host"]:
            cfg["host"] = cred.host
        if cred.port and cfg["port"] == 25:
            cfg["port"] = cred.port
        if cred.username:
            cfg["username"] = cred.username
        if dec_pw:
            cfg["password"] = dec_pw
        if extra.get("from_addr"):
            cfg["from_addr"] = str(extra["from_addr"])
        if "use_tls" in extra:
            cfg["use_tls"] = bool(extra["use_tls"])
        if "use_ssl" in extra:
            cfg["use_ssl"] = bool(extra["use_ssl"])

    return cfg


def _load_sms_runtime_config(db) -> Dict[str, Any]:
    cfg: Dict[str, Any] = {
        "enabled": settings.SMS_ENABLED,
        "provider": (settings.SMS_PROVIDER or "twilio").lower().strip(),
        "twilio_sid": settings.SMS_TWILIO_ACCOUNT_SID,
        "twilio_token": settings.SMS_TWILIO_AUTH_TOKEN,
        "twilio_from": settings.SMS_TWILIO_FROM,
        "webhook_url": settings.SMS_WEBHOOK_URL,
        "webhook_token": settings.SMS_WEBHOOK_TOKEN,
        "gateway_domain": settings.SMS_GATEWAY_DOMAIN,
        "timeout": settings.SMS_TIMEOUT_SECONDS,
    }

    cred_name = settings.SMS_CREDENTIAL_NAME or "SMS_GATEWAY"
    cred = db.query(Credential).filter(Credential.name == cred_name).first()
    if cred:
        try:
            dec_secret = vault_crypto.decrypt_secret(cred.encrypted_secret, credential_context(cred.id, "secret")) or ""
            extra = vault_crypto.decrypt_json(cred.encrypted_extra, credential_context(cred.id, "extra"))
        except ValueError:
            dec_secret, extra = "", {}

        if extra.get("provider"):
            cfg["provider"] = str(extra["provider"]).lower().strip()
        if cfg["provider"] == "twilio":
            if cred.username and not cfg["twilio_sid"]:
                cfg["twilio_sid"] = cred.username
            if dec_secret and not cfg["twilio_token"]:
                cfg["twilio_token"] = dec_secret
            if extra.get("from_number") and not cfg["twilio_from"]:
                cfg["twilio_from"] = str(extra["from_number"])
            elif cred.host and not cfg["twilio_from"]:
                cfg["twilio_from"] = cred.host
        elif cfg["provider"] == "webhook":
            if cred.host and not cfg["webhook_url"]:
                cfg["webhook_url"] = cred.host
            if dec_secret and not cfg["webhook_token"]:
                cfg["webhook_token"] = dec_secret
        elif cfg["provider"] == "smtp_gateway":
            if cred.host and not cfg["gateway_domain"]:
                cfg["gateway_domain"] = cred.host

    return cfg


def _is_sms_cfg_ready(sms_cfg: Dict[str, Any], smtp_cfg: Dict[str, Any]) -> bool:
    if not sms_cfg.get("enabled"):
        return False
    prov = sms_cfg.get("provider")
    if prov == "twilio":
        return bool(sms_cfg.get("twilio_sid") and sms_cfg.get("twilio_token") and sms_cfg.get("twilio_from"))
    if prov == "webhook":
        return bool(sms_cfg.get("webhook_url"))
    if prov == "smtp_gateway":
        return bool(smtp_cfg.get("enabled") and smtp_cfg.get("host"))
    return False


def is_sms_ready(db=None) -> bool:
    if not settings.SMS_ENABLED:
        return False
    if db is not None:
        return _is_sms_cfg_ready(_load_sms_runtime_config(db), _load_smtp_runtime_config(db))
    prov = (settings.SMS_PROVIDER or "twilio").lower()
    if prov == "twilio":
        return bool(settings.SMS_TWILIO_ACCOUNT_SID and settings.SMS_TWILIO_AUTH_TOKEN and settings.SMS_TWILIO_FROM)
    if prov == "webhook":
        return bool(settings.SMS_WEBHOOK_URL)
    if prov == "smtp_gateway":
        return bool(settings.SMTP_ENABLED and settings.SMTP_HOST)
    return False


# ==============================================================================
# 3. MESSAGE BUILDERS & TRANSPORT ENGINES (EMAIL + TWILIO / WEBHOOK / GATEWAY SMS)
# ==============================================================================
def _build_error_email_message(
    *,
    from_addr: str,
    recipients: List[str],
    source: str,
    job_name: str,
    script_type: str,
    customer_name: str,
    customer_code: str,
    run_id: Optional[int],
    trigger_type: str,
    status: str,
    exit_code: Optional[int],
    server: str,
    queue_name: str,
    started_at: Optional[datetime],
    finished_at: Optional[datetime],
    duration_seconds: Optional[float],
    error_message: Optional[str],
    stderr: Optional[str],
    stdout: Optional[str],
    is_test: bool = False,
) -> EmailMessage:
    status_upper = "TEST ALERT" if is_test else (status or "FAILED").upper()
    run_tag = f"Run #{run_id}" if run_id is not None else "Test Notification"
    job_name = _one_line(job_name)
    customer_code = _one_line(customer_code, 60)
    customer_name = _one_line(customer_name)
    subject = _one_line(f"[{settings.APP_NAME} {status_upper}] [{customer_code}] Job '{job_name}' ({run_tag})", 250)

    source_desc = {
        "job": "Job-Level Alert Email (Override)",
        "client": f"Client-Level Fallback Email ({customer_code})",
        "system_fallback": "System Default Fallback Email",
    }.get(source, source or "Configured Address")

    started_str = started_at.astimezone().strftime("%Y-%m-%d %H:%M:%S %Z") if started_at else "-"
    finished_str = finished_at.astimezone().strftime("%Y-%m-%d %H:%M:%S %Z") if finished_at else "-"
    dur_str = f"{duration_seconds:.2f}s" if duration_seconds is not None else "-"
    exit_str = str(exit_code) if exit_code is not None else "-"
    if settings.ALERT_INCLUDE_OUTPUT or is_test:
        # Job output can hold customer data. It goes into the mail only when ALERT_INCLUDE_OUTPUT says so, and
        # then with the obvious personal-data shapes (numbers that look like cards or SSNs, addresses) masked.
        stderr_tail = _mask_for_alert((stderr or "").strip()[-4000:]) or "(No stderr output)"
        stdout_tail = _mask_for_alert((stdout or "").strip()[-2000:]) or "(No stdout output)"
    else:
        stderr_tail = stdout_tail = (
            "(Job output is not included in alerts on this server. Open the run in the console to read it. "
            "ALERT_INCLUDE_OUTPUT=true includes the end of the output.)"
        )
    diag_line = (error_message or "").strip() or ("Simulated test alert email." if is_test else "Job exited with an error status.")
    dash_line = f"\nDashboard URL : {settings.DASHBOARD_BASE_URL}" if settings.DASHBOARD_BASE_URL else ""

    plain_body = (
        f"{settings.APP_NAME} — Job Error Notification\n"
        f"{'=' * 64}\n"
        f"Status        : {status_upper}\n"
        f"Client        : {customer_name} [{customer_code}]\n"
        f"Job Name      : {job_name} ({script_type})\n"
        f"Alert Routing : {', '.join(recipients)} ({source_desc})\n"
        f"Run / Trigger : {run_tag} ({trigger_type})\n"
        f"Target Server : {server} | Queue: {queue_name}\n"
        f"Started At    : {started_str}\n"
        f"Finished At   : {finished_str} (Duration: {dur_str})\n"
        f"Exit Code     : {exit_str}\n"
        f"Diagnostic    : {diag_line}"
        f"{dash_line}\n\n"
        f"--- Standard Error (stderr - Secrets Redacted) ---\n{stderr_tail}\n\n"
        f"--- Standard Output Tail (stdout - Secrets Redacted) ---\n{stdout_tail}\n"
    )

    dash_html = (
        f'<p style="margin-top:14px;"><a href="{html.escape(settings.DASHBOARD_BASE_URL)}" '
        f'style="background:#4f46e5;color:#ffffff;padding:8px 14px;border-radius:6px;text-decoration:none;font-weight:600;">'
        f"Open {html.escape(settings.APP_NAME)} Dashboard</a></p>"
        if settings.DASHBOARD_BASE_URL
        else ""
    )

    html_body = f"""<!DOCTYPE html>
<html>
<body style="font-family:Segoe UI,Arial,sans-serif;background:#f8fafc;color:#0f172a;padding:18px;">
  <div style="max-width:700px;margin:0 auto;background:#ffffff;border:1px solid #e2e8f0;border-radius:10px;overflow:hidden;">
    <div style="background:#991b1b;color:#ffffff;padding:14px 20px;">
      <div style="font-size:12px;opacity:0.9;text-transform:uppercase;letter-spacing:0.6px;">{html.escape(settings.APP_NAME)} Alert</div>
      <h2 style="margin:4px 0 0 0;font-size:18px;">[{html.escape(customer_code)}] {html.escape(job_name)} &mdash; {html.escape(status_upper)}</h2>
    </div>
    <div style="padding:18px 20px;font-size:13px;line-height:1.5;">
      <table style="width:100%;border-collapse:collapse;margin-bottom:14px;">
        <tr><td style="padding:5px 8px;color:#64748b;width:150px;">Client Folder</td><td style="padding:5px 8px;font-weight:600;">{html.escape(customer_name)} (<code>{html.escape(customer_code)}</code>)</td></tr>
        <tr><td style="padding:5px 8px;color:#64748b;">Alert Recipient(s)</td><td style="padding:5px 8px;"><code>{html.escape(', '.join(recipients))}</code> <span style="color:#64748b;">&mdash; {html.escape(source_desc)}</span></td></tr>
        <tr><td style="padding:5px 8px;color:#64748b;">Run &amp; Trigger</td><td style="padding:5px 8px;">{html.escape(run_tag)} ({html.escape(trigger_type)})</td></tr>
        <tr><td style="padding:5px 8px;color:#64748b;">Server &amp; Queue</td><td style="padding:5px 8px;"><code>{html.escape(server)}</code> &bull; {html.escape(queue_name)}</td></tr>
        <tr><td style="padding:5px 8px;color:#64748b;">Started / Finished</td><td style="padding:5px 8px;">{html.escape(started_str)} &rarr; {html.escape(finished_str)} ({html.escape(dur_str)})</td></tr>
        <tr><td style="padding:5px 8px;color:#64748b;">Exit Code</td><td style="padding:5px 8px;font-weight:700;color:#b91c1c;">{html.escape(exit_str)}</td></tr>
        <tr><td style="padding:5px 8px;color:#64748b;">Diagnostic</td><td style="padding:5px 8px;color:#991b1b;font-weight:600;">{html.escape(diag_line)}</td></tr>
      </table>
      <div style="font-weight:600;margin:10px 0 4px 0;color:#991b1b;">Standard Error (stderr):</div>
      <pre style="background:#0f172a;color:#fda4af;padding:12px;border-radius:8px;overflow-x:auto;font-size:12px;white-space:pre-wrap;">{html.escape(stderr_tail)}</pre>
      <div style="font-weight:600;margin:12px 0 4px 0;color:#334155;">Standard Output Tail (stdout):</div>
      <pre style="background:#0f172a;color:#86efac;padding:12px;border-radius:8px;overflow-x:auto;font-size:12px;white-space:pre-wrap;">{html.escape(stdout_tail)}</pre>
      {dash_html}
    </div>
  </div>
</body>
</html>"""

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = from_addr
    msg["To"] = ", ".join(recipients)
    msg.set_content(plain_body)
    msg.add_alternative(html_body, subtype="html")
    return msg


def _mask_for_alert(text: str) -> str:
    try:
        from app.assistant import redact_run_text
        return redact_run_text(text)
    except Exception:
        return text


def _build_sms_text(
    *,
    customer_code: str,
    job_name: str,
    run_id: Optional[int],
    status: str,
    exit_code: Optional[int],
    server: str,
    error_message: Optional[str],
    stderr: Optional[str],
    is_test: bool = False,
) -> str:
    status_upper = "TEST" if is_test else (status or "FAILED").upper()
    run_tag = f"#{run_id}" if run_id is not None else "Test"
    exit_part = f" exit={exit_code}" if exit_code is not None else ""
    # Never the job's own output: a text message goes through an outside provider. The scheduler's own
    # one-line reason (exit code, timeout, "not started because ...") is all it carries.
    snippet = (error_message or "").strip() or "Job error"
    snippet_clean = re.sub(r"\s+", " ", str(snippet))[:110]
    text = (f"[{settings.APP_NAME} {status_upper}] [{_one_line(customer_code, 40)}] {_one_line(job_name, 80)} "
            f"({run_tag}{exit_part} on {_one_line(server, 60)}): {snippet_clean}")
    return text[:300]


def describe_smtp_error(exc: BaseException, smtp_cfg: Dict[str, Any]) -> str:
    """Plain-English reason an SMTP send failed. Never includes the password."""
    host = smtp_cfg.get("host") or "(no host)"
    port = smtp_cfg.get("port")
    where = f"{host}:{port}"
    if isinstance(exc, socket.gaierror):
        return (f"Could not look up the mail server name '{host}' (DNS lookup failed). Check the spelling of the host in the "
                f"SMTP_RELAY credential / SMTP_HOST, and that this server can resolve it. Using the relay's IP address also works.")
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return f"Timed out connecting to {where}. A firewall may be blocking port {port} from this server, or the relay is not responding."
    if isinstance(exc, ConnectionRefusedError):
        return f"{where} refused the connection. Check the port number and that the relay accepts connections from this server."
    if isinstance(exc, smtplib.SMTPAuthenticationError):
        return f"{where} rejected the username/password (SMTP {exc.smtp_code}). Check the SMTP_RELAY credential, or clear the username if the relay needs no login."
    if isinstance(exc, smtplib.SMTPSenderRefused):
        return f"The relay refused the From address '{smtp_cfg.get('from_addr')}' (SMTP {exc.smtp_code}): {_smtp_text(exc.smtp_error)}"
    if isinstance(exc, smtplib.SMTPRecipientsRefused):
        reasons = "; ".join(f"{addr}: {_smtp_text(err[1])}" for addr, err in exc.recipients.items())
        return f"The relay refused the recipient address(es): {reasons}. Relays often only accept mail for approved domains, or only from approved sender servers."
    if isinstance(exc, smtplib.SMTPConnectError):
        return f"{where} did not accept the connection (SMTP {exc.smtp_code}): {_smtp_text(exc.smtp_error)}"
    if isinstance(exc, ssl.SSLError):
        return f"TLS/SSL problem talking to {where}: {exc}. Check the TLS/SSL settings (port 25 normally uses neither)."
    if isinstance(exc, smtplib.SMTPResponseException) and ("5.7.60" in _smtp_text(exc.smtp_error) or "send as" in _smtp_text(exc.smtp_error).lower()):
        return (f"The login is not allowed to send as the From address '{smtp_cfg.get('from_addr')}' (SMTP {exc.smtp_code}). "
                f"Either set the From address to the login's own mailbox, or ask the mail team to grant that login 'Send As' permission.")
    if isinstance(exc, smtplib.SMTPNotSupportedError):
        return (f"{where} did not offer a login method. For port 587 turn on 'Use STARTTLS' in the SMTP_RELAY credential "
                f"(or clear the username if the relay needs no login).")
    if isinstance(exc, smtplib.SMTPException):
        return f"The mail server at {where} reported an error: {exc}"
    if isinstance(exc, OSError):
        return f"Network error connecting to {where}: {exc}"
    return f"Unexpected error sending mail via {where}: {type(exc).__name__}: {exc}"


def _sms_webhook_verify():
    """Certificate checking for the SMS webhook: on by default, an internal CA's PEM file if one is configured."""
    if not settings.SMS_WEBHOOK_VERIFY_CERT:
        return False
    if settings.SMS_WEBHOOK_CA_BUNDLE:
        return ssl.create_default_context(cafile=settings.SMS_WEBHOOK_CA_BUNDLE)
    return True


def tls_verification_warnings() -> List[str]:
    """What to say at startup when certificate checking for outgoing alerts has been switched off."""
    out = []
    if settings.SMTP_ENABLED and (settings.SMTP_USE_TLS or settings.SMTP_USE_SSL) and not settings.SMTP_VERIFY_CERT:
        out.append("SMTP_VERIFY_CERT=false: the mail server's certificate is not checked, so alert mail and the "
                   "mail login can be intercepted. Prefer SMTP_CA_BUNDLE for an internal certificate authority.")
    if settings.SMS_ENABLED and settings.SMS_PROVIDER == "webhook" and settings.SMS_WEBHOOK_URL and not settings.SMS_WEBHOOK_VERIFY_CERT:
        out.append("SMS_WEBHOOK_VERIFY_CERT=false: the SMS webhook's certificate is not checked, so its token and "
                   "messages can be intercepted. Prefer SMS_WEBHOOK_CA_BUNDLE for an internal certificate authority.")
    if settings.SMTP_ALLOW_PLAINTEXT_AUTH:
        out.append("SMTP_ALLOW_PLAINTEXT_AUTH=true: a mail login may be sent over an unencrypted connection.")
    # The mail settings in force can come from the SMTP_RELAY vault credential, not only from the environment.
    try:
        with get_db_context() as db:
            smtp_cfg = _load_smtp_runtime_config(db)
            sms_cfg = _load_sms_runtime_config(db)
    except Exception:
        smtp_cfg, sms_cfg = {"enabled": settings.SMTP_ENABLED, "host": settings.SMTP_HOST,
                             "use_tls": settings.SMTP_USE_TLS, "use_ssl": settings.SMTP_USE_SSL}, {}
    if smtp_cfg.get("enabled") and smtp_cfg.get("host") and not (smtp_cfg.get("use_tls") or smtp_cfg.get("use_ssl")):
        out.append("Alert mail is sent without encryption (neither STARTTLS nor SSL is on): what it says about "
                   "failed jobs crosses the network readable. Set SMTP_USE_TLS=true (port 587) or SMTP_USE_SSL=true (port 465).")
    webhook = str(sms_cfg.get("webhook_url") or settings.SMS_WEBHOOK_URL or "")
    if settings.SMS_ENABLED and settings.SMS_PROVIDER == "webhook" and webhook.lower().startswith("http://"):
        out.append("SMS_WEBHOOK_URL is http://: text alerts (and the webhook's token) would be sent unencrypted, "
                   "so they are refused. Use an https:// address.")
    return out


def _smtp_text(value: Any) -> str:
    return value.decode("utf-8", "replace") if isinstance(value, bytes) else str(value)


def _send_smtp_sync(msg: EmailMessage, smtp_cfg: Dict[str, Any]) -> None:
    host = smtp_cfg["host"]
    port = int(smtp_cfg["port"])
    timeout = int(smtp_cfg["timeout"])
    username = smtp_cfg.get("username") or ""
    password = smtp_cfg.get("password") or ""
    use_ssl = bool(smtp_cfg.get("use_ssl"))
    use_tls = bool(smtp_cfg.get("use_tls"))
    verify_cert = bool(smtp_cfg.get("verify_cert"))

    tls_ctx = ssl.create_default_context(cafile=smtp_cfg.get("ca_bundle") or None)
    if not verify_cert:
        tls_ctx.check_hostname = False
        tls_ctx.verify_mode = ssl.CERT_NONE

    if username and not (use_ssl or use_tls) and not settings.SMTP_ALLOW_PLAINTEXT_AUTH:
        # Without TLS the login would cross the network readable by anything on the path.
        raise smtplib.SMTPException(
            "A mail login is configured but the connection is not encrypted. Turn on STARTTLS (port 587) or SSL "
            "(port 465) for the mail server, or clear the username if the relay needs no login. "
            "(SMTP_ALLOW_PLAINTEXT_AUTH=true permits an unencrypted login.)"
        )

    if use_ssl:
        with smtplib.SMTP_SSL(host=host, port=port, timeout=timeout, context=tls_ctx) as server:
            if username:
                server.login(username, password)
            server.send_message(msg)
    else:
        with smtplib.SMTP(host=host, port=port, timeout=timeout) as server:
            server.ehlo()
            if use_tls:
                server.starttls(context=tls_ctx)
                server.ehlo()
            if username:
                server.login(username, password)
            server.send_message(msg)


async def _send_sms_async(
    recipients: List[str],
    sms_text: str,
    sms_cfg: Dict[str, Any],
    smtp_cfg: Dict[str, Any],
) -> None:
    provider = sms_cfg["provider"]
    timeout = float(sms_cfg.get("timeout") or 15)

    if provider == "twilio":
        sid = sms_cfg["twilio_sid"]
        token = sms_cfg["twilio_token"]
        from_val = sms_cfg["twilio_from"]
        url = f"https://api.twilio.com/2010-04-01/Accounts/{sid}/Messages.json"
        async with httpx.AsyncClient(timeout=timeout) as client:
            for num in recipients:
                form_data = {"To": num, "Body": sms_text}
                if from_val.startswith("MG"):
                    form_data["MessagingServiceSid"] = from_val
                else:
                    form_data["From"] = from_val
                resp = await client.post(url, data=form_data, auth=(sid, token))
                if resp.status_code >= 300:
                    raise RuntimeError(f"Twilio HTTP {resp.status_code}: {resp.text[:240]}")

    elif provider == "webhook":
        url = sms_cfg["webhook_url"]
        if not str(url).lower().startswith("https://") and not re.match(r"^http://(localhost|127\.0\.0\.1)([:/]|$)", str(url).lower()):
            # The request carries the webhook's bearer token and the alert text.
            raise RuntimeError("The SMS webhook address must be https:// (only a webhook on this machine may be http://).")
        headers = {"Content-Type": "application/json"}
        if sms_cfg.get("webhook_token"):
            headers["Authorization"] = f"Bearer {sms_cfg['webhook_token']}"
        async with httpx.AsyncClient(timeout=timeout, verify=_sms_webhook_verify()) as client:
            for num in recipients:
                payload = {
                    "to": num,
                    "message": sms_text,
                    "app": settings.APP_NAME,
                }
                resp = await client.post(url, json=payload, headers=headers)
                if resp.status_code >= 300:
                    raise RuntimeError(f"SMS Webhook HTTP {resp.status_code}: {resp.text[:240]}")

    elif provider == "smtp_gateway":
        gw_domain = (sms_cfg.get("gateway_domain") or "").strip().lstrip("@")
        gw_addrs: List[str] = []
        for item in recipients:
            if "@" in item:
                gw_addrs.append(item)
            elif gw_domain:
                digits_only = re.sub(r"\D+", "", item)
                if len(digits_only) == 11 and digits_only.startswith("1"):
                    digits_only = digits_only[1:]
                gw_addrs.append(f"{digits_only}@{gw_domain}")
            else:
                raise RuntimeError(f"Recipient '{item}' has no '@gateway' domain and SMS_GATEWAY_DOMAIN is not set.")

        msg = EmailMessage()
        msg["Subject"] = ""
        msg["From"] = smtp_cfg["from_addr"]
        msg["To"] = ", ".join(gw_addrs)
        msg.set_content(sms_text)
        await asyncio.to_thread(_send_smtp_sync, msg, smtp_cfg)

    else:
        raise ValueError(f"Unsupported SMS_PROVIDER '{provider}'. Expected 'twilio', 'webhook', or 'smtp_gateway'.")


def _record_notification_audit(action: str, target_name: str, details: str) -> None:
    """Goes through log_audit_event so the row is sealed into the hash chain like any other audit row."""
    try:
        from app.security import log_audit_event
        with get_db_context() as db:
            log_audit_event(
                db, None, action, "notification", (target_name or "")[:200], details, commit=False,
                actor_name="system-notifier",
            )
    except TypeError:
        # log_audit_event without the actor_name parameter: record it as the system.
        try:
            from app.security import log_audit_event
            with get_db_context() as db:
                log_audit_event(db, None, action, "notification", (target_name or "")[:200], details, commit=False)
        except Exception as exc:
            logger.error(f"Could not write notification audit entry: {exc}")
    except Exception as exc:
        logger.error(f"Could not write notification audit entry: {exc}")


# ==============================================================================
# 3b. SECURITY AND OPERATIONS ALERTS (not tied to one job)
# ==============================================================================
# Audit actions that are mailed to SECURITY_ALERT_TO as soon as they are recorded. log_audit_event calls
# queue_security_alert for every row it writes; anything not listed here is ignored.
SECURITY_ALERT_ACTIONS = {
    "AUDIT_CHAIN_BROKEN", "AUDIT_CHAIN_INCOMPLETE", "CREDENTIAL_SECRET_REVEALED", "STRICT_AUTH_CHANGED",
    "LOGIN_THROTTLED", "ACCOUNT_LOCKED", "JOB_CHANGE_SELF_APPROVAL_BLOCKED", "AGENT_AUTH_FAILED",
    "USER_CREATED", "USER_ROLE_RAISED", "API_KEY_CREATED", "ISOLATION_CRITICAL", "SCHEDULER_LEASE_LOST",
    "SCHEDULER_STALLED", "LICENSE_BLOCKING_RUNS", "CONTROL_SETTINGS_CHANGED", "BLACKOUT_OVERRIDDEN",
    "RUN_LEDGER_PRUNED", "MASTER_KEY_ROTATED", "BREAK_GLASS_SIGN_IN",
}
_recent_security_alerts: Dict[Tuple[str, str], float] = {}
_SECURITY_ALERT_REPEAT_SECONDS = 600.0


def _security_alert_recipients() -> List[str]:
    return parse_email_addresses(settings.SECURITY_ALERT_TO)


def send_system_alert_sync(subject: str, body: str, recipients: Optional[List[str]] = None) -> bool:
    """Sends one plain-text operations / security mail. Returns False (never raises) when it could not be sent."""
    to = recipients if recipients is not None else _security_alert_recipients()
    if not to:
        return False
    try:
        with get_db_context() as db:
            smtp_cfg = _load_smtp_runtime_config(db)
        if not (smtp_cfg.get("enabled") and smtp_cfg.get("host")):
            return False
        msg = EmailMessage()
        msg["Subject"] = re.sub(r"[\r\n]+", " ", subject)[:200]
        msg["From"] = smtp_cfg["from_addr"]
        msg["To"] = ", ".join(to)
        msg.set_content(body)
        _send_smtp_sync(msg, smtp_cfg)
        return True
    except Exception as exc:
        logger.error(f"System alert '{subject}' could not be sent: {exc}")
        return False


def queue_security_alert(action: str, target: Optional[str] = None, details: Optional[str] = None,
                         actor: Optional[str] = None) -> None:
    """
    Called for every audit row. Mails the ones listed in SECURITY_ALERT_ACTIONS to SECURITY_ALERT_TO, off the
    caller's thread, at most once per ten minutes for the same action and target. Never raises and never
    blocks: an alert that cannot be sent must not fail the action that was being audited.
    """
    try:
        if action not in SECURITY_ALERT_ACTIONS or not _security_alert_recipients():
            return
        import threading
        import time as _time
        now = _time.monotonic()
        key = (action, (target or "")[:120])
        last = _recent_security_alerts.get(key)
        if last is not None and now - last < _SECURITY_ALERT_REPEAT_SECONDS:
            return
        if len(_recent_security_alerts) > 2000:
            _recent_security_alerts.clear()
        _recent_security_alerts[key] = now
        subject = f"[{settings.APP_NAME}] Security event: {action}" + (f" ({target})" if target else "")
        body = (
            f"Event:   {action}\n"
            f"Target:  {target or '-'}\n"
            f"Actor:   {actor or '-'}\n"
            f"Server:  {socket.gethostname()}\n"
            f"Time:    {datetime.utcnow().isoformat(timespec='seconds')}Z\n\n"
            f"{(details or '')[:4000]}\n\n"
            "The full record is in the console's audit trail."
        )
        threading.Thread(target=send_system_alert_sync, args=(subject, body), name="security-alert", daemon=True).start()
    except Exception as exc:
        logger.error(f"Security alert for {action} could not be queued: {exc}")


# ==============================================================================
# 4. SCHEDULER FAILURE DISPATCH & TEST ENDPOINTS (EMAIL + SMS)
# ==============================================================================
async def notify_job_error_async(job_id: int, run_record_id: int) -> Dict[str, Any]:
    """
    Loads the failed/timed-out JobRun + Job + Customer, resolves Email & SMS recipients
    independently using Job -> Client fallback precedence, and dispatches both concurrently.
    """
    with get_db_context() as db:
        job = db.query(Job).filter(Job.id == job_id).first()
        run_rec = db.query(JobRun).filter(JobRun.id == run_record_id).first()
        if not job or not run_rec:
            return {"email": {"sent": False, "skipped": True}, "sms": {"sent": False, "skipped": True}}

        cust = db.query(Customer).filter(Customer.id == job.customer_id).first() if job.customer_id else None
        cust_name = cust.name if cust else "Generic / Internal Support"
        cust_code = cust.code if cust else "GENERIC"
        cust_email = cust.alert_email if cust else None
        cust_sms = cust.alert_sms if cust else None

        email_recipients, email_source = resolve_alert_recipients(job.alert_email, cust_email)
        sms_recipients, sms_source = resolve_sms_recipients(job.alert_sms, cust_sms)

        smtp_cfg = _load_smtp_runtime_config(db)
        sms_cfg = _load_sms_runtime_config(db)
        eff_server = run_rec.executed_on_server or job.target_server or (cust.default_target_server if cust else None) or "localhost"
        job_name = job.name
        run_status = run_rec.status

        build_error: Optional[str] = None
        email_msg = None
        sms_text = None
        try:
            email_msg = (
                _build_error_email_message(
                    from_addr=smtp_cfg["from_addr"],
                    recipients=email_recipients,
                    source=email_source or "job",
                    job_name=job.name,
                    script_type=job.script_type,
                    customer_name=cust_name,
                    customer_code=cust_code,
                    run_id=run_rec.id,
                    trigger_type=run_rec.trigger_type,
                    status=run_rec.status,
                    exit_code=run_rec.exit_code,
                    server=eff_server,
                    queue_name=run_rec.queue_name or "Default-MultiThread",
                    started_at=run_rec.started_at,
                    finished_at=run_rec.finished_at,
                    duration_seconds=run_rec.duration_seconds,
                    error_message=run_rec.error_message,
                    stderr=run_rec.stderr,
                    stdout=run_rec.stdout,
                    is_test=False,
                )
                if email_recipients
                else None
            )

            sms_text = (
                _build_sms_text(
                    customer_code=cust_code,
                    job_name=job.name,
                    run_id=run_rec.id,
                    status=run_rec.status,
                    exit_code=run_rec.exit_code,
                    server=eff_server,
                    error_message=run_rec.error_message,
                    stderr=run_rec.stderr,
                    is_test=False,
                )
                if sms_recipients
                else None
            )
        except Exception as exc:
            # A message that cannot be built must not vanish: say so in the log and in the audit trail.
            build_error = f"{type(exc).__name__}: {exc}"

    if build_error is not None:
        detail = f"The alert for run #{run_record_id} ('{run_status}') could not be built and was not sent: {build_error}"
        logger.error(detail)
        _record_notification_audit("JOB_ERROR_ALERT_FAILED", _one_line(job_name), detail)
        return {"email": {"sent": False, "skipped": False, "error": build_error},
                "sms": {"sent": False, "skipped": False, "error": build_error}}

    async def _dispatch_email() -> Dict[str, Any]:
        if not email_recipients or email_msg is None:
            return {"sent": False, "skipped": True, "reason": "no_recipient_configured", "recipients": [], "source": None}
        if not smtp_cfg["enabled"] or not smtp_cfg["host"]:
            detail = f"Resolved {email_source}-level alert email(s) {', '.join(email_recipients)} for run #{run_record_id}, but SMTP_HOST is not configured."
            logger.warning(detail)
            _record_notification_audit("JOB_ERROR_EMAIL_SKIPPED", job_name, detail)
            return {"sent": False, "skipped": True, "reason": "smtp_not_configured", "recipients": email_recipients, "source": email_source, "detail": detail}
        try:
            await asyncio.to_thread(_send_smtp_sync, email_msg, smtp_cfg)
            detail = f"Sent error alert email for run #{run_record_id} to {', '.join(email_recipients)} (source={email_source})"
            logger.info(detail)
            _record_notification_audit("JOB_ERROR_EMAIL_SENT", job_name, detail)
            return {"sent": True, "skipped": False, "recipients": email_recipients, "source": email_source, "detail": detail}
        except Exception as exc:
            detail = f"Failed sending error alert email for run #{run_record_id} to {', '.join(email_recipients)} (source={email_source}): {describe_smtp_error(exc, smtp_cfg)}"
            logger.error(detail)
            _record_notification_audit("JOB_ERROR_EMAIL_FAILED", job_name, detail)
            return {"sent": False, "skipped": False, "error": str(exc), "recipients": email_recipients, "source": email_source, "detail": detail}

    async def _dispatch_sms() -> Dict[str, Any]:
        if not sms_recipients or sms_text is None:
            return {"sent": False, "skipped": True, "reason": "no_recipient_configured", "recipients": [], "source": None}
        if not _is_sms_cfg_ready(sms_cfg, smtp_cfg):
            detail = f"Resolved {sms_source}-level SMS number(s) {', '.join(sms_recipients)} for run #{run_record_id}, but SMS provider '{sms_cfg['provider']}' is not configured yet."
            logger.warning(detail)
            _record_notification_audit("JOB_ERROR_SMS_SKIPPED", job_name, detail)
            return {"sent": False, "skipped": True, "reason": "sms_not_configured", "provider": sms_cfg["provider"], "recipients": sms_recipients, "source": sms_source, "detail": detail}
        try:
            await _send_sms_async(sms_recipients, sms_text, sms_cfg, smtp_cfg)
            detail = f"Sent error SMS ({sms_cfg['provider']}) for run #{run_record_id} to {', '.join(sms_recipients)} (source={sms_source})"
            logger.info(detail)
            _record_notification_audit("JOB_ERROR_SMS_SENT", job_name, detail)
            return {"sent": True, "skipped": False, "provider": sms_cfg["provider"], "recipients": sms_recipients, "source": sms_source, "detail": detail}
        except Exception as exc:
            detail = f"Failed sending error SMS for run #{run_record_id} to {', '.join(sms_recipients)} (source={sms_source}): {exc}"
            logger.error(detail)
            _record_notification_audit("JOB_ERROR_SMS_FAILED", job_name, detail)
            return {"sent": False, "skipped": False, "error": str(exc), "recipients": sms_recipients, "source": sms_source, "detail": detail}

    email_res, sms_res = await asyncio.gather(_dispatch_email(), _dispatch_sms())
    if email_res.get("reason") == "no_recipient_configured" and sms_res.get("reason") == "no_recipient_configured":
        # Nobody was told. Record it, so a job with no address is visible instead of failing in silence.
        detail = (
            f"Run #{run_record_id} ended as '{run_status}' but no alert was sent: neither the job nor its Client "
            "Folder has an alert e-mail address or SMS number, and SMTP_FALLBACK_TO / SMS_FALLBACK_TO are not set."
        )
        logger.warning(detail)
        _record_notification_audit("JOB_ERROR_ALERT_NO_RECIPIENT", job_name, detail)
    return {"email": email_res, "sms": sms_res}


async def send_test_alert_email_for_job(job_id: int) -> Dict[str, Any]:
    with get_db_context() as db:
        job = db.query(Job).filter(Job.id == job_id).first()
        if not job:
            return {"sent": False, "error": "Job not found", "recipients": [], "source": None}
        cust = db.query(Customer).filter(Customer.id == job.customer_id).first() if job.customer_id else None
        cust_name = cust.name if cust else "Generic / Internal Support"
        cust_code = cust.code if cust else "GENERIC"
        cust_email = cust.alert_email if cust else None

        recipients, source = resolve_alert_recipients(job.alert_email, cust_email)
        if not recipients:
            return {
                "sent": False,
                "skipped": True,
                "reason": "no_recipient_configured",
                "recipients": [],
                "source": None,
                "detail": "Neither this Job nor its Client Folder currently has an Error Alert Email configured.",
            }

        smtp_cfg = _load_smtp_runtime_config(db)
        msg = _build_error_email_message(
            from_addr=smtp_cfg["from_addr"],
            recipients=recipients,
            source=source or "job",
            job_name=job.name,
            script_type=job.script_type,
            customer_name=cust_name,
            customer_code=cust_code,
            run_id=None,
            trigger_type="test_alert",
            status="test_alert",
            exit_code=1,
            server=job.target_server or (cust.default_target_server if cust else None) or "localhost",
            queue_name="Default-MultiThread",
            started_at=datetime.now().astimezone(),
            finished_at=datetime.now().astimezone(),
            duration_seconds=0.12,
            error_message="Operator-initiated test error notification verifying Job -> Client email routing.",
            stderr="Sample test error output: verifying alert delivery.",
            stdout="Test alert initiated from NexusOrchestrator.",
            is_test=True,
        )
        job_name = job.name

    if not smtp_cfg["enabled"] or not smtp_cfg["host"]:
        return {
            "sent": False,
            "skipped": True,
            "reason": "smtp_not_configured",
            "recipients": recipients,
            "source": source,
            "detail": f"Routing verified -> {', '.join(recipients)} (source: {source}). Set SMTP_HOST in .env (or create Vault credential 'SMTP_RELAY') to deliver live emails.",
        }

    try:
        await asyncio.to_thread(_send_smtp_sync, msg, smtp_cfg)
    except Exception as exc:
        detail = f"Test email to {', '.join(recipients)} was NOT delivered: {describe_smtp_error(exc, smtp_cfg)}"
        logger.error(detail)
        _record_notification_audit("JOB_TEST_EMAIL_FAILED", job_name, detail)
        return {"sent": False, "skipped": False, "reason": "smtp_error", "recipients": recipients, "source": source, "detail": detail}
    detail = f"Sent test alert email to {', '.join(recipients)} (source={source})"
    _record_notification_audit("JOB_TEST_EMAIL_SENT", job_name, detail)
    return {"sent": True, "skipped": False, "recipients": recipients, "source": source, "detail": detail}


async def send_test_alert_sms_for_job(job_id: int) -> Dict[str, Any]:
    with get_db_context() as db:
        job = db.query(Job).filter(Job.id == job_id).first()
        if not job:
            return {"sent": False, "error": "Job not found", "recipients": [], "source": None}
        cust = db.query(Customer).filter(Customer.id == job.customer_id).first() if job.customer_id else None
        cust_code = cust.code if cust else "GENERIC"
        cust_sms = cust.alert_sms if cust else None

        recipients, source = resolve_sms_recipients(job.alert_sms, cust_sms)
        if not recipients:
            return {
                "sent": False,
                "skipped": True,
                "reason": "no_recipient_configured",
                "recipients": [],
                "source": None,
                "detail": "Neither this Job nor its Client Folder currently has an Error Alert SMS number configured.",
            }

        sms_cfg = _load_sms_runtime_config(db)
        smtp_cfg = _load_smtp_runtime_config(db)
        sms_text = _build_sms_text(
            customer_code=cust_code,
            job_name=job.name,
            run_id=None,
            status="test",
            exit_code=1,
            server=job.target_server or (cust.default_target_server if cust else None) or "localhost",
            error_message="Operator test SMS verifying Job -> Client text alert routing.",
            stderr="",
            is_test=True,
        )
        job_name = job.name

    if not _is_sms_cfg_ready(sms_cfg, smtp_cfg):
        return {
            "sent": False,
            "skipped": True,
            "reason": "sms_not_configured",
            "provider": sms_cfg["provider"],
            "recipients": recipients,
            "source": source,
            "detail": f"Routing verified -> {', '.join(recipients)} (source: {source}). Configure SMS_PROVIDER ({sms_cfg['provider']}) in .env or Vault credential 'SMS_GATEWAY' to send live texts.",
        }

    await _send_sms_async(recipients, sms_text, sms_cfg, smtp_cfg)
    detail = f"Sent test SMS ({sms_cfg['provider']}) to {', '.join(recipients)} (source={source})"
    _record_notification_audit("JOB_TEST_SMS_SENT", job_name, detail)
    return {"sent": True, "skipped": False, "provider": sms_cfg["provider"], "recipients": recipients, "source": source, "detail": detail}


async def notify_sla_breach_async(
    job_id: int,
    breach_type: str,  # "long_running" or "missed_deadline"
    headline: str,
    diagnostic: str,
    run_record_id: Optional[int] = None,
    elapsed_seconds: Optional[float] = None,
) -> Dict[str, Any]:
    """
    Dispatches SLA Watchdog breach alerts (Long-Running Duration or Missed Daily Deadline)
    across Email and SMS using the same Job -> Client -> System Fallback precedence.
    """
    with get_db_context() as db:
        job = db.query(Job).filter(Job.id == job_id).first()
        if not job:
            return {"email": {"sent": False, "skipped": True}, "sms": {"sent": False, "skipped": True}}

        cust = db.query(Customer).filter(Customer.id == job.customer_id).first() if job.customer_id else None
        cust_name = cust.name if cust else "Generic / Internal Support"
        cust_code = cust.code if cust else "GENERIC"
        cust_email = cust.alert_email if cust else None
        cust_sms = cust.alert_sms if cust else None

        email_recipients, email_source = resolve_alert_recipients(job.alert_email, cust_email)
        sms_recipients, sms_source = resolve_sms_recipients(job.alert_sms, cust_sms)
        smtp_cfg = _load_smtp_runtime_config(db)
        sms_cfg = _load_sms_runtime_config(db)

        run_rec = db.query(JobRun).filter(JobRun.id == run_record_id).first() if run_record_id else None
        eff_server = (
            (run_rec.executed_on_server if run_rec else None)
            or job.target_server
            or (cust.default_target_server if cust else None)
            or "localhost"
        )
        job_name = job.name
        sla_label = "SLA LONG-RUNNING" if breach_type == "long_running" else "SLA MISSED DEADLINE"
        audit_action = "SLA_DURATION_BREACHED" if breach_type == "long_running" else "SLA_DEADLINE_BREACHED"

        email_msg = (
            _build_error_email_message(
                from_addr=smtp_cfg["from_addr"],
                recipients=email_recipients,
                source=email_source or "job",
                job_name=job.name,
                script_type=job.script_type,
                customer_name=cust_name,
                customer_code=cust_code,
                run_id=run_record_id,
                trigger_type=f"sla_{breach_type}",
                status=sla_label,
                exit_code=None,
                server=eff_server,
                queue_name=(run_rec.queue_name if run_rec else None) or "Default-MultiThread",
                started_at=run_rec.started_at if run_rec else None,
                finished_at=None,
                duration_seconds=elapsed_seconds,
                error_message=f"{headline} — {diagnostic}",
                stderr=run_rec.stderr if run_rec else "(Job has not completed today before SLA deadline)",
                stdout=run_rec.stdout if run_rec else "",
                is_test=False,
            )
            if email_recipients
            else None
        )

        sms_text = (
            _build_sms_text(
                customer_code=cust_code,
                job_name=job.name,
                run_id=run_record_id,
                status=sla_label,
                exit_code=None,
                server=eff_server,
                error_message=f"{headline}: {diagnostic}",
                stderr="",
                is_test=False,
            )
            if sms_recipients
            else None
        )

    _record_notification_audit(audit_action, job_name, f"{headline} — {diagnostic}")

    async def _send_sla_email() -> Dict[str, Any]:
        if not email_recipients or email_msg is None:
            return {"sent": False, "skipped": True, "recipients": [], "source": None}
        if not smtp_cfg["enabled"] or not smtp_cfg["host"]:
            return {"sent": False, "skipped": True, "reason": "smtp_not_configured", "recipients": email_recipients, "source": email_source}
        try:
            await asyncio.to_thread(_send_smtp_sync, email_msg, smtp_cfg)
            return {"sent": True, "skipped": False, "recipients": email_recipients, "source": email_source}
        except Exception as exc:
            logger.error(f"Failed sending SLA breach email for '{job_name}': {exc}")
            return {"sent": False, "skipped": False, "error": str(exc), "recipients": email_recipients, "source": email_source}

    async def _send_sla_sms() -> Dict[str, Any]:
        if not sms_recipients or sms_text is None:
            return {"sent": False, "skipped": True, "recipients": [], "source": None}
        if not _is_sms_cfg_ready(sms_cfg, smtp_cfg):
            return {"sent": False, "skipped": True, "reason": "sms_not_configured", "recipients": sms_recipients, "source": sms_source}
        try:
            await _send_sms_async(sms_recipients, sms_text, sms_cfg, smtp_cfg)
            return {"sent": True, "skipped": False, "recipients": sms_recipients, "source": sms_source}
        except Exception as exc:
            logger.error(f"Failed sending SLA breach SMS for '{job_name}': {exc}")
            return {"sent": False, "skipped": False, "error": str(exc), "recipients": sms_recipients, "source": sms_source}

    e_out, s_out = await asyncio.gather(_send_sla_email(), _send_sla_sms())
    return {"email": e_out, "sms": s_out}
