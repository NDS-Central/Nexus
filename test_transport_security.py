"""
Offline tests for transport security (code review findings F106, F26, F37).
Temp SQLite DB, no server, no network.

Covers:
  - the listener plan: HTTPS when a certificate is present; this machine only when it is not; a declared proxy
    or an explicit opt-in keep the configured address; a configured but missing certificate is reported
  - the notice reaches /api/status, and HSTS is sent when a declared proxy terminates TLS
  - remote agents: targets default to https, plain http is refused unless explicitly allowed, per-agent
    secrets, the secret is never sent, signed requests verify, and tampering, replay, stale and wrongly
    signed requests are rejected; an older primary's header is still accepted
  - the agent endpoint audits rejected requests and executions

Usage:  python test_transport_security.py        Exit code: 0 = all passed, 1 = failures.
"""
import asyncio
import json
import os
import sys
import tempfile
import time
from pathlib import Path

_TMP_DIR = tempfile.mkdtemp(prefix="nexus_test_tls_")
os.environ["DATABASE_URL"] = "sqlite:///" + (Path(_TMP_DIR) / "test_tls.db").as_posix()
os.environ["SMTP_ENABLED"] = "false"
os.environ["SMS_ENABLED"] = "false"
os.environ["LICENSE_ENFORCEMENT"] = "false"
os.environ["AUTH_REQUIRED"] = "false"
os.environ["AGENT_MODE_ENABLED"] = "true"
AGENT_SECRET = "throwaway-agent-secret-0123456789"
os.environ["AGENT_SHARED_SECRET"] = AGENT_SECRET
for name in ("SSL_CERTFILE", "SSL_KEYFILE", "TLS_TERMINATED_BY_PROXY", "ALLOW_INSECURE_HTTP", "AGENT_SECRETS",
             "AGENT_ALLOW_INSECURE_HTTP", "AGENT_CA_BUNDLE", "NEXUS_TRANSPORT_NOTICE"):
    os.environ.pop(name, None)
# A fixed admin password for the throwaway DB: otherwise init_db() generates one and overwrites the real
# .initial_admin_password.txt in the project folder.
os.environ["DEFAULT_ADMIN_PASSWORD"] = "Throwaway-Test-Admin-Pw-1"

from fastapi.testclient import TestClient  # noqa: E402

from app import executor, transport  # noqa: E402
from app.config import settings  # noqa: E402
from app.database import get_db_context, init_db  # noqa: E402
from app.models import AuditLog  # noqa: E402
from app.main import app  # noqa: E402

FAILS = []


def check(name, cond, detail=""):
    print(("PASS  " if cond else "FAIL  ") + name + (f"  [{detail}]" if detail and not cond else ""))
    if not cond:
        FAILS.append(name)


def configure(**kw):
    defaults = dict(HOST="0.0.0.0", SSL_CERTFILE="", SSL_KEYFILE="", TLS_TERMINATED_BY_PROXY=False, ALLOW_INSECURE_HTTP=False)
    defaults.update(kw)
    for key, value in defaults.items():
        setattr(settings, key, value)


def test_listener_plan():
    root = _TMP_DIR
    configure()
    plan = transport.plan_listener(root)
    check("listen: no certificate means this machine only", plan.host == "127.0.0.1" and plan.scheme == "http" and plan.level == "error", str(plan))
    check("listen: the notice says how to fix it", all(s in plan.notice for s in ("enable_https_windows.ps1", "TLS_TERMINATED_BY_PROXY", "ALLOW_INSECURE_HTTP")), plan.notice)
    check("listen: the notice says jobs still run", "jobs are not affected" in plan.notice)

    configure(HOST="127.0.0.1")
    plan = transport.plan_listener(root)
    check("listen: localhost over plain HTTP is fine and quiet", plan.host == "127.0.0.1" and plan.level == "ok", str(plan))

    configure(TLS_TERMINATED_BY_PROXY=True)
    plan = transport.plan_listener(root)
    check("listen: a declared HTTPS proxy keeps the configured address", plan.host == "0.0.0.0" and plan.scheme == "http" and plan.level == "ok", str(plan))

    configure(ALLOW_INSECURE_HTTP=True)
    plan = transport.plan_listener(root)
    check("listen: the explicit opt-in serves plain HTTP with a warning", plan.host == "0.0.0.0" and plan.level == "warning" and "unencrypted" in plan.notice, str(plan))

    (Path(root) / "certs").mkdir(exist_ok=True)
    (Path(root) / "certs" / "server.crt").write_text("x")
    (Path(root) / "certs" / "server.key").write_text("x")
    configure(SSL_CERTFILE="certs/server.crt", SSL_KEYFILE="certs/server.key")
    plan = transport.plan_listener(root)
    check("listen: with a certificate the server listens on the network over HTTPS", plan.host == "0.0.0.0" and plan.scheme == "https"
          and plan.level == "ok" and plan.ssl_certfile.endswith("server.crt") and os.path.isabs(plan.ssl_certfile), str(plan))

    configure(SSL_CERTFILE="certs/missing.crt", SSL_KEYFILE="certs/server.key")
    plan = transport.plan_listener(root)
    check("listen: a configured but missing certificate is not a silent fall back to HTTP", plan.host == "127.0.0.1" and plan.level == "error"
          and "were not found" in plan.notice and plan.ssl_certfile is None, str(plan))
    configure(SSL_CERTFILE="certs/missing.crt", SSL_KEYFILE="certs/server.key", ALLOW_INSECURE_HTTP=True)
    check("listen: ... and is still reported when plain HTTP is allowed", "were not found" in transport.plan_listener(root).notice)

    run_py = Path(__file__).with_name("run.py").read_text(encoding="utf-8")
    check("listen: run.py starts the server from the plan", "plan_listener(PROJECT_ROOT)" in run_py and "host=plan.host" in run_py
          and "ssl_certfile=plan.ssl_certfile" in run_py and "host=settings.HOST" not in run_py)


def test_notice_and_hsts(client):
    configure()
    transport.publish_notice(transport.plan_listener(_TMP_DIR))
    body = client.get("/api/status").json()
    check("notice: the console is told why it is on localhost only", "THIS MACHINE ONLY" in (body.get("transport_notice") or ""), str(body.get("transport_notice")))
    configure(HOST="127.0.0.1")
    transport.publish_notice(transport.plan_listener(_TMP_DIR))
    check("notice: nothing is shown when the setup is fine", client.get("/api/status").json().get("transport_notice") is None)

    configure()
    check("hsts: not sent over plain HTTP", "strict-transport-security" not in client.get("/health").headers)
    configure(TLS_TERMINATED_BY_PROXY=True)
    check("hsts: sent when a declared proxy terminates TLS", "max-age" in client.get("/health").headers.get("strict-transport-security", ""))
    configure()
    page = Path(__file__).with_name("app").joinpath("static", "index.html").read_text(encoding="utf-8")
    script = Path(__file__).with_name("app").joinpath("static", "app.js").read_text(encoding="utf-8")
    check("notice: the page has the banner and fills it from the status", 'id="transport-notice"' in page and "data.transport_notice" in script)


def test_agent_urls_and_secrets():
    settings.AGENT_ALLOW_INSECURE_HTTP = False
    check("agent: a bare host name is contacted over https on port 8080", transport.normalize_agent_url("Worker01") == ("https://Worker01:8080", "worker01"))
    check("agent: a host with a port keeps it", transport.normalize_agent_url("worker01:9443")[0] == "https://worker01:9443")
    check("agent: an https address is used as given", transport.normalize_agent_url("https://w.corp.local/") == ("https://w.corp.local", "w.corp.local"))
    for bad in ("http://worker01:8080", "HTTP://worker01"):
        try:
            transport.normalize_agent_url(bad)
            check(f"agent: {bad} is refused", False)
        except RuntimeError as exc:
            check(f"agent: {bad} is refused with a clear reason", "plain HTTP" in str(exc) and "AGENT_ALLOW_INSECURE_HTTP" in str(exc), str(exc))
    for bad in ("ftp://worker01", ""):
        try:
            transport.normalize_agent_url(bad)
            check(f"agent: '{bad}' is refused", False)
        except RuntimeError:
            check(f"agent: '{bad}' is refused", True)
    settings.AGENT_ALLOW_INSECURE_HTTP = True
    check("agent: http is allowed only with the explicit lab switch", transport.normalize_agent_url("http://worker01:8080")[0] == "http://worker01:8080")
    settings.AGENT_ALLOW_INSECURE_HTTP = False

    settings.AGENT_SECRETS = "Worker01 = per-agent-secret-aaaaaaaaaaaa ; worker02=short; worker03=per-agent-secret-cccccccccccc"
    check("agent: an agent listed in AGENT_SECRETS gets its own secret", transport.agent_secret_for("worker01") == "per-agent-secret-aaaaaaaaaaaa"
          and transport.agent_secret_for("WORKER03") == "per-agent-secret-cccccccccccc")
    check("agent: a too-short per-agent secret is ignored", transport.agent_secret_for("worker02") == AGENT_SECRET)
    check("agent: an unlisted agent uses the shared secret", transport.agent_secret_for("other") == AGENT_SECRET)
    settings.AGENT_SECRETS = ""

    settings.AGENT_CA_BUNDLE = ""
    check("agent: certificates are verified against the system store by default", transport.agent_tls_verify() is True)
    settings.AGENT_CA_BUNDLE = "C:/pki/internal-ca.pem"
    check("agent: an internal CA file can be used instead", transport.agent_tls_verify() == "C:/pki/internal-ca.pem")
    settings.AGENT_CA_BUNDLE = ""


def test_signing():
    body = b'{"script_type":"python"}'
    headers = transport.sign_agent_request(AGENT_SECRET, body)
    check("sign: the secret itself is not among the headers", AGENT_SECRET not in json.dumps(headers) and "X-Agent-Secret" not in headers)
    check("sign: a correctly signed request is accepted", transport.verify_agent_request(AGENT_SECRET, headers, body) == (True, "signed"))
    ok, why = transport.verify_agent_request(AGENT_SECRET, headers, body)
    check("sign: the same request cannot be used twice", not ok and "replay" in why, why)

    headers = transport.sign_agent_request(AGENT_SECRET, body)
    ok, why = transport.verify_agent_request(AGENT_SECRET, headers, body + b" ")
    check("sign: a changed body is rejected", not ok and "does not match" in why, why)
    ok, why = transport.verify_agent_request("a-different-secret-0123456789", transport.sign_agent_request(AGENT_SECRET, body), body)
    check("sign: a request signed with another agent's secret is rejected", not ok, why)

    old = str(int(time.time()) - 3600)
    stale = {"X-Agent-Timestamp": old, "X-Agent-Nonce": "abc", "X-Agent-Signature": transport._signature(AGENT_SECRET, old, "abc", body)}
    ok, why = transport.verify_agent_request(AGENT_SECRET, stale, body)
    check("sign: an old request is rejected even with a valid signature", not ok and "too old" in why, why)
    ok, why = transport.verify_agent_request(AGENT_SECRET, {"X-Agent-Signature": "x"}, body)
    check("sign: a signature without timestamp is rejected", not ok, why)
    check("sign: an older primary's secret header is still accepted", transport.verify_agent_request(AGENT_SECRET, {"X-Agent-Secret": AGENT_SECRET}, body) == (True, "legacy-header"))
    check("sign: a wrong secret header is rejected", transport.verify_agent_request(AGENT_SECRET, {"X-Agent-Secret": "nope"}, body)[0] is False)
    check("sign: no credentials at all is rejected", transport.verify_agent_request(AGENT_SECRET, {}, body)[0] is False)
    check("sign: an unconfigured secret accepts nothing", transport.verify_agent_request("", {"X-Agent-Secret": ""}, body)[0] is False)


def audit_rows(action):
    with get_db_context() as db:
        return [(a.target_name, a.details) for a in db.query(AuditLog).filter(AuditLog.action == action).order_by(AuditLog.id.asc()).all()]


def test_agent_endpoint(client):
    payload = {"script_type": "python", "script_content": "print('agent ran')", "arguments": [], "env_vars": {"NEXUS_CRED_X_SECRET": "s3cret-value"}, "timeout_seconds": 60}
    body = json.dumps(payload).encode("utf-8")

    r = client.post("/api/agent/execute", content=body, headers={"Content-Type": "application/json"})
    check("endpoint: a request with no credentials is rejected", r.status_code == 401, r.text[:120])
    r = client.post("/api/agent/execute", content=body, headers={"Content-Type": "application/json", "X-Agent-Secret": "wrong-secret-0123456789"})
    check("endpoint: a wrong secret is rejected", r.status_code == 401, r.text[:120])
    check("endpoint: rejected requests are audited on the agent", len(audit_rows("AGENT_AUTH_FAILED")) == 2, str(audit_rows("AGENT_AUTH_FAILED")))

    signed = {"Content-Type": "application/json", **transport.sign_agent_request(AGENT_SECRET, body)}
    r = client.post("/api/agent/execute", content=body, headers=signed)
    check("endpoint: a signed request runs the script", r.status_code == 200 and r.json().get("status") == "success" and "agent ran" in r.json().get("stdout", ""), r.text[:300])
    r = client.post("/api/agent/execute", content=body, headers=signed)
    check("endpoint: replaying the same signed request is rejected", r.status_code == 401, r.text[:120])

    started, finished = audit_rows("AGENT_EXECUTE_STARTED"), audit_rows("AGENT_EXECUTE_FINISHED")
    check("endpoint: the agent records that it ran something, and the outcome", len(started) == 1 and len(finished) == 1
          and "sha256" in started[0][0] and "status=success" in finished[0][1], f"{started} {finished}")
    check("endpoint: the audit record does not hold the credentials that were sent", "s3cret-value" not in json.dumps(started + finished))

    r = client.post("/api/agent/execute", content=body, headers={"Content-Type": "application/json", "X-Agent-Secret": AGENT_SECRET})
    check("endpoint: an older primary (secret header) still works", r.status_code == 200, r.text[:200])


def test_dispatch():
    """What the primary actually sends, captured instead of going to the network."""
    sent = {}

    class FakeResponse:
        status_code = 200
        text = ""

        def json(self):
            return {"exit_code": 0, "stdout": "ok", "stderr": "", "status": "success"}

    class FakeClient:
        def __init__(self, **kw):
            sent["client_kwargs"] = kw

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def post(self, url, **kw):
            sent["url"] = url
            sent.update(kw)
            return FakeResponse()

    real_client = executor.httpx.AsyncClient
    executor.httpx.AsyncClient = FakeClient
    try:
        settings.AGENT_SECRETS = "worker01=per-agent-secret-aaaaaaaaaaaa"
        result = executor.ExecutionResult() if hasattr(executor, "ExecutionResult") else None
        coro = executor._execute_via_remote_agent("worker01", "python", None, "print(1)", [], None, {"NEXUS_CRED_X_SECRET": "s3cret"}, 30, result)
        out = asyncio.run(coro)
        check("dispatch: the primary calls the agent over https", sent.get("url") == "https://worker01:8080/api/agent/execute", str(sent.get("url")))
        check("dispatch: the certificate is verified", sent["client_kwargs"].get("verify") is True, str(sent["client_kwargs"]))
        headers = sent.get("headers", {})
        check("dispatch: no secret is sent, only a signature", "X-Agent-Secret" not in headers and "X-Agent-Signature" in headers
              and "per-agent-secret" not in json.dumps(headers), str(headers))
        check("dispatch: the signature is made with that agent's own secret",
              transport.verify_agent_request("per-agent-secret-aaaaaaaaaaaa", headers, sent.get("content"))[0] is True)
        check("dispatch: the result comes back as before", out.status == "success" and out.stdout == "ok")

        sent.clear()
        try:
            asyncio.run(executor._execute_via_remote_agent("http://worker01:8080", "python", None, "print(1)", [], None, {}, 30, executor.ExecutionResult()))
            check("dispatch: a plain-HTTP agent target is refused before anything is sent", False)
        except RuntimeError as exc:
            check("dispatch: a plain-HTTP agent target is refused before anything is sent", "plain HTTP" in str(exc) and not sent, f"{exc} {sent}")
    finally:
        executor.httpx.AsyncClient = real_client
        settings.AGENT_SECRETS = ""


def main():
    init_db()
    test_listener_plan()
    with TestClient(app) as client:
        test_notice_and_hsts(client)
        test_agent_urls_and_secrets()
        test_signing()
        test_agent_endpoint(client)
    test_dispatch()
    os.environ.pop("NEXUS_TRANSPORT_NOTICE", None)
    print()
    if FAILS:
        print(f"{len(FAILS)} FAILED:")
        for f in FAILS:
            print("  - " + f)
        return 1
    print("ALL TRANSPORT SECURITY CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
