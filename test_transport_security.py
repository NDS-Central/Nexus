"""
Offline tests for transport security. Temp SQLite DB, no server, no network.

Covers:
  - the listener plan: HTTPS when a certificate is present; this machine only when it is not, and always when
    sign-in is off; a declared proxy is "ok" only when TRUSTED_PROXY_IPS says who it is; a configured but
    missing certificate is reported; unencrypted agent calls are announced
  - the notice reaches /api/status, and HSTS is sent when a declared proxy terminates TLS
  - remote agents: only approved hosts, https by default, plain http only for named hosts, per-agent secrets,
    the secret is never sent, a signature is tied to the agent and the path, and tampering, replay (also after
    a restart), stale and wrongly signed requests are rejected; the older request forms need an explicit switch
  - the agent endpoint: rejected requests are audited without flooding, a run id runs once, jobs run under the
    agent's own job account rules, credentials are masked in output, and a run can be stopped

Usage:  python test_transport_security.py        Exit code: 0 = all passed, 1 = failures.
"""
import asyncio
import json
import os
import socket
import sys
import tempfile
import time
from pathlib import Path

_TMP_DIR = tempfile.mkdtemp(prefix="nexus_test_tls_")
os.environ["DATABASE_URL"] = "sqlite:///" + (Path(_TMP_DIR) / "test_tls.db").as_posix()
os.environ["SMTP_ENABLED"] = "false"
os.environ["SMS_ENABLED"] = "false"
os.environ["LICENSE_ENFORCEMENT"] = "false"
os.environ["APP_ENV"] = "development"
os.environ["AUTH_REQUIRED"] = "false"
os.environ["AGENT_MODE_ENABLED"] = "true"
os.environ["JOB_RUN_AS_REQUIRED"] = "false"
AGENT_SECRET = "throwaway-agent-secret-0123456789"
os.environ["AGENT_SHARED_SECRET"] = AGENT_SECRET
for name in ("SSL_CERTFILE", "SSL_KEYFILE", "TLS_TERMINATED_BY_PROXY", "ALLOW_INSECURE_HTTP", "AGENT_SECRETS",
             "AGENT_ALLOW_INSECURE_HTTP", "AGENT_CA_BUNDLE", "NEXUS_TRANSPORT_NOTICE", "TRUSTED_PROXY_IPS",
             "AGENT_ALLOWED_HOSTS", "AGENT_ALLOW_UNLISTED_HOSTS", "AGENT_INSECURE_HTTP_HOSTS", "AGENT_HOSTNAMES",
             "AGENT_ALLOW_LEGACY_HEADER", "ALLOWED_HOSTS", "JOB_DEFAULT_RUN_AS_CREDENTIAL"):
    os.environ.pop(name, None)
# A fixed admin password for the throwaway DB: otherwise init_db() generates one and overwrites the real
# .initial_admin_password.txt in the project folder.
os.environ["DEFAULT_ADMIN_PASSWORD"] = "Throwaway-Test-Admin-Pw-1"

import httpx  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app import executor, transport  # noqa: E402
from app.config import settings  # noqa: E402
from app.database import get_db_context, init_db  # noqa: E402
from app.models import AgentNonce, AuditLog  # noqa: E402
from app.main import app  # noqa: E402

FAILS = []
ME = socket.gethostname().lower()          # a name this "agent" answers to
EXECUTE, CANCEL = "/api/agent/execute", "/api/agent/cancel"


def check(name, cond, detail=""):
    print(("PASS  " if cond else "FAIL  ") + name + (f"  [{detail}]" if detail and not cond else ""))
    if not cond:
        FAILS.append(name)


def configure(**kw):
    defaults = dict(HOST="0.0.0.0", SSL_CERTFILE="", SSL_KEYFILE="", TLS_TERMINATED_BY_PROXY=False,
                    ALLOW_INSECURE_HTTP=False, TRUSTED_PROXY_IPS="", AUTH_REQUIRED=True,
                    AGENT_INSECURE_HTTP_HOSTS="", AGENT_ALLOW_INSECURE_HTTP=False)
    defaults.update(kw)
    for key, value in defaults.items():
        setattr(settings, key, value)


def refused(fn):
    try:
        fn()
    except RuntimeError as exc:
        return str(exc)
    return ""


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
    check("listen: a proxy that is only declared keeps the address but is reported, not 'ok'",
          plan.host == "0.0.0.0" and plan.scheme == "http" and plan.level == "warning" and "TRUSTED_PROXY_IPS" in plan.notice, str(plan))
    configure(TLS_TERMINATED_BY_PROXY=True, TRUSTED_PROXY_IPS="10.0.0.5")
    plan = transport.plan_listener(root)
    check("listen: a proxy named in TRUSTED_PROXY_IPS is 'ok'", plan.host == "0.0.0.0" and plan.level == "ok" and "10.0.0.5" in plan.notice, str(plan))
    configure(TLS_TERMINATED_BY_PROXY=True, HOST="127.0.0.1")
    check("listen: a proxy on this machine (loopback listener) is 'ok'", transport.plan_listener(root).level == "ok")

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

    # Sign-in off: nothing makes the console reachable from other machines.
    for label, kw in (("a certificate", dict(SSL_CERTFILE="certs/server.crt", SSL_KEYFILE="certs/server.key")),
                      ("a declared proxy", dict(TLS_TERMINATED_BY_PROXY=True, TRUSTED_PROXY_IPS="10.0.0.5")),
                      ("the plain-HTTP opt-in", dict(ALLOW_INSECURE_HTTP=True))):
        configure(AUTH_REQUIRED=False, **kw)
        plan = transport.plan_listener(root)
        check(f"listen: with sign-in off, {label} still means this machine only",
              plan.host == "127.0.0.1" and plan.level == "error" and "AUTH_REQUIRED=false" in plan.notice, str(plan))

    configure(SSL_CERTFILE="certs/missing.crt", SSL_KEYFILE="certs/server.key")
    plan = transport.plan_listener(root)
    check("listen: a configured but missing certificate is not a silent fall back to HTTP", plan.host == "127.0.0.1" and plan.level == "error"
          and "were not found" in plan.notice and plan.ssl_certfile is None, str(plan))
    configure(SSL_CERTFILE="certs/missing.crt", SSL_KEYFILE="certs/server.key", ALLOW_INSECURE_HTTP=True)
    check("listen: ... and is still reported when plain HTTP is allowed", "were not found" in transport.plan_listener(root).notice)

    configure(HOST="127.0.0.1", AGENT_INSECURE_HTTP_HOSTS="labagent")
    plan = transport.plan_listener(root)
    check("listen: unencrypted agent calls are announced at start-up", plan.level == "warning" and "labagent" in plan.notice, str(plan))

    configure()
    check("scheme: plain HTTP is not HTTPS", transport.external_scheme_is_https("http") is False)
    check("scheme: an https request is HTTPS", transport.external_scheme_is_https("https") is True)
    configure(TLS_TERMINATED_BY_PROXY=True)
    check("scheme: a declared proxy with no trusted list is taken at its word", transport.external_scheme_is_https("http") is True)
    configure(TLS_TERMINATED_BY_PROXY=True, TRUSTED_PROXY_IPS="10.0.0.5")
    check("scheme: with a trusted list, only what the proxy reported counts", transport.external_scheme_is_https("http") is False
          and transport.external_scheme_is_https("https") is True)

    run_py = Path(__file__).with_name("run.py").read_text(encoding="utf-8")
    check("listen: run.py starts the server from the plan", "plan_listener(PROJECT_ROOT)" in run_py and "host=plan.host" in run_py
          and "ssl_certfile=plan.ssl_certfile" in run_py and "host=settings.HOST" not in run_py)


def test_notice_and_hsts(client):
    configure()
    transport.publish_notice(transport.plan_listener(_TMP_DIR))
    settings.AUTH_REQUIRED = False
    body = client.get("/api/status").json()
    check("notice: the console is told why it is on localhost only", "THIS MACHINE ONLY" in (body.get("transport_notice") or ""), str(body.get("transport_notice")))
    configure(HOST="127.0.0.1")
    transport.publish_notice(transport.plan_listener(_TMP_DIR))
    settings.AUTH_REQUIRED = False
    check("notice: nothing is shown when the setup is fine", client.get("/api/status").json().get("transport_notice") is None)

    configure(AUTH_REQUIRED=False)
    check("hsts: not sent over plain HTTP", "strict-transport-security" not in client.get("/health").headers)
    configure(AUTH_REQUIRED=False, TLS_TERMINATED_BY_PROXY=True)
    check("hsts: sent when a declared proxy terminates TLS", "max-age" in client.get("/health").headers.get("strict-transport-security", ""))
    configure(AUTH_REQUIRED=False)
    page = Path(__file__).with_name("app").joinpath("static", "index.html").read_text(encoding="utf-8")
    script = Path(__file__).with_name("app").joinpath("static", "app.js").read_text(encoding="utf-8")
    check("notice: the page has the banner and fills it from the status", 'id="transport-notice"' in page and "data.transport_notice" in script)


def test_agent_urls_and_secrets():
    settings.AGENT_ALLOW_INSECURE_HTTP = False
    settings.AGENT_ALLOWED_HOSTS, settings.AGENT_SECRETS, settings.AGENT_ALLOW_UNLISTED_HOSTS = "", "", False
    why = refused(lambda: transport.normalize_agent_url("Worker01"))
    check("agent: a host nobody approved is refused, and the reason says how to approve it",
          "not an approved remote agent" in why and "AGENT_ALLOWED_HOSTS" in why, why)
    check("agent: an unapproved host gets no secret", transport.agent_secret_for("worker01") == "")

    settings.AGENT_ALLOWED_HOSTS = "worker01, W.Corp.Local"
    check("agent: a bare host name is contacted over https on port 8080", transport.normalize_agent_url("Worker01") == ("https://Worker01:8080", "worker01"))
    check("agent: a host with a port keeps it", transport.normalize_agent_url("worker01:9443")[0] == "https://worker01:9443")
    check("agent: an https address is used as given", transport.normalize_agent_url("https://w.corp.local/") == ("https://w.corp.local", "w.corp.local"))
    for bad in ("http://worker01:8080", "HTTP://worker01"):
        why = refused(lambda: transport.normalize_agent_url(bad))
        check(f"agent: {bad} is refused with a clear reason", "plain HTTP" in why and "AGENT_INSECURE_HTTP_HOSTS" in why, why)
    for bad in ("ftp://worker01", "", "https://user:pw@worker01", "https://worker01/somewhere?x=1"):
        check(f"agent: '{bad}' is refused", bool(refused(lambda: transport.normalize_agent_url(bad))))
    settings.AGENT_INSECURE_HTTP_HOSTS = "worker01"
    check("agent: http is allowed for a host named in AGENT_INSECURE_HTTP_HOSTS", transport.normalize_agent_url("http://worker01:8080")[0] == "http://worker01:8080")
    check("agent: ... and for no other host", bool(refused(lambda: transport.normalize_agent_url("http://w.corp.local"))))
    settings.AGENT_INSECURE_HTTP_HOSTS = ""
    settings.AGENT_ALLOW_INSECURE_HTTP = True
    check("agent: the older all-or-nothing http switch still works outside production", transport.normalize_agent_url("http://worker01:8080")[0] == "http://worker01:8080")
    settings.APP_ENV = "production"
    check("agent: ... but is ignored in production", bool(refused(lambda: transport.normalize_agent_url("http://worker01:8080"))))
    settings.APP_ENV = "development"
    settings.AGENT_ALLOW_INSECURE_HTTP = False

    settings.AGENT_ALLOWED_HOSTS = ""
    settings.AGENT_SECRETS = "Worker01 = per-agent-secret-aaaaaaaaaaaa ; worker02=short; worker03=per-agent-secret-cccccccccccc"
    check("agent: an agent listed in AGENT_SECRETS gets its own secret", transport.agent_secret_for("worker01") == "per-agent-secret-aaaaaaaaaaaa"
          and transport.agent_secret_for("WORKER03") == "per-agent-secret-cccccccccccc")
    check("agent: a host with its own secret is approved without being listed twice", transport.normalize_agent_url("worker03")[1] == "worker03")
    check("agent: a too-short per-agent secret does not approve the host", transport.agent_secret_for("worker02") == "")
    check("agent: an unlisted agent no longer falls back to the shared secret", transport.agent_secret_for("other") == "")
    settings.AGENT_ALLOWED_HOSTS = "other"
    check("agent: a host in AGENT_ALLOWED_HOSTS uses the shared secret", transport.agent_secret_for("other") == AGENT_SECRET)
    settings.AGENT_ALLOWED_HOSTS = ""
    settings.AGENT_ALLOW_UNLISTED_HOSTS = True
    check("agent: 'any host' is possible only with the explicit switch", transport.agent_secret_for("anything") == AGENT_SECRET)
    settings.AGENT_ALLOW_UNLISTED_HOSTS = False
    settings.AGENT_SECRETS = ""

    settings.AGENT_CA_BUNDLE = ""
    check("agent: certificates are verified against the system store by default", transport.agent_tls_verify() is True)
    settings.AGENT_CA_BUNDLE = "C:/pki/internal-ca.pem"
    check("agent: an internal CA file can be used instead", transport.agent_tls_verify() == "C:/pki/internal-ca.pem")
    settings.AGENT_CA_BUNDLE = ""


def test_signing():
    body = b'{"script_type":"python"}'
    settings.AGENT_ALLOW_LEGACY_HEADER = False
    check("sign: this machine's own name is one the agent answers to; localhost is not",
          ME in transport.own_agent_names() and "localhost" not in transport.own_agent_names())
    headers = transport.sign_agent_request(AGENT_SECRET, body, ME, EXECUTE)
    check("sign: the secret itself is not among the headers", AGENT_SECRET not in json.dumps(headers) and "X-Agent-Secret" not in headers)
    check("sign: a correctly signed request is accepted", transport.verify_agent_request(AGENT_SECRET, headers, body, EXECUTE) == (True, "signed"))
    ok, why = transport.verify_agent_request(AGENT_SECRET, headers, body, EXECUTE)
    check("sign: the same request cannot be used twice", not ok and "replay" in why, why)

    headers = transport.sign_agent_request(AGENT_SECRET, body, ME, EXECUTE)
    transport._seen_nonces.clear()   # as after a restart of the agent
    check("sign: first use after a 'restart' is accepted", transport.verify_agent_request(AGENT_SECRET, headers, body, EXECUTE)[0] is True)
    transport._seen_nonces.clear()
    ok, why = transport.verify_agent_request(AGENT_SECRET, headers, body, EXECUTE)
    check("sign: a replay is still refused after the agent restarts (the record is in the database)", not ok and "replay" in why, why)
    with get_db_context() as db:
        check("sign: used one-time values are stored with an expiry", db.query(AgentNonce).filter(AgentNonce.nonce.like("agent:%")).count() >= 2)

    headers = transport.sign_agent_request(AGENT_SECRET, body, ME, EXECUTE)
    ok, why = transport.verify_agent_request(AGENT_SECRET, headers, body + b" ", EXECUTE)
    check("sign: a changed body is rejected", not ok and "does not match" in why, why)
    ok, why = transport.verify_agent_request(AGENT_SECRET, headers, body, CANCEL)
    check("sign: a request signed for one endpoint is refused on another", not ok and "does not match" in why, why)
    ok, why = transport.verify_agent_request("a-different-secret-0123456789", transport.sign_agent_request(AGENT_SECRET, body, ME, EXECUTE), body, EXECUTE)
    check("sign: a request signed with another agent's secret is rejected", not ok, why)

    other = transport.sign_agent_request(AGENT_SECRET, body, "some-other-agent", EXECUTE)
    ok, why = transport.verify_agent_request(AGENT_SECRET, other, body, EXECUTE)
    check("sign: a request signed for another agent is refused here, even with the shared secret", not ok and "some-other-agent" in why, why)
    settings.AGENT_HOSTNAMES = "some-other-agent"
    check("sign: ... unless that name is listed as one of this agent's (AGENT_HOSTNAMES)",
          transport.verify_agent_request(AGENT_SECRET, transport.sign_agent_request(AGENT_SECRET, body, "Some-Other-Agent", EXECUTE), body, EXECUTE)[0] is True)
    settings.AGENT_HOSTNAMES = ""
    forged = dict(transport.sign_agent_request(AGENT_SECRET, body, "some-other-agent", EXECUTE))
    forged["X-Agent-Target"] = ME
    check("sign: changing the named agent after signing breaks the signature", transport.verify_agent_request(AGENT_SECRET, forged, body, EXECUTE)[0] is False)

    old = str(int(time.time()) - 3600)
    stale = {"X-Agent-Timestamp": old, "X-Agent-Nonce": "abc", "X-Agent-Target": ME,
             "X-Agent-Signature": transport._signature(AGENT_SECRET, old, "abc", body, ME, EXECUTE)}
    ok, why = transport.verify_agent_request(AGENT_SECRET, stale, body, EXECUTE)
    check("sign: an old request is rejected even with a valid signature", not ok and "too old" in why, why)
    check("sign: the acceptance window is short by default", settings.AGENT_SIGNATURE_WINDOW_SECONDS <= 120)
    ok, why = transport.verify_agent_request(AGENT_SECRET, {"X-Agent-Signature": "x"}, body, EXECUTE)
    check("sign: a signature without timestamp is rejected", not ok, why)

    unbound = transport.sign_agent_request(AGENT_SECRET, body)
    ok, why = transport.verify_agent_request(AGENT_SECRET, unbound, body, EXECUTE)
    check("legacy: a signature that names no agent is refused by default", not ok and "AGENT_ALLOW_LEGACY_HEADER" in why, why)
    ok, why = transport.verify_agent_request(AGENT_SECRET, {"X-Agent-Secret": AGENT_SECRET}, body, EXECUTE)
    check("legacy: the bare secret header is refused by default", not ok and "AGENT_ALLOW_LEGACY_HEADER" in why, why)
    settings.AGENT_ALLOW_LEGACY_HEADER = True
    check("legacy: both older forms work only with the explicit switch",
          transport.verify_agent_request(AGENT_SECRET, unbound, body, EXECUTE) == (True, "signed-unbound")
          and transport.verify_agent_request(AGENT_SECRET, {"X-Agent-Secret": AGENT_SECRET}, body, EXECUTE) == (True, "legacy-header"))
    check("legacy: a wrong secret header is rejected", transport.verify_agent_request(AGENT_SECRET, {"X-Agent-Secret": "nope"}, body, EXECUTE)[0] is False)
    settings.AGENT_ALLOW_LEGACY_HEADER = False
    check("sign: no credentials at all is rejected", transport.verify_agent_request(AGENT_SECRET, {}, body, EXECUTE)[0] is False)
    check("sign: an unconfigured secret accepts nothing", transport.verify_agent_request("", {"X-Agent-Secret": ""}, body, EXECUTE)[0] is False)

    class Reply:
        text = "x" * 5000
    check("errors: an agent's error reply is shortened before it is stored", len(transport.agent_error_text(Reply())) < 400)


def audit_rows(action):
    with get_db_context() as db:
        return [(a.target_name, a.details) for a in db.query(AuditLog).filter(AuditLog.action == action).order_by(AuditLog.id.asc()).all()]


def signed_post(client, path, payload):
    body = json.dumps(payload).encode("utf-8")
    headers = {"Content-Type": "application/json", **transport.sign_agent_request(AGENT_SECRET, body, ME, path)}
    return client.post(path, content=body, headers=headers), body, headers


def test_agent_endpoint(client):
    settings.AUTH_REQUIRED = False
    settings.JOB_RUN_AS_REQUIRED, settings.JOB_DEFAULT_RUN_AS_CREDENTIAL = False, ""
    code = "import os\nprint('agent ran')\nprint('value=' + os.environ.get('NEXUS_CRED_X_SECRET', ''))\nprint('user=' + os.environ.get('NEXUS_CRED_X_USERNAME', ''))"
    payload = {"script_type": "python", "script_content": code, "arguments": [],
               "env_vars": {"NEXUS_CRED_X_SECRET": "s3cret-value", "NEXUS_CRED_X_USERNAME": "svc_user"},
               "timeout_seconds": 60, "run_id": 4242}
    body = json.dumps(payload).encode("utf-8")

    r = client.post(EXECUTE, content=body, headers={"Content-Type": "application/json"})
    check("endpoint: a request with no credentials is rejected", r.status_code == 401, r.text[:120])
    r = client.post(EXECUTE, content=body, headers={"Content-Type": "application/json", "X-Agent-Secret": "wrong-secret-0123456789"})
    check("endpoint: a wrong secret is rejected", r.status_code == 401, r.text[:120])
    r = client.post(EXECUTE, content=body, headers={"Content-Type": "application/json", "X-Agent-Secret": AGENT_SECRET})
    check("endpoint: an older primary's bare secret header is refused by default", r.status_code == 401, r.text[:120])
    rows = audit_rows("AGENT_AUTH_FAILED")
    check("endpoint: rejected requests are audited, once per caller rather than once per request", len(rows) == 1, str(rows))

    r, body, headers = signed_post(client, EXECUTE, payload)
    out = r.json() if r.status_code == 200 else {}
    check("endpoint: a signed request runs the script", r.status_code == 200 and out.get("status") == "success" and "agent ran" in out.get("stdout", ""), r.text[:300])
    check("endpoint: the credentials the primary sent are masked in the output it gets back",
          "s3cret-value" not in json.dumps(out) and "user=svc_user" in out.get("stdout", ""), out.get("stdout", "")[:200])
    r = client.post(EXECUTE, content=body, headers=headers)
    check("endpoint: replaying the same signed request is rejected", r.status_code == 401, r.text[:120])
    r, _, _ = signed_post(client, EXECUTE, payload)
    check("endpoint: the same run id is not run a second time, even freshly signed", r.status_code == 409, f"{r.status_code} {r.text[:120]}")

    started, finished = audit_rows("AGENT_EXECUTE_STARTED"), audit_rows("AGENT_EXECUTE_FINISHED")
    check("endpoint: the agent records that it ran something, and the outcome", len(started) == 1 and len(finished) == 1
          and "sha256" in started[0][0] and "status=success" in finished[0][1], f"{started} {finished}")
    check("endpoint: the audit record does not hold the credentials that were sent", "s3cret-value" not in json.dumps(started + finished))
    check("endpoint: the refused second run is audited", len(audit_rows("AGENT_EXECUTE_REFUSED")) == 1)

    # The agent's own isolation rules apply to what a primary sends.
    settings.JOB_RUN_AS_REQUIRED = True
    r, _, _ = signed_post(client, EXECUTE, dict(payload, run_id=4243, script_content="print('SHOULD NOT RUN')"))
    out = r.json() if r.status_code == 200 else {}
    check("isolation: with JOB_RUN_AS_REQUIRED on the agent, a job with no job account is not started",
          r.status_code == 200 and out.get("status") == "failed" and "SHOULD NOT RUN" not in out.get("stdout", ""), r.text[:300])
    settings.JOB_DEFAULT_RUN_AS_CREDENTIAL = "No Such Credential"
    r, _, _ = signed_post(client, EXECUTE, dict(payload, run_id=4244))
    check("isolation: a job account that is configured but missing stops the run with a reason",
          r.status_code == 409 and "No Such Credential" in r.text, f"{r.status_code} {r.text[:200]}")
    settings.JOB_RUN_AS_REQUIRED, settings.JOB_DEFAULT_RUN_AS_CREDENTIAL = False, ""

    r, _, _ = signed_post(client, EXECUTE, dict(payload, run_id=4245, timeout_seconds=10 ** 9, script_content="print('ok')"))
    check("endpoint: an absurd timeout is brought into range rather than obeyed",
          r.status_code == 200 and "timeout=86400s" in json.dumps(audit_rows("AGENT_EXECUTE_STARTED")), r.text[:200])

    # Cancel
    r = client.post(CANCEL, content=b'{"run_id": 1}', headers={"Content-Type": "application/json"})
    check("cancel: needs a signed request too", r.status_code == 401)
    r, _, _ = signed_post(client, CANCEL, {"run_id": 987654})
    check("cancel: a run that is not running here is reported as not stopped", r.status_code == 200 and r.json() == {"stopped": False, "run_id": 987654}, r.text[:200])
    stolen = dict(signed_post(client, CANCEL, {"run_id": 5})[2])
    r = client.post(EXECUTE, content=json.dumps({"run_id": 5}).encode(), headers=stolen)
    check("cancel: a request signed for /cancel cannot be used on /execute", r.status_code == 401)

    slow = dict(payload, run_id=4250, script_content="import time\nprint('started', flush=True)\ntime.sleep(60)\nprint('finished')")

    async def run_and_stop():
        transport_ = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport_, base_url="http://localhost") as ac:
            body_ = json.dumps(slow).encode("utf-8")
            running = asyncio.create_task(ac.post(EXECUTE, content=body_, headers={
                "Content-Type": "application/json", **transport.sign_agent_request(AGENT_SECRET, body_, ME, EXECUTE)}, timeout=90))
            for _ in range(100):
                await asyncio.sleep(0.2)
                if executor.get_live_run_session(4250) is not None:
                    break
            await asyncio.sleep(1.0)
            cbody = json.dumps({"run_id": 4250}).encode("utf-8")
            stop = await ac.post(CANCEL, content=cbody, headers={
                "Content-Type": "application/json", **transport.sign_agent_request(AGENT_SECRET, cbody, ME, CANCEL)})
            return stop, await asyncio.wait_for(running, timeout=60)

    began = time.time()
    stop, result = asyncio.run(run_and_stop())
    took = time.time() - began
    check("cancel: a running run is stopped on the agent", stop.status_code == 200 and stop.json().get("stopped") is True, stop.text[:200])
    check("cancel: the stopped run ends at once and is reported as cancelled, not as finished",
          result.status_code == 200 and result.json().get("status") == "cancelled" and "finished" not in result.json().get("stdout", "") and took < 45,
          f"{took:.0f}s {result.text[:200]}")
    check("cancel: the stop is audited", len(audit_rows("AGENT_CANCEL")) >= 2)


class FakeStream:
    def __init__(self, sent, chunks):
        self.status_code, self.headers, self.request, self._chunks = 200, httpx.Headers({"content-type": "application/json"}), None, chunks
        sent["streamed"] = True

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False

    async def aiter_bytes(self):
        for chunk in self._chunks:
            yield chunk


def test_dispatch():
    """What the primary actually sends, captured instead of going to the network."""
    sent = {}
    reply = json.dumps({"exit_code": 0, "stdout": "ok", "stderr": "", "status": "success"}).encode()
    chunks = [reply]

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
            return httpx.Response(200, content=reply)

        def stream(self, method, url, **kw):
            sent["url"] = url
            sent.update(kw)
            return FakeStream(sent, chunks)

    real_client = httpx.AsyncClient
    httpx.AsyncClient = FakeClient
    try:
        settings.AGENT_SECRETS = "worker01=per-agent-secret-aaaaaaaaaaaa"
        coro = executor._execute_via_remote_agent("worker01", "python", None, "print(1)", [], None, {"NEXUS_CRED_X_SECRET": "s3cret"}, 30,
                                                  executor.ExecutionResult(), run_id=77)
        out = asyncio.run(coro)
        check("dispatch: the primary calls the agent over https", sent.get("url") == "https://worker01:8080/api/agent/execute", str(sent.get("url")))
        check("dispatch: the certificate is verified", sent["client_kwargs"].get("verify") is True, str(sent["client_kwargs"]))
        headers = sent.get("headers", {})
        check("dispatch: no secret is sent, only a signature that names the agent", "X-Agent-Secret" not in headers and "X-Agent-Signature" in headers
              and headers.get("X-Agent-Target") == "worker01" and "per-agent-secret" not in json.dumps(headers), str(headers))
        settings.AGENT_HOSTNAMES = "worker01"   # verify as that agent would
        check("dispatch: the signature is made with that agent's own secret, for that agent and path",
              transport.verify_agent_request("per-agent-secret-aaaaaaaaaaaa", headers, sent.get("content"), EXECUTE)[0] is True)
        settings.AGENT_HOSTNAMES = ""
        check("dispatch: the run id travels with the job", json.loads(sent.get("content")).get("run_id") == 77)
        check("dispatch: the result comes back as before", out.status == "success" and out.stdout == "ok")

        sent.clear()
        why = ""
        try:
            asyncio.run(executor._execute_via_remote_agent("http://worker01:8080", "python", None, "print(1)", [], None, {}, 30, executor.ExecutionResult()))
        except RuntimeError as exc:
            why = str(exc)
        check("dispatch: a plain-HTTP agent target is refused before anything is sent", "plain HTTP" in why and not sent, f"{why} {sent}")
        why = ""
        try:
            asyncio.run(executor._execute_via_remote_agent("evil.example.com", "python", None, "print(1)", [], None, {"NEXUS_CRED_X_SECRET": "s3cret"}, 30, executor.ExecutionResult()))
        except RuntimeError as exc:
            why = str(exc)
        check("dispatch: a host a job author made up is refused before anything is sent", "not an approved remote agent" in why and not sent, f"{why} {sent}")

        chunks[:] = [b"x" * 4096] * 4
        why = ""
        try:
            asyncio.run(transport.signed_agent_post("worker01", EXECUTE, {"a": 1}, 5, max_response_bytes=10000))
        except RuntimeError as exc:
            why = str(exc)
        check("dispatch: an oversized reply is refused while it arrives", "larger than 10000 bytes" in why, why)

        settings.AGENT_INSECURE_HTTP_HOSTS = "worker01"
        chunks[:] = [reply]
        asyncio.run(transport.signed_agent_post("http://worker01:8080", EXECUTE, {"a": 1}, 5))
        check("dispatch: an allowed plain-HTTP call is written to the audit trail", len(audit_rows("AGENT_INSECURE_HTTP_CALL")) == 1)
        settings.AGENT_INSECURE_HTTP_HOSTS = ""
    finally:
        httpx.AsyncClient = real_client
        settings.AGENT_SECRETS = ""


def test_forwarded_for_handling():
    """Who the caller is behind a proxy: every header counts, ip:port is read, loopback is trusted only when a proxy is declared."""
    import app.main as m
    from app.config import settings
    check("xff: IIS ip:port is read as the address", m._strip_port("203.0.113.45:54321") == "203.0.113.45")
    check("xff: [v6]:port and a bare v6 address", m._strip_port("[2001:db8::1]:99") == "2001:db8::1" and m._strip_port("2001:db8::1") == "2001:db8::1")
    scope = {"headers": [(b"x-forwarded-for", b"1.1.1.1"), (b"x-forwarded-for", b"2.2.2.2"), (b"host", b"x")]}
    check("xff: a second X-Forwarded-For header is joined, not dropped", m._header_all(scope, b"x-forwarded-for") == "1.1.1.1,2.2.2.2")
    saved = (settings.TLS_TERMINATED_BY_PROXY, m._TRUST_ANY_PROXY, m._TRUSTED_PROXY_NETWORKS)
    try:
        settings.TLS_TERMINATED_BY_PROXY, m._TRUST_ANY_PROXY, m._TRUSTED_PROXY_NETWORKS = False, False, []
        check("xff: with no proxy declared, a loopback peer is not believed", m._is_trusted_proxy("127.0.0.1") is False)
        settings.TLS_TERMINATED_BY_PROXY = True
        check("xff: with a proxy declared, a loopback peer is", m._is_trusted_proxy("127.0.0.1") is True)
    finally:
        settings.TLS_TERMINATED_BY_PROXY, m._TRUST_ANY_PROXY, m._TRUSTED_PROXY_NETWORKS = saved


def main():
    init_db()
    test_forwarded_for_handling()
    test_listener_plan()
    configure(AUTH_REQUIRED=False)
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
