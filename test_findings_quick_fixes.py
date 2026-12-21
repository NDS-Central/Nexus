"""
Offline tests for the first batch of fixes from the December 2026 code review findings.
Temp SQLite DB, no server, no network, no directory server (the AD check itself is replaced by a stub).

Covers:
  F1   a directory user whose role came from a mapping is denied and disabled once no mapping matches;
       pre-provisioned directory users are unaffected; an admin re-enabling the account is honoured.
  F74  the Jobs table escapes holiday_behavior and script_type.
  F60  job updates enforce the same rules as job creation.
  F82  the sign-in dialog no longer prints default usernames and passwords.

Usage:  python test_findings_quick_fixes.py        Exit code: 0 = all passed, 1 = failures.
"""
import os
import re
import sys
import tempfile
from pathlib import Path

_TMP_DIR = tempfile.mkdtemp(prefix="nexus_test_findings_")
os.environ["DATABASE_URL"] = "sqlite:///" + (Path(_TMP_DIR) / "test_findings.db").as_posix()
os.environ["SMTP_ENABLED"] = "false"
os.environ["SMS_ENABLED"] = "false"
os.environ["LICENSE_ENFORCEMENT"] = "false"
os.environ["AUTH_REQUIRED"] = "true"
os.environ["AD_AUTH_ENABLED"] = "true"
os.environ["AD_AUTO_PROVISION_DEFAULT_ROLE"] = ""
# A fixed admin password for the throwaway DB: otherwise init_db() generates one and overwrites the real
# .initial_admin_password.txt in the project folder.
ADMIN_PW = "Throwaway-Test-Admin-Pw-1"
os.environ["DEFAULT_ADMIN_PASSWORD"] = ADMIN_PW

from fastapi.testclient import TestClient  # noqa: E402

from app.config import settings  # noqa: E402
from app.database import Base, engine, get_db_context, init_db  # noqa: E402
from app.models import AuditLog, DirectoryRoleMapping, Job, User  # noqa: E402
import app.api.auth as auth_api  # noqa: E402
from app.main import app  # noqa: E402

ROOT = Path(__file__).resolve().parent
FAILS = []


def check(name, cond, detail=""):
    print(("PASS  " if cond else "FAIL  ") + name + (f"  [{detail}]" if detail and not cond else ""))
    if not cond:
        FAILS.append(name)


# The directory the stub pretends to be: username -> groups. Any password is accepted.
DIRECTORY = {}


def fake_ad(username, password, explicit_domain=None):
    short = username.split("\\")[-1].lower()
    if short not in DIRECTORY:
        return False, "", "", [], "unknown user"
    return True, f"CORP\\{short}", short.title(), list(DIRECTORY[short]), ""


def ad_login(client, name):
    return client.post("/api/auth/login", json={"username": name, "password": "x", "auth_provider": "active_directory"})


def user_row(name):
    with get_db_context() as db:
        u = db.query(User).filter(User.username == name).first()
        return (u.role, u.is_active, u.directory_provisioned) if u else None


def test_directory_revocation(client, admin):
    settings.AD_AUTH_ENABLED = True
    auth_api.authenticate_active_directory = fake_ad
    with get_db_context() as db:
        db.add(DirectoryRoleMapping(provider="active_directory", match_type="group", match_value="NexusAdmins", role="admin"))
        # Pre-provisioned by an administrator, covered by no mapping.
        db.add(User(username="CORP\\pat", password_hash="external_ad$x", role="operator", auth_provider="active_directory"))
        # A row from before this fix: auto-provisioned then, but the flag did not exist yet.
        db.add(User(username="CORP\\old", password_hash="external_ad$x", role="admin", auth_provider="active_directory"))
        db.commit()

    DIRECTORY.update({"jdoe": ["CORP\\NexusAdmins"], "pat": [], "old": ["CORP\\NexusAdmins"]})

    r = ad_login(client, "jdoe")
    check("F1: mapped user is provisioned on first sign-in", r.status_code == 200 and r.json()["role"] == "admin", r.text[:200])
    check("F1: provisioned user is marked as mapping-managed", user_row("CORP\\jdoe") == ("admin", True, True), str(user_row("CORP\\jdoe")))
    token = r.json()["access_token"]
    me = client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
    check("F1: session works while the mapping matches", me.status_code == 200, me.text[:200])

    DIRECTORY["jdoe"] = []  # removed from the mapped group
    r = ad_login(client, "jdoe")
    # Refused sign-ins now all get the same answer (401, one message), so the reply does not tell a caller
    # that the password was right; the reason is in the audit trail.
    check("F1: sign-in is denied after removal from the mapped group", r.status_code in (401, 403), f"{r.status_code} {r.text[:200]}")
    check("F1: the account is disabled, role no longer usable", user_row("CORP\\jdoe") == ("admin", False, True), str(user_row("CORP\\jdoe")))
    me = client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
    check("F1: the session issued earlier stops working", me.status_code == 401, f"{me.status_code}")
    with get_db_context() as db:
        ev = db.query(AuditLog).filter(AuditLog.action == "AD_LOGIN_DENIED_MAPPING_REMOVED").count()
    check("F1: the revocation is audited", ev == 1, str(ev))

    DIRECTORY["jdoe"] = ["CORP\\NexusAdmins"]  # put back in the group; still disabled until an admin acts
    r = ad_login(client, "jdoe")
    check("F1: a disabled account stays disabled until an admin re-enables it", r.status_code in (401, 403), str(r.status_code))
    with get_db_context() as db:
        uid = db.query(User).filter(User.username == "CORP\\jdoe").first().id
    r = client.put(f"/api/auth/users/{uid}", json={"is_active": True}, headers=admin)
    check("F1: admin can re-enable the account", r.status_code == 200 and r.json()["is_active"] is True, r.text[:200])
    r = ad_login(client, "jdoe")
    check("F1: re-enabled and re-mapped user signs in again", r.status_code == 200, r.text[:200])
    check("F1: and is mapping-managed again", user_row("CORP\\jdoe") == ("admin", True, True), str(user_row("CORP\\jdoe")))

    r = ad_login(client, "pat")
    check("F1: pre-provisioned user with no mapping still signs in", r.status_code == 200 and r.json()["role"] == "operator", r.text[:200])
    check("F1: pre-provisioned user is not marked mapping-managed", user_row("CORP\\pat") == ("operator", True, False), str(user_row("CORP\\pat")))

    r = ad_login(client, "old")
    check("F1: older row matched by a mapping becomes mapping-managed", r.status_code == 200 and user_row("CORP\\old") == ("admin", True, True), str(user_row("CORP\\old")))
    DIRECTORY["old"] = []
    r = ad_login(client, "old")
    check("F1: and is then revoked like any other", r.status_code in (401, 403) and user_row("CORP\\old")[1] is False, f"{r.status_code} {user_row('CORP\\old')}")

    DIRECTORY["stranger"] = []
    r = ad_login(client, "stranger")
    check("F1: unknown unmapped identity is still denied and not created", r.status_code in (401, 403) and user_row("CORP\\stranger") is None, str(r.status_code))


def test_column_migration():
    with engine.begin() as conn:
        conn.exec_driver_sql("ALTER TABLE users DROP COLUMN directory_provisioned")
        cols = {r[1] for r in conn.exec_driver_sql("PRAGMA table_info(users)").fetchall()}
    check("migration: column removed to simulate an older database", "directory_provisioned" not in cols)
    init_db()
    with engine.begin() as conn:
        cols = {r[1] for r in conn.exec_driver_sql("PRAGMA table_info(users)").fetchall()}
        vals = {r[0] for r in conn.exec_driver_sql("SELECT directory_provisioned FROM users").fetchall()}
    check("migration: startup adds directory_provisioned to an older database", "directory_provisioned" in cols)
    check("migration: existing users default to not mapping-managed", vals == {0}, str(vals))
    with get_db_context() as db:
        check("migration: rows load through the model", all(u.directory_provisioned is False for u in db.query(User).all()))


def test_job_update_rules(client, admin):
    base = {"name": "rules-job", "script_type": "python", "script_content": "print(1)", "schedule_type": "manual"}
    r = client.post("/api/jobs", json=base, headers=admin)
    check("F60: valid job is created", r.status_code in (200, 201), r.text[:300])
    jid = r.json()["id"]
    xss = '"><img src=x onerror=alert(1)>'

    def put(body):
        return client.put(f"/api/jobs/{jid}", json=body, headers=admin)

    bad = [
        ("holiday_behavior", xss), ("holiday_behavior", ""), ("misfire_policy", "whenever"), ("watch_action", "shred"),
        ("execution_mode", "remote_telnet"), ("script_type", xss), ("timeout_seconds", 0), ("timeout_seconds", 10**9),
        ("max_retries", -1), ("max_retries", 500), ("retry_delay_seconds", 0), ("misfire_grace_seconds", 1),
        ("environment_vars", "not json"), ("environment_vars", "[1,2]"), ("name", ""),
    ]
    for field, value in bad:
        r = put({field: value})
        check(f"F60: update rejects {field}={str(value)[:18]!r}", r.status_code == 422, f"{r.status_code} {r.text[:120]}")
    for field, value in [("holiday_behavior", xss), ("misfire_policy", "whenever"), ("execution_mode", "remote_telnet"), ("watch_action", "shred")]:
        r = client.post("/api/jobs", json={**base, "name": f"bad-{field}", field: value}, headers=admin)
        check(f"F60: create rejects {field}={str(value)[:18]!r}", r.status_code == 422, f"{r.status_code}")

    with get_db_context() as db:
        j = db.query(Job).filter(Job.id == jid).first()
        check("F60: rejected values were not stored", j.holiday_behavior == "skip" and j.script_type == "python" and j.timeout_seconds == 3600)

    good = {"holiday_behavior": "Next_Business_Day", "misfire_policy": "skip_and_log", "watch_action": "", "execution_mode": "",
            "timeout_seconds": 120, "max_retries": 3, "retry_delay_seconds": 30, "environment_vars": '{"A": "1"}'}
    r = put(good)
    check("F60: valid update is accepted", r.status_code == 200, r.text[:300])
    body = r.json() if r.status_code == 200 else {}
    check("F60: values are normalized", body.get("holiday_behavior") == "next_business_day" and body.get("watch_action") == "none"
          and body.get("execution_mode") is None and body.get("timeout_seconds") == 120, str({k: body.get(k) for k in good}))

    r = put({"holiday_behavior": None, "timeout_seconds": None, "is_enabled": None, "description": None})
    check("F60: explicit null for a required column is ignored, not an error", r.status_code == 200, f"{r.status_code} {r.text[:200]}")
    body = r.json() if r.status_code == 200 else {}
    check("F60: required columns keep their values", body.get("holiday_behavior") == "next_business_day" and body.get("timeout_seconds") == 120)

    # A row written before these rules existed must still be readable.
    with get_db_context() as db:
        db.query(Job).filter(Job.id == jid).update({"holiday_behavior": xss, "misfire_policy": "legacy"})
        db.commit()
    r = client.get("/api/jobs", headers=admin)
    check("F60: an older row with an unexpected value is still listed", r.status_code == 200 and any(j["id"] == jid for j in r.json()), f"{r.status_code} {r.text[:200]}")


def test_frontend():
    js = (ROOT / "app" / "static" / "app.js").read_text(encoding="utf-8")
    html = (ROOT / "app" / "static" / "index.html").read_text(encoding="utf-8")
    check("F74: holiday_behavior is escaped in the Jobs table", "${escapeHtml(job.holiday_behavior)}" in js and "(${job.holiday_behavior})" not in js)
    check("F74: script_type is escaped in the Jobs table", ">${escapeHtml(job.script_type)}<" in js and ">${job.script_type}<" not in js)
    for pw in ("Admin123!", "Operator123!", "Viewer123!"):
        check(f"F82: sign-in page does not print {pw}", pw not in html)
    # The FAQ may name a well-known password to say it is refused; it must never pair one with an account.
    check("F82: no 'account / password' pair anywhere in the UI", not re.search(r"(admin|operator|viewer)\s*/\s*\w+123!", html + js, re.I))
    m = re.search(r'id="login-username"[^>]*placeholder="([^"]*)"', html)
    check("F82: username placeholder names no default account", bool(m) and "admin" not in m.group(1).lower() and "operator" not in m.group(1).lower(), m.group(1) if m else "not found")


def main():
    Base.metadata.create_all(engine)
    init_db()
    test_column_migration()
    with TestClient(app) as client:
        r = client.post("/api/auth/login", json={"username": "admin", "password": ADMIN_PW})
        check("setup: admin signs in", r.status_code == 200, r.text[:200])
        admin = {"Authorization": f"Bearer {r.json()['access_token']}"}
        test_directory_revocation(client, admin)
        test_job_update_rules(client, admin)
    test_frontend()
    print()
    if FAILS:
        print(f"{len(FAILS)} FAILED: " + "; ".join(FAILS))
        return 1
    print("All checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
