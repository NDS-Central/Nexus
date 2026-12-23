"""
Offline tests for the access-control and sign-in findings of the code review
(F8, F11, F69, F5, F64/F78, F75, F4, F42 and the cheap parts of F70).
Temp SQLite DB, no server, no network.

Covers:
  - Client Folder restrictions: a damaged or mistyped restriction is refused, never read as "all folders"
  - directory role mappings: role and folders come from the same rules; a lower role cannot widen the reach
  - users limited to some folders cannot touch users, API keys, SSO mappings or the audit trail, and reach only
    their own folders' credentials on every credential endpoint
  - a maintenance window cannot be moved out of its Client Folder by someone limited to that folder
  - API keys: expiry, owner, role checks, rotate, revoke (kept), no keys in the address
  - sessions: sign-out, and password/role/status changes, end sessions at once; one-time live-output tickets
  - passwords: one rule on create/reset/change, forced change of an administrator-set password, last admin kept
  - alert delivery: certificates are checked; a mail login is not sent unencrypted

Usage:  python test_access_and_sign_in.py        Exit code: 0 = all passed, 1 = failures.
"""
import base64
import json
import os
import smtplib
import sys
import tempfile
import time
from datetime import datetime, timedelta
from email.message import EmailMessage
from pathlib import Path
from types import SimpleNamespace

_TMP_DIR = tempfile.mkdtemp(prefix="nexus_test_access_")
os.environ["DATABASE_URL"] = "sqlite:///" + (Path(_TMP_DIR) / "test_access.db").as_posix()
os.environ["SMTP_ENABLED"] = "false"
os.environ["SMS_ENABLED"] = "false"
os.environ["LICENSE_ENFORCEMENT"] = "false"
os.environ["AUTH_REQUIRED"] = "true"
# A fixed admin password for the throwaway DB: otherwise init_db() generates one and overwrites the real
# .initial_admin_password.txt in the project folder.
ADMIN_PW = "Throwaway-Test-Admin-Pw-1"
os.environ["DEFAULT_ADMIN_PASSWORD"] = ADMIN_PW

from fastapi import HTTPException  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app import notifications, schemas, security  # noqa: E402
from app.config import settings  # noqa: E402
from app.database import get_db_context, init_db  # noqa: E402
from app.models import ApiKey, AuditLog, Credential, Customer, DirectoryRoleMapping, Job, User  # noqa: E402
from app.security import vault_crypto, login_throttle  # noqa: E402
from app.main import app  # noqa: E402

FAILS = []
PW = "A-Long-Enough-Pw-1"
WHY = {"reason": "checking the vault test"}
PROJECT = Path(__file__).resolve().parent


def check(name, cond, detail=""):
    print(("PASS  " if cond else "FAIL  ") + name + (f"  [{detail}]" if detail and not cond else ""))
    if not cond:
        FAILS.append(name)


def bearer(token):
    return {"Authorization": "Bearer " + token}


def login(client, username, password):
    return client.post("/api/auth/login", json={"username": username, "password": password})


def make_user(client, admin, username, role, scope=None, must_change=False):
    r = client.post("/api/auth/users", headers=admin, json={
        "username": username, "password": PW, "role": role, "allowed_customer_ids": scope,
        "must_change_password": must_change,
    })
    assert r.status_code == 201, r.text
    return r.json()["id"]


def raises(fn, exc=ValueError):
    try:
        fn()
    except exc:
        return True
    except Exception:
        return False
    return False


def test_scope_parsing(client, admin):
    norm = schemas._normalize_id_list_json
    check("scope: a list of ids is kept", norm([1, "2", 2]) == "[1, 2]", str(norm([1, "2", 2])))
    check("scope: nothing, or an empty list, means all folders", norm(None) is None and norm([]) is None and norm("[]") is None and norm("  ") is None)
    check("scope: text that is not a list is refused", raises(lambda: norm("oops")) and raises(lambda: norm('{"a": 1}')))
    check("scope: a list holding a non-id is refused, not silently dropped", raises(lambda: norm([1, "x"])) and raises(lambda: norm('["all"]')) and raises(lambda: norm([True])))
    check("scope: stored restriction reads back", security._parse_scope_set("[3, 4]") == {3, 4} and security._parse_scope_set(None) is None)
    check("scope: a damaged stored restriction gives no folders, not all", security._parse_scope_set("garbage") == set() and security._parse_scope_set('["x"]') == set())
    r = client.post("/api/auth/users", headers=admin, json={"username": "badscope", "password": PW, "role": "viewer", "allowed_customer_ids": "everything"})
    check("scope: the API refuses a mistyped restriction", r.status_code == 422, f"{r.status_code}")


def test_directory_mapping():
    def resolve(rows, groups):
        with get_db_context() as db:
            db.query(DirectoryRoleMapping).delete()
            for value, role, scope in rows:
                db.add(DirectoryRoleMapping(provider="active_directory", match_type="group", match_value=value,
                                            role=role, allowed_customer_ids=scope, is_active=True))
            db.commit()
            return security.resolve_directory_role_and_scope(db, "active_directory", "CORP\\jdoe", groups)

    settings.AD_AUTO_PROVISION_DEFAULT_ROLE = ""
    got = resolve([("G-Admin-One", "admin", "[1]"), ("G-View-All", "viewer", None)], ["G-Admin-One", "G-View-All"])
    check("mapping: 'viewer everywhere' does not make 'admin on one folder' an admin everywhere", got == ("admin", [1]), str(got))
    got = resolve([("G-A1", "admin", "[1]"), ("G-A2", "admin", "[2]"), ("G-Op", "operator", "[3]")], ["G-A1", "G-A2", "G-Op"])
    check("mapping: rules of the same top role add their folders together", got == ("admin", [1, 2]), str(got))
    got = resolve([("G-A1", "admin", "[1]"), ("G-A-All", "admin", None)], ["G-A1", "G-A-All"])
    check("mapping: an unrestricted rule of the top role still means all folders", got == ("admin", None), str(got))
    got = resolve([("G-Bad", "admin", "garbage"), ("G-V2", "viewer", "[2]")], ["G-Bad", "G-V2"])
    check("mapping: a rule with a damaged restriction is ignored", got == ("viewer", [2]), str(got))
    got = resolve([("G-Bad", "admin", "garbage")], ["G-Bad"])
    check("mapping: only a damaged rule matching gives no access", got is None, str(got))
    with get_db_context() as db:
        db.query(DirectoryRoleMapping).delete()
        db.commit()


def test_scoped_identities_and_credentials(client, admin, ids):
    make_user(client, admin, "scoped-admin", "admin", [ids["a"]])
    sa = bearer(login(client, "scoped-admin", PW).json()["access_token"])
    codes = {
        "list users": client.get("/api/auth/users", headers=sa).status_code,
        "create user": client.post("/api/auth/users", headers=sa, json={"username": "x1", "password": PW, "role": "admin"}).status_code,
        "list keys": client.get("/api/auth/api-keys", headers=sa).status_code,
        "create key": client.post("/api/auth/api-keys", headers=sa, json={"name": "k-x", "role": "operator"}).status_code,
        "list mappings": client.get("/api/auth/sso/mappings", headers=sa).status_code,
        "create mapping": client.post("/api/auth/sso/mappings", headers=sa, json={"match_value": "G", "role": "admin"}).status_code,
        "audit log": client.get("/api/auth/audit-logs", headers=sa).status_code,
        "audit verify": client.post("/api/auth/audit-logs/verify", headers=sa).status_code,
        "access review": client.get("/api/auth/access-review", headers=sa).status_code,
        "strict mode": client.post("/api/auth/strict-mode", headers=sa, json={"enabled": False}).status_code,
        "isolation report": client.get("/api/auth/isolation-report", headers=sa).status_code,
    }
    check("scoped admin: no user, API key, mapping, audit or server-wide endpoint", all(c == 403 for c in codes.values()), str(codes))
    check("full admin: the same endpoints still work", client.get("/api/auth/users", headers=admin).status_code == 200
          and client.get("/api/auth/audit-logs", headers=admin).status_code == 200)

    cb, ca = ids["cred_b"], ids["cred_a"]
    codes = {
        "reveal other": client.post(f"/api/credentials/{cb}/reveal", headers=sa, json=WHY).status_code,
        "reveal other by name": client.get("/api/credentials/by-name/cred-b/secret?reason=testing+access", headers=sa).status_code,
        "update other": client.put(f"/api/credentials/{cb}", headers=sa, json={"description": "x"}).status_code,
        "rotate other": client.post(f"/api/credentials/{cb}/rotate-password", headers=sa, json={"new_password": "n"}).status_code,
        "rotate other by name": client.put("/api/credentials/by-name/cred-b/rotate-password", headers=sa, json={"new_password": "n"}).status_code,
        "delete other": client.delete(f"/api/credentials/{cb}", headers=sa).status_code,
    }
    check("scoped admin: another client's credential is 'not found' on every endpoint", all(c == 404 for c in codes.values()), str(codes))
    with get_db_context() as db:
        check("scoped admin: the other client's secret is unchanged", vault_crypto.decrypt_secret(db.query(Credential).get(cb).encrypted_secret) == "secret-b")
    check("scoped admin: own client's credential can be revealed", client.post(f"/api/credentials/{ca}/reveal", headers=sa, json=WHY).status_code == 200)
    check("reveal: a reason is required", client.post(f"/api/credentials/{ca}/reveal", headers=sa).status_code == 422
          and client.post(f"/api/credentials/{ca}/reveal", headers=sa, json={"reason": "x"}).status_code == 422
          and client.get("/api/credentials/by-name/cred-a/secret", headers=sa).status_code == 422)
    with get_db_context() as db:
        told = db.query(AuditLog.details).filter(AuditLog.action == "CREDENTIAL_SECRET_REVEALED", AuditLog.target_name == "cred-a").first()
    check("reveal: the reason is kept in the audit trail", told is not None and "checking the vault test" in (told[0] or ""), str(told))
    r = client.post("/api/credentials", headers=sa, json={"name": "new-shared", "credential_type": "generic_secret", "secret": "s"})
    check("scoped admin: cannot add to the shared vault", r.status_code == 403, f"{r.status_code}")

    r = client.post("/api/auth/api-keys", headers=admin, json={"name": "rotator-a", "role": "credential_rotator", "allowed_customer_ids": [ids["a"]]})
    key = {"X-API-Key": r.json()["raw_api_key"]}
    check("scoped rotator key: cannot rotate another client's password (id)", client.post(f"/api/credentials/{cb}/rotate-password", headers=key, json={"new_password": "n"}).status_code == 404)
    check("scoped rotator key: cannot rotate another client's password (name)", client.put("/api/credentials/by-name/cred-b/rotate-password", headers=key, json={"new_password": "n"}).status_code == 404)
    check("scoped rotator key: can rotate its own client's password", client.post(f"/api/credentials/{ca}/rotate-password", headers=key, json={"new_password": "rotated-a"}).status_code == 200)
    check("full admin: can still reveal any credential", client.post(f"/api/credentials/{cb}/reveal", headers=admin, json=WHY).json().get("secret") == "secret-b")


def test_maintenance_window(client, admin, ids):
    make_user(client, admin, "scoped-op", "operator", [ids["a"]])
    op = bearer(login(client, "scoped-op", PW).json()["access_token"])
    r = client.post("/api/maintenance", headers=op, json={"name": "A patching", "customer_id": ids["a"]})
    check("window: a scoped operator can create one in their folder", r.status_code == 201, r.text[:200])
    wid = r.json()["id"]
    check("window: cannot be turned into a blackout for every client", client.put(f"/api/maintenance/{wid}", headers=op, json={"customer_id": None}).status_code == 403)
    check("window: cannot be moved to another client's folder", client.put(f"/api/maintenance/{wid}", headers=op, json={"customer_id": ids["b"]}).status_code == 403)
    with get_db_context() as db:
        from app.models import MaintenanceWindow
        check("window: still belongs to the original folder", db.query(MaintenanceWindow).get(wid).customer_id == ids["a"])
    check("window: other fields can still be edited", client.put(f"/api/maintenance/{wid}", headers=op, json={"behavior": "SKIP", "customer_id": ids["a"]}).json().get("behavior") == "skip")
    check("window: an unknown behavior is refused", client.put(f"/api/maintenance/{wid}", headers=op, json={"behavior": "explode"}).status_code == 422)
    check("window: an unknown type is refused", client.put(f"/api/maintenance/{wid}", headers=op, json={"window_type": "sometimes"}).status_code == 422)
    check("window: one-time needs start before end", client.put(f"/api/maintenance/{wid}", headers=op, json={"window_type": "one_time"}).status_code == 400)
    now = datetime.utcnow()
    r = client.put(f"/api/maintenance/{wid}", headers=op, json={"window_type": "one_time", "start_at": now.isoformat() + "Z", "end_at": (now + timedelta(hours=1)).isoformat() + "Z"})
    check("window: a valid one-time change is saved", r.status_code == 200, r.text[:200])
    check("window: a later end-before-start edit is refused", client.put(f"/api/maintenance/{wid}", headers=op, json={"end_at": (now - timedelta(hours=1)).isoformat() + "Z"}).status_code == 400)
    check("window: a full admin can make it apply to every client", client.put(f"/api/maintenance/{wid}", headers=admin, json={"customer_id": None}).status_code == 200)


def test_api_keys(client, admin):
    settings.API_KEY_DEFAULT_DAYS, settings.API_KEY_MAX_DAYS, settings.API_KEY_ALLOW_ADMIN_ROLE = 90, 365, False
    r = client.post("/api/auth/api-keys", headers=admin, json={"name": "ci-runner", "role": "job_runner"})
    check("key: created", r.status_code == 201, r.text[:200])
    made = r.json()
    exp = datetime.fromisoformat(made["expires_at"].replace("Z", "+00:00")).replace(tzinfo=None)
    check("key: expires in 90 days by default", abs((exp - datetime.utcnow()).days - 90) <= 1, made["expires_at"])
    listed = next(k for k in client.get("/api/auth/api-keys", headers=admin).json() if k["name"] == "ci-runner")
    check("key: records who made it", listed["created_by"] == "admin" and listed["is_active"] is True, str(listed))
    key = {"X-API-Key": made["raw_api_key"]}
    check("key: works in the header", client.get("/api/jobs", headers=key).status_code == 200)

    post = lambda body: client.post("/api/auth/api-keys", headers=admin, json=body)
    check("key: longer than the limit is refused", post({"name": "k-long", "role": "viewer", "expires_in_days": 400}).status_code == 400)
    check("key: 'never expires' is refused by default", post({"name": "k-never", "role": "viewer", "expires_in_days": 0}).status_code == 400)
    check("key: the admin role is refused by default", post({"name": "k-admin", "role": "admin"}).status_code == 400)
    check("key: an unknown role is refused", post({"name": "k-bogus", "role": "superuser"}).status_code == 422)
    settings.API_KEY_ALLOW_ADMIN_ROLE, settings.API_KEY_MAX_DAYS = True, 0
    r = post({"name": "k-admin", "role": "admin", "expires_in_days": 0})
    check("key: admin role and no expiry are possible when the settings allow", r.status_code == 201 and r.json()["expires_at"] is None, r.text[:200])
    settings.API_KEY_ALLOW_ADMIN_ROLE, settings.API_KEY_MAX_DAYS = False, 365

    r = client.post(f"/api/auth/api-keys/{made['id']}/rotate", headers=admin, json={})
    check("key: rotate issues a new secret", r.status_code == 200 and r.json()["raw_api_key"] != made["raw_api_key"], r.text[:200])
    new_key = {"X-API-Key": r.json()["raw_api_key"]}
    check("key: the old secret stops working after rotate", client.get("/api/jobs", headers=key).status_code == 401)
    check("key: the new secret works", client.get("/api/jobs", headers=new_key).status_code == 200)

    with get_db_context() as db:
        rec = db.query(ApiKey).filter(ApiKey.name == "ci-runner").first()
        rec.expires_at = datetime.utcnow() - timedelta(days=1)   # as SQLite returns it: no time zone
        db.commit()
    r = client.get("/api/jobs", headers=new_key)
    check("key: an expired key is refused cleanly", r.status_code == 401 and "expired" in r.text, f"{r.status_code} {r.text[:120]}")
    with get_db_context() as db:
        db.query(ApiKey).filter(ApiKey.name == "ci-runner").first().expires_at = datetime.utcnow() + timedelta(days=5)
        db.commit()
    check("key: works again once inside its lifetime", client.get("/api/jobs", headers=new_key).status_code == 200)

    check("key: revoke", client.delete(f"/api/auth/api-keys/{made['id']}", headers=admin).status_code == 204)
    check("key: a revoked key stops working", client.get("/api/jobs", headers=new_key).status_code == 401)
    listed = next(k for k in client.get("/api/auth/api-keys", headers=admin).json() if k["name"] == "ci-runner")
    check("key: the revoked key is kept, with who revoked it", listed["is_active"] is False and listed["revoked_by"] == "admin" and listed["revoked_at"], str(listed))
    check("key: a revoked key cannot be rotated back to life", client.post(f"/api/auth/api-keys/{made['id']}/rotate", headers=admin, json={}).status_code == 400)
    check("key: its name cannot be reused", post({"name": "ci-runner", "role": "viewer"}).status_code == 400)
    with get_db_context() as db:
        actions = {a.action for a in db.query(AuditLog).filter(AuditLog.target_name == "ci-runner").all()}
    check("key: create, rotate and revoke are audited", {"API_KEY_CREATED", "API_KEY_ROTATED", "API_KEY_REVOKED"} <= actions, str(actions))


def fake_ws(query):
    return SimpleNamespace(headers={}, query_params=query)


def test_sessions(client, admin):
    uid = make_user(client, admin, "sess-user", "viewer")
    tok = login(client, "sess-user", PW).json()["access_token"]
    payload = json.loads(base64.urlsafe_b64decode(tok.split(".")[0] + "=="))
    check("session: lasts SESSION_LIFETIME_HOURS (12 by default)", payload["exp"] - payload["iat"] == settings.SESSION_LIFETIME_HOURS * 3600 and settings.SESSION_LIFETIME_HOURS == int(os.getenv("SESSION_LIFETIME_HOURS", "12")))
    check("session: token works", client.get("/api/auth/me", headers=bearer(tok)).status_code == 200)

    forged = security.create_access_token(uid, "someone-else", "viewer")
    check("session: a token whose username does not match the account is refused", client.get("/api/auth/me", headers=bearer(forged)).status_code == 401)
    # Correctly signed, but there is no session behind it: what someone holding the signing key could make.
    no_session = security._sign_payload({"sub": uid, "username": "sess-user", "role": "viewer", "ver": 0, "exp": int(time.time()) + 600})
    check("session: a well-signed token with no session record behind it is refused", client.get("/api/auth/me", headers=bearer(no_session)).status_code == 401)
    made_up = security._sign_payload({"sub": uid, "username": "sess-user", "role": "viewer", "ver": 0, "sid": "invented", "exp": int(time.time()) + 600})
    check("session: ... also when it names a session that does not exist", client.get("/api/auth/me", headers=bearer(made_up)).status_code == 401)

    tok2 = login(client, "sess-user", PW).json()["access_token"]
    tok3 = login(client, "sess-user", PW).json()["access_token"]
    check("session: sign-out", client.post("/api/auth/logout", headers=bearer(tok)).status_code == 204)
    check("session: the token is dead after sign-out", client.get("/api/auth/me", headers=bearer(tok)).status_code == 401)
    check("session: sign-out ends that session only; the account's other devices stay signed in",
          client.get("/api/auth/me", headers=bearer(tok2)).status_code == 200 and client.get("/api/auth/me", headers=bearer(tok3)).status_code == 200)
    check("session: 'sign out everywhere'", client.post("/api/auth/logout?everywhere=true", headers=bearer(tok2)).status_code == 204)
    check("session: ... ends every session of the account", client.get("/api/auth/me", headers=bearer(tok2)).status_code == 401
          and client.get("/api/auth/me", headers=bearer(tok3)).status_code == 401)

    def fresh():
        return login(client, "sess-user", PW).json()["access_token"]

    t = fresh()
    client.put(f"/api/auth/users/{uid}", headers=admin, json={"role": "operator"})
    check("session: a role change ends existing sessions", client.get("/api/auth/me", headers=bearer(t)).status_code == 401)
    t = fresh()
    client.put(f"/api/auth/users/{uid}", headers=admin, json={"full_name": "Sess User"})
    check("session: an edit that changes no access keeps the session", client.get("/api/auth/me", headers=bearer(t)).status_code == 200)
    client.put(f"/api/auth/users/{uid}", headers=admin, json={"password": "Another-Long-Pw-22", "must_change_password": False})
    check("session: a password reset ends existing sessions", client.get("/api/auth/me", headers=bearer(t)).status_code == 401)
    t = login(client, "sess-user", "Another-Long-Pw-22").json()["access_token"]
    client.put(f"/api/auth/users/{uid}", headers=admin, json={"is_active": False})
    client.put(f"/api/auth/users/{uid}", headers=admin, json={"is_active": True})
    check("session: disabling an account ends its sessions even after it is re-enabled", client.get("/api/auth/me", headers=bearer(t)).status_code == 401)

    # live-output tickets
    t = login(client, "sess-user", "Another-Long-Pw-22").json()["access_token"]
    ticket = client.post("/api/auth/ws-ticket", headers=bearer(t)).json()["ticket"]
    check("ticket: is not a session token", client.get("/api/auth/me", headers=bearer(ticket)).status_code == 401)
    with get_db_context() as db:
        who = security.authenticate_websocket(fake_ws({"ticket": ticket}), db)
        check("ticket: opens a stream as the right account", who.username == "sess-user" and who.role == "operator")
        check("ticket: works once only", raises(lambda: security.authenticate_websocket(fake_ws({"ticket": ticket}), db), HTTPException))
        check("ticket: a session token in the address is refused", raises(lambda: security.authenticate_websocket(fake_ws({"token": t}), db), HTTPException))
        check("ticket: an API key in the address is refused", raises(lambda: security.authenticate_websocket(fake_ws({"api_key": "nxk_whatever"}), db), HTTPException))
        old = security.create_ws_ticket(uid, "sess-user", 0)
        check("ticket: one from an ended session is refused", raises(lambda: security.authenticate_websocket(fake_ws({"ticket": old}), db), HTTPException))
    js = (PROJECT / "app" / "static" / "app.js").read_text(encoding="utf-8")
    check("page: no session token in the live-output address", "?token=" not in js and "/api/auth/ws-ticket" in js)
    check("page: sign-out tells the server and a refused token is forgotten", "/api/auth/logout" in js and "clearAuthToken()" in js)


def test_passwords(client, admin):
    r = client.post("/api/auth/users", headers=admin, json={"username": "shorty", "password": "Short-pw-1", "role": "viewer"})
    check("password: too short is refused on create", r.status_code == 400 and str(settings.PASSWORD_MIN_LENGTH) in r.text, r.text[:160])
    r = client.post("/api/auth/users", headers=admin, json={"username": "same-as-name-user", "password": "same-as-name-user", "role": "viewer"})
    check("password: the username as password is refused", r.status_code == 400)
    uid = make_user(client, admin, "newbie", "operator", must_change=None)
    r = login(client, "newbie", PW)
    tok = r.json()["access_token"]
    check("password: an administrator-set password must be changed at first sign-in", r.json()["must_change_password"] is True)
    r = client.get("/api/jobs", headers=bearer(tok))
    check("password: nothing else works until it is changed", r.status_code == 403 and "Password change required" in r.text, f"{r.status_code}")
    check("password: the account can still see who it is", client.get("/api/auth/me", headers=bearer(tok)).json().get("must_change_password") is True)

    change = lambda cur, new, t=None: client.post("/api/auth/change-password", headers=bearer(t or tok), json={"current_password": cur, "new_password": new})
    check("password: change needs the current password", change("wrong-password", "Brand-New-Pw-333").status_code == 403)
    check("password: change enforces the same length rule", change(PW, "short").status_code == 400)
    check("password: the new one must differ", change(PW, PW).status_code == 400)
    r = change(PW, "Brand-New-Pw-333")
    check("password: changed", r.status_code == 200 and r.json().get("access_token"), r.text[:160])
    new_tok = r.json()["access_token"]
    check("password: the old session ends", client.get("/api/auth/me", headers=bearer(tok)).status_code == 401)
    check("password: the returned session works everywhere", client.get("/api/jobs", headers=bearer(new_tok)).status_code == 200)
    r = login(client, "newbie", "Brand-New-Pw-333")
    check("password: the new password signs in, with no further change due", r.status_code == 200 and r.json()["must_change_password"] is False)
    check("password: the old password no longer signs in", login(client, "newbie", PW).status_code == 401)

    check("password: an administrator reset obeys the rule too", client.put(f"/api/auth/users/{uid}", headers=admin, json={"password": "tiny"}).status_code == 400)
    r = client.put(f"/api/auth/users/{uid}", headers=admin, json={"password": "Reset-By-Admin-44"})
    check("password: after an administrator reset a change is due again", r.status_code == 200 and r.json()["must_change_password"] is True, r.text[:200])
    check("password: an unknown role on edit is refused", client.put(f"/api/auth/users/{uid}", headers=admin, json={"role": "root"}).status_code == 422)
    key = client.post("/api/auth/api-keys", headers=admin, json={"name": "pw-key", "role": "viewer"}).json()["raw_api_key"]
    check("password: an API key has no password to change", client.post("/api/auth/change-password", headers={"X-API-Key": key}, json={"current_password": "a", "new_password": "b" * 14}).status_code == 400)
    # a stolen session cannot guess the current password without limit
    guess_tok = login(client, "newbie", "Reset-By-Admin-44").json()["access_token"]
    codes = [change("not-it-%d" % n, "Another-New-Pw-555", guess_tok).status_code for n in range(settings.LOGIN_MAX_FAILURES + 1)]
    check("password: repeated wrong current passwords are throttled", codes[:-1] == [403] * settings.LOGIN_MAX_FAILURES and codes[-1] == 429, str(codes))
    check("password: and the lockout does not stop the account signing in", login(client, "newbie", "Reset-By-Admin-44").status_code == 200)

    # the last administrator
    with get_db_context() as db:
        admin_id = db.query(User).filter(User.username == "admin").first().id
    put = lambda body, h=admin: client.put(f"/api/auth/users/{admin_id}", headers=h, json=body)
    check("last admin: cannot be disabled", put({"is_active": False}).status_code == 400)
    check("last admin: cannot be demoted", put({"role": "operator"}).status_code == 400)
    check("last admin: cannot be limited to some folders", put({"allowed_customer_ids": [1]}).status_code == 400)
    check("last admin: cannot be deleted", client.delete(f"/api/auth/users/{admin_id}", headers=admin).status_code == 400)
    check("last admin: still works after the refused changes", client.get("/api/auth/users", headers=admin).status_code == 200)
    make_user(client, admin, "admin2", "admin")
    admin2 = bearer(login(client, "admin2", PW).json()["access_token"])
    check("built-in admin: can be disabled once another full admin exists", put({"is_active": False}, admin2).status_code == 200)
    check("built-in admin: its session ended", client.get("/api/auth/users", headers=admin).status_code == 401)
    with get_db_context() as db:
        a2 = db.query(User).filter(User.username == "admin2").first().id
    check("last admin: the remaining admin cannot delete itself", client.delete(f"/api/auth/users/{a2}", headers=admin2).status_code == 400)
    check("built-in admin: can be re-enabled", put({"is_active": True}, admin2).status_code == 200)


def test_login_limits(client):
    login_throttle.clear_all()
    check("sign-in: an over-long username is refused", login(client, "u" * 300, "x").status_code == 422)
    for _ in range(settings.LOGIN_MAX_FAILURES):
        login(client, "flood-target", "wrong")
    codes = [login(client, "flood-target", "wrong").status_code for _ in range(6)]
    with get_db_context() as db:
        rows = db.query(AuditLog).filter(AuditLog.action == "LOGIN_THROTTLED", AuditLog.target_name == "flood-target").count()
    check("sign-in: attempts during a lockout are refused", codes == [429] * 6, str(codes))
    check("sign-in: a lockout is written to the audit trail once, not per attempt", rows == 1, str(rows))
    login_throttle.clear_all()


def test_alert_delivery():
    src = (PROJECT / "app" / "notifications.py").read_text(encoding="utf-8")
    cfg_src = (PROJECT / "app" / "config.py").read_text(encoding="utf-8")
    check("alerts: no certificate check is hard-wired off", "verify=False" not in src)
    check("alerts: mail certificate checking defaults to on", 'os.getenv("SMTP_VERIFY_CERT", "true")' in cfg_src
          or 'env_bool("SMTP_VERIFY_CERT", True)' in cfg_src)
    settings.SMS_WEBHOOK_VERIFY_CERT, settings.SMS_WEBHOOK_CA_BUNDLE = True, ""
    check("alerts: the SMS webhook certificate is checked", notifications._sms_webhook_verify() is True)
    settings.SMS_WEBHOOK_VERIFY_CERT = False
    check("alerts: the check can be switched off explicitly", notifications._sms_webhook_verify() is False)

    msg = EmailMessage()
    msg["Subject"], msg["From"], msg["To"] = "t", "a@example.com", "b@example.com"
    cfg = {"host": "127.0.0.1", "port": 9, "timeout": 2, "username": "mailer", "password": "pw", "use_ssl": False, "use_tls": False, "verify_cert": True}
    settings.SMTP_ALLOW_PLAINTEXT_AUTH = False
    try:
        notifications._send_smtp_sync(msg, cfg)
        refused = False
    except smtplib.SMTPException as exc:
        refused = "not encrypted" in str(exc)
    except Exception:
        refused = False
    check("alerts: a mail login is not sent over an unencrypted connection", refused)
    settings.SMTP_ALLOW_PLAINTEXT_AUTH = True
    try:
        notifications._send_smtp_sync(msg, cfg)
        reached = False
    except smtplib.SMTPException as exc:
        reached = "not encrypted" not in str(exc)
    except OSError:
        reached = True   # got as far as trying to connect (nothing listens on that port)
    check("alerts: the unencrypted login can be allowed explicitly", reached)

    settings.SMTP_ENABLED, settings.SMTP_USE_TLS, settings.SMTP_VERIFY_CERT = True, True, False
    settings.SMS_ENABLED, settings.SMS_PROVIDER, settings.SMS_WEBHOOK_URL = True, "webhook", "https://sms.example/hook"
    warnings = notifications.tls_verification_warnings()
    check("alerts: switched-off checks are reported at startup", len(warnings) == 3, str(warnings))
    settings.SMTP_VERIFY_CERT, settings.SMS_WEBHOOK_VERIFY_CERT, settings.SMTP_ALLOW_PLAINTEXT_AUTH = True, True, False
    check("alerts: nothing is reported when checks are on", notifications.tls_verification_warnings() == [])
    settings.SMTP_ENABLED = settings.SMS_ENABLED = False


def main():
    init_db()
    with get_db_context() as db:
        a = Customer(code="AAA", name="Client A")
        b = Customer(code="BBB", name="Client B")
        db.add_all([a, b])
        db.flush()
        mk = lambda n, s: Credential(name=n, credential_type="generic_secret", encrypted_secret=vault_crypto.encrypt_secret(s))
        ca, cb = mk("cred-a", "secret-a"), mk("cred-b", "secret-b")
        db.add_all([ca, cb])
        db.flush()
        db.add_all([
            Job(name="ja", customer_id=a.id, script_type="powershell", script_content="1", run_as_credential_id=ca.id),
            Job(name="jb", customer_id=b.id, script_type="powershell", script_content="1", run_as_credential_id=cb.id),
        ])
        db.commit()
        ids = {"a": a.id, "b": b.id, "cred_a": ca.id, "cred_b": cb.id}

    client = TestClient(app)
    r = login(client, "admin", ADMIN_PW)
    assert r.status_code == 200, r.text
    token = r.json()["access_token"]
    if r.json()["must_change_password"]:
        # The seeded administrator has to choose its own password before anything else works.
        check("seeded admin: nothing works until its first password is replaced", client.get("/api/jobs", headers=bearer(token)).status_code == 403)
        r = client.post("/api/auth/change-password", headers=bearer(token), json={"current_password": ADMIN_PW, "new_password": ADMIN_PW + "-chosen"})
        assert r.status_code == 200, r.text
        token = r.json()["access_token"]
    admin = bearer(token)

    test_scope_parsing(client, admin)
    test_directory_mapping()
    test_scoped_identities_and_credentials(client, admin, ids)
    test_maintenance_window(client, admin, ids)
    test_api_keys(client, admin)
    test_sessions(client, admin)
    test_login_limits(client)
    test_alert_delivery()
    test_passwords(client, admin)   # last: it ends the built-in admin's session

    print()
    if FAILS:
        print(f"{len(FAILS)} CHECK(S) FAILED:")
        for name in FAILS:
            print("  - " + name)
        sys.exit(1)
    print("ALL ACCESS AND SIGN-IN CHECKS PASSED")


if __name__ == "__main__":
    main()
