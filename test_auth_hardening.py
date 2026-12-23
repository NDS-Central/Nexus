"""
Offline tests for the sign-in, vault and credential findings of the second code review. Each block proves that
a way round a control is closed. Temp SQLite DB and a throwaway master key in a temp folder; no server, no
network, and the real .master.key is never touched.

Covers:
  - vault: a stored value only decrypts in the record it was encrypted for; key ids; moving to a new master key;
    a missing or wrong key stops the start instead of being replaced; escrow export; key files are written
    atomically and wrapped; unreadable settings are not silently replaced
  - passwords: guessable and reused passwords, the published defaults, maximum age, one-time codes (TOTP)
  - sessions: no session record no access, idle timeout (background polling does not count), one-session sign-out
  - sign-in lockout: kept in the database, shared by every spelling of an account, per account across addresses,
    and not usable to flood the audit trail
  - Active Directory: only allowed domains, never the server's own accounts, identity and groups from the logon,
    one answer for every failure, a disabled account cannot return under another spelling, a failed group
    lookup refuses without disabling, conflicting mappings, the auto-provision role
  - OpenID Connect: the ID token is verified; identity is issuer + subject, not a name
  - API keys: an owner, stopped with the owner, old keys expire, admin keys refused on use; who-is-who in audit rows
  - credentials: who may attach which credential; shared credentials; changes audited with old and new values
  - removed users are kept; access review; refused requests are audited; strict mode cannot be switched off

Usage:  python test_auth_hardening.py        Exit code: 0 = all passed, 1 = failures.
"""
import base64
import ctypes
import json
import os
import re
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

_TMP_DIR = tempfile.mkdtemp(prefix="nexus_test_authhard_")
os.environ["DATABASE_URL"] = "sqlite:///" + (Path(_TMP_DIR) / "test_authhard.db").as_posix()
os.environ["SMTP_ENABLED"] = "false"
os.environ["SMS_ENABLED"] = "false"
os.environ["LICENSE_ENFORCEMENT"] = "false"
os.environ["APP_ENV"] = "development"
os.environ["AUTH_REQUIRED"] = "true"
os.environ["AD_AUTH_ENABLED"] = "true"
os.environ["JOB_CHANGE_APPROVAL_REQUIRED"] = "false"
# The vault key for this run lives in the temp folder, never in the project folder.
os.environ["ENCRYPTION_MASTER_KEY"] = ""
os.environ["ENCRYPTION_MASTER_KEY_PREVIOUS"] = ""
ADMIN_PW = "Throwaway-Test-Admin-Pw-1"
os.environ["DEFAULT_ADMIN_PASSWORD"] = ADMIN_PW

from app.config import settings  # noqa: E402

settings.MASTER_KEY_FILE = Path(_TMP_DIR) / ".master.key"
settings.ENCRYPTION_MASTER_KEY = ""
settings.ENCRYPTION_MASTER_KEY_PREVIOUS = ""

from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import padding, rsa  # noqa: E402
from fastapi import HTTPException  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app import directory_auth, secret_files, security, sign_in, vault, vault_admin  # noqa: E402
from app.api import auth as auth_api  # noqa: E402
from app.api import credentials as cred_api  # noqa: E402
from app.database import get_db_context, init_db  # noqa: E402
from app.directory_auth import DirectoryResult  # noqa: E402
from app.models import (  # noqa: E402
    ApiKey, AuditLog, Credential, Customer, DirectoryRoleMapping, Job, LoginThrottleState, SystemState, User, UserSession,
)
from app.security import Principal, login_throttle, vault_crypto  # noqa: E402
from app.main import app  # noqa: E402

FAILS = []
PW = "A-Long-Enough-Pw-1"
WHY = {"reason": "hardening test"}


def check(name, cond, detail=""):
    print(("PASS  " if cond else "FAIL  ") + name + (f"  [{detail}]" if detail and not cond else ""))
    if not cond:
        FAILS.append(name)


def bearer(token):
    return {"Authorization": "Bearer " + token}


def login(client, username, password, **extra):
    return client.post("/api/auth/login", json={"username": username, "password": password, **extra})


def make_user(client, admin, username, role, scope=None, password=PW):
    r = client.post("/api/auth/users", headers=admin, json={
        "username": username, "password": password, "role": role, "allowed_customer_ids": scope,
        "must_change_password": False,
    })
    assert r.status_code == 201, r.text
    return r.json()["id"]


def raises(fn, exc=ValueError):
    try:
        fn()
    except exc as err:
        return str(err) or True
    except Exception:
        return False
    return False


def audit(action, target=None):
    with get_db_context() as db:
        q = db.query(AuditLog.target_name, AuditLog.details, AuditLog.actor, AuditLog.actor_id, AuditLog.actor_key_id).filter(AuditLog.action == action)
        if target is not None:
            q = q.filter(AuditLog.target_name == target)
        return [tuple(r) for r in q.order_by(AuditLog.id.asc()).all()]


# ----------------------------------------------------------------------------------------------------------
def test_vault_binding_and_keys(client, admin):
    r = client.post("/api/credentials", headers=admin, json={"name": "bind-low", "credential_type": "generic_secret", "secret": "low-secret"})
    low = r.json()["id"]
    r = client.post("/api/credentials", headers=admin, json={"name": "bind-high", "credential_type": "domain_account", "secret": "HIGH-SECRET",
                                                             "extra": {"private_key": "KEY-MATERIAL"}})
    high = r.json()["id"]
    with get_db_context() as db:
        row = db.query(Credential).filter(Credential.id == high).first()
        token = row.encrypted_secret
        check("vault: a new value carries the key id and the record it belongs to",
              token.startswith(vault.ENVELOPE_V3_PREFIX) and vault_crypto.token_key_id(token) == vault_crypto.current_key_id
              and vault_crypto.token_context(token) == f"credential:{high}:secret", token[:40])
        check("vault: it decrypts where it was put", vault_crypto.decrypt_secret(token) == "HIGH-SECRET")
        check("vault: asked to decrypt it for another record, it refuses",
              bool(raises(lambda: vault_crypto.decrypt_secret(token, f"credential:{low}:secret"))))
        # What someone with database access, but not the key, would do: copy the privileged ciphertext into a
        # credential they can use.
        db.query(Credential).filter(Credential.id == low).update({"encrypted_secret": token})
        db.commit()
    with get_db_context() as db:
        moved = db.query(Credential).filter(Credential.id == low).first()
        check("vault: a ciphertext copied into another credential's row does not decrypt there",
              bool(raises(lambda: vault_crypto.decrypt_secret(moved.encrypted_secret))), "it decrypted")
        check("vault: ... and the row in the database is left as it was found (evidence)",
              db.execute(__import__("sqlalchemy").text("select encrypted_secret from credentials where id = :i"), {"i": low}).scalar() == token)
    r = client.post(f"/api/credentials/{low}/reveal", headers=admin, json=WHY)
    check("vault: revealing the tampered credential fails instead of showing the other secret", r.status_code == 409 and "HIGH-SECRET" not in r.text, r.text[:200])
    with get_db_context() as db:
        db.query(Credential).filter(Credential.id == low).update({"encrypted_secret": vault_crypto.encrypt_secret("low-secret")})
        db.commit()

    # Values written without a record (older code paths, earlier formats) are bound at the next start.
    with get_db_context() as db:
        counts = vault.rekey_vault_records(db)
        db.commit()
        row = db.query(Credential).filter(Credential.id == low).first()
        check("vault: a value not yet tied to a record is tied at start-up", counts["bound"] >= 1
              and vault_crypto.token_context(row.encrypted_secret) == f"credential:{low}:secret", str(counts))

    # C100: settings that cannot be read are not replaced by whatever the form sent.
    with get_db_context() as db:
        db.query(Credential).filter(Credential.id == high).update({"encrypted_extra": vault_crypto.encrypt_secret("not json at all", f"credential:{high}:extra")})
        db.commit()
    r = client.put(f"/api/credentials/{high}", headers=admin, json={"extra": {"from_addr": "a@example.com"}})
    check("vault: editing settings that cannot be read is refused, not silently replacing them", r.status_code == 409, f"{r.status_code} {r.text[:160]}")
    with get_db_context() as db:
        db.query(Credential).filter(Credential.id == high).update(
            {"encrypted_extra": vault_crypto.encrypt_json({"private_key": "KEY-MATERIAL"}, f"credential:{high}:extra")})
        db.commit()

    # Key check and rotation (key in the temp .master.key file).
    with get_db_context() as db:
        summary = vault.assert_vault_key_usable(db)
        first_kid = summary["key_id"]
        check("key: the database remembers which key it belongs to", db.query(SystemState).filter(SystemState.key == vault.KEY_CHECK_STATE_KEY).first().value.startswith(first_kid + ":"))
    check("key: `check` passes with the right key", vault_admin.main(["check"]) == 0)
    exported = vault_crypto.export_text()
    stored = settings.MASTER_KEY_FILE.read_text(encoding="utf-8")
    check("key: the escrow export is the key itself, not the wrapped file content", len(exported) == 44 and exported not in stored
          if secret_files.IS_WINDOWS else len(exported) == 44, f"{len(exported)}")
    check("key: `export-key` runs and is audited", vault_admin.main(["export-key"]) == 0 and len(audit("MASTER_KEY_EXPORTED")) == 1)

    key_file = settings.MASTER_KEY_FILE
    hidden = key_file.with_name("hidden.key")
    key_file.rename(hidden)
    vault_crypto.reset_cache()
    why = raises(lambda: vault_crypto.encrypt_secret("x"), vault.VaultKeyError)
    check("key: with stored secrets and no key, nothing new is generated; the start stops with the reason",
          bool(why) and "master key is missing" in str(why) and not key_file.exists(), str(why)[:160])
    check("key: `check` reports the missing key", vault_admin.main(["check"]) == 2)
    # A different key (a rebuilt server, a database moved without its key).
    settings.ENCRYPTION_MASTER_KEY = base64.urlsafe_b64encode(os.urandom(32)).decode()
    vault_crypto.reset_cache()
    with get_db_context() as db:
        why = raises(lambda: vault.assert_vault_key_usable(db), vault.VaultKeyError)
    check("key: a different key is refused at start-up rather than leaving every secret unreadable", bool(why) and "not the key" in str(why), str(why)[:160])
    # The escrowed value restores the vault on "another server".
    settings.ENCRYPTION_MASTER_KEY = exported
    vault_crypto.reset_cache()
    with get_db_context() as db:
        ok = vault.assert_vault_key_usable(db)["key_id"] == first_kid
        check("key: the escrowed key, set as ENCRYPTION_MASTER_KEY, opens the vault again", ok
              and vault_crypto.decrypt_secret(db.query(Credential).filter(Credential.id == high).first().encrypted_secret) == "HIGH-SECRET")
    settings.ENCRYPTION_MASTER_KEY = ""
    hidden.rename(key_file)
    vault_crypto.reset_cache()

    check("rotate: `rotate-key` succeeds", vault_admin.main(["rotate-key"]) == 0)
    new_kid = vault_crypto.current_key_id
    with get_db_context() as db:
        row = db.query(Credential).filter(Credential.id == high).first()
        check("rotate: every stored secret is under the new key and still reads",
              new_kid != first_kid and vault_crypto.token_key_id(row.encrypted_secret) == new_kid
              and vault_crypto.decrypt_secret(row.encrypted_secret) == "HIGH-SECRET"
              and vault_crypto.decrypt_json(row.encrypted_extra) == {"private_key": "KEY-MATERIAL"})
        check("rotate: the key check now names the new key",
              db.query(SystemState).filter(SystemState.key == vault.KEY_CHECK_STATE_KEY).first().value.startswith(new_kid + ":"))
    retired = list(key_file.parent.glob(key_file.name + ".retired.*"))
    check("rotate: the old key is kept beside the new one, and no half-finished file is left",
          len(retired) == 1 and retired[0].name.endswith(first_kid) and not key_file.with_name(key_file.name + ".next").exists(), str(retired))
    check("rotate: a value from before the rotation (a restored backup) is still readable", vault_crypto.decrypt_secret(token) == "HIGH-SECRET")
    check("rotate: it is audited", len(audit("MASTER_KEY_ROTATED")) >= 1)

    # An interrupted rotation: new key written, nothing re-encrypted yet. Both keys must work, and the next
    # start must finish the job.
    half_kid = vault_crypto.begin_file_rotation()
    vault_crypto.reset_cache()
    with get_db_context() as db:
        row = db.query(Credential).filter(Credential.id == high).first()
        check("rotate: after an interruption the old values still read", vault_crypto.decrypt_secret(row.encrypted_secret) == "HIGH-SECRET")
        vault.assert_vault_key_usable(db)
    with get_db_context() as db:
        row = db.query(Credential).filter(Credential.id == high).first()
        check("rotate: the next start finishes an interrupted rotation",
              vault_crypto.current_key_id == half_kid and vault_crypto.token_key_id(row.encrypted_secret) == half_kid
              and not key_file.with_name(key_file.name + ".next").exists())

    # Key files
    target = Path(_TMP_DIR) / "written.key"
    secret_files.write_protected_text(target, "signing-key-value")
    leftovers = [p.name for p in Path(_TMP_DIR).glob("written.key.*")]
    check("files: a key file is written whole and reads back", secret_files.read_protected_text(target) == "signing-key-value" and not leftovers, str(leftovers))
    if secret_files.IS_WINDOWS:
        check("files: on Windows the stored form is wrapped, not the secret itself", "signing-key-value" not in target.read_text(encoding="utf-8"))
        import subprocess
        acl = subprocess.run(["icacls", str(target)], capture_output=True, text=True).stdout
        check("files: the file is not readable by ordinary users of the server", "BUILTIN\\Users" not in acl and "Authenticated Users" not in acl and "Everyone" not in acl, acl[:300])
        user_token = secret_files.dpapi_protect(b"k", user_scope=True)
        check("files: user-scope wrapping is available and marked as such", user_token.startswith("dpapiu:") and secret_files.dpapi_unprotect(user_token) == b"k")
    else:
        check("files: the file is owner-only", (target.stat().st_mode & 0o077) == 0)


def test_passwords_and_totp(client, admin):
    for bad, why in (("Password123456!", "common word"), ("Welcome2026!!!!", "common word"), ("aaaaaaaaaaaaaa", "repeats"),
                     ("12345678901234", "sequence"), ("pwuser-2026-01!", None)):
        if why is None:
            continue
        r = client.post("/api/auth/users", headers=admin, json={"username": "pwtest-" + why.replace(" ", ""), "password": bad, "role": "viewer"})
        check(f"password: '{bad}' is refused ({why})", r.status_code == 400, f"{r.status_code} {r.text[:120]}")
    r = client.post("/api/auth/users", headers=admin, json={"username": "pwuser", "password": "pwuser2026!!!!!", "role": "viewer"})
    check("password: the username with digits and symbols added is refused", r.status_code == 400, r.text[:120])

    uid = make_user(client, admin, "hist-user", "viewer", password="First-Pass-Word-1")
    tok = login(client, "hist-user", "First-Pass-Word-1").json()["access_token"]
    change = lambda cur, new, t: client.post("/api/auth/change-password", headers=bearer(t), json={"current_password": cur, "new_password": new})
    r = change("First-Pass-Word-1", "Second-Pass-Word-2", tok)
    tok = r.json()["access_token"]
    r2 = change("Second-Pass-Word-2", "First-Pass-Word-1", tok)
    check("password: an earlier password cannot be chosen again", r.status_code == 200 and r2.status_code == 400 and "used before" in r2.text, r2.text[:160])
    r = client.put(f"/api/auth/users/{uid}", headers=admin, json={"password": "First-Pass-Word-1"})
    check("password: nor can an administrator reset to one", r.status_code == 400, r.text[:160])

    # A password published with an earlier release still signs in once, and must then be replaced.
    with get_db_context() as db:
        db.add(User(username="olddefault", password_hash=security.hash_password("Operator123!"), role="operator", auth_provider="local"))
        db.commit()
    r = login(client, "olddefault", "Operator123!")
    check("password: a published default password must be changed at once", r.status_code == 200 and r.json()["must_change_password"] is True, r.text[:160])
    check("password: ... and nothing else works until it is", client.get("/api/jobs", headers=bearer(r.json()["access_token"])).status_code == 403)

    settings.PASSWORD_MAX_AGE_DAYS = 30
    with get_db_context() as db:
        db.query(User).filter(User.username == "hist-user").update({"password_changed_at": datetime.now(timezone.utc) - timedelta(days=45)})
        db.commit()
    r = login(client, "hist-user", "Second-Pass-Word-2")
    check("password: one older than PASSWORD_MAX_AGE_DAYS must be changed at sign-in", r.json().get("must_change_password") is True, r.text[:160])
    settings.PASSWORD_MAX_AGE_DAYS = 0
    r = change("Second-Pass-Word-2", "Third-Pass-Word-33", r.json()["access_token"])
    tok = r.json()["access_token"]

    # The time a failed sign-in takes must not say whether the account exists.
    calls = []
    real = sign_in.burn_password_check
    sign_in.burn_password_check = lambda pw: calls.append(1) or real(pw)
    try:
        login(client, "no-such-account-at-all", "whatever-it-is")
    finally:
        sign_in.burn_password_check = real
    check("sign-in: an unknown name does the same password work as a real one", calls == [1])
    login_throttle.clear_all()

    # One-time codes
    r = client.post("/api/auth/totp/setup", headers=bearer(tok))
    secret = r.json().get("secret", "")
    check("totp: setup returns a secret and an authenticator link", r.status_code == 200 and len(secret) >= 32 and r.json()["otpauth_uri"].startswith("otpauth://totp/"), r.text[:160])
    check("totp: RFC 6238 test vector", sign_in.totp_code(base64.b32encode(b"12345678901234567890").decode(), 59 // 30) == "287082")
    check("totp: nothing changes for sign-in until a code is confirmed", login(client, "hist-user", "Third-Pass-Word-33").status_code == 200)
    check("totp: a wrong code does not switch it on", client.post("/api/auth/totp/enable", headers=bearer(tok), json={"code": "000000"}).status_code == 400)
    step = int(time.time() // 30)
    r = client.post("/api/auth/totp/enable", headers=bearer(tok), json={"code": sign_in.totp_code(secret, step)})
    check("totp: the right code switches it on", r.status_code == 200 and r.json()["totp_enabled"] is True, r.text[:160])
    with get_db_context() as db:
        stored = db.query(User).filter(User.username == "hist-user").first().totp_secret
    check("totp: the secret is stored encrypted", secret not in (stored or "") and (stored or "").startswith("v3:"))
    r = login(client, "hist-user", "Third-Pass-Word-33")
    check("totp: the password alone no longer signs in", r.status_code == 401 and r.headers.get("x-nexus-totp") == "required", f"{r.status_code} {r.text[:120]}")
    r = login(client, "hist-user", "Third-Pass-Word-33", totp_code=sign_in.totp_code(secret, step))
    check("totp: the code that was just used cannot be used again", r.status_code == 401, f"{r.status_code}")
    r = login(client, "hist-user", "Third-Pass-Word-33", totp_code=sign_in.totp_code(secret, step + 1))
    check("totp: password plus a fresh code signs in", r.status_code == 200, f"{r.status_code} {r.text[:120]}")
    check("totp: switching it on is audited", len(audit("TOTP_ENABLED", "hist-user")) == 1)
    check("totp: an administrator can reset it for someone who lost their phone",
          client.post(f"/api/auth/users/{uid}/totp-reset", headers=admin).status_code == 204
          and login(client, "hist-user", "Third-Pass-Word-33").status_code == 200)
    login_throttle.clear_all()


def test_sessions_idle(client, admin):
    make_user(client, admin, "idle-user", "viewer")
    tok = login(client, "idle-user", PW).json()["access_token"]
    sid = json.loads(base64.urlsafe_b64decode(tok.split(".")[0] + "=="))["sid"]
    me = client.get("/api/auth/me", headers=bearer(tok)).json()
    check("idle: the console is told the idle limit", me.get("idle_timeout_minutes") == settings.SESSION_IDLE_TIMEOUT_MINUTES == 30)

    def set_seen(minutes_ago):
        with get_db_context() as db:
            db.query(UserSession).filter(UserSession.id == sid).update({"last_seen_at": datetime.now(timezone.utc) - timedelta(minutes=minutes_ago)})

    def seen():
        with get_db_context() as db:
            value = db.query(UserSession.last_seen_at).filter(UserSession.id == sid).scalar()
            return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value

    set_seen(20)
    before = seen()
    r = client.get("/api/jobs", headers={**bearer(tok), "X-Nexus-Background": "1"})
    check("idle: the console's background refresh works but does not count as use", r.status_code == 200 and seen() == before)
    r = client.get("/api/jobs", headers=bearer(tok))
    check("idle: a real request counts as use", r.status_code == 200 and seen() > before)
    set_seen(31)
    r = client.get("/api/jobs", headers={**bearer(tok), "X-Nexus-Background": "1"})
    check("idle: polling cannot keep an unattended session alive past the limit", r.status_code == 401 and "inactivity" in r.text, f"{r.status_code} {r.text[:120]}")
    r = client.get("/api/auth/me", headers=bearer(tok))
    check("idle: the session stays ended afterwards", r.status_code == 401 and "inactivity" in r.text, r.text[:120])
    settings.SESSION_IDLE_TIMEOUT_MINUTES = 0
    tok = login(client, "idle-user", PW).json()["access_token"]
    sid = json.loads(base64.urlsafe_b64decode(tok.split(".")[0] + "=="))["sid"]
    set_seen(600)
    check("idle: 0 switches the idle limit off", client.get("/api/jobs", headers=bearer(tok)).status_code == 200)
    settings.SESSION_IDLE_TIMEOUT_MINUTES = 30
    with get_db_context() as db:
        who = security.Principal(id=db.query(User).filter(User.username == "idle-user").first().id, username="idle-user",
                                 role="viewer", auth_method="bearer", session_id=sid)
        check("stream: a live stream's account is still good while its session lives", security.recheck_principal(db, who) is True)
        sign_in.end_session(db, sid)
        db.commit()
        check("stream: ... and no longer once the session has ended", security.recheck_principal(db, who) is False)


def test_lockout(client):
    login_throttle.clear_all()
    for _ in range(settings.LOGIN_MAX_FAILURES):
        login(client, "lock-target", "wrong")
    check("lockout: the account is locked from that address", login(client, "lock-target", "wrong").status_code == 429)
    other = sign_in.LoginThrottle()   # as another process, or this one after a restart, would see it
    check("lockout: it is in the database, so it survives a restart and is shared between processes",
          other.retry_after("testclient", "lock-target") > 0)
    check("lockout: every spelling of the account shares the one allowance",
          other.retry_after("testclient", "CORP\\Lock-Target") > 0 and other.retry_after("testclient", "lock-target@corp.local") > 0)
    login_throttle.clear_all()

    # Guessing one account from many addresses.
    settings.LOGIN_ACCOUNT_MAX_FAILURES = 8
    for n in range(8):
        login_throttle.record_failure(f"10.9.0.{n}", "spray-victim")
    check("lockout: an account guessed from many addresses is locked for all of them",
          login_throttle.retry_after("10.9.9.9", "spray-victim") > 0 and login_throttle.retry_after("10.9.9.9", "someone-else") == 0)
    settings.LOGIN_ACCOUNT_MAX_FAILURES = 20
    login_throttle.clear_all()

    # Once an address is locked, a new made-up name each time must not write a new audit row each time.
    with get_db_context() as db:
        before = db.query(AuditLog).filter(AuditLog.action == "LOGIN_THROTTLED").count()
    for n in range(settings.LOGIN_MAX_FAILURES * 4):
        login(client, f"made-up-{n}", "x")
    codes = [login(client, f"another-made-up-{n}", "x").status_code for n in range(15)]
    with get_db_context() as db:
        rows = db.query(AuditLog).filter(AuditLog.action == "LOGIN_THROTTLED").count() - before
        counters = db.query(LoginThrottleState).count()
    check("lockout: an address that tried too many names is locked for any name", codes == [429] * 15, str(codes))
    check("lockout: rotating made-up names during the lockout writes one audit row, not one per name", rows == 1, str(rows))
    check("lockout: refused attempts do not grow the stored state either", counters <= settings.LOGIN_MAX_FAILURES * 4 * 2 + 1, str(counters))
    login_throttle.clear_all()


# ----------------------------------------------------------------------------------------------------------
DIRECTORY = {}          # typed name (lower) -> DirectoryResult to return


def fake_ad(username, password, explicit_domain=None):
    return DIRECTORY.get(username.lower(), DirectoryResult(False, username, username, [], "Windows rejected the sign-in (winerr=1326)."))


def ad_login(client, name):
    return login(client, name, "x", auth_provider="active_directory")


def user_row(name):
    with get_db_context() as db:
        u = db.query(User).filter(User.username == name).first()
        return (u.role, u.is_active, u.directory_provisioned) if u else None


def test_active_directory(client, admin):
    # --- which accounts are even tried -------------------------------------------------------------------
    settings.AD_ALLOWED_DOMAINS, settings.AD_DEFAULT_DOMAIN, settings.AD_LDAP_URL = "CORP, corp.example", "", ""
    reached = []
    real_logon = directory_auth._windows_logon
    directory_auth._windows_logon = lambda d, n, p: reached.append((d, n)) or DirectoryResult(False, f"{d}\\{n}", n, [], "x")
    try:
        machine = (os.environ.get("COMPUTERNAME") or "localhost")
        for name in (".\\Administrator", f"{machine}\\Administrator", "Administrator", "EVIL\\jdoe", "jdoe@evil.example", "localhost\\x"):
            res = directory_auth.authenticate_active_directory(name, "pw")
            check(f"AD: '{name}' is refused without the password ever being tested", res[0] is False and not reached, f"{res} {reached}")
        directory_auth.authenticate_active_directory("CORP\\jdoe", "pw")
        directory_auth.authenticate_active_directory("jdoe@corp.example", "pw")
        check("AD: accounts of an allowed domain are tried", reached == [("CORP", "jdoe"), ("corp.example", "jdoe")] if secret_files.IS_WINDOWS else True, str(reached))
    finally:
        directory_auth._windows_logon = real_logon
    check("AD: the server's own names are never an allowed domain", not (directory_auth.allowed_ad_domains() & directory_auth.machine_names()))
    check("AD: the lockout key is the same for every spelling", len({security.account_key(n) for n in ("jdoe", "CORP\\JDoe", "jdoe@corp.example")}) == 1)

    if secret_files.IS_WINDOWS:
        from ctypes import wintypes
        handle = wintypes.HANDLE()
        secret_files._advapi32.OpenProcessToken(secret_files._kernel32.GetCurrentProcess(), 8, ctypes.byref(handle))
        sid, domain, name, groups = directory_auth.identity_from_token(handle)
        secret_files._kernel32.CloseHandle(handle)
        local = directory_auth.machine_names()
        check("AD: identity (SID, domain, name) is read from a Windows logon token", sid.startswith("S-1-5-") and bool(name), f"{sid} {domain} {name}")
        check("AD: groups from a token never include the server's own or built-in groups",
              all("\\" in g and g.split("\\")[0].lower() not in local for g in groups), str(groups[:5]))

    # --- sign-in through the API, with the directory faked ------------------------------------------------
    auth_api.authenticate_active_directory = fake_ad
    settings.AD_AUTH_ENABLED = True
    with get_db_context() as db:
        db.query(DirectoryRoleMapping).delete()
        db.add(DirectoryRoleMapping(provider="active_directory", match_type="group", match_value="NexusOps", role="operator"))
        db.commit()
    sid_j = "S-1-5-21-111-222-333-1105"
    DIRECTORY["corp\\jdoe"] = DirectoryResult(True, "CORP\\jdoe", "J Doe", ["CORP\\NexusOps"], "ok", directory_id=sid_j)
    r = ad_login(client, "CORP\\jdoe")
    check("AD: a mapped account signs in and is tied to its SID", r.status_code == 200 and r.json()["role"] == "operator", r.text[:160])
    with get_db_context() as db:
        check("AD: the SID is stored with the account", db.query(User).filter(User.username == "CORP\\jdoe").first().directory_id == sid_j)
    token = r.json()["access_token"]

    wrong_pw = ad_login(client, "CORP\\nobody")
    DIRECTORY["corp\\stranger"] = DirectoryResult(True, "CORP\\stranger", "S", [], "ok", directory_id="S-1-5-21-111-222-333-9999")
    unmapped = ad_login(client, "CORP\\stranger")
    check("AD: a right password for an account with no access looks exactly like a wrong password",
          wrong_pw.status_code == unmapped.status_code == 401 and wrong_pw.json() == unmapped.json(), f"{wrong_pw.status_code} {unmapped.status_code}")
    check("AD: the Windows error code is not shown to the caller", "winerr" not in wrong_pw.text and "1326" not in wrong_pw.text)
    check("AD: ... but the reason is in the audit trail", len(audit("AD_LOGIN_DENIED_UNMAPPED", "CORP\\stranger")) == 1
          and any("winerr" in (d or "") for _, d, *_ in audit("AD_LOGIN_FAILED")))
    check("AD: the unmapped account was not created", user_row("CORP\\stranger") is None)
    login_throttle.clear_all()

    # C86: an administrator disables the account; the person tries other spellings of the domain.
    with get_db_context() as db:
        uid = db.query(User).filter(User.username == "CORP\\jdoe").first().id
    client.put(f"/api/auth/users/{uid}", headers=admin, json={"is_active": False})
    check("AD: disabling the account ends its session", client.get("/api/auth/me", headers=bearer(token)).status_code == 401)
    # LDAP-style results: the name comes back in whatever spelling was typed, with the same SID, or with none.
    DIRECTORY["jdoe@corp.example"] = DirectoryResult(True, "CORP.EXAMPLE\\jdoe", "J Doe", ["CORP.EXAMPLE\\NexusOps"], "ok", directory_id=sid_j)
    DIRECTORY["corp.example\\jdoe"] = DirectoryResult(True, "CORP.EXAMPLE\\jdoe", "J Doe", ["CORP.EXAMPLE\\NexusOps"], "ok")
    with get_db_context() as db:
        before = db.query(User).count()
    codes = [ad_login(client, n).status_code for n in ("jdoe@corp.example", "corp.example\\jdoe", "CORP\\jdoe")]
    with get_db_context() as db:
        after = db.query(User).count()
    check("AD: a disabled account cannot come back under another spelling of its domain", codes == [401, 401, 401] and after == before
          and user_row("CORP.EXAMPLE\\jdoe") is None, f"{codes} users {before}->{after}")
    client.put(f"/api/auth/users/{uid}", headers=admin, json={"is_active": True})
    login_throttle.clear_all()

    # C132: the password was right but the groups could not be read.
    DIRECTORY["corp\\jdoe"] = DirectoryResult(False, "CORP\\jdoe", "J Doe", [], "directory did not answer", lookup_failed=True)
    r = ad_login(client, "CORP\\jdoe")
    check("AD: a failed group lookup refuses the sign-in", r.status_code == 503, f"{r.status_code}")
    check("AD: ... without disabling the account or counting it as a wrong password",
          user_row("CORP\\jdoe")[1] is True and login_throttle.retry_after("testclient", "CORP\\jdoe") == 0
          and len(audit("AD_LOGIN_LOOKUP_FAILED")) == 1)
    with get_db_context() as db:
        check("AD: (no failure was counted)", db.query(LoginThrottleState).count() == 0)

    # Removed from the group: revoked, and the result is still the one generic answer.
    with get_db_context() as db:
        db.query(User).filter(User.id == uid).update({"directory_provisioned": True})
        db.commit()
    DIRECTORY["corp\\jdoe"] = DirectoryResult(True, "CORP\\jdoe", "J Doe", [], "ok", directory_id=sid_j)
    r = ad_login(client, "CORP\\jdoe")
    check("AD: an account removed from its mapped group is disabled", r.status_code == 401 and r.json() == wrong_pw.json() and user_row("CORP\\jdoe")[1] is False)

    # The last full administrator is never disabled by a directory change.
    with get_db_context() as db:
        for u in db.query(User).filter(User.role == "admin").all():
            u.is_active = False
        db.add(User(username="CORP\\boss", password_hash="external_ad$x", role="admin", auth_provider="active_directory",
                    directory_provisioned=True, is_active=True))
        db.commit()
    DIRECTORY["corp\\boss"] = DirectoryResult(True, "CORP\\boss", "Boss", [], "ok", directory_id="S-1-5-21-111-222-333-500")
    r = ad_login(client, "CORP\\boss")
    check("AD: the last full administrator is refused but not disabled when its mapping disappears",
          r.status_code == 401 and user_row("CORP\\boss") == ("admin", True, True), f"{r.status_code} {user_row('CORP' + chr(92) + 'boss')}")
    with get_db_context() as db:
        db.query(User).filter(User.username == "admin").update({"is_active": True})
        db.query(User).filter(User.username == "CORP\\boss").delete()
        db.commit()
    login_throttle.clear_all()

    # C92 and the mapping rules
    def resolve(rows, groups, name="CORP\\jdoe", provider="active_directory", **kw):
        with get_db_context() as db:
            db.query(DirectoryRoleMapping).delete()
            for kind, value, role, scope in rows:
                db.add(DirectoryRoleMapping(provider=provider, match_type=kind, match_value=value, role=role, allowed_customer_ids=scope, is_active=True))
            db.commit()
            return security.resolve_directory_role_and_scope(db, provider, name, groups, **kw)

    got = raises(lambda: resolve([("group", "G-Audit", "auditor", None), ("group", "G-Rot", "credential_rotator", None)], ["G-Audit", "G-Rot"]),
                 security.DirectoryMappingConflict)
    check("mapping: roles of which neither includes the other are a conflict, not a silent pick", bool(got) and "auditor" in str(got), str(got))
    got = resolve([("group", "G-Op", "operator", "[1]"), ("group", "G-Run", "job_runner", None), ("group", "G-View", "viewer", None)], ["G-Op", "G-Run", "G-View"])
    check("mapping: a role that includes the others wins, with its own folders", got == ("operator", [1]), str(got))
    got = raises(lambda: resolve([("group", "G-Appr", "job_approver", None), ("group", "G-Auth", "job_author", None)], ["G-Appr", "G-Auth"]),
                 security.DirectoryMappingConflict)
    check("mapping: approver + author is a conflict (no single role may both write and approve)", bool(got))
    settings.AD_ALLOWED_DOMAINS = "CORP"
    check("mapping: a bare account name matches while one domain may sign in",
          resolve([("user", "jdoe", "viewer", None)], []) == ("viewer", None))
    settings.AD_ALLOWED_DOMAINS = "CORP, PARTNER"
    check("mapping: ... and not once several domains may (jdoe of which one?)", resolve([("user", "jdoe", "viewer", None)], []) is None)
    check("mapping: the full name still matches", resolve([("user", "corp\\JDOE", "viewer", None)], []) == ("viewer", None))
    check("mapping: so does the account's SID", resolve([("user", sid_j, "viewer", None)], [], directory_id=sid_j) == ("viewer", None))
    check("mapping: an OIDC user mapping does not match on the part before '@'",
          resolve([("user", "jdoe", "admin", None)], [], name="jdoe@elsewhere.example", provider="oidc", upn_or_email="jdoe@elsewhere.example") is None)

    settings.AD_AUTO_PROVISION_DEFAULT_ROLE, settings.AD_AUTO_PROVISION_FOLDER_IDS = "operator", ""
    check("auto-provision: a role other than viewer is ignored", resolve([], []) is None)
    settings.AD_AUTO_PROVISION_DEFAULT_ROLE = "viewer"
    check("auto-provision: viewer with no folders named is ignored too", resolve([], []) is None)
    settings.AD_AUTO_PROVISION_FOLDER_IDS = "3, 4"
    check("auto-provision: viewer on named folders is the most it gives", resolve([], []) == ("viewer", [3, 4]))
    settings.AD_AUTO_PROVISION_DEFAULT_ROLE, settings.AD_AUTO_PROVISION_FOLDER_IDS = "", ""

    # Where directory sign-in is off, a name with a backslash never reaches Windows.
    settings.AD_AUTH_ENABLED = False
    asked = []
    auth_api.authenticate_active_directory = lambda *a, **k: asked.append(a) or fake_ad(*a, **k)
    r = login(client, "CORP\\jdoe", "x")
    check("AD off: 'DOMAIN\\name' is just an unknown local name; the directory is not asked", r.status_code == 401 and not asked, f"{r.status_code} {asked}")
    auth_api.authenticate_active_directory = fake_ad
    settings.AD_AUTH_ENABLED = True
    settings.AD_ALLOWED_DOMAINS = ""
    login_throttle.clear_all()

    # Deleting a mapping signs out the accounts that depended on mappings.
    with get_db_context() as db:
        db.query(DirectoryRoleMapping).delete()
        db.add(DirectoryRoleMapping(provider="active_directory", match_type="group", match_value="NexusOps", role="operator"))
        db.query(User).filter(User.id == uid).update({"is_active": True})
        db.commit()
        mapping_id = db.query(DirectoryRoleMapping).first().id
    DIRECTORY["corp\\jdoe"] = DirectoryResult(True, "CORP\\jdoe", "J Doe", ["CORP\\NexusOps"], "ok", directory_id=sid_j)
    token = ad_login(client, "CORP\\jdoe").json()["access_token"]
    check("mapping: (signed in through the mapping)", client.get("/api/auth/me", headers=bearer(token)).status_code == 200)
    client.delete(f"/api/auth/sso/mappings/{mapping_id}", headers=admin)
    check("mapping: deleting it ends the sessions that came through mappings, at once", client.get("/api/auth/me", headers=bearer(token)).status_code == 401)
    rows = audit("SSO_MAPPING_DELETED")
    check("mapping: the deletion is audited with what the mapping was", rows and '"role"' in (rows[-1][1] or "") and "operator" in (rows[-1][1] or ""), str(rows[-1:]))

    # Local sign-in limited to break-glass accounts.
    settings.LOCAL_SIGN_IN, settings.BREAK_GLASS_ACCOUNTS = "break_glass", "admin"
    make_user(client, admin, "local-only", "viewer")
    r = login(client, "local-only", PW)
    check("break-glass: other local accounts cannot sign in with a password", r.status_code == 403 and "emergency" in r.text, f"{r.status_code} {r.text[:120]}")
    check("break-glass: a wrong password gets the same answer (nothing about the password leaks)", login(client, "local-only", "wrong").status_code == 403)
    r = login(client, "admin", ADMIN_PW_NOW[0])
    check("break-glass: the emergency account still signs in, and its use is audited", r.status_code == 200 and len(audit("BREAK_GLASS_SIGN_IN", "admin")) == 1, r.text[:120])
    settings.LOCAL_SIGN_IN = "all"
    login_throttle.clear_all()


# ----------------------------------------------------------------------------------------------------------
def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def make_id_token(key, claims, kid="k1", alg="RS256"):
    header = _b64(json.dumps({"alg": alg, "kid": kid, "typ": "JWT"}).encode())
    payload = _b64(json.dumps(claims).encode())
    signature = key.sign(f"{header}.{payload}".encode(), padding.PKCS1v15(), hashes.SHA256())
    return f"{header}.{payload}.{_b64(signature)}"


def test_oidc(client, admin):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    numbers = key.public_key().public_numbers()
    jwks = {"keys": [{"kty": "RSA", "kid": "k1", "use": "sig", "alg": "RS256",
                      "n": _b64(numbers.n.to_bytes((numbers.n.bit_length() + 7) // 8, "big")), "e": _b64(numbers.e.to_bytes(3, "big"))}]}
    issuer, client_id = "https://idp.test.example/tenant", "nexus-client"
    now = int(time.time())
    base = {"iss": issuer, "aud": client_id, "sub": "subject-0001", "exp": now + 300, "iat": now, "nonce": "N1",
            "preferred_username": "jdoe@corp.example", "groups": ["group-object-id-1"]}
    verify = directory_auth.verify_id_token
    good = verify(make_id_token(key, base), jwks, issuer, client_id, "N1")
    check("oidc: a properly signed ID token is accepted and its claims returned", good["sub"] == "subject-0001")
    cases = {
        "signed by another key": make_id_token(other_key, base),
        "for a different application": make_id_token(key, dict(base, aud="some-other-app")),
        "from a different issuer": make_id_token(key, dict(base, iss="https://evil.example")),
        "expired": make_id_token(key, dict(base, exp=now - 3600)),
        "for another sign-in attempt (nonce)": make_id_token(key, dict(base, nonce="N2")),
        "with no subject": make_id_token(key, {k: v for k, v in base.items() if k != "sub"}),
    }
    for label, token in cases.items():
        check(f"oidc: an ID token {label} is rejected", bool(raises(lambda: verify(token, jwks, issuer, client_id, "N1"))))
    head, body, sig = make_id_token(key, base).split(".")
    tampered = f"{head}.{_b64(json.dumps(dict(base, preferred_username='admin')).encode())}.{sig}"
    check("oidc: an ID token whose contents were changed after signing is rejected", bool(raises(lambda: verify(tampered, jwks, issuer, client_id, "N1"))))
    unsigned = f"{_b64(json.dumps({'alg': 'none'}).encode())}.{body}."
    check("oidc: an unsigned ('alg none') token is rejected", bool(raises(lambda: verify(unsigned, jwks, issuer, client_id, "N1"))))
    verifier, challenge = directory_auth.new_pkce_pair()
    import hashlib
    check("oidc: the PKCE challenge is the S256 hash of the verifier", challenge == _b64(hashlib.sha256(verifier.encode()).digest()))

    # The whole flow, with the identity provider faked.
    settings.OIDC_ENABLED, settings.OIDC_ISSUER_URL, settings.OIDC_CLIENT_ID, settings.OIDC_CLIENT_SECRET = True, issuer, client_id, "shh"
    settings.OIDC_REDIRECT_URI = ""
    idp = {"claims": dict(base), "userinfo": {"sub": "subject-0001", "name": "J Doe"}, "token_posts": []}

    class Reply:
        def __init__(self, data, status_code=200):
            self._data, self.status_code, self.text = data, status_code, json.dumps(data)

        def json(self):
            return self._data

    class FakeIdp:
        def __init__(self, **kw):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def get(self, url, **kw):
            if url.endswith("/.well-known/openid-configuration"):
                return Reply({"issuer": idp.get("discovery_issuer", issuer), "authorization_endpoint": issuer + "/authorize",
                              "token_endpoint": issuer + "/token", "jwks_uri": issuer + "/keys", "userinfo_endpoint": issuer + "/userinfo"})
            if url.endswith("/keys"):
                return Reply(jwks)
            return Reply(idp["userinfo"])

        async def post(self, url, data=None, **kw):
            idp["token_posts"].append(data)
            return Reply({"access_token": "at", "id_token": make_id_token(key, idp["claims"])})

    real = auth_api.httpx.AsyncClient
    auth_api.httpx.AsyncClient = FakeIdp
    try:
        with get_db_context() as db:
            db.query(DirectoryRoleMapping).delete()
            db.add(DirectoryRoleMapping(provider="oidc", match_type="group", match_value="group-object-id-1", role="operator"))
            db.commit()

        def sign_in_via_idp(**claim_changes):
            client.cookies.clear()
            r = client.get("/api/auth/oidc/login", follow_redirects=False)
            assert r.status_code in (302, 307), r.text
            query = dict(p.split("=", 1) for p in r.headers["location"].split("?", 1)[1].split("&"))
            idp["claims"] = dict(base, nonce=query["nonce"], **claim_changes)
            idp["last_query"] = query
            r = client.get(f"/api/auth/oidc/callback?code=abc&state={query['state']}", follow_redirects=False)
            if r.status_code == 303:  # the callback hands the token over in a cookie; the page redeems it
                assert r.headers["location"] == "/?oidc=1"
                r = client.post("/api/auth/oidc/redeem")
            return r

        r = sign_in_via_idp()
        token = r.json().get("access_token") if r.status_code == 200 else None
        check("oidc: the request sends a nonce and a PKCE challenge", idp["last_query"].get("code_challenge_method") == "S256" and idp["last_query"].get("nonce"))
        check("oidc: the code is exchanged together with the PKCE verifier", bool(idp["token_posts"][-1].get("code_verifier")))
        check("oidc: sign-in succeeds, with the role from a group in the ID token", r.status_code == 200 and token
              and client.get("/api/auth/me", headers=bearer(token)).json().get("role") == "operator", r.text[:200])
        with get_db_context() as db:
            u = db.query(User).filter(User.auth_provider == "oidc").first()
            oidc_uid = u.id
            check("oidc: the account is keyed on issuer + subject", u.directory_id == f"{issuer}|subject-0001" and u.username == "jdoe@corp.example", str(u.directory_id))

        r = sign_in_via_idp(preferred_username="jane.doe-renamed@corp.example")
        with get_db_context() as db:
            count = db.query(User).filter(User.auth_provider == "oidc").count()
        check("oidc: a renamed person is still the same account (no second account appears)", r.status_code == 200 and count == 1, f"{r.status_code} {count}")

        r = sign_in_via_idp(sub="subject-ATTACKER")
        check("oidc: someone else who obtains the same name does not get the existing account",
              r.status_code == 403 and len(audit("OIDC_LOGIN_FAILED")) >= 1, f"{r.status_code} {r.text[:160]}")

        with get_db_context() as db:
            db.add(User(username="pre@corp.example", password_hash="external_oidc$x", role="operator", auth_provider="oidc", is_active=True))
            db.commit()
        r = sign_in_via_idp(sub="subject-PRE", preferred_username="pre@corp.example")
        check("oidc: a name claim alone does not take over an account made before identities were recorded", r.status_code == 403, f"{r.status_code} {r.text[:120]}")
        r = sign_in_via_idp(sub="subject-PRE", preferred_username="pre@corp.example", email="pre@corp.example", email_verified=True)
        check("oidc: the provider vouching for the matching address binds it", r.status_code == 200, f"{r.status_code} {r.text[:120]}")

        client.cookies.clear()
        r = client.get("/api/auth/oidc/login", follow_redirects=False)
        query = dict(p.split("=", 1) for p in r.headers["location"].split("?", 1)[1].split("&"))
        idp["claims"] = dict(base, nonce="not-the-nonce-that-was-sent")
        r = client.get(f"/api/auth/oidc/callback?code=abc&state={query['state']}")
        check("oidc: a token from another sign-in attempt (replayed code) is refused", r.status_code == 401, f"{r.status_code}")

        idp["discovery_issuer"] = "https://somewhere-else.example"
        client.cookies.clear()
        r = client.get("/api/auth/oidc/login", follow_redirects=False)
        check("oidc: a discovery document that names another issuer stops the sign-in", r.status_code == 502, f"{r.status_code}")
        idp.pop("discovery_issuer")
        client.put(f"/api/auth/users/{oidc_uid}", headers=admin, json={"is_active": False})
        check("oidc: a disabled account stays out", sign_in_via_idp().status_code == 403)
    finally:
        auth_api.httpx.AsyncClient = real
        settings.OIDC_ENABLED = False
        client.cookies.clear()


# ----------------------------------------------------------------------------------------------------------
def test_api_keys_and_identity(client, admin):
    owner_id = make_user(client, admin, "key-owner", "admin")
    owner = bearer(login(client, "key-owner", PW).json()["access_token"])
    made = client.post("/api/auth/api-keys", headers=owner, json={"name": "owned-key", "role": "viewer"}).json()
    key = {"X-API-Key": made["raw_api_key"]}
    listed = next(k for k in client.get("/api/auth/api-keys", headers=admin).json() if k["name"] == "owned-key")
    check("key: it records the user who owns it", listed["owner_user_id"] == owner_id, str(listed))

    seen = {}
    from fastapi import Depends
    route = "/api/_test_whoami"
    if not any(getattr(r, "path", "") == route for r in app.routes):
        @app.get(route)
        def whoami(p: Principal = Depends(security.get_current_principal)):  # noqa: ANN001
            seen["p"] = p
            return {"ok": True}
    client.get(route, headers=key)
    p = seen["p"]
    check("principal: an API key's principal names its owner and is marked as a key",
          p.owner_user_id == owner_id and p.api_key_id == made["id"] and p.auth_method == "api_key", str(p))
    client.get(route, headers=owner)
    check("principal: a signed-in user is their own owner", seen["p"].owner_user_id == owner_id and seen["p"].api_key_id is None and seen["p"].session_id)

    client.post("/api/credentials", headers=key, json={"name": "nope", "credential_type": "generic_secret", "secret": "s"})   # refused: viewer
    rows = audit("ACCESS_DENIED")
    mine = [r for r in rows if r[2] == "apikey:owned-key"]
    check("audit: a refused request is recorded", len(mine) == 1 and "manage_credentials" in (mine[0][0] or ""), str(rows[-2:]))
    check("audit: an API key's row never carries a number in the users' id column", mine and mine[0][3] is None and mine[0][4] == made["id"], str(mine))
    client.post("/api/credentials", headers=key, json={"name": "nope", "credential_type": "generic_secret", "secret": "s"})
    check("audit: repeating the refused request does not add a row each time", len([r for r in audit("ACCESS_DENIED") if r[2] == "apikey:owned-key"]) == 1)
    with get_db_context() as db:
        row = db.query(AuditLog).filter(AuditLog.action == "API_KEY_CREATED", AuditLog.target_name == "owned-key").first()
        check("audit: a signed-in user's row carries their user id", row.actor_id == owner_id and row.actor_key_id is None)
        long_target = "G" * 250
        security.log_audit_event(db, None, "TEST_LONG_VALUES", "t" * 80, long_target, "d", "9" * 100)
        row = db.query(AuditLog).filter(AuditLog.action == "TEST_LONG_VALUES").first()
        check("audit: over-long values are shortened to fit, not allowed to fail the insert",
              len(row.target_name) == 200 and len(row.target_type) == 50 and len(row.ip_address) == 64)

    check("key: works while its owner is active", client.get("/api/jobs", headers=key).status_code == 200)
    client.put(f"/api/auth/users/{owner_id}", headers=admin, json={"is_active": False})
    r = client.get("/api/jobs", headers=key)
    listed = next(k for k in client.get("/api/auth/api-keys", headers=admin).json() if k["name"] == "owned-key")
    check("key: stops working when its owner's account is disabled, and is revoked", r.status_code == 401 and listed["is_active"] is False, f"{r.status_code} {listed}")

    with get_db_context() as db:
        raw, prefix, hashed = security.generate_api_key()
        db.add(ApiKey(name="legacy-forever", key_prefix=prefix, key_hash=hashed, role="viewer", is_active=True, expires_at=None,
                      created_at=datetime.now(timezone.utc) - timedelta(days=400), created_by="admin"))
        raw2, prefix2, hashed2 = security.generate_api_key()
        db.add(ApiKey(name="legacy-admin", key_prefix=prefix2, key_hash=hashed2, role="admin", is_active=True,
                      expires_at=datetime.now(timezone.utc) + timedelta(days=30), created_by="admin"))
        db.commit()
    settings.API_KEY_MAX_DAYS, settings.API_KEY_ALLOW_ADMIN_ROLE = 365, False
    r = client.get("/api/jobs", headers={"X-API-Key": raw})
    check("key: an old key with no expiry stops after the longest lifetime a new key could have", r.status_code == 401 and "expired" in r.text, f"{r.status_code}")
    r = client.get("/api/jobs", headers={"X-API-Key": raw2})
    check("key: an old admin-role key is refused when it is used, not only when it is made", r.status_code == 401 and "admin role" in r.text, f"{r.status_code} {r.text[:120]}")
    client.get(route, headers={"X-API-Key": raw2}) if False else None

    # Removed users are kept.
    gone_id = make_user(client, admin, "leaver", "operator", [1])
    leaver = bearer(login(client, "leaver", PW).json()["access_token"])
    check("remove: delete works", client.delete(f"/api/auth/users/{gone_id}", headers=admin).status_code == 204)
    with get_db_context() as db:
        u = db.query(User).filter(User.id == gone_id).first()
        check("remove: the account is kept, disabled and marked, not erased", u is not None and u.is_active is False and u.deleted_at is not None and u.deleted_by)
    check("remove: its session ended and it cannot sign in", client.get("/api/auth/me", headers=leaver).status_code == 401 and login(client, "leaver", PW).status_code == 401)
    check("remove: it is no longer listed", all(x["username"] != "leaver" for x in client.get("/api/auth/users", headers=admin).json())
          and any(x["username"] == "leaver" for x in client.get("/api/auth/users?include_removed=true", headers=admin).json()))
    r = client.post("/api/auth/users", headers=admin, json={"username": "Leaver", "password": PW, "role": "admin"})
    check("remove: its name cannot be given to a new account", r.status_code == 400 and "removed" in r.text, r.text[:160])
    check("remove: it cannot be edited back to life by id", client.put(f"/api/auth/users/{gone_id}", headers=admin, json={"is_active": True}).status_code == 404)
    row = audit("USER_DELETED", "leaver")
    check("remove: the audit row says what the account was", row and "operator" in (row[0][1] or "") and "[1]" in (row[0][1] or ""), str(row))
    login_throttle.clear_all()

    r = client.get("/api/auth/access-review", headers=admin)
    names = {(x["kind"], x["name"]): x for x in r.json()}
    check("review: one list of every account and key, with role, status, owner and last use",
          r.status_code == 200 and names[("user", "leaver")]["status"] == "removed" and names[("api_key", "owned-key")]["owner"] == "key-owner"
          and names[("user", "key-owner")]["status"] == "disabled" and names[("user", "admin")]["last_used"], str(list(names)[:6]))
    r = client.get("/api/auth/access-review?format=csv", headers=admin)
    check("review: it can be downloaded, and taking it is audited", r.status_code == 200 and r.text.startswith("kind,name") and len(audit("ACCESS_REVIEW_EXPORTED")) == 2)

    check("role: override_blackout is held by admin and operator only",
          {r for r, perms in security.ROLE_PERMISSIONS.items() if "override_blackout" in perms} == {"admin", "operator"})
    r = client.post("/api/auth/strict-mode", headers=admin, json={"enabled": False})
    check("strict mode: sign-in enforcement cannot be switched off from the console", r.status_code == 400 and len(audit("STRICT_AUTH_CHANGE_REFUSED")) == 1, f"{r.status_code}")
    check("strict mode: it can be switched on", client.post("/api/auth/strict-mode", headers=admin, json={"enabled": True}).json() == {"strict_auth_mode": True})

    settings.AUTH_REQUIRED = False
    with get_db_context() as db:
        db.query(SystemState).filter(SystemState.key == "strict_auth_mode").delete()
        db.commit()
    client.get(route)
    p = seen["p"]
    check("dev: with sign-in off the anonymous principal is not user #1 or any other user", p.auth_method == "dev_default" and p.id is None and p.owner_user_id is None, str(p))
    with get_db_context() as db:
        cid = db.query(Credential).first().id
    r = client.post(f"/api/credentials/{cid}/reveal", json=WHY)
    check("dev: nobody anonymous can reveal a secret", r.status_code == 403 and "Sign in" in r.text, f"{r.status_code} {r.text[:120]}")
    settings.AUTH_REQUIRED = True


def test_credentials_access(client, admin):
    with get_db_context() as db:
        a = Customer(code="AAA", name="Client A")
        b = Customer(code="BBB", name="Client B")
        db.add_all([a, b])
        db.flush()
        mk = lambda n: Credential(name=n, credential_type="generic_secret", encrypted_secret=vault_crypto.encrypt_secret("s-" + n))
        only_a, shared, limited_b, unused = mk("only-a"), mk("shared-ab"), mk("for-b-only"), mk("unused")
        db.add_all([only_a, shared, limited_b, unused])
        db.flush()
        limited_b.allowed_customer_ids = json.dumps([b.id])
        db.add_all([
            Job(name="ja", customer_id=a.id, script_type="powershell", script_content="1", run_as_credential_id=only_a.id, credential_ids=json.dumps([shared.id])),
            Job(name="jb", customer_id=b.id, script_type="powershell", script_content="1", run_as_credential_id=shared.id),
        ])
        db.commit()
        ids = dict(a=a.id, b=b.id, only_a=only_a.id, shared=shared.id, limited_b=limited_b.id, unused=unused.id)

    def may(principal, cred_ids, customer_id):
        with get_db_context() as db:
            try:
                cred_api.assert_may_attach_credentials(db, principal, cred_ids, customer_id)
                return True
            except HTTPException as exc:
                return exc.status_code

    operator = Principal(id=50, username="op", role="operator", auth_method="bearer")
    runner = Principal(id=51, username="run", role="job_runner", auth_method="bearer")
    scoped = Principal(id=52, username="sa", role="job_author", auth_method="bearer", allowed_customer_ids={ids["a"]})
    check("attach: an unrestricted author may use an unrestricted credential", may(operator, [ids["unused"]], ids["a"]) is True)
    check("attach: nothing to attach is always fine", may(runner, [None], ids["a"]) is True and may(runner, [], None) is True)
    check("attach: a role without use_credentials may attach none", may(runner, [ids["unused"]], ids["a"]) == 403)
    check("attach: a credential reserved for other Client Folders is refused, even to an unrestricted author", may(operator, [ids["limited_b"]], ids["a"]) == 403)
    check("attach: ... and allowed in the folder it is reserved for", may(operator, [ids["limited_b"]], ids["b"]) is True)
    check("attach: a job in no folder cannot use a folder-reserved credential", may(operator, [ids["limited_b"]], None) == 403)
    check("attach: a credential that does not exist is refused", may(operator, [987654], ids["a"]) == 403)
    check("attach: a folder-limited author may use what their folder already uses", may(scoped, [ids["only_a"], ids["shared"]], ids["a"]) is True)
    check("attach: ... and nothing else", may(scoped, [ids["unused"]], ids["a"]) == 403)
    with get_db_context() as db:
        cred = db.query(Credential).filter(Credential.id == ids["limited_b"]).first()
        check("run time: the scheduler's check agrees", cred_api.credential_allowed_for_customer(cred, ids["b"]) is True
              and cred_api.credential_allowed_for_customer(cred, ids["a"]) is False and cred_api.credential_allowed_for_customer(cred, None) is False)
        cred.allowed_customer_ids = "garbage"
        check("run time: a damaged list allows no folder (not every folder)", cred_api.credential_allowed_for_customer(cred, ids["b"]) is False)
        db.rollback()

    r = client.put(f"/api/credentials/{ids['unused']}", headers=admin, json={"allowed_customer_ids": [ids["a"]], "username": "svc_new", "secret": "rotated-here"})
    check("vault: an administrator sets which folders may use a credential", r.status_code == 200 and r.json()["allowed_customer_ids"] == f"[{ids['a']}]", r.text[:200])
    check("attach: once listed for their folder, a folder-limited author may use it", may(scoped, [ids["unused"]], ids["a"]) is True)
    rows = audit("CREDENTIAL_UPDATED", "unused")
    detail = rows[-1][1] if rows else ""
    check("audit: a credential change records what changed, old and new", "changes=" in detail and "svc_new" in detail and "allowed_customer_ids" in detail, detail[:300])
    check("audit: ... but never the secret", "rotated-here" not in json.dumps(rows) and "secret replaced" in detail)
    check("audit: a secret replaced through the editor is recorded as a rotation", len(audit("CREDENTIAL_PASSWORD_ROTATED", "unused")) == 1)
    r = client.post(f"/api/credentials/{ids['unused']}/rotate-password", headers=admin, json={"new_password": "again", "rotated_by_system": "CyberArk"})
    rot = audit("CREDENTIAL_PASSWORD_ROTATED", "unused")[-1]
    check("audit: 'rotated by' is the authenticated caller; the system it claims to act for is noted as a claim",
          r.json()["rotated_by"] == "admin" and rot[2] == "admin" and "states it acts for 'CyberArk'" in (rot[1] or ""), f"{r.json().get('rotated_by')} {rot}")

    make_user(client, admin, "scoped-vault-admin", "admin", [ids["a"]])
    sa = bearer(login(client, "scoped-vault-admin", PW).json()["access_token"])
    codes = {
        "reveal": client.post(f"/api/credentials/{ids['shared']}/reveal", headers=sa, json=WHY).status_code,
        "update": client.put(f"/api/credentials/{ids['shared']}", headers=sa, json={"description": "x"}).status_code,
        "rotate": client.post(f"/api/credentials/{ids['shared']}/rotate-password", headers=sa, json={"new_password": "n"}).status_code,
        "delete": client.delete(f"/api/credentials/{ids['shared']}", headers=sa).status_code,
    }
    check("shared: someone limited to one client cannot read or replace a credential another client also uses", all(c == 403 for c in codes.values()), str(codes))
    check("shared: their own client's credential is still theirs to manage", client.post(f"/api/credentials/{ids['only_a']}/reveal", headers=sa, json=WHY).status_code == 200)
    r = client.put(f"/api/credentials/{ids['only_a']}", headers=sa, json={"allowed_customer_ids": None})
    check("shared: and they cannot widen which folders may use it", r.status_code == 403, f"{r.status_code}")
    r = client.delete(f"/api/credentials/{ids['only_a']}", headers=sa)
    check("delete: the refusal names only what the caller may see", r.status_code == 409 and "'ja'" in r.text and "jb" not in r.text, r.text[:200])
    r = client.post("/api/credentials", headers=admin, json={"name": "only-a", "credential_type": "generic_secret", "secret": "s"})
    check("create: a duplicate name is a conflict", r.status_code == 409, f"{r.status_code}")
    r = client.post("/api/credentials", headers=admin, json={"name": "created-audited", "credential_type": "generic_secret", "secret": "top-secret-value", "host": "h1"})
    rows = audit("CREDENTIAL_CREATED", "created-audited")
    check("audit: creation is recorded with the credential's settings, in the same transaction, without the secret",
          r.status_code == 201 and rows and "h1" in (rows[0][1] or "") and "top-secret-value" not in (rows[0][1] or ""), str(rows))


ADMIN_PW_NOW = [ADMIN_PW]


def main():
    init_db()
    with get_db_context() as db:
        vault.assert_vault_key_usable(db)
    client = TestClient(app)
    r = login(client, "admin", ADMIN_PW)
    assert r.status_code == 200, r.text
    token = r.json()["access_token"]
    if r.json()["must_change_password"]:
        ADMIN_PW_NOW[0] = ADMIN_PW + "-chosen"
        r = client.post("/api/auth/change-password", headers=bearer(token), json={"current_password": ADMIN_PW, "new_password": ADMIN_PW_NOW[0]})
        assert r.status_code == 200, r.text
        token = r.json()["access_token"]
    admin = bearer(token)

    def fresh_admin():
        login_throttle.clear_all()
        return bearer(login(client, "admin", ADMIN_PW_NOW[0]).json()["access_token"])

    test_vault_binding_and_keys(client, admin)
    test_passwords_and_totp(client, admin)
    test_sessions_idle(client, admin)
    test_lockout(client)
    test_credentials_access(client, fresh_admin())
    test_oidc(client, fresh_admin())
    test_api_keys_and_identity(client, fresh_admin())
    test_active_directory(client, fresh_admin())   # last: it disables and re-enables the built-in admin

    print()
    if FAILS:
        print(f"{len(FAILS)} CHECK(S) FAILED:")
        for name in FAILS:
            print("  - " + name)
        sys.exit(1)
    print("ALL AUTH HARDENING CHECKS PASSED")


if __name__ == "__main__":
    main()
