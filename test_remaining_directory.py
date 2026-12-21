"""
Offline tests for C39 (live directory re-check of signed-in Active Directory accounts).
Temp SQLite DB, no server, no network; LDAP is faked (no real directory is available).

  - recheck_active_directory_account: ok / gone / disabled / SID changed / unreachable / unsupported
  - a signed-in AD session is re-checked every DIRECTORY_RECHECK_MINUTES, the answer cached per user
  - gone, disabled or no-longer-mapped ends the session with reason directory_recheck
  - an unreachable directory does not end the session (fail open) and is audited (AD_RECHECK_UNREACHABLE)
  - 0 = off; local accounts are never asked

Usage:  python test_remaining_directory.py        Exit code: 0 = all passed, 1 = failures.
"""
import os
import sys
import tempfile
import types
from pathlib import Path

ROOT = Path(__file__).resolve().parent
_TMP_DIR = tempfile.mkdtemp(prefix="nexus_test_remdir_")
os.environ["DATABASE_URL"] = "sqlite:///" + (Path(_TMP_DIR) / "test_remdir.db").as_posix()
for _k, _v in (("SMTP_ENABLED", "false"), ("SMS_ENABLED", "false"), ("LICENSE_ENFORCEMENT", "false"),
               ("AUTH_REQUIRED", "true"), ("AD_AUTH_ENABLED", "true"), ("APP_ENV", "development"),
               ("JOB_CHANGE_APPROVAL_REQUIRED", "false"), ("TEMP_DIR", str(Path(_TMP_DIR) / "jobtemp")),
               ("NEXUS_STATE_DIR", str(Path(_TMP_DIR) / "state"))):
    os.environ[_k] = _v
ADMIN_PW = "Throwaway-Test-Admin-Pw-1"
os.environ["DEFAULT_ADMIN_PASSWORD"] = ADMIN_PW
for _n in ("DIRECTORY_SESSION_MAX_MINUTES", "DIRECTORY_RECHECK_MINUTES", "AD_LDAP_URL", "AD_LDAP_BIND_USER"):
    os.environ.pop(_n, None)

from fastapi.testclient import TestClient  # noqa: E402

from app import directory_auth, security  # noqa: E402
from app.api import auth as auth_api  # noqa: E402
from app.config import settings  # noqa: E402
from app.database import get_db_context, init_db  # noqa: E402
from app.directory_auth import DirectoryResult  # noqa: E402
from app.main import app  # noqa: E402
from app.models import AuditLog, DirectoryRoleMapping, User, UserSession  # noqa: E402
from app.security import login_throttle  # noqa: E402

FAILS = []


def check(name, cond, detail=""):
    print(("PASS  " if cond else "FAIL  ") + name + (f"  [{detail}]" if detail and not cond else ""))
    if not cond:
        FAILS.append(name)


# ---- fake ldap3 ------------------------------------------------------------------------------------------
class _Entry:
    def __init__(self, attrs):
        self.entry_attributes_as_dict = attrs


DIRECTORY_ENTRY = {"present": True, "uac": 512, "sid": "S-1-5-21-1-2-3-1105", "groups": ["CN=NexusOps,OU=G,DC=corp,DC=local"]}
LDAP_MODE = {"down": False}


class _Conn:
    def __init__(self, server, user=None, password=None, auto_bind=False, receive_timeout=None):
        if LDAP_MODE["down"]:
            raise OSError("connection refused")
        self.user, self.entries = user, []

    def search(self, base, flt, attributes=None):
        self.entries = []
        if DIRECTORY_ENTRY["present"]:
            self.entries = [_Entry({"memberOf": DIRECTORY_ENTRY["groups"], "objectSid": [DIRECTORY_ENTRY["sid"]],
                                    "userAccountControl": [DIRECTORY_ENTRY["uac"]], "sAMAccountName": ["jdoe"]})]
        return bool(self.entries)

    def unbind(self):
        pass


def install_fake_ldap3():
    mod = types.ModuleType("ldap3")
    mod.NONE = "NONE"
    mod.Tls = lambda **k: None
    mod.Server = lambda *a, **k: None
    mod.Connection = _Conn
    utils = types.ModuleType("ldap3.utils")
    conv = types.ModuleType("ldap3.utils.conv")
    conv.escape_filter_chars = lambda s: s
    sys.modules.update({"ldap3": mod, "ldap3.utils": utils, "ldap3.utils.conv": conv})


def test_lookup():
    install_fake_ldap3()
    settings.AD_LDAP_BASE_DN = "DC=corp,DC=local"
    settings.AD_LDAP_URL, settings.AD_LDAP_BIND_USER = "", ""
    r = directory_auth.recheck_active_directory_account("CORP\\jdoe")
    check("lookup: no LDAP / service account configured = unsupported", r[0] == "unsupported", str(r))
    settings.AD_LDAP_URL, settings.AD_LDAP_BIND_USER, settings.AD_LDAP_BIND_PASSWORD = "ldaps://dc01:636", "CORP\\svc", "x"
    r = directory_auth.recheck_active_directory_account("CORP\\jdoe", "S-1-5-21-1-2-3-1105")
    check("lookup: present and enabled = ok, with its groups", r[0] == "ok" and r[1] == ["CORP\\NexusOps"], str(r))
    DIRECTORY_ENTRY["uac"] = 514
    r = directory_auth.recheck_active_directory_account("CORP\\jdoe")
    check("lookup: a disabled account (ACCOUNTDISABLE bit) = disabled", r[0] == "disabled", str(r))
    DIRECTORY_ENTRY["uac"] = 512
    DIRECTORY_ENTRY["present"] = False
    r = directory_auth.recheck_active_directory_account("CORP\\jdoe")
    check("lookup: not found = gone", r[0] == "gone", str(r))
    DIRECTORY_ENTRY["present"] = True
    r = directory_auth.recheck_active_directory_account("CORP\\jdoe", "S-1-5-21-9-9-9-9999")
    check("lookup: the name now belongs to another SID = gone", r[0] == "gone", str(r))
    LDAP_MODE["down"] = True
    r = directory_auth.recheck_active_directory_account("CORP\\jdoe")
    check("lookup: an unreachable directory = unreachable, never gone", r[0] == "unreachable", str(r))
    LDAP_MODE["down"] = False
    settings.AD_LDAP_URL = "ldap://dc01:389"
    r = directory_auth.recheck_active_directory_account("CORP\\jdoe")
    check("lookup: a non-ldaps URL is not used for the service account", r[0] == "unsupported", str(r))
    settings.AD_LDAP_URL, settings.AD_LDAP_BIND_USER = "", ""


# ---- through the API ---------------------------------------------------------------------------------------
SIGNIN = {"corp\\jdoe": DirectoryResult(True, "CORP\\jdoe", "J Doe", ["CORP\\NexusOps"], "ok", directory_id="S-1-5-21-1-2-3-1105")}
CALLS = []
NEXT = {"result": directory_auth.DirectoryRecheck("ok", ["CORP\\NexusOps"], "ok")}


def fake_recheck(name, directory_id=None):
    CALLS.append(name)
    return NEXT["result"]


def sign_in(client):
    login_throttle.clear_all()
    r = client.post("/api/auth/login", json={"username": "CORP\\jdoe", "password": "x", "provider": "active_directory"})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def audits(action):
    with get_db_context() as db:
        return db.query(AuditLog).filter(AuditLog.action == action).count()


def test_session(client, admin):
    auth_api.authenticate_active_directory = lambda u, p, explicit_domain=None: SIGNIN.get(u.lower())
    directory_auth.recheck_active_directory_account = fake_recheck
    settings.AD_AUTH_ENABLED = True
    with get_db_context() as db:
        db.query(DirectoryRoleMapping).delete()
        db.add(DirectoryRoleMapping(provider="active_directory", match_type="group", match_value="NexusOps", role="operator"))
        db.commit()

    settings.DIRECTORY_RECHECK_MINUTES = 0
    h = sign_in(client)
    client.get("/api/auth/me", headers=h)
    check("recheck off (0): the directory is never asked", CALLS == [], str(CALLS))

    settings.DIRECTORY_RECHECK_MINUTES = 15
    security._directory_recheck_cache.clear()
    check("recheck on: a healthy account keeps its session", client.get("/api/auth/me", headers=h).status_code == 200)
    n = len(CALLS)
    client.get("/api/auth/me", headers=h)
    client.get("/api/auth/me", headers=h)
    check("the answer is cached per user for the interval", n == 1 and len(CALLS) == 1, str(CALLS))
    check("local accounts are never asked", client.get("/api/auth/me", headers=admin).status_code == 200 and len(CALLS) == 1)

    # Directory unreachable: fail open with a warning audit.
    security._directory_recheck_cache.clear()
    NEXT["result"] = directory_auth.DirectoryRecheck("unreachable", [], "The directory could not be asked (timeout).")
    before = audits("AD_RECHECK_UNREACHABLE")
    check("an unreachable directory does not end the session", client.get("/api/auth/me", headers=h).status_code == 200)
    check("... and is audited as a warning", audits("AD_RECHECK_UNREACHABLE") == before + 1)

    # Gone: closed.
    security._directory_recheck_cache.clear()
    NEXT["result"] = directory_auth.DirectoryRecheck("gone", [], "'jdoe' was not found.")
    r = client.get("/api/auth/me", headers=h)
    check("a deleted directory account ends the session (401)", r.status_code == 401, f"{r.status_code} {r.text[:150]}")
    with get_db_context() as db:
        uid = db.query(User).filter(User.username == "CORP\\jdoe").first().id
        ended = db.query(UserSession).filter(UserSession.user_id == uid, UserSession.ended_reason == "directory_recheck").count()
    check("... with reason directory_recheck", ended >= 1)
    check("... and the session stays ended", client.get("/api/auth/me", headers=h).status_code == 401)
    check("... audited", audits("AD_RECHECK_SESSION_ENDED") >= 1)

    # Disabled.
    NEXT["result"] = directory_auth.DirectoryRecheck("ok", ["CORP\\NexusOps"], "ok")
    security._directory_recheck_cache.clear()
    h = sign_in(client)
    security._directory_recheck_cache.clear()
    NEXT["result"] = directory_auth.DirectoryRecheck("disabled", [], "The directory account is disabled.")
    check("a disabled directory account ends the session", client.get("/api/auth/me", headers=h).status_code == 401)

    # No longer in the mapped group.
    NEXT["result"] = directory_auth.DirectoryRecheck("ok", ["CORP\\NexusOps"], "ok")
    security._directory_recheck_cache.clear()
    h = sign_in(client)
    security._directory_recheck_cache.clear()
    NEXT["result"] = directory_auth.DirectoryRecheck("ok", ["CORP\\Other"], "ok")
    check("an account that no longer maps to a role ends the session", client.get("/api/auth/me", headers=h).status_code == 401)

    # Unsupported (no service account): nothing changes.
    NEXT["result"] = directory_auth.DirectoryRecheck("ok", ["CORP\\NexusOps"], "ok")
    security._directory_recheck_cache.clear()
    h = sign_in(client)
    security._directory_recheck_cache.clear()
    NEXT["result"] = directory_auth.DirectoryRecheck("unsupported", [], "none")
    check("with no service account the session is left to the max-age rule", client.get("/api/auth/me", headers=h).status_code == 200)
    settings.DIRECTORY_RECHECK_MINUTES = 0


def main():
    init_db()
    test_lookup()
    with TestClient(app) as client:
        r = client.post("/api/auth/login", json={"username": "admin", "password": ADMIN_PW})
        assert r.status_code == 200, r.text
        admin = {"Authorization": f"Bearer {r.json()['access_token']}"}
        if r.json().get("must_change_password"):
            npw = "Another-Throwaway-Pw-2"
            r2 = client.post("/api/auth/change-password", json={"current_password": ADMIN_PW, "new_password": npw}, headers=admin)
            assert r2.status_code == 200, r2.text
            r = client.post("/api/auth/login", json={"username": "admin", "password": npw})
            admin = {"Authorization": f"Bearer {r.json()['access_token']}"}
        test_session(client, admin)
    print()
    if FAILS:
        print(f"{len(FAILS)} FAILED:")
        for f in FAILS:
            print("  - " + f)
        sys.exit(1)
    print("All directory re-check tests passed.")


if __name__ == "__main__":
    main()
