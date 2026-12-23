"""
Offline tests for Credential Vault editing (app/api/credentials.py). No server needed: uses an in-memory DB.

Usage:  python test_vault.py        Exit code: 0 = all passed, 1 = failures.
"""
import sys

from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api import credentials as api
from app.database import Base, get_db
from app.models import Credential
from app.security import Principal, get_current_principal, vault_crypto

FAILS = []


def check(name, cond, detail=""):
    print(("PASS  " if cond else "FAIL  ") + name + (f"  [{detail}]" if detail and not cond else ""))
    if not cond:
        FAILS.append(name)


def main():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    db = sessionmaker(bind=engine)()
    app = FastAPI()
    app.include_router(api.router)
    app.dependency_overrides[get_db] = lambda: db
    who = {"p": Principal(id=1, username="adm", role="admin", auth_method="bearer")}
    app.dependency_overrides[get_current_principal] = lambda: who["p"]
    c = TestClient(app)

    r = c.post("/api/credentials", json={
        "name": "SMTP_RELAY", "credential_type": "smtp_relay", "host": "smtp.example.com", "port": 587,
        "username": "svc", "secret": "pw-one",
        "extra": {"from_addr": "a@x.com", "use_tls": True, "ssh_private_key": "TOP-SECRET-KEY"}})
    check("create smtp_relay type accepted", r.status_code == 201, r.text)
    cid = r.json()["id"]
    check("response exposes non-secret settings", r.json()["settings"] == {"from_addr": "a@x.com", "use_tls": True}, r.json())
    check("response never exposes hidden extra keys or password", "TOP-SECRET-KEY" not in r.text and "pw-one" not in r.text)
    check("unknown credential type rejected", c.post("/api/credentials", json={"name": "x", "credential_type": "bogus", "secret": "s"}).status_code == 422)

    # Edit: change the From address and port, leave the password blank (field omitted)
    r = c.put(f"/api/credentials/{cid}", json={"port": 25, "extra": {"from_addr": "b@x.com", "use_tls": False}})
    check("edit without password -> 200", r.status_code == 200, r.text)
    row = db.query(Credential).filter(Credential.id == cid).first()
    check("password kept when not supplied", vault_crypto.decrypt_secret(row.encrypted_secret) == "pw-one")
    extra = vault_crypto.decrypt_json(row.encrypted_extra)
    check("edit merged extra: new values applied", extra["from_addr"] == "b@x.com" and extra["use_tls"] is False, extra)
    check("edit merged extra: hidden key preserved", extra.get("ssh_private_key") == "TOP-SECRET-KEY", extra)
    check("port updated", r.json()["port"] == 25)

    r = c.put(f"/api/credentials/{cid}", json={"extra": {"from_addr": None}})
    extra = vault_crypto.decrypt_json(db.query(Credential).filter(Credential.id == cid).first().encrypted_extra)
    check("null value removes a setting", "from_addr" not in extra and extra.get("use_tls") is False, extra)

    r = c.put(f"/api/credentials/{cid}", json={"secret": "pw-two"})
    row = db.query(Credential).filter(Credential.id == cid).first()
    check("edit with password replaces it", vault_crypto.decrypt_secret(row.encrypted_secret) == "pw-two")
    check("bad type on edit rejected", c.put(f"/api/credentials/{cid}", json={"credential_type": "bogus"}).status_code == 422)
    check("edit of missing credential -> 404", c.put("/api/credentials/9999", json={"port": 1}).status_code == 404)

    who["p"] = Principal(id=2, username="op", role="operator", auth_method="bearer")
    check("operator cannot edit credentials", c.put(f"/api/credentials/{cid}", json={"port": 1}).status_code == 403)

    # a credential the server itself points at cannot be deleted from under it
    from app.config import settings
    who["p"] = Principal(id=1, username="adm", role="admin", auth_method="bearer")
    old_enabled = settings.SMTP_ENABLED
    settings.SMTP_ENABLED = True
    r = c.delete(f"/api/credentials/{cid}")
    check("delete: the alert mail relay credential in use is refused", r.status_code == 409 and "relay" in r.text, r.text[:160])
    settings.SMTP_ENABLED = False   # the relay is no longer in use
    _r = c.delete(f"/api/credentials/{cid}")
    check("delete: and goes once nothing uses it", _r.status_code in (200, 204), f"{_r.status_code} {_r.text[:120]}")

    print(f"\n{len(FAILS)} failure(s)" if FAILS else "\nAll vault tests passed.")
    sys.exit(1 if FAILS else 0)


if __name__ == "__main__":
    main()
