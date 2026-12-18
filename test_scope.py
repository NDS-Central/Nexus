"""
Offline tests for client-folder scoping of shared items and credentials. In-memory DB, no server.

Usage:  python test_scope.py        Exit code: 0 = all passed, 1 = failures.
"""
import os
import sys
import tempfile
from pathlib import Path

# The queue endpoints ask the scheduler engine for live counts through the app's own database connection.
# Point that at a throwaway file so this test never reads (or depends on the schema of) the real scheduler.db.
os.environ["DATABASE_URL"] = "sqlite:///" + (Path(tempfile.mkdtemp(prefix="nexus_test_scope_")) / "scope.db").as_posix()

from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api import credentials, holidays, jobs, queues, variables
from app.database import Base, get_db, engine as app_engine
from app.models import Credential, Customer, Job
from app.security import Principal, get_current_principal, vault_crypto

FAILS = []


def check(name, cond, detail=""):
    print(("PASS  " if cond else "FAIL  ") + name + (f"  [{detail}]" if detail and not cond else ""))
    if not cond:
        FAILS.append(name)


def main():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    Base.metadata.create_all(app_engine)
    db = sessionmaker(bind=engine)()
    app = FastAPI()
    for m in (credentials, holidays, jobs, queues, variables):
        app.include_router(m.router)
    app.dependency_overrides[get_db] = lambda: db
    who = {"p": None}
    app.dependency_overrides[get_current_principal] = lambda: who["p"]
    c = TestClient(app)

    a = Customer(code="AAA", name="Client A"); b = Customer(code="BBB", name="Client B")
    db.add_all([a, b]); db.flush()
    mk = lambda n: Credential(name=n, credential_type="generic_secret", encrypted_secret=vault_crypto.encrypt_secret("x"))
    ca, cb, cfree = mk("cred-a"), mk("cred-b"), mk("cred-unused")
    db.add_all([ca, cb, cfree]); db.flush()
    db.add_all([Job(name="ja", customer_id=a.id, script_type="powershell", script_content="1", run_as_credential_id=ca.id),
                Job(name="jb", customer_id=b.id, script_type="powershell", script_content="1", run_as_credential_id=cb.id)])
    db.commit()

    admin = Principal(id=1, username="adm", role="admin", auth_method="bearer")
    scoped = Principal(id=2, username="op", role="operator", auth_method="bearer", allowed_customer_ids={a.id})

    # shared items: use only for scoped users
    who["p"] = scoped
    check("scoped user cannot create a queue", c.post("/api/queues", json={"name": "q1"}).status_code == 403)
    check("scoped user cannot create a holiday calendar", c.post("/api/holidays", json={"name": "h1"}).status_code == 403)
    check("scoped user cannot create a global variable", c.post("/api/variables", json={"key": "K", "value": "v"}).status_code == 403)
    check("scoped user can still LIST queues/holidays/variables",
          all(c.get(u).status_code == 200 for u in ("/api/queues", "/api/holidays", "/api/variables")))
    who["p"] = admin
    r = c.post("/api/queues", json={"name": "q-admin"})
    check("admin can create a queue", r.status_code in (200, 201), r.text)

    # credentials: only those used by the user's folders
    who["p"] = scoped
    names = {x["name"] for x in c.get("/api/credentials").json()}
    check("scoped user sees only credentials used by their folder", names == {"cred-a"}, names)
    who["p"] = admin
    check("admin sees all credentials", len(c.get("/api/credentials").json()) == 3)

    # picking credentials on a job
    who["p"] = scoped
    base = {"name": "new-job", "script_type": "powershell", "script_content": "1", "schedule_type": "manual", "customer_id": a.id}
    r = c.post("/api/jobs", json={**base, "run_as_credential_id": cb.id})
    check("scoped user cannot use another client's credential", r.status_code == 403, r.text[:150])
    r = c.post("/api/jobs", json={**base, "name": "new-job2", "run_as_credential_id": cfree.id})
    check("scoped user cannot use a credential no folder job uses", r.status_code == 403, r.text[:150])
    r = c.post("/api/jobs", json={**base, "name": "new-job3", "run_as_credential_id": ca.id})
    check("scoped user can reuse their folder's credential", r.status_code == 201, r.text[:200])
    r = c.post("/api/jobs", json={**base, "name": "new-job4", "customer_id": b.id})
    check("scoped user cannot create a job in another client's folder", r.status_code == 403, r.text[:150])

    print(f"\n{len(FAILS)} failure(s)" if FAILS else "\nAll scope tests passed.")
    sys.exit(1 if FAILS else 0)


if __name__ == "__main__":
    main()
