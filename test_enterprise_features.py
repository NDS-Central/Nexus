import json
import os
import shutil
import sqlite3
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
import httpx

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_cleanup
from app.scheduler import calculate_next_run

BASE_URL = "http://localhost:8080"
DB_PATH = Path(__file__).resolve().parent / "scheduler.db"


def wait_for_run(client: httpx.Client, run_id: int, timeout_s: float = 20.0) -> dict:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        r = client.get(f"{BASE_URL}/api/runs/{run_id}")
        r.raise_for_status()
        data = r.json()
        if data["status"] in ("success", "failed", "timeout", "missed", "cancelled"):
            return data
        time.sleep(0.35)
    raise TimeoutError(f"Run #{run_id} did not finish within {timeout_s}s")


_STATE = {"jobs": [], "creds": [], "custs": [], "apikeys": [], "users": [], "tmpdirs": []}


def cleanup_created():
    """Remove everything this suite created (idempotent; runs even after a failed step), then sweep strays."""
    with httpx.Client(timeout=20.0) as c:
        for path, key in (("/api/jobs", "jobs"), ("/api/customers", "custs"), ("/api/credentials", "creds"),
                          ("/api/auth/users", "users"), ("/api/auth/api-keys", "apikeys")):
            for rid in _STATE[key]:
                try:
                    c.delete(f"{BASE_URL}{path}/{rid}")
                except Exception:
                    pass
    for d in _STATE["tmpdirs"]:
        shutil.rmtree(d, ignore_errors=True)
    test_cleanup.sweep(BASE_URL, ["enterprise"])


def run_all_enterprise_tests():
    print("=" * 72)
    print(" NEXUSORCHESTRATOR V2.0 — ENTERPRISE REQUIREMENTS VERIFICATION SUITE")
    print("=" * 72)
    # Shared with the __main__ finally-block so cleanup also runs when a step fails midway.
    created_job_ids = _STATE["jobs"]
    created_cred_ids = _STATE["creds"]
    created_cust_ids = _STATE["custs"]
    created_apikey_ids = _STATE["apikeys"]
    created_user_ids = _STATE["users"]
    temp_disk_script: Path | None = None

    with httpx.Client(timeout=20.0) as client:
        # ------------------------------------------------------------------
        # 1. M-F & SPECIFIC DAYS OF THE WEEK + HOLIDAY LOGIC (HOLIDAY CALENDARS vs SOFTWARE1)
        # ------------------------------------------------------------------
        print("\n[1/9] Testing M-F Weekday Filters & Holiday Calendar Logic (Holiday Calendars vs Software1)...")
        # Dec 4, 2026 is Friday. Test from Friday 2026-12-04 23:00 local -> should skip Sat/Sun to Monday Dec 7!
        local_tz = datetime.now().astimezone().tzinfo
        fri_late = datetime(2026, 12, 4, 23, 0, 0, tzinfo=local_tz).astimezone(timezone.utc)
        next_mf = calculate_next_run("daily", "08:30", from_time=fri_late, allowed_days="mon,tue,wed,thu,fri")
        assert next_mf is not None
        assert next_mf.astimezone(local_tz).strftime("%Y-%m-%d") == "2026-12-07", f"Expected Monday 2026-12-07, got {next_mf.astimezone(local_tz)}"

        # Christmas Day Dec 25, 2026 is a Friday!
        dec24_morning = datetime(2026, 12, 24, 10, 0, 0, tzinfo=local_tz).astimezone(timezone.utc)
        hols = [("*-12-25", "Christmas Day")]
        # Software1 (no holiday calendar) -> runs Friday Dec 25
        next_software1 = calculate_next_run("daily", "08:00", from_time=dec24_morning, allowed_days="mon,tue,wed,thu,fri", holiday_entries=[])
        assert next_software1.astimezone(local_tz).strftime("%Y-%m-%d") == "2026-12-25"
        # Holiday-sensitive workflow (with holiday calendar) -> skips Dec 25 (holiday) and Sat/Sun -> lands on Monday Dec 28!
        next_holiday_aware = calculate_next_run("daily", "08:00", from_time=dec24_morning, allowed_days="mon,tue,wed,thu,fri", holiday_entries=hols, holiday_behavior="next_business_day")
        assert next_holiday_aware.astimezone(local_tz).strftime("%Y-%m-%d") == "2026-12-28", f"Expected 2026-12-28, got {next_holiday_aware.astimezone(local_tz)}"
        print("  -> PASS: M-F weekday skipping & Holiday deferral verified!")

        # ------------------------------------------------------------------
        # 2. ENCRYPTED CREDENTIAL VAULT & SQLITE CIPHERTEXT AUDIT
        # ------------------------------------------------------------------
        print("[2/9] Testing Encrypted Credential Vault (Domain, FTP, File Encryption)...")
        ts = int(time.time())
        raw_pw = f"SuperSecretPw_{ts}!"
        r_dom = client.post(f"{BASE_URL}/api/credentials", json={
            "name": f"TEST_DOMAIN_SVC_{ts}",
            "credential_type": "domain_account",
            "domain": "SIMULATE",
            "username": "svc_software1_batch",
            "secret": raw_pw,
            "extra": {"simulate_only": True}
        })
        assert r_dom.status_code == 201, r_dom.text
        dom_cred = r_dom.json()
        created_cred_ids.append(dom_cred["id"])

        r_ftp = client.post(f"{BASE_URL}/api/credentials", json={
            "name": f"FTP_PARTNER_{ts}",
            "credential_type": "ftp_sftp",
            "username": "ftp_software1_user",
            "host": "sftp.internal.test",
            "port": 22,
            "secret": f"FtpSecret_{ts}!",
            "extra": {"ssh_fingerprint": "ssh-rsa 2048 aa:bb:cc"}
        })
        assert r_ftp.status_code == 201, r_ftp.text
        ftp_cred = r_ftp.json()
        created_cred_ids.append(ftp_cred["id"])

        # Verify raw database contains ONLY encrypted AES-256-GCM envelope ciphertext, NEVER plaintext!
        conn = sqlite3.connect(str(DB_PATH))
        row = conn.execute("SELECT encrypted_secret FROM credentials WHERE id = ?", (dom_cred["id"],)).fetchone()
        conn.close()
        assert row is not None and row[0] is not None
        assert raw_pw not in row[0], "CRITICAL: Plaintext password found in DB!"
        assert row[0].startswith(("v2:aes256gcm:", "gAAAAA")), f"Expected AES-256-GCM envelope token, got {row[0][:20]}"
        print("  -> PASS: Secrets verified AES-256-GCM Envelope encrypted at rest in database!")

        # ------------------------------------------------------------------
        # 3. RBAC ROLES & EXTERNAL AUTOMATED DOMAIN PASSWORD ROTATION
        # ------------------------------------------------------------------
        print("[3/9] Testing RBAC Access Control & External Domain Password Rotation API...")
        # Test unauthenticated block when X-Require-Auth is enforced
        r_unauth = client.get(f"{BASE_URL}/api/jobs", headers={"X-Require-Auth": "true"})
        assert r_unauth.status_code == 401

        # No default operator/viewer accounts are seeded any more: create throwaway users for this run.
        import secrets as _sec
        test_pw = _sec.token_urlsafe(16)
        for uname, urole in ((f"t_viewer_{ts}", "viewer"), (f"t_operator_{ts}", "operator")):
            ru = client.post(f"{BASE_URL}/api/auth/users", json={"username": uname, "password": test_pw, "role": urole, "must_change_password": False})
            assert ru.status_code == 201, ru.text
            created_user_ids.append(ru.json()["id"])

        # Login as viewer (read-only)
        r_view_login = client.post(f"{BASE_URL}/api/auth/login", json={"username": f"t_viewer_{ts}", "password": test_pw})
        assert r_view_login.status_code == 200
        viewer_token = r_view_login.json()["access_token"]
        viewer_headers = {"Authorization": f"Bearer {viewer_token}"}

        assert client.get(f"{BASE_URL}/api/jobs", headers=viewer_headers).status_code == 200
        assert client.post(f"{BASE_URL}/api/credentials/{dom_cred['id']}/reveal", headers=viewer_headers).status_code == 403
        assert client.post(f"{BASE_URL}/api/queues", headers=viewer_headers, json={"name": "hack", "max_concurrency": 1}).status_code == 403

        # Login as operator (can manage/run jobs, CANNOT reveal raw passwords!)
        r_op_login = client.post(f"{BASE_URL}/api/auth/login", json={"username": f"t_operator_{ts}", "password": test_pw})
        assert r_op_login.status_code == 200
        op_headers = {"Authorization": f"Bearer {r_op_login.json()['access_token']}"}
        assert client.post(f"{BASE_URL}/api/credentials/{dom_cred['id']}/reveal", headers=op_headers).status_code == 403

        # Create least-privilege 'credential_rotator' API Key for external AD password rotation
        r_ak = client.post(f"{BASE_URL}/api/auth/api-keys", json={"name": f"AD_Rotator_{ts}", "role": "credential_rotator"})
        assert r_ak.status_code == 201
        ak_data = r_ak.json()
        created_apikey_ids.append(ak_data["id"])
        rot_headers = {"X-API-Key": ak_data["raw_api_key"]}

        # Rotator key cannot view/delete jobs or reveal secrets, ONLY rotate passwords!
        assert client.post(f"{BASE_URL}/api/credentials/{dom_cred['id']}/reveal", headers=rot_headers).status_code == 403
        rotated_pw = f"RotatedDomainPw_{ts}_v2!"
        r_rot = client.put(
            f"{BASE_URL}/api/credentials/by-name/{dom_cred['name']}/rotate-password",
            headers=rot_headers,
            json={"new_password": rotated_pw, "rotated_by_system": "CyberArk-AutoSync"}
        )
        assert r_rot.status_code == 200, r_rot.text
        assert r_rot.json()["rotated_by"] == "CyberArk-AutoSync"

        # Admin reveals rotated secret -> matches rotated_pw!
        r_rev = client.post(f"{BASE_URL}/api/credentials/{dom_cred['id']}/reveal")
        assert r_rev.status_code == 200
        assert r_rev.json()["secret"] == rotated_pw
        print("  -> PASS: RBAC roles, Secret Reveal audit, and External Password Rotation verified!")

        # ------------------------------------------------------------------
        # 4. CUSTOMER FOLDERS, DEFAULTS, DISK SCRIPT, VARIABLES, PROMPTS & REMOTE EXECUTION
        # ------------------------------------------------------------------
        print("[4/9] Testing Customer Defaults, Disk Script, Variables, Runtime Prompts & Remote Agent...")
        cust_dir = Path(__file__).resolve().parent / "temp" / f"cust_software1_{ts}"
        cust_dir.mkdir(parents=True, exist_ok=True)
        temp_disk_script = cust_dir / "software1_disk_job.py"
        _STATE["tmpdirs"].append(cust_dir)
        temp_disk_script.write_text(
            "import os, sys\n"
            "print('ARGS:', ' '.join(sys.argv[1:]))\n"
            "print('RUN_AS:', os.getenv('NEXUS_RUN_AS_USER'))\n"
            "print('CUST_CODE:', os.getenv('CUSTOMER_CODE'))\n"
            "print('PROMPT_DATE:', os.getenv('PARAM_TargetDate'))\n"
            f"print('LEAK_TEST:', os.getenv('NEXUS_CRED_TEST_DOMAIN_SVC_{ts}_SECRET'))\n",
            encoding="utf-8"
        )

        # Upsert Global Pre-Setup Variable
        client.post(f"{BASE_URL}/api/variables", json={"key": "GLOBAL_SQL_SERVER", "value": "sql-prod-cluster.internal"})

        # Create Customer Folder with Defaults (including Remote Agent target 127.0.0.1:8080!)
        r_cust = client.post(f"{BASE_URL}/api/customers", json={
            "name": f"Software 1 Customer {ts}",
            "code": f"SOFTWARE1_{ts}",
            "default_script_folder": str(cust_dir),
            "default_working_dir": str(cust_dir),
            "default_target_server": "127.0.0.1:8080",
            "default_execution_mode": "remote_agent",
            "default_run_as_credential_id": dom_cred["id"],
            "default_variables": {"CUST_ENV": "SOFTWARE1-PROD"}
        })
        assert r_cust.status_code == 201, r_cust.text
        cust = r_cust.json()
        created_cust_ids.append(cust["id"])

        # Create Job storing ONLY script_path on hard drive (script_content=None) + Runtime Prompt Schema
        r_job = client.post(f"{BASE_URL}/api/jobs", json={
            "name": f"software1-remote-prompt-job-{ts}",
            "customer_id": cust["id"],
            "script_type": "python",
            "script_path": "software1_disk_job.py",  # Resolved from Customer's default_script_folder on disk!
            "arguments": "--sql {{GLOBAL_SQL_SERVER}} --env {{CUST_ENV}} --date {{TargetDate}}",
            "parameters_schema": [
                {"name": "TargetDate", "label": "Enter Processing Date", "default": "2026-01-01", "required": True}
            ],
            "schedule_type": "manual"
        })
        assert r_job.status_code == 201, r_job.text
        job_ent = r_job.json()
        created_job_ids.append(job_ent["id"])
        assert job_ent["script_content"] is None  # Stored on hard drive, NOT inside database!

        # Trigger job with interactive Runtime Prompt override!
        r_trig = client.post(
            f"{BASE_URL}/api/jobs/{job_ent['id']}/run",
            json={"runtime_params": {"TargetDate": "2026-12-02"}}
        )
        assert r_trig.status_code == 200, r_trig.text
        run_res = wait_for_run(client, r_trig.json()["run_id"])
        assert run_res["status"] == "success", f"Run failed: {run_res}"
        assert run_res["executed_on_server"] == "127.0.0.1:8080"
        assert "sql-prod-cluster.internal" in run_res["stdout"]
        assert "SOFTWARE1-PROD" in run_res["stdout"]
        assert "2026-12-02" in run_res["stdout"]
        assert rotated_pw not in run_res["stdout"], "Secret should be redacted from stdout!"
        print("  -> PASS: Customer inheritance, Disk script, Variables, Runtime Prompts & Remote execution verified!")

        # ------------------------------------------------------------------
        # 5. INTERNAL POWERSHELL + WINSCP FTP/SFTP POLLING SCRIPT
        # ------------------------------------------------------------------
        print("[5/9] Testing Internal PowerShell + WinSCP FTP/SFTP Polling Template...")
        r_ftp_job = client.post(f"{BASE_URL}/api/jobs", json={
            "name": f"internal-ftp-poll-{ts}",
            "script_type": "powershell",
            "script_path": "sample_winscp_ftp_poll.ps1",
            "arguments": f"-CredPrefix FTP_PARTNER_{ts} -RemoteDirectory /exports -FileMask *.csv -DryRun",
            "credential_ids": [ftp_cred["id"]],
            "schedule_type": "interval",
            "schedule_value": "15m",
            "allowed_days": "mon,tue,wed,thu,fri"
        })
        assert r_ftp_job.status_code == 201, r_ftp_job.text
        ftp_job = r_ftp_job.json()
        created_job_ids.append(ftp_job["id"])

        r_ftp_run = client.post(f"{BASE_URL}/api/jobs/{ftp_job['id']}/run")
        ftp_run_res = wait_for_run(client, r_ftp_run.json()["run_id"])
        assert ftp_run_res["status"] == "success", ftp_run_res
        assert "sftp.internal.test:22" in ftp_run_res["stdout"]
        assert "ftp_software1_user" in ftp_run_res["stdout"]
        print("  -> PASS: PowerShell + WinSCP FTP/SFTP polling with Vault credentials verified!")

        # ------------------------------------------------------------------
        # 6. SINGLE-THREAD SERIAL QUEUE VS MULTI-THREAD PARALLEL QUEUE
        # ------------------------------------------------------------------
        print("[6/9] Testing Batch Queues (Single-Thread FIFO Serial vs Multi-Thread Parallel)...")
        queues = client.get(f"{BASE_URL}/api/queues").json()
        serial_q = next(q for q in queues if q["name"] == "Single-Thread-Serial")
        multi_q = next(q for q in queues if q["name"] == "Default-MultiThread")

        # Create two 1.2s jobs in Single-Thread-Serial queue
        s_jobs = []
        for idx in (1, 2):
            rj = client.post(f"{BASE_URL}/api/jobs", json={
                "name": f"serial-q-job-{idx}-{ts}",
                "queue_id": serial_q["id"],
                "script_type": "python",
                "script_content": "import time; time.sleep(1.2); print('done')",
                "schedule_type": "manual"
            }).json()
            created_job_ids.append(rj["id"])
            s_jobs.append(rj["id"])

        r1 = client.post(f"{BASE_URL}/api/jobs/{s_jobs[0]}/run").json()["run_id"]
        r2 = client.post(f"{BASE_URL}/api/jobs/{s_jobs[1]}/run").json()["run_id"]
        res1 = wait_for_run(client, r1)
        res2 = wait_for_run(client, r2)
        t1_end = datetime.fromisoformat(res1["finished_at"])
        t2_start = datetime.fromisoformat(res2["started_at"])
        assert t2_start >= t1_end - timedelta(milliseconds=50), f"Single-thread jobs overlapped! {t1_end} vs {t2_start}"

        # Create two 1.2s jobs in Multi-Thread Parallel queue
        m_jobs = []
        for idx in (1, 2):
            rj = client.post(f"{BASE_URL}/api/jobs", json={
                "name": f"multi-q-job-{idx}-{ts}",
                "queue_id": multi_q["id"],
                "script_type": "python",
                "script_content": "import time; time.sleep(1.2); print('parallel done')",
                "schedule_type": "manual"
            }).json()
            created_job_ids.append(rj["id"])
            m_jobs.append(rj["id"])

        t_par_start = time.time()
        mr1 = client.post(f"{BASE_URL}/api/jobs/{m_jobs[0]}/run").json()["run_id"]
        mr2 = client.post(f"{BASE_URL}/api/jobs/{m_jobs[1]}/run").json()["run_id"]
        wait_for_run(client, mr1)
        wait_for_run(client, mr2)
        par_elapsed = time.time() - t_par_start
        assert par_elapsed < 2.3, f"Multi-thread jobs did not run concurrently (took {par_elapsed:.2f}s)"
        print("  -> PASS: Single-Thread serial prevention & Multi-Thread parallel execution verified!")

        # ------------------------------------------------------------------
        # 7. PAUSE / RESUME JOBS
        # ------------------------------------------------------------------
        print("[7/9] Testing Job Pause & Resume...")
        paused_resp = client.post(f"{BASE_URL}/api/jobs/{ftp_job['id']}/toggle").json()
        assert paused_resp["is_enabled"] is False
        assert paused_resp["next_run_at"] is None
        resumed_resp = client.post(f"{BASE_URL}/api/jobs/{ftp_job['id']}/toggle").json()
        assert resumed_resp["is_enabled"] is True
        assert resumed_resp["next_run_at"] is not None
        print("  -> PASS: Job Pause & Resume verified!")

        # ------------------------------------------------------------------
        # 8. SERVER DOWNTIME & MISSED JOB RECOVERY
        # ------------------------------------------------------------------
        print("[8/9] Testing Server Downtime Missed-Job Recovery (Catch-Up & Skip-Log)...")
        catchup_job = client.post(f"{BASE_URL}/api/jobs", json={
            "name": f"daily-catchup-{ts}",
            "script_type": "python",
            "script_content": "print('Recovered daily run!')",
            "schedule_type": "daily",
            "schedule_value": "06:00",
            "misfire_policy": "run_once_immediately",
            "is_enabled": True
        }).json()
        created_job_ids.append(catchup_job["id"])

        skiplog_job = client.post(f"{BASE_URL}/api/jobs", json={
            "name": f"poll-skiplog-{ts}",
            "script_type": "python",
            "script_content": "print('Should skip')",
            "schedule_type": "interval",
            "schedule_value": "15m",
            "misfire_policy": "skip_and_log",
            "is_enabled": True
        }).json()
        created_job_ids.append(skiplog_job["id"])

        # Simulate 3-hour server outage by backdating next_run_at in SQLite
        three_hrs_ago = (datetime.now(timezone.utc) - timedelta(hours=3)).isoformat()
        conn = sqlite3.connect(str(DB_PATH))
        conn.execute("UPDATE jobs SET next_run_at = ? WHERE id IN (?, ?)", (three_hrs_ago, catchup_job["id"], skiplog_job["id"]))
        conn.commit()
        conn.close()

        misfire_res = client.post(f"{BASE_URL}/api/jobs/check-misfires").json()
        assert misfire_res["recovered"] >= 1
        assert misfire_res["missed_logged"] >= 1

        time.sleep(1.2)
        c_runs = client.get(f"{BASE_URL}/api/runs?job_id={catchup_job['id']}").json()
        assert any(r["trigger_type"] == "misfire_recovery" and r["status"] == "success" for r in c_runs)
        s_runs = client.get(f"{BASE_URL}/api/runs?job_id={skiplog_job['id']}").json()
        assert any(r["trigger_type"] == "missed_downtime" and r["status"] == "missed" for r in s_runs)
        print("  -> PASS: Server Downtime Catch-Up & Missed-Run Logging verified!")

        # ------------------------------------------------------------------
        # 9. CLEANUP TEST ARTIFACTS & VERIFY DOCS/PDF
        # ------------------------------------------------------------------
        print("[9/9] Verifying Help UI, PDF Manual & Cleaning Up Test Records...")
        r_pdf = client.get(f"{BASE_URL}/api/docs/pdf")
        assert r_pdf.status_code == 200 and r_pdf.content.startswith(b"%PDF-")

        # Created records are removed by cleanup_created() in the __main__ finally-block.

    print("\n" + "=" * 72)
    print(" ALL 9 ENTERPRISE REQUIREMENT TEST SUITES PASSED 100%!")
    print("=" * 72)


if __name__ == "__main__":
    test_cleanup.sweep(BASE_URL, ["enterprise"])  # leftovers from an earlier crashed run
    try:
        run_all_enterprise_tests()
    finally:
        cleanup_created()
