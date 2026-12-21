# Option B: Google Compute Engine Windows VM + Cloud SQL PostgreSQL

How to deploy and operate NexusOrchestrator on a **Windows Server 2022 VM** on Google Compute Engine, connected to **Cloud SQL for PostgreSQL**. Use this option when jobs need native `cmd.exe` / `.bat`, Windows PowerShell 5.1, Active Directory accounts or Windows shares. For everything that is the same on any Windows Server (HTTPS, job isolation, backups, upgrades) this page points to [`WINDOWS_SERVER_INSTALLATION_GUIDE.md`](../WINDOWS_SERVER_INSTALLATION_GUIDE.md).

---

## What gets built

```
  [Your network / VPN]                         [You, administering]
          | HTTPS :8080 (after step 3)                 | RDP through Identity-Aware Proxy
          v                                            v
  +------------------------------------------------------------------+
  | Windows Server 2022 VM  (no public IP address, tag nexus-scheduler)|
  |                                                                    |
  |  Scheduled task "NexusOrchestrator"  runs as  <VM>\nexus_svc       |
  |    (a local account that is NOT an administrator)                  |
  |  Scheduled task "CloudSQLProxy"      runs as  LOCAL SERVICE        |
  |    listens on 127.0.0.1:5432                                       |
  +----------------------------------+---------------------------------+
                                     | encrypted, VM service account
                                     v
                  Cloud SQL for PostgreSQL (regional standby, daily backups,
                  point-in-time recovery, deletion protection)
```

The VM runs as its own service account (`nexus-scheduler-vm`), which may connect to Cloud SQL, read the database password secret and the deploy bucket, and write logs. It is never the default Compute Engine account.

---

## Deploy

From a checkout of the commit (or tag) you want to deploy:

```powershell
.\gcp\deploy-gce-windows.ps1 `
    -ProjectId "YOUR_GCP_PROJECT_ID" -Zone "us-central1-a" `
    -AllowedSourceRanges "10.20.0.0/16" `
    -SchedulerTimezone "America/Chicago" `
    -SqlProxySha256 "<sha256 of cloud-sql-proxy.x64.exe for the version, from Google's release page>"
```

| Parameter | Meaning |
| :--- | :--- |
| `-AllowedSourceRanges` | **Required.** Networks allowed to reach the console port (your VPN or office range, an internal load balancer's range). Add `35.235.240.0/20` to reach the console through an IAP tunnel. |
| `-SchedulerTimezone` | IANA time zone schedules are read in. GCE images run in UTC, so set it. |
| `-SqlProxySha256`, `-PythonInstallerSha256` | Checksums the VM verifies before it runs those downloads. The Python installer must in any case carry a valid Python Software Foundation signature; the proxy must match the checksum or carry a valid Google signature. |
| `-DbPilot` | A small single-zone database for an evaluation. Default is a production size with a standby. |
| `-ExternalIp` | Give the VM a public address. Not recommended. |
| `-AllowDirty` | Package although the working tree has uncommitted changes (they are not included). |

What the script does, stopping at the first step that fails:

1. Creates Cloud SQL (if missing) with backups, point-in-time recovery, encrypted connections only and deletion protection; generates the database password and stores it in Secret Manager. Nobody types a password.
2. Builds the release package **from the current commit** with `prepare_server_copy.ps1` and uploads it to a private bucket in this project (checked to belong to the project; objects are deleted after a day). The package's SHA-256 is passed to the VM.
3. Creates or **updates** two firewall rules on the dedicated tag `nexus-scheduler`: the console port from your ranges, and RDP from Identity-Aware Proxy only. A re-run with a narrower range narrows the rule.
4. Creates a Cloud NAT (the VM has no public address but must download Python and the packages once) and the VM.
5. **Waits for the VM to report the result.** The first boot verifies each download, creates the local account `nexus_svc`, and runs the product's own `install_windows_server.ps1` (pinned packages, `.env` with the production controls on, the vault master key and its escrow copy, the scheduled task under `nexus_svc`, the install-folder lock-down, a health check). If any of that fails, the deploy script says so and exits with an error; it no longer prints success for a VM that did not install.

The first boot runs **once**. A reboot does not reinstall anything, change package versions, roll the application back or re-register the task.

Watch it yourself if you like:
```powershell
gcloud compute instances get-serial-port-output jobscheduler-win-server --zone="us-central1-a"
```

---

## After the deploy (four steps)

1. **Connect by RDP through IAP** (the VM has no public address):
   ```powershell
   gcloud compute reset-windows-password jobscheduler-win-server --zone="us-central1-a"
   gcloud compute start-iap-tunnel jobscheduler-win-server 3389 --local-host-port=localhost:13389 --zone="us-central1-a"
   ```
   then point Remote Desktop at `localhost:13389`. Your Google account needs `roles/iap.tunnelResourceAccessor`.
2. **Escrow the vault master key and sign in.** Move the file in `C:\ProgramData\NexusOrchestratorBackups\MASTER-KEY-ESCROW-*.txt` to your password vault and delete it. On the VM open `http://localhost:8080`, sign in as `admin` with the password in `C:\JobScheduler\.initial_admin_password.txt`, choose a new password, delete the file.
3. **Switch HTTPS on.** Until then the console answers on the VM itself only (jobs still run):
   ```powershell
   cd C:\JobScheduler
   .\enable_https_windows.ps1
   .\restart_nexus.ps1
   ```
   Then browse to `https://<VM internal IP>:8080` from one of your allowed networks. Do not set `ALLOW_INSECURE_HTTP=true` to skip this step. If you put a Google HTTPS load balancer in front instead, set `HOST` to the VM's internal address, `TLS_TERMINATED_BY_PROXY=true` and `TRUSTED_PROXY_IPS` to the load balancer's ranges (`130.211.0.0/22,35.191.0.0/16`), and narrow `-AllowedSourceRanges` to those ranges: with that setting the app serves plain HTTP and believes only the named proxies.
4. **Give jobs their own account.** Local jobs are refused until you do (`JOB_RUN_AS_REQUIRED=true`): follow section 4a of the Windows guide.

---

## Operating the VM

In an Administrator PowerShell on the VM, in `C:\JobScheduler`:

```powershell
Get-ScheduledTask -TaskName "NexusOrchestrator", "CloudSQLProxy"    # state of the two tasks
.\restart_nexus.ps1                                                  # clean restart, verified through /health
Get-Content .\logs\nexus_server.log -Tail 50                         # the server's rotating log
Get-Content C:\bootstrap.log -Tail 50                                # the first-boot transcript
```

- **Upgrades:** build a package with `prepare_server_copy.ps1`, copy it to the VM (for example with `gcloud compute scp` through IAP) and run its `upgrade_nexus.ps1 -InstallDir C:\JobScheduler`. See the Windows guide, section 5.
- **Backups:** Cloud SQL takes daily backups with point-in-time recovery. The vault master key is **not** in the database: without the escrowed key a restored database cannot decrypt its credentials.
- **Scripts:** keep job scripts inline (stored in the database), or copy files to a folder outside `C:\JobScheduler\app` and name it in `JOB_SCRIPT_ROOTS`.
- **What a job can reach on this VM:** any process on a Compute Engine VM can ask the metadata server for the VM service account's token, so a job can read the database password secret. Keep that account's roles as narrow as the script sets them, and attach to jobs only the credentials they need.
- Run exactly one VM against the database.
