# Google Cloud deployment files

This folder holds the scripts and build files for Google Cloud. **The procedure itself is in one place:
[`CLOUD_DEPLOYMENT_GUIDE_GCP_AWS.md`](../CLOUD_DEPLOYMENT_GUIDE_GCP_AWS.md), section 2.** This page only says what each file is and gives the one command per path, so the two cannot drift apart.

| File | What it is |
| :--- | :--- |
| `deploy-cloud-run.sh` / `deploy-cloud-run.ps1` | Option A: Cloud Run + Cloud SQL. Builds the image from the current **commit**, deploys it by digest behind Identity-Aware Proxy. |
| `deploy-gce-windows.ps1` | Option B: a Windows Server VM + Cloud SQL, for `.bat`, Windows PowerShell 5.1 and Active Directory. |
| `windows-bootstrap.ps1` | First-boot script of that VM (passed by the deploy script; not run by hand). Runs once. |
| `Dockerfile` | The container image. Starts the server with `python run.py`, as an unprivileged user, with sign-in required. |
| `cloudbuild.build.yaml` | Build-only Cloud Build config used by the deploy scripts. |
| `cloudbuild.yaml` | Test, build and deploy pipeline for a Cloud Build trigger. |
| `docker-compose.yml`, `.env.example` | The application and PostgreSQL on one Docker host (evaluation or a small single server). |

## Option A: Cloud Run

```bash
# Linux / macOS / Cloud Shell
GCP_PROJECT_ID=YOUR_PROJECT_ID GCP_REGION=us-central1 SCHEDULER_TIMEZONE=America/Chicago \
IAP_ACCESS_MEMBERS="group:nexus-users@example.com" ./gcp/deploy-cloud-run.sh
```
```powershell
# Windows
.\gcp\deploy-cloud-run.ps1 -ProjectId YOUR_PROJECT_ID -Region us-central1 -SchedulerTimezone America/Chicago `
    -IapAccessMembers "group:nexus-users@example.com"
```

What you need to know before running it (details in the guide):

- **It deploys a commit.** The script refuses a working tree with uncommitted changes, tags the image with the commit, deploys it by digest and checks that the service really runs that image. A failed build can no longer redeploy an older image and call it success.
- **Jobs do not run inside the container by default.** A container has one account, so a job running there could read the vault master key and the database URL. Local jobs are refused (`JOB_RUN_AS_REQUIRED=true`); point jobs at a remote worker (agent, SSH, WinRM). `ALLOW_LOCAL_JOBS=true` / `-AllowLocalJobs` accepts the risk explicitly.
  - The application enforces this on Cloud Run itself: with `K_SERVICE` set, `JOB_RUN_AS_REQUIRED=false` alone is ignored and local jobs stay refused unless `LOCAL_JOBS_NO_ISOLATION_ACK=true` is also set (a second, separate acknowledgment; the isolation report then shows a critical finding).
  - Worker identity path: run a Nexus agent (or an SSH / WinRM target) on a VM or a second Cloud Run service that has its own service account, no access to the scheduler's secrets (`ENCRYPTION_MASTER_KEY`, `DATABASE_URL`) and, preferably, a Run-As-style least-privilege account; give each worker its own secret in `AGENT_SECRETS` (the fleet-wide `AGENT_SHARED_SECRET` is off in production), list it in `AGENT_ALLOWED_HOSTS`, and set the job's execution mode to `remote_agent`, `remote_ssh` or `remote_winrm`.
- **The database** is created at a production size with a regional standby, daily backups, point-in-time recovery and deletion protection. `DB_PILOT=true` / `-DbPilot` gives a small single-zone instance for an evaluation.
- **Escrow the vault master key** (`scheduler-master-key`) outside the project when the first deploy finishes, and delete the first-admin password secret after signing in. The script prints both commands.

A manual, step-by-step equivalent of the script is in the guide, section 2.2.

## Option B: Windows Server VM

```powershell
.\gcp\deploy-gce-windows.ps1 -ProjectId YOUR_PROJECT_ID -Zone us-central1-a `
    -AllowedSourceRanges "10.20.0.0/16" -SchedulerTimezone America/Chicago
```

`-AllowedSourceRanges` is required. The VM gets **no public IP address**; you administer it over RDP through Identity-Aware Proxy, and the script waits until the VM reports that the server is installed and healthy. See [`WINDOWS_VM_DEPLOYMENT_GUIDE.md`](WINDOWS_VM_DEPLOYMENT_GUIDE.md).

Do not install on the VM by hand with `git clone` and `pip install`: the bootstrap installs the same verified, versioned package that `prepare_server_copy.ps1` builds, with the pinned package versions, under a dedicated non-administrator account.

## Docker Compose (one host)

```bash
cd gcp
cp .env.example .env      # fill in the four values; the file shows how to generate them
docker compose up -d --build
```

- Compose refuses to start until `gcp/.env` holds a database password, the vault master key, the session signing key and the first admin password. `gcp/.env` is ignored by git.
- Open `http://localhost:8080` and sign in as `admin` with `NEXUS_ADMIN_PASSWORD`; you are asked to choose a new password at once.
- The application port is published on this machine only, always. For access from other machines start the HTTPS proxy as well (`docker compose --profile https up -d`) after setting `NEXUS_HOSTNAME`, `NEXUS_TLS_PROXY=true` and `NEXUS_ALLOW_INSECURE_HTTP=false` in `gcp/.env`.
- Jobs inside the container are refused unless `NEXUS_JOB_RUN_AS_REQUIRED=false` (no isolation; evaluation only).
- PostgreSQL is not published on the host. Back it up with the `pg_dump` command shown in `docker-compose.yml`, and keep a copy of `NEXUS_MASTER_KEY`: stored credentials cannot be read without it.
- Run one `scheduler` container only.
