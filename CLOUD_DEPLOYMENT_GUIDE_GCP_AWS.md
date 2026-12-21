# Multi-Cloud Enterprise Deployment Guide: GCP & AWS
**NexusOrchestrator Enterprise Automation Platform**
*Production Architecture, Prerequisites, Security, and Step-by-Step Deployment*

---

## Table of Contents
1. [Architectural Overview & Sizing](#1-architectural-overview--sizing)
2. [Google Cloud Platform (GCP) Deployment](#2-google-cloud-platform-gcp-deployment)
   - 2.1 Prerequisites Checklist
   - 2.2 Option A: Cloud Run + Cloud SQL PostgreSQL (container)
   - 2.3 Option B: Dedicated Windows Server VM (Google Compute Engine)
3. [Amazon Web Services (AWS) Deployment](#3-amazon-web-services-aws-deployment)
   - 3.1 Prerequisites Checklist
   - 3.2 Option A: ECS Fargate + RDS PostgreSQL (container)
   - 3.3 Option B: Dedicated Windows Server EC2 Instance
4. [On-Premises / Dedicated Windows Server Installation](#4-on-premises--dedicated-windows-server-installation-2019--2022--2025)
   - 4.3 Docker Compose on a single host
5. [Environment Variables & Configuration Matrix](#5-environment-variables--configuration-matrix)
6. [Security Checklist: Sign-In, Secrets, Network & TLS](#6-security-checklist-sign-in-secrets-network--tls)
7. [Backup, Recovery and Monitoring](#7-backup-recovery-and-monitoring)

> **Read this first.** Three rules apply to every cloud deployment in this guide:
> 1. **Sign-in must be on.** With `APP_ENV=production` it is on by default (`AUTH_REQUIRED=true`). The console can run scripts on the server, so never expose it with sign-in off.
> 2. **Keep four values in a secret store, not in plain environment variables:** the database URL, the vault master key, the session signing key and the first admin password. Without a fixed master key, every restart of a container makes all stored credentials unreadable.
> 3. **Run exactly one instance** (section 1.1).
> 4. **A container gives no job isolation.** A job that runs inside the server's container (Cloud Run, ECS, Docker) runs as the server itself and can read the vault master key and the database URL. The deploy scripts therefore refuse local jobs by default (`JOB_RUN_AS_REQUIRED=true`); run jobs on remote workers (agent, SSH, WinRM), or on a Windows server where they can run under a separate account (section 6, item 8).
> 5. **Deploy a commit, not a folder.** Every scripted path builds from a commit, tags the image or package with it and proves afterwards that the running server is that build (`/health` reports the version and the commit).

---

## 1. Architectural Overview & Sizing

The Cloud Job Scheduler is designed with **zero proprietary cloud lock-in**. It runs equally well on GCP, AWS, Azure, or on-premises datacenters.

```
                           ┌──────────────────────────────────────────────┐
                           │            CLIENT / WEB BROWSER              │
                           │   Dashboard, Terminal Logs, API, Help Docs   │
                           └──────────────────────┬───────────────────────┘
                                                  │ HTTPS (443 / 8080)
                         ┌────────────────────────┴────────────────────────┐
                         │                                                 │
                         ▼                                                 ▼
        ┌───────────────────────────────────┐    ┌───────────────────────────────────┐
        │       GOOGLE CLOUD (GCP)          │    │       AMAZON WEB SERVICES (AWS)   │
        ├───────────────────────────────────┤    ├───────────────────────────────────┤
        │ • Cloud Run (Serverless Container)│    │ • ECS Fargate (Serverless Tasks)  │
        │ • GCE Windows VM (Native Windows) │    │ • EC2 Windows Server (Instances)  │
        │ • Cloud SQL (PostgreSQL 16)       │    │ • Amazon RDS (PostgreSQL 16)      │
        │ • Cloud Storage (File Drops)      │    │ • Amazon S3 / EFS (File Drops)    │
        └───────────────────────────────────┘    └───────────────────────────────────┘
```

### Sizing Recommendations
| Workload Scale | Active Jobs | CPU / Memory (App) | Database Sizing |
| :--- | :--- | :--- | :--- |
| **Small / Pilot** | 1 – 25 jobs | 1 vCPU, 2 GB RAM | SQLite (Local) or `db.t4g.micro` (RDS) / `db-f1-micro` (GCP) |
| **Standard Production** | 25 – 150 jobs | 2 vCPU, 4 GB RAM | `db.t4g.small` (RDS) / `db-custom-2-7680` (GCP) |
| **Enterprise / Heavy** | 150+ jobs or high file throughput | 4 vCPU, 8–16 GB RAM | `db.t4g.medium` (Multi-AZ) / High-Availability Cloud SQL |
| **Very Large** (example: 2,000 jobs, 10,000 files/day, ~7.5 TB/month transferred) | 2,000 jobs | 4 vCPU, 16 GB RAM (Windows if jobs use `.bat`, PowerShell 5 or Windows AD sign-in) | PostgreSQL, 2 vCPU / 4 GB, high availability (e.g. `db.t4g.medium` Multi-AZ). Plan to prune or archive run history (10,000+ rows a day) |

> The sizes above are starting points, not tested limits. Before committing, run a pilot with your real queue concurrency and watch CPU, memory and disk.

### 1.1 Run exactly ONE instance (it does not scale out)

The scheduler fires cron schedules and folder watches from inside the app process. Only one process may do that against a database, and the app enforces it: the scheduler holds a lease row in the database (`system_state`, key `scheduler_leader`) and renews it every few seconds. A second copy pointed at the same database stays on **standby**: it serves the console and API but starts nothing, and takes over once the lease has gone unrenewed for `SCHEDULER_LEASE_TTL_SECONDS` (default 60). `GET /health` reports `"scheduler": "active"` or `"standby"`. Each queued run is also claimed with a conditional database update, so a run cannot be started twice.

**Still deploy exactly one instance.** The lease is a safety net against an accidental second copy (a scale-out, an overlapping deploy, a second server started by mistake), not a way to run several schedulers: a standby does not share the load, and jobs running on an instance that dies are stopped and recorded as failed, then retried according to each job's retry setting.

| Goal | What to do |
| :--- | :--- |
| Survive a server failure | One instance in an auto-recovery group of size 1 (ASG min = max = 1, or ECS `--desired-count 1`, or Cloud Run `--min-instances 1 --max-instances 1`), with PostgreSQL (not SQLite). A replacement starts itself and reuses the same database. |
| Handle heavy load | Scale **up** (bigger instance), or send heavy jobs to remote workers (`remote_ssh`, `remote_winrm`, `remote_agent`). The scheduler stays small; workers can scale. |
| Real horizontal scale | Not supported today. It needs code changes (a database-backed leader lock or job-claim queue, plus shared file storage). |

Also: watched folders, uploads and job scripts live on the instance's disk. A second instance would not see them unless they sit on shared storage.

### 1.2 Estimated monthly cost (list prices, US region; verify with the AWS / GCP pricing calculators and Nelnet's discount)

Assumes the "Very Large" row above, 7.5 TB/month moved, Windows server, public IP (no NAT gateway).

| Item | AWS | GCP |
| :--- | :--- | :--- |
| Windows server, 4 vCPU / 16 GB | ~$170–280 | ~$200–280 |
| PostgreSQL, single zone | ~$50–60 | ~$60–80 |
| PostgreSQL, high availability | ~$100–120 | ~$120–160 |
| Disk, 500 GB–1 TB (files deleted after transfer) | ~$40–80 | ~$40–100 |
| Backups, logs, monitoring | ~$30–50 | ~$30–50 |
| Outbound transfer, 3.75 TB (half of volume) | ~$340 | ~$450 |
| Outbound transfer, 7.5 TB (all of volume) | ~$675 | ~$900 |
| **Typical total** | **~$650–1,200** | **~$800–1,500** |

Inbound transfer is free on both clouds. Outbound transfer is the largest line, not compute. Files kept on the server add about 7.5 TB per month; put retained files in S3 / Cloud Storage instead of disk.

What moves the number:
1. **NAT gateway** (see warning below).
2. **VPN / Direct Connect / Cloud Interconnect** to partners: different transfer rate plus a port or tunnel fee.
3. **High availability** roughly doubles the database line.
4. **Windows licensing** roughly doubles compute versus Linux (about $100–140/month saved by Linux, but `.bat` and Windows AD sign-in are lost).
5. **Reserved / committed pricing** can cut compute and database lines by 30–60%.

### 1.3 WARNING: NAT gateway charges on file transfer

If the server sits in a **private subnet behind a NAT gateway** (AWS NAT Gateway, GCP Cloud NAT), every GB of SFTP traffic in **either direction** is billed about **$0.045/GB** on top of the gateway's hourly fee (~$33/month on AWS). At 7.5 TB/month that is roughly **$340 extra per month**.

Options:
- Put the server on an Elastic IP / static external IP in a locked-down public subnet (security group allows only the web port from your network, SFTP outbound only). Partners usually need a fixed IP to whitelist anyway. Requires your security team's approval.
- Use VPC endpoints (S3) or Private Google Access for cloud-storage traffic so it skips the NAT.
- Route partner traffic over VPN / Direct Connect where the partner is on your private network.

---

## 2. Google Cloud Platform (GCP) Deployment

### 2.1 GCP Prerequisites Checklist
Prior to deploying on GCP, verify that the following resources exist and are configured:

1. **GCP Account & Billing Project:**
   - Active Google Cloud Billing Account.
   - Dedicated Project ID (e.g., `company-jobscheduler-prod`).
2. **IAM Permissions (Deployer Identity):**
   - The deployer user or CI/CD Service Account requires:
     - `roles/run.admin` (Cloud Run Administrator)
     - `roles/cloudsql.admin` (Cloud SQL Administrator)
     - `roles/artifactregistry.admin` or `roles/storage.admin` (Container image storage)
     - `roles/iam.serviceAccountUser` (Act as runtime service account)
     - `roles/secretmanager.admin` (Create the deployment secrets and grant the runtime account access to them)
     - `roles/compute.instanceAdmin.v1` (If deploying GCE Windows VM)
3. **Local CLI Tools Installed:**
   - **Google Cloud SDK (`gcloud` CLI):** Verify with `gcloud version`
   - **Docker:** (Optional if using Cloud Build; required for local container builds)
4. **Enable Required Google Cloud APIs:**
   Run the following command in PowerShell or Bash:
   ```bash
   gcloud services enable \
     run.googleapis.com \
     sqladmin.googleapis.com \
     artifactregistry.googleapis.com \
     cloudbuild.googleapis.com \
     secretmanager.googleapis.com \
     compute.googleapis.com
   ```

---

### 2.2 Option A: GCP Cloud Run + Cloud SQL (Containerized Serverless)
*Best for: PowerShell Core (`pwsh`), Python and Bash scripts, with HTTPS provided by Cloud Run. Not for Windows Batch (`.bat`) or Windows AD sign-in; use Option B for those.*

#### Recommended: the bundled deploy script

```bash
# Linux / macOS / Cloud Shell
GCP_PROJECT_ID=company-jobscheduler-prod GCP_REGION=us-central1 ./gcp/deploy-cloud-run.sh
```
```powershell
# Windows
.\gcp\deploy-cloud-run.ps1 -ProjectId company-jobscheduler-prod -Region us-central1
```

The script is safe to re-run (it never replaces an existing secret or database) and **stops at the first step that fails**; it does not report success for a deploy that did not happen. Useful settings: `SCHEDULER_TIMEZONE` / `-SchedulerTimezone` (IANA name; Cloud Run runs in UTC, so set it), `IAP_ACCESS_MEMBERS` / `-IapAccessMembers`, `SECURITY_ALERT_TO` / `-SecurityAlertTo`, `DB_PILOT=true` / `-DbPilot`, `ALLOW_LOCAL_JOBS=true` / `-AllowLocalJobs`. It:

1. Refuses a working tree with uncommitted changes (`ALLOW_DIRTY=true` / `-AllowDirty` for a throwaway test), and takes the commit as the image tag.
2. Enables the Cloud Run, Cloud SQL, Cloud Build, Artifact Registry, Secret Manager and Identity-Aware Proxy APIs.
3. Creates the Cloud SQL instance `scheduler-postgres`, database `scheduler_db` and user `scheduler_user` with a generated password, if they do not exist. **The default is a production size**: dedicated core (`db-custom-2-7680`), regional standby, daily backups kept 14 days, point-in-time recovery, encrypted connections only, deletion protection. `DB_PILOT=true` / `-DbPilot` creates a small single-zone instance for an evaluation. The password secret is written only after the database user has that password, so a run that stopped half-way cannot leave a secret that does not match.
4. Builds the image from `gcp/Dockerfile` with Cloud Build into an Artifact Registry repository (`nexus`), tagged with the commit, and deploys it **by digest**. Afterwards it checks that the service really runs that image.
5. Creates these Secret Manager secrets if missing, binds the service to a **specific version** of each, and lets the Cloud Run service account read them:

   | Secret | Becomes | Purpose |
   | :--- | :--- | :--- |
   | `scheduler-database-url` | `DATABASE_URL` | Connection string, including the database password |
   | `scheduler-master-key` | `ENCRYPTION_MASTER_KEY` | Encrypts every stored credential. **Escrow it outside the project** (the script prints the command). If it is lost, stored credentials cannot be recovered |
   | `scheduler-auth-key` | `AUTH_SECRET_KEY` | Signs session tokens; without a fixed key everyone is signed out on each restart |
   | `scheduler-admin-password` | `DEFAULT_ADMIN_PASSWORD` | First `admin` sign-in. Handed to the service by the **first** deploy only; later deploys detach it and remove the service account's access. Delete the secret after signing in |
   | `scheduler-db-password` | (not passed to the app) | Lets a re-run rebuild the database URL |

6. Deploys one always-on instance behind Identity-Aware Proxy: `--no-allow-unauthenticated --iap --min-instances=1 --max-instances=1 --no-cpu-throttling`, with `APP_ENV=production`, `AUTH_REQUIRED=true`, `TLS_TERMINATED_BY_PROXY=true`, `TRUSTED_PROXY_IPS=*` (only Google's front end can reach a Cloud Run container, so its statement of the client's address is believed: the audit trail and the sign-in lockout then see real client addresses), `SCHEDULER_TIMEZONE`, `JOB_RUN_AS_REQUIRED=true` and `SHUTDOWN_GRACE_SECONDS=8`. `PORT` is not set: Cloud Run provides it.

**First sign-in:** user `admin`, password from:
```bash
gcloud secrets versions access latest --secret=scheduler-admin-password --project=company-jobscheduler-prod
```
You are asked to choose a new password at the first sign-in. Then delete the secret (`gcloud secrets delete scheduler-admin-password`): it is not used again. The password is not written to Cloud Logging.

Things to know:
- **Jobs do not run inside the container unless you say so.** Cloud Run has one identity per container: a job started there runs as the server, can read `ENCRYPTION_MASTER_KEY` and `DATABASE_URL` from the server's environment, and can ask the metadata server for the runtime service account's token. Nothing in the application can prevent that on this platform, so local jobs are refused (`JOB_RUN_AS_REQUIRED=true`, the run fails with the reason) and jobs are expected to run on remote workers: `remote_agent`, `remote_ssh` or `remote_winrm` targets with their own identity and no access to the scheduler's secrets. `ALLOW_LOCAL_JOBS=true` / `-AllowLocalJobs` turns local jobs on (it sets both `JOB_RUN_AS_REQUIRED=false` and `LOCAL_JOBS_NO_ISOLATION_ACK=true`; on Cloud Run the application ignores the first setting without the second); anyone who may write or approve a job can then read every vault secret, so treat job authors as vault administrators and record the decision.
- **The console sits behind Identity-Aware Proxy (IAP).** Only the Google accounts or groups you allow get as far as the application's own sign-in page, so people sign in twice: once with Google, once with their NexusOrchestrator account. Pass the people or groups to let through when you deploy (`IAP_ACCESS_MEMBERS="group:nexus-users@example.com"` for the Bash script, `-IapAccessMembers "group:nexus-users@example.com"` for PowerShell), or add them later:
  ```bash
  gcloud iap web add-iam-policy-binding --region=us-central1 --resource-type=cloud-run \
    --service=cloud-job-scheduler --member=group:nexus-users@example.com --role=roles/iap.httpsResourceAccessor
  ```
  Until at least one member is added, nobody can open the console. Enabling IAP needs `roles/iap.admin`. If the project is not part of a Google organization, IAP must be switched on once in the Cloud Run console (Security tab) before the script can do it.
- **Programs that call the API are also stopped by IAP.** A script or monitoring tool that uses a NexusOrchestrator API key against the Cloud Run URL must also present a Google identity that IAP allows (a service account added as a member). Plan for this before switching an existing public deployment.
- **Opting out.** `ALLOW_PUBLIC=true` (Bash) or `-AllowPublic` (PowerShell) publishes the URL to the whole internet with only the application's password sign-in in front of it. Do not use it for production.
- **The runtime service account** is a dedicated one, `nexus-scheduler@PROJECT_ID.iam.gserviceaccount.com`, which the script creates. It can connect to Cloud SQL and read the four secrets, nothing else. Job scripts run with this identity, so never use the project's default Compute Engine account, which is usually a project Editor. Set `CLOUD_RUN_SERVICE_ACCOUNT` to use an account you created yourself; it needs **Cloud SQL Client** (`roles/cloudsql.client`). Creating the account needs `roles/iam.serviceAccountAdmin`.
- **The container's disk is temporary.** Script files, watched folders and uploads on it are lost when the instance is replaced. Keep scripts inline in the job (stored in the database), or send file work to a remote worker or the Windows VM option.
- **CPU must stay allocated** (`--no-cpu-throttling`). With throttling, schedules stop firing between web requests.

#### Manual equivalent (if you cannot use the script)

Run from a clean checkout of the commit you are deploying.

```bash
set -euo pipefail
PROJECT_ID="company-jobscheduler-prod"
REGION="us-central1"
INSTANCE_NAME="scheduler-postgres-prod"
COMMIT=$(git rev-parse HEAD)
gcloud config set project $PROJECT_ID

# 1. Database (production size, with a standby, backups, point-in-time recovery and deletion protection).
#    Generated password: never type one into a script or shell history.
DB_PASSWORD=$(openssl rand -hex 24)
gcloud sql instances create $INSTANCE_NAME --database-version=POSTGRES_16 --tier=db-custom-2-7680 --region=$REGION \
  --availability-type=REGIONAL --storage-auto-increase \
  --backup-start-time=03:00 --retained-backups-count=14 --enable-point-in-time-recovery --retained-transaction-log-days=7 \
  --ssl-mode=ENCRYPTED_ONLY --deletion-protection
gcloud sql databases create scheduler_db --instance=$INSTANCE_NAME
gcloud sql users create scheduler_app --instance=$INSTANCE_NAME --password="$DB_PASSWORD"
INSTANCE_CONN=$(gcloud sql instances describe $INSTANCE_NAME --format="value(connectionName)")

# 2. Secrets
printf '%s' "postgresql+psycopg2://scheduler_app:${DB_PASSWORD}@/scheduler_db?host=/cloudsql/${INSTANCE_CONN}" \
  | gcloud secrets create scheduler-database-url --data-file=-
openssl rand -base64 32 | tr '+/' '-_' | tr -d '\n' | gcloud secrets create scheduler-master-key --data-file=-
openssl rand -hex 48 | tr -d '\n' | gcloud secrets create scheduler-auth-key --data-file=-
openssl rand -hex 16 | tr -d '\n' | gcloud secrets create scheduler-admin-password --data-file=-

# 3. Create a dedicated runtime service account (not the default Compute Engine one, which job scripts
#    would inherit), then let it read the secrets and reach the database
RUN_SA="nexus-scheduler@${PROJECT_ID}.iam.gserviceaccount.com"
gcloud iam service-accounts create nexus-scheduler --display-name="NexusOrchestrator Cloud Run runtime"
sleep 15   # a new service account takes a few seconds to become usable
for S in scheduler-database-url scheduler-master-key scheduler-auth-key scheduler-admin-password; do
  gcloud secrets add-iam-policy-binding $S --member="serviceAccount:${RUN_SA}" --role="roles/secretmanager.secretAccessor"
done
gcloud projects add-iam-policy-binding $PROJECT_ID --member="serviceAccount:${RUN_SA}" --role="roles/cloudsql.client"

# 4. Build: the image is tagged with the commit (never ":latest") and deployed by its digest
gcloud artifacts repositories create nexus --repository-format=docker --location=$REGION
IMAGE="${REGION}-docker.pkg.dev/${PROJECT_ID}/nexus/cloud-job-scheduler"
gcloud builds submit --config gcp/cloudbuild.build.yaml --substitutions "_IMAGE=${IMAGE}:${COMMIT:0:12},_BUILD_COMMIT=${COMMIT}" .
DIGEST=$(gcloud artifacts docker images describe "${IMAGE}:${COMMIT:0:12}" --format="value(image_summary.digest)")

# 5. Deploy: one always-on instance, behind Identity-Aware Proxy, secrets from Secret Manager (version 1 of
#    each, not "latest"). Local jobs are refused: a container gives no job isolation.
gcloud services enable iap.googleapis.com
gcloud run deploy jobscheduler-app \
  --image "${IMAGE}@${DIGEST}" --region $REGION --platform managed \
  --no-allow-unauthenticated --iap \
  --service-account "$RUN_SA" \
  --add-cloudsql-instances $INSTANCE_CONN \
  --set-env-vars "APP_ENV=production,AUTH_REQUIRED=true,TLS_TERMINATED_BY_PROXY=true,TRUSTED_PROXY_IPS=*,SCHEDULER_TIMEZONE=America/Chicago,JOB_RUN_AS_REQUIRED=true,SHUTDOWN_GRACE_SECONDS=8,NEXUS_BUILD_COMMIT=${COMMIT}" \
  --set-secrets "DATABASE_URL=scheduler-database-url:1,ENCRYPTION_MASTER_KEY=scheduler-master-key:1,AUTH_SECRET_KEY=scheduler-auth-key:1,DEFAULT_ADMIN_PASSWORD=scheduler-admin-password:1" \
  --min-instances 1 --max-instances 1 --no-cpu-throttling \
  --cpu 2 --memory 4Gi

# 6. Let IAP call the service, then let your people through IAP
PROJECT_NUMBER=$(gcloud projects describe $PROJECT_ID --format='value(projectNumber)')
gcloud run services add-iam-policy-binding jobscheduler-app --region $REGION \
  --member="serviceAccount:service-${PROJECT_NUMBER}@gcp-sa-iap.iam.gserviceaccount.com" --role="roles/run.invoker"
gcloud iap web add-iam-policy-binding --region=$REGION --resource-type=cloud-run --service=jobscheduler-app \
  --member="group:nexus-users@example.com" --role="roles/iap.httpsResourceAccessor"

# 7. After the first sign-in: detach and delete the first-admin password, and escrow the master key
gcloud run services update jobscheduler-app --region $REGION --remove-secrets DEFAULT_ADMIN_PASSWORD
gcloud secrets delete scheduler-admin-password
gcloud secrets versions access 1 --secret=scheduler-master-key    # store the output in your password vault
```

#### Continuous deployment with Cloud Build

`gcp/cloudbuild.yaml` is a **test, build, deploy** pipeline for a Cloud Build trigger: the build stops unless the test step and the dependency audit pass, the image is tagged with the commit and that exact image is deployed (there is no `:latest`). It changes only the image and a few fixed settings; the secrets and the settings the deploy script made (time zone, `JOB_RUN_AS_REQUIRED`, pinned secret versions) are kept, so run the deploy script (or the manual steps) once first. Set the `_CLOUD_SQL_INSTANCE` substitution to the instance connection name (`project:region:instance`). The Cloud Build service account needs `roles/run.admin` and `roles/iam.serviceAccountUser`. For production, turn on **Require approval before build executes** on the trigger, so a named person releases each deploy, and make the GitHub checks in `.github/workflows/ci.yml` (full test suite on Windows, dependency audit, secret scan, image scan) required on the release branch.

---

### 2.3 Option B: GCE Windows Server VM
*Best for: Windows Batch (`.bat`), native `cmd.exe`, Windows PowerShell 5.1, and scripts that use Active Directory accounts or Windows shares.*

#### Recommended: the bundled deploy script

```powershell
.\gcp\deploy-gce-windows.ps1 `
  -ProjectId company-jobscheduler-prod `
  -AllowedSourceRanges "10.20.0.0/16" `
  -SchedulerTimezone "America/Chicago"
```

**`-AllowedSourceRanges` is required.** It is the list of networks (comma-separated CIDR ranges, for example your VPN range or an internal load balancer's range) allowed to reach port 8080. The console can run scripts on the VM, so the script refuses to open it to the whole internet unless you pass `0.0.0.0/0` yourself.

Other parameters: `-Zone` (default `us-central1-a`), `-Region`, `-InstanceName` (`jobscheduler-win-server`), `-MachineType` (default `e2-standard-2`; use `e2-standard-4` or larger for heavy use), `-Network` / `-Subnet`, `-SqlInstanceName`, `-DbName`, `-DbUser`, `-DbPilot`, `-SqlProxySha256` and `-PythonInstallerSha256` (checksums the VM verifies before running those downloads), `-ExternalIp` (not recommended).

The script stops at the first step that fails. It:

1. Creates the Cloud SQL instance, database and user if missing (same production defaults as Option A) and stores the generated database password in the Secret Manager secret `scheduler-db-password`. It is **not** placed in instance metadata; the VM reads it at first boot with its own service account.
2. Builds the release package **from the current commit** (`prepare_server_copy.ps1`: a manifest with a SHA-256 per file, no tests, no vendor tooling) and uploads it to a private bucket that is checked to belong to this project. The VM's own service account (`nexus-scheduler-vm`: Cloud SQL client, the one secret, read on that one bucket, logs and metrics) is the only identity that reads it.
3. Creates or **updates** the firewall rules on the dedicated network tag `nexus-scheduler`: the console port from your ranges, and RDP from Identity-Aware Proxy's range only. Re-running with a narrower range narrows the rule; failures are not hidden.
4. Creates a Windows Server 2022 VM **without a public IP address** (outbound downloads go through a Cloud NAT the script creates). Its first-boot script (`gcp/windows-bootstrap.ps1`) verifies every download (signature and/or checksum), creates a local, non-administrator account `nexus_svc`, and runs the product's own `install_windows_server.ps1`: pinned packages, `.env` with the production controls on, the vault master key with an escrow copy, the scheduled task under `nexus_svc`, the install-folder lock-down and a health check. The first boot runs **once**: a reboot does not reinstall, roll the application back or change the account.
5. **Waits for the VM to report the result** and exits with an error if the install failed or did not finish. It does not print success for a VM that has no server on it.

Watch the first boot yourself (it takes 10 to 20 minutes):
```powershell
gcloud compute instances get-serial-port-output jobscheduler-win-server --zone=us-central1-a
```

After it is up (details and commands in [`gcp/WINDOWS_VM_DEPLOYMENT_GUIDE.md`](gcp/WINDOWS_VM_DEPLOYMENT_GUIDE.md)):
- **Connect by RDP through IAP** (`gcloud compute start-iap-tunnel jobscheduler-win-server 3389 --local-host-port=localhost:13389 --zone=us-central1-a`); there is no public address to connect to.
- **Escrow the vault master key.** The installer wrote the raw key to `C:\ProgramData\NexusOrchestratorBackups\MASTER-KEY-ESCROW-*.txt` (Administrators only). Move it to your password vault and delete the file. The `ENCRYPTION_MASTER_KEY` value in `.env` is tied to this VM and cannot restore the vault on a rebuilt one.
- **First sign-in:** on the VM, `http://localhost:8080`, user `admin`, password in `C:\JobScheduler\.initial_admin_password.txt`. You must choose a new one at once; then delete the file.
- **The console is not reachable from other machines until HTTPS is on.** Without a certificate the service listens on `127.0.0.1` only (jobs still run). Run `C:\JobScheduler\enable_https_windows.ps1`, then `C:\JobScheduler\restart_nexus.ps1`, and browse to `https://<VM internal address>:8080`. If you put a Google HTTPS load balancer in front instead, set `TLS_TERMINATED_BY_PROXY=true` **and** `TRUSTED_PROXY_IPS=130.211.0.0/22,35.191.0.0/16` in `C:\JobScheduler\.env` and narrow `-AllowedSourceRanges` to those ranges: with that setting the app serves plain HTTP and trusts only the named proxies, so nothing else may be able to reach the port.
- **Local jobs are refused until jobs have their own account** (`JOB_RUN_AS_REQUIRED=true`): see "Job isolation" in the Windows guide, section 4a.
- Run exactly one VM against the database (section 1.1).

---

## 3. Amazon Web Services (AWS) Deployment

### 3.1 AWS Prerequisites Checklist
Prior to deploying on AWS, verify that the following resources exist and are configured:

1. **AWS Account & IAM Permissions:**
   - Active AWS Account with administrative or power-user credentials.
   - The deployer IAM identity requires permissions for:
     - `AmazonEC2ContainerRegistryFullAccess` (AWS ECR repository creation & image push)
     - `AmazonECS_FullAccess` (ECS Clusters, Task Definitions & Services)
     - `AmazonRDSFullAccess` (RDS PostgreSQL instance creation)
     - `AmazonEC2FullAccess` (VPC, Security Groups, EC2 instances)
     - `iam:PassRole` (Allow ECS task execution role assignment)
     - `SecretsManagerReadWrite` (Create the deployment secrets), plus permission to attach a policy to the task execution role
2. **Local CLI Tools Installed:**
   - **AWS CLI (v2):** Verify with `aws --version`
   - **Docker Desktop / Docker CLI:** Required to tag and push the container image to ECR.
3. **AWS CLI Authentication:**
   Configure your CLI credentials:
   ```bash
   aws configure
   # Enter: AWS Access Key ID, Secret Access Key, Default region (e.g., us-east-1), output (json)
   ```
4. **VPC & Networking Infrastructure:**
   - Default VPC or Custom VPC with at least two public/private subnets across different Availability Zones.
   - A Security Group allowing inbound HTTP/HTTPS traffic (port 443 or 8080) **from your own network or load balancer only**, and a separate one for the database.

---

### 3.2 Option A: AWS ECS Fargate + RDS PostgreSQL (Containerized Serverless)
*Best for: PowerShell Core (`pwsh`), Python and Bash scripts on a managed container platform. Not for Windows Batch or Windows AD sign-in; use Option B for those.*

There is no bundled script for AWS; these are the manual steps, written to the same level as the GCP path: sign-in on, secrets in a secret store, exactly one task, the console behind an identity-aware HTTPS front door, the task in private subnets, the application connecting as its own database user over verified TLS, and local jobs refused (a Fargate task has one identity, so a job inside it could read the task's secrets). **These commands were written from the AWS documentation and have not been run by the project; try them in a test account first.**

#### Step 1: Create the RDS PostgreSQL database (private, encrypted, Multi-AZ, protected)
```bash
set -euo pipefail
AWS_REGION="us-east-1"
MASTER_PASS=$(openssl rand -hex 24)   # the database ADMINISTRATOR password: stored separately, never given to the app

aws rds create-db-instance \
  --db-instance-identifier scheduler-rds-prod \
  --db-instance-class db.t4g.small \
  --engine postgres \
  --engine-version 16 \
  --allocated-storage 20 \
  --master-username scheduler_admin \
  --master-user-password "$MASTER_PASS" \
  --backup-retention-period 14 \
  --storage-encrypted \
  --multi-az \
  --deletion-protection \
  --no-publicly-accessible \
  --vpc-security-group-ids "<DB_SECURITY_GROUP_ID>" \
  --region $AWS_REGION
aws secretsmanager create-secret --name nexus/db-master-password --secret-string "$MASTER_PASS" --region $AWS_REGION

# When it is available:
RDS_ENDPOINT=$(aws rds describe-db-instances --db-instance-identifier scheduler-rds-prod \
  --query "DBInstances[0].Endpoint.Address" --output text --region $AWS_REGION)
```
The database security group should allow port `5432` **only from the scheduler's security group**, not from the internet.

Now create the **application's own database user**, from a host inside the VPC (a bastion or an SSM session). The application never connects as `scheduler_admin`:
```bash
APP_DB_PASS=$(openssl rand -hex 24)
PGPASSWORD="$MASTER_PASS" psql "host=$RDS_ENDPOINT user=scheduler_admin dbname=postgres sslmode=verify-full sslrootcert=global-bundle.pem" <<SQL
CREATE ROLE scheduler_app LOGIN PASSWORD '$APP_DB_PASS';
CREATE DATABASE scheduler_db OWNER scheduler_app;
REVOKE ALL ON DATABASE scheduler_db FROM PUBLIC;
SQL
```
(`global-bundle.pem` is the Amazon RDS certificate bundle: `curl -O https://truststore.pki.rds.amazonaws.com/global/global-bundle.pem`.)

#### Step 2: Store the four values in AWS Secrets Manager
The database URL ends with `sslmode=verify-full` and the path of the RDS certificate bundle inside the image (step 3), so the connection is encrypted **and** the server's certificate is checked.
```bash
DB_URL_ARN=$(aws secretsmanager create-secret --name nexus/database-url --region $AWS_REGION --query ARN --output text \
  --secret-string "postgresql+psycopg2://scheduler_app:${APP_DB_PASS}@${RDS_ENDPOINT}:5432/scheduler_db?sslmode=verify-full&sslrootcert=/app/ca/rds-global-bundle.pem")
MASTER_KEY_ARN=$(aws secretsmanager create-secret --name nexus/master-key --region $AWS_REGION --query ARN --output text \
  --secret-string "$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '\n')")
AUTH_KEY_ARN=$(aws secretsmanager create-secret --name nexus/auth-key --region $AWS_REGION --query ARN --output text \
  --secret-string "$(openssl rand -hex 48)")
ADMIN_PW_ARN=$(aws secretsmanager create-secret --name nexus/admin-password --region $AWS_REGION --query ARN --output text \
  --secret-string "$(openssl rand -hex 16)")
echo "$DB_URL_ARN"; echo "$MASTER_KEY_ARN"; echo "$AUTH_KEY_ARN"; echo "$ADMIN_PW_ARN"
```
Keep the four ARNs for step 4. **Escrow the master key** outside the account: if that secret is deleted, stored credentials cannot be recovered.

The ECS **task execution role** needs permission to read them. Attach a policy like this to `ecsTaskExecutionRole` (in addition to `AmazonECSTaskExecutionRolePolicy`), naming the four secrets and nothing wider (the database administrator password is deliberately not among them):
```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": "secretsmanager:GetSecretValue",
    "Resource": ["<DB_URL_ARN>", "<MASTER_KEY_ARN>", "<AUTH_KEY_ARN>", "<ADMIN_PW_ARN>"]
  }]
}
```
Give the task itself a **task role with no permissions** (`taskRoleArn`): job scripts could use whatever the task role allows.

#### Step 3: Create the ECR repository and push the image (tagged with the commit)
```bash
ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text)
ECR_URI="${ACCOUNT_ID}.dkr.ecr.${AWS_REGION}.amazonaws.com/jobscheduler"
COMMIT=$(git rev-parse HEAD)

aws ecr create-repository --repository-name jobscheduler --image-tag-mutability IMMUTABLE \
  --image-scanning-configuration scanOnPush=true --region $AWS_REGION
aws ecr get-login-password --region $AWS_REGION | docker login --username AWS --password-stdin $ECR_URI

# The RDS certificate bundle goes into the image (public certificates only; see gcp/ca-bundles/README.txt)
curl -fsS -o gcp/ca-bundles/rds-global-bundle.pem https://truststore.pki.rds.amazonaws.com/global/global-bundle.pem

# The same Dockerfile as GCP (Python 3.13 + PowerShell pwsh, runs as an unprivileged user, started with run.py)
docker build -t ${ECR_URI}:${COMMIT:0:12} --build-arg BUILD_COMMIT=${COMMIT} -f gcp/Dockerfile .
docker push ${ECR_URI}:${COMMIT:0:12}
```

#### Step 4: Register the ECS task definition
Create `ecs-task-def.json`. Plain settings go in `environment`; the four sensitive values go in `secrets`, using the ARNs from step 2. The image is named by its commit tag, never `latest`. `TRUSTED_PROXY_IPS` is the address range of the subnets the load balancer lives in (step 5): only it is believed about the client's address, and with it set the app refuses plain-HTTP requests that do not come through the load balancer.
```json
{
  "family": "jobscheduler-task",
  "networkMode": "awsvpc",
  "requiresCompatibilities": ["FARGATE"],
  "cpu": "1024",
  "memory": "2048",
  "executionRoleArn": "arn:aws:iam::<ACCOUNT_ID>:role/ecsTaskExecutionRole",
  "taskRoleArn": "arn:aws:iam::<ACCOUNT_ID>:role/nexusSchedulerTaskRole",
  "containerDefinitions": [
    {
      "name": "jobscheduler",
      "image": "<ACCOUNT_ID>.dkr.ecr.us-east-1.amazonaws.com/jobscheduler:<COMMIT_TAG>",
      "essential": true,
      "stopTimeout": 30,
      "portMappings": [{"containerPort": 8080, "protocol": "tcp"}],
      "environment": [
        {"name": "APP_NAME", "value": "Cloud Job Scheduler"},
        {"name": "APP_ENV", "value": "production"},
        {"name": "AUTH_REQUIRED", "value": "true"},
        {"name": "TLS_TERMINATED_BY_PROXY", "value": "true"},
        {"name": "TRUSTED_PROXY_IPS", "value": "<LOAD_BALANCER_SUBNET_CIDRS, e.g. 10.0.0.0/24,10.0.1.0/24>"},
        {"name": "SCHEDULER_TIMEZONE", "value": "America/Chicago"},
        {"name": "JOB_RUN_AS_REQUIRED", "value": "true"},
        {"name": "SHUTDOWN_GRACE_SECONDS", "value": "25"},
        {"name": "PORT", "value": "8080"}
      ],
      "secrets": [
        {"name": "DATABASE_URL", "valueFrom": "<DB_URL_ARN>"},
        {"name": "ENCRYPTION_MASTER_KEY", "valueFrom": "<MASTER_KEY_ARN>"},
        {"name": "AUTH_SECRET_KEY", "valueFrom": "<AUTH_KEY_ARN>"},
        {"name": "DEFAULT_ADMIN_PASSWORD", "valueFrom": "<ADMIN_PW_ARN>"}
      ],
      "logConfiguration": {
        "logDriver": "awslogs",
        "options": {
          "awslogs-group": "/ecs/jobscheduler",
          "awslogs-region": "us-east-1",
          "awslogs-stream-prefix": "ecs"
        }
      }
    }
  ]
}
```
`JOB_RUN_AS_REQUIRED=true` refuses jobs that would run inside the task: a container gives no job isolation. Run jobs on remote workers, or accept the risk explicitly by setting it to `false`.

#### Step 5: The HTTPS front door: an Application Load Balancer that signs people in
The console is reached only through an Application Load Balancer with an ACM certificate, and the listener **authenticates every request with your identity provider (OIDC) before forwarding it**, which is the AWS counterpart of Identity-Aware Proxy on GCP. The application's own sign-in then follows.
```bash
TG_ARN=$(aws elbv2 create-target-group --name jobscheduler-tg --protocol HTTP --port 8080 --target-type ip \
  --vpc-id "<VPC_ID>" --health-check-path /health --matcher HttpCode=200 \
  --query "TargetGroups[0].TargetGroupArn" --output text --region $AWS_REGION)
ALB_ARN=$(aws elbv2 create-load-balancer --name jobscheduler-alb --type application --scheme internal \
  --subnets "<LB_SUBNET_1>" "<LB_SUBNET_2>" --security-groups "<ALB_SECURITY_GROUP_ID>" \
  --query "LoadBalancers[0].LoadBalancerArn" --output text --region $AWS_REGION)

cat > alb-actions.json <<JSON
[
  {"Type": "authenticate-oidc", "Order": 1, "AuthenticateOidcConfig": {
      "Issuer": "https://login.example.com/",
      "AuthorizationEndpoint": "https://login.example.com/oauth2/authorize",
      "TokenEndpoint": "https://login.example.com/oauth2/token",
      "UserInfoEndpoint": "https://login.example.com/oauth2/userinfo",
      "ClientId": "<OIDC_CLIENT_ID>", "ClientSecret": "<OIDC_CLIENT_SECRET>",
      "OnUnauthenticatedRequest": "authenticate", "Scope": "openid email"}},
  {"Type": "forward", "Order": 2, "TargetGroupArn": "$TG_ARN"}
]
JSON
aws elbv2 create-listener --load-balancer-arn "$ALB_ARN" --protocol HTTPS --port 443 \
  --ssl-policy ELBSecurityPolicy-TLS13-1-2-2021-06 --certificates CertificateArn="<ACM_CERTIFICATE_ARN>" \
  --default-actions file://alb-actions.json --region $AWS_REGION
rm alb-actions.json   # it holds the OIDC client secret
```
Use `--scheme internal` when users come over a VPN or Direct Connect; an internet-facing balancer is possible because every request is authenticated first, but then also attach AWS WAF. The task's security group allows port `8080` **from the load balancer's security group only**.

#### Step 6: Launch exactly one task, in private subnets
```bash
aws logs create-log-group --log-group-name /ecs/jobscheduler --region $AWS_REGION
aws logs put-retention-policy --log-group-name /ecs/jobscheduler --retention-in-days 400 --region $AWS_REGION
aws ecs register-task-definition --cli-input-json file://ecs-task-def.json --region $AWS_REGION
aws ecs create-cluster --cluster-name jobscheduler-cluster --region $AWS_REGION

# desired-count 1: a second task would run every job twice
aws ecs create-service \
  --cluster jobscheduler-cluster \
  --service-name jobscheduler-service \
  --task-definition jobscheduler-task \
  --desired-count 1 \
  --deployment-configuration "maximumPercent=100,minimumHealthyPercent=0" \
  --launch-type FARGATE \
  --health-check-grace-period-seconds 180 \
  --load-balancers "targetGroupArn=${TG_ARN},containerName=jobscheduler,containerPort=8080" \
  --network-configuration "awsvpcConfiguration={subnets=[<PRIVATE_SUBNET_ID>],securityGroups=[<APP_SECURITY_GROUP_ID>],assignPublicIp=DISABLED}" \
  --region $AWS_REGION
```
`maximumPercent=100,minimumHealthyPercent=0` makes a redeploy stop the old task before starting the new one, so two never run at once (the console is briefly unavailable during a deploy). `assignPublicIp=DISABLED`: the task has no public address; it pulls its image and reads its secrets through VPC endpoints (ECR API and DKR, S3 gateway, Secrets Manager, CloudWatch Logs) or a NAT gateway.

**First sign-in:** user `admin`, password from:
```bash
aws secretsmanager get-secret-value --secret-id nexus/admin-password --query SecretString --output text --region $AWS_REGION
```
You are asked to choose a new password at once. It is used only while the database has no users and is not written to CloudWatch Logs; afterwards remove the `DEFAULT_ADMIN_PASSWORD` entry from the task definition and delete the secret.

Things to know:
- **Health and alarms:** the target group checks `/health`, which answers 503 when the database is unreachable, a start-up step failed or the scheduler loop has stopped; ECS then replaces the task. Add a CloudWatch alarm on the target group's `UnHealthyHostCount` so a person is told as well.
- **A deploy is a new commit tag** in the task definition. The repository is `IMMUTABLE`, so a tag can never be pointed at different code.
- **The task's disk is temporary.** Script files, watched folders and uploads on it are lost when the task is replaced. Keep scripts inline in the job, mount EFS, or send file work to a remote worker or the Windows option.

---

### 3.3 Option B: AWS EC2 Windows Server Instance
*Best for: Windows Batch (`.bat`), native `cmd.exe`, Active Directory accounts, and SMB network shares.*

#### Step 1: Launch an EC2 Windows Server 2022 instance
```bash
aws ec2 run-instances \
  --image-id resolve:ssm:/aws/service/ami-windows-latest/Windows_Server-2022-English-Full-Base \
  --instance-type t3.xlarge \
  --key-name "YourKeyPairName" \
  --security-group-ids "<SECURITY_GROUP_ID>" \
  --subnet-id "<SUBNET_ID>" \
  --block-device-mappings "[{\"DeviceName\":\"/dev/sda1\",\"Ebs\":{\"VolumeSize\":100,\"VolumeType\":\"gp3\"}}]" \
  --tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=JobScheduler-WinServer}]" \
  --region $AWS_REGION
```
The security group should allow the console port (8080, or 443 once HTTPS is on) and RDP (3389) **only from your own network**.

#### Step 2: Install on the instance
1. Retrieve the Windows Administrator password and connect by RDP (through SSM Fleet Manager or a VPN; do not open 3389 to the internet):
   ```bash
   aws ec2 get-password-data --instance-id <INSTANCE_ID> --priv-launch-key YourKeyPair.pem
   ```
2. Install 64-bit Python 3.11-3.13, copy the **release package** built by `prepare_server_copy.ps1` to `C:\NexusOrchestrator` (not a `git clone`: the package is a known commit with a manifest, without tests or vendor tooling), then in an elevated PowerShell:
   ```powershell
   cd C:\NexusOrchestrator

   # Builds .venv with the pinned packages, writes .env with the production controls on, generates and escrows the
   # vault master key, opens the firewall port, registers the service under the account you name, locks the
   # folder down and verifies /health. The database URL is asked for without echo (it contains a password).
   .\install_windows_server.ps1 -Port 8080 -ServiceAccount 'CORP\svc_nexus_orch' -JobAccount 'CORP\svc_nexus_jobs' `
       -JobAccountCredentialName 'Job Runner' -PromptDatabaseUrl
   ```
   Give the URL of the **application** database user created as in section 3.2 step 1, with verified TLS, for example
   `postgresql+psycopg2://scheduler_app:<APP_DB_PASS>@<RDS_ENDPOINT>:5432/scheduler_db?sslmode=verify-full&sslrootcert=C:\NexusOrchestrator\certs\rds-global-bundle.pem`.

The installer turns sign-in on, writes the production controls into `.env` and ends with a health check that must pass. Afterwards:
- **Escrow the vault master key:** move the file the installer names (`C:\ProgramData\NexusOrchestratorBackups\MASTER-KEY-ESCROW-*.txt`) to your password vault and delete it. The value in `.env` is tied to this server and cannot restore the vault elsewhere.
- **First sign-in:** user `admin`, password in `C:\NexusOrchestrator\.initial_admin_password.txt`. Choose a new one when asked, then delete the file.
- **HTTPS:** run `enable_https_windows.ps1` and `restart_nexus.ps1`, or put an Application Load Balancer with an ACM certificate and OIDC authentication in front (section 3.2 step 5) and set `TLS_TERMINATED_BY_PROXY=true` with `TRUSTED_PROXY_IPS` = the load balancer's subnets.

The full Windows procedure (service account, job isolation, IIS reverse proxy, backups, upgrades and rollback) is in [`WINDOWS_SERVER_INSTALLATION_GUIDE.md`](WINDOWS_SERVER_INSTALLATION_GUIDE.md).

---

## 4. On-Premises / Dedicated Windows Server Installation (2019 / 2022 / 2025)

*(For the complete dedicated Windows Server manual, also see [`WINDOWS_SERVER_INSTALLATION_GUIDE.md`](WINDOWS_SERVER_INSTALLATION_GUIDE.md)).*

### 4.1 Windows Server Prerequisites Checklist
1. **Host OS & Access:** Windows Server 2019, 2022, or 2025 (64-bit, 2–4+ vCPU, 4–8+ GB RAM) with local Administrator rights.
2. **Required Runtimes:**
   - **Python 3.11 – 3.13 (64-bit)** installed system-wide (`C:\Program Files\Python313`) on system `PATH`.
   - **Windows PowerShell 5.1** (built-in) and/or **PowerShell 7 (`pwsh`)**.
   - **WinSCP** (`C:\Program Files (x86)\WinSCP\`) for internal self-service FTP/FTPS/SFTP polling jobs.
   - **NSSM (`nssm.exe`)** *(recommended)* for native `services.msc` registration and automatic crash recovery.
3. **Active Directory Service Account (`CORP\svc_nexus_orch`):**
   - Granted **Log on as a service** (`SeServiceLogonRight`) and **Log on as a batch job** in `secpol.msc`.
   - **Not** an administrator, and **not** granted Modify on `C:\NexusOrchestrator`: the installer locks that folder down (read-only for the service except `logs\`, `temp\`, `data\`). It needs Modify only on watched corporate UNC paths (`\\fileserver\incoming`) and script folders outside the install.
   - A second low-privilege account for jobs (`CORP\svc_nexus_jobs`) with **Log on as a batch job**.
4. **Database & Firewall:**
   - PostgreSQL 15/16+ (`scheduler_db`) or standalone local SQLite (`scheduler.db`).
   - Inbound TCP `8080` (or `443` via IIS Reverse Proxy with SSL); Outbound TCP `5432` (Postgres), `21`/`22` (FTP/SFTP), `5985`/`5986` (WinRM).

### 4.2 Turnkey Windows Server Installation Steps
```powershell
# 1. Copy the release package (built with prepare_server_copy.ps1 from a tagged commit) to C:\NexusOrchestrator.
cd C:\NexusOrchestrator

# 2. Run the installer in an elevated PowerShell. It builds .venv with the pinned packages, writes .env with the
#    production controls on, generates and escrows the vault master key, opens the firewall port, registers the
#    service under the dedicated account, locks the install folder down and verifies /health.
.\install_windows_server.ps1 -Port 8080 -ServiceAccount 'CORP\svc_nexus_orch' -JobAccount 'CORP\svc_nexus_jobs' `
    -JobAccountCredentialName 'Job Runner' -PromptDatabaseUrl
```

Every install path, including the container image, installs the Python packages with the pinned versions (`pip install -r requirements.txt -c constraints.txt`); never install `requirements.txt` on its own.

The installer prints what is left to do: escrow the raw vault master key (the file it names), sign in as `admin` with the password in `.initial_admin_password.txt` and choose a new one, switch HTTPS on, and store the job account in the Vault. Upgrades are applied with `upgrade_nexus.ps1` from the next release package. All of it is described in the Windows guide.

### 4.3 Docker Compose on a single host (evaluation or a small Linux server)

`gcp/docker-compose.yml` runs the application and PostgreSQL 16 together on one Docker host. It is meant for trying the container before a cloud deployment, or for a small single-server install.

```bash
cd gcp
cp .env.example .env      # fill in the four values; the file shows how to generate them
docker compose up -d --build
curl http://localhost:8080/health
```

| Value in `gcp/.env` | Becomes | Notes |
|---|---|---|
| `POSTGRES_PASSWORD` | database password, and part of `DATABASE_URL` | Letters and digits only. Changing it later does not change an existing database volume. |
| `NEXUS_MASTER_KEY` | `ENCRYPTION_MASTER_KEY` | 32 random bytes, URL-safe base64. Keep a copy: stored credentials cannot be read without it. |
| `NEXUS_AUTH_KEY` | `AUTH_SECRET_KEY` | Any long random string. |
| `NEXUS_ADMIN_PASSWORD` | `DEFAULT_ADMIN_PASSWORD` | First `admin` sign-in; used only while the database has no users. A new password is required at first sign-in. |
| `NEXUS_TIMEZONE` (optional) | `SCHEDULER_TIMEZONE` | IANA name; default `UTC`. |
| `NEXUS_JOB_RUN_AS_REQUIRED` (optional) | `JOB_RUN_AS_REQUIRED` | Default `true`: jobs inside the container are refused. `false` accepts that such jobs can read the server's keys. |
| `NEXUS_HOSTNAME`, `NEXUS_TLS_PROXY`, `NEXUS_ALLOW_INSECURE_HTTP` (optional) | the HTTPS proxy profile | For access from other machines; see below. |

- Compose stops with a message naming the missing value if any of the four is empty. `gcp/.env` is ignored by git.
- Sign-in is on. The application port is plain HTTP and is published on the host itself only, always (`127.0.0.1:8080`). For other machines run `docker compose --profile https up -d` after setting `NEXUS_HOSTNAME`, `NEXUS_TLS_PROXY=true` and `NEXUS_ALLOW_INSECURE_HTTP=false`: a reverse proxy then serves HTTPS on port 443 and is the only way in from the network.
- The container is started with `python run.py` like every other install, as an unprivileged user that cannot change the program files. `../scripts` is mounted read-only.
- PostgreSQL is not published on the host. Data lives in the `pgdata` volume; `docker compose down -v` deletes it. Back it up with the `pg_dump` command shown in the compose file.
- Run one `scheduler` container only (section 1.1).

---

## 5. Environment Variables & Configuration Matrix

All deployments share the same settings. **Where it comes from** matters as much as the value:

| Variable | Description | Typical value | Where it should come from |
| :--- | :--- | :--- | :--- |
| `APP_ENV` | Environment mode. `production` switches the production controls on by default (the next four rows) and the API explorer off | `production` | Plain setting |
| `AUTH_REQUIRED` | Require sign-in for every request. **On unless `AUTH_REQUIRED=false` is written explicitly**; with it off the server listens on the machine itself only | `true` | Plain setting |
| `JOB_CHANGE_APPROVAL_REQUIRED` | A job change takes effect only after a different person approves it. Default `true` in production | `true` | Plain setting (deliberately not changeable from the console) |
| `JOB_RUN_AS_REQUIRED` | Refuse a local job that would run as the server's own account. Default `true` in production. On Linux / containers this refuses every local job (no other account exists there) | `true` | Plain setting |
| `JOB_ENV_MODE` | `allowlist` passes jobs a short list of system variables instead of the server's environment. Default `allowlist` in production | `allowlist` | Plain setting |
| `JOB_DEFAULT_RUN_AS_CREDENTIAL` | Vault credential (a low-privilege Windows account) used for local jobs that name no Run-As account | `Job Runner` | Plain setting (Windows) |
| `SCHEDULER_TIMEZONE` | IANA time zone that schedules, holidays, blackout windows and SLA deadlines are read in. Empty = the host's zone, which is **UTC in containers and on cloud VM images** | `America/Chicago` | Plain setting; set it on every cloud path |
| `TLS_TERMINATED_BY_PROXY` | An HTTPS proxy / load balancer in front is the only thing that reaches the port; the app then serves plain HTTP | `true` behind Cloud Run, an ALB, IIS | Plain setting |
| `TRUSTED_PROXY_IPS` | Addresses / CIDR ranges of those proxies (`*` = any, for Cloud Run). Only they are believed about the client's address and the HTTPS scheme; with it set, plain-HTTP requests from anything else are refused | `*` (Cloud Run), the load balancer's subnets (AWS), `127.0.0.1` (IIS on the same server) | Plain setting |
| `ALLOWED_HOSTS` | Host names the console is reached by; other Host headers are refused | `nexus.corp.local` | Plain setting (optional) |
| `API_DOCS_ENABLED` | `/docs`, `/redoc`, `/openapi.json`. Off in production | `false` | Plain setting |
| `SHUTDOWN_GRACE_SECONDS` | Time running jobs get to be recorded when the server is stopped. Keep below the platform's limit | `8` (Cloud Run), `25` (ECS with `stopTimeout` 30, Windows) | Plain setting |
| `SECURITY_ALERT_TO` | Mailbox told at once about security and operations events (broken audit chain, revealed secret, lockout, sign-in enforcement off, scheduler stopped) | `secops@example.com` | Plain setting |
| `SMTP_FALLBACK_TO` | Receives failure alerts for jobs that name no recipient | `batch-ops@example.com` | Plain setting |
| `DB_CONNECT_TIMEOUT_SECONDS` / `DB_STATEMENT_TIMEOUT_SECONDS` / `DB_STARTUP_RETRY_SECONDS` | PostgreSQL connection limits, and how long a start keeps retrying an unreachable database | `10` / `120` / `300` | Plain setting |
| `SESSION_IDLE_TIMEOUT_MINUTES` / `LOGIN_ACCOUNT_MAX_FAILURES` | A session ends after this long without activity; an account locks after this many failed sign-ins from any address | `30` / `20` | Plain setting |
| `PASSWORD_HISTORY_COUNT` / `PASSWORD_MAX_AGE_DAYS` / `DORMANT_ACCOUNT_DAYS` | Local password reuse and age rules; disable accounts unused for this many days (`0` = off) | `5` / `0` / `0` | Plain setting |
| `LOCAL_SIGN_IN` / `BREAK_GLASS_ACCOUNTS` | `all`, or restrict local passwords to the named break-glass accounts when everyone else signs in through the directory (OIDC with the provider's MFA) | `all` / `admin` | Plain setting |
| `DEFAULT_ADMIN_FORCE_CHANGE` | The first administrator must replace a supplied password at first sign-in. Default `true` in production | `true` | Plain setting |
| `AD_AUTH_ENABLED` / `AD_ALLOWED_DOMAINS` | Windows / Active Directory sign-in. **Off by default**; name the accepted domains when on | `false` | Plain setting |
| `AD_LDAP_URL` / `AD_LDAP_CA_BUNDLE` / `AD_LDAP_BASE_DN` / `AD_LDAP_ALLOW_INSECURE` | Directory sign-in over LDAP on non-Windows hosts (needs `requirements-ldap.txt`). `ldaps://` with a verified certificate unless the last one is `true` | (empty) / `false` | Plain setting |
| `AGENT_ALLOWED_HOSTS` / `AGENT_SECRETS` / `AGENT_HOSTNAMES` | Remote agents jobs may be sent to, each agent's own secret, and (on an agent) the names it answers to. A job to an unlisted host is refused unless `AGENT_ALLOW_UNLISTED_HOSTS=true` | (empty) | `AGENT_SECRETS`: **Secret store** |
| `AGENT_ALLOW_LEGACY_HEADER` / `AGENT_SIGNATURE_WINDOW_SECONDS` / `AGENT_INSECURE_HTTP_HOSTS` | Accept the old plain-secret header from an un-upgraded primary (transition only); how old a signed request may be; agents that may be reached over plain HTTP (labs) | `false` / `90` / (empty) | Plain setting |
| `SSH_HOST_KEY_POLICY` / `SSH_KNOWN_HOSTS_FILE` | `yes` = an SSH target's host key must already be known (default in production); `accept-new` = trust on first contact | `yes` | Plain setting |
| `JOB_SCRIPT_ROOTS` / `JOB_PATH_ROOTS` / `JOB_ALLOW_INLINE_SCRIPTS` | Folders scripts may be run from; folders the server may use as working, watch and archive folders; whether scripts typed into a job are allowed | (empty = any) / (empty) / `true` | Plain setting |
| `JOB_ALLOW_SECRETS_IN_ARGUMENTS` | Allow `{{CRED:name:secret}}` in arguments or script paths (visible on the command line). Default `false`: read the `NEXUS_CRED_*` environment variables instead | `false` | Plain setting |
| `JOB_MAX_MEMORY_MB` / `JOB_MAX_PROCESSES` | Limits for one job's process tree (`0` = none) | `0` / `0` | Plain setting |
| `FILE_WATCH_SETTLE_SECONDS` / `FILE_WATCH_BATCH_SIZE` | A watched file must be unchanged this long before it triggers; most files handled per pass | `10` / `200` | Plain setting |
| `ALERT_INCLUDE_OUTPUT` / `ALERT_ALLOWED_DOMAINS` / `ALERT_ON_SKIPPED_RUNS` | Whether failure e-mails carry job output (default `false` in production); domains alerts may be sent to; alert on skipped runs | `false` / (empty = any) / `false` | Plain setting |
| `ENCRYPTION_MASTER_KEY_PREVIOUS` / `AUTH_SECRET_KEY_PREVIOUS` | The previous key during a rotation (`python -m app.vault_admin rotate-key`), so old data and sessions stay readable until it completes | (empty) | **Secret store** |
| `MASTER_KEY_DPAPI_SCOPE` | Windows: `machine` (default) or `user` (only the service account can unwrap the key) | `machine` | Plain setting |
| `DATABASE_URL` | PostgreSQL connection string (contains the password). Over a network always with verified TLS | GCP: `postgresql+psycopg2://user:pw@/db?host=/cloudsql/CONN`<br/>AWS: `postgresql+psycopg2://user:pw@rds-host:5432/db?sslmode=verify-full&sslrootcert=/app/ca/rds-global-bundle.pem` | **Secret store** |
| `ENCRYPTION_MASTER_KEY` | Encrypts stored credentials. Must stay the same for the life of the database; the server refuses to start when stored credentials exist and the key is missing or wrong | 32 random bytes, URL-safe base64 | **Secret store** (containers); DPAPI-wrapped in `.env` (Windows). **Escrow the RAW key** (`python -m app.vault_admin export-key`): the DPAPI-wrapped value only opens on the server that made it |
| `AUTH_SECRET_KEY` | Signs session tokens | Long random string | **Secret store** (containers); generated automatically on Windows |
| `DEFAULT_ADMIN_PASSWORD` | Password for the first `admin` account. Used only while the database has no users; weak or well-known values are ignored, and a new password must be chosen at the first sign-in | Random, 12+ characters | **Secret store** (containers), detached and deleted after the first sign-in. On Windows leave blank: a random one is written to `.initial_admin_password.txt` |
| `APP_NAME` | Display name in header and logs | `Cloud Job Scheduler` | Plain setting |
| `HOST` / `PORT` | Bind address and listening port | `0.0.0.0` / `8080` | Plain setting |
| `POWERSHELL_PATH` | Path to PowerShell | `/usr/bin/pwsh` (container), `powershell.exe` or `pwsh` (Windows) | Plain setting |
| `SCHEDULER_CHECK_INTERVAL_SECONDS` | Scheduler loop cadence | `5` | Plain setting |
| `MAX_CONCURRENT_JOBS` | Most jobs running at once | `10` | Plain setting |
| `DEFAULT_JOB_TIMEOUT_SECONDS` | Default time limit before a job's process tree is killed | `3600` | Plain setting |
| `MAX_JOB_OUTPUT_CHARS` | Most characters kept per output stream of a run (0 = no limit) | `2000000` | Plain setting |
| `SECURITY_HEADERS` | Browser protection headers. Turn off only if a proxy in front already sets them | `true` | Plain setting |
| `CORS_ALLOWED_ORIGINS` | Other websites allowed to call the API. Empty = none (the built-in console needs nothing here) | (empty) | Plain setting |
| `SQLITE_WAL` | SQLite only: write-ahead logging. Set `false` if the database file is on a network share | `true` | Plain setting |

Do not use SQLite in a container: the file is lost when the container is replaced.

**Upgrading an existing deployment to 2.5.0** changes several defaults (sign-in, AD sign-in, agents, SSH host keys, secrets in arguments, alert e-mails, file-trigger timing). The list, and what the upgrade scripts keep at the old value for you, is in [`WINDOWS_SERVER_INSTALLATION_GUIDE.md`](WINDOWS_SERVER_INSTALLATION_GUIDE.md), section 5, "What changes when you upgrade to 2.5.0". On a container deployment nothing is preserved automatically: set the values you need in the service's environment before deploying the new image.

---

## 6. Security Checklist: Sign-In, Secrets, Network & TLS

1. **Sign-in is on.** It is on unless `AUTH_REQUIRED=false` is written explicitly, and with it off the server listens on the machine itself only. Choose a new `admin` password at the first sign-in, then create named users and API keys.
2. **Secrets are in a secret store** (Secret Manager / Secrets Manager), not in plain environment variables, task definitions, instance metadata or scripts, bound to a specific version. The first-admin password is detached and deleted after the first sign-in.
3. **The RAW vault master key is escrowed** somewhere outside the deployment, and a restore has been tried (section 7). Losing it means re-entering every stored credential.
4. **Exactly one instance** runs against the database (section 1.1), with CPU always allocated on Cloud Run.
5. **The network is narrow.**
   - Console: behind an identity-aware front door (IAP on GCP, an ALB with OIDC on AWS) or reachable only from your network / VPN. A VM has no public address; RDP goes through IAP or SSM.
   - Database: private. On GCP use the Cloud SQL socket (`/cloudsql/CONNECTION_NAME`) or the Auth Proxy; on AWS allow port `5432` only from the scheduler's security group and connect with `sslmode=verify-full`.
6. **TLS is in front of the console, and the app knows who its proxy is.**
   - **GCP Cloud Run:** HTTPS is automatic; `TLS_TERMINATED_BY_PROXY=true`, `TRUSTED_PROXY_IPS=*`.
   - **AWS:** an Application Load Balancer with an ACM certificate; `TRUSTED_PROXY_IPS` = its subnets.
   - **Windows VM / EC2:** `enable_https_windows.ps1`, an IIS reverse proxy, or a cloud load balancer. The app adds HSTS when it is served over HTTPS.
   - Never set `TLS_TERMINATED_BY_PROXY=true` without `TRUSTED_PROXY_IPS` on a host whose port other machines can reach: the app would serve plain HTTP to them.
7. **Least privilege.**
   - A dedicated runtime service account or task role with only what it needs (database client, read its own secrets). The scripts refuse the default Compute Engine account.
   - An application database user that owns `scheduler_db`, not the database administrator account.
   - The container image runs as an unprivileged user that cannot write the program files; do not override that.
8. **Jobs are kept away from the server's keys.**
   - **Containers (Cloud Run, ECS, Docker): no job isolation exists.** Keep `JOB_RUN_AS_REQUIRED=true` and run jobs on remote workers. If you allow local jobs, everyone who may write or approve a job can read every vault secret: say so in your control description.
   - **Windows:** the service runs under a dedicated non-administrator account, the install folder is locked down, jobs run as a separate job account (`JOB_DEFAULT_RUN_AS_CREDENTIAL`), `JOB_ENV_MODE=allowlist`. The installer does this; the console shows what is still open under *Vault & Access Control > Job isolation*.
9. **Changes are controlled.** `JOB_CHANGE_APPROVAL_REQUIRED=true`; releases are built from a reviewed commit by the pipeline (`.github/workflows/ci.yml`, `gcp/cloudbuild.yaml` with trigger approval), images and packages carry the commit, and `/health` shows which build is running.
10. **Someone is told when it breaks.** `SECURITY_ALERT_TO` and `SMTP_FALLBACK_TO` are set; the platform watches `/health` (section 7).

### Branch protection checklist (what the repository cannot enforce by itself)

`CODEOWNERS` (repository root) names who must review security-sensitive paths, and `.github/workflows/ci.yml` and `gcp/cloudbuild.yaml` run the checks. **Whether a merge is actually blocked is a GitHub setting, not something a file in the repository can force.** An administrator must switch these on once for `main` (and the release branch), under Settings > Branches (or Rulesets), and re-check them after any change of organization or repository ownership:

- [ ] Require a pull request before merging, with at least 1 approving review (2 for the security-sensitive paths if your control requires it).
- [ ] Require review from Code Owners, and replace the placeholder teams in `CODEOWNERS` with real ones.
- [ ] Dismiss stale approvals when new commits are pushed; require approval of the most recent push by someone other than the pusher.
- [ ] Require status checks to pass, and mark as required: `tests`, `script-checks`, `dependency-audit`, `static-analysis`, `secret-scan`, `container-image`. Require the branch to be up to date.
- [ ] Require signed commits and a linear history (optional, recommended).
- [ ] Block force pushes and branch deletion; do not allow bypass, including for administrators.
- [ ] Restrict who can push to the release branch and who can edit the Cloud Build trigger; keep "Require approval before build executes" on the trigger.
- [ ] Set the `_PYTHON_IMAGE` trigger substitution to the base image pinned by digest; `gcp/cloudbuild.yaml` refuses to build without it.

### What CI covers beyond the offline suite

- `postgres-smoke` runs `test_remaining_postgres_smoke.py` against a PostgreSQL service container (schema creation, `init_db` twice, a run with an out-of-range exit code and NUL characters in its output). The rest of the offline suite uses a temporary SQLite database, so it is not run on PostgreSQL. Locally: set `NEXUS_TEST_POSTGRES_URL` to an empty, disposable database.
- `mypy` type-checks `app/` (`mypy.ini`) as an advisory job (`continue-on-error`); do not make it a required check until the findings are cleared.
- The tests are standalone scripts run by `run_tests.py`, not pytest modules, so pytest collection is deliberately not used.
- `battery_tests.py` (the live battery) is **not** in CI: it drives a running server at `http://localhost:8080` and needs an administrator sign-in, so it cannot run without credentials. Run it by hand against a staging server after a deploy.

---

## 7. Backup, Recovery and Monitoring

**What must be backed up:** (1) the database: it holds the job definitions, the audit trail, the run ledger and the encrypted vault; (2) the RAW vault master key, kept somewhere else: a database backup without it cannot decrypt a single credential; (3) script files that live on disk rather than inline in jobs.

| Platform | Database backup | Recovery point / time to aim for |
| :--- | :--- | :--- |
| Cloud SQL (scripts in this guide) | Daily automated backup kept 14 days, point-in-time recovery (7 days of logs), regional standby, deletion protection | RPO: minutes (point-in-time). RTO: about 1 hour (clone or restore the instance, redeploy the service) |
| Amazon RDS (section 3.2) | `--backup-retention-period 14`, Multi-AZ, storage encryption, deletion protection | The same |
| Windows server / Docker host | `scripts/backup_database.py` nightly (see the Windows guide, section 5) | RPO: one day unless run more often. RTO: about 2 hours on a new server |

**Restore test (do it once before go-live and then at least yearly, and write down the date and result):**
1. Restore the database to a NEW instance (Cloud SQL: `gcloud sql instances clone` or a point-in-time restore; RDS: `restore-db-instance-to-point-in-time`; file backups: `pg_restore` or copy the SQLite file).
2. Start a second, isolated copy of the server against it with the escrowed master key as `ENCRYPTION_MASTER_KEY` and with every job paused (or the scheduler's network access to targets blocked).
3. Run `python -m app.vault_admin check`: it must report that every stored credential decrypts. Sign in, open the audit trail and run *Verify* on the audit chain.
4. Destroy the test copy.

**Cloud SQL on a Windows VM (`gcp/deploy-gce-windows.ps1`).** The script creates the instance with the same settings as the Cloud Run script (daily backups kept 14 days, point-in-time recovery, regional standby unless `-DbPilot`, encrypted connections only, deletion protection), so the table above applies to both. To restore, clone the instance to a point in time (`gcloud sql instances clone SOURCE NEW --point-in-time=<UTC time>`), point a second VM's `DATABASE_URL` at the clone, and follow the restore test above.

**Append-only audit tables at the database (PostgreSQL).** The application's hash chains detect an edited or removed audit, run-ledger or job-version row; a database role that cannot change those rows at all prevents it. The table owner and superusers can always change a table, so the account the server connects with must NOT own these tables. Run once as an administrator, after the server has started once against the database (it creates the tables) and with the table owner being a separate, rarely used role (here `nexus_owner`; if the tables were created by `scheduler_app`, run `ALTER TABLE ... OWNER TO nexus_owner` for each table first, and run upgrades with the owner role):
```sql
-- The server's runtime role: can add rows and read them; cannot delete, and can change only the columns the
-- application itself must fill in afterwards (the chain position and hash, the outside-copy mark).
REVOKE UPDATE, DELETE, TRUNCATE ON audit_logs, run_ledger, job_revisions, config_revisions FROM scheduler_app;
GRANT  SELECT, INSERT ON audit_logs, run_ledger, job_revisions, config_revisions TO scheduler_app;
GRANT  UPDATE (chain_index, prev_hash, row_hash, chain_keyed, exported_at) ON audit_logs, run_ledger TO scheduler_app;
GRANT  UPDATE (chain_index, prev_hash, row_hash, chain_keyed, redacted_at, redacted_by, snapshot) ON job_revisions TO scheduler_app;
```
The server also installs a trigger on `job_revisions` that refuses DELETE and any UPDATE except to `snapshot`, `redacted_at` and `redacted_by` (and, once, the chain columns of a row not yet sealed). It is created when the server starts as the table owner; a restricted role cannot create it, so run one start (or upgrade) as the owner role. The trigger does not stop the owner or a superuser, who can drop it; the chain still reports what they change.

**Encrypting run output (optional).** `RUN_OUTPUT_ENCRYPTION=true` encrypts run stdout, stderr and prompt values (`job_runs`) with the vault master key. Rows written before or after switching it stay readable. While it is on: SQL cannot search that text (no `LIKE`/reporting over output), stored output is about 40% larger, long runs rewrite their whole output at each live sync instead of appending, and losing the master key loses the output. Script text, arguments and variables are not covered (use the vault); keep disk or database encryption (BitLocker / CMEK) as the baseline.

Limits to plan for: pruning the run ledger after `RUN_LEDGER_RETENTION_DAYS` deletes rows, so run that with a separate maintenance role that has `DELETE` on `run_ledger` (set `RUN_LEDGER_RETENTION_DAYS=0` for the server and prune on a schedule with that role), and administrators' *redact* actions on job versions need the `snapshot` column grant above. Give your security team, not the application account, ownership of these tables, and send PostgreSQL's own audit log (pgAudit) to the SIEM. Test the grants on the restore-test copy first.

**Monitoring.** `/health` answers HTTP 200 with `"status": "ok"` only when the database is reachable, start-up completed and the scheduler loop is turning; otherwise 503 with the reasons. Point the platform at it:
- **AWS:** the target group health check (section 3.2 step 5) plus a CloudWatch alarm on `UnHealthyHostCount >= 1`.
- **Cloud Run behind IAP:** an outside uptime check cannot pass IAP without an identity. Create a log-based alert on the service's logs for `severity>=ERROR` and on the text `Scheduler lease LOST`, and set `SECURITY_ALERT_TO` so the application mails the events itself.
- **Windows VM / server:** an uptime probe from your monitoring system against `https://<server>:8080/health` (expect 200 and `"status":"ok"`), and forward the *Application* event log source `NexusOrchestrator` (the audit trail's copy) and `logs\audit\nexus_audit.jsonl` to your SIEM.
