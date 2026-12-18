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

> **Read this first.** Three rules apply to every cloud deployment in this guide:
> 1. **Sign-in must be on.** With `APP_ENV=production` it is on by default (`AUTH_REQUIRED=true`). The console can run scripts on the server, so never expose it with sign-in off.
> 2. **Keep four values in a secret store, not in plain environment variables:** the database URL, the vault master key, the session signing key and the first admin password. Without a fixed master key, every restart of a container makes all stored credentials unreadable.
> 3. **Run exactly one instance** (section 1.1).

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

The script is safe to re-run (it never replaces an existing secret or database). It:

1. Enables the Cloud Run, Cloud SQL, Cloud Build, Secret Manager and Identity-Aware Proxy APIs.
2. Creates the Cloud SQL instance `scheduler-postgres`, database `scheduler_db` and user `scheduler_user` with a random password, if they do not exist. **The default size is a pilot size** (`POSTGRES_15`, `db-f1-micro`); for production, create the instance yourself first at the size from section 1, or resize it afterwards.
3. Builds the image from `gcp/Dockerfile` with Cloud Build. The container runs as an unprivileged user.
4. Creates these Secret Manager secrets if missing, and lets the Cloud Run service account read them:

   | Secret | Becomes | Purpose |
   | :--- | :--- | :--- |
   | `scheduler-database-url` | `DATABASE_URL` | Connection string, including the database password |
   | `scheduler-master-key` | `ENCRYPTION_MASTER_KEY` | Encrypts every stored credential. **Back this up.** If it is lost, stored credentials cannot be recovered |
   | `scheduler-auth-key` | `AUTH_SECRET_KEY` | Signs session tokens; without a fixed key everyone is signed out on each restart |
   | `scheduler-admin-password` | `DEFAULT_ADMIN_PASSWORD` | First `admin` sign-in. Used only while the database has no users |
   | `scheduler-db-password` | (not passed to the app) | Lets a re-run rebuild the database URL |

5. Deploys one always-on instance behind Identity-Aware Proxy: `--no-allow-unauthenticated --iap --min-instances=1 --max-instances=1 --no-cpu-throttling`, with `APP_ENV=production` and `AUTH_REQUIRED=true`.

**First sign-in:** user `admin`, password from:
```bash
gcloud secrets versions access latest --secret=scheduler-admin-password --project=company-jobscheduler-prod
```
Change it after signing in. The password is not written to Cloud Logging.

Things to know:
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

```bash
PROJECT_ID="company-jobscheduler-prod"
REGION="us-central1"
INSTANCE_NAME="scheduler-postgres-prod"
gcloud config set project $PROJECT_ID

# 1. Database (production size). Generated passwords: never type one into a script or shell history.
DB_PASSWORD=$(openssl rand -hex 24)
gcloud sql instances create $INSTANCE_NAME --database-version=POSTGRES_16 --tier=db-custom-2-7680 --region=$REGION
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

# 4. Build
gcloud artifacts repositories create scheduler-repo --repository-format=docker --location=$REGION
IMAGE="${REGION}-docker.pkg.dev/${PROJECT_ID}/scheduler-repo/jobscheduler:latest"
gcloud builds submit --config gcp/cloudbuild.build.yaml --substitutions "_IMAGE=${IMAGE}" .

# 5. Deploy: one always-on instance, behind Identity-Aware Proxy, secrets from Secret Manager
gcloud services enable iap.googleapis.com
gcloud run deploy jobscheduler-app \
  --image $IMAGE --region $REGION --platform managed \
  --no-allow-unauthenticated --iap \
  --service-account "$RUN_SA" \
  --add-cloudsql-instances $INSTANCE_CONN \
  --set-env-vars "APP_ENV=production,AUTH_REQUIRED=true,TLS_TERMINATED_BY_PROXY=true,PORT=8080" \
  --set-secrets "DATABASE_URL=scheduler-database-url:latest,ENCRYPTION_MASTER_KEY=scheduler-master-key:latest,AUTH_SECRET_KEY=scheduler-auth-key:latest,DEFAULT_ADMIN_PASSWORD=scheduler-admin-password:latest" \
  --min-instances 1 --max-instances 1 --no-cpu-throttling \
  --cpu 2 --memory 4Gi

# 6. Let IAP call the service, then let your people through IAP
PROJECT_NUMBER=$(gcloud projects describe $PROJECT_ID --format='value(projectNumber)')
gcloud run services add-iam-policy-binding jobscheduler-app --region $REGION \
  --member="serviceAccount:service-${PROJECT_NUMBER}@gcp-sa-iap.iam.gserviceaccount.com" --role="roles/run.invoker"
gcloud iap web add-iam-policy-binding --region=$REGION --resource-type=cloud-run --service=jobscheduler-app \
  --member="group:nexus-users@example.com" --role="roles/iap.httpsResourceAccessor"
```

#### Continuous deployment with Cloud Build

`gcp/cloudbuild.yaml` builds the image and redeploys with the same flags. It expects the four secrets above to exist already, so run the deploy script (or the manual steps) once first. Set the `_CLOUD_SQL_INSTANCE` substitution to the instance connection name (`project:region:instance`). The Cloud Build service account needs `roles/run.admin` and `roles/iam.serviceAccountUser`.

---

### 2.3 Option B: GCE Windows Server VM
*Best for: Windows Batch (`.bat`), native `cmd.exe`, Windows PowerShell 5.1, and scripts that use Active Directory accounts or Windows shares.*

#### Recommended: the bundled deploy script

```powershell
.\gcp\deploy-gce-windows.ps1 `
  -ProjectId company-jobscheduler-prod `
  -AllowedSourceRanges "203.0.113.0/24"
```

**`-AllowedSourceRanges` is required.** It is the list of networks (comma-separated CIDR ranges, for example your office or VPN range) allowed to reach port 8080. The console can run scripts on the VM, so the script refuses to open it to the whole internet unless you pass `0.0.0.0/0` yourself.

Other parameters: `-Zone` (default `us-central1-a`), `-Region`, `-InstanceName` (`jobscheduler-win-server`), `-MachineType` (default `e2-medium`, a pilot size; use `e2-standard-4` or larger for production), `-SqlInstanceName`, `-DbName`, `-DbUser`.

The script:

1. Creates the Cloud SQL instance, database and user if missing (same pilot defaults as Option A).
2. Stores the database password in the Secret Manager secret `scheduler-db-password`. It is **not** placed in instance metadata; the VM reads it at first boot with its own service account.
3. Packages this folder, uploads it to Cloud Storage, and creates a Windows Server 2022 VM whose first-boot script (`gcp/windows-bootstrap.ps1`) installs Python and the Cloud SQL Auth Proxy, writes `C:\JobScheduler\.env` with `AUTH_REQUIRED=true`, and registers the scheduler to start at boot. An existing `.env` is never overwritten on later boots.
4. Creates the firewall rule `allow-jobscheduler-8080` limited to your source ranges.

Watch the first boot (it takes several minutes):
```powershell
gcloud compute instances get-serial-port-output jobscheduler-win-server --zone=us-central1-a
```

**First sign-in:** connect by RDP (`gcloud compute reset-windows-password jobscheduler-win-server --zone=us-central1-a` creates a Windows login), then read `C:\JobScheduler\.initial_admin_password.txt`. Sign in as `admin`, change the password, and delete the file.

After it is up:
- **Back up the vault master key.** It is created on the VM in `C:\JobScheduler` (`.master.key`, or `ENCRYPTION_MASTER_KEY` in `.env`). Without it, stored credentials cannot be read after a rebuild.
- **The console is not reachable from other machines until HTTPS is on.** Without a certificate the service listens on `127.0.0.1` only (jobs still run). Over RDP, run `C:\JobScheduler\enable_https_windows.ps1`, restart the `CloudJobScheduler` scheduled task, and browse to `https://<VM address>:8080`; or put a Google HTTPS load balancer or IAP in front and set `TLS_TERMINATED_BY_PROXY=true` in `C:\JobScheduler\.env`. Keep the firewall source ranges narrow either way.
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

There is no bundled script for AWS; these are the manual steps. They have the same three rules as GCP: sign-in on, secrets in a secret store, exactly one task.

#### Step 1: Create the RDS PostgreSQL database (private)
```bash
AWS_REGION="us-east-1"
DB_PASS=$(openssl rand -hex 24)   # generated; hex is safe inside a database URL

aws rds create-db-instance \
  --db-instance-identifier scheduler-rds-prod \
  --db-instance-class db.t4g.small \
  --engine postgres \
  --engine-version 16 \
  --allocated-storage 20 \
  --master-username scheduler_admin \
  --master-user-password "$DB_PASS" \
  --db-name scheduler_db \
  --backup-retention-period 7 \
  --no-publicly-accessible \
  --vpc-security-group-ids "<DB_SECURITY_GROUP_ID>" \
  --region $AWS_REGION

# When it is available:
RDS_ENDPOINT=$(aws rds describe-db-instances --db-instance-identifier scheduler-rds-prod \
  --query "DBInstances[0].Endpoint.Address" --output text --region $AWS_REGION)
```
The database security group should allow port `5432` **only from the scheduler's security group**, not from the internet.

#### Step 2: Store the four values in AWS Secrets Manager
```bash
DB_URL_ARN=$(aws secretsmanager create-secret --name nexus/database-url --region $AWS_REGION --query ARN --output text \
  --secret-string "postgresql+psycopg2://scheduler_admin:${DB_PASS}@${RDS_ENDPOINT}:5432/scheduler_db")
MASTER_KEY_ARN=$(aws secretsmanager create-secret --name nexus/master-key --region $AWS_REGION --query ARN --output text \
  --secret-string "$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '\n')")
AUTH_KEY_ARN=$(aws secretsmanager create-secret --name nexus/auth-key --region $AWS_REGION --query ARN --output text \
  --secret-string "$(openssl rand -hex 48)")
ADMIN_PW_ARN=$(aws secretsmanager create-secret --name nexus/admin-password --region $AWS_REGION --query ARN --output text \
  --secret-string "$(openssl rand -hex 16)")
echo "$DB_URL_ARN"; echo "$MASTER_KEY_ARN"; echo "$AUTH_KEY_ARN"; echo "$ADMIN_PW_ARN"
```
Keep the four ARNs for step 4. **Back up the master key**: if that secret is deleted, stored credentials cannot be recovered.

The ECS **task execution role** needs permission to read them. Attach a policy like this to `ecsTaskExecutionRole` (in addition to `AmazonECSTaskExecutionRolePolicy`):
```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": "secretsmanager:GetSecretValue",
    "Resource": "arn:aws:secretsmanager:us-east-1:<ACCOUNT_ID>:secret:nexus/*"
  }]
}
```

#### Step 3: Create the ECR repository and push the image
```bash
ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text)
ECR_URI="${ACCOUNT_ID}.dkr.ecr.${AWS_REGION}.amazonaws.com/jobscheduler"

aws ecr create-repository --repository-name jobscheduler --region $AWS_REGION
aws ecr get-login-password --region $AWS_REGION | docker login --username AWS --password-stdin $ECR_URI

# The same Dockerfile as GCP (Python 3.13 + PowerShell pwsh, runs as an unprivileged user)
docker build -t jobscheduler:latest -f gcp/Dockerfile .
docker tag jobscheduler:latest ${ECR_URI}:latest
docker push ${ECR_URI}:latest
```

#### Step 4: Register the ECS task definition
Create `ecs-task-def.json`. Plain settings go in `environment`; the four sensitive values go in `secrets`, using the ARNs from step 2:
```json
{
  "family": "jobscheduler-task",
  "networkMode": "awsvpc",
  "requiresCompatibilities": ["FARGATE"],
  "cpu": "1024",
  "memory": "2048",
  "executionRoleArn": "arn:aws:iam::<ACCOUNT_ID>:role/ecsTaskExecutionRole",
  "containerDefinitions": [
    {
      "name": "jobscheduler",
      "image": "<ACCOUNT_ID>.dkr.ecr.us-east-1.amazonaws.com/jobscheduler:latest",
      "essential": true,
      "portMappings": [{"containerPort": 8080, "protocol": "tcp"}],
      "environment": [
        {"name": "APP_NAME", "value": "Cloud Job Scheduler"},
        {"name": "APP_ENV", "value": "production"},
        {"name": "TLS_TERMINATED_BY_PROXY", "value": "true"},
        {"name": "AUTH_REQUIRED", "value": "true"},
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

#### Step 5: Launch exactly one task
```bash
aws logs create-log-group --log-group-name /ecs/jobscheduler --region $AWS_REGION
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
  --network-configuration "awsvpcConfiguration={subnets=[<SUBNET_ID>],securityGroups=[<APP_SECURITY_GROUP_ID>],assignPublicIp=ENABLED}" \
  --region $AWS_REGION
```
`maximumPercent=100,minimumHealthyPercent=0` makes a redeploy stop the old task before starting the new one, so two never run at once (the console is briefly unavailable during a deploy).

**First sign-in:** user `admin`, password from:
```bash
aws secretsmanager get-secret-value --secret-id nexus/admin-password --query SecretString --output text --region $AWS_REGION
```
Change it after signing in. It is used only while the database has no users, and is not written to CloudWatch Logs.

Things to know:
- **Network:** the app security group should allow port `8080` only from your load balancer or your own network, never `0.0.0.0/0`. For HTTPS, put an Application Load Balancer with an ACM certificate in front and forward to port 8080 (health check path `/health`).
- **`assignPublicIp=ENABLED`** is there so the task can pull its image without a NAT gateway. In a private subnet use VPC endpoints for ECR, Secrets Manager and CloudWatch Logs instead.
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
1. Retrieve the Windows Administrator password and connect by RDP:
   ```bash
   aws ec2 get-password-data --instance-id <INSTANCE_ID> --priv-launch-key YourKeyPair.pem
   ```
2. Install 64-bit Python 3.11–3.13 (and Git if you will clone), then in an elevated PowerShell:
   ```powershell
   # 1. Copy or clone the project to C:\NexusOrchestrator
   git clone <YOUR_REPOSITORY_URL> C:\NexusOrchestrator
   cd C:\NexusOrchestrator

   # 2. Run the installer. It builds .venv, writes .env, opens the firewall port and registers the service.
   .\install_windows_server.ps1 -Port 8080 -DatabaseUrl "postgresql+psycopg2://scheduler_admin:<DB_PASS>@<RDS_ENDPOINT>:5432/scheduler_db"

   # 3. Verify
   Invoke-RestMethod -Uri "http://localhost:8080/health"
   ```

The installer turns sign-in on (`AUTH_REQUIRED=true`) and generates the vault master key into `.env`. Afterwards:
- **First sign-in:** user `admin`, password in `C:\NexusOrchestrator\.initial_admin_password.txt`. Change it, then delete the file.
- **Back up `ENCRYPTION_MASTER_KEY`** from `.env` to your password vault.
- **HTTPS:** run `enable_https_windows.ps1`, or put an Application Load Balancer with an ACM certificate in front.

The full Windows procedure (service account, IIS reverse proxy, upgrades) is in [`WINDOWS_SERVER_INSTALLATION_GUIDE.md`](WINDOWS_SERVER_INSTALLATION_GUIDE.md).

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
   - Granted **Modify** NTFS/SMB permissions on `C:\NexusOrchestrator` and watched corporate UNC paths (`\\fileserver\incoming`).
4. **Database & Firewall:**
   - PostgreSQL 15/16+ (`scheduler_db`) or standalone local SQLite (`scheduler.db`).
   - Inbound TCP `8080` (or `443` via IIS Reverse Proxy with SSL); Outbound TCP `5432` (Postgres), `21`/`22` (FTP/SFTP), `5985`/`5986` (WinRM).

### 4.2 Turnkey Windows Server Installation Steps
```powershell
# 1. Clone or extract repository to C:\NexusOrchestrator (Run in Elevated PowerShell)
git clone git@gitlab.com:nelnet-group3/nexus-orchestrator.git C:\NexusOrchestrator
cd C:\NexusOrchestrator

# 2. Run automated installer (builds .venv, generates the vault master key, turns sign-in on,
#    opens the firewall port & registers the service)
.\install_windows_server.ps1 -Port 8080 -DatabaseUrl "postgresql+psycopg2://scheduler_app:Pass!@pg-host:5432/scheduler_db"

# 3. Verify health
Invoke-RestMethod -Uri "http://localhost:8080/health"
```

First sign-in is `admin` with the password in `.initial_admin_password.txt` in the install folder (delete the file afterwards). Back up `ENCRYPTION_MASTER_KEY` from `.env`.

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
| `NEXUS_ADMIN_PASSWORD` | `DEFAULT_ADMIN_PASSWORD` | First `admin` sign-in; used only while the database has no users. |
| `NEXUS_BIND` (optional) | address the console is published on | Default `127.0.0.1`. |

- Compose stops with a message naming the missing value if any of the four is empty. `gcp/.env` is ignored by git.
- Sign-in is on (`AUTH_REQUIRED=true`). The console is plain HTTP and is published on the host itself only; before setting `NEXUS_BIND=0.0.0.0`, put a reverse proxy with HTTPS in front of it.
- PostgreSQL is not published on the host. Data lives in the `pgdata` volume; `docker compose down -v` deletes it.
- Run one `scheduler` container only (section 1.1).

---

## 5. Environment Variables & Configuration Matrix

All deployments share the same settings. **Where it comes from** matters as much as the value:

| Variable | Description | Typical value | Where it should come from |
| :--- | :--- | :--- | :--- |
| `APP_ENV` | Environment mode. `production` turns sign-in on by default | `production` | Plain setting |
| `AUTH_REQUIRED` | Require sign-in for every request. Defaults to `true` when `APP_ENV=production`; when `false`, anyone who can reach the server is an administrator | `true` | Plain setting |
| `DATABASE_URL` | PostgreSQL connection string (contains the password) | GCP: `postgresql+psycopg2://user:pw@/db?host=/cloudsql/CONN`<br/>AWS: `postgresql+psycopg2://user:pw@rds-host:5432/db` | **Secret store** |
| `ENCRYPTION_MASTER_KEY` | Encrypts stored credentials. Must stay the same for the life of the database | 32 random bytes, URL-safe base64 | **Secret store** (containers); `.env` or DPAPI-protected `.master.key` (Windows). Back it up |
| `AUTH_SECRET_KEY` | Signs session tokens | Long random string | **Secret store** (containers); generated automatically on Windows |
| `DEFAULT_ADMIN_PASSWORD` | Password for the first `admin` account. Used only while the database has no users; weak or well-known values are ignored | Random, 10+ characters | **Secret store** (containers). On Windows leave blank: a random one is written to `.initial_admin_password.txt` |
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

---

## 6. Security Checklist: Sign-In, Secrets, Network & TLS

1. **Sign-in is on.** `AUTH_REQUIRED=true` (the default with `APP_ENV=production`). The server logs a warning at startup if sign-in is off while it listens on a network address. Change the first `admin` password after signing in, then create named users and API keys.
2. **Secrets are in a secret store** (Secret Manager / Secrets Manager), not in plain environment variables, task definitions, instance metadata or scripts. Job scripts do not inherit the server's own secrets.
3. **The vault master key is backed up** somewhere outside the deployment. Losing it means re-entering every stored credential.
4. **Exactly one instance** runs against the database (section 1.1), with CPU always allocated on Cloud Run.
5. **The network is narrow.**
   - Console: reachable only from your network, a VPN, or a load balancer. On a VM, never `0.0.0.0/0`.
   - Database: private. On GCP use the Cloud SQL socket (`/cloudsql/CONNECTION_NAME`) or the Auth Proxy; on AWS allow port `5432` only from the scheduler's security group.
6. **TLS is in front of the console.**
   - **GCP Cloud Run:** HTTPS is automatic, including for custom domains.
   - **AWS:** an Application Load Balancer with an ACM certificate.
   - **Windows VM / EC2:** `enable_https_windows.ps1`, an IIS reverse proxy, or a cloud load balancer. The app adds HSTS when it is served over HTTPS.
7. **Least privilege.**
   - Use a dedicated runtime service account or task role with only what it needs (database client, read its own secrets).
   - Use an application database user limited to `scheduler_db`, not the database administrator account.
   - The container image runs as an unprivileged user; do not override that.
