# Google Cloud Deployment Guide for Job Scheduler

This guide explains how to deploy the **Cloud Job Scheduler** to **Google Cloud Platform (GCP)** using **PostgreSQL** as the database.

---

## Architectural Choices on Google Cloud

Depending on the nature of your scripts, you have two optimal architectures:

```
┌─────────────────────────────────────────────────────────────────────────────┐
│ OPTION A: Google Cloud Run (Containerized, Fully Managed)                   │
│                                                                             │
│  [User / Web UI] ──> [Google Cloud Run Container]                           │
│                      - Python 3.13                                          │
│                      - PowerShell Core (pwsh) for Linux                     │
│                      - Cloud SQL Auth Proxy Socket                          │
│                                  │                                          │
│                                  ▼                                          │
│                      [Google Cloud SQL (PostgreSQL)]                        │
│                                                                             │
│  Best for: PowerShell Core (.ps1) scripts, Python (.py) scripts,            │
│            serverless auto-scaling, and lowest cost.                        │
└─────────────────────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────────────────────┐
│ OPTION B: Google Compute Engine Windows VM (Native Windows)                 │
│                                                                             │
│  [User / Web UI] ──> [GCE Windows Server 2022 VM]                           │
│                      - Native Windows CMD (cmd.exe)                         │
│                      - Native Windows PowerShell (powershell.exe & pwsh)    │
│                      - Python 3.13                                          │
│                                  │                                          │
│                                  ▼                                          │
│                      [Google Cloud SQL (PostgreSQL)]                        │
│                                                                             │
│  Best for: Legacy Windows Batch (.bat) scripts that require cmd.exe and     │
│            Windows-specific binaries/drives, plus PowerShell and Python.    │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## Option A: Deploying to Google Cloud Run + Cloud SQL PostgreSQL

### Prerequisites
- Google Cloud SDK (`gcloud` CLI) installed and authenticated:
  ```bash
  gcloud auth login
  gcloud config set project YOUR_PROJECT_ID
  ```

### 1-Click Automated Deployment
Run the automated deployment script:
- **From Windows PowerShell**:
  ```powershell
  .\gcp\deploy-cloud-run.ps1 -ProjectId "YOUR_PROJECT_ID" -Region "us-central1"
  ```
- **From Linux/macOS Bash**:
  ```bash
  chmod +x gcp/deploy-cloud-run.sh
  ./gcp/deploy-cloud-run.sh
  ```

### Manual Step-by-Step Instructions

These are the same steps the script performs. The four sensitive values go into Secret Manager, never into `--set-env-vars`, where anyone who can view the service could read them. For production sizing see `CLOUD_DEPLOYMENT_GUIDE_GCP_AWS.md`, section 2.2.

1. **Set the project and enable the APIs**:
   ```bash
   PROJECT_ID="YOUR_PROJECT_ID"
   REGION="us-central1"
   gcloud config set project "$PROJECT_ID"
   gcloud services enable run.googleapis.com sqladmin.googleapis.com cloudbuild.googleapis.com secretmanager.googleapis.com
   ```

2. **Create the Cloud SQL for PostgreSQL instance, database and user** (pilot size; the password is generated, never typed):
   ```bash
   DB_PASSWORD=$(openssl rand -hex 24)
   gcloud sql instances create scheduler-postgres \
       --database-version=POSTGRES_15 \
       --tier=db-f1-micro \
       --region="$REGION"
   gcloud sql databases create scheduler_db --instance=scheduler-postgres
   gcloud sql users create scheduler_user --instance=scheduler-postgres --password="$DB_PASSWORD"
   INSTANCE_CONN=$(gcloud sql instances describe scheduler-postgres --format="value(connectionName)")
   ```

3. **Store the four values in Secret Manager** (same secret names the script and `cloudbuild.yaml` use):
   ```bash
   printf '%s' "postgresql+psycopg2://scheduler_user:${DB_PASSWORD}@/scheduler_db?host=/cloudsql/${INSTANCE_CONN}" \
       | gcloud secrets create scheduler-database-url --data-file=-
   openssl rand -base64 32 | tr '+/' '-_' | tr -d '\n' | gcloud secrets create scheduler-master-key --data-file=-
   openssl rand -hex 48 | tr -d '\n' | gcloud secrets create scheduler-auth-key --data-file=-
   openssl rand -hex 16 | tr -d '\n' | gcloud secrets create scheduler-admin-password --data-file=-
   ```
   Back up `scheduler-master-key`: it encrypts every stored credential, and they cannot be recovered without it.

4. **Create a dedicated service account for the service, and let it read the secrets and reach the database** (job scripts run with this identity, so do not use the default Compute Engine account):
   ```bash
   RUN_SA="nexus-scheduler@${PROJECT_ID}.iam.gserviceaccount.com"
   gcloud iam service-accounts create nexus-scheduler --display-name="NexusOrchestrator Cloud Run runtime"
   sleep 15   # a new service account takes a few seconds to become usable
   for S in scheduler-database-url scheduler-master-key scheduler-auth-key scheduler-admin-password; do
       gcloud secrets add-iam-policy-binding "$S" --member="serviceAccount:${RUN_SA}" --role="roles/secretmanager.secretAccessor"
   done
   gcloud projects add-iam-policy-binding "$PROJECT_ID" --member="serviceAccount:${RUN_SA}" --role="roles/cloudsql.client"
   ```

5. **Build and push the image with Cloud Build** (run from the repository root):
   ```bash
   IMAGE="gcr.io/${PROJECT_ID}/cloud-job-scheduler:latest"
   gcloud builds submit --config gcp/cloudbuild.build.yaml --substitutions "_IMAGE=${IMAGE}" .
   ```

6. **Deploy to Cloud Run**: one always-on instance, behind Identity-Aware Proxy, secrets from Secret Manager:
   ```bash
   gcloud services enable iap.googleapis.com
   gcloud run deploy cloud-job-scheduler \
       --image "$IMAGE" \
       --region "$REGION" \
       --platform managed \
       --no-allow-unauthenticated --iap \
       --service-account "$RUN_SA" \
       --add-cloudsql-instances "$INSTANCE_CONN" \
       --set-env-vars "APP_ENV=production,AUTH_REQUIRED=true,TLS_TERMINATED_BY_PROXY=true" \
       --set-secrets "DATABASE_URL=scheduler-database-url:latest,ENCRYPTION_MASTER_KEY=scheduler-master-key:latest,AUTH_SECRET_KEY=scheduler-auth-key:latest,DEFAULT_ADMIN_PASSWORD=scheduler-admin-password:latest" \
       --min-instances 1 --max-instances 1 --no-cpu-throttling \
       --memory 1Gi \
       --cpu 1
   ```

7. **Let Identity-Aware Proxy call the service, then let your people through it** (nobody can open the console until a member is added):
   ```bash
   PROJECT_NUMBER=$(gcloud projects describe "$PROJECT_ID" --format='value(projectNumber)')
   gcloud run services add-iam-policy-binding cloud-job-scheduler --region "$REGION" \
       --member="serviceAccount:service-${PROJECT_NUMBER}@gcp-sa-iap.iam.gserviceaccount.com" --role="roles/run.invoker"
   gcloud iap web add-iam-policy-binding --region="$REGION" --resource-type=cloud-run --service=cloud-job-scheduler \
       --member="group:nexus-users@example.com" --role="roles/iap.httpsResourceAccessor"
   ```

8. **Sign in** as `admin` with the generated password, then change it:
   ```bash
   gcloud secrets versions access latest --secret=scheduler-admin-password
   ```

Notes:
- The console sits behind Identity-Aware Proxy: people sign in with Google first, then with their NexusOrchestrator account. Programs that call the API with an API key must also present a Google identity that IAP allows. The deploy scripts take the members to allow (`IAP_ACCESS_MEMBERS`, `-IapAccessMembers`) and have an explicit opt-out for a public URL (`ALLOW_PUBLIC=true`, `-AllowPublic`), which is not for production.
- Keep exactly one instance with `--no-cpu-throttling`. The scheduler runs inside the web process: two instances run every job twice, and a throttled CPU stops schedules firing between web requests.
- The container's disk is temporary. Keep scripts inline in the job, which stores them in the database.

---

## Option B: Deploying to Google Compute Engine (Windows Server VM)

If your `.bat` scripts rely on native Windows `cmd.exe` commands, drive letters, or Windows-specific COM/ActiveDirectory objects, deploy on a Windows Server VM:

1. **Run the provisioning script**:
   ```powershell
   .\gcp\deploy-gce-windows.ps1 -ProjectId "YOUR_PROJECT_ID" -Zone "us-central1-a"
   ```

2. **Connect via RDP or GCP Console**, and inside PowerShell:
   ```powershell
   git clone <YOUR_REPO_URL> C:\JobScheduler
   cd C:\JobScheduler
   python -m venv .venv
   .\.venv\Scripts\pip install -r requirements.txt
   
   # Set your Cloud SQL or external PostgreSQL connection string in .env
   Set-Content .env "DATABASE_URL=postgresql+psycopg2://scheduler_user:password@<CLOUDSQL_IP>:5432/scheduler_db"
   
   # Start as a background service or run directly:
   .\.venv\Scripts\python.exe run.py
   ```

---

## Local Development with PostgreSQL (Docker Compose)

To run both PostgreSQL and the Job Scheduler locally in Docker before cloud deployment:

```bash
cd gcp
cp .env.example .env      # then fill in the four values; the file shows how to generate them
docker compose up -d --build
```

- Compose refuses to start until `gcp/.env` holds a database password, the vault master key, the session signing key and the first admin password. `gcp/.env` is ignored by git.
- Open `http://localhost:8080` and sign in as `admin` with the `NEXUS_ADMIN_PASSWORD` you set.
- The console is published on this machine only (`127.0.0.1`). Set `NEXUS_BIND=0.0.0.0` in `gcp/.env` to allow other machines, after putting HTTPS in front of it.
- PostgreSQL is created and persisted in the `pgdata` volume. It is not published on the host; use `docker compose exec postgres psql -U scheduler_user scheduler_db` to inspect it.
- Keep a copy of `NEXUS_MASTER_KEY`: stored credentials cannot be read without it.
- Run one `scheduler` container only.
