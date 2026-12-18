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

1. **Enable required Google Cloud APIs**:
   ```bash
   gcloud services enable run.googleapis.com sqladmin.googleapis.com cloudbuild.googleapis.com secretmanager.googleapis.com
   ```

2. **Create a Cloud SQL for PostgreSQL instance**:
   ```bash
   gcloud sql instances create scheduler-postgres \
       --database-version=POSTGRES_15 \
       --tier=db-f1-micro \
       --region=us-central1

   # Create the database and user
   gcloud sql databases create scheduler_db --instance=scheduler-postgres
   gcloud sql users create scheduler_user --instance=scheduler-postgres --password=YOUR_SECURE_PASSWORD
   ```

3. **Get the Cloud SQL Connection Name**:
   ```bash
   gcloud sql instances describe scheduler-postgres --format="value(connectionName)"
   # Output format: PROJECT_ID:REGION:INSTANCE_NAME
   ```

4. **Build and push Docker image with Cloud Build**:
   ```bash
   gcloud builds submit --tag gcr.io/YOUR_PROJECT_ID/cloud-job-scheduler -f gcp/Dockerfile .
   ```

5. **Deploy to Cloud Run with Cloud SQL connection**:
   ```bash
   gcloud run deploy cloud-job-scheduler \
       --image gcr.io/YOUR_PROJECT_ID/cloud-job-scheduler:latest \
       --region us-central1 \
       --platform managed \
       --allow-unauthenticated \
       --add-cloudsql-instances YOUR_PROJECT_ID:us-central1:scheduler-postgres \
       --set-env-vars "DATABASE_URL=postgresql+psycopg2://scheduler_user:YOUR_SECURE_PASSWORD@/scheduler_db?host=/cloudsql/YOUR_PROJECT_ID:us-central1:scheduler-postgres,APP_ENV=production" \
       --memory 1Gi \
       --cpu 1
   ```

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
