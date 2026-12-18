#!/usr/bin/env bash
# ==============================================================================
# Deploy Job Scheduler to Google Cloud Run with Cloud SQL (PostgreSQL)
# ==============================================================================
set -e

# Configuration
PROJECT_ID=${GCP_PROJECT_ID:-$(gcloud config get-value project)}
REGION=${GCP_REGION:-"us-central1"}
INSTANCE_NAME="scheduler-postgres"
DB_NAME="scheduler_db"
DB_USER="scheduler_user"
SERVICE_NAME="cloud-job-scheduler"
IMAGE_NAME="gcr.io/${PROJECT_ID}/${SERVICE_NAME}:latest"

echo "=== Deploying Job Scheduler to Google Cloud ==="
echo "Project ID : ${PROJECT_ID}"
echo "Region     : ${REGION}"

# 1. Enable required GCP APIs
echo "Enabling GCP APIs..."
gcloud services enable \
    run.googleapis.com \
    sqladmin.googleapis.com \
    cloudbuild.googleapis.com \
    secretmanager.googleapis.com \
    --project="${PROJECT_ID}"

# Creates a Secret Manager secret only if it does not exist yet (re-running never replaces a key).
ensure_secret() {
    if ! gcloud secrets describe "$1" --project="${PROJECT_ID}" &>/dev/null; then
        printf '%s' "$2" | gcloud secrets create "$1" --data-file=- --project="${PROJECT_ID}"
    fi
}

# 2. Check or create Cloud SQL PostgreSQL instance
if ! gcloud sql instances describe "${INSTANCE_NAME}" --project="${PROJECT_ID}" &>/dev/null; then
    echo "Creating Cloud SQL PostgreSQL instance (${INSTANCE_NAME})..."
    gcloud sql instances create "${INSTANCE_NAME}" \
        --database-version=POSTGRES_15 \
        --tier=db-f1-micro \
        --region="${REGION}" \
        --project="${PROJECT_ID}"

    # Generate random DB password
    DB_PASSWORD=$(openssl rand -hex 24)   # hex: safe inside a database URL
    
    # Create Database & User
    gcloud sql databases create "${DB_NAME}" --instance="${INSTANCE_NAME}" --project="${PROJECT_ID}"
    gcloud sql users create "${DB_USER}" --instance="${INSTANCE_NAME}" --password="${DB_PASSWORD}" --project="${PROJECT_ID}"
    
    echo "Saving database password to Google Secret Manager..."
    ensure_secret scheduler-db-password "${DB_PASSWORD}"
else
    echo "Cloud SQL instance ${INSTANCE_NAME} exists; reading its password from Secret Manager..."
    if ! DB_PASSWORD=$(gcloud secrets versions access latest --secret=scheduler-db-password --project="${PROJECT_ID}" 2>/dev/null); then
        echo "ERROR: secret 'scheduler-db-password' not found. Create it with the ${DB_USER} password, then re-run:" >&2
        echo "  printf '%s' 'THE_PASSWORD' | gcloud secrets create scheduler-db-password --data-file=- --project=${PROJECT_ID}" >&2
        exit 1
    fi
fi

# Retrieve Cloud SQL Connection Name
INSTANCE_CONNECTION_NAME=$(gcloud sql instances describe "${INSTANCE_NAME}" --format="value(connectionName)" --project="${PROJECT_ID}")
echo "Cloud SQL Connection: ${INSTANCE_CONNECTION_NAME}"

# 3. Build container image using Cloud Build
echo "Building container image with Google Cloud Build..."
cd "$(dirname "$0")/.."
gcloud builds submit --config gcp/cloudbuild.build.yaml --substitutions "_IMAGE=${IMAGE_NAME}" --project="${PROJECT_ID}" .

# 4. Deploy to Google Cloud Run
echo "Deploying to Cloud Run..."
DATABASE_URL="postgresql+psycopg2://${DB_USER}:${DB_PASSWORD}@/${DB_NAME}?host=/cloudsql/${INSTANCE_CONNECTION_NAME}"

# Secrets live in Secret Manager, never in plain environment variables:
#  - scheduler-master-key : Credential Vault master key. Without a fixed key every container restart would
#                           generate a new one and every stored credential / license key becomes unreadable.
#  - scheduler-auth-key   : session signing key (otherwise everyone is signed out on each restart).
#  - scheduler-database-url
#  - scheduler-admin-password : first admin sign-in (used only when the database has no users yet).
#                               Read it with: gcloud secrets versions access latest --secret=scheduler-admin-password
ensure_secret scheduler-database-url "${DATABASE_URL}"
ensure_secret scheduler-admin-password "$(openssl rand -hex 16)"
ensure_secret scheduler-master-key "$(openssl rand -base64 32 | tr '+/' '-_')"
ensure_secret scheduler-auth-key "$(openssl rand -hex 48)"

PROJECT_NUMBER=$(gcloud projects describe "${PROJECT_ID}" --format="value(projectNumber)")
RUN_SERVICE_ACCOUNT=${CLOUD_RUN_SERVICE_ACCOUNT:-"${PROJECT_NUMBER}-compute@developer.gserviceaccount.com"}
for SECRET in scheduler-database-url scheduler-master-key scheduler-auth-key scheduler-admin-password; do
    gcloud secrets add-iam-policy-binding "${SECRET}" \
        --member="serviceAccount:${RUN_SERVICE_ACCOUNT}" \
        --role="roles/secretmanager.secretAccessor" \
        --project="${PROJECT_ID}" >/dev/null
done

# The scheduler runs inside the web process: exactly ONE always-on instance with CPU always allocated.
# More than one instance runs every job twice; scale-to-zero or CPU throttling stops schedules from firing.
gcloud run deploy "${SERVICE_NAME}" \
    --image="${IMAGE_NAME}" \
    --region="${REGION}" \
    --platform="managed" \
    --allow-unauthenticated \
    --add-cloudsql-instances="${INSTANCE_CONNECTION_NAME}" \
    --service-account="${RUN_SERVICE_ACCOUNT}" \
    --set-env-vars="APP_ENV=production,AUTH_REQUIRED=true,PORT=8080" \
    --set-secrets="DATABASE_URL=scheduler-database-url:latest,ENCRYPTION_MASTER_KEY=scheduler-master-key:latest,AUTH_SECRET_KEY=scheduler-auth-key:latest,DEFAULT_ADMIN_PASSWORD=scheduler-admin-password:latest" \
    --min-instances=1 \
    --max-instances=1 \
    --no-cpu-throttling \
    --memory="1Gi" \
    --cpu="1" \
    --project="${PROJECT_ID}"

echo "=== Deployment Succeeded! ==="
echo "First sign-in: user 'admin'; password: gcloud secrets versions access latest --secret=scheduler-admin-password --project=${PROJECT_ID}"
echo "(Applies only to a brand-new database. Change it after signing in.)"
gcloud run services describe "${SERVICE_NAME}" --region="${REGION}" --format="value(status.url)"
