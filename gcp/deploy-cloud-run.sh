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
    iap.googleapis.com \
    --project="${PROJECT_ID}"

# Who can reach the console. By default it sits behind Google Identity-Aware Proxy (IAP): only the Google
# accounts or groups you allow get as far as the application's own sign-in page. The console runs scripts with
# stored credentials, so it should not be open to the whole internet behind a password alone.
#   IAP_ACCESS_MEMBERS  comma-separated members to let through, e.g. "group:nexus-users@example.com,user:a@example.com"
#   ALLOW_PUBLIC=true   explicit opt-out: publish the URL to the internet with no IAP (not recommended)
if [ "${ALLOW_PUBLIC:-false}" = "true" ]; then
    echo "WARNING: ALLOW_PUBLIC=true - the console will be reachable by anyone on the internet."
    ACCESS_FLAGS=(--allow-unauthenticated --no-iap)
else
    ACCESS_FLAGS=(--no-allow-unauthenticated --iap)
fi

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

# The service runs as its own service account, never the project's default Compute Engine account: job scripts
# can use whatever identity the container has, and the default account is usually a project Editor.
# This one gets two things only: connect to Cloud SQL, and read the four secrets below.
# Set CLOUD_RUN_SERVICE_ACCOUNT to use an account you created yourself (it needs roles/cloudsql.client).
if [ -n "${CLOUD_RUN_SERVICE_ACCOUNT:-}" ]; then
    RUN_SERVICE_ACCOUNT="${CLOUD_RUN_SERVICE_ACCOUNT}"
else
    RUN_SERVICE_ACCOUNT="nexus-scheduler@${PROJECT_ID}.iam.gserviceaccount.com"
    if ! gcloud iam service-accounts describe "${RUN_SERVICE_ACCOUNT}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
        echo "Creating service account ${RUN_SERVICE_ACCOUNT}..."
        gcloud iam service-accounts create nexus-scheduler \
            --display-name="NexusOrchestrator Cloud Run runtime" \
            --project="${PROJECT_ID}"
        sleep 15  # a new service account takes a few seconds to become usable in IAM bindings
    fi
    gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
        --member="serviceAccount:${RUN_SERVICE_ACCOUNT}" \
        --role="roles/cloudsql.client" \
        --condition=None >/dev/null
fi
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
    "${ACCESS_FLAGS[@]}" \
    --add-cloudsql-instances="${INSTANCE_CONNECTION_NAME}" \
    --service-account="${RUN_SERVICE_ACCOUNT}" \
    --set-env-vars="APP_ENV=production,AUTH_REQUIRED=true,TLS_TERMINATED_BY_PROXY=true,PORT=8080" \
    --set-secrets="DATABASE_URL=scheduler-database-url:latest,ENCRYPTION_MASTER_KEY=scheduler-master-key:latest,AUTH_SECRET_KEY=scheduler-auth-key:latest,DEFAULT_ADMIN_PASSWORD=scheduler-admin-password:latest" \
    --min-instances=1 \
    --max-instances=1 \
    --no-cpu-throttling \
    --memory="1Gi" \
    --cpu="1" \
    --project="${PROJECT_ID}"

if [ "${ALLOW_PUBLIC:-false}" != "true" ]; then
    # IAP itself must be allowed to call the service, and each person or group must be allowed through IAP.
    PROJECT_NUMBER=$(gcloud projects describe "${PROJECT_ID}" --format="value(projectNumber)")
    IAP_AGENT="serviceAccount:service-${PROJECT_NUMBER}@gcp-sa-iap.iam.gserviceaccount.com"
    grant_iap_invoker() {
        gcloud run services add-iam-policy-binding "${SERVICE_NAME}" --region="${REGION}" --project="${PROJECT_ID}" \
            --member="${IAP_AGENT}" --role="roles/run.invoker" >/dev/null
    }
    if ! grant_iap_invoker; then
        # The IAP service agent does not exist until it is first needed in a project; create it and try again.
        gcloud beta services identity create --service=iap.googleapis.com --project="${PROJECT_ID}"
        sleep 15
        grant_iap_invoker
    fi
    if [ -n "${IAP_ACCESS_MEMBERS:-}" ]; then
        IFS=',' read -ra IAP_MEMBERS <<< "${IAP_ACCESS_MEMBERS}"
        for MEMBER in "${IAP_MEMBERS[@]}"; do
            gcloud iap web add-iam-policy-binding --project="${PROJECT_ID}" --region="${REGION}" \
                --resource-type=cloud-run --service="${SERVICE_NAME}" \
                --member="${MEMBER}" --role="roles/iap.httpsResourceAccessor" >/dev/null
            echo "IAP access granted to ${MEMBER}"
        done
    else
        echo "NOTE: nobody can open the console yet. Allow a person or group through IAP with:"
        echo "  gcloud iap web add-iam-policy-binding --project=${PROJECT_ID} --region=${REGION} --resource-type=cloud-run \\"
        echo "      --service=${SERVICE_NAME} --member=group:YOUR_GROUP@YOUR_DOMAIN --role=roles/iap.httpsResourceAccessor"
    fi
fi

echo "=== Deployment Succeeded! ==="
echo "First sign-in: user 'admin'; password: gcloud secrets versions access latest --secret=scheduler-admin-password --project=${PROJECT_ID}"
echo "(Applies only to a brand-new database. Change it after signing in.)"
gcloud run services describe "${SERVICE_NAME}" --region="${REGION}" --format="value(status.url)"
