#!/usr/bin/env bash
# ==============================================================================
# Deploy Job Scheduler to Google Cloud Run with Cloud SQL (PostgreSQL)
#
# Safe to re-run. Every step is checked: the script stops at the first failure
# and never reports success for a deploy that did not happen. The image is built
# from a commit, tagged with that commit and deployed by its digest, so a failed
# build can never fall back to an older image.
#
# Settings (environment variables):
#   GCP_PROJECT_ID, GCP_REGION     project and region (default: gcloud's project, us-central1)
#   IAP_ACCESS_MEMBERS             who is let through Identity-Aware Proxy, comma-separated
#   SCHEDULER_TIMEZONE             IANA zone schedules are read in (default UTC), e.g. America/Chicago
#   SECURITY_ALERT_TO              mailbox for security / operations alerts (optional)
#   CLOUD_RUN_SERVICE_ACCOUNT      use a runtime account you created yourself
#   DB_PILOT=true                  small shared-core database with no standby (evaluation only)
#   ALLOW_LOCAL_JOBS=true          let jobs run inside the container (NO isolation; see below)
#   ALLOW_PUBLIC=true              publish the URL with no IAP in front (not recommended)
#   ALLOW_DIRTY=true               build from a working tree with uncommitted changes (not for production)
# ==============================================================================
set -euo pipefail

# Configuration
PROJECT_ID=${GCP_PROJECT_ID:-$(gcloud config get-value project 2>/dev/null)}
REGION=${GCP_REGION:-"us-central1"}
INSTANCE_NAME="scheduler-postgres"
DB_NAME="scheduler_db"
DB_USER="scheduler_user"
SERVICE_NAME="cloud-job-scheduler"
AR_REPOSITORY="nexus"
IMAGE_REPO="${REGION}-docker.pkg.dev/${PROJECT_ID}/${AR_REPOSITORY}/${SERVICE_NAME}"
SCHEDULER_TIMEZONE=${SCHEDULER_TIMEZONE:-UTC}

if [ -z "${PROJECT_ID}" ]; then
    echo "ERROR: no project. Set GCP_PROJECT_ID or run: gcloud config set project YOUR_PROJECT_ID" >&2
    exit 1
fi

echo "=== Deploying Job Scheduler to Google Cloud ==="
echo "Project ID : ${PROJECT_ID}"
echo "Region     : ${REGION}"

# ------------------------------------------------------------------------------
# What is being deployed: a commit, not whatever happens to be in the folder.
# ------------------------------------------------------------------------------
cd "$(dirname "$0")/.."
if ! BUILD_COMMIT=$(git rev-parse HEAD 2>/dev/null); then
    echo "ERROR: this folder is not a git checkout, so the build cannot be tied to a commit." >&2
    exit 1
fi
IMAGE_TAG="${BUILD_COMMIT:0:12}"
if [ -n "$(git status --porcelain)" ]; then
    if [ "${ALLOW_DIRTY:-false}" != "true" ]; then
        echo "ERROR: the working tree has uncommitted changes. Commit them (and have them reviewed), or set" >&2
        echo "       ALLOW_DIRTY=true for a throwaway test deploy. Production is deployed from a commit." >&2
        exit 1
    fi
    IMAGE_TAG="${IMAGE_TAG}-dirty-$(date +%Y%m%d%H%M%S)"
    BUILD_COMMIT="${BUILD_COMMIT}-dirty"
    echo "WARNING: ALLOW_DIRTY=true - building uncommitted changes as ${IMAGE_TAG}. Not for production."
fi
IMAGE_NAME="${IMAGE_REPO}:${IMAGE_TAG}"
echo "Commit     : ${BUILD_COMMIT}"
echo "Image      : ${IMAGE_NAME}"

# 1. Enable required GCP APIs
echo "Enabling GCP APIs..."
gcloud services enable \
    run.googleapis.com \
    sqladmin.googleapis.com \
    cloudbuild.googleapis.com \
    artifactregistry.googleapis.com \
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

# Jobs inside the container run as the server's own identity: they can read the vault master key and the
# database URL from the server's environment and use the runtime service account. Cloud Run has no second
# account to run them under, so by default local jobs are REFUSED (JOB_RUN_AS_REQUIRED=true) and jobs run on
# remote workers (agent, SSH, WinRM). ALLOW_LOCAL_JOBS=true accepts the risk in so many words.
if [ "${ALLOW_LOCAL_JOBS:-false}" = "true" ]; then
    echo "WARNING: ALLOW_LOCAL_JOBS=true - jobs will run inside the server's container with NO isolation."
    echo "         Anyone who may write or approve a job can read every vault secret. Use remote workers instead."
    JOB_RUN_AS_REQUIRED="false"
    LOCAL_JOBS_ACK="true"
else
    JOB_RUN_AS_REQUIRED="true"
    LOCAL_JOBS_ACK="false"
fi

secret_exists() {
    gcloud secrets describe "$1" --project="${PROJECT_ID}" >/dev/null 2>&1
}

# Creates a Secret Manager secret only if it does not exist yet (re-running never replaces a key).
ensure_secret() {
    if ! secret_exists "$1"; then
        printf '%s' "$2" | gcloud secrets create "$1" --data-file=- --project="${PROJECT_ID}" >/dev/null
        echo "Created secret $1"
    fi
}

# Creates the secret, or adds a new version when it already exists (used when the value had to change).
put_secret() {
    if secret_exists "$1"; then
        printf '%s' "$2" | gcloud secrets versions add "$1" --data-file=- --project="${PROJECT_ID}" >/dev/null
        echo "Added a new version to secret $1"
    else
        printf '%s' "$2" | gcloud secrets create "$1" --data-file=- --project="${PROJECT_ID}" >/dev/null
        echo "Created secret $1"
    fi
}

# NAME:VERSION of the newest enabled version, so the service is bound to a known version instead of "latest"
# (a restart can then never pick up a different value than the one that was deployed).
pinned_secret() {
    local version
    version=$(gcloud secrets versions list "$1" --project="${PROJECT_ID}" --filter="state=ENABLED" \
        --sort-by="~createTime" --limit=1 --format="value(name)")
    if [ -z "${version}" ]; then
        echo "ERROR: secret $1 has no enabled version." >&2
        return 1
    fi
    echo "$1:${version}"
}

# 2. Cloud SQL PostgreSQL instance, database and application user
if ! gcloud sql instances describe "${INSTANCE_NAME}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
    if [ "${DB_PILOT:-false}" = "true" ]; then
        echo "Creating a PILOT Cloud SQL instance (${INSTANCE_NAME}): shared-core, single zone. Not for production."
        SIZE_FLAGS=(--tier=db-f1-micro --availability-type=ZONAL)
    else
        echo "Creating Cloud SQL PostgreSQL instance (${INSTANCE_NAME}): dedicated core, regional standby..."
        SIZE_FLAGS=(--tier=db-custom-2-7680 --availability-type=REGIONAL)
    fi
    # Daily backups kept 14 days, point-in-time recovery, encrypted connections only, and protection against
    # an accidental delete. The database holds the audit trail, the run ledger and the credential vault.
    gcloud sql instances create "${INSTANCE_NAME}" \
        --database-version=POSTGRES_15 \
        "${SIZE_FLAGS[@]}" \
        --region="${REGION}" \
        --storage-auto-increase \
        --backup-start-time=03:00 \
        --retained-backups-count=14 \
        --enable-point-in-time-recovery \
        --retained-transaction-log-days=7 \
        --ssl-mode=ENCRYPTED_ONLY \
        --deletion-protection \
        --project="${PROJECT_ID}"
else
    echo "Cloud SQL instance ${INSTANCE_NAME} exists."
fi

if ! gcloud sql databases describe "${DB_NAME}" --instance="${INSTANCE_NAME}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
    gcloud sql databases create "${DB_NAME}" --instance="${INSTANCE_NAME}" --project="${PROJECT_ID}"
fi

# The password secret is written only AFTER the database user really has that password. If an earlier run
# stopped half-way (instance created, user or secret not), this sets a fresh password instead of leaving a
# secret that does not match the database.
DB_PASSWORD_CHANGED="false"
if secret_exists scheduler-db-password; then
    DB_PINNED=$(pinned_secret scheduler-db-password)
    DB_PASSWORD=$(gcloud secrets versions access "${DB_PINNED#*:}" --secret=scheduler-db-password --project="${PROJECT_ID}")
else
    DB_PASSWORD=$(openssl rand -hex 24)   # hex: safe inside a database URL
    if gcloud sql users list --instance="${INSTANCE_NAME}" --project="${PROJECT_ID}" --format="value(name)" | grep -qx "${DB_USER}"; then
        # The password goes in on stdin (--prompt-for-password reads a piped line), never on the command line,
        # where any local user could read it from the process list.
        printf '%s\n' "${DB_PASSWORD}" | gcloud sql users set-password "${DB_USER}" --instance="${INSTANCE_NAME}" --prompt-for-password --project="${PROJECT_ID}"
    else
        printf '%s\n' "${DB_PASSWORD}" | gcloud sql users create "${DB_USER}" --instance="${INSTANCE_NAME}" --prompt-for-password --project="${PROJECT_ID}"
    fi
    ensure_secret scheduler-db-password "${DB_PASSWORD}"
    DB_PASSWORD_CHANGED="true"
fi

# Retrieve Cloud SQL Connection Name
INSTANCE_CONNECTION_NAME=$(gcloud sql instances describe "${INSTANCE_NAME}" --format="value(connectionName)" --project="${PROJECT_ID}")
if [ -z "${INSTANCE_CONNECTION_NAME}" ]; then
    echo "ERROR: could not read the connection name of ${INSTANCE_NAME}." >&2
    exit 1
fi
echo "Cloud SQL Connection: ${INSTANCE_CONNECTION_NAME}"

# 3. Build the container image with Cloud Build into Artifact Registry
if ! gcloud artifacts repositories describe "${AR_REPOSITORY}" --location="${REGION}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
    echo "Creating Artifact Registry repository ${AR_REPOSITORY}..."
    gcloud artifacts repositories create "${AR_REPOSITORY}" --repository-format=docker --location="${REGION}" \
        --description="NexusOrchestrator images" --project="${PROJECT_ID}"
fi
echo "Building container image with Google Cloud Build..."
gcloud builds submit --config gcp/cloudbuild.build.yaml \
    --substitutions "_IMAGE=${IMAGE_NAME},_BUILD_COMMIT=${BUILD_COMMIT}" --project="${PROJECT_ID}" .

# Deploy by digest: the exact bytes that were just built, whatever happens to the tag later.
IMAGE_DIGEST=$(gcloud artifacts docker images describe "${IMAGE_NAME}" --project="${PROJECT_ID}" --format="value(image_summary.digest)")
if [ -z "${IMAGE_DIGEST}" ]; then
    echo "ERROR: the image ${IMAGE_NAME} was not found after the build. Nothing was deployed." >&2
    exit 1
fi
IMAGE_REF="${IMAGE_REPO}@${IMAGE_DIGEST}"
echo "Built ${IMAGE_REF}"

# 4. Secrets
# Secrets live in Secret Manager, never in plain environment variables:
#  - scheduler-master-key : Credential Vault master key. It must stay the same for the life of the database.
#                           ESCROW IT (see the end of this script): if it is lost, stored credentials are gone.
#  - scheduler-auth-key   : session signing key (otherwise everyone is signed out on each restart).
#  - scheduler-database-url
#  - scheduler-admin-password : first admin sign-in. Used only by the very first deploy, while the database
#                               has no users; later deploys no longer hand it to the service.
DATABASE_URL="postgresql+psycopg2://${DB_USER}:${DB_PASSWORD}@/${DB_NAME}?host=/cloudsql/${INSTANCE_CONNECTION_NAME}"
if [ "${DB_PASSWORD_CHANGED}" = "true" ]; then
    put_secret scheduler-database-url "${DATABASE_URL}"
else
    ensure_secret scheduler-database-url "${DATABASE_URL}"
fi
ensure_secret scheduler-master-key "$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '\n')"
ensure_secret scheduler-auth-key "$(openssl rand -hex 48)"

FIRST_DEPLOY="false"
if ! gcloud run services describe "${SERVICE_NAME}" --region="${REGION}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
    FIRST_DEPLOY="true"
    ensure_secret scheduler-admin-password "$(openssl rand -hex 16)"
fi

# The service runs as its own service account, never the project's default Compute Engine account: job scripts
# can use whatever identity the container has, and the default account is usually a project Editor.
# This one gets two things only: connect to Cloud SQL, and read its secrets.
# Set CLOUD_RUN_SERVICE_ACCOUNT to use an account you created yourself (it needs roles/cloudsql.client).
if [ -n "${CLOUD_RUN_SERVICE_ACCOUNT:-}" ]; then
    RUN_SERVICE_ACCOUNT="${CLOUD_RUN_SERVICE_ACCOUNT}"
    case "${RUN_SERVICE_ACCOUNT}" in
        *-compute@developer.gserviceaccount.com|*@appspot.gserviceaccount.com)
            echo "ERROR: ${RUN_SERVICE_ACCOUNT} is a default service account (usually a project Editor)." >&2
            echo "       Job scripts would inherit it. Use a dedicated account with roles/cloudsql.client only." >&2
            exit 1 ;;
    esac
    if ! gcloud iam service-accounts describe "${RUN_SERVICE_ACCOUNT}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
        echo "ERROR: service account ${RUN_SERVICE_ACCOUNT} was not found." >&2
        exit 1
    fi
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
RUNTIME_SECRETS=(scheduler-database-url scheduler-master-key scheduler-auth-key)
if [ "${FIRST_DEPLOY}" = "true" ]; then
    RUNTIME_SECRETS+=(scheduler-admin-password)
fi
for SECRET in "${RUNTIME_SECRETS[@]}"; do
    gcloud secrets add-iam-policy-binding "${SECRET}" \
        --member="serviceAccount:${RUN_SERVICE_ACCOUNT}" \
        --role="roles/secretmanager.secretAccessor" \
        --project="${PROJECT_ID}" >/dev/null
done

SECRET_BINDINGS="DATABASE_URL=$(pinned_secret scheduler-database-url),ENCRYPTION_MASTER_KEY=$(pinned_secret scheduler-master-key),AUTH_SECRET_KEY=$(pinned_secret scheduler-auth-key)"
SECRET_FLAGS=()
if [ "${FIRST_DEPLOY}" = "true" ]; then
    SECRET_BINDINGS="${SECRET_BINDINGS},DEFAULT_ADMIN_PASSWORD=$(pinned_secret scheduler-admin-password)"
else
    # The first-admin password is only read while the database has no users. After the first deploy the
    # service no longer receives it and its account can no longer read it.
    SECRET_FLAGS+=(--remove-secrets=DEFAULT_ADMIN_PASSWORD)
    if secret_exists scheduler-admin-password; then
        gcloud secrets remove-iam-policy-binding scheduler-admin-password \
            --member="serviceAccount:${RUN_SERVICE_ACCOUNT}" \
            --role="roles/secretmanager.secretAccessor" \
            --project="${PROJECT_ID}" >/dev/null 2>&1 || true
    fi
fi

# 5. Deploy to Google Cloud Run
# TRUSTED_PROXY_IPS=*  : only Google's front end can reach the container, so its X-Forwarded-For is believed
#                        (true client addresses in the audit trail and the sign-in lockout).
# SHUTDOWN_GRACE_SECONDS=8 : Cloud Run ends the container about 10 seconds after asking it to stop.
# --update-env-vars changes only these; settings added to the service by hand (SMTP, ...) are kept.
# PORT is not set: Cloud Run provides it (8080) and refuses it as a user setting.
ENV_VARS="APP_ENV=production,AUTH_REQUIRED=true,TLS_TERMINATED_BY_PROXY=true,TRUSTED_PROXY_IPS=*"
ENV_VARS="${ENV_VARS},SCHEDULER_TIMEZONE=${SCHEDULER_TIMEZONE},JOB_RUN_AS_REQUIRED=${JOB_RUN_AS_REQUIRED},LOCAL_JOBS_NO_ISOLATION_ACK=${LOCAL_JOBS_ACK}"
ENV_VARS="${ENV_VARS},SHUTDOWN_GRACE_SECONDS=8,NEXUS_BUILD_COMMIT=${BUILD_COMMIT}"
if [ -n "${SECURITY_ALERT_TO:-}" ]; then
    # Several addresses are separated with ";" here, because "," separates the settings themselves.
    ENV_VARS="${ENV_VARS},SECURITY_ALERT_TO=${SECURITY_ALERT_TO//,/;}"
fi

echo "Deploying to Cloud Run (time zone ${SCHEDULER_TIMEZONE}; local jobs $([ "${JOB_RUN_AS_REQUIRED}" = "true" ] && echo refused || echo ALLOWED))..."
# The scheduler runs inside the web process: exactly ONE always-on instance with CPU always allocated.
# More than one instance runs every job twice; scale-to-zero or CPU throttling stops schedules from firing.
gcloud run deploy "${SERVICE_NAME}" \
    --image="${IMAGE_REF}" \
    --region="${REGION}" \
    --platform="managed" \
    "${ACCESS_FLAGS[@]}" \
    --add-cloudsql-instances="${INSTANCE_CONNECTION_NAME}" \
    --service-account="${RUN_SERVICE_ACCOUNT}" \
    --update-env-vars="${ENV_VARS}" \
    --update-secrets="${SECRET_BINDINGS}" \
    ${SECRET_FLAGS[@]+"${SECRET_FLAGS[@]}"} \
    --min-instances=1 \
    --max-instances=1 \
    --no-cpu-throttling \
    --memory="1Gi" \
    --cpu="1" \
    --project="${PROJECT_ID}"

# Prove the service now runs the image that was just built.
DEPLOYED_IMAGE=$(gcloud run services describe "${SERVICE_NAME}" --region="${REGION}" --project="${PROJECT_ID}" \
    --format="value(spec.template.spec.containers[0].image)")
if [ "${DEPLOYED_IMAGE}" != "${IMAGE_REF}" ]; then
    echo "ERROR: the service is running ${DEPLOYED_IMAGE}, not ${IMAGE_REF}. The deploy did not take effect." >&2
    exit 1
fi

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

echo "=== Deployment Succeeded: ${IMAGE_REF} (commit ${BUILD_COMMIT}) ==="
gcloud run services describe "${SERVICE_NAME}" --region="${REGION}" --project="${PROJECT_ID}" --format="value(status.url)"
if [ "${FIRST_DEPLOY}" = "true" ]; then
    echo "First sign-in: user 'admin'; password: gcloud secrets versions access 1 --secret=scheduler-admin-password --project=${PROJECT_ID}"
    echo "You are asked to choose a new password at once. Then delete the secret: it is not used again."
    echo "  gcloud secrets delete scheduler-admin-password --project=${PROJECT_ID}"
    echo "ESCROW THE VAULT MASTER KEY NOW, outside this project (password vault / HSM-backed store):"
    echo "  gcloud secrets versions access 1 --secret=scheduler-master-key --project=${PROJECT_ID}"
    echo "Without it, stored credentials cannot be read if the secret is ever deleted."
fi
if [ "${JOB_RUN_AS_REQUIRED}" = "true" ]; then
    echo "Jobs that run inside the container are refused (no isolation on Cloud Run). Point jobs at a remote"
    echo "worker (agent, SSH, WinRM), or re-run with ALLOW_LOCAL_JOBS=true to accept the risk."
fi
