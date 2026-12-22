# ==============================================================================
# Dockerfile for Google Cloud Run / ECS / single-host Docker
# Python 3.13 + PowerShell Core (pwsh). Two stages, so the tools needed only to
# build (curl, gnupg) are not in the image that runs operator-written job scripts.
# ==============================================================================

# Pin the base image by digest for a release build, so a rebuild cannot silently pick up a different base:
#   --build-arg PYTHON_IMAGE=python:3.13-slim-bookworm@sha256:<digest from the registry>
# (gcp/cloudbuild.yaml passes _PYTHON_IMAGE). The tag below is only the default for local builds.
# REQUIRE_DIGEST_PIN=true (set by gcp/cloudbuild.yaml and the CI image job) makes the build FAIL when the base
# is not pinned by digest, so a release cannot be built from a moving tag.
ARG PYTHON_IMAGE=python:3.13-slim-bookworm
ARG REQUIRE_DIGEST_PIN=false

# ------------------------------------------------------------------------------
# Stage 1: fetch Microsoft's package signing key (needs curl + gnupg; discarded afterwards)
# ------------------------------------------------------------------------------
FROM ${PYTHON_IMAGE} AS keyring
ARG PYTHON_IMAGE
ARG REQUIRE_DIGEST_PIN
RUN case "${PYTHON_IMAGE}" in *@sha256:*) ;; *) if [ "${REQUIRE_DIGEST_PIN}" = "true" ]; then echo "ERROR: base image ${PYTHON_IMAGE} is not pinned by digest (@sha256:...)" >&2; exit 1; fi ;; esac
RUN apt-get update && apt-get install -y --no-install-recommends curl gnupg ca-certificates \
    && curl -fsSL https://packages.microsoft.com/keys/microsoft.asc \
       | gpg --dearmor -o /microsoft-archive-keyring.gpg \
    && gpg --show-keys --with-colons /microsoft-archive-keyring.gpg | grep -q '^fpr:::::::::BC528686B50D79E339D3721CEB3E94ADBE1229CF:' \
    || { echo "ERROR: the key downloaded from packages.microsoft.com is not Microsoft's package signing key" >&2; exit 1; } \
    && rm -rf /var/lib/apt/lists/*

# ------------------------------------------------------------------------------
# Stage 2: the runtime image
# ------------------------------------------------------------------------------
FROM ${PYTHON_IMAGE}

# The commit this image was built from; the server reports it in /health and the audit trail.
ARG BUILD_COMMIT=unknown

# Secure defaults baked into the image, so `docker run` without any settings is not an open console:
# sign-in is required and the production profile (approval, job isolation rules) applies. The server is
# started through run.py, which serves the network only when HTTPS is configured, TLS_TERMINATED_BY_PROXY=true
# says an HTTPS proxy is in front (Cloud Run, a load balancer), or ALLOW_INSECURE_HTTP=true is set on purpose;
# otherwise it listens on 127.0.0.1 inside the container, which nothing outside can reach.
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    APP_ENV=production \
    AUTH_REQUIRED=true \
    HOST=0.0.0.0 \
    PORT=8080 \
    POWERSHELL_PATH=/usr/bin/pwsh \
    NEXUS_BUILD_COMMIT=${BUILD_COMMIT}

# PowerShell Core from Microsoft's signed repository. No compiler and no PostgreSQL headers:
# psycopg2-binary and the other packages install from wheels.
COPY --from=keyring /microsoft-archive-keyring.gpg /usr/share/keyrings/microsoft-archive-keyring.gpg
RUN echo "deb [arch=amd64 signed-by=/usr/share/keyrings/microsoft-archive-keyring.gpg] https://packages.microsoft.com/repos/microsoft-debian-bookworm-prod bookworm main" > /etc/apt/sources.list.d/microsoft.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates powershell \
    && rm -rf /var/lib/apt/lists/* \
    && pwsh -v

WORKDIR /app

# constraints.txt pins every runtime package (including indirect ones) to the versions the test
# suite was last run against, so a rebuild cannot silently pull in a new release.
COPY requirements.txt constraints.txt ./
# pip is removed once the packages are installed: a running server never installs anything, and pip carries its own
# vendored copies of urllib3, msgpack and setuptools/pkg_resources that image scanners report whenever pip lags behind
# their fixes. Fewer packages in the image is also less to patch. Rebuild the image to change dependencies.
RUN pip install --no-cache-dir -r requirements.txt -c constraints.txt \
    && python -m pip uninstall -y pip setuptools wheel

# Application code and the sample job scripts only. Vendor tooling under scripts/ (license-key maker,
# hardening and seeding helpers, lock-down script) is not part of a server image.
COPY run.py ./
COPY app/ ./app/
COPY scripts/sample_* ./scripts/
# Public CA certificates the server must trust to verify what it connects to (for example the Amazon RDS
# bundle for sslmode=verify-full). See gcp/ca-bundles/README.txt. Empty by default.
COPY gcp/ca-bundles/ ./ca/

# Unprivileged user. Job scripts run inside this container under the same account as the server (there is
# no second account on Linux), so the program itself is owned by root and read-only to that account: a job
# cannot rewrite app/*.py or run.py. The server writes only to temp/, logs/ and data/.
RUN useradd --system --uid 10001 --create-home --home-dir /home/nexus nexus \
    && mkdir -p /app/temp /app/logs /app/data \
    && chown -R root:root /app \
    && chmod -R a+rX,go-w /app \
    && chown -R nexus:nexus /app/temp /app/logs /app/data
USER nexus

EXPOSE 8080

# One entry point everywhere: run.py applies the HTTPS-only listener rule and the log setup, and stops
# cleanly on SIGTERM (running jobs are recorded and the scheduler lease is released).
CMD ["python", "run.py"]
