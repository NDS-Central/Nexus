# ==============================================================================
# Dockerfile for Google Cloud Run / GKE / Containerized Environments
# Features: Python 3.13 + Official PowerShell Core (pwsh) + PostgreSQL client libs
# ==============================================================================

FROM python:3.13-slim-bookworm

# Set environment variables
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PORT=8080 \
    POWERSHELL_PATH=/usr/bin/pwsh

# Install system dependencies, curl, gnupg, and PostgreSQL client libraries
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    gnupg \
    apt-transport-https \
    ca-certificates \
    libpq-dev \
    gcc \
    && rm -rf /var/lib/apt/lists/*

# Install official Microsoft PowerShell Core (pwsh) for Linux
RUN curl -sSL https://packages.microsoft.com/keys/microsoft.asc | gpg --dearmor -o /usr/share/keyrings/microsoft-archive-keyring.gpg \
    && echo "deb [arch=amd64 signed-by=/usr/share/keyrings/microsoft-archive-keyring.gpg] https://packages.microsoft.com/repos/microsoft-debian-bookworm-prod bookworm main" > /etc/apt/sources.list.d/microsoft.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends powershell \
    && rm -rf /var/lib/apt/lists/* \
    && pwsh -v

# Set working directory
WORKDIR /app

# Install Python requirements
# constraints.txt pins every package (including indirect ones) to the versions the test
# suite was last run against, so a rebuild cannot silently pull in a new major release.
COPY requirements.txt constraints.txt ./
RUN pip install --no-cache-dir -r requirements.txt -c constraints.txt

# Copy application source code
COPY app/ ./app/
COPY scripts/ ./scripts/

# Run as an unprivileged user: job scripts execute inside this container with the
# server's own identity, so that identity must not be root. It owns /app because the
# server writes its key files, the SQLite file (if used) and temp scripts there.
RUN useradd --system --uid 10001 --create-home --home-dir /home/nexus nexus \
    && mkdir -p /app/temp \
    && chown -R nexus:nexus /app
USER nexus

# Cloud Run exposes port defined by $PORT env variable (default 8080)
EXPOSE 8080

# Run uvicorn server with lifespan management
CMD exec uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8080} --workers 1
