# syntax=docker/dockerfile:1
# Supply-chain note: pin BASE_IMAGE to an immutable @sha256:<digest> via --build-arg in production builds.
ARG BASE_IMAGE=python:3.12-slim
FROM ${BASE_IMAGE} AS base

# Prevent Python from writing .pyc files, enable unbuffered logging, and disable interactive git prompts
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    GIT_TERMINAL_PROMPT=0 \
    GCM_INTERACTIVE=never \
    PORT=8080

# Set working directory
WORKDIR /app

# Install system dependencies (git for cloning repos and staging snapshots, ca-certificates, curl)
# Explicitly clear any system credential helper so public HTTPS clones never prompt for credentials.
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    git \
    && rm -rf /var/lib/apt/lists/* \
    && git config --system credential.helper "" \
    && git config --system credential.interactive never \
    && git config --system core.askPass "" \
    && git config --system http.emptyAuth false

# Install Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Create non-root user for security best practices
RUN groupadd -g 10001 appuser && \
    useradd -u 10001 -g appuser -s /bin/bash -m appuser

# Copy application files
COPY . .

# Change ownership to non-root user
RUN chown -R appuser:appuser /app

# Switch to non-root user
USER appuser

# Expose port (Cloud Run sets PORT env var, defaults to 8080)
EXPOSE 8080

# Healthcheck for local docker runs
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD curl -f http://localhost:${PORT:-8080}/healthz || exit 1

# Start Uvicorn ASGI server with proxy headers for Cloud Run TLS termination
CMD exec uvicorn server:app --host 0.0.0.0 --port ${PORT:-8080} --proxy-headers --forwarded-allow-ips='*'
