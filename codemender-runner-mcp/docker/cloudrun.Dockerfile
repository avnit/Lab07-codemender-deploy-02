# ==============================================================================
# Cloud Run Jobs - Container Bootstrapper Layer
# Path: docker/cloudrun.Dockerfile
# Base: Locally built runner image from docker/runner.Dockerfile (make build-runner; configurable via --build-arg)
# ==============================================================================
ARG BASE_IMAGE=codemender-runner:local
FROM ${BASE_IMAGE}

# 1. Standardize ephemeral workspace scratch directory under /workspace and disable git credential prompts
ENV EPHEMERAL_SCRATCH_DIR="/workspace" \
    GIT_TERMINAL_PROMPT=0 \
    GCM_INTERACTIVE=never \
    HOME="/home/nonroot"
RUN id -u nonroot >/dev/null 2>&1 || (groupadd --gid 10001 nonroot && useradd --create-home --uid 10001 --gid 10001 --home-dir /home/nonroot nonroot) && \
    mkdir -p /workspace /workspace/output /workspace/repo /workspace/inputs && \
    git config --system credential.helper "" && \
    git config --system credential.interactive never && \
    git config --system core.askPass "" && \
    git config --system http.emptyAuth false

# 2. Install google-cloud-storage client library for transit transfers
RUN pip install --no-cache-dir "google-cloud-storage>=2.14.0,<4.0.0"

# 3. Copy our Cloud Run transient bootstrapper directly into the execution path and drop root
COPY cloud-run-jobs/entrypoint.py /workspace/entrypoint.py
RUN chmod +x /workspace/entrypoint.py && \
    chown -R nonroot:nonroot /workspace /opt/codemender /home/nonroot

# 4. Establish non-root runtime user, working directory, and entrypoint
USER nonroot
WORKDIR /workspace
ENTRYPOINT ["python3", "/workspace/entrypoint.py"]

