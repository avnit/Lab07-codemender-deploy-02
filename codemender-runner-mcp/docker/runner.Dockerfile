# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# CodeMender Orchestrator - Universal Multi-Toolchain Base Container for GitHub Actions and Cloud Run
# Supply-chain note: pin BASE_IMAGE to an immutable @sha256:<digest> via --build-arg in production builds.
ARG BASE_IMAGE=ubuntu:22.04
FROM ${BASE_IMAGE}

ARG GO_VERSION=1.22.6
# Supply-chain note: optional checksums default to empty because verified hashes vary by
# version/override URL and are not fabricated offline; pass --build-arg in release builds.
ARG GO_TARBALL_SHA256=""
ARG CM_DEFAULT_VERSION=0.16.0
ARG CM_VERSION=""
ARG CM_URL=""
ARG CM_ZIP_SHA256=""

ENV DEBIAN_FRONTEND=noninteractive \
    VIRTUAL_ENV=/opt/codemender/venv \
    PATH="/opt/codemender/venv/bin:/usr/local/go/bin:${PATH}"

# 1. Consolidated multi-toolchain install (Python 3.11, Node.js 22 via signed GPG repo, Java 17, and base build tools)
RUN apt-get -o Acquire::Retries=5 update && apt-get -o Acquire::Retries=5 install -y --no-install-recommends \
        ca-certificates curl gnupg \
    && install -m 0755 -d /etc/apt/keyrings \
    && curl -fsSL https://deb.nodesource.com/gpgkey/nodesource-repo.gpg.key \
        | gpg --dearmor -o /etc/apt/keyrings/nodesource.gpg \
    && chmod a+r /etc/apt/keyrings/nodesource.gpg \
    && echo "deb [signed-by=/etc/apt/keyrings/nodesource.gpg] https://deb.nodesource.com/node_22.x nodistro main" \
        > /etc/apt/sources.list.d/nodesource.list \
    && apt-get -o Acquire::Retries=5 update \
    && apt-get -o Acquire::Retries=5 install -y --no-install-recommends \
        build-essential dirmngr git gzip jq psmisc tar unzip \
        python3.11 python3.11-dev python3.11-venv python3-pip python-is-python3 \
        nodejs \
        openjdk-17-jdk maven gradle \
    && update-alternatives --install /usr/bin/python3 python3 /usr/bin/python3.11 1 \
    && npm install -g yarn@1.22.22 pnpm@9.15.4 \
    && rm -rf /var/lib/apt/lists/* /var/cache/apt/* /root/.npm

# 2. Go Toolchain
RUN set -eu && \
    curl -fsSL -o /tmp/go.tar.gz "https://go.dev/dl/go${GO_VERSION}.linux-amd64.tar.gz" && \
    if [ -n "${GO_TARBALL_SHA256}" ]; then \
        echo "${GO_TARBALL_SHA256}  /tmp/go.tar.gz" | sha256sum -c -; \
    else \
        echo "WARNING: GO_TARBALL_SHA256 is unset; Go tarball SHA-256 verification skipped." >&2; \
    fi && \
    tar -C /usr/local -xzf /tmp/go.tar.gz && \
    rm -f /tmp/go.tar.gz

# 3. CodeMender CLI binary
RUN set -eu && \
    CM_VER="${CM_VERSION:-${CM_DEFAULT_VERSION}}" && \
    URL="${CM_URL:-https://artifactregistry.googleapis.com/download/v1/projects/cmoc-prod/locations/us/repositories/codemender-cli-production/files/cm%3A${CM_VER}%3Acm-linux-amd64.zip:download?alt=media}" && \
    echo "Downloading CodeMender CLI from ${URL}..." && \
    curl -fsSL -o /tmp/cm.bin "${URL}" && \
    if [ -n "${CM_ZIP_SHA256}" ]; then \
        echo "${CM_ZIP_SHA256}  /tmp/cm.bin" | sha256sum -c -; \
    else \
        echo "WARNING: CM_ZIP_SHA256 is unset; CodeMender CLI SHA-256 verification skipped." >&2; \
    fi && \
    if unzip -q -o /tmp/cm.bin cm -d /usr/local/bin/ 2>/dev/null; then \
        echo "Extracted cm from zip archive."; \
    else \
        mv /tmp/cm.bin /usr/local/bin/cm; \
    fi && \
    rm -f /tmp/cm.bin && \
    chmod +x /usr/local/bin/cm

# 4. Isolated Python virtual environment, packages/codemender, and nonroot user prep
WORKDIR /opt/codemender
RUN python3.11 -m venv /opt/codemender/venv
COPY packages/codemender ./packages/codemender/
RUN /opt/codemender/venv/bin/pip install --no-cache-dir ./packages/codemender && \
    groupadd --gid 10001 nonroot && \
    useradd --create-home --uid 10001 --gid 10001 --home-dir /home/nonroot nonroot && \
    mkdir -p /workspace && \
    chown -R nonroot:nonroot /workspace /opt/codemender /home/nonroot

# Note: docker/cloudrun.Dockerfile switches to `USER nonroot` with `HOME=/home/nonroot`.
# This base image retains root by default for GHA codemender-local compatibility (`/root/.codemender` mount).
# 5. Container contract
ENTRYPOINT ["cm-runner"]
CMD ["version"]
