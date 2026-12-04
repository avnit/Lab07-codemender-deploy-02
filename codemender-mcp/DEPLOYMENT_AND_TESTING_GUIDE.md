# Code Mender Security MCP Server — Deployment & Testing Guide

This guide provides step-by-step instructions to deploy, configure, and validate the **Code Mender Security MCP Server** on **Google Cloud Run**, connect it to **BigQuery**, **Cloud Logging**, and **Cloud Run Jobs**, and integrate it with **Gemini Enterprise**, **Claude Desktop**, **Cursor**, or **Jetski**.

Deployment is **Wiz-free** (Wiz integration was removed from `codemender-mcp`).

---

## 1. Architecture & Execution Flow

```mermaid
flowchart LR
    subgraph Clients["MCP Clients"]
        GE["Gemini Enterprise\n(Streamable HTTP /mcp)"]
        CD["Claude / Cursor / Jetski\n(SSE /sse & /messages or /mcp)"]
    end

    subgraph CloudRun["GCP Cloud Run Service (codemender-mcp)"]
        AUTH["BearerAuthMiddleware\n(CM_MCP_AUTH_TOKEN)"]
        MW["MCPCompatibilityMiddleware\n(CORS, OPTIONS 204, Accept Norm)"]
        MCP["FastMCP Stateless Server"]
        RS["Runner Service"]
        BQS["BigQuery Service"]
        LS["Cloud Logging Service"]
        AUTH --> MW --> MCP
        MCP --> RS
        MCP --> BQS
        MCP --> LS
    end

    subgraph Execution["Ephemeral Scan & Fix Execution"]
        GCS[("Cloud Storage Bucket\n(Snapshots & SARIF Receipts)")]
        CRJ["Cloud Run Job\n(codemender-runner)"]
        GH["GitHub API\n(Fix Branches & PRs)"]
        RS -->|1. Upload code.tar.gz| GCS
        RS -->|2. Trigger Job| CRJ
        CRJ -->|3. Read Snapshot & Write SARIF/Patch| GCS
        RS -->|4. Push Fix Branch & Open PR| GH
    end

    subgraph DataPlane["Security Data & Telemetry Plane"]
        BQ[("BigQuery\n(codemender.jobs & findings)")]
        CL[("Cloud Logging\n(Sandbox & Job Traces)")]
        RS -->|5. Ingest Findings & Patches| BQ
        BQS -->|Read-Only SQL & Schema Queries| BQ
        LS -->|Escaped Log Filter Queries| CL
    end

    GE -->|HTTPS POST /mcp| AUTH
    CD -->|HTTPS GET /sse or POST /mcp| AUTH
```

### Capabilities Overview (14 Tools)

| Category | Tools | Purpose |
| :--- | :--- | :--- |
| **Code Mender Execution (Find & Fix)** | `cm_find`, `cm_validate`, `cm_fix`, `cm_apply_patch`, `cm_job_status`, `cm_list_findings`, `cm_get_finding` | Clone repositories, dispatch isolated Cloud Run Jobs to find vulnerabilities (including partial SARIF on `cm` exit `50`), verify exploitability (with SARIF synthesis for legacy rows), generate unified diff patches, ingest into BigQuery, and open GitHub PRs. |
| **BigQuery Findings & Analytics** | `list_codemender_issues`, `get_issue_details`, `get_issues_summary`, `get_bigquery_schema`, `query_codemender_bigquery` | Filter findings by severity/CWE/repo (with GitHub URL normalization and alias lookup), inspect remediation patches, compute executive summaries, and run read-only `SELECT`/`WITH` SQL queries. |
| **Cloud Logging Diagnostics** | `get_issue_logs`, `search_codemender_logs` | Correlate finding IDs and session IDs with compiler outputs, sandbox violations, and execution trace logs using escaped filter predicates and validated RFC 3339 timestamps. |

---

## 2. Prerequisites

Before deploying, ensure you have:
1. **Google Cloud SDK (`gcloud`)**, **`bq` CLI**, and **`python3`** installed and authenticated.
2. **A GCP Project** with billing enabled.
3. **IAM Permissions** for the deploying administrator:
   - `roles/run.admin`
   - `roles/iam.serviceAccountAdmin`
   - `roles/resourcemanager.projectIamAdmin`
   - `roles/cloudbuild.builds.editor`
   - `roles/secretmanager.admin` (for `GITHUB_TOKEN` and `CM_MCP_AUTH_TOKEN`)
   - `roles/bigquery.admin`
   - `roles/storage.admin`
4. **Optional Credentials**:
   - **GitHub Personal Access Token (`GITHUB_TOKEN`)**: Classic token with `repo` scope (or fine-grained token with `Contents: Read & Write` and `Pull requests: Read & Write`) to clone private repos and allow `cm_fix` to push branches and open PRs. Existing Secret Manager secrets (`github-token`, `github-mcp-pat`, or `codemender-github-token`) are reused automatically if present.

---

## 3. Environment Preparation

### Step 3.1: Clone the Repository
```bash
git clone https://github.com/avnit/Lab07-codemender-deploy-02.git
cd Lab07-codemender-deploy-02
```

### Step 3.2: Set Your GCP Project and Region
```bash
export PROJECT_ID="your-gcp-project-id"
export REGION="us-central1"

gcloud config set project "${PROJECT_ID}"
gcloud config set run/region "${REGION}"
```

### Step 3.3: BigQuery Dataset, Schema & GCS Transit Bucket
Both [`../deploy.sh`](../deploy.sh) (repo root) and [`deploy.sh`](deploy.sh) (`codemender-mcp/`) create and reconcile these resources automatically using `bq --headless </dev/null`:
- **BigQuery tables:** `jobs` (17 `NULLABLE` columns) and `${BQ_TABLE}` (default `findings`, 38 `NULLABLE` columns defined in [`services/runner/store.py`](services/runner/store.py), relaxing any legacy `REQUIRED` columns such as `created_at`).
- **Dataset-scoped IAM:** Grants `roles/bigquery.dataEditor` scoped to `${PROJECT_ID}.${BQ_DATASET}` (plus project `roles/bigquery.jobUser`). When deploying manually under dataset-scoped IAM, pre-create the dataset first so `BigQueryStore.ensure_schema()` can probe `get_dataset()` without needing project-wide `bigquery.datasets.create`.

Manual pre-creation (only needed when bypassing `deploy.sh`):
```bash
# 1. Create the BigQuery dataset
bq --headless --location=US mk -d "${PROJECT_ID}:codemender" </dev/null || true

# 2. Create the GCS transit bucket for code snapshots and SARIF artifacts
gcloud storage buckets create "gs://codemender-reports-${PROJECT_ID}" \
  --project="${PROJECT_ID}" \
  --location="${REGION}" \
  --uniform-bucket-level-access || true
```

### Step 3.4: Configure `codemender-mcp/.env`
Copy the template and populate your environment values:
```bash
cp codemender-mcp/.env.example codemender-mcp/.env
```

Edit `codemender-mcp/.env`:
```ini
# --- Google Cloud ---
GCP_PROJECT_ID=your-gcp-project-id
GCP_REGION=us-central1
REGION=us-central1

# --- BigQuery (Code Mender findings & jobs) ---
BQ_DATASET=codemender
BQ_TABLE=findings
BQ_LOCATION=US

# --- Cloud Logging ---
LOG_NAME_FILTER=codemender

# --- Code Mender Execution Runner ---
CM_RUNNER_JOB_NAME=codemender-runner
CM_REPORTS_BUCKET=codemender-reports-your-gcp-project-id
CM_DEFAULT_PATCH_MODE=pr
GITHUB_TOKEN=
GITHUB_API_URL=https://api.github.com
GIT_AUTHOR_NAME=CodeMender Bot
GIT_AUTHOR_EMAIL=codemender-bot@users.noreply.github.com

# --- HTTP Auth, CORS & Scaling ---
CM_MCP_AUTH_TOKEN=
CORS_ALLOWED_ORIGINS=*
MCP_MIN_INSTANCES=1
```

---

## 4. Deploying to Google Cloud Run

### Option A: Unified Root Deployment (`./deploy.sh`, Recommended)

Run the root deployment script from the repository root (`Lab07-codemender-deploy-02/`). It reads `codemender-mcp/.env`, enables required APIs, reconciles BigQuery `jobs` + `${BQ_TABLE}` with `--headless </dev/null`, provisions dataset-scoped IAM, reuses `github-token` / `github-mcp-pat` / `codemender-github-token` if present, builds images, and deploys `codemender-runner` (Cloud Run Job), `codemender-runner-mcp`, and `codemender-mcp` (`MCP_MIN_INSTANCES=1`, `--no-cpu-throttling`, `--cpu-boost`):

```bash
./deploy.sh -p "${PROJECT_ID}" -r "${REGION}"
# Or deploy only codemender-mcp:
./deploy.sh -p "${PROJECT_ID}" -r "${REGION}" --only mcp
```

> [!TIP]
> To allow public ingress without Cloud Run IAM (for example, for Gemini Enterprise with **No Authentication**), pass `--allow-unauthenticated`:
> ```bash
> ./deploy.sh -p "${PROJECT_ID}" -r "${REGION}" --allow-unauthenticated
> ```
> In public mode, `deploy.sh` mounts `CM_MCP_AUTH_TOKEN` (`codemender-mcp-auth-token`) on `codemender-runner-mcp` while leaving `codemender-mcp` without a static bearer token by default (and removes any previously mounted `CM_MCP_AUTH_TOKEN` on redeploy). Pass `--require-auth-token` to also require `CM_MCP_AUTH_TOKEN` on `codemender-mcp`. If a Domain Restricted Sharing Organization Policy blocks `allUsers`, `deploy.sh` automatically retries with `--no-invoker-iam-check`.

### Option B: Standalone Subproject Deployment (`codemender-mcp/deploy.sh`)

To deploy only from `codemender-mcp/` (zero Terraform and zero `--github-owner`), run [`deploy.sh`](deploy.sh). It auto-detects `../codemender-runner-mcp` (or pass `--runner-dir`), builds the `codemender-runner` Job and the non-root `codemender-mcp` container (`USER appuser`), configures dataset-scoped BigQuery IAM and `jobs` + `${BQ_TABLE}`, sets `MCP_MIN_INSTANCES=1`, grants `roles/run.invoker` to detected Gemini Enterprise / Vertex AI service agents in IAM mode, and supports `--allow-unauthenticated` (plus optional `--require-auth-token`) with `--no-invoker-iam-check` fallback:

```bash
cd codemender-mcp
./deploy.sh -p "${PROJECT_ID}" -r "${REGION}" -s codemender-mcp
# Or preview without mutating GCP resources:
./deploy.sh -p "${PROJECT_ID}" -r "${REGION}" -s codemender-mcp --dry-run
```

*(Note: By default `codemender-mcp/deploy.sh` names the service `codemender-mcp-server` unless `-s codemender-mcp` or `SERVICE_NAME=codemender-mcp` is set; root `../deploy.sh` defaults the service name to `codemender-mcp`.)*

---

## 5. Verification & Testing Runbook

Once deployed, run the following verification suite to confirm every layer of the stack is working properly.

### Step 5.1: Export Service URL & Auth Token
```bash
export SERVICE_NAME="codemender-mcp"   # or codemender-mcp-server if deployed with codemender-mcp/deploy.sh defaults
export SERVICE_URL=$(gcloud run services describe "${SERVICE_NAME}" \
  --region="${REGION}" \
  --project="${PROJECT_ID}" \
  --format='value(status.url)')

# For IAM-authenticated mode (default):
export TOKEN=$(gcloud auth print-identity-token)
# For --allow-unauthenticated public mode (bearer token protected by BearerAuthMiddleware):
# export TOKEN=$(gcloud secrets versions access latest --secret=codemender-mcp-auth-token --project="${PROJECT_ID}")

echo "Service URL: ${SERVICE_URL}"
```

### Step 5.2: Verify Health & Service Metadata
```bash
# 1. Health probe (/healthz; exempt from BearerAuthMiddleware, requires identity token in IAM mode)
curl -s -H "Authorization: Bearer ${TOKEN}" "${SERVICE_URL}/healthz" | jq

# Expected output:
# {
#   "status": "healthy",
#   "service": "codemender-mcp-server",
#   "project": "your-gcp-project-id",
#   "dataset": "codemender",
#   "table": "findings",
#   "runner_configured": true
# }

# 2. Service & Tool Registry metadata (/)
curl -s -H "Authorization: Bearer ${TOKEN}" "${SERVICE_URL}/" | jq
```

### Step 5.3: Verify Gemini Enterprise HTTP Transport Compatibility
Gemini Enterprise and browser-based MCP gateways send `OPTIONS` preflight, `HEAD` probes, `DELETE` session-termination requests, and `Accept: application/json` headers. By default `CORS_ALLOWED_ORIGINS=*` omits `Access-Control-Allow-Credentials`; set comma-separated origins in `CORS_ALLOWED_ORIGINS` when credentialed cross-origin requests are needed:

```bash
# Test OPTIONS preflight (Expect HTTP 204)
curl -i -s -X OPTIONS "${SERVICE_URL}/mcp" | head -n 5

# Test DELETE session termination (Expect HTTP 200)
curl -s -X DELETE -H "Authorization: Bearer ${TOKEN}" "${SERVICE_URL}/mcp" | jq

# Test MCP Initialize handshake over /mcp (Expect HTTP 200)
curl -s -X POST "${SERVICE_URL}/mcp" \
  -H "Authorization: Bearer ${TOKEN}" \
  -H "Content-Type: application/json" \
  -H "Accept: application/json" \
  -d '{
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
      "protocolVersion": "2024-11-05",
      "capabilities": {},
      "clientInfo": {"name": "test-client", "version": "1.0"}
    }
  }'
```

### Step 5.4: List All Registered MCP Tools (`tools/list`)
```bash
curl -s -X POST "${SERVICE_URL}/mcp" \
  -H "Authorization: Bearer ${TOKEN}" \
  -H "Content-Type: application/json" \
  -H "Accept: application/json" \
  -d '{
    "jsonrpc": "2.0",
    "id": 2,
    "method": "tools/list",
    "params": {}
  }' | grep -o '"name":"[^"]*"'
```

### Step 5.5: Test BigQuery Findings & Negative Security Guardrails
```bash
# 1. Get Summary of Findings
curl -s -X POST "${SERVICE_URL}/mcp" \
  -H "Authorization: Bearer ${TOKEN}" \
  -H "Content-Type: application/json" \
  -H "Accept: application/json" \
  -d '{
    "jsonrpc": "2.0",
    "id": 3,
    "method": "tools/call",
    "params": {
      "name": "get_issues_summary",
      "arguments": {}
    }
  }'

# 2. Negative Security Test: Verify destructive SQL is blocked
curl -s -X POST "${SERVICE_URL}/mcp" \
  -H "Authorization: Bearer ${TOKEN}" \
  -H "Content-Type: application/json" \
  -H "Accept: application/json" \
  -d '{
    "jsonrpc": "2.0",
    "id": 4,
    "method": "tools/call",
    "params": {
      "name": "query_codemender_bigquery",
      "arguments": {
        "query": "DROP TABLE `codemender.findings`"
      }
    }
  }'
# Expected: {"error": "Only read-only SELECT or WITH statements are permitted."}
```

### Step 5.6: Test End-to-End Scan, Validation & Fix (`cm_find` -> `cm_fix`)
```bash
# 1. Start a repository scan
curl -s -X POST "${SERVICE_URL}/mcp" \
  -H "Authorization: Bearer ${TOKEN}" \
  -H "Content-Type: application/json" \
  -H "Accept: application/json" \
  -d '{
    "jsonrpc": "2.0",
    "id": 5,
    "method": "tools/call",
    "params": {
      "name": "cm_find",
      "arguments": {
        "repo": "owner/repository-name",
        "ref": "main",
        "wait_seconds": 0
      }
    }
  }'

# 2. Poll the job status using the returned job_id
curl -s -X POST "${SERVICE_URL}/mcp" \
  -H "Authorization: Bearer ${TOKEN}" \
  -H "Content-Type: application/json" \
  -H "Accept: application/json" \
  -d '{
    "jsonrpc": "2.0",
    "id": 6,
    "method": "tools/call",
    "params": {
      "name": "cm_job_status",
      "arguments": {
        "job_id": "find-xxxxxxxxxxxx",
        "wait_seconds": 30
      }
    }
  }'

# 3. List ingested findings in BigQuery
curl -s -X POST "${SERVICE_URL}/mcp" \
  -H "Authorization: Bearer ${TOKEN}" \
  -H "Content-Type: application/json" \
  -H "Accept: application/json" \
  -d '{
    "jsonrpc": "2.0",
    "id": 7,
    "method": "tools/call",
    "params": {
      "name": "cm_list_findings",
      "arguments": {
        "repo": "owner/repository-name",
        "limit": 20
      }
    }
  }'

# 4. Generate a patch & open a GitHub PR for a finding
curl -s -X POST "${SERVICE_URL}/mcp" \
  -H "Authorization: Bearer ${TOKEN}" \
  -H "Content-Type: application/json" \
  -H "Accept: application/json" \
  -d '{
    "jsonrpc": "2.0",
    "id": 8,
    "method": "tools/call",
    "params": {
      "name": "cm_fix",
      "arguments": {
        "finding_id": "<FINDING_ID>",
        "patch_mode": "pr",
        "wait_seconds": 60
      }
    }
  }'
```

---

## 6. Connecting MCP Clients

### A. Gemini Enterprise (Google Cloud Agent Builder)
When registering the custom MCP Action in Gemini Enterprise:
- **Server URL**: `https://<YOUR_CLOUD_RUN_SERVICE_URL>/mcp` (or `https://<YOUR_CLOUD_RUN_SERVICE_URL>/`)
- **Transport**: Streamable HTTP
- **Authentication**:
  - **Important:** Connect Gemini Enterprise to `codemender-mcp` / `codemender-mcp-server` (14 tools, including `list_codemender_issues`), **not** `codemender-runner-mcp` (7 `cm_*` tools only).
  - If deployed with `--allow-unauthenticated`: Select **No Authentication** (or pass `--require-auth-token` and configure **Bearer Token** using Secret Manager `codemender-mcp-auth-token`).
  - If deployed with IAM authentication: Configure OIDC / Service Account token authentication and grant `roles/run.invoker` to the Gemini Enterprise service agent (`deploy.sh` auto-detects project Discovery Engine / Vertex AI service agents).

### B. Claude Desktop / Cursor / Jetski (Direct HTTPS)
Add the following to your `mcp.json` or `claude_desktop_config.json`:
```json
{
  "mcpServers": {
    "codemender": {
      "url": "https://<YOUR_CLOUD_RUN_SERVICE_URL>/mcp",
      "headers": {
        "Authorization": "Bearer <YOUR_GCLOUD_IDENTITY_OR_CM_MCP_AUTH_TOKEN>"
      }
    }
  }
}
```

### C. Local Proxy Mode (Automatic IAM Token Refresh)
To avoid manually refreshing short-lived `gcloud` identity tokens locally in IAM-only mode, run the Cloud Run local proxy:
```bash
gcloud run services proxy "${SERVICE_NAME}" \
  --region="${REGION}" \
  --project="${PROJECT_ID}" \
  --port=8080
```
Then point your local MCP client to `http://localhost:8080/mcp` (or `http://localhost:8080/sse`) with no `Authorization` header required (unless `CM_MCP_AUTH_TOKEN` is also set).

---

## 7. Running Local Development & Unit Tests

Run the unit test suite locally from `codemender-mcp/` using [`requirements-dev.txt`](requirements-dev.txt):

```bash
cd codemender-mcp
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt

# Run all codemender-mcp unit tests (matches .github/workflows/ci.yml)
GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 PYTHONPATH=. \
  pytest tests services/runner codemender -v

# Run only MCP server & HTTP endpoint tests
GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 PYTHONPATH=. \
  pytest tests/test_server.py -v
```

---

## 8. Troubleshooting Common Issues

| Symptom / Error | Root Cause | Resolution |
| :--- | :--- | :--- |
| `ERROR: (gcloud.run.deploy) Could not build the function due to disabled service account ...-compute@developer.gserviceaccount.com` | The Default Compute Engine Service Account used by Cloud Build is disabled in the project. | Enable it with `gcloud iam service-accounts enable <PROJECT_NUMBER>-compute@developer.gserviceaccount.com`, or pass `-b` / `BUILD_SERVICE_ACCOUNT` to `deploy.sh`. |
| `ModuleNotFoundError: No module named 'mcp.server.fastmcp'` | `mcp` SDK 2.x was installed instead of 1.x. | Ensure `requirements.txt` pins `mcp>=1.27.0,<2.0.0`. |
| `HTTP 401 {"error": "unauthorized"}` on `/mcp` or `/sse` | `CM_MCP_AUTH_TOKEN` is configured (`--allow-unauthenticated` mode) and the request omits or sends the wrong `Authorization: Bearer <token>` header. | Fetch the token with `gcloud secrets versions access latest --secret=codemender-mcp-auth-token` and pass it as `Authorization: Bearer ...`. |
| `PermissionError` or `403 Forbidden` creating BigQuery dataset at startup | The runtime SA holds dataset-scoped `roles/bigquery.dataEditor` (without project-wide `bigquery.datasets.create`) and the dataset does not exist yet. | Create `${BQ_DATASET}` first via `deploy.sh` or `bq --headless mk -d "${PROJECT_ID}:${BQ_DATASET}" </dev/null`; `BigQueryStore.ensure_schema()` then creates/migrates `jobs` and `${BQ_TABLE}`. |
| `Client error '405 Method Not Allowed'` or `Session terminated` in Gemini Enterprise | Client sends `OPTIONS`, `DELETE`, or `POST` to `/sse` or `/mcp`. | Handled by `MCPCompatibilityMiddleware` and multi-transport routing in `server.py`. Ensure the deployed image is built from the latest `main` branch. |
| `cm_find` returns `CodeMender execution service unavailable` or `404 Job not found` | The `codemender-runner` Cloud Run Job has not been created in the target project/region. | Verify `CM_RUNNER_JOB_NAME` in `.env` and deploy the runner job (`./deploy.sh` without `--skip-runner-job`). |
