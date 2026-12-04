# Code Mender Triage MCP Server (GCP Cloud Run)

A Model Context Protocol (MCP) server running on **Google Cloud Run** to run CodeMender scans and fixes, and to inspect, query, and triage security findings in **BigQuery**, correlated with execution, sandbox, and diagnostic traces from **Cloud Logging**.

---

## Architecture Overview

```mermaid
flowchart LR
    subgraph Client["MCP Client (Claude, Cursor, Jetski, Gemini Enterprise)"]
        A[MCP Client]
    end

    subgraph CloudRun["GCP Cloud Run (codemender-mcp)"]
        AUTH["BearerAuthMiddleware (optional CM_MCP_AUTH_TOKEN)\n+ MCPCompatibilityMiddleware"]
        B["FastMCP Server (/mcp, /sse, /messages)"]
        C["Cloud Run Health Check (/healthz)"]
        R["Runner Service (find, validate, fix)"]
        D["BigQuery Service"]
        E["Cloud Logging Service"]
        AUTH --> B
        B --> R
        B --> D
        B --> E
    end

    subgraph Runner["Cloud Run Job (codemender-runner)"]
        J["Ephemeral Job Execution\n(find-full / verify / fix)"]
        R -->|Launch / Watch| J
    end

    subgraph GCP["Google Cloud Platform"]
        S[("Cloud Storage\n(code snapshots & SARIF)")]
        F[("BigQuery\n(codemender.jobs & findings)")]
        G[("Cloud Logging\n(Traces, Sandbox Logs, Diagnostics)")]
        R -->|Upload Tarball / Read SARIF| S
        J -->|Fetch Input / Write Output| S
        R -->|Store Findings & Patches| F
        D -->|ADC / Query Jobs| F
        E -->|ADC / Entries Filter| G
    end

    subgraph GitHub["GitHub"]
        GH["GitHub Repositories\n(Pull Requests & Branches)"]
        R -->|Push Fix Branch & Open PR| GH
    end

    A -->|Streamable HTTP / SSE / HTTPS| AUTH
```

---

## Features & Capabilities

### 1. Code Mender Execution & Auto-Fix (Cloud Run Jobs & BigQuery)
Launch repository vulnerability scans, exploitability verification, and automated patch generation:
- **`cm_find`**: Scan a git repository (`owner/repo` or HTTPS URL). Clones the repository (depth 2 by default for differential safety, with full-fetch fallback), launches an isolated Cloud Run Job (`codemender-runner find-full`), parses SARIF 2.1.0 findings (including partial SARIF rescued on `cm` exit code `50`), and persists findings into `${BQ_DATASET}.${BQ_TABLE}`.
- **`cm_validate`**: Run `cm verify` on a finding to test exploitability in an ephemeral sandbox. Resolves canonical IDs across `finding_id`, `issue_id`, `wiz_issue_id`, and `id`, synthesizes OASIS SARIF 2.1.0 when seeded rows lack stored SARIF, and updates finding status in BigQuery to `VERIFIED` (exploitable), `FALSE_POSITIVE` (refuted), or `INCONCLUSIVE`.
- **`cm_fix`**: Synthesize a verified fix for a finding using `cm fix`. Stores the unified diff patch in BigQuery, and by default pushes branch `codemender/fix-<finding_id>` (using `commit_sha` or `ref` fallback) and opens a GitHub Pull Request.
- **`cm_apply_patch`**: Re-push an already generated and stored patch to the repository (as a PR or branch).
- **`cm_job_status`**: Poll the execution state (`STAGING`, `RUNNING`, `SUCCEEDED`, `FAILED`) of any find, validate, or fix job, with optional blocking timeout (`wait_seconds`). On Cloud Run startup (`_lifespan`), active `STAGING`/`RUNNING` jobs are resumed automatically in a background watcher thread.
- **`cm_list_findings`**: List findings stored in BigQuery filtered by repository, status (`OPEN`, `VERIFIED`, `FALSE_POSITIVE`, `FIXED`, `PATCHED`), or scan job ID.
- **`cm_get_finding`**: Get full finding details including vulnerability fingerprint, CWE/OWASP metadata, unified diff patch, verification verdict, and PR link.

### 2. BigQuery Inspection (Code Mender Findings)
- **`list_codemender_issues`**: Query and filter security issues published by Code Mender. Filter by severity (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`), status (`OPEN`, `VERIFIED`, `FALSE_POSITIVE`, `INCONCLUSIVE`, `FIXED`, `PATCHED`), repository (normalized across `owner/repo` and full GitHub HTTPS/SSH URLs), rule ID / vulnerability type (`rule_id`), scan job (`scan_job_id`), date range, or text search over `message`, `title`, `description`, `file_path`, `rule_id`, `cwe_id`, `vulnerability_type`, and `wiz_issue_id`.
- **`get_issue_details`**: Fetch full details for a specific `finding_id`, `issue_id`, `wiz_issue_id`, or `id`, including code snippets, generated patches / diffs, verification results, and remediation status.
- **`get_issues_summary`**: High-level aggregated statistics: total findings, open vs. resolved counts, severity breakdown, and top 5 recurring vulnerabilities.

These tools read `${BQ_DATASET}.${BQ_TABLE}` (default `codemender.findings`; schema: 38 `NULLABLE` columns in [`services/runner/store.py`](services/runner/store.py)). Column names are probed from the live table with a bounded TTL (`BQ_COLUMNS_CACHE_TTL`, default `300.0`s), so legacy issue-style column names (`issue_id`, `repository`, `vulnerability_type`, `cwe_id`, `session_id`, `title`, `description`, `wiz_issue_id`) remain readable. `VERIFIED` means a finding was confirmed exploitable; only `FIXED` and `PATCHED` count as resolved.

**Severity mapping.** `cm_find` stores `CRITICAL`, `HIGH`, `MEDIUM`, or `LOW` (`services/severity.py`). When the SARIF rule or result carries a `security-severity` score, that decides: 9.0–10.0 `CRITICAL`, 7.0–8.9 `HIGH`, 4.0–6.9 `MEDIUM`, below 4.0 `LOW`. Otherwise the SARIF level decides: `error` -> `HIGH`, `warning` -> `MEDIUM`, `note`/`none` -> `LOW`. Rows stored earlier with raw SARIF levels are mapped the same way when read, with the stored value returned as `sarif_level`.

- **`get_bigquery_schema`**: Inspect BigQuery table schemas, columns, types, and descriptions to guide custom queries.
- **`query_codemender_bigquery`**: Execute read-only SQL queries (`SELECT` and `WITH` statements only) validated by a single-pass SQL scanner that strips comments/literals (including triple-quoted literals), rejects multi-statement `;` and 17 mutation/scripting keywords (`DELETE`, `UPDATE`, `INSERT`, `DROP`, `ALTER`, `CREATE`, `TRUNCATE`, `MERGE`, `GRANT`, `CALL`, `EXECUTE`, `EXPORT`, `LOAD`, `DECLARE`, `SET`, `REVOKE`, `BEGIN`), and appends an outer `LIMIT` at nesting depth 0 when omitted.

### 3. Cloud Logging Correlation (Diagnostics & Traces)
- **`get_issue_logs`**: Correlates logs with a specific finding ID or Code Mender `session_id`, validating `min_severity` enums and strict RFC 3339 timestamps and escaping filter values before querying Cloud Logging.
- **`search_codemender_logs`**: Search Cloud Logging across Code Mender jobs and workers for exceptions, sandbox policy violations, or scan failures with escaped/validated filter inputs.

### 4. MCP Resources & Prompts
- **Resource `codemender://schema`**: BigQuery schema representation of the findings table.
- **Resource `codemender://critical-issues`**: Live list of the most recent critical findings.
- **Prompt `triage_issue`**: Automated investigation prompt guiding the LLM to inspect the issue in BigQuery, fetch correlated logs, review the patch diff, and recommend next actions.
- **Prompt `diagnose_remediation_failure`**: Automated prompt guiding the LLM to diagnose why a Code Mender patch or verification run failed.

---

## File Structure

```text
codemender-mcp/
├── .dockerignore                      # Excludes tests, testdata, caches, .env, and *.md from images
├── .env.example                       # Configuration template: copy to .env and fill in values
├── cloudbuild.yaml                    # Cloud Build trigger configuration
├── codemender/                        # Core CodeMender SARIF 2.1.0 parsing, runner CLI, and config
├── config.py                          # Pydantic settings loaded from .env / environment variables
├── DEPLOYMENT_AND_TESTING_GUIDE.md    # End-to-end deployment, testing, and troubleshooting runbook
├── deploy.sh                          # Standalone Wiz-free deployer for Runner Job + MCP Service
├── Dockerfile                         # Non-root (appuser) Cloud Run container image with git
├── README.md                          # Project documentation
├── requirements-dev.txt               # Dev/test dependencies (-r requirements.txt, pytest, setuptools)
├── requirements.txt                   # Pinned runtime dependencies (mcp, google-cloud-*, PyYAML, etc.)
├── server.py                          # FastMCP ASGI app, BearerAuthMiddleware, CORS, and _lifespan
├── services/
│   ├── __init__.py
│   ├── bigquery_service.py            # BigQuery client, char-level SQL scanner, and TTL schema cache
│   ├── logging_service.py             # Cloud Logging client with filter escaping and input validation
│   ├── runner_service.py              # Runner service manager & startup schema/resume wrapper
│   ├── severity.py                    # Unified CRITICAL / HIGH / MEDIUM / LOW severity mapping
│   └── runner/                        # CodeMender execution engine (Cloud Run Jobs, GCS, git/PRs)
│       ├── cloud.py                   # Cloud Run Jobs client & GCS transit bucket manager
│       ├── repo.py                    # Git & GitHub client (cloning, -- guards, branch push, PRs)
│       ├── server.py                  # Standalone runner MCP server
│       ├── service.py                 # CodeMenderService orchestrating find, validate, and fix
│       ├── settings.py                # Runner-specific settings dataclass (incl. bq_table)
│       ├── store.py                   # BigQueryStore & InMemoryStore (38-col findings, 17-col jobs)
│       ├── test_server.py             # Unit tests for runner MCP server
│       └── test_service.py            # Unit tests for CodeMenderService & seeded finding synthesis
└── tests/
    ├── __init__.py
    ├── test_bigquery_security.py      # SQL lexer / guardrail & filter normalization tests
    ├── test_logging_service.py        # Cloud Logging filter escaping & timestamp/severity tests
    ├── test_server.py                 # FastMCP server, auth, CORS, BigQuery, and schema tests
    └── test_severity.py               # Severity mapping unit tests
```

---

## Configuration

All settings can live in `.env` (git-ignored and excluded by `.dockerignore`):

```bash
cp .env.example .env
# Edit .env and fill in your values
```

- **Local runs:** [`config.py`](config.py) reads `.env` automatically.
- **Cloud Run:** [`../deploy.sh`](../deploy.sh) (at the repo root) and [`deploy.sh`](deploy.sh) (in `codemender-mcp/`) read `.env` without sourcing it and pass configuration to Cloud Run. `GITHUB_TOKEN` and `CM_MCP_AUTH_TOKEN` (for `codemender-runner-mcp` in `--allow-unauthenticated` mode, or `codemender-mcp` when `--require-auth-token` is also passed) are stored in Secret Manager and mounted via `--update-secrets`, never as plain environment variables.
- **Precedence:** Environment variables already set in your shell override `.env` for local runs; CLI flags override `.env` for `deploy.sh`.

| Variable | Description | Default |
| :--- | :--- | :--- |
| `GCP_PROJECT_ID` | GCP Project ID (`GOOGLE_CLOUD_PROJECT` also accepted) | ADC Project |
| `GCP_REGION` | GCP region (`deploy.sh` also accepts `REGION`) | `us-central1` |
| `SERVICE_NAME` | Cloud Run service name (`codemender-mcp/deploy.sh`; root `../deploy.sh` uses `codemender-mcp`) | `codemender-mcp-server` |
| `BQ_DATASET` | BigQuery dataset containing Code Mender `jobs` and findings tables | `codemender` |
| `BQ_TABLE` | BigQuery findings table name inside `BQ_DATASET` | `findings` |
| `BQ_LOCATION` | BigQuery dataset location | `US` |
| `BQ_COLUMNS_CACHE_TTL` | Schema column cache TTL in seconds (`<= 0` disables caching) | `300.0` |
| `LOG_NAME_FILTER` | Log name filter or prefix for Code Mender logs | `codemender` |
| `CM_RUNNER_JOB_NAME` | Cloud Run Job name for find/validate/fix execution | `codemender-runner` |
| `CM_REPORTS_BUCKET` | GCS transit bucket for code snapshots & SARIF | `codemender-reports-<PROJECT_ID>` |
| `CM_DEFAULT_PATCH_MODE` | Auto-fix patch mode (`pr`, `branch`, or `none`) | `pr` |
| `CM_POLL_INTERVAL_SECONDS` | Job polling interval in seconds | `20` |
| `CM_JOB_WATCH_TIMEOUT_SECONDS` | Max seconds to watch a running job | `14400` |
| `CM_WORK_DIR` | Local scratch directory for git clones and tarballs | `/tmp/cm-mcp` |
| `GITHUB_TOKEN` | GitHub PAT (`repo` scope) for cloning & opening fix PRs | _(empty)_ |
| `GITHUB_API_URL` | GitHub REST API base URL | `https://api.github.com` |
| `GIT_AUTHOR_NAME` | Commit author name for auto-fix branches | `CodeMender Bot` |
| `GIT_AUTHOR_EMAIL` | Commit author email for auto-fix branches | `codemender-bot@users.noreply.github.com` |
| `CM_MCP_AUTH_TOKEN` | Optional static bearer token required on MCP HTTP requests (`BearerAuthMiddleware`) | _(unset)_ |
| `CORS_ALLOWED_ORIGINS` | Comma-separated CORS origins (`*` keeps `allow_credentials=False`) | `*` |
| `MCP_MIN_INSTANCES` | Minimum warm Cloud Run instances (`deploy.sh` / `../deploy.sh`) | `1` |
| `PORT` | HTTP port to listen on (injected by Cloud Run) | `8080` |
| `HOST` | Host address to bind | `0.0.0.0` |

---

## Quick Start: Local Development

### 1. Install Dependencies
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
```

### 2. Create Your Config File
```bash
cp .env.example .env
```
Edit `.env` and set `GCP_PROJECT_ID`.

### 3. Authenticate with Google Cloud
Ensure Application Default Credentials (ADC) are configured:
```bash
gcloud auth application-default login
gcloud config set project YOUR_PROJECT_ID
```

### 4. Run Unit Tests
```bash
GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 PYTHONPATH=. \
  pytest tests services/runner codemender -v
```

### 5. Run the Server Locally
```bash
python3 server.py
```
The server starts on `http://0.0.0.0:8080`:
- **Health check**: `http://localhost:8080/healthz`
- **Root info**: `http://localhost:8080/`
- **MCP Streamable HTTP Endpoint**: `http://localhost:8080/mcp`
- **MCP SSE Endpoint**: `http://localhost:8080/sse`

---

## Deploying to Google Cloud Run

See [`DEPLOYMENT_AND_TESTING_GUIDE.md`](DEPLOYMENT_AND_TESTING_GUIDE.md) for the complete end-to-end deployment and testing runbook. Deployment is Wiz-free (Wiz integration was removed from `codemender-mcp`).

### Option 1: Root Unified Deploy (`../deploy.sh`, Recommended)

From the repository root, [`../deploy.sh`](../deploy.sh) deploys both `codemender-runner-mcp` and `codemender-mcp`, plus the `codemender-runner` Cloud Run Job, GCS transit bucket, Artifact Registry repo, and BigQuery `jobs` + `${BQ_TABLE}` (38-column `NULLABLE`) tables:

```bash
cd ..
./deploy.sh -p "<PROJECT_ID>" -r "us-central1"
```

Pass `--only mcp` to deploy only `codemender-mcp`, or `--allow-unauthenticated` to enable public URLs (`codemender-runner-mcp` uses `CM_MCP_AUTH_TOKEN`; `codemender-mcp` defaults to no static bearer token for Gemini Enterprise **No Authentication** compatibility — add `--require-auth-token` to opt in) with automatic `--no-invoker-iam-check` fallback under Domain Restricted Sharing.

### Option 2: Standalone Subproject Script (`./deploy.sh`)

Inside `codemender-mcp/`, [`deploy.sh`](deploy.sh) deploys both `codemender-runner` (Cloud Run Job) and `codemender-mcp-server` (or `-s codemender-mcp`) with zero Terraform and zero `--github-owner`:

1. Enables required GCP APIs (`serviceusage`, `cloudresourcemanager`, `iam`, `run`, `bigquery`, `logging`, `storage`, `artifactregistry`, `cloudbuild`, `aiplatform`, `secretmanager`).
2. Provisions GCS transit bucket `gs://codemender-reports-<PROJECT_ID>`, BigQuery dataset `${BQ_DATASET}`, and `jobs` + `${BQ_TABLE}` tables (`bq --headless </dev/null`, relaxing any `REQUIRED` columns to `NULLABLE`).
3. Provisions least-privilege service accounts (`codemender-runner-sa` and `codemender-mcp-sa`) with dataset-scoped `roles/bigquery.dataEditor` on `${BQ_DATASET}`, `roles/bigquery.jobUser`, `roles/logging.viewer`, `roles/logging.logWriter`, `roles/run.viewer`, bucket `roles/storage.objectUser`, job `roles/run.jobsExecutorWithOverrides`, and `roles/iam.serviceAccountUser` on the runner SA.
4. Reuses existing Secret Manager GitHub secrets (`github-token`, `github-mcp-pat`, or `codemender-github-token`) when present, and provisions `codemender-mcp-auth-token` when both `--allow-unauthenticated` and `--require-auth-token` are passed (otherwise removes any stale `CM_MCP_AUTH_TOKEN` mount).
5. Builds the non-root [`Dockerfile`](Dockerfile) (`USER appuser`) and deploys to Cloud Run with `MCP_MIN_INSTANCES=1`, `--no-cpu-throttling`, `--cpu-boost`, `--session-affinity`, and `--no-invoker-iam-check` fallback if `allUsers` is blocked.

```bash
cp .env.example .env   # first time only; then edit .env
./deploy.sh -p "<PROJECT_ID>" -r "us-central1"
```

Common flags in `codemender-mcp/deploy.sh`:
- `--runner-only` / `--mcp-only`: Deploy only the runner job or only the MCP service.
- `-p, --project PROJECT_ID`, `-r, --region REGION`, `-s, --service SERVICE_NAME` (default `codemender-mcp-server`).
- `-j, --job JOB_NAME`, `-d, --dataset DATASET`, `-t, --table TABLE`, `--bucket BUCKET_NAME`, `--ar-repo REPO_NAME`.
- `-b, --build-service-account SA`, `--runner-dir PATH`, `--allow-unauthenticated`, `--private`, `--github-token-from-gh`, `--dry-run`, `-h, --help`.

### Option 3: Manual Step-by-Step Deployment with `gcloud`

```bash
PROJECT_ID="your-project-id"
REGION="us-central1"
SERVICE_NAME="codemender-mcp"
SA_NAME="codemender-mcp-sa"
SA_EMAIL="${SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"

# 1. Enable GCP APIs
gcloud services enable run.googleapis.com bigquery.googleapis.com logging.googleapis.com \
  cloudbuild.googleapis.com storage.googleapis.com secretmanager.googleapis.com --project="${PROJECT_ID}"

# 2. Create Service Account & grant least-privilege IAM
gcloud iam service-accounts create "${SA_NAME}" \
  --display-name="Code Mender MCP Server Runtime SA" \
  --project="${PROJECT_ID}"

bq --headless --project_id="${PROJECT_ID}" --location=US mk --dataset "${PROJECT_ID}:codemender" </dev/null || true
bq --headless --project_id="${PROJECT_ID}" --location=US query --use_legacy_sql=false \
  "GRANT \`roles/bigquery.dataEditor\` ON SCHEMA \`${PROJECT_ID}.codemender\` TO \"serviceAccount:${SA_EMAIL}\"" </dev/null

for ROLE in roles/bigquery.jobUser roles/logging.viewer roles/logging.logWriter roles/run.viewer; do
  gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
    --member="serviceAccount:${SA_EMAIL}" --role="${ROLE}" --condition=None
done

# 3. Deploy to Cloud Run
gcloud run deploy "${SERVICE_NAME}" \
  --source="." \
  --project="${PROJECT_ID}" \
  --region="${REGION}" \
  --service-account="${SA_EMAIL}" \
  --port=8080 \
  --cpu=1 \
  --memory=1Gi \
  --min-instances=1 \
  --no-cpu-throttling \
  --cpu-boost \
  --session-affinity \
  --set-env-vars="GCP_PROJECT_ID=${PROJECT_ID},GCP_REGION=${REGION},BQ_DATASET=codemender,BQ_TABLE=findings" \
  --no-allow-unauthenticated
```

---

## Verifying the Deployment

Get the assigned Cloud Run URL (`codemender-mcp` from root `../deploy.sh`, or `codemender-mcp-server` if using `codemender-mcp/deploy.sh` defaults):
```bash
SERVICE_URL=$(gcloud run services describe codemender-mcp \
  --region=us-central1 \
  --format='value(status.url)')

echo "Service URL: ${SERVICE_URL}"
```

Test the health check endpoint (`/healthz` is exempt from `BearerAuthMiddleware`, though Cloud Run IAM mode requires an identity token):
```bash
curl -fsS -H "Authorization: Bearer $(gcloud auth print-identity-token)" \
  "${SERVICE_URL}/healthz"
```

Expected output:
```json
{
  "status": "healthy",
  "service": "codemender-mcp-server",
  "project": "your-project-id",
  "dataset": "codemender",
  "table": "findings",
  "runner_configured": true
}
```

---

## Connecting MCP Clients

Connect your MCP client to Streamable HTTP (`${SERVICE_URL}/mcp`, recommended) or SSE (`${SERVICE_URL}/sse`):

### 1. Claude Desktop / Cursor / Jetski
- **IAM mode (default):** Use `Bearer $(gcloud auth print-identity-token)` or `gcloud run services proxy codemender-mcp --region us-central1 --port 8080` and connect to `http://localhost:8080/mcp` (or `/sse`).
- **Public mode (`--allow-unauthenticated`):** No `Authorization` header is required on `codemender-mcp` by default (for Gemini Enterprise **No Authentication** compatibility); if deployed with `--require-auth-token`, pass the Secret Manager bearer token `CM_MCP_AUTH_TOKEN` (`codemender-mcp-auth-token`).

```json
{
  "mcpServers": {
    "codemender": {
      "url": "https://<your-service-url>.a.run.app/mcp",
      "headers": {
        "Authorization": "Bearer <IDENTITY_OR_CM_MCP_AUTH_TOKEN>"
      }
    }
  }
}
```

---

## Example Tool Invocations

### 1. Find Open Critical Findings in a Repository
```json
{
  "name": "list_codemender_issues",
  "arguments": {
    "repository": "frontend-service",
    "severity": "CRITICAL",
    "status": "OPEN",
    "limit": 10
  }
}
```

### 2. Inspect Patch and Remediation Details
```json
{
  "name": "get_issue_details",
  "arguments": {
    "issue_id": "CM-0001"
  }
}
```

### 3. Retrieve Cloud Logging Traces for a Failing Fix
```json
{
  "name": "get_issue_logs",
  "arguments": {
    "issue_id": "CM-0001",
    "min_severity": "WARNING"
  }
}
```
