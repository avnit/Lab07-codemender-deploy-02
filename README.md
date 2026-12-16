# [7] Using AI for Sec Ops — Security Agent Lab & Grading Skill (`lab_7`)

Authoritative repository for **[7] Using AI for Sec Ops - Creating your Sec Agent Lab** (*CodeMender MCP · Security Agent Lab*, with optional Wiz support), containing the **CodeMender Security MCP Server**, **CodeMender Ephemeral Runner**, and the on-demand **Goal-Based Verification & Grading Skill** (`verify-deployment`).

---

## Directory Structure

```text
Lab07-codemender-deploy-02/
├── .agents/
│   └── skills/
│       └── verify-deployment/
│           ├── SKILL.md                          # Lab 7 grading skill rules & 5-goal rubrics
│           └── scripts/
│               ├── verify_environment.py         # Main Lab 7 verification engine & Web Assessor client
│               ├── verify_lab.py                 # CLI alias entrypoint for verify_environment.py
│               ├── verify_report_signature.py    # Local cryptographic OIDC JWT signature validator
│               └── test_verify_environment.py    # Unit tests for verify_environment.py
├── .github/
│   └── workflows/
│       └── ci.yml                                # Root CI: codemender-mcp, runner, shell, verifier & docs tests
├── codemender-mcp/                               # 14-tool FastMCP server for Cloud Run or Kubernetes (CodeMender, BQ, Logging)
├── codemender-runner-mcp/                        # Runner MCP server, sandbox runner job (Cloud Run Job or Kubernetes Job) & Terraform modules
├── deploy.sh                                     # One-command deploy: --target cloudrun (default) | gke | local
├── deploy-k8s.sh                                 # Local Kubernetes (kind) deploy, run by deploy.sh --target local
├── k8s/                                          # Kustomize manifests: base/ + overlays/local, overlays/gke (generated)
├── .gitignore                                    # Ignores runtime assessment state, reports, and secrets
└── README.md
```

---

## Deploying Both Services (`deploy.sh`)

A single script at the repository root deploys both MCP servers, the sandbox runner they dispatch to, and everything they depend on. It never prompts, and does **not** ask for a GitHub owner or repository: the target repository is an argument of the MCP tools. Wiz integration was removed from `codemender-mcp`, so deployment is Wiz-free and requires no Wiz secrets or connectors. It deploys to one of three targets:

| `--target` | Runs on | Needs |
| :--- | :--- | :--- |
| `cloudrun` (default) | Cloud Run services + Cloud Run Job | `gcloud`, `bq`, `python3` |
| `gke` | GKE (an Autopilot cluster `codemender` is created if missing; `--gke-cluster`, `--gke-location`) | as above, plus `kubectl` and `gke-gcloud-auth-plugin` |
| `local` | Local Kubernetes (kind, default cluster `ax-local`; `--kind-cluster`) | `docker`, `kind`, `kubectl` (no `gcloud`) |

> **Lab 7 grading:** Goal 2 of the [verification skill](#running-goal-verification-on-demand-only) checks for the Cloud Run service and Cloud Run Job, so use the default `cloudrun` target for graded work. `gke` and `local` run the same code but are not graded.

### Cloud Run (default)

The Cloud Run target needs only `gcloud`, `bq`, and `python3` (no Terraform, no Docker): images are built with Cloud Build. See [Deploying to Kubernetes](#deploying-to-kubernetes-gke-or-local) for the other two targets.

```bash
gcloud config set project <PROJECT_ID>
./deploy.sh
```

| Resource | Name | Source |
| :--- | :--- | :--- |
| Cloud Run service | `codemender-runner-mcp` | `codemender-runner-mcp/` (`docker/mcp.Dockerfile`) |
| Cloud Run service | `codemender-mcp` | `codemender-mcp/` (`Dockerfile`) |
| Cloud Run Job (sandbox both services dispatch to) | `codemender-runner` | `codemender-runner-mcp/` (`cloudbuild.yaml`) |
| Shared | Artifact Registry `codemender-runner`, bucket `codemender-reports-<project>`, BigQuery dataset `codemender` (`jobs` + `${BQ_TABLE}`) | created/reconciled if missing |

Common variations:

```bash
./deploy.sh --only mcp                      # only codemender-mcp
./deploy.sh --only runner-mcp               # only codemender-runner-mcp
./deploy.sh --skip-runner-job               # services only; the job already exists
GITHUB_TOKEN=<token> ./deploy.sh            # optional: private repos + fix PRs (stored in Secret Manager)
./deploy.sh --allow-unauthenticated         # public URLs (runner-mcp uses CM_MCP_AUTH_TOKEN; add --require-auth-token for codemender-mcp)
```

Key deployment behaviors implemented by [`deploy.sh`](deploy.sh):
- **Non-interactive BigQuery schema reconciliation:** Runs all `bq` calls with `--headless` (`</dev/null`), ensures both `jobs` (17 columns) and `${BQ_TABLE}` (default `findings`, 38 `NULLABLE` columns read from [`codemender-mcp/services/runner/store.py`](codemender-mcp/services/runner/store.py)) exist, relaxes any legacy `REQUIRED` columns (such as `created_at`) to `NULLABLE`, and passes `BQ_TABLE=${BQ_TABLE}` to **both** `codemender-runner-mcp` and `codemender-mcp`.
- **Dataset-scoped IAM & Secret reuse:** Grants dataset-scoped `roles/bigquery.dataEditor` on `${BQ_DATASET}` (plus `roles/bigquery.jobUser`, `roles/run.viewer`, `roles/logging.logWriter`, bucket `roles/storage.objectUser`, job `roles/run.jobsExecutorWithOverrides`, and `roles/logging.viewer` on `codemender-mcp`). When `GITHUB_TOKEN` is unset and `codemender-github-token` is absent, reuses an existing `github-token` or `github-mcp-pat` secret if present, and omits `--set-secrets` when empty so existing mounts are never cleared.
- **Public URL auth & Org Policy fallback:** When `--allow-unauthenticated` is passed, provisions or reuses `codemender-mcp-auth-token` in Secret Manager for `codemender-runner-mcp`, while leaving `codemender-mcp` without a static bearer token by default (stripping any previously mounted `CM_MCP_AUTH_TOKEN`) so Gemini Enterprise **No Authentication** and OIDC callers are not rejected with `401` (pass `--require-auth-token` to also require `CM_MCP_AUTH_TOKEN` on `codemender-mcp`). Note that only `codemender-mcp` exposes the 14-tool catalog including `list_codemender_issues` (`codemender-runner-mcp` exposes only the 7 `cm_*` tools). If `--allow-unauthenticated` is rejected by a Domain Restricted Sharing Organization Policy, automatically retries with `--no-invoker-iam-check`.
- **Warm instances for job watchers:** Defaults `MCP_MIN_INSTANCES=1` and `RUNNER_MCP_MIN_INSTANCES=1` (with `--no-cpu-throttling` and `--cpu-boost`) so background job watcher threads are not scaled to zero (set `MCP_MIN_INSTANCES=0` to override).

For the `cloudrun` and `gke` targets, optional values are read from the environment or from [`codemender-mcp/.env.example`](codemender-mcp/.env.example) (`codemender-mcp/.env`); run `./deploy.sh --help` for the full list. Both targets are idempotent: re-running rebuilds only images whose source changed.

For subproject-specific guides, see [`codemender-mcp/README.md`](codemender-mcp/README.md) and [`codemender-mcp/DEPLOYMENT_AND_TESTING_GUIDE.md`](codemender-mcp/DEPLOYMENT_AND_TESTING_GUIDE.md).

---

## Deploying to Kubernetes (GKE or local)

The same two MCP servers and sandbox runner can run on Kubernetes instead of Cloud Run, in namespace `codemender`. The manifests are in [`k8s/base`](k8s/base/); each target adds an overlay.

**GKE** (`./deploy.sh --target gke`) creates the same Artifact Registry repo, bucket, BigQuery dataset, service accounts and Secret Manager secrets as Cloud Run, and builds the same images with Cloud Build. It then creates the cluster if missing (Autopilot; an existing cluster needs Workload Identity enabled), lets the cluster nodes pull from Artifact Registry, binds each Kubernetes ServiceAccount to its GCP service account with **Workload Identity** (no keys), generates `k8s/overlays/gke` (images, project settings, runner sized `RUNNER_CPU` / `RUNNER_MEMORY`) and applies it. Services are `ClusterIP` (reach them with `kubectl port-forward`); `--allow-unauthenticated` makes them `LoadBalancer`s with the same bearer-token rules as Cloud Run (plain HTTP: add an HTTPS Ingress or Gateway for production).

```bash
./deploy.sh --target gke                                  # cluster "codemender" in us-central1
./deploy.sh --target gke --gke-cluster lab --gke-location us-central1-a --allow-unauthenticated
```

**Local** (`./deploy.sh --target local`, which runs [`deploy-k8s.sh`](deploy-k8s.sh)) builds the three images with Docker, loads them into a kind cluster (default `ax-local`) and applies [`k8s/overlays/local`](k8s/overlays/local/). It needs `docker`, `kind` and `kubectl` (it also finds them in `~/.ax/bin`). GCP access comes from an optional service-account key:

```bash
./deploy.sh --target local                                              # no GCP credentials yet
GCP_SA_KEY_FILE=~/sa.json PROJECT_ID=<PROJECT_ID> ./deploy.sh --target local  # full functionality
kubectl -n codemender port-forward svc/codemender-mcp 8080:80                 # http://localhost:8080/mcp
```

| Cloud Run | Kubernetes (`k8s/`) |
| :--- | :--- |
| Service `codemender-mcp` | Deployment + Service `codemender-mcp` (ClientIP session affinity for SSE) |
| Service `codemender-runner-mcp` | Deployment + Service `codemender-runner-mcp` |
| Job `codemender-runner` | Suspended CronJob `codemender-runner`, used only as a template: each `cm_find` / `cm_validate` / `cm_fix` call creates one Job from it with the container args overridden |
| `roles/run.jobsExecutorWithOverrides` | Role `codemender-job-dispatcher` (get the CronJob, create/get Jobs) bound to the two MCP ServiceAccounts |
| Runtime service accounts | GKE: Workload Identity to the same GCP service accounts. Local: optional key in Secret `gcp-credentials` (`key.json`) |
| Secret Manager | Secret `codemender-secrets` (`github-token`, `mcp-auth-token`, `runner-mcp-auth-token`), optional; GKE fills it from Secret Manager |

The dispatcher is chosen by `CM_JOB_BACKEND` (`cloudrun`, the default, or `kubernetes`; see `make_job_dispatcher` in `codemender-mcp/services/runner/cloud.py`), so Cloud Run deployments keep working unchanged. Local non-secret settings live in `k8s/overlays/local/config.env` (created from [`config.env.example`](k8s/overlays/local/config.env.example)); on GKE, `deploy.sh` writes them.

BigQuery, GCS, Cloud Logging and Vertex AI remain Google services. On local Kubernetes without `GCP_SA_KEY_FILE`, `codemender-mcp` starts and serves `/healthz`, but its tools return errors, and `codemender-runner-mcp` (which opens BigQuery at startup) is kept at 0 replicas. The key's service account needs the same roles `deploy.sh` grants: BigQuery `dataEditor` on the dataset and `jobUser`, `storage.objectUser` on the transit bucket, `logging.logWriter` and `logging.viewer`, and `aiplatform.user` for the runner.

---

## Supported Lab 7 Goals (`--list-goals`)

All 5 sequential goals combine to **100 total points** (weighted by student effort and complexity), with a **90 / 100 (90%)** passing threshold:

| Goal Identifier | Description | Total Points | Rubric Steps |
| :--- | :--- | :---: | :--- |
| `goal-1-target-app-deployment` | **Goal 1: Deploy Vulnerable Target App & GitHub Branch Protection** | 15 pts | GCP APIs & Build IAM (3 pts), `watchlist` Multi-Container Cloud Run (4 pts), Live `CM-0001`/`CM-0002` Baseline (4 pts), GitHub Repo & `main` Protection (4 pts) |
| `goal-2-codemender-mcp-deployment` | **Goal 2: Deploy CodeMender MCP Server, Runner Sandbox & Seed BigQuery** | 25 pts | BQ Dataset, GCS Bucket & Dataset-Scoped IAM (6 pts), `codemender-mcp` / `codemender-mcp-server` & `codemender-runner` (7 pts), GE Transport & 14 Tools (6 pts), Seeded Findings & SQL Guardrail (6 pts) |
| `goal-3-enterprise-mcp-connectors` | **Goal 3: Configure Wiz (Optional), GitHub & Cloud Logging MCP Connectors** | 20 pts | Optional Wiz Onboarding & Secrets (`SKIPPED` 0 pts when absent, or 5 pts if configured), GitHub PAT & GE Custom MCP Org Policy (6 pts / 5 pts), Cloud Logging Remote MCP (7 pts / 5 pts), Seeded `logs/codemender` Correlation (7 pts / 5 pts) |
| `goal-4-hitl-remediation` | **Goal 4: Human-in-the-Loop Remediation & Sandbox Verification (`CM-0001`)** | 15 pts | Remediation Branch & PR (4 pts), Parameterized SQL Fix in `app/db.py` (5 pts), Sandbox Validation Audit Trail (4 pts), Human Merge Guardrail (2 pts) |
| `goal-5-cloud-armor-protection` | **Goal 5: Cloud Armor WAF & Ingress Lockdown (`watchlist`)** | 25 pts | Cloud Run LB Ingress & IaC (6 pts), Cloud Armor Default Deny & SQLi/LFI WAF (7 pts), Serverless NEG & External ALB (6 pts), Live `403` Blocking & Log Audit (6 pts) |
| **Total (Passing: 90 / 100)** | **All 5 Lab 7 Goals Combined** | **100 pts** | **20 Steps / 37 Verification Checks** |

---

## Continuous Integration (`.github/workflows/ci.yml`)

The root GitHub Actions workflow ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) validates both subprojects and repository hygiene on push and pull requests to `main`:
- **`codemender-mcp`**: Installs [`codemender-mcp/requirements-dev.txt`](codemender-mcp/requirements-dev.txt) and runs `pytest tests services/runner codemender -v`.
- **`codemender-runner-mcp`**: Installs workspace packages and runs `make test` plus `scripts/tests`.
- **`repo-checks`**: Runs `bash -n` on all `.sh` files, `py_compile` + unit tests for `verify_environment.py`, and repo-wide Markdown link/anchor validation via [`codemender-runner-mcp/scripts/tests/test_docs_links.py`](codemender-runner-mcp/scripts/tests/test_docs_links.py).

---

## Running Goal Verification (On-Demand Only)

```bash
# Inspect all registered Lab 7 goals and their completion status
python3 .agents/skills/verify-deployment/scripts/verify_environment.py --list-goals

# Evaluate the next uncompleted goal (reads ~/lab.env and .assessment_state.json automatically)
python3 .agents/skills/verify-deployment/scripts/verify_environment.py

# Explicitly evaluate a specific goal and submit to the Web Assessor Application (WAA)
python3 .agents/skills/verify-deployment/scripts/verify_environment.py \
  --goal goal-1-target-app-deployment \
  --github-org "<GITHUB_USERNAME_OR_ORG>" \
  --submit-url "<WEB_ASSESSOR_URL>/api/v1/submissions" \
  --enrollment-key "<COHORT_ENROLLMENT_KEY>"
```

---

## Key Features

1. **Strict On-Demand & Read-Only Policy**: Never runs automatically after deployments and never mutates workspace files, GitHub repos, or GCP resources.
2. **Sequential Goal Progression**: Automatically evaluates the next uncompleted goal so later hardening steps (e.g., Goal 5 Cloud Armor lockdown) never invalidate Goal 1 baseline scores.
3. **Cohort Key & Lab Context Persistence**: Prompts once for the Cohort Enrollment Key, remembers it alongside `project_id`, `region`, and `github_org` in `.assessment_state.json` (gitignored), and never embeds secret payloads in reports.
4. **Cryptographic Anti-Cheat Attestation**: Computes `SHA-256` over the canonical assessment JSON payload and mints an asymmetric `RS256` Google IAM OIDC JWT binding the student identity, GCP project, `lab_7`, `goal_id`, and score.
