#!/usr/bin/env bash
# ==============================================================================
# deploy.sh
#
# Unified deployment script for the CodeMender MCP Server and Runner Job:
#   1. codemender-runner      (Cloud Run Job + Artifact Registry + GCS transit bucket)
#   2. codemender-mcp-server  (Cloud Run Service + BigQuery + Logging + GitHub)
#
# Zero Terraform and zero --github-owner required.
#
# Examples:
#   ./deploy.sh -p "${PROJECT_ID}" -r "${REGION}"
#   ./deploy.sh -p "${PROJECT_ID}" -r "${REGION}" --runner-only
#   ./deploy.sh -p "${PROJECT_ID}" -r "${REGION}" --mcp-only
#   ./deploy.sh -p "${PROJECT_ID}" -r "${REGION}" --runner-dir ../codemender-runner-mcp
# ==============================================================================
set -euo pipefail

if [[ -t 1 ]]; then
  BOLD="\033[1m"
  GREEN="\033[0;32m"
  BLUE="\033[0;34m"
  YELLOW="\033[0;33m"
  RED="\033[0;31m"
  RESET="\033[0m"
else
  BOLD=""
  GREEN=""
  BLUE=""
  YELLOW=""
  RED=""
  RESET=""
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TMP_WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/codemender-deploy.XXXXXX")"
cleanup() {
  rm -rf "${TMP_WORK_DIR}"
}
trap cleanup EXIT

# Safe allowlist parser for .env (parsed, never sourced; existing env wins).
ENV_KEYS=" GCP_PROJECT_ID PROJECT_ID REGION GCP_REGION SERVICE_NAME BQ_DATASET BQ_TABLE \
BQ_LOCATION LOG_NAME_FILTER CM_RUNNER_JOB_NAME CM_REPORTS_BUCKET CM_DEFAULT_PATCH_MODE \
GITHUB_TOKEN GITHUB_API_URL GITHUB_SECRET_NAME AUTH_SECRET GIT_AUTHOR_NAME GIT_AUTHOR_EMAIL \
ALLOW_UNAUTHENTICATED REQUIRE_MCP_AUTH_TOKEN INVOKER_MEMBERS BUILD_SERVICE_ACCOUNT MCP_MIN_INSTANCES CM_RUNNER_DIR "
load_env_file() {
  local file="$1" line key val
  [[ -f "${file}" ]] || return 0
  echo "Loading configuration from ${file}"
  while IFS= read -r line || [[ -n "${line}" ]]; do
    line="${line%$'\r'}"
    [[ "${line}" =~ ^[[:space:]]*(export[[:space:]]+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$ ]] || continue
    key="${BASH_REMATCH[2]}"
    val="${BASH_REMATCH[3]}"
    [[ "${ENV_KEYS}" == *" ${key} "* ]] || continue
    [[ -z "${!key+x}" ]] || continue
    if [[ "${val}" =~ ^\"(.*)\"$ || "${val}" =~ ^\'(.*)\'$ ]]; then
      val="${BASH_REMATCH[1]}"
    fi
    printf -v "${key}" '%s' "${val}"
  done < "${file}"
}

ENV_FILE="${ENV_FILE:-${REPO_ROOT}/.env}"
load_env_file "${ENV_FILE}"

if [[ "${GCP_PROJECT_ID:-}" == "your-gcp-project-id" ]]; then
  GCP_PROJECT_ID=""
fi
if [[ "${PROJECT_ID:-}" == "your-gcp-project-id" ]]; then
  PROJECT_ID=""
fi

PROJECT_ID="${PROJECT_ID:-${GCP_PROJECT_ID:-$(gcloud config get-value core/project --quiet 2>/dev/null || echo "")}}"
REGION="${REGION:-${GCP_REGION:-us-central1}}"
SERVICE_NAME="${SERVICE_NAME:-codemender-mcp-server}"
SA_NAME="${SA_NAME:-codemender-mcp-sa}"
BQ_DATASET="${BQ_DATASET:-codemender}"
BQ_TABLE="${BQ_TABLE:-findings}"
BQ_LOCATION="${BQ_LOCATION:-US}"
LOG_NAME_FILTER="${LOG_NAME_FILTER:-codemender}"
ALLOW_UNAUTHENTICATED="${ALLOW_UNAUTHENTICATED:-false}"
REQUIRE_MCP_AUTH_TOKEN="${REQUIRE_MCP_AUTH_TOKEN:-false}"
INVOKER_MEMBERS="${INVOKER_MEMBERS:-}"
BUILD_SERVICE_ACCOUNT="${BUILD_SERVICE_ACCOUNT:-}"
MCP_MIN_INSTANCES="${MCP_MIN_INSTANCES:-1}"

CM_RUNNER_JOB_NAME="${CM_RUNNER_JOB_NAME:-codemender-runner}"
RUNNER_SA_NAME="${RUNNER_SA_NAME:-codemender-runner-sa}"
AR_REPO="${AR_REPO:-codemender-runner}"
CM_REPORTS_BUCKET="${CM_REPORTS_BUCKET:-}"
REPORTS_BUCKET_TTL_DAYS="${REPORTS_BUCKET_TTL_DAYS:-7}"
RUNNER_CPU="${RUNNER_CPU:-2000m}"
RUNNER_MEMORY="${RUNNER_MEMORY:-8Gi}"
RUNNER_TIMEOUT="${RUNNER_TIMEOUT:-10800s}"
CM_RUNNER_DIR="${CM_RUNNER_DIR:-}"
CM_RUNNER_REPO_URL="${CM_RUNNER_REPO_URL:-https://github.com/avnit/codemender-runner-mcp.git}"
CM_RUNNER_REPO_REF="${CM_RUNNER_REPO_REF:-main}"

CM_DEFAULT_PATCH_MODE="${CM_DEFAULT_PATCH_MODE:-pr}"
GITHUB_TOKEN="${GITHUB_TOKEN:-}"
GITHUB_API_URL="${GITHUB_API_URL:-https://api.github.com}"
GITHUB_SECRET_NAME="${GITHUB_SECRET_NAME:-codemender-github-token}"
AUTH_SECRET="${AUTH_SECRET:-codemender-mcp-auth-token}"
GIT_AUTHOR_NAME="${GIT_AUTHOR_NAME:-CodeMender Bot}"
GIT_AUTHOR_EMAIL="${GIT_AUTHOR_EMAIL:-codemender-bot@users.noreply.github.com}"
GH_FROM_CLI="false"

DEPLOY_RUNNER="true"
DEPLOY_MCP="true"
FORCE_REBUILD="false"
DRY_RUN="false"

print_usage() {
  cat <<EOF
Usage: $0 [OPTIONS]

Deploys both the CodeMender Runner (Cloud Run Job) and the CodeMender Security
MCP Server (Cloud Run Service) to Google Cloud Run in a single command.
Zero Terraform and zero --github-owner required.

Component Selection (default: deploy both Runner Job and MCP Service):
  --runner-only, --skip-mcp         Deploy only the codemender-runner Cloud Run Job & transit infra
  --mcp-only, --skip-runner         Deploy only the codemender-mcp-server Cloud Run Service

General Options:
  -p, --project PROJECT_ID          GCP Project ID (default: .env or current gcloud project)
  -r, --region REGION               GCP Region (default: us-central1)
  -s, --service SERVICE_NAME        MCP Cloud Run Service name (default: codemender-mcp-server)
  -j, --job JOB_NAME                Runner Cloud Run Job name (default: codemender-runner)
  -d, --dataset DATASET             BigQuery dataset name (default: codemender)
  -t, --table TABLE                 BigQuery findings table name (default: findings)
      --bucket BUCKET_NAME          GCS transit/reports bucket (default: codemender-reports-<PROJECT_ID>)
      --ar-repo REPO_NAME           Artifact Registry Docker repo (default: codemender-runner)
  -b, --build-service-account SA    Custom Cloud Build service account resource name

Runner Build & Sizing Options:
      --runner-dir PATH             Local path to codemender-runner-mcp checkout
                                    (auto-uses ../codemender-runner-mcp if present; otherwise clones GitHub repo)
      --runner-repo URL             Git URL for codemender-runner-mcp (default: ${CM_RUNNER_REPO_URL})
      --runner-ref REF              Git branch/tag for codemender-runner-mcp (default: main)
      --runner-cpu CPU              Runner Job CPU limit (default: 2000m)
      --runner-memory MEM           Runner Job memory limit (default: 8Gi)
      --runner-timeout DUR          Runner Job timeout (default: 10800s)
      --force-rebuild               Rebuild runner image even if content-hashed tag exists in Artifact Registry

Authentication & Secrets Options:
      --allow-unauthenticated       Allow public ingress (defaults to no static bearer token for
                                    Gemini Enterprise "No Authentication" compatibility; falls back
                                    to --no-invoker-iam-check under Domain Restricted Sharing)
      --require-auth-token          With --allow-unauthenticated, also mount CM_MCP_AUTH_TOKEN
                                    from Secret Manager (breaks clients without static headers)
      --private                     Require GCP IAM authentication on Cloud Run (default)
      --github-token-from-gh        Load GITHUB_TOKEN from 'gh auth token' if GITHUB_TOKEN is unset
      --dry-run                     Print resolved deployment plan without mutating GCP resources
  -y, --yes                         Non-interactive mode (accepted for CI compatibility)
  -h, --help                        Show this help message

Environment:
  MCP_MIN_INSTANCES                 Minimum warm instances for Cloud Run service (default: 1)

Settings are also loaded from .env if present (override path via ENV_FILE).
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -p|--project)
      PROJECT_ID="${2:?Missing value for $1}"
      shift 2
      ;;
    -r|--region)
      REGION="${2:?Missing value for $1}"
      shift 2
      ;;
    -s|--service)
      SERVICE_NAME="${2:?Missing value for $1}"
      shift 2
      ;;
    -j|--job)
      CM_RUNNER_JOB_NAME="${2:?Missing value for $1}"
      shift 2
      ;;
    -d|--dataset)
      BQ_DATASET="${2:?Missing value for $1}"
      shift 2
      ;;
    -t|--table)
      BQ_TABLE="${2:?Missing value for $1}"
      shift 2
      ;;
    --bucket)
      CM_REPORTS_BUCKET="${2:?Missing value for $1}"
      shift 2
      ;;
    --ar-repo)
      AR_REPO="${2:?Missing value for $1}"
      shift 2
      ;;
    -b|--build-service-account)
      BUILD_SERVICE_ACCOUNT="${2:?Missing value for $1}"
      shift 2
      ;;
    --runner-dir)
      CM_RUNNER_DIR="${2:?Missing value for $1}"
      shift 2
      ;;
    --runner-repo)
      CM_RUNNER_REPO_URL="${2:?Missing value for $1}"
      shift 2
      ;;
    --runner-ref)
      CM_RUNNER_REPO_REF="${2:?Missing value for $1}"
      shift 2
      ;;
    --runner-cpu)
      RUNNER_CPU="${2:?Missing value for $1}"
      shift 2
      ;;
    --runner-memory)
      RUNNER_MEMORY="${2:?Missing value for $1}"
      shift 2
      ;;
    --runner-timeout)
      RUNNER_TIMEOUT="${2:?Missing value for $1}"
      shift 2
      ;;
    --runner-only|--skip-mcp)
      DEPLOY_RUNNER="true"
      DEPLOY_MCP="false"
      shift
      ;;
    --mcp-only|--skip-runner)
      DEPLOY_RUNNER="false"
      DEPLOY_MCP="true"
      shift
      ;;
    --force-rebuild)
      FORCE_REBUILD="true"
      shift
      ;;
    --allow-unauthenticated)
      ALLOW_UNAUTHENTICATED="true"
      shift
      ;;
    --require-auth-token)
      REQUIRE_MCP_AUTH_TOKEN="true"
      shift
      ;;
    --private|--no-allow-unauthenticated)
      ALLOW_UNAUTHENTICATED="false"
      shift
      ;;
    --github-token-from-gh)
      GH_FROM_CLI="true"
      shift
      ;;
    --github-owner)
      echo -e "${YELLOW}Note: --github-owner is not required for Cloud Run deployments and is ignored.${RESET}" >&2
      shift 2
      ;;
    --dry-run)
      DRY_RUN="true"
      shift
      ;;
    -y|--yes)
      shift
      ;;
    -h|--help)
      print_usage
      exit 0
      ;;
    *)
      echo -e "${RED}Unknown option: $1${RESET}" >&2
      print_usage
      exit 1
      ;;
  esac
done

if [[ -z "${PROJECT_ID}" || "${PROJECT_ID}" == "(unset)" ]]; then
  echo -e "${RED}Error: GCP Project ID is required.${RESET}" >&2
  echo "Pass -p/--project <PROJECT_ID> or set GCP_PROJECT_ID in .env." >&2
  exit 1
fi

CM_REPORTS_BUCKET="${CM_REPORTS_BUCKET#gs://}"
CM_REPORTS_BUCKET="${CM_REPORTS_BUCKET%/}"
if [[ -z "${CM_REPORTS_BUCKET}" ]]; then
  CM_REPORTS_BUCKET="codemender-reports-${PROJECT_ID}"
fi

for bin in gcloud git; do
  if ! command -v "${bin}" >/dev/null 2>&1; then
    echo -e "${RED}Error: Required tool '${bin}' is not installed.${RESET}" >&2
    exit 1
  fi
done

PYTHON=""
for cand in python3 python; do
  if command -v "${cand}" >/dev/null 2>&1 && "${cand}" -c 'import sys; sys.exit(sys.version_info < (3, 8))' >/dev/null 2>&1; then
    PYTHON="${cand}"
    break
  fi
done
if [[ -z "${PYTHON}" ]]; then
  echo -e "${RED}Error: Python >= 3.8 is required.${RESET}" >&2
  exit 1
fi

if [[ "${GH_FROM_CLI}" == "true" && -z "${GITHUB_TOKEN}" ]]; then
  if command -v gh >/dev/null 2>&1; then
    GITHUB_TOKEN="$(gh auth token 2>/dev/null || true)"
  fi
fi

SA_EMAIL="${SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"
RUNNER_SA_EMAIL="${RUNNER_SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"
AR_HOST="${REGION}-docker.pkg.dev"

echo -e "${BLUE}${BOLD}============================================================${RESET}"
echo -e "${BLUE}${BOLD}  CodeMender Unified Cloud Run Deployment                   ${RESET}"
echo -e "${BLUE}${BOLD}============================================================${RESET}"
echo -e "  GCP Project:          ${BOLD}${PROJECT_ID}${RESET}"
echo -e "  Region:               ${BOLD}${REGION}${RESET}"
echo -e "  Deploy Runner Job:    ${BOLD}${DEPLOY_RUNNER} (${CM_RUNNER_JOB_NAME})${RESET}"
echo -e "  Deploy MCP Service:   ${BOLD}${DEPLOY_MCP} (${SERVICE_NAME}, min_instances=${MCP_MIN_INSTANCES})${RESET}"
echo -e "  Transit GCS Bucket:   ${BOLD}gs://${CM_REPORTS_BUCKET}${RESET}"
echo -e "  Artifact Registry:    ${BOLD}${AR_HOST}/${PROJECT_ID}/${AR_REPO}${RESET}"
echo -e "  BigQuery Dataset:     ${BOLD}${PROJECT_ID}.${BQ_DATASET} (${BQ_TABLE})${RESET}"
if [[ -n "${GITHUB_TOKEN}" ]]; then
  echo -e "  GitHub Auto-Fix PRs:  ${BOLD}enabled (Secret Manager: ${GITHUB_SECRET_NAME})${RESET}"
else
  echo -e "  GitHub Auto-Fix PRs:  ${BOLD}reuse existing Secret Manager token or public-repo scan mode${RESET}"
fi
echo -e "  Allow Public Access:  ${BOLD}${ALLOW_UNAUTHENTICATED}${RESET}"
echo -e "${BLUE}${BOLD}============================================================${RESET}"
echo ""

resolve_runner_source() {
  if [[ -n "${CM_RUNNER_DIR}" ]]; then
    if [[ ! -f "${CM_RUNNER_DIR}/cloudbuild.yaml" ]]; then
      echo -e "${RED}Error: --runner-dir '${CM_RUNNER_DIR}' does not contain cloudbuild.yaml.${RESET}" >&2
      exit 1
    fi
    RUNNER_SRC_DIR="$(cd "${CM_RUNNER_DIR}" && pwd)"
    echo "    Using local codemender-runner-mcp source: ${RUNNER_SRC_DIR}"
  elif [[ -f "${REPO_ROOT}/../codemender-runner-mcp/cloudbuild.yaml" ]]; then
    RUNNER_SRC_DIR="$(cd "${REPO_ROOT}/../codemender-runner-mcp" && pwd)"
    echo "    Detected sibling codemender-runner-mcp checkout: ${RUNNER_SRC_DIR}"
  elif [[ "${DRY_RUN}" == "true" ]]; then
    RUNNER_SRC_DIR="${TMP_WORK_DIR}/codemender-runner-mcp"
    echo "    [dry-run] Would shallow-clone ${CM_RUNNER_REPO_URL} (${CM_RUNNER_REPO_REF}) to ${RUNNER_SRC_DIR}"
    return 0
  else
    RUNNER_SRC_DIR="${TMP_WORK_DIR}/codemender-runner-mcp"
    echo "    Cloning ${CM_RUNNER_REPO_URL} (ref: ${CM_RUNNER_REPO_REF})..."
    git clone --depth=1 --branch "${CM_RUNNER_REPO_REF}" "${CM_RUNNER_REPO_URL}" "${RUNNER_SRC_DIR}"
  fi
}

compute_runner_tag() {
  local src_dir="$1"
  (
    cd "${src_dir}" && "${PYTHON}" - <<'PY'
import hashlib
import pathlib

r = pathlib.Path(".")
s = [
    "docker/runner.Dockerfile",
    "docker/cloudrun.Dockerfile",
    "cloud-run-jobs/entrypoint.py",
    "cloudbuild.yaml",
]
p = r / "packages/codemender"
fs = sorted(
    f
    for x in p.rglob("*")
    if x.is_file()
    for f in [x.relative_to(p).as_posix()]
    if "__pycache__/" not in f
    and ".egg-info/" not in f
    and not f.startswith("build/")
    and "/testdata/" not in f
    and not x.name.endswith(".pyc")
    and not x.name.startswith("test_")
    and not x.name.endswith("_test.py")
)
h = lambda x: hashlib.sha256(x.read_bytes()).hexdigest()
digest = hashlib.sha256(
    "".join([*(h(r / f) for f in s), *(f"{f}:{h(p / f)}" for f in fs)]).encode()
).hexdigest()[:12]
print(digest)
PY
  )
}

if [[ "${DRY_RUN}" == "true" ]]; then
  echo -e "${YELLOW}[dry-run] Validating plan without modifying GCP resources...${RESET}"
  if [[ "${DEPLOY_RUNNER}" == "true" ]]; then
    resolve_runner_source
    if [[ -d "${RUNNER_SRC_DIR}/packages/codemender" ]]; then
      DRY_TAG="$(compute_runner_tag "${RUNNER_SRC_DIR}")"
      echo "    Runner image URI: ${AR_HOST}/${PROJECT_ID}/${AR_REPO}/codemender-runner:${DRY_TAG}"
    else
      echo "    Runner image URI: ${AR_HOST}/${PROJECT_ID}/${AR_REPO}/codemender-runner:<content-hash>"
    fi
    echo "    Runner Cloud Run Job: ${CM_RUNNER_JOB_NAME} (${RUNNER_CPU} CPU, ${RUNNER_MEMORY} RAM, timeout ${RUNNER_TIMEOUT})"
  fi
  if [[ "${DEPLOY_MCP}" == "true" ]]; then
    echo "    MCP Cloud Run Service: ${SERVICE_NAME} (min_instances=${MCP_MIN_INSTANCES}, source: ${REPO_ROOT})"
  fi
  echo -e "${GREEN}[dry-run] Configuration valid.${RESET}"
  exit 0
fi

if ! gcloud auth print-access-token --quiet >/dev/null 2>&1; then
  echo -e "${RED}Error: gcloud is not authenticated. Run 'gcloud auth login' first.${RESET}" >&2
  exit 1
fi

PROJECT_NUMBER="$(gcloud projects describe "${PROJECT_ID}" --format="value(projectNumber)" --quiet 2>/dev/null || echo "")"
if [[ -z "${PROJECT_NUMBER}" ]]; then
  echo -e "${RED}Error: Cannot access project '${PROJECT_ID}'. Check project ID and permissions.${RESET}" >&2
  exit 1
fi
CALLER_ACCOUNT="$(gcloud config get-value core/account --quiet 2>/dev/null || echo "")"

retry() {
  local attempt=1 max=6 out
  until out="$("$@" 2>&1)"; do
    if (( attempt >= max )); then
      printf '%s\n' "${out}" >&2
      return 1
    fi
    sleep $(( attempt * 5 ))
    attempt=$(( attempt + 1 ))
  done
}

# Step 1: Enable required GCP APIs
echo -e "${YELLOW}==> [1/6] Enabling required GCP APIs...${RESET}"
CLOUDSDK_CORE_INTERACTIVE_UX_STYLE=OFF gcloud services enable \
  serviceusage.googleapis.com \
  cloudresourcemanager.googleapis.com \
  iam.googleapis.com \
  run.googleapis.com \
  bigquery.googleapis.com \
  logging.googleapis.com \
  storage.googleapis.com \
  artifactregistry.googleapis.com \
  cloudbuild.googleapis.com \
  aiplatform.googleapis.com \
  secretmanager.googleapis.com \
  --project="${PROJECT_ID}" \
  --quiet

# Step 2: Configure Cloud Build service account permissions
echo -e "${YELLOW}==> [2/6] Configuring Cloud Build service account permissions...${RESET}"
DEFAULT_COMPUTE_SA="${PROJECT_NUMBER}-compute@developer.gserviceaccount.com"
LEGACY_CLOUDBUILD_SA="${PROJECT_NUMBER}@cloudbuild.gserviceaccount.com"

gcloud iam service-accounts enable "${DEFAULT_COMPUTE_SA}" \
  --project="${PROJECT_ID}" \
  --quiet 2>/dev/null || true

if [[ -z "${BUILD_SERVICE_ACCOUNT}" ]]; then
  for CB_ROLE in \
    "roles/cloudbuild.builds.builder" \
    "roles/storage.admin" \
    "roles/artifactregistry.writer" \
    "roles/logging.logWriter"; do
    gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
      --member="serviceAccount:${DEFAULT_COMPUTE_SA}" \
      --role="${CB_ROLE}" \
      --condition=None \
      --quiet >/dev/null 2>&1 || true
  done

  for CB_LEGACY_ROLE in \
    "roles/storage.objectViewer" \
    "roles/artifactregistry.writer" \
    "roles/logging.logWriter"; do
    gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
      --member="serviceAccount:${LEGACY_CLOUDBUILD_SA}" \
      --role="${CB_LEGACY_ROLE}" \
      --condition=None \
      --quiet >/dev/null 2>&1 || true
  done
fi

# Step 3: Provision shared GCS transit & reports bucket
echo -e "${YELLOW}==> [3/6] Ensuring GCS transit bucket gs://${CM_REPORTS_BUCKET}...${RESET}"
LIFECYCLE_FILE="${TMP_WORK_DIR}/bucket-lifecycle.json"
cat > "${LIFECYCLE_FILE}" <<EOF
{
  "rule": [
    {
      "action": {"type": "Delete"},
      "condition": {"age": ${REPORTS_BUCKET_TTL_DAYS}}
    },
    {
      "action": {"type": "AbortIncompleteMultipartUpload"},
      "condition": {"age": 1}
    }
  ]
}
EOF

if ! gcloud storage buckets describe "gs://${CM_REPORTS_BUCKET}" \
  --project="${PROJECT_ID}" \
  --format="value(name)" \
  --quiet >/dev/null 2>&1; then
  CLOUDSDK_CORE_INTERACTIVE_UX_STYLE=OFF gcloud storage buckets create "gs://${CM_REPORTS_BUCKET}" \
    --project="${PROJECT_ID}" \
    --location="${REGION}" \
    --uniform-bucket-level-access \
    --public-access-prevention \
    --soft-delete-duration=0 \
    --lifecycle-file="${LIFECYCLE_FILE}" \
    --quiet
  echo -e "${GREEN}    Created bucket gs://${CM_REPORTS_BUCKET}${RESET}"
else
  echo "    Bucket gs://${CM_REPORTS_BUCKET} already exists."
fi

# Step 4: Deploy codemender-runner Cloud Run Job
RUNNER_IMAGE=""
if [[ "${DEPLOY_RUNNER}" == "true" ]]; then
  echo -e "${YELLOW}==> [4/6] Deploying ${CM_RUNNER_JOB_NAME} Cloud Run Job...${RESET}"

  if ! gcloud iam service-accounts describe "${RUNNER_SA_EMAIL}" \
    --project="${PROJECT_ID}" \
    --format="value(email)" \
    --quiet >/dev/null 2>&1; then
    gcloud iam service-accounts create "${RUNNER_SA_NAME}" \
      --display-name="CodeMender Sandbox Runner SA" \
      --project="${PROJECT_ID}" \
      --quiet
    echo -e "${GREEN}    Created runner service account: ${RUNNER_SA_EMAIL}${RESET}"
  else
    echo "    Runner service account ${RUNNER_SA_EMAIL} already exists."
  fi

  for RUNNER_ROLE in "roles/aiplatform.user" "roles/logging.logWriter"; do
    retry gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
      --member="serviceAccount:${RUNNER_SA_EMAIL}" \
      --role="${RUNNER_ROLE}" \
      --condition=None \
      --quiet
  done

  retry gcloud storage buckets add-iam-policy-binding "gs://${CM_REPORTS_BUCKET}" \
    --member="serviceAccount:${RUNNER_SA_EMAIL}" \
    --role="roles/storage.objectUser" \
    --project="${PROJECT_ID}" \
    --quiet

  if ! gcloud artifacts repositories describe "${AR_REPO}" \
    --location="${REGION}" \
    --project="${PROJECT_ID}" \
    --format="value(name)" \
    --quiet >/dev/null 2>&1; then
    CLOUDSDK_CORE_INTERACTIVE_UX_STYLE=OFF gcloud artifacts repositories create "${AR_REPO}" \
      --location="${REGION}" \
      --project="${PROJECT_ID}" \
      --repository-format=docker \
      --description="Docker repository for CodeMender runner container images" \
      --quiet
    echo -e "${GREEN}    Created Artifact Registry repository: ${AR_REPO}${RESET}"
  else
    echo "    Artifact Registry repository ${AR_REPO} already exists."
  fi

  resolve_runner_source
  RUNNER_TAG="$(compute_runner_tag "${RUNNER_SRC_DIR}")"
  RUNNER_IMAGE="${AR_HOST}/${PROJECT_ID}/${AR_REPO}/codemender-runner:${RUNNER_TAG}"
  echo "    Runner image URI: ${RUNNER_IMAGE}"

  if [[ "${FORCE_REBUILD}" != "true" ]] && gcloud artifacts docker images describe "${RUNNER_IMAGE}" \
    --project="${PROJECT_ID}" \
    --format="value(image_summary.digest)" \
    --quiet >/dev/null 2>&1; then
    echo -e "${GREEN}    Runner image already up to date in Artifact Registry (skipping build).${RESET}"
  else
    echo "    Building codemender-runner image via Cloud Build (initial build takes ~10-15 min)..."
    CB_ARGS=(
      "${RUNNER_SRC_DIR}"
      "--config=${RUNNER_SRC_DIR}/cloudbuild.yaml"
      "--project=${PROJECT_ID}"
      "--substitutions=_REGION=${REGION},_REPO_NAME=${AR_REPO},_IMAGE_TAG=${RUNNER_TAG}"
      "--quiet"
    )
    if [[ -n "${BUILD_SERVICE_ACCOUNT}" ]]; then
      CB_ARGS+=("--service-account=${BUILD_SERVICE_ACCOUNT}")
    fi
    CLOUDSDK_CORE_INTERACTIVE_UX_STYLE=OFF gcloud builds submit "${CB_ARGS[@]}"
    echo -e "${GREEN}    Pushed runner image: ${RUNNER_IMAGE}${RESET}"
  fi

  CLOUDSDK_CORE_INTERACTIVE_UX_STYLE=OFF gcloud run jobs deploy "${CM_RUNNER_JOB_NAME}" \
    --image="${RUNNER_IMAGE}" \
    --project="${PROJECT_ID}" \
    --region="${REGION}" \
    --service-account="${RUNNER_SA_EMAIL}" \
    --cpu="${RUNNER_CPU}" \
    --memory="${RUNNER_MEMORY}" \
    --task-timeout="${RUNNER_TIMEOUT}" \
    --max-retries=0 \
    --tasks=1 \
    --set-env-vars="EPHEMERAL_SCRATCH_DIR=/workspace" \
    --quiet
  echo -e "${GREEN}    Deployed Cloud Run Job: ${CM_RUNNER_JOB_NAME}${RESET}"
else
  echo -e "${YELLOW}==> [4/6] Skipping ${CM_RUNNER_JOB_NAME} deployment (--mcp-only).${RESET}"
fi

# Step 5: Deploy codemender-mcp-server Cloud Run Service
SERVICE_URL=""
if [[ "${DEPLOY_MCP}" == "true" ]]; then
  echo -e "${YELLOW}==> [5/6] Configuring BigQuery, IAM, Secrets, and deploying ${SERVICE_NAME}...${RESET}"

  HAS_BQ="false"
  if command -v bq >/dev/null 2>&1; then
    HAS_BQ="true"
    if ! bq --headless --project_id="${PROJECT_ID}" show --dataset "${PROJECT_ID}:${BQ_DATASET}" </dev/null >/dev/null 2>&1; then
      bq --headless --project_id="${PROJECT_ID}" --location="${BQ_LOCATION}" mk --dataset \
        --description="CodeMender findings, verification verdicts, and patches" \
        "${PROJECT_ID}:${BQ_DATASET}" </dev/null >/dev/null
      echo -e "${GREEN}    Created BigQuery dataset: ${PROJECT_ID}:${BQ_DATASET}${RESET}"
    else
      echo "    BigQuery dataset ${PROJECT_ID}:${BQ_DATASET} already exists."
    fi

    BQ_SCHEMA_DIR="${TMP_WORK_DIR}/bq-schemas"
    mkdir -p "${BQ_SCHEMA_DIR}"
    "${PYTHON}" - "${REPO_ROOT}/services/runner/store.py" "${BQ_SCHEMA_DIR}" "${BQ_TABLE}" <<'PY'
import importlib.util
import json
import pathlib
import sys

store_path, out_dir, findings_tbl = sys.argv[1], pathlib.Path(sys.argv[2]), sys.argv[3]
spec = importlib.util.spec_from_file_location("cm_store", store_path)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
for tbl_name, schema_map in (("jobs", mod.JOB_SCHEMA), (findings_tbl, mod.FINDING_SCHEMA)):
    fields = [{"name": n, "type": t, "mode": "NULLABLE"} for n, t in schema_map.items()]
    (out_dir / f"{tbl_name}.target.json").write_text(json.dumps(fields, indent=2) + "\n")
PY
    for BQ_TBL in jobs "${BQ_TABLE}"; do
      TARGET_SCHEMA="${BQ_SCHEMA_DIR}/${BQ_TBL}.target.json"
      EXISTING_SCHEMA="${BQ_SCHEMA_DIR}/${BQ_TBL}.existing.json"
      MERGED_SCHEMA="${BQ_SCHEMA_DIR}/${BQ_TBL}.merged.json"
      if ! bq --headless --project_id="${PROJECT_ID}" show --format=none "${PROJECT_ID}:${BQ_DATASET}.${BQ_TBL}" </dev/null >/dev/null 2>&1; then
        bq --headless --project_id="${PROJECT_ID}" --location="${BQ_LOCATION}" mk --table \
          --time_partitioning_field=created_at "${PROJECT_ID}:${BQ_DATASET}.${BQ_TBL}" "${TARGET_SCHEMA}" </dev/null >/dev/null
        echo -e "${GREEN}    Created BigQuery table: ${PROJECT_ID}:${BQ_DATASET}.${BQ_TBL}${RESET}"
      else
        bq --headless --project_id="${PROJECT_ID}" show --schema --format=prettyjson \
          "${PROJECT_ID}:${BQ_DATASET}.${BQ_TBL}" </dev/null > "${EXISTING_SCHEMA}" 2>/dev/null || printf '[]\n' > "${EXISTING_SCHEMA}"
        DIFF_COUNT="$("${PYTHON}" - "${EXISTING_SCHEMA}" "${TARGET_SCHEMA}" "${MERGED_SCHEMA}" <<'PY'
import json
import pathlib
import sys

existing_raw = pathlib.Path(sys.argv[1]).read_text().strip()
existing = json.loads(existing_raw) if existing_raw.startswith("[") else []
target = json.loads(pathlib.Path(sys.argv[2]).read_text())
target_names = {c["name"].lower() for c in target}
merged = []
relaxed = 0
for col in existing:
    entry = dict(col)
    col_name = str(entry.get("name", "")).lower()
    if col_name in target_names and str(entry.get("mode", "")).upper() == "REQUIRED":
        entry["mode"] = "NULLABLE"
        relaxed += 1
    merged.append(entry)
existing_names = {str(c.get("name", "")).lower() for c in merged}
missing = [c for c in target if c["name"].lower() not in existing_names]
if missing or relaxed:
    merged.extend(missing)
    pathlib.Path(sys.argv[3]).write_text(json.dumps(merged, indent=2) + "\n")
print(len(missing) + relaxed)
PY
)"
        if (( DIFF_COUNT > 0 )); then
          bq --headless --project_id="${PROJECT_ID}" update -t "${PROJECT_ID}:${BQ_DATASET}.${BQ_TBL}" "${MERGED_SCHEMA}" </dev/null >/dev/null
          echo -e "${GREEN}    Updated BigQuery table ${PROJECT_ID}:${BQ_DATASET}.${BQ_TBL} schema (+${DIFF_COUNT} schema change(s)).${RESET}"
        else
          echo "    BigQuery table ${PROJECT_ID}:${BQ_DATASET}.${BQ_TBL} schema is up to date."
        fi
      fi
    done
  else
    echo "    Note: 'bq' CLI not found; BigQuery dataset/tables will be initialized by ${SERVICE_NAME} at startup."
  fi

  if ! gcloud iam service-accounts describe "${SA_EMAIL}" \
    --project="${PROJECT_ID}" \
    --format="value(email)" \
    --quiet >/dev/null 2>&1; then
    gcloud iam service-accounts create "${SA_NAME}" \
      --display-name="Code Mender MCP Server Runtime SA" \
      --project="${PROJECT_ID}" \
      --quiet
    echo -e "${GREEN}    Created MCP runtime service account: ${SA_EMAIL}${RESET}"
  else
    echo "    MCP runtime service account ${SA_EMAIL} already exists."
  fi

  if [[ "${HAS_BQ}" == "true" ]]; then
    retry bq --headless --project_id="${PROJECT_ID}" --location="${BQ_LOCATION}" query --use_legacy_sql=false --quiet \
      "GRANT \`roles/bigquery.dataEditor\` ON SCHEMA \`${PROJECT_ID}.${BQ_DATASET}\` TO \"serviceAccount:${SA_EMAIL}\"" </dev/null
  else
    retry gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
      --member="serviceAccount:${SA_EMAIL}" \
      --role="roles/bigquery.dataEditor" \
      --condition=None \
      --quiet >/dev/null
  fi

  MCP_PROJECT_ROLES=(
    "roles/bigquery.jobUser"
    "roles/logging.viewer"
    "roles/logging.logWriter"
    "roles/run.viewer"
  )
  for ROLE in "${MCP_PROJECT_ROLES[@]}"; do
    retry gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
      --member="serviceAccount:${SA_EMAIL}" \
      --role="${ROLE}" \
      --condition=None \
      --quiet >/dev/null
  done

  retry gcloud storage buckets add-iam-policy-binding "gs://${CM_REPORTS_BUCKET}" \
    --member="serviceAccount:${SA_EMAIL}" \
    --role="roles/storage.objectUser" \
    --project="${PROJECT_ID}" \
    --quiet >/dev/null

  if gcloud run jobs describe "${CM_RUNNER_JOB_NAME}" \
    --region="${REGION}" \
    --project="${PROJECT_ID}" \
    --format="value(name)" \
    --quiet >/dev/null 2>&1; then
    retry gcloud run jobs add-iam-policy-binding "${CM_RUNNER_JOB_NAME}" \
      --region="${REGION}" \
      --project="${PROJECT_ID}" \
      --member="serviceAccount:${SA_EMAIL}" \
      --role="roles/run.jobsExecutorWithOverrides" \
      --quiet >/dev/null
  fi

  if gcloud iam service-accounts describe "${RUNNER_SA_EMAIL}" \
    --project="${PROJECT_ID}" \
    --format="value(email)" \
    --quiet >/dev/null 2>&1; then
    if [[ "${DEPLOY_RUNNER}" != "true" ]]; then
      retry gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
        --member="serviceAccount:${RUNNER_SA_EMAIL}" \
        --role="roles/aiplatform.user" \
        --condition=None \
        --quiet >/dev/null
    fi
    retry gcloud iam service-accounts add-iam-policy-binding "${RUNNER_SA_EMAIL}" \
      --project="${PROJECT_ID}" \
      --member="serviceAccount:${SA_EMAIL}" \
      --role="roles/iam.serviceAccountUser" \
      --quiet >/dev/null
  fi

  secret_exists() {
    gcloud secrets describe "$1" --project="${PROJECT_ID}" --format="value(name)" --quiet >/dev/null 2>&1
  }
  upsert_secret() {
    local secret_name="$1"
    local secret_val="$2"
    if ! secret_exists "${secret_name}"; then
      printf '%s' "${secret_val}" | gcloud secrets create "${secret_name}" \
        --data-file=- \
        --replication-policy=automatic \
        --project="${PROJECT_ID}" \
        --quiet >/dev/null
      echo -e "${GREEN}    Created Secret Manager secret: ${secret_name}${RESET}"
    else
      local current_val
      current_val="$(gcloud secrets versions access latest --secret="${secret_name}" --project="${PROJECT_ID}" --quiet 2>/dev/null || echo "")"
      if [[ "${current_val}" != "${secret_val}" ]]; then
        printf '%s' "${secret_val}" | gcloud secrets versions add "${secret_name}" \
          --data-file=- \
          --project="${PROJECT_ID}" \
          --quiet >/dev/null
        echo -e "${GREEN}    Added new version to Secret Manager secret: ${secret_name}${RESET}"
      else
        echo "    Secret ${secret_name} is already up to date."
      fi
    fi
  }
  grant_secret() {
    local secret_name="$1"
    retry gcloud secrets add-iam-policy-binding "${secret_name}" \
      --member="serviceAccount:${SA_EMAIL}" \
      --role="roles/secretmanager.secretAccessor" \
      --project="${PROJECT_ID}" \
      --quiet >/dev/null
  }

  SECRETS=()
  ENV_PAIRS=(
    "GOOGLE_CLOUD_PROJECT=${PROJECT_ID}"
    "GCP_PROJECT_ID=${PROJECT_ID}"
    "GCP_REGION=${REGION}"
    "BQ_DATASET=${BQ_DATASET}"
    "BQ_TABLE=${BQ_TABLE}"
    "BQ_LOCATION=${BQ_LOCATION}"
    "LOG_NAME_FILTER=${LOG_NAME_FILTER}"
    "CM_RUNNER_JOB_NAME=${CM_RUNNER_JOB_NAME}"
    "CM_REPORTS_BUCKET=${CM_REPORTS_BUCKET}"
    "CM_DEFAULT_PATCH_MODE=${CM_DEFAULT_PATCH_MODE}"
    "GITHUB_API_URL=${GITHUB_API_URL}"
    "GIT_AUTHOR_NAME=${GIT_AUTHOR_NAME}"
    "GIT_AUTHOR_EMAIL=${GIT_AUTHOR_EMAIL}"
  )

  if [[ -z "${GITHUB_TOKEN}" ]] && ! secret_exists "${GITHUB_SECRET_NAME}"; then
    for candidate_gh_secret in github-token github-mcp-pat codemender-github-token; do
      if secret_exists "${candidate_gh_secret}"; then
        GITHUB_SECRET_NAME="${candidate_gh_secret}"
        break
      fi
    done
  fi
  if [[ -n "${GITHUB_TOKEN}" ]]; then
    upsert_secret "${GITHUB_SECRET_NAME}" "${GITHUB_TOKEN}"
  fi
  if secret_exists "${GITHUB_SECRET_NAME}"; then
    grant_secret "${GITHUB_SECRET_NAME}"
    SECRETS+=("GITHUB_TOKEN=${GITHUB_SECRET_NAME}:latest")
    echo "    GitHub token mounted from secret ${GITHUB_SECRET_NAME}."
  fi

  if [[ "${ALLOW_UNAUTHENTICATED}" == "true" && "${REQUIRE_MCP_AUTH_TOKEN}" == "true" ]]; then
    if ! secret_exists "${AUTH_SECRET}"; then
      upsert_secret "${AUTH_SECRET}" "$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
    fi
    grant_secret "${AUTH_SECRET}"
    SECRETS+=("CM_MCP_AUTH_TOKEN=${AUTH_SECRET}:latest")
    echo "    Bearer token for public MCP access mounted from secret ${AUTH_SECRET}."
  fi

  OLD_IFS="${IFS}"
  IFS='|'
  ENV_VARS_ARG="^|^${ENV_PAIRS[*]}"
  IFS="${OLD_IFS}"

  DEPLOY_ARGS=(
    "${SERVICE_NAME}"
    "--source=${REPO_ROOT}"
    "--project=${PROJECT_ID}"
    "--region=${REGION}"
    "--service-account=${SA_EMAIL}"
    "--set-env-vars=${ENV_VARS_ARG}"
    "--port=8080"
    "--cpu=1"
    "--memory=1Gi"
    "--min-instances=${MCP_MIN_INSTANCES}"
    "--max-instances=10"
    "--concurrency=80"
    "--timeout=3600"
    "--no-cpu-throttling"
    "--cpu-boost"
    "--session-affinity"
    "--startup-probe=httpGet.path=/healthz,periodSeconds=5,failureThreshold=12"
    "--quiet"
  )

  if [[ -n "${BUILD_SERVICE_ACCOUNT}" ]]; then
    DEPLOY_ARGS+=("--build-service-account=${BUILD_SERVICE_ACCOUNT}")
  fi

  if [[ "${ALLOW_UNAUTHENTICATED}" != "true" || "${REQUIRE_MCP_AUTH_TOKEN}" != "true" ]]; then
    DEPLOY_ARGS+=("--remove-secrets=CM_MCP_AUTH_TOKEN")
  fi

  if [[ ${#SECRETS[@]} -gt 0 ]]; then
    OLD_IFS="${IFS}"
    IFS=','
    DEPLOY_ARGS+=("--update-secrets=${SECRETS[*]}")
    IFS="${OLD_IFS}"
  fi

  # Deploy with --no-allow-unauthenticated first so build + rollout succeed even
  # when Domain Restricted Sharing blocks allUsers IAM bindings.
  echo "    Building and deploying ${SERVICE_NAME} to Cloud Run..."
  CLOUDSDK_CORE_INTERACTIVE_UX_STYLE=OFF gcloud run deploy "${DEPLOY_ARGS[@]}" --no-allow-unauthenticated

  if [[ "${ALLOW_UNAUTHENTICATED}" == "true" ]]; then
    if gcloud run services add-iam-policy-binding "${SERVICE_NAME}" \
      --project="${PROJECT_ID}" \
      --region="${REGION}" \
      --member="allUsers" \
      --role="roles/run.invoker" \
      --quiet >/dev/null 2>&1; then
      echo -e "${GREEN}    Enabled public unauthenticated access (allUsers).${RESET}"
    elif CLOUDSDK_CORE_INTERACTIVE_UX_STYLE=OFF gcloud run services update "${SERVICE_NAME}" \
      --project="${PROJECT_ID}" \
      --region="${REGION}" \
      --no-invoker-iam-check \
      --quiet >/dev/null 2>&1; then
      echo -e "${GREEN}    Organization Policy blocked allUsers; enabled public access via --no-invoker-iam-check.${RESET}"
    else
      ALLOW_UNAUTHENTICATED="false"
      echo -e "${YELLOW}    Organization Policy blocked unauthenticated access; falling back to IAM-authenticated mode.${RESET}"
      if [[ "${REQUIRE_MCP_AUTH_TOKEN}" == "true" ]]; then
        CLOUDSDK_CORE_INTERACTIVE_UX_STYLE=OFF gcloud run services update "${SERVICE_NAME}" \
          --project="${PROJECT_ID}" \
          --region="${REGION}" \
          --remove-secrets=CM_MCP_AUTH_TOKEN \
          --quiet
      fi
    fi
  fi

  if [[ "${ALLOW_UNAUTHENTICATED}" != "true" ]]; then
    INVOKERS=()
    if [[ -n "${INVOKER_MEMBERS}" ]]; then
      IFS=',' read -r -a INVOKERS <<< "${INVOKER_MEMBERS}"
    else
      if [[ "${CALLER_ACCOUNT}" == *.gserviceaccount.com ]]; then
        INVOKERS+=("serviceAccount:${CALLER_ACCOUNT}")
      elif [[ -n "${CALLER_ACCOUNT}" ]]; then
        INVOKERS+=("user:${CALLER_ACCOUNT}")
      fi
      # Include Gemini Enterprise (Discovery Engine), Vertex AI Agent Engine,
      # and project IAM users already provisioned in this project so GE custom
      # MCP calls do not fail with 403 run.routes.invoke denied.
      PROJECT_IAM_JSON="$(gcloud projects get-iam-policy "${PROJECT_ID}" --format=json 2>/dev/null || true)"
      for candidate in \
        "serviceAccount:service-${PROJECT_NUMBER}@gcp-sa-discoveryengine.iam.gserviceaccount.com" \
        "serviceAccount:service-${PROJECT_NUMBER}@gcp-sa-aiplatform-re.iam.gserviceaccount.com" \
        "serviceAccount:service-${PROJECT_NUMBER}@gcp-sa-aiplatform.iam.gserviceaccount.com" \
        "serviceAccount:service-${PROJECT_NUMBER}@gcp-sa-dialogflow.iam.gserviceaccount.com" \
        "serviceAccount:${PROJECT_NUMBER}-compute@developer.gserviceaccount.com"; do
        if [[ "${PROJECT_IAM_JSON}" == *"\"${candidate}\""* ]]; then
          INVOKERS+=("${candidate}")
        fi
      done
      while IFS= read -r proj_user; do
        [[ -z "${proj_user}" || "${proj_user}" == "user:${CALLER_ACCOUNT}" ]] && continue
        INVOKERS+=("${proj_user}")
      done < <(grep -oE '"user:[^"]+"' <<< "${PROJECT_IAM_JSON}" | tr -d '"' | sort -u || true)
    fi
    for invoker_member in ${INVOKERS[@]+"${INVOKERS[@]}"}; do
      [[ -n "${invoker_member}" ]] || continue
      retry gcloud run services add-iam-policy-binding "${SERVICE_NAME}" \
        --project="${PROJECT_ID}" \
        --region="${REGION}" \
        --member="${invoker_member}" \
        --role="roles/run.invoker" \
        --quiet >/dev/null 2>&1 || true
    done
  fi

  SERVICE_URL="$(gcloud run services describe "${SERVICE_NAME}" \
    --project="${PROJECT_ID}" \
    --region="${REGION}" \
    --format="value(status.url)" \
    --quiet)"
else
  echo -e "${YELLOW}==> [5/6] Skipping ${SERVICE_NAME} deployment (--runner-only).${RESET}"
fi

# Step 6: Summary & Connection Details
echo -e "${YELLOW}==> [6/6] Deployment Summary${RESET}"
echo ""
echo -e "${GREEN}${BOLD}============================================================${RESET}"
echo -e "${GREEN}${BOLD}  Deployment Complete!                                      ${RESET}"
echo -e "${GREEN}${BOLD}============================================================${RESET}"
if [[ "${DEPLOY_RUNNER}" == "true" ]]; then
  echo -e "  Runner Cloud Run Job: ${BOLD}${CM_RUNNER_JOB_NAME}${RESET}"
  echo -e "  Runner Image:         ${BOLD}${RUNNER_IMAGE}${RESET}"
fi
echo -e "  Transit Bucket:       ${BOLD}gs://${CM_REPORTS_BUCKET}${RESET}"
if [[ "${DEPLOY_MCP}" == "true" && -n "${SERVICE_URL}" ]]; then
  echo -e "  Service URL:          ${BOLD}${SERVICE_URL}${RESET}"
  echo -e "  Streamable HTTP MCP:  ${BOLD}${SERVICE_URL}/mcp${RESET}"
  echo -e "  SSE MCP Endpoint:     ${BOLD}${SERVICE_URL}/sse${RESET}"
  echo -e "  Health Check:         ${BOLD}${SERVICE_URL}/healthz${RESET}"
fi
echo -e "${GREEN}${BOLD}============================================================${RESET}"

if [[ "${DEPLOY_MCP}" == "true" && -n "${SERVICE_URL}" ]]; then
  echo ""
  echo -e "${BOLD}Verify Health:${RESET}"
  if [[ "${ALLOW_UNAUTHENTICATED}" == "true" ]]; then
    echo "  curl -fsS \"${SERVICE_URL}/healthz\""
  else
    echo "  curl -fsS -H \"Authorization: Bearer \$(gcloud auth print-identity-token --quiet)\" \"${SERVICE_URL}/healthz\""
  fi
  echo ""
  echo -e "${BOLD}MCP Client Configuration (Streamable HTTP /mcp or SSE /sse):${RESET}"
  if [[ "${ALLOW_UNAUTHENTICATED}" == "true" && "${REQUIRE_MCP_AUTH_TOKEN}" == "true" ]]; then
    cat <<EOF
{
  "mcpServers": {
    "codemender": {
      "url": "${SERVICE_URL}/mcp",
      "headers": {
        "Authorization": "Bearer \$(gcloud secrets versions access latest --secret=${AUTH_SECRET} --project=${PROJECT_ID} --quiet)"
      }
    }
  }
}
EOF
  elif [[ "${ALLOW_UNAUTHENTICATED}" == "true" ]]; then
    echo -e "${YELLOW}  Note: ${SERVICE_NAME} is PUBLIC with no static bearer token (Gemini Enterprise 'No Authentication' compatible).${RESET}"
    echo -e "${YELLOW}  Pass --require-auth-token for static bearer auth, or --private for IAM-only.${RESET}"
    cat <<EOF
{
  "mcpServers": {
    "codemender": {
      "url": "${SERVICE_URL}/mcp"
    }
  }
}
EOF
  else
    cat <<EOF
{
  "mcpServers": {
    "codemender": {
      "url": "${SERVICE_URL}/mcp",
      "headers": {
        "Authorization": "Bearer \$(gcloud auth print-identity-token --quiet)"
      }
    }
  }
}
EOF
  fi
fi
