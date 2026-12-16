#!/usr/bin/env bash
# ==============================================================================
# deploy.sh -- single entry point for the Lab 7 CodeMender MCP services.
#
# Deploys the two MCP servers and the sandboxed runner they dispatch to:
#   1. codemender-runner-mcp  (source: codemender-runner-mcp/)
#   2. codemender-mcp         (source: codemender-mcp/)
#   3. codemender-runner      sandbox job, one execution per find/validate/fix
# to one of three targets (--target):
#   cloudrun (default)  Cloud Run services + Cloud Run Job, gcloud only (no
#                       Terraform, no Docker, no prompts).
#   gke                 GKE (Autopilot cluster created if missing): images built
#                       with Cloud Build, k8s/base manifests, Kubernetes Jobs,
#                       Workload Identity instead of keys. gcloud + kubectl.
#   local               Local Kubernetes (kind): runs deploy-k8s.sh, which builds
#                       the images with Docker. No gcloud needed.
# Cloud Run and GKE also create what the services need: Artifact Registry repo,
# GCS transit bucket, BigQuery dataset and least-privilege service accounts.
#
# No GitHub owner/repository is needed at deploy time: the target repository is
# an argument of the MCP tools. A GitHub token is optional (GITHUB_TOKEN); it is
# only required to clone private repos and push fix branches / PRs.
#
#   ./deploy.sh                          # deploy everything to Cloud Run
#   ./deploy.sh --only mcp               # only the codemender-mcp service
#   ./deploy.sh --only runner-mcp        # only the codemender-runner-mcp service
#   ./deploy.sh --target gke             # GKE cluster "codemender" in the region
#   ./deploy.sh --target local           # kind cluster on this machine
#   ./deploy.sh --help
#
# The script is idempotent: re-running it only rebuilds images whose source
# changed and re-applies configuration.
# ==============================================================================
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RUNNER_SRC="codemender-runner-mcp"
MCP_SRC="codemender-mcp"

# ------------------------------------------------------------------ helpers
c_bold=$'\033[1m'; c_red=$'\033[31m'; c_grn=$'\033[32m'; c_ylw=$'\033[33m'; c_off=$'\033[0m'
[[ -t 1 ]] || { c_bold=""; c_red=""; c_grn=""; c_ylw=""; c_off=""; }
step() { printf '\n%s==> %s%s\n' "$c_bold" "$*" "$c_off"; }
info() { printf '    %s\n' "$*"; }
ok()   { printf '    %s✓%s %s\n' "$c_grn" "$c_off" "$*"; }
warn() { printf '    %s!%s %s\n' "$c_ylw" "$c_off" "$*" >&2; }
die()  { printf '%sERROR:%s %s\n' "$c_red" "$c_off" "$*" >&2; exit 1; }

# retry CMD... -- IAM is eventually consistent: a binding for a service account
# created seconds ago can fail with "does not exist". Retry before giving up.
retry() {
  local attempt=1 max=6 out
  until out="$("$@" 2>&1)"; do
    if (( attempt >= max )); then
      printf '%s\n' "$out" >&2
      return 1
    fi
    sleep $(( attempt * 5 ))
    attempt=$(( attempt + 1 ))
  done
}

usage() {
  cat <<'EOF'
Usage: ./deploy.sh [options]

Options
  -t, --target TARGET         Where to deploy: "cloudrun" (default), "gke" or "local"
  -p, --project ID            GCP project (default: $PROJECT_ID, .env, gcloud config)
  -r, --region REGION         GCP region (default: us-central1)
      --only TARGET           Deploy one service: "runner-mcp" or "mcp" (default: both)
                              [cloudrun only]
      --skip-runner-job       Do not build/deploy the codemender-runner Cloud Run Job
                              (use when it already exists; the job must be present
                              for cm_find / cm_validate / cm_fix to work) [cloudrun only]
      --allow-unauthenticated Public URLs. codemender-runner-mcp is protected by a
                              generated bearer token (Secret Manager: CM_MCP_AUTH_TOKEN);
                              codemender-mcp defaults to no app-level bearer token for
                              Gemini Enterprise "No Authentication" compatibility (pass
                              --require-auth-token to also require CM_MCP_AUTH_TOKEN).
                              Default: IAM-only (roles/run.invoker). On gke: expose
                              both Services through LoadBalancers with the same token
                              rules (default: ClusterIP, reach them with port-forward).
      --require-auth-token    With --allow-unauthenticated, also mount CM_MCP_AUTH_TOKEN
                              on codemender-mcp (breaks clients without static headers).
      --gke-cluster NAME      [gke] Cluster name (default: codemender; an Autopilot
                              cluster is created if it does not exist)
      --gke-location LOC      [gke] Cluster region or zone (default: --region)
      --kind-cluster NAME     [local] kind cluster (default: ax-local)
  -h, --help                  Show this help

Target "local" runs deploy-k8s.sh (Docker + kind, no gcloud); see
./deploy-k8s.sh --help for its settings (GCP_SA_KEY_FILE, GITHUB_TOKEN, ...).

Environment (all optional; also read from codemender-mcp/.env, or $ENV_FILE)
  PROJECT_ID / GCP_PROJECT_ID, REGION
  GITHUB_TOKEN                Stored in Secret Manager, never as a plain env var.
                              Never prompted for. Omit for public-repo scanning.
  BQ_DATASET (codemender), BQ_TABLE (findings), BQ_LOCATION (US)
  CM_REPORTS_BUCKET           Transit bucket (default: codemender-reports-<project>)
  INVOKER_MEMBERS             Comma-separated IAM members granted roles/run.invoker
                              in IAM-only mode (default: the active gcloud account)
  BUILD_SERVICE_ACCOUNT       Service account e-mail for Cloud Build
  RUNNER_MCP_SERVICE (codemender-runner-mcp), MCP_SERVICE (codemender-mcp),
  RUNNER_JOB (codemender-runner), AR_REPO (codemender-runner)
  MCP_MIN_INSTANCES (1; set 0 to allow scale-to-zero)
EOF
}

# load_env_file FILE -- read KEY=VALUE pairs for an allowlist of keys. The file
# is parsed, never sourced, and values already present in the environment win.
ENV_KEYS=" GCP_PROJECT_ID PROJECT_ID REGION BQ_DATASET BQ_TABLE BQ_LOCATION LOG_NAME_FILTER \
CM_RUNNER_JOB_NAME CM_REPORTS_BUCKET CM_DEFAULT_PATCH_MODE GITHUB_TOKEN GITHUB_API_URL "
load_env_file() {
  local file="$1" line key val
  [[ -f "$file" ]] || return 0
  info "reading settings from ${file#"${ROOT}/"}"
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%$'\r'}"
    [[ "$line" =~ ^[[:space:]]*(export[[:space:]]+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$ ]] || continue
    key="${BASH_REMATCH[2]}"; val="${BASH_REMATCH[3]}"
    [[ "$ENV_KEYS" == *" ${key} "* ]] || continue
    [[ -z "${!key+x}" ]] || continue
    if [[ "$val" =~ ^\"(.*)\"$ || "$val" =~ ^\'(.*)\'$ ]]; then val="${BASH_REMATCH[1]}"; fi
    printf -v "$key" '%s' "$val"
  done < "$file"
}

# ------------------------------------------------------------------ args
ONLY="all"
TARGET="${DEPLOY_TARGET:-cloudrun}"
SKIP_RUNNER_JOB="${SKIP_RUNNER_JOB:-false}"
ALLOW_UNAUTHENTICATED="${ALLOW_UNAUTHENTICATED:-false}"
REQUIRE_MCP_AUTH_TOKEN="${REQUIRE_MCP_AUTH_TOKEN:-false}"
CLI_PROJECT=""; CLI_REGION=""
GKE_CLUSTER="${GKE_CLUSTER:-codemender}"; GKE_LOCATION="${GKE_LOCATION:-}"
KIND_CLUSTER="${KIND_CLUSTER:-}"
while [[ $# -gt 0 ]]; do
  case "$1" in
    -p|--project|-r|--region|--only|-t|--target|--gke-cluster|--gke-location|--kind-cluster)
      [[ $# -ge 2 ]] || die "$1 needs a value."
      case "$1" in
        -p|--project) CLI_PROJECT="$2" ;;
        -r|--region) CLI_REGION="$2" ;;
        --only) ONLY="$2" ;;
        -t|--target) TARGET="$2" ;;
        --gke-cluster) GKE_CLUSTER="$2" ;;
        --gke-location) GKE_LOCATION="$2" ;;
        --kind-cluster) KIND_CLUSTER="$2" ;;
      esac
      shift ;;
    --skip-runner-job) SKIP_RUNNER_JOB=true ;;
    --allow-unauthenticated) ALLOW_UNAUTHENTICATED=true ;;
    --require-auth-token) REQUIRE_MCP_AUTH_TOKEN=true ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; die "Unknown option: $1" ;;
  esac
  shift
done
for flag in SKIP_RUNNER_JOB ALLOW_UNAUTHENTICATED REQUIRE_MCP_AUTH_TOKEN; do
  case "${!flag}" in true|false) ;; *) die "${flag} must be 'true' or 'false' (got '${!flag}')." ;; esac
done
case "$ONLY" in
  all) DEPLOY_RUNNER_MCP=true; DEPLOY_MCP=true ;;
  runner-mcp|codemender-runner-mcp) DEPLOY_RUNNER_MCP=true; DEPLOY_MCP=false ;;
  mcp|codemender-mcp) DEPLOY_RUNNER_MCP=false; DEPLOY_MCP=true ;;
  *) die "--only must be 'runner-mcp' or 'mcp' (got '${ONLY}')." ;;
esac
case "$TARGET" in
  cloudrun|cloud-run|run) TARGET=cloudrun ;;
  gke) ;;
  local|kind|k8s) TARGET=local ;;
  *) die "--target must be 'cloudrun', 'gke' or 'local' (got '${TARGET}')." ;;
esac
if [[ "$TARGET" != cloudrun ]]; then
  # Both services and the runner are one set of manifests on Kubernetes.
  [[ "$ONLY" == all ]] || die "--only applies to --target cloudrun only."
  [[ "$SKIP_RUNNER_JOB" == false ]] || die "--skip-runner-job applies to --target cloudrun only."
fi

# ------------------------------------------------------------ local (kind)
if [[ "$TARGET" == local ]]; then
  [[ "$ALLOW_UNAUTHENTICATED" == false && "$REQUIRE_MCP_AUTH_TOKEN" == false ]] \
    || die "--allow-unauthenticated / --require-auth-token apply to cloudrun and gke (set CM_MCP_AUTH_TOKEN for local)."
  [[ -z "$CLI_PROJECT" ]] || export PROJECT_ID="$CLI_PROJECT"
  LOCAL_ARGS=()
  [[ -z "$KIND_CLUSTER" ]] || LOCAL_ARGS+=(--cluster "$KIND_CLUSTER")
  exec "${ROOT}/deploy-k8s.sh" ${LOCAL_ARGS[@]+"${LOCAL_ARGS[@]}"}
fi

# ------------------------------------------------------------- preflight
step "Checking prerequisites"
for bin in gcloud bq python3; do
  command -v "$bin" >/dev/null 2>&1 || die "'$bin' is not installed (install Python 3 and the Google Cloud SDK)."
done
if [[ "$TARGET" == gke ]]; then
  command -v kubectl >/dev/null 2>&1 || die "'kubectl' is not installed (gcloud components install kubectl)."
  command -v gke-gcloud-auth-plugin >/dev/null 2>&1 \
    || die "'gke-gcloud-auth-plugin' is not installed (gcloud components install gke-gcloud-auth-plugin)."
fi
for dir in "$RUNNER_SRC" "$MCP_SRC"; do
  [[ -d "${ROOT}/${dir}" ]] || die "Missing source directory: ${dir}/ (run deploy.sh from the repository root checkout)."
done
load_env_file "${ENV_FILE:-${ROOT}/${MCP_SRC}/.env}"

PROJECT_ID="${CLI_PROJECT:-${PROJECT_ID:-${GCP_PROJECT_ID:-}}}"
[[ -n "$PROJECT_ID" ]] || PROJECT_ID="$(gcloud config get-value project 2>/dev/null || true)"
[[ -n "$PROJECT_ID" && "$PROJECT_ID" != "(unset)" ]] \
  || die "No GCP project. Pass --project ID or run: gcloud config set project ID"
REGION="${CLI_REGION:-${REGION:-us-central1}}"

ACCOUNT="$(gcloud config get-value account 2>/dev/null || true)"
gcloud auth print-access-token >/dev/null 2>&1 || die "gcloud is not logged in. Run: gcloud auth login"
PROJECT_NUMBER="$(gcloud projects describe "$PROJECT_ID" --format='value(projectNumber)' 2>/dev/null || true)"
[[ -n "$PROJECT_NUMBER" ]] || die "Project '${PROJECT_ID}' not found or not accessible as ${ACCOUNT:-the current account}."

# ------------------------------------------------------------- settings
RUNNER_MCP_SERVICE="${RUNNER_MCP_SERVICE:-codemender-runner-mcp}"
MCP_SERVICE="${MCP_SERVICE:-codemender-mcp}"
RUNNER_JOB="${RUNNER_JOB:-${CM_RUNNER_JOB_NAME:-codemender-runner}}"
AR_REPO="${AR_REPO:-codemender-runner}"
BUCKET="${CM_REPORTS_BUCKET:-codemender-reports-${PROJECT_ID}}"
BUCKET_TTL_DAYS="${BUCKET_TTL_DAYS:-7}"
BQ_DATASET="${BQ_DATASET:-codemender}"
BQ_TABLE="${BQ_TABLE:-findings}"
BQ_LOCATION="${BQ_LOCATION:-US}"
LOG_NAME_FILTER="${LOG_NAME_FILTER:-codemender}"
PATCH_MODE="${CM_DEFAULT_PATCH_MODE:-pr}"
GITHUB_TOKEN="${GITHUB_TOKEN:-}"
GITHUB_API_URL="${GITHUB_API_URL:-https://api.github.com}"
GITHUB_SECRET="${GITHUB_SECRET:-codemender-github-token}"
AUTH_SECRET="${AUTH_SECRET:-codemender-mcp-auth-token}"
RUNNER_TIMEOUT="${RUNNER_TIMEOUT:-10800s}"
RUNNER_CPU="${RUNNER_CPU:-2}"
RUNNER_MEMORY="${RUNNER_MEMORY:-8Gi}"
# The runner MCP watches multi-hour jobs from background threads, so it keeps
# one warm instance by default (same as its Terraform module).
RUNNER_MCP_MIN_INSTANCES="${RUNNER_MCP_MIN_INSTANCES:-1}"
RUNNER_MCP_MAX_INSTANCES="${RUNNER_MCP_MAX_INSTANCES:-3}"
# Keep one warm instance by default so background job watcher threads are not scaled to zero.
MCP_MIN_INSTANCES="${MCP_MIN_INSTANCES:-1}"
MCP_MAX_INSTANCES="${MCP_MAX_INSTANCES:-10}"

case "$PATCH_MODE" in pr|branch|none) ;; *) die "CM_DEFAULT_PATCH_MODE must be pr, branch or none (got '${PATCH_MODE}')." ;; esac

sa_email() { printf '%s@%s.iam.gserviceaccount.com' "$1" "$PROJECT_ID"; }
RUNNER_SA="$(sa_email codemender-runner-sa)"
RUNNER_MCP_SA="$(sa_email codemender-runner-mcp-sa)"
MCP_SA="$(sa_email codemender-mcp-sa)"

AR_HOST="${REGION}-docker.pkg.dev"
AR_PATH="${AR_HOST}/${PROJECT_ID}/${AR_REPO}"

# src_tag DIR -- content-addressed image tag: the git tree hash of DIR when it is
# committed and clean (unchanged source => same tag => no rebuild), otherwise a
# timestamp so uncommitted changes are always built.
src_tag() {
  local dir="$1" tag
  if tag="$(git -C "$ROOT" rev-parse --short=12 "HEAD:${dir}" 2>/dev/null)" \
     && [[ -z "$(git -C "$ROOT" status --porcelain -- "$dir" 2>/dev/null)" ]]; then
    printf '%s' "$tag"
  else
    date -u +%Y%m%d%H%M%S
  fi
}
RUNNER_SRC_TAG="$(src_tag "$RUNNER_SRC")"
RUNNER_IMAGE="${AR_PATH}/codemender-runner:${RUNNER_SRC_TAG}"
RUNNER_MCP_IMAGE="${AR_PATH}/codemender-mcp:${RUNNER_SRC_TAG}"       # name fixed by cloudbuild.mcp.yaml
MCP_IMAGE="${AR_PATH}/codemender-mcp-server:$(src_tag "$MCP_SRC")"

GKE_LOCATION="${GKE_LOCATION:-$REGION}"
K8S_NAMESPACE="codemender"   # fixed by k8s/base/kustomization.yaml

info "target=${TARGET}  project=${PROJECT_ID}  region=${REGION}  account=${ACCOUNT:-unknown}"
info "services: $($DEPLOY_RUNNER_MCP && printf '%s ' "$RUNNER_MCP_SERVICE")$($DEPLOY_MCP && printf '%s' "$MCP_SERVICE")"
if [[ "$TARGET" == gke ]]; then
  # The Kubernetes manifests use fixed names (namespace codemender).
  [[ "$RUNNER_MCP_SERVICE" == codemender-runner-mcp && "$MCP_SERVICE" == codemender-mcp && "$RUNNER_JOB" == codemender-runner ]] \
    || die "RUNNER_MCP_SERVICE / MCP_SERVICE / RUNNER_JOB cannot be renamed for --target gke."
  info "cluster: ${GKE_CLUSTER} (${GKE_LOCATION}), namespace ${K8S_NAMESPACE}; runner: CronJob template ${RUNNER_JOB}"
  info "access: $([[ "$ALLOW_UNAUTHENTICATED" == true ]] && printf 'public LoadBalancer' || printf 'in-cluster only (ClusterIP)')"
else
  info "runner job: ${RUNNER_JOB}$($SKIP_RUNNER_JOB && printf ' (skipped)')"
  info "access: $([[ "$ALLOW_UNAUTHENTICATED" == true ]] && printf 'public URL' || printf 'IAM-only (roles/run.invoker)')"
fi
ok "prerequisites satisfied"

# ------------------------------------------------------------------ APIs
step "Enabling required APIs"
if [[ "$TARGET" == gke ]]; then
  APIS=(container.googleapis.com)
else
  APIS=(run.googleapis.com)
fi
APIS+=(
  cloudbuild.googleapis.com artifactregistry.googleapis.com
  bigquery.googleapis.com storage.googleapis.com logging.googleapis.com
  secretmanager.googleapis.com iam.googleapis.com aiplatform.googleapis.com
)
gcloud services enable "${APIS[@]}" --project "$PROJECT_ID" --quiet
ok "APIs enabled"

# ------------------------------------------------------- shared resources
step "Shared resources (Artifact Registry, GCS bucket, BigQuery dataset)"
if gcloud artifacts repositories describe "$AR_REPO" --location "$REGION" --project "$PROJECT_ID" >/dev/null 2>&1; then
  ok "Artifact Registry repo ${AR_REPO} exists"
else
  gcloud artifacts repositories create "$AR_REPO" --repository-format=docker --location "$REGION" \
    --description="CodeMender runner and MCP server images" --project "$PROJECT_ID" --quiet >/dev/null
  ok "created Artifact Registry repo ${AR_REPO}"
fi

if gcloud storage buckets describe "gs://${BUCKET}" --project "$PROJECT_ID" >/dev/null 2>&1; then
  ok "bucket gs://${BUCKET} exists"
else
  gcloud storage buckets create "gs://${BUCKET}" --project "$PROJECT_ID" --location "$REGION" \
    --uniform-bucket-level-access --public-access-prevention --soft-delete-duration=0 --quiet >/dev/null
  LIFECYCLE_FILE="$(mktemp)"
  printf '{"rule":[{"action":{"type":"Delete"},"condition":{"age":%d}},{"action":{"type":"AbortIncompleteMultipartUpload"},"condition":{"age":1}}]}\n' \
    "$BUCKET_TTL_DAYS" > "$LIFECYCLE_FILE"
  gcloud storage buckets update "gs://${BUCKET}" --lifecycle-file="$LIFECYCLE_FILE" --project "$PROJECT_ID" --quiet >/dev/null
  rm -f "$LIFECYCLE_FILE"
  ok "created bucket gs://${BUCKET} (private, objects deleted after ${BUCKET_TTL_DAYS} days)"
fi

if bq --headless --project_id="$PROJECT_ID" show --dataset "${PROJECT_ID}:${BQ_DATASET}" </dev/null >/dev/null 2>&1; then
  ok "BigQuery dataset ${BQ_DATASET} exists"
else
  bq --headless --project_id="$PROJECT_ID" --location="$BQ_LOCATION" mk --dataset \
    --description="CodeMender findings, verification verdicts and patches" "${PROJECT_ID}:${BQ_DATASET}" </dev/null >/dev/null
  ok "created BigQuery dataset ${BQ_DATASET} (${BQ_LOCATION})"
fi

TMP_BUILD_CONFIG=""
TMP_SCHEMA_DIR=""
trap '[[ -z "$TMP_BUILD_CONFIG" ]] || rm -f "$TMP_BUILD_CONFIG"; [[ -z "$TMP_SCHEMA_DIR" ]] || rm -rf "$TMP_SCHEMA_DIR"' EXIT

# Reconcile `jobs` and `${BQ_TABLE}` directly from store.py so all columns stay
# NULLABLE (including relaxing legacy REQUIRED `created_at` columns).
ensure_bq_tables() {
  local store_py tbl target_file existing_file merged_file diff_count
  TMP_SCHEMA_DIR="$(mktemp -d)"
  store_py="${ROOT}/${MCP_SRC}/services/runner/store.py"
  python3 - "$store_py" "$TMP_SCHEMA_DIR" "$BQ_TABLE" <<'PY'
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
  for tbl in jobs "$BQ_TABLE"; do
    target_file="${TMP_SCHEMA_DIR}/${tbl}.target.json"
    existing_file="${TMP_SCHEMA_DIR}/${tbl}.existing.json"
    merged_file="${TMP_SCHEMA_DIR}/${tbl}.merged.json"
    if ! bq --headless --project_id="$PROJECT_ID" show --format=none "${PROJECT_ID}:${BQ_DATASET}.${tbl}" </dev/null >/dev/null 2>&1; then
      bq --headless --project_id="$PROJECT_ID" --location="$BQ_LOCATION" mk --table \
        --time_partitioning_field=created_at "${PROJECT_ID}:${BQ_DATASET}.${tbl}" "$target_file" </dev/null >/dev/null
      ok "created BigQuery table ${BQ_DATASET}.${tbl}"
    else
      bq --headless --project_id="$PROJECT_ID" show --schema --format=prettyjson \
        "${PROJECT_ID}:${BQ_DATASET}.${tbl}" </dev/null > "$existing_file" 2>/dev/null || printf '[]\n' > "$existing_file"
      diff_count="$(python3 - "$existing_file" "$target_file" "$merged_file" <<'PY'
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
      if (( diff_count > 0 )); then
        bq --headless --project_id="$PROJECT_ID" update -t "${PROJECT_ID}:${BQ_DATASET}.${tbl}" "$merged_file" </dev/null >/dev/null
        ok "updated BigQuery table ${BQ_DATASET}.${tbl} schema (+${diff_count} schema change(s))"
      else
        ok "BigQuery table ${BQ_DATASET}.${tbl} schema up to date"
      fi
    fi
  done
  rm -rf "$TMP_SCHEMA_DIR"
  TMP_SCHEMA_DIR=""
}
ensure_bq_tables

# ------------------------------------------------- service accounts + IAM
ensure_sa() {  # ensure_sa EMAIL DISPLAY_NAME
  local email="$1" name="${1%%@*}"
  if gcloud iam service-accounts describe "$email" --project "$PROJECT_ID" >/dev/null 2>&1; then
    ok "service account ${name} exists"
  else
    gcloud iam service-accounts create "$name" --display-name="$2" --project "$PROJECT_ID" --quiet >/dev/null
    ok "created service account ${name}"
  fi
}
grant_project() {  # grant_project MEMBER ROLE
  retry gcloud projects add-iam-policy-binding "$PROJECT_ID" --member="$1" --role="$2" --condition=None --quiet \
    || die "Could not grant $2 to $1 on project ${PROJECT_ID}."
}
grant_bucket() {  # grant_bucket SA_EMAIL
  retry gcloud storage buckets add-iam-policy-binding "gs://${BUCKET}" --member="serviceAccount:$1" \
    --role=roles/storage.objectUser --project "$PROJECT_ID" --quiet \
    || die "Could not grant roles/storage.objectUser on gs://${BUCKET} to $1."
}
grant_dataset() {  # grant_dataset SA_EMAIL -- dataset-scoped, not project-wide
  retry bq --headless --project_id="$PROJECT_ID" --location="$BQ_LOCATION" query --use_legacy_sql=false --quiet \
    "GRANT \`roles/bigquery.dataEditor\` ON SCHEMA \`${PROJECT_ID}.${BQ_DATASET}\` TO \"serviceAccount:$1\"" </dev/null \
    || die "Could not grant roles/bigquery.dataEditor on dataset ${BQ_DATASET} to $1."
}
grant_secret() {  # grant_secret SA_EMAIL SECRET
  retry gcloud secrets add-iam-policy-binding "$2" --member="serviceAccount:$1" \
    --role=roles/secretmanager.secretAccessor --project "$PROJECT_ID" --quiet \
    || die "Could not grant access to secret $2 to $1."
}
# Roles shared by both MCP services: write findings, stage code snapshots,
# read job executions and write logs.
grant_mcp_base() {  # grant_mcp_base SA_EMAIL
  grant_dataset "$1"
  grant_bucket "$1"
  grant_project "serviceAccount:$1" roles/bigquery.jobUser
  grant_project "serviceAccount:$1" roles/run.viewer
  grant_project "serviceAccount:$1" roles/logging.logWriter
}

step "Service accounts and IAM (least privilege)"
if ! $SKIP_RUNNER_JOB; then
  ensure_sa "$RUNNER_SA" "CodeMender runner sandbox job"
  grant_bucket "$RUNNER_SA"
  grant_project "serviceAccount:${RUNNER_SA}" roles/logging.logWriter
  grant_project "serviceAccount:${RUNNER_SA}" roles/aiplatform.user
  ok "runner job identity configured"
elif gcloud iam service-accounts describe "$RUNNER_SA" --project "$PROJECT_ID" >/dev/null 2>&1; then
  grant_project "serviceAccount:${RUNNER_SA}" roles/aiplatform.user
  ok "runner job identity granted roles/aiplatform.user"
fi
if $DEPLOY_RUNNER_MCP; then
  ensure_sa "$RUNNER_MCP_SA" "CodeMender runner MCP server"
  grant_mcp_base "$RUNNER_MCP_SA"
  ok "${RUNNER_MCP_SERVICE} identity configured"
fi
if $DEPLOY_MCP; then
  ensure_sa "$MCP_SA" "CodeMender MCP server"
  grant_mcp_base "$MCP_SA"
  grant_project "serviceAccount:${MCP_SA}" roles/logging.viewer   # search_codemender_logs
  ok "${MCP_SERVICE} identity configured"
fi

# Cloud Build identity: push to this repo and write build logs.
BUILD_SA="${BUILD_SERVICE_ACCOUNT:-}"
BUILD_SA="${BUILD_SA##*/}"
BUILD_SA_ARGS=()
if [[ -n "$BUILD_SA" ]]; then
  BUILD_SA_ARGS=(--service-account="projects/${PROJECT_ID}/serviceAccounts/${BUILD_SA}")
else
  BUILD_SA="$(gcloud builds get-default-service-account --project "$PROJECT_ID" \
    --format='value(serviceAccountEmail)' 2>/dev/null || true)"
  BUILD_SA="${BUILD_SA##*/}"
  BUILD_SA="${BUILD_SA:-${PROJECT_NUMBER}-compute@developer.gserviceaccount.com}"
fi
retry gcloud artifacts repositories add-iam-policy-binding "$AR_REPO" --location "$REGION" --project "$PROJECT_ID" \
  --member="serviceAccount:${BUILD_SA}" --role=roles/artifactregistry.writer --quiet \
  || die "Could not grant roles/artifactregistry.writer on ${AR_REPO} to ${BUILD_SA}."
grant_project "serviceAccount:${BUILD_SA}" roles/logging.logWriter
grant_project "serviceAccount:${BUILD_SA}" roles/storage.objectViewer   # read the uploaded source tarball
ok "Cloud Build identity: ${BUILD_SA}"

# --------------------------------------------------------------- secrets
secret_exists() { gcloud secrets describe "$1" --project "$PROJECT_ID" >/dev/null 2>&1; }
put_secret() {  # put_secret NAME VALUE -- create, or add a version only if the value changed
  local name="$1" value="$2" current
  if ! secret_exists "$name"; then
    printf '%s' "$value" | gcloud secrets create "$name" --data-file=- --replication-policy=automatic \
      --project "$PROJECT_ID" --quiet >/dev/null
    ok "created secret ${name}"
    return
  fi
  current="$(gcloud secrets versions access latest --secret "$name" --project "$PROJECT_ID" 2>/dev/null || true)"
  if [[ "$current" == "$value" ]]; then
    ok "secret ${name} is up to date"
  else
    printf '%s' "$value" | gcloud secrets versions add "$name" --data-file=- --project "$PROJECT_ID" --quiet >/dev/null
    ok "added a new version to secret ${name}"
  fi
}

step "Secrets"
RUNNER_MCP_SECRETS=()
MCP_SECRETS=()

if [[ -z "$GITHUB_TOKEN" ]] && ! secret_exists "$GITHUB_SECRET"; then
  for candidate_gh_secret in github-token github-mcp-pat; do
    if secret_exists "$candidate_gh_secret"; then
      GITHUB_SECRET="$candidate_gh_secret"
      break
    fi
  done
fi
if [[ -n "$GITHUB_TOKEN" ]]; then
  put_secret "$GITHUB_SECRET" "$GITHUB_TOKEN"
fi
if secret_exists "$GITHUB_SECRET"; then
  if $DEPLOY_RUNNER_MCP; then grant_secret "$RUNNER_MCP_SA" "$GITHUB_SECRET"; RUNNER_MCP_SECRETS+=("GITHUB_TOKEN=${GITHUB_SECRET}:latest"); fi
  if $DEPLOY_MCP; then grant_secret "$MCP_SA" "$GITHUB_SECRET"; MCP_SECRETS+=("GITHUB_TOKEN=${GITHUB_SECRET}:latest"); fi
  ok "GitHub token mounted from secret ${GITHUB_SECRET}"
else
  warn "No GitHub token (GITHUB_TOKEN unset, secret ${GITHUB_SECRET} absent): public repos can be scanned;"
  warn "private repos and fix branches/PRs need one. Re-run with GITHUB_TOKEN=... to add it."
fi

# Static bearer token replaces IAM in public mode only: behind IAM the
# Authorization header carries the caller's identity token instead.
# codemender-mcp leaves CM_MCP_AUTH_TOKEN unset by default in public mode so
# Gemini Enterprise Custom MCP ("No Authentication") and OIDC callers are not
# rejected with HTTP 401; pass --require-auth-token to opt in.
MOUNT_RUNNER_AUTH=false
MOUNT_MCP_AUTH=false
if [[ "$ALLOW_UNAUTHENTICATED" == true ]]; then
  $DEPLOY_RUNNER_MCP && MOUNT_RUNNER_AUTH=true
  if $DEPLOY_MCP && [[ "$REQUIRE_MCP_AUTH_TOKEN" == true ]]; then
    MOUNT_MCP_AUTH=true
  fi
fi
if [[ "$MOUNT_RUNNER_AUTH" == true || "$MOUNT_MCP_AUTH" == true ]]; then
  if ! secret_exists "$AUTH_SECRET"; then
    put_secret "$AUTH_SECRET" "$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  fi
  if [[ "$MOUNT_RUNNER_AUTH" == true ]]; then
    grant_secret "$RUNNER_MCP_SA" "$AUTH_SECRET"
    RUNNER_MCP_SECRETS+=("CM_MCP_AUTH_TOKEN=${AUTH_SECRET}:latest")
  fi
  if [[ "$MOUNT_MCP_AUTH" == true ]]; then
    grant_secret "$MCP_SA" "$AUTH_SECRET"
    MCP_SECRETS+=("CM_MCP_AUTH_TOKEN=${AUTH_SECRET}:latest")
  fi
  ok "bearer token for public MCP access in secret ${AUTH_SECRET}"
fi

# ----------------------------------------------------------------- images
image_exists() { gcloud artifacts docker images describe "$1" --project "$PROJECT_ID" >/dev/null 2>&1; }

build_with_config() {  # build_with_config LABEL IMAGE SOURCE_DIR CONFIG SUBSTITUTIONS
  if image_exists "$2"; then
    ok "$1 image up to date (${2##*:})"
    return
  fi
  info "building $1 image with Cloud Build -> ${2}"
  (cd "${ROOT}/$3" && gcloud builds submit . --config="$4" --substitutions="$5" \
    --project "$PROJECT_ID" ${BUILD_SA_ARGS[@]+"${BUILD_SA_ARGS[@]}"} --quiet) \
    || die "Cloud Build failed for the $1 image."
  ok "$1 image pushed"
}

step "Container images"
if ! $SKIP_RUNNER_JOB; then
  info "the runner image is large; its first build takes ~10-15 minutes"
  build_with_config "runner job" "$RUNNER_IMAGE" "$RUNNER_SRC" cloudbuild.yaml \
    "_REGION=${REGION},_REPO_NAME=${AR_REPO},_IMAGE_TAG=${RUNNER_IMAGE##*:}"
fi
if $DEPLOY_RUNNER_MCP; then
  build_with_config "$RUNNER_MCP_SERVICE" "$RUNNER_MCP_IMAGE" "$RUNNER_SRC" cloudbuild.mcp.yaml \
    "_REGION=${REGION},_REPO_NAME=${AR_REPO},_IMAGE_TAG=${RUNNER_MCP_IMAGE##*:}"
fi
if $DEPLOY_MCP; then
  # codemender-mcp/cloudbuild.yaml also deploys and needs $COMMIT_SHA (trigger
  # builds only), so build its Dockerfile with a minimal build-and-push config.
  TMP_BUILD_CONFIG="$(mktemp)"
  cat > "$TMP_BUILD_CONFIG" <<'EOF'
steps:
  - name: 'gcr.io/cloud-builders/docker'
    args: ['build', '-t', '${_IMAGE}', '.']
images: ['${_IMAGE}']
options:
  logging: CLOUD_LOGGING_ONLY
EOF
  build_with_config "$MCP_SERVICE" "$MCP_IMAGE" "$MCP_SRC" "$TMP_BUILD_CONFIG" "_IMAGE=${MCP_IMAGE}"
fi

# ==================================================================== GKE
# Same images, service accounts, bucket, dataset and secrets as Cloud Run; the
# workloads come from k8s/base with a generated overlay (k8s/overlays/gke).
deploy_gke() {
  local kctx="gke_${PROJECT_ID}_${GKE_LOCATION}_${GKE_CLUSTER}"
  local kubectl_ctx=(kubectl --context "$kctx")
  local describe=(gcloud container clusters describe "$GKE_CLUSTER" --location "$GKE_LOCATION" --project "$PROJECT_ID")
  local overlay="${ROOT}/k8s/overlays/gke" pool node_sa pair ksa gsa svc_type secret_args=() ip url

  step "GKE cluster ${GKE_CLUSTER} (${GKE_LOCATION})"
  if "${describe[@]}" --format='value(name)' >/dev/null 2>&1; then
    ok "cluster ${GKE_CLUSTER} exists"
  else
    info "creating Autopilot cluster ${GKE_CLUSTER}; this takes ~10 minutes"
    gcloud container clusters create-auto "$GKE_CLUSTER" --location "$GKE_LOCATION" --project "$PROJECT_ID" --quiet \
      || die "Could not create GKE cluster ${GKE_CLUSTER} in ${GKE_LOCATION}."
    ok "created Autopilot cluster ${GKE_CLUSTER}"
  fi
  pool="$("${describe[@]}" --format='value(workloadIdentityConfig.workloadPool)' 2>/dev/null || true)"
  [[ "$pool" == "${PROJECT_ID}.svc.id.goog" ]] \
    || die "Workload Identity is not enabled on ${GKE_CLUSTER}. Enable it with: gcloud container clusters update ${GKE_CLUSTER} --location ${GKE_LOCATION} --project ${PROJECT_ID} --workload-pool=${PROJECT_ID}.svc.id.goog"
  gcloud container clusters get-credentials "$GKE_CLUSTER" --location "$GKE_LOCATION" --project "$PROJECT_ID" --quiet >/dev/null 2>&1 \
    || die "Could not get credentials for GKE cluster ${GKE_CLUSTER}."
  ok "kubectl context ${kctx}"

  # Nodes pull the images from Artifact Registry.
  node_sa="$("${describe[@]}" --format='value(autoscaling.autoprovisioningNodePoolDefaults.serviceAccount)' 2>/dev/null || true)"
  [[ -n "$node_sa" && "$node_sa" != default ]] \
    || node_sa="$("${describe[@]}" --format='value(nodeConfig.serviceAccount)' 2>/dev/null || true)"
  [[ -n "$node_sa" && "$node_sa" != default ]] || node_sa="${PROJECT_NUMBER}-compute@developer.gserviceaccount.com"
  retry gcloud artifacts repositories add-iam-policy-binding "$AR_REPO" --location "$REGION" --project "$PROJECT_ID" \
    --member="serviceAccount:${node_sa}" --role=roles/artifactregistry.reader --quiet \
    || warn "could not grant roles/artifactregistry.reader on ${AR_REPO} to node service account ${node_sa}"
  ok "nodes (${node_sa}) can pull from ${AR_REPO}"

  # Workload Identity: each Kubernetes ServiceAccount acts as its GCP one, so
  # the pods get the same least-privilege roles as on Cloud Run, without keys.
  step "Workload Identity"
  for pair in "codemender-mcp=${MCP_SA}" "codemender-runner-mcp=${RUNNER_MCP_SA}" "codemender-runner=${RUNNER_SA}"; do
    ksa="${pair%%=*}"; gsa="${pair#*=}"
    retry gcloud iam service-accounts add-iam-policy-binding "$gsa" --project "$PROJECT_ID" \
      --role=roles/iam.workloadIdentityUser \
      --member="serviceAccount:${PROJECT_ID}.svc.id.goog[${K8S_NAMESPACE}/${ksa}]" --quiet \
      || die "Could not let ${K8S_NAMESPACE}/${ksa} act as ${gsa}."
    ok "${K8S_NAMESPACE}/${ksa} -> ${gsa}"
  done

  # Generated overlay: project settings, Artifact Registry images, Workload
  # Identity annotations, runner size and Service type.
  step "Kubernetes manifests (k8s/overlays/gke)"
  svc_type=ClusterIP
  [[ "$ALLOW_UNAUTHENTICATED" == true ]] && svc_type=LoadBalancer
  mkdir -p "$overlay"
  cat > "${overlay}/config.env" <<EOF
GCP_PROJECT_ID=${PROJECT_ID}
GCP_REGION=${REGION}
BQ_DATASET=${BQ_DATASET}
BQ_TABLE=${BQ_TABLE}
BQ_LOCATION=${BQ_LOCATION}
LOG_NAME_FILTER=${LOG_NAME_FILTER}
CM_REPORTS_BUCKET=${BUCKET}
CM_DEFAULT_PATCH_MODE=${PATCH_MODE}
GITHUB_API_URL=${GITHUB_API_URL}
EOF
  {
    cat <<EOF
# Generated by deploy.sh --target gke; do not edit (re-run deploy.sh instead).
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
namespace: ${K8S_NAMESPACE}
resources:
  - ../../base
configMapGenerator:
  - name: codemender-config
    envs:
      - config.env
images:
  - name: codemender-runner
    newName: ${RUNNER_IMAGE%:*}
    newTag: ${RUNNER_IMAGE##*:}
  - name: codemender-runner-mcp
    newName: ${RUNNER_MCP_IMAGE%:*}
    newTag: ${RUNNER_MCP_IMAGE##*:}
  - name: codemender-mcp-server
    newName: ${MCP_IMAGE%:*}
    newTag: ${MCP_IMAGE##*:}
patches:
EOF
    for pair in "codemender-mcp=${MCP_SA}" "codemender-runner-mcp=${RUNNER_MCP_SA}" "codemender-runner=${RUNNER_SA}"; do
      cat <<EOF
  - patch: |-
      apiVersion: v1
      kind: ServiceAccount
      metadata:
        name: ${pair%%=*}
        annotations:
          iam.gke.io/gcp-service-account: ${pair#*=}
EOF
    done
    cat <<EOF
  - patch: |-
      apiVersion: batch/v1
      kind: CronJob
      metadata:
        name: codemender-runner
      spec:
        jobTemplate:
          spec:
            activeDeadlineSeconds: ${RUNNER_TIMEOUT%s}
            template:
              spec:
                containers:
                  - name: runner
                    resources:
                      requests: {cpu: "${RUNNER_CPU}", memory: "${RUNNER_MEMORY}"}
                      limits: {cpu: "${RUNNER_CPU}", memory: "${RUNNER_MEMORY}"}
EOF
    for ksa in codemender-mcp codemender-runner-mcp; do
      cat <<EOF
  - patch: |-
      apiVersion: v1
      kind: Service
      metadata:
        name: ${ksa}
      spec:
        type: ${svc_type}
EOF
    done
  } > "${overlay}/kustomization.yaml"
  "${kubectl_ctx[@]}" apply -k "$overlay" >/dev/null || die "kubectl apply -k k8s/overlays/gke failed."
  ok "manifests applied to namespace ${K8S_NAMESPACE}"

  # Secret values come from Secret Manager (the same secrets Cloud Run mounts).
  if secret_exists "$GITHUB_SECRET"; then
    secret_args+=(--from-literal=github-token="${GITHUB_TOKEN:-$(gcloud secrets versions access latest --secret "$GITHUB_SECRET" --project "$PROJECT_ID")}")
  fi
  if [[ "$MOUNT_RUNNER_AUTH" == true || "$MOUNT_MCP_AUTH" == true ]]; then
    local auth_value
    auth_value="$(gcloud secrets versions access latest --secret "$AUTH_SECRET" --project "$PROJECT_ID")"
    [[ "$MOUNT_RUNNER_AUTH" == true ]] && secret_args+=(--from-literal=runner-mcp-auth-token="$auth_value")
    [[ "$MOUNT_MCP_AUTH" == true ]] && secret_args+=(--from-literal=mcp-auth-token="$auth_value")
  fi
  if (( ${#secret_args[@]} )); then
    "${kubectl_ctx[@]}" -n "$K8S_NAMESPACE" create secret generic codemender-secrets "${secret_args[@]}" \
      --dry-run=client -o yaml | "${kubectl_ctx[@]}" apply -f - >/dev/null
    ok "Secret codemender-secrets synced from Secret Manager"
  else
    "${kubectl_ctx[@]}" -n "$K8S_NAMESPACE" delete secret codemender-secrets --ignore-not-found >/dev/null
  fi

  step "Rolling out"
  "${kubectl_ctx[@]}" -n "$K8S_NAMESPACE" scale deployment/codemender-runner-mcp --replicas=1 >/dev/null
  # Secrets are read at startup, so restart to pick up changed values.
  "${kubectl_ctx[@]}" -n "$K8S_NAMESPACE" rollout restart deployment/codemender-mcp deployment/codemender-runner-mcp >/dev/null
  "${kubectl_ctx[@]}" -n "$K8S_NAMESPACE" rollout status deployment/codemender-mcp --timeout=600s \
    || die "codemender-mcp did not become ready (kubectl --context ${kctx} -n ${K8S_NAMESPACE} describe pods)."
  "${kubectl_ctx[@]}" -n "$K8S_NAMESPACE" rollout status deployment/codemender-runner-mcp --timeout=600s \
    || die "codemender-runner-mcp did not become ready (kubectl --context ${kctx} -n ${K8S_NAMESPACE} describe pods)."
  ok "both deployments ready"

  step "Done"
  for ksa in codemender-runner-mcp codemender-mcp; do
    if [[ "$svc_type" == LoadBalancer ]]; then
      ip=""
      for _ in $(seq 1 30); do
        ip="$("${kubectl_ctx[@]}" -n "$K8S_NAMESPACE" get svc "$ksa" -o jsonpath='{.status.loadBalancer.ingress[0].ip}' 2>/dev/null || true)"
        [[ -n "$ip" ]] && break
        sleep 10
      done
      if [[ -n "$ip" ]]; then
        url="http://${ip}"
        ok "${ksa}: ${url}/mcp  (streamable HTTP)$([[ "$ksa" == codemender-mcp ]] && printf ', %s/sse  (SSE)' "$url")"
      else
        warn "${ksa}: LoadBalancer IP not assigned yet (kubectl --context ${kctx} -n ${K8S_NAMESPACE} get svc ${ksa})"
      fi
    else
      ok "${ksa}: kubectl --context ${kctx} -n ${K8S_NAMESPACE} port-forward svc/${ksa} 8080:80  -> http://localhost:8080/mcp"
    fi
  done
  if [[ "$svc_type" == LoadBalancer ]]; then
    warn "LoadBalancer URLs are plain HTTP; put an HTTPS Ingress / Gateway in front for production use."
    if [[ "$MOUNT_RUNNER_AUTH" == true || "$MOUNT_MCP_AUTH" == true ]]; then
      cat <<EOF

    Bearer-protected public MCP service(s) require:
      Authorization: Bearer \$(gcloud secrets versions access latest --secret ${AUTH_SECRET} --project ${PROJECT_ID})
EOF
    fi
  fi
  info "sandbox runs: kubectl --context ${kctx} -n ${K8S_NAMESPACE} get jobs -l codemender/job-template=codemender-runner"
}

if [[ "$TARGET" == gke ]]; then
  deploy_gke
  exit 0
fi

# ------------------------------------------------------------- runner job
if ! $SKIP_RUNNER_JOB; then
  step "Cloud Run Job ${RUNNER_JOB}"
  gcloud run jobs deploy "$RUNNER_JOB" --image "$RUNNER_IMAGE" --region "$REGION" --project "$PROJECT_ID" \
    --service-account "$RUNNER_SA" --cpu "$RUNNER_CPU" --memory "$RUNNER_MEMORY" \
    --task-timeout "$RUNNER_TIMEOUT" --max-retries 0 --tasks 1 \
    --set-env-vars "EPHEMERAL_SCRATCH_DIR=/workspace" --quiet >/dev/null
  ok "job ${RUNNER_JOB} deployed"
elif ! gcloud run jobs describe "$RUNNER_JOB" --region "$REGION" --project "$PROJECT_ID" >/dev/null 2>&1; then
  die "--skip-runner-job was given but job ${RUNNER_JOB} does not exist in ${REGION}. Re-run without it."
fi

# Each MCP service may execute this one job (with overrides), nothing else.
grant_job_executor() {  # grant_job_executor SA_EMAIL
  retry gcloud run jobs add-iam-policy-binding "$RUNNER_JOB" --region "$REGION" --project "$PROJECT_ID" \
    --member="serviceAccount:$1" --role=roles/run.jobsExecutorWithOverrides --quiet \
    || die "Could not grant roles/run.jobsExecutorWithOverrides on job ${RUNNER_JOB} to $1."
}

# --------------------------------------------------------------- services
# INVOKERS: who may call the services in IAM-only mode.
INVOKERS=()
if [[ "$ALLOW_UNAUTHENTICATED" != true ]]; then
  if [[ -n "${INVOKER_MEMBERS:-}" ]]; then
    IFS=',' read -r -a INVOKERS <<< "$INVOKER_MEMBERS"
  else
    if [[ "$ACCOUNT" == *.gserviceaccount.com ]]; then
      INVOKERS+=("serviceAccount:${ACCOUNT}")
    elif [[ -n "$ACCOUNT" ]]; then
      INVOKERS+=("user:${ACCOUNT}")
    fi
    # Include Gemini Enterprise (Discovery Engine), Vertex AI Agent Engine,
    # and project IAM users already provisioned in this project so GE custom
    # MCP calls do not fail with 403 run.routes.invoke denied.
    PROJECT_IAM_JSON="$(gcloud projects get-iam-policy "$PROJECT_ID" --format=json 2>/dev/null || true)"
    for candidate in \
      "serviceAccount:service-${PROJECT_NUMBER}@gcp-sa-discoveryengine.iam.gserviceaccount.com" \
      "serviceAccount:service-${PROJECT_NUMBER}@gcp-sa-aiplatform-re.iam.gserviceaccount.com" \
      "serviceAccount:service-${PROJECT_NUMBER}@gcp-sa-aiplatform.iam.gserviceaccount.com" \
      "serviceAccount:service-${PROJECT_NUMBER}@gcp-sa-dialogflow.iam.gserviceaccount.com" \
      "serviceAccount:${PROJECT_NUMBER}-compute@developer.gserviceaccount.com"; do
      if [[ "$PROJECT_IAM_JSON" == *"\"${candidate}\""* ]]; then
        INVOKERS+=("$candidate")
      fi
    done
    while IFS= read -r proj_user; do
      [[ -z "$proj_user" || "$proj_user" == "user:${ACCOUNT}" ]] && continue
      INVOKERS+=("$proj_user")
    done < <(grep -oE '"user:[^"]+"' <<< "$PROJECT_IAM_JSON" | tr -d '"' | sort -u || true)
  fi
fi

join_by_comma() { local IFS=','; printf '%s' "$*"; }

# deploy_service NAME IMAGE SA ENV_VARS SECRETS_CSV [extra gcloud flags...]
deploy_service() {
  local name="$1" image="$2" sa="$3" env_vars="$4" secrets="$5"; shift 5
  local secret_args=() deploy_args=() member
  if [[ ",${secrets}," != *",CM_MCP_AUTH_TOKEN="* ]]; then
    secret_args+=(--remove-secrets=CM_MCP_AUTH_TOKEN)
  fi
  [[ -z "$secrets" ]] || secret_args+=(--update-secrets="$secrets")
  deploy_args=(
    "$name" --image "$image" --region "$REGION" --project "$PROJECT_ID"
    --service-account "$sa" --port 8080 --ingress all
    --set-env-vars "$env_vars"
    ${secret_args[@]+"${secret_args[@]}"}
    --startup-probe "httpGet.path=/healthz,periodSeconds=5,failureThreshold=12"
    "$@" --quiet
  )
  step "Cloud Run service ${name}"
  if [[ "$ALLOW_UNAUTHENTICATED" == true ]]; then
    if ! gcloud run deploy "${deploy_args[@]}" --allow-unauthenticated; then
      warn "--allow-unauthenticated failed (likely Domain Restricted Sharing org policy); retrying with --no-invoker-iam-check"
      gcloud run deploy "${deploy_args[@]}" --no-invoker-iam-check \
        || die "Deployment of ${name} failed."
    fi
  else
    gcloud run deploy "${deploy_args[@]}" --no-allow-unauthenticated \
      || die "Deployment of ${name} failed."
  fi
  for member in ${INVOKERS[@]+"${INVOKERS[@]}"}; do
    retry gcloud run services add-iam-policy-binding "$name" --region "$REGION" --project "$PROJECT_ID" \
      --member="$member" --role=roles/run.invoker --quiet \
      || warn "could not grant roles/run.invoker on ${name} to ${member}"
  done
  ok "service ${name} deployed"
}
service_url() {
  gcloud run services describe "$1" --region "$REGION" --project "$PROJECT_ID" --format='value(status.url)' 2>/dev/null || true
}

RUNNER_MCP_URL=""; MCP_URL=""

if $DEPLOY_RUNNER_MCP; then
  grant_job_executor "$RUNNER_MCP_SA"
  # CPU stays allocated (no throttling): job watchers and repo staging run in
  # background threads after the tool call has returned.
  deploy_service "$RUNNER_MCP_SERVICE" "$RUNNER_MCP_IMAGE" "$RUNNER_MCP_SA" \
    "GOOGLE_CLOUD_PROJECT=${PROJECT_ID},CLOUD_RUN_REGION=${REGION},CLOUD_RUN_JOB_NAME=${RUNNER_JOB},GCS_TRANSIT_BUCKET=${BUCKET},BQ_DATASET=${BQ_DATASET},BQ_TABLE=${BQ_TABLE},BQ_LOCATION=${BQ_LOCATION},CM_MCP_DEFAULT_PATCH_MODE=${PATCH_MODE},GITHUB_API_URL=${GITHUB_API_URL}" \
    "$(join_by_comma ${RUNNER_MCP_SECRETS[@]+"${RUNNER_MCP_SECRETS[@]}"})" \
    --cpu 1 --memory 2Gi --no-cpu-throttling --cpu-boost --timeout 3600 --concurrency 40 \
    --min-instances "$RUNNER_MCP_MIN_INSTANCES" --max-instances "$RUNNER_MCP_MAX_INSTANCES"
  RUNNER_MCP_URL="$(service_url "$RUNNER_MCP_SERVICE")"
fi

if $DEPLOY_MCP; then
  grant_job_executor "$MCP_SA"
  MCP_ENV="GCP_PROJECT_ID=${PROJECT_ID},GCP_REGION=${REGION},BQ_DATASET=${BQ_DATASET},BQ_TABLE=${BQ_TABLE},BQ_LOCATION=${BQ_LOCATION},LOG_NAME_FILTER=${LOG_NAME_FILTER},CM_RUNNER_JOB_NAME=${RUNNER_JOB},CM_REPORTS_BUCKET=${BUCKET},CM_DEFAULT_PATCH_MODE=${PATCH_MODE},GITHUB_API_URL=${GITHUB_API_URL}"
  # Session affinity keeps an SSE client on the instance holding its session.
  deploy_service "$MCP_SERVICE" "$MCP_IMAGE" "$MCP_SA" "$MCP_ENV" \
    "$(join_by_comma ${MCP_SECRETS[@]+"${MCP_SECRETS[@]}"})" \
    --cpu 1 --memory 1Gi --no-cpu-throttling --cpu-boost --timeout 3600 --concurrency 80 --session-affinity \
    --min-instances "$MCP_MIN_INSTANCES" --max-instances "$MCP_MAX_INSTANCES"
  MCP_URL="$(service_url "$MCP_SERVICE")"
fi

# ---------------------------------------------------------------- summary
health() {  # health URL -- best effort; never fails the deploy
  local url="$1" token=""
  command -v curl >/dev/null 2>&1 || return 0
  [[ "$ALLOW_UNAUTHENTICATED" == true ]] || token="$(gcloud auth print-identity-token 2>/dev/null || true)"
  if curl -fsS --max-time 20 ${token:+-H "Authorization: Bearer ${token}"} "${url}/healthz" >/dev/null 2>&1; then
    ok "health check passed: ${url}/healthz"
  else
    warn "health check did not pass yet: ${url}/healthz (the service may still be starting, or your account lacks roles/run.invoker)"
  fi
}

step "Done"
if [[ -n "$RUNNER_MCP_URL" ]]; then
  ok "${RUNNER_MCP_SERVICE}: ${RUNNER_MCP_URL}/mcp  (streamable HTTP)"
  health "$RUNNER_MCP_URL"
fi
if [[ -n "$MCP_URL" ]]; then
  ok "${MCP_SERVICE}: ${MCP_URL}/mcp  (streamable HTTP), ${MCP_URL}/sse  (SSE)"
  health "$MCP_URL"
fi

if [[ "$ALLOW_UNAUTHENTICATED" == true ]]; then
  if [[ -n "$RUNNER_MCP_URL" || ( -n "$MCP_URL" && "$REQUIRE_MCP_AUTH_TOKEN" == true ) ]]; then
    cat <<EOF

    Bearer-protected public MCP service(s) require:
      Authorization: Bearer \$(gcloud secrets versions access latest --secret ${AUTH_SECRET} --project ${PROJECT_ID})
EOF
  fi
  if [[ -n "$MCP_URL" && "$REQUIRE_MCP_AUTH_TOKEN" != true ]]; then
    warn "${MCP_SERVICE} is PUBLIC with no static bearer token (Gemini Enterprise 'No Authentication' compatible)."
    warn "Pass --require-auth-token for static bearer auth, or re-run without --allow-unauthenticated for IAM-only."
  fi
else
  cat <<EOF

    Both services require IAM auth (roles/run.invoker). Call them with:
      Authorization: Bearer \$(gcloud auth print-identity-token)
    or open a local authenticated tunnel:
      gcloud run services proxy <service> --region ${REGION} --project ${PROJECT_ID} --port 8080
EOF
fi
