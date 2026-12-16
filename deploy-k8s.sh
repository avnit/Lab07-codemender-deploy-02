#!/usr/bin/env bash
# ==============================================================================
# deploy-k8s.sh -- deploy the CodeMender MCP services to local Kubernetes (kind).
#
# Usually run as `./deploy.sh --target local`. Builds the three images locally
# with Docker, loads them into a kind cluster and applies k8s/overlays/local:
#   codemender-mcp         Deployment + Service   (codemender-mcp/Dockerfile)
#   codemender-runner-mcp  Deployment + Service   (codemender-runner-mcp/docker/mcp.Dockerfile)
#   codemender-runner      suspended CronJob used as the sandbox Job template
#                          (codemender-runner-mcp/docker/{runner,cloudrun}.Dockerfile)
# Both servers run with CM_JOB_BACKEND=kubernetes and start one Kubernetes Job
# per find/validate/fix call.
#
# BigQuery, GCS, Cloud Logging and Vertex AI are still Google services. Without
# a GCP service-account key the servers start, but their tools fail, and
# codemender-runner-mcp (which needs BigQuery at startup) is kept at 0 replicas.
#
#   ./deploy-k8s.sh
#   GCP_SA_KEY_FILE=~/sa.json GITHUB_TOKEN=... ./deploy-k8s.sh
#   ./deploy-k8s.sh --skip-build      # re-apply manifests and secrets only
# ==============================================================================
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
K8S_DIR="${ROOT}/k8s/overlays/local"
NAMESPACE="codemender"

c_bold=$'\033[1m'; c_red=$'\033[31m'; c_grn=$'\033[32m'; c_ylw=$'\033[33m'; c_off=$'\033[0m'
[[ -t 1 ]] || { c_bold=""; c_red=""; c_grn=""; c_ylw=""; c_off=""; }
step() { printf '\n%s==> %s%s\n' "$c_bold" "$*" "$c_off"; }
info() { printf '    %s\n' "$*"; }
ok()   { printf '    %s✓%s %s\n' "$c_grn" "$c_off" "$*"; }
warn() { printf '    %s!%s %s\n' "$c_ylw" "$c_off" "$*" >&2; }
die()  { printf '%sERROR:%s %s\n' "$c_red" "$c_off" "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
Usage: ./deploy-k8s.sh [options]

Options
      --cluster NAME   kind cluster to load images into (default: ax-local)
      --context NAME   kubectl context (default: the current context)
      --skip-build     Do not build or load images; only apply manifests/secrets
  -h, --help           Show this help

Environment (all optional)
  GCP_SA_KEY_FILE      GCP service-account JSON key -> Secret gcp-credentials
                       (BigQuery, GCS, Cloud Logging, Vertex AI). Without it the
                       tools fail and codemender-runner-mcp stays at 0 replicas.
  PROJECT_ID           Written to config.env when that file is first created
  GITHUB_TOKEN         -> Secret codemender-secrets (key github-token)
  CM_MCP_AUTH_TOKEN    -> Secret codemender-secrets (mcp-auth-token, runner-mcp-auth-token);
                       when set, both servers require "Authorization: Bearer <token>"
                       (GITHUB_TOKEN and CM_MCP_AUTH_TOKEN replace that Secret
                       together: pass both when changing either)

Other settings live in k8s/overlays/local/config.env (copied from config.env.example).
EOF
}

KIND_CLUSTER="${KIND_CLUSTER:-ax-local}"
KUBE_CONTEXT="${KUBE_CONTEXT:-}"
SKIP_BUILD=false
while [[ $# -gt 0 ]]; do
  case "$1" in
    --cluster) [[ $# -ge 2 ]] || die "$1 needs a value."; KIND_CLUSTER="$2"; shift ;;
    --context) [[ $# -ge 2 ]] || die "$1 needs a value."; KUBE_CONTEXT="$2"; shift ;;
    --skip-build) SKIP_BUILD=true ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; die "Unknown option: $1" ;;
  esac
  shift
done

# ------------------------------------------------------------- preflight
step "Checking prerequisites"
# `ax local start` installs kind and kubectl into ~/.ax/bin.
[[ -d "${HOME}/.ax/bin" ]] && PATH="${PATH}:${HOME}/.ax/bin"
for bin in docker kind kubectl; do
  command -v "$bin" >/dev/null 2>&1 || die "'$bin' is not installed."
done
KUBECTL=(kubectl)
[[ -z "$KUBE_CONTEXT" ]] || KUBECTL+=(--context "$KUBE_CONTEXT")
"${KUBECTL[@]}" version --request-timeout=10s >/dev/null 2>&1 \
  || die "Cannot reach the Kubernetes API (context: ${KUBE_CONTEXT:-$(kubectl config current-context 2>/dev/null || echo none)})."
if ! $SKIP_BUILD; then
  kind get clusters 2>/dev/null | grep -qx "$KIND_CLUSTER" || die "kind cluster '${KIND_CLUSTER}' not found (use --cluster)."
fi
if [[ -n "${GCP_SA_KEY_FILE:-}" ]]; then
  [[ -r "$GCP_SA_KEY_FILE" ]] || die "GCP_SA_KEY_FILE '${GCP_SA_KEY_FILE}' is not readable."
fi
info "context=${KUBE_CONTEXT:-$(kubectl config current-context)}  kind=${KIND_CLUSTER}  namespace=${NAMESPACE}"
ok "prerequisites satisfied"

# ------------------------------------------------------------------ images
RUNNER_IMAGE="codemender-runner:local"
RUNNER_MCP_IMAGE="codemender-runner-mcp:local"
MCP_IMAGE="codemender-mcp-server:local"
if ! $SKIP_BUILD; then
  step "Building images"
  info "the runner image is large; its first build takes ~10-15 minutes"
  docker build -q -f "${ROOT}/codemender-runner-mcp/docker/runner.Dockerfile" -t codemender-runner:base "${ROOT}/codemender-runner-mcp" >/dev/null
  docker build -q -f "${ROOT}/codemender-runner-mcp/docker/cloudrun.Dockerfile" --build-arg BASE_IMAGE=codemender-runner:base \
    -t "$RUNNER_IMAGE" "${ROOT}/codemender-runner-mcp" >/dev/null
  ok "$RUNNER_IMAGE"
  docker build -q -f "${ROOT}/codemender-runner-mcp/docker/mcp.Dockerfile" -t "$RUNNER_MCP_IMAGE" "${ROOT}/codemender-runner-mcp" >/dev/null
  ok "$RUNNER_MCP_IMAGE"
  docker build -q -t "$MCP_IMAGE" "${ROOT}/codemender-mcp" >/dev/null
  ok "$MCP_IMAGE"

  step "Loading images into kind cluster ${KIND_CLUSTER}"
  kind load docker-image --name "$KIND_CLUSTER" "$RUNNER_IMAGE" "$RUNNER_MCP_IMAGE" "$MCP_IMAGE" >/dev/null
  ok "images loaded"
fi

# --------------------------------------------------------------- manifests
step "Applying k8s/overlays/local"
if [[ ! -f "${K8S_DIR}/config.env" ]]; then
  sed "s/^GCP_PROJECT_ID=.*/GCP_PROJECT_ID=${PROJECT_ID:-}/" "${K8S_DIR}/config.env.example" > "${K8S_DIR}/config.env"
  ok "created k8s/overlays/local/config.env from config.env.example"
fi
"${KUBECTL[@]}" apply -k "$K8S_DIR" >/dev/null
ok "manifests applied"

# ----------------------------------------------------------------- secrets
step "Secrets"
if [[ -n "${GCP_SA_KEY_FILE:-}" ]]; then
  "${KUBECTL[@]}" -n "$NAMESPACE" create secret generic gcp-credentials \
    --from-file=key.json="$GCP_SA_KEY_FILE" --dry-run=client -o yaml | "${KUBECTL[@]}" apply -f - >/dev/null
  ok "gcp-credentials updated from ${GCP_SA_KEY_FILE}"
fi
if [[ -n "${GITHUB_TOKEN:-}" || -n "${CM_MCP_AUTH_TOKEN:-}" ]]; then
  secret_args=()
  [[ -z "${GITHUB_TOKEN:-}" ]] || secret_args+=(--from-literal=github-token="$GITHUB_TOKEN")
  [[ -z "${CM_MCP_AUTH_TOKEN:-}" ]] || secret_args+=(
    --from-literal=mcp-auth-token="$CM_MCP_AUTH_TOKEN"
    --from-literal=runner-mcp-auth-token="$CM_MCP_AUTH_TOKEN")
  "${KUBECTL[@]}" -n "$NAMESPACE" create secret generic codemender-secrets "${secret_args[@]}" \
    --dry-run=client -o yaml | "${KUBECTL[@]}" apply -f - >/dev/null
  ok "codemender-secrets updated"
fi
HAVE_GCP=false
"${KUBECTL[@]}" -n "$NAMESPACE" get secret gcp-credentials >/dev/null 2>&1 && HAVE_GCP=true
if $HAVE_GCP; then
  ok "GCP credentials present"
else
  warn "No Secret gcp-credentials: BigQuery/GCS/Logging/Vertex tools will fail, and"
  warn "codemender-runner-mcp stays at 0 replicas. Re-run with GCP_SA_KEY_FILE=... to add it."
fi
"${KUBECTL[@]}" -n "$NAMESPACE" get secret codemender-secrets >/dev/null 2>&1 \
  || warn "No GitHub token: public repos can be scanned; private repos and fix PRs need GITHUB_TOKEN."

# ---------------------------------------------------------------- rollout
step "Rolling out"
"${KUBECTL[@]}" -n "$NAMESPACE" scale deployment/codemender-runner-mcp --replicas="$($HAVE_GCP && echo 1 || echo 0)" >/dev/null
# Images keep the :local tag, so restart to pick up freshly loaded ones.
"${KUBECTL[@]}" -n "$NAMESPACE" rollout restart deployment/codemender-mcp deployment/codemender-runner-mcp >/dev/null
"${KUBECTL[@]}" -n "$NAMESPACE" rollout status deployment/codemender-mcp --timeout=180s
if $HAVE_GCP; then
  "${KUBECTL[@]}" -n "$NAMESPACE" rollout status deployment/codemender-runner-mcp --timeout=180s
fi

step "Done"
"${KUBECTL[@]}" -n "$NAMESPACE" get deploy,svc,cronjob
cat <<EOF

    Reach the servers from this machine with a port-forward:
      kubectl -n ${NAMESPACE} port-forward svc/codemender-mcp 8080:80
        -> http://localhost:8080/mcp  (streamable HTTP), /sse (SSE), /healthz
      kubectl -n ${NAMESPACE} port-forward svc/codemender-runner-mcp 8081:80
        -> http://localhost:8081/mcp
    Sandbox runs show up as Jobs:  kubectl -n ${NAMESPACE} get jobs -l codemender/job-template=codemender-runner
EOF
