import contextlib
import hmac
import json
import logging
import os
import threading
from typing import Any, Dict, List, Optional, Tuple

from starlette.requests import Request
from starlette.responses import JSONResponse, Response
import uvicorn
from mcp.server.fastmcp import FastMCP

from config import settings
from services.bigquery_service import BigQueryService
from services.logging_service import LoggingService
from services.runner.service import CodeMenderService, ServiceError
from services.runner_service import runner_manager

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("codemender-mcp-server")

# Initialize services
bq_service = BigQueryService()
logging_service = LoggingService()

# Initialize FastMCP Server (stateless_http=True for serverless Cloud Run & Gemini Enterprise)
mcp = FastMCP(
    name="Code Mender Security MCP Server",
    instructions=(
        "You have access to Code Mender execution tools (cm_find, cm_validate, cm_fix, "
        "cm_apply_patch, cm_job_status, cm_list_findings, cm_get_finding) to launch repository "
        "security scans via Cloud Run Jobs, verify finding exploitability, and generate/apply "
        "automated remediation patches into BigQuery. You also have Google Cloud BigQuery and "
        "Cloud Logging tools to search, inspect, and triage historical security findings and "
        "execution logs."
    ),
    stateless_http=True,
    json_response=True,
)


# ============================================================================
# MCP Tools: BigQuery (Issues & Findings)
# ============================================================================

@mcp.tool()
def list_codemender_issues(
    severity: Optional[str] = None,
    status: Optional[str] = None,
    repository: Optional[str] = None,
    vulnerability_type: Optional[str] = None,
    session_id: Optional[str] = None,
    search_query: Optional[str] = None,
    start_date: Optional[str] = None,
    end_date: Optional[str] = None,
    limit: int = 25,
    offset: int = 0,
    dataset: Optional[str] = None,
    table: Optional[str] = None,
) -> Dict[str, Any]:
    """List and filter security issues/findings published by Code Mender in BigQuery.

    Args:
        severity: Filter by severity ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW').
        status: Filter by status ('OPEN', 'VERIFIED', 'FALSE_POSITIVE', 'INCONCLUSIVE', 'FIXED', 'PATCHED').
            VERIFIED means the finding was confirmed exploitable, not that it was fixed.
        repository: Filter by code repository name or substring (column `repo`).
        vulnerability_type: Filter by rule ID, vulnerability name or CWE (column `rule_id`).
        session_id: Filter by the scan job ID that produced the findings (column `scan_job_id`).
        search_query: Text search across message, file path, or rule ID.
        start_date: Filter for findings created on or after this ISO date/timestamp (e.g. '2026-09-01').
        end_date: Filter for findings created on or before this ISO date/timestamp.
        limit: Max number of findings to return (default: 25, max: 200).
        offset: Offset for pagination.
        dataset: Optional BigQuery dataset override.
        table: Optional BigQuery table override.
    """
    return bq_service.list_issues(
        severity=severity,
        status=status,
        repository=repository,
        vulnerability_type=vulnerability_type,
        session_id=session_id,
        search_query=search_query,
        start_date=start_date,
        end_date=end_date,
        limit=limit,
        offset=offset,
        dataset=dataset,
        table=table,
    )


@mcp.tool()
def get_issue_details(
    issue_id: str,
    dataset: Optional[str] = None,
    table: Optional[str] = None,
) -> Dict[str, Any]:
    """Retrieve full details for a specific Code Mender issue or finding from BigQuery.

    Returns the complete record including file location, vulnerability description,
    suggested patch / diff, verification results, and remediation status.

    Args:
        issue_id: The unique finding ID or issue ID from Code Mender.
        dataset: Optional BigQuery dataset override.
        table: Optional BigQuery table override.
    """
    return bq_service.get_issue_details(issue_id=issue_id, dataset=dataset, table=table)


@mcp.tool()
def get_issues_summary(
    repository: Optional[str] = None,
    days: int = 30,
    dataset: Optional[str] = None,
    table: Optional[str] = None,
) -> Dict[str, Any]:
    """Get aggregated metrics and statistics on Code Mender findings.

    Returns total issues, open vs resolved counts (resolved = FIXED or PATCHED),
    a breakdown by severity (CRITICAL / HIGH / MEDIUM / LOW), and the top 5 most
    frequent rule IDs / vulnerability types within the specified period.

    Args:
        repository: Optional repository filter.
        days: Lookback window in days (default: 30).
        dataset: Optional BigQuery dataset override.
        table: Optional BigQuery table override.
    """
    return bq_service.get_issues_summary(
        repository=repository, days=days, dataset=dataset, table=table
    )


@mcp.tool()
def get_bigquery_schema(
    dataset: Optional[str] = None,
    table: Optional[str] = None,
) -> Dict[str, Any]:
    """Inspect the schema and metadata of the Code Mender BigQuery table.

    Useful for discovering available columns, data types, and row counts before
    constructing custom queries.

    Args:
        dataset: BigQuery dataset (defaults to configured dataset).
        table: BigQuery table (defaults to configured table).
    """
    return bq_service.get_table_schema(dataset=dataset, table=table)


@mcp.tool()
def query_codemender_bigquery(
    query: str,
    limit: int = 50,
) -> Dict[str, Any]:
    """Execute a safe, read-only SQL query against the Code Mender BigQuery dataset.

    Only SELECT and WITH statements are permitted. Mutations (INSERT, UPDATE, DELETE,
    DROP, ALTER, CREATE) will be rejected.

    Args:
        query: Standard SQL read-only query string.
        limit: Maximum rows to return (default: 50, capped at max_query_limit).
    """
    return bq_service.execute_read_query(query=query, limit=limit)


# ============================================================================
# MCP Tools: Cloud Logging (Traces & Diagnostics)
# ============================================================================

@mcp.tool()
def get_issue_logs(
    issue_id: Optional[str] = None,
    session_id: Optional[str] = None,
    min_severity: Optional[str] = None,
    start_time: Optional[str] = None,
    end_time: Optional[str] = None,
    limit: int = 50,
) -> Dict[str, Any]:
    """Fetch Cloud Logging entries correlated with a specific issue or session ID.

    Searches across jsonPayload, labels, and textPayload for matching identifiers.
    Useful for inspecting scanner decisions, patch generation traces, verification output,
    and runtime exceptions for a specific finding.

    Args:
        issue_id: Finding ID or issue ID to correlate.
        session_id: Code Mender session or run ID to correlate.
        min_severity: Minimum log level (e.g. 'INFO', 'WARNING', 'ERROR', 'CRITICAL').
        start_time: Earliest timestamp in ISO format (e.g. '2026-09-10T00:00:00Z').
        end_time: Latest timestamp in ISO format.
        limit: Maximum log entries to retrieve (default: 50, max: 200).
    """
    return logging_service.get_issue_logs(
        issue_id=issue_id,
        session_id=session_id,
        min_severity=min_severity,
        start_time=start_time,
        end_time=end_time,
        limit=limit,
    )


@mcp.tool()
def search_codemender_logs(
    query: Optional[str] = None,
    min_severity: Optional[str] = None,
    hours_ago: int = 24,
    resource_type: Optional[str] = None,
    log_name: Optional[str] = None,
    limit: int = 50,
) -> Dict[str, Any]:
    """Search Cloud Logging for Code Mender logs, errors, or sandbox events.

    Args:
        query: Free text or field search expression (e.g. 'sandbox denial' or 'failed to compile').
        min_severity: Minimum log level ('DEFAULT', 'INFO', 'WARNING', 'ERROR', 'CRITICAL').
        hours_ago: Number of hours in the past to search (default: 24).
        resource_type: Cloud resource type (e.g. 'cloud_run_job', 'cloud_run_revision').
        log_name: Specific log name or suffix filter.
        limit: Maximum log entries to return (default: 50, max: 200).
    """
    return logging_service.search_logs(
        query=query,
        min_severity=min_severity,
        hours_ago=hours_ago,
        resource_type=resource_type,
        log_name=log_name,
        limit=limit,
    )


# ============================================================================
# MCP Resources
# ============================================================================

@mcp.resource("codemender://schema")
def resource_schema() -> str:
    """BigQuery schema for the Code Mender findings table."""
    schema_info = bq_service.get_table_schema()
    return json.dumps(schema_info, indent=2)


@mcp.resource("codemender://critical-issues")
def resource_critical_issues() -> str:
    """Latest unresolved CRITICAL and HIGH severity issues from Code Mender."""
    issues = bq_service.list_issues(
        severity="CRITICAL",
        limit=10,
    )
    return json.dumps(issues, indent=2)


# ============================================================================
# MCP Prompts
# ============================================================================

@mcp.prompt()
def triage_issue(issue_id: str) -> str:
    """Prompt template for triaging a Code Mender security issue."""
    return (
        f"Please triage the Code Mender security issue '{issue_id}':\n"
        f"1. Call `get_issue_details(issue_id='{issue_id}')` to retrieve the vulnerability "
        f"information, file path, line number, and any generated patch.\n"
        f"2. Call `get_issue_logs(issue_id='{issue_id}')` to check for execution logs, "
        f"verification runs, or sandbox errors.\n"
        f"3. Analyze whether the patch resolves the vulnerability without introducing regressions.\n"
        f"4. Provide a concise summary with root cause, patch evaluation, and recommended next steps."
    )


@mcp.prompt()
def diagnose_remediation_failure(session_id: str) -> str:
    """Prompt template for diagnosing why Code Mender failed a patch or verification run."""
    return (
        f"Please diagnose the failed Code Mender run for session ID '{session_id}':\n"
        f"1. Call `get_issue_logs(session_id='{session_id}', min_severity='WARNING')` "
        f"to inspect errors, compiler messages, or sandbox denials.\n"
        f"2. Call `list_codemender_issues(session_id='{session_id}')` to see the status "
        f"of findings associated with this run.\n"
        f"3. Identify why the remediation could not be completed (e.g. syntax error, "
        f"failing test, timeout, or security sandbox constraint).\n"
        f"4. Recommend how to fix the issue or adjust the Code Mender configuration."
    )


# ============================================================================
# Helper Functions: Code Mender Runner Tools
# ============================================================================

def _wait_for_job(service: CodeMenderService, view: Dict[str, Any], wait_seconds: int) -> Dict[str, Any]:
    if wait_seconds and view.get("job_id"):
        return service.job_status(view["job_id"], wait_seconds)
    return view


def _guard_runner(fn, *args, **kwargs) -> Dict[str, Any]:
    try:
        return fn(*args, **kwargs)
    except ServiceError as exc:
        return {"error": str(exc)}
    except Exception as exc:
        logger.exception("CodeMender execution tool call failed: %s", exc)
        return {"error": f"{type(exc).__name__}: {exc}"}


# ============================================================================
# MCP Tools: Code Mender Execution (Find, Validate, Fix, Patch)
# ============================================================================

@mcp.tool()
def cm_find(repo: str, ref: str = "", wait_seconds: int = 0) -> Dict[str, Any]:
    """Scan an entire repository with CodeMender and store findings in BigQuery.

    Launches an isolated Cloud Run Job execution to clone the repository, run
    the CodeMender find engine, parse generated SARIF findings, and persist
    them to the configured BigQuery findings table.

    Args:
        repo: Repository identifier, e.g. "owner/repo" (GitHub) or an HTTPS git URL.
        ref: Branch, tag, or commit SHA to scan. Defaults to repository default branch.
        wait_seconds: Optionally wait up to this many seconds for completion before returning.
    """
    def _execute():
        service = runner_manager.get_service()
        job = service.start_find(repo, ref)
        return _wait_for_job(service, job, wait_seconds)

    return _guard_runner(_execute)


@mcp.tool()
def cm_validate(finding_id: str, wait_seconds: int = 0) -> Dict[str, Any]:
    """Validate (cm verify) a finding's exploitability and update BigQuery.

    Launches a targeted Cloud Run Job execution to test if the vulnerability is
    genuinely exploitable or a false positive. Updates the finding status in BigQuery
    to VERIFIED, FALSE_POSITIVE, or INCONCLUSIVE.

    Args:
        finding_id: Finding ID (e.g. from cm_list_findings or list_codemender_issues).
        wait_seconds: Optionally wait up to this many seconds for completion before returning.
    """
    def _execute():
        service = runner_manager.get_service()
        job = service.start_validate(finding_id)
        return _wait_for_job(service, job, wait_seconds)

    return _guard_runner(_execute)


@mcp.tool()
def cm_fix(finding_id: str, patch_mode: str = "", wait_seconds: int = 0) -> Dict[str, Any]:
    """Generate a fix (cm fix) for one finding, store it in BigQuery, and patch the repo.

    Launches a Cloud Run Job to synthesize a verified patch for the specified finding.
    The resulting unified diff patch is persisted into BigQuery, and optionally pushed
    directly to the git repository as a fix branch or Pull Request.

    Args:
        finding_id: Finding ID to remediate.
        patch_mode: "pr" (push branch codemender/fix-<id> and open a GitHub PR),
            "branch" (push branch only), or "none" (save patch in BigQuery only).
            Defaults to server configuration ("pr").
        wait_seconds: Optionally wait up to this many seconds for completion before returning.
    """
    def _execute():
        service = runner_manager.get_service()
        job = service.start_fix(finding_id, patch_mode)
        return _wait_for_job(service, job, wait_seconds)

    return _guard_runner(_execute)


@mcp.tool()
def cm_apply_patch(finding_id: str, patch_mode: str = "pr") -> Dict[str, Any]:
    """Push an already generated and stored patch to the repository.

    Args:
        finding_id: Finding ID whose stored patch should be applied.
        patch_mode: "pr" (push branch and open pull request) or "branch" (push branch only).
    """
    return _guard_runner(lambda: runner_manager.get_service().apply_patch(finding_id, patch_mode))


@mcp.tool()
def cm_job_status(job_id: str, wait_seconds: int = 0) -> Dict[str, Any]:
    """Check the status (STAGING, RUNNING, SUCCEEDED, FAILED) and outcome of an execution job.

    Args:
        job_id: Job ID returned by cm_find, cm_validate, or cm_fix.
        wait_seconds: Optionally block and poll up to this many seconds for job completion.
    """
    return _guard_runner(lambda: runner_manager.get_service().job_status(job_id, wait_seconds))


@mcp.tool()
def cm_list_findings(
    repo: str = "",
    status: str = "",
    scan_job_id: str = "",
    limit: int = 100,
) -> Dict[str, Any]:
    """List CodeMender findings stored in BigQuery, filtered by repo, status, or scan job.

    Args:
        repo: Filter by repository name (e.g. "owner/repo").
        status: Filter by status (e.g. "OPEN", "VERIFIED", "FALSE_POSITIVE", "FIXED", "PATCHED").
        scan_job_id: Filter by the find job ID that generated the findings.
        limit: Max number of findings to return (default: 100).
    """
    return _guard_runner(
        lambda: {
            "findings": runner_manager.get_service().list_findings(
                repo=repo, status=status, scan_job_id=scan_job_id, limit=limit
            )
        }
    )


@mcp.tool()
def cm_get_finding(finding_id: str, include_sarif: bool = False) -> Dict[str, Any]:
    """Get full details of a specific finding including generated patch, verdict, and PR link.

    Args:
        finding_id: Finding ID to retrieve.
        include_sarif: Whether to include the raw SARIF analysis object in the response.
    """
    return _guard_runner(lambda: runner_manager.get_service().get_finding(finding_id, include_sarif))


def _configure_transport_security(mcp_server: Any) -> None:
    """Disable DNS rebinding protection when transport_security settings exist."""
    ts = getattr(getattr(mcp_server, "settings", None), "transport_security", None)
    if ts is not None:
        ts.enable_dns_rebinding_protection = False


# Disable DNS rebinding protection so Cloud Run hostnames (*.run.app) and internal proxies are allowed
_configure_transport_security(mcp)


# ============================================================================
# Cloud Run HTTP Custom Endpoints (Health Check & Info)
# ============================================================================

async def health_check(request: Request) -> Response:
    """Health check endpoint for Cloud Run startup and liveness probes."""
    return JSONResponse(
        {
            "status": "healthy",
            "service": "codemender-mcp-server",
            "project": bq_service.project_id or "auto-detected",
            "dataset": bq_service.dataset,
            "table": bq_service.table,
            "runner_configured": bool(settings.gcp_project_id),
            # Boolean only; never exposes the token value.
            "github_token_configured": bool((settings.github_token or "").strip()),
        }
    )


async def root_info(request: Request) -> Response:
    """Root info endpoint."""
    return JSONResponse(
        {
            "service": "Code Mender MCP Server",
            "description": "Model Context Protocol server for Code Mender execution (find/fix), BigQuery findings, and Cloud Logging.",
            "mcp_streamable_endpoint": "/mcp",
            "mcp_sse_endpoint": "/sse",
            "mcp_messages_endpoint": "/messages",
            "healthz_endpoint": "/healthz",
            "tools": [
                "list_codemender_issues",
                "get_issue_details",
                "get_issues_summary",
                "get_bigquery_schema",
                "query_codemender_bigquery",
                "get_issue_logs",
                "search_codemender_logs",
                "cm_find",
                "cm_validate",
                "cm_fix",
                "cm_apply_patch",
                "cm_job_status",
                "cm_list_findings",
                "cm_get_finding",
            ],
        }
    )


# ============================================================================
# Multi-Transport ASGI Application Setup (Streamable HTTP + SSE)
# ============================================================================

from starlette.types import Scope, Receive, Send
from starlette.routing import Route
from starlette.applications import Starlette
from starlette.middleware.cors import CORSMiddleware


def _parse_cors_origins(raw: Optional[str]) -> Tuple[List[str], bool]:
    """Parses CORS_ALLOWED_ORIGINS; never pairs wildcard '*' with credentials."""
    origins = [item.strip() for item in (raw or "").split(",") if item.strip()]
    if not origins or "*" in origins:
        return ["*"], False
    return origins, True


class BearerAuthMiddleware:
    """Rejects HTTP requests without `Authorization: Bearer <token>`.

    `/healthz` and `OPTIONS` preflight requests are exempt.
    """

    def __init__(self, inner_app, token: str) -> None:
        self.inner_app = inner_app
        self._expected = f"Bearer {token}".encode()

    async def __call__(self, scope: Scope, receive: Receive, send: Send):
        if (
            scope["type"] == "http"
            and scope.get("path") != "/healthz"
            and scope.get("method") != "OPTIONS"
        ):
            headers = {k.lower(): v for k, v in (scope.get("headers") or [])}
            if not hmac.compare_digest(headers.get(b"authorization", b""), self._expected):
                resp = JSONResponse({"error": "unauthorized"}, status_code=401)
                await resp(scope, receive, send)
                return
        await self.inner_app(scope, receive, send)


class MCPCompatibilityMiddleware:
    """Ensures complete compatibility with Gemini Enterprise, browsers, and MCP clients:
    1. Responds to CORS preflight OPTIONS requests with 204 No Content.
    2. Handles DELETE requests (explicit session termination) with 200 OK.
    3. Handles HEAD requests with 200 OK.
    4. Normalizes Accept headers to satisfy FastMCP Streamable HTTP requirements
       ('application/json, text/event-stream').
    """
    def __init__(
        self,
        inner_app,
        allow_origins: Optional[List[str]] = None,
        allow_credentials: bool = False,
    ):
        self.inner_app = inner_app
        self.allow_origins = allow_origins if allow_origins is not None else ["*"]
        self.allow_credentials = bool(allow_credentials and "*" not in self.allow_origins)

    def _cors_headers(self, scope: Scope) -> Dict[str, str]:
        if "*" in self.allow_origins:
            return {"Access-Control-Allow-Origin": "*"}
        headers = {k.lower(): v for k, v in (scope.get("headers") or [])}
        origin = headers.get(b"origin", b"").decode("utf-8", "ignore").strip()
        if origin and origin in self.allow_origins:
            out = {"Access-Control-Allow-Origin": origin, "Vary": "Origin"}
            if self.allow_credentials:
                out["Access-Control-Allow-Credentials"] = "true"
            return out
        return {"Vary": "Origin"}

    async def __call__(self, scope: Scope, receive: Receive, send: Send):
        if scope["type"] == "http":
            method = scope.get("method", "")

            # Handle CORS preflight OPTIONS requests cleanly without hitting FastMCP 405
            if method == "OPTIONS":
                cors_headers = self._cors_headers(scope)
                if "*" in self.allow_origins:
                    allow_headers = "*"
                else:
                    req_headers = {k.lower(): v for k, v in (scope.get("headers") or [])}
                    allow_headers = (
                        req_headers.get(b"access-control-request-headers", b"")
                        .decode("utf-8", "ignore")
                        .strip()
                        or "Authorization, Content-Type, Accept, Mcp-Session-Id"
                    )
                response = Response(
                    status_code=204,
                    headers={
                        **cors_headers,
                        "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS, HEAD",
                        "Access-Control-Allow-Headers": allow_headers,
                    },
                )
                await response(scope, receive, send)
                return

            # Handle explicit session termination DELETE requests gracefully
            if method == "DELETE":
                response = JSONResponse(
                    {"status": "session terminated"},
                    status_code=200,
                    headers=self._cors_headers(scope),
                )
                await response(scope, receive, send)
                return

            # Handle HEAD probes gracefully
            if method == "HEAD":
                response = Response(status_code=200, headers=self._cors_headers(scope))
                await response(scope, receive, send)
                return

            # Normalize Accept header so clients sending */* or application/json do not receive 406
            headers = {k.lower(): v for k, v in scope.get("headers", [])}
            accept = headers.get(b"accept", b"").decode("utf-8", "ignore")
            if not ("application/json" in accept and "text/event-stream" in accept):
                new_headers = [(k, v) for k, v in scope.get("headers", []) if k.lower() != b"accept"]
                new_headers.append((b"accept", b"application/json, text/event-stream"))
                scope["headers"] = new_headers

        await self.inner_app(scope, receive, send)


def _on_managed_platform() -> bool:
    """True on Cloud Run (`K_SERVICE`) or in a Kubernetes pod."""
    return bool(os.environ.get("K_SERVICE") or os.environ.get("KUBERNETES_SERVICE_HOST"))


def _startup_resume_runner() -> None:
    """Best-effort startup initialization and watcher resumption (Cloud Run / Kubernetes)."""
    try:
        runner_manager.get_service()
    except Exception as exc:
        logger.warning("Startup CodeMenderService initialization/resume skipped: %s", exc)


def create_app(
    auth_token: Optional[str] = None,
    cors_allowed_origins: Optional[str] = None,
) -> Any:
    """Build a unified Starlette application supporting:
    1. /mcp: Streamable HTTP (POST, GET) - used by Gemini Enterprise & Agent Gateway.
    2. /: Root endpoint (GET for info, POST routed to MCP Streamable HTTP).
    3. /sse: SSE endpoint (GET for SSE stream, POST routed to MCP Streamable HTTP).
    4. /messages: SSE message transport (POST).
    5. /healthz: Cloud Run health checks (GET).
    """
    # Each Starlette app instance needs an unused StreamableHTTPSessionManager
    # because StreamableHTTPSessionManager.run() can only be entered once.
    if getattr(mcp, "_session_manager", None) is not None:
        mcp._session_manager = None
    http_app = mcp.streamable_http_app()
    session_manager = mcp.session_manager
    sse_app = mcp.sse_app()
    streamable_mcp_handler = http_app.routes[0].endpoint

    routes = [
        # Health check
        Route("/healthz", health_check, methods=["GET"]),
        # Streamable HTTP (/mcp) for Gemini Enterprise / Discovery Engine
        http_app.routes[0],
        # SSE endpoints (/sse GET and /messages POST) for Claude / Cursor
        sse_app.routes[0],
        sse_app.routes[1],
        # Root endpoint (GET for service info, POST routed to MCP handler)
        Route("/", root_info, methods=["GET"]),
        Route("/", endpoint=streamable_mcp_handler, methods=["POST"]),
        # Fallback: if a client POSTs to /sse, handle it with Streamable HTTP instead of 405
        Route("/sse", endpoint=streamable_mcp_handler, methods=["POST"]),
    ]

    @contextlib.asynccontextmanager
    async def _lifespan(_app: Starlette):
        if _on_managed_platform() and settings.gcp_project_id:
            threading.Thread(
                target=_startup_resume_runner,
                name="cm-runner-startup",
                daemon=True,
            ).start()
        async with session_manager.run():
            yield

    base_app = Starlette(
        routes=routes,
        lifespan=_lifespan,
    )
    raw_origins = (
        settings.cors_allowed_origins
        if cors_allowed_origins is None
        else cors_allowed_origins
    )
    allow_origins, allow_credentials = _parse_cors_origins(raw_origins)
    cors_app = CORSMiddleware(
        base_app,
        allow_origins=allow_origins,
        allow_credentials=allow_credentials,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    app_stack: Any = MCPCompatibilityMiddleware(
        cors_app,
        allow_origins=allow_origins,
        allow_credentials=allow_credentials,
    )
    effective_token = (
        settings.cm_mcp_auth_token if auth_token is None else auth_token
    ) or ""
    effective_token = effective_token.strip()
    if _on_managed_platform() and not effective_token:
        logger.warning(
            "Running on Cloud Run or Kubernetes without CM_MCP_AUTH_TOKEN configured."
        )
    if effective_token:
        app_stack = BearerAuthMiddleware(app_stack, effective_token)
    return app_stack


# Export ASGI application for Uvicorn
app = create_app()

if __name__ == "__main__":
    logger.info("Starting Code Mender MCP Server on %s:%d", settings.host, settings.port)
    uvicorn.run(
        "server:app",
        host=settings.host,
        port=settings.port,
        proxy_headers=True,
        forwarded_allow_ips="*",
    )
