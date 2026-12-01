"""Persistence for jobs and findings: BigQuery in production, memory in tests.

BigQuery rows are written with DML `INSERT` / load jobs rather than the
streaming API, because rows in the streaming buffer cannot be `UPDATE`d for up
to ~90 minutes and validate/fix update findings soon after the scan.
"""

from __future__ import annotations

import copy
import datetime
import logging
import threading
from typing import Any, Iterable, Optional, Protocol

logger = logging.getLogger(__name__)

_FINDING_ID_ALIASES = ("finding_id", "issue_id", "wiz_issue_id", "id")

# Column name -> BigQuery type. Order defines the table schema.
JOB_SCHEMA: dict[str, str] = {
    "job_id": "STRING",
    "kind": "STRING",  # find | validate | fix
    "status": "STRING",  # RUNNING | INGESTING | SUCCEEDED | FAILED
    "repo": "STRING",
    "ref": "STRING",
    "commit_sha": "STRING",
    "finding_id": "STRING",
    "patch_mode": "STRING",
    "execution": "STRING",
    "gcs_prefix": "STRING",
    "payload_uri": "STRING",
    "finding_count": "INT64",
    "error": "STRING",
    "result": "STRING",  # JSON summary
    "created_at": "TIMESTAMP",
    "updated_at": "TIMESTAMP",
    "completed_at": "TIMESTAMP",
}

FINDING_SCHEMA: dict[str, str] = {
    "finding_id": "STRING",
    "issue_id": "STRING",
    "id": "STRING",
    "wiz_issue_id": "STRING",
    "event_type": "STRING",
    "session_id": "STRING",
    "scan_job_id": "STRING",
    "repo": "STRING",
    "repository": "STRING",
    "ref": "STRING",
    "commit_sha": "STRING",
    "payload_uri": "STRING",
    "fingerprint": "STRING",
    "rule_id": "STRING",
    "cwe_id": "STRING",
    "vulnerability_type": "STRING",
    "severity": "STRING",
    "title": "STRING",
    "description": "STRING",
    "message": "STRING",
    "file_path": "STRING",
    "line_number": "INT64",
    "start_line": "INT64",
    "end_line": "INT64",
    # OPEN | VERIFIED | FALSE_POSITIVE | INCONCLUSIVE | FIXED | PATCHED
    "status": "STRING",
    "verify_status": "STRING",  # VERIFIED | DISMISSED | OPEN | FAILED
    "dismiss_reason": "STRING",
    "fix_status": "STRING",  # FIXED | NO_PATCH | FAILED | PATCHED
    "sarif": "STRING",  # single-result SARIF document
    "verified_sarif": "STRING",
    "patch": "STRING",  # unified diff from cm fix
    "patch_ref": "STRING",
    "patch_branch": "STRING",
    "patch_commit": "STRING",
    "pr_url": "STRING",
    "last_job_id": "STRING",
    "created_at": "TIMESTAMP",
    "updated_at": "TIMESTAMP",
}

# Columns returned by list_findings (large blobs omitted).
FINDING_SUMMARY_COLUMNS = (
    "finding_id", "issue_id", "id", "wiz_issue_id", "scan_job_id", "repo", "ref",
    "commit_sha", "fingerprint", "rule_id", "severity", "message", "file_path",
    "start_line", "end_line", "status", "verify_status", "fix_status", "pr_url",
    "updated_at",
)


def utc_now() -> str:
  return datetime.datetime.now(datetime.timezone.utc).isoformat()


class Store(Protocol):
  def ensure_schema(self) -> None: ...
  def insert_job(self, row: dict[str, Any]) -> None: ...
  def update_job(self, job_id: str, fields: dict[str, Any]) -> None: ...
  def get_job(self, job_id: str) -> Optional[dict[str, Any]]: ...
  def list_jobs(self, status: str, limit: int = 100) -> list[dict[str, Any]]: ...
  def insert_findings(self, rows: list[dict[str, Any]]) -> None: ...
  def get_finding(self, finding_id: str) -> Optional[dict[str, Any]]: ...
  def list_findings(
      self,
      repo: str = "",
      status: str = "",
      scan_job_id: str = "",
      limit: int = 100,
  ) -> list[dict[str, Any]]: ...
  def update_finding(self, finding_id: str, fields: dict[str, Any]) -> None: ...


def _check_columns(fields: Iterable[str], schema: dict[str, str]) -> None:
  unknown = [f for f in fields if f not in schema]
  if unknown:
    raise ValueError(f"Unknown column(s): {unknown}")


def _normalize_finding_dict(row: dict[str, Any]) -> dict[str, Any]:
  """Backfills canonical finding fields from legacy or seeded aliases."""
  out = {
      k: (v.isoformat() if isinstance(v, datetime.datetime) else v)
      for k, v in row.items()
  }
  if not out.get("finding_id"):
    canon = out.get("issue_id") or out.get("id") or out.get("wiz_issue_id")
    if canon:
      out["finding_id"] = canon
  if not out.get("repo") and out.get("repository"):
    out["repo"] = out["repository"]
  if not out.get("rule_id") and (out.get("cwe_id") or out.get("vulnerability_type")):
    out["rule_id"] = out.get("cwe_id") or out.get("vulnerability_type")
  if out.get("start_line") is None and out.get("line_number") is not None:
    out["start_line"] = out["line_number"]
  return out


class InMemoryStore:
  """Thread-safe in-memory `Store` for tests and local development."""

  def __init__(self) -> None:
    self._lock = threading.Lock()
    self.jobs: dict[str, dict[str, Any]] = {}
    self.findings: dict[str, dict[str, Any]] = {}

  def ensure_schema(self) -> None:
    return None

  def insert_job(self, row: dict[str, Any]) -> None:
    _check_columns(row, JOB_SCHEMA)
    with self._lock:
      self.jobs[row["job_id"]] = copy.deepcopy(row)

  def update_job(self, job_id: str, fields: dict[str, Any]) -> None:
    _check_columns(fields, JOB_SCHEMA)
    with self._lock:
      self.jobs[job_id].update(copy.deepcopy(fields))

  def get_job(self, job_id: str) -> Optional[dict[str, Any]]:
    with self._lock:
      row = self.jobs.get(job_id)
      return copy.deepcopy(row) if row else None

  def list_jobs(self, status: str, limit: int = 100) -> list[dict[str, Any]]:
    with self._lock:
      return [copy.deepcopy(j) for j in self.jobs.values()
              if j.get("status") == status][:limit]

  def _find_key(self, finding_id: str) -> Optional[str]:
    if not finding_id:
      return None
    if finding_id in self.findings:
      return finding_id
    for key, candidate in self.findings.items():
      if any(candidate.get(col) == finding_id for col in _FINDING_ID_ALIASES):
        return key
    return None

  def insert_findings(self, rows: list[dict[str, Any]]) -> None:
    with self._lock:
      for row in rows:
        _check_columns(row, FINDING_SCHEMA)
        key = (
            row.get("finding_id")
            or row.get("issue_id")
            or row.get("id")
            or row.get("wiz_issue_id")
        )
        if not key:
          raise ValueError(
              "Finding row requires one of 'finding_id', 'issue_id', 'id', or 'wiz_issue_id'."
          )
        stored = copy.deepcopy(row)
        if not stored.get("finding_id"):
          stored["finding_id"] = str(key)
        self.findings[str(key)] = stored

  def get_finding(self, finding_id: str) -> Optional[dict[str, Any]]:
    with self._lock:
      key = self._find_key(finding_id)
      if key is None:
        return None
      return _normalize_finding_dict(copy.deepcopy(self.findings[key]))

  def list_findings(self, repo="", status="", scan_job_id="", limit=100):
    with self._lock:
      rows = []
      for f in self.findings.values():
        eff_repo = f.get("repo") or f.get("repository") or ""
        if repo and eff_repo != repo:
          continue
        if status and f.get("status") != status:
          continue
        if scan_job_id and f.get("scan_job_id") != scan_job_id:
          continue
        summary = {k: f.get(k) for k in FINDING_SUMMARY_COLUMNS}
        if not summary.get("finding_id"):
          summary["finding_id"] = (
              f.get("issue_id") or f.get("id") or f.get("wiz_issue_id")
          )
        if not summary.get("repo") and eff_repo:
          summary["repo"] = eff_repo
        if not summary.get("rule_id"):
          summary["rule_id"] = f.get("cwe_id") or f.get("vulnerability_type")
        if not summary.get("message"):
          summary["message"] = f.get("description") or f.get("title")
        if summary.get("start_line") is None and f.get("line_number") is not None:
          summary["start_line"] = f.get("line_number")
        rows.append(summary)
    return rows[:limit]

  def update_finding(self, finding_id: str, fields: dict[str, Any]) -> None:
    _check_columns(fields, FINDING_SCHEMA)
    with self._lock:
      key = self._find_key(finding_id)
      if key is None:
        raise KeyError(finding_id)
      self.findings[key].update(copy.deepcopy(fields))


class BigQueryStore:
  """`Store` backed by two BigQuery tables: `jobs` and the findings table."""

  def __init__(
      self,
      project: str,
      dataset: str,
      location: str = "US",
      findings_table: str = "findings",
  ) -> None:
    from google.cloud import bigquery  # pylint: disable=import-outside-toplevel

    self._bq = bigquery
    self._client = bigquery.Client(project=project)
    self._dataset = f"{project}.{dataset}"
    self._location = location
    self._jobs_table = f"{self._dataset}.jobs"
    self._findings_table = f"{self._dataset}.{findings_table}"

  # -- schema --------------------------------------------------------------
  def ensure_schema(self) -> None:
    try:
      from google.cloud.exceptions import Forbidden, NotFound  # pylint: disable=import-outside-toplevel
    except ImportError:
      Forbidden = NotFound = ()  # type: ignore[assignment,misc]
    if not (isinstance(NotFound, type) and issubclass(NotFound, BaseException)):
      NotFound = type("NotFound", (Exception,), {})  # type: ignore[assignment,misc]
    if not (isinstance(Forbidden, type) and issubclass(Forbidden, BaseException)):
      Forbidden = type("Forbidden", (Exception,), {})  # type: ignore[assignment,misc]

    try:
      self._client.get_dataset(self._dataset)
    except NotFound:
      ds = self._bq.Dataset(self._dataset)
      ds.location = self._location
      try:
        self._client.create_dataset(ds, exists_ok=True)
      except Forbidden as exc:
        raise PermissionError(
            f"BigQuery dataset {self._dataset!r} does not exist and caller lacks "
            f"bigquery.datasets.create permission to create it: {exc}"
        ) from exc
    except Forbidden as exc:
      logger.warning(
          "Cannot inspect BigQuery dataset %s (%s); proceeding to table checks.",
          self._dataset,
          exc,
      )

    for table_id, schema in (
        (self._jobs_table, JOB_SCHEMA),
        (self._findings_table, FINDING_SCHEMA),
    ):
      desired_fields = [
          self._bq.SchemaField(n, t, mode="NULLABLE") for n, t in schema.items()
      ]
      try:
        existing = self._client.get_table(table_id)
      except NotFound:
        table = self._bq.Table(table_id, schema=desired_fields)
        table.time_partitioning = self._bq.TimePartitioning(field="created_at")
        self._client.create_table(table, exists_ok=True)
        continue

      target_lower = {n.lower() for n in schema}
      reconciled = []
      changed = False
      for field in existing.schema:
        if (
            field.name.lower() in target_lower
            and str(getattr(field, "mode", "") or "").upper() == "REQUIRED"
        ):
          desc = getattr(field, "description", None)
          subfields = getattr(field, "fields", ())
          reconciled.append(
              self._bq.SchemaField(
                  field.name,
                  field.field_type,
                  mode="NULLABLE",
                  description=desc if isinstance(desc, str) else None,
                  fields=subfields if isinstance(subfields, (list, tuple)) else (),
              )
          )
          changed = True
        else:
          reconciled.append(field)

      existing_names = {f.name.lower() for f in existing.schema}
      missing = [f for f in desired_fields if f.name.lower() not in existing_names]
      if changed or missing:
        existing.schema = reconciled + missing
        self._client.update_table(existing, ["schema"])

  # -- helpers -------------------------------------------------------------
  def _param(self, name: str, bq_type: str, value: Any):
    return self._bq.ScalarQueryParameter(name, bq_type, value)

  def _query(self, sql: str, params: list) -> list[dict[str, Any]]:
    job = self._client.query(
        sql, job_config=self._bq.QueryJobConfig(query_parameters=params)
    )
    return [dict(row.items()) for row in job.result()]

  def _insert(self, table: str, schema: dict[str, str], row: dict[str, Any]) -> None:
    _check_columns(row, schema)
    cols = list(row)
    sql = (
        f"INSERT INTO `{table}` ({', '.join(cols)}) "
        f"VALUES ({', '.join('@' + c for c in cols)})"
    )
    self._query(sql, [self._param(c, schema[c], row[c]) for c in cols])

  def _update(
      self, table: str, schema: dict[str, str], key: str, key_value: str,
      fields: dict[str, Any],
  ) -> None:
    _check_columns(fields, schema)
    if not fields:
      return
    sets = ", ".join(f"{c} = @{c}" for c in fields)
    sql = f"UPDATE `{table}` SET {sets} WHERE {key} = @pk_value"
    params = [self._param(c, schema[c], v) for c, v in fields.items()]
    params.append(self._param("pk_value", "STRING", key_value))
    self._query(sql, params)

  @staticmethod
  def _normalize(row: dict[str, Any]) -> dict[str, Any]:
    return _normalize_finding_dict(row)

  # -- jobs ----------------------------------------------------------------
  def insert_job(self, row: dict[str, Any]) -> None:
    self._insert(self._jobs_table, JOB_SCHEMA, row)

  def update_job(self, job_id: str, fields: dict[str, Any]) -> None:
    self._update(self._jobs_table, JOB_SCHEMA, "job_id", job_id, fields)

  def get_job(self, job_id: str) -> Optional[dict[str, Any]]:
    rows = self._query(
        f"SELECT * FROM `{self._jobs_table}` WHERE job_id = @id LIMIT 1",
        [self._param("id", "STRING", job_id)],
    )
    return self._normalize(rows[0]) if rows else None

  def list_jobs(self, status: str, limit: int = 100) -> list[dict[str, Any]]:
    rows = self._query(
        f"SELECT * FROM `{self._jobs_table}` WHERE status = @status"
        " ORDER BY created_at DESC LIMIT @limit",
        [self._param("status", "STRING", status),
         self._param("limit", "INT64", limit)],
    )
    return [self._normalize(r) for r in rows]

  # -- findings ------------------------------------------------------------
  def insert_findings(self, rows: list[dict[str, Any]]) -> None:
    if not rows:
      return
    for row in rows:
      _check_columns(row, FINDING_SCHEMA)
    job_config = self._bq.LoadJobConfig(
        schema=[
            self._bq.SchemaField(n, t, mode="NULLABLE")
            for n, t in FINDING_SCHEMA.items()
        ],
        schema_update_options=[
            self._bq.SchemaUpdateOption.ALLOW_FIELD_ADDITION,
            self._bq.SchemaUpdateOption.ALLOW_FIELD_RELAXATION,
        ],
        write_disposition=self._bq.WriteDisposition.WRITE_APPEND,
    )
    self._client.load_table_from_json(
        rows, self._findings_table, job_config=job_config
    ).result()

  def get_finding(self, finding_id: str) -> Optional[dict[str, Any]]:
    rows = self._query(
        f"SELECT * FROM `{self._findings_table}`"
        " WHERE finding_id = @id OR issue_id = @id"
        " OR wiz_issue_id = @id OR id = @id LIMIT 1",
        [self._param("id", "STRING", finding_id)],
    )
    return self._normalize(rows[0]) if rows else None

  def list_findings(self, repo="", status="", scan_job_id="", limit=100):
    where, params = [], [self._param("limit", "INT64", limit)]
    if repo:
      where.append("COALESCE(NULLIF(repo, ''), repository) = @repo")
      params.append(self._param("repo", "STRING", repo))
    for col, val in (("status", status), ("scan_job_id", scan_job_id)):
      if val:
        where.append(f"{col} = @{col}")
        params.append(self._param(col, "STRING", val))
    clause = f"WHERE {' AND '.join(where)}" if where else ""
    select_cols = (
        "COALESCE(NULLIF(finding_id, ''), NULLIF(issue_id, ''), NULLIF(id, ''), wiz_issue_id) AS finding_id,"
        " issue_id, id, wiz_issue_id, scan_job_id,"
        " COALESCE(NULLIF(repo, ''), repository) AS repo, ref,"
        " commit_sha, fingerprint,"
        " COALESCE(NULLIF(rule_id, ''), NULLIF(cwe_id, ''), vulnerability_type) AS rule_id, severity,"
        " COALESCE(NULLIF(message, ''), NULLIF(description, ''), title) AS message, file_path,"
        " COALESCE(start_line, line_number) AS start_line, end_line, status,"
        " verify_status, fix_status, pr_url, updated_at"
    )
    rows = self._query(
        f"SELECT {select_cols} FROM `{self._findings_table}`"
        f" {clause} ORDER BY created_at DESC, finding_id LIMIT @limit",
        params,
    )
    return [self._normalize(r) for r in rows]

  def update_finding(self, finding_id: str, fields: dict[str, Any]) -> None:
    _check_columns(fields, FINDING_SCHEMA)
    if not fields:
      return
    sets = ", ".join(f"{c} = @{c}" for c in fields)
    sql = (
        f"UPDATE `{self._findings_table}` SET {sets}"
        " WHERE finding_id = @pk_value OR issue_id = @pk_value"
        " OR wiz_issue_id = @pk_value OR id = @pk_value"
    )
    params = [self._param(c, FINDING_SCHEMA[c], v) for c, v in fields.items()]
    params.append(self._param("pk_value", "STRING", finding_id))
    self._query(sql, params)
