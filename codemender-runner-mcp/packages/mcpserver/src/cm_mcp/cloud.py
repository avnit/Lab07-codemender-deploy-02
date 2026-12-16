"""Cloud adapters: GCS transit storage and sandbox job dispatch.

The sandbox job runs either as a Cloud Run Job or as Kubernetes Jobs, chosen
by `CM_JOB_BACKEND` (see `make_job_dispatcher`). All are small interfaces so
the service can be unit tested with fakes.
"""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Optional, Protocol, Sequence

logger = logging.getLogger(__name__)


class Transit(Protocol):
  """Object storage shared between the MCP server and the sandbox job."""

  def upload_file(self, src: Path, uri: str) -> None: ...

  def upload_bytes(self, data: bytes, uri: str, content_type: str = ...) -> None: ...

  def download_bytes(self, uri: str) -> Optional[bytes]:
    """Returns the object's bytes, or None if it does not exist."""

  def exists(self, uri: str) -> bool: ...


class JobDispatcher(Protocol):
  """Starts and inspects Cloud Run Job executions."""

  def start(self, args: Sequence[str]) -> str:
    """Starts an execution with container `args`; returns its resource name."""

  def state(self, execution_name: str) -> str:
    """Returns `RUNNING`, `SUCCEEDED`, `FAILED` or `UNKNOWN`."""


def _split_gs(uri: str) -> tuple[str, str]:
  if not uri.startswith("gs://"):
    raise ValueError(f"Expected a gs:// URI, got {uri!r}.")
  bucket, _, blob = uri[len("gs://"):].partition("/")
  return bucket, blob


class GcsTransit:
  """`Transit` backed by google-cloud-storage."""

  def __init__(self, project: str) -> None:
    from google.cloud import storage  # pylint: disable=import-outside-toplevel

    self._client = storage.Client(project=project)

  def _blob(self, uri: str):
    bucket, blob = _split_gs(uri)
    return self._client.bucket(bucket).blob(blob)

  def upload_file(self, src: Path, uri: str) -> None:
    self._blob(uri).upload_from_filename(str(src))

  def upload_bytes(
      self, data: bytes, uri: str, content_type: str = "application/octet-stream"
  ) -> None:
    self._blob(uri).upload_from_string(data, content_type=content_type)

  def exists(self, uri: str) -> bool:
    return bool(self._blob(uri).exists())

  def download_bytes(self, uri: str) -> Optional[bytes]:
    from google.api_core import exceptions  # pylint: disable=import-outside-toplevel

    try:
      return self._blob(uri).download_as_bytes()
    except exceptions.NotFound:
      return None


class CloudRunJobDispatcher:
  """`JobDispatcher` that runs the sandbox Cloud Run Job with arg overrides.

  Each call creates a brand-new execution of the same job definition, so
  find/validate/fix calls run in isolated, ephemeral containers and can run in
  parallel.
  """

  def __init__(self, project: str, region: str, job_name: str) -> None:
    from google.cloud import run_v2  # pylint: disable=import-outside-toplevel

    self._run_v2 = run_v2
    self._jobs = run_v2.JobsClient()
    self._executions = run_v2.ExecutionsClient()
    self._job_path = self._jobs.job_path(project, region, job_name)

  def start(self, args: Sequence[str]) -> str:
    overrides = self._run_v2.RunJobRequest.Overrides(
        container_overrides=[
            self._run_v2.RunJobRequest.Overrides.ContainerOverride(args=list(args))
        ]
    )
    operation = self._jobs.run_job(
        request=self._run_v2.RunJobRequest(name=self._job_path, overrides=overrides)
    )
    name = ""
    try:
      name = operation.metadata.name if operation.metadata else ""
    except Exception:  # pylint: disable=broad-exception-caught
      name = ""
    logger.info("Started Cloud Run execution %s (args=%s)", name or "<pending>", args)
    return name

  def state(self, execution_name: str) -> str:
    if not execution_name:
      return "UNKNOWN"
    try:
      execution = self._executions.get_execution(name=execution_name)
    except Exception as exc:  # pylint: disable=broad-exception-caught
      logger.warning("get_execution(%s) failed: %s", execution_name, exc)
      return "UNKNOWN"
    if not execution.completion_time:
      return "RUNNING"
    if execution.failed_count or execution.cancelled_count:
      return "FAILED"
    return "SUCCEEDED"


_K8S_NAMESPACE_FILE = "/var/run/secrets/kubernetes.io/serviceaccount/namespace"


class KubernetesJobDispatcher:
  """`JobDispatcher` that runs the sandbox as Kubernetes Jobs.

  The job definition lives in a suspended CronJob named `template_name` (the
  Kubernetes counterpart of the Cloud Run Job definition). Each call creates a
  new Job from its `jobTemplate` with the first container's args overridden,
  like `kubectl create job --from=cronjob/<template_name>`, so every
  find/validate/fix call runs in its own ephemeral pod.

  Execution names are `<namespace>/<job name>`.
  """

  def __init__(self, namespace: str, template_name: str, batch_api=None) -> None:
    # pylint: disable=import-outside-toplevel
    from kubernetes import client, config

    if batch_api is None:
      try:
        config.load_incluster_config()
      except config.ConfigException:
        config.load_kube_config()
      batch_api = client.BatchV1Api()
    self._client = client
    self._batch = batch_api
    self._namespace = namespace
    self._template_name = template_name

  def start(self, args: Sequence[str]) -> str:
    client = self._client
    cron = self._batch.read_namespaced_cron_job(self._template_name, self._namespace)
    template = cron.spec.job_template
    spec = template.spec
    containers = spec.template.spec.containers
    if not containers:
      raise ValueError(f"CronJob {self._template_name!r} has no containers.")
    containers[0].args = list(args)
    labels = dict((template.metadata.labels if template.metadata else None) or {})
    labels["app.kubernetes.io/managed-by"] = "codemender"
    labels["codemender/job-template"] = self._template_name
    job = client.V1Job(
        api_version="batch/v1",
        kind="Job",
        metadata=client.V1ObjectMeta(
            generate_name=f"{self._template_name}-",
            namespace=self._namespace,
            labels=labels,
            annotations={"cronjob.kubernetes.io/instantiate": "manual"},
        ),
        spec=spec,
    )
    created = self._batch.create_namespaced_job(self._namespace, job)
    name = f"{self._namespace}/{created.metadata.name}"
    logger.info("Started Kubernetes Job %s (args=%s)", name, args)
    return name

  def state(self, execution_name: str) -> str:
    if not execution_name:
      return "UNKNOWN"
    namespace, _, name = execution_name.rpartition("/")
    try:
      job = self._batch.read_namespaced_job_status(name, namespace or self._namespace)
    except Exception as exc:  # pylint: disable=broad-exception-caught
      logger.warning("read_namespaced_job_status(%s) failed: %s", execution_name, exc)
      return "UNKNOWN"
    status = job.status
    for cond in (status.conditions if status else None) or []:
      if cond.status != "True":
        continue
      if cond.type == "Complete":
        return "SUCCEEDED"
      if cond.type == "Failed":
        return "FAILED"
    return "RUNNING"


def _current_k8s_namespace() -> str:
  try:
    return Path(_K8S_NAMESPACE_FILE).read_text().strip()
  except OSError:
    return ""


def make_job_dispatcher(project: str, region: str, job_name: str) -> JobDispatcher:
  """Returns the dispatcher selected by `CM_JOB_BACKEND`.

  `cloudrun` (default): executions of the Cloud Run Job `job_name`.
  `kubernetes`: Jobs created from the suspended CronJob `job_name` in
  `CM_K8S_NAMESPACE` (default: the pod's own namespace).
  """
  backend = os.environ.get("CM_JOB_BACKEND", "").strip().lower() or "cloudrun"
  if backend in ("kubernetes", "k8s"):
    namespace = (
        os.environ.get("CM_K8S_NAMESPACE", "").strip()
        or _current_k8s_namespace()
        or "default"
    )
    return KubernetesJobDispatcher(namespace, job_name)
  if backend in ("cloudrun", "cloud-run"):
    return CloudRunJobDispatcher(project, region, job_name)
  raise ValueError(
      f"CM_JOB_BACKEND must be 'cloudrun' or 'kubernetes', got {backend!r}."
  )
