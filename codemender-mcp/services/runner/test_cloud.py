"""Tests for the job dispatcher backends in cloud.py."""

from __future__ import annotations

import copy
import types

import pytest

kubernetes = pytest.importorskip("kubernetes")
from kubernetes import client  # noqa: E402  pylint: disable=wrong-import-position

from services.runner import cloud  # noqa: E402  pylint: disable=wrong-import-position


def _cron(name: str = "codemender-runner") -> client.V1CronJob:
  container = client.V1Container(name="runner", image="codemender-runner:local", args=["version"])
  return client.V1CronJob(
      metadata=client.V1ObjectMeta(name=name),
      spec=client.V1CronJobSpec(
          schedule="0 0 1 1 *",
          suspend=True,
          job_template=client.V1JobTemplateSpec(
              metadata=client.V1ObjectMeta(labels={"app": "codemender-runner"}),
              spec=client.V1JobSpec(
                  backoff_limit=0,
                  template=client.V1PodTemplateSpec(
                      spec=client.V1PodSpec(restart_policy="Never", containers=[container])
                  ),
              ),
          ),
      ),
  )


class FakeBatch:
  def __init__(self) -> None:
    self.cron = _cron()
    self.created: list[client.V1Job] = []
    self.statuses: dict[tuple[str, str], client.V1JobStatus] = {}

  def read_namespaced_cron_job(self, name, namespace):
    assert (name, namespace) == ("codemender-runner", "codemender")
    return copy.deepcopy(self.cron)

  def create_namespaced_job(self, namespace, body):
    self.created.append(body)
    out = copy.deepcopy(body)
    out.metadata.name = body.metadata.generate_name + "abc12"
    return out

  def read_namespaced_job_status(self, name, namespace):
    if (namespace, name) not in self.statuses:
      raise RuntimeError("not found")
    return client.V1Job(status=self.statuses[(namespace, name)])


def _dispatcher(batch: FakeBatch) -> cloud.KubernetesJobDispatcher:
  return cloud.KubernetesJobDispatcher("codemender", "codemender-runner", batch_api=batch)


def test_start_creates_job_from_cronjob_template_with_args() -> None:
  batch = FakeBatch()
  name = _dispatcher(batch).start(["find", "--manifest=gs://b/m.json"])
  assert name == "codemender/codemender-runner-abc12"
  job = batch.created[0]
  assert job.metadata.generate_name == "codemender-runner-"
  assert job.metadata.labels["app"] == "codemender-runner"
  assert job.metadata.labels["codemender/job-template"] == "codemender-runner"
  assert job.spec.template.spec.containers[0].args == ["find", "--manifest=gs://b/m.json"]
  # The template itself is not mutated between calls.
  assert batch.cron.spec.job_template.spec.template.spec.containers[0].args == ["version"]


@pytest.mark.parametrize(
    "conditions, expected",
    [
        (None, "RUNNING"),
        ([client.V1JobCondition(type="Complete", status="True")], "SUCCEEDED"),
        ([client.V1JobCondition(type="Failed", status="True")], "FAILED"),
        ([client.V1JobCondition(type="Failed", status="False")], "RUNNING"),
    ],
)
def test_state_maps_job_conditions(conditions, expected) -> None:
  batch = FakeBatch()
  batch.statuses[("codemender", "j1")] = client.V1JobStatus(conditions=conditions)
  assert _dispatcher(batch).state("codemender/j1") == expected


def test_state_unknown_for_empty_or_missing() -> None:
  d = _dispatcher(FakeBatch())
  assert d.state("") == "UNKNOWN"
  assert d.state("codemender/missing") == "UNKNOWN"


def test_make_job_dispatcher_selects_backend(monkeypatch) -> None:
  seen = {}

  class FakeK8s:
    def __init__(self, namespace, template_name):
      seen["k8s"] = (namespace, template_name)

  class FakeCloudRun:
    def __init__(self, project, region, job_name):
      seen["cloudrun"] = (project, region, job_name)

  monkeypatch.setattr(cloud, "KubernetesJobDispatcher", FakeK8s)
  monkeypatch.setattr(cloud, "CloudRunJobDispatcher", FakeCloudRun)

  monkeypatch.delenv("CM_JOB_BACKEND", raising=False)
  cloud.make_job_dispatcher("p", "r", "job")
  assert seen["cloudrun"] == ("p", "r", "job")

  monkeypatch.setenv("CM_JOB_BACKEND", "kubernetes")
  monkeypatch.setenv("CM_K8S_NAMESPACE", "codemender")
  cloud.make_job_dispatcher("p", "r", "job")
  assert seen["k8s"] == ("codemender", "job")

  monkeypatch.setenv("CM_JOB_BACKEND", "nomad")
  with pytest.raises(ValueError):
    cloud.make_job_dispatcher("p", "r", "job")
