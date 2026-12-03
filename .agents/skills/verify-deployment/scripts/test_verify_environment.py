#!/usr/bin/env python3
"""Unit tests for verify_environment.py Goal 2 BQ IAM and Goal 3 Wiz optionality."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path
from unittest import mock

_SCRIPTS_DIR = Path(__file__).resolve().parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

import verify_environment as ve  # noqa: E402


def _make_goal3_http_router(*, wiz_oauth_ok: bool = False):
    """Returns fake (_http_request, _http_json) handlers for Goal 3 checks."""
    oauth_calls = []

    def fake_http_json(url: str, method: str = "GET", headers=None, body=None, timeout: int = 20):
        if "/serviceAccounts" in url:
            return 200, {"accounts": []}, ""
        if "getEffectivePolicy" in url:
            return 404, {}, ""
        if "dataStores" in url:
            return 200, {"dataStores": []}, ""
        if "entries:list" in url:
            return 200, {
                "entries": [
                    {"jsonPayload": {"event_type": "CODEMENDER_SCAN_STARTED", "finding_id": "CM-0001"}},
                    {"jsonPayload": {"event_type": "CODEMENDER_FINDING", "finding_id": "CM-0001"}},
                    {"jsonPayload": {"event_type": "CODEMENDER_SANDBOX_ERROR", "finding_id": "CM-0001"}},
                ]
            }, ""
        return 404, {}, ""

    def fake_http_request(url: str, method: str = "GET", headers=None, body=None, raw_bytes=None, timeout: int = 20):
        if "auth.app.wiz.io/oauth/token" in url:
            oauth_calls.append(url)
            if wiz_oauth_ok:
                return 200, {}, {"access_token": "tok"}, '{"access_token":"tok"}'
            return 401, {}, {}, "unauthorized"
        if url == "https://logging.googleapis.com/mcp":
            m = (body or {}).get("method")
            if m == "initialize":
                return 200, {"mcp-session-id": "sess-1"}, {"result": {"protocolVersion": "2024-11-05"}}, "{}"
            if m == "tools/list":
                return 200, {}, {
                    "result": {
                        "tools": [
                            {"name": "list_log_entries", "inputSchema": {"properties": {"resourceNames": {}, "pageSize": {}, "filter": {}}}},
                            {"name": "list_log_names", "inputSchema": {}},
                        ]
                    }
                }, "{}"
            if m == "tools/call":
                return 200, {}, {"result": {"content": [{"type": "text", "text": '{"entries": []}'}]}}, "{}"
        return 404, {}, {}, ""

    return fake_http_json, fake_http_request, oauth_calls


class TestGoal2DatasetScopedBigQueryIAM(unittest.TestCase):
    """Covers Goal 2 Check 1.2 dataset-scoped access bindings + project jobUser."""

    def test_dataset_scoped_writer_plus_project_job_user_verifies_bq_roles(self):
        project_id = "demo-proj"
        sa_email = f"codemender-mcp-sa@{project_id}.iam.gserviceaccount.com"

        def fake_http_json(url: str, method: str = "GET", headers=None, body=None, timeout: int = 20):
            if url.endswith(f"/datasets/codemender"):
                return 200, {
                    "access": [
                        {"role": "WRITER", "userByEmail": sa_email},
                    ]
                }, ""
            if f"/serviceAccounts/{sa_email}" in url:
                return 200, {"email": sa_email, "disabled": False}, ""
            if "/storage/v1/b/" in url:
                return 200, {"name": f"codemender-reports-{project_id}", "iamConfiguration": {"uniformBucketLevelAccess": {"enabled": True}}}, ""
            if "/queries" in url:
                return 200, {"schema": {"fields": []}, "rows": []}, ""
            return 200, {}, ""

        with mock.patch.object(ve, "_http_json", side_effect=fake_http_json), \
             mock.patch.object(ve, "_list_cloud_run_services", return_value={}), \
             mock.patch.object(ve, "_get_project_iam_bindings", return_value=(
                 200,
                 [{"role": "roles/bigquery.jobUser", "members": [f"serviceAccount:{sa_email}"]}],
             )):
            checks = ve.run_goal_2_checks(project_id, "us-central1", {}, {})

        c12 = next(c for c in checks if c["check_id"] == "1.2")
        self.assertTrue(c12["passed"])
        self.assertEqual(c12["earned_points"], 3)
        self.assertEqual(c12["max_points"], 3)
        self.assertTrue(c12["evidence"]["bigquery_roles_verified"])
        self.assertEqual(c12["evidence"]["dataset_iam_roles"], ["WRITER"])
        self.assertEqual(c12["evidence"]["project_iam_roles"], ["roles/bigquery.jobUser"])

    def test_dataset_scoped_iam_member_role_also_verifies_bq_roles(self):
        project_id = "demo-proj"
        sa_email = f"codemender-mcp-sa@{project_id}.iam.gserviceaccount.com"

        def fake_http_json(url: str, method: str = "GET", headers=None, body=None, timeout: int = 20):
            if url.endswith("/datasets/codemender"):
                return 200, {
                    "access": [
                        {"role": "roles/bigquery.dataEditor", "iamMember": f"serviceAccount:{sa_email}"},
                    ]
                }, ""
            if f"/serviceAccounts/{sa_email}" in url:
                return 200, {"email": sa_email, "disabled": False}, ""
            if "/storage/v1/b/" in url:
                return 200, {"name": f"codemender-reports-{project_id}", "iamConfiguration": {}}, ""
            return 200, {}, ""

        with mock.patch.object(ve, "_http_json", side_effect=fake_http_json), \
             mock.patch.object(ve, "_list_cloud_run_services", return_value={}), \
             mock.patch.object(ve, "_get_project_iam_bindings", return_value=(
                 200,
                 [{"role": "roles/bigquery.jobUser", "members": [f"serviceAccount:{sa_email}"]}],
             )):
            checks = ve.run_goal_2_checks(project_id, "us-central1", {}, {})

        c12 = next(c for c in checks if c["check_id"] == "1.2")
        self.assertTrue(c12["evidence"]["bigquery_roles_verified"])
        self.assertEqual(c12["evidence"]["dataset_iam_roles"], ["roles/bigquery.dataEditor"])

    def test_missing_dataset_role_with_only_job_user_does_not_verify_bq_roles(self):
        project_id = "demo-proj"
        sa_email = f"codemender-mcp-sa@{project_id}.iam.gserviceaccount.com"

        def fake_http_json(url: str, method: str = "GET", headers=None, body=None, timeout: int = 20):
            if url.endswith("/datasets/codemender"):
                return 200, {"access": [{"role": "WRITER", "userByEmail": "other@proj.iam.gserviceaccount.com"}]}, ""
            if f"/serviceAccounts/{sa_email}" in url:
                return 200, {"email": sa_email, "disabled": False}, ""
            if "/storage/v1/b/" in url:
                return 200, {"name": f"codemender-reports-{project_id}", "iamConfiguration": {}}, ""
            return 200, {}, ""

        with mock.patch.object(ve, "_http_json", side_effect=fake_http_json), \
             mock.patch.object(ve, "_list_cloud_run_services", return_value={}), \
             mock.patch.object(ve, "_get_project_iam_bindings", return_value=(
                 200,
                 [{"role": "roles/bigquery.jobUser", "members": [f"serviceAccount:{sa_email}"]}],
             )):
            checks = ve.run_goal_2_checks(project_id, "us-central1", {}, {})

        c12 = next(c for c in checks if c["check_id"] == "1.2")
        self.assertFalse(c12["evidence"]["bigquery_roles_verified"])
        self.assertEqual(c12["evidence"]["dataset_iam_roles"], [])


class TestGoal3OptionalWizSkipAndReweight(unittest.TestCase):
    """Covers Goal 3 Wiz-absent skip-and-reweight (0+6+7+7=20) and Wiz-present (5*4=20)."""

    def test_lab_goal_registry_sums_to_100_with_90_passing(self):
        self.assertEqual(ve.LAB_METADATA["max_points"], 100)
        self.assertEqual(ve.LAB_METADATA["passing_score"], 90)
        self.assertEqual(ve.LAB_METADATA["passing_percentage"], 90)
        self.assertEqual(
            sum(g["max_points"] for g in ve.GOAL_REGISTRY.values()),
            100,
        )

    def test_wiz_absent_skips_pillar_1_and_reweights_to_20(self):
        fake_json, fake_req, oauth_calls = _make_goal3_http_router()

        def fake_secret_meta(project_id, secret_id, auth_headers):
            if secret_id == "github-mcp-pat":
                return {"secret_id": secret_id, "exists": True, "enabled": True}
            return {"secret_id": secret_id, "exists": False, "enabled": False}

        with mock.patch.object(ve, "_get_project_iam_bindings", return_value=(
                 200, [{"role": "roles/logging.viewer", "members": ["serviceAccount:sa@p.iam.gserviceaccount.com"]}]
             )), \
             mock.patch.object(ve, "_http_json", side_effect=fake_json), \
             mock.patch.object(ve, "_http_request", side_effect=fake_req), \
             mock.patch.object(ve, "_check_secret_metadata", side_effect=fake_secret_meta), \
             mock.patch.object(ve, "_list_enabled_apis", return_value=(200, {"logging.googleapis.com"})), \
             mock.patch.object(ve, "_list_cloud_run_services", return_value={"codemender-mcp": {"uri": "https://cm.run.app"}}), \
             mock.patch.object(ve, "_request_codemender_service", return_value=(
                 200, {}, {"result": {"content": [{"type": "text", "text": json.dumps({"count": 3})}]}}, "", "gcloud:identity-token"
             )):
            checks = ve.run_goal_3_checks("demo-proj", "us-central1", "tok", {})

        self.assertEqual(oauth_calls, [], "Wiz OAuth must not be called when Wiz is absent")
        by_id = {c["check_id"]: c for c in checks}
        self.assertEqual(by_id["1.1"]["status"], "SKIPPED")
        self.assertTrue(by_id["1.1"]["passed"])
        self.assertEqual((by_id["1.1"]["earned_points"], by_id["1.1"]["max_points"]), (0, 0))
        self.assertEqual(by_id["1.2"]["status"], "SKIPPED")
        self.assertTrue(by_id["1.2"]["passed"])
        self.assertEqual((by_id["1.2"]["earned_points"], by_id["1.2"]["max_points"]), (0, 0))

        self.assertEqual((by_id["2.1"]["earned_points"], by_id["2.1"]["max_points"]), (4, 4))
        self.assertEqual((by_id["2.2"]["earned_points"], by_id["2.2"]["max_points"]), (2, 2))
        self.assertEqual((by_id["3.1"]["earned_points"], by_id["3.1"]["max_points"]), (4, 4))
        self.assertEqual((by_id["3.2"]["earned_points"], by_id["3.2"]["max_points"]), (3, 3))
        self.assertEqual((by_id["4.1"]["earned_points"], by_id["4.1"]["max_points"]), (4, 4))
        self.assertEqual((by_id["4.2"]["earned_points"], by_id["4.2"]["max_points"]), (3, 3))

        self.assertEqual(sum(c["earned_points"] for c in checks), 20)
        self.assertEqual(sum(c["max_points"] for c in checks), 20)

    def test_wiz_absent_partial_scores_use_reweighted_partials(self):
        fake_json, fake_req, _ = _make_goal3_http_router()

        def partial_json(url: str, method: str = "GET", headers=None, body=None, timeout: int = 20):
            if "entries:list" in url:
                return 200, {"entries": [{"jsonPayload": {"event_type": "CODEMENDER_SCAN_STARTED"}}]}, ""
            return fake_json(url, method, headers, body, timeout)

        def failing_mcp_req(url: str, method: str = "GET", headers=None, body=None, raw_bytes=None, timeout: int = 20):
            if url == "https://logging.googleapis.com/mcp":
                return 403, {}, {}, "forbidden"
            return fake_req(url, method, headers, body, raw_bytes, timeout)

        with mock.patch.object(ve, "_get_project_iam_bindings", return_value=(200, [])), \
             mock.patch.object(ve, "_http_json", side_effect=partial_json), \
             mock.patch.object(ve, "_http_request", side_effect=failing_mcp_req), \
             mock.patch.object(ve, "_check_secret_metadata", return_value={"exists": False, "enabled": False}), \
             mock.patch.object(ve, "_list_enabled_apis", return_value=(200, {"logging.googleapis.com"})), \
             mock.patch.object(ve, "_list_cloud_run_services", return_value={}):
            checks = ve.run_goal_3_checks("demo-proj", "us-central1", "tok", {})

        by_id = {c["check_id"]: c for c in checks}
        self.assertEqual((by_id["3.1"]["earned_points"], by_id["3.1"]["max_points"]), (2, 4))
        self.assertEqual((by_id["4.1"]["earned_points"], by_id["4.1"]["max_points"]), (2, 4))

    def test_wiz_present_scores_all_4_pillars_at_5_each(self):
        fake_json, fake_req, oauth_calls = _make_goal3_http_router(wiz_oauth_ok=True)

        def fake_secret_meta(project_id, secret_id, auth_headers):
            if secret_id in ("wiz-mcp-client-id", "wiz-mcp-client-secret", "github-mcp-pat"):
                return {"secret_id": secret_id, "exists": True, "enabled": True}
            return {"secret_id": secret_id, "exists": False, "enabled": False}

        with mock.patch.object(ve, "_get_project_iam_bindings", return_value=(
                 200, [
                     {"role": "roles/viewer", "members": ["serviceAccount:wiz-connector@proj.iam.gserviceaccount.com"]},
                     {"role": "roles/logging.viewer", "members": ["serviceAccount:sa@proj.iam.gserviceaccount.com"]},
                 ]
             )), \
             mock.patch.object(ve, "_http_json", side_effect=fake_json), \
             mock.patch.object(ve, "_http_request", side_effect=fake_req), \
             mock.patch.object(ve, "_check_secret_metadata", side_effect=fake_secret_meta), \
             mock.patch.object(ve, "_access_secret_value_in_memory", return_value="sec-val"), \
             mock.patch.object(ve, "_list_enabled_apis", return_value=(200, {"logging.googleapis.com"})), \
             mock.patch.object(ve, "_list_cloud_run_services", return_value={"codemender-mcp": {"uri": "https://cm.run.app"}}), \
             mock.patch.object(ve, "_request_codemender_service", return_value=(
                 200, {}, {"result": {"content": [{"type": "text", "text": json.dumps({"count": 3})}]}}, "", "gcloud:identity-token"
             )):
            checks = ve.run_goal_3_checks("demo-proj", "us-central1", "tok", {})

        self.assertEqual(len(oauth_calls), 1)
        by_id = {c["check_id"]: c for c in checks}
        self.assertEqual(by_id["1.1"]["status"], "PASS")
        self.assertEqual((by_id["1.1"]["earned_points"], by_id["1.1"]["max_points"]), (2, 2))
        self.assertEqual((by_id["1.2"]["earned_points"], by_id["1.2"]["max_points"]), (3, 3))
        self.assertTrue(by_id["1.2"]["evidence"]["wiz_oauth_token_exchange_verified"])
        self.assertEqual((by_id["2.1"]["earned_points"], by_id["2.1"]["max_points"]), (3, 3))
        self.assertEqual((by_id["2.2"]["earned_points"], by_id["2.2"]["max_points"]), (2, 2))
        self.assertEqual((by_id["3.1"]["earned_points"], by_id["3.1"]["max_points"]), (3, 3))
        self.assertEqual((by_id["3.2"]["earned_points"], by_id["3.2"]["max_points"]), (2, 2))
        self.assertEqual((by_id["4.1"]["earned_points"], by_id["4.1"]["max_points"]), (3, 3))
        self.assertEqual((by_id["4.2"]["earned_points"], by_id["4.2"]["max_points"]), (2, 2))
        self.assertEqual(sum(c["earned_points"] for c in checks), 20)
        self.assertEqual(sum(c["max_points"] for c in checks), 20)

    def test_wiz_principal_without_secrets_does_not_skip_pillar_1(self):
        fake_json, fake_req, _ = _make_goal3_http_router()

        def fake_secret_meta(project_id, secret_id, auth_headers):
            if secret_id == "github-mcp-pat":
                return {"secret_id": secret_id, "exists": True, "enabled": True}
            return {"secret_id": secret_id, "exists": False, "enabled": False}

        with mock.patch.object(ve, "_get_project_iam_bindings", return_value=(
                 200, [
                     {"role": "roles/viewer", "members": ["serviceAccount:wiz-connector@proj.iam.gserviceaccount.com"]},
                     {"role": "roles/logging.viewer", "members": ["serviceAccount:sa@proj.iam.gserviceaccount.com"]},
                 ]
             )), \
             mock.patch.object(ve, "_http_json", side_effect=fake_json), \
             mock.patch.object(ve, "_http_request", side_effect=fake_req), \
             mock.patch.object(ve, "_check_secret_metadata", side_effect=fake_secret_meta), \
             mock.patch.object(ve, "_list_enabled_apis", return_value=(200, {"logging.googleapis.com"})), \
             mock.patch.object(ve, "_list_cloud_run_services", return_value={"codemender-mcp": {"uri": "https://cm.run.app"}}), \
             mock.patch.object(ve, "_request_codemender_service", return_value=(
                 200, {}, {"result": {"content": [{"type": "text", "text": json.dumps({"count": 3})}]}}, "", "gcloud:identity-token"
             )):
            checks = ve.run_goal_3_checks("demo-proj", "us-central1", "tok", {})

        by_id = {c["check_id"]: c for c in checks}
        self.assertEqual(by_id["1.1"]["status"], "PASS")
        self.assertEqual(by_id["1.2"]["status"], "FAIL")
        self.assertEqual((by_id["1.2"]["earned_points"], by_id["1.2"]["max_points"]), (0, 3))
        self.assertEqual(sum(c["earned_points"] for c in checks), 17)
        self.assertEqual(sum(c["max_points"] for c in checks), 20)

    def test_render_markdown_report_renders_skipped_badge(self):
        payload = {
            "metadata": {
                "lab_id": "lab_7",
                "lab_number": 7,
                "lab_title": "Lab 7",
                "goal_id": "goal-3-enterprise-mcp-connectors",
                "goal_number": 3,
                "goal_title": "Goal 3",
                "submission_id": "sub-1",
                "generated_at_utc": "2026-12-01T00:00:00Z",
            },
            "student_identity": {
                "student_id": "stu@example.com",
                "authenticated_principal_email": "stu@example.com",
                "authenticated_principal_sub": "123",
            },
            "project": {"project_id": "demo-proj", "project_number": "1"},
            "summary": {
                "earned_points": 20,
                "max_points": 20,
                "percentage": 100.0,
                "passed_checks": 8,
                "total_checks": 8,
                "overall_status": "PASS",
                "step_breakdown": [
                    {
                        "step_id": "step-1",
                        "step_title": "Step 1: Wiz",
                        "passed_checks": 2,
                        "total_checks": 2,
                        "earned_points": 0,
                        "max_points": 0,
                    },
                    {
                        "step_id": "step-2",
                        "step_title": "Step 2: GitHub",
                        "passed_checks": 2,
                        "total_checks": 2,
                        "earned_points": 6,
                        "max_points": 6,
                    },
                ],
            },
            "checks": [
                ve.make_check(
                    check_id="1.1",
                    pillar="Pillar 1: Wiz",
                    title="Wiz Optional",
                    passed=True,
                    max_points=0,
                    earned_points=0,
                    status_override="SKIPPED",
                    summary="Skipped",
                    evidence={"wiz_configured": False},
                )
            ],
        }
        md = ve.render_markdown_report(payload, "{}", "abc123", {"status": "OK"})
        self.assertIn("| `step-1` | **Step 1: Wiz** | 2/2 | **0 / 0** | `SKIPPED` |", md)
        self.assertIn("| `step-2` | **Step 2: GitHub** | 2/2 | **6 / 6** | `PASS` |", md)
        self.assertIn("**20 / 100 lab pts**", md)
        self.assertIn("**SKIPPED**", md)


if __name__ == "__main__":
    unittest.main()
