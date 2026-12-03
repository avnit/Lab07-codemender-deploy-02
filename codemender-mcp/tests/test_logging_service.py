"""Regression tests for Cloud Logging filter escaping and validation."""

import unittest
from unittest.mock import MagicMock, patch

from services.logging_service import (
    LoggingService,
    _escape_filter_value,
    _validate_rfc3339,
    _validate_severity,
)


class TestLoggingServiceSecurity(unittest.TestCase):
    def test_escape_filter_value_escapes_backslashes_and_quotes(self):
        self.assertEqual(_escape_filter_value(r'a\b"c'), r'a\\b\"c')

    def test_escape_filter_value_rejects_control_characters(self):
        for bad in ("foo\nOR 1=1", "foo\rbar", "foo\x00bar"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    _escape_filter_value(bad)

    def test_validate_severity_enum(self):
        self.assertEqual(_validate_severity(" warning "), "WARNING")
        for bad in ("INFO OR 1=1", "BOGUS", "   "):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    _validate_severity(bad)

    def test_validate_rfc3339(self):
        self.assertEqual(
            _validate_rfc3339("2026-09-10T00:00:00Z", "start_time"),
            "2026-09-10T00:00:00Z",
        )
        self.assertEqual(
            _validate_rfc3339("2026-09-10T12:34:56.789+02:00", "end_time"),
            "2026-09-10T12:34:56.789+02:00",
        )
        for bad in (
            '2026-09-10" OR severity>=DEFAULT',
            "2026-13-45T00:00:00Z",
            "2026-09-10",
            "not-a-timestamp",
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    _validate_rfc3339(bad, "start_time")

    @patch("services.logging_service.logging_v2.Client")
    def test_get_issue_logs_escapes_quotes_and_rejects_injection(self, mock_client_cls):
        mock_instance = MagicMock()
        mock_client_cls.return_value = mock_instance
        mock_instance.list_entries.return_value = []

        service = LoggingService(project_id="test-project")
        res = service.get_issue_logs(
            issue_id='ID-1" OR severity>=DEFAULT --',
            session_id=r'sess\1"2',
            min_severity="ERROR",
            start_time="2026-09-10T00:00:00Z",
        )
        self.assertNotIn("error", res)
        self.assertIn(r'jsonPayload.issue_id="ID-1\" OR severity>=DEFAULT --"', res["filter_used"])
        self.assertIn(r'jsonPayload.session_id="sess\\1\"2"', res["filter_used"])

        bad_sev = service.get_issue_logs(issue_id="ID-1", min_severity="ERROR OR 1=1")
        self.assertIn("error", bad_sev)

        bad_ts = service.get_issue_logs(issue_id="ID-1", start_time='2026-01-01" OR "1"="1')
        self.assertIn("error", bad_ts)

        bad_ctrl = service.get_issue_logs(issue_id="ID-1\nseverity>=DEFAULT")
        self.assertIn("error", bad_ctrl)

    @patch("services.logging_service.logging_v2.Client")
    def test_search_logs_escapes_query_resource_and_log_name(self, mock_client_cls):
        mock_instance = MagicMock()
        mock_client_cls.return_value = mock_instance
        mock_instance.list_entries.return_value = []

        service = LoggingService(project_id="test-project")
        res = service.search_logs(
            query='bad "quote"',
            resource_type='cloud_run_job" OR "x',
            log_name=r'logs\app"1',
        )
        self.assertNotIn("error", res)
        self.assertIn(r'"bad \"quote\""', res["filter_used"])
        self.assertIn(r'resource.type="cloud_run_job\" OR \"x"', res["filter_used"])
        self.assertIn(r'logName=~"logs\\app\"1"', res["filter_used"])

        bad_ctrl = service.search_logs(query="oops\x00evil")
        self.assertIn("error", bad_ctrl)


if __name__ == "__main__":
    unittest.main()
