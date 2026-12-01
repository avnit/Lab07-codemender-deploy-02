"""Regression tests for BigQuery SQL scanner, repo normalization, and schema cache TTL."""

import time
import unittest
from unittest.mock import MagicMock

from google.cloud.exceptions import NotFound

from services.bigquery_service import BigQueryService, _normalize_repo_filter, _scan_read_only_sql
from services.runner.store import FINDING_SCHEMA


class TestBigQuerySqlScanner(unittest.TestCase):
    def setUp(self):
        self.service = BigQueryService(project_id="test-project")
        self.mock_client = MagicMock()
        self.mock_client.project = "test-project"
        mock_job = MagicMock()
        mock_job.result.return_value = []
        mock_job.total_bytes_processed = 0
        self.mock_client.query.return_value = mock_job
        self.service._client = self.mock_client

    def test_blocks_all_17_disallowed_keywords_and_stacked_statements(self):
        keywords = (
            "DELETE", "UPDATE", "INSERT", "DROP", "ALTER", "CREATE",
            "TRUNCATE", "MERGE", "GRANT", "CALL", "EXECUTE", "EXPORT",
            "LOAD", "DECLARE", "SET", "REVOKE", "BEGIN",
        )
        for kw in keywords:
            with self.subTest(keyword=kw):
                res = self.service.execute_read_query(f"SELECT 1; {kw} something")
                self.assertIn("error", res)

        for stacked in (
            "SELECT 1; SELECT 2",
            "SELECT 1;;",
            "SELECT 1; CALL evil_proc()",
            "SELECT 1; EXPORT DATA OPTIONS(uri='gs://x/*') AS SELECT 1",
        ):
            with self.subTest(query=stacked):
                res = self.service.execute_read_query(stacked)
                self.assertIn("error", res)

    def test_triple_quoted_strings_raw_strings_and_comments(self):
        # Triple-quoted payload cannot smuggle a keyword past string stripping
        smuggled = "SELECT '''abc'def''' ; CALL evil()"
        self.assertIn("error", self.service.execute_read_query(smuggled))

        smuggled_dq = 'SELECT """abc"def""" ; DECLARE x INT64'
        self.assertIn("error", self.service.execute_read_query(smuggled_dq))

        smuggled_raw_sq = "SELECT r'\\''; DELETE FROM `p.d.t` WHERE TRUE -- '\nSELECT 1 LIMIT 1"
        self.assertIn("error", self.service.execute_read_query(smuggled_raw_sq))

        smuggled_raw_tq = "SELECT r'''a\\''''; DELETE FROM `p.d.t` WHERE TRUE -- '''\nSELECT 1 LIMIT 1"
        self.assertIn("error", self.service.execute_read_query(smuggled_raw_tq))

        smuggled_rb = "SELECT rb'\\''; CALL evil() -- '\nSELECT 1 LIMIT 1"
        self.assertIn("error", self.service.execute_read_query(smuggled_rb))

        smuggled_cr_dash = "SELECT 1 LIMIT 1 -- comment\r; DELETE FROM `p.d.t` WHERE TRUE"
        self.assertIn("error", self.service.execute_read_query(smuggled_cr_dash))

        smuggled_cr_hash = "SELECT 1 LIMIT 1 # comment\r; CALL evil()"
        self.assertIn("error", self.service.execute_read_query(smuggled_cr_hash))

        smuggled_crlf = "SELECT 1 LIMIT 1 -- comment\r\n; DELETE FROM `p.d.t` WHERE TRUE"
        self.assertIn("error", self.service.execute_read_query(smuggled_crlf))

        # Safe triple-quoted, raw, byte, hash-comment, and backticked keyword identifiers
        safe_queries = [
            "SELECT '''DROP TABLE''' AS txt FROM `p.d.t` # trailing hash comment",
            'SELECT """CALL EXECUTE""" AS txt FROM `p.d.t`',
            r"SELECT r'C:\temp\\' AS p, b'DELETE' AS b FROM `p.d.t`",
            "SELECT `delete`, `set` FROM `p.d.t`",
            "SELECT * FROM `p.d.t`; -- trailing comment after single semicolon",
            "SELECT 1 -- cr comment\rFROM `p.d.t`",
            "SELECT 1 # crlf comment\r\nFROM `p.d.t`",
        ]
        for q in safe_queries:
            with self.subTest(query=q):
                self.mock_client.query.reset_mock()
                res = self.service.execute_read_query(q, limit=25)
                self.assertNotIn("error", res, f"Query failed unexpectedly: {res}")

    def test_rejects_unterminated_literals_comments_backticks_and_parens(self):
        bad_queries = [
            "SELECT 'unterminated",
            "SELECT '''unterminated",
            'SELECT """unterminated',
            r"SELECT r'C:\temp\'",
            r"SELECT r'''a\'''",
            "SELECT * FROM `unterminated",
            "SELECT /* unterminated FROM t",
            "SELECT (1",
            "SELECT 1)",
        ]
        for q in bad_queries:
            with self.subTest(query=q):
                res = self.service.execute_read_query(q)
                self.assertIn("error", res)

    def test_cte_and_subquery_limit_does_not_suppress_outer_limit(self):
        q = "WITH x AS (SELECT * FROM `p.d.t` LIMIT 1) SELECT * FROM x"
        res = self.service.execute_read_query(q, limit=42)
        self.assertNotIn("error", res)
        executed = self.mock_client.query.call_args[0][0]
        self.assertTrue(executed.endswith("\nLIMIT 42"), executed)

        # Explicit depth-0 LIMIT is preserved
        q_outer = "WITH x AS (SELECT * FROM `p.d.t` LIMIT 1) SELECT * FROM x LIMIT 7;"
        res_outer = self.service.execute_read_query(q_outer, limit=42)
        self.assertNotIn("error", res_outer)
        executed_outer = self.mock_client.query.call_args[0][0]
        self.assertNotIn("LIMIT 42", executed_outer)
        self.assertFalse(executed_outer.endswith(";"))

    def test_token_gluing_prevented(self):
        # Stripping string literal emits space rather than empty string
        stripped, _, _ = _scan_read_only_sql("SELECT'a'FROM`p.d.t`")
        self.assertNotIn("SELECTFROM", stripped.upper())


class TestBigQueryNormalizationAndCache(unittest.TestCase):
    def test_normalize_repo_filter(self):
        for raw in (
            "https://github.com/owner/repo.git",
            "https://github.com/owner/repo/",
            "http://github.com/owner/repo.git/",
            "git@github.com:owner/repo.git",
            "  owner/repo.git  ",
            "owner/repo",
        ):
            self.assertEqual(_normalize_repo_filter(raw), "owner/repo", raw)

    def test_columns_cache_ttl_invalidation_and_transient_fallback(self):
        client = MagicMock()
        client.project = "p"
        field_a = MagicMock()
        field_a.name = "finding_id"
        client.get_table.return_value.schema = [field_a]

        service = BigQueryService(project_id="p", dataset="ds", table="tb", columns_cache_ttl=0.05)
        service._client = client

        self.assertEqual(service._table_columns("ds", "tb"), ["finding_id"])
        self.assertEqual(service._table_columns("ds", "tb"), ["finding_id"])
        self.assertEqual(client.get_table.call_count, 1)

        # Explicit invalidation clears cache immediately
        service.invalidate_columns_cache("ds", "tb")
        self.assertEqual(service._table_columns("ds", "tb"), ["finding_id"])
        self.assertEqual(client.get_table.call_count, 2)

        # Wait for TTL expiration
        time.sleep(0.06)
        self.assertEqual(service._table_columns("ds", "tb"), ["finding_id"])
        self.assertEqual(client.get_table.call_count, 3)

        # Transient error falls back without caching
        service.invalidate_columns_cache()
        client.get_table.side_effect = RuntimeError("transient")
        cols = service._table_columns("ds", "tb")
        self.assertEqual(cols, list(FINDING_SCHEMA))
        self.assertEqual(service._columns_cache, {})

        # NotFound fails closed
        client.get_table.side_effect = NotFound("missing")
        with self.assertRaises(NotFound):
            service._table_columns("ds", "tb")


if __name__ == "__main__":
    unittest.main()
