"""
Tests verifying PostgreSQL migration and production fail-fast in standalone dukaanmitra-mcp.
"""
import os
import sys
import unittest
from unittest.mock import patch

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO_ROOT)

import db_adapter
import mcp_server


class FakePgCursor:
    def __init__(self, log, responses):
        self._log = log
        self._responses = responses
        self._current = []
        self.description = []

    def execute(self, sql, params=None):
        self._log.append((sql, params))
        if self._responses:
            cols, rows = self._responses.pop(0)
            self.description = [(c,) for c in cols]
            self._current = rows
        else:
            self.description = []
            self._current = []

    def fetchone(self):
        return self._current[0] if self._current else None

    def fetchall(self):
        return list(self._current)

    def close(self):
        pass


class FakePgConn:
    def __init__(self, log, responses):
        self._log = log
        self._responses = list(responses)
        self.committed = False
        self.closed = False

    def cursor(self):
        return FakePgCursor(self._log, self._responses)

    def commit(self):
        self.committed = True

    def rollback(self):
        pass

    def close(self):
        self.closed = True


class TestStandaloneMcpPostgres(unittest.TestCase):
    def setUp(self):
        mcp_server._RATE_BUCKETS.clear()

    def tearDown(self):
        db_adapter.set_pg_connector(None)
        mcp_server._RATE_BUCKETS.clear()

    def test_fail_fast_in_production_without_database_url(self):
        with patch.dict(os.environ, {"NODE_ENV": "production", "DATABASE_URL": ""}, clear=False):
            with self.assertRaises(RuntimeError):
                mcp_server.get_db()

    def test_init_db_uses_postgres_without_sqlite_ddl_in_production(self):
        log = []
        db_adapter.set_pg_connector(lambda _url: FakePgConn(log, []))

        with patch.dict(
            os.environ,
            {"NODE_ENV": "production", "DATABASE_URL": "postgresql://u:p@10.0.0.2:5432/dukaanmitra"},
            clear=False,
        ):
            mcp_server.init_db()

        self.assertEqual(log, [])

    def test_execute_mcp_tool_uses_postgres_in_production(self):
        log = []
        responses = [
            (["id"], [("shop_pg_1",)]),
            (
                ["id", "business_id", "name", "sku", "quantity", "reorder_level", "cost_price"],
                [("p1", "shop_pg_1", "Aashirvaad Atta 5kg", "ATTA5", 4, 10, 220.0)],
            ),
        ]
        db_adapter.set_pg_connector(lambda _url: FakePgConn(log, responses))
        ctx = mcp_server.VerifiedMcpContext(uid="u_pg_1", role="owner", tenant_id="shop_pg_1")

        with patch.dict(
            os.environ,
            {"NODE_ENV": "production", "DATABASE_URL": "postgresql://u:p@10.0.0.2:5432/dukaanmitra"},
            clear=False,
        ):
            res = mcp_server.execute_mcp_tool(
                "get_inventory_summary",
                {"low_stock_only": True},
                context=ctx,
            )

        self.assertEqual(res["tenant_id"], "shop_pg_1")
        self.assertEqual(res["total_products"], 1)
        self.assertEqual(res["total_valuation"], 880.0)
        self.assertIn("%s", log[0][0])
        self.assertNotIn("?", log[0][0])


if __name__ == "__main__":
    unittest.main()
