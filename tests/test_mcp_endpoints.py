"""
Unit tests for DukaanMitra MCP (Model Context Protocol) & External AI Integration
"""

import unittest
import os
import sys
import json
import sqlite3
import tempfile

AI_SERVICES_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, AI_SERVICES_DIR)

import mcp_server

try:
    from fastapi.testclient import TestClient
    from app import app, init_db, DB_PATH
    from mcp_server import mcp_router, list_mcp_tools, call_mcp_tool, McpToolCallRequest
    _INTEGRATION_AVAILABLE = True
    _INTEGRATION_SKIP_REASON = ""
except (ImportError, RuntimeError) as exc:
    _INTEGRATION_AVAILABLE = False
    _INTEGRATION_SKIP_REASON = f"Full FastAPI app integration unavailable: {exc}"


@unittest.skipUnless(_INTEGRATION_AVAILABLE, _INTEGRATION_SKIP_REASON)
class TestMcpIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        init_db()
        cls.client = TestClient(app)

    def test_01_ai_plugin_manifest(self):
        """Verifies /.well-known/ai-plugin.json for ChatGPT & Gemini Extensions."""
        res = self.client.get("/.well-known/ai-plugin.json")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["schema_version"], "v1")
        self.assertIn("dukaanmitra", data["name_for_model"])
        self.assertIn("api", data)

    def test_02_mcp_tools_list(self):
        """Verifies MCP tools listing endpoint."""
        res = self.client.get("/api/v1/mcp/tools/list")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertIn("tools", data)
        tool_names = [t["name"] for t in data["tools"]]
        self.assertIn("get_inventory_summary", tool_names)
        self.assertIn("get_magic_insights", tool_names)
        self.assertIn("record_voice_transaction", tool_names)
        self.assertIn("get_supplier_mandi_arbitrage", tool_names)

    def test_03_mcp_tool_execution(self):
        """Verifies MCP tool call execution."""
        payload = {
            "tool_name": "record_voice_transaction",
            "arguments": {
                "tenant_id": "test_store_mcp",
                "voice_text": "Sharma ji ne 500 jama karwaye"
            }
        }
        res = self.client.post("/api/v1/mcp/tools/call", json=payload)
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertIn("content", data)
        self.assertIn("jama", data["content"][0]["text"].lower())


class TestLowStockPartialIndex(unittest.TestCase):
    SCHEMA_WITHOUT_PARTIAL_INDEX = """
        CREATE TABLE IF NOT EXISTS businesses(
          id TEXT PRIMARY KEY, name TEXT NOT NULL, kind TEXT NOT NULL,
          currency TEXT NOT NULL DEFAULT 'INR', created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS products(
          id TEXT PRIMARY KEY, business_id TEXT NOT NULL, name TEXT NOT NULL,
          sku TEXT, category TEXT, unit TEXT NOT NULL DEFAULT 'pcs',
          quantity REAL NOT NULL DEFAULT 0, reorder_level REAL NOT NULL DEFAULT 0,
          cost_price REAL, selling_price REAL, batch TEXT, expiry_date TEXT,
          attributes_json TEXT NOT NULL DEFAULT '{}', created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL, FOREIGN KEY(business_id) REFERENCES businesses(id)
        );
        CREATE INDEX IF NOT EXISTS idx_products_business ON products(business_id);
    """

    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self._prev_db_path = mcp_server.DB_PATH
        mcp_server._LOW_STOCK_INDEX_ENSURED_PATHS.clear()

    def tearDown(self):
        mcp_server.DB_PATH = self._prev_db_path
        mcp_server._LOW_STOCK_INDEX_ENSURED_PATHS.clear()
        self._tmpdir.cleanup()

    def _seed_legacy_db(self, db_file: str, tenant_id: str, total_products: int = 200, low_stock_count: int = 8):
        conn = sqlite3.connect(db_file)
        conn.executescript(self.SCHEMA_WITHOUT_PARTIAL_INDEX)
        ts = "2026-01-01T00:00:00+00:00"
        conn.execute(
            "INSERT INTO businesses VALUES(?,?,?,?,?)",
            (tenant_id, "Legacy Kirana", "retail", "INR", ts),
        )
        rows = []
        for i in range(total_products):
            qty = float(i % 5) if i < low_stock_count else float(25 + i)
            reorder = 5.0
            cost = 12.5 + (i % 7)
            sell = 18.0 + (i % 7)
            rows.append((
                f"prod_{i}",
                tenant_id,
                f"Product {i}",
                f"SKU-{i:04d}",
                "grocery",
                "pcs",
                qty,
                reorder,
                cost,
                sell,
                None,
                None,
                "{}",
                ts,
                ts,
            ))
        conn.executemany(
            "INSERT INTO products VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            rows,
        )
        conn.commit()
        conn.close()

    def _explain_plan(self, conn: sqlite3.Connection, sql: str, tenant_id: str) -> str:
        rows = conn.execute(f"EXPLAIN QUERY PLAN {sql}", (tenant_id,)).fetchall()
        return " | ".join(r["detail"] for r in rows)

    def _assert_low_stock_queries_use_partial_index(self, conn: sqlite3.Connection, tenant_id: str):
        inv_plan = self._explain_plan(
            conn,
            "SELECT * FROM products WHERE business_id=? AND quantity <= reorder_level",
            tenant_id,
        )
        risk_plan = self._explain_plan(
            conn,
            "SELECT id, name, sku, quantity, reorder_level, cost_price, selling_price "
            "FROM products WHERE business_id=? AND quantity <= reorder_level",
            tenant_id,
        )
        self.assertIn("idx_products_low_stock", inv_plan)
        self.assertIn("idx_products_low_stock", risk_plan)

    def test_uninitialized_db_guard_and_deferred_index_creation(self):
        """get_db should safely skip index creation when products table does not exist yet."""
        db_file = os.path.join(self._tmpdir.name, "empty.db")
        mcp_server.DB_PATH = db_file

        with mcp_server.get_db() as conn:
            indexes = [
                r["name"]
                for r in conn.execute("SELECT name FROM sqlite_master WHERE type='index'").fetchall()
            ]
            self.assertNotIn("idx_products_low_stock", indexes)

        # Once the schema is initialized later, the next get_db() call should create the index.
        self._seed_legacy_db(db_file, "tenant_deferred")
        with mcp_server.get_db() as conn:
            indexes = [
                r["name"]
                for r in conn.execute("SELECT name FROM sqlite_master WHERE type='index'").fetchall()
            ]
            self.assertIn("idx_products_low_stock", indexes)
            self._assert_low_stock_queries_use_partial_index(conn, "tenant_deferred")

    def test_partial_index_plan_parity_and_drop_detection(self):
        """get_inventory_summary(low_stock_only=True) and detect_stockout_risk use idx_products_low_stock and preserve results."""
        db_file = os.path.join(self._tmpdir.name, "legacy.db")
        tenant_id = "tenant_index_check"
        self._seed_legacy_db(db_file, tenant_id)
        mcp_server.DB_PATH = db_file

        # Capture baseline results before idx_products_low_stock exists by marking path as ensured first
        abs_path = os.path.abspath(db_file)
        mcp_server._LOW_STOCK_INDEX_ENSURED_PATHS.add(abs_path)
        baseline_summary = mcp_server.execute_mcp_tool(
            "get_inventory_summary",
            {"tenant_id": tenant_id, "low_stock_only": True},
        )
        baseline_risk = mcp_server.execute_mcp_tool(
            "detect_stockout_risk",
            {"tenant_id": tenant_id},
        )

        # Now allow get_db() to upgrade the legacy database once
        mcp_server._LOW_STOCK_INDEX_ENSURED_PATHS.clear()
        indexed_summary = mcp_server.execute_mcp_tool(
            "get_inventory_summary",
            {"tenant_id": tenant_id, "low_stock_only": True},
        )
        indexed_risk = mcp_server.execute_mcp_tool(
            "detect_stockout_risk",
            {"tenant_id": tenant_id},
        )

        # Results and valuations must be identical
        self.assertEqual(indexed_summary["total_products"], baseline_summary["total_products"])
        self.assertEqual(indexed_summary["total_valuation"], baseline_summary["total_valuation"])
        self.assertEqual(indexed_summary["products"], baseline_summary["products"])
        self.assertEqual(indexed_risk, baseline_risk)
        self.assertEqual(indexed_summary["total_products"], 8)

        # Verify EXPLAIN QUERY PLAN uses idx_products_low_stock for low-stock queries
        # and idx_products_business for full-catalog queries
        with mcp_server.get_db() as conn:
            self._assert_low_stock_queries_use_partial_index(conn, tenant_id)
            full_plan = self._explain_plan(
                conn,
                "SELECT * FROM products WHERE business_id=?",
                tenant_id,
            )
            self.assertIn("idx_products_business", full_plan)

            # Dropping the index must cause the query-plan assertion to fail
            conn.execute("DROP INDEX idx_products_low_stock")
            conn.commit()

        # Re-open connection so EXPLAIN QUERY PLAN reflects the dropped index (bypasses sqlite3 statement cache)
        # This also verifies the helper ran once per process/DB path (does not recreate while cached)
        with mcp_server.get_db() as conn:
            indexes = [
                r["name"]
                for r in conn.execute("SELECT name FROM sqlite_master WHERE type='index'").fetchall()
            ]
            self.assertNotIn("idx_products_low_stock", indexes)
            with self.assertRaises(AssertionError):
                self._assert_low_stock_queries_use_partial_index(conn, tenant_id)

if __name__ == '__main__':
    unittest.main()
