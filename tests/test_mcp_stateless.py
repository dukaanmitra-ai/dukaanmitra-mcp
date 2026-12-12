"""
Regression tests ensuring stateless MCP tools, unauthorized approval role checks,
and unknown tool names do not open SQLite, while stateful tools retain tenant isolation.
"""

import json
import os
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

import mcp_server
from mcp_server import (
    McpToolCallRequest,
    SecurityPolicyException,
    call_mcp_tool,
    execute_mcp_tool,
)


def _create_stateful_db(db_path: str) -> None:
    conn = sqlite3.connect(db_path)
    conn.executescript(
        """
        CREATE TABLE businesses (
            id TEXT PRIMARY KEY,
            name TEXT
        );
        CREATE TABLE products (
            id TEXT PRIMARY KEY,
            business_id TEXT NOT NULL,
            name TEXT NOT NULL,
            sku TEXT,
            quantity INTEGER NOT NULL,
            reorder_level INTEGER NOT NULL,
            cost_price REAL,
            selling_price REAL
        );
        CREATE TABLE purchase_orders (
            id TEXT PRIMARY KEY,
            business_id TEXT NOT NULL,
            supplier_name TEXT NOT NULL,
            items_json TEXT NOT NULL,
            total_amount REAL NOT NULL,
            status TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE audit_log (
            id TEXT PRIMARY KEY,
            business_id TEXT NOT NULL,
            action TEXT NOT NULL,
            entity_type TEXT NOT NULL,
            entity_id TEXT NOT NULL,
            details_json TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        INSERT INTO businesses (id, name) VALUES ('biz_valid', 'Sharma Kirana');
        INSERT INTO products (id, business_id, name, sku, quantity, reorder_level, cost_price, selling_price)
        VALUES
            ('prod_1', 'biz_valid', 'Toor Dal 1kg', 'DAL-1KG', 5, 10, 120.0, 150.0),
            ('prod_2', 'biz_valid', 'Rice 5kg', 'RICE-5KG', 25, 10, 300.0, 360.0);
        INSERT INTO purchase_orders (id, business_id, supplier_name, items_json, total_amount, status, created_at)
        VALUES ('po_existing', 'biz_valid', 'Metro Wholesale', '[]', 2400.0, 'draft', '2026-01-01T00:00:00+00:00');
        """
    )
    conn.commit()
    conn.close()


class TestStatelessMcpDispatch(unittest.TestCase):
    def setUp(self):
        self._orig_db_path = mcp_server.DB_PATH

    def tearDown(self):
        mcp_server.DB_PATH = self._orig_db_path

    def test_get_compliance_deadlines_skips_db_and_works_when_unwritable(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            nonexistent_db = os.path.join(tmpdir, "never_created.db")
            mcp_server.DB_PATH = nonexistent_db

            with patch.object(mcp_server, "get_db", side_effect=AssertionError("get_db must not be called")):
                res = execute_mcp_tool("get_compliance_deadlines", {"financial_year": "2026-27"})

            self.assertEqual(res["financial_year"], "2026-27")
            self.assertIsInstance(res["obligations"], list)
            self.assertGreater(len(res["obligations"]), 0)
            self.assertFalse(os.path.exists(nonexistent_db))

            mcp_server.DB_PATH = os.path.join(tmpdir, "missing_parent", "unwritable.db")
            res_unwritable = execute_mcp_tool("get_compliance_deadlines", {})
            self.assertEqual(res_unwritable["financial_year"], "2026-27")

    def test_validate_gst_invoice_skips_db_and_preserves_key_errors(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            nonexistent_db = os.path.join(tmpdir, "never_created.db")
            mcp_server.DB_PATH = nonexistent_db

            valid_args = {
                "tenant_id": "unknown_tenant",
                "supplier_gstin": "27AABCU9603R1ZM",
                "recipient_gstin": "29AABCU9603R1ZK",
                "taxable_value": 1000.0,
                "gst_rate": 18.0,
            }

            with patch.object(mcp_server, "get_db", side_effect=AssertionError("get_db must not be called")):
                res = execute_mcp_tool("validate_gst_invoice", valid_args)

            self.assertTrue(res["valid"])
            self.assertTrue(res["tax_breakdown"]["is_interstate"])
            self.assertEqual(res["tax_breakdown"]["igst_amount"], 180.0)
            self.assertFalse(os.path.exists(nonexistent_db))

            # Unwritable DB_PATH still succeeds
            mcp_server.DB_PATH = os.path.join(tmpdir, "missing_parent", "unwritable.db")
            res_unwritable = execute_mcp_tool("validate_gst_invoice", valid_args)
            self.assertTrue(res_unwritable["valid"])

            # Invalid GSTIN returns structured error without touching DB
            with patch.object(mcp_server, "get_db", side_effect=AssertionError("get_db must not be called")):
                bad_res = execute_mcp_tool(
                    "validate_gst_invoice",
                    {**valid_args, "supplier_gstin": "INVALID"},
                )
            self.assertFalse(bad_res["valid"])
            self.assertIn("Supplier GSTIN error", bad_res["error"])

            # Missing required arguments still raise KeyError
            with patch.object(mcp_server, "get_db", side_effect=AssertionError("get_db must not be called")):
                with self.assertRaises(KeyError):
                    execute_mcp_tool("validate_gst_invoice", {"supplier_gstin": "27AABCU9603R1ZM"})

    def test_reconcile_gstr2b_skips_db_and_works_when_unwritable(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            nonexistent_db = os.path.join(tmpdir, "never_created.db")
            mcp_server.DB_PATH = nonexistent_db

            args = {
                "tenant_id": "unknown_tenant",
                "purchase_register": [
                    {
                        "supplier_gstin": "27AABCU9603R1ZM",
                        "invoice_number": "INV-100",
                        "taxable_value": 500.0,
                        "tax_amount": 90.0,
                    }
                ],
                "gstr2b_records": [
                    {
                        "supplier_gstin": "27AABCU9603R1ZM",
                        "invoice_number": "INV-100",
                        "taxable_value": 500.0,
                        "tax_amount": 90.0,
                    }
                ],
            }

            with patch.object(mcp_server, "get_db", side_effect=AssertionError("get_db must not be called")):
                res = execute_mcp_tool("reconcile_gstr2b", args)

            self.assertEqual(res["summary"]["matched_count"], 1)
            self.assertEqual(res["summary"]["missing_in_2b_count"], 0)
            self.assertFalse(os.path.exists(nonexistent_db))

            mcp_server.DB_PATH = os.path.join(tmpdir, "missing_parent", "unwritable.db")
            res_unwritable = execute_mcp_tool("reconcile_gstr2b", args)
            self.assertEqual(res_unwritable["summary"]["matched_count"], 1)

    def test_rejected_approval_role_skips_db_and_works_when_unwritable(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            nonexistent_db = os.path.join(tmpdir, "never_created.db")
            mcp_server.DB_PATH = nonexistent_db

            args = {
                "tenant_id": "unknown_tenant",
                "order_id": "po_existing",
                "action": "approve",
                "approver_role": "staff",
            }

            with patch.object(mcp_server, "get_db", side_effect=AssertionError("get_db must not be called")):
                res = execute_mcp_tool("approve_purchase_order", args)

            self.assertFalse(res["success"])
            self.assertIn("Security Policy Violation", res["error"])
            self.assertIn("staff", res["error"])
            self.assertFalse(os.path.exists(nonexistent_db))

            mcp_server.DB_PATH = os.path.join(tmpdir, "missing_parent", "unwritable.db")
            res_unwritable = execute_mcp_tool("approve_purchase_order", args)
            self.assertFalse(res_unwritable["success"])
            self.assertIn("Security Policy Violation", res_unwritable["error"])

    def test_unknown_tool_raises_value_error_without_opening_db(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            nonexistent_db = os.path.join(tmpdir, "never_created.db")
            mcp_server.DB_PATH = nonexistent_db

            with patch.object(mcp_server, "get_db", side_effect=AssertionError("get_db must not be called")):
                with self.assertRaises(ValueError) as ctx:
                    execute_mcp_tool("nonexistent_tool", {"tenant_id": "biz_valid"})

            self.assertIn("Unknown MCP tool: nonexistent_tool", str(ctx.exception))
            self.assertFalse(os.path.exists(nonexistent_db))

    def test_http_gateway_call_mcp_tool_stateless_does_not_touch_db(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            mcp_server.DB_PATH = os.path.join(tmpdir, "missing_parent", "unwritable.db")
            req = McpToolCallRequest(
                tool_name="get_compliance_deadlines",
                arguments={"financial_year": "2026-27"},
            )
            with patch.object(mcp_server, "get_db", side_effect=AssertionError("get_db must not be called")):
                resp = call_mcp_tool(req)

            self.assertNotIn("isError", resp)
            payload = json.loads(resp["content"][0]["text"])
            self.assertEqual(payload["financial_year"], "2026-27")

    def test_stateful_tools_enforce_tenant_isolation(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "stateful.db")
            _create_stateful_db(db_path)
            mcp_server.DB_PATH = db_path

            stateful_calls = [
                ("get_inventory_summary", {"tenant_id": "biz_unknown"}),
                ("detect_stockout_risk", {"tenant_id": "biz_unknown"}),
                (
                    "create_purchase_order_draft",
                    {
                        "tenant_id": "biz_unknown",
                        "supplier_name": "Metro",
                        "items": [{"product_id": "prod_1", "quantity": 5, "unit_cost": 100.0}],
                    },
                ),
                (
                    "approve_purchase_order",
                    {
                        "tenant_id": "biz_unknown",
                        "order_id": "po_existing",
                        "action": "approve",
                        "approver_role": "owner",
                    },
                ),
            ]

            for tool_name, args in stateful_calls:
                with self.subTest(tool_name=tool_name):
                    with patch.object(
                        mcp_server,
                        "verify_tenant_access",
                        wraps=mcp_server.verify_tenant_access,
                    ) as mock_verify:
                        with self.assertRaises(SecurityPolicyException):
                            execute_mcp_tool(tool_name, args)
                        mock_verify.assert_called_once()

    def test_stateful_tools_succeed_for_valid_tenant(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "stateful.db")
            _create_stateful_db(db_path)
            mcp_server.DB_PATH = db_path

            inv = execute_mcp_tool("get_inventory_summary", {"tenant_id": "biz_valid"})
            self.assertEqual(inv["total_products"], 2)
            self.assertEqual(inv["total_valuation"], 8100.0)

            risks = execute_mcp_tool("detect_stockout_risk", {"tenant_id": "biz_valid"})
            self.assertEqual(risks["at_risk_count"], 1)
            self.assertEqual(risks["items_at_risk"][0]["product_id"], "prod_1")

            draft = execute_mcp_tool(
                "create_purchase_order_draft",
                {
                    "tenant_id": "biz_valid",
                    "supplier_name": "Metro Wholesale",
                    "items": [{"product_id": "prod_1", "quantity": 10, "unit_cost": 120.0}],
                },
            )
            self.assertEqual(draft["status"], "draft")
            self.assertEqual(draft["total_amount"], 1200.0)

            approved = execute_mcp_tool(
                "approve_purchase_order",
                {
                    "tenant_id": "biz_valid",
                    "order_id": "po_existing",
                    "action": "approve",
                    "approver_role": "manager",
                },
            )
            self.assertTrue(approved["success"])
            self.assertEqual(approved["status"], "approved")
            self.assertEqual(approved["approved_by_role"], "manager")


if __name__ == "__main__":
    unittest.main()
