"""
Unit tests for DukaanMitra MCP (Model Context Protocol) & External AI Integration
"""

import importlib.util
import json
import os
import sys
import tempfile
import unittest
from unittest.mock import patch

AI_SERVICES_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, AI_SERVICES_DIR)

from fastapi.testclient import TestClient

import compliance_rules
import mcp_server
from main import app
from mcp_server import init_db


class TestMcpIntegration(unittest.TestCase):
    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self._orig_db_path = mcp_server.DB_PATH
        mcp_server.DB_PATH = os.path.join(self._tmpdir.name, "test_dukaanmitra.db")
        self._client_ctx = TestClient(app)
        self.client = self._client_ctx.__enter__()
        self._seed_tenants()

    def tearDown(self):
        self._client_ctx.__exit__(None, None, None)
        mcp_server.DB_PATH = self._orig_db_path
        self._tmpdir.cleanup()

    def _seed_tenants(self):
        with mcp_server.get_db() as conn:
            conn.execute(
                "INSERT INTO businesses (id, name, created_at) VALUES (?, ?, ?)",
                ("tenant_a", "Sharma Kirana Store", "2026-01-01T00:00:00Z"),
            )
            conn.execute(
                "INSERT INTO businesses (id, name, created_at) VALUES (?, ?, ?)",
                ("tenant_b", "Verma General Store", "2026-01-01T00:00:00Z"),
            )
            conn.execute(
                """INSERT INTO products (id, business_id, name, sku, quantity, reorder_level, cost_price, selling_price)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                ("prod_1", "tenant_a", "Basmati Rice 5kg", "RICE-5KG", 3, 10, 400.0, 520.0),
            )
            conn.execute(
                """INSERT INTO products (id, business_id, name, sku, quantity, reorder_level, cost_price, selling_price)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                ("prod_2", "tenant_a", "Toor Dal 1kg", "DAL-1KG", 25, 10, 120.0, 160.0),
            )
            conn.commit()

    def _call_tool(self, tool_name, arguments=None):
        return self.client.post(
            "/api/v1/mcp/tools/call",
            json={"tool_name": tool_name, "arguments": arguments or {}},
        )

    def test_01_ai_plugin_manifest(self):
        """Verifies /.well-known/ai-plugin.json for ChatGPT & Gemini Extensions."""
        res = self.client.get("/.well-known/ai-plugin.json")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["schema_version"], "v1")
        self.assertIn("dukaanmitra", data["name_for_model"])
        self.assertIn("api", data)

    def test_02_lifespan_initializes_sqlite_tables(self):
        """Verifies FastAPI lifespan startup creates all required SQLite tables on a fresh DB."""
        with mcp_server.get_db() as conn:
            tables = {
                row["name"]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
        self.assertTrue(
            {"businesses", "products", "purchase_orders", "audit_log"}.issubset(tables)
        )

        # Calling init_db() again is idempotent.
        init_db()

    def test_03_mcp_tools_list_gates_core_brain(self):
        """Verifies standalone mode omits core_brain tools and includes them only when core_brain exists."""
        res = self.client.get("/api/v1/mcp/tools/list")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        tool_names = [t["name"] for t in data["tools"]]

        self.assertEqual(len(tool_names), 7)
        for standalone_tool in [
            "get_inventory_summary",
            "detect_stockout_risk",
            "create_purchase_order_draft",
            "approve_purchase_order",
            "validate_gst_invoice",
            "reconcile_gstr2b",
            "get_compliance_deadlines",
        ]:
            self.assertIn(standalone_tool, tool_names)

        for optional_tool in [
            "get_magic_insights",
            "record_voice_transaction",
            "get_supplier_mandi_arbitrage",
        ]:
            self.assertNotIn(optional_tool, tool_names)

        with patch.object(importlib.util, "find_spec", return_value=object()):
            res_with_cb = self.client.post("/api/v1/mcp/tools/list")
            self.assertEqual(res_with_cb.status_code, 200)
            cb_tool_names = [t["name"] for t in res_with_cb.json()["tools"]]
            self.assertEqual(len(cb_tool_names), 10)
            self.assertIn("get_magic_insights", cb_tool_names)
            self.assertIn("record_voice_transaction", cb_tool_names)
            self.assertIn("get_supplier_mandi_arbitrage", cb_tool_names)

    def test_04_core_brain_tool_returns_501_without_module(self):
        """Verifies calling an optional core_brain tool in standalone mode returns HTTP 501."""
        res = self._call_tool(
            "record_voice_transaction",
            {"tenant_id": "tenant_a", "voice_text": "Sharma ji ne 500 jama karwaye"},
        )
        self.assertEqual(res.status_code, 501)
        detail = res.json()["detail"]
        self.assertTrue(detail["isError"])
        self.assertEqual(detail["tool_name"], "record_voice_transaction")
        self.assertIn("core_brain", detail["message"])

    def test_05_inventory_and_stockout_tools(self):
        """Verifies get_inventory_summary and detect_stockout_risk against initialized SQLite tables."""
        res = self._call_tool("get_inventory_summary", {"tenant_id": "tenant_a"})
        self.assertEqual(res.status_code, 200)
        payload = json.loads(res.json()["content"][0]["text"])
        self.assertEqual(payload["total_products"], 2)
        self.assertEqual(payload["total_valuation"], 4200.0)

        low_res = self._call_tool(
            "get_inventory_summary", {"tenant_id": "tenant_a", "low_stock_only": True}
        )
        self.assertEqual(low_res.status_code, 200)
        low_payload = json.loads(low_res.json()["content"][0]["text"])
        self.assertEqual(low_payload["total_products"], 1)
        self.assertEqual(low_payload["products"][0]["id"], "prod_1")

        risk_res = self._call_tool("detect_stockout_risk", {"tenant_id": "tenant_a"})
        self.assertEqual(risk_res.status_code, 200)
        risk_payload = json.loads(risk_res.json()["content"][0]["text"])
        self.assertEqual(risk_payload["at_risk_count"], 1)
        self.assertEqual(risk_payload["items_at_risk"][0]["shortfall"], 7)

    def test_06_purchase_order_unique_ids_and_guards(self):
        """Verifies UUID PO/audit IDs, action validation, draft-only guard, and tenant isolation."""
        items = [{"product_id": "prod_1", "quantity": 10, "unit_cost": 400}]

        # Rapid creation must not collide on 1-second timestamp keys.
        res1 = self._call_tool(
            "create_purchase_order_draft",
            {"tenant_id": "tenant_a", "supplier_name": "Agro Traders", "items": items},
        )
        res2 = self._call_tool(
            "create_purchase_order_draft",
            {"tenant_id": "tenant_a", "supplier_name": "Agro Traders", "items": items},
        )
        self.assertEqual(res1.status_code, 200)
        self.assertEqual(res2.status_code, 200)
        po1 = json.loads(res1.json()["content"][0]["text"])
        po2 = json.loads(res2.json()["content"][0]["text"])
        self.assertNotEqual(po1["order_id"], po2["order_id"])
        self.assertTrue(po1["order_id"].startswith("po_"))

        # Invalid action -> HTTP 400
        bad_action_res = self._call_tool(
            "approve_purchase_order",
            {
                "tenant_id": "tenant_a",
                "order_id": po1["order_id"],
                "action": "delete",
                "approver_role": "owner",
            },
        )
        self.assertEqual(bad_action_res.status_code, 400)
        self.assertTrue(bad_action_res.json()["detail"]["isError"])

        # Cross-tenant approval attempt -> cannot see or mutate tenant_a's PO
        cross_res = self._call_tool(
            "approve_purchase_order",
            {
                "tenant_id": "tenant_b",
                "order_id": po1["order_id"],
                "action": "approve",
                "approver_role": "owner",
            },
        )
        self.assertEqual(cross_res.status_code, 200)
        cross_payload = json.loads(cross_res.json()["content"][0]["text"])
        self.assertFalse(cross_payload["success"])

        # Valid approval succeeds
        approve_res = self._call_tool(
            "approve_purchase_order",
            {
                "tenant_id": "tenant_a",
                "order_id": po1["order_id"],
                "action": "approve",
                "approver_role": "owner",
            },
        )
        self.assertEqual(approve_res.status_code, 200)
        approve_payload = json.loads(approve_res.json()["content"][0]["text"])
        self.assertTrue(approve_payload["success"])
        self.assertEqual(approve_payload["status"], "approved")

        # Re-approving / rejecting a non-draft PO -> HTTP 409 Conflict
        conflict_res = self._call_tool(
            "approve_purchase_order",
            {
                "tenant_id": "tenant_a",
                "order_id": po1["order_id"],
                "action": "reject",
                "approver_role": "manager",
            },
        )
        self.assertEqual(conflict_res.status_code, 409)
        conflict_detail = conflict_res.json()["detail"]
        self.assertTrue(conflict_detail["isError"])
        self.assertEqual(conflict_detail["error"], "ConflictError")

        # Rejecting a draft PO succeeds
        reject_res = self._call_tool(
            "approve_purchase_order",
            {
                "tenant_id": "tenant_a",
                "order_id": po2["order_id"],
                "action": "reject",
                "approver_role": "manager",
            },
        )
        self.assertEqual(reject_res.status_code, 200)
        self.assertEqual(
            json.loads(reject_res.json()["content"][0]["text"])["status"], "rejected"
        )

    def test_07_http_error_mapping(self):
        """Verifies 403 for SecurityPolicyException, 400 for ValueError, and 500 for unexpected errors."""
        res_403 = self._call_tool("get_inventory_summary", {"tenant_id": "unknown_shop"})
        self.assertEqual(res_403.status_code, 403)
        self.assertEqual(res_403.json()["detail"]["error"], "SecurityPolicyException")

        res_400 = self._call_tool("nonexistent_tool", {})
        self.assertEqual(res_400.status_code, 400)
        self.assertEqual(res_400.json()["detail"]["error"], "ValueError")

        with patch.object(mcp_server, "execute_mcp_tool", side_effect=RuntimeError("boom")):
            res_500 = self._call_tool("get_compliance_deadlines", {})
            self.assertEqual(res_500.status_code, 500)
            self.assertEqual(res_500.json()["detail"]["error"], "RuntimeError")
            self.assertIn("boom", res_500.json()["detail"]["message"])

    def test_08_gst_state_codes_and_invoice_validation(self):
        """Verifies all 37 active Indian GST state/UT codes and invoice tax calculations."""
        expected_codes = {f"{i:02d}" for i in range(1, 39) if i not in (25, 28)} | {"97"}
        self.assertEqual(len(compliance_rules.STATE_CODES), 37)
        self.assertEqual(set(compliance_rules.STATE_CODES.keys()), expected_codes)
        self.assertNotIn("25", compliance_rules.STATE_CODES)
        self.assertNotIn("28", compliance_rules.STATE_CODES)

        # Inter-state invoice using newly added state codes: 22 (Chhattisgarh) -> 38 (Ladakh)
        res = self._call_tool(
            "validate_gst_invoice",
            {
                "tenant_id": "tenant_a",
                "supplier_gstin": "22AAAAA0000A1ZC",
                "recipient_gstin": "38BBBBB1111B1ZK",
                "taxable_value": 1000.0,
                "gst_rate": 18.0,
            },
        )
        self.assertEqual(res.status_code, 200)
        data = json.loads(res.json()["content"][0]["text"])
        self.assertTrue(data["valid"])
        self.assertEqual(data["supplier"]["state_name"], "Chhattisgarh")
        self.assertEqual(data["recipient"]["state_name"], "Ladakh")
        self.assertTrue(data["tax_breakdown"]["is_interstate"])
        self.assertEqual(data["tax_breakdown"]["igst_amount"], 180.0)

        # GSTR-2B reconciliation tool
        g2b_res = self._call_tool(
            "reconcile_gstr2b",
            {
                "tenant_id": "tenant_a",
                "purchase_register": [
                    {
                        "supplier_gstin": "32AAAAA0000A1ZB",
                        "invoice_number": "INV-1",
                        "taxable_value": 500.0,
                        "tax_amount": 90.0,
                    }
                ],
                "gstr2b_records": [
                    {
                        "supplier_gstin": "32AAAAA0000A1ZB",
                        "invoice_number": "INV-1",
                        "taxable_value": 500.0,
                        "tax_amount": 90.0,
                    }
                ],
            },
        )
        self.assertEqual(g2b_res.status_code, 200)
        g2b_data = json.loads(g2b_res.json()["content"][0]["text"])
        self.assertEqual(g2b_data["summary"]["matched_count"], 1)
        self.assertEqual(g2b_data["summary"]["total_eligible_itc"], 90.0)

    def test_09_compliance_calendar_honors_and_validates_financial_year(self):
        """Verifies get_compliance_deadlines returns year-specific dates and rejects invalid financial_year."""
        res_25 = self._call_tool("get_compliance_deadlines", {"financial_year": "2025-26"})
        res_26 = self._call_tool("get_compliance_deadlines", {"financial_year": "2026-27"})
        self.assertEqual(res_25.status_code, 200)
        self.assertEqual(res_26.status_code, 200)

        cal_25 = json.loads(res_25.json()["content"][0]["text"])
        cal_26 = json.loads(res_26.json()["content"][0]["text"])
        self.assertEqual(cal_25["financial_year"], "2025-26")
        self.assertEqual(cal_26["financial_year"], "2026-27")

        gstr1_25 = cal_25["obligations"][0]
        gstr1_26 = cal_26["obligations"][0]
        self.assertEqual(gstr1_25["period_start"], "2025-04-01")
        self.assertEqual(gstr1_25["period_end"], "2026-03-31")
        self.assertEqual(gstr1_25["assessment_year"], "2026-27")
        self.assertEqual(gstr1_25["due_dates"][0], "2025-05-11")
        self.assertEqual(gstr1_25["due_dates"][-1], "2026-04-11")

        self.assertEqual(gstr1_26["period_start"], "2026-04-01")
        self.assertEqual(gstr1_26["period_end"], "2027-03-31")
        self.assertEqual(gstr1_26["assessment_year"], "2027-28")
        self.assertEqual(gstr1_26["due_dates"][0], "2026-05-11")
        self.assertEqual(gstr1_26["due_dates"][-1], "2027-04-11")

        adv_25 = cal_25["obligations"][-1]
        self.assertEqual(
            adv_25["due_dates"],
            ["2025-06-15", "2025-09-15", "2025-12-15", "2026-03-15"],
        )

        # Invalid financial_year strings -> HTTP 400
        for bad_fy in ["2026", "2025-27", "FY2026-27", "abcd-ef", ""]:
            bad_res = self._call_tool("get_compliance_deadlines", {"financial_year": bad_fy})
            self.assertEqual(bad_res.status_code, 400, f"Expected 400 for financial_year={bad_fy!r}")
            self.assertTrue(bad_res.json()["detail"]["isError"])


if __name__ == "__main__":
    unittest.main()
