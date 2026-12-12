"""
Unit tests for DukaanMitra MCP (Model Context Protocol) & External AI Integration
"""

import base64
import hashlib
import hmac
import json
import os
import sqlite3
import sys
import tempfile
import time
import unittest
from datetime import datetime, timezone
from unittest.mock import patch

MCP_ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, MCP_ROOT_DIR)

from fastapi.testclient import TestClient

import compliance_rules
import mcp_server
from main import app
from mcp_server import DB_PATH, init_db

TEST_MCP_SECRET = "test-mcp-gateway-secret-for-ci"


def _signed_mcp_headers(
    tenant_id: str,
    role: str = "owner",
    human_approved: bool = False,
    uid: str = "test_user_mcp",
    exp_offset: float = 300.0,
    secret: str = TEST_MCP_SECRET,
) -> dict:
    payload = {
        "uid": uid,
        "role": role,
        "tenant_id": tenant_id,
        "human_approved": human_approved,
        "exp": time.time() + exp_offset,
    }
    encoded = base64.urlsafe_b64encode(json.dumps(payload).encode("utf-8")).decode("utf-8").rstrip("=")
    sig = hmac.new(secret.encode("utf-8"), encoded.encode("utf-8"), hashlib.sha256).hexdigest()
    return {
        "X-MCP-Context": encoded,
        "X-MCP-Signature": sig,
    }


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class TestMcpIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._prev_secret = os.environ.get("MCP_GATEWAY_SECRET")
        cls._prev_db_path = DB_PATH
        cls._tmpdir = tempfile.TemporaryDirectory()
        cls.test_db_path = os.path.join(cls._tmpdir.name, "test_mcp.db")
        mcp_server.DB_PATH = cls.test_db_path
        os.environ["MCP_GATEWAY_SECRET"] = TEST_MCP_SECRET

        init_db()
        cls.tenant_id = "test_store_mcp"
        cls.other_tenant_id = "test_store_other"
        with mcp_server.get_db() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO businesses (id, name, kind, currency, created_at) VALUES (?, ?, ?, ?, ?)",
                (cls.tenant_id, "Test MCP Kirana", "retail", "INR", _now_iso()),
            )
            conn.execute(
                "INSERT OR IGNORE INTO businesses (id, name, kind, currency, created_at) VALUES (?, ?, ?, ?, ?)",
                (cls.other_tenant_id, "Verma General Store", "retail", "INR", _now_iso()),
            )
            conn.execute(
                "INSERT OR IGNORE INTO products "
                "(id, business_id, name, sku, unit, quantity, reorder_level, cost_price, selling_price, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                ("prod_1", cls.tenant_id, "Basmati Rice 5kg", "RICE-5KG", "bag", 3, 10, 400.0, 520.0, _now_iso(), _now_iso()),
            )
            conn.execute(
                "INSERT OR IGNORE INTO products "
                "(id, business_id, name, sku, unit, quantity, reorder_level, cost_price, selling_price, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                ("prod_2", cls.tenant_id, "Toor Dal 1kg", "DAL-1KG", "bag", 25, 10, 120.0, 160.0, _now_iso(), _now_iso()),
            )
            conn.commit()
        cls.client = TestClient(app)

    @classmethod
    def tearDownClass(cls):
        mcp_server.DB_PATH = cls._prev_db_path
        cls._tmpdir.cleanup()
        if cls._prev_secret is None:
            os.environ.pop("MCP_GATEWAY_SECRET", None)
        else:
            os.environ["MCP_GATEWAY_SECRET"] = cls._prev_secret

    def setUp(self):
        mcp_server._RATE_BUCKETS.clear()

    def _call_tool(
        self,
        tool_name: str,
        arguments: dict = None,
        tenant_id: str = None,
        role: str = "owner",
        human_approved: bool = False,
        uid: str = "test_user_mcp",
    ):
        return self.client.post(
            "/api/v1/mcp/tools/call",
            json={"tool_name": tool_name, "arguments": arguments or {}},
            headers=_signed_mcp_headers(
                tenant_id or self.tenant_id,
                role=role,
                human_approved=human_approved,
                uid=uid,
            ),
        )

    def test_01_ai_plugin_manifest(self):
        """Verifies /.well-known/ai-plugin.json declares bearer authentication."""
        res = self.client.get("/.well-known/ai-plugin.json")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["schema_version"], "v1")
        self.assertIn("dukaanmitra", data["name_for_model"])
        self.assertIn("api", data)
        self.assertEqual(data["auth"], {"type": "service_http", "authorization_type": "bearer"})

    def test_02_fail_closed_when_secret_unset(self):
        """Verifies endpoints fail closed with HTTP 503 when MCP_GATEWAY_SECRET is unset."""
        prev = os.environ.pop("MCP_GATEWAY_SECRET", None)
        try:
            list_res = self.client.get(
                "/api/v1/mcp/tools/list",
                headers=_signed_mcp_headers(self.tenant_id, role="owner"),
            )
            self.assertEqual(list_res.status_code, 503)

            call_res = self._call_tool("get_inventory_summary")
            self.assertEqual(call_res.status_code, 503)
        finally:
            if prev is not None:
                os.environ["MCP_GATEWAY_SECRET"] = prev

    def test_03_missing_invalid_and_expired_signatures(self):
        """Verifies missing, invalid, malformed, and expired signed contexts return HTTP 401."""
        # Missing headers
        self.assertEqual(self.client.get("/api/v1/mcp/tools/list").status_code, 401)
        self.assertEqual(
            self.client.post(
                "/api/v1/mcp/tools/call",
                json={"tool_name": "get_inventory_summary", "arguments": {}},
            ).status_code,
            401,
        )

        # Invalid signature
        bad_sig_headers = _signed_mcp_headers(self.tenant_id, secret="wrong-secret")
        self.assertEqual(
            self.client.get("/api/v1/mcp/tools/list", headers=bad_sig_headers).status_code,
            401,
        )

        # Malformed context signed with valid secret
        malformed_ctx = "not-valid-base64-json!!!"
        malformed_sig = hmac.new(
            TEST_MCP_SECRET.encode("utf-8"),
            malformed_ctx.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        self.assertEqual(
            self.client.get(
                "/api/v1/mcp/tools/list",
                headers={"X-MCP-Context": malformed_ctx, "X-MCP-Signature": malformed_sig},
            ).status_code,
            401,
        )

        # Expired context
        expired_headers = _signed_mcp_headers(self.tenant_id, exp_offset=-60.0)
        self.assertEqual(
            self.client.get("/api/v1/mcp/tools/list", headers=expired_headers).status_code,
            401,
        )

    def test_04_role_filtered_tools_list(self):
        """Verifies MCP tools list is filtered by role, removes core_brain tools, and hides identity fields."""
        owner_res = self.client.get(
            "/api/v1/mcp/tools/list",
            headers=_signed_mcp_headers(self.tenant_id, role="owner"),
        )
        self.assertEqual(owner_res.status_code, 200)
        owner_tools = owner_res.json()["tools"]
        owner_names = {t["name"] for t in owner_tools}
        self.assertEqual(
            owner_names,
            {
                "get_inventory_summary",
                "detect_stockout_risk",
                "create_purchase_order_draft",
                "approve_purchase_order",
                "validate_gst_invoice",
                "reconcile_gstr2b",
                "get_compliance_deadlines",
            },
        )

        # Ensure removed core_brain tools are not advertised
        for removed in ("get_magic_insights", "record_voice_transaction", "get_supplier_mandi_arbitrage"):
            self.assertNotIn(removed, owner_names)

        # Ensure no tool schema exposes tenant_id or approver_role
        for tool in owner_tools:
            props = tool.get("inputSchema", {}).get("properties", {})
            self.assertNotIn("tenant_id", props)
            self.assertNotIn("approver_role", props)

        # Staff role should not see owner/manager-only tools
        staff_res = self.client.get(
            "/api/v1/mcp/tools/list",
            headers=_signed_mcp_headers(self.tenant_id, role="staff"),
        )
        self.assertEqual(staff_res.status_code, 200)
        staff_names = {t["name"] for t in staff_res.json()["tools"]}
        self.assertIn("get_inventory_summary", staff_names)
        self.assertIn("create_purchase_order_draft", staff_names)
        self.assertNotIn("approve_purchase_order", staff_names)
        self.assertNotIn("reconcile_gstr2b", staff_names)

    def test_05_rejects_forged_identity_overrides(self):
        """Verifies client-supplied tenant_id or approver_role overrides are rejected with HTTP 403."""
        forged_tenant = self._call_tool(
            "get_inventory_summary",
            {"tenant_id": "other_shop", "low_stock_only": False},
        )
        self.assertEqual(forged_tenant.status_code, 403)

        forged_role = self._call_tool(
            "approve_purchase_order",
            {"order_id": "po_123", "action": "approve", "approver_role": "owner"},
            role="staff",
            human_approved=True,
        )
        self.assertEqual(forged_role.status_code, 403)

    def test_06_fresh_db_initialization_on_startup(self):
        """Verifies FastAPI startup initializes SQLite schema on a fresh database."""
        prev_path = mcp_server.DB_PATH
        with tempfile.TemporaryDirectory() as fresh_dir:
            fresh_db = os.path.join(fresh_dir, "nested", "fresh_dukaanmitra.db")
            mcp_server.DB_PATH = fresh_db
            try:
                with TestClient(app) as fresh_client:
                    with sqlite3.connect(fresh_db) as conn:
                        tables = {
                            row[0]
                            for row in conn.execute(
                                "SELECT name FROM sqlite_master WHERE type='table'"
                            ).fetchall()
                        }
                        self.assertTrue(
                            {"businesses", "products", "purchase_orders", "audit_log"}.issubset(tables)
                        )
                        audit_cols = {
                            row[1]
                            for row in conn.execute("PRAGMA table_info(audit_log)").fetchall()
                        }
                        self.assertIn("actor_id", audit_cols)

                        conn.execute(
                            "INSERT INTO businesses (id, name, created_at) VALUES (?, ?, ?)",
                            ("fresh_shop", "Fresh Kirana", _now_iso()),
                        )
                        conn.commit()

                    # Calling init_db() again is idempotent
                    init_db()

                    res = fresh_client.post(
                        "/api/v1/mcp/tools/call",
                        json={"tool_name": "get_inventory_summary", "arguments": {"low_stock_only": False}},
                        headers=_signed_mcp_headers("fresh_shop", role="owner"),
                    )
                    self.assertEqual(res.status_code, 200)
                    parsed = json.loads(res.json()["content"][0]["text"])
                    self.assertEqual(parsed["tenant_id"], "fresh_shop")
                    self.assertEqual(parsed["total_products"], 0)
            finally:
                mcp_server.DB_PATH = prev_path

    def test_07_inventory_and_stockout_tools(self):
        """Verifies get_inventory_summary and detect_stockout_risk against initialized SQLite tables."""
        res = self._call_tool("get_inventory_summary")
        self.assertEqual(res.status_code, 200)
        payload = json.loads(res.json()["content"][0]["text"])
        self.assertEqual(payload["total_products"], 2)
        self.assertEqual(payload["total_valuation"], 4200.0)

        low_res = self._call_tool("get_inventory_summary", {"low_stock_only": True})
        self.assertEqual(low_res.status_code, 200)
        low_payload = json.loads(low_res.json()["content"][0]["text"])
        self.assertEqual(low_payload["total_products"], 1)
        self.assertEqual(low_payload["products"][0]["id"], "prod_1")

        risk_res = self._call_tool("detect_stockout_risk")
        self.assertEqual(risk_res.status_code, 200)
        risk_payload = json.loads(risk_res.json()["content"][0]["text"])
        self.assertEqual(risk_payload["at_risk_count"], 1)
        self.assertEqual(risk_payload["items_at_risk"][0]["shortfall"], 7)

    def test_08_maker_checker_purchase_order_approval_and_conflict_guards(self):
        """Verifies UUID PO IDs, maker-checker flow, role checks, tenant isolation, and draft-only 409 guard."""
        items = [{"product_id": "prod_1", "quantity": 10, "unit_cost": 400.0}]

        # 1. Rapid draft creation produces unique UUID PO IDs
        res1 = self._call_tool(
            "create_purchase_order_draft",
            {"supplier_name": "Shree Ganesh Traders", "items": items},
            role="staff",
            uid="staff_1",
        )
        res2 = self._call_tool(
            "create_purchase_order_draft",
            {"supplier_name": "Shree Ganesh Traders", "items": items},
            role="staff",
            uid="staff_1",
        )
        self.assertEqual(res1.status_code, 200)
        self.assertEqual(res2.status_code, 200)
        po1 = json.loads(res1.json()["content"][0]["text"])
        po2 = json.loads(res2.json()["content"][0]["text"])
        self.assertNotEqual(po1["order_id"], po2["order_id"])
        self.assertEqual(po1["status"], "draft")
        order_id = po1["order_id"]

        # 2. Invalid action -> HTTP 400
        bad_action_res = self._call_tool(
            "approve_purchase_order",
            {"order_id": order_id, "action": "delete"},
            role="owner",
            human_approved=True,
            uid="owner_1",
        )
        self.assertEqual(bad_action_res.status_code, 400)

        # 3. Owner attempting to approve without human_approved=True gets approval_required
        unapproved_res = self._call_tool(
            "approve_purchase_order",
            {"order_id": order_id, "action": "approve"},
            role="owner",
            human_approved=False,
            uid="owner_1",
        )
        self.assertEqual(unapproved_res.status_code, 200)
        unapproved_payload = json.loads(unapproved_res.json()["content"][0]["text"])
        self.assertEqual(unapproved_payload["status"], "approval_required")

        # 4. Staff attempting to approve even with human_approved=True is forbidden (403)
        staff_approve_res = self._call_tool(
            "approve_purchase_order",
            {"order_id": order_id, "action": "approve"},
            role="staff",
            human_approved=True,
            uid="staff_1",
        )
        self.assertEqual(staff_approve_res.status_code, 403)

        # 5. Cross-tenant approval attempt -> HTTP 404 (cannot see or mutate another tenant's PO)
        cross_res = self._call_tool(
            "approve_purchase_order",
            {"order_id": order_id, "action": "approve"},
            tenant_id=self.other_tenant_id,
            role="owner",
            human_approved=True,
            uid="other_owner",
        )
        self.assertEqual(cross_res.status_code, 404)

        # 6. Owner with human_approved=True succeeds and writes audit log
        approved_res = self._call_tool(
            "approve_purchase_order",
            {"order_id": order_id, "action": "approve"},
            role="owner",
            human_approved=True,
            uid="owner_1",
        )
        self.assertEqual(approved_res.status_code, 200)
        approved_payload = json.loads(approved_res.json()["content"][0]["text"])
        self.assertTrue(approved_payload["success"])
        self.assertEqual(approved_payload["status"], "approved")
        self.assertEqual(approved_payload["approved_by_role"], "owner")
        self.assertEqual(approved_payload["approved_by_uid"], "owner_1")

        with mcp_server.get_db() as conn:
            po_row = conn.execute("SELECT status FROM purchase_orders WHERE id=?", (order_id,)).fetchone()
            self.assertEqual(po_row["status"], "approved")
            audit_row = conn.execute(
                "SELECT actor_id, action FROM audit_log WHERE entity_id=? AND action='PO_APPROVED'",
                (order_id,),
            ).fetchone()
            self.assertIsNotNone(audit_row)
            self.assertEqual(audit_row["actor_id"], "owner_1")

        # 7. Re-approving / rejecting a non-draft PO -> HTTP 409 Conflict
        conflict_res = self._call_tool(
            "approve_purchase_order",
            {"order_id": order_id, "action": "reject"},
            role="manager",
            human_approved=True,
            uid="manager_1",
        )
        self.assertEqual(conflict_res.status_code, 409)

        # 8. Rejecting a draft PO succeeds
        reject_res = self._call_tool(
            "approve_purchase_order",
            {"order_id": po2["order_id"], "action": "reject"},
            role="manager",
            human_approved=True,
            uid="manager_1",
        )
        self.assertEqual(reject_res.status_code, 200)
        self.assertEqual(json.loads(reject_res.json()["content"][0]["text"])["status"], "rejected")

    def test_09_audit_log_backward_compatibility_without_actor_id(self):
        """Verifies write tools succeed even if an existing SQLite audit_log table lacks actor_id."""
        prev_path = mcp_server.DB_PATH
        with tempfile.TemporaryDirectory() as legacy_dir:
            legacy_db = os.path.join(legacy_dir, "legacy.db")
            mcp_server.DB_PATH = legacy_db
            try:
                with sqlite3.connect(legacy_db) as conn:
                    conn.executescript(
                        """
                        CREATE TABLE businesses(
                          id TEXT PRIMARY KEY, name TEXT NOT NULL, kind TEXT NOT NULL,
                          currency TEXT NOT NULL DEFAULT 'INR', created_at TEXT NOT NULL
                        );
                        CREATE TABLE purchase_orders(
                          id TEXT PRIMARY KEY, business_id TEXT NOT NULL, supplier_name TEXT NOT NULL,
                          items_json TEXT NOT NULL, total_amount REAL NOT NULL,
                          status TEXT NOT NULL DEFAULT 'draft', created_at TEXT NOT NULL
                        );
                        CREATE TABLE audit_log(
                          id TEXT PRIMARY KEY, business_id TEXT NOT NULL,
                          action TEXT NOT NULL, entity_type TEXT NOT NULL, entity_id TEXT,
                          details_json TEXT NOT NULL DEFAULT '{}', created_at TEXT NOT NULL
                        );
                        """
                    )
                    conn.execute(
                        "INSERT INTO businesses (id, name, kind, currency, created_at) VALUES (?, ?, ?, ?, ?)",
                        ("legacy_shop", "Legacy Kirana", "retail", "INR", _now_iso()),
                    )
                    conn.commit()

                init_db()
                res = self._call_tool(
                    "create_purchase_order_draft",
                    {
                        "supplier_name": "Legacy Supplier",
                        "items": [{"product_id": "p1", "quantity": 2, "unit_cost": 50.0}],
                    },
                    tenant_id="legacy_shop",
                )
                self.assertEqual(res.status_code, 200)
                parsed = json.loads(res.json()["content"][0]["text"])
                self.assertEqual(parsed["status"], "draft")
            finally:
                mcp_server.DB_PATH = prev_path

    def test_10_removed_core_brain_tools_and_error_mapping(self):
        """Verifies removed core_brain tools, unknown tenants, and unexpected errors map cleanly."""
        for tool_name in ("get_magic_insights", "record_voice_transaction", "get_supplier_mandi_arbitrage"):
            res = self._call_tool(tool_name)
            self.assertEqual(res.status_code, 403)

        unknown_tenant_res = self._call_tool("get_inventory_summary", tenant_id="unknown_shop")
        self.assertEqual(unknown_tenant_res.status_code, 403)

        with patch.object(mcp_server, "execute_mcp_tool", side_effect=RuntimeError("boom")):
            res_500 = self._call_tool("get_compliance_deadlines")
            self.assertEqual(res_500.status_code, 500)

    def test_11_gst_state_codes_and_invoice_validation(self):
        """Verifies all 38 Indian GST state/UT codes, invoice tax calculations, and GSTR-2B reconciliation."""
        self.assertEqual(len(compliance_rules.STATE_CODES), 38)
        for code in [f"{i:02d}" for i in range(1, 39)]:
            self.assertIn(code, compliance_rules.STATE_CODES)

        res = self._call_tool(
            "validate_gst_invoice",
            {
                "supplier_gstin": "22AAAAA0000A1Z5",
                "recipient_gstin": "38BBBBB1111B1Z2",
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

        g2b_res = self._call_tool(
            "reconcile_gstr2b",
            {
                "purchase_register": [
                    {
                        "supplier_gstin": "32AAAAA0000A1Z5",
                        "invoice_number": "INV-1",
                        "taxable_value": 500.0,
                        "tax_amount": 90.0,
                    }
                ],
                "gstr2b_records": [
                    {
                        "supplier_gstin": "32AAAAA0000A1Z5",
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

    def test_12_compliance_calendar_honors_and_validates_financial_year(self):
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


if __name__ == "__main__":
    unittest.main()
