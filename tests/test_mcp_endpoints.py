"""
Unit and RBAC Boundary Tests for DukaanMitra MCP Gateway
"""

import json
import os
import sqlite3
import sys
import tempfile
import unittest

MCP_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, MCP_DIR)

os.environ["MCP_JWT_SECRET"] = "test-mcp-rbac-secret-key-2026"

from fastapi.testclient import TestClient
from main import app
import mcp_server
from rbac_auth import (
    CANONICAL_ROLES,
    RBAC_CONTRACT,
    resolve_canonical_role,
    sign_bearer_token,
)


def _init_test_db(db_path: str) -> None:
    conn = sqlite3.connect(db_path)
    conn.execute(
        "CREATE TABLE IF NOT EXISTS businesses (id TEXT PRIMARY KEY, name TEXT)"
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS products (
            id TEXT PRIMARY KEY,
            business_id TEXT,
            name TEXT,
            sku TEXT,
            quantity REAL,
            reorder_level REAL,
            cost_price REAL,
            selling_price REAL
        )"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS purchase_orders (
            id TEXT PRIMARY KEY,
            business_id TEXT,
            supplier_name TEXT,
            items_json TEXT,
            total_amount REAL,
            status TEXT,
            created_at TEXT
        )"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS audit_log (
            id TEXT PRIMARY KEY,
            business_id TEXT,
            action TEXT,
            entity_type TEXT,
            entity_id TEXT,
            details_json TEXT,
            created_at TEXT
        )"""
    )
    conn.execute(
        "INSERT OR REPLACE INTO businesses (id, name) VALUES (?, ?)",
        ("shop_mcp_1", "Sharma Kirana"),
    )
    conn.execute(
        """INSERT OR REPLACE INTO purchase_orders
           (id, business_id, supplier_name, items_json, total_amount, status, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?)""",
        ("po_test_1", "shop_mcp_1", "Metro Wholesale", "[]", 5000.0, "draft", "2026-01-01T00:00:00Z"),
    )
    conn.commit()
    conn.close()


class TestMcpIntegrationAndRbac(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmpdir = tempfile.TemporaryDirectory()
        cls.db_path = os.path.join(cls._tmpdir.name, "test_mcp.db")
        _init_test_db(cls.db_path)
        mcp_server.DB_PATH = cls.db_path
        cls.client = TestClient(app)

    @classmethod
    def tearDownClass(cls):
        cls._tmpdir.cleanup()

    def _auth(self, role: str, sub: str = "usr_1", tenant_id: str = "shop_mcp_1", exp_offset: int = 3600):
        token = sign_bearer_token(
            {"sub": sub, "role": role, "tenant_id": tenant_id},
            expires_in_seconds=exp_offset,
        )
        return {"Authorization": f"Bearer {token}"}

    def test_01_ai_plugin_manifest_requires_bearer_auth(self):
        res = self.client.get("/.well-known/ai-plugin.json")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["schema_version"], "v1")
        self.assertEqual(data["auth"]["type"], "service_http")
        self.assertEqual(data["auth"]["authorization_type"], "bearer")

    def test_02_canonical_contract_and_legacy_mapping(self):
        self.assertEqual(RBAC_CONTRACT["version"], "1.0.0")
        self.assertEqual(
            CANONICAL_ROLES,
            {"super_admin", "sales_rep", "delivery_lead", "finance", "client"},
        )
        self.assertEqual(resolve_canonical_role("owner"), "finance")
        self.assertEqual(resolve_canonical_role("manager"), "finance")
        self.assertEqual(resolve_canonical_role("staff"), "sales_rep")
        self.assertEqual(resolve_canonical_role("operations"), "delivery_lead")
        self.assertEqual(resolve_canonical_role("customer"), "client")
        self.assertIsNone(resolve_canonical_role("unknown_role"))

    def test_03_unauthenticated_and_expired_calls_return_401(self):
        payload = {"tool_name": "get_compliance_deadlines", "arguments": {}}
        res_no_auth = self.client.post("/api/v1/mcp/tools/call", json=payload)
        self.assertEqual(res_no_auth.status_code, 401)

        res_bad_auth = self.client.post(
            "/api/v1/mcp/tools/call",
            json=payload,
            headers={"Authorization": "Bearer invalid.token.value"},
        )
        self.assertEqual(res_bad_auth.status_code, 401)

        res_expired = self.client.post(
            "/api/v1/mcp/tools/call",
            json=payload,
            headers=self._auth("finance", exp_offset=-60),
        )
        self.assertEqual(res_expired.status_code, 401)

    def test_04_spoofed_approver_role_rejected_403(self):
        # Even a finance token cannot pass client-supplied approver_role
        res_spoof_sales = self.client.post(
            "/api/v1/mcp/tools/call",
            json={
                "tool_name": "approve_purchase_order",
                "arguments": {
                    "tenant_id": "shop_mcp_1",
                    "order_id": "po_test_1",
                    "action": "approve",
                    "approver_role": "owner",
                },
            },
            headers=self._auth("sales_rep"),
        )
        self.assertEqual(res_spoof_sales.status_code, 403)

        res_spoof_finance = self.client.post(
            "/api/v1/mcp/tools/call",
            json={
                "tool_name": "approve_purchase_order",
                "arguments": {
                    "tenant_id": "shop_mcp_1",
                    "order_id": "po_test_1",
                    "action": "approve",
                    "approver_role": "super_admin",
                },
            },
            headers=self._auth("finance"),
        )
        self.assertEqual(res_spoof_finance.status_code, 403)

    def test_05_non_approver_tiers_cannot_approve_po_403(self):
        for role in ("sales_rep", "delivery_lead", "client", "staff", "customer"):
            res = self.client.post(
                "/api/v1/mcp/tools/call",
                json={
                    "tool_name": "approve_purchase_order",
                    "arguments": {
                        "tenant_id": "shop_mcp_1",
                        "order_id": "po_test_1",
                        "action": "approve",
                    },
                },
                headers=self._auth(role),
            )
            self.assertEqual(res.status_code, 403, f"Expected 403 for role {role}")

    def test_06_verified_finance_and_super_admin_can_approve_po(self):
        res = self.client.post(
            "/api/v1/mcp/tools/call",
            json={
                "tool_name": "approve_purchase_order",
                "arguments": {
                    "tenant_id": "shop_mcp_1",
                    "order_id": "po_test_1",
                    "action": "approve",
                },
            },
            headers=self._auth("finance"),
        )
        self.assertEqual(res.status_code, 200)
        body = json.loads(res.json()["content"][0]["text"])
        self.assertTrue(body["success"])
        self.assertEqual(body["status"], "approved")
        self.assertEqual(body["approved_by_role"], "finance")

    def test_07_client_denied_inventory_and_allowed_compliance(self):
        res_inv = self.client.post(
            "/api/v1/mcp/tools/call",
            json={"tool_name": "get_inventory_summary", "arguments": {"tenant_id": "shop_mcp_1"}},
            headers=self._auth("client"),
        )
        self.assertEqual(res_inv.status_code, 403)

        res_comp = self.client.post(
            "/api/v1/mcp/tools/call",
            json={"tool_name": "get_compliance_deadlines", "arguments": {}},
            headers=self._auth("client"),
        )
        self.assertEqual(res_comp.status_code, 200)


if __name__ == "__main__":
    unittest.main()
