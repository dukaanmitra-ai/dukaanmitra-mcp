"""
Unit & RBAC Contract Tests for Standalone DukaanMitra MCP Gateway.
Verifies HMAC-signed server context, canonical 5-tier RBAC enforcement,
legacy role aliases, maker-checker approvals, and fail-closed security.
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

MCP_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, MCP_ROOT)

from fastapi.testclient import TestClient
from main import app
import mcp_server
from rbac_generated import CANONICAL_ROLES, LEGACY_ROLE_ALIASES, normalize_role

TEST_MCP_SECRET = "test-standalone-mcp-secret-ci"


def _init_test_db(db_path: str, tenant_id: str) -> None:
    conn = sqlite3.connect(db_path)
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS businesses (
            id TEXT PRIMARY KEY,
            name TEXT,
            type TEXT,
            currency TEXT,
            created_at TEXT
        );
        CREATE TABLE IF NOT EXISTS products (
            id TEXT PRIMARY KEY,
            business_id TEXT,
            name TEXT,
            sku TEXT,
            quantity REAL,
            reorder_level REAL,
            cost_price REAL,
            selling_price REAL
        );
        CREATE TABLE IF NOT EXISTS purchase_orders (
            id TEXT PRIMARY KEY,
            business_id TEXT,
            supplier_name TEXT,
            items_json TEXT,
            total_amount REAL,
            status TEXT,
            created_at TEXT
        );
        CREATE TABLE IF NOT EXISTS audit_log (
            id TEXT PRIMARY KEY,
            business_id TEXT,
            actor_id TEXT,
            action TEXT,
            entity_type TEXT,
            entity_id TEXT,
            details_json TEXT,
            created_at TEXT
        );
        """
    )
    conn.execute(
        "INSERT OR IGNORE INTO businesses VALUES(?,?,?,?,?)",
        (tenant_id, "Test MCP Kirana", "retail", "INR", "2026-01-01T00:00:00Z"),
    )
    conn.execute(
        "INSERT OR IGNORE INTO products VALUES(?,?,?,?,?,?,?,?)",
        ("prod_1", tenant_id, "Aashirvaad Atta 5kg", "SKU_ATTA_5", 4, 10, 220.0, 260.0),
    )
    conn.execute(
        "INSERT OR IGNORE INTO purchase_orders VALUES(?,?,?,?,?,?,?)",
        ("po_draft_001", tenant_id, "Sharma Distributors", "[]", 5000.0, "draft", "2026-01-01T00:00:00Z"),
    )
    conn.commit()
    conn.close()


def _signed_headers(
    tenant_id: str,
    role: str = "client",
    uid: str = "user_mcp_test",
    human_approved: bool = False,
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


class TestStandaloneMcpRbacContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._prev_secret = os.environ.get("MCP_GATEWAY_SECRET")
        cls._prev_db = os.environ.get("DUKAANMITRA_DB")
        cls._tmp_dir = tempfile.TemporaryDirectory()
        cls.db_path = os.path.join(cls._tmp_dir.name, "test_mcp.db")
        cls.tenant_id = "test_store_mcp"
        os.environ["MCP_GATEWAY_SECRET"] = TEST_MCP_SECRET
        os.environ["DUKAANMITRA_DB"] = cls.db_path
        mcp_server.DB_PATH = cls.db_path
        _init_test_db(cls.db_path, cls.tenant_id)
        cls.client = TestClient(app)

    @classmethod
    def tearDownClass(cls):
        if cls._prev_secret is None:
            os.environ.pop("MCP_GATEWAY_SECRET", None)
        else:
            os.environ["MCP_GATEWAY_SECRET"] = cls._prev_secret
        if cls._prev_db is None:
            os.environ.pop("DUKAANMITRA_DB", None)
        else:
            os.environ["DUKAANMITRA_DB"] = cls._prev_db
        cls._tmp_dir.cleanup()

    def setUp(self):
        mcp_server._RATE_BUCKETS.clear()

    def test_01_ai_plugin_manifest_requires_bearer_auth(self):
        res = self.client.get("/.well-known/ai-plugin.json")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["schema_version"], "v1")
        self.assertEqual(data["auth"]["type"], "service_http")
        self.assertEqual(data["auth"]["authorization_type"], "bearer")

    def test_02_unauthenticated_and_tampered_requests_rejected(self):
        self.assertEqual(self.client.get("/api/v1/mcp/tools/list").status_code, 401)
        self.assertEqual(
            self.client.post(
                "/api/v1/mcp/tools/call",
                json={"tool_name": "get_inventory_summary", "arguments": {}},
            ).status_code,
            401,
        )
        bad_sig = _signed_headers(self.tenant_id, role="super_admin", secret="wrong-secret")
        self.assertEqual(
            self.client.get("/api/v1/mcp/tools/list", headers=bad_sig).status_code,
            401,
        )
        expired = _signed_headers(self.tenant_id, role="super_admin", exp_offset=-10)
        self.assertEqual(
            self.client.get("/api/v1/mcp/tools/list", headers=expired).status_code,
            401,
        )

    def test_03_all_five_canonical_roles_accepted_and_unknown_rejected(self):
        self.assertEqual(
            CANONICAL_ROLES,
            frozenset({"super_admin", "sales_rep", "delivery_lead", "finance", "client"}),
        )
        for role in sorted(CANONICAL_ROLES):
            res = self.client.get(
                "/api/v1/mcp/tools/list",
                headers=_signed_headers(self.tenant_id, role=role),
            )
            self.assertEqual(res.status_code, 200, f"Canonical role '{role}' should be accepted")
            tool_names = [t["name"] for t in res.json()["tools"]]
            self.assertIn("get_inventory_summary", tool_names)

        # Fail-closed on unknown role
        unknown_res = self.client.get(
            "/api/v1/mcp/tools/list",
            headers=_signed_headers(self.tenant_id, role="hacker_admin"),
        )
        self.assertEqual(unknown_res.status_code, 403)

    def test_04_finance_reconciles_gstr2b_and_approves_po_but_blocked_from_shop_mutations(self):
        # Finance can call reconcile_gstr2b
        gstr_res = self.client.post(
            "/api/v1/mcp/tools/call",
            json={
                "tool_name": "reconcile_gstr2b",
                "arguments": {"purchase_register": [], "gstr2b_records": []},
            },
            headers=_signed_headers(self.tenant_id, role="finance"),
        )
        self.assertEqual(gstr_res.status_code, 200)

        # Finance can approve purchase order when human_approved=True
        po_res = self.client.post(
            "/api/v1/mcp/tools/call",
            json={
                "tool_name": "approve_purchase_order",
                "arguments": {"order_id": "po_draft_001", "action": "approve"},
            },
            headers=_signed_headers(self.tenant_id, role="finance", human_approved=True),
        )
        self.assertEqual(po_res.status_code, 200)
        parsed = json.loads(po_res.json()["content"][0]["text"])
        self.assertTrue(parsed["success"])
        self.assertEqual(parsed["approved_by_role"], "finance")

        # Finance is rejected from unauthorized shop mutation (create_purchase_order_draft)
        draft_res = self.client.post(
            "/api/v1/mcp/tools/call",
            json={
                "tool_name": "create_purchase_order_draft",
                "arguments": {
                    "supplier_name": "Test Supplier",
                    "items": [{"product_id": "prod_1", "quantity": 5, "unit_cost": 100}],
                },
            },
            headers=_signed_headers(self.tenant_id, role="finance"),
        )
        self.assertEqual(draft_res.status_code, 403)

    def test_05_super_admin_approves_po_and_rejects_forged_client_inputs(self):
        # Super admin can approve purchase order (previously blocked at L27 & L221)
        res = self.client.post(
            "/api/v1/mcp/tools/call",
            json={
                "tool_name": "approve_purchase_order",
                "arguments": {"order_id": "po_draft_001", "action": "approve"},
            },
            headers=_signed_headers(self.tenant_id, role="super_admin", human_approved=True),
        )
        self.assertEqual(res.status_code, 200)
        parsed = json.loads(res.json()["content"][0]["text"])
        self.assertTrue(parsed["success"])
        self.assertEqual(parsed["approved_by_role"], "super_admin")

        # Client-supplied approver_role and tenant_id are rejected
        forged_res = self.client.post(
            "/api/v1/mcp/tools/call",
            json={
                "tool_name": "approve_purchase_order",
                "arguments": {
                    "order_id": "po_draft_001",
                    "action": "approve",
                    "approver_role": "super_admin",
                    "tenant_id": "other_shop",
                },
            },
            headers=_signed_headers(self.tenant_id, role="client", human_approved=True),
        )
        self.assertEqual(forged_res.status_code, 403)

    def test_06_least_privilege_for_sales_rep_delivery_lead_and_legacy_aliases(self):
        # sales_rep cannot approve PO or reconcile GSTR-2B
        for tool in ("approve_purchase_order", "reconcile_gstr2b", "create_purchase_order_draft"):
            res = self.client.post(
                "/api/v1/mcp/tools/call",
                json={"tool_name": tool, "arguments": {}},
                headers=_signed_headers(self.tenant_id, role="sales_rep", human_approved=True),
            )
            self.assertEqual(res.status_code, 403, f"sales_rep must be denied {tool}")

        # delivery_lead can draft PO, cannot approve PO
        draft_ok = self.client.post(
            "/api/v1/mcp/tools/call",
            json={
                "tool_name": "create_purchase_order_draft",
                "arguments": {
                    "supplier_name": "Mandi Wholesale",
                    "items": [{"product_id": "prod_1", "quantity": 10, "unit_cost": 200}],
                },
            },
            headers=_signed_headers(self.tenant_id, role="delivery_lead"),
        )
        self.assertEqual(draft_ok.status_code, 200)

        approve_denied = self.client.post(
            "/api/v1/mcp/tools/call",
            json={
                "tool_name": "approve_purchase_order",
                "arguments": {"order_id": "po_draft_001", "action": "approve"},
            },
            headers=_signed_headers(self.tenant_id, role="delivery_lead", human_approved=True),
        )
        self.assertEqual(approve_denied.status_code, 403)

        # Legacy aliases normalize deterministically
        for alias, expected in LEGACY_ROLE_ALIASES.items():
            self.assertEqual(normalize_role(alias), expected)


if __name__ == "__main__":
    unittest.main()
