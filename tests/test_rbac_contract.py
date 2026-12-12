"""
Tests for canonical five-tier RBAC enforcement, maker-checker approval controls,
and phase-two legacy alias cutoff in dukaanmitra-mcp.
"""

import os
import sqlite3
import sys
import tempfile
import unittest
from datetime import datetime, timezone

MCP_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if MCP_DIR not in sys.path:
    sys.path.insert(0, MCP_DIR)

import mcp_server
import rbac_contract


class TestMcpRbacContract(unittest.TestCase):
    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self._orig_db = mcp_server.DB_PATH
        mcp_server.DB_PATH = os.path.join(self._tmpdir.name, "mcp_test.db")
        conn = mcp_server.get_db()
        conn.executescript("""
            CREATE TABLE businesses(
              id TEXT PRIMARY KEY, name TEXT NOT NULL, kind TEXT NOT NULL,
              currency TEXT NOT NULL DEFAULT 'INR', created_at TEXT NOT NULL
            );
            CREATE TABLE purchase_orders(
              id TEXT PRIMARY KEY, business_id TEXT NOT NULL, supplier_name TEXT NOT NULL,
              items_json TEXT NOT NULL, total_amount REAL NOT NULL,
              status TEXT NOT NULL, created_at TEXT NOT NULL
            );
            CREATE TABLE audit_log(
              id TEXT PRIMARY KEY, business_id TEXT NOT NULL, actor_id TEXT,
              action TEXT NOT NULL, entity_type TEXT NOT NULL, entity_id TEXT,
              details_json TEXT NOT NULL DEFAULT '{}', created_at TEXT NOT NULL
            );
        """)
        now_iso = datetime.now(timezone.utc).isoformat()
        conn.execute(
            "INSERT INTO businesses VALUES(?,?,?,?,?)",
            ("tenant_a", "Sharma Kirana", "retail", "INR", now_iso),
        )
        conn.commit()
        conn.close()

    def tearDown(self):
        os.environ.pop("RBAC_ALLOW_LEGACY_ALIASES", None)
        mcp_server.DB_PATH = self._orig_db
        self._tmpdir.cleanup()

    def test_01_contract_checksum_valid(self):
        self.assertTrue(rbac_contract.verify_contract_checksum())

    def test_02_verify_tenant_access_five_tier_roles(self):
        with mcp_server.get_db() as conn:
            for role in ("super_admin", "sales_rep", "delivery_lead", "finance", "client"):
                resolved = mcp_server.verify_tenant_access(conn, "tenant_a", actor_role=role)
                self.assertEqual(resolved, role)

            with self.assertRaises(mcp_server.SecurityPolicyException):
                mcp_server.verify_tenant_access(conn, "tenant_a", actor_role="unknown_role")

            with self.assertRaises(mcp_server.SecurityPolicyException):
                mcp_server.verify_tenant_access(conn, "nonexistent_tenant", actor_role="client")

    def test_03_purchase_order_draft_and_maker_checker_approval(self):
        # Client creates draft PO
        draft = mcp_server.execute_mcp_tool(
            "create_purchase_order_draft",
            {
                "tenant_id": "tenant_a",
                "actor_id": "usr_client_1",
                "actor_role": "client",
                "supplier_name": "Metro Wholesale",
                "items": [{"product_id": "p1", "quantity": 10, "unit_cost": 50}],
            },
        )
        order_id = draft["order_id"]
        self.assertEqual(draft["status"], "draft")

        # sales_rep and delivery_lead cannot approve PO
        for forbidden_role in ("sales_rep", "delivery_lead", "bot", "system"):
            with self.assertRaises(mcp_server.SecurityPolicyException):
                mcp_server.execute_mcp_tool(
                    "approve_purchase_order",
                    {
                        "tenant_id": "tenant_a",
                        "order_id": order_id,
                        "action": "approve",
                        "approver_role": forbidden_role,
                        "approver_id": "usr_other",
                    },
                )

        # Client cannot self-approve their own draft PO
        with self.assertRaises(mcp_server.SecurityPolicyException):
            mcp_server.execute_mcp_tool(
                "approve_purchase_order",
                {
                    "tenant_id": "tenant_a",
                    "order_id": order_id,
                    "action": "approve",
                    "approver_role": "client",
                    "approver_id": "usr_client_1",
                },
            )

        # Finance approves cleanly
        approved = mcp_server.execute_mcp_tool(
            "approve_purchase_order",
            {
                "tenant_id": "tenant_a",
                "order_id": order_id,
                "action": "approve",
                "approver_role": "finance",
                "approver_id": "usr_finance_1",
            },
        )
        self.assertTrue(approved["success"])
        self.assertEqual(approved["status"], "approved")
        self.assertEqual(approved["approved_by_role"], "finance")

    def test_04_phase_two_alias_flag_disables_legacy_roles(self):
        os.environ["RBAC_ALLOW_LEGACY_ALIASES"] = "false"
        with mcp_server.get_db() as conn:
            for legacy in ("owner", "manager", "staff", "viewer", "franchise_admin"):
                with self.assertRaises(mcp_server.SecurityPolicyException):
                    mcp_server.verify_tenant_access(conn, "tenant_a", actor_role=legacy)


if __name__ == "__main__":
    unittest.main()
