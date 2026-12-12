"""
Regression tests ensuring stateless MCP tools, unauthorized role/approval checks,
invalid approval parameters, and unknown tool names do not open SQLite, while
stateful tools retain tenant isolation and hardened gateway semantics.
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
from unittest.mock import patch

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

import mcp_server
from mcp_server import (
    McpToolCallRequest,
    SecurityPolicyException,
    VerifiedMcpContext,
    call_mcp_tool,
    execute_mcp_tool,
)

TEST_SECRET = "test-stateless-gateway-secret-0123456789"


def _make_signed_headers(
    uid: str = "u_owner",
    role: str = "owner",
    tenant_id: str = "biz_valid",
    human_approved: bool = False,
) -> tuple[str, str]:
    payload = {
        "uid": uid,
        "role": role,
        "tenant_id": tenant_id,
        "exp": int(time.time()) + 300,
        "human_approved": human_approved,
    }
    encoded = (
        base64.urlsafe_b64encode(json.dumps(payload).encode("utf-8"))
        .decode("utf-8")
        .rstrip("=")
    )
    signature = hmac.new(
        TEST_SECRET.encode("utf-8"),
        encoded.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return encoded, signature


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
            created_by TEXT,
            created_at TEXT NOT NULL
        );
        CREATE TABLE audit_log (
            id TEXT PRIMARY KEY,
            business_id TEXT NOT NULL,
            actor_id TEXT,
            action TEXT NOT NULL,
            entity_type TEXT NOT NULL,
            entity_id TEXT NOT NULL,
            details_json TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE ledger_entries (
            id TEXT PRIMARY KEY,
            business_id TEXT NOT NULL,
            customer_id TEXT,
            entry_type TEXT NOT NULL CHECK(entry_type IN ('debit', 'credit')),
            amount REAL NOT NULL,
            notes TEXT,
            created_by TEXT,
            created_at TEXT NOT NULL
        );
        INSERT INTO businesses (id, name) VALUES ('biz_valid', 'Sharma Kirana');
        INSERT INTO products (id, business_id, name, sku, quantity, reorder_level, cost_price, selling_price)
        VALUES
            ('prod_1', 'biz_valid', 'Toor Dal 1kg', 'DAL-1KG', 5, 10, 120.0, 150.0),
            ('prod_2', 'biz_valid', 'Rice 5kg', 'RICE-5KG', 25, 10, 300.0, 360.0);
        INSERT INTO purchase_orders (id, business_id, supplier_name, items_json, total_amount, status, created_by, created_at)
        VALUES ('po_existing', 'biz_valid', 'Metro Wholesale', '[]', 2400.0, 'draft', 'u_maker', '2026-01-01T00:00:00+00:00');
        """
    )
    conn.commit()
    conn.close()


class TestStatelessMcpDispatch(unittest.TestCase):
    def setUp(self):
        self._orig_db_path = mcp_server.DB_PATH
        self._orig_secret = mcp_server.MCP_GATEWAY_SECRET
        self._orig_env_secret = os.environ.get("MCP_GATEWAY_SECRET")
        mcp_server.MCP_GATEWAY_SECRET = TEST_SECRET
        os.environ["MCP_GATEWAY_SECRET"] = TEST_SECRET
        mcp_server._RATE_BUCKETS.clear()

    def tearDown(self):
        mcp_server.DB_PATH = self._orig_db_path
        mcp_server.MCP_GATEWAY_SECRET = self._orig_secret
        if self._orig_env_secret is None:
            os.environ.pop("MCP_GATEWAY_SECRET", None)
        else:
            os.environ["MCP_GATEWAY_SECRET"] = self._orig_env_secret
        mcp_server._RATE_BUCKETS.clear()

    def test_get_compliance_deadlines_skips_db_and_works_when_unwritable(self):
        ctx = VerifiedMcpContext(uid="u_owner", role="owner", tenant_id="unknown_tenant")
        with tempfile.TemporaryDirectory() as tmpdir:
            nonexistent_db = os.path.join(tmpdir, "never_created.db")
            mcp_server.DB_PATH = nonexistent_db

            with patch.object(mcp_server, "get_db", side_effect=AssertionError("get_db must not be called")):
                res = execute_mcp_tool(
                    "get_compliance_deadlines",
                    {"financial_year": "2026-27"},
                    context=ctx,
                )

            self.assertEqual(res["financial_year"], "2026-27")
            self.assertIsInstance(res["obligations"], list)
            self.assertGreater(len(res["obligations"]), 0)
            self.assertFalse(os.path.exists(nonexistent_db))

            mcp_server.DB_PATH = os.path.join(tmpdir, "missing_parent", "unwritable.db")
            res_unwritable = execute_mcp_tool("get_compliance_deadlines", {}, context=ctx)
            self.assertEqual(res_unwritable["financial_year"], "2026-27")

    def test_validate_gst_invoice_skips_db_and_preserves_key_errors(self):
        ctx = VerifiedMcpContext(uid="u_owner", role="owner", tenant_id="unknown_tenant")
        with tempfile.TemporaryDirectory() as tmpdir:
            nonexistent_db = os.path.join(tmpdir, "never_created.db")
            mcp_server.DB_PATH = nonexistent_db

            valid_args = {
                "supplier_gstin": "27AABCU9603R1ZM",
                "recipient_gstin": "29AABCU9603R1ZK",
                "taxable_value": 1000.0,
                "gst_rate": 18.0,
            }

            with patch.object(mcp_server, "get_db", side_effect=AssertionError("get_db must not be called")):
                res = execute_mcp_tool("validate_gst_invoice", valid_args, context=ctx)

            self.assertTrue(res["valid"])
            self.assertTrue(res["tax_breakdown"]["is_interstate"])
            self.assertEqual(res["tax_breakdown"]["igst_amount"], 180.0)
            self.assertFalse(os.path.exists(nonexistent_db))

            # Unwritable DB_PATH still succeeds
            mcp_server.DB_PATH = os.path.join(tmpdir, "missing_parent", "unwritable.db")
            res_unwritable = execute_mcp_tool("validate_gst_invoice", valid_args, context=ctx)
            self.assertTrue(res_unwritable["valid"])

            # Invalid GSTIN returns structured error without touching DB
            with patch.object(mcp_server, "get_db", side_effect=AssertionError("get_db must not be called")):
                bad_res = execute_mcp_tool(
                    "validate_gst_invoice",
                    {**valid_args, "supplier_gstin": "INVALID"},
                    context=ctx,
                )
            self.assertFalse(bad_res["valid"])
            self.assertIn("Supplier GSTIN error", bad_res["error"])

            # Missing required arguments still raise KeyError without touching DB
            with patch.object(mcp_server, "get_db", side_effect=AssertionError("get_db must not be called")):
                with self.assertRaises(KeyError):
                    execute_mcp_tool(
                        "validate_gst_invoice",
                        {"supplier_gstin": "27AABCU9603R1ZM"},
                        context=ctx,
                    )

    def test_reconcile_gstr2b_skips_db_and_works_when_unwritable(self):
        owner_ctx = VerifiedMcpContext(uid="u_owner", role="owner", tenant_id="unknown_tenant")
        staff_ctx = VerifiedMcpContext(uid="u_staff", role="staff", tenant_id="unknown_tenant")
        with tempfile.TemporaryDirectory() as tmpdir:
            nonexistent_db = os.path.join(tmpdir, "never_created.db")
            mcp_server.DB_PATH = nonexistent_db

            args = {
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
                res = execute_mcp_tool("reconcile_gstr2b", args, context=owner_ctx)

            self.assertEqual(res["summary"]["matched_count"], 1)
            self.assertEqual(res["summary"]["missing_in_2b_count"], 0)
            self.assertFalse(os.path.exists(nonexistent_db))

            # Staff role is still rejected by RBAC before opening SQLite
            with patch.object(mcp_server, "get_db", side_effect=AssertionError("get_db must not be called")):
                with self.assertRaises(SecurityPolicyException) as err_ctx:
                    execute_mcp_tool("reconcile_gstr2b", args, context=staff_ctx)
            self.assertEqual(err_ctx.exception.status_code, 403)

            mcp_server.DB_PATH = os.path.join(tmpdir, "missing_parent", "unwritable.db")
            res_unwritable = execute_mcp_tool("reconcile_gstr2b", args, context=owner_ctx)
            self.assertEqual(res_unwritable["summary"]["matched_count"], 1)

    def test_rejected_approval_checks_skip_db_and_work_when_unwritable(self):
        staff_ctx = VerifiedMcpContext(uid="u_staff", role="staff", tenant_id="unknown_tenant", human_approved=True)
        unapproved_owner = VerifiedMcpContext(uid="u_owner", role="owner", tenant_id="unknown_tenant", human_approved=False)
        approved_owner = VerifiedMcpContext(uid="u_owner", role="owner", tenant_id="unknown_tenant", human_approved=True)

        with tempfile.TemporaryDirectory() as tmpdir:
            nonexistent_db = os.path.join(tmpdir, "never_created.db")
            mcp_server.DB_PATH = nonexistent_db

            args = {"order_id": "po_existing", "action": "approve"}

            # 1. Unauthorized role rejected before DB
            with patch.object(mcp_server, "get_db", side_effect=AssertionError("get_db must not be called")):
                with self.assertRaises(SecurityPolicyException) as err_ctx:
                    execute_mcp_tool("approve_purchase_order", args, context=staff_ctx)
            self.assertEqual(err_ctx.exception.status_code, 403)

            # 2. Missing human approval returns approval_required before DB
            with patch.object(mcp_server, "get_db", side_effect=AssertionError("get_db must not be called")):
                pending = execute_mcp_tool("approve_purchase_order", args, context=unapproved_owner)
            self.assertEqual(pending["status"], "approval_required")

            # 3. Invalid approval action/order_id rejected with 400 before DB
            with patch.object(mcp_server, "get_db", side_effect=AssertionError("get_db must not be called")):
                with self.assertRaises(SecurityPolicyException) as bad_ctx:
                    execute_mcp_tool(
                        "approve_purchase_order",
                        {"order_id": "po_existing", "action": "invalid_action"},
                        context=approved_owner,
                    )
            self.assertEqual(bad_ctx.exception.status_code, 400)
            self.assertFalse(os.path.exists(nonexistent_db))

            # Unwritable DB_PATH still works for pre-DB rejections
            mcp_server.DB_PATH = os.path.join(tmpdir, "missing_parent", "unwritable.db")
            pending_unwritable = execute_mcp_tool("approve_purchase_order", args, context=unapproved_owner)
            self.assertEqual(pending_unwritable["status"], "approval_required")

    def test_unknown_tool_raises_security_policy_exception_without_opening_db(self):
        ctx = VerifiedMcpContext(uid="u_owner", role="owner", tenant_id="biz_valid")
        with tempfile.TemporaryDirectory() as tmpdir:
            nonexistent_db = os.path.join(tmpdir, "never_created.db")
            mcp_server.DB_PATH = nonexistent_db

            with patch.object(mcp_server, "get_db", side_effect=AssertionError("get_db must not be called")):
                with self.assertRaises(SecurityPolicyException) as err_ctx:
                    execute_mcp_tool("nonexistent_tool", {}, context=ctx)

            self.assertEqual(err_ctx.exception.status_code, 403)
            self.assertIn("nonexistent_tool", str(err_ctx.exception))
            self.assertFalse(os.path.exists(nonexistent_db))

    def test_http_gateway_call_mcp_tool_stateless_does_not_touch_db(self):
        encoded_ctx, signature = _make_signed_headers(
            uid="u_owner",
            role="owner",
            tenant_id="unknown_tenant",
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            mcp_server.DB_PATH = os.path.join(tmpdir, "missing_parent", "unwritable.db")
            req = McpToolCallRequest(
                tool_name="get_compliance_deadlines",
                arguments={"financial_year": "2026-27"},
            )
            with patch.object(mcp_server, "get_db", side_effect=AssertionError("get_db must not be called")):
                resp = call_mcp_tool(
                    req,
                    x_mcp_context=encoded_ctx,
                    x_mcp_signature=signature,
                    idempotency_key=None,
                )

            self.assertNotIn("isError", resp)
            payload = json.loads(resp["content"][0]["text"])
            self.assertEqual(payload["financial_year"], "2026-27")

    def test_stateful_tools_enforce_tenant_isolation(self):
        unknown_ctx = VerifiedMcpContext(
            uid="u_owner",
            role="owner",
            tenant_id="biz_unknown",
            human_approved=True,
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "stateful.db")
            _create_stateful_db(db_path)
            mcp_server.DB_PATH = db_path

            stateful_calls = [
                ("get_inventory_summary", {}),
                ("detect_stockout_risk", {}),
                (
                    "create_purchase_order_draft",
                    {
                        "supplier_name": "Metro",
                        "items": [{"product_id": "prod_1", "quantity": 5, "unit_cost": 100.0}],
                    },
                ),
                (
                    "approve_purchase_order",
                    {"order_id": "po_existing", "action": "approve"},
                ),
                ("get_magic_insights", {}),
                ("record_voice_transaction", {"voice_text": "Sharma ji ne 500 jama kiye"}),
                ("get_supplier_mandi_arbitrage", {}),
            ]

            for tool_name, args in stateful_calls:
                with self.subTest(tool_name=tool_name):
                    with patch.object(
                        mcp_server,
                        "verify_tenant_access",
                        wraps=mcp_server.verify_tenant_access,
                    ) as mock_verify:
                        with self.assertRaises(SecurityPolicyException) as err_ctx:
                            execute_mcp_tool(tool_name, args, context=unknown_ctx)
                        self.assertEqual(err_ctx.exception.status_code, 403)
                        mock_verify.assert_called_once()

    def test_stateful_tools_succeed_for_valid_tenant(self):
        manager_ctx = VerifiedMcpContext(
            uid="u_manager",
            role="manager",
            tenant_id="biz_valid",
            human_approved=True,
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "stateful.db")
            _create_stateful_db(db_path)
            mcp_server.DB_PATH = db_path

            inv = execute_mcp_tool("get_inventory_summary", {}, context=manager_ctx)
            self.assertEqual(inv["total_products"], 2)
            self.assertEqual(inv["total_valuation"], 8100.0)

            risks = execute_mcp_tool("detect_stockout_risk", {}, context=manager_ctx)
            self.assertEqual(risks["at_risk_count"], 1)
            self.assertEqual(risks["items_at_risk"][0]["product_id"], "prod_1")

            draft = execute_mcp_tool(
                "create_purchase_order_draft",
                {
                    "supplier_name": "Metro Wholesale",
                    "items": [{"product_id": "prod_1", "quantity": 10, "unit_cost": 120.0}],
                },
                context=manager_ctx,
            )
            self.assertEqual(draft["status"], "draft")
            self.assertEqual(draft["total_amount"], 1200.0)

            approver_ctx = VerifiedMcpContext(
                uid="u_finance",
                role="finance",
                tenant_id="biz_valid",
                human_approved=True,
            )
            approved = execute_mcp_tool(
                "approve_purchase_order",
                {"order_id": "po_existing", "action": "approve"},
                context=approver_ctx,
            )
            self.assertTrue(approved["success"])
            self.assertEqual(approved["status"], "approved")
            self.assertEqual(approved["approved_by_role"], "finance")
            self.assertEqual(approved["approved_by_uid"], "u_finance")


if __name__ == "__main__":
    unittest.main()
