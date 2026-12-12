"""
Unit tests for DukaanMitra MCP Operational Loop tools:
- list_operational_loops
- trigger_operational_loop
- pause_operational_loop
Verifies tenant isolation, 5-tier RBAC role checks, guardrails, and idempotency.
"""

import base64
import hashlib
import hmac
import json
import os
import sys
import tempfile
import time
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO_ROOT)

from fastapi.testclient import TestClient
import mcp_server
from main import app

TEST_SECRET = "test-operational-loops-mcp-secret-2026"


def make_signed_headers(
    uid: str = "u_loop_actor",
    role: str = "super_admin",
    tenant_id: str = "store_alpha",
    human_approved: bool = False,
) -> dict:
    payload = {
        "uid": uid,
        "role": role,
        "tenant_id": tenant_id,
        "human_approved": human_approved,
        "exp": int(time.time()) + 300,
    }
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    encoded = base64.urlsafe_b64encode(raw).decode("utf-8").rstrip("=")
    sig = hmac.new(TEST_SECRET.encode("utf-8"), encoded.encode("utf-8"), hashlib.sha256).hexdigest()
    return {
        "x-mcp-context": encoded,
        "x-mcp-signature": sig,
    }


def make_ctx(
    tenant_id: str = "store_alpha",
    role: str = "client",
    uid: str = "u_loop_actor",
    human_approved: bool = False,
) -> mcp_server.VerifiedMcpContext:
    return mcp_server.VerifiedMcpContext(
        uid=uid,
        role=role,
        tenant_id=tenant_id,
        human_approved=human_approved,
    )


class TestOperationalLoopMcpTools(unittest.TestCase):
    def setUp(self):
        self.tmp_db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self.tmp_db.close()
        self._orig_db_path = mcp_server.DB_PATH
        self._orig_secret_env = os.environ.get("MCP_GATEWAY_SECRET")
        self._orig_secret_mod = mcp_server.MCP_GATEWAY_SECRET

        mcp_server.DB_PATH = self.tmp_db.name
        mcp_server.MCP_GATEWAY_SECRET = TEST_SECRET
        os.environ["MCP_GATEWAY_SECRET"] = TEST_SECRET
        os.environ.pop("CORE_ENGINE_URL", None)
        mcp_server._RATE_BUCKETS.clear()

        with mcp_server.get_db() as conn:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS businesses (id TEXT PRIMARY KEY, name TEXT)"
            )
            conn.execute(
                "INSERT INTO businesses (id, name) VALUES (?, ?)",
                ("store_alpha", "Sharma Kirana"),
            )
            conn.execute(
                "INSERT INTO businesses (id, name) VALUES (?, ?)",
                ("store_beta", "Verma General Store"),
            )
            mcp_server._ensure_loop_tables(conn)
            conn.execute(
                """INSERT INTO operational_loops
                   (id, business_id, name, role_scope, domain, cron_expression, schedule_label, status, webhook_url, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    "loop_fin_1",
                    "store_alpha",
                    "Hinglish Khata Daily Recon",
                    "finance",
                    "finance",
                    "0 21 * * *",
                    "Daily 21:00 IST",
                    "ACTIVE",
                    "https://hooks.n8n.dukaanops.in/khata-recon",
                    "2026-12-11T00:00:00Z",
                ),
            )
            conn.execute(
                """INSERT INTO operational_loops
                   (id, business_id, name, role_scope, domain, cron_expression, schedule_label, status, webhook_url, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    "loop_merch_1",
                    "store_alpha",
                    "Low-Stock Reorder Draft",
                    "client",
                    "merchant",
                    "0 */6 * * *",
                    "Every 6 hours",
                    "ACTIVE",
                    "https://hooks.n8n.dukaanops.in/reorder-draft",
                    "2026-12-11T00:00:00Z",
                ),
            )
            conn.commit()

        self.client = TestClient(app)

    def tearDown(self):
        mcp_server.DB_PATH = self._orig_db_path
        mcp_server.MCP_GATEWAY_SECRET = self._orig_secret_mod
        if self._orig_secret_env is None:
            os.environ.pop("MCP_GATEWAY_SECRET", None)
        else:
            os.environ["MCP_GATEWAY_SECRET"] = self._orig_secret_env
        mcp_server._RATE_BUCKETS.clear()
        try:
            os.unlink(self.tmp_db.name)
        except OSError:
            pass

    def test_01_tools_registered_in_mcp_list(self):
        res = self.client.get(
            "/api/v1/mcp/tools/list",
            headers=make_signed_headers(role="super_admin"),
        )
        self.assertEqual(res.status_code, 200)
        tool_names = [t["name"] for t in res.json()["tools"]]
        self.assertIn("list_operational_loops", tool_names)
        self.assertIn("trigger_operational_loop", tool_names)
        self.assertIn("pause_operational_loop", tool_names)

    def test_02_list_loops_respects_role_scope(self):
        fin_res = mcp_server.execute_mcp_tool(
            "list_operational_loops",
            {},
            context=make_ctx(tenant_id="store_alpha", role="finance"),
        )
        self.assertEqual(fin_res["count"], 1)
        self.assertEqual(fin_res["loops"][0]["id"], "loop_fin_1")

        client_res = mcp_server.execute_mcp_tool(
            "list_operational_loops",
            {},
            context=make_ctx(tenant_id="store_alpha", role="client"),
        )
        self.assertEqual(client_res["count"], 1)
        self.assertEqual(client_res["loops"][0]["id"], "loop_merch_1")

        admin_res = mcp_server.execute_mcp_tool(
            "list_operational_loops",
            {},
            context=make_ctx(tenant_id="store_alpha", role="super_admin"),
        )
        self.assertEqual(admin_res["count"], 2)

    def test_03_tenant_isolation_and_cross_domain_rbac_denied(self):
        # Non-existent tenant rejected
        with self.assertRaises(mcp_server.SecurityPolicyException):
            mcp_server.execute_mcp_tool(
                "list_operational_loops",
                {},
                context=make_ctx(tenant_id="unknown_store", role="client"),
            )

        # Client role cannot trigger finance loop
        with self.assertRaises(mcp_server.SecurityPolicyException):
            mcp_server.execute_mcp_tool(
                "trigger_operational_loop",
                {"loop_id": "loop_fin_1"},
                context=make_ctx(tenant_id="store_alpha", role="client"),
            )

        # Cross-tenant client (store_beta) cannot pause store_alpha's merchant loop
        with self.assertRaises(mcp_server.SecurityPolicyException):
            mcp_server.execute_mcp_tool(
                "pause_operational_loop",
                {"loop_id": "loop_merch_1"},
                context=make_ctx(tenant_id="store_beta", role="client"),
            )

        # Invalid role rejected
        with self.assertRaises(mcp_server.SecurityPolicyException):
            mcp_server.execute_mcp_tool(
                "list_operational_loops",
                {},
                context=make_ctx(tenant_id="store_alpha", role="anonymous_hacker"),
            )

        # Forged tenant_id / actor_role override in arguments rejected
        with self.assertRaises(mcp_server.SecurityPolicyException):
            mcp_server.execute_mcp_tool(
                "list_operational_loops",
                {"tenant_id": "store_beta", "actor_role": "super_admin"},
                context=make_ctx(tenant_id="store_alpha", role="client"),
            )

    def test_04_trigger_guardrail_and_idempotency(self):
        client_ctx = make_ctx(tenant_id="store_alpha", role="client")

        # Unapproved direct WhatsApp broadcast blocked by guardrail
        blocked = mcp_server.execute_mcp_tool(
            "trigger_operational_loop",
            {
                "loop_id": "loop_merch_1",
                "idempotency_key": "idem_blocked_1",
                "requested_action": "direct_whatsapp_broadcast",
            },
            context=client_ctx,
        )
        self.assertFalse(blocked["success"])
        self.assertEqual(blocked["status"], "BLOCKED_BY_GUARDRAIL")

        # Authorized trigger succeeds and deduplicates on retry
        first = mcp_server.execute_mcp_tool(
            "trigger_operational_loop",
            {
                "loop_id": "loop_merch_1",
                "idempotency_key": "idem_ok_1",
                "payload": {"sku": "AMUL-500"},
            },
            context=client_ctx,
        )
        self.assertTrue(first["success"])
        self.assertEqual(first["run"]["status"], "COMPLETED")

        retry = mcp_server.execute_mcp_tool(
            "trigger_operational_loop",
            {
                "loop_id": "loop_merch_1",
                "idempotency_key": "idem_ok_1",
            },
            context=client_ctx,
        )
        self.assertTrue(retry["deduplicated"])
        self.assertEqual(retry["run"]["id"], first["run"]["id"])

    def test_05_pause_loop_via_http_endpoint(self):
        res = self.client.post(
            "/api/v1/mcp/tools/call",
            json={
                "tool_name": "pause_operational_loop",
                "arguments": {
                    "loop_id": "loop_fin_1",
                    "reason": "Founder halted failing loop",
                },
            },
            headers=make_signed_headers(
                uid="u_founder", role="super_admin", tenant_id="store_alpha"
            ),
        )
        self.assertEqual(res.status_code, 200)
        body = res.json()
        self.assertNotIn("isError", body)
        parsed = json.loads(body["content"][0]["text"])
        self.assertTrue(parsed["success"])
        self.assertEqual(parsed["status"], "PAUSED")


if __name__ == "__main__":
    unittest.main()
