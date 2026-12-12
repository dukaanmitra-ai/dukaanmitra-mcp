"""
Unit tests for standalone DukaanMitra MCP (Model Context Protocol) Gateway.
Verifies bearer/signed authentication and delegation of record_voice_transaction
to the proposal-staging endpoint instead of committing directly.
"""

import base64
import hashlib
import hmac
import json
import os
import sys
import time
import unittest
from unittest.mock import MagicMock, patch

MCP_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, MCP_DIR)

from fastapi.testclient import TestClient
from main import app

TEST_MCP_SECRET = "test-standalone-mcp-secret"


def _signed_headers(tenant_id: str, role: str = "owner", bearer: str = "tok_test_123") -> dict:
    payload = {
        "uid": "usr_test_1",
        "role": role,
        "tenant_id": tenant_id,
        "human_approved": True,
        "exp": time.time() + 300,
    }
    encoded = base64.urlsafe_b64encode(json.dumps(payload).encode("utf-8")).decode("utf-8").rstrip("=")
    sig = hmac.new(TEST_MCP_SECRET.encode("utf-8"), encoded.encode("utf-8"), hashlib.sha256).hexdigest()
    return {
        "X-MCP-Context": encoded,
        "X-MCP-Signature": sig,
        "Authorization": f"Bearer {bearer}",
    }


class TestStandaloneMcpIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._prev_secret = os.environ.get("MCP_GATEWAY_SECRET")
        os.environ["MCP_GATEWAY_SECRET"] = TEST_MCP_SECRET
        cls.client = TestClient(app)

    @classmethod
    def tearDownClass(cls):
        if cls._prev_secret is None:
            os.environ.pop("MCP_GATEWAY_SECRET", None)
        else:
            os.environ["MCP_GATEWAY_SECRET"] = cls._prev_secret

    def test_01_ai_plugin_manifest_requires_bearer_auth(self):
        """Manifest must declare bearer authentication (never auth: none)."""
        res = self.client.get("/.well-known/ai-plugin.json")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["schema_version"], "v1")
        self.assertIn("dukaanmitra", data["name_for_model"])
        self.assertEqual(data["auth"]["type"], "service_http")
        self.assertEqual(data["auth"]["authorization_type"], "bearer")

    def test_02_mcp_tools_list_requires_authentication(self):
        """Unauthenticated calls must return 401; Bearer and signed calls succeed."""
        unauth = self.client.get("/api/v1/mcp/tools/list")
        self.assertEqual(unauth.status_code, 401)

        res = self.client.get(
            "/api/v1/mcp/tools/list",
            headers={"Authorization": "Bearer test_tok_123"},
        )
        self.assertEqual(res.status_code, 200)
        tool_names = [t["name"] for t in res.json()["tools"]]
        self.assertIn("get_inventory_summary", tool_names)
        self.assertIn("record_voice_transaction", tool_names)

    def test_03_record_voice_transaction_requires_auth_and_delegates_to_proposal_staging(self):
        """record_voice_transaction must reject unauthenticated calls and delegate to proposal staging."""
        payload = {
            "tool_name": "record_voice_transaction",
            "arguments": {
                "tenant_id": "test_store_mcp",
                "voice_text": "Sharma ji ne 500 jama karwaye",
            },
        }
        unauth = self.client.post("/api/v1/mcp/tools/call", json=payload)
        self.assertEqual(unauth.status_code, 401)

        fake_resp = MagicMock()
        fake_resp.status_code = 200
        fake_resp.json.return_value = {
            "status": "pending_approval",
            "proposal_id": "prop_delegated_001",
            "requires_approval": True,
            "reply": "Prastav tayyar hai: Sharma ji ne ₹500 jama karwaye. (Proposal ID: prop_delegated_001)",
        }

        with patch("mcp_server.requests.post", return_value=fake_resp) as mock_post:
            res = self.client.post(
                "/api/v1/mcp/tools/call",
                json=payload,
                headers=_signed_headers("signed_store_99", bearer="tok_valid_99"),
            )
            self.assertEqual(res.status_code, 200)
            data = res.json()
            self.assertIn("content", data)
            details = data["content"][0]["details"]
            self.assertEqual(details["status"], "pending_approval")
            self.assertEqual(details["proposal_id"], "prop_delegated_001")

            # Must delegate to signed tenant_id (ignoring client-supplied tenant_id) with Bearer header
            called_url = mock_post.call_args[0][0]
            self.assertTrue(called_url.endswith("/api/v1/core-brain/voice-bookkeeping/signed_store_99"))
            self.assertEqual(mock_post.call_args[1]["headers"]["Authorization"], "Bearer tok_valid_99")
            self.assertEqual(mock_post.call_args[1]["json"], {"voice_text": "Sharma ji ne 500 jama karwaye"})


if __name__ == "__main__":
    unittest.main()
