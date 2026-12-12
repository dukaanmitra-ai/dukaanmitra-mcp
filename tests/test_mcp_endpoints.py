"""
Unit tests for DukaanMitra MCP (Model Context Protocol) & External AI Integration
"""

import unittest
import os
import sys
import json

AI_SERVICES_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, AI_SERVICES_DIR)

from fastapi.testclient import TestClient
from main import app
from mcp_server import mcp_router, list_mcp_tools, call_mcp_tool, McpToolCallRequest

class TestMcpIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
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
        self.assertIn("get_compliance_deadlines", tool_names)
        self.assertIn("validate_gst_invoice", tool_names)
        self.assertIn("get_magic_insights", tool_names)
        self.assertIn("record_voice_transaction", tool_names)
        self.assertIn("get_supplier_mandi_arbitrage", tool_names)

    def test_03_mcp_tool_execution(self):
        """Verifies MCP tool call execution against standalone compliance tools."""
        payload = {
            "tool_name": "get_compliance_deadlines",
            "arguments": {
                "financial_year": "2026-27"
            }
        }
        res = self.client.post("/api/v1/mcp/tools/call", json=payload)
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertNotIn("isError", data)
        self.assertIn("content", data)
        parsed = json.loads(data["content"][0]["text"])
        self.assertEqual(parsed["financial_year"], "2026-27")
        self.assertIsInstance(parsed["obligations"], list)
        self.assertGreater(len(parsed["obligations"]), 0)

    def test_04_mcp_gst_invoice_validation(self):
        """Verifies GST invoice validation tool execution via MCP gateway."""
        payload = {
            "tool_name": "validate_gst_invoice",
            "arguments": {
                "supplier_gstin": "27AABCU9603R1ZM",
                "recipient_gstin": "27AABCU9603R1ZM",
                "taxable_value": 1000,
                "gst_rate": 18
            }
        }
        res = self.client.post("/api/v1/mcp/tools/call", json=payload)
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertNotIn("isError", data)
        parsed = json.loads(data["content"][0]["text"])
        self.assertTrue(parsed["valid"])
        self.assertIn("tax_breakdown", parsed)

if __name__ == '__main__':
    unittest.main()
