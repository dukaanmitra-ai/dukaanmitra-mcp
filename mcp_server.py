"""
DukaanMitra MCP Tool Gateway & Agent Interface
Implements standard Model Context Protocol (MCP) typed tools with Zero Trust tenant scoping,
policy checks, and maker-checker approval controls.
"""
import base64
import hashlib
import hmac
import json
import os
import sqlite3
import time
from typing import Dict, Any, List, Optional
from datetime import datetime, timezone, timedelta
import requests
from compliance_rules import validate_gstin, calculate_gst_breakdown, match_gstr2b, get_compliance_calendar

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.getenv("DUKAANMITRA_DB", os.path.join(BASE_DIR, "dukaanmitra.db"))
MCP_GATEWAY_SECRET = os.getenv("MCP_GATEWAY_SECRET", "").strip()
MCP_API_TOKEN = os.getenv("MCP_API_TOKEN", "").strip()
PROPOSAL_API_BASE_URL = os.getenv(
    "DUKAANMITRA_API_URL",
    os.getenv("AI_SERVICES_URL", "http://localhost:8000"),
).rstrip("/")
VALID_ROLES = frozenset({"owner", "manager", "staff", "franchise_admin", "super_admin"})

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    return conn

class SecurityPolicyException(Exception):
    pass

def verify_tenant_access(conn: sqlite3.Connection, tenant_id: str, actor_role: Optional[str] = None):
    row = conn.execute("SELECT id FROM businesses WHERE id=?", (tenant_id,)).fetchone()
    if not row:
        raise SecurityPolicyException(f"Tenant isolation error: Business '{tenant_id}' does not exist or access denied.")
    if actor_role and actor_role not in ["owner", "manager", "staff"]:
        raise SecurityPolicyException(f"Authorization error: Role '{actor_role}' does not have sufficient permissions.")

# ==============================================================================
# MCP Tool Registry & Declarations
# ==============================================================================

MCP_TOOL_DEFINITIONS = [
    {
        "name": "get_inventory_summary",
        "description": "Returns current inventory levels, items below reorder threshold, and total valuation for an authorized tenant.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "tenant_id": {"type": "string", "description": "Tenant/Business ID"},
                "low_stock_only": {"type": "boolean", "default": False}
            },
            "required": ["tenant_id"]
        }
    },
    {
        "name": "detect_stockout_risk",
        "description": "Calculates stockout risks based on current inventory, safety stock, and recent sales velocity.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "tenant_id": {"type": "string", "description": "Tenant/Business ID"}
            },
            "required": ["tenant_id"]
        }
    },
    {
        "name": "create_purchase_order_draft",
        "description": "Prepares a draft purchase order (Level 3 Prepare). Does NOT finalize or disburse funds.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "tenant_id": {"type": "string", "description": "Tenant/Business ID"},
                "supplier_name": {"type": "string"},
                "items": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "product_id": {"type": "string"},
                            "quantity": {"type": "number"},
                            "unit_cost": {"type": "number"}
                        },
                        "required": ["product_id", "quantity", "unit_cost"]
                    }
                },
                "notes": {"type": "string"}
            },
            "required": ["tenant_id", "supplier_name", "items"]
        }
    },
    {
        "name": "approve_purchase_order",
        "description": "Maker-checker approval: Authorizes or rejects a draft purchase order. Restricted to owner or manager.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "tenant_id": {"type": "string"},
                "order_id": {"type": "string"},
                "action": {"type": "string", "enum": ["approve", "reject"]},
                "approver_role": {"type": "string", "description": "Role of approving user"}
            },
            "required": ["tenant_id", "order_id", "action", "approver_role"]
        }
    },
    {
        "name": "validate_gst_invoice",
        "description": "Validates GST invoice data, GSTIN format, tax calculation (CGST/SGST vs IGST), and mandatory tax rules.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "tenant_id": {"type": "string"},
                "supplier_gstin": {"type": "string"},
                "recipient_gstin": {"type": "string"},
                "taxable_value": {"type": "number"},
                "gst_rate": {"type": "number"}
            },
            "required": ["tenant_id", "supplier_gstin", "recipient_gstin", "taxable_value", "gst_rate"]
        }
    },
    {
        "name": "reconcile_gstr2b",
        "description": "Performs automated reconciliation between purchase register and GSTR-2B ITC download.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "tenant_id": {"type": "string"},
                "purchase_register": {"type": "array"},
                "gstr2b_records": {"type": "array"}
            },
            "required": ["tenant_id", "purchase_register", "gstr2b_records"]
        }
    },
    {
        "name": "get_compliance_deadlines",
        "description": "Returns upcoming statutory deadlines for GST, Advance Tax, and Direct Taxes.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "financial_year": {"type": "string", "default": "2026-27"}
            }
        }
    }
]

# ==============================================================================
# MCP Tool Execution Functions
# ==============================================================================

def execute_mcp_tool(tool_name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
    with get_db() as conn:
        tenant_id = arguments.get("tenant_id")
        if tenant_id:
            verify_tenant_access(conn, tenant_id)

        if tool_name == "get_inventory_summary":
            low_only = arguments.get("low_stock_only", False)
            query = "SELECT * FROM products WHERE business_id=?"
            if low_only:
                query += " AND quantity <= reorder_level"
            rows = conn.execute(query, (tenant_id,)).fetchall()
            products = [dict(r) for r in rows]
            total_items = len(products)
            total_valuation = sum((p["quantity"] * (p["cost_price"] or 0)) for p in products)
            return {
                "tenant_id": tenant_id,
                "total_products": total_items,
                "total_valuation": round(total_valuation, 2),
                "products": products
            }

        elif tool_name == "detect_stockout_risk":
            rows = conn.execute(
                "SELECT id, name, sku, quantity, reorder_level, cost_price, selling_price FROM products WHERE business_id=? AND quantity <= reorder_level",
                (tenant_id,)
            ).fetchall()
            risks = []
            for r in rows:
                p = dict(r)
                shortfall = max(0, p["reorder_level"] - p["quantity"])
                risks.append({
                    "product_id": p["id"],
                    "product_name": p["name"],
                    "sku": p["sku"],
                    "current_stock": p["quantity"],
                    "reorder_level": p["reorder_level"],
                    "shortfall": shortfall,
                    "recommended_reorder_qty": shortfall + (p["reorder_level"] * 2),
                    "evidence": f"Current stock ({p['quantity']}) has reached or fallen below safety stock ({p['reorder_level']})."
                })
            return {
                "tenant_id": tenant_id,
                "at_risk_count": len(risks),
                "items_at_risk": risks
            }

        elif tool_name == "create_purchase_order_draft":
            supplier = arguments["supplier_name"]
            items = arguments["items"]
            total_amount = sum(float(i["quantity"]) * float(i["unit_cost"]) for i in items)
            po_id = "po_" + str(int(datetime.now(timezone.utc).timestamp()))
            now_iso = datetime.now(timezone.utc).isoformat()

            conn.execute(
                """INSERT INTO purchase_orders (id, business_id, supplier_name, items_json, total_amount, status, created_at)
                   VALUES (?, ?, ?, ?, ?, 'draft', ?)""",
                (po_id, tenant_id, supplier, json.dumps(items), total_amount, now_iso)
            )
            # Log audit
            conn.execute(
                "INSERT INTO audit_log (id, business_id, action, entity_type, entity_id, details_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                ("aud_" + po_id, tenant_id, "PO_DRAFT_CREATED", "purchase_order", po_id, json.dumps({"total": total_amount, "supplier": supplier}), now_iso)
            )
            conn.commit()
            return {
                "order_id": po_id,
                "tenant_id": tenant_id,
                "status": "draft",
                "supplier_name": supplier,
                "total_amount": round(total_amount, 2),
                "items_count": len(items),
                "message": "Draft purchase order created. Requires authorized owner/manager approval before execution."
            }

        elif tool_name == "approve_purchase_order":
            order_id = arguments["order_id"]
            action = arguments["action"]
            role = arguments.get("approver_role", "")

            if role not in ["owner", "manager"]:
                return {
                    "success": False,
                    "error": f"Security Policy Violation: Approvals require 'owner' or 'manager' role. Actor has '{role}'."
                }

            row = conn.execute("SELECT * FROM purchase_orders WHERE id=? AND business_id=?", (order_id, tenant_id)).fetchone()
            if not row:
                return {"success": False, "error": f"Purchase order '{order_id}' not found."}

            new_status = "approved" if action == "approve" else "rejected"
            conn.execute("UPDATE purchase_orders SET status=? WHERE id=?", (new_status, order_id))
            now_iso = datetime.now(timezone.utc).isoformat()
            conn.execute(
                "INSERT INTO audit_log (id, business_id, action, entity_type, entity_id, details_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                ("aud_" + str(int(datetime.now(timezone.utc).timestamp())), tenant_id, f"PO_{new_status.upper()}", "purchase_order", order_id, json.dumps({"role": role}), now_iso)
            )
            conn.commit()
            return {
                "success": True,
                "order_id": order_id,
                "status": new_status,
                "approved_by_role": role
            }

        elif tool_name == "validate_gst_invoice":
            s_val = validate_gstin(arguments["supplier_gstin"])
            r_val = validate_gstin(arguments["recipient_gstin"])
            if not s_val["valid"]:
                return {"valid": False, "error": f"Supplier GSTIN error: {s_val['error']}"}
            if not r_val["valid"]:
                return {"valid": False, "error": f"Recipient GSTIN error: {r_val['error']}"}

            breakdown = calculate_gst_breakdown(
                supplier_state_code=s_val["state_code"],
                recipient_state_code=r_val["state_code"],
                taxable_value=arguments["taxable_value"],
                rate_percent=arguments["gst_rate"]
            )
            return {
                "valid": True,
                "supplier": s_val,
                "recipient": r_val,
                "tax_breakdown": breakdown
            }

        elif tool_name == "reconcile_gstr2b":
            pr = arguments.get("purchase_register", [])
            g2b = arguments.get("gstr2b_records", [])
            result = match_gstr2b(pr, g2b)
            return result

        elif tool_name == "get_compliance_deadlines":
            fy = arguments.get("financial_year", "2026-27")
            calendar = get_compliance_calendar(fy)
            return {"financial_year": fy, "obligations": calendar}

        else:
            raise ValueError(f"Unknown MCP tool: {tool_name}")


# ==============================================================================
# Model Context Protocol (MCP) Router & AI Plugin Gateway
# ==============================================================================

from fastapi import APIRouter, Header, HTTPException
from pydantic import BaseModel

mcp_router = APIRouter(tags=["Model Context Protocol (MCP) & External AI Integration"])

class McpToolCallRequest(BaseModel):
    tool_name: str
    arguments: Dict[str, Any] = {}

class McpListToolsRequest(BaseModel):
    cursor: Optional[str] = None


def verify_mcp_request_auth(
    authorization: Optional[str],
    x_mcp_context: Optional[str],
    x_mcp_signature: Optional[str],
) -> Dict[str, Any]:
    """
    Requires either:
    1. Signed MCP gateway context (X-MCP-Context + X-MCP-Signature using MCP_GATEWAY_SECRET), or
    2. Bearer authentication (Authorization: Bearer <token>).
    """
    if x_mcp_context or x_mcp_signature:
        secret = os.getenv("MCP_GATEWAY_SECRET", MCP_GATEWAY_SECRET).strip()
        if not secret:
            raise HTTPException(status_code=503, detail="MCP gateway signing secret is not configured.")
        if not x_mcp_context or not x_mcp_signature:
            raise HTTPException(status_code=401, detail="Incomplete signed MCP authentication headers.")
        expected = hmac.new(secret.encode("utf-8"), x_mcp_context.encode("utf-8"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, x_mcp_signature.strip()):
            raise HTTPException(status_code=401, detail="Invalid MCP gateway signature.")
        try:
            padded = x_mcp_context + "=" * (-len(x_mcp_context) % 4)
            payload = json.loads(base64.urlsafe_b64decode(padded.encode("utf-8")).decode("utf-8"))
        except Exception:
            raise HTTPException(status_code=401, detail="Malformed MCP identity context.")

        uid = str(payload.get("uid") or "").strip()
        role = str(payload.get("role") or "").strip()
        tenant_id = str(payload.get("tenant_id") or payload.get("shopId") or "").strip()
        exp = payload.get("exp")
        if not uid or role not in VALID_ROLES or not tenant_id:
            raise HTTPException(status_code=403, detail="Incomplete or unauthorized MCP identity claims.")
        if not isinstance(exp, (int, float)) or exp <= time.time():
            raise HTTPException(status_code=401, detail="MCP identity context expired.")
        return {
            "auth_type": "signed",
            "uid": uid,
            "role": role,
            "tenant_id": tenant_id,
            "human_approved": bool(payload.get("human_approved", False)),
            "bearer_token": (
                authorization.split(" ", 1)[1].strip()
                if authorization and authorization.startswith("Bearer ")
                else None
            ),
        }

    if authorization and authorization.startswith("Bearer "):
        token = authorization.split(" ", 1)[1].strip()
        if not token:
            raise HTTPException(status_code=401, detail="Empty Bearer token.")
        expected_token = os.getenv("MCP_API_TOKEN", MCP_API_TOKEN).strip()
        if expected_token and not hmac.compare_digest(token, expected_token):
            raise HTTPException(status_code=401, detail="Invalid Bearer token.")
        return {
            "auth_type": "bearer",
            "bearer_token": token,
        }

    raise HTTPException(status_code=401, detail="Authentication required: provide Bearer token or signed MCP context.")


@mcp_router.get("/.well-known/ai-plugin.json")
def get_ai_plugin_manifest():
    """Manifest for ChatGPT Custom Actions, Gemini Extensions, and Claude MCP Connect."""
    return {
        "schema_version": "v1",
        "name_for_human": "DukaanMitra AI Business OS",
        "name_for_model": "dukaanmitra_business_os",
        "description_for_human": "Manage retail store inventory, record Udhaar Khata, and run WhatsApp marketing using DukaanMitra.",
        "description_for_model": "Plugin and MCP toolset allowing users to manage MSME retail shops. Supports checking stockouts, staging voice/text Khata udhaar proposals for human approval, running supplier Mandi price arbitrage, and sending WhatsApp offers via DukaanMitra.",
        "auth": {"type": "service_http", "authorization_type": "bearer"},
        "api": {
            "type": "openapi",
            "url": "https://api.dukaanmitra.in/openapi.json"
        },
        "logo_url": "https://dukaanmitra.in/logo.svg",
        "contact_email": "support@dukaanmitra.in",
        "legal_info_url": "https://dukaanmitra.in/terms"
    }

@mcp_router.post("/api/v1/mcp/tools/list")
@mcp_router.get("/api/v1/mcp/tools/list")
def list_mcp_tools(
    authorization: Optional[str] = Header(default=None),
    x_mcp_context: Optional[str] = Header(default=None),
    x_mcp_signature: Optional[str] = Header(default=None),
):
    """Returns available Model Context Protocol (MCP) tools for authenticated external LLM grounding."""
    verify_mcp_request_auth(authorization, x_mcp_context, x_mcp_signature)
    extended_tools = list(MCP_TOOL_DEFINITIONS)
    extended_tools.extend([
        {
            "name": "get_magic_insights",
            "description": "The 'Magic Button' (Aaj ki AI Insights). Returns low stock reorders, missed regular customers, and Hinglish WhatsApp ready offers.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "tenant_id": {"type": "string", "description": "Business ID of the shop"}
                },
                "required": ["tenant_id"]
            }
        },
        {
            "name": "record_voice_transaction",
            "description": "Stages a voice or text bookkeeping command (e.g. 'Mishra ji ne 5kg daal udhaar li' or 'Sharma ji ne 500 jama kiye') as a pending proposal requiring owner/manager approval.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "tenant_id": {"type": "string", "description": "Business ID of the shop"},
                    "voice_text": {"type": "string", "description": "Hindi or Hinglish natural speech command"}
                },
                "required": ["tenant_id", "voice_text"]
            }
        },
        {
            "name": "get_supplier_mandi_arbitrage",
            "description": "Compares shop's current purchase costs against local Mandi wholesale benchmark rates to identify margin savings.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "tenant_id": {"type": "string", "description": "Business ID of the shop"}
                },
                "required": ["tenant_id"]
            }
        }
    ])
    return {
        "tools": extended_tools,
        "protocolVersion": "2024-11-05",
        "serverInfo": {
            "name": "dukaanmitra-mcp-gateway",
            "version": "2.0.0"
        }
    }

@mcp_router.post("/api/v1/mcp/tools/call")
def call_mcp_tool(
    body: McpToolCallRequest,
    authorization: Optional[str] = Header(default=None),
    x_mcp_context: Optional[str] = Header(default=None),
    x_mcp_signature: Optional[str] = Header(default=None),
):
    """Executes an authenticated MCP tool call, delegating voice khata mutations to the proposal-staging API."""
    auth_info = verify_mcp_request_auth(authorization, x_mcp_context, x_mcp_signature)
    try:
        if body.tool_name == "record_voice_transaction":
            tenant_id = (
                auth_info["tenant_id"]
                if auth_info.get("auth_type") == "signed"
                else str(body.arguments.get("tenant_id") or "").strip()
            )
            voice_text = str(body.arguments.get("voice_text") or "").strip()
            if not tenant_id:
                raise HTTPException(status_code=400, detail="tenant_id is required.")
            if not voice_text:
                raise HTTPException(status_code=400, detail="voice_text is required.")

            bearer = auth_info.get("bearer_token") or os.getenv("DUKAANMITRA_API_TOKEN", "").strip()
            if not bearer:
                raise HTTPException(
                    status_code=401,
                    detail="Bearer token is required to delegate proposal staging.",
                )

            base_url = os.getenv(
                "DUKAANMITRA_API_URL",
                os.getenv("AI_SERVICES_URL", PROPOSAL_API_BASE_URL),
            ).rstrip("/")
            target_url = f"{base_url}/api/v1/core-brain/voice-bookkeeping/{tenant_id}"
            resp = requests.post(
                target_url,
                json={"voice_text": voice_text},
                headers={
                    "Authorization": f"Bearer {bearer}",
                    "Content-Type": "application/json",
                },
                timeout=15,
            )
            if resp.status_code in (401, 403):
                raise HTTPException(status_code=resp.status_code, detail=resp.text)
            if resp.status_code >= 400:
                return {
                    "isError": True,
                    "content": [{"type": "text", "text": f"Proposal staging failed ({resp.status_code}): {resp.text}"}],
                }
            staged = resp.json()
            reply_text = staged.get("reply") or json.dumps(staged, ensure_ascii=False)
            return {
                "content": [{
                    "type": "text",
                    "text": reply_text,
                    "details": staged,
                }]
            }

        # Check read-only Core Brain tools
        if body.tool_name in ["get_magic_insights", "get_supplier_mandi_arbitrage"]:
            import core_brain
            tenant_id = (
                auth_info["tenant_id"]
                if auth_info.get("auth_type") == "signed"
                else body.arguments.get("tenant_id", "default")
            )
            with get_db() as conn:
                if body.tool_name == "get_magic_insights":
                    reorders = core_brain.CoreBrainEngine.detect_urgent_reorders(conn, tenant_id)
                    freqs = core_brain.CoreBrainEngine.calculate_customer_frequencies(conn, tenant_id)
                    missed = core_brain.CoreBrainEngine.detect_missed_customers(freqs)
                    offers = core_brain.CoreBrainEngine.generate_ready_offers(missed, "DukaanMitra Store")
                    return {
                        "content": [{
                            "type": "text",
                            "text": json.dumps({
                                "urgent_reorders": reorders,
                                "missed_customers": missed,
                                "ready_offers": offers
                            }, ensure_ascii=False)
                        }]
                    }
                elif body.tool_name == "get_supplier_mandi_arbitrage":
                    arb = core_brain.SupplierRateAnalyzer.analyze_margins_and_savings(conn, tenant_id)
                    return {"content": [{"type": "text", "text": json.dumps(arb, ensure_ascii=False)}]}

        args = dict(body.arguments)
        if auth_info.get("auth_type") == "signed":
            args["tenant_id"] = auth_info["tenant_id"]
        res = execute_mcp_tool(body.tool_name, args)
        return {
            "content": [{
                "type": "text",
                "text": json.dumps(res, ensure_ascii=False)
            }]
        }
    except HTTPException:
        raise
    except Exception as e:
        return {
            "isError": True,
            "content": [{"type": "text", "text": f"MCP execution error: {str(e)}"}]
        }
