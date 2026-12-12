"""
DukaanMitra MCP Tool Gateway & Agent Interface
Implements standard Model Context Protocol (MCP) typed tools with Zero Trust tenant scoping,
policy checks, and maker-checker approval controls.
"""
import base64, hashlib, hmac, importlib.util, json, os, sqlite3, time, uuid
from typing import Dict, Any, List, Optional
from datetime import datetime, timezone, timedelta
from compliance_rules import validate_gstin, calculate_gst_breakdown, match_gstr2b, get_compliance_calendar

try:
    import requests
except ImportError:
    requests = None

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.getenv("DUKAANMITRA_DB", os.path.join(BASE_DIR, "dukaanmitra.db"))

def get_db():
    if DB_PATH != ":memory:":
        parent_dir = os.path.dirname(os.path.abspath(DB_PATH))
        if parent_dir:
            os.makedirs(parent_dir, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    return conn

def init_db():
    """Initializes SQLite tables required by the standalone MCP gateway."""
    with get_db() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS businesses (
                id TEXT PRIMARY KEY,
                name TEXT,
                created_at TEXT
            );

            CREATE TABLE IF NOT EXISTS products (
                id TEXT PRIMARY KEY,
                business_id TEXT NOT NULL,
                name TEXT NOT NULL,
                sku TEXT,
                quantity REAL NOT NULL DEFAULT 0,
                reorder_level REAL NOT NULL DEFAULT 0,
                cost_price REAL DEFAULT 0,
                selling_price REAL DEFAULT 0,
                FOREIGN KEY (business_id) REFERENCES businesses(id)
            );

            CREATE TABLE IF NOT EXISTS purchase_orders (
                id TEXT PRIMARY KEY,
                business_id TEXT NOT NULL,
                supplier_name TEXT NOT NULL,
                items_json TEXT NOT NULL,
                total_amount REAL NOT NULL DEFAULT 0,
                status TEXT NOT NULL DEFAULT 'draft',
                created_at TEXT NOT NULL,
                FOREIGN KEY (business_id) REFERENCES businesses(id)
            );

            CREATE TABLE IF NOT EXISTS audit_log (
                id TEXT PRIMARY KEY,
                business_id TEXT NOT NULL,
                action TEXT NOT NULL,
                entity_type TEXT NOT NULL,
                entity_id TEXT NOT NULL,
                details_json TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY (business_id) REFERENCES businesses(id)
            );
            """
        )
        conn.commit()

class SecurityPolicyException(Exception):
    pass

class ConflictError(Exception):
    pass

VALID_LEGACY_ROLES = {"owner", "manager", "staff"}
VALID_RBAC_ROLES = {"super_admin", "sales_rep", "delivery_lead", "finance", "client"}
ALL_VALID_ROLES = VALID_LEGACY_ROLES | VALID_RBAC_ROLES

ROLE_ALLOWED_DOMAINS = {
    "super_admin": {"finance", "merchant", "growth", "delivery", "platform"},
    "finance": {"finance"},
    "sales_rep": {"growth"},
    "delivery_lead": {"delivery"},
    "client": {"merchant"},
    "owner": {"merchant"},
    "manager": {"merchant"},
    "staff": set(),
}

BLOCKED_CONSUMER_MUTATIONS = {
    "direct_whatsapp_broadcast",
    "storefront_price_change",
    "direct_consumer_mutation",
    "bulk_whatsapp_blast",
    "auto_price_override",
}

def _normalize_rbac_role(actor_role: str) -> str:
    if actor_role in ("owner", "manager"):
        return "client"
    return actor_role

def _ensure_loop_tables(conn: sqlite3.Connection):
    conn.execute(
        """CREATE TABLE IF NOT EXISTS operational_loops (
            id TEXT PRIMARY KEY,
            business_id TEXT NOT NULL,
            name TEXT NOT NULL,
            role_scope TEXT NOT NULL,
            domain TEXT NOT NULL,
            cron_expression TEXT NOT NULL,
            schedule_label TEXT,
            status TEXT NOT NULL DEFAULT 'ACTIVE',
            webhook_url TEXT NOT NULL,
            guardrail_policy TEXT NOT NULL DEFAULT 'Draft-only, no direct consumer mutations',
            paused_at TEXT,
            last_run_at TEXT,
            created_at TEXT NOT NULL
        )"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS loop_runs (
            id TEXT PRIMARY KEY,
            loop_id TEXT NOT NULL,
            business_id TEXT NOT NULL,
            idempotency_key TEXT UNIQUE NOT NULL,
            trigger_type TEXT NOT NULL,
            triggered_by_role TEXT NOT NULL,
            status TEXT NOT NULL,
            guardrail_reason TEXT,
            payload_json TEXT,
            created_at TEXT NOT NULL
        )"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS audit_log (
            id TEXT PRIMARY KEY,
            business_id TEXT NOT NULL,
            action TEXT NOT NULL,
            entity_type TEXT NOT NULL,
            entity_id TEXT NOT NULL,
            details_json TEXT,
            created_at TEXT NOT NULL
        )"""
    )

def _sign_core_auth_headers(tenant_id: str, actor_role: str, actor_uid: str = "mcp-gateway") -> Dict[str, str]:
    secret = os.getenv("CORE_ENGINE_INTERNAL_SECRET", "").strip()
    if not secret:
        return {}
    payload = {
        "uid": actor_uid,
        "role": _normalize_rbac_role(actor_role),
        "shopId": tenant_id,
        "storeId": tenant_id,
        "exp": int(time.time()) + 60,
    }
    encoded = base64.urlsafe_b64encode(json.dumps(payload).encode("utf-8")).decode("ascii").rstrip("=")
    sig = hmac.new(secret.encode("utf-8"), encoded.encode("utf-8"), hashlib.sha256).hexdigest()
    return {
        "Content-Type": "application/json",
        "X-Core-Auth-Context": encoded,
        "X-Core-Auth-Signature": sig,
    }

def verify_tenant_access(conn: sqlite3.Connection, tenant_id: str, actor_role: Optional[str] = None):
    row = conn.execute("SELECT id FROM businesses WHERE id=?", (tenant_id,)).fetchone()
    if not row:
        raise SecurityPolicyException(f"Tenant isolation error: Business '{tenant_id}' does not exist or access denied.")
    if actor_role is not None and actor_role not in ALL_VALID_ROLES:
        raise SecurityPolicyException(f"Authorization error: Role '{actor_role}' does not have sufficient permissions.")

def verify_loop_role_access(
    conn: sqlite3.Connection,
    tenant_id: str,
    actor_role: Optional[str],
    target_domain: Optional[str] = None,
    target_business_id: Optional[str] = None,
    action: str = "ACCESS",
):
    if not actor_role:
        raise SecurityPolicyException("Authorization error: actor_role is required for operational loop tools.")
    verify_tenant_access(conn, tenant_id, actor_role)
    if actor_role == "super_admin":
        return

    allowed_domains = ROLE_ALLOWED_DOMAINS.get(actor_role, set())
    if not allowed_domains:
        _record_loop_audit(conn, tenant_id, "LOOP_ACCESS_DENIED", None, {"actor_role": actor_role, "action": action})
        raise SecurityPolicyException(
            f"Authorization error: Role '{actor_role}' is not permitted to {action.lower()} operational loops."
        )

    if target_domain and target_domain not in allowed_domains:
        _record_loop_audit(
            conn,
            tenant_id,
            "LOOP_ACCESS_DENIED",
            None,
            {"actor_role": actor_role, "target_domain": target_domain, "action": action},
        )
        raise SecurityPolicyException(
            f"Authorization error: Role '{actor_role}' cannot {action.lower()} loops in domain '{target_domain}'."
        )

    if target_business_id and target_business_id != tenant_id:
        _record_loop_audit(
            conn,
            tenant_id,
            "LOOP_TENANT_DENIED",
            None,
            {"actor_role": actor_role, "target_business_id": target_business_id, "action": action},
        )
        raise SecurityPolicyException(
            f"Tenant isolation error: Loop belongs to '{target_business_id}', not '{tenant_id}'."
        )

def _record_loop_audit(
    conn: sqlite3.Connection,
    tenant_id: str,
    action: str,
    entity_id: Optional[str],
    details: Dict[str, Any],
):
    _ensure_loop_tables(conn)
    now_iso = datetime.now(timezone.utc).isoformat()
    audit_id = f"aud_{uuid.uuid4().hex}"
    conn.execute(
        "INSERT INTO audit_log (id, business_id, action, entity_type, entity_id, details_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (audit_id, tenant_id, action, "operational_loop", entity_id or "", json.dumps(details), now_iso),
    )
    conn.commit()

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
    },
    {
        "name": "list_operational_loops",
        "description": "Lists recurring operational loops scoped by tenant isolation and 5-tier RBAC role.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "tenant_id": {"type": "string", "description": "Tenant/Business ID"},
                "actor_role": {
                    "type": "string",
                    "enum": ["super_admin", "sales_rep", "delivery_lead", "finance", "client", "owner", "manager"],
                    "description": "Verified caller role"
                },
                "domain": {"type": "string", "description": "Optional domain filter (finance, merchant, growth, delivery)"},
                "status": {"type": "string", "description": "Optional status filter (ACTIVE, PAUSED)"}
            },
            "required": ["tenant_id", "actor_role"]
        }
    },
    {
        "name": "trigger_operational_loop",
        "description": "Triggers an authorized operational loop with deterministic idempotency key and maker-checker guardrails.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "tenant_id": {"type": "string", "description": "Tenant/Business ID"},
                "actor_role": {
                    "type": "string",
                    "enum": ["super_admin", "sales_rep", "delivery_lead", "finance", "client", "owner", "manager"],
                    "description": "Verified caller role"
                },
                "loop_id": {"type": "string", "description": "Target OperationalLoop ID"},
                "idempotency_key": {"type": "string", "description": "Optional deterministic idempotency key"},
                "requested_action": {"type": "string", "description": "Optional action tag evaluated by guardrails"},
                "approval_id": {"type": "string", "description": "Maker-checker approval ID if consumer mutation is requested"},
                "payload": {"type": "object", "description": "Optional payload forwarded to n8n"}
            },
            "required": ["tenant_id", "actor_role", "loop_id"]
        }
    },
    {
        "name": "pause_operational_loop",
        "description": "Immediately pauses an authorized operational loop, removing its repeatable schedule and recording an audit entry.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "tenant_id": {"type": "string", "description": "Tenant/Business ID"},
                "actor_role": {
                    "type": "string",
                    "enum": ["super_admin", "sales_rep", "delivery_lead", "finance", "client", "owner", "manager"],
                    "description": "Verified caller role"
                },
                "loop_id": {"type": "string", "description": "Target OperationalLoop ID"},
                "reason": {"type": "string", "description": "Audit reason for pausing the loop"}
            },
            "required": ["tenant_id", "actor_role", "loop_id"]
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
            po_id = f"po_{uuid.uuid4().hex}"
            audit_id = f"aud_{uuid.uuid4().hex}"
            now_iso = datetime.now(timezone.utc).isoformat()

            conn.execute(
                """INSERT INTO purchase_orders (id, business_id, supplier_name, items_json, total_amount, status, created_at)
                   VALUES (?, ?, ?, ?, ?, 'draft', ?)""",
                (po_id, tenant_id, supplier, json.dumps(items), total_amount, now_iso)
            )
            # Log audit
            conn.execute(
                "INSERT INTO audit_log (id, business_id, action, entity_type, entity_id, details_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (audit_id, tenant_id, "PO_DRAFT_CREATED", "purchase_order", po_id, json.dumps({"total": total_amount, "supplier": supplier}), now_iso)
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
            action = arguments.get("action")
            role = arguments.get("approver_role", "")

            if action not in {"approve", "reject"}:
                raise ValueError(f"Invalid purchase order action '{action}'. Expected 'approve' or 'reject'.")

            if role not in ["owner", "manager"]:
                return {
                    "success": False,
                    "error": f"Security Policy Violation: Approvals require 'owner' or 'manager' role. Actor has '{role}'."
                }

            row = conn.execute("SELECT * FROM purchase_orders WHERE id=? AND business_id=?", (order_id, tenant_id)).fetchone()
            if not row:
                return {"success": False, "error": f"Purchase order '{order_id}' not found."}

            if row["status"] != "draft":
                raise ConflictError(
                    f"Purchase order '{order_id}' cannot be {action}d because its status is '{row['status']}' (only 'draft' orders can be modified)."
                )

            new_status = "approved" if action == "approve" else "rejected"
            cursor = conn.execute(
                "UPDATE purchase_orders SET status=? WHERE id=? AND business_id=? AND status='draft'",
                (new_status, order_id, tenant_id)
            )
            if cursor.rowcount == 0:
                raise ConflictError(
                    f"Purchase order '{order_id}' could not be updated because it is no longer in 'draft' status."
                )

            audit_id = f"aud_{uuid.uuid4().hex}"
            now_iso = datetime.now(timezone.utc).isoformat()
            conn.execute(
                "INSERT INTO audit_log (id, business_id, action, entity_type, entity_id, details_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (audit_id, tenant_id, f"PO_{new_status.upper()}", "purchase_order", order_id, json.dumps({"role": role}), now_iso)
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

        elif tool_name == "list_operational_loops":
            actor_role = arguments.get("actor_role")
            domain_filter = arguments.get("domain")
            status_filter = arguments.get("status")
            verify_loop_role_access(conn, tenant_id, actor_role, target_domain=domain_filter, action="LIST")

            core_url = os.getenv("CORE_ENGINE_URL", "").strip().rstrip("/")
            if core_url and requests is not None:
                headers = _sign_core_auth_headers(tenant_id, actor_role)
                params = {"storeId": tenant_id}
                if domain_filter:
                    params["domain"] = domain_filter
                if status_filter:
                    params["status"] = status_filter
                resp = requests.get(f"{core_url}/api/loops", params=params, headers=headers, timeout=10)
                if resp.status_code == 403:
                    raise SecurityPolicyException(resp.json().get("error", "Forbidden by Core Engine RBAC."))
                resp.raise_for_status()
                return resp.json()

            _ensure_loop_tables(conn)
            query = "SELECT * FROM operational_loops WHERE 1=1"
            params_list: List[Any] = []
            if actor_role != "super_admin":
                allowed_domains = sorted(ROLE_ALLOWED_DOMAINS.get(actor_role, set()))
                placeholders = ",".join("?" for _ in allowed_domains)
                query += f" AND business_id=? AND domain IN ({placeholders})"
                params_list.append(tenant_id)
                params_list.extend(allowed_domains)
            elif tenant_id:
                query += " AND business_id=?"
                params_list.append(tenant_id)

            if domain_filter:
                query += " AND domain=?"
                params_list.append(domain_filter)
            if status_filter:
                query += " AND status=?"
                params_list.append(status_filter.upper())

            rows = conn.execute(query, tuple(params_list)).fetchall()
            loops = [dict(r) for r in rows]
            return {
                "tenant_id": tenant_id,
                "actor_role": actor_role,
                "count": len(loops),
                "loops": loops,
            }

        elif tool_name == "trigger_operational_loop":
            actor_role = arguments.get("actor_role")
            loop_id = arguments.get("loop_id")
            requested_action = str(arguments.get("requested_action") or "").strip().lower()
            approval_id = arguments.get("approval_id")
            payload = arguments.get("payload") or {}

            verify_loop_role_access(conn, tenant_id, actor_role, action="TRIGGER")

            core_url = os.getenv("CORE_ENGINE_URL", "").strip().rstrip("/")
            if core_url and requests is not None:
                headers = _sign_core_auth_headers(tenant_id, actor_role)
                resp = requests.post(
                    f"{core_url}/api/loops/{loop_id}/trigger",
                    headers=headers,
                    json={
                        "triggerType": "MCP",
                        "idempotencyKey": arguments.get("idempotency_key"),
                        "requestedAction": requested_action or None,
                        "approvalId": approval_id,
                        "payload": payload,
                    },
                    timeout=10,
                )
                if resp.status_code == 403:
                    raise SecurityPolicyException(resp.json().get("error", "Forbidden by Core Engine RBAC."))
                return resp.json()

            _ensure_loop_tables(conn)
            row = conn.execute("SELECT * FROM operational_loops WHERE id=?", (loop_id,)).fetchone()
            if not row:
                return {"success": False, "error": f"Operational loop '{loop_id}' not found."}
            loop = dict(row)

            verify_loop_role_access(
                conn,
                tenant_id,
                actor_role,
                target_domain=loop["domain"],
                target_business_id=loop["business_id"],
                action="TRIGGER",
            )

            now_iso = datetime.now(timezone.utc).isoformat()
            idem_key = arguments.get("idempotency_key") or hashlib.sha256(
                f"{loop_id}:mcp:{int(time.time() // 60)}:{actor_role}".encode("utf-8")
            ).hexdigest()

            existing_run = conn.execute("SELECT * FROM loop_runs WHERE idempotency_key=?", (idem_key,)).fetchone()
            if existing_run:
                return {"success": True, "deduplicated": True, "run": dict(existing_run)}

            # Guardrail check for unvalidated direct consumer-channel mutations
            is_consumer_mutation = (
                requested_action in BLOCKED_CONSUMER_MUTATIONS
                or bool(payload.get("directConsumerMutation"))
            )
            if is_consumer_mutation and not (isinstance(approval_id, str) and approval_id.strip()):
                run_id = "run_" + hashlib.sha256(f"{loop_id}:{idem_key}".encode()).hexdigest()[:12]
                reason = "Blocked by guardrail: unvalidated external consumer-channel mutations require maker-checker approval."
                conn.execute(
                    """INSERT INTO loop_runs (id, loop_id, business_id, idempotency_key, trigger_type, triggered_by_role, status, guardrail_reason, payload_json, created_at)
                       VALUES (?, ?, ?, ?, 'MCP', ?, 'BLOCKED_BY_GUARDRAIL', ?, ?, ?)""",
                    (run_id, loop_id, loop["business_id"], idem_key, actor_role, reason, json.dumps(payload), now_iso),
                )
                _record_loop_audit(conn, tenant_id, "LOOP_GUARDRAIL_BLOCKED", loop_id, {"run_id": run_id, "reason": reason})
                return {
                    "success": False,
                    "status": "BLOCKED_BY_GUARDRAIL",
                    "run_id": run_id,
                    "idempotency_key": idem_key,
                    "error": reason,
                }

            run_id = "run_" + hashlib.sha256(f"{loop_id}:{idem_key}".encode()).hexdigest()[:12]
            conn.execute(
                """INSERT INTO loop_runs (id, loop_id, business_id, idempotency_key, trigger_type, triggered_by_role, status, guardrail_reason, payload_json, created_at)
                   VALUES (?, ?, ?, ?, 'MCP', ?, 'COMPLETED', NULL, ?, ?)""",
                (run_id, loop_id, loop["business_id"], idem_key, actor_role, json.dumps(payload), now_iso),
            )
            conn.execute("UPDATE operational_loops SET last_run_at=? WHERE id=?", (now_iso, loop_id))
            _record_loop_audit(conn, tenant_id, "LOOP_TRIGGERED", loop_id, {"run_id": run_id, "actor_role": actor_role, "idempotency_key": idem_key})
            return {
                "success": True,
                "run": {
                    "id": run_id,
                    "loop_id": loop_id,
                    "status": "COMPLETED",
                    "idempotency_key": idem_key,
                    "trigger_type": "MCP",
                    "created_at": now_iso,
                },
            }

        elif tool_name == "pause_operational_loop":
            actor_role = arguments.get("actor_role")
            loop_id = arguments.get("loop_id")
            reason = arguments.get("reason") or "Paused via MCP gateway"

            verify_loop_role_access(conn, tenant_id, actor_role, action="PAUSE")

            core_url = os.getenv("CORE_ENGINE_URL", "").strip().rstrip("/")
            if core_url and requests is not None:
                headers = _sign_core_auth_headers(tenant_id, actor_role)
                resp = requests.post(
                    f"{core_url}/api/loops/{loop_id}/pause",
                    headers=headers,
                    json={"reason": reason},
                    timeout=10,
                )
                if resp.status_code == 403:
                    raise SecurityPolicyException(resp.json().get("error", "Forbidden by Core Engine RBAC."))
                resp.raise_for_status()
                return resp.json()

            _ensure_loop_tables(conn)
            row = conn.execute("SELECT * FROM operational_loops WHERE id=?", (loop_id,)).fetchone()
            if not row:
                return {"success": False, "error": f"Operational loop '{loop_id}' not found."}
            loop = dict(row)

            verify_loop_role_access(
                conn,
                tenant_id,
                actor_role,
                target_domain=loop["domain"],
                target_business_id=loop["business_id"],
                action="PAUSE",
            )

            now_iso = datetime.now(timezone.utc).isoformat()
            conn.execute(
                "UPDATE operational_loops SET status='PAUSED', paused_at=? WHERE id=?",
                (now_iso, loop_id),
            )
            _record_loop_audit(conn, tenant_id, "LOOP_PAUSED", loop_id, {"actor_role": actor_role, "reason": reason, "paused_at": now_iso})
            return {
                "success": True,
                "loop_id": loop_id,
                "status": "PAUSED",
                "paused_at": now_iso,
                "reason": reason,
            }

        else:
            raise ValueError(f"Unknown MCP tool: {tool_name}")


# ==============================================================================
# Model Context Protocol (MCP) Router & AI Plugin Gateway
# ==============================================================================

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

mcp_router = APIRouter(tags=["Model Context Protocol (MCP) & External AI Integration"])

CORE_BRAIN_TOOL_DEFINITIONS = [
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
        "description": "Processes voice or text bookkeeping command (e.g. 'Mishra ji ne 5kg daal udhaar li' or 'Sharma ji ne 500 jama kiye') and updates digital ledger.",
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
]

CORE_BRAIN_TOOLS = {tool["name"] for tool in CORE_BRAIN_TOOL_DEFINITIONS}

class McpToolCallRequest(BaseModel):
    tool_name: str
    arguments: Dict[str, Any] = {}

class McpListToolsRequest(BaseModel):
    cursor: Optional[str] = None

@mcp_router.get("/.well-known/ai-plugin.json")
def get_ai_plugin_manifest():
    """Manifest for ChatGPT Custom Actions, Gemini Extensions, and Claude MCP Connect."""
    return {
        "schema_version": "v1",
        "name_for_human": "DukaanMitra AI Business OS",
        "name_for_model": "dukaanmitra_business_os",
        "description_for_human": "Manage retail store inventory, record Udhaar Khata, and run WhatsApp marketing using DukaanMitra.",
        "description_for_model": "Plugin and MCP toolset allowing users to manage MSME retail shops. Supports checking stockouts, recording voice/text Khata udhaar, running supplier Mandi price arbitrage, and sending WhatsApp offers via DukaanMitra.",
        "auth": {"type": "none"},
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
def list_mcp_tools():
    """Returns available Model Context Protocol (MCP) tools for external LLM grounding."""
    extended_tools = list(MCP_TOOL_DEFINITIONS)
    if importlib.util.find_spec("core_brain") is not None:
        extended_tools.extend(CORE_BRAIN_TOOL_DEFINITIONS)
    return {
        "tools": extended_tools,
        "protocolVersion": "2024-11-05",
        "serverInfo": {
            "name": "dukaanmitra-mcp-gateway",
            "version": "1.0.0"
        }
    }

@mcp_router.post("/api/v1/mcp/tools/call")
def call_mcp_tool(body: McpToolCallRequest):
    """Executes a tool call submitted by Gemini, ChatGPT, Claude or Antigravity."""
    try:
        # Check Core Brain tools
        if body.tool_name in CORE_BRAIN_TOOLS:
            if importlib.util.find_spec("core_brain") is None:
                raise HTTPException(
                    status_code=501,
                    detail={
                        "isError": True,
                        "error": "NotImplemented",
                        "message": f"Optional 'core_brain' module is not available; tool '{body.tool_name}' is disabled in standalone mode.",
                        "tool_name": body.tool_name,
                    },
                )
            import core_brain
            tenant_id = body.arguments.get("tenant_id", "default")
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
                elif body.tool_name == "record_voice_transaction":
                    voice_text = body.arguments.get("voice_text", "")
                    res = core_brain.VoiceBookkeepingParser.parse_speech_command(conn, tenant_id, voice_text)
                    conn.commit()
                    return {"content": [{"type": "text", "text": res["reply"], "details": res}]}
                elif body.tool_name == "get_supplier_mandi_arbitrage":
                    arb = core_brain.SupplierRateAnalyzer.analyze_margins_and_savings(conn, tenant_id)
                    return {"content": [{"type": "text", "text": json.dumps(arb, ensure_ascii=False)}]}

        res = execute_mcp_tool(body.tool_name, body.arguments)
        return {
            "content": [{
                "type": "text",
                "text": json.dumps(res, ensure_ascii=False)
            }]
        }
    except HTTPException:
        raise
    except SecurityPolicyException as e:
        raise HTTPException(
            status_code=403,
            detail={
                "isError": True,
                "error": "SecurityPolicyException",
                "message": str(e),
                "tool_name": body.tool_name,
            },
        )
    except ConflictError as e:
        raise HTTPException(
            status_code=409,
            detail={
                "isError": True,
                "error": "ConflictError",
                "message": str(e),
                "tool_name": body.tool_name,
            },
        )
    except ValueError as e:
        raise HTTPException(
            status_code=400,
            detail={
                "isError": True,
                "error": "ValueError",
                "message": str(e),
                "tool_name": body.tool_name,
            },
        )
    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail={
                "isError": True,
                "error": type(e).__name__,
                "message": f"MCP execution error: {str(e)}",
                "tool_name": body.tool_name,
            },
        )
