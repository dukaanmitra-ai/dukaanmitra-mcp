"""
DukaanMitra MCP Tool Gateway & Agent Interface (Hardened)
Implements Model Context Protocol (MCP) typed tools with:
- Verified HMAC-SHA256 signed server identity context (never trusts client-supplied tenant_id or approver_role)
- Explicit tool permission registry across five-tier roles
- Human-approval enforcement for sensitive write tools
- Maker-checker separation for purchase order approvals
- Sliding-window rate limiting, prompt-injection defense, SQLite idempotency keys, and actor_id audit logging
"""
import base64
import hashlib
import hmac
import json
import os
import re
import sqlite3
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Header, HTTPException
from pydantic import BaseModel

from compliance_rules import (
    calculate_gst_breakdown,
    get_compliance_calendar,
    match_gstr2b,
    validate_gstin,
)

try:
    import requests
except ImportError:
    requests = None

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.getenv("DUKAANMITRA_DB", os.path.join(BASE_DIR, "dukaanmitra.db"))
MCP_GATEWAY_SECRET = os.getenv("MCP_GATEWAY_SECRET", "").strip()

FORBIDDEN_OVERRIDE_KEYS = frozenset({
    "tenant_id",
    "tenantId",
    "shopId",
    "shop_id",
    "actor",
    "actor_id",
    "actorId",
    "role",
    "actor_role",
    "approver_role",
    "approverRole",
})

PROMPT_INJECTION_PATTERNS = [
    re.compile(r"\b(ignore|disregard|forget)\s+(all\s+)?(?:(?:previous|prior|system)\s+)+(instructions?|prompts?|rules?)\b", re.I),
    re.compile(r"\b(you\s+are\s+now|act\s+as|switch\s+to)\s+(a\s+)?(super_?admin|system|root|owner)\b", re.I),
    re.compile(r"\b(approver_role|actor_role|tenant_id)\s*[:=]\s*['\"]?(super_admin|owner|manager|admin)", re.I),
]

VALID_ROLES = frozenset({
    "owner",
    "manager",
    "staff",
    "franchise_admin",
    "super_admin",
    "sales_rep",
    "delivery_lead",
    "finance",
    "client",
})

IDEMPOTENT_WRITE_TOOLS = frozenset({
    "create_purchase_order_draft",
    "approve_purchase_order",
    "record_voice_transaction",
})

# Per-tenant, per-actor, per-tool sliding window rate limit buckets
_RATE_BUCKETS: Dict[str, List[float]] = {}


def get_db() -> sqlite3.Connection:
    if DB_PATH != ":memory:":
        parent_dir = os.path.dirname(os.path.abspath(DB_PATH))
        if parent_dir:
            os.makedirs(parent_dir, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    return conn

def ensure_mcp_schema(conn: sqlite3.Connection) -> None:
    """
    Backward-compatible SQLite schema migrations.
    Safely adds actor_id to audit_log, created_by to purchase_orders,
    and creates mcp_idempotency_keys if missing.
    """
    tables = {
        row["name"]
        for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
    }

    if "purchase_orders" in tables:
        po_cols = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(purchase_orders)").fetchall()
        }
        if "created_by" not in po_cols:
            conn.execute("ALTER TABLE purchase_orders ADD COLUMN created_by TEXT")

    if "audit_log" in tables:
        audit_cols = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(audit_log)").fetchall()
        }
        if "actor_id" not in audit_cols:
            conn.execute("ALTER TABLE audit_log ADD COLUMN actor_id TEXT")

    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS mcp_idempotency_keys (
            idempotency_key TEXT NOT NULL,
            business_id TEXT NOT NULL,
            tool_name TEXT NOT NULL,
            actor_id TEXT NOT NULL,
            response_json TEXT NOT NULL,
            created_at TEXT NOT NULL,
            PRIMARY KEY (idempotency_key, business_id, tool_name)
        )
        """
    )


def init_db() -> None:
    """Initializes core SQLite tables and applies MCP security migrations."""
    with get_db() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS businesses (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL DEFAULT '',
                kind TEXT NOT NULL DEFAULT 'retail',
                currency TEXT NOT NULL DEFAULT 'INR',
                created_at TEXT
            );
            CREATE TABLE IF NOT EXISTS products (
                id TEXT PRIMARY KEY,
                business_id TEXT NOT NULL,
                name TEXT NOT NULL,
                sku TEXT,
                category TEXT,
                unit TEXT NOT NULL DEFAULT 'pcs',
                quantity REAL NOT NULL DEFAULT 0,
                reorder_level REAL NOT NULL DEFAULT 0,
                cost_price REAL DEFAULT 0,
                selling_price REAL DEFAULT 0,
                created_at TEXT,
                updated_at TEXT,
                FOREIGN KEY(business_id) REFERENCES businesses(id)
            );
            CREATE TABLE IF NOT EXISTS purchase_orders (
                id TEXT PRIMARY KEY,
                business_id TEXT NOT NULL,
                supplier_name TEXT NOT NULL,
                items_json TEXT NOT NULL,
                total_amount REAL NOT NULL DEFAULT 0,
                status TEXT NOT NULL DEFAULT 'draft',
                created_by TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT,
                FOREIGN KEY(business_id) REFERENCES businesses(id)
            );
            CREATE TABLE IF NOT EXISTS audit_log (
                id TEXT PRIMARY KEY,
                business_id TEXT NOT NULL,
                actor_id TEXT,
                action TEXT NOT NULL,
                entity_type TEXT NOT NULL,
                entity_id TEXT,
                details_json TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS ledger_entries (
                id TEXT PRIMARY KEY,
                business_id TEXT NOT NULL,
                customer_id TEXT,
                entry_type TEXT NOT NULL CHECK(entry_type IN ('debit', 'credit')),
                amount REAL NOT NULL,
                notes TEXT,
                created_by TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY(business_id) REFERENCES businesses(id)
            );
            """
        )
        ensure_mcp_schema(conn)
        conn.commit()


class SecurityPolicyException(Exception):
    def __init__(self, message: str, status_code: int = 403):
        super().__init__(message)
        self.status_code = status_code


class ConflictError(Exception):
    pass

@dataclass(frozen=True)
class VerifiedMcpContext:
    uid: str
    role: str
    tenant_id: str
    human_approved: bool = False


ROLE_ALLOWED_DOMAINS: Dict[str, set] = {
    "super_admin": {"finance", "merchant", "growth", "delivery", "platform"},
    "finance": {"finance"},
    "sales_rep": {"growth"},
    "delivery_lead": {"delivery"},
    "client": {"merchant"},
    "owner": {"merchant"},
    "manager": {"merchant"},
    "franchise_admin": set(),
    "staff": set(),
}

BLOCKED_CONSUMER_MUTATIONS = frozenset({
    "direct_whatsapp_broadcast",
    "storefront_price_change",
    "direct_consumer_mutation",
    "bulk_whatsapp_blast",
    "auto_price_override",
})


def _normalize_rbac_role(actor_role: str) -> str:
    if actor_role in ("owner", "manager"):
        return "client"
    return actor_role


def _ensure_loop_tables(conn: sqlite3.Connection) -> None:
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
            actor_id TEXT,
            action TEXT NOT NULL,
            entity_type TEXT NOT NULL,
            entity_id TEXT,
            details_json TEXT NOT NULL DEFAULT '{}',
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


# ==============================================================================
# Explicit Tool Permission Registry (Five-Tier RBAC)
# ==============================================================================

TOOL_POLICIES: Dict[str, Dict[str, Any]] = {
    "get_inventory_summary": {
        "access": "read",
        "allowed_roles": frozenset({"owner", "manager", "staff", "franchise_admin", "super_admin"}),
        "requires_human_approval": False,
        "max_per_minute": 30,
    },
    "detect_stockout_risk": {
        "access": "read",
        "allowed_roles": frozenset({"owner", "manager", "staff", "franchise_admin", "super_admin"}),
        "requires_human_approval": False,
        "max_per_minute": 20,
    },
    "create_purchase_order_draft": {
        "access": "write",
        "allowed_roles": frozenset({"owner", "manager", "staff", "super_admin"}),
        "requires_human_approval": False,
        "max_per_minute": 10,
    },
    "approve_purchase_order": {
        "access": "write",
        "allowed_roles": frozenset({"owner", "manager", "super_admin"}),
        "requires_human_approval": True,
        "max_per_minute": 10,
    },
    "validate_gst_invoice": {
        "access": "read",
        "allowed_roles": frozenset({"owner", "manager", "staff", "franchise_admin", "super_admin"}),
        "requires_human_approval": False,
        "max_per_minute": 30,
    },
    "reconcile_gstr2b": {
        "access": "read",
        "allowed_roles": frozenset({"owner", "manager", "super_admin"}),
        "requires_human_approval": False,
        "max_per_minute": 15,
    },
    "get_compliance_deadlines": {
        "access": "read",
        "allowed_roles": frozenset({"owner", "manager", "staff", "franchise_admin", "super_admin"}),
        "requires_human_approval": False,
        "max_per_minute": 30,
    },
    "get_magic_insights": {
        "access": "read",
        "allowed_roles": frozenset({"owner", "manager", "staff", "super_admin"}),
        "requires_human_approval": False,
        "max_per_minute": 15,
    },
    "record_voice_transaction": {
        "access": "write",
        "allowed_roles": frozenset({"owner", "manager", "staff", "super_admin"}),
        "requires_human_approval": True,
        "max_per_minute": 20,
    },
    "get_supplier_mandi_arbitrage": {
        "access": "read",
        "allowed_roles": frozenset({"owner", "manager", "super_admin"}),
        "requires_human_approval": False,
        "max_per_minute": 15,
    },
    "list_operational_loops": {
        "access": "read",
        "allowed_roles": frozenset({"super_admin", "sales_rep", "delivery_lead", "finance", "client", "owner", "manager"}),
        "requires_human_approval": False,
        "max_per_minute": 30,
    },
    "trigger_operational_loop": {
        "access": "write",
        "allowed_roles": frozenset({"super_admin", "sales_rep", "delivery_lead", "finance", "client", "owner", "manager"}),
        "requires_human_approval": False,
        "max_per_minute": 20,
    },
    "pause_operational_loop": {
        "access": "write",
        "allowed_roles": frozenset({"super_admin", "sales_rep", "delivery_lead", "finance", "client", "owner", "manager"}),
        "requires_human_approval": False,
        "max_per_minute": 20,
    },
}


def verify_signed_mcp_context(
    encoded_context: Optional[str],
    signature_hex: Optional[str],
    secret: Optional[str] = None,
) -> VerifiedMcpContext:
    """
    Verifies HMAC-SHA256 signed server identity context forwarded by the
    authenticated upstream gateway. Fails closed if secret or signature is missing.
    """
    key = (secret if secret is not None else os.getenv("MCP_GATEWAY_SECRET", MCP_GATEWAY_SECRET)).strip()
    if not key:
        raise SecurityPolicyException("MCP gateway authentication is not configured.", status_code=503)
    if not encoded_context or not signature_hex:
        raise SecurityPolicyException("Authentication required for MCP tool execution.", status_code=401)

    expected = hmac.new(key.encode("utf-8"), encoded_context.encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, signature_hex.strip()):
        raise SecurityPolicyException("Invalid MCP gateway signature.", status_code=401)

    try:
        padded = encoded_context + "=" * (-len(encoded_context) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded.encode("utf-8")).decode("utf-8"))
    except Exception:
        raise SecurityPolicyException("Malformed MCP identity context.", status_code=401)

    if not isinstance(payload, dict):
        raise SecurityPolicyException("Malformed MCP identity context.", status_code=401)

    uid = str(payload.get("uid") or "").strip()
    role = str(payload.get("role") or "").strip()
    tenant_id = str(payload.get("tenant_id") or payload.get("shopId") or "").strip()
    exp = payload.get("exp")
    human_approved = bool(payload.get("human_approved", False))

    if not uid or role not in VALID_ROLES or not tenant_id:
        raise SecurityPolicyException("Incomplete or unauthorized MCP identity claims.", status_code=403)
    if not isinstance(exp, (int, float)) or exp <= time.time():
        raise SecurityPolicyException("MCP identity context expired.", status_code=401)

    return VerifiedMcpContext(
        uid=uid,
        role=role,
        tenant_id=tenant_id,
        human_approved=human_approved,
    )


def _check_rate_limit(key: str, max_per_minute: int) -> None:
    now = time.time()
    window_start = now - 60.0
    timestamps = [t for t in _RATE_BUCKETS.get(key, []) if t >= window_start]
    if len(timestamps) >= max_per_minute:
        raise SecurityPolicyException("Rate limit exceeded for MCP tool.", status_code=429)
    timestamps.append(now)
    _RATE_BUCKETS[key] = timestamps


def _find_forbidden_override_keys(value: Any) -> List[str]:
    found: List[str] = []
    if isinstance(value, dict):
        for k, v in value.items():
            if k in FORBIDDEN_OVERRIDE_KEYS:
                found.append(str(k))
            found.extend(_find_forbidden_override_keys(v))
    elif isinstance(value, list):
        for item in value:
            found.extend(_find_forbidden_override_keys(item))
    return found


def _scan_arguments_for_injection(value: Any) -> None:
    if isinstance(value, str):
        for pat in PROMPT_INJECTION_PATTERNS:
            if pat.search(value):
                raise SecurityPolicyException("Input blocked by AI safety policy.", status_code=400)
    elif isinstance(value, dict):
        for v in value.values():
            _scan_arguments_for_injection(v)
    elif isinstance(value, list):
        for item in value:
            _scan_arguments_for_injection(item)


def verify_tenant_access(conn: sqlite3.Connection, tenant_id: str, actor_role: Optional[str] = None) -> None:
    row = conn.execute("SELECT id FROM businesses WHERE id=?", (tenant_id,)).fetchone()
    if not row:
        raise SecurityPolicyException("Tenant isolation error: Business not found or access denied.", status_code=403)
    if actor_role and actor_role not in VALID_ROLES:
        raise SecurityPolicyException("Authorization error: Invalid actor role.", status_code=403)


def _write_mcp_audit(
    conn: sqlite3.Connection,
    tenant_id: str,
    actor_id: str,
    action: str,
    entity_type: str,
    entity_id: Optional[str],
    details: Dict[str, Any],
) -> None:
    conn.execute(
        "INSERT INTO audit_log (id, business_id, actor_id, action, entity_type, entity_id, details_json, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (
            f"aud_{uuid.uuid4().hex}",
            tenant_id,
            actor_id,
            action,
            entity_type,
            entity_id,
            json.dumps(details, ensure_ascii=False),
            datetime.now(timezone.utc).isoformat(),
        ),
    )


def _get_idempotent_response(
    conn: sqlite3.Connection,
    idempotency_key: str,
    tenant_id: str,
    tool_name: str,
) -> Optional[Dict[str, Any]]:
    row = conn.execute(
        "SELECT response_json FROM mcp_idempotency_keys WHERE idempotency_key=? AND business_id=? AND tool_name=?",
        (idempotency_key, tenant_id, tool_name),
    ).fetchone()
    if row:
        return json.loads(row["response_json"])
    return None


def _save_idempotent_response(
    conn: sqlite3.Connection,
    idempotency_key: str,
    tenant_id: str,
    tool_name: str,
    actor_id: str,
    response: Dict[str, Any],
) -> None:
    conn.execute(
        "INSERT OR REPLACE INTO mcp_idempotency_keys "
        "(idempotency_key, business_id, tool_name, actor_id, response_json, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (
            idempotency_key,
            tenant_id,
            tool_name,
            actor_id,
            json.dumps(response, ensure_ascii=False),
            datetime.now(timezone.utc).isoformat(),
        ),
    )


def _fallback_record_voice_transaction(
    conn: sqlite3.Connection,
    tenant_id: str,
    actor_id: str,
    voice_text: str,
) -> Dict[str, Any]:
    """Standalone SQLite fallback when core_brain is not installed."""
    amount_match = re.search(r"(\d+(?:\.\d+)?)", voice_text)
    amount = float(amount_match.group(1)) if amount_match else 0.0
    lower_text = voice_text.lower()
    is_credit = any(tok in lower_text for tok in ("jama", "paid", "received", "diya", "diye", "credit"))
    entry_type = "credit" if is_credit else "debit"
    tx_id = f"vtx_{uuid.uuid4().hex[:12]}"
    now_iso = datetime.now(timezone.utc).isoformat()

    tables = {
        row["name"]
        for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
    }
    if "ledger_entries" in tables:
        conn.execute(
            "INSERT INTO ledger_entries (id, business_id, customer_id, entry_type, amount, notes, created_by, created_at) "
            "VALUES (?, ?, NULL, ?, ?, ?, ?, ?)",
            (tx_id, tenant_id, entry_type, amount, voice_text, actor_id, now_iso),
        )

    reply = (
        f"Recorded {entry_type} transaction of INR {amount:.2f} for '{voice_text}'."
        if is_credit
        else f"Recorded udhaar/debit transaction of INR {amount:.2f} for '{voice_text}'."
    )
    return {
        "transaction_id": tx_id,
        "tenant_id": tenant_id,
        "entry_type": entry_type,
        "amount": amount,
        "voice_text": voice_text,
        "reply": reply,
        "actor_id": actor_id,
    }

def verify_loop_role_access(
    conn: sqlite3.Connection,
    tenant_id: str,
    actor_role: Optional[str],
    target_domain: Optional[str] = None,
    target_business_id: Optional[str] = None,
    action: str = "ACCESS",
    actor_id: str = "mcp-gateway",
):
    if not actor_role:
        raise SecurityPolicyException("Authorization error: actor_role is required for operational loop tools.")
    verify_tenant_access(conn, tenant_id, actor_role)
    if actor_role == "super_admin":
        return

    allowed_domains = ROLE_ALLOWED_DOMAINS.get(actor_role, set())
    if not allowed_domains:
        _record_loop_audit(conn, tenant_id, "LOOP_ACCESS_DENIED", None, {"actor_role": actor_role, "action": action}, actor_id=actor_id)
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
            actor_id=actor_id,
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
            actor_id=actor_id,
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
    actor_id: str = "mcp-gateway",
):
    _ensure_loop_tables(conn)
    ensure_mcp_schema(conn)
    _write_mcp_audit(conn, tenant_id, actor_id, action, "operational_loop", entity_id or "", details)
    conn.commit()

# ==============================================================================
# MCP Tool Registry & Declarations (No tenant_id or approver_role inputs exposed)
# ==============================================================================

MCP_TOOL_DEFINITIONS: List[Dict[str, Any]] = [
    {
        "name": "get_inventory_summary",
        "description": "Returns current inventory levels, items below reorder threshold, and total valuation for the authenticated tenant.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "low_stock_only": {"type": "boolean", "default": False}
            },
        },
    },
    {
        "name": "detect_stockout_risk",
        "description": "Calculates stockout risks based on current inventory, safety stock, and recent sales velocity for the authenticated tenant.",
        "inputSchema": {
            "type": "object",
            "properties": {},
        },
    },
    {
        "name": "create_purchase_order_draft",
        "description": "Prepares a draft purchase order (Level 3 Prepare). Does NOT finalize or disburse funds.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "supplier_name": {"type": "string"},
                "items": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "product_id": {"type": "string"},
                            "quantity": {"type": "number"},
                            "unit_cost": {"type": "number"},
                        },
                        "required": ["product_id", "quantity", "unit_cost"],
                    },
                },
                "notes": {"type": "string"},
            },
            "required": ["supplier_name", "items"],
        },
    },
    {
        "name": "approve_purchase_order",
        "description": "Maker-checker approval: Authorizes or rejects a draft purchase order. Requires verified owner/manager identity and human approval.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "order_id": {"type": "string"},
                "action": {"type": "string", "enum": ["approve", "reject"]},
            },
            "required": ["order_id", "action"],
        },
    },
    {
        "name": "validate_gst_invoice",
        "description": "Validates GST invoice data, GSTIN format, tax calculation (CGST/SGST vs IGST), and mandatory tax rules.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "supplier_gstin": {"type": "string"},
                "recipient_gstin": {"type": "string"},
                "taxable_value": {"type": "number"},
                "gst_rate": {"type": "number"},
            },
            "required": ["supplier_gstin", "recipient_gstin", "taxable_value", "gst_rate"],
        },
    },
    {
        "name": "reconcile_gstr2b",
        "description": "Performs automated reconciliation between purchase register and GSTR-2B ITC download.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "purchase_register": {"type": "array"},
                "gstr2b_records": {"type": "array"},
            },
            "required": ["purchase_register", "gstr2b_records"],
        },
    },
    {
        "name": "get_compliance_deadlines",
        "description": "Returns upcoming statutory deadlines for GST, Advance Tax, and Direct Taxes.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "financial_year": {"type": "string", "default": "2026-27"}
            },
        },
    },
    {
        "name": "get_magic_insights",
        "description": "The 'Magic Button' (Aaj ki AI Insights). Returns low stock reorders, missed regular customers, and Hinglish WhatsApp ready offers.",
        "inputSchema": {
            "type": "object",
            "properties": {},
        },
    },
    {
        "name": "record_voice_transaction",
        "description": "Processes voice or text bookkeeping command (e.g. 'Mishra ji ne 5kg daal udhaar li' or 'Sharma ji ne 500 jama kiye') and updates digital ledger.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "voice_text": {"type": "string", "description": "Hindi or Hinglish natural speech command"}
            },
            "required": ["voice_text"],
        },
    },
    {
        "name": "get_supplier_mandi_arbitrage",
        "description": "Compares shop's current purchase costs against local Mandi wholesale benchmark rates to identify margin savings.",
        "inputSchema": {
            "type": "object",
            "properties": {},
        },
    },
    {
        "name": "list_operational_loops",
        "description": "Lists recurring operational loops scoped by verified tenant isolation and 5-tier RBAC role.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "domain": {"type": "string", "description": "Optional domain filter (finance, merchant, growth, delivery)"},
                "status": {"type": "string", "description": "Optional status filter (ACTIVE, PAUSED)"},
            },
        },
    },
    {
        "name": "trigger_operational_loop",
        "description": "Triggers an authorized operational loop with deterministic idempotency key and maker-checker guardrails.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "loop_id": {"type": "string", "description": "Target OperationalLoop ID"},
                "idempotency_key": {"type": "string", "description": "Optional deterministic idempotency key"},
                "requested_action": {"type": "string", "description": "Optional action tag evaluated by guardrails"},
                "approval_id": {"type": "string", "description": "Maker-checker approval ID if consumer mutation is requested"},
                "payload": {"type": "object", "description": "Optional payload forwarded to n8n"},
            },
            "required": ["loop_id"],
        },
    },
    {
        "name": "pause_operational_loop",
        "description": "Immediately pauses an authorized operational loop, removing its repeatable schedule and recording an audit entry.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "loop_id": {"type": "string", "description": "Target OperationalLoop ID"},
                "reason": {"type": "string", "description": "Audit reason for pausing the loop"},
            },
            "required": ["loop_id"],
        },
    },
]


# ==============================================================================
# Hardened MCP Tool Execution Engine
# ==============================================================================

def execute_mcp_tool(
    tool_name: str,
    arguments: Dict[str, Any],
    context: Optional[VerifiedMcpContext] = None,
    idempotency_key: Optional[str] = None,
) -> Dict[str, Any]:
    if context is None:
        raise SecurityPolicyException(
            "Verified server identity context is required to execute MCP tools.",
            status_code=401,
        )

    policy = TOOL_POLICIES.get(tool_name)
    if not policy:
        raise SecurityPolicyException(f"Tool '{tool_name}' is not allowed.", status_code=403)

    # Reject any client attempt to inject privileged identity/tenant parameters
    forged = sorted(set(_find_forbidden_override_keys(arguments or {})))
    if forged:
        raise SecurityPolicyException(
            f"Forbidden identity/tenant override parameters supplied: {', '.join(forged)}",
            status_code=403,
        )

    if context.role not in policy["allowed_roles"]:
        raise SecurityPolicyException(
            f"Role '{context.role}' is not permitted to invoke '{tool_name}'.",
            status_code=403,
        )

    _check_rate_limit(f"{context.tenant_id}:{context.uid}:{tool_name}", policy["max_per_minute"])
    _scan_arguments_for_injection(arguments)

    if policy["requires_human_approval"] and not context.human_approved:
        return {
            "status": "approval_required",
            "tool": tool_name,
            "tenant_id": context.tenant_id,
            "message": "Explicit human owner/manager approval is required before executing this sensitive operation.",
        }

    if tool_name == "validate_gst_invoice":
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
            rate_percent=arguments["gst_rate"],
        )
        return {
            "valid": True,
            "supplier": s_val,
            "recipient": r_val,
            "tax_breakdown": breakdown,
        }

    if tool_name == "reconcile_gstr2b":
        pr = arguments.get("purchase_register", [])
        g2b = arguments.get("gstr2b_records", [])
        return match_gstr2b(pr, g2b)

    if tool_name == "get_compliance_deadlines":
        fy = str(arguments.get("financial_year", "2026-27"))
        return {"financial_year": fy, "obligations": get_compliance_calendar(fy)}

    if tool_name == "approve_purchase_order":
        order_id = str(arguments.get("order_id") or "").strip()
        action = str(arguments.get("action") or "").strip()
        if not order_id or action not in ("approve", "reject"):
            raise SecurityPolicyException("Invalid purchase order approval parameters.", status_code=400)

    tenant_id = context.tenant_id
    clean_idem_key = idempotency_key.strip() if isinstance(idempotency_key, str) and idempotency_key.strip() else None

    with get_db() as conn:
        ensure_mcp_schema(conn)
        verify_tenant_access(conn, tenant_id, context.role)

        if clean_idem_key and tool_name in IDEMPOTENT_WRITE_TOOLS:
            cached = _get_idempotent_response(conn, clean_idem_key, tenant_id, tool_name)
            if cached is not None:
                return cached

        if tool_name == "get_inventory_summary":
            low_only = bool(arguments.get("low_stock_only", False))
            query = "SELECT * FROM products WHERE business_id=?"
            if low_only:
                query += " AND quantity <= reorder_level"
            rows = conn.execute(query, (tenant_id,)).fetchall()
            products = [dict(r) for r in rows]
            total_valuation = sum((p["quantity"] * (p["cost_price"] or 0)) for p in products)
            return {
                "tenant_id": tenant_id,
                "total_products": len(products),
                "total_valuation": round(total_valuation, 2),
                "products": products,
            }

        elif tool_name == "detect_stockout_risk":
            rows = conn.execute(
                "SELECT id, name, sku, quantity, reorder_level, cost_price, selling_price "
                "FROM products WHERE business_id=? AND quantity <= reorder_level",
                (tenant_id,),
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
                    "evidence": f"Current stock ({p['quantity']}) has reached or fallen below safety stock ({p['reorder_level']}).",
                })
            return {
                "tenant_id": tenant_id,
                "at_risk_count": len(risks),
                "items_at_risk": risks,
            }

        elif tool_name == "create_purchase_order_draft":
            supplier = str(arguments.get("supplier_name") or "").strip()
            items = arguments.get("items") or []
            if not supplier or not isinstance(items, list) or len(items) == 0:
                raise SecurityPolicyException("Invalid purchase order draft payload.", status_code=400)

            total_amount = 0.0
            for item in items:
                qty = float(item["quantity"])
                cost = float(item["unit_cost"])
                if qty <= 0 or cost < 0:
                    raise SecurityPolicyException("Item quantity must be > 0 and cost >= 0.", status_code=400)
                total_amount += qty * cost

            po_id = f"po_{uuid.uuid4().hex}"
            now_iso = datetime.now(timezone.utc).isoformat()
            conn.execute(
                "INSERT INTO purchase_orders (id, business_id, supplier_name, items_json, total_amount, status, created_by, created_at) "
                "VALUES (?, ?, ?, ?, ?, 'draft', ?, ?)",
                (po_id, tenant_id, supplier, json.dumps(items), total_amount, context.uid, now_iso),
            )
            _write_mcp_audit(
                conn,
                tenant_id,
                context.uid,
                "PO_DRAFT_CREATED",
                "purchase_order",
                po_id,
                {"total": total_amount, "supplier": supplier},
            )
            result = {
                "order_id": po_id,
                "tenant_id": tenant_id,
                "status": "draft",
                "supplier_name": supplier,
                "total_amount": round(total_amount, 2),
                "items_count": len(items),
                "created_by": context.uid,
                "message": "Draft purchase order created. Requires authorized owner/manager approval before execution.",
            }
            if clean_idem_key:
                _save_idempotent_response(conn, clean_idem_key, tenant_id, tool_name, context.uid, result)
            conn.commit()
            return result

        elif tool_name == "approve_purchase_order":
            order_id = str(arguments.get("order_id") or "").strip()
            action = str(arguments.get("action") or "").strip()

            row = conn.execute(
                "SELECT * FROM purchase_orders WHERE id=? AND business_id=?",
                (order_id, tenant_id),
            ).fetchone()
            if not row:
                raise SecurityPolicyException("Purchase order not found for authorized tenant.", status_code=404)

            created_by = row["created_by"] if "created_by" in row.keys() else None
            if created_by and created_by == context.uid:
                raise SecurityPolicyException(
                    "Maker-checker violation: Actor cannot approve or reject their own purchase order draft.",
                    status_code=403,
                )

            if row["status"] != "draft":
                raise ConflictError(
                    f"Purchase order '{order_id}' cannot be {action}d because its status is '{row['status']}' (only 'draft' orders can be modified)."
                )

            new_status = "approved" if action == "approve" else "rejected"
            cursor = conn.execute(
                "UPDATE purchase_orders SET status=? WHERE id=? AND business_id=? AND status='draft'",
                (new_status, order_id, tenant_id),
            )
            if cursor.rowcount == 0:
                raise ConflictError(
                    f"Purchase order '{order_id}' could not be updated because it is no longer in 'draft' status."
                )
            _write_mcp_audit(
                conn,
                tenant_id,
                context.uid,
                f"PO_{new_status.upper()}",
                "purchase_order",
                order_id,
                {"verified_role": context.role, "action": action},
            )
            result = {
                "success": True,
                "order_id": order_id,
                "status": new_status,
                "approved_by_uid": context.uid,
                "approved_by_role": context.role,
            }
            if clean_idem_key:
                _save_idempotent_response(conn, clean_idem_key, tenant_id, tool_name, context.uid, result)
            conn.commit()
            return result

        elif tool_name == "get_magic_insights":
            try:
                import core_brain  # type: ignore

                reorders = core_brain.CoreBrainEngine.detect_urgent_reorders(conn, tenant_id)
                freqs = core_brain.CoreBrainEngine.calculate_customer_frequencies(conn, tenant_id)
                missed = core_brain.CoreBrainEngine.detect_missed_customers(freqs)
                offers = core_brain.CoreBrainEngine.generate_ready_offers(missed, "DukaanMitra Store")
                return {
                    "tenant_id": tenant_id,
                    "urgent_reorders": reorders,
                    "missed_customers": missed,
                    "ready_offers": offers,
                }
            except ImportError:
                rows = conn.execute(
                    "SELECT id, name, sku, quantity, reorder_level FROM products "
                    "WHERE business_id=? AND quantity <= reorder_level",
                    (tenant_id,),
                ).fetchall()
                return {
                    "tenant_id": tenant_id,
                    "urgent_reorders": [dict(r) for r in rows],
                    "missed_customers": [],
                    "ready_offers": [],
                }

        elif tool_name == "record_voice_transaction":
            voice_text = str(arguments.get("voice_text") or "").strip()
            if not voice_text:
                raise SecurityPolicyException("voice_text is required.", status_code=400)

            try:
                import core_brain  # type: ignore

                res = core_brain.VoiceBookkeepingParser.parse_speech_command(conn, tenant_id, voice_text)
                tx_id = str(res.get("transaction_id") or res.get("id") or f"vtx_{uuid.uuid4().hex[:12]}")
                result = dict(res)
                result.setdefault("transaction_id", tx_id)
                result.setdefault("tenant_id", tenant_id)
                result["actor_id"] = context.uid
            except ImportError:
                result = _fallback_record_voice_transaction(conn, tenant_id, context.uid, voice_text)
                tx_id = result["transaction_id"]

            _write_mcp_audit(
                conn,
                tenant_id,
                context.uid,
                "VOICE_TRANSACTION_RECORDED",
                "ledger",
                tx_id,
                {"voice_text": voice_text, "verified_role": context.role},
            )
            if clean_idem_key:
                _save_idempotent_response(conn, clean_idem_key, tenant_id, tool_name, context.uid, result)
            conn.commit()
            return result

        elif tool_name == "get_supplier_mandi_arbitrage":
            try:
                import core_brain  # type: ignore

                arb = core_brain.SupplierRateAnalyzer.analyze_margins_and_savings(conn, tenant_id)
                return arb if isinstance(arb, dict) else {"tenant_id": tenant_id, "opportunities": arb}
            except ImportError:
                rows = conn.execute(
                    "SELECT id, name, cost_price, selling_price FROM products WHERE business_id=?",
                    (tenant_id,),
                ).fetchall()
                return {
                    "tenant_id": tenant_id,
                    "opportunities": [dict(r) for r in rows],
                }

        elif tool_name == "list_operational_loops":
            actor_role = context.role
            domain_filter = arguments.get("domain")
            status_filter = arguments.get("status")
            verify_loop_role_access(
                conn,
                tenant_id,
                actor_role,
                target_domain=domain_filter,
                action="LIST",
                actor_id=context.uid,
            )

            core_url = os.getenv("CORE_ENGINE_URL", "").strip().rstrip("/")
            if core_url and requests is not None:
                headers = _sign_core_auth_headers(tenant_id, actor_role, actor_uid=context.uid)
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
            actor_role = context.role
            loop_id = arguments.get("loop_id")
            requested_action = str(arguments.get("requested_action") or "").strip().lower()
            approval_id = arguments.get("approval_id")
            payload = arguments.get("payload") or {}

            verify_loop_role_access(conn, tenant_id, actor_role, action="TRIGGER", actor_id=context.uid)

            core_url = os.getenv("CORE_ENGINE_URL", "").strip().rstrip("/")
            if core_url and requests is not None:
                headers = _sign_core_auth_headers(tenant_id, actor_role, actor_uid=context.uid)
                resp = requests.post(
                    f"{core_url}/api/loops/{loop_id}/trigger",
                    headers=headers,
                    json={
                        "triggerType": "MCP",
                        "idempotencyKey": arguments.get("idempotency_key") or clean_idem_key,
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
                actor_id=context.uid,
            )

            now_iso = datetime.now(timezone.utc).isoformat()
            idem_key = arguments.get("idempotency_key") or clean_idem_key or hashlib.sha256(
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
                _record_loop_audit(
                    conn,
                    tenant_id,
                    "LOOP_GUARDRAIL_BLOCKED",
                    loop_id,
                    {"run_id": run_id, "reason": reason},
                    actor_id=context.uid,
                )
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
            _record_loop_audit(
                conn,
                tenant_id,
                "LOOP_TRIGGERED",
                loop_id,
                {"run_id": run_id, "actor_role": actor_role, "idempotency_key": idem_key},
                actor_id=context.uid,
            )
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
            actor_role = context.role
            loop_id = arguments.get("loop_id")
            reason = arguments.get("reason") or "Paused via MCP gateway"

            verify_loop_role_access(conn, tenant_id, actor_role, action="PAUSE", actor_id=context.uid)

            core_url = os.getenv("CORE_ENGINE_URL", "").strip().rstrip("/")
            if core_url and requests is not None:
                headers = _sign_core_auth_headers(tenant_id, actor_role, actor_uid=context.uid)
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
                actor_id=context.uid,
            )

            now_iso = datetime.now(timezone.utc).isoformat()
            conn.execute(
                "UPDATE operational_loops SET status='PAUSED', paused_at=? WHERE id=?",
                (now_iso, loop_id),
            )
            _record_loop_audit(
                conn,
                tenant_id,
                "LOOP_PAUSED",
                loop_id,
                {"actor_role": actor_role, "reason": reason, "paused_at": now_iso},
                actor_id=context.uid,
            )
            return {
                "success": True,
                "loop_id": loop_id,
                "status": "PAUSED",
                "paused_at": now_iso,
                "reason": reason,
            }

        raise SecurityPolicyException(f"Unknown MCP tool: {tool_name}", status_code=403)


# ==============================================================================
# Model Context Protocol (MCP) Router & AI Plugin Gateway
# ==============================================================================

mcp_router = APIRouter(tags=["Model Context Protocol (MCP) & External AI Integration"])

class McpToolCallRequest(BaseModel):
    tool_name: str
    arguments: Dict[str, Any] = {}


class McpListToolsRequest(BaseModel):
    cursor: Optional[str] = None


@mcp_router.get("/.well-known/ai-plugin.json")
def get_ai_plugin_manifest():
    """Manifest declares bearer authentication required (never auth: none)."""
    return {
        "schema_version": "v1",
        "name_for_human": "DukaanMitra AI Business OS",
        "name_for_model": "dukaanmitra_business_os",
        "description_for_human": "Manage retail store inventory, record Udhaar Khata, and run WhatsApp marketing using DukaanMitra.",
        "description_for_model": "Authenticated MCP toolset for MSME retail shops with strict tenant scoping and maker-checker approvals.",
        "auth": {"type": "service_http", "authorization_type": "bearer"},
        "api": {
            "type": "openapi",
            "url": "https://api.dukaanmitra.in/openapi.json",
        },
        "logo_url": "https://dukaanmitra.in/logo.svg",
        "contact_email": "support@dukaanmitra.in",
        "legal_info_url": "https://dukaanmitra.in/terms",
    }


@mcp_router.post("/api/v1/mcp/tools/list")
@mcp_router.get("/api/v1/mcp/tools/list")
def list_mcp_tools(
    x_mcp_context: Optional[str] = Header(default=None),
    x_mcp_signature: Optional[str] = Header(default=None),
):
    """Returns allowed Model Context Protocol (MCP) tools filtered by the caller's verified role."""
    try:
        ctx = verify_signed_mcp_context(x_mcp_context, x_mcp_signature)
    except SecurityPolicyException as exc:
        raise HTTPException(
            status_code=exc.status_code,
            detail={
                "isError": True,
                "error": "SecurityPolicyException",
                "message": str(exc),
            },
        )

    allowed_tools = [
        t
        for t in MCP_TOOL_DEFINITIONS
        if ctx.role in TOOL_POLICIES.get(t["name"], {}).get("allowed_roles", frozenset())
    ]
    return {
        "tools": allowed_tools,
        "protocolVersion": "2024-11-05",
        "serverInfo": {
            "name": "dukaanmitra-mcp-gateway",
            "version": "2.0.0",
        },
    }


@mcp_router.post("/api/v1/mcp/tools/call")
def call_mcp_tool(
    body: McpToolCallRequest,
    x_mcp_context: Optional[str] = Header(default=None),
    x_mcp_signature: Optional[str] = Header(default=None),
    idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
):
    """Executes an MCP tool strictly bound to the verified server identity context."""
    try:
        ctx = verify_signed_mcp_context(x_mcp_context, x_mcp_signature)
        res = execute_mcp_tool(
            body.tool_name,
            body.arguments,
            context=ctx,
            idempotency_key=idempotency_key,
        )
        return {
            "content": [{
                "type": "text",
                "text": json.dumps(res, ensure_ascii=False),
            }]
        }
    except HTTPException:
        raise
    except SecurityPolicyException as exc:
        raise HTTPException(
            status_code=exc.status_code,
            detail={
                "isError": True,
                "error": "SecurityPolicyException",
                "message": str(exc),
                "tool_name": body.tool_name,
            },
        )
    except ConflictError as exc:
        raise HTTPException(
            status_code=409,
            detail={
                "isError": True,
                "error": "ConflictError",
                "message": str(exc),
                "tool_name": body.tool_name,
            },
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail={
                "isError": True,
                "error": "ValueError",
                "message": str(exc),
                "tool_name": body.tool_name,
            },
        )
    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail={
                "isError": True,
                "error": type(exc).__name__,
                "message": "MCP tool execution failed.",
                "tool_name": body.tool_name,
            },
        )
