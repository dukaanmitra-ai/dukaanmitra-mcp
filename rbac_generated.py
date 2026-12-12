"""
AUTO-GENERATED FILE — DO NOT EDIT MANUALLY
Source: rbac-policy.json (v1.0.0, sha256:fa0f617bc4ed1883)
Regenerate via: python3 scripts/generate_rbac.py
"""

from enum import Enum
from typing import Any, Dict, FrozenSet, Optional

RBAC_SCHEMA_VERSION: str = "1.0.0"
DEFAULT_SELF_REGISTRATION_ROLE: str = "client"


class CanonicalRole(str, Enum):
    SUPER_ADMIN = "super_admin"
    SALES_REP = "sales_rep"
    DELIVERY_LEAD = "delivery_lead"
    FINANCE = "finance"
    CLIENT = "client"


CANONICAL_ROLES: FrozenSet[str] = frozenset({"super_admin", "sales_rep", "delivery_lead", "finance", "client"})

LEGACY_ROLE_ALIASES: Dict[str, str] = {
    "owner": "client",
    "staff": "client",
    "manager": "delivery_lead",
    "franchise_admin": "sales_rep",
    "operator": "delivery_lead",
    "merchant": "client",
    "superadmin": "super_admin",
}

SANDBOX_LEGACY_ROLE_ALIASES: Dict[str, str] = {
    "operations": "delivery_lead",
    "support": "sales_rep",
    "developer": "super_admin",
}

VALID_ROLES: FrozenSet[str] = frozenset({"super_admin", "sales_rep", "delivery_lead", "finance", "client", "owner", "staff", "manager", "franchise_admin", "operator", "merchant", "superadmin"})


def normalize_role(raw_role: Optional[str], include_sandbox_aliases: bool = False) -> Optional[str]:
    """Deterministically normalizes a canonical or legacy role to its canonical 5-tier role."""
    if not isinstance(raw_role, str):
        return None
    cleaned = raw_role.strip().lower()
    if cleaned in CANONICAL_ROLES:
        return cleaned
    if cleaned in LEGACY_ROLE_ALIASES:
        return LEGACY_ROLE_ALIASES[cleaned]
    if include_sandbox_aliases and cleaned in SANDBOX_LEGACY_ROLE_ALIASES:
        return SANDBOX_LEGACY_ROLE_ALIASES[cleaned]
    return None


TOOL_POLICIES: Dict[str, Dict[str, Any]] = {
    "get_inventory_summary": {
        "access": "read",
        "allowed_roles": frozenset({"client", "delivery_lead", "finance", "franchise_admin", "manager", "merchant", "operator", "owner", "sales_rep", "staff", "super_admin", "superadmin"}),
        "requires_human_approval": False,
        "max_per_minute": 30,
    },
    "detect_stockout_risk": {
        "access": "read",
        "allowed_roles": frozenset({"client", "delivery_lead", "finance", "franchise_admin", "manager", "merchant", "operator", "owner", "sales_rep", "staff", "super_admin", "superadmin"}),
        "requires_human_approval": False,
        "max_per_minute": 20,
    },
    "create_purchase_order_draft": {
        "access": "write",
        "allowed_roles": frozenset({"client", "delivery_lead", "manager", "merchant", "operator", "owner", "staff", "super_admin", "superadmin"}),
        "requires_human_approval": False,
        "max_per_minute": 10,
    },
    "approve_purchase_order": {
        "access": "write",
        "allowed_roles": frozenset({"client", "finance", "manager", "merchant", "owner", "super_admin", "superadmin"}),
        "requires_human_approval": True,
        "max_per_minute": 10,
    },
    "validate_gst_invoice": {
        "access": "read",
        "allowed_roles": frozenset({"client", "delivery_lead", "finance", "franchise_admin", "manager", "merchant", "operator", "owner", "sales_rep", "staff", "super_admin", "superadmin"}),
        "requires_human_approval": False,
        "max_per_minute": 30,
    },
    "reconcile_gstr2b": {
        "access": "read",
        "allowed_roles": frozenset({"client", "finance", "manager", "merchant", "owner", "super_admin", "superadmin"}),
        "requires_human_approval": False,
        "max_per_minute": 15,
    },
    "get_compliance_deadlines": {
        "access": "read",
        "allowed_roles": frozenset({"client", "delivery_lead", "finance", "franchise_admin", "manager", "merchant", "operator", "owner", "sales_rep", "staff", "super_admin", "superadmin"}),
        "requires_human_approval": False,
        "max_per_minute": 30,
    },
    "get_magic_insights": {
        "access": "read",
        "allowed_roles": frozenset({"client", "delivery_lead", "finance", "franchise_admin", "manager", "merchant", "operator", "owner", "sales_rep", "staff", "super_admin", "superadmin"}),
        "requires_human_approval": False,
        "max_per_minute": 15,
    },
    "record_voice_transaction": {
        "access": "write",
        "allowed_roles": frozenset({"client", "manager", "merchant", "owner", "staff", "super_admin", "superadmin"}),
        "requires_human_approval": True,
        "max_per_minute": 20,
    },
    "get_supplier_mandi_arbitrage": {
        "access": "read",
        "allowed_roles": frozenset({"client", "delivery_lead", "finance", "manager", "merchant", "operator", "owner", "super_admin", "superadmin"}),
        "requires_human_approval": False,
        "max_per_minute": 15,
    },
    "add_ledger_entry_proposal": {
        "access": "write",
        "allowed_roles": frozenset({"client", "merchant", "owner", "staff", "super_admin", "superadmin"}),
        "requires_human_approval": True,
        "max_per_minute": 20,
    },
}

ALL_SANDBOX_AGENTS: FrozenSet[str] = frozenset({"inventory", "procurement", "pricing", "marketing", "shopping", "credit_recovery"})

ROLE_AGENT_ALLOWLIST: Dict[str, FrozenSet[str]] = {
    "super_admin": frozenset({"inventory", "procurement", "pricing", "marketing", "shopping", "credit_recovery"}),
    "sales_rep": frozenset({"inventory", "marketing", "shopping"}),
    "delivery_lead": frozenset({"inventory", "procurement", "pricing", "marketing", "shopping"}),
    "finance": frozenset({"inventory", "procurement", "pricing", "marketing", "shopping", "credit_recovery"}),
    "client": frozenset({"inventory", "procurement", "pricing", "marketing", "shopping", "credit_recovery"}),
    "owner": frozenset({"inventory", "procurement", "pricing", "marketing", "shopping", "credit_recovery"}),
    "staff": frozenset({"inventory", "marketing", "shopping"}),
    "manager": frozenset({"inventory", "procurement", "pricing", "marketing", "shopping", "credit_recovery"}),
    "franchise_admin": frozenset({"inventory", "procurement", "pricing", "marketing", "shopping", "credit_recovery"}),
    "operator": frozenset({"inventory", "procurement", "pricing", "marketing", "shopping", "credit_recovery"}),
    "merchant": frozenset({"inventory", "procurement", "pricing", "marketing", "shopping", "credit_recovery"}),
    "superadmin": frozenset({"inventory", "procurement", "pricing", "marketing", "shopping", "credit_recovery"}),
    "operations": frozenset({"inventory", "procurement", "pricing", "marketing", "shopping"}),
    "support": frozenset({"inventory", "marketing", "shopping"}),
    "developer": frozenset({"inventory", "procurement", "pricing", "marketing", "shopping", "credit_recovery"}),
}

APPROVER_ROLES: FrozenSet[str] = frozenset({"client", "finance", "merchant", "owner", "super_admin", "superadmin"})
