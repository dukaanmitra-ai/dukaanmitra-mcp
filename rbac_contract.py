"""
Canonical five-tier RBAC contract bindings for DukaanMitra MCP Server.
Synchronized with rbac_contract.json (identical to packages/rbac-contract/contract.json).
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Dict, FrozenSet, Optional, Tuple

CONTRACT_VERSION = "1.0.0"
CONTRACT_SHA256 = "dbbc301313e4cb59ff041515bf009c6f7b0659d9e749a5aa5a07a4da00a903b5"

CANONICAL_ROLES: Tuple[str, ...] = (
    "super_admin",
    "sales_rep",
    "delivery_lead",
    "finance",
    "client",
)
CANONICAL_ROLE_SET: FrozenSet[str] = frozenset(CANONICAL_ROLES)

LEGACY_ROLE_ALIASES: Dict[str, str] = {
    "owner": "client",
    "merchant": "client",
    "superadmin": "super_admin",
    "manager": "delivery_lead",
    "franchise_admin": "delivery_lead",
    "operations": "delivery_lead",
    "staff": "sales_rep",
    "support": "sales_rep",
    "viewer": "sales_rep",
}

APPROVER_ROLES: FrozenSet[str] = frozenset({"super_admin", "finance", "client"})
OPERATIONAL_WRITE_ROLES: FrozenSet[str] = CANONICAL_ROLE_SET
MANAGEMENT_ROLES: FrozenSet[str] = frozenset({"super_admin", "finance", "delivery_lead", "client"})
BLOCKED_ACTOR_ROLES: FrozenSet[str] = frozenset({"bot", "ai", "system"})


def is_legacy_aliases_enabled(override: Optional[bool] = None) -> bool:
    """
    Phase-two cutover flag: set RBAC_ALLOW_LEGACY_ALIASES=false to disable legacy
    role aliases once all records use canonical five-tier roles.
    """
    if override is not None:
        return override
    raw = os.getenv("RBAC_ALLOW_LEGACY_ALIASES", "true").strip().lower()
    return raw not in ("false", "0", "no", "off")


def resolve_role(raw_role: Optional[str], allow_legacy_aliases: Optional[bool] = None) -> Optional[str]:
    """
    Resolves a raw role string into one of the five canonical roles.
    Fails closed (returns None) for unknown roles, blocked bot/system roles,
    or legacy roles when phase-two alias cutoff is enabled.
    """
    if not isinstance(raw_role, str):
        return None
    normalized = raw_role.strip().lower()
    if not normalized or normalized in BLOCKED_ACTOR_ROLES:
        return None
    if normalized in CANONICAL_ROLE_SET:
        return normalized
    if is_legacy_aliases_enabled(allow_legacy_aliases):
        return LEGACY_ROLE_ALIASES.get(normalized)
    return None


def can_approve(raw_role: Optional[str], allow_legacy_aliases: Optional[bool] = None) -> bool:
    resolved = resolve_role(raw_role, allow_legacy_aliases=allow_legacy_aliases)
    return resolved in APPROVER_ROLES if resolved else False


def verify_contract_checksum(contract_path: Optional[Path] = None) -> bool:
    path = contract_path or (Path(__file__).resolve().parent / "rbac_contract.json")
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    if digest != CONTRACT_SHA256:
        raise ValueError(
            f"RBAC contract checksum mismatch: expected {CONTRACT_SHA256}, got {digest}"
        )
    data = json.loads(path.read_text(encoding="utf-8"))
    if tuple(data["canonicalRoles"]) != CANONICAL_ROLES:
        raise ValueError("RBAC canonicalRoles mismatch with rbac_contract.json")
    if data["legacyRoleAliases"] != LEGACY_ROLE_ALIASES:
        raise ValueError("RBAC legacyRoleAliases mismatch with rbac_contract.json")
    return True
