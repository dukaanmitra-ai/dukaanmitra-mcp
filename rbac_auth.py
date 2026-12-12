"""
DukaanMitra MCP Bearer Authentication & Canonical 5-Tier RBAC Enforcement
"""

import base64
import hashlib
import hmac
import json
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, FrozenSet, Optional

from fastapi import Header, HTTPException

_CONTRACT_PATH = Path(__file__).resolve().parent / "contracts" / "rbac-contract.v1.json"
with _CONTRACT_PATH.open("r", encoding="utf-8") as _contract_file:
    RBAC_CONTRACT: Dict[str, Any] = json.load(_contract_file)

CANONICAL_ROLES: FrozenSet[str] = frozenset(RBAC_CONTRACT["canonicalRoles"])
LEGACY_ROLE_MIGRATION_MAP: Dict[str, str] = dict(RBAC_CONTRACT["legacyRoleMigrationMap"])

TOOL_ALLOWLIST_BY_ROLE: Dict[str, FrozenSet[str]] = {
    role_name: frozenset(tools)
    for role_name, tools in RBAC_CONTRACT["services"]["dukaanmitraMcp"]["tools"].items()
}

APPROVER_ROLES: FrozenSet[str] = frozenset(
    RBAC_CONTRACT["services"]["dukaanmitraMcp"]["approverRoles"]
)


@dataclass(frozen=True)
class VerifiedCaller:
    sub: str
    raw_role: str
    canonical_role: str
    tenant_id: Optional[str] = None


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def get_mcp_jwt_secret() -> str:
    secret = (
        os.getenv("MCP_JWT_SECRET")
        or os.getenv("DUKAANMITRA_JWT_SECRET")
        or os.getenv("JWT_SECRET")
        or ""
    ).strip()
    if not secret:
        raise RuntimeError(
            "MCP_JWT_SECRET (or DUKAANMITRA_JWT_SECRET / JWT_SECRET) must be set."
        )
    return secret


def resolve_canonical_role(role: Optional[str]) -> Optional[str]:
    normalized = (role or "").strip().lower()
    if not normalized:
        return None
    if normalized in CANONICAL_ROLES:
        return normalized
    mapped = LEGACY_ROLE_MIGRATION_MAP.get(normalized)
    if mapped in CANONICAL_ROLES:
        return mapped
    return None


def sign_bearer_token(
    payload: Dict[str, Any],
    secret: Optional[str] = None,
    expires_in_seconds: int = 3600,
) -> str:
    signing_secret = (secret if secret is not None else get_mcp_jwt_secret()).encode("utf-8")
    now = int(time.time())
    claims = dict(payload)
    claims.setdefault("iat", now)
    claims.setdefault("exp", now + expires_in_seconds)

    header_b64 = _b64url_encode(
        json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode("utf-8")
    )
    payload_b64 = _b64url_encode(
        json.dumps(claims, separators=(",", ":")).encode("utf-8")
    )
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    sig = hmac.new(signing_secret, signing_input, hashlib.sha256).digest()
    return f"{header_b64}.{payload_b64}.{_b64url_encode(sig)}"


def verify_bearer_token(authorization: Optional[str]) -> VerifiedCaller:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=401,
            detail="Authentication required. Provide a valid Bearer token.",
        )

    token = authorization[len("Bearer "):].strip()
    if not token:
        raise HTTPException(status_code=401, detail="Empty Bearer token.")

    try:
        signing_secret = get_mcp_jwt_secret().encode("utf-8")
    except RuntimeError:
        raise HTTPException(
            status_code=401,
            detail="Authentication service is not configured.",
        )

    parts = token.split(".")
    if len(parts) != 3:
        raise HTTPException(status_code=401, detail="Malformed Bearer token.")

    header_b64, payload_b64, sig_b64 = parts
    try:
        header = json.loads(_b64url_decode(header_b64).decode("utf-8"))
        if header.get("alg") != "HS256":
            raise HTTPException(status_code=401, detail="Unsupported token algorithm.")

        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        expected_sig = hmac.new(signing_secret, signing_input, hashlib.sha256).digest()
        provided_sig = _b64url_decode(sig_b64)
        if not hmac.compare_digest(expected_sig, provided_sig):
            raise HTTPException(status_code=401, detail="Invalid token signature.")

        claims = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(status_code=401, detail="Invalid Bearer token.")

    exp = claims.get("exp")
    if not isinstance(exp, (int, float)) or exp <= time.time():
        raise HTTPException(status_code=401, detail="Bearer token has expired.")

    sub = claims.get("sub")
    if not isinstance(sub, str) or not sub.strip():
        raise HTTPException(status_code=401, detail="Bearer token missing subject.")

    raw_role = claims.get("role")
    canonical_role = resolve_canonical_role(raw_role if isinstance(raw_role, str) else None)
    if not canonical_role:
        raise HTTPException(
            status_code=403,
            detail=f"Role '{raw_role}' is not authorized by the canonical RBAC contract.",
        )

    tenant_id = claims.get("tenant_id")
    if tenant_id is not None and not isinstance(tenant_id, str):
        tenant_id = None

    return VerifiedCaller(
        sub=sub.strip(),
        raw_role=str(raw_role).strip().lower(),
        canonical_role=canonical_role,
        tenant_id=tenant_id,
    )


def require_mcp_auth(authorization: Optional[str] = Header(default=None)) -> VerifiedCaller:
    return verify_bearer_token(authorization)


def is_tool_allowed(canonical_role: str, tool_name: str) -> bool:
    allowed = TOOL_ALLOWLIST_BY_ROLE.get(canonical_role)
    return bool(allowed and tool_name in allowed)


def is_approver_role(canonical_role: str) -> bool:
    return canonical_role in APPROVER_ROLES
