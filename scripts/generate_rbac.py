#!/usr/bin/env python3
"""
Deterministic Canonical RBAC Code Generator & Drift Verifier for dukaanmitra-mcp.

Reads `rbac-policy.json` and generates `rbac_generated.py`.

Usage:
  python3 scripts/generate_rbac.py          # Generate rbac_generated.py
  python3 scripts/generate_rbac.py --check  # Fail non-zero on any drift or handwritten role lists
"""

import hashlib
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, List

REPO_ROOT = Path(__file__).resolve().parent.parent
SCHEMA_PATH = REPO_ROOT / "rbac-policy.json"
OUT_PATH = REPO_ROOT / "rbac_generated.py"
MCP_SERVER_PATH = REPO_ROOT / "mcp_server.py"


def load_schema() -> tuple[Dict[str, Any], str]:
    raw = SCHEMA_PATH.read_text(encoding="utf-8")
    schema = json.loads(raw)
    sha256 = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
    validate_schema(schema)
    return schema, sha256


def validate_schema(schema: Dict[str, Any]) -> None:
    canonical = schema.get("canonicalRoles")
    if not isinstance(canonical, list) or len(canonical) != 5:
        raise ValueError("rbac-policy.json must define exactly 5 canonicalRoles.")
    canonical_set = set(canonical)
    if schema.get("defaultSelfRegistrationRole") not in canonical_set:
        raise ValueError("defaultSelfRegistrationRole must be a canonical role.")
    for alias, target in (schema.get("legacyRoleAliases") or {}).items():
        if target not in canonical_set:
            raise ValueError(f"Legacy role alias '{alias}' maps to unknown canonical role '{target}'.")


def expand_allowed_roles(
    schema: Dict[str, Any],
    canonical_list: List[str],
    excluded_legacy: List[str] | None = None,
    extra_legacy: List[str] | None = None,
) -> List[str]:
    canonical_set = set(canonical_list)
    excluded_set = set(excluded_legacy or [])
    result = set(canonical_list)
    for alias, target in (schema.get("legacyRoleAliases") or {}).items():
        if target in canonical_set and alias not in excluded_set:
            result.add(alias)
    for extra in extra_legacy or []:
        result.add(extra)
    return sorted(result)


def py_str(val: str) -> str:
    return json.dumps(val)


def py_frozenset(items: List[str]) -> str:
    if not items:
        return "frozenset()"
    return "frozenset({" + ", ".join(py_str(x) for x in items) + "})"


def generate_python_module(schema: Dict[str, Any], sha256: str) -> str:
    canonical_roles: List[str] = schema["canonicalRoles"]
    legacy_aliases: Dict[str, str] = schema["legacyRoleAliases"]
    sandbox_aliases: Dict[str, str] = schema.get("sandboxLegacyRoleAliases") or {}
    valid_roles = list(canonical_roles) + list(legacy_aliases.keys())

    enum_members = "\n".join(
        f"    {r.upper()} = {py_str(r)}" for r in canonical_roles
    )
    legacy_alias_lines = "\n".join(
        f"    {py_str(k)}: {py_str(v)}," for k, v in legacy_aliases.items()
    )
    sandbox_alias_lines = "\n".join(
        f"    {py_str(k)}: {py_str(v)}," for k, v in sandbox_aliases.items()
    )

    tool_policy_blocks = []
    for name, cfg in schema["mcpTools"].items():
        allowed = expand_allowed_roles(
            schema,
            cfg["allowedCanonicalRoles"],
            cfg.get("excludedLegacyRoles"),
            cfg.get("extraLegacyRoles"),
        )
        req_approval = "True" if cfg["requiresHumanApproval"] else "False"
        tool_policy_blocks.append(
            f"    {py_str(name)}: {{\n"
            f'        "access": {py_str(cfg["access"])},\n'
            f'        "allowed_roles": {py_frozenset(allowed)},\n'
            f'        "requires_human_approval": {req_approval},\n'
            f'        "max_per_minute": {int(cfg["maxPerMinute"])},\n'
            f"    }},"
        )
    tool_policy_lines = "\n".join(tool_policy_blocks)

    sandbox_cfg = schema["sandbox"]
    sandbox_allowlist_map: Dict[str, List[str]] = {}
    for role in canonical_roles:
        sandbox_allowlist_map[role] = sandbox_cfg["roleAgentAllowlist"][role]
    for alias, target in legacy_aliases.items():
        override = (sandbox_cfg.get("legacyRoleAgentOverrides") or {}).get(alias)
        sandbox_allowlist_map[alias] = override if override is not None else sandbox_cfg["roleAgentAllowlist"][target]
    for alias, target in sandbox_aliases.items():
        override = (sandbox_cfg.get("legacyRoleAgentOverrides") or {}).get(alias)
        sandbox_allowlist_map[alias] = override if override is not None else sandbox_cfg["roleAgentAllowlist"][target]

    sandbox_allowlist_lines = "\n".join(
        f"    {py_str(role)}: {py_frozenset(agents)}," for role, agents in sandbox_allowlist_map.items()
    )

    approver_roles = expand_allowed_roles(
        schema,
        sandbox_cfg["approverCanonicalRoles"],
        sandbox_cfg.get("approverExcludedLegacyRoles"),
    )

    return f'''"""
AUTO-GENERATED FILE — DO NOT EDIT MANUALLY
Source: rbac-policy.json (v{schema["version"]}, sha256:{sha256})
Regenerate via: python3 scripts/generate_rbac.py
"""

from enum import Enum
from typing import Any, Dict, FrozenSet, Optional

RBAC_SCHEMA_VERSION: str = {py_str(schema["version"])}
DEFAULT_SELF_REGISTRATION_ROLE: str = {py_str(schema["defaultSelfRegistrationRole"])}


class CanonicalRole(str, Enum):
{enum_members}


CANONICAL_ROLES: FrozenSet[str] = {py_frozenset(canonical_roles)}

LEGACY_ROLE_ALIASES: Dict[str, str] = {{
{legacy_alias_lines}
}}

SANDBOX_LEGACY_ROLE_ALIASES: Dict[str, str] = {{
{sandbox_alias_lines}
}}

VALID_ROLES: FrozenSet[str] = {py_frozenset(valid_roles)}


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


TOOL_POLICIES: Dict[str, Dict[str, Any]] = {{
{tool_policy_lines}
}}

ALL_SANDBOX_AGENTS: FrozenSet[str] = {py_frozenset(sandbox_cfg["allAgents"])}

ROLE_AGENT_ALLOWLIST: Dict[str, FrozenSet[str]] = {{
{sandbox_allowlist_lines}
}}

APPROVER_ROLES: FrozenSet[str] = {py_frozenset(approver_roles)}
'''


def verify_no_handwritten_roles() -> List[str]:
    failures: List[str] = []
    content = MCP_SERVER_PATH.read_text(encoding="utf-8")
    if "from rbac_generated import" not in content:
        failures.append("mcp_server.py: must import RBAC definitions from rbac_generated")
    if re.search(r'actor_role\s+not\s+in\s+\[', content):
        failures.append("mcp_server.py: contains handwritten actor_role list check")
    if re.search(r'role\s+not\s+in\s+\[', content):
        failures.append("mcp_server.py: contains handwritten role list check")
    if re.search(r'^VALID_ROLES\s*=\s*frozenset', content, re.MULTILINE):
        failures.append("mcp_server.py: contains handwritten VALID_ROLES definition")
    if '"approver_role"' in content and '"required"' in content:
        # Ensure approver_role is only in FORBIDDEN_OVERRIDE_KEYS, not tool inputSchema
        if re.search(r'"approver_role"\s*:\s*\{', content):
            failures.append("mcp_server.py: must not expose client-supplied approver_role in tool inputSchema")
    return failures


def main() -> None:
    check_only = "--check" in sys.argv
    schema, sha256 = load_schema()
    generated = generate_python_module(schema, sha256)

    if check_only:
        failures: List[str] = []
        if not OUT_PATH.exists():
            failures.append("rbac_generated.py: missing generated file")
        elif OUT_PATH.read_text(encoding="utf-8") != generated:
            failures.append("rbac_generated.py: out of sync with rbac-policy.json")
        failures.extend(verify_no_handwritten_roles())
        if failures:
            print("RBAC schema-sync verification FAILED:", file=sys.stderr)
            for msg in failures:
                print(f"  - {msg}", file=sys.stderr)
            print("\nRun `python3 scripts/generate_rbac.py` to regenerate.", file=sys.stderr)
            sys.exit(1)
        print(f"RBAC schema-sync verification PASSED (v{schema['version']}, sha256:{sha256}).")
        return

    OUT_PATH.write_text(generated, encoding="utf-8")
    print(f"Generated {os.path.relpath(OUT_PATH, REPO_ROOT)}")


if __name__ == "__main__":
    main()
