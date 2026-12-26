"""The E04 business role model shared by the SSO gateway and verifier.

The four names come from ``grc/docs/GRC_RBAC_Role_Model.md``.  GRC keeps its
six fine-grained internal roles for storage and decisions; this module maps the
business roles onto the permissions the three consoles need at the SSO edge.
"""
from __future__ import annotations

from collections.abc import Iterable

#: E04 business roles.  JWT ``roles`` claims may only contain these names.
BUSINESS_ROLES = ("operator", "analyst", "ciso", "auditor")

#: Permissions named by the E04 model, plus the console-level operations the
#: shared token is used for.  Keeping the console names here (rather than in an
#: app) makes a cross-app role check deterministic and auditable.
ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "operator": frozenset({
        "manage_assets", "manage_recovery", "manage_ai_registry",
        "propose_treatment", "upload_documents", "read_audit",
        "run_red_engines", "read_red_findings",
        "operate_blue", "read_blue_console", "manage_blue",
        "read_grc",
    }),
    "analyst": frozenset({
        "propose_treatment", "review_compliance", "upload_documents",
        "draft_policy", "manage_ai_registry", "review_ai_system",
        "approve_notification", "confirm_threats",
        "read_red_findings", "operate_blue", "read_blue_console", "read_grc",
    }),
    "ciso": frozenset({
        "approve_risk_decision", "approve_treatment", "propose_treatment",
        "review_compliance", "upload_documents", "draft_policy",
        "approve_policy", "manage_assets", "manage_ai_registry",
        "review_ai_system", "approve_notification", "confirm_threats",
        "manage_recovery", "read_audit",
        "run_red_engines", "read_red_findings",
        "operate_blue", "read_blue_console", "manage_blue",
        "read_grc", "write_grc",
    }),
    "auditor": frozenset({
        "read_audit", "read_red_findings", "read_blue_console", "read_grc",
    }),
}

#: Every permission the model knows about.  Used to reject typos in a request.
ALL_PERMISSIONS = frozenset().union(*ROLE_PERMISSIONS.values())


def normalize_roles(roles: Iterable[str]) -> tuple[str, ...]:
    """Return unique E04 roles in a stable order, rejecting unknown names."""
    if isinstance(roles, str):
        roles = (roles,)
    out: list[str] = []
    for role in roles or ():
        text = str(role or "").strip().lower()
        if text not in BUSINESS_ROLES:
            raise ValueError(f"unknown E04 role: {role!r}")
        if text not in out:
            out.append(text)
    return tuple(out)


def permissions_for(roles: Iterable[str]) -> tuple[str, ...]:
    """All permissions granted by a role set, sorted for a stable JWT claim."""
    granted: set[str] = set()
    for role in normalize_roles(roles):
        granted.update(ROLE_PERMISSIONS[role])
    return tuple(sorted(granted))


def has_any_role(roles: Iterable[str], required: Iterable[str]) -> bool:
    return bool(set(normalize_roles(roles)) & set(normalize_roles(required)))


def has_all_permissions(roles: Iterable[str], required: Iterable[str]) -> bool:
    wanted = {str(p).strip() for p in required or () if str(p).strip()}
    return wanted <= set(permissions_for(roles))
