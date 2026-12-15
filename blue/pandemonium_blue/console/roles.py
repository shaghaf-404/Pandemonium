"""Who may do what in the Blue console.

Roles follow a small SOC: a viewer (GRC, teachers, management) reads the
measured results; tier 1 works the incident queue and may propose dry-run
containment; tier 2 approves or rejects; the incident responder also rolls
back and can pull the kill switch; the lead can do all of that and resume
after a halt. The admin manages accounts and watches system health but
cannot propose, approve or roll back anything (separation of duties: the
person who can create accounts cannot also push containment through).

The engine still enforces its own rules on top (two different analysts for
a critical asset, parameter hash, expiry, guards); these checks only decide
which buttons a role gets and which POSTs it may send.
"""
from __future__ import annotations

ROLES = ("viewer", "tier1", "tier2", "responder", "lead", "admin")
LEGACY = {"analyst": "tier2"}   # accounts made before the console existed

LABELS = {
    "viewer": "Viewer",
    "tier1": "SOC analyst, tier 1",
    "tier2": "SOC analyst, tier 2",
    "responder": "Incident responder",
    "lead": "SOC lead",
    "admin": "Administrator",
}

PERMS: dict[str, set[str]] = {
    "view_metrics": set(ROLES),
    "view_evidence": {"tier1", "tier2", "responder", "lead"},
    "view_audit": {"tier2", "responder", "lead", "admin"},
    "propose_dry_run": {"tier1", "tier2", "responder", "lead"},
    "propose_live": {"tier2", "responder", "lead"},
    "approve": {"tier2", "responder", "lead"},
    "reject": {"tier2", "responder", "lead"},
    "rollback": {"responder", "lead"},
    "halt": {"responder", "lead", "admin"},
    "resume": {"lead"},
    "manage_accounts": {"admin"},
}


def normalize(role: str | None) -> str:
    role = (role or "viewer").strip().lower()
    return LEGACY.get(role, role)


def can(role: str | None, perm: str) -> bool:
    return normalize(role) in PERMS.get(perm, set())


def label(role: str | None) -> str:
    r = normalize(role)
    return LABELS.get(r, r)
