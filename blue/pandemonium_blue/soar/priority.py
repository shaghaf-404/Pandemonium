"""Which case an analyst should look at first (SRS M06-04, M07-02).

priority = incident severity (low 1 to critical 4) x asset criticality (low 1 to critical 4)

The criticality tier is GRC's (``ingest.use_grc_tiers``), so a medium alert on a
critical server (8) comes before a high alert on a medium workstation (6). An
unknown asset counts as high: Blue cannot rule out that it matters.
Equal scores keep the caller's order.
"""
from __future__ import annotations

from typing import Any, Iterable

SEVERITY = {"low": 1, "medium": 2, "high": 3, "critical": 4}
TIER = {"low": 1, "medium": 2, "high": 3, "critical": 4}
UNKNOWN_TIER = 3


def score(facts: dict[str, Any] | None) -> int:
    f = facts or {}
    sev = SEVERITY.get(str(f.get("severity") or "").lower(), 1)
    return sev * TIER.get(str(f.get("asset_criticality") or "").lower(), UNKNOWN_TIER)


def label(facts: dict[str, Any] | None) -> str:
    """The score with the two inputs, so the order explains itself."""
    f = facts or {}
    return f"{score(f)} ({f.get('severity') or 'low'} x {f.get('asset_criticality') or 'unknown asset'})"


def rank(cases: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Cases, most urgent first."""
    return sorted(cases, key=lambda c: -score(c.get("facts")))


def rank_actions(actions: Iterable[dict[str, Any]], store) -> list[dict[str, Any]]:
    """Waiting actions: the most urgent case first, then the proposal that expires soonest."""
    def key(a):
        return -score((store.case(a["case_id"]) or {}).get("facts")), a.get("expires_at") or ""
    return sorted(actions, key=key)
