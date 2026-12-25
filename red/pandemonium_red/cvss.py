"""Minimal, auditable CVSS 3.1 vector construction and base scoring.

The engines supply a vector only when the category has a defensible metric
mapping.  ``score_for_category`` deliberately returns ``(None, None)`` for
configuration-only classes: an unscored finding is more honest than a made-up
CVSS value.
"""
from __future__ import annotations

import math
import re
from typing import Any

VECTOR_RE = re.compile(
    r"^CVSS:3\.1/AV:[NALP]/AC:[LH]/PR:[NLH]/UI:[NR]/S:[UC]/C:[NLH]/I:[NLH]/A:[NLH]$"
)

#: Conservative, category-level mappings.  These describe the *class* of
#: weakness, not a specific deployment's business impact.  Categories that are
#: normally configuration observations remain unscored.
CATEGORY_VECTORS: dict[str, str] = {
    "xss": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    "sqli": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "ssrf": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:N/A:N",
    "session_fixation": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N",
    "session_hijack": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N",
    "session_lifecycle": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
}

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}


def parse(vector: str) -> dict[str, str]:
    """Parse a CVSS 3.1 vector into its metric letters; raise on malformed input."""
    if not isinstance(vector, str) or not VECTOR_RE.fullmatch(vector):
        raise ValueError(f"not a CVSS 3.1 vector: {vector!r}")
    parts = vector.split("/")
    return dict(part.split(":", 1) for part in parts[1:])


def _roundup(value: float) -> float:
    """CVSS round-up rule: smallest one-decimal number >= value."""
    return math.ceil((value - 1e-12) * 10) / 10


def base_score(vector: str) -> float:
    """Calculate the CVSS 3.1 base score for a valid vector."""
    m = parse(vector)
    changed = m["S"] == "C"
    av = _AV[m["AV"]]
    ac = _AC[m["AC"]]
    pr = (_PR_CHANGED if changed else _PR_UNCHANGED)[m["PR"]]
    ui = _UI[m["UI"]]
    c, i, a = (_CIA[m["C"]], _CIA[m["I"]], _CIA[m["A"]])
    iss = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))
    if changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    else:
        impact = 6.42 * iss
    exploitability = 8.22 * av * ac * pr * ui
    if impact <= 0:
        return 0.0
    raw = (impact + exploitability) * (1.08 if changed else 1.0)
    return _roundup(min(raw, 10.0))


def score_for_category(category: Any) -> tuple[str | None, float | None]:
    """Return ``(vector, base_score)`` for a category, or ``(None, None)``.

    Unsupported/configuration-only categories are intentionally unscored.
    """
    key = category.value if hasattr(category, "value") else str(category or "").strip().lower()
    vector = CATEGORY_VECTORS.get(key)
    if vector is None:
        return None, None
    return vector, base_score(vector)
