"""TestResult -> Finding evidence adapter.

Engines return a normalized ``TestResult``; this module turns one into the
shared ``Finding`` that Red publishes to Blue and GRC. It is a pure data
mapping: no network, no execution, no allowlist involvement.

Rules (kept consistent with ``Gateway.publish_finding``):

* A finding is ``verified`` only if the engine's verifier set the result to
  ``TestStatus.VERIFIED`` **and** there is at least one piece of evidence to
  back it. Evidence alone never upgrades a result; a "verified" result with no
  usable evidence is downgraded to ``unverified``.
* ``verified_poc`` and ``chain`` are filled only for verified findings, so an
  unverified finding never carries proof-shaped content. The gateway refuses
  to publish anything that is not ``verified`` and stamps ``provenance`` itself.
* CVSS is never invented. Category metadata carries no score; a vector is
  copied through only when the engine supplied a well-formed CVSS 3.x vector.
* CWE / MITRE values come from the category table below (CWE ids are standard
  MITRE CWE entries, several already used by ``grc/governance.py``; T1190 is
  the technique ``orchestrator.py`` already uses for public-facing exploits)
  or from the result itself when well-formed. Categories without a reliable
  mapping carry ``None`` rather than a guess.
"""
from __future__ import annotations

import re
from typing import Any

from ..findings import ChainStep, Finding
from .base import Evidence, TestResult, TestStatus, VulnCategory

# --- category metadata ---------------------------------------------------

_T1190 = "T1190"  # Exploit Public-Facing Application (ATT&CK; used by orchestrator.py)

CATEGORY_META: dict[str, dict] = {
    "xss": {"title": "Cross-site scripting", "cwe_id": "CWE-79", "stride_category": None, "mitre_technique_id": None},
    "sqli": {"title": "SQL injection", "cwe_id": "CWE-89", "stride_category": "Tampering", "mitre_technique_id": _T1190},
    "ssrf": {"title": "Server-side request forgery", "cwe_id": "CWE-918", "stride_category": "Information Disclosure", "mitre_technique_id": _T1190},
    "session_fixation": {"title": "Session fixation", "cwe_id": "CWE-384", "stride_category": "Spoofing", "mitre_technique_id": None},
    "session_lifecycle": {"title": "Insufficient session expiration", "cwe_id": "CWE-613", "stride_category": None, "mitre_technique_id": None},
    "cors": {"title": "Permissive CORS policy", "cwe_id": "CWE-942", "stride_category": "Information Disclosure", "mitre_technique_id": None},
    "clickjacking": {"title": "Clickjacking (missing frame protection)", "cwe_id": "CWE-1021", "stride_category": None, "mitre_technique_id": None},
    "idor": {"title": "Insecure direct object reference", "cwe_id": "CWE-639", "stride_category": "Information Disclosure", "mitre_technique_id": None},
    "bola": {"title": "Broken object-level authorization", "cwe_id": "CWE-639", "stride_category": "Information Disclosure", "mitre_technique_id": None},
    "broken_object_auth": {"title": "Broken object-level authorization", "cwe_id": "CWE-639", "stride_category": "Information Disclosure", "mitre_technique_id": None},
    "privilege_escalation": {"title": "Privilege escalation", "cwe_id": "CWE-269", "stride_category": "Elevation of Privilege", "mitre_technique_id": None},
    "parameter_tampering": {"title": "Parameter tampering", "cwe_id": "CWE-472", "stride_category": "Tampering", "mitre_technique_id": None},
    "workflow": {"title": "Business workflow bypass", "cwe_id": "CWE-841", "stride_category": None, "mitre_technique_id": None},
    "prompt_injection": {"title": "Prompt injection", "cwe_id": "CWE-1427", "stride_category": None, "mitre_technique_id": None},
    "prompt_leakage": {"title": "System prompt leakage", "cwe_id": "CWE-200", "stride_category": "Information Disclosure", "mitre_technique_id": None},
    "rag_isolation": {"title": "RAG data isolation failure", "cwe_id": None, "stride_category": "Information Disclosure", "mitre_technique_id": None},
    "insecure_output": {"title": "Insecure LLM output handling", "cwe_id": None, "stride_category": None, "mitre_technique_id": None},
    "jwt": {"title": "JWT weakness", "cwe_id": None, "stride_category": None, "mitre_technique_id": None},
    "debug_endpoint": {"title": "Exposed debug endpoint", "cwe_id": "CWE-489", "stride_category": "Information Disclosure", "mitre_technique_id": None},
    "graphql": {"title": "GraphQL exposure", "cwe_id": None, "stride_category": None, "mitre_technique_id": None},
}

_FIELDS = ("title", "cwe_id", "stride_category", "mitre_technique_id")

_CWE_RE = re.compile(r"^CWE-\d+$")
_MITRE_RE = re.compile(r"^T\d{4}(\.\d{3})?$")  # same pattern as finding.schema.json
_CVSS3_RE = re.compile(r"^CVSS:3\.[01]/AV:[NALP]/AC:[LH]/PR:[NLH]/UI:[NR]/S:[UC]/C:[NLH]/I:[NLH]/A:[NLH]$")

_MAX_DETAIL = 2000  # cap per evidence item so a PoC stays readable


def _category_key(category: Any) -> str:
    if isinstance(category, VulnCategory):
        return category.value
    return str(category or "").strip().lower()


def meta_for(category: Any) -> dict:
    """Metadata for a category (enum or string). Never raises.

    Returns a fresh dict with ``title``, ``cwe_id``, ``stride_category`` and
    ``mitre_technique_id``. An unknown category gets a generic title and
    ``None`` for every classification field.
    """
    key = _category_key(category)
    entry = CATEGORY_META.get(key)
    if entry is None:
        return {"title": f"Unclassified finding ({key})" if key else "Unclassified finding",
                "cwe_id": None, "stride_category": None, "mitre_technique_id": None}
    return {name: entry[name] for name in _FIELDS}


# --- helpers -------------------------------------------------------------

def _valid(value: Any, pattern: re.Pattern) -> str | None:
    return value if isinstance(value, str) and pattern.match(value) else None


def _normalize_evidence(items: Any) -> list[Evidence]:
    """Keep only well-formed evidence; tolerate dicts, drop everything else."""
    if not isinstance(items, (list, tuple)):
        return []
    out: list[Evidence] = []
    for item in items:
        if isinstance(item, Evidence):
            ev = item
        elif isinstance(item, dict):
            ev = Evidence(kind=str(item.get("kind", "")), summary=str(item.get("summary", "")),
                          detail=str(item.get("detail", "")))
        else:
            continue
        if isinstance(ev.summary, str) and ev.summary.strip():
            out.append(ev)
    return out


def _render_poc(evidence: list[Evidence]) -> str:
    lines: list[str] = []
    for ev in evidence:
        lines.append(f"[{ev.kind or 'evidence'}] {ev.summary.strip()}")
        detail = (ev.detail or "").strip()
        if detail:
            lines.append(detail[:_MAX_DETAIL] + ("..." if len(detail) > _MAX_DETAIL else ""))
    return "\n".join(lines)


# --- adapter -------------------------------------------------------------

def to_finding(result: TestResult, exercise_run_id: str = "", asset_id: str | None = None) -> Finding:
    """Convert a ``TestResult`` into a ``Finding``.

    ``asset_id`` is the GRC asset id (e.g. ``WEB-01``) for ``target_asset``;
    it defaults to ``result.target``. ``exercise_run_id`` is passed through;
    callers should set it, because ``Gateway.publish_finding`` does not
    replace an empty value (``Finding.to_dict`` always includes the key).

    Raises ``TypeError`` if ``result`` is not a ``TestResult`` and
    ``ValueError`` if it has no target. Malformed evidence entries and
    malformed CWE / MITRE / CVSS values are ignored, never trusted.
    """
    if not isinstance(result, TestResult):
        raise TypeError(f"to_finding expects a TestResult, got {type(result).__name__}")
    target = asset_id or result.target
    if not isinstance(target, str) or not target.strip():
        raise ValueError("cannot build a finding without a target asset")

    meta = meta_for(result.category)
    evidence = _normalize_evidence(result.evidence)

    # Verified only when the verifier said so AND there is evidence behind it.
    verified = result.status == TestStatus.VERIFIED and bool(evidence)
    if verified:
        status = "verified"
    elif result.status == TestStatus.REJECTED:
        status = "rejected"
    else:  # UNVERIFIED, INCONCLUSIVE, or VERIFIED without evidence
        status = "unverified"

    cwe = _valid(result.cwe_id, _CWE_RE) or meta["cwe_id"]
    mitre = _valid(result.mitre_technique, _MITRE_RE) or meta["mitre_technique_id"]
    cvss = _valid(result.cvss_vector, _CVSS3_RE)  # never defaulted

    title = (result.title or "").strip() or f"{meta['title']} at {result.endpoint or target}"

    finding = Finding(
        target_asset=target,
        title=title,
        exercise_run_id=exercise_run_id or "",
        cwe_id=cwe,
        stride_category=meta["stride_category"],
        mitre_technique_id=mitre,
        cvss_vector=cvss,
        exploit_status=status,
    )
    if verified:
        finding.verified_poc = _render_poc(evidence)
        finding.chain.append(ChainStep(
            order=1,
            target=result.endpoint or target,
            technique=mitre or _category_key(result.category) or "unknown",
            description=title,
            evidence=evidence[0].summary.strip(),
        ))
    return finding
