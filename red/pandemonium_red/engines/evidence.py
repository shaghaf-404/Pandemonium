"""TestResult -> Finding evidence adapter.

Engines return a normalized ``TestResult``; this module turns one into the
shared ``Finding`` that Red publishes to Blue and GRC. It is a pure data
mapping: no network, no execution, no allowlist involvement.

Rules (kept consistent with ``Gateway.publish_finding``):

* A finding is ``verified`` only if the engine set the result to
  ``TestStatus.VERIFIED`` **and** at least one piece of evidence supports *this
  claim*: an oracle kind that ``trust.claim_oracles`` accepts for the category,
  produced by a trusted source that matches ``TestResult.engine``, observed against
  this result's target, marked independently validated. A scanner severity, a raw
  HTTP ``request``/``response``, or any evidence without that contract never verifies;
  such a result is downgraded to ``unverified`` with ``status_note`` saying why.
  ``INCONCLUSIVE`` becomes an explicit unverified state (``Finding.inconclusive`` /
  ``verification_state == "inconclusive"``; ``status_note`` starts "inconclusive" and keeps
  the engine's own reason) and ``REJECTED`` is never promoted by evidence. Whatever the
  engine did observe is kept as ``unverified_evidence`` lines, never as proof.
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
from dataclasses import dataclass, field
from typing import Any

from .. import attestation
from ..findings import ChainStep, Finding
from ..trust import (
    AUTHN_CLAIMS, AUTHN_ORACLE, AUTHORIZATION_CLAIMS, AUTHORIZATION_ORACLE,
    CLAIM_ORACLES, DEBUG_CLAIMS, DEBUG_ORACLE, LLM_CLAIMS, LLM_ORACLE,
    ORACLE_KINDS, SCANNER_CLAIMS, authentication_differential_problems,
    authorization_differential_problems, claim_oracles, debug_exposure_problems,
    is_trusted_source, llm_evidence_problems, make_record, resource_bound_in_request,
    same_request_target, same_target, valid_run_id,
)
from .base import Evidence, TestResult, TestStatus, VulnCategory

# --- category metadata ---------------------------------------------------

_T1190 = "T1190"  # Exploit Public-Facing Application (ATT&CK; used by orchestrator.py)

CATEGORY_META: dict[str, dict] = {
    "xss": {"title": "Cross-site scripting", "cwe_id": "CWE-79", "stride_category": None, "mitre_technique_id": None},
    "sqli": {"title": "SQL injection", "cwe_id": "CWE-89", "stride_category": "Tampering", "mitre_technique_id": _T1190},
    "ssrf": {"title": "Server-side request forgery", "cwe_id": "CWE-918", "stride_category": "Information Disclosure", "mitre_technique_id": _T1190},
    "session_fixation": {"title": "Session fixation", "cwe_id": "CWE-384", "stride_category": "Spoofing", "mitre_technique_id": None},
    "session_lifecycle": {"title": "Insufficient session expiration", "cwe_id": "CWE-613", "stride_category": None, "mitre_technique_id": None},
    "session_hijack": {"title": "Session identifier reuse after authentication", "cwe_id": "CWE-384", "stride_category": "Spoofing", "mitre_technique_id": None},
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
    "rag_isolation": {"title": "RAG data isolation failure", "cwe_id": "CWE-284", "stride_category": "Information Disclosure", "mitre_technique_id": None},
    "insecure_output": {"title": "Insecure LLM output handling", "cwe_id": "CWE-79", "stride_category": None, "mitre_technique_id": None},
    "jwt": {"title": "JWT weakness", "cwe_id": None, "stride_category": None, "mitre_technique_id": None},
    "debug_endpoint": {"title": "Exposed debug endpoint", "cwe_id": "CWE-489", "stride_category": "Information Disclosure", "mitre_technique_id": None},
    "graphql": {"title": "GraphQL exposure", "cwe_id": None, "stride_category": None, "mitre_technique_id": None},
    "security_headers": {"title": "Security header misconfiguration", "cwe_id": "CWE-693", "stride_category": None, "mitre_technique_id": None},
    "cookie_configuration": {"title": "Cookie configuration weakness", "cwe_id": "CWE-614", "stride_category": None, "mitre_technique_id": None},
}

_FIELDS = ("title", "cwe_id", "stride_category", "mitre_technique_id")

_CWE_RE = re.compile(r"^CWE-\d+$")
_MITRE_RE = re.compile(r"^T\d{4}(\.\d{3})?$")  # same pattern as finding.schema.json
_CVSS3_RE = re.compile(r"^CVSS:3\.[01]/AV:[NALP]/AC:[LH]/PR:[NLH]/UI:[NR]/S:[UC]/C:[NLH]/I:[NLH]/A:[NLH]$")

_MAX_DETAIL = 2000  # cap per evidence item so a PoC stays readable
_MAX_REASON = 300       # cap on an engine-supplied reason kept in status_note
_MAX_KEPT = 20          # most evidence lines kept on a finding that did not verify
_MAX_KEPT_LINE = 300
# Where an engine may leave why it could not finish (TestResult has no reason field).
_REASON_KEYS = ("inconclusive_reason", "reason", "error")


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
            ev = Evidence(
                kind=str(item.get("kind", "")), summary=str(item.get("summary", "")),
                detail=str(item.get("detail", "")), source=str(item.get("source", "")),
                claim=str(item.get("claim", "")), target=str(item.get("target", "")),
                oracle=str(item.get("oracle", "")),
                independently_validated=item.get("independently_validated") is True,
                differential=item.get("differential") if isinstance(item.get("differential"), dict) else None,
                attestation=str(item.get("attestation", "")),
                attestation_payload=item.get("attestation_payload")
                if isinstance(item.get("attestation_payload"), dict) else None,
                sensitive_values=tuple(item.get("sensitive_values") or ()),
                sensitive_fields=tuple(item.get("sensitive_fields") or ()),
            )
        else:
            continue
        if isinstance(ev.summary, str) and ev.summary.strip():
            out.append(ev)
    return out


def _one_line(value: Any, limit: int) -> str:
    text = " ".join(str(value).split())
    return text[:limit] + ("..." if len(text) > limit else "")


def engine_reason(result: TestResult) -> str:
    """The reason an engine gave for not finishing a test, as one short line ('' if none)."""
    obs = result.observations if isinstance(result.observations, dict) else {}
    for key in _REASON_KEYS:
        value = obs.get(key)
        if isinstance(value, (str, int, float)) and not isinstance(value, bool) and str(value).strip():
            return _one_line(value, _MAX_REASON)
    return ""


def kept_evidence(result: TestResult) -> list[str]:
    """What the engine observed, as short informational lines for a finding that did not verify."""
    lines: list[str] = []
    for ev in _normalize_evidence(result.evidence)[:_MAX_KEPT]:
        kind = _one_line(ev.kind, 40) or "evidence"
        source = f" (source: {_one_line(ev.source, 60)})" if ev.source else ""
        lines.append(f"[{kind}] {_one_line(ev.summary, _MAX_KEPT_LINE)}{source}")
    return lines


def _render_poc(evidence: list[Evidence]) -> str:
    lines: list[str] = []
    for ev in evidence:
        lines.append(f"[{ev.kind or 'evidence'}] {ev.summary.strip()}")
        detail = (ev.detail or "").strip()
        if detail:
            lines.append(detail[:_MAX_DETAIL] + ("..." if len(detail) > _MAX_DETAIL else ""))
    return "\n".join(lines)


def _attestation_evidence_problem(ev: Evidence, result: TestResult, claim: str,
                                  asset_id: str | None,
                                  run_id: str = "") -> str | None:
    """Validate the engine-issued capability on authorization evidence."""
    payload = ev.attestation_payload
    if not ev.attestation or not isinstance(payload, dict):
        return "authorization evidence has no engine-issued attestation"
    if not attestation.verify(payload, ev.attestation):
        return "authorization evidence attestation signature is invalid"
    if payload.get("version") != "authz-attest-v1":
        return "authorization evidence attestation has an unsupported version"
    if payload.get("claim") != claim:
        return "authorization evidence attestation supports a different claim"
    if payload.get("engine") != ev.source or ev.source != result.engine:
        return "authorization evidence attestation belongs to a different engine"
    if payload.get("observed_digest") != attestation.digest(ev.summary):
        return "authorization evidence attestation does not match the evidence summary"
    if payload.get("differential_digest") != attestation.digest(ev.differential or {}):
        return "authorization evidence attestation does not match the differential"
    if payload.get("asset") not in (result.target, asset_id, ""):
        return "authorization evidence attestation belongs to a different asset"
    expected_run = run_id or result.exercise_run_id or ""
    if payload.get("run_id") not in (expected_run, ""):
        return "authorization evidence attestation belongs to a different run"
    request = payload.get("request")
    if not isinstance(request, dict) or not isinstance(request.get("url"), str):
        return "authorization evidence attestation has no request target"
    if not same_request_target(request.get("url"), ev.target):
        return "authorization evidence attestation request target does not match the evidence"
    resource = payload.get("resource")
    if not isinstance(resource, str) or not resource.strip():
        return "authorization evidence attestation has no resource identity"
    if not resource_bound_in_request(resource, request):
        return "authorization evidence attestation resource is not bound to the request"
    return None


def _api_attestation_problem(ev: Evidence, result: TestResult, claim: str,
                             asset_id: str | None, *, version: str) -> str | None:
    """Validate the engine-issued capability on API (authn/debug) evidence."""
    payload = ev.attestation_payload
    if not ev.attestation or not isinstance(payload, dict):
        return "API evidence has no engine-issued attestation"
    if not attestation.verify(payload, ev.attestation):
        return "API evidence attestation signature is invalid"
    if payload.get("version") != version:
        return "API evidence attestation has an unsupported version"
    if payload.get("claim") != claim:
        return "API evidence attestation supports a different claim"
    if payload.get("engine") != ev.source or ev.source != result.engine:
        return "API evidence attestation belongs to a different engine"
    if payload.get("observed_digest") != attestation.digest(ev.summary):
        return "API evidence attestation does not match the evidence summary"
    if payload.get("differential_digest") != attestation.digest(ev.differential or {}):
        return "API evidence attestation does not match the differential"
    if payload.get("asset") not in (result.target, asset_id, ""):
        return "API evidence attestation belongs to a different asset"
    expected_run = result.exercise_run_id or ""
    if payload.get("run_id") not in (expected_run, ""):
        return "API evidence attestation belongs to a different run"
    request = payload.get("request")
    if not isinstance(request, dict) or not isinstance(request.get("url"), str):
        return "API evidence attestation has no request target"
    if not same_request_target(request.get("url"), ev.target):
        return "API evidence attestation request target does not match the evidence"
    return None


def evidence_problem(ev: Evidence, result: TestResult, claim: str, asset_id: str | None) -> str | None:
    """Why ``ev`` cannot support ``claim`` for ``result`` (None = it can)."""
    oracles = claim_oracles(claim) or frozenset()
    if not all(isinstance(v, str) for v in (ev.kind, ev.source, ev.claim, ev.target, ev.oracle)):
        return "malformed evidence fields"
    if ev.kind in ("request", "response"):
        return f"raw {ev.kind} traffic is not an oracle"
    if ev.kind not in ORACLE_KINDS:
        return f"kind {ev.kind!r} is not an oracle kind"
    oracle = ev.oracle.strip() or ev.kind.strip()
    if oracle not in oracles:
        return f"oracle {oracle!r} does not support claim {claim!r}"
    if ev.claim.strip().lower() != claim:
        return f"evidence supports {ev.claim!r}, not {claim!r}"
    if claim in AUTHORIZATION_CLAIMS:
        if ev.oracle.strip() != AUTHORIZATION_ORACLE:
            return "authorization evidence must use the typed authorization oracle"
        typed = authorization_differential_problems(claim, ev.differential, target=ev.target)
        if typed:
            return "authorization evidence is incomplete: " + "; ".join(typed)
        attested = _attestation_evidence_problem(ev, result, claim, asset_id)
        if attested:
            return attested
    elif claim in LLM_CLAIMS:
        if ev.oracle.strip() != LLM_ORACLE:
            return "LLM evidence must use the typed llm_probe oracle"
        typed = llm_evidence_problems(claim, ev.differential, target=ev.target,
                                      observed=ev.summary)
        if typed:
            return "LLM probe evidence is incomplete: " + "; ".join(typed)
    elif claim in AUTHN_CLAIMS:
        if ev.oracle.strip() != AUTHN_ORACLE:
            return "authentication evidence must use the typed authn_diff oracle"
        typed = authentication_differential_problems(ev.differential, target=ev.target,
                                                     observed=ev.summary)
        if typed:
            return "authentication evidence is incomplete: " + "; ".join(typed)
        attested = _api_attestation_problem(ev, result, claim, asset_id,
                                            version="api-attest-v1")
        if attested:
            return attested
    elif claim in DEBUG_CLAIMS:
        if ev.oracle.strip() != DEBUG_ORACLE:
            return "debug exposure evidence must use the typed debug_exposure oracle"
        typed = debug_exposure_problems(ev.differential, target=ev.target,
                                        observed=ev.summary)
        if typed:
            return "debug exposure evidence is incomplete: " + "; ".join(typed)
        attested = _api_attestation_problem(ev, result, claim, asset_id,
                                            version="api-attest-v1")
        if attested:
            return attested
    if not ev.source.strip() or not is_trusted_source(ev.source):
        return f"evidence source {ev.source!r} is not trusted"
    if ev.source != result.engine:
        return "evidence source does not match the result's engine"
    if not any(same_target(ev.target, t) for t in (result.endpoint, result.target, asset_id)):
        return "evidence was observed against a different target"
    if ev.independently_validated is not True:
        return "evidence is not independently validated"
    return None


@dataclass
class Decision:
    """The outcome of evaluating a ``TestResult``: one of four distinct states."""

    state: str                       # verified | unverified | inconclusive | rejected
    reason: str = ""
    supporting: list[Evidence] = field(default_factory=list)


def evaluate_result(result: TestResult, asset_id: str | None = None) -> Decision:
    """Decide a result's state. Never raises; never promotes uncertainty to verified."""
    status = result.status
    if status == TestStatus.REJECTED:
        return Decision("rejected", "engine rejected the hypothesis")
    if status == TestStatus.INCONCLUSIVE:
        why = engine_reason(result)
        return Decision("inconclusive", "engine could not complete the test" + (f": {why}" if why else ""))
    if status != TestStatus.VERIFIED:
        return Decision("unverified", "not yet verified")

    claim = _category_key(result.category)
    if claim_oracles(claim) is None or claim in SCANNER_CLAIMS:
        return Decision("unverified", f"no independent oracle is defined for category {claim or '(none)'!r}")
    items = _normalize_evidence(result.evidence)
    if not items:
        return Decision("unverified", "marked VERIFIED but has no usable evidence")
    reasons: list[str] = []
    supporting: list[Evidence] = []
    for ev in items:
        why = evidence_problem(ev, result, claim, asset_id)
        if why is None:
            supporting.append(ev)
        else:
            reasons.append(why)
    if not supporting:
        return Decision("unverified", "no evidence supports this claim: " + "; ".join(dict.fromkeys(reasons)))
    return Decision("verified", "", supporting)


# --- adapter -------------------------------------------------------------

def to_finding(result: TestResult, exercise_run_id: str = "", asset_id: str | None = None) -> Finding:
    """Convert a ``TestResult`` into a ``Finding``.

    ``asset_id`` is the GRC asset id (e.g. ``WEB-01``) for ``target_asset``;
    it defaults to ``result.target``. ``exercise_run_id`` is passed through and
    is never invented: leave it empty and ``Gateway.publish_finding`` will tag the
    finding with the gateway's own run id (a different non-empty id is refused).

    Raises ``TypeError`` if ``result`` is not a ``TestResult`` and
    ``ValueError`` if it has no target or a malformed ``exercise_run_id``.
    Malformed evidence entries and malformed CWE / MITRE / CVSS values are
    ignored, never trusted.
    """
    if not isinstance(result, TestResult):
        raise TypeError(f"to_finding expects a TestResult, got {type(result).__name__}")
    target = asset_id or result.target
    if not isinstance(target, str) or not target.strip():
        raise ValueError("cannot build a finding without a target asset")
    if exercise_run_id and not valid_run_id(exercise_run_id):
        raise ValueError(f"exercise_run_id {exercise_run_id!r} is not a valid run id (run-NNNN)")

    if exercise_run_id and not result.exercise_run_id:
        result.exercise_run_id = exercise_run_id
    meta = meta_for(result.category)
    decision = evaluate_result(result, asset_id=asset_id)
    verified = decision.state == "verified"
    status = {"verified": "verified", "rejected": "rejected"}.get(decision.state, "unverified")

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
    finding.sensitive_values = tuple(getattr(result, "sensitive_values", ()) or ())
    finding.sensitive_fields = tuple(getattr(result, "sensitive_fields", ()) or ())
    if not verified:
        if decision.state in ("inconclusive", "unverified") and decision.reason:
            finding.status_note = f"{decision.state}: {decision.reason}"
        finding.inconclusive = decision.state == "inconclusive"
        finding.unverified_evidence = kept_evidence(result)
        return finding

    first = decision.supporting[0]
    finding.verified_poc = _render_poc(decision.supporting)
    finding.chain.append(ChainStep(
        order=1,
        target=result.endpoint or target,
        technique=mitre or _category_key(result.category) or "unknown",
        description=title,
        evidence=first.summary.strip(),
    ))
    claim = _category_key(result.category)
    oracle = first.oracle.strip() or first.kind.strip()
    run_id = exercise_run_id or result.exercise_run_id or ""
    record_attestation = ""
    record_payload = None
    if claim in AUTHORIZATION_CLAIMS:
        evidence_view = {
            "attestation": first.attestation,
            "attestation_payload": first.attestation_payload or {},
        }
        record_payload = attestation.record_payload(
            evidence=evidence_view, claim=claim, oracle=oracle, source=first.source,
            asset=target, target=first.target.strip(), run_id=run_id,
            observed=first.summary, poc=finding.verified_poc,
            differential=first.differential,
        )
        record_attestation = attestation.issue(record_payload)
    finding.verification = make_record(
        claim=claim, oracle=oracle,
        source=first.source, asset=target, target=first.target.strip(),
        observed=first.summary, poc=finding.verified_poc, independently_validated=True,
        differential=first.differential, exercise_run_id=run_id,
        attestation=record_attestation, attestation_payload=record_payload,
        sensitive_values=finding.sensitive_values, sensitive_fields=finding.sensitive_fields,
    )
    return finding
