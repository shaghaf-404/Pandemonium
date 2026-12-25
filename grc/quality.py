"""Release quality gates for AI output (SRS E06-01, M07-05).

Three explicit, operator-configurable thresholds decide whether an AI response
may be released: citation validity for grounded answers, XAI completeness for
explanations, and a minimum confidence. A gate returns pass/fail with the failing
criteria, and every evaluation is recorded so the AI-status page can show the
gate's state. Nothing here changes a risk score, an approval or an incident.
"""

import json
import os
import sqlite3
from contextlib import closing

import llm
from common import now

DEFAULTS = {"citation_validity": 0.9, "xai_completeness": 1.0, "min_confidence": 0.7}
ENV = {"citation_validity": "GRC_AI_GATE_CITATION_VALIDITY",
       "xai_completeness": "GRC_AI_GATE_XAI_COMPLETENESS",
       "min_confidence": "GRC_AI_GATE_MIN_CONFIDENCE"}
DESCRIPTIONS = {
    "citation_validity": "Share of citations in a grounded answer that resolve to retrieved evidence",
    "xai_completeness": "Share of required explanation fields present in a detection explanation",
    "min_confidence": "Lowest accepted confidence (high=1.0, medium=0.6, low=0.3, or 0..1)",
}
XAI_REQUIRED = ("summary", "kind", "detector", "rule_title", "threshold", "score", "confidence", "top_features",
                "evidence", "provenance")
CONFIDENCE_WORDS = {"high": 1.0, "medium": 0.6, "low": 0.3}


def threshold(gate):
    try:
        value = float(os.environ.get(ENV[gate]) or DEFAULTS[gate])
    except (KeyError, ValueError):
        value = DEFAULTS[gate]
    return min(1.0, max(0.0, value))


def config():
    return [{"gate": gate, "threshold": threshold(gate), "default": DEFAULTS[gate], "env": ENV[gate],
             "description": DESCRIPTIONS[gate]} for gate in DEFAULTS]


def gates_config():
    return {gate: threshold(gate) for gate in DEFAULTS}


def _number(value):
    """A confidence as a number in 0..1, or None when it cannot be read."""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, str):
        word = value.strip().casefold()
        if word in CONFIDENCE_WORDS:
            return CONFIDENCE_WORDS[word]
    try:
        return min(1.0, max(0.0, float(value)))
    except (TypeError, ValueError):
        return None


def _gate(gate, observed, detail):
    limit = threshold(gate)
    return {"gate": gate, "threshold": limit, "observed": observed,
            "passed": observed is not None and observed >= limit,
            "detail": detail}


def _result(kind, gates):
    failing = [gate["gate"] for gate in gates if not gate["passed"]]
    return {"kind": kind, "status": "FAIL" if failing else "PASS", "failing": failing,
            "score": round((len(gates) - len(failing)) / len(gates), 3) if gates else None,
            "gates": gates, "evaluated_at": now()}


def evaluate_rag(answer):
    """Citation validity and confidence of a grounded answer (the RAG release gate)."""
    quality = answer.get("quality") if isinstance(answer, dict) else None
    quality = quality if isinstance(quality, dict) else {}
    validity = _number(quality.get("citation_validity"))
    supported = quality.get("supported_claims")
    supplied = _number(answer.get("confidence")) if isinstance(answer, dict) else None
    derived = validity if isinstance(supported, int) and supported > 0 and validity is not None else 0.0
    confidence = supplied if supplied is not None else derived
    detail = ("measured from the answer's citations" if validity is not None else
              "no citation was returned, so validity is not measured")
    return _result("rag", [
        _gate("citation_validity", validity, detail),
        _gate("min_confidence", confidence,
              "stated by the answer" if supplied is not None else
              "derived from citation validity and supported claims"),
    ])


def evaluate_xai(explanation):
    """XAI completeness and confidence of a detection explanation."""
    value = {"summary": explanation.strip()} if isinstance(explanation, str) else explanation
    value = value if isinstance(value, dict) else {}
    present = [field for field in XAI_REQUIRED if value.get(field) not in (None, "", [], {})]
    completeness = round(len(present) / len(XAI_REQUIRED), 3)
    missing = [field for field in XAI_REQUIRED if field not in present]
    confidence = _number(value.get("confidence"))
    return _result("xai", [
        _gate("xai_completeness", completeness,
              f"{len(present)} of {len(XAI_REQUIRED)} required fields present"
              + (f"; missing: {', '.join(missing)}" if missing else "")),
        _gate("min_confidence", confidence,
              "stated by the explanation" if confidence is not None else "the explanation has no readable confidence"),
    ])


def evaluate(payload, kind=None):
    """Evaluate one AI response against the release gate. ``kind`` is rag, xai or generic."""
    payload = payload if isinstance(payload, dict) else {}
    kind = kind or ("rag" if "quality" in payload or "claims" in payload else
                    "xai" if "summary" in payload or "threshold" in payload else "generic")
    if kind == "rag":
        return evaluate_rag(payload)
    if kind == "xai":
        return evaluate_xai(payload)
    confidence = _number(payload.get("confidence"))
    return _result("generic", [_gate("min_confidence", confidence,
                                     "stated by the response" if confidence is not None
                                     else "the response has no readable confidence")])


def record(database, result, subject=None):
    """Store a gate evaluation. Times are UTC; the newest evaluations answer the status endpoint."""
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("INSERT INTO ai_quality_checks (at, kind, subject, status, payload) VALUES (?, ?, ?, ?, ?)",
                   (result.get("evaluated_at") or now(), result["kind"], (subject or "")[:200], result["status"],
                    json.dumps(result)))


def status(database, limit=100):
    """Gate configuration plus the pass/fail history of recorded evaluations."""
    with closing(sqlite3.connect(database)) as db:
        rows = db.execute("SELECT at, kind, subject, status, payload FROM ai_quality_checks "
                          "ORDER BY seq DESC LIMIT ?", (limit,)).fetchall()
        degradations = db.execute("SELECT COUNT(*) FROM ai_degradations").fetchone()[0]
        recent_degradations = db.execute("SELECT at, operation, primary_model, fallback_model, reason, outcome "
                                         "FROM ai_degradations ORDER BY seq DESC LIMIT 10").fetchall()
    checks = []
    for at, kind, subject, check_status, payload in rows:
        try:
            parsed = json.loads(payload)
        except (TypeError, ValueError):
            parsed = {}
        checks.append({"at": at, "kind": kind, "subject": subject, "status": check_status,
                       "failing": parsed.get("failing", []), "gates": parsed.get("gates", [])})
    by_gate = {gate: {"checks": 0, "failed": 0, "last_observed": None} for gate in DEFAULTS}
    for check in checks:
        for gate in check["gates"]:
            entry = by_gate.setdefault(gate.get("gate"), {"checks": 0, "failed": 0, "last_observed": None})
            entry["checks"] += 1
            entry["failed"] += 0 if gate.get("passed") else 1
            if entry["last_observed"] is None:
                entry["last_observed"] = gate.get("observed")
    passed = sum(1 for check in checks if check["status"] == "PASS")
    engine = llm.describe()
    return {
        "status": "no_data" if not checks else "pass" if passed == len(checks) else "fail",
        "checked_at": now(), "config": config(), "thresholds": gates_config(),
        "checks": {"total": len(checks), "passed": passed, "failed": len(checks) - passed},
        "by_gate": by_gate, "recent_checks": checks[:20],
        "degradations": {"total": degradations,
                         "recent": [dict(zip(("at", "operation", "primary_model", "fallback_model", "reason", "outcome"),
                                             row)) for row in recent_degradations]},
        "provider": {"mode": engine["mode"], "model": engine.get("model"),
                     "fallback_model": engine.get("fallback_model"), "status": engine["status"],
                     "retry_attempts": engine.get("retry_attempts")},
        "notes": "A gate evaluates AI output only; deterministic rules are not gated. A failing gate blocks release, "
                 "not the request: callers fall back to retrieval or rules and the degradation is recorded.",
    }
