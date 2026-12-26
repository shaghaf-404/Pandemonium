"""Blue's explanation of a detection, as shown in GRC (SRS M01-05, E07-01).

An incident may carry an optional ``xai_explanation``: an object that follows
``schemas/xai_explanation.schema.json``, or plain text. GRC stores it with the incident
and shows it. It never enters a risk score, an approval or a treatment (SRS A-03).
"""

import json
from pathlib import Path

from jsonschema import Draft7Validator
from referencing import Registry, Resource

from quality import missing_fields

GRC = Path(__file__).resolve().parent
COMMON = json.loads((GRC.parent / "contracts/schemas/common.schema.json").read_text(encoding="utf-8"))
SCHEMA = Draft7Validator(json.loads((GRC / "schemas/xai_explanation.schema.json").read_text(encoding="utf-8")),
                         registry=Registry().with_resource(COMMON["$id"], Resource.from_contents(COMMON)))

MISSING = "Explanation not provided by the source system."
UNREADABLE = "The stored explanation does not have the supported structure."
KNOWN = ("summary", "kind", "detector", "rule_title", "matched", "model", "score", "threshold", "confidence",
         "top_features", "evidence", "playbook", "containment_rationale", "provenance")


def normalize(record):
    """Validate the explanation of an incoming incident; plain text becomes ``{"summary": text}``."""
    value = record.get("xai_explanation")
    if value is None:
        record.pop("xai_explanation", None)
        return
    if isinstance(value, str):
        value = {"summary": value.strip()}
    problem = next(SCHEMA.iter_errors(value), None)
    if problem:
        where = ".".join(["xai_explanation", *map(str, problem.path)])
        raise ValueError(f"{where}: {problem.message}")
    record["xai_explanation"] = value


def describe(incident):
    """The explanation joined with the incident fields that belong to it. Missing parts stay None or empty."""
    given = incident.get("xai_explanation")
    usable = isinstance(given, dict) and SCHEMA.is_valid(given)
    xai = given if usable else {}
    text = xai.get("summary") or xai.get("rule_title")
    if not text and xai.get("top_features"):
        text = "Main features: " + ", ".join(f["feature"] for f in xai["top_features"][:5])
    missing, missing_model = missing_fields(xai) if usable else ([], [])
    return {
        "available": bool(usable),
        "completeness": {"status": ("not_provided" if given is None else "unreadable") if not usable else
                         "incomplete" if missing or missing_model else "complete",
                         "missing": missing, "missing_model_fields": missing_model},
        "text": text or ("The source system sent details without a written explanation." if usable
                         else MISSING if given is None else UNREADABLE),
        **{key: xai.get(key) for key in ("kind", "detector", "rule_title", "matched", "model", "score", "threshold",
                                         "confidence", "containment_rationale", "provenance")},
        "contributing_features": xai.get("top_features", []),
        "recommended_response": xai.get("playbook"),
        "evidence_refs": xai.get("evidence") or incident.get("evidence_event_ids", []),
        "detection_layers": incident.get("detection_layers", []),
        "mitre_techniques": incident.get("mitre_techniques", []),
        "human_approval": {"approved_by": incident.get("approved_by", []), "approved_at": incident.get("t_approve")},
        "other_fields": {key: value for key, value in xai.items() if key not in KNOWN},
        "used_in_risk_score": False,
    }
