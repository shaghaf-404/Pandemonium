"""The citation validator: an LLM triage is accepted only if every claim is
backed by evidence that was really in its input.

Rejection reasons (an answer can have several; each is counted):

``invalid_json``          not a JSON object
``schema``                a field is missing or has the wrong type or value
``uncited_claim``         a summary claim, the technique or the playbook cites nothing
``unknown_citation``      a cited id (inc-/det-/evt-) is not in the incident's input
``unknown_technique``     the technique id is not an ATT&CK Enterprise technique
``technique_not_in_context``  the technique is real but was neither tagged by a rule
                          on this incident nor on a retrieved ATT&CK page
``ungrounded_value``      a claim names an IP address, port or id that none of
                          its cited items contains
``inconsistent``          a benign verdict with a containment playbook

Warnings (counted, not rejected): the technique name does not match the id.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

from .attack import TECHNIQUE_RE, full_name, parent_of
from .prompt import CONFIDENCE, PLAYBOOKS, SUMMARY_LINES, VERDICTS

REASONS = ("invalid_json", "schema", "uncited_claim", "unknown_citation", "unknown_technique",
           "technique_not_in_context", "ungrounded_value", "inconsistent")
_IP = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?!\.?\d)")
_PORT = re.compile(r"\bports?\s+(\d{1,5})\b", re.I)
_PORT_SUFFIX = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}:(\d{1,5})\b")
_ID = re.compile(r"\b(?:inc|det|evt)-[0-9a-f]{6,}\b")
_TECH = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")


@dataclass
class Verdict:
    valid: bool
    reasons: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    claims: int = 0
    cited_claims: int = 0           # claims whose every citation is a real input id
    citations: int = 0
    bad_citations: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {"valid": self.valid, "reasons": self.reasons, "errors": self.errors, "warnings": self.warnings,
                "claims": self.claims, "cited_claims": self.cited_claims, "citations": self.citations,
                "bad_citations": self.bad_citations}


def items_by_id(bundle: dict[str, Any]) -> dict[str, str]:
    """Every citable item of the input, as the text a cited value must appear in."""
    out = {bundle["incident"]["incident_id"]: json.dumps(bundle["incident"], ensure_ascii=False)}
    for d in bundle["detections"]:
        out[d["detection_id"]] = json.dumps(d, ensure_ascii=False)
    for e in bundle["events"]:
        out[e["event_id"]] = json.dumps(e, ensure_ascii=False)
    return out


def _port_in(text: str, port: str) -> bool:
    return re.search(rf'"(?:port|destination\.port|source\.port)":\s*{port}\b|:{port}\b|port {port}\b', text) is not None


class Validator:
    def __init__(self, kb: dict[str, dict[str, Any]]):
        self.kb = kb

    def check(self, raw: str | dict[str, Any], bundle: dict[str, Any], context_techniques: set[str]) -> Verdict:
        v = Verdict(valid=False)
        reasons: set[str] = set()

        def fail(reason: str, msg: str) -> None:
            reasons.add(reason)
            v.errors.append(msg)

        if isinstance(raw, str):
            try:
                out = json.loads(raw)
            except json.JSONDecodeError as e:
                fail("invalid_json", f"not valid JSON: {e.msg}")
                return self._finish(v, reasons)
        else:
            out = raw
        if not isinstance(out, dict):
            fail("invalid_json", "the answer is not a JSON object")
            return self._finish(v, reasons)

        items = items_by_id(bundle)

        def cites(obj: Any, where: str) -> list[str]:
            ev = obj.get("evidence") if isinstance(obj, dict) else None
            if not isinstance(ev, list) or not all(isinstance(x, str) for x in ev):
                fail("schema", f"{where}: evidence must be a list of ids")
                return []
            if not ev:
                fail("uncited_claim", f"{where}: cites no evidence")
            v.citations += len(ev)
            bad = [x for x in ev if x not in items]
            if bad:
                v.bad_citations += len(bad)
                fail("unknown_citation", f"{where}: cites ids that are not in the input: {', '.join(bad[:5])}")
            return [x for x in ev if x in items]

        def grounded(text: str, cited: list[str], where: str) -> None:
            if not isinstance(text, str) or not text.strip():
                fail("schema", f"{where}: empty text")
                return
            blob = " ".join(items[c] for c in cited)
            for ip in set(_IP.findall(text)):
                if ip not in blob:
                    fail("ungrounded_value", f"{where}: names {ip}, which none of its cited items contains")
            for port in set(_PORT.findall(text)) | set(_PORT_SUFFIX.findall(text)):
                if not _port_in(blob, port):
                    fail("ungrounded_value", f"{where}: names port {port}, which none of its cited items contains")
            for ref in set(_ID.findall(text)):
                if ref not in items:
                    fail("unknown_citation", f"{where}: mentions {ref}, which is not in the input")
            for tid in set(_TECH.findall(text)):
                if tid not in context_techniques and parent_of(tid) not in {parent_of(t) for t in context_techniques}:
                    fail("technique_not_in_context", f"{where}: mentions {tid}, which is not in the given context")

        summary = out.get("summary")
        if not isinstance(summary, list) or not summary:
            fail("schema", "summary must be a non-empty list of claims")
            summary = []
        elif len(summary) != SUMMARY_LINES:
            fail("schema", f"summary has {len(summary)} claims, expected {SUMMARY_LINES}")
        for n, claim in enumerate(summary, 1):
            where = f"summary claim {n}"
            if not isinstance(claim, dict) or not isinstance(claim.get("claim"), str):
                fail("schema", f"{where}: must be an object with claim and evidence")
                continue
            v.claims += 1
            before = v.bad_citations
            cited = cites(claim, where)
            if cited and v.bad_citations == before:
                v.cited_claims += 1
            grounded(claim["claim"], cited, where)

        if out.get("verdict") not in VERDICTS:
            fail("schema", f"verdict must be one of {', '.join(VERDICTS)}")
        if out.get("confidence") not in CONFIDENCE:
            fail("schema", f"confidence must be one of {', '.join(CONFIDENCE)}")

        tech = out.get("technique")
        if not isinstance(tech, dict) or not isinstance(tech.get("id"), str):
            fail("schema", "technique must be an object with id, name and evidence")
        else:
            v.claims += 1
            before = v.bad_citations
            cited = cites(tech, "technique")
            if cited and v.bad_citations == before:
                v.cited_claims += 1
            tid = tech["id"].strip().upper()
            if not TECHNIQUE_RE.match(tid) or tid not in self.kb:
                fail("unknown_technique", f"technique {tech['id']!r} is not an ATT&CK Enterprise technique")
            elif tid not in context_techniques:
                fail("technique_not_in_context",
                     f"technique {tid} was not tagged by a rule on this incident nor on a retrieved ATT&CK page")
            if tid in self.kb and isinstance(tech.get("name"), str):
                want = {self.kb[tid]["name"].lower(), full_name(self.kb[tid]).lower()}
                if tech["name"].strip().lower() not in want:
                    v.warnings.append(f"technique name {tech['name']!r} does not match {tid} "
                                      f"({full_name(self.kb[tid])})")

        pb = out.get("playbook")
        if not isinstance(pb, dict) or pb.get("name") not in PLAYBOOKS:
            fail("schema", f"playbook.name must be one of {', '.join(PLAYBOOKS)}")
        else:
            v.claims += 1
            before = v.bad_citations
            cited = cites(pb, "playbook")
            if cited and v.bad_citations == before:
                v.cited_claims += 1
            grounded(pb.get("reason", ""), cited, "playbook reason")
            if out.get("verdict") == "benign" and pb["name"] != "none":
                fail("inconsistent", f"verdict benign but playbook {pb['name']}")
        return self._finish(v, reasons)

    @staticmethod
    def _finish(v: Verdict, reasons: set[str]) -> Verdict:
        v.reasons = [r for r in REASONS if r in reasons]
        v.valid = not v.reasons
        return v
