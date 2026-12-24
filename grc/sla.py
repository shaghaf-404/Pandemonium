"""Supplier SLA document analysis (SRS M12-02).

A PDF or pasted text goes through the same ingestion as regulations (``ingest.py``),
then fixed rules look for terms that cannot be enforced and compare the promised
recovery figures with the asset's RTO and RPO. The rules only point at wording for
a person to review; they do not give legal advice and use no language model.
"""

import hashlib
import json
import re
from datetime import datetime

from common import text_field
from ingest import IngestError, ingest

RULES_VERSION = 1
DECISIONS = ("confirmed", "dismissed", "raised_with_supplier")

VAGUE_TERMS = (
    "best effort", "best endeavours", "reasonable effort", "commercially reasonable", "as soon as possible",
    "as soon as practicable", "promptly", "timely", "where possible", "where feasible", "typically", "usually",
    "aims to", "target", "endeavour", "may ", "at its discretion", "industry standard", "appropriate",
)
AMBIGUOUS_PARTIES = ("as agreed", "the parties", "jointly", "mutually agreed", "tbd", "to be determined",
                     "either party", "relevant team", "appropriate personnel")
REMEDY = re.compile(r"credit|penalt|refund|liquidated|terminat", re.I)

# What a clause is about.
TOPICS = {
    "availability": re.compile(r"\b(availability|up-?time|downtime)\b|\b(service|platform|system)s?\b.{0,25}\bavailable\b", re.I),
    "recovery": re.compile(r"\b(rto|restor\w+|recovery(?! point)|recover(s|ed)?|resum(e|es|ed|ption))\b", re.I),
    "data_loss": re.compile(r"\b(rpo|recovery point|data loss|lost data|back-?ups?|backed up)\b", re.I),
    "incident_response": re.compile(r"\b(incidents?|breach(es)?|outages?|security events?)\b.*\b(notif\w+|inform\w*|report\w*|respon\w+|acknowledg\w+)\b"
                                    r"|\b(notif\w+|inform\w*|report\w*|respon\w+|acknowledg\w+)\b.*\b(incidents?|breach(es)?|outages?|security events?)\b", re.I),
    "remedy": re.compile(r"\b(service credits?|credits?|penalt(y|ies)|refunds?|liquidated damages)\b", re.I),
    "escalation": re.compile(r"\bescalat\w+\b", re.I),
    "measurement": re.compile(r"\b(measured|calculated)\b|\b(per|each|every|calendar) (calendar )?month\b|\bmonthly uptime\b|\breporting period\b", re.I),
}
SERVICE_LEVEL = re.compile(r"service level|\bsla\b", re.I)
VAGUE = re.compile(r"best efforts?|best endeavou?rs|reasonable (efforts?|endeavou?rs)|commercially reasonable|as soon as (possible|practicable|reasonably \w+)"
                   r"|promptly|timely|without undue delay|where (possible|feasible)|typically|usually|generally|aims? to|striv\w+|endeavou?rs? to"
                   r"|industry standards?|high(ly)? availab\w+|target availability|availability target|reasonable (time|period)", re.I)
DISCRETION = re.compile(r"discretion|\bmay (offer|consider|grant|issue|provide)\b", re.I)
PARTY = re.compile(r"\b(provider|vendor|supplier|contractor|customer|client|company|processor|controller|we|you)\b", re.I)
OBLIGATION = re.compile(r"\b(shall|must|will|is to be|are to be)\b", re.I)

WORD_NUMBERS = {"one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "eight": 8, "ten": 10, "twelve": 12,
                "fifteen": 15, "twenty": 20, "thirty": 30, "sixty": 60}
UNIT_MINUTES = {"minute": 1, "hour": 60, "day": 1440}
DURATION = re.compile(r"\b(\d+(?:\.\d+)?|" + "|".join(WORD_NUMBERS) + r")(?:\s*\((\d+)\))?\)?[\s-]*(?:business |working |calendar )?"
                      r"(minute|hour|day)s?\b", re.I)
PERCENT = re.compile(r"(\d+(?:\.\d+)?)\s*(?:%|percent)", re.I)
TIER = re.compile(r"\b(?:severity|sev|priority|p)[\s-]*([1-5])\b|\b(critical|major|minor)\b", re.I)
# A figure belongs to the nearest of these words in its sentence, looking backwards first.
FIGURE_WORDS = (
    ("data_loss", r"rpo|recovery point|data loss|lost data|back-?ups?|backed up"),
    ("recovery_time", r"rto|recovery time|restor\w+|recover\w*|resum\w+"),
    ("incident_notice", r"notif\w+|inform\w*|report\w*"),
    ("incident_response", r"respon\w+|acknowledg\w+"),
    ("escalation", r"escalat\w+"),
    ("availability", r"availab\w+|up-?time"),
    ("other", r"credits?|refund\w*|fees?|invoice\w*|terminat\w+|renew\w*|maintenance|measured|calculated|kept|retain\w*|test\w*"),
)
FIGURE_WORD = re.compile(r"\b(?:" + "|".join(f"(?P<{kind}>{words})" for kind, words in FIGURE_WORDS) + r")\b", re.I)

# Issue kind: (title, severity, explanation, recommended improvement)
ISSUES = {
    "vague_uptime_commitment": (
        "Vague uptime commitment", "high",
        "The clause describes an intention, not a duty, so a missed service level cannot be proven.",
        "State a binding level, for example: 'The provider shall keep the service available at least 99.9% of each calendar month.'"),
    "missing_availability_percentage": (
        "No availability percentage", "high",
        "Without a figure, nobody can tell whether the availability promise was kept.",
        "Add a minimum monthly availability percentage and define what counts as downtime."),
    "unclear_recovery_objective": (
        "Unclear recovery objective", "high",
        "The contract gives no time limit here, so it cannot be checked against the business impact analysis.",
        "State a maximum time to restore service (RTO) and a maximum period of lost data (RPO) in minutes or hours."),
    "recovery_exceeds_target": (
        "Recovery commitment is weaker than the business needs", "critical",
        "Even if the supplier meets the contract, the asset would miss its approved recovery objective.",
        "Negotiate a commitment within the asset's objective, or add a workaround such as a standby service or more frequent backups."),
    "inconsistent_recovery_commitments": (
        "Inconsistent recovery commitments", "high",
        "Two clauses give different limits for the same objective, and the supplier can rely on the weaker one.",
        "Keep one figure per objective and severity, and state which clause prevails."),
    "missing_financial_penalty": (
        "No enforceable financial penalty", "high",
        "The supplier loses nothing by missing a service level.",
        "Add automatic service credits on a scale, and a right to terminate after repeated failures."),
    "ambiguous_responsibility": (
        "Ambiguous supplier responsibility", "medium",
        "The clause does not say who must act, so each side can blame the other.",
        "Name one responsible party, for example: 'The provider shall ...'."),
    "missing_escalation_procedure": (
        "Missing or incomplete escalation procedure", "medium",
        "There is no defined path with response times when an incident is not solved.",
        "Add escalation levels with a named role, a contact and a time limit for each."),
    "unclear_incident_response_deadline": (
        "Unclear incident response deadline", "high",
        "The customer cannot plan its own response or meet its legal notification deadlines.",
        "State fixed limits to acknowledge an incident and to notify the customer, for example 1 hour and 24 hours."),
    "missing_measurement_conditions": (
        "Missing measurement conditions", "medium",
        "The method, period and exclusions decide whether a percentage was met.",
        "State the measurement period, the monitoring source, the exclusions and how results are reported."),
}
SEVERITIES = ("critical", "high", "medium", "low")


def audit_sla_text(text):
    """Quick wording check of one clause typed into the continuity form."""
    lowered = " " + text.casefold() + " "
    vague = sorted({term.strip() for term in VAGUE_TERMS if term in lowered})
    issues = [f"Vague or unenforceable wording: '{term}'." for term in vague]
    if not re.search(r"\d+(\.\d+)?\s*(%|percent|minutes?|hours?|days?)", lowered):
        issues.append("No measurable figure (time or percentage).")
    if not REMEDY.search(lowered):
        issues.append("No remedy (service credit, penalty or termination right) if the term is missed.")
    if not re.search(r"measured|per (calendar )?month|monthly|quarter|reporting period", lowered):
        issues.append("No measurement period or reporting method.")
    return vague, issues


def audit_sla_responsibilities(text):
    """Who must act in one clause, and how problems escalate."""
    lowered = " " + text.casefold() + " "
    gaps = [f"Ambiguous responsibility: '{term}'." for term in AMBIGUOUS_PARTIES if term in lowered]
    if not re.search(r"\b(provider|vendor|supplier|contractor|customer|client)\s+(shall|must|will)\b", lowered):
        gaps.append("No party is named as responsible (for example 'the provider shall').")
    if not re.search(r"escalat|point of contact|contact .{0,30}within|notify .{0,40}within|service desk|on-call", lowered):
        gaps.append("No escalation procedure or contact with a response time.")
    return gaps


def topics(text):
    return [name for name, pattern in TOPICS.items() if pattern.search(text)]


def is_heading(text):
    return len(text) < 80 and not text.rstrip().endswith((".", ";", ":")) and not OBLIGATION.search(text)


def figure_kind(sentence, start, end):
    before = list(FIGURE_WORD.finditer(sentence, 0, start))
    word = before[-1] if before else FIGURE_WORD.search(sentence, end)
    return word.lastgroup if word else "other"


def tier_of(sentence, start, end):
    """Severity level a figure applies to: its own phrase first, then the text before it."""
    left = max(sentence.rfind(mark, 0, start) for mark in ",;") + 1
    rights = [i for i in (sentence.find(mark, end) for mark in ",;") if i >= 0]
    phrase = sentence[left:min(rights, default=len(sentence))]
    match = TIER.search(phrase) or next(iter(reversed(list(TIER.finditer(sentence, 0, start)))), None)
    return (match[1] and f"severity {match[1]}" or match[2].casefold()) if match else None


def commitments(clause):
    """Every measurable promise in one clause, in minutes or percent."""
    found = []
    for sentence in re.split(r"(?<=[.!?])\s+(?=[A-Z(])", clause["text"]):
        for match in DURATION.finditer(sentence):
            value = float(match[2] or WORD_NUMBERS.get(match[1].casefold()) or match[1])
            found.append({"kind": figure_kind(sentence, match.start(), match.end()),
                          "minutes": value * UNIT_MINUTES[match[3].casefold()], "quote": match[0].strip(),
                          "severity_level": tier_of(sentence, match.start(), match.end())})
        for match in PERCENT.finditer(sentence):
            kind = figure_kind(sentence, match.start(), match.end())
            if kind == "availability" and float(match[1]) <= 100:
                found.append({"kind": kind, "percent": float(match[1]), "quote": match[0], "severity_level": None,
                              "allowed_downtime_minutes_per_30_days": round((100 - float(match[1])) / 100 * 43200, 1)})
    return [{**item, "clause_id": clause["clause_id"], "citation": clause["citation"], "page": clause["page"]}
            for item in found if item["kind"] != "other"]


def analyse(clauses, profile):
    """Findings, commitments and topic coverage for the clauses of one SLA."""
    clauses = [{**c, "topics": [] if is_heading(c["text"]) else topics(c["text"])} for c in clauses]
    promises = [p for c in clauses if c["topics"] for p in commitments(c)]
    kinds = {p["kind"] for p in promises}
    by_id = {c["clause_id"]: c for c in clauses}
    findings = []

    def about(topic):
        return [c for c in clauses if topic in c["topics"]]

    def add(kind, clause=None, detail=None, others=(), severity=None):
        title, default, explanation, recommendation = ISSUES[kind]
        findings.append({
            "finding_id": f"F{len(findings) + 1:02d}", "issue_type": kind, "issue": title,
            "severity": severity or default,
            "clause_id": clause["clause_id"] if clause else None,
            "original_clause": clause["text"] if clause else None,
            "citation": clause["citation"] if clause else "Whole document: no such clause was found",
            "page": clause["page"] if clause else None,
            "related_clauses": [{"clause_id": c["clause_id"], "citation": c["citation"], "text": c["text"]} for c in others],
            "explanation": f"{detail} {explanation}" if detail else explanation,
            "recommendation": recommendation, "provenance": "rule_based"})

    # Availability
    availability = about("availability")
    for clause in availability:
        vague = VAGUE.search(clause["text"])
        if vague:
            add("vague_uptime_commitment", clause, f"The wording '{vague[0]}' is not measurable.")
    if "availability" not in kinds:
        add("missing_availability_percentage", availability[0] if availability else None)
    if not any("measurement" in c["topics"] and ("availability" in c["topics"] or re.search(r"measured|calculated", c["text"], re.I))
               for c in clauses):
        first = next((by_id[p["clause_id"]] for p in promises if p["kind"] == "availability"), None)
        add("missing_measurement_conditions", first or (availability[0] if availability else None))

    # Recovery: is there a limit, do the clauses agree, and is it good enough for the asset?
    for kind, topic, name, target in (("recovery_time", "recovery", "RTO", profile["rto_minutes"]),
                                      ("data_loss", "data_loss", "RPO", profile["rpo_minutes"])):
        figures = [p for p in promises if p["kind"] == kind]
        with_figure = {p["clause_id"] for p in figures}
        unclear = [c for c in about(topic) if c["clause_id"] not in with_figure and (VAGUE.search(c["text"]) or not figures)]
        for clause in unclear:
            add("unclear_recovery_objective", clause, f"No measurable {name} is stated.")
        if not figures and not unclear:
            add("unclear_recovery_objective", None, f"The document never states an {name}.")
        levels = {}
        for figure in figures:
            levels.setdefault(figure["severity_level"], []).append(figure)
        for level, group in levels.items():
            if len({p["minutes"] for p in group}) > 1:
                low, high = min(group, key=lambda p: p["minutes"]), max(group, key=lambda p: p["minutes"])
                add("inconsistent_recovery_commitments", by_id[high["clause_id"]],
                    f"{name}{f' for {level}' if level else ''} is '{low['quote']}' in {low['citation']} but "
                    f"'{high['quote']}' in {high['citation']}.",
                    [by_id[low["clause_id"]]] if low["clause_id"] != high["clause_id"] else [])
        # Per severity level only the strictest level has to protect the asset.
        relevant = levels.get(None) or [min(figures, key=lambda p: p["minutes"])] if figures else []
        worst = max(relevant, key=lambda p: p["minutes"], default=None)
        if worst and worst["minutes"] > target:
            add("recovery_exceeds_target", by_id[worst["clause_id"]],
                f"The supplier commits to '{worst['quote']}' but {profile['asset_id']} needs an {name} of {target} minutes.")

    # Incident response and escalation
    answered = {p["clause_id"] for p in promises if p["kind"] in ("incident_notice", "incident_response")}
    incidents = about("incident_response")
    for clause in incidents:
        if clause["clause_id"] not in answered and (OBLIGATION.search(clause["text"]) or VAGUE.search(clause["text"])):
            add("unclear_incident_response_deadline", clause)
    if not incidents and not answered:
        add("unclear_incident_response_deadline")
    escalation = about("escalation")
    timed = {c["clause_id"] for c in escalation if DURATION.search(c["text"])}
    if not escalation:
        add("missing_escalation_procedure")
    elif not timed:
        add("missing_escalation_procedure", escalation[0], "Escalation is mentioned without any time limit.")

    # Remedies
    remedies = about("remedy")
    if not remedies:
        add("missing_financial_penalty")
    for clause in remedies:
        if DISCRETION.search(clause["text"]):
            add("missing_financial_penalty", clause, "The remedy is optional for the supplier.")
        elif not re.search(r"\d", " ".join(c["text"] for c in remedies)):
            add("missing_financial_penalty", clause, "A remedy is mentioned without an amount.", severity="medium")
            break

    # Responsibilities
    for clause in clauses:
        if not clause["topics"] and not OBLIGATION.search(clause["text"]):
            continue
        term = next((t for t in AMBIGUOUS_PARTIES if re.search(rf"\b{re.escape(t)}\b", clause["text"], re.I)), None)
        if term:
            add("ambiguous_responsibility", clause, f"The wording '{term}' does not name an owner.")
        elif clause["topics"] and OBLIGATION.search(clause["text"]) and not PARTY.search(clause["text"]):
            add("ambiguous_responsibility", clause, "A duty is stated without naming a party.")

    findings.sort(key=lambda f: (SEVERITIES.index(f["severity"]), f["finding_id"]))
    covered = {name: [c["citation"] for c in about(name)] for name in TOPICS}
    return clauses, promises, findings, covered


# Blue's incident severity and the severity levels suppliers use. An assumption, shown with every result.
SEVERITY_LEVELS = {"critical": ("severity 1", "critical"), "high": ("severity 2", "major"), "medium": ("severity 3",),
                   "low": ("severity 4", "severity 5", "minor")}


def compare_incidents(audits, incidents):
    """Compare each incident with the restore time promised in the newest audit of every SLA (SRS M12-04).

    Only figures written in the contract are used. The observed time runs from detection to recovery.
    """
    newest = {}
    for audit in audits:  # newest first
        newest.setdefault(audit["source"], audit)
    if not newest:
        return None
    rows = []
    for audit in newest.values():
        promises = [c for c in audit["commitments"] if c["kind"] == "recovery_time"]
        for incident in incidents:
            row = {"incident_id": incident["incident_id"], "audit_id": audit["audit_id"], "source": audit["source"],
                   "commitment_minutes": None, "observed_minutes": None, "met": None}
            levels = SEVERITY_LEVELS.get(incident.get("severity"), ())
            matching = [c for c in promises if c["severity_level"] in levels] or [
                c for c in promises if c["severity_level"] is None]
            times = [incident["timeline"].get(key) for key in ("t_detect", "t_recover")]
            if all(times):
                start, end = (datetime.fromisoformat(t.replace("Z", "+00:00")) for t in times)
                row["observed_minutes"] = round((end - start).total_seconds() / 60, 2)
            if matching:
                promise = max(matching, key=lambda c: c["minutes"])  # the weakest figure is what the supplier can rely on
                row.update(commitment_minutes=promise["minutes"], quote=promise["quote"], citation=promise["citation"],
                           severity_level=promise["severity_level"])
            if not promises:
                row["note"] = "The contract states no restore time."
            elif not matching:
                row["note"] = "The contract states no restore time for this incident severity."
            elif row["observed_minutes"] is None:
                row["note"] = "Detection or recovery time is missing."
            else:
                row["met"] = row["observed_minutes"] <= row["commitment_minutes"]
                row["note"] = "Observed time runs from detection to recovery."
            rows.append(row)
    return {"status": "compared", "comparisons": rows,
            "note": "Commitments come from the audited contract. Severity 1 is read as critical, 2 as high, 3 as medium."}


def audit_document(record, profile):
    """Ingest an SLA (``pdf_base64`` or ``text``) and return the complete audit for one asset."""
    source = text_field(record.get("source"), "source")
    if ("text" in record) == ("pdf_base64" in record):
        raise IngestError("invalid_request", "Send either a PDF (pdf_base64) or text, not both")
    document = ingest({key: record[key] for key in ("source", "text", "pdf_base64") if key in record}, numbered=True)
    clauses, promises, findings, covered = analyse(document["clauses"], profile)
    if not any(covered[t] for t in ("availability", "recovery", "data_loss")) and not any(
            SERVICE_LEVEL.search(c["text"]) for c in clauses):
        raise IngestError("not_an_sla", "No service level terms (availability, recovery or backup) were found. "
                          "Check that this is a supplier SLA")
    targets = {key: profile[key] for key in ("rto_minutes", "rpo_minutes", "mtd_minutes")}
    key = [document["document"]["sha256"], source, profile["asset_id"], targets, RULES_VERSION]
    return {
        "audit_id": "sla-" + hashlib.sha256(json.dumps(key).encode()).hexdigest()[:12],
        "asset_id": profile["asset_id"], "source": source, "synthetic": bool(record.get("synthetic", False)),
        "document": document["document"], "pages": document["pages"], "warnings": document["warnings"],
        "asset_targets": targets, "commitments": promises, "findings": findings,
        "summary": {"clauses": len(clauses), "findings": len(findings),
                    "by_severity": {s: sum(f["severity"] == s for f in findings) for s in SEVERITIES},
                    "topics_missing": [name for name, cites in covered.items() if not cites]},
        "topics": covered, "clauses": clauses, "method": "rule_based", "status": "draft_for_review",
        "disclaimer": "Automated wording check for human review. It is not legal advice.",
    }
