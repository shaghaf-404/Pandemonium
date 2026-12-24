"""Evidence-driven threat and continuity review for synthetic enterprise records."""

import json
import re
from datetime import datetime, timedelta, timezone

from compliance import index, objects, text_field
from governance import nonnegative_number

STRIDE = {
    "spoofing", "tampering", "repudiation", "information_disclosure",
    "denial_of_service", "elevation_of_privilege",
}


RECOMMEND = {
    "spoofing": "Enforce MFA and rate limiting on authentication; monitor credential stuffing.",
    "tampering": "Validate inputs, sign or checksum critical data, isolate prompts from untrusted content.",
    "repudiation": "Centralize tamper-evident logging with synchronized UTC time.",
    "information_disclosure": "Enforce object-level authorization, encrypt at rest and in transit, minimize data.",
    "denial_of_service": "Add redundancy or failover, rate limits and capacity monitoring.",
    "elevation_of_privilege": "Restrict administrative interfaces to a management network and require MFA.",
}
THREAT_SYSTEM = (
    "You are a defensive threat modeler. Using ONLY the asset graph provided, propose STRIDE threats. "
    "For each threat give asset_id, stride (spoofing, tampering, repudiation, information_disclosure, "
    "denial_of_service, elevation_of_privilege), a one-sentence scenario, the evidence attribute names from "
    "that asset's record that support it, and a defensive recommendation. Never propose attack steps. "
    'Reply as JSON: {"threats": [{"asset_id", "stride", "scenario", "evidence", "recommendation"}]}'
)


def ai_threats(services, dependents, spofs):
    """Optional LLM STRIDE suggestions, validated against the graph. Returns (accepted, rejected, status)."""
    import llm
    if not llm.configured():
        return [], [], "not_configured"
    graph = {asset: {**{k: v for k, v in service.items() if k != "asset_id"},
                     "dependents": sorted(dependents[asset])} for asset, service in services.items()}
    try:
        reply = llm.complete_json(THREAT_SYSTEM, json.dumps({"assets": graph,
                                                            "single_points_of_failure": [s["asset_id"] for s in spofs]}),
                                  operation="threat_modeling")
    except llm.LLMError as exc:
        return [], [], f"unavailable: {exc}"
    accepted, rejected = [], []
    for item in reply.get("threats", []) if isinstance(reply.get("threats"), list) else []:
        if not isinstance(item, dict):
            continue
        asset, category = item.get("asset_id"), item.get("stride")
        evidence = item.get("evidence") if isinstance(item.get("evidence"), list) else []
        known = set(graph.get(asset, {}))
        reason = None
        if asset not in services:
            reason = "asset is not in the graph"
        elif category not in STRIDE:
            reason = "not a STRIDE category"
        elif not isinstance(item.get("scenario"), str) or len(item["scenario"].strip()) < 10:
            reason = "scenario missing"
        elif not evidence or any(e not in known for e in evidence):
            reason = "evidence must name attributes of the asset record"
        if reason:
            rejected.append({"output": item, "reason": reason})
            continue
        accepted.append({"asset_id": asset, "stride": category, "why": item["scenario"].strip()[:500],
                         "evidence": {e: graph[asset][e] for e in evidence},
                         "recommendation": (item.get("recommendation") or RECOMMEND[category])[:500],
                         "provenance": "ai_inferred", "model": llm.settings()[1],
                         "review_status": "pending_human_review"})
    return accepted, rejected, "ok"


def dependency_review(record, reviews=None):
    services = index(objects(record.get("services"), "services"), "asset_id")
    dependents = {asset: set() for asset in services}
    for asset, service in services.items():
        dependencies = service.get("depends_on", [])
        if not isinstance(dependencies, list):
            raise ValueError("depends_on must be a list of required asset IDs")
        for dependency in dependencies:
            dependency = text_field(dependency, "dependency")
            if dependency == asset or dependency not in services:
                raise ValueError(f"{asset} has an invalid dependency: {dependency}")
            dependents[dependency].add(asset)

    failure_scenarios = []
    for failed in sorted(dependents):
        affected = {failed}
        pending = [failed]
        while pending:
            downstream = dependents[pending.pop()] - affected
            affected.update(downstream)
            pending.extend(downstream)
        consumers = affected - {failed}
        if consumers:
            failure_scenarios.append({
                "failed_asset_id": failed,
                "affected_asset_ids": sorted(consumers),
                "critical_asset_ids": sorted(
                    asset for asset in consumers if services[asset].get("criticality_tier") == "critical"
                ),
            })

    # A single point of failure: a non-redundant asset whose loss reaches a critical or high service.
    spofs = []
    for scenario in failure_scenarios:
        failed = services[scenario["failed_asset_id"]]
        reached = [a for a in scenario["affected_asset_ids"]
                   if services[a].get("criticality_tier") in ("critical", "high")]
        mtds = [services[a]["mtd_minutes"] for a in scenario["affected_asset_ids"] if nonnegative_number(
            services[a].get("mtd_minutes"))]
        scenario["business_impact"] = {
            "services_lost": len(scenario["affected_asset_ids"]),
            "critical_or_high": reached,
            "tightest_mtd_minutes": min(mtds) if mtds else None,
            "summary": (f"Loss of {scenario['failed_asset_id']} takes down {len(scenario['affected_asset_ids'])} "
                        f"dependent service(s)" + (f"; the tightest MTD among them is {min(mtds)} min" if mtds else "")),
        }
        if reached and not failed.get("redundant"):
            spofs.append({"asset_id": scenario["failed_asset_id"], "impacts": reached,
                          "business_impact": scenario["business_impact"],
                          "evidence": {"redundant": failed.get("redundant", False),
                                       "dependents": sorted(scenario["affected_asset_ids"])},
                          "recommendation": "Add redundancy or a tested failover, or accept the risk formally.",
                          "provenance": "deterministic_graph_analysis"})

    threats = []
    for entry in objects(record.get("threats", []), "threats"):
        asset = text_field(entry.get("asset_id"), "asset_id")
        category = text_field(entry.get("stride"), "stride")
        if asset not in services or category not in STRIDE:
            raise ValueError("Threat must name a declared asset and a STRIDE category")
        threats.append({
            "asset_id": asset,
            "stride": category,
            "scenario": text_field(entry.get("scenario"), "scenario"),
            "evidence_ref": text_field(entry.get("evidence_ref"), "evidence_ref"),
        })
    # Suggested STRIDE threats from service attributes, for an analyst to confirm.
    suggestions = []
    for asset, service in sorted(services.items()):
        reasons = []
        if service.get("zone") in ("dmz", "edge") or service.get("internet_facing"):
            reasons += [("spoofing", "Internet-facing service: credential stuffing and session theft."),
                        ("denial_of_service", "Internet-facing service: volumetric or application-layer DoS.")]
        if {"pii", "personal_data", "credentials"} & set(service.get("data_classes", [])):
            reasons.append(("information_disclosure", "Holds personal data or credentials."))
        if len(dependents[asset]) >= 2:
            reasons.append(("denial_of_service", f"{len(dependents[asset])} services depend on it."))
        if service.get("admin_interface"):
            reasons.append(("elevation_of_privilege", "Exposes an administrative interface."))
        if service.get("ai_component"):
            reasons.append(("tampering", "AI component: prompt injection can alter its behaviour."))
        listed = {(t["asset_id"], t["stride"]) for t in threats}
        for category, why in reasons:
            if (asset, category) not in listed:
                suggestions.append({"asset_id": asset, "stride": category, "why": why,
                                    "recommendation": RECOMMEND[category],
                                    "evidence": {k: service.get(k) for k in ("zone", "internet_facing", "data_classes",
                                                                              "admin_interface", "ai_component")
                                                 if service.get(k) not in (None, False, [])},
                                    "provenance": "rule_based", "review_status": "pending_human_review"})
    ai_suggestions, ai_rejected, ai_status = ([], [], "not_requested")
    if record.get("ai_assist"):
        ai_suggestions, ai_rejected, ai_status = ai_threats(services, dependents, spofs)
    reviews = reviews or {}
    for item in suggestions + ai_suggestions:
        decision = reviews.get((item["asset_id"], item["stride"]))
        if decision:
            item["review_status"] = decision["decision"]
            item["reviewed_by"] = decision["reviewer"]
    # Dependency graph and criticality of each dependency (transitive dependents).
    reach = {s["failed_asset_id"]: s["affected_asset_ids"] for s in failure_scenarios}
    graph = {
        "nodes": [{"asset_id": a, "criticality_tier": services[a].get("criticality_tier"),
                   "redundant": bool(services[a].get("redundant")), "dependents": len(reach.get(a, []))}
                  for a in sorted(services)],
        "edges": [{"from": a, "to": d, "type": "depends_on"} for a in sorted(services)
                  for d in services[a].get("depends_on", [])],
    }
    critical = sorted(({"asset_id": a, "transitive_dependents": len(r)} for a, r in reach.items()),
                      key=lambda x: (-x["transitive_dependents"], x["asset_id"]))
    return {"graph": graph, "critical_dependencies": critical, "failure_scenarios": failure_scenarios,
            "single_points_of_failure": spofs, "threats": threats,
            "suggested_threats": suggestions, "ai_suggested_threats": ai_suggestions,
            "ai_rejected_output": ai_rejected, "ai_status": ai_status,
            "provenance_legend": {"deterministic_graph_analysis": "computed from depends_on",
                                  "rule_based": "fixed rules over asset attributes",
                                  "ai_inferred": "LLM proposal validated against the graph; needs human review"},
            "status": "draft_for_review"}


def utc_timestamp(value, field):
    value = text_field(value, field)
    timestamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if "T" not in value or timestamp.utcoffset() != timedelta(0):
        raise ValueError(f"{field} must be an ISO-8601 UTC timestamp")
    return timestamp.astimezone(timezone.utc)


VAGUE_TERMS = (
    "best effort", "best endeavours", "reasonable effort", "commercially reasonable", "as soon as possible",
    "as soon as practicable", "promptly", "timely", "where possible", "where feasible", "typically", "usually",
    "aims to", "target", "endeavour", "may ", "at its discretion", "industry standard", "appropriate",
)
# Regulatory notification presets. Verify windows against the current official text.
NOTIFICATION_PRESETS = {
    "GDPR": {"authority": "Lead supervisory authority", "rule_ref": "GDPR Art. 33(1)", "window_hours": 72,
             "starts": "when the controller becomes aware of the personal data breach",
             "applies_when": "a personal data breach, unless unlikely to result in a risk to individuals (Art. 33(1))",
             "source": "https://eur-lex.europa.eu/eli/reg/2016/679/oj",
             "subjects": {"rule_ref": "GDPR Art. 34(1)", "deadline": "without undue delay when the breach is likely to "
                          "result in a high risk to the rights and freedoms of individuals"}},
    "PDPL": {"authority": "Personal Data Protection Centre (PDPC)", "rule_ref": "Egypt PDPL Art. 7; Executive Regulations Art. 5",
             "window_hours": 72, "starts": "when the controller or processor becomes aware of the breach",
             "applies_when": "any breach or violation of personal data held by the controller or processor",
             "urgent": "Notify the PDPC immediately, without waiting for the 72 hours, if national security is involved.",
             "in_force": "The one-year grace period under the Executive Regulations ended on 31 October 2026.",
             "source": "Law No. 151 of 2020; Executive Regulations, Ministerial Decision No. 816 of 2025",
             "subjects": {"rule_ref": "PDPL Executive Regulations", "working_days_after_authority": 3,
                          "note": "Secondary sources differ on whether the three days are working days counted from "
                                  "the PDPC notification or from the breach; GRC counts three working days from the "
                                  "PDPC notification. Confirm with counsel."}},
}
EGYPT_WEEKEND = (4, 5)  # Friday, Saturday
ESCALATION = {
    "critical": [("CSIRT lead", 15), ("CISO", 30), ("CEO", 60), ("Legal counsel", 60), ("Communications", 120)],
    "high": [("CSIRT lead", 30), ("CISO", 60), ("Legal counsel", 240)],
    "medium": [("SOC lead", 60), ("CSIRT lead", 240)],
    "low": [("SOC lead", 480)],
}


def add_working_days(start, days, weekend=EGYPT_WEEKEND):
    current = start
    while days:
        current += timedelta(days=1)
        if current.weekday() not in weekend:
            days -= 1
    return current


def audit_sla_text(text):
    lowered = " " + text.casefold() + " "
    vague = sorted({term.strip() for term in VAGUE_TERMS if term in lowered})
    issues = [f"Vague or unenforceable wording: '{term}'." for term in vague]
    if not re.search(r"\d+(\.\d+)?\s*(%|percent|minutes?|hours?|days?)", lowered):
        issues.append("No measurable figure (time or percentage).")
    if not re.search(r"credit|penalt|refund|liquidated|terminat", lowered):
        issues.append("No remedy (service credit, penalty or termination right) if the term is missed.")
    if not re.search(r"measured|per (calendar )?month|monthly|quarter|reporting period", lowered):
        issues.append("No measurement period or reporting method.")
    return vague, issues


AMBIGUOUS_PARTIES = ("as agreed", "the parties", "jointly", "mutually agreed", "tbd", "to be determined",
                     "either party", "relevant team", "appropriate personnel")


def audit_sla_responsibilities(text):
    """Who must act, and how problems escalate (SRS M12-02)."""
    lowered = " " + text.casefold() + " "
    gaps = [f"Ambiguous responsibility: '{term}'." for term in AMBIGUOUS_PARTIES if term in lowered]
    if not re.search(r"\b(provider|vendor|supplier|contractor|customer|client)\s+(shall|must|will)\b", lowered):
        gaps.append("No party is named as responsible (for example 'the provider shall').")
    if not re.search(r"escalat|point of contact|contact .{0,30}within|notify .{0,40}within|service desk|on-call", lowered):
        gaps.append("No escalation procedure or contact with a response time.")
    return gaps


def continuity_review(profile, record):
    slas = []
    for item in objects(record.get("slas", []), "slas"):
        ref = text_field(item.get("clause_ref"), "clause_ref")
        checks = {}
        for field, target in (
            ("recovery_minutes", profile["rto_minutes"]),
            ("data_loss_minutes", profile["rpo_minutes"]),
        ):
            limit = item.get(field)
            if limit is not None and not nonnegative_number(limit):
                raise ValueError(f"{field} must be finite and nonnegative when supplied")
            checks[field] = "unmeasurable" if limit is None else "meets_target" if limit <= target else "exceeds_target"
        entry = {"clause_ref": ref, "checks": checks}
        if "text" in item:
            vague, issues = audit_sla_text(text_field(item["text"], "text"))
            gaps = audit_sla_responsibilities(item["text"])
            entry["wording"] = {"vague_terms": vague, "issues": issues, "enforceable": not issues,
                                "responsibility_and_escalation_gaps": gaps, "complete": not issues and not gaps}
        slas.append(entry)

    deadlines = []
    for item in objects(record.get("notifications", []), "notifications"):
        awareness = utc_timestamp(item.get("awareness_at"), "awareness_at")
        preset = NOTIFICATION_PRESETS.get(item.get("regime")) if item.get("regime") else None
        if item.get("regime") and preset is None:
            raise ValueError("regime must be one of: " + ", ".join(NOTIFICATION_PRESETS))
        window = item.get("window_hours", preset["window_hours"] if preset else None)
        if type(window) is not int or not 0 <= window <= 8760:
            raise ValueError("window_hours must be an integer from 0 to 8760")
        due = awareness + timedelta(hours=window)
        draft = {
            "authority": text_field(item.get("authority", preset and preset["authority"]), "authority"),
            "rule_ref": text_field(item.get("rule_ref", preset and preset["rule_ref"]), "rule_ref"),
            "owner": text_field(item.get("owner"), "owner"),
            "due_at": due.isoformat(),
            "status": "draft_for_review",
        }
        if preset:
            subjects = preset["subjects"]
            if "working_days_after_authority" in subjects:
                draft["data_subject_notice"] = {
                    "rule_ref": subjects["rule_ref"],
                    "due_at": add_working_days(due, subjects["working_days_after_authority"]).isoformat(),
                    "basis": f"{subjects['working_days_after_authority']} working days after the authority deadline (Fri-Sat weekend); verify against the regulations.",
                }
            else:
                draft["data_subject_notice"] = {"rule_ref": subjects["rule_ref"], "deadline": subjects["deadline"]}
            draft["content_checklist"] = [
                "Nature of the breach, categories and approximate number of people and records",
                "DPO or contact point", "Likely consequences", "Measures taken or proposed",
            ]
        deadlines.append(draft)

    result = {"asset_id": profile["asset_id"], "sla_checks": slas, "notification_drafts": deadlines}
    severity = record.get("severity")
    if severity is not None:
        if severity not in ESCALATION:
            raise ValueError("severity must be low, medium, high or critical")
        personal = bool({"pii", "personal_data"} & set(profile.get("data_classes", [])))
        start = utc_timestamp(record["declared_at"], "declared_at") if record.get("declared_at") else None
        roles = list(ESCALATION[severity])
        if personal:
            roles.append(("Data protection officer", 60))
        result["escalation"] = [
            {"role": role, "notify_within_minutes": minutes,
             **({"notify_by": (start + timedelta(minutes=minutes)).isoformat()} if start else {})}
            for role, minutes in roles
        ]
        result["csirt_roles"] = {
            "incident_commander": "CSIRT lead", "technical_lead": "Blue team on-call",
            "communications": "Communications" if severity == "critical" else "CSIRT lead",
            "legal_privacy": "Data protection officer" if personal else "Legal counsel",
            "risk_owner": profile.get("owner", "Asset owner"),
        }
    return result
