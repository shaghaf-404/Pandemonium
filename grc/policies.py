"""Policy hierarchy generation and ISO/IEC 42001 AI system governance."""

import json

import llm
from common import objects, text_field
from obligations import analyse, describe_obligation
from standards_engine import detect_conflicts, framework_sources

# Tier 1 (policy) states intent and accountability, tier 2 (standard) sets
# measurable requirements, tier 3 (procedure) says who does which step.
TOPICS = {
    "access_control": {
        "title": "Access Control Policy", "concepts": ["access_control", "privileged_access"],
        "statements": ["Access to information and systems is granted on least privilege and business need.",
                       "Privileged access is restricted, approved and reviewed."],
        "procedures": [{"title": "Grant and review access", "owner": "System owner", "steps": [
            "Receive an access request with business justification and manager approval.",
            "Check the role against the access control model and grant the least access that fits.",
            "Record the grant in the access register.",
            "Review all privileged accounts quarterly and remove unused rights."]}],
    },
    "authentication": {
        "title": "Identity and Authentication Policy", "concepts": ["authentication"],
        "statements": ["Every user and service is uniquely identified and authenticated.",
                       "Multi-factor authentication protects remote and privileged access."],
        "procedures": [{"title": "Enrol MFA", "owner": "IT operations", "steps": [
            "Create the account with a unique identifier.", "Enrol a second factor before first access.",
            "Verify enrolment by a test sign-in.", "Disable accounts that fail enrolment within 7 days."]}],
    },
    "logging": {
        "title": "Logging and Monitoring Policy", "concepts": ["logging", "monitoring", "retention"],
        "statements": ["Security-relevant events are logged, protected from tampering and monitored.",
                       "Log retention meets the strictest applicable legal and contractual requirement."],
        "procedures": [{"title": "Daily log review", "owner": "SOC analyst", "steps": [
            "Open the SIEM dashboard for the previous 24 hours.", "Triage alerts by asset criticality.",
            "Open an incident for any confirmed malicious activity.", "Record the review and its outcome."]}],
    },
    "incident_response": {
        "title": "Incident Response Policy", "concepts": ["incident_response", "breach_notification", "lessons_learned", "evidence"],
        "statements": ["Security incidents are reported, contained and reviewed through a documented process.",
                       "Personal data breaches are assessed for regulatory notification without delay."],
        "procedures": [{"title": "Handle an incident", "owner": "CSIRT lead", "steps": [
            "Classify severity using asset criticality.", "Contain with an approved playbook; high-impact actions need approval.",
            "Preserve evidence with event IDs.", "Assess notification duties and record the awareness time.",
            "Run an after-action review and propose policy updates."]}],
    },
    "vulnerability_management": {
        "title": "Vulnerability Management Policy", "concepts": ["vulnerability_management", "security_testing"],
        "statements": ["Vulnerabilities are identified, prioritized by risk and fixed within defined windows.",
                       "Systems are security-tested regularly and after significant change."],
        "procedures": [{"title": "Remediate a verified finding", "owner": "System owner", "steps": [
            "Receive the verified finding from the risk register.", "Set the fix deadline from severity and asset criticality.",
            "Apply the fix or an approved compensating control.", "Request a retest and close the risk only after verification."]}],
    },
    "continuity": {
        "title": "Business Continuity Policy", "concepts": ["continuity", "backup"],
        "statements": ["Critical services have tested recovery plans that satisfy RTO + WRT <= MTD.",
                       "Backups meet each service's RPO and are restore-tested."],
        "procedures": [{"title": "Restore test", "owner": "Infrastructure lead", "steps": [
            "Select a backup at random.", "Restore it to an isolated environment and time the restore.",
            "Compare the restore point with the RPO and the duration with the RTO.", "Record the result and fix any gap."]}],
    },
    "data_protection": {
        "title": "Data Protection and Retention Policy", "concepts": ["personal_data", "retention", "deletion", "data_transfer"],
        "statements": ["Personal data is processed lawfully, minimized and kept no longer than needed.",
                       "Retention and deletion follow a schedule that resolves conflicting obligations by documented decision.",
                       "Personal data leaves the country only through an approved transfer mechanism."],
        "procedures": [{"title": "Handle an erasure request", "owner": "Data protection officer", "steps": [
            "Verify the requester's identity.", "Locate the data across systems, backups and logs.",
            "Check retention obligations that may require keeping some records.",
            "Erase or restrict the rest and confirm to the requester in writing."]}],
    },
    "cryptography": {
        "title": "Cryptography Policy", "concepts": ["cryptography"],
        "statements": ["Sensitive data is encrypted in transit and at rest with approved algorithms.",
                       "Keys are generated, stored and rotated under key management rules."],
        "procedures": [{"title": "Rotate a key", "owner": "Security engineering", "steps": [
            "Generate the new key in the approved key store.", "Deploy it and re-encrypt or re-sign data as needed.",
            "Revoke the old key after confirming no dependency.", "Record the rotation."]}],
    },
    "supplier": {
        "title": "Supplier Security Policy", "concepts": ["supplier"],
        "statements": ["Suppliers that handle our data or services meet contractual security terms.",
                       "SLAs contain measurable recovery, data-loss and notification terms."],
        "procedures": [{"title": "Onboard a supplier", "owner": "Procurement", "steps": [
            "Classify the data and services the supplier will touch.", "Run the SLA review for measurable terms.",
            "Add processor clauses where personal data is involved.", "Record the supplier in the register."]}],
    },
    "ai_governance": {
        "title": "AI Governance Policy", "concepts": ["ai_governance"],
        "statements": ["Every AI system has an owner, an intended purpose and an impact assessment.",
                       "AI systems act within defined privilege boundaries; disruptive actions need human approval.",
                       "AI outputs are labelled as AI-inferred until verified or approved by a person."],
        "procedures": [{"title": "Register an AI system", "owner": "AI system owner", "steps": [
            "Record purpose, model, hosting, data categories and autonomy level in the AI register.",
            "Run the impact assessment and the register checks.", "Define the allowlist or action boundaries.",
            "Obtain approval before deployment and re-assess after significant change."]}],
    },
}
CONCEPT_TO_TOPIC = {concept: key for key, topic in TOPICS.items() for concept in topic["concepts"]}


def topic_for(value):
    value = text_field(value, "topic")
    if value in TOPICS:
        return value
    for key, topic in TOPICS.items():
        if topic["title"].casefold() == value.casefold():
            return key
    if value in CONCEPT_TO_TOPIC:
        return CONCEPT_TO_TOPIC[value]
    raise ValueError("Unknown topic. Use one of: " + ", ".join(sorted(TOPICS)))


def strictest(obligations):
    """Keep the strictest parameter per duty. Duties that differ in direction, place or condition are never merged."""
    best = {}
    for control_id, item in obligations:
        key = (item["type"], tuple(item["scope"]), json.dumps(
            {k: v for k, v in item.items() if k not in ("type", "scope", "days", "hours")}, sort_keys=True))
        current = best.get(key)
        if current is None:
            best[key] = (control_id, item)
            continue
        old = current[1]
        if (item["type"] == "retention_min_days" and item["days"] > old["days"]) or \
                (item["type"] in ("retention_max_days", "patch_within_days") and item["days"] < old["days"]) or \
                (item["type"] == "notify_within_hours" and item["hours"] < old["hours"]):
            best[key] = (control_id, item)
    return best


PROCEDURE_SYSTEM = (
    "You expand security procedures. Keep each procedure's intent, keep steps short and actionable, "
    'at most 10 steps each. Reply as JSON: {"procedures": [{"title": str, "steps": [str]}]} in the same order.'
)


def document_clauses(corpus, sources, topic):
    """Clauses of the named uploaded documents that belong to a policy topic."""
    if sources is None:
        return []
    known = {d["source"] for d in getattr(corpus, "documents", [])}
    if not isinstance(sources, list) or any(not isinstance(s, str) or s not in known for s in sources):
        raise ValueError("sources must list documents that are already indexed")
    return [d for d in corpus.documents if d["source"] in sources and set(d["concepts"]) & set(topic["concepts"])]


def generate_policy(corpus, record):
    topic_key = topic_for(record.get("topic"))
    topic = TOPICS[topic_key]
    organization = text_field(record.get("organization", "Pandemonium Lab Enterprise"), "organization")
    frameworks = record.get("frameworks") or corpus.resolve(record.get("applicable_standards")) or list(corpus.frameworks)
    if not isinstance(frameworks, list) or any(fid not in corpus.frameworks for fid in frameworks):
        raise ValueError("frameworks must list known framework IDs")
    controls = [
        (key, control) for key, control in sorted(corpus.controls.items())
        if control["framework_id"] in frameworks and set(control["concepts"]) & set(topic["concepts"])
    ]
    trace = [key for key, _ in controls]
    obligations = [(key, item) for key, control in controls for item in control.get("obligations", [])]
    standards = [
        {"text": describe_obligation(item), "parameter": item, "traces_to": [key], "basis": "strictest applicable parameter"}
        for key, item in strictest(obligations).values()
    ]
    standards += [
        {"text": control["summary"], "traces_to": [key], "basis": "framework requirement"}
        for key, control in controls if not control.get("obligations")
    ]
    # Requirements drafted from an uploaded regulation keep its direction, place, conditions and exact wording.
    documents = document_clauses(corpus, record.get("sources"), topic)
    for doc in documents:
        reference = f"doc:{doc['report_id']}:{doc['clause_id']}"
        for statement in analyse(doc["text"]):
            for item in statement["obligations"]:
                standards.append({"text": describe_obligation(item), "parameter": item, "traces_to": [reference],
                                  "basis": "uploaded document, pending human review", "modality": statement["modality"],
                                  "citation": f"{doc['source']}, {doc['citation']}", "evidence": statement["text"],
                                  "review_flags": statement["review_flags"]})
            if statement["modality"] == "permission" and not statement["obligations"] or \
                    statement["review_flags"] and not statement["obligations"]:
                standards.append({"text": "No duty was drafted from this sentence. " + (
                                      "; ".join(statement["review_flags"]) + ". Read it before approval."
                                      if statement["review_flags"] else "It permits something and does not require it."),
                                  "traces_to": [reference], "basis": "uploaded document, information only",
                                  "modality": statement["modality"], "citation": f"{doc['source']}, {doc['citation']}",
                                  "evidence": statement["text"], "review_flags": statement["review_flags"]})
    procedures = [{**proc, "tier": "procedure", "traces_to": trace, "provenance": "template"} for proc in topic["procedures"]]
    method, ai_status, run = "deterministic_template", "not_requested", None
    if record.get("expand_with_llm") and not llm.configured():
        ai_status = "not_configured"
    if record.get("expand_with_llm") and llm.configured():
        try:
            reply = llm.complete_json(PROCEDURE_SYSTEM, json.dumps({"organization": organization, "procedures": procedures}),
                                      operation="policy_procedures", refs={"policy_topic": topic_key}, max_tokens=900)
            expanded, run, ai_status = reply.get("procedures"), reply.run, "answer did not have the required structure"
            if isinstance(expanded, list) and len(expanded) == len(procedures) and all(
                isinstance(p, dict) and isinstance(p.get("steps"), list) and 0 < len(p["steps"]) <= 10
                and all(isinstance(step, str) and 0 < len(step) <= 300 for step in p["steps"]) for p in expanded
            ):
                # Steps the model returned unchanged are still template text.
                procedures = [{**original, "steps": new["steps"], "provenance": "ai_inferred"}
                              if new["steps"] != original["steps"] else original
                              for original, new in zip(procedures, expanded)]
                ai_status = "ok"
                if any(p["provenance"] == "ai_inferred" for p in procedures):
                    method = "template_with_llm_procedures"
            llm.record_outcome("policy_procedures", "supported" if ai_status == "ok" else "rejected",
                               None if ai_status == "ok" else ai_status, reused=bool(run and run["cached"]))
        except llm.LLMError as exc:
            ai_status = f"unavailable: {exc}"
    relevant = {("control", key) for key in trace} | {(d["source"], d["clause_id"]) for d in documents}

    def concerns(party):
        return (("control", party["control_id"]) if party.get("control_id") else (party.get("source"), party.get("clause_id"))) in relevant

    clauses = [({"source": d["source"], "clause_id": d["clause_id"], "citation": d["citation"], "report_id": d["report_id"]},
                d["obligations"]) for d in documents]
    conflicts = [c for c in detect_conflicts(corpus, clauses + framework_sources(corpus, frameworks))
                 if any(concerns(party) for party in [c["first"], *c["with"]])]
    owner = record.get("owner") or "CISO"
    return {
        "policy_id": f"POL-{topic_key.upper().replace('_', '-')}",
        "document_control": {
            "owner": owner, "version": None, "review_status": "draft",
            "approval": {"status": "pending", "required_role": "ciso", "approved_by": None, "approved_at": None},
            "review_cycle": "annual", "classification": "internal",
            "generated_by": "deterministic template", "traceability": "every statement lists the controls it implements",
        },
        "organization": organization,
        "topic": topic_key,
        "frameworks": frameworks,
        "document_sources": record.get("sources") or [],
        "hierarchy": [
            {"tier": "policy", "level": 1, "title": topic["title"], "audience": "All staff and contractors",
             "approver": "Executive management / CISO", "review_cycle": "annual",
             "statements": [{"text": s, "traces_to": trace} for s in topic["statements"]]},
            {"tier": "standard", "level": 2, "title": topic["title"].replace("Policy", "Standard"),
             "approver": "CISO", "requirements": standards},
            {"tier": "procedure", "level": 3, "procedures": procedures, "approver": "Process owner"},
        ],
        "open_conflicts": conflicts,
        "method": method,
        "ai_status": ai_status,
        "inference": run,
        "status": "draft_for_review",
    }


SEVERITY = {"low": 1, "medium": 2, "high": 3, "critical": 4}
DISRUPTIVE = ("block", "isolate", "disable", "exploit", "attack", "delete", "shutdown", "quarantine")


def assess_ai_systems(record, assets):
    """Check AI systems against ISO/IEC 42001 and privacy duties. Returns findings per system."""
    systems = objects(record.get("systems"), "systems", limit=50)
    results = []
    for system in systems:
        system_id = text_field(system.get("system_id"), "system_id")
        issues = []

        def add(severity, refs, text):
            issues.append({"severity": severity, "controls": refs, "finding": text})

        actions = [str(a).casefold() for a in system.get("actions", [])]
        data = {str(d).casefold() for d in system.get("data_categories", [])}
        autonomy = system.get("autonomy", "advisory")
        if autonomy not in ("advisory", "human_approved", "autonomous"):
            raise ValueError(f"{system_id}: autonomy must be advisory, human_approved or autonomous")
        targets = system.get("target_assets", [])
        critical = [a for a in targets if assets.get(a, {}).get("criticality_tier") in ("high", "critical")]
        disruptive = [a for a in actions if any(word in a for word in DISRUPTIVE)]
        if not system.get("owner"):
            add("high", ["ISO42001:A.3"], "No accountable owner is recorded.")
        if system.get("offensive") or any(w in a for a in actions for w in ("exploit", "attack", "scan")):
            if not system.get("scope_allowlist"):
                add("critical", ["ISO42001:A.9"], "Offensive capability without a hard-coded scope allowlist.")
        if autonomy == "autonomous" and disruptive and critical and not system.get("human_oversight"):
            add("high", ["ISO42001:A.9", "ISO42001:6.1.4"],
                f"Autonomous disruptive actions ({', '.join(disruptive)}) on high-criticality assets ({', '.join(critical)}) without human approval.")
        if data & {"pii", "personal_data", "credentials"}:
            if system.get("model", {}).get("hosting") == "remote":
                add("high", ["GDPR:Art.44", "PDPL:Art.14", "ISO42001:A.7"],
                    "Personal data may leave the environment through a remote model; minimize or anonymize before sending.")
            if not system.get("lawful_basis"):
                add("medium", ["GDPR:Art.6", "PDPL:Art.2"], "No lawful basis recorded for processing personal data.")
            if not system.get("data_minimization"):
                add("medium", ["GDPR:Art.5(1)(c)", "ISO42001:A.7"], "No data minimization measure recorded.")
            if autonomy == "autonomous" and any("disable" in a or "account" in a for a in actions):
                add("medium", ["GDPR:Art.22", "ISO42001:A.9"], "Automated decisions affecting people need human review.")
        uses_llm = system.get("uses_llm", "llm" in str(system.get("model", {}).get("name", "")).casefold())
        untrusted = system.get("untrusted_inputs") or []
        if uses_llm and not system.get("prompt_injection_controls"):
            severity = "high" if untrusted or system.get("team") in ("red", "blue") else "medium"
            add(severity, ["ISO42001:A.6", "ISO42001:A.9"],
                "LLM component without recorded prompt-injection controls"
                + (f" while reading untrusted input ({', '.join(map(str, untrusted))})." if untrusted else "."))
        model = system.get("model", {}) if isinstance(system.get("model"), dict) else {}
        for field, label in (("version", "model version"), ("provider", "model provider")):
            if not model.get(field):
                add("low", ["ISO42001:A.6"], f"No {label} recorded.")
        if not system.get("purpose"):
            add("medium", ["ISO42001:A.9"], "No intended purpose recorded.")
        if not system.get("data_classification"):
            add("medium", ["ISO42001:A.7"], "No data classification recorded.")
        if disruptive and not system.get("human_approval_required"):
            add("medium", ["ISO42001:A.9"], "No list of actions that require human approval.")
        if not system.get("evaluation", {}).get("metrics"):
            add("medium", ["ISO42001:A.6"], "No recorded evaluation metrics (e.g. precision, recall, verification rate).")
        if not system.get("decision_logging"):
            add("medium", ["ISO42001:A.6"], "Decisions are not logged for traceability.")
        if not system.get("impact_assessment_ref"):
            add("medium", ["ISO42001:6.1.4", "ISO42001:A.5"], "No AI impact assessment reference.")
        worst = max((SEVERITY[i["severity"]] for i in issues), default=0)
        history = system.get("review_history", [])
        review_allows_use = not history or history[-1].get("decision") == "approved_for_use"
        hosting = model.get("hosting", "unknown")
        personal = bool(data & {"pii", "personal_data", "credentials"})
        results.append({
            "system_id": system_id, "name": system.get("name"), "owner": system.get("owner"),
            "model": {"name": model.get("name"), "version": model.get("version"), "provider": model.get("provider"),
                      "deployment": "local" if hosting == "local" else "external" if hosting == "remote" else "unknown"},
            "purpose": system.get("purpose"), "data_classification": system.get("data_classification"),
            "autonomy": autonomy,
            "privilege_boundaries": {"actions": system.get("actions", []), "target_assets": targets,
                                     "scope_allowlist": system.get("scope_allowlist"),
                                     "human_approval_required": system.get("human_approval_required", [])},
            "prompt_injection_controls": system.get("prompt_injection_controls", []),
            "data_minimization": system.get("data_minimization"),
            "privacy": {
                "processes_personal_data": personal,
                "data_leaves_environment": personal and hosting == "remote",
                "lawful_basis": system.get("lawful_basis"),
                "gdpr_considerations": ["Art. 5(1)(c) minimization", "Art. 6 lawful basis", "Art. 22 automated decisions",
                                        "Art. 44 transfers"] if personal else [],
                "pdpl_considerations": ["Art. 2 consent or legal basis", "Art. 14 cross-border transfer licence"]
                if personal else [],
            },
            "iso42001": sorted({c for issue in issues for c in issue["controls"] if c.startswith("ISO42001")}),
            "evaluation_history": system.get("evaluation_history", [])
            + ([{"metrics": system["evaluation"]["metrics"], "source": "register entry"}]
               if system.get("evaluation", {}).get("metrics") else []),
            "review_history": system.get("review_history", []),
            "model_risk": next((k for k, v in SEVERITY.items() if v == worst), "low"),
            "issues": issues, "deployable": worst < SEVERITY["high"] and review_allows_use,
            "assessment": "rule_based",
        })
    return {"systems": results, "status": "needs_human_review",
            "summary": {"systems": len(results), "blocked": sum(1 for r in results if not r["deployable"])}}
