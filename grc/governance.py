"""Deterministic governance calculations for the capstone demo."""

import recovery
import xai
from datetime import datetime
from math import isfinite

# Pluggable risk scoring. Each method takes the asset profile, a likelihood
# from 1 to 5 and request options, and returns a score with its scale and level.
QUALITATIVE_MATRIX = (
    (1, 1, 1, 2, 2),
    (1, 1, 2, 2, 3),
    (1, 2, 2, 3, 4),
    (2, 2, 3, 4, 5),
    (2, 3, 4, 5, 5),
)
QUALITATIVE_LEVELS = ("very_low", "low", "moderate", "high", "very_high")
IMPACTS = {"low": 1, "medium": 2, "high": 4, "critical": 5}
IMPACT_VALUES = {"low": 1, "medium": 2, "high": 3}
OCTAVE_PRIORITIES = {"reputation": 5, "financial": 4, "productivity": 3, "safety_health": 2, "fines_legal": 1}
DEFAULT_IMPACT_AREAS = {
    "critical": dict.fromkeys(OCTAVE_PRIORITIES, "high"),
    "high": {"reputation": "high", "financial": "high", "productivity": "high", "safety_health": "low", "fines_legal": "medium"},
    "medium": {"reputation": "medium", "financial": "medium", "productivity": "medium", "safety_health": "low", "fines_legal": "low"},
    "low": dict.fromkeys(OCTAVE_PRIORITIES, "low"),
}
# Likelihood levels on a 1-5 scale (team assumptions, documented in the README).
LIKELIHOOD = {"baseline": 2, "verified": 4, "verified_chain": 5, "contained": 2, "verified_weak": 3}
# Red's confirmation levels (red/schemas/finding.schema.json). Only a demonstrated
# exploit earns the full likelihood; header-only configuration issues, exposure and
# scanner evidence are verified but weaker evidence of exploitability.
STRONG_CONFIRMATION = {None, "exploit"}


def reduction(before, after):
    """Absolute and percentage risk reduction, reproducible from the two scores."""
    return {"absolute": before - after,
            "percent": round(100 * (before - after) / before, 1) if before else 0.0}


def banded(score, bands):
    for limit, label in bands:
        if score <= limit:
            return label
    return bands[-1][1]


def product_method(profile, likelihood, options):
    score = IMPACTS[profile["criticality_tier"]] * likelihood
    return {"score": score, "scale_max": 25,
            "level": banded(score, ((4, "low"), (9, "medium"), (16, "high"), (25, "very_high"))),
            "parameters": {"impact": IMPACTS[profile["criticality_tier"]], "likelihood": likelihood}}


def qualitative_method(profile, likelihood, options):
    score = QUALITATIVE_MATRIX[IMPACTS[profile["criticality_tier"]] - 1][likelihood - 1]
    return {"score": score, "scale_max": 5, "level": QUALITATIVE_LEVELS[score - 1],
            "parameters": {"impact": IMPACTS[profile["criticality_tier"]], "likelihood": likelihood}}


def iso27005_method(profile, likelihood, options):
    """Consequence x likelihood with a configurable risk acceptance criterion."""
    threshold = options.get("acceptance_threshold", 6)
    if type(threshold) is not int or not 1 <= threshold <= 25:
        raise ValueError("acceptance_threshold must be an integer from 1 to 25")
    consequence = IMPACTS[profile["criticality_tier"]]
    score = consequence * likelihood
    return {"score": score, "scale_max": 25, "consequence": consequence, "likelihood": likelihood,
            "level": banded(score, ((3, "low"), (8, "medium"), (15, "high"), (25, "very_high"))),
            "acceptance_threshold": threshold, "acceptable": score <= threshold}


def octave_allegro_method(profile, likelihood, options):
    """Relative risk score over prioritized impact areas, then a mitigation pool."""
    areas = profile.get("impact_areas") or DEFAULT_IMPACT_AREAS[profile["criticality_tier"]]
    priorities = profile.get("impact_priorities") or OCTAVE_PRIORITIES
    if set(areas) != set(priorities) or any(value not in IMPACT_VALUES for value in areas.values()):
        raise ValueError("impact_areas must rate every prioritized area as low, medium or high")
    score = sum(priorities[area] * IMPACT_VALUES[value] for area, value in areas.items())
    probability = "high" if likelihood >= 4 else "medium" if likelihood == 3 else "low"
    if score >= 30 and probability != "low":
        pool = "pool_1_mitigate"
    elif score >= 30 or (score >= 16 and probability == "high"):
        pool = "pool_2_mitigate_or_defer"
    elif score >= 16 or probability == "high":
        pool = "pool_3_defer_or_accept"
    else:
        pool = "pool_4_accept"
    return {"score": score, "scale_max": 3 * sum(priorities.values()), "probability": probability,
            "level": pool, "impact_areas": areas}


CRAMM_ASSET_VALUE = {"low": 2, "medium": 5, "high": 8, "critical": 10}
MEHARI_IMPACT = {"low": 1, "medium": 2, "high": 3, "critical": 4}
MEHARI_GRID = {  # seriousness by impact (rows) and potentiality (columns 1-4)
    4: (2, 3, 4, 4), 3: (2, 3, 3, 4), 2: (1, 2, 2, 3), 1: (1, 1, 1, 2),
}
EBIOS_SEVERITY = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def potentiality(likelihood):
    """Map the shared 1-5 likelihood to a 1-4 scale (MEHARI potentiality, EBIOS likelihood)."""
    return {1: 1, 2: 2, 3: 3, 4: 4, 5: 4}[likelihood]


def cramm_method(profile, likelihood, options):
    """Asset value (1-10) x threat (1-5) x vulnerability (1-3), banded to the CRAMM 1-7 measure scale."""
    value = CRAMM_ASSET_VALUE[profile["criticality_tier"]]
    threat = likelihood
    vulnerability = 3 if likelihood >= 4 else 2 if likelihood == 3 else 1
    raw = value * threat * vulnerability
    measure = banded(raw, ((5, 1), (12, 2), (24, 3), (40, 4), (64, 5), (100, 6), (150, 7)))
    return {"score": measure, "scale_max": 7, "level": f"measure_{measure}",
            "parameters": {"asset_value": value, "threat": threat, "vulnerability": vulnerability,
                           "raw_product": raw, "formula": "asset_value x threat x vulnerability -> band 1-7"}}


def mehari_method(profile, likelihood, options):
    """Seriousness from the MEHARI impact x potentiality grid (1-4)."""
    impact = MEHARI_IMPACT[profile["criticality_tier"]]
    pot = potentiality(likelihood)
    seriousness = MEHARI_GRID[impact][pot - 1]
    return {"score": seriousness, "scale_max": 4,
            "level": ("acceptable", "tolerable", "unacceptable_plan", "unacceptable_now")[seriousness - 1],
            "parameters": {"impact": impact, "potentiality": pot, "formula": "MEHARI seriousness grid (adapted)"}}


def ebios_method(profile, likelihood, options):
    """EBIOS RM risk map: severity (G1-G4) x likelihood (V1-V4) with acceptance zones."""
    severity = EBIOS_SEVERITY[profile["criticality_tier"]]
    pot = potentiality(likelihood)
    score = severity * pot
    zone = "acceptable" if score <= 3 else "tolerable_under_control" if score <= 8 else "unacceptable"
    return {"score": score, "scale_max": 16, "level": zone,
            "parameters": {"severity": f"G{severity}", "likelihood": f"V{pot}", "formula": "G x V, zones <=3 / <=8 / >8"}}


RISK_METHODS = {
    "product": ("demo likelihood x impact (1-25)", product_method),
    "qualitative": ("qualitative matrix adapted from NIST SP 800-30 (1-5)", qualitative_method),
    "iso27005": ("ISO/IEC 27005-style consequence x likelihood with acceptance criterion", iso27005_method),
    "octave_allegro": ("OCTAVE Allegro relative risk score with mitigation pools (adapted)", octave_allegro_method),
    "cramm": ("CRAMM-style asset value x threat x vulnerability, measure 1-7 (adapted)", cramm_method),
    "mehari": ("MEHARI seriousness from impact x potentiality (adapted)", mehari_method),
    "ebios": ("EBIOS RM severity x likelihood risk map (adapted)", ebios_method),
}


def describe_methods():
    """Transparent description of every scoring method and its parameter tables."""
    return {
        "likelihood_levels": LIKELIHOOD,
        "methods": {
            "product": {"name": RISK_METHODS["product"][0], "impact": IMPACTS, "formula": "impact x likelihood"},
            "qualitative": {"name": RISK_METHODS["qualitative"][0], "impact": IMPACTS, "matrix": QUALITATIVE_MATRIX,
                            "levels": QUALITATIVE_LEVELS},
            "iso27005": {"name": RISK_METHODS["iso27005"][0], "consequence": IMPACTS,
                         "options": {"acceptance_threshold": "integer 1-25, default 6"}},
            "octave_allegro": {"name": RISK_METHODS["octave_allegro"][0], "impact_values": IMPACT_VALUES,
                               "default_priorities": OCTAVE_PRIORITIES, "default_impact_areas": DEFAULT_IMPACT_AREAS},
            "cramm": {"name": RISK_METHODS["cramm"][0], "asset_value": CRAMM_ASSET_VALUE,
                      "vulnerability": "3 if likelihood >= 4, 2 if 3, else 1"},
            "mehari": {"name": RISK_METHODS["mehari"][0], "impact": MEHARI_IMPACT, "grid": MEHARI_GRID},
            "ebios": {"name": RISK_METHODS["ebios"][0], "severity": EBIOS_SEVERITY},
        },
        "note": "CRAMM, MEHARI, EBIOS and OCTAVE are simplified adaptations for the lab, not certified implementations.",
    }


# Which control concepts a verified finding puts in question.
STRIDE_CONCEPTS = {
    "spoofing": ["authentication"],
    "tampering": ["secure_development", "cryptography"],
    "repudiation": ["logging", "monitoring"],
    "information_disclosure": ["access_control", "cryptography"],
    "denial_of_service": ["continuity", "network_security"],
    "elevation_of_privilege": ["privileged_access", "access_control"],
}
CWE_CONCEPTS = {
    "CWE-79": ["secure_development"], "CWE-89": ["secure_development"], "CWE-352": ["secure_development"],
    "CWE-918": ["network_security", "secure_development"], "CWE-284": ["access_control"],
    "CWE-285": ["access_control"], "CWE-639": ["access_control"], "CWE-287": ["authentication"],
    "CWE-384": ["authentication"], "CWE-1427": ["ai_governance", "secure_development"],
}


def stride_key(value):
    return str(value or "").strip().casefold().replace(" ", "_").replace("-", "_")


def compliance_drift(corpus, profile, finding):
    """Controls in the asset's applicable standards that a verified finding contradicts."""
    if corpus is None:
        return {"controls": [], "notification_review": []}
    frameworks = corpus.resolve(profile.get("applicable_standards"))
    stride = stride_key(finding.get("stride_category"))
    concepts = set(STRIDE_CONCEPTS.get(stride, [])) | set(CWE_CONCEPTS.get(finding.get("cwe_id"), []))
    concepts.add("vulnerability_management")
    controls = [
        {"control_id": key, "framework_id": control["framework_id"], "title": control["title"],
         "reason": "Verified finding shows this control is not effective for the asset: "
                   + ", ".join(sorted(concepts & set(control["concepts"]))).replace("_", " ") + "."}
        for key, control in sorted(corpus.controls.items())
        if control["framework_id"] in frameworks and concepts & set(control["concepts"])
    ]
    notification = []
    personal = {"pii", "personal_data"} & set(profile.get("data_classes", []))
    if personal and stride in ("information_disclosure", "elevation_of_privilege"):
        for key, control in sorted(corpus.controls.items()):
            if control["framework_id"] in frameworks and "breach_notification" in control["concepts"]:
                notification.append({"control_id": key, "obligations": control.get("obligations", []),
                                     "reason": "The asset holds personal data and the finding allows unauthorized access. "
                                               "Assess whether a reportable breach occurred."})
    return {"controls": controls, "notification_review": notification}


def nonnegative_number(value):
    return (type(value) is int and value >= 0) or (type(value) is float and isfinite(value) and value >= 0)


def bia(profile, observed_data_loss_minutes=None, proposed=None, observed_downtime_minutes=None):
    """BIA report; proposed objectives are validated as a hard invariant (see recovery.py)."""
    return recovery.evaluate(profile, proposed, observed_data_loss_minutes, observed_downtime_minutes)


def incident_metrics(incident):
    """Recompute durations where both timestamps are available."""
    stages = ("t_attack_start", "t_detect", "t_approve", "t_contain", "t_recover")
    times = {
        stage: datetime.fromisoformat(incident[stage].replace("Z", "+00:00"))
        for stage in stages if stage in incident
    }
    ordered = list(times.values())
    if ordered != sorted(ordered):
        raise ValueError("Incident timestamps must follow the response timeline")

    results = {}
    for key, start, end in (
        ("mttd_sec", "t_attack_start", "t_detect"),
        ("mttc_sec", "t_detect", "t_contain"),
        ("mttr_sec", "t_contain", "t_recover"),
    ):
        if start in times and end in times:
            measured = (times[end] - times[start]).total_seconds()
            reported = incident.get(key)
            if reported is not None and abs(reported - measured) > 0.000001:
                raise ValueError(f"{key} disagrees with the incident timestamps")
            results[key] = measured
        else:
            results[key] = incident.get(key)
    return results


def risk_report(profile, findings, incidents, method="product", options=None, corpus=None):
    if method not in RISK_METHODS:
        raise ValueError("Unknown risk method")
    options = options or {}
    method_name, scorer = RISK_METHODS[method]
    verified_findings = [
        finding for finding in findings
        if finding["exploit_status"] == "verified"
        and finding.get("provenance") != "ai_inferred"
    ]
    results = []
    for finding in verified_findings:
        finding_id = finding["finding_id"]
        matches = [item for item in incidents if finding_id in item.get("finding_ids", [])]
        confirmed = [
            item for item in matches
            if item["provenance"] in {"verified", "human_approved"}
        ]
        # Conflicting evidence leaves residual exposure open for review.
        statuses = {item.get("residual_status") for item in confirmed}
        containment = statuses == {"contained"} and all(
            item["detected"] and item.get("t_contain") and item.get("containment_action")
            for item in confirmed
        )
        steps = len(finding.get("chain") or [])
        confirmation = finding.get("confirmation")
        if confirmation not in STRONG_CONFIRMATION:
            likelihood, basis = LIKELIHOOD["verified_weak"], f"verified with {confirmation} evidence only"
        elif steps >= 2:
            likelihood, basis = LIKELIHOOD["verified_chain"], f"verified multi-step chain ({steps} steps)"
        else:
            likelihood, basis = LIKELIHOOD["verified"], "verified single-step finding"
        residual_likelihood = LIKELIHOOD["contained"] if containment else likelihood
        inherent = scorer(profile, likelihood, options)
        residual = scorer(profile, residual_likelihood, options)
        results.append({
            "finding_id": finding_id,
            "risk_id": f"RISK-{profile['asset_id']}-{finding_id}",
            "inherent_score": inherent["score"],
            "residual_score": residual["score"],
            "inherent": inherent,
            "residual": residual,
            "likelihood_basis": basis,
            "likelihood": {"inherent": likelihood, "residual": residual_likelihood},
            "risk_reduction": reduction(inherent["score"], residual["score"]),
            "verified_containment": containment,
            "conflicting_statuses": len(statuses - {None}) > 1,
            "supporting_incident_ids": [item["incident_id"] for item in matches],
            "compliance_drift": compliance_drift(corpus, profile, finding),
        })
    baseline = scorer(profile, LIKELIHOOD["baseline"], options)["score"]
    worst_inherent = max((r["inherent_score"] for r in results), default=baseline)
    worst_residual = max((r["residual_score"] for r in results), default=baseline)
    return {
        "method": method_name,
        "baseline_score": baseline,
        "posture": {
            "baseline": baseline, "inherent": worst_inherent, "residual": worst_residual,
            "before_after": {"before": worst_inherent, "after": worst_residual,
                             "delta": worst_residual - worst_inherent},
            "risk_reduction": reduction(worst_inherent, worst_residual),
            "basis": "highest finding-level score for the asset in this run",
        },
        "findings": results,
        "incidents": [
            {
                "incident_id": item["incident_id"],
                "provenance": item["provenance"],
                "finding_ids": item.get("finding_ids", []),
                "evidence_event_ids": item.get("evidence_event_ids", []),
                "residual_status": item.get("residual_status"),
                "containment_action": item.get("containment_action"),
                "mitre_techniques": item.get("mitre_techniques", []),
                "severity": item.get("severity"),
                "explanation": xai.describe(item),  # shown as evidence; no score reads it
                "timeline": {
                    key: item[key] for key in
                    ("t_attack_start", "t_detect", "t_approve", "t_contain", "t_recover")
                    if key in item
                },
                **incident_metrics(item),
            } for item in incidents
        ],
        "unmatched_finding_ids": sorted(
            {ref for item in incidents for ref in item.get("finding_ids", [])}
            - {finding["finding_id"] for finding in findings}
        ),
    }


DEFAULT_KPI_TARGETS = {"mttd_sec": 300, "mttc_sec": 900, "mttr_sec": 3600}
CONCEPT_POLICY = {
    "access_control": "Access Control Policy", "privileged_access": "Access Control Policy",
    "authentication": "Identity and Authentication Policy", "secure_development": "Secure Development Policy",
    "cryptography": "Cryptography Policy", "logging": "Logging and Monitoring Policy",
    "monitoring": "Logging and Monitoring Policy", "network_security": "Network Security Policy",
    "continuity": "Business Continuity Policy", "vulnerability_management": "Vulnerability Management Policy",
    "ai_governance": "AI Governance Policy",
}


def after_action(report, targets=None, narrator=None, profile=None, supplier_sla=None):
    """Draft a structured after-action review from the evidence used for risk scoring.

    Every statement is derived from stored records. An optional narrator (LLM)
    may add a plain-language summary, which is labelled ai_inferred.
    """
    chosen = targets or {}
    targets = {**DEFAULT_KPI_TARGETS, **chosen}
    sources = {key: "requested" if key in chosen else "exercise_default" for key in targets}
    incidents = []
    went_well, improve = [], []
    for item in report["incidents"]:
        missing = [key for key in ("mttd_sec", "mttc_sec", "mttr_sec") if item[key] is None]
        follow_up = []
        if missing:
            follow_up.append("Collect timestamps or validated measurements for: " + ", ".join(missing))
        if item["residual_status"] in (None, "not_contained", "partially_contained"):
            follow_up.append("Review exposure and confirm the containment outcome with Blue.")
        if not item["evidence_event_ids"]:
            follow_up.append("Attach the source event IDs.")
        kpis = {}
        for key, target in targets.items():
            value = item.get(key)
            kpis[key] = {"value": value, "target": target, "target_source": sources[key],
                         "met": None if value is None else value <= target}
            label = key.replace("_sec", "").upper()
            if value is not None and value <= target:
                went_well.append(f"{item['incident_id']}: {label} {value:g}s within the {target:g}s {sources[key].replace('_', ' ')} target.")
            elif value is not None:
                improve.append(f"{item['incident_id']}: {label} {value:g}s exceeded the {target:g}s {sources[key].replace('_', ' ')} target.")
        if item["residual_status"] == "contained":
            went_well.append(f"{item['incident_id']}: contained with {item.get('containment_action') or 'an unrecorded action'}.")
        timeline = sorted(item["timeline"].items(), key=lambda pair: pair[1])
        incidents.append({**item, "kpis": kpis, "ordered_timeline": timeline, "follow_up": follow_up})

    root_causes, proposals, notifications = [], {}, []
    for finding in report["findings"]:
        drift = finding.get("compliance_drift", {})
        root_causes.append({
            "finding_id": finding["finding_id"], "basis": finding.get("likelihood_basis"),
            "controls_in_question": [c["control_id"] for c in drift.get("controls", [])],
            "provenance": "derived_from_evidence",
        })
        if not finding["verified_containment"]:
            improve.append(f"{finding['finding_id']}: no verified containment; residual risk stays at {finding['residual_score']}.")
        for control in drift.get("controls", []):
            for concept, policy in CONCEPT_POLICY.items():
                if concept in control["reason"].replace(" ", "_"):
                    entry = proposals.setdefault(policy, {"policy": policy, "controls": [], "findings": []})
                    if control["control_id"] not in entry["controls"]:
                        entry["controls"].append(control["control_id"])
                    if finding["finding_id"] not in entry["findings"]:
                        entry["findings"].append(finding["finding_id"])
        notifications.extend(drift.get("notification_review", []))
    policy_updates = [
        {**entry, "action": "Review the policy and its standards and procedures against the failed controls.",
         "status": "proposed", "approval_required_from": "policy owner / CISO"}
        for entry in proposals.values()
    ]
    owner = (profile or {}).get("owner", "Asset owner")
    evidence = sorted({e for i in report["incidents"] for e in i.get("evidence_event_ids", [])}
                      | {f"finding:{f['finding_id']}" for f in report["findings"]}
                      | {f"incident:{i['incident_id']}" for i in report["incidents"]})
    corrective = []
    for finding in report["findings"]:
        if not finding["verified_containment"]:
            corrective.append({"action": f"Contain and fix {finding['finding_id']}; retest before closing the risk",
                               "owner": owner, "status": "open", "source": finding["risk_id"]})
        else:
            corrective.append({"action": f"Remediate the root cause of {finding['finding_id']} (containment is not a fix)",
                               "owner": owner, "status": "open", "source": finding["risk_id"]})
    for proposal in proposals.values():
        corrective.append({"action": f"Review {proposal['policy']} against {', '.join(proposal['controls'][:4])}",
                           "owner": "Policy owner / CISO", "status": "open", "source": "compliance drift"})
    for item in incidents:
        for step in item["follow_up"]:
            corrective.append({"action": f"{item['incident_id']}: {step}", "owner": "Blue team lead", "status": "open",
                               "source": item["incident_id"]})
    downtime = []
    for item in report["incidents"]:
        timeline = item["timeline"]
        if profile and timeline.get("t_attack_start") and timeline.get("t_recover"):
            start = datetime.fromisoformat(timeline["t_attack_start"].replace("Z", "+00:00"))
            end = datetime.fromisoformat(timeline["t_recover"].replace("Z", "+00:00"))
            minutes = round((end - start).total_seconds() / 60, 2)
            downtime.append({"incident_id": item["incident_id"], "observed_minutes": minutes,
                             "mtd_minutes": profile["mtd_minutes"], "within_mtd": minutes <= profile["mtd_minutes"],
                             "note": "observed evidence, not a configuration; a breach of MTD is recorded, not rejected"})
    sla = [{"incident_id": i["incident_id"], **{k: v for k, v in i["kpis"].items()}} for i in incidents]
    contained = [i for i in report["incidents"] if i.get("residual_status") == "contained"]
    review = {
        "status": "draft_for_review",
        "exercise_run_id": report["exercise_run_id"],
        "asset_id": report["asset_id"],
        "summary": (f"{len(report['findings'])} verified finding(s) and {len(report['incidents'])} incident(s) on "
                    f"{report['asset_id']} in {report['exercise_run_id']}; "
                    f"{len(contained)} incident(s) contained; residual risk "
                    f"{report.get('posture', {}).get('residual', 'n/a')} (inherent "
                    f"{report.get('posture', {}).get('inherent', 'n/a')})."),
        "affected_assets": sorted({report["asset_id"], *[i.get("asset_id") for i in report["incidents"] if i.get("asset_id")]}),
        "evidence": evidence,
        "root_cause": root_causes if root_causes else {"status": "unknown",
                                                       "note": "No verified finding explains the incident yet"},
        "sla_comparison": sla,  # response times against exercise targets, not a contract
        "supplier_sla_comparison": supplier_sla or {"status": "no_supplier_sla", "comparisons": [],
                                                    "note": "No supplier SLA was audited for this asset."},
        "detection_explanations": [{"incident_id": i["incident_id"], **i["explanation"]} for i in report["incidents"]],
        "containment_outcome": [{"incident_id": i["incident_id"], "residual_status": i.get("residual_status") or "unknown",
                                 "containment_action": i.get("containment_action")} for i in report["incidents"]],
        "residual_risk": report.get("posture"),
        "observed_downtime": downtime,
        "lessons_learned": improve[:10] + [w for w in went_well if "contained" in w][:3],
        "corrective_actions": corrective,
        "follow_up_status": {"open": sum(1 for c in corrective if c["status"] == "open"), "closed": 0},
        "incidents": incidents,
        "what_went_well": went_well,
        "what_to_improve": improve,
        "root_cause_hypotheses": root_causes,
        "policy_update_proposals": policy_updates,
        "notification_review": notifications,
        "unmatched_finding_ids": report["unmatched_finding_ids"],
    }
    if narrator is not None:
        answer = narrator(review)
        review["narrative_status"] = answer.pop("status")
        if answer:
            review["narrative"] = answer
    return review


def recovery_options(profile, options, budget):
    if not nonnegative_number(budget) or not isinstance(options, list):
        raise ValueError("Expected a finite nonnegative budget and a list of recovery options")
    results = []
    for option in options:
        if not isinstance(option, dict) or option.get("strategy") not in (
            "cold", "warm", "hot", "mirrored", "shared"
        ):
            raise ValueError("Unknown recovery strategy")
        for field in ("cost", "recovery_minutes", "data_loss_minutes"):
            if not nonnegative_number(option.get(field)):
                raise ValueError(f"{field} must be a finite nonnegative number")
        checks = {
            "within_budget": option["cost"] <= budget,
            "meets_rto": option["recovery_minutes"] <= profile["rto_minutes"],
            "within_mtd": option["recovery_minutes"] + profile["wrt_minutes"] <= profile["mtd_minutes"],
            "within_rpo": option["data_loss_minutes"] <= profile["rpo_minutes"],
        }
        results.append({**option, **checks, "eligible": all(checks.values())})
    eligible = [item for item in results if item["eligible"]]
    tier = profile["criticality_tier"]
    if tier in ("critical", "high"):
        rank = lambda item: (item["recovery_minutes"] + profile["wrt_minutes"], item["data_loss_minutes"], item["cost"])  # noqa: E731
        basis = (f"{tier} asset: among options that meet RTO, MTD, RPO and budget, the fastest recovery wins "
                 "(then least data loss, then cost)")
    else:
        rank = lambda item: (item["cost"], item["recovery_minutes"])  # noqa: E731
        basis = f"{tier} asset: among options that meet RTO, MTD, RPO and budget, the cheapest wins"
    recommended = min(eligible, key=rank, default=None)
    for item in results:
        item["failed_checks"] = [k for k in ("within_budget", "meets_rto", "within_mtd", "within_rpo") if not item[k]]
        item["expected_downtime_minutes"] = item["recovery_minutes"] + profile["wrt_minutes"]
        item["mtd_headroom_minutes"] = profile["mtd_minutes"] - item["expected_downtime_minutes"]
    return {
        "options": results,
        "recommended": recommended,
        "basis": basis if recommended else "No option meets every constraint; see failed_checks for each option",
        "business_impact": {"criticality_tier": tier, "mtd_minutes": profile["mtd_minutes"], "rpo_minutes": profile["rpo_minutes"]},
        "status": "draft_for_review",
    }
