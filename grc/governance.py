"""Deterministic governance calculations for the capstone demo."""

from datetime import datetime
from math import isfinite

# Local scoring models. The second uses a qualitative matrix adapted for the lab.
RISK_METHODS = {
    "product": ("demo likelihood × impact (1–25)", lambda impact, likelihood: impact * likelihood),
    "qualitative": ("qualitative matrix adapted from NIST SP 800-30 (1–5)",
                    lambda impact, likelihood: QUALITATIVE_MATRIX[impact - 1][likelihood - 1]),
}
QUALITATIVE_MATRIX = (
    (1, 1, 1, 2, 2),
    (1, 1, 2, 2, 3),
    (1, 2, 2, 3, 4),
    (2, 2, 3, 4, 5),
    (2, 3, 4, 5, 5),
)
IMPACTS = {"low": 1, "medium": 2, "high": 4, "critical": 5}


def nonnegative_number(value):
    return (type(value) is int and value >= 0) or (type(value) is float and isfinite(value) and value >= 0)


def bia(profile, observed_data_loss_minutes):
    if not nonnegative_number(observed_data_loss_minutes):
        raise ValueError("observed_data_loss_minutes must be a finite nonnegative number")
    recovery = profile["rto_minutes"] + profile["wrt_minutes"]
    return {
        "planned_recovery_minutes": recovery,
        "mtd_minutes": profile["mtd_minutes"],
        "downtime_within_mtd": recovery <= profile["mtd_minutes"],
        "observed_data_loss_minutes": observed_data_loss_minutes,
        "rpo_minutes": profile["rpo_minutes"],
        "data_loss_within_rpo": observed_data_loss_minutes <= profile["rpo_minutes"],
    }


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


def risk_report(profile, findings, incidents, method="product"):
    if method not in RISK_METHODS:
        raise ValueError("Unknown risk method")
    method_name, score = RISK_METHODS[method]
    verified_findings = [
        finding for finding in findings
        if finding["exploit_status"] == "verified"
        and finding.get("provenance") != "ai_inferred"
    ]
    impact = IMPACTS[profile["criticality_tier"]]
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
        results.append({
            "finding_id": finding_id,
            "inherent_score": score(impact, 4),
            "residual_score": score(impact, 2 if containment else 4),
            "verified_containment": containment,
            "conflicting_statuses": len(statuses - {None}) > 1,
            "supporting_incident_ids": [item["incident_id"] for item in matches],
        })
    return {
        "method": method_name,
        "baseline_score": score(impact, 2),
        "findings": results,
        "incidents": [
            {
                "incident_id": item["incident_id"],
                "provenance": item["provenance"],
                "finding_ids": item.get("finding_ids", []),
                "evidence_event_ids": item.get("evidence_event_ids", []),
                "residual_status": item.get("residual_status"),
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


def after_action(report):
    """Draft a review from the exact incident evidence used for risk scoring."""
    incidents = []
    for item in report["incidents"]:
        missing = [key for key in ("mttd_sec", "mttc_sec", "mttr_sec") if item[key] is None]
        follow_up = []
        if missing:
            follow_up.append("Collect timestamps or validated measurements for: " + ", ".join(missing))
        if item["residual_status"] in (None, "not_contained", "partially_contained"):
            follow_up.append("Review exposure and confirm the containment outcome with Blue.")
        if not item["evidence_event_ids"]:
            follow_up.append("Attach the source event IDs.")
        incidents.append({**item, "follow_up": follow_up})
    return {
        "status": "draft_for_review",
        "exercise_run_id": report["exercise_run_id"],
        "asset_id": report["asset_id"],
        "incidents": incidents,
        "unmatched_finding_ids": report["unmatched_finding_ids"],
    }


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
    return {
        "options": results,
        "recommended": min(eligible, key=lambda item: item["cost"], default=None),
        "status": "draft_for_review",
    }
