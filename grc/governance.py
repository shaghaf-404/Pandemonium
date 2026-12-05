"""Deterministic governance calculations for the capstone demo."""

from datetime import datetime
from math import isfinite

IMPACTS = {"low": 1, "medium": 2, "high": 4, "critical": 5}


def nonnegative_number(value):
    return type(value) in (int, float) and isfinite(value) and value >= 0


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


def risk_report(profile, findings, incidents):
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
            "inherent_score": impact * 4,
            "residual_score": impact * (2 if containment else 4),
            "verified_containment": containment,
            "conflicting_statuses": len(statuses - {None}) > 1,
            "supporting_incident_ids": [item["incident_id"] for item in matches],
        })
    return {
        "method": "demo likelihood × impact (1–25)",
        "baseline_score": impact * 2,
        "findings": results,
        "incidents": [
            {
                "incident_id": item["incident_id"],
                "provenance": item["provenance"],
                "finding_ids": item.get("finding_ids", []),
                "evidence_event_ids": item.get("evidence_event_ids", []),
                "residual_status": item.get("residual_status"),
                **incident_metrics(item),
            } for item in incidents
        ],
        "unmatched_finding_ids": sorted(
            {ref for item in incidents for ref in item.get("finding_ids", [])}
            - {finding["finding_id"] for finding in findings}
        ),
    }
