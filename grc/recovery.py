"""Central BIA validation (SRS M12-01).

Two independent constraints govern every *proposed* recovery configuration:

* Downtime: RTO + WRT <= MTD. A hard mathematical invariant. A profile or plan
  that breaks it is rejected (HTTP 422) and never stored.
* Data loss: RPO is the maximum tolerable backward data-loss interval. It is
  validated on its own: a plan whose backup interval (or expected data loss)
  exceeds the RPO is rejected for that reason alone, even when its timeline is
  valid.

Observed (historical) downtime and data loss are evidence, not configuration.
They are recorded and reported as violations, never rejected.
"""

import math

OBJECTIVES = ("rto_minutes", "wrt_minutes", "mtd_minutes", "rpo_minutes")


class RecoveryValidationError(ValueError):
    """Raised for an invalid proposed recovery configuration. Carries structured violations."""

    def __init__(self, subject, violations):
        self.subject = subject
        self.violations = violations
        summary = "; ".join(v["message"] for v in violations)
        super().__init__(f"Invalid recovery configuration for {subject}: {summary}")

    def body(self):
        return {"error": str(self), "subject": self.subject, "violations": self.violations}


def number(value):
    """A finite, nonnegative real number. Booleans and strings are not numbers here."""
    return type(value) in (int, float) and math.isfinite(value) and value >= 0


def field_violations(record, fields):
    violations = []
    for field in fields:
        value = record.get(field)
        if value is None:
            violations.append({"constraint": "required", "field": field, "message": f"{field} is required"})
        elif type(value) not in (int, float) or not math.isfinite(value):
            violations.append({"constraint": "numeric", "field": field, "value": repr(value),
                               "message": f"{field} must be a finite number of minutes"})
        elif value < 0:
            violations.append({"constraint": "nonnegative", "field": field, "value": value,
                               "message": f"{field} must not be negative"})
    return violations


def downtime_violation(rto, wrt, mtd):
    total = rto + wrt
    if total <= mtd:
        return None
    return {
        "constraint": "RTO + WRT <= MTD", "field": "mtd_minutes",
        "rto_minutes": rto, "wrt_minutes": wrt, "planned_downtime_minutes": total,
        "mtd_minutes": mtd, "excess_minutes": total - mtd,
        "message": f"RTO {rto:g} + WRT {wrt:g} = {total:g} minutes exceeds MTD {mtd:g} minutes by {total - mtd:g}",
    }


def validate_objectives(record, subject=None):
    """Validate an asset's recovery objectives. Raises RecoveryValidationError."""
    subject = subject or record.get("asset_id", "asset")
    violations = field_violations(record, OBJECTIVES)
    if not violations:
        violation = downtime_violation(record["rto_minutes"], record["wrt_minutes"], record["mtd_minutes"])
        if violation:
            violations.append(violation)
    if violations:
        raise RecoveryValidationError(subject, violations)
    return record


def validate_plan(profile, plan):
    """Validate a proposed recovery plan against the asset's MTD and RPO.

    A plan states how long recovery takes (recovery_minutes, the plan's RTO),
    the work recovery time (wrt_minutes, defaulting to the asset's WRT) and its
    data-loss exposure (backup_interval_minutes or data_loss_minutes).
    """
    subject = f"{profile['asset_id']} recovery plan"
    if not isinstance(plan, dict):
        raise RecoveryValidationError(subject, [{"constraint": "type", "field": "plan",
                                                 "message": "plan must be an object"}])
    plan = dict(plan)
    plan.setdefault("wrt_minutes", profile["wrt_minutes"])
    loss_field = "backup_interval_minutes" if "backup_interval_minutes" in plan else "data_loss_minutes"
    violations = field_violations(plan, ("recovery_minutes", "wrt_minutes", loss_field))
    if not violations:
        violation = downtime_violation(plan["recovery_minutes"], plan["wrt_minutes"], profile["mtd_minutes"])
        if violation:
            violation["message"] = violation["message"].replace("RTO", "Plan recovery time", 1)
            violations.append(violation)
        if plan[loss_field] > profile["rpo_minutes"]:
            violations.append({
                "constraint": "data loss <= RPO", "field": loss_field, "value": plan[loss_field],
                "rpo_minutes": profile["rpo_minutes"], "excess_minutes": plan[loss_field] - profile["rpo_minutes"],
                "message": (f"{loss_field.replace('_minutes', '').replace('_', ' ')} {plan[loss_field]:g} minutes "
                            f"exceeds RPO {profile['rpo_minutes']:g} minutes"),
            })
    if violations:
        raise RecoveryValidationError(subject, violations)
    return plan


def evaluate(profile, proposed=None, observed_data_loss=None, observed_downtime=None):
    """BIA report. Proposed objectives are validated (422 when invalid); observed values are evidence."""
    objectives = {key: profile[key] for key in OBJECTIVES}
    if proposed:
        objectives.update({key: proposed[key] for key in OBJECTIVES if key in proposed})
        validate_objectives({**objectives, "asset_id": profile["asset_id"]}, f"{profile['asset_id']} (proposed)")
    else:
        validate_objectives({**objectives, "asset_id": profile["asset_id"]})
    planned = objectives["rto_minutes"] + objectives["wrt_minutes"]
    report = {
        "asset_id": profile["asset_id"],
        "objectives": objectives,
        "planned_recovery_minutes": planned,
        "mtd_minutes": objectives["mtd_minutes"],
        "downtime_within_mtd": planned <= objectives["mtd_minutes"],
        "mtd_headroom_minutes": objectives["mtd_minutes"] - planned,
        "rpo_minutes": objectives["rpo_minutes"],
        "constraints": {
            "downtime": "RTO + WRT <= MTD (hard invariant, enforced on every proposed configuration)",
            "data_loss": "RPO tracked independently as the maximum backward data-loss interval",
        },
        "evidence_violations": [],
    }
    for value, name in ((observed_data_loss, "observed_data_loss_minutes"), (observed_downtime, "observed_downtime_minutes")):
        if value is not None and not number(value):
            raise ValueError(f"{name} must be a finite nonnegative number")
    if observed_data_loss is not None:
        report["observed_data_loss_minutes"] = observed_data_loss
        report["data_loss_within_rpo"] = observed_data_loss <= objectives["rpo_minutes"]
        if not report["data_loss_within_rpo"]:
            report["evidence_violations"].append(
                f"Observed data loss {observed_data_loss:g} min exceeded RPO {objectives['rpo_minutes']:g} min")
    if observed_downtime is not None:
        report["observed_downtime_minutes"] = observed_downtime
        report["observed_downtime_within_mtd"] = observed_downtime <= objectives["mtd_minutes"]
        if not report["observed_downtime_within_mtd"]:
            report["evidence_violations"].append(
                f"Observed downtime {observed_downtime:g} min exceeded MTD {objectives['mtd_minutes']:g} min")
    return report
