"""Evidence-driven threat and continuity review for synthetic enterprise records."""

from datetime import datetime, timedelta, timezone

from compliance import index, objects, text_field
from governance import nonnegative_number

STRIDE = {
    "spoofing", "tampering", "repudiation", "information_disclosure",
    "denial_of_service", "elevation_of_privilege",
}


def dependency_review(record):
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
    return {"failure_scenarios": failure_scenarios, "threats": threats, "status": "draft_for_review"}


def utc_timestamp(value, field):
    value = text_field(value, field)
    timestamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if "T" not in value or timestamp.utcoffset() != timedelta(0):
        raise ValueError(f"{field} must be an ISO-8601 UTC timestamp")
    return timestamp.astimezone(timezone.utc)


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
        slas.append({"clause_ref": ref, "checks": checks})

    deadlines = []
    for item in objects(record.get("notifications", []), "notifications"):
        awareness = utc_timestamp(item.get("awareness_at"), "awareness_at")
        window = item.get("window_hours")
        if type(window) is not int or not 0 <= window <= 8760:
            raise ValueError("window_hours must be an integer from 0 to 8760")
        deadlines.append({
            "authority": text_field(item.get("authority"), "authority"),
            "rule_ref": text_field(item.get("rule_ref"), "rule_ref"),
            "owner": text_field(item.get("owner"), "owner"),
            "due_at": (awareness + timedelta(hours=window)).isoformat(),
            "status": "draft_for_review",
        })
    return {"asset_id": profile["asset_id"], "sla_checks": slas, "notification_drafts": deadlines}
