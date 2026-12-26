"""E07-01: one executive timeline per exercise run, from asset to after-action review.

The module is pure assembly: it receives the records GRC already stores (assets,
verified findings, Blue incidents, risk history and the after-action review) and
returns a single chronological timeline plus the before/after risk delta. The
server and the tests feed it; it never reads the database itself.
"""

import html
from datetime import datetime, timedelta, timezone

STAGES = ("asset", "red_finding", "blue_incident", "soar_containment", "risk_update", "aar")
STAGE_LABELS = {
    "asset": "Asset",
    "red_finding": "Red verified finding",
    "blue_incident": "Blue incident / telemetry",
    "soar_containment": "SOAR containment action",
    "risk_update": "Residual risk update",
    "aar": "After-action review",
    "risk_treatment": "Risk treatment decision",
}
# Shown when it exists; a run without a treatment decision is still a complete exercise record.
ORDER = STAGES[:-1] + ("risk_treatment", "aar")
UTC = timezone.utc


def parse_time(value):
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        stamp = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return (stamp if stamp.tzinfo else stamp.replace(tzinfo=UTC)).astimezone(UTC)


def iso(stamp):
    return stamp.strftime("%Y-%m-%dT%H:%M:%SZ") if stamp.microsecond == 0 else stamp.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _now():
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def risk_delta(posture, asset_id):
    """Before/after risk for the run: baseline, raised inherent, closed residual."""
    posture = posture or {}
    pair = posture.get("before_after") or {}
    baseline = posture.get("baseline")
    before = pair.get("before", posture.get("inherent"))
    after = pair.get("after", posture.get("residual"))
    delta = None if before is None or after is None else after - before
    percent = None if not before or delta is None else round(delta * 100 / before, 1)
    trend = None if delta is None else ("down" if delta < 0 else "up" if delta > 0 else "flat")
    if delta is None:
        narrative = f"Risk before and after for {asset_id} is not recorded yet."
    else:
        narrative = (f"Baseline risk on {asset_id} was {baseline if baseline is not None else 'not recorded'}; "
                     f"the verified finding raised it to {before}, and containment closed it at {after} "
                     f"({delta:+d}, {percent:+g}%).")
    return {"baseline": baseline, "before": before, "after": after, "delta": delta,
            "change_percent": percent, "trend": trend, "narrative": narrative}


def _event(at, source, stage, title, detail, ref):
    return {"at": iso(at) if at else None, "at_source": source, "stage": stage,
            "stage_label": STAGE_LABELS[stage], "title": title, "detail": detail, "ref": ref}


def _shift(stamp, minutes):
    return stamp - timedelta(minutes=minutes) if stamp else None


def build_run(run):
    asset_id = run["asset_id"]
    asset = run.get("asset") or {}
    findings = sorted(run.get("findings") or [], key=lambda f: f.get("finding_id", ""))
    incidents = sorted(run.get("incidents") or [],
                       key=lambda i: (parse_time(i.get("t_detect")) or datetime.max.replace(tzinfo=UTC), i.get("incident_id", "")))
    history = sorted(run.get("risk_history") or [],
                     key=lambda h: (parse_time(h.get("recorded_at")) or datetime.max.replace(tzinfo=UTC), h.get("seq") or 0))
    review = run.get("after_action") or {}

    known = []
    for finding in findings:
        known += [parse_time(finding.get("created_at"))] + [parse_time(step.get("t_start")) for step in finding.get("chain") or []]
    for incident in incidents:
        known += [parse_time(incident.get(key)) for key in ("t_attack_start", "t_detect", "t_approve", "t_contain", "t_recover")]
    known += [parse_time(item.get("recorded_at")) for item in history]
    known = [stamp for stamp in known if stamp]
    first_known, last_known = (min(known), max(known)) if known else (None, None)

    events = [_event(_shift(first_known, 3), "derived" if first_known else "unknown", "asset",
                     f"{asset_id} in scope for {run['exercise_run_id']}",
                     f"{str(asset.get('criticality_tier', 'unknown')).capitalize()} criticality tier; "
                     f"owner {asset.get('owner') or 'not recorded'}; {asset.get('asset_type') or 'asset'}.",
                     asset_id)]

    for index, finding in enumerate(findings):
        stamps = sorted(stamp for stamp in
                        [parse_time(finding.get("created_at"))] + [parse_time(s.get("t_start")) for s in finding.get("chain") or []]
                        if stamp)
        at, source = (stamps[0], "recorded") if stamps else (_shift(first_known, 2 + index), "derived" if first_known else "unknown")
        steps = len(finding.get("chain") or [])
        techniques = sorted({s.get("technique") for s in finding.get("chain") or [] if s.get("technique")})
        events.append(_event(at, source, "red_finding",
                             f"{finding['finding_id']}: {finding.get('title') or 'verified finding'}",
                             f"Verified {steps}-step chain" + (f"; ATT&CK {', '.join(techniques)}" if techniques else "")
                             + (f"; {finding['cwe_id']}" if finding.get("cwe_id") else "") + ".",
                             finding["finding_id"]))

    for incident in incidents:
        incident_id = incident["incident_id"]
        action = incident.get("containment_action") or "containment action"
        start = parse_time(incident.get("t_attack_start"))
        if start:
            events.append(_event(start, "recorded", "blue_incident", f"{incident_id}: attack activity observed",
                                 f"{str(incident.get('severity', 'unknown')).capitalize()} severity; "
                                 f"techniques {', '.join(incident.get('mitre_techniques') or []) or 'not recorded'}; "
                                 f"{len(incident.get('evidence_event_ids') or [])} telemetry event(s).", incident_id))
        detected = parse_time(incident.get("t_detect"))
        if detected:
            layers = ", ".join(incident.get("detection_layers") or []) or "not recorded"
            detail = f"Detected by {layers}." + (f" {incident['explanation']}" if incident.get("explanation") else "")
            events.append(_event(detected, "recorded", "blue_incident", f"{incident_id}: detected by Blue", detail, incident_id))
        approved = parse_time(incident.get("t_approve"))
        if approved:
            approvers = ", ".join(incident.get("approved_by") or []) or "not recorded"
            events.append(_event(approved, "recorded", "soar_containment", f"{incident_id}: {action} approved",
                                 f"Approved by {approvers}.", incident_id))
        contained = parse_time(incident.get("t_contain"))
        if contained:
            events.append(_event(contained, "recorded", "soar_containment", f"{incident_id}: {action} executed",
                                 f"Outcome {incident.get('residual_status') or 'not recorded'}."
                                 + (f" MTTC {incident['mttc_sec']:g}s." if isinstance(incident.get("mttc_sec"), (int, float)) else ""),
                                 incident_id))
        recovered = parse_time(incident.get("t_recover"))
        if recovered:
            events.append(_event(recovered, "recorded", "soar_containment", f"{incident_id}: recovery complete",
                                 f"Containment action {action}; incident closed.", incident_id))

    for item in history:
        at, source = parse_time(item.get("recorded_at")), "recorded"
        if at is None:
            at, source = last_known, "derived" if last_known else "unknown"
        inherent, residual = item.get("inherent"), item.get("residual")
        delta = residual - inherent if isinstance(inherent, (int, float)) and isinstance(residual, (int, float)) else None
        events.append(_event(at, source, "risk_update",
                             f"Residual risk recalculated after {item.get('trigger') or 'recorded evidence'}",
                             f"Inherent {inherent} → residual {residual}" + (f" ({delta:+d})" if delta is not None else "") + ".",
                             f"{asset_id}:{run['exercise_run_id']}"))

    # Every stored status of a treatment is one event. The time is when GRC recorded it; "applied" also has the reported time.
    for item in run.get("treatments") or []:
        status = item.get("status") or "recorded"
        at = parse_time(item.get("applied_at")) if status == "applied" else None
        at, source = (at, "reported") if at else (parse_time(item.get("recorded_at")), "recorded")
        who = {"proposed": item.get("requested_by"), "approved": item.get("approved_by"),
               "rejected": item.get("rejected_by")}.get(status, item.get("reported_by"))
        who = ", ".join(who) if isinstance(who, list) else who
        why = item.get("approval_reason") or item.get("rejection_reason") or item.get("verification")
        events.append(_event(at, source if at else "unknown", "risk_treatment",
                             f"{item.get('treatment_id')}: {item.get('decision') or item.get('action')} {status}",
                             f"{str(status).capitalize()} by {who or 'a caller without sign-in'}." + (f" {why}" if why else ""),
                             item.get("treatment_id")))

    if review:
        at = last_known + timedelta(seconds=1) if last_known else None
        events.append(_event(at, "derived" if at else "unknown", "aar",
                             f"After-action review ({review.get('status') or 'draft'})",
                             (review.get("summary") or "Structured after-action review derived from stored evidence.").strip()
                             + (f" {len(review.get('corrective_actions') or [])} corrective action(s) proposed."
                                if review.get("corrective_actions") else ""),
                             f"{asset_id}:{run['exercise_run_id']}"))

    events.sort(key=lambda event: (0, parse_time(event["at"]), ORDER.index(event["stage"]))
                if event["at"] else (1, datetime.max.replace(tzinfo=UTC), ORDER.index(event["stage"])))
    coverage = {stage: any(event["stage"] == stage for event in events) for stage in STAGES}
    risk = {**risk_delta(run.get("posture"), asset_id), "level": run.get("level"), "status": run.get("status")}
    return {
        "exercise_run_id": run["exercise_run_id"], "asset_id": asset_id,
        "asset": {key: asset.get(key) for key in ("asset_id", "asset_type", "criticality_tier", "criticality_level", "owner")},
        "risk": risk,
        "events": events,
        "coverage": coverage,
        "optional_stages": {"risk_treatment": any(event["stage"] == "risk_treatment" for event in events)},
        "gaps": [stage for stage in STAGES if not coverage[stage]],
        "complete": all(coverage.values()),
        "red_findings": [finding["finding_id"] for finding in findings],
        "blue_incidents": [incident["incident_id"] for incident in incidents],
        "after_action": {"status": review.get("status"), "summary": review.get("summary"),
                         "corrective_actions": len(review.get("corrective_actions") or [])} if review else None,
        "starts_at": next((event["at"] for event in events if event["at"]), None),
    }


def build(runs, generated_at=None):
    items = [build_run(run) for run in runs]
    items.sort(key=lambda item: item["exercise_run_id"])
    items.sort(key=lambda item: item["starts_at"] or "", reverse=True)  # newest run first; unknown times last
    return {"generated_at": generated_at or _now(), "count": len(items), "runs": items}


def shown(run, stage):
    return run["coverage"].get(stage) or run["optional_stages"].get(stage, False)


def render_page(data, filters=None, verify_url="/api/v1/audit-log/verify"):
    """Server-rendered HTML page in the same visual language as dashboard.html."""
    filters = filters or {}
    escape = html.escape
    rows = []
    for run in data["runs"]:
        risk = run["risk"]
        delta = "–" if risk["delta"] is None else f"{risk['delta']:+d}"
        tone = {"down": "#0aac23", "up": "#dc3c3d", "flat": "#5f6368"}.get(risk["trend"], "#5f6368")
        stages = "".join(
            f'<span class="badge" style="color:{tone if shown(run, stage) else "#a0a4a8"}">'
            f'{"●" if shown(run, stage) else "○"} {escape(STAGE_LABELS[stage])}</span>'
            for stage in ORDER)
        timeline_rows = "".join(
            f'<tr><td class="mono">{escape(event["at"] or "not recorded")}</td>'
            f'<td><span class="stage">{escape(event["stage_label"])}</span></td>'
            f'<td>{escape(event["title"])}</td><td class="muted">{escape(event["detail"] or "")}</td>'
            f'<td class="mono muted">{escape(event["at_source"])}</td></tr>'
            for event in run["events"])
        rows.append(f"""
<section class="card wide">
  <h2>{escape(run["exercise_run_id"])} · {escape(run["asset_id"])}
    <span class="muted">· {escape(str((run["asset"] or {}).get("criticality_tier") or "unknown"))} tier</span></h2>
  <p class="muted">{escape(risk["narrative"])}</p>
  <div class="tiles">
    <div class="tile"><div class="v">{escape(str(risk["baseline"] if risk["baseline"] is not None else "–"))}</div><div class="l">baseline</div></div>
    <div class="tile"><div class="v">{escape(str(risk["before"] if risk["before"] is not None else "–"))}</div><div class="l">before (inherent)</div></div>
    <div class="tile"><div class="v">{escape(str(risk["after"] if risk["after"] is not None else "–"))}</div><div class="l">after (residual)</div></div>
    <div class="tile"><div class="v" style="color:{tone}">{escape(delta)}</div><div class="l">risk delta</div></div>
  </div>
  <div class="row stages">{stages}</div>
  <table>
    <thead><tr><th>UTC timestamp</th><th>Stage</th><th>Event</th><th>Detail</th><th>Time source</th></tr></thead>
    <tbody>{timeline_rows}</tbody>
  </table>
  <p class="muted">Red: {escape(", ".join(run["red_findings"]) or "none")} · Blue: {escape(", ".join(run["blue_incidents"]) or "none")}
   · AAR: {escape((run["after_action"] or {}).get("status") or "not available")}</p>
</section>""")
    if not rows:
        rows.append('<div class="state">No exercise runs match these filters. Send verified findings and Blue incidents first, '
                    'or clear the filters.</div>')
    return f"""<!DOCTYPE html>
<html lang="en" dir="ltr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Pandemonium GRC · End-to-end timeline (E07)</title>
<style>
.viz-root {{
  color-scheme: light;
  --page: #f6f7f9; --surface-1: #ffffff; --surface-2: #f1f3f6; --text-primary: #191919; --text-secondary: #5f6368;
  --grid: #e3e5e8; --accent: #1b64be; --good: #0aac23; --critical: #dc3c3d;
}}
@media (prefers-color-scheme: dark) {{
  :root:where(:not([data-theme="light"])) .viz-root {{
    color-scheme: dark;
    --page: #0b0b0b; --surface-1: #171819; --surface-2: #1f2022; --text-primary: #efefef; --text-secondary: #a0a4a8; --grid: #303236;
  }}
}}
* {{ box-sizing: border-box; }}
body {{ margin: 0; }}
.viz-root {{ background: var(--page); color: var(--text-primary); font: 14px/1.45 system-ui, -apple-system, "Segoe UI", sans-serif; padding: 18px 24px 48px; }}
header {{ display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; margin-bottom: 14px; }}
h1 {{ font-size: 20px; margin: 0; }}
h2 {{ font-size: 15px; margin: 0 0 8px; }}
a {{ color: var(--accent); }}
.sub, .muted {{ color: var(--text-secondary); font-size: 12px; }}
.row {{ display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }}
.stages {{ margin: 10px 0; }}
.badge {{ display: inline-flex; gap: 5px; font-size: 12px; white-space: nowrap; }}
.card {{ background: var(--surface-1); border: 1px solid var(--grid); border-radius: 10px; padding: 14px; overflow-x: auto; margin-bottom: 14px; }}
.tiles {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 10px; margin: 10px 0 14px; }}
.tile {{ background: var(--surface-2); border-radius: 10px; padding: 10px 12px; }}
.tile .v {{ font-size: 24px; font-weight: 650; font-variant-numeric: tabular-nums; }}
.tile .l {{ color: var(--text-secondary); font-size: 12px; }}
table {{ border-collapse: collapse; width: 100%; font-size: 13px; }}
th {{ text-align: left; color: var(--text-secondary); font-weight: 500; border-bottom: 1px solid var(--grid); padding: 6px 8px; white-space: nowrap; }}
td {{ border-bottom: 1px solid var(--grid); padding: 6px 8px; vertical-align: top; }}
.mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }}
.stage {{ font-size: 12px; color: var(--accent); white-space: nowrap; }}
input, button {{ font: inherit; color: var(--text-primary); background: var(--surface-1); border: 1px solid var(--grid); border-radius: 6px; padding: 6px 8px; }}
button {{ cursor: pointer; }}
.state {{ padding: 12px; border-radius: 8px; background: var(--surface-2); color: var(--text-secondary); font-size: 13px; }}
</style>
</head>
<body>
<div class="viz-root">
  <header>
    <div>
      <h1>Unified end-to-end traceability timeline (E07-01)</h1>
      <div class="sub">Asset → Red verified finding → Blue incident / telemetry → SOAR containment → residual risk → after-action review,
        per exercise run. Generated {escape(data["generated_at"])} from stored records.</div>
    </div>
    <div class="row">
      <a href="/">Back to the GRC dashboard</a>
      <a href="{escape(verify_url)}">Audit chain status</a>
    </div>
  </header>
  <form class="card row" method="get" action="/timeline">
    <label>Asset <input name="asset_id" value="{escape(str(filters.get("asset_id") or ""))}" placeholder="all assets"></label>
    <label>Exercise run <input name="exercise_run_id" value="{escape(str(filters.get("exercise_run_id") or ""))}" placeholder="all runs"></label>
    <button type="submit">Filter</button>
    <span class="muted">{data["count"]} run(s)</span>
  </form>
  {''.join(rows)}
  <p class="muted">Times are UTC. "recorded" is a time stored with the record or by GRC; "reported" was stated by the person who
    closed the treatment; "derived" marks an event whose own record has no timestamp; it is anchored to the
    nearest recorded event and shown for ordering only.</p>
</div>
</body>
</html>
"""
