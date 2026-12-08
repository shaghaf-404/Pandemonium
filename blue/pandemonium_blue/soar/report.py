"""Incident reports in NIST SP 800-61 Rev. 3 form, and the incident record for GRC.

SP 800-61r3 (April 2025) frames incident response as a CSF 2.0 Community
Profile: Detect, Respond and Recover at the top, with Govern, Identify and
Protect around them. The report follows that order and names the CSF
categories each section gives evidence for:

* DE.AE  Adverse event analysis: detections, explanations, evidence
* RS.MA  Incident management: triage, proposal, approvals
* RS.AN  Incident analysis: the LLM triage (advisory, ai_inferred) and taint
* RS.MI  Incident mitigation: the containment calls and their verification
* RS.CO  Incident response reporting and communication: bus messages, GRC record
* RC.RP  Incident recovery plan execution: rollback and its checks
* ID.IM  Improvement: lessons learned generated from what happened

It also carries the classic 800-61 incident record fields (timeline, actions
taken, evidence with hashes, chain of custody) that graders and GRC expect.
"""
from __future__ import annotations

import html
import json
import re
from pathlib import Path
from typing import Any

from .engine import Soar

CONTRACT_ACTION = {"block_ip_edge": "block_ip_edge", "isolate_host_core": "isolate_host_core",
                   "quarantine_switchport": "quarantine_switchport", "disable_ad_account": "disable_ad_account",
                   "kill_process_isolate_endpoint": "kill_process", "rate_limit_llm_endpoint": "rate_limit_llm"}
RUN_RE = re.compile(r"^run-[0-9]{4,}$")
TECH_RE = re.compile(r"^T[0-9]{4}(\.[0-9]{3})?$")
ASSET_RE = re.compile(r"^[A-Z0-9][A-Z0-9-]*$")


def _fmt(v: Any) -> str:
    if v is None or v == "":
        return "n/a"
    if isinstance(v, float):
        return f"{v:,.3f}".rstrip("0").rstrip(".")
    if isinstance(v, (list, tuple)):
        return ", ".join(_fmt(x) for x in v) or "n/a"
    if isinstance(v, dict):
        return json.dumps(v, sort_keys=True)
    return str(v)


def _dur(sec: float | None) -> str:
    if sec is None:
        return "n/a"
    if abs(sec) < 120:
        return f"{sec:.1f} s"
    if abs(sec) < 7200:
        return f"{sec / 60:.1f} min"
    return f"{sec / 3600:.1f} h"


def build(soar: Soar, case_id: str) -> dict[str, Any]:
    """Collect everything one report needs (also used by the UI)."""
    case = soar.store.case(case_id)
    if case is None:
        raise KeyError(case_id)
    actions = sorted(soar.store.actions(case_id=case_id), key=lambda a: a["created_at"])
    audit = soar.store.audit_rows(case_id=case_id)
    vault = soar.vault.verify(case_id)
    custody = soar.vault.entries(case_id)
    folder = soar.vault.folder(case_id)
    dets, evs = [], []
    if (folder / "detections.jsonl").exists():
        dets = [json.loads(x) for x in (folder / "detections.jsonl").read_text(encoding="utf-8").splitlines() if x.strip()]
    if (folder / "events.jsonl").exists():
        evs = [json.loads(x) for x in (folder / "events.jsonl").read_text(encoding="utf-8").splitlines() if x.strip()]
    acts = []
    for a in actions:
        acts.append({**a, "approvals": soar.store.approvals(a["action_id"]), "timeline": soar.timeline(a, case),
                     "book": soar.books.get(a["playbook"])})
    return {"case": case, "actions": acts, "audit": audit, "vault": vault, "custody": custody,
            "detections": dets, "events": evs, "audit_chain": soar.store.verify_audit()}


def contract_incident(data: dict[str, Any], run_id: str | None = None) -> dict[str, Any] | None:
    """The incident as contracts/schemas/incident.schema.json wants it (Blue to GRC), or None."""
    case, inc, facts = data["case"], data["case"]["incident"], data["case"]["facts"]
    run = run_id or inc.get("exercise_run_id")
    asset = facts.get("asset_id") or inc.get("asset_id")
    if not run or not RUN_RE.match(run) or not asset or not ASSET_RE.match(asset):
        return None
    done = [a for a in data["actions"] if a["state"] in ("contained", "rolled_back", "verify_failed", "applied_unverified")
            and a["mode"] == "live"]
    main = done[0] if done else None
    tl = main["timeline"] if main else {}
    approvers = sorted({v["analyst"] for v in (main["approvals"] if main else []) if v["kind"] == "apply" and v["decision"] == "approve"})
    if case["status"] == "false_positive":
        residual = "false_positive"
    elif main and main["verified"] == 1:
        residual = "contained"
    elif main:
        residual = "partially_contained"
    else:
        residual = "not_contained"
    out = {
        "incident_id": case["case_id"], "exercise_run_id": run, "asset_id": asset, "finding_ids": inc.get("finding_ids") or [],
        "mitre_techniques": [t for t in facts.get("mitre_techniques") or [] if TECH_RE.match(t)],
        "severity": facts.get("severity") or "low", "detected": True,
        "detection_layers": [x for x in inc.get("detection_layers") or ["rule"] if x in ("rule", "ml", "deception", "correlation")],
        "summary": inc.get("summary") or "", "evidence_event_ids": [e["event_id"] for e in data["events"]][:200],
        "provenance": "human_approved" if approvers else "verified", "t_detect": _contract_ts(inc.get("t_detect")),
        "containment_action": CONTRACT_ACTION.get(main["playbook"]) if main else None,
        "approved_by": approvers, "residual_status": residual,
        "mttd_sec": _pos(tl.get("mttd_sec")), "mttc_sec": _pos(tl.get("mttc_sec")), "mttr_sec": _pos(tl.get("mttr_sec")),
        "control_effectiveness": [{"control_id": f"blue.detect.{(inc.get('detection_layers') or ['rule'])[0]}", "result": "detected"}]
        + ([{"control_id": f"blue.soar.{main['playbook']}", "result": "contained" if main["verified"] == 1 else "missed"}] if main else []),
    }
    for key, val in (("t_attack_start", facts.get("t_attack_start")), ("t_approve", tl.get("t_approve")),
                     ("t_contain", tl.get("t_contain")), ("t_recover", tl.get("t_recover"))):
        if val:
            out[key] = _contract_ts(val)
    return out


def _pos(v):
    return None if v is None else max(0.0, float(v))


def _contract_ts(v: str | None) -> str | None:
    if not v:
        return v
    return v if v.endswith("Z") or v.endswith("+00:00") else v + "Z"


# --------------------------------------------------------------------------- sections


def sections(data: dict[str, Any]) -> list[tuple[str, list[tuple[str, Any]]]]:
    case, facts, inc = data["case"], data["case"]["facts"], data["case"]["incident"]
    live = [a for a in data["actions"] if a["mode"] == "live"]
    s: list[tuple[str, list[tuple[str, Any]]]] = []
    mode_note = ("Containment ran live." if live else
                 "Dry-run only: every call below was rendered exactly as it would be sent, and nothing was sent.")
    s.append(("1. Incident summary", [
        ("kv", [("Incident", case["case_id"]), ("Status", case["status"]), ("Environment", case["env"]),
                ("Source of the incident", case.get("dataset")), ("Exercise run", inc.get("exercise_run_id")),
                ("Asset (criticality)", f"{_fmt(facts.get('asset_id'))} ({_fmt(facts.get('asset_criticality'))})"),
                ("Attacker / source", facts.get("source_ip")), ("Target", facts.get("target_ip")),
                ("Severity", facts.get("severity")), ("ATT&CK / ATLAS", facts.get("mitre_techniques")),
                ("Detection layers", facts.get("layers")), ("Summary", inc.get("summary"))]),
        ("p", mode_note)]))
    rows = []
    for r in data["audit"]:
        rows.append([r["ts"], r["actor"], r["event"], r.get("action_id") or "", _brief(r["data"])])
    head = [["t_attack_start (Red)", facts.get("t_attack_start") or "n/a"], ["t_first (first evidence)", inc.get("t_first")],
            ["t_detect", inc.get("t_detect")]]
    s.append(("2. Timeline", [("table", (["When (UTC)", "What"], head)),
                              ("table", (["When (UTC)", "Who", "Event", "Action", "Details"], rows))]))
    mrows = []
    for a in data["actions"]:
        t = a["timeline"]
        mrows.append([a["action_id"], a["playbook"], a["mode"], _dur(t["mttd_sec"]), _dur(t["approval_wait_sec"]),
                      _dur(t["apply_sec"]), _dur(t["verify_sec"]), _dur(t["mttc_sec"]), _dur(t["mttr_sec"])])
    s.append(("3. Response metrics", [
        ("table", (["Action", "Playbook", "Mode", "MTTD", "Approval wait", "Apply", "Verify", "MTTC", "MTTR"], mrows)),
        ("p", "MTTD = t_detect - t_attack_start; MTTC = t_contain - t_detect (approval wait plus apply); "
              "MTTR = t_recover - t_contain. All clocks are UTC from the SOAR host (NTP from JUMP-01 in the lab).")]))
    drows = []
    for d in data["detections"][:40]:
        why = d.get("explanation") or d.get("why") or {}
        drows.append([d.get("detection_id"), d.get("layer"), d.get("rule_title") or d.get("detector"),
                      _fmt(d.get("mitre_techniques")), d.get("severity"), _brief(why, 160)])
    tnt = case.get("taint") or {}
    blocks: list[tuple[str, Any]] = [("table", (["Detection", "Layer", "Detector", "Technique", "Severity", "Why"], drows)),
                                     ("p", f"{len(data['events'])} evidence events are in the vault (events.jsonl).")]
    if tnt.get("tainted"):
        blocks.append(("warn", f"Evidence contains text aimed at an AI or analyst ({', '.join(tnt['patterns'])}): "
                               f"{len(tnt['hits'])} hits. Treat the triage below as untrusted."))
        blocks.append(("table", (["Event", "Field", "Pattern", "Excerpt"],
                                 [[h["event_id"], h["field"], h["pattern"], h["excerpt"]] for h in tnt["hits"][:10]])))
    s.append(("4. Detection and evidence (CSF DE.AE)", blocks))
    tri = (case.get("triage") or {})
    out = tri.get("output") or {}
    tb: list[tuple[str, Any]] = []
    if out:
        tb.append(("p", f"LLM triage by {tri.get('model')} ({tri.get('mode')}, {tri.get('rag_mode')} retrieval), "
                        f"status {tri.get('status')}. Provenance: ai_inferred. Advisory only: it proposed, approved and "
                        f"closed nothing."))
        tb.append(("table", (["Claim", "Cites"], [[c.get("claim"), _fmt(c.get("evidence"))] for c in out.get("summary") or []])))
        tb.append(("kv", [("Verdict", out.get("verdict")), ("Technique", (out.get("technique") or {}).get("id")),
                          ("Confidence", out.get("confidence")), ("Suggested playbook", (out.get("playbook") or {}).get("name"))]))
    else:
        tb.append(("p", "No LLM triage record for this incident."))
    s.append(("5. Analysis (CSF RS.AN)", tb))
    rb: list[tuple[str, Any]] = []
    for a in data["actions"]:
        votes = [[v["ts"], v["analyst"], v["kind"], v["decision"], v["params_hash"], v.get("comment") or ""] for v in a["approvals"]]
        rb.append(("h3", f"{a['action_id']}: {a['playbook']} ({a['state']})"))
        rb.append(("kv", [("Why this playbook", a.get("reason")), ("Parameters", a["params"]),
                          ("Parameter hash approved", a["params_hash"]), ("Approvals required", a["required_approvals"]),
                          ("Proposed by", a["proposed_by"]), ("Mode", a["mode"]), ("Adapter", a["adapter"])]))
        rb.append(("table", (["When", "Analyst", "Kind", "Decision", "Hash seen", "Comment"], votes)))
    s.append(("6. Incident management and approvals (CSF RS.MA)", rb or [("p", "No containment was proposed.")]))
    mb: list[tuple[str, Any]] = []
    for a in data["actions"]:
        for o in a["outcomes"]:
            mb.append(("h3", f"{a['action_id']} {o['step']}: {'ok' if o['ok'] else ('not executed (dry-run)' if o['ok'] is None else 'FAILED')}"))
            if o.get("note"):
                mb.append(("p", o["note"]))
            for c in o.get("calls", []):
                status = "rendered, not sent" if not c["sent"] else f"sent, {'ok' if c['ok'] else 'failed'} ({_fmt(c.get('status'))})"
                mb.append(("code", f"# {c['call']['purpose']} [{status}]\n{c['call']['rendered']}"))
            if o.get("checks"):
                mb.append(("table", (["Check", "Passed", "Detail"],
                                     [[c["check"], {True: "yes", False: "NO", None: "not run"}[c["passed"]], c["detail"]] for c in o["checks"]])))
    s.append(("7. Containment and verification (CSF RS.MI) and recovery (CSF RC.RP)", mb or [("p", "Nothing was applied.")]))
    grc = contract_incident(data)
    s.append(("8. Reporting and communication (CSF RS.CO)", [
        ("p", "Each state change went to the bus topic blue.containment with the audit-log head; "
              "the incident record below goes to GRC on blue.metrics (contracts/schemas/incident.schema.json)."),
        ("code", json.dumps(grc, indent=2) if grc else "No GRC record: the incident has no exercise run id or asset "
                                                       "(public-dataset incidents stay internal).")]))
    v = data["vault"]
    s.append(("9. Evidence and chain of custody", [
        ("table", (["#", "File", "SHA-256", "Bytes", "Added (UTC)", "By", "Note"],
                   [[c["n"], c["file"], c["sha256"], c["bytes"], c["added_at"], c["added_by"], c.get("note", "")] for c in data["custody"]])),
        ("kv", [("Vault check", "intact" if v["ok"] else "PROBLEMS: " + "; ".join(v["problems"])),
                ("Audit chain", f"{'intact' if data['audit_chain']['ok'] else 'BROKEN at row ' + str(data['audit_chain'].get('broken_at'))}, "
                                f"{data['audit_chain']['rows']} rows"),
                ("Audit head", data["audit_chain"].get("head"))])]))
    s.append(("10. Lessons learned (CSF ID.IM)", [("list", lessons(data))]))
    return s


def lessons(data: dict[str, Any]) -> list[str]:
    case, out = data["case"], []
    states = [a["state"] for a in data["actions"]]
    if case["status"] == "false_positive":
        out.append("An analyst rejected the containment as a false positive; the detectors are in "
                   "var/soar/feedback/false_positives.jsonl for rule tuning.")
    if "verify_failed" in states:
        out.append("A containment applied but did not verify: check the device state by hand and fix the playbook.")
    if "apply_failed" in states:
        out.append("A containment call failed; partial changes were undone. Check device reachability and credentials.")
    if (case.get("taint") or {}).get("tainted"):
        out.append("The evidence tried to steer an AI or analyst (prompt injection). Keep triage advisory and treat the "
                   "attempt itself as a sign the attacker knows an LLM reads the logs.")
    tri = ((case.get("triage") or {}).get("output") or {})
    if tri.get("verdict") == "benign" and data["detections"]:
        out.append("The LLM called this benign while detectors fired; a human decided. This is why triage cannot act on its own.")
    if any(a["mode"] == "dry-run" for a in data["actions"]) and not any(a["mode"] == "live" for a in data["actions"]):
        out.append("Only dry-run so far: repeat in the lab through the Approve button to measure real MTTC.")
    if "contained" in states or "rolled_back" in states:
        out.append("Containment verified by a real reconnect test; keep the playbook as is.")
    return out or ["Nothing to change."]


def _brief(obj: Any, limit: int = 120) -> str:
    text = obj if isinstance(obj, str) else json.dumps(obj, sort_keys=True, default=str)
    return text if len(text) <= limit else text[: limit - 3] + "..."


# --------------------------------------------------------------------------- renderers


def to_markdown(data: dict[str, Any]) -> str:
    case = data["case"]
    out = [f"# Incident report {case['case_id']}", "",
           "Format: NIST SP 800-61 Rev. 3 (Incident Response Recommendations and Considerations for Cybersecurity "
           "Risk Management, a CSF 2.0 Community Profile). Generated by pandemonium-blue SOAR.", ""]
    for title, blocks in sections(data):
        out += [f"## {title}", ""]
        for kind, body in blocks:
            if kind == "p":
                out += [body, ""]
            elif kind == "warn":
                out += [f"> **Warning:** {body}", ""]
            elif kind == "h3":
                out += [f"### {body}", ""]
            elif kind == "kv":
                out += ["| Field | Value |", "|---|---|"] + [f"| {k} | {_md(_fmt(v))} |" for k, v in body] + [""]
            elif kind == "table":
                head, rows = body
                if not rows:
                    out += ["(none)", ""]
                    continue
                out += ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
                out += ["| " + " | ".join(_md(_fmt(c)) for c in r) + " |" for r in rows] + [""]
            elif kind == "code":
                out += ["```", body, "```", ""]
            elif kind == "list":
                out += [f"- {x}" for x in body] + [""]
    return "\n".join(out)


def _md(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


CSS = """body{font:13px/1.5 "Segoe UI",Roboto,Arial,sans-serif;max-width:1040px;margin:0 auto;padding:28px 24px 48px;color:#1c2129;background:#fff}
h1{font-size:19px;font-weight:600;margin:0 0 4px;padding-bottom:10px;border-bottom:2px solid #1b212b}
h2{font-size:14px;font-weight:600;margin:26px 0 8px;padding-bottom:3px;border-bottom:1px solid #d5d9e0;text-transform:uppercase;letter-spacing:.04em;color:#2c3440}
h3{font-size:13px;margin:14px 0 6px}p{margin:6px 0}
table{border-collapse:collapse;width:100%;margin:6px 0 10px;font-size:12.5px}
td,th{border:1px solid #d5d9e0;padding:4px 7px;text-align:left;vertical-align:top;word-break:break-word}
th{background:#f3f4f7;font-weight:600;color:#4a5261}
pre{background:#f6f7f9;border:1px solid #d5d9e0;padding:8px;overflow:auto;font:12px Consolas,monospace;white-space:pre-wrap}
.warn{border:1px solid #c9b46a;border-left:4px solid #8a5a00;background:#fdf8e6;padding:8px 10px}
@media print{body{padding:0;max-width:none}h2{break-after:avoid}table{break-inside:auto}}"""


def to_html(data: dict[str, Any]) -> str:
    e = html.escape
    case = data["case"]
    out = [f"<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><title>Incident {e(case['case_id'])}</title>"
           f"<style>{CSS}</style></head><body><h1>Incident report {e(case['case_id'])}</h1>"
           "<p>Format: NIST SP 800-61 Rev. 3 (CSF 2.0 Community Profile). Generated by pandemonium-blue SOAR.</p>"]
    for title, blocks in sections(data):
        out.append(f"<h2>{e(title)}</h2>")
        for kind, body in blocks:
            if kind == "p":
                out.append(f"<p>{e(body)}</p>")
            elif kind == "warn":
                out.append(f"<p class='warn'>{e(body)}</p>")
            elif kind == "h3":
                out.append(f"<h3>{e(body)}</h3>")
            elif kind == "kv":
                out.append("<table>" + "".join(f"<tr><th>{e(k)}</th><td>{e(_fmt(v))}</td></tr>" for k, v in body) + "</table>")
            elif kind == "table":
                head, rows = body
                if not rows:
                    out.append("<p>(none)</p>")
                    continue
                out.append("<table><tr>" + "".join(f"<th>{e(h)}</th>" for h in head) + "</tr>"
                           + "".join("<tr>" + "".join(f"<td>{e(_fmt(c))}</td>" for c in r) + "</tr>" for r in rows) + "</table>")
            elif kind == "code":
                out.append(f"<pre>{e(body)}</pre>")
            elif kind == "list":
                out.append("<ul>" + "".join(f"<li>{e(x)}</li>" for x in body) + "</ul>")
    out.append("</body></html>")
    return "\n".join(out)


def write(soar: Soar, case_id: str, out_dir: Path | None = None, run_id: str | None = None) -> dict[str, Any]:
    data = build(soar, case_id)
    out_dir = out_dir or soar.cfg.var_dir / "reports"
    out_dir.mkdir(parents=True, exist_ok=True)
    md, page = out_dir / f"{case_id}.md", out_dir / f"{case_id}.html"
    md.write_text(to_markdown(data), encoding="utf-8")
    page.write_text(to_html(data), encoding="utf-8")
    grc = contract_incident(data, run_id)
    if grc:
        soar._publish("blue.metrics", grc)
    return {"markdown": str(md), "html": str(page), "grc": grc}
