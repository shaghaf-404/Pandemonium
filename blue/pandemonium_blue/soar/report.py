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

from ..interop import retest
from .engine import Soar, _ts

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
                     "book": soar.books.get(a["playbook"]), "retests": retest.results(soar.store, a["action_id"])})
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
        "summary": inc.get("summary") or "", "evidence_event_ids": list(dict.fromkeys(e["event_id"] for e in data["events"]))[:200],
        "provenance": "human_approved" if approvers else "verified", "t_detect": _contract_ts(inc.get("t_detect")),
        "containment_action": CONTRACT_ACTION.get(main["playbook"]) if main else None,
        "approved_by": approvers, "residual_status": residual,
        "mttd_sec": _pos(tl.get("mttd_sec")), "mttc_sec": _pos(tl.get("mttc_sec")), "mttr_sec": _pos(tl.get("mttr_sec")),
        "control_effectiveness": [{"control_id": f"blue.detect.{(inc.get('detection_layers') or ['rule'])[0]}", "result": "detected"}]
        + ([{"control_id": f"blue.soar.{main['playbook']}", "result": "contained" if main["verified"] == 1 else "missed"}] if main else []),
    }
    dets = data.get("detections") or []
    why = explanation(dets)
    if why:
        out["explanation"] = why                       # SRS M01-05: the XAI rationale travels with the incident
    xai = xai_explanation(dets, main)
    if xai:
        out["xai_explanation"] = xai                   # the same rationale in the shape GRC validates and shows
    patch = [r for a in data["actions"] for r in (a.get("retests") or [])]
    if patch:
        out["virtual_patch"] = patch                   # SRS M07-04: Red's PoC re-run after containment
        # GRC lowers a finding's risk only through an incident that names it. The proof is Red's own PoC
        # failing after containment, so a finding whose latest re-test still works is not linked.
        latest = {r["finding_id"]: r["result"] for r in sorted(patch, key=lambda r: r["at"])}
        out["finding_ids"] = sorted(set(out["finding_ids"]) | {f for f, res in latest.items() if res == "mitigated"})
        for r in patch:
            out["control_effectiveness"].append({"control_id": f"blue.virtual_patch.{r['finding_id']}",
                                                 "result": "contained" if r["result"] == "mitigated" else "missed"})
    for key, val in (("t_attack_start", facts.get("t_attack_start")), ("t_approve", tl.get("t_approve")),
                     ("t_contain", tl.get("t_contain")), ("t_recover", tl.get("t_recover"))):
        if val:
            out[key] = _contract_ts(val)
    # GRC recomputes each duration from the timestamps and refuses a record that is off by more than a
    # microsecond, so the figures rounded for analysts are not the ones sent.
    for key, start, end in (("mttd_sec", "t_attack_start", "t_detect"), ("mttc_sec", "t_detect", "t_contain"),
                            ("mttr_sec", "t_contain", "t_recover")):
        if out.get(start) and out.get(end):
            out[key] = _pos((_ts(out[end]) - _ts(out[start])).total_seconds())
    return out


def explanation(detections: list[dict[str, Any]], limit: int = 5) -> list[dict[str, Any]]:
    """Why Blue raised the incident, per detector: the rule's matched fields or the model's top SHAP features."""
    out, seen = [], set()
    for d in detections:
        key = (d.get("layer"), d.get("detector"))
        if key in seen:
            continue
        seen.add(key)
        ex = d.get("explanation") or {}
        item = {"layer": d.get("layer"), "detector": d.get("detector"), "kind": ex.get("kind"),
                "mitre_techniques": d.get("mitre_techniques") or []}
        if ex.get("kind") == "ml":
            item.update(model=ex.get("model"), score=ex.get("score"), threshold=ex.get("threshold"),
                        top_features=ex.get("top_features") or [])
        elif ex.get("matched"):
            m = ex["matched"]
            item["matched"] = dict(list(m.items())[:8]) if isinstance(m, dict) else {"summary": str(m)}
        if ex.get("count") is not None:
            item.update(count=ex.get("count"), timespan_sec=ex.get("timespan_sec"))
        if d.get("rule_title"):
            item["rule_title"] = d["rule_title"]
        out.append({k: v for k, v in item.items() if v not in (None, [], {})})
        if len(out) >= limit:
            break
    return out


def _number(v: Any) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def _why(d: dict[str, Any]) -> str:
    """One sentence saying why this detector fired."""
    ex = d.get("explanation") or {}
    if ex.get("kind") == "ml":
        feats = ", ".join(f"{f['feature']}={_fmt(f.get('value'))}" for f in (ex.get("top_features") or [])[:3])
        return (f"Model {ex.get('model') or d.get('detector')} scored {_fmt(ex.get('score'))} "
                f"(alert threshold {_fmt(ex.get('threshold'))})" + (f"; strongest features: {feats}" if feats else "") + ".")
    text = f"Rule \"{d.get('rule_title') or d.get('detector')}\" fired"
    if ex.get("count") is not None:
        text += f" on {ex['count']} matching events" + (f" in {_fmt(ex['timespan_sec'])} s" if ex.get("timespan_sec") else "")
    matched = ex.get("matched")
    if isinstance(matched, dict) and matched:
        text += " on " + ", ".join(f"{k}={_brief(_fmt(v), 80)}" for k, v in list(matched.items())[:3])
    return text + "."


def xai_explanation(detections: list[dict[str, Any]], action: dict[str, Any] | None = None) -> dict[str, Any] | None:
    """The rationale as GRC reads it (``grc/schemas/xai_explanation.schema.json``), or None without detections.

    GRC takes one object per incident: the first rule or honeytoken that fired
    gives the detector fields, and the first ML detection adds its score and
    SHAP features. ``explanation`` still lists every detector.
    """
    if not detections:
        return None
    ml = next((d for d in detections if (d.get("explanation") or {}).get("kind") == "ml"), None)
    first = next((d for d in detections if (d.get("explanation") or {}).get("kind") != "ml"), ml)
    ex, mlx = first.get("explanation") or {}, (ml or {}).get("explanation") or {}
    kind = "deception" if first.get("layer") == "deception" else ex.get("kind") or first.get("layer")
    matched = ex.get("matched")
    if kind == "sensor":                               # a Suricata or Zeek alert is a rule that fired in the sensor
        kind = "rule"
        matched = {k: str(ex[k]) for k in ("sensor", "rule") if ex.get(k)}
    said = [_why(first)] + ([_why(ml)] if ml and ml is not first else [])
    out: dict[str, Any] = {
        "summary": _brief(" ".join(said), 2000),
        "kind": kind if kind in ("rule", "correlation", "ml", "deception") else None,
        "detector": _brief(str(first.get("detector") or ""), 200),
        "rule_title": _brief(str(first.get("rule_title") or ""), 300),
        "matched": dict(list(matched.items())[:8]) if isinstance(matched, dict) else None,
        "model": mlx.get("model"),
        "score": mlx.get("score") if _number(mlx.get("score")) else None,
        "threshold": next((t for t in (mlx.get("threshold"), ex.get("threshold")) if _number(t)), None),
        "top_features": (mlx.get("top_features") or [])[:20],
        "evidence": [str(d["detection_id"]) for d in detections if d.get("detection_id")][:200],
        "provenance": "verified",                      # written by the detectors, never by the LLM
    }
    if action:
        reason = str(action.get("reason") or "")
        out["playbook"] = {"name": action["playbook"], **({"reason": _brief(reason, 1000)} if reason else {})}
        out["containment_rationale"] = _brief(reason, 2000)
    return {k: v for k, v in out.items() if v not in (None, "", [], {})}


def _pos(v):
    return None if v is None else max(0.0, float(v))


def _contract_ts(v: str | None) -> str | None:
    if not v:
        return v
    return v if v.endswith("Z") or v.endswith("+00:00") else v + "Z"


# --------------------------------------------------------------------------- sections


def _applied_live(actions: list[dict[str, Any]]) -> bool:
    """True once a live action was really sent; a live proposal alone changed nothing."""
    return any(a["mode"] == "live" and (a.get("timeline") or {}).get("t_contain") for a in actions)


def _mode_text(actions: list[dict[str, Any]]) -> tuple[str, str]:
    """(short badge, full sentence) on whether anything was sent to a device."""
    if _applied_live(actions):
        return "containment ran live", "Containment ran live."
    if any(a["mode"] == "live" for a in actions):
        return "live action not applied", "A live action was proposed, but no containment has been applied."
    return "dry run: nothing was sent", ("Dry-run only: every call below was rendered exactly as it would be sent, "
                                         "and nothing was sent.")


def sections(data: dict[str, Any]) -> list[tuple[str, list[tuple[str, Any]]]]:
    case, facts, inc = data["case"], data["case"]["facts"], data["case"]["incident"]
    s: list[tuple[str, list[tuple[str, Any]]]] = []
    mode_note = _mode_text(data["actions"])[1]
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
        if a.get("retests"):
            mb.append(("h3", f"{a['action_id']} virtual patch: Red's PoC re-run after containment (SRS M07-04)"))
            mb.append(("table", (["When", "Finding", "Result", "PoC from", "Detail"],
                                 [[r["at"], r["finding_id"], r["result"], r["method"], r["detail"]] for r in a["retests"]])))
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


CSS = """
:root{--ink:#141a22;--ink2:#46505e;--muted:#7a8494;--line:#e1e5eb;--soft:#f5f7fa;--blue:#1f6fd1;--good:#17804e;--bad:#c2372b;--amber:#a86a00;
  --mono:"Cascadia Mono",Consolas,"DejaVu Sans Mono",monospace}
*{box-sizing:border-box}
body{margin:0;background:#e9edf2;color:var(--ink);font:14px/1.55 "Segoe UI Variable Text","Segoe UI",Roboto,Arial,sans-serif}
.rp{max-width:1080px;margin:28px auto 60px;background:#fff;border:1px solid #d7dde5;border-radius:10px;overflow:hidden}
.rp-head{padding:30px 40px 24px;background:#10161d;color:#e6ecf2}
.rp-kicker{font:600 11px var(--mono);letter-spacing:.16em;text-transform:uppercase;color:#f2b43c}
.rp-head h1{font-size:26px;line-height:1.25;margin:8px 0 12px;font-weight:600;color:#fff}
.rp-meta{display:flex;flex-wrap:wrap;gap:8px 18px;align-items:center;font-size:13px;color:#a9b5c2}
.rp-meta code{color:#cfe3ff;font:12.5px var(--mono)}
.pill{display:inline-block;padding:2px 10px;border-radius:999px;font:600 11px/18px var(--mono);text-transform:uppercase;letter-spacing:.06em;border:1px solid}
.pill.ok{color:#3ccb8c;border-color:#3ccb8c}.pill.bad{color:#ff6a5c;border-color:#ff6a5c}.pill.wait{color:#f2b43c;border-color:#f2b43c}
.rp-nav{display:flex;gap:14px;padding:10px 40px;border-bottom:1px solid var(--line);font-size:12.5px;background:var(--soft)}
.rp-nav a{color:var(--blue);text-decoration:none}
.rp-facts{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));border-bottom:1px solid var(--line)}
.rp-facts div{padding:14px 20px;border-right:1px solid var(--line);border-bottom:1px solid var(--line)}
.rp-facts div:nth-child(4n){border-right:0}
.rp-facts span{display:block;font:600 10.5px var(--mono);text-transform:uppercase;letter-spacing:.1em;color:var(--muted)}
.rp-facts b{display:block;margin-top:4px;font:600 15px var(--mono);overflow-wrap:anywhere}
.rp-steps{list-style:none;margin:0;padding:22px 40px 26px;display:grid;grid-auto-flow:column;grid-auto-columns:1fr;border-bottom:1px solid var(--line)}
.rp-steps li{position:relative;padding-top:24px;padding-right:10px}
.rp-steps li::before{content:"";position:absolute;top:7px;left:0;right:0;height:2px;background:var(--line)}
.rp-steps li::after{content:"";position:absolute;top:1px;left:0;width:10px;height:10px;border-radius:50%;background:#fff;border:2px solid var(--muted)}
.rp-steps li.done::after{background:var(--blue);border-color:var(--blue)}
.rp-steps li.done::before{background:var(--blue)}
.rp-steps b{display:block;font-size:13px}.rp-steps small{display:block;color:var(--muted);font:12px var(--mono)}
.rp-toc{padding:18px 40px;border-bottom:1px solid var(--line);columns:2;column-gap:40px;font-size:13px}
.rp-toc a{display:block;color:var(--ink2);text-decoration:none;padding:2px 0}.rp-toc a:hover{color:var(--blue)}
.rp-sec{padding:26px 40px 10px;border-bottom:1px solid var(--line)}
.rp-sec h2{display:flex;align-items:center;gap:12px;font-size:17px;font-weight:600;margin:0 0 14px}
.rp-sec h2 span{display:grid;place-items:center;width:28px;height:28px;border-radius:6px;background:#10161d;color:#fff;font:600 12px var(--mono)}
.rp-sec h3{font-size:14px;margin:18px 0 8px}
p{margin:6px 0 12px;max-width:80ch}
table{border-collapse:collapse;width:100%;margin:6px 0 16px;font-size:13px}
th,td{border-bottom:1px solid var(--line);padding:7px 10px;text-align:left;vertical-align:top;overflow-wrap:break-word}
thead th,tr.h th{background:var(--soft);font:600 10.5px var(--mono);text-transform:uppercase;letter-spacing:.08em;color:var(--muted)}
table.kv th{width:210px;color:var(--ink2);font-weight:600;background:transparent}
td.mono,td code{font:12px var(--mono);color:var(--ink2)}
pre{background:#0f151c;color:#d4dee9;border-radius:8px;padding:12px 14px;overflow:auto;font:12px/1.5 var(--mono);white-space:pre-wrap;margin:6px 0 14px}
.warn{border:1px solid #e8c56b;border-left:4px solid var(--amber);background:#fff8e6;padding:10px 14px;border-radius:6px}
ul{margin:4px 0 14px;padding-left:20px}li{margin:4px 0}
.rp-foot{padding:16px 40px;color:var(--muted);font-size:12px}
.muted{color:var(--muted)}.yes{color:var(--good);font-weight:600}.no{color:var(--bad);font-weight:600}
@media (max-width:760px){.rp{margin:0;border-radius:0}.rp-facts{grid-template-columns:1fr 1fr}.rp-steps{grid-auto-flow:row}.rp-toc{columns:1}
  .rp-head,.rp-sec,.rp-nav,.rp-toc,.rp-steps,.rp-foot{padding-left:18px;padding-right:18px}}
@media print{body{background:#fff}.rp{margin:0;border:0}.rp-nav{display:none}.rp-sec{break-inside:auto}.rp-sec h2{break-after:avoid}
  .rp-head{-webkit-print-color-adjust:exact;print-color-adjust:exact}}
"""


def _milestones(data: dict[str, Any]) -> list[tuple[str, str | None]]:
    """(label, UTC time) for each stage of the response, from the incident and the audit log."""
    case, inc = data["case"], data["case"]["incident"]
    first: dict[str, str] = {}
    for r in data["audit"]:
        first.setdefault(r["event"], r["ts"])
    return [("Attack starts", case["facts"].get("t_attack_start")), ("Detected", inc.get("t_detect")),
            ("Proposed", first.get("proposed")), ("Approved", first.get("quorum_reached") or first.get("approved")),
            ("Contained", first.get("applied")), ("Verified", first.get("verified")), ("Rolled back", first.get("rolled_back"))]


def to_html(data: dict[str, Any], css_href: str | None = None, back: str | None = None) -> str:
    """The report as one page. In the console the style comes from css_href (the CSP forbids inline
    style); the file written to the vault carries it inline so it opens anywhere."""
    e = html.escape
    case, facts, inc = data["case"], data["case"]["facts"], data["case"]["incident"]
    acts = data["actions"]
    a0 = acts[0] if acts else None
    t0 = a0["timeline"] if a0 else {}
    style = f"<link rel='stylesheet' href='{e(css_href)}'>" if css_href else f"<style>{CSS}</style>"
    status = case["status"]
    pill = "ok" if status in ("recovered", "contained", "closed") else ("bad" if "fail" in status else "wait")
    title = inc.get("summary") or f"Incident {case['case_id']}"
    out = [f"<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width, initial-scale=1'>"
           f"<title>Incident report {e(case['case_id'])}</title>{style}</head><body><article class='rp'>",
           f"<header class='rp-head'><div class='rp-kicker'>Incident report / NIST SP 800-61r3</div><h1>{e(title)}</h1>"
           f"<div class='rp-meta'><span class='pill {pill}'>{e(status)}</span><code>{e(case['case_id'])}</code>"
           f"<span>environment {e(case['env'])}</span><span>{e(_mode_text(acts)[0])}</span>"
           f"<span>opened {e(str(case.get('created_at') or '')[:19].replace('T', ' '))} UTC</span></div></header>"]
    if back:
        out.append(f"<nav class='rp-nav'><a href='{e(back)}'>&larr; back to the case</a><a href='/reports'>all reports</a>"
                   f"<span>Print or save as PDF with Ctrl+P.</span></nav>")
    fact = [("Attacker / source", facts.get("source_ip")), ("Target", facts.get("target_ip")),
            ("Asset", f"{_fmt(facts.get('asset_id'))} ({_fmt(facts.get('asset_criticality'))})"), ("Severity", facts.get("severity")),
            ("ATT&CK", facts.get("mitre_techniques")), ("Playbook", a0["playbook"] if a0 else None),
            ("Time to contain", _dur(t0.get("mttc_sec"))), ("Time to recover", _dur(t0.get("mttr_sec")))]
    out.append("<section class='rp-facts'>" + "".join(f"<div><span>{e(k)}</span><b>{e(_fmt(v))}</b></div>" for k, v in fact) + "</section>")
    steps = _milestones(data)
    if any(t for _, t in steps[2:]):
        out.append("<ol class='rp-steps'>" + "".join(
            f"<li class='{'done' if t else ''}'><b>{e(label)}</b><small>{e(str(t)[11:19]) if t else 'not reached'}</small></li>"
            for label, t in steps) + "</ol>")
    secs = sections(data)
    out.append("<nav class='rp-toc'>" + "".join(f"<a href='#s{n}'>{e(t)}</a>" for n, (t, _) in enumerate(secs, 1)) + "</nav>")
    for n, (title, blocks) in enumerate(secs, 1):
        name = title.split(". ", 1)[-1]
        out.append(f"<section class='rp-sec' id='s{n}'><h2><span>{n}</span>{e(name)}</h2>")
        for kind, body in blocks:
            if kind == "p":
                out.append(f"<p>{e(body)}</p>")
            elif kind == "warn":
                out.append(f"<p class='warn'>{e(body)}</p>")
            elif kind == "h3":
                out.append(f"<h3>{e(body)}</h3>")
            elif kind == "kv":
                out.append("<table class='kv'>" + "".join(f"<tr><th>{e(k)}</th><td>{e(_fmt(v))}</td></tr>" for k, v in body) + "</table>")
            elif kind == "table":
                head, rows = body
                if not rows:
                    out.append("<p class='muted'>None.</p>")
                    continue
                out.append("<table><thead><tr>" + "".join(f"<th>{e(h)}</th>" for h in head) + "</tr></thead><tbody>"
                           + "".join("<tr>" + "".join(
                               f"<td class='mono'>{e(_fmt(c))}</td>" if str(_fmt(c)).startswith(("{", "[", "act-", "det-", "20"))
                               else f"<td>{e(_fmt(c))}</td>" for c in r) + "</tr>" for r in rows) + "</tbody></table>")
            elif kind == "code":
                out.append(f"<pre>{e(body)}</pre>")
            elif kind == "list":
                out.append("<ul>" + "".join(f"<li>{e(x)}</li>" for x in body) + "</ul>")
        out.append("</section>")
    out.append("<footer class='rp-foot'>Generated by pandemonium-blue SOAR from the case store, the hash-chained audit log and the "
               "evidence vault. Format: NIST SP 800-61 Rev. 3 (CSF 2.0 Community Profile).</footer></article></body></html>")
    return "\n".join(out)


def write(soar: Soar, case_id: str, out_dir: Path | None = None, run_id: str | None = None, *,
          send: bool = True, grc_client=None) -> dict[str, Any]:
    """Write the case's report and, when it has a run id, send its incident record to GRC (API-04)."""
    data = build(soar, case_id)
    out_dir = out_dir or soar.cfg.var_dir / "reports"
    out_dir.mkdir(parents=True, exist_ok=True)
    md, page = out_dir / f"{case_id}.md", out_dir / f"{case_id}.html"
    md.write_text(to_markdown(data), encoding="utf-8")
    page.write_text(to_html(data), encoding="utf-8")
    grc = contract_incident(data, run_id)
    delivery = None
    if grc:
        soar._publish("blue.metrics", grc)
        if send:
            from ..interop.grc import GrcClient
            client = grc_client or GrcClient.from_env(state_dir=soar.cfg.var_dir.parent / "grc")
            delivery = client.post_incident(grc).to_dict()
            soar._audit("soar:grc", "grc_" + delivery["status"], case_id, http=delivery["http"], detail=delivery["detail"])
    return {"markdown": str(md), "html": str(page), "grc": grc, "delivery": delivery}
