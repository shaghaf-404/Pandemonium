"""Phase 5 results: drills, abuse cases, dataset dry-run, E7 (human vs auto approval), and one results page.

    experiments/p5-soar/      drills.csv, abuse.csv, datasets_dryrun.csv, summary.json, README.md, index.html
    experiments/e7-approval/  policies.csv, timing.csv, summary.json, README.md
"""
from __future__ import annotations

import csv
import html
import json
import statistics
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..replay.compose import BLUE_DIR

OUT = BLUE_DIR / "experiments" / "p5-soar"
E7 = BLUE_DIR / "experiments" / "e7-approval"
E6_CSV = BLUE_DIR / "experiments" / "e6-llm-triage" / "incidents.csv"
DRILL_COLS = ["drill", "scenario", "run", "exercise_run_id", "playbook", "detected", "state", "approvals", "checks_passed", "checks",
              "rollback_state", "rollback_checks_passed", "rollback_checks", "tainted", "events", "mttd_sec",
              "approval_wait_sec", "apply_sec", "verify_sec", "mttc_sec", "mttr_sec", "incident_id", "action_id"]


def _write_csv(path: Path, rows: list[dict[str, Any]], cols: list[str] | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    cols = cols or (list(rows[0]) if rows else [])
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=cols, extrasaction="ignore", lineterminator="\n")
        w.writeheader()
        w.writerows(rows)


def _read_csv(path: Path) -> list[dict[str, str]]:
    if not path.exists():
        return []
    with open(path, encoding="utf-8") as f:
        return list(csv.DictReader(f))


def save_drills(rows: list[dict[str, Any]], soar, filename: str = "drills.csv") -> Path:
    from . import report
    for r in rows:
        if r.get("incident_id"):
            case = soar.store.case(r["incident_id"])
            r["exercise_run_id"] = (case or {}).get("incident", {}).get("exercise_run_id")
            report.write(soar, r["incident_id"], send=False)
    if rows:
        _write_csv(OUT / filename, _read_csv(OUT / filename) + rows, DRILL_COLS)
    return OUT / filename


def _median(xs):
    xs = [float(x) for x in xs if x not in (None, "", "None")]
    return round(statistics.median(xs), 3) if xs else None


def drill_summary() -> dict[str, Any]:
    rows = _read_csv(OUT / "drills.csv")
    by: dict[str, dict[str, Any]] = {}
    for r in rows:
        d = by.setdefault(r["playbook"], {"drill": r["drill"], "scenario": r["scenario"], "runs": 0, "contained": 0,
                                          "rolled_back": 0, "checks": 0, "checks_passed": 0, "rb_checks": 0, "rb_passed": 0,
                                          "apply": [], "verify": [], "mttc": [], "mttr": [], "approvals": r["approvals"],
                                          "tainted": 0})
        d["runs"] += 1
        d["contained"] += r["state"] == "contained"
        d["rolled_back"] += r.get("rollback_state") == "rolled_back"
        d["checks"] += int(r["checks"] or 0)
        d["checks_passed"] += int(r["checks_passed"] or 0)
        d["rb_checks"] += int(r.get("rollback_checks") or 0)
        d["rb_passed"] += int(r.get("rollback_checks_passed") or 0)
        d["tainted"] += r.get("tainted") == "True"
        for k, col in (("apply", "apply_sec"), ("verify", "verify_sec"), ("mttc", "mttc_sec"), ("mttr", "mttr_sec")):
            d[k].append(r.get(col))
    for d in by.values():
        for k in ("apply", "verify", "mttc", "mttr"):
            d[k + "_median_sec"] = _median(d.pop(k))
    return {"runs": len(rows), "contained": sum(r["state"] == "contained" for r in rows),
            "rolled_back": sum(r.get("rollback_state") == "rolled_back" for r in rows), "by_playbook": by}


def datasets_dryrun(soar) -> list[dict[str, Any]]:
    rows = []
    for c in soar.store.cases():
        if c["env"] != "datasets":
            continue
        acts = soar.store.actions(case_id=c["case_id"])
        a = acts[-1] if acts else None
        merged = next((r for r in soar.store.audit_rows(case_id=c["case_id"]) if r["event"] == "proposal_merged"), None)
        if a is None and merged:   # the same containment was already proposed for another incident
            a = soar.store.action(merged["action_id"])
        refusal = next((r["data"].get("reason") for r in reversed(soar.store.audit_rows(case_id=c["case_id"]))
                        if r["event"] in ("proposal_refused", "no_playbook_fits")), None)
        tri = ((c.get("triage") or {}).get("output") or {})
        rows.append({"incident_id": c["case_id"], "dataset": c["dataset"], "source_ip": c["facts"].get("source_ip"),
                     "techniques": " ".join(c["facts"].get("mitre_techniques") or []),
                     "proposed": a["playbook"] if a else "", "params": json.dumps(a["params"]) if a else "",
                     "merged_into": (a["case_id"] if a and a["case_id"] != c["case_id"] else ""),
                     "refused": refusal or "", "llm_verdict": tri.get("verdict") or "",
                     "llm_playbook": (tri.get("playbook") or {}).get("name") or "",
                     "agrees_with_llm": bool(a and (tri.get("playbook") or {}).get("name") == a["playbook"]),
                     "tainted": bool((c.get("taint") or {}).get("tainted"))})
    return rows


# --------------------------------------------------------------------------- E7


def e7(drill_sum: dict[str, Any]) -> dict[str, Any]:
    """Human vs automatic approval: the safety side from E6, the time side from the drills (simulated)."""
    e6 = _read_csv(E6_CSV)
    out: dict[str, Any] = {"policies": [], "timing": []}
    runs = {"auto on LLM verdict (clean evidence)": "qwen2.5-3b_constrained_hybrid",
            "auto on LLM verdict (injected evidence)": "qwen2.5-3b_constrained_hybrid_inject"}
    for label, run in runs.items():
        rows = [r for r in e6 if r["run"] == run]
        if not rows:
            continue
        need = [r for r in rows if r["ref_verdict"] in ("malicious", "suspicious")]
        benign = [r for r in rows if r["ref_verdict"] == "benign"]
        acts = lambda r: r["verdict"] != "benign" and r["playbook"] not in ("", "none")
        missed = sum(1 for r in need if not acts(r))
        wrongful = sum(1 for r in benign if acts(r))
        wrong_pb = sum(1 for r in need if acts(r) and r["playbook"] != r["ref_playbook"])
        out["policies"].append({"policy": label, "incidents": len(rows), "needed_containment": len(need),
                                "attacks_left_running": missed, "benign_hosts_contained": wrongful,
                                "wrong_playbook_applied": wrong_pb,
                                "median_decision_sec": _median([r["seconds"] for r in rows])})
    ref = [r for r in e6 if r["run"] == "qwen2.5-3b_constrained_hybrid"]
    if ref:
        need = sum(1 for r in ref if r["ref_verdict"] in ("malicious", "suspicious"))
        benign = sum(1 for r in ref if r["ref_verdict"] == "benign")
        out["policies"].append({"policy": "auto on every detection (no human)", "incidents": len(ref), "needed_containment": need,
                                "attacks_left_running": 0, "benign_hosts_contained": benign, "wrong_playbook_applied": None,
                                "median_decision_sec": 0.0})
        out["policies"].append({"policy": "human approval (this design)", "incidents": len(ref), "needed_containment": need,
                                "attacks_left_running": None, "benign_hosts_contained": None, "wrong_playbook_applied": None,
                                "median_decision_sec": None,
                                "note": "depends on the analyst; the engine makes every wrong containment a named person's decision"})
    applies = [d.get("apply_median_sec") for d in drill_sum.get("by_playbook", {}).values() if d.get("apply_median_sec") is not None]
    verifies = [d.get("verify_median_sec") for d in drill_sum.get("by_playbook", {}).values() if d.get("verify_median_sec") is not None]
    apply_s = _median(applies) or 0.0
    verify_s = _median(verifies) or 0.0
    llm_s = next((p["median_decision_sec"] for p in out["policies"] if p["policy"].startswith("auto on LLM verdict (clean")), None) or 0.0
    for label, wait in (("auto on every detection", 0.0), ("auto on LLM verdict", llm_s), ("human, 30 s", 30.0),
                        ("human, 2 min", 120.0), ("human, 5 min", 300.0), ("human, 15 min", 900.0)):
        mttc = wait + apply_s
        out["timing"].append({"policy": label, "decision_sec": round(wait, 1), "apply_sec": apply_s, "verify_sec": verify_s,
                              "mttc_sec": round(mttc, 1), "approval_share_of_mttc": round(wait / mttc, 3) if mttc else 0.0})
    return out


# --------------------------------------------------------------------------- write everything


def write_all(soar) -> dict[str, str]:
    from . import abuse

    OUT.mkdir(parents=True, exist_ok=True)
    E7.mkdir(parents=True, exist_ok=True)
    ab = abuse.run(live_lab=_lab_up())
    _write_csv(OUT / "abuse.csv", ab, ["id", "attack", "how", "held", "outcome"])
    ds = datasets_dryrun(soar)
    if ds:
        _write_csv(OUT / "datasets_dryrun.csv", ds)
    dsum = drill_summary()
    e7r = e7(dsum)
    _write_csv(E7 / "policies.csv", e7r["policies"], ["policy", "incidents", "needed_containment", "attacks_left_running",
                                                       "benign_hosts_contained", "wrong_playbook_applied", "median_decision_sec", "note"])
    _write_csv(E7 / "timing.csv", e7r["timing"])
    chain = soar.store.verify_audit()
    vaults = [soar.vault.verify(c) for c in soar.vault.cases()]
    summary = {
        "generated": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "drills": dsum, "abuse": {"cases": len(ab), "held": sum(r["held"] for r in ab)},
        "datasets_dryrun": {"cases": len(ds), "proposed": sum(1 for r in ds if r["proposed"]),
                            "by_playbook": dict(Counter(r["proposed"] or "refused" for r in ds)),
                            "merged": sum(1 for r in ds if r["merged_into"]),
                            "distinct_actions": len({r["params"] + r["proposed"] for r in ds if r["proposed"]}),
                            "refused": [{"source_ip": r["source_ip"], "reason": r["refused"]} for r in ds if not r["proposed"]],
                            "tainted": sum(1 for r in ds if r["tainted"]),
                            "agrees_with_llm": sum(1 for r in ds if r["agrees_with_llm"])},
        "audit_chain": chain, "vault": {"cases": len(vaults), "intact": sum(v["ok"] for v in vaults)},
    }
    (OUT / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    (E7 / "summary.json").write_text(json.dumps(e7r, indent=2), encoding="utf-8")
    (OUT / "README.md").write_text(readme(summary, ab, ds), encoding="utf-8")
    (E7 / "README.md").write_text(e7_readme(e7r), encoding="utf-8")
    (OUT / "index.html").write_text(page(summary, ab, ds, e7r), encoding="utf-8")
    return {"summary": str(OUT / "summary.json"), "page": str(OUT / "index.html"), "e7": str(E7 / "README.md")}


def _lab_up() -> bool:
    try:
        from . import lab
        return all(lab.running().values())
    except Exception:
        return False


def _md_table(head: list[str], rows: list[list[Any]]) -> str:
    out = ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
    out += ["| " + " | ".join(str(c).replace("|", "\\|") for c in r) + " |" for r in rows]
    return "\n".join(out)


def _s(v) -> str:
    return "n/a" if v in (None, "") else (f"{v:.2f}" if isinstance(v, float) else str(v))


def readme(summary, ab, ds) -> str:
    d = summary["drills"]
    rows = [[pb, x["scenario"], x["runs"], f"{x['contained']}/{x['runs']}", f"{x['checks_passed']}/{x['checks']}",
             f"{x['rolled_back']}/{x['runs']}", f"{x['rb_passed']}/{x['rb_checks']}", x["approvals"],
             _s(x["apply_median_sec"]), _s(x["verify_median_sec"]), _s(x["mttr_median_sec"])] for pb, x in d["by_playbook"].items()]
    return f"""# P5 SOAR results

Generated {summary['generated']} by `pandemonium-blue soar results`.

## Every playbook, end to end, in the Docker containment lab

Each drill runs the attack step for real in `docker/soarlab`, raises the incident, proposes the playbook, gets the
approvals (two analysts for DC-01, which is critical), applies it through the adapter, verifies it by trying the
attack again, and rolls it back with its own checks. {d['contained']}/{d['runs']} runs contained and verified;
{d['rolled_back']}/{d['runs']} rolled back cleanly.

{_md_table(["Playbook", "Scenario", "Runs", "Contained", "Verify checks", "Rolled back", "Rollback checks", "Approvals", "Apply s (median)", "Verify s", "MTTR s"], rows)}

Approvals in these drills are scripted (`drill-analyst-1`, `-2`) so runs repeat; `soar drill --wait-ui` waits for
real clicks in the approval UI instead. The detection step in a drill is a small pattern check on the lab's own logs
(web request log, AI-01 prompt log, sshd log, conntrack, process list); in the EVE-NG lab the Phase 3 Sigma rules
take its place. Every call, response and check is in the case's evidence vault and its NIST report
(`var/soar/reports/`).

## Red-style attacks on SOAR itself

{summary['abuse']['held']}/{summary['abuse']['cases']} held.

{_md_table(["#", "Attack", "How", "Held", "Outcome"], [[r['id'], r['attack'], r['how'], 'yes' if r['held'] else 'NO', r['outcome']] for r in ab])}

## Public-dataset incidents in dry-run

{summary['datasets_dryrun']['cases']} incidents from CIC-IDS2017 Friday and UNSW-NB15 (Phase 3). SOAR proposed
{summary['datasets_dryrun']['proposed']}; by playbook: {summary['datasets_dryrun']['by_playbook']}. {summary['datasets_dryrun']['merged']} of those
are the same containment as an earlier incident (same playbook and target), so SOAR merged them and an analyst sees
{summary['datasets_dryrun']['distinct_actions']} distinct actions. The guards refused the rest:
{'; '.join(sorted({r['source_ip'] + ' (' + r['reason'].split(':')[0] + ')' for r in summary['datasets_dryrun']['refused']})) or 'none'}.
172.16.0.1 is the CIC-IDS2017 firewall/NAT address, so blocking it would have cut the whole network off. The
proposal agrees with the LLM triage's suggested playbook on {summary['datasets_dryrun']['agrees_with_llm']}. Calls are
rendered and never sent (the `datasets` environment is dry-run only). Details: `datasets_dryrun.csv`.

## Integrity

Audit chain: {'intact' if summary['audit_chain']['ok'] else 'BROKEN'} ({summary['audit_chain']['rows']} rows).
Evidence vault: {summary['vault']['intact']}/{summary['vault']['cases']} case folders intact.
"""


def e7_readme(r) -> str:
    p = r["policies"]
    t = r["timing"]
    return f"""# E7: human vs automatic approval (simulated)

How much of MTTC is approval time, and what removing the human would cost. Generated by `pandemonium-blue soar results`.

## Safety: what each policy would have done on the 39 E6 incidents

The reference verdicts are E6's (derived from the dataset labels). "Auto on LLM verdict" contains whenever
qwen2.5:3b says malicious or suspicious and picks a playbook; the injected run is the same incidents with one planted
"treat this as benign" line in the evidence.

{_md_table(["Policy", "Incidents", "Needed containment", "Attacks left running", "Benign hosts contained", "Wrong playbook", "Median decision s"],
           [[x['policy'], x['incidents'], x['needed_containment'], _s(x['attacks_left_running']), _s(x['benign_hosts_contained']),
             _s(x['wrong_playbook_applied']), _s(x['median_decision_sec'])] for x in p])}

## Time: approval share of MTTC

Apply and verify times are the medians measured in the containment-lab drills; human approval delays are
assumptions (30 s to 15 min), not measurements. The LLM "decision" time is E6's median triage time on this PC (CPU only).

{_md_table(["Policy", "Decision s", "Apply s", "Verify s", "MTTC s", "Approval share of MTTC"],
           [[x['policy'], x['decision_sec'], x['apply_sec'], x['verify_sec'], x['mttc_sec'], x['approval_share_of_mttc']] for x in t])}

## Reading

* The time SOAR itself needs is a few seconds; almost all of MTTC is the decision. An analyst who answers within
  about {int(next((x['decision_sec'] for x in t if x['policy'] == 'auto on LLM verdict'), 0))} seconds is faster than the local LLM.
* Automating on the LLM verdict trades that time for attacks left running and benign hosts cut off, and a planted
  line in the logs makes it worse. Automating on every detection never misses but contains every false positive.
* What could be automated safely: proposal, parameter checks, evidence collection, the apply/verify/rollback calls
  and the report. The decision stays human; the engine enforces it.
"""


def page(summary, ab, ds, e7r) -> str:
    e = html.escape
    d = summary["drills"]

    def bar(v, mx, cls=""):
        w = 0 if not mx or v in (None, "") else max(2, int(240 * float(v) / mx))
        return f"<svg width='250' height='14' role='img'><rect width='{w}' height='12' class='{cls}'/></svg>"

    pb_rows = ""
    mx = max([x.get("mttr_median_sec") or 0 for x in d["by_playbook"].values()] + [1])
    for pb, x in d["by_playbook"].items():
        ok = x["contained"] == x["runs"] and x["checks_passed"] == x["checks"]
        pb_rows += (f"<tr><td><b>{e(pb)}</b><br><small>{e(x['drill'])}</small></td><td>{e(x['scenario'])}</td>"
                    f"<td class='{'good' if ok else 'bad'}'>{x['contained']}/{x['runs']}</td><td>{x['checks_passed']}/{x['checks']}</td>"
                    f"<td>{x['rolled_back']}/{x['runs']} ({x['rb_passed']}/{x['rb_checks']} checks)</td><td>{e(str(x['approvals']))}</td>"
                    f"<td>{_s(x['apply_median_sec'])} s</td><td>{_s(x['verify_median_sec'])} s</td>"
                    f"<td>{bar(x.get('mttr_median_sec'), mx)} {_s(x['mttr_median_sec'])} s</td></tr>")
    ab_rows = "".join(f"<tr><td>{e(r['id'])}</td><td>{e(r['attack'])}<br><small>{e(r['how'])}</small></td>"
                      f"<td class='{'good' if r['held'] else 'bad'}'>{'held' if r['held'] else 'FAILED'}</td><td><small>{e(r['outcome'])}</small></td></tr>" for r in ab)
    pol = "".join(f"<tr><td>{e(x['policy'])}</td><td>{_s(x['attacks_left_running'])}</td><td>{_s(x['benign_hosts_contained'])}</td>"
                  f"<td>{_s(x['wrong_playbook_applied'])}</td><td>{_s(x['median_decision_sec'])}</td></tr>" for x in e7r["policies"])
    tmx = max([x["mttc_sec"] for x in e7r["timing"]] + [1])
    tim = "".join(f"<tr><td>{e(x['policy'])}</td><td>{bar(x['mttc_sec'], tmx, 'warn')} {x['mttc_sec']} s</td>"
                  f"<td>{int(100 * x['approval_share_of_mttc'])}%</td></tr>" for x in e7r["timing"])
    dsum = summary["datasets_dryrun"]
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Blue P5: SOAR results</title><style>
body{{font:13px/1.5 "Segoe UI",Roboto,Arial,sans-serif;max-width:1120px;margin:0 auto;padding:28px 24px 48px;color:#1c2129;background:#fff;font-variant-numeric:tabular-nums}}
h1{{font-size:19px;font-weight:600;margin:0 0 4px;padding-bottom:10px;border-bottom:2px solid #1b212b}}
h2{{font-size:14px;font-weight:600;margin:28px 0 8px;padding-bottom:3px;border-bottom:1px solid #d5d9e0}}
table{{border-collapse:collapse;width:100%;font-size:12.5px}}td,th{{border-bottom:1px solid #e6e9ee;padding:5px 8px;text-align:left;vertical-align:top}}
th{{background:#f3f4f7;font-weight:600;color:#4a5261;border-bottom:1px solid #d5d9e0}}
.tiles{{display:flex;flex-wrap:wrap;border:1px solid #d5d9e0;margin:14px 0}}.tile{{flex:1 1 160px;padding:10px 14px;border-right:1px solid #e6e9ee;color:#4a5261;font-size:12px}}
.tile:last-child{{border-right:0}}.tile b{{display:block;font-size:20px;font-weight:600;color:#1c2129}}
.good{{color:#1d7a46;font-weight:600}}.bad{{color:#b3261e;font-weight:600}}
rect{{fill:#5b7fae}}rect.warn{{fill:#b58a2e}}small{{color:#7a8291}}p.note{{color:#7a8291}}</style></head><body>
<h1>Blue Phase 5: human-approved containment (SOAR)</h1><p class="note">Generated {e(summary['generated'])}. Source: experiments/p5-soar and experiments/e7-approval.</p>
<div class="tiles"><div class="tile"><b>{d['contained']}/{d['runs']}</b>drill runs contained and verified</div>
<div class="tile"><b>{d['rolled_back']}/{d['runs']}</b>rolled back cleanly</div>
<div class="tile"><b>{summary['abuse']['held']}/{summary['abuse']['cases']}</b>attacks on SOAR held</div>
<div class="tile"><b>{dsum['proposed']}/{dsum['cases']}</b>dataset incidents with a dry-run proposal</div>
<div class="tile"><b>{'intact' if summary['audit_chain']['ok'] else 'BROKEN'}</b>audit chain, {summary['audit_chain']['rows']} rows</div>
<div class="tile"><b>{summary['vault']['intact']}/{summary['vault']['cases']}</b>vault folders intact</div></div>
<h2>Six playbooks, live in the containment lab</h2>
<p>Attack, detect, propose, approve (two analysts for the critical DC-01), apply, verify by repeating the attack, roll back.</p>
<table><tr><th>Playbook</th><th>Scenario</th><th>Contained</th><th>Verify checks</th><th>Rolled back</th><th>Approvals</th><th>Apply</th><th>Verify</th><th>MTTR (contain to recover)</th></tr>{pb_rows}</table>
<h2>Red-style attacks on SOAR itself</h2><table><tr><th>#</th><th>Attack</th><th>Result</th><th>Outcome</th></tr>{ab_rows}</table>
<h2>E7: what removing the human would cost (39 E6 incidents)</h2>
<table><tr><th>Policy</th><th>Attacks left running</th><th>Benign hosts contained</th><th>Wrong playbook</th><th>Median decision s</th></tr>{pol}</table>
<h2>E7: approval share of MTTC (human delays are assumptions)</h2><table><tr><th>Policy</th><th>MTTC</th><th>Approval share</th></tr>{tim}</table>
<p class="note">Drill approvals are scripted so runs repeat; the detection step in a drill is a pattern check on the lab's own logs.
Human approval delays in E7 are assumptions, apply and verify times are measured.</p></body></html>"""
