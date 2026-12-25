"""Turn Blue's incidents into SOAR cases: facts for the playbook pick, evidence for the vault.

Sources:

* ``datasets``: the Phase 3 incidents on CIC-IDS2017 Friday and UNSW-NB15
  (``var/detect/<ds>/``), with the evidence events from the triage bundles
  and the Phase 4 triage record. Their addresses are not lab addresses, so
  this environment is dry-run only.
* ``redcheck``: the real Red-tool runs (nmap, nikto, gobuster, sqlmap,
  hydra) against Juice Shop. Their detections are correlated into incidents
  and re-addressed from the redcheck network into the containment lab
  (attacker .99.66 -> .98.66, web .99.10 -> .97.10) so the containment can
  really be applied there; the vault keeps the original evidence untouched.
"""
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any, Iterable

from ..correlate import incidents_from_detections
from ..replay.compose import BLUE_DIR
from .config import Environment

VAR = BLUE_DIR / "var"
ASSETS_FILE = BLUE_DIR / "configs" / "assets" / "lab-assets.json"
REDCHECK_MAP = {"172.30.99.66": "172.30.98.66", "172.30.99.10": "172.30.97.10", "172.30.99.30": "172.30.98.30"}
USER_KEYS = ("user", "username", "target_user", "account")


def _jsonl(path: Path) -> Iterable[dict[str, Any]]:
    if not path.exists():
        return []
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


#: asset_id -> criticality tier as GRC has it. Empty in standalone mode.
GRC_TIERS: dict[str, str] = {}


def use_grc_tiers(client=None) -> dict[str, Any]:
    """Load GRC's criticality tiers (its last cached answer when it is down).

    Only the tier is taken: addresses stay Blue's, because they come from the
    lab map. An asset GRC does not list keeps the tier in Blue's own file.
    """
    from ..interop.grc import GrcClient
    client = client or GrcClient.from_env()
    if client.standalone:
        return {"source": "local", "tiers": 0}
    got = client.assets()
    if got["source"] in ("grc", "cache"):
        tiers = {a["asset_id"]: a["criticality_tier"] for a in got["assets"] if a.get("criticality_tier")}
        GRC_TIERS.clear()
        GRC_TIERS.update(tiers)
    return {"source": got["source"], "tiers": len(GRC_TIERS), "why": got.get("why")}


def asset_profiles() -> dict[str, dict[str, Any]]:
    try:
        data = json.loads(ASSETS_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return {a["asset_id"]: {**a, "criticality_tier": GRC_TIERS.get(a["asset_id"], a.get("criticality_tier"))}
            for a in data.get("assets", [])}


def asset_for(ip: str | None, env: Environment) -> tuple[str | None, str | None]:
    """(asset_id, criticality) for an address, from the environment map or the lab asset file."""
    if not ip:
        return None, None
    profiles = asset_profiles()
    aid = env.assets.get(ip)
    if aid is None:
        aid = next((a["asset_id"] for a in profiles.values() if a.get("ip") == ip), None)
    return aid, (profiles.get(aid) or {}).get("criticality_tier") if aid else None


def facts_from(incident: dict[str, Any], detections: list[dict[str, Any]], events: list[dict[str, Any]],
               env: Environment, readdress: dict[str, str] | None = None) -> dict[str, Any]:
    """What the playbook pick and the parameters need, taken from the evidence only."""
    m = readdress or {}
    src = m.get(incident.get("source_ip"), incident.get("source_ip"))
    dsts = Counter(m.get((d.get("destination") or {}).get("ip"), (d.get("destination") or {}).get("ip"))
                   for d in detections if (d.get("destination") or {}).get("ip"))
    target = dsts.most_common(1)[0][0] if dsts else None
    asset_id, crit = (incident.get("asset_id"), None) if incident.get("asset_id") else asset_for(target, env)
    if incident.get("asset_id"):
        crit = (asset_profiles().get(incident["asset_id"]) or {}).get("criticality_tier")
    elif asset_id is None:
        # No known target (a sweep or an implant): the affected asset is the lab host
        # the activity comes from. Outside addresses map to no asset and stay None.
        asset_id, crit = asset_for(src, env)
    users, procs = Counter(), Counter()
    for e in events:
        for side in ("destination", "source"):
            u = (e.get(side) or {}).get("user")
            # auditd gives user ids ("0", "1001"), which are not account names
            if u and not (e.get("category") == "audit" and str(u).isdigit()):
                users[u] += 1
        det = e.get("details") or {}
        for k in USER_KEYS:
            if det.get(k):
                users[str(det[k])] += 1
        if det.get("process"):
            procs[str(det["process"])] += 1
    cats = sorted({e.get("category") for e in events if e.get("category")})
    same = 0
    if src:
        pre = src.rsplit(".", 1)[0] + "."
        same = sum(1 for e in events if str(m.get((e.get("destination") or {}).get("ip"), (e.get("destination") or {}).get("ip")) or "").startswith(pre))
    techs = list(incident.get("mitre_techniques") or [])
    for d in detections:
        for t in d.get("mitre_techniques") or []:
            if t not in techs:
                techs.append(t)
    return {
        "source_ip": src, "target_ip": target, "asset_id": asset_id, "asset_criticality": crit,
        "criticality_source": None if crit is None else ("grc" if asset_id in GRC_TIERS else "blue"),
        "host_ip": src if procs else None, "user": users.most_common(1)[0][0] if users else None,
        "process": procs.most_common(1)[0][0] if procs else None, "mitre_techniques": techs,
        "categories": cats, "detectors": incident.get("detectors") or {}, "severity": incident.get("severity"),
        "t_detect": incident.get("t_detect"), "t_attack_start": incident.get("t_attack_start"),
        "layers": incident.get("detection_layers") or [], "readdressed": bool(m),
        "same_subnet_share": round(same / len(events), 3) if events else 0.0,
    }


def _triage(ds: str) -> dict[str, dict[str, Any]]:
    runs = VAR / "triage" / ds / "runs"
    out: dict[str, dict[str, Any]] = {}
    for name in ("qwen2.5-3b_constrained_bm25.jsonl", "qwen2.5-3b_constrained_hybrid.jsonl"):
        for rec in _jsonl(runs / name):
            out.setdefault(rec["incident_id"], {k: rec.get(k) for k in ("model", "mode", "rag_mode", "status", "output",
                                                                        "provenance", "first_pass_valid", "repaired")})
    return out


def load_datasets(names: Iterable[str] = ("cic-friday", "unsw-0122")) -> list[dict[str, Any]]:
    """Case inputs for the public-dataset incidents."""
    out = []
    for ds in names:
        base = VAR / "detect" / ds
        dets = {d["detection_id"]: d for d in _jsonl(base / "detections.jsonl")}
        dets.update({d["detection_id"]: d for d in _jsonl(base / "ml_detections.jsonl")})
        bundles = {b["incident"]["incident_id"]: b for b in _jsonl(VAR / "triage" / ds / "bundles.jsonl")}
        triage = _triage(ds)
        for inc in _jsonl(base / "incidents.jsonl"):
            iid = inc["incident_id"]
            dlist = [dets[i] for i in inc.get("detection_ids", []) if i in dets]
            events = (bundles.get(iid) or {}).get("events") or []
            out.append({"incident": inc, "detections": dlist, "events": events, "triage": triage.get(iid),
                        "dataset": ds, "env": "datasets"})
    return out


def load_redcheck(scenarios: Iterable[str] | None = None, max_events: int = 60) -> list[dict[str, Any]]:
    """Case inputs from the Red-tool runs, re-addressed into the containment lab."""
    root = VAR / "redcheck" / "detect"
    out = []
    for sdir in sorted(root.glob("*")) if root.exists() else []:
        if scenarios and sdir.name not in scenarios:
            continue
        dets = list(_jsonl(sdir / "detections.jsonl")) + list(_jsonl(sdir / "ml_detections.jsonl"))
        if not dets:
            continue
        ids = {e for d in dets for e in d.get("event_ids", [])}
        events = []
        for e in _jsonl(VAR / "redcheck" / "normalized" / sdir.name / "labeled.jsonl"):
            if e.get("event_id") in ids:
                e.pop("label", None)          # labels are ground truth, never evidence
                e.pop("label_source", None)
                e.pop("attack_class", None)
                events.append(e)
                if len(events) >= max_events:
                    break
        for inc in incidents_from_detections(dets, gap=900.0):
            inc["dataset"] = f"redcheck/{sdir.name}"
            members = [d for d in dets if d["detection_id"] in set(inc["detection_ids"])]
            ev_ids = {e for d in members for e in d.get("event_ids", [])}
            out.append({"incident": inc, "detections": members, "events": [e for e in events if e["event_id"] in ev_ids],
                        "triage": None, "dataset": f"redcheck/{sdir.name}", "env": "docker", "readdress": REDCHECK_MAP})
    return out


def open_cases(soar, inputs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    cases = []
    for item in inputs:
        env = soar.cfg.env(item["env"])
        facts = facts_from(item["incident"], item["detections"], item["events"], env, item.get("readdress"))
        cases.append(soar.open_case(item["incident"], facts, env.name, events=item["events"],
                                    detections=item["detections"], triage=item.get("triage"),
                                    dataset=item.get("dataset")))
    return cases
