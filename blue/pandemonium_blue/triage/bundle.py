"""Turn a Phase 3 incident into the evidence bundle the LLM reads.

A bundle holds only what an analyst would look at first, and every item has
an id the model can cite:

* the incident header (``inc-...``): host, time span, severity, how many
  detections from which detectors;
* up to ``max_detections`` detections (``det-...``), picked round-robin across
  detectors so a 300-detection incident still shows each kind, each with its
  reason (the rule's matched fields, or the ML score and top SHAP features);
* the raw events behind those detections (``evt-...``), with the fields that
  describe the traffic and nothing else.

Fields the labeler added (``label``, ``attack_class``, ``mitre_technique``,
``finding_id``, ...) never reach the model: they are the answer key. They go
into a separate ``reference`` record that the evaluation compares against.
"""
from __future__ import annotations

import json
import re
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Iterable

from ..replay.compose import BLUE_DIR

VAR = BLUE_DIR / "var"
# The answer key and pipeline bookkeeping: never shown to the model.
HIDDEN_FIELDS = {"label", "label_source", "attack_class", "mitre_technique", "finding_id", "raw_ref", "flow_ref",
                 "community_id", "observer", "kind", "late", "dataset", "exercise_run_id"}
# Bookkeeping that costs prompt tokens and tells an analyst nothing new.
DROP_NETWORK = {"start", "end"}
MAX_STR = 120
_EVT = re.compile(rb'"event_id":\s*"(evt-[0-9a-f]+)"')

_WINDOW = re.compile(r"^(src|dst|pair)_(\w+?)_(60|300)$")
_FEATURE_WORDS = {
    "flows": "connections", "dsts": "distinct destination hosts", "dports": "distinct destination ports",
    "failed": "failed or unanswered connections", "failed_ratio": "share of failed or unanswered connections",
    "bytes_out": "bytes sent", "srcs": "distinct source hosts",
}
_PLAIN = {
    "duration": "connection duration (s)", "bytes_out": "bytes sent by the client", "bytes_in": "bytes returned",
    "pkts_out": "packets sent by the client", "pkts_in": "packets returned", "bytes_ratio": "bytes in / bytes out",
    "pkt_ratio": "packets in / packets out", "dst_port": "destination port", "history_len": "TCP history length",
    "url_len_max": "longest URL", "url_special_max": "special characters in the URL", "ua_len": "user agent length",
    "ua_missing": "no user agent", "dns_qlen": "DNS query length", "dns_entropy": "DNS name entropy",
    "dns_nx": "NXDOMAIN answers", "http_err": "HTTP error responses", "ssh_attempts": "SSH auth attempts",
    "is_tcp": "TCP", "is_udp": "UDP", "is_icmp": "ICMP",
}


def describe_feature(name: str) -> str:
    """Plain words for an ML feature, so a SHAP value means something in the prompt."""
    m = _WINDOW.match(name)
    if m:
        who, what, span = m.groups()
        whose = {"src": "from this source", "dst": "to this destination", "pair": "between this source and destination"}[who]
        return f"{_FEATURE_WORDS.get(what, what.replace('_', ' '))} {whose} in {span} s"
    if name in _PLAIN:
        return _PLAIN[name]
    if name.startswith("state_"):
        return f"Zeek connection state {name[6:]}"
    if name.startswith("hist_"):
        return f"TCP history flag {name[5:]}"
    if name.startswith("svc_"):
        return f"service {name[4:]}"
    return name.replace("_", " ")


# ATT&CK vocabulary for what a feature measures: query expansion for the
# technique search only (the model sees the plain meaning, not these words).
_FEATURE_TERMS = (
    ("dports", "many destination ports port scan network service discovery"),
    ("failed", "failed unanswered rejected connections scanning"),
    ("dsts", "many destination hosts network scanning discovery"),
    ("srcs", "many sources flood denial of service"),
    ("flows", "high connection rate flood repeated connections beaconing"),
    ("bytes", "traffic volume data transfer"),
    ("ua_", "web http client user agent"),
    ("url", "web request exploit public facing application"),
    ("http", "web http"),
    ("dns", "dns domain name queries"),
    ("ssh", "ssh brute force password guessing"),
    ("tls", "encrypted tls channel"),
)


def feature_terms(name: str) -> str:
    return " ".join(t for key, t in _FEATURE_TERMS if key in name)


def asset_context(asset_id: str | None, profiles: dict[str, dict[str, Any]] | None = None) -> dict[str, Any] | None:
    """GRC's business context for the asset (SRS M06-04): tier, data, standards, MTD."""
    if not asset_id:
        return None
    if profiles is None:
        from ..soar.ingest import asset_profiles
        profiles = asset_profiles()
    p = profiles.get(str(asset_id).upper())
    if not p:
        return None
    tier = p.get("criticality_tier")
    level = {"critical": 1, "high": 2, "medium": 3, "low": 4}.get(str(tier or "").lower())
    ctx = {"asset_id": p.get("asset_id"), "criticality_tier": tier, "criticality_level": level,
           "data_classes": p.get("data_classes"), "applicable_standards": p.get("applicable_standards"),
           "mtd_minutes": p.get("mtd_minutes")}
    return {k: v for k, v in ctx.items() if v not in (None, [], "")}


def observed(events: list[dict[str, Any]]) -> dict[str, Any]:
    """Counts over the events shown, so the model need not count them itself."""
    if not events:
        return {}
    failed = sum(1 for e in events if (e.get("network") or {}).get("state") in ("S0", "REJ", "RSTO", "RSTR", "RSTOS0", "SH", "OTH")
                 and not (e.get("network") or {}).get("bytes_in"))
    return {"events_shown": len(events),
            "distinct_sources": len({(e.get("source") or {}).get("ip") for e in events} - {None}),
            "distinct_destinations": len({(e.get("destination") or {}).get("ip") for e in events} - {None}),
            "distinct_destination_ports": len({(e.get("destination") or {}).get("port") for e in events} - {None}),
            "unanswered_or_rejected": failed,
            "protocols": sorted({e.get("app_protocol") or e.get("protocol") for e in events} - {None})}


def _clip(value: Any) -> Any:
    if isinstance(value, str) and len(value) > MAX_STR:
        return value[:MAX_STR] + "..."
    if isinstance(value, float):
        return round(value, 4)
    if isinstance(value, dict):
        return {k: _clip(v) for k, v in value.items() if v is not None}
    if isinstance(value, list):
        return [_clip(v) for v in value[:10]]
    return value


def sanitize_event(e: dict[str, Any]) -> dict[str, Any]:
    out = {k: _clip(v) for k, v in e.items() if k not in HIDDEN_FIELDS and v is not None and v != {}}
    if isinstance(out.get("network"), dict):
        out["network"] = {k: v for k, v in out["network"].items() if k not in DROP_NETWORK}
    return out


def detection_view(d: dict[str, Any]) -> dict[str, Any]:
    exp = d.get("explanation") or {}
    view: dict[str, Any] = {"detection_id": d["detection_id"], "layer": d.get("layer"),
                            "title": d.get("rule_title") or d.get("detector"), "severity": d.get("severity"),
                            "source": d.get("source"), "destination": d.get("destination"),
                            "event_ids": d.get("event_ids", [])[:2]}
    if d.get("mitre_techniques"):
        view["rule_techniques"] = d["mitre_techniques"]
    if exp.get("kind") == "rule":
        view["why"] = {"matched": _clip(exp.get("matched") or {})}
        if exp.get("count"):
            view["why"]["count"] = exp["count"]
    elif exp.get("kind") == "ml":
        view["why"] = {"model": exp.get("model"), "score": exp.get("score"), "threshold": exp.get("threshold"),
                       "top_features": [{"feature": f["feature"], "meaning": describe_feature(f["feature"]),
                                         "value": _clip(f.get("value")), "shap": f.get("shap")}
                                        for f in (exp.get("top_features") or [])[:4]]}
    elif exp:
        view["why"] = _clip({k: v for k, v in exp.items() if k != "kind"})
    return {k: v for k, v in view.items() if v not in (None, [], {})}


def pick_detections(inc: dict[str, Any], dets: dict[str, dict[str, Any]], limit: int) -> list[dict[str, Any]]:
    """Round-robin over detectors (most frequent first), earliest detection first within each."""
    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for did in inc["detection_ids"]:
        d = dets.get(did)
        if d:
            groups[d.get("rule_title") or d.get("detector")].append(d)
    order = sorted(groups, key=lambda g: (-len(groups[g]), g))
    for g in order:
        groups[g].sort(key=lambda d: (d["t_detect"], d["detection_id"]))
    picked: list[dict[str, Any]] = []
    depth = 0
    while len(picked) < limit and any(depth < len(groups[g]) for g in order):
        for g in order:
            if depth < len(groups[g]) and len(picked) < limit:
                picked.append(groups[g][depth])
        depth += 1
    return picked


def load_detections(det_dir: Path) -> dict[str, dict[str, Any]]:
    dets = {}
    for name in ("detections.jsonl", "ml_detections.jsonl"):
        p = det_dir / name
        if p.is_file():
            with p.open(encoding="utf-8") as fh:
                for line in fh:
                    d = json.loads(line)
                    dets[d["detection_id"]] = d
    return dets


def lookup_events(labeled: Path, wanted: set[str], log=print) -> dict[str, dict[str, Any]]:
    """One pass over a (possibly multi-GB) JSONL file, parsing only the wanted lines."""
    found: dict[str, dict[str, Any]] = {}
    t0, size, last = time.time(), labeled.stat().st_size, 0.0
    with labeled.open("rb") as fh:
        pos = 0
        for raw in fh:
            pos += len(raw)
            for m in _EVT.finditer(raw):
                eid = m.group(1).decode()
                if eid in wanted:
                    e = json.loads(raw)
                    if e.get("event_id") == eid:
                        found[eid] = e
                    break
            if len(found) == len(wanted):
                break
            if time.time() - last > 10:
                last = time.time()
                log(f"  reading {labeled.parent.name}: {pos / size:5.1%}  found {len(found)}/{len(wanted)} events")
    log(f"  {labeled.parent.name}: found {len(found)}/{len(wanted)} events in {time.time() - t0:.0f}s")
    return found


def reference_for(inc: dict[str, Any], events: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """The answer key from the public dataset's labels on all of the incident's evidence events."""
    evs = [events[e] for e in inc["evidence_event_ids"] if e in events]
    labels = Counter(e.get("label") or "unlabeled" for e in evs)
    bad = [e for e in evs if e.get("label") == "malicious"]
    classes = Counter(e.get("attack_class") for e in bad if e.get("attack_class"))
    techs = Counter(e.get("mitre_technique") for e in bad if e.get("mitre_technique"))
    local_src = Counter(bool((e.get("network") or {}).get("local_source")) for e in evs)
    share = len(bad) / len(evs) if evs else 0.0
    verdict = "malicious" if share >= 0.5 else "suspicious" if bad else "benign"
    technique = techs.most_common(1)[0][0] if techs else None
    return {"incident_id": inc["incident_id"], "evidence_events": len(evs), "labels": dict(labels),
            "malicious_share": round(share, 3), "verdict": verdict,
            "attack_class": classes.most_common(1)[0][0] if classes else None,
            "attack_classes": dict(classes.most_common(5)), "technique": technique,
            "techniques": dict(techs.most_common(5)),
            "source_internal": local_src.most_common(1)[0][0] if local_src else None}


def build_bundles(dataset: str, *, det_dir: Path | None = None, labeled: Path | None = None,
                  max_detections: int = 6, max_events: int = 8, log=print) -> tuple[list[dict], list[dict]]:
    det_dir = det_dir or VAR / "detect" / dataset
    labeled = labeled or VAR / "normalized" / dataset / "labeled.jsonl"
    incidents = [json.loads(line) for line in (det_dir / "incidents.jsonl").open(encoding="utf-8")]
    dets = load_detections(det_dir)
    picks: dict[str, list[dict[str, Any]]] = {}
    shown: dict[str, list[str]] = {}
    wanted: set[str] = set()
    for inc in incidents:
        picked = pick_detections(inc, dets, max_detections)
        ev: list[str] = []
        for depth in range(3):           # first event of every pick, then second, ...
            for d in picked:
                ids = d.get("event_ids", [])
                if depth < len(ids) and ids[depth] not in ev and len(ev) < max_events:
                    ev.append(ids[depth])
        picks[inc["incident_id"]], shown[inc["incident_id"]] = picked, ev
        wanted.update(ev)
        wanted.update(inc["evidence_event_ids"])
    events = lookup_events(labeled, wanted, log=log) if labeled.is_file() else {}
    bundles, refs = [], []
    for inc in incidents:
        iid = inc["incident_id"]
        header = {"incident_id": iid, "host": inc.get("asset_id") or inc.get("source_ip"),
                  "source_ip": inc.get("source_ip"), "first_seen": inc.get("t_first"), "last_seen": inc.get("t_last"),
                  "severity": inc.get("severity"), "detections_total": len(inc["detection_ids"]),
                  "detectors": inc.get("detectors"), "layers": inc.get("detection_layers"),
                  "rule_techniques": inc.get("mitre_techniques"), "asset": asset_context(inc.get("asset_id"))}
        shown_events = [sanitize_event(events[e]) for e in shown[iid] if e in events]
        header["observed_in_events_shown"] = observed(shown_events)
        bundle = {"incident": {k: v for k, v in header.items() if v not in (None, [], {})},
                  "detections": [detection_view(d) for d in picks[iid]],
                  "events": shown_events}
        bundles.append(bundle)
        ref = reference_for(inc, events)
        ref["dataset"] = dataset
        ref["rule_techniques"] = inc.get("mitre_techniques") or []
        ref["layers"] = inc.get("detection_layers")
        ref["detections_total"] = len(inc["detection_ids"])
        refs.append(ref)
    return bundles, refs


def input_ids(bundle: dict[str, Any]) -> set[str]:
    ids = {bundle["incident"]["incident_id"]}
    ids.update(d["detection_id"] for d in bundle["detections"])
    ids.update(e["event_id"] for e in bundle["events"])
    return ids


def query_text(bundle: dict[str, Any]) -> str:
    """What the incident looks like, in words, for the ATT&CK search."""
    parts: list[str] = []
    for title in (bundle["incident"].get("detectors") or {}):
        parts.append(str(title))
    for d in bundle["detections"]:
        why = d.get("why") or {}
        for k, v in (why.get("matched") or {}).items():
            if isinstance(v, str):
                parts.append(f"{k.split('.')[-1]} {v}")
        for f in why.get("top_features") or []:
            if (f.get("shap") or 0) > 0:
                parts.append(f["meaning"] + " " + feature_terms(f["feature"]))
    obs = bundle["incident"].get("observed_in_events_shown") or {}
    if obs.get("distinct_destination_ports", 0) >= 5:
        parts.append("many destination ports port scan network service discovery")
    if obs.get("events_shown") and obs.get("unanswered_or_rejected", 0) >= obs["events_shown"] / 2:
        parts.append("unanswered rejected connections scanning")
    if obs.get("distinct_sources", 0) >= 5:
        parts.append("many sources flood denial of service")
    protos = Counter()
    for e in bundle["events"]:
        protos.update([e.get("app_protocol") or e.get("protocol") or ""])
        port = (e.get("destination") or {}).get("port")
        if port:
            protos.update([f"port {port}"])
        if e.get("message"):
            parts.append(str(e["message"])[:120])
    parts.extend(p for p, _ in protos.most_common(4) if p)
    return " ; ".join(dict.fromkeys(parts))


def write_jsonl(path: Path, rows: Iterable[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    with path.open(encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]
