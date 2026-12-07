"""Run the detection rules over a labeled (or live) event file.

    pandemonium-blue detect var/normalized/unsw-0122/labeled.jsonl --out var/detect/unsw-0122

Writes, in the output folder:

* ``detections.jsonl``: one detection per line (``schemas/detection.schema.json``).
* ``flagged.jsonl``: per detector, the flows its detections cover (Community
  ID, else flow ref). The evaluation scores every layer per flow from it. The
  sensors' own alerts (ET Open, Zeek notices) are recorded as detectors
  ``sensor:suricata`` and ``sensor:zeek`` so they can be compared and combined.
* ``detect.json``: counts per rule, with the labels of the evidence events,
  so each rule's precision on the dataset is visible.
"""
from __future__ import annotations

import hashlib
import json
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Iterator

from .sigma import Detector, RuleSet
from .ruletest import SIGMA_DIR

PROGRESS_EVERY = 500_000


def iter_event_dicts(path: str | Path) -> Iterator[dict[str, Any]]:
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                yield json.loads(line)


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def run_detection(events_path: str | Path, out_dir: str | Path, *, rules_dir: str | Path = SIGMA_DIR,
                  max_evidence: int = 50, quiet: bool = False) -> dict[str, Any]:
    events_path, out = Path(events_path), Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    ruleset = RuleSet.load(rules_dir)
    det = Detector(ruleset, max_evidence=max_evidence)
    sensor_flagged: dict[str, set[str]] = defaultdict(set)
    sensor_labels: Counter = Counter()
    labels: Counter = Counter()
    detections: list[dict[str, Any]] = []
    started = time.time()
    for n, event in enumerate(iter_event_dicts(events_path), 1):
        labels[event.get("label")] += 1
        if event.get("kind") == "alert" and event.get("sensor") in ("suricata", "zeek"):
            key = f"sensor:{event['sensor']}"
            sensor_flagged[key].add(Detector.flow_key(event))
            sensor_labels[(key, event.get("label"))] += 1
        detections.extend(det.process(event))
        if not quiet and n % PROGRESS_EVERY == 0:
            print(f"  ... {n:,} events, {len(detections):,} detections", file=sys.stderr, flush=True)
    detections.extend(det.finish())
    detections.sort(key=lambda d: (d["timestamp"], d["detection_id"]))

    with (out / "detections.jsonl").open("w", encoding="utf-8", newline="\n") as fh:
        for d in detections:
            fh.write(json.dumps(d, sort_keys=True) + "\n")
    with (out / "flagged.jsonl").open("w", encoding="utf-8", newline="\n") as fh:
        for key, flows in sorted({**{f"sigma:{k}": v for k, v in det.flagged.items()}, **sensor_flagged}.items()):
            fh.write(json.dumps({"detector": key, "flows": sorted(flows)}) + "\n")

    per_rule: dict[str, dict[str, Any]] = {}
    titles = {r.id: r for r in ruleset.rules} | {c.id: c for c in ruleset.correlations}
    det_count = Counter(d["rule_id"] for d in detections)
    for (rid, label), n in det.evidence_labels.items():
        row = per_rule.setdefault(rid, {"title": titles[rid].title, "level": titles[rid].level,
                                        "techniques": titles[rid].techniques, "detections": det_count[rid],
                                        "evidence": {}})
        row["evidence"][str(label)] = row["evidence"].get(str(label), 0) + n
    for (key, label), n in sensor_labels.items():
        row = per_rule.setdefault(key, {"title": f"{key.split(':')[1]} built-in alerts", "detections": None,
                                        "evidence": {}})
        row["evidence"][str(label)] = row["evidence"].get(str(label), 0) + n
    summary = {
        "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "input": events_path.as_posix(), "input_sha256": _sha256(events_path),
        "rules": len(ruleset), "events": det.seen, "event_labels": {str(k): v for k, v in labels.items()},
        "detections": len(detections), "seconds": round(time.time() - started, 1),
        "by_layer": dict(Counter(d["layer"] for d in detections)),
        "per_rule": dict(sorted(per_rule.items(), key=lambda kv: -sum(kv[1]["evidence"].values()))),
    }
    (out / "detect.json").write_text(json.dumps(summary, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    return summary


def load_flagged(path: str | Path) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            row = json.loads(line)
            out[row["detector"]] = set(row["flows"])
    return out
