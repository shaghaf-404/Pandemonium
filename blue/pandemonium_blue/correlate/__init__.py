"""Group normalized events by run and asset into time-bounded clusters.

This is the first half of correlation (Phase 2): every event with an
``exercise_run_id`` or an ``asset_id`` is put in a group keyed by
``(exercise_run_id, asset_id)``, and a group is split when the gap between
two events is longer than ``gap``. Phase 3 turns groups that hold detections
into incidents (``contracts/schemas/incident.schema.json``); the S6 full chain
then shows as one incident per run and asset, not 40 alerts.

Flows are already joined across sensors by the normalizer (Community ID and
Zeek uid), so a group holds the Suricata alert, the Zeek connection and the
Wazuh host alert of the same step together.
"""
from __future__ import annotations

import hashlib
import ipaddress
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Iterable

from ..events import BlueEvent
from ..normalize._util import iso, parse_time

_RANK = {None: 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass
class EventGroup:
    exercise_run_id: str | None
    asset_id: str | None
    first: datetime
    last: datetime
    event_ids: list[str] = field(default_factory=list)
    sensors: Counter = field(default_factory=Counter)
    categories: Counter = field(default_factory=Counter)
    techniques: Counter = field(default_factory=Counter)
    labels: Counter = field(default_factory=Counter)
    finding_ids: set[str] = field(default_factory=set)
    sources: Counter = field(default_factory=Counter)
    alerts: int = 0
    severity: str | None = None
    criticality: str | None = None

    @property
    def group_id(self) -> str:
        key = f"{self.exercise_run_id}|{self.asset_id}|{iso(self.first)}"
        return "grp-" + hashlib.sha256(key.encode()).hexdigest()[:12]

    def add(self, event: BlueEvent, when: datetime) -> None:
        self.first, self.last = min(self.first, when), max(self.last, when)
        self.event_ids.append(event.event_id)
        self.sensors[event.sensor] += 1
        self.categories[event.category] += 1
        if event.mitre_technique:
            self.techniques[event.mitre_technique] += 1
        self.labels[event.label or "unlabeled"] += 1
        if event.finding_id:
            self.finding_ids.add(event.finding_id)
        if event.source.ip:
            self.sources[event.source.ip] += 1
        if event.kind == "alert":
            self.alerts += 1
        if _RANK.get(event.severity, 0) > _RANK.get(self.severity, 0):
            self.severity = event.severity
        if _RANK.get(event.asset_criticality, 0) > _RANK.get(self.criticality, 0):
            self.criticality = event.asset_criticality

    def to_dict(self) -> dict[str, Any]:
        return {
            "group_id": self.group_id, "exercise_run_id": self.exercise_run_id, "asset_id": self.asset_id,
            "first": iso(self.first), "last": iso(self.last),
            "duration_sec": round((self.last - self.first).total_seconds(), 3),
            "events": len(self.event_ids), "alerts": self.alerts, "severity": self.severity,
            "asset_criticality": self.criticality, "sensors": dict(self.sensors),
            "categories": dict(self.categories.most_common()), "mitre_techniques": sorted(self.techniques),
            "labels": dict(self.labels), "finding_ids": sorted(self.finding_ids),
            "top_sources": [ip for ip, _ in self.sources.most_common(5)],
            "event_ids": self.event_ids,
        }


def group_events(events: Iterable[BlueEvent], gap: float = 900.0, alerts_only: bool = False,
                 kinds: Iterable[str] = ("alert", "event")) -> list[EventGroup]:
    """Cluster events by ``(run, asset)``, splitting on silences longer than ``gap`` seconds.

    Events with neither a run id nor an asset are left out: there is nothing
    to correlate them on.
    """
    kinds = set(kinds)
    rows = []
    for e in events:
        if e.kind not in kinds or (alerts_only and e.kind != "alert"):
            continue
        if not e.exercise_run_id and not e.asset_id:
            continue
        rows.append((parse_time(e.timestamp), e))
    rows.sort(key=lambda r: r[0])
    span = timedelta(seconds=gap)
    open_groups: dict[tuple, EventGroup] = {}
    done: list[EventGroup] = []
    for when, e in rows:
        key = (e.exercise_run_id, e.asset_id)
        g = open_groups.get(key)
        if g is not None and when - g.last > span:
            done.append(g)
            g = None
        if g is None:
            g = EventGroup(e.exercise_run_id, e.asset_id, when, when)
            open_groups[key] = g
        g.add(e, when)
    done.extend(open_groups.values())
    done.sort(key=lambda g: (g.first, g.exercise_run_id or "", g.asset_id or ""))
    return done


# --------------------------------------------------------------------------- incidents (Phase 3)

_LAYER_TO_CONTRACT = {"rule": "rule", "ml": "ml", "deception": "deception", "sensor": "rule"}


def _parse_ts(value: str) -> datetime:
    return parse_time(value)


def _attacker_ip(d: dict[str, Any]) -> str | None:
    """The address the activity came from. A loopback address on a known asset is that asset itself, not an attacker:
    Windows writes ``::1`` for local actions, and taking it would split one incident in two."""
    ip = (d.get("source") or {}).get("ip")
    if ip and d.get("asset_id"):
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return ip
        if (getattr(addr, "ipv4_mapped", None) or addr).is_loopback:
            return None
    return ip


def incidents_from_detections(detections: Iterable[dict[str, Any]], gap: float = 900.0,
                              max_evidence: int = 100) -> list[dict[str, Any]]:
    """Turn detections into incidents: one per (run, asset), else per (dataset, source host).

    A new incident starts when the same key has been quiet for longer than
    ``gap`` seconds. In the lab every detection carries a run id and an asset,
    so the S6 chain is one incident per run and asset; on a public dataset
    (no runs, no assets) the attacker's address is the best key there is.
    """
    rows = []
    for d in detections:
        run, asset = d.get("exercise_run_id"), d.get("asset_id")
        key = ("run", run, asset) if run or asset else ("host", d.get("dataset"), (d.get("source") or {}).get("ip"))
        rows.append((_parse_ts(d["t_detect"]), key, d))
    rows.sort(key=lambda r: (r[0], r[2]["detection_id"]))
    open_: dict[tuple, dict[str, Any]] = {}
    last: dict[tuple, datetime] = {}
    done: list[dict[str, Any]] = []
    span = timedelta(seconds=gap)
    for when, key, d in rows:
        inc = open_.get(key)
        if inc is not None and when - last[key] > span:
            done.append(inc)
            inc = None
        if inc is None:
            seed = f"{key}|{d['detection_id']}"
            inc = {"incident_id": "inc-" + hashlib.sha256(seed.encode()).hexdigest()[:12],
                   "exercise_run_id": key[1] if key[0] == "run" else None,
                   "asset_id": key[2] if key[0] == "run" else None,
                   "dataset": d.get("dataset"), "source_ip": _attacker_ip(d),
                   "t_first": d["timestamp"], "t_detect": d["t_detect"], "t_last": d["t_detect"],
                   "severity": None, "detection_layers": [], "mitre_techniques": [], "detectors": Counter(),
                   "detection_ids": [], "evidence_event_ids": [], "provenance": "verified"}
            open_[key] = inc
        last[key] = when
        if inc["source_ip"] is None:
            # A host alert (auditd, FIM) has no address; take the first one a later detection brings.
            inc["source_ip"] = _attacker_ip(d)
        inc["t_last"] = d["t_detect"]
        inc["t_first"] = min(inc["t_first"], d["timestamp"])
        if _RANK.get(d.get("severity"), 0) > _RANK.get(inc["severity"], 0):
            inc["severity"] = d["severity"]
        layer = _LAYER_TO_CONTRACT.get(d.get("layer"), "rule")
        if layer not in inc["detection_layers"]:
            inc["detection_layers"].append(layer)
        for t in d.get("mitre_techniques") or []:
            if t not in inc["mitre_techniques"]:
                inc["mitre_techniques"].append(t)
        inc["detectors"][d.get("rule_title") or d.get("detector")] += 1
        inc["detection_ids"].append(d["detection_id"])
        room = max_evidence - len(inc["evidence_event_ids"])
        if room > 0:
            inc["evidence_event_ids"].extend(d.get("event_ids", [])[:room])
    done.extend(open_.values())
    out = []
    for inc in sorted(done, key=lambda i: (i["t_detect"], i["incident_id"])):
        if len(inc["detection_layers"]) > 1:
            inc["detection_layers"].append("correlation")
        top = ", ".join(f"{name} ({n})" for name, n in inc["detectors"].most_common(3))
        who = inc["asset_id"] or inc["source_ip"] or "unknown host"
        inc["summary"] = f"{len(inc['detection_ids'])} detections on {who}: {top}."
        inc["detectors"] = dict(inc["detectors"])
        out.append(inc)
    return out


def to_contract_incident(inc: dict[str, Any]) -> dict[str, Any] | None:
    """The incident as contracts/schemas/incident.schema.json wants it, or None
    when it has no run and asset (public-dataset incidents stay internal)."""
    if not inc.get("exercise_run_id") or not inc.get("asset_id"):
        return None
    return {
        "incident_id": inc["incident_id"], "exercise_run_id": inc["exercise_run_id"], "asset_id": inc["asset_id"],
        "finding_ids": [], "mitre_techniques": inc["mitre_techniques"], "severity": inc["severity"] or "low",
        "detected": True, "detection_layers": inc["detection_layers"], "summary": inc["summary"],
        "evidence_event_ids": inc["evidence_event_ids"], "provenance": inc["provenance"],
        "t_detect": inc["t_detect"],
    }
