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
