"""Asset and run-id enrichment.

Assets come from GRC's inventory (``contracts/schemas/asset_profile.schema.json``):
each event's source and destination IP or host name is looked up to fill
``asset_id`` and the event's ``asset_criticality``.

The run id follows the master plan's order of preference (section 03):

1. ``header``: the X-Exercise-Run-Id header or run tag in the user agent of
   Red's own traffic, read by the mapper.
2. ``flow``: another record of the same flow had a header. Zeek uid and
   Community ID link an HTTP request to its conn.log entry, its Suricata flow
   record and any alert on it.
3. ``steplog``: Red's step log has a step with the same source, target and
   time window (``contracts/schemas/red_step.schema.json``).
4. ``window``: the orchestrator's round window (``contracts/schemas/run_window.schema.json``),
   as the last fallback, only when exactly one round was open.
"""
from __future__ import annotations

import ipaddress
import json
from bisect import bisect_right
from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Iterable, Iterator
from urllib.parse import urlsplit

from ..events import BlueEvent, Endpoint
from ._util import asset_id_like, clean_ip, parse_time

_RANK = {None: 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def read_json_records(path: str | Path, list_key: str | None = None) -> Iterator[dict[str, Any]]:
    """Records from a JSON array, an object holding one (``list_key``), or JSON Lines."""
    text = Path(path).read_text(encoding="utf-8-sig").strip()
    if not text:
        return
    if text[0] in "[{":
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            data = None
        if isinstance(data, list):
            yield from (r for r in data if isinstance(r, dict))
            return
        if isinstance(data, dict):
            if list_key and isinstance(data.get(list_key), list):
                yield from (r for r in data[list_key] if isinstance(r, dict))
            else:
                yield data
            return
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            rec = json.loads(line)
            if isinstance(rec, dict):
                yield rec


# --------------------------------------------------------------------------- assets

@dataclass
class Asset:
    asset_id: str
    criticality: str | None = None
    ip: str | None = None
    hostname: str | None = None
    zone: str | None = None


@dataclass
class AssetInventory:
    """IP and host name to asset, from GRC's asset profiles."""

    assets: dict[str, Asset] = field(default_factory=dict)
    by_ip: dict[str, str] = field(default_factory=dict)
    by_name: dict[str, str] = field(default_factory=dict)
    #: Known hosts that are not GRC assets (RED-01, SIM-EXT), for display only.
    hosts: dict[str, str] = field(default_factory=dict)

    @classmethod
    def load(cls, path: str | Path) -> "AssetInventory":
        inv = cls()
        raw = json.loads(Path(path).read_text(encoding="utf-8-sig"))
        profiles = raw if isinstance(raw, list) else raw.get("assets", [])
        for p in profiles:
            ip, hostname = p.get("ip"), p.get("hostname")
            target = _ip_or_host(p.get("ip_or_url"))  # GRC's handout field: an IP or a URL
            if target:
                ip = ip or target[0]
                hostname = hostname or target[1]
            inv.add(Asset(asset_id=p["asset_id"], criticality=p.get("criticality_tier"), ip=ip,
                          hostname=hostname, zone=p.get("zone")))
            for extra_ip in p.get("ips", []) or []:
                inv.by_ip[str(ipaddress.ip_address(extra_ip))] = p["asset_id"]
        if isinstance(raw, dict):
            for ip, name in (raw.get("hosts") or {}).items():
                inv.hosts[str(ipaddress.ip_address(ip))] = name
        return inv

    def add(self, asset: Asset) -> None:
        self.assets[asset.asset_id] = asset
        if asset.ip:
            self.by_ip[str(ipaddress.ip_address(asset.ip))] = asset.asset_id
        self.by_name[asset.asset_id.lower()] = asset.asset_id
        if asset.hostname:
            self.by_name[asset.hostname.lower()] = asset.asset_id
            self.by_name[asset.hostname.lower().split(".")[0]] = asset.asset_id

    def lookup(self, ip: str | None = None, host: str | None = None) -> Asset | None:
        if ip and ip in self.by_ip:
            return self.assets[self.by_ip[ip]]
        if host:
            low = host.lower()
            aid = self.by_name.get(low) or self.by_name.get(low.split(".")[0])
            if aid:
                return self.assets[aid]
            guess = asset_id_like(host)
            if guess and guess in self.assets:
                return self.assets[guess]
        return None

    def enrich(self, event: BlueEvent) -> None:
        best = None
        for ep in (event.source, event.destination):
            asset = self.lookup(ep.ip, ep.host)
            if asset:
                ep.asset_id = ep.asset_id or asset.asset_id
                if ep.host is None:
                    ep.host = asset.asset_id
                if _RANK.get(asset.criticality, 0) > _RANK.get(best, 0):
                    best = asset.criticality
            elif ep.ip and ep.host is None and ep.ip in self.hosts:
                ep.host = self.hosts[ep.ip]
        # The most critical asset the event touches drives its priority: the
        # target of an attack, or the source of an exfiltration.
        if best and _RANK[best] > _RANK.get(event.asset_criticality, 0):
            event.asset_criticality = best


def _ip_or_host(value: Any) -> tuple[str | None, str | None] | None:
    """``https://web-01.lab:8443/x`` -> (None, "web-01.lab"); ``172.16.10.10`` -> ("172.16.10.10", None)."""
    if not value:
        return None
    text = str(value).strip()
    host = urlsplit(text).hostname if "://" in text else text.split("/")[0].split(":")[0]
    if not host:
        return None
    try:
        return str(ipaddress.ip_address(host)), None
    except ValueError:
        return None, host


# --------------------------------------------------------------------------- Red step log

@dataclass
class RedStep:
    """One step of a Red run (draft contract ``red_step.schema.json``)."""

    exercise_run_id: str
    t_start: datetime
    t_end: datetime
    finding_id: str | None = None
    step: int | None = None
    technique: str | None = None
    name: str | None = None
    source_ips: frozenset[str] = frozenset()
    target_ips: frozenset[str] = frozenset()
    target_assets: frozenset[str] = frozenset()
    target_ports: frozenset[int] = frozenset()
    status: str = "success"

    @classmethod
    def from_record(cls, rec: dict[str, Any]) -> "RedStep":
        start, end = parse_time(rec.get("t_start")), parse_time(rec.get("t_end"))
        if start is None:
            raise ValueError(f"step without t_start: {rec}")
        end = end or start
        if end < start:
            raise ValueError(f"step ends before it starts: {rec}")

        def ips(*keys: str) -> frozenset[str]:
            out = set()
            for k in keys:
                v = rec.get(k)
                for item in (v if isinstance(v, list) else [v]):
                    ip = clean_ip(item) if item else None
                    if ip:
                        out.add(ip)
            return frozenset(out)

        assets = rec.get("target_asset")
        ports = rec.get("target_port")
        return cls(
            exercise_run_id=rec["exercise_run_id"], t_start=start, t_end=end, finding_id=rec.get("finding_id"),
            step=rec.get("step"), technique=rec.get("technique"), name=rec.get("name") or rec.get("action"),
            source_ips=ips("source_ip", "source_ips"), target_ips=ips("target_ip", "target_ips"),
            target_assets=frozenset(a.upper() for a in (assets if isinstance(assets, list) else [assets]) if a),
            target_ports=frozenset(int(p) for p in (ports if isinstance(ports, list) else [ports]) if p is not None),
            status=rec.get("status", "success"),
        )

    def endpoints_match(self, event: BlueEvent) -> bool:
        """Source and target of the step on either side of the event (replies count too)."""
        a, b = event.source, event.destination
        return self._pair(a, b) or self._pair(b, a)

    def _pair(self, attacker: Endpoint, victim: Endpoint) -> bool:
        if self.source_ips and attacker.ip not in self.source_ips:
            return False
        target_hit = ((not self.target_ips and not self.target_assets)
                      or (victim.ip in self.target_ips)
                      or (victim.asset_id is not None and victim.asset_id in self.target_assets))
        if not target_hit:
            return False
        if self.target_ports and victim.port is not None and victim.port not in self.target_ports:
            return False
        # A step with neither source nor target constrains nothing: never match on time alone.
        return bool(self.source_ips or self.target_ips or self.target_assets)


class StepLog:
    """Red's per-step action log, indexed by time."""

    def __init__(self, steps: Iterable[RedStep]):
        self.steps = sorted(steps, key=lambda s: s.t_start)
        self._starts = [s.t_start for s in self.steps]
        self.longest = max((s.t_end - s.t_start for s in self.steps), default=timedelta(0))
        self.runs = {s.exercise_run_id for s in self.steps}

    @classmethod
    def load(cls, *paths: str | Path) -> "StepLog":
        steps: list[RedStep] = []
        for path in paths:
            for rec in read_json_records(path, "steps"):
                if "chain" in rec:  # a Red finding whose chain steps carry times
                    for st in rec.get("chain") or []:
                        if st.get("t_start"):
                            merged = {"exercise_run_id": rec.get("exercise_run_id"),
                                      "finding_id": rec.get("finding_id"),
                                      "technique": st.get("technique") or rec.get("mitre_technique_id"),
                                      "target_asset": st.get("target") or rec.get("target_asset"), **st}
                            steps.append(RedStep.from_record(merged))
                else:
                    steps.append(RedStep.from_record(rec))
        return cls(steps)

    def candidates(self, when: datetime, slack: timedelta) -> Iterator[RedStep]:
        hi = bisect_right(self._starts, when + slack)
        lo = bisect_right(self._starts, when - slack - self.longest)
        for step in self.steps[lo:hi]:
            if step.t_start - slack <= when <= step.t_end + slack:
                yield step

    def match(self, event: BlueEvent, when: datetime, slack: timedelta,
              end: datetime | None = None) -> RedStep | None:
        """The step this event belongs to, if any; the run id must agree when both have one."""
        best = None
        times = [when] if end is None or end == when else [when, end]
        seen = set()
        for t in times:
            for step in self.candidates(t, slack):
                if id(step) in seen:
                    continue
                seen.add(id(step))
                if event.exercise_run_id and event.exercise_run_id != step.exercise_run_id:
                    continue
                if step.endpoints_match(event):
                    if best is None or step.t_start > best.t_start:
                        best = step  # the latest step that started wins on overlap
        return best


# --------------------------------------------------------------------------- run windows

@dataclass
class RunWindow:
    exercise_run_id: str
    t_open: datetime
    t_close: datetime | None


class RunWindows:
    """The orchestrator's rounds (``run.control`` messages)."""

    def __init__(self, windows: Iterable[RunWindow]):
        self.windows = sorted(windows, key=lambda w: w.t_open)

    @classmethod
    def load(cls, *paths: str | Path) -> "RunWindows":
        out = []
        for path in paths:
            for rec in read_json_records(path, "runs"):
                out.append(RunWindow(rec["exercise_run_id"], parse_time(rec["t_open"]),
                                     parse_time(rec.get("t_close"))))
        return cls(out)

    def at(self, when: datetime) -> list[RunWindow]:
        return [w for w in self.windows if w.t_open <= when and (w.t_close is None or when <= w.t_close)]

    def get(self, run_id: str) -> RunWindow | None:
        return next((w for w in self.windows if w.exercise_run_id == run_id), None)


# --------------------------------------------------------------------------- resolver

class FlowRunMap:
    """Run id per flow key, bounded so a long live run cannot grow without end."""

    def __init__(self, max_entries: int = 1_000_000):
        self.max_entries = max_entries
        self._map: OrderedDict[str, str] = OrderedDict()

    def put(self, key: str | None, run_id: str) -> None:
        if not key:
            return
        self._map[key] = run_id
        self._map.move_to_end(key)
        if len(self._map) > self.max_entries:
            self._map.popitem(last=False)

    def get(self, key: str | None) -> str | None:
        return self._map.get(key) if key else None

    def __len__(self) -> int:
        return len(self._map)


@dataclass
class RunResolver:
    steplog: StepLog | None = None
    windows: RunWindows | None = None
    fixed_run_id: str | None = None
    slack: timedelta = timedelta(seconds=5)
    flows: FlowRunMap = field(default_factory=FlowRunMap)

    def _keys(self, event: BlueEvent) -> list[str]:
        return [k for k in (event.community_id, event.flow_ref) if k]

    def resolve(self, event: BlueEvent, when: datetime, end: datetime | None = None) -> None:
        """Fill ``exercise_run_id`` and ``run_id_source`` in place, best source first."""
        keys = self._keys(event)
        if event.exercise_run_id:  # header, from the mapper
            for k in keys:
                self.flows.put(k, event.exercise_run_id)
            return
        for k in keys:
            run = self.flows.get(k)
            if run:
                event.exercise_run_id, event.run_id_source = run, "flow"
                for k2 in keys:  # link the other key too (Zeek uid to Community ID)
                    self.flows.put(k2, run)
                return
        if self.steplog is not None:
            step = self.steplog.match(event, when, self.slack, end)
            if step:
                event.exercise_run_id, event.run_id_source = step.exercise_run_id, "steplog"
                return
        if self.fixed_run_id:
            event.exercise_run_id, event.run_id_source = self.fixed_run_id, "fixed"
            return
        if self.windows is not None:
            open_runs = self.windows.at(when)
            if len(open_runs) == 1:
                event.exercise_run_id, event.run_id_source = open_runs[0].exercise_run_id, "window"
