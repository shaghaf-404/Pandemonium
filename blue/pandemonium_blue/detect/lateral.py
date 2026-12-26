"""Lateral movement as a graph of who logged on to whom (SRS M06-02).

Single-event rules cannot see an attacker who logs on from host to host: every
hop on its own is a normal session. Here each host is a node and each remote
admin session is a directed, timed edge, and two shapes raise a detection:

* **pivot**: A opened a session to B, and B then opened one to C. The two hops
  are in time order and inside one window. A may be outside the lab; B and C are
  lab hosts. Severity high.
* **fan-out**: one lab host opened sessions to many different lab hosts in a
  short time. Severity medium.

Edges come from successful logons in host logs (Wazuh: sshd, Windows 4624 network
and RDP logons), from Zeek SSH records with a successful logon, and from Zeek
connections that carried data both ways on an admin port. The last kind shows a
session, not a logon, and the explanation says which kind each hop was.

A network device has several addresses and signs its logs with its name only, so
FW-CORE, CORE-SW and CTRL-BLUE are one node each, by name. ``hosts`` in the asset
file gives the name for each address.

Known admin hosts (JUMP-01) are expected to reach everything, so they are never
the pivot or the fan-out source. The thresholds are fixed by hand, not learned.
They raised no false alarm on two days of CIC-IDS2017, but no host there could
form a chain (experiments/lateral-graph). So every detection is marked
uncertain, which stops SOAR's tiered autonomy from acting on it alone.

This is a separate detector. It adds no feature to the trained ML models and
``pandemonium-blue detect`` does not run it, so the published results stay as
they are. The live watcher runs it; for a file:

    pandemonium-blue lateral var/normalized/lab/labeled.jsonl
"""
from __future__ import annotations

import hashlib
import ipaddress
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Any, Iterable

from .sigma import iso_ts, parse_ts

WINDOW_SEC = 3600.0
FANOUT_HOSTS = 4
FANOUT_SEC = 600.0
MAX_HOPS = 6
ADMIN_ASSETS = frozenset({"JUMP-01"})
#: Devices that are one node whichever address they use (``hosts`` in the asset file names the addresses).
NETWORK_DEVICES = frozenset({"FW-CORE", "CORE-SW", "CTRL-BLUE"})
#: Port to ATT&CK technique for a remote admin session.
ADMIN_PORTS = {22: "T1021.004", 135: "T1021.003", 445: "T1021.002", 3389: "T1021.001",
               5985: "T1021.006", 5986: "T1021.006"}
#: Zeek states of a connection that was established.
ESTABLISHED = {"SF", "S1", "S2", "S3", "RSTO", "RSTR"}
_PRIVATE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
_REASON = "graph thresholds are set by hand, and no public dataset could test false alarms on a chain of hosts"


@dataclass(frozen=True)
class Session:
    """One edge: ``src`` opened a remote admin session to ``dst`` at ``t``."""

    t: float
    src: str
    dst: str
    technique: str
    basis: str              # "logon" or "connection"
    event: dict[str, Any]


def _node(ep: dict[str, Any]) -> str | None:
    device = str(ep.get("host") or "").split(".")[0].upper()
    if device in NETWORK_DEVICES:
        return device
    return ep.get("asset_id") or ep.get("ip") or ep.get("host")


def _asset(hops: list[Session]) -> str | None:
    """The asset the case is about: the last host reached, or the nearest one before it that GRC lists."""
    for h in reversed(hops):
        for end in ("destination", "source"):
            asset = (h.event.get(end) or {}).get("asset_id")
            if asset:
                return asset
    return None


def _inside(ep: dict[str, Any]) -> bool:
    if ep.get("asset_id"):
        return True
    if not ep.get("ip"):
        return bool(ep.get("host"))     # a host log names its own machine; outside hosts always come with an address
    try:
        ip = ipaddress.ip_address(ep.get("ip") or "")
    except ValueError:
        return False
    return any(ip in net for net in _PRIVATE)


def _kind(event: dict[str, Any]) -> tuple[str, str] | None:
    """(technique, basis) when the event is a remote admin session, else None."""
    cat, d = event.get("category"), event.get("details") or {}
    port = (event.get("destination") or {}).get("port")
    if cat == "auth_success":
        if d.get("event_code") not in (None, 4624):
            return None                 # Wazuh also files Kerberos tickets (4769) under logon success
        logon = str(d.get("logon_type") or "")
        if logon:                       # Windows: 3 network, 10 remote interactive; the rest are local or services
            return {"3": ("T1021.002", "logon"), "10": ("T1021.001", "logon")}.get(logon)
        return ADMIN_PORTS.get(port, "T1021.004"), "logon"
    if event.get("sensor") != "zeek":
        return None
    if cat == "ssh" and d.get("auth_success"):
        return "T1021.004", "logon"
    if cat == "flow" and port in ADMIN_PORTS and event.get("protocol") == "tcp":
        n = event.get("network") or {}
        if n.get("state") in ESTABLISHED and (n.get("bytes_out") or 0) > 0 and (n.get("bytes_in") or 0) > 0:
            return ADMIN_PORTS[port], "connection"
    return None


def sessions(events: Iterable[dict[str, Any]]) -> list[Session]:
    """The graph's edges in time order. Only sessions into lab hosts count."""
    out = []
    for e in events:
        kind = _kind(e)
        if kind is None:
            continue
        src, dst = e.get("source") or {}, e.get("destination") or {}
        a, b = _node(src), _node(dst)
        if not a or not b or a == b or not _inside(dst):
            continue
        out.append(Session(parse_ts(e["timestamp"]), a, b, kind[0], kind[1], e))
    out.sort(key=lambda s: (s.t, s.event["event_id"]))
    return out


def host_features(edges: Iterable[Session]) -> dict[str, dict[str, int]]:
    """Per host: distinct hosts it reached, distinct hosts that reached it, sessions opened."""
    reached, reached_by, opened = defaultdict(set), defaultdict(set), defaultdict(int)
    for s in edges:
        reached[s.src].add(s.dst)
        reached_by[s.dst].add(s.src)
        opened[s.src] += 1
    return {h: {"out_degree": len(reached[h]), "in_degree": len(reached_by[h]), "sessions_opened": opened[h]}
            for h in sorted(set(reached) | set(reached_by))}


def _endpoint(ep: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in ep.items() if k in ("ip", "port", "asset_id", "user", "host") and v is not None}


def _detection(name: str, title: str, severity: str, hops: list[Session], last: Session, key: str,
               explanation: dict[str, Any]) -> dict[str, Any]:
    src, dst = last.event.get("source") or {}, last.event.get("destination") or {}
    return {
        "detection_id": "det-" + hashlib.sha256(f"graph:{name}|{key}".encode()).hexdigest()[:16],
        "layer": "rule", "detector": f"graph:{name}", "rule_id": None, "rule_title": title, "severity": severity,
        "mitre_techniques": list(dict.fromkeys(h.technique for h in hops)), "tactics": ["lateral_movement"],
        "timestamp": iso_ts(hops[0].t), "t_detect": iso_ts(last.t),
        "exercise_run_id": last.event.get("exercise_run_id"), "dataset": last.event.get("dataset"),
        "source": _endpoint(src), "destination": _endpoint(dst),
        "asset_id": _asset([*hops, last]),
        "event_ids": [h.event["event_id"] for h in hops][:50], "evidence_count": len(hops),
        "explanation": {"kind": "correlation", **explanation,
                        "uncertainty": {"uncertain": True, "reasons": [_REASON]}},
    }


def _path_to(pivot: Session, arrivals: dict[str, list[Session]], window: float) -> list[Session]:
    """The hops that led to ``pivot``, oldest first, each one before the next and no host twice."""
    hops, seen = [pivot], {pivot.src, pivot.dst}
    while len(hops) < MAX_HOPS:
        first = hops[0]
        came = next((s for s in reversed(arrivals[first.src])
                     if s.t < first.t and pivot.t - s.t <= window and s.src not in seen), None)
        if came is None:
            break
        hops.insert(0, came)
        seen.add(came.src)
    return hops


def detect(events: Iterable[dict[str, Any]], *, window: float = WINDOW_SEC, fanout: int = FANOUT_HOSTS,
           fanout_sec: float = FANOUT_SEC, admin_assets: Iterable[str] = ADMIN_ASSETS) -> list[dict[str, Any]]:
    """Pivot and fan-out detections (``schemas/detection.schema.json``), in time order."""
    admin = set(admin_assets)
    arrivals: dict[str, list[Session]] = defaultdict(list)      # sessions into each host, oldest first
    recent: dict[str, deque[Session]] = defaultdict(deque)
    told_paths: dict[tuple[str, str], float] = {}
    told_fan: dict[str, float] = {}
    out = []
    for s in sessions(events):
        if s.src not in admin and _inside(s.event.get("source") or {}):
            hops = _path_to(s, arrivals, window)
            edge = (s.src, s.dst)
            if len(hops) > 1 and s.t - told_paths.get(edge, float("-inf")) > window:
                told_paths[edge] = s.t
                path = [hops[0].src] + [h.dst for h in hops]
                out.append(_detection(
                    "pivot", "Lateral movement: a host was logged on to, then opened its own session onward",
                    "high", hops, s, f"{s.src}|{s.dst}|{s.event['event_id']}",
                    {"type": "graph_path", "group": {"path": " -> ".join(path)}, "count": len(hops), "threshold": 2,
                     "timespan_sec": window,
                     "matched": {"path": path, "hops": [{"from": h.src, "to": h.dst, "at": iso_ts(h.t),
                                                         "technique": h.technique, "basis": h.basis} for h in hops]}}))
            q = recent[s.src]
            q.append(s)
            while s.t - q[0].t > fanout_sec:
                q.popleft()
            targets = list(dict.fromkeys(h.dst for h in q))
            if len(targets) >= fanout and s.t - told_fan.get(s.src, float("-inf")) > fanout_sec:
                told_fan[s.src] = s.t
                out.append(_detection(
                    "fan_out", "Lateral movement: one host opened admin sessions to many hosts",
                    "medium", list(q), s, f"{s.src}|{s.event['event_id']}",
                    {"type": "graph_fan_out", "group": {"source": s.src}, "count": len(targets), "threshold": fanout,
                     "timespan_sec": fanout_sec, "matched": {"hosts": targets}}))
        arrivals[s.dst].append(s)
    return out
