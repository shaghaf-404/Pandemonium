"""Three multi-stage attack chains, one per area: network, Linux and Windows/AD.

Each chain is one drill (see :mod:`.drill`) whose incident holds several
detections, one per stage, each with its own ATT&CK technique and explanation:

* ``network``: an outside attacker scans WEB-01, looks for exposed paths, then
  sends SQL injection. Runs live in the Docker lab.
* ``linux``: an implant starts on the Linux host WS-01, calls home, then scans
  the servers VLAN. Runs live in the Docker lab.
* ``windows``: remote execution through WMI, an LSASS memory dump, then DCSync.
  The lab has no Windows machine, so this chain **replays recorded Windows
  attack logs** (EVTX-ATTACK-SAMPLES) through the lab path: Wazuh alert shape,
  Wazuh mapper, Sigma rules. The recordings come from two machines, so the
  chain is composed, not one intrusion. The account in the recording is
  ``Administrator``, which SOAR never disables; the response is shown on the
  lab account ``jdoe`` of the directory stand-in DC-01.

The network and Linux stages use the drills' small pattern checks, not the
Sigma rules; the Windows stages use the Sigma rules themselves.
"""
from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

from .drill import (ATTACKER, DC, WEB, WS01, Drill, _attack_implant, _attack_sweep, _attack_web, _det, _ev_conntrack,
                    _ev_implant, _ev_web)
from .store import now

LAB_USER = "jdoe"
SAMPLES_ENV = "PANDEMONIUM_EVTX_SAMPLES"   # another folder of recordings, set by `soar drill --samples`
#: Recording -> rules expected in it. The first file holds two stages of one real run.
RECORDINGS = ("sysmon_10_1_memdump_comsvcs_minidump.evtx", "CA_DCSync_4662.evtx")
SQLI = re.compile(r"(%27|UNION|SELECT)", re.I)
PROBE = re.compile(r"(\.git|/admin)", re.I)


def _ports(events: list[dict[str, Any]]) -> set[tuple[str, int]]:
    return {(e["destination"]["ip"], e["destination"].get("port")) for e in events}


# --------------------------------------------------------------------------- network


def _attack_network() -> None:
    _attack_sweep("attacker", [WEB])()
    _attack_web()


def _ev_network(since: str) -> list[dict[str, Any]]:
    return _ev_conntrack("web", ATTACKER)(since) + _ev_web(since)


def _d_network(ev: list[dict[str, Any]]) -> list[dict[str, Any]]:
    flows = [e for e in ev if e["category"] == "flow" and e["source"]["ip"] == ATTACKER]
    web = [e for e in ev if e["category"] == "web" and e["source"]["ip"] == ATTACKER]
    probes = [e for e in web if PROBE.search(e["details"]["url"])]
    sqli = [e for e in web if SQLI.search(e["details"]["url"])]
    n = len(_ports(flows))
    out = _det("Port scan of a DMZ server", "T1046", flows, ATTACKER, WEB, "medium",
               why=f"{n} different ports tried on one host") if n >= 5 else []
    out += _det("Search for exposed web paths", "T1595.003", probes, ATTACKER, WEB, "medium",
                why="requests for " + ", ".join(sorted({e["details"]["url"] for e in probes})))
    return out + _det("SQL injection in web requests", "T1190", sqli, ATTACKER, WEB,
                      why=f"{len(sqli)} URLs carry SQL syntax")


# --------------------------------------------------------------------------- Linux


def _attack_linux() -> None:
    _attack_implant()
    _attack_sweep("ws01", [DC, WEB])()


def _d_linux(ev: list[dict[str, Any]]) -> list[dict[str, Any]]:
    proc = [e for e in ev if e["category"] == "process"]
    flows = [e for e in ev if e["category"] == "flow"]
    home = [e for e in flows if (e["destination"]["ip"], e["destination"]["port"]) == (WEB, 80)]
    n = len(_ports(flows))
    out = _det("Unknown process on a Linux host", "T1059.004", proc, WS01, None,
               why="process 'beacon' is not in the host baseline")
    if proc and len(home) >= 3:
        out += _det("Repeated check-ins over HTTP", "T1071.001", home, WS01, WEB, why=f"{len(home)} connections to {WEB}:80")
    if n >= 6:
        out += _det("Inside host scans the servers", "T1046", flows, WS01, None, why=f"{n} host and port pairs")
    return out


# --------------------------------------------------------------------------- Windows / AD (recorded)


def recordings(folder: Path | None = None) -> list[Path]:
    from ..detect.winlogs import SAMPLES_DIR, SOURCE

    root, out = Path(folder or os.environ.get(SAMPLES_ENV) or SAMPLES_DIR), []
    for name in RECORDINGS:
        hit = next(iter(sorted(root.rglob(name))), None) if root.exists() else None
        if hit is None:
            raise FileNotFoundError(f"{name} not found under {root}; run: git clone --depth 1 {SOURCE} {root}")
        out.append(hit)
    return out


def _ev_windows(since: str) -> list[dict[str, Any]]:
    from ..collect.evtx import read_evtx
    from ..normalize import MappingError, map_wazuh

    out = []
    for path in recordings():
        for ref, alert in read_evtx(path):
            try:
                event = map_wazuh(alert, ref).event.to_dict()
            except MappingError:
                continue
            out.append(event)
    return out


def _d_windows(ev: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The Sigma rules on the recorded events, one detection per rule, in attack order."""
    from ..detect.ruletest import SIGMA_DIR
    from ..detect.sigma import Detector, RuleSet

    det = Detector(RuleSet.load(SIGMA_DIR), track_flows=False)
    first: dict[str, dict[str, Any]] = {}
    for event in ev:
        for d in det.process(event):
            seen = first.setdefault(d["rule_id"], {**d, "event_ids": []})
            seen["event_ids"] = sorted(set(seen["event_ids"]) | set(d["event_ids"]))
    for d in first.values():
        # The recording is years old: Blue's clock starts when the replay does. The event keeps its own time.
        d["t_detect"] = now()
        d["explanation"] = {**(d.get("explanation") or {}), "note": "recorded Windows log, replayed"}
    order = ["T1047", "T1003.001", "T1003.006"]
    return sorted(first.values(), key=lambda d: min((order.index(t) for t in d["mitre_techniques"] if t in order), default=9))


CHAINS = {
    "chain-network": Drill("chain-network", "network", "block_ip_edge", "T1190",
                           "Port scan, path search and SQL injection on WEB-01", _attack_network, _ev_network, _d_network,
                           {}, ("web", ATTACKER)),
    "chain-linux": Drill("chain-linux", "linux", "kill_process_isolate_endpoint", "T1059.004",
                         "Implant, check-ins and internal scan from the Linux host WS-01", _attack_linux, _ev_implant,
                         _d_linux, {"asset_id": "WS-01", "asset_criticality": "medium"}, ("ws01", WS01)),
    "chain-windows": Drill("chain-windows", "windows", "disable_ad_account", "T1003.006",
                           "Replay of recorded Windows logs: WMI execution, LSASS dump and DCSync",
                           lambda: None, _ev_windows, _d_windows,
                           {"asset_id": "DC-01", "asset_criticality": "critical", "user": LAB_USER, "readdressed": True,
                            "t_attack_start": None}),   # a replay has no attack start, so no MTTD is reported
}
