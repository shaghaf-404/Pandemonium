"""Windows .evtx files as Wazuh alerts.

The lab ships Windows logs through the Wazuh agent, whose ``windows_eventchannel``
decoder turns each record into ``data.win.system`` and ``data.win.eventdata``
with the first letter of every field name lowered (``TargetUserName`` becomes
``targetUserName``). This reader builds the same shape straight from an
``.evtx`` file, so public Windows attack logs (EVTX-ATTACK-SAMPLES) go through
the normal Wazuh mapper and the same rules as live lab data.

Needs ``python-evtx`` (part of the ``[ml]`` extra).
"""
from __future__ import annotations

import hashlib
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Iterator

_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"


def _lower_first(name: str) -> str:
    name = name.split("}")[-1]
    return name[:1].lower() + name[1:] if name else name


def _text(el: ET.Element | None) -> str | None:
    if el is None:
        return None
    t = (el.text or "").strip()
    return t or None


def parse_record(xml: str) -> dict[str, Any] | None:
    """One EVTX record (its XML) as ``{"system": {...}, "eventdata": {...}}``."""
    try:
        root = ET.fromstring(xml)
    except ET.ParseError:
        return None
    sys_el = root.find(f"{_NS}System")
    if sys_el is None:
        return None
    system: dict[str, Any] = {}
    for child in sys_el:
        tag = _lower_first(child.tag)
        if tag == "eventID":
            system["eventID"] = _text(child)
        elif tag == "timeCreated":
            system["systemTime"] = child.get("SystemTime")
        elif tag == "provider":
            system["providerName"] = child.get("Name")
        elif tag == "execution":
            system["processID"] = child.get("ProcessID")
        elif tag == "security":
            if child.get("UserID"):
                system["userID"] = child.get("UserID")
        elif _text(child) is not None:
            system[tag] = _text(child)
    eventdata: dict[str, Any] = {}
    data_el = root.find(f"{_NS}EventData")
    if data_el is not None:
        unnamed = 0
        for d in data_el:
            name = d.get("Name")
            if name:
                value = _text(d)
                if value is not None:
                    eventdata[_lower_first(name)] = value
            elif _text(d) is not None:
                unnamed += 1
                eventdata[f"param{unnamed}"] = _text(d)
    user_el = root.find(f"{_NS}UserData")
    if user_el is not None:
        for block in user_el:
            for d in block:
                if _text(d) is not None:
                    eventdata.setdefault(_lower_first(d.tag), _text(d))
    return {"system": system, "eventdata": eventdata}


def _wazuh_time(system_time: str | None) -> str | None:
    if not system_time:
        return None
    t = system_time.replace(" ", "T")
    if not t.endswith("Z") and "+" not in t[10:]:
        t += "Z"
    return t


def record_to_wazuh(rec: dict[str, Any], *, source: str, index: int) -> dict[str, Any] | None:
    system, eventdata = rec["system"], rec["eventdata"]
    ts = _wazuh_time(system.get("systemTime"))
    if ts is None or not system.get("eventID"):
        return None
    channel = str(system.get("channel") or "")
    groups = ["windows"]
    if "sysmon" in channel.lower():
        groups.append("sysmon")
    elif channel == "Security":
        groups.append("windows_security")
    digest = hashlib.sha256(f"{source}|{index}".encode()).hexdigest()[:12]
    return {
        "timestamp": ts,
        "id": f"evtx-{digest}",
        "agent": {"id": "001", "name": system.get("computer") or "unknown"},
        "rule": {"id": "evtx", "level": 3, "description": f"{channel} event {system['eventID']}",
                 "groups": groups},
        "decoder": {"name": "windows_eventchannel"},
        "location": "EventChannel",
        "data": {"win": {"system": system, "eventdata": eventdata}},
    }


def read_evtx(path: str | Path) -> Iterator[tuple[str, dict[str, Any]]]:
    """``(raw_ref, wazuh_alert)`` for every record of an .evtx file."""
    from Evtx.Evtx import Evtx

    path = Path(path)
    with Evtx(str(path)) as log:
        for i, record in enumerate(log.records()):
            try:
                xml = record.xml()
            except Exception:  # a damaged record: skip it, keep the rest
                continue
            rec = parse_record(xml)
            if rec is None:
                continue
            alert = record_to_wazuh(rec, source=path.name, index=i)
            if alert is not None:
                yield f"{path.name}#{i}", alert
