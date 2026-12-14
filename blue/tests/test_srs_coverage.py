"""SRS v2.0 coverage that sits between the sensors and the rules.

* M05-02/M05-03: the Wazuh mapper carries the fields the new Windows
  (registry, WMI) and Linux (sudo) rules match on, and a raw alert reaches
  the rule end to end.
* M06-01: Zeek's ARP spoofing script (docker test) raises the notice the
  ``net_arp_spoofing`` rule fires on, and stays quiet on ordinary ARP.
* M01-03: X-Attack-Stage is read from Suricata, Zeek and Wazuh records.
"""
from __future__ import annotations

import json
import shutil
import struct
import subprocess
from pathlib import Path

import pytest

from pandemonium_blue.detect import ruletest
from pandemonium_blue.detect.sigma import Detector, RuleSet
from pandemonium_blue.normalize import map_wazuh
from pandemonium_blue.normalize.mappers import map_suricata, map_zeek

BLUE = Path(__file__).resolve().parents[1]
ZEEK_IMAGE = "zeek/zeek:8.0.12"


import yaml

_STEMS = {"sigma:" + doc["id"]: f.stem for f in ruletest.rule_files()
          for doc in yaml.safe_load_all(f.read_text(encoding="utf-8")) if isinstance(doc, dict) and doc.get("id")}


def _fired(event) -> set[str]:
    """Rule file names that fire on one event."""
    det = Detector(RuleSet.load(ruletest.SIGMA_DIR))
    ev = event.to_dict() if hasattr(event, "to_dict") else event
    return {_STEMS.get(d["detector"], d["detector"]) for d in det.run([ev])}


def _win(event_id: int, channel: str, **eventdata) -> dict:
    return {"timestamp": "2026-12-14T10:00:00.000+0000", "id": "1", "agent": {"id": "004", "name": "WS-01"},
            "rule": {"id": "61615", "level": 5, "description": "Sysmon event", "groups": ["windows", "sysmon"]},
            "decoder": {"name": "windows_eventchannel"}, "location": "EventChannel",
            "data": {"win": {"system": {"eventID": str(event_id), "channel": channel}, "eventdata": eventdata}}}


def test_registry_run_key_alert_reaches_the_rule():
    alert = _win(13, "Microsoft-Windows-Sysmon/Operational", image="C:\\Users\\Public\\a.exe",
                 targetObject="HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\updater",
                 details="c:\\windows\\tasks\\taskhost.exe")
    ev = map_wazuh(alert, "t:1").event
    assert ev.details["target_object"].endswith("\\Run\\updater") and ev.details["reg_value"]
    assert "win_registry_run_persistence" in _fired(ev)


def test_wmi_consumer_alert_reaches_the_rule():
    alert = _win(20, "Microsoft-Windows-Sysmon/Operational", operation="Created", type="Command Line",
                 name='"Updater"', destination="cmd.exe /c C:\\Users\\Public\\b.exe")
    ev = map_wazuh(alert, "t:2").event
    assert ev.details["wmi_operation"] == "Created" and ev.details["wmi_destination"].startswith("cmd.exe")
    assert "win_wmi_event_subscription" in _fired(ev)


def test_sudo_root_shell_from_auth_log_reaches_the_rule():
    alert = {"timestamp": "2026-12-14T10:00:00.000+0000", "id": "2", "agent": {"id": "006", "name": "APP-01", "ip": "10.10.30.20"},
             "rule": {"id": "5402", "level": 3, "description": "Successful sudo to ROOT executed.", "groups": ["syslog", "sudo"]},
             "decoder": {"name": "sudo"}, "location": "/var/log/auth.log",
             "data": {"srcuser": "webadmin", "dstuser": "root", "tty": "pts/0", "pwd": "/home/webadmin", "command": "/bin/bash"},
             "full_log": "Dec 14 10:00:00 app-01 sudo: webadmin : TTY=pts/0 ; PWD=/home/webadmin ; USER=root ; COMMAND=/bin/bash"}
    ev = map_wazuh(alert, "t:3").event
    assert (ev.details["command"], ev.destination.user, ev.details["decoder"]) == ("/bin/bash", "root", "sudo")
    assert "lin_sudo_escalation" in _fired(ev)


# ---------------------------------------------------------------------- X-Attack-Stage (M01-03)

def test_attack_stage_from_suricata_headers():
    rec = {"timestamp": "2026-12-14T10:00:00.000000+0000", "event_type": "http", "src_ip": "203.0.113.10",
           "src_port": 40000, "dest_ip": "172.16.10.10", "dest_port": 80, "proto": "TCP",
           "http": {"hostname": "web-01", "url": "/", "http_method": "GET",
                    "request_headers": [{"name": "X-Exercise-Run-Id", "value": "run-0042"},
                                        {"name": "X-Attack-Stage", "value": "Initial-Access"}]}}
    ev = map_suricata(rec, "eve:1").event
    assert (ev.exercise_run_id, ev.attack_stage) == ("run-0042", "initial-access")


def test_attack_stage_from_zeek_http_log_and_junk_is_dropped():
    base = {"_path": "http", "ts": "2026-12-14T10:00:00.000000Z", "uid": "C1", "id.orig_h": "203.0.113.10",
            "id.orig_p": 40000, "id.resp_h": "172.16.10.10", "id.resp_p": 80, "method": "GET", "uri": "/",
            "exercise_run_id": "run-0042"}
    assert map_zeek({**base, "attack_stage": "recon"}, "http:1").event.attack_stage == "recon"
    assert map_zeek({**base, "attack_stage": "x; rm -rf /"}, "http:2").event.attack_stage is None


def test_attack_stage_from_wazuh_full_log():
    alert = {"timestamp": "2026-12-14T10:00:00.000+0000", "id": "3", "agent": {"id": "004", "name": "WEB-01"},
             "rule": {"id": "31101", "level": 5, "description": "Web server 400 error code.", "groups": ["web"]},
             "decoder": {"name": "web-accesslog"}, "data": {"srcip": "203.0.113.10"},
             "full_log": "GET / HTTP/1.1\r\nX-Exercise-Run-Id: run-0042\r\nX-Attack-Stage: exploit\r\n"}
    ev = map_wazuh(alert, "t:4").event
    assert (ev.exercise_run_id, ev.attack_stage) == ("run-0042", "exploit")


# ---------------------------------------------------------------------- ARP spoofing in real Zeek (M06-01)

def _arp(op, sha, spa, tha, tpa, dst):
    mac = lambda s: bytes(int(x, 16) for x in s.split(":"))
    ip = lambda s: bytes(int(x) for x in s.split("."))
    frame = mac(dst) + mac(sha) + b"\x08\x06" + struct.pack("!HHBBH", 1, 0x0800, 6, 4, op) + mac(sha) + ip(spa) + mac(tha) + ip(tpa)
    return frame + b"\x00" * (60 - len(frame))


def _write_pcap(path: Path, attack: bool) -> None:
    gw, gwmac, vic, vicmac, evil = "10.10.20.1", "52:54:00:aa:00:01", "10.10.20.21", "52:54:00:aa:00:21", "52:54:00:66:66:66"
    frames = [_arp(1, vicmac, vic, "00:00:00:00:00:00", gw, "ff:ff:ff:ff:ff:ff"), _arp(2, gwmac, gw, vicmac, vic, vicmac)]
    if attack:
        frames += [_arp(2, evil, gw, vicmac, vic, vicmac) for _ in range(5)]
    else:
        frames += [_arp(2, gwmac, gw, vicmac, vic, vicmac), _arp(1, gwmac, gw, "00:00:00:00:00:00", gw, "ff:ff:ff:ff:ff:ff")]
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for i, fr in enumerate(frames):
            f.write(struct.pack("<IIII", 1765700000 + i, 0, len(fr), len(fr)) + fr)


@pytest.mark.docker
@pytest.mark.parametrize("attack", [True, False])
def test_zeek_arp_spoof_script_end_to_end(tmp_path, attack):
    if not shutil.which("docker"):
        pytest.skip("docker not installed")
    _write_pcap(tmp_path / "arp.pcap", attack)
    site = BLUE / "configs" / "zeek" / "site"
    p = subprocess.run(["docker", "run", "--rm", "-v", f"{tmp_path}:/data", "-v", f"{site}:/opt/site:ro", "-w", "/data",
                        ZEEK_IMAGE, "zeek", "-C", "-r", "/data/arp.pcap", "/opt/site/pandemonium.zeek"],
                       capture_output=True, text=True, timeout=180)
    assert p.returncode == 0, p.stderr[-800:]
    notices = [json.loads(x) for x in (tmp_path / "notice.log").read_text().splitlines()] if (tmp_path / "notice.log").exists() else []
    spoof = [n for n in notices if n["note"] == "ARPWatch::ARP_Spoof"]
    assert len(spoof) == (1 if attack else 0)
    fired = set()
    for i, n in enumerate(notices):
        fired |= _fired(map_zeek(n, f"notice.log:{i}").event)
    assert ("net_arp_spoofing" in fired) is attack


# ---------------------------------------------------------------------- SRS canonical schema (M05-04)

def test_srs_export_validates_against_the_frozen_schema(tmp_path):
    jsonschema = pytest.importorskip("jsonschema")
    from pandemonium_blue.normalize import srs
    schema = json.loads((BLUE / "schemas" / "srs_event.schema.json").read_text())
    raw = tmp_path / "alerts.json"
    alert = {"timestamp": "2026-12-14T10:00:00.000+0000", "id": "2", "agent": {"id": "006", "name": "APP-01", "ip": "10.10.30.20"},
             "rule": {"id": "5402", "level": 3, "description": "Successful sudo to ROOT executed.", "groups": ["syslog", "sudo"]},
             "decoder": {"name": "sudo"}, "data": {"srcuser": "webadmin", "dstuser": "root", "command": "/bin/bash"}}
    raw.write_text(json.dumps(alert) + "\n")
    ev = map_wazuh(alert, f"{raw.as_posix()}:1").event.to_dict()
    out = srs.to_srs(ev, srs.RawLines())
    jsonschema.Draft7Validator(schema).validate(out)
    assert (out["user"], out["process"], out["raw_log_kind"]) == ("root", "/bin/bash", "original")
    assert json.loads(out["raw_log"])["id"] == "2"
    for f in ("timestamp_utc", "src_ip", "dst_ip", "host_id", "user", "process", "mitre_hint", "raw_log"):
        assert f in out
    # the bundled rule test events, every sensor, all map and validate
    for f in ruletest.rule_files():
        spec = yaml.safe_load(ruletest.test_path_for(f).read_text(encoding="utf-8"))
        for case in spec.get("positive", []):
            e = {"event_id": "evt-0123456789abcdef", "timestamp": "2026-12-14T10:00:00Z", "raw_ref": "rule-test:1",
                 "category": "test", **case["event"]}
            e.setdefault("sensor", "wazuh")
            jsonschema.Draft7Validator(schema).validate(srs.to_srs(e))
