"""The lateral movement graph (SRS M06-02): scripted sessions, no trained model and no lab needed."""
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from pandemonium_blue.cli import main
from pandemonium_blue.detect import lateral
from pandemonium_blue.normalize import AssetInventory, Normalizer
from pandemonium_blue.soar import abuse, autonomy, watch
from pandemonium_blue.soar.engine import SoarError

BLUE = Path(__file__).resolve().parents[1]
T0 = datetime(2026, 12, 8, 10, 0, 0, tzinfo=timezone.utc)
WS1, WS2, APP, DC, JUMP = "10.10.20.21", "10.10.20.22", "10.10.30.20", "10.10.30.10", "10.10.99.10"
RED = "203.0.113.10"


def _events(records):
    norm = Normalizer(assets=AssetInventory.load(BLUE / "configs" / "assets" / "lab-assets.json"),
                      now=lambda: T0 + timedelta(hours=9))
    return [norm.process(c, f"t:{i}", r).to_dict() for i, (c, r) in enumerate(records)]


def _conn(sec, src, dst, port, state="SF", n=0, bytes_in=900):
    return "zeek", {"_path": "conn", "ts": T0.timestamp() + sec, "uid": f"C{sec}{port}{n}", "id.orig_h": src, "id.orig_p": 40000 + n,
                    "id.resp_h": dst, "id.resp_p": port, "proto": "tcp", "duration": 2.0, "orig_bytes": 500,
                    "resp_bytes": bytes_in, "conn_state": state}


def _sshd(sec, src, host, ip):
    t = T0 + timedelta(seconds=sec)
    return "wazuh", {"timestamp": t.strftime("%Y-%m-%dT%H:%M:%S.000+0000"), "id": f"1.{sec}",
                     "rule": {"id": "5715", "level": 3, "description": "sshd: authentication success.",
                              "groups": ["syslog", "sshd", "authentication_success"]},
                     "agent": {"id": "004", "name": host, "ip": ip}, "data": {"srcip": src, "dstuser": "svc"},
                     "decoder": {"name": "sshd"}, "location": "/var/log/auth.log"}


def _logon(sec, src, logon_type, code="4624"):
    host, rec = _sshd(sec, src, "dc-01", DC)
    rec["data"] = {"win": {"system": {"eventID": code},
                           "eventdata": {"logonType": logon_type, "ipAddress": src, "targetUserName": "jdoe"}}}
    rec["decoder"] = {"name": "windows_eventchannel"}
    return host, rec


def test_two_hops_in_order_are_a_pivot_with_the_path_as_explanation():
    ev = _events([_sshd(0, RED, "ws-01", WS1), _conn(120, WS1, APP, 22), _logon(300, APP, "3")])
    found = lateral.detect(ev)
    assert [d["explanation"]["matched"]["path"] for d in found] == [[RED, "WS-01", "APP-01"],
                                                                   [RED, "WS-01", "APP-01", "DC-01"]]
    last = found[-1]
    assert last["severity"] == "high" and last["source"]["ip"] == APP and last["asset_id"] == "DC-01"
    assert last["mitre_techniques"] == ["T1021.004", "T1021.002"]
    assert [h["basis"] for h in last["explanation"]["matched"]["hops"]] == ["logon", "connection", "logon"]
    assert last["event_ids"] == [e["event_id"] for e in ev]


def test_detections_match_the_schema():
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads((BLUE / "schemas" / "detection.schema.json").read_text(encoding="utf-8"))
    ev = _events([_conn(0, WS1, APP, 22), _conn(60, APP, DC, 445)]
                 + [_conn(100 + i, WS2, f"10.10.30.{50 + i}", 445) for i in range(4)])
    found = lateral.detect(ev)
    assert {d["detector"] for d in found} == {"graph:pivot", "graph:fan_out"}
    for d in found:
        jsonschema.Draft7Validator(schema).validate(d)


@pytest.mark.parametrize("records", [
    [_conn(60, WS1, APP, 22), _conn(0, APP, DC, 445)],                      # onward session came first
    [_conn(0, WS1, APP, 22), _conn(7200, APP, DC, 445)],                    # too far apart
    [_conn(0, WS1, APP, 22), _conn(60, APP, WS1, 22)],                      # an answer, not a third host
    [_conn(0, WS1, JUMP, 22), _conn(60, JUMP, DC, 3389)],                   # the jump host's job
    [_conn(0, WS1, DC, 445), _conn(5, WS2, DC, 445), _conn(9, WS1, APP, 443)],   # daily file and web traffic
    [_conn(0, WS1, APP, 22), _conn(60, APP, DC, 445, state="S0", bytes_in=0)],   # nobody answered
    [_logon(0, WS1, "5"), _conn(60, DC, APP, 445)],                         # a service logon is not remote
    [_conn(0, WS1, APP, 22), _conn(60, APP, RED, 22)],                      # leaves the lab: other rules cover it
], ids=["order", "window", "reply", "jump", "normal", "refused", "service", "outbound"])
def test_normal_shapes_stay_quiet(records):
    assert lateral.detect(_events(records)) == []


def _device(sec, src, host):
    """A device's sign-in line over syslog: its name is there, its address is not."""
    _, rec = _sshd(sec, src, host, None)
    rec.update(agent={"id": "000", "name": "wazuh.manager"}, manager={"name": "wazuh.manager"}, location="172.25.0.1",
               predecoder={"hostname": host, "program_name": "sshd"})
    return "wazuh", rec


@pytest.mark.parametrize("second", [_device(90, "10.10.99.4", "ctrl-blue"), _conn(90, "192.168.100.34", "10.10.40.30", 22)],
                         ids=["syslog", "zeek"])
def test_a_chain_through_a_switch_is_one_path(second):
    d, = lateral.detect(_events([_device(0, WS1, "core-sw"), second]))
    assert d["explanation"]["matched"]["path"] == ["WS-01", "CORE-SW", "CTRL-BLUE"]
    assert d["severity"] == "high" and d["asset_id"] == "WS-01"      # GRC lists no network device


def test_a_device_is_one_node_whichever_address_it_uses():
    ev = _events([_conn(0, WS1, "10.10.99.1", 22), _conn(60, "10.10.30.1", DC, 445)])
    d, = lateral.detect(ev)
    assert d["explanation"]["matched"]["path"] == ["WS-01", "FW-CORE", "DC-01"] and d["asset_id"] == "DC-01"
    moves = _events([_conn(0, "10.10.20.1", "10.10.99.1", 22)])
    assert lateral.sessions(moves) == []                             # the device talking to itself


def test_an_admin_on_the_jump_host_may_use_the_switch():
    assert lateral.detect(_events([_device(0, JUMP, "core-sw"), _device(60, JUMP, "ctrl-blue")])) == []


def test_soar_refuses_to_isolate_a_network_device(tmp_path, monkeypatch):
    monkeypatch.setenv("FORTIGATE_TOKEN", "test-token-not-real")
    soar, _ = abuse._soar(tmp_path)
    recs = [_device(0, WS1, "core-sw"), _device(90, "10.10.99.4", "ctrl-blue")]
    w = watch.Watcher(soar, lambda since: [(c, f"r{i}", r) for i, (c, r) in enumerate(recs)], env="lab", window=3600,
                      clock=lambda: T0.timestamp() + 600, log=lambda m: None)
    assert w.poll()["opened"] == 1
    case = soar.store.cases()[0]
    assert case["facts"]["asset_id"] == "WS-01"
    with pytest.raises(SoarError, match="protected"):
        soar.propose(case["case_id"], "isolate_host_core")


def test_a_kerberos_ticket_is_not_a_logon():
    ev = _events([_logon(0, WS1, None, code="4769"), _logon(5, WS1, "3")])
    assert [e["category"] for e in ev] == ["auth_success"] * 2
    assert [s.event["event_id"] for s in lateral.sessions(ev)] == [ev[1]["event_id"]]


def test_fan_out_counts_hosts_not_sessions():
    same = _events([_conn(i, WS1, DC, 445, n=i) for i in range(9)])
    assert lateral.detect(same) == []
    many = _events([_conn(i, WS1, f"10.10.30.{50 + i}", 445) for i in range(4)])
    d, = lateral.detect(many)
    assert d["severity"] == "medium" and d["explanation"]["count"] == 4
    slow = _events([_conn(i * 900, WS1, f"10.10.30.{50 + i}", 445) for i in range(4)])
    assert lateral.detect(slow) == []


def test_host_features():
    f = lateral.host_features(lateral.sessions(_events([_conn(0, WS1, APP, 22), _conn(5, WS2, APP, 22),
                                                        _conn(9, APP, DC, 445)])))
    assert f["APP-01"] == {"out_degree": 1, "in_degree": 2, "sessions_opened": 1}


def test_watcher_opens_one_case_and_a_person_decides(tmp_path, monkeypatch):
    monkeypatch.setenv("FORTIGATE_TOKEN", "test-token-not-real")
    soar, _ = abuse._soar(tmp_path)
    recs = [_sshd(0, RED, "app-01", APP), _sshd(120, APP, "ws-01", WS1)]
    w = watch.Watcher(soar, lambda since: [(c, f"r{i}", r) for i, (c, r) in enumerate(recs)], env="lab", window=3600,
                      clock=lambda: T0.timestamp() + 600, log=lambda m: None)
    assert w.poll()["opened"] == 1
    assert w.poll()["opened"] == 0                      # the same graph does not open it again
    case = soar.store.cases()[0]
    assert case["facts"]["source_ip"] == APP and case["facts"]["asset_id"] == "WS-01"
    assert soar.store.actions() == []
    verdict = autonomy.decide(soar, case["case_id"], w.detect())
    assert not verdict["auto"] and any("uncertain" in r for r in verdict["reasons"])


def test_cli_prints_the_path(tmp_path, capsys):
    f = tmp_path / "events.jsonl"
    f.write_text("".join(json.dumps(e) + "\n" for e in _events([_conn(0, WS1, APP, 22), _conn(60, APP, DC, 445)])),
                 encoding="utf-8")
    assert main(["lateral", str(f), "--out", str(tmp_path / "d.jsonl")]) == 0
    assert "WS-01 -> APP-01 -> DC-01" in capsys.readouterr().out
    assert len((tmp_path / "d.jsonl").read_text(encoding="utf-8").splitlines()) == 1
