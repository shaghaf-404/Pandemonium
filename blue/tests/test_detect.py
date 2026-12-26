"""Phase 3: the Sigma engine, every bundled rule's test cases, rule metadata and honeytokens."""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
import yaml

from pandemonium_blue.detect import deception, ruletest
from pandemonium_blue.detect.runner import run_detection
from pandemonium_blue.detect.sigma import Detector, RuleSet, SigmaError
from pandemonium_blue.normalize import map_wazuh
from pandemonium_blue.normalize.validate import validate_event

BLUE = Path(__file__).resolve().parents[1]
DETECTION_SCHEMA = BLUE / "schemas" / "detection.schema.json"


def _rules(tmp_path: Path, text: str) -> RuleSet:
    (tmp_path / "r.yml").write_text(text, encoding="utf-8")
    return RuleSet.load(tmp_path)


def _event(**over):
    e = ruletest.build_events("t", {"event": over})[0]
    return e


RULE = """
title: Test rule
id: 11111111-1111-1111-1111-111111111111
status: test
level: medium
tags: [attack.t1190, attack.initial_access]
logsource: {product: pandemonium, service: zeek, category: http}
detection:
  sel:
    details.url|contains|all: [union, select]
  ua:
    details.user_agent|re|i: '^curl/'
  filter:
    source.ip|cidr: 10.0.0.0/8
  condition: (sel or ua) and not filter
"""


def test_modifiers_and_condition(tmp_path):
    rs = _rules(tmp_path, RULE)
    rule = rs.rules[0]
    assert rule.techniques == ["T1190"] and rule.tactics == ["initial_access"]
    hit = _event(category="http", details={"url": "/a?q=UNION+all+SELECT"}, source={"ip": "203.0.113.9"})
    assert rule.applies(hit) and rule.matches(hit)
    assert rule.matches(_event(category="http", details={"user_agent": "Curl/8.0"}))
    assert not rule.matches(_event(category="http", details={"url": "/a?q=union"}))
    assert not rule.matches(_event(category="http", details={"url": "/?union select"}, source={"ip": "10.1.2.3"}))
    assert not rule.applies(_event(category="flow"))


def test_bad_rules_are_rejected(tmp_path):
    with pytest.raises(SigmaError):
        _rules(tmp_path, RULE.replace("condition: (sel or ua) and not filter", "condition: sel | count() > 5"))
    with pytest.raises(SigmaError):
        _rules(tmp_path, RULE.replace("|contains|all", "|sounds_like"))
    with pytest.raises(SigmaError):
        _rules(tmp_path, RULE.replace("level: medium", "level: dire"))


CORR = """
title: Failed connection
id: 22222222-2222-2222-2222-222222222222
name: failed_conn
status: test
level: low
logsource: {product: pandemonium, service: zeek, category: flow}
detection:
  sel:
    network.conn_state: [S0, REJ]
  condition: sel
---
title: Many ports
id: 33333333-3333-3333-3333-333333333333
status: test
level: high
tags: [attack.t1046]
correlation:
  type: value_count
  rules: [failed_conn]
  group-by: [source.ip]
  timespan: 1m
  condition: {field: destination.port, gte: 10}
"""


def test_correlation_value_count_window(tmp_path):
    rs = _rules(tmp_path, CORR)
    assert not rs.rules[0].generate  # a building block only
    scan = [_event(network={"conn_state": "S0"}, destination={"ip": "10.20.0.10", "port": 1000 + i},
                   timestamp=f"2026-01-01T10:00:{i * 3:02d}Z") for i in range(12)]
    slow = [_event(network={"conn_state": "S0"}, destination={"ip": "10.20.0.10", "port": 1000 + i},
                   timestamp=f"2026-01-01T10:{i * 2:02d}:00Z") for i in range(12)]
    for events, want in ((scan, 1), (slow, 0)):
        det = Detector(rs)
        out = [d for e in events for d in det.process(e)] + det.finish()
        assert len(out) == want
    det = Detector(rs)
    for e in scan:
        det.process(e)
    d = det.finish()[0]
    assert d["layer"] == "rule" and d["explanation"]["kind"] == "correlation" and d["mitre_techniques"] == ["T1046"] and d["evidence_count"] == 12


def test_every_bundled_rule_passes_its_tests():
    results = ruletest.run_all()
    failed = [f"{r.rule_file} {r.kind} {r.name}: fired {r.fired}" for r in results if not r.ok]
    assert not failed, "\n".join(failed)
    assert len(results) >= 150


def test_every_rule_file_has_a_test_with_both_kinds():
    for f in ruletest.rule_files():
        spec = yaml.safe_load(ruletest.test_path_for(f).read_text(encoding="utf-8"))
        assert spec.get("positive") and spec.get("negative"), f.name


def test_bundled_rule_metadata():
    rs = RuleSet.load(ruletest.SIGMA_DIR)
    detecting = [r for r in rs.rules if r.generate] + list(rs.correlations)
    assert len(detecting) >= 40
    ids = [r.id for r in [*rs.rules, *rs.correlations]]
    assert len(ids) == len(set(ids))
    for r in detecting:
        assert re.fullmatch(r"[0-9a-f-]{36}", r.id), r.title
        assert r.techniques, f"{r.title} has no ATT&CK technique tag"
        assert r.level in ("low", "medium", "high", "critical"), r.title


def test_rule_test_events_are_valid_blue_events():
    for f in ruletest.rule_files():
        spec = yaml.safe_load(ruletest.test_path_for(f).read_text(encoding="utf-8"))
        for kind in ("positive", "negative"):
            for case in spec.get(kind) or []:
                for e in ruletest.build_events(f.stem, case)[:3]:
                    assert not validate_event(e), (f.name, case.get("name"), validate_event(e))


def test_runner_writes_detections_matching_schema(tmp_path):
    jsonschema = pytest.importorskip("jsonschema")
    events = ruletest.build_events("x", {"events": [
        {"category": "http", "details": {"url": "/login.php?user=admin%27%20or%20%271%27=%271"}},
        {"category": "flow"},
    ]})
    src = tmp_path / "labeled.jsonl"
    src.write_text("".join(json.dumps(e) + "\n" for e in events), encoding="utf-8")
    summary = run_detection(src, tmp_path / "out", quiet=True)
    assert summary["events"] == 2 and summary["detections"] >= 1
    schema = json.loads(DETECTION_SCHEMA.read_text(encoding="utf-8"))
    for line in (tmp_path / "out" / "detections.jsonl").read_text(encoding="utf-8").splitlines():
        jsonschema.validate(json.loads(line), schema)
    assert (tmp_path / "out" / "flagged.jsonl").is_file()


def test_honeytokens_agree_with_their_rules():
    tokens = deception.load()
    assert {t.kind for t in tokens} >= {"ad_service_account", "ad_user", "canary_file", "api_key", "dns_name"}
    rs = RuleSet.load(ruletest.SIGMA_DIR)
    for t in tokens:
        rule_path = ruletest.SIGMA_DIR / t.rule
        assert rule_path.is_file(), t.rule
        assert t.identifier in rule_path.read_text(encoding="utf-8"), (t.id, t.identifier)
        assert any(r.layer == "deception" for r in rs.rules
                   if Path(r.path.split("#")[0]).resolve() == rule_path.resolve()), t.rule
    canary = next(t for t in tokens if t.kind == "canary_file")
    auditd = (BLUE / "configs" / "auditd" / "pandemonium.rules").read_text(encoding="utf-8")
    assert f"-w {canary.attrs['path']} " in auditd and f"-k {canary.attrs['audit_key']}" in auditd


def test_deception_render_writes_fresh_kit(tmp_path):
    a = deception.render(tmp_path / "a")
    b = deception.render(tmp_path / "b")
    assert a["generated_api_key"].startswith("pdm_live_") and a["generated_api_key"] != b["generated_api_key"]
    ps = (tmp_path / "a" / "DC01-honey-accounts.ps1").read_text(encoding="utf-8")
    assert "setspn -S MSSQLSvc/" in ps and "svc_sqlbackup" in ps and "adm_helpdesk2" in ps
    env = (tmp_path / "a" / "WEB01-env-backup.sh").read_text(encoding="utf-8")
    assert a["generated_api_key"] in env and "backup-vault.pandemonium.lab" in env
    # The honey key rule fires on the generated key in a request.
    rs = RuleSet.load(ruletest.SIGMA_DIR)
    e = ruletest.build_events("x", {"event": {"category": "http", "details": {
        "url": f"/api/pay?key={a['generated_api_key']}"}}})
    fired = {d["rule_title"] for d in ruletest.run_events(rs, e)}
    assert any("API key" in t or "api key" in t.lower() for t in fired), fired


def test_wazuh_host_fields_reach_details():
    alert = {"timestamp": "2026-01-01T00:00:00.000+0000", "id": "1.2",
             "agent": {"id": "004", "name": "APP01", "ip": "10.10.20.30"},
             "rule": {"id": "80700", "level": 3, "description": "Audit: command", "groups": ["audit"]},
             "decoder": {"name": "auditd"},
             "data": {"audit": {"key": "audit-wazuh-r", "syscall": "257", "file": {"name": "/srv/pii/a.csv"},
                                "execve": {"a0": "cat", "a1": "/srv/pii/a.csv"}}}}
    d = map_wazuh(alert, "idx/9").event.details
    assert d["audit_key"] == "audit-wazuh-r" and d["file"] == "/srv/pii/a.csv"
    assert d["command"] == "cat /srv/pii/a.csv"
    win = {"timestamp": "2026-01-01T00:00:00.000+0000", "id": "1.3",
           "agent": {"id": "003", "name": "DC-01", "ip": "10.10.30.10"},
           "rule": {"id": "60103", "level": 3, "description": "Kerberos service ticket", "groups": ["windows"]},
           "decoder": {"name": "windows_eventchannel"},
           "data": {"win": {"system": {"eventID": "4769"},
                            "eventdata": {"serviceName": "svc_sqlbackup", "ticketEncryptionType": "0x17",
                                          "targetUserName": "alice"}}}}
    d = map_wazuh(win, "idx/10").event.details
    assert d["service_name"] == "svc_sqlbackup" and d["ticket_encryption"] == "0x17"


EVTX_XML = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>
<Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>4769</EventID>
<TimeCreated SystemTime="2019-03-19 23:34:33.123456"/><Channel>Security</Channel><Computer>DC01.lab</Computer>
</System><EventData><Data Name="TargetUserName">alice@LAB</Data><Data Name="ServiceName">svc_sqlbackup</Data>
<Data Name="TicketEncryptionType">0x17</Data><Data Name="IpAddress">::ffff:10.10.20.21</Data></EventData></Event>"""


def test_evtx_record_goes_through_the_wazuh_path():
    from pandemonium_blue.collect.evtx import parse_record, record_to_wazuh

    rec = parse_record(EVTX_XML)
    assert rec["system"]["eventID"] == "4769" and rec["eventdata"]["ticketEncryptionType"] == "0x17"
    alert = record_to_wazuh(rec, source="x.evtx", index=0)
    assert alert["timestamp"] == "2019-03-19T23:34:33.123456Z"
    event = map_wazuh(alert, "x.evtx#0").event.to_dict()
    assert event["sensor"] == "ad" and event["source"]["ip"] == "10.10.20.21"
    assert event["details"]["service_name"] == "svc_sqlbackup" and event["details"]["channel"] == "Security"
    assert not validate_event(event)
    rs = RuleSet.load(ruletest.SIGMA_DIR)
    fired = {d["rule_title"] for d in ruletest.run_events(rs, [event])}
    assert any("Kerberoasting" in t for t in fired) and any("honey" in t.lower() for t in fired), fired


def test_incident_takes_the_first_address_any_detection_brings():
    from pandemonium_blue.correlate import incidents_from_detections

    def det(n, minute, ip):
        t = f"2026-12-25T11:{minute:02d}:00Z"
        return {"detection_id": f"det-{n:016x}", "layer": "rule", "detector": "sigma:x", "rule_title": f"r{n}",
                "severity": "high", "mitre_techniques": [], "timestamp": t, "t_detect": t, "exercise_run_id": "run-0001",
                "asset_id": "WS-01", "dataset": None, "source": {"ip": ip} if ip else {}, "event_ids": []}
    host, net, later = det(1, 0, None), det(2, 1, "10.10.20.21"), det(3, 2, "10.10.20.22")
    inc, = incidents_from_detections([later, net, host])
    assert inc["source_ip"] == "10.10.20.21"
    assert inc["incident_id"] == incidents_from_detections([host])[0]["incident_id"]

    for own in ("::1", "127.0.0.1", "::ffff:127.0.0.1"):       # Windows writes these for its own local actions
        local = det(4, 0, own)
        assert incidents_from_detections([local])[0]["source_ip"] is None
        inc, = incidents_from_detections([local, net])
        assert inc["source_ip"] == "10.10.20.21"
    shop = {**det(5, 0, "127.0.0.1"), "asset_id": None, "exercise_run_id": None}
    assert incidents_from_detections([shop])[0]["source_ip"] == "127.0.0.1"    # no asset: the only key there is
