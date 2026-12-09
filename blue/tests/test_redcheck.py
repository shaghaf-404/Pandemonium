"""redcheck: labeling, scoring and the report, without Docker."""
from __future__ import annotations

import ipaddress
import json

import pytest

from pandemonium_blue import redcheck as rc


def _write(path, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")


def _evt(i, src, dst, **kw):
    e = {"event_id": f"evt-{i:016x}", "kind": "event", "sensor": "zeek", "category": "flow",
         "source": {"ip": src}, "destination": {"ip": dst}}
    e.update(kw)
    return e


def test_scenarios_stay_inside_the_test_network():
    net = ipaddress.ip_network(rc.NET)
    names = [s.name for s in rc.SCENARIOS]
    assert len(names) == len(set(names))
    for s in rc.SCENARIOS:
        for arg in s.command:
            for tok in arg.replace("/", " ").replace(":", " ").split():
                try:
                    ip = ipaddress.ip_address(tok)
                except ValueError:
                    continue
                assert ip in net, f"{s.name} names {ip}, outside {net}"


def test_label_events_marks_attacker_traffic(tmp_path):
    src = tmp_path / "events.jsonl"
    _write(src, [_evt(1, rc.ATTACKER, rc.TARGET), _evt(2, rc.VISITOR, rc.TARGET), _evt(3, rc.TARGET, rc.ATTACKER)])
    counts = rc.label_events(src, tmp_path / "labeled.jsonl")
    assert counts == {"malicious": 2, "benign": 1}
    labels = [json.loads(line)["label"] for line in (tmp_path / "labeled.jsonl").open(encoding="utf-8")]
    assert labels == ["malicious", "benign", "malicious"]


@pytest.fixture()
def var(tmp_path, monkeypatch):
    monkeypatch.setattr(rc, "VAR", tmp_path)
    return tmp_path


def _scenario(var, name, events, detections):
    _write(var / "normalized" / name / "labeled.jsonl", events)
    _write(var / "detect" / name / "detections.jsonl", detections)
    return next(s for s in rc.SCENARIOS if s.name == name)


def test_score_counts_rules_sensors_and_false_positives(var):
    events = [
        _evt(1, rc.ATTACKER, rc.TARGET, label="malicious"),
        _evt(2, rc.VISITOR, rc.TARGET, label="benign"),
        _evt(3, rc.ATTACKER, rc.TARGET, label="malicious", kind="alert", sensor="suricata", category="recon",
             rule_name="ET SCAN Possible Nmap User-Agent Observed"),
        # parser complaints are not signatures
        _evt(4, rc.ATTACKER, rc.TARGET, label="malicious", kind="alert", sensor="suricata",
             category="protocol_anomaly", rule_name="SURICATA HTTP unable to match response to request"),
    ]
    dets = [{"rule_title": "Port scan", "event_ids": ["evt-0000000000000001"]},
            {"rule_title": "Noisy rule", "event_ids": ["evt-0000000000000002"]}]
    s = _scenario(var, "nmap-syn-scan", events, dets)
    row = rc.score(s, {"labels": {"malicious": 3, "benign": 1}, "ml": {}})
    assert row["detected"] and row["detected_by_rules"] and row["detected_by_sensors"]
    assert row["rules_fired"] == {"Port scan": 1}
    assert row["false_positive_rules"] == {"Noisy rule": 1}
    assert list(row["sensor_alerts"]) == ["suricata: ET SCAN Possible Nmap User-Agent Observed"]


def test_score_missed_attack_and_benign_scenario(var):
    s = _scenario(var, "hydra-ssh", [_evt(1, rc.ATTACKER, rc.TARGET, label="malicious")], [])
    row = rc.score(s, {"labels": {"malicious": 1}, "ml": {"flagged_malicious": 0, "malicious_flows": 1}})
    assert row["detected"] is False
    b = _scenario(var, "benign-browsing", [_evt(1, rc.VISITOR, rc.TARGET, label="benign")], [])
    assert rc.score(b, {"labels": {"benign": 1}, "ml": {}})["detected"] is None


def test_write_report(var, tmp_path):
    s = _scenario(var, "nikto", [_evt(1, rc.ATTACKER, rc.TARGET, label="malicious")],
                  [{"rule_title": "Web scanner", "event_ids": ["evt-0000000000000001"]}])
    row = rc.score(s, {"labels": {"malicious": 1}, "ml": {"flagged_malicious": 1, "malicious_flows": 1}})
    out = tmp_path / "report"
    summary = rc.write_report([row], out)
    assert summary["attacks_detected"] == 1 and summary["attacks_detected_by_ml"] == 1
    text = (out / "README.md").read_text(encoding="utf-8")
    assert "1 of 1 attacks detected" in text and "Web scanner (1)" in text
    assert (out / "scenarios.csv").read_text(encoding="utf-8").startswith("scenario,")
