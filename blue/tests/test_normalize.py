"""Normalizer: mapping, validation, dedup, late events, run-id and asset enrichment.

Fixtures are real sensor output: tests/fixtures/smoke is the smoke pcap
replayed through Suricata 8 and Zeek 8 with the repo configs, and
wazuh-alerts.json holds alerts pulled from the dev stack's indexer.
"""
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from pandemonium_blue.events import BlueEvent
from pandemonium_blue.normalize import (AssetInventory, MappingError, Normalizer, RunResolver, RunWindows,
                                        Skip, StepLog, eve_records, map_suricata, map_wazuh, map_zeek,
                                        replay_dataset_id, replay_dir_records, validate_event,
                                        wazuh_file_records, zeek_records)
from pandemonium_blue.normalize._util import parse_time
from pandemonium_blue.normalize.categories import suricata_category, wazuh_category, zeek_notice_category
from pandemonium_blue.normalize.validate import SCHEMA_PATH

FIX = Path(__file__).parent / "fixtures"
SMOKE = FIX / "smoke"
WAZUH = FIX / "wazuh-alerts.json"
ASSETS = Path(__file__).resolve().parents[1] / "configs" / "assets" / "lab-assets.json"


def _eve(**over):
    rec = {"timestamp": "2026-01-01T00:00:00.006000+0000", "flow_id": 1556334981, "event_type": "alert",
           "src_ip": "198.51.100.10", "src_port": 41000, "dest_ip": "172.16.10.10", "dest_port": 80,
           "proto": "TCP", "community_id": "1:abc=", "host": "ids-01",
           "alert": {"signature_id": 9000001, "signature": "SQLi", "category": "Web Application Attack",
                     "severity": 1, "metadata": {"mitre_technique_id": ["T1190"]}}}
    rec.update(over)
    return rec


def _norm(**kw):
    return Normalizer(assets=AssetInventory.load(ASSETS), **kw)


# --------------------------------------------------------------------------- end to end on real output

def test_smoke_replay_accounts_for_every_record():
    norm = _norm(include_metrics=True)
    events = list(norm.run(replay_dir_records(SMOKE)))
    st = norm.stats
    assert st.accounted and st.rejected_total == 0
    assert st.emitted == len(events)
    assert st.skipped == {"suricata:stats": 1, "zeek:packet_filter": 1}
    for e in events:
        assert validate_event(e.to_dict()) == [], e.raw_ref


def test_smoke_replay_fields():
    events = list(_norm().run(replay_dir_records(SMOKE)))
    alerts = [e for e in events if e.kind == "alert"]
    assert {e.rule_id for e in alerts} == {"9000001", "9000002"}
    sqli = next(e for e in alerts if e.rule_id == "9000001")
    assert sqli.sensor == "suricata" and sqli.category == "web_attack" and sqli.severity == "high"
    assert sqli.mitre_technique == "T1190"
    assert sqli.timestamp == "2026-01-01T00:00:00.006000Z"
    assert sqli.source.host == "RED-01" and sqli.destination.asset_id == "WEB-01"
    assert sqli.asset_criticality == "high"
    assert sqli.exercise_run_id == "run-0001" and sqli.run_id_source == "header"
    assert sqli.details["user_agent"].startswith("pandemonium-red/")


def test_run_id_follows_the_flow_across_sensors():
    """The header is on the HTTP request; Zeek conn and Suricata flow get it through the flow."""
    events = list(_norm().run(replay_dir_records(SMOKE)))
    web = [e for e in events if e.community_id == "1:rAUXUUgPHofku9TLktJBN2CP4eQ=" or
           (e.flow_ref or "").startswith("zeek:C09yo")]
    assert {e.exercise_run_id for e in web} == {"run-0001"}
    zconn = next(e for e in web if e.sensor == "zeek" and e.category == "flow")
    assert zconn.run_id_source == "flow"
    assert zconn.network["bytes_out"] == 170 and zconn.network["history"] == "ShADadFf"
    dns = [e for e in events if e.category == "dns"]
    assert dns and all(e.exercise_run_id is None for e in dns)  # no header, no step log, no window


def test_zeek_reads_conn_last(tmp_path):
    logs = [Path(ref.rsplit(":", 1)[0]).stem for _, ref, _ in zeek_records(SMOKE / "zeek")]
    assert logs[-1] == "conn" and "http" in logs and logs.index("http") < logs.index("conn")


def test_wazuh_alerts_unwrap_sensor_records():
    norm = _norm(include_metrics=True)
    events = list(norm.run(wazuh_file_records(WAZUH)))
    assert norm.stats.accounted and norm.stats.rejected_total == 0
    by_rule = {e.rule_id: e for e in events}
    sca = by_rule["19007"]
    assert sca.sensor == "wazuh" and sca.kind == "state" and sca.category == "config_assessment"
    assert sca.mitre_technique == "T1195"
    sur = by_rule["9000001"]
    assert sur.sensor == "suricata" and sur.via == "wazuh" and sur.destination.port == 80
    assert sur.exercise_run_id.startswith("run-") and sur.flow_ref.startswith("suricata:")
    zeek = by_rule["CaptureLoss::Too_Little_Traffic"]
    assert zeek.sensor == "zeek" and zeek.kind == "metric" and zeek.observer == "ids-01"


def test_same_alert_from_eve_and_from_wazuh_counts_once():
    alert = _eve()
    wrapped = {"timestamp": "2026-01-01T00:00:01.000+0000", "id": "1.2", "location": "/var/log/eve.json",
               "rule": {"id": "100100", "level": 8, "groups": ["suricata"]},
               "decoder": {"name": "json"}, "agent": {"id": "000", "name": "wazuh.manager"},
               "data": json.loads(json.dumps(alert), parse_int=str)}  # Wazuh stringifies numbers
    norm = Normalizer()
    assert norm.process("suricata", "eve.json:1", alert) is not None
    assert norm.process("wazuh", "idx/_doc/1", wrapped) is None
    assert norm.stats.cross_path_duplicates == 1 and norm.stats.accounted
    keep = Normalizer(cross_path_dedup=False)
    assert keep.process("suricata", "a", alert) and keep.process("wazuh", "b", wrapped)


# --------------------------------------------------------------------------- S7: bad events

def test_s7_fault_injection(tmp_path):
    """Duplicate, late, missing and malformed records: no crash, each counted once."""
    good = _eve()
    lines = [
        json.dumps(good),
        json.dumps(good),                                   # exact duplicate
        "{not json",                                        # malformed
        json.dumps(["a", "list"]),                          # JSON but not an object
        json.dumps(_eve(timestamp=None)),                   # missing timestamp
        json.dumps(_eve(src_ip="999.1.1.1", flow_id=2)),    # bad IP
        json.dumps(_eve(dest_port=70000, flow_id=3)),       # bad port
        json.dumps({"timestamp": "2026-01-01T00:00:00Z"}),  # no event_type
        json.dumps({"event_type": "stats", "timestamp": "2026-01-01T00:00:00Z"}),  # skipped
        json.dumps(_eve(alert={"signature_id": 7, "signature": "x", "category": "Misc activity",
                               "metadata": {"mitre_technique_id": ["bogus"]}}, flow_id=4)),
    ]
    eve = tmp_path / "eve.json"
    eve.write_text("\n".join(lines) + "\n" + json.dumps(_eve(flow_id=9)), encoding="utf-8")  # last half-written
    rejects = []
    norm = Normalizer(on_reject=rejects.append)
    events = list(norm.run(eve_records(eve)))
    st = norm.stats
    assert st.read == 10 and st.accounted
    assert st.emitted == 2 and st.duplicates == 1 and st.skipped_total == 1
    assert st.rejected == {"json": 2, "map:suricata": 4}
    assert {r.raw_ref.rsplit(":", 1)[1] for r in rejects} == {"3", "4", "5", "6", "7", "8"}
    assert events[1].mitre_technique is None  # a bad technique id is dropped, not fatal
    assert st.integrity_rate == pytest.approx(2 / 8)


def test_schema_failure_is_a_counted_reject():
    rejects = []
    norm = Normalizer(on_reject=rejects.append, runs=RunResolver(fixed_run_id="run-12"))  # bad run id shape
    assert norm.process("suricata", "x:1", _eve()) is None
    assert norm.stats.rejected == {"schema": 1} and "exercise_run_id" in rejects[0].detail


def test_late_events_are_flagged_not_dropped():
    arrival = "2026-01-01T00:05:00+0000"
    wrapped = {"timestamp": arrival, "id": "9.9", "location": "/var/log/eve.json",
               "rule": {"id": "100100", "level": 8}, "data": _eve()}
    norm = Normalizer(late_window=120)
    event = norm.process("wazuh", "idx/1", wrapped)
    assert event.late and norm.stats.late == 1
    on_time = Normalizer(late_window=600).process("wazuh", "idx/1", wrapped)
    assert not on_time.late


def test_live_mode_uses_the_arrival_clock():
    now = datetime(2026, 1, 1, 0, 10, tzinfo=timezone.utc)
    norm = Normalizer(late_window=60, now=lambda: now)
    assert norm.process("suricata", "a", _eve()).late
    norm2 = Normalizer(late_window=60, now=lambda: now - timedelta(minutes=10))
    assert not norm2.process("suricata", "a", _eve()).late


def test_long_flow_is_not_late_by_its_start_time():
    rec = {"_path": "conn", "_sensor": "ids-01", "ts": "2026-01-01T00:00:00Z", "uid": "C1",
           "id.orig_h": "10.10.20.21", "id.orig_p": 50000, "id.resp_h": "10.10.30.10", "id.resp_p": 445,
           "proto": "tcp", "duration": 3600.0}
    norm = Normalizer(late_window=120, now=lambda: datetime(2026, 1, 1, 1, 1, tzinfo=timezone.utc))
    assert not norm.process("zeek", "conn.log:1", rec).late


# --------------------------------------------------------------------------- run-id join order

def _step_log(tmp_path, **over):
    step = {"exercise_run_id": "run-0042", "finding_id": "find-1", "step": 1, "technique": "T1046",
            "source_ip": "203.0.113.10", "target_ip": "172.16.10.10", "t_start": "2026-01-01T00:00:00Z",
            "t_end": "2026-01-01T00:01:00Z"}
    step.update(over)
    p = tmp_path / "steps.jsonl"
    p.write_text(json.dumps(step) + "\n", encoding="utf-8")
    return StepLog.load(p)


def test_run_id_from_step_log_then_window(tmp_path):
    runs = tmp_path / "runs.jsonl"
    runs.write_text(json.dumps({"exercise_run_id": "run-0042", "t_open": "2025-12-31T23:00:00Z",
                                "t_close": "2026-01-01T01:00:00Z"}) + "\n")
    resolver = RunResolver(steplog=_step_log(tmp_path), windows=RunWindows.load(runs))
    norm = Normalizer(runs=resolver)
    scan = norm.process("suricata", "a", _eve(src_ip="172.16.10.10", src_port=80, dest_ip="203.0.113.10",
                                             dest_port=41000, community_id="1:x="))
    assert scan.exercise_run_id == "run-0042" and scan.run_id_source == "steplog"  # reply direction counts
    other = norm.process("suricata", "b", _eve(src_ip="10.10.20.21", community_id="1:y=", flow_id=5))
    assert other.run_id_source == "window"
    late = norm.process("suricata", "c", _eve(timestamp="2026-01-02T00:00:00Z", community_id="1:z=", flow_id=6))
    assert late.exercise_run_id is None


def test_header_beats_step_log(tmp_path):
    norm = Normalizer(runs=RunResolver(steplog=_step_log(tmp_path, exercise_run_id="run-0099")))
    rec = _eve(src_ip="203.0.113.10", http={"http_user_agent": "pandemonium-red/0.1 (run-0042)"})
    event = norm.process("suricata", "a", rec)
    assert event.exercise_run_id == "run-0042" and event.run_id_source == "header"


def test_red_finding_chain_with_times_is_a_step_log(tmp_path):
    finding = {"finding_id": "find-9", "exercise_run_id": "run-0007", "target_asset": "WEB-01", "title": "x",
               "exploit_status": "verified",
               "chain": [{"order": 1, "target": "WEB-01", "technique": "T1190", "source_ip": "203.0.113.10",
                          "t_start": "2026-01-01T00:00:00Z", "t_end": "2026-01-01T00:00:30Z"}]}
    p = tmp_path / "finding.json"
    p.write_text(json.dumps(finding))
    log = StepLog.load(p)
    assert len(log.steps) == 1 and log.steps[0].finding_id == "find-9"
    assert log.steps[0].target_assets == {"WEB-01"}


# --------------------------------------------------------------------------- mappers

def test_zeek_tsv_and_epoch_time():
    rec = {"_path": "conn", "ts": 1421927414.5, "uid": "C1", "id.orig_h": "175.45.176.1", "id.orig_p": 1043,
           "id.resp_h": "149.171.126.16", "id.resp_p": 80, "proto": "tcp", "duration": None,
           "orig_bytes": None, "conn_state": "S0"}
    m = map_zeek(rec, "conn.log:9")
    assert m.event.timestamp == "2015-01-22T11:50:14.500000Z" and m.event.network["state"] == "S0"


def test_zeek_notice_is_an_alert():
    rec = {"_path": "notice", "ts": "2026-01-01T00:00:00Z", "note": "SSH::Password_Guessing",
           "msg": "203.0.113.10 appears to be guessing SSH passwords", "src": "203.0.113.10", "_sensor": "ids-01"}
    e = map_zeek(rec, "notice.log:1").event
    assert e.kind == "alert" and e.category == "brute_force" and e.mitre_technique == "T1110"
    assert e.source.ip == "203.0.113.10" and e.severity == "high"


def test_skips_and_errors():
    with pytest.raises(Skip):
        map_zeek({"_path": "loaded_scripts", "name": "x"}, "r")
    with pytest.raises(MappingError):
        map_zeek({"_path": "conn"}, "r")
    with pytest.raises(MappingError):
        map_suricata(_eve(timestamp="yesterday"), "r")
    with pytest.raises(MappingError):
        map_wazuh({"timestamp": "2026-01-01T00:00:00Z"}, "r")


def test_wazuh_host_alert_and_ad_event():
    alert = {"timestamp": "2026-01-01T00:00:00.000+0000", "id": "1.1",
             "agent": {"id": "003", "name": "DC-01", "ip": "10.10.30.10"},
             "rule": {"id": "60122", "level": 5, "description": "Logon failure", "groups": [
                 "windows", "authentication_failed"], "mitre": {"id": ["T1110.003"]}},
             "decoder": {"name": "windows_eventchannel"},
             "data": {"win": {"system": {"eventID": "4771"},
                              "eventdata": {"ipAddress": "::ffff:10.10.20.21", "targetUserName": "svc-sql"}}}}
    e = map_wazuh(alert, "idx/1").event
    assert e.sensor == "ad" and e.category == "auth_failure" and e.mitre_technique == "T1110.003"
    assert e.destination.host == "DC-01" and e.destination.ip == "10.10.30.10"
    assert e.destination.user == "svc-sql" and e.details["event_code"] == 4771
    assert e.source.ip == "10.10.20.21"  # Windows' IPv4-mapped IPv6 form becomes plain IPv4


def test_wazuh_firewall_log_keeps_traffic_endpoints():
    alert = {"timestamp": "2026-01-01T00:00:00Z", "id": "2.2", "agent": {"id": "000", "name": "wazuh.manager"},
             "rule": {"id": "81618", "level": 6, "groups": ["fortigate", "firewall"], "description": "deny"},
             "decoder": {"name": "fortigate-firewall-v6"},
             "data": {"srcip": "203.0.113.10", "dstip": "172.16.10.10", "dstport": "443", "action": "deny"}}
    e = map_wazuh(alert, "idx/2").event
    assert e.sensor == "fortigate" and e.category == "firewall"
    assert e.destination.ip == "172.16.10.10" and e.destination.port == 443


@pytest.mark.parametrize("text,expected", [
    ("2026-01-01T00:00:00.006000+0000", "2026-01-01T00:00:00.006000+00:00"),
    ("2026-01-01T03:00:00+03:00", "2026-01-01T00:00:00+00:00"),
    ("2026-12-04T17:21:02.713391Z", "2026-12-04T17:21:02.713391+00:00"),
    ("2017-07-04 12:17:52.838272", "2017-07-04T12:17:52.838272+00:00"),
    ("1499170672838272000", "2017-07-04T12:17:52.838272+00:00"),
    (1421927414, "2015-01-22T11:50:14+00:00"),
    ("2026-01-01T00:00:00.123456789Z", "2026-01-01T00:00:00.123456+00:00"),
])
def test_parse_time(text, expected):
    assert parse_time(text).isoformat() == expected


def test_categories():
    assert suricata_category("Detection of a Network Scan") == "scan"
    assert suricata_category("Misc activity", "ET SCAN Nmap Scripting Engine") == "scan"
    assert suricata_category("Something new", None) == "suspicious"
    assert wazuh_category(["syslog", "sshd", "authentication_failures"]) == "brute_force"
    assert wazuh_category(["web", "accesslog"]) == "http"
    assert wazuh_category(["web", "accesslog", "attack"]) == "web_attack"
    assert zeek_notice_category("Scan::Port_Scan") == "scan"


# --------------------------------------------------------------------------- assets, schema, model

def test_asset_lookup_by_ip_host_and_name():
    inv = AssetInventory.load(ASSETS)
    assert inv.lookup("10.10.30.10").asset_id == "DC-01"
    assert inv.lookup(host="web-01.dmz.lab").asset_id == "WEB-01"
    assert inv.lookup(host="APP-01").criticality == "critical"
    assert inv.lookup("8.8.8.8") is None


def test_inventory_validates_against_grc_contract():
    jsonschema = pytest.importorskip("jsonschema")
    from referencing import Registry, Resource
    from referencing.jsonschema import DRAFT7
    contracts = Path(__file__).resolve().parents[2] / "contracts" / "schemas"
    schemas = {p.name: json.loads(p.read_text(encoding="utf-8")) for p in contracts.glob("*.json")}
    reg = Registry().with_resources((s["$id"], Resource.from_contents(s, default_specification=DRAFT7))
                                    for s in schemas.values())
    v = jsonschema.Draft7Validator(schemas["asset_profile.schema.json"], registry=reg)
    for asset in json.loads(ASSETS.read_text(encoding="utf-8"))["assets"]:
        v.validate(asset)


def test_builtin_validator_agrees_with_jsonschema():
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    ref = jsonschema.Draft7Validator(schema)
    good = [e.to_dict() for e in _norm(include_metrics=True).run(replay_dir_records(SMOKE))]
    bad = [
        {**good[0], "timestamp": "2026-01-01 00:00:00"},
        {**good[0], "sensor": "splunk"},
        {**good[0], "surprise": 1},
        {**good[0], "source": {"ip": "1.2.3.4", "port": 70000}},
        {**good[0], "network": {"bytes_out": -1}},
        {**good[0], "details": {"x": {"nested": True}}},
        {k: v for k, v in good[0].items() if k != "raw_ref"},
        {**good[0], "category": "Web Attack"},
    ]
    for doc in good + bad:
        assert (validate_event(doc) == []) == ref.is_valid(doc), doc


def test_event_round_trips_through_dict():
    e = next(iter(_norm().run(replay_dir_records(SMOKE))))
    again = BlueEvent.from_dict(json.loads(e.to_json()))
    assert again.to_dict() == e.to_dict()
    with pytest.raises(ValueError):
        BlueEvent.from_dict({**e.to_dict(), "nope": 1})


def test_dataset_id_from_replay_json(tmp_path):
    (tmp_path / "replay.json").write_text(json.dumps({"dataset": {"id": "cic-ids2017", "day": "tuesday"}}))
    assert replay_dataset_id(tmp_path) == "cic-ids2017/tuesday"
    assert replay_dataset_id(SMOKE) is None


def test_lookalike_records_on_one_path_are_both_kept():
    """Two replays of one pcap give records with equal keys: still two events, not a cross-path copy."""
    norm = Normalizer()
    a = {"_path": "known_hosts", "ts": "2026-01-01T00:00:00Z", "host": "10.10.20.21", "_sensor": "ids-01"}
    b = {**a, "_sensor": "ids-02"}
    assert norm.process("zeek", "r1", a) and norm.process("zeek", "r2", b)
    assert norm.stats.cross_path_duplicates == 0


def test_grc_inventory_with_ip_or_url(tmp_path):
    """GRC's published format names the target as ip_or_url (handout field)."""
    grc = Path(__file__).resolve().parents[2] / "grc" / "examples" / "assets.json"
    inv = AssetInventory.load(grc)
    assert inv.lookup(host="web-01.example.test").asset_id == "WEB-01"
    p = tmp_path / "a.json"
    p.write_text(json.dumps([{"asset_id": "APP-01", "ip_or_url": "10.10.30.20", "criticality_tier": "critical"}]))
    assert AssetInventory.load(p).lookup("10.10.30.20").asset_id == "APP-01"


def test_syslog_device_keeps_its_own_name_behind_a_docker_gateway():
    alert = {"timestamp": "2026-12-25T11:02:09.134+0000", "id": "1.1",
             "rule": {"id": "5715", "level": 3, "description": "sshd: authentication success.",
                      "groups": ["syslog", "sshd", "authentication_success"]},
             "agent": {"id": "000", "name": "wazuh.manager"}, "manager": {"name": "wazuh.manager"},
             "predecoder": {"hostname": "core-sw", "program_name": "sshd"}, "decoder": {"name": "sshd"},
             "data": {"srcip": "10.10.99.10", "dstuser": "vyos"}, "location": "172.25.0.1"}
    from pandemonium_blue.normalize.mappers import map_wazuh
    ev = map_wazuh(alert, "t:1").event
    assert ev.destination.host == "core-sw" and ev.observer == "core-sw"
    own = {**alert, "location": "/var/log/auth.log"}            # the manager's own log file
    assert map_wazuh(own, "t:2").event.destination.host == "wazuh.manager"


@pytest.mark.parametrize("sent, kept", [
    (r"C:\\Windows\\System32\\cmd.exe", r"C:\Windows\System32\cmd.exe"),       # as live Wazuh writes it
    (r"C:\Windows\System32\cmd.exe", r"C:\Windows\System32\cmd.exe"),          # as a recording has it
    (r"\\\\dc-01\\ADMIN$", r"\\dc-01\ADMIN$"),
    (r"\\dc-01\ADMIN$", r"\\dc-01\ADMIN$"),
    (r"\\\\dc-01", r"\\dc-01"),
    (r"\\PSEXESVC", r"\PSEXESVC"),
    (r"LAB\\jdoe", r"LAB\jdoe"),
    (r'\"C:\\Windows\\System32\\rundll32.exe\" zipfldr.dll', r'"C:\Windows\System32\rundll32.exe" zipfldr.dll'),
    (r'"C:\Windows\System32\rundll32.exe" zipfldr.dll', r'"C:\Windows\System32\rundll32.exe" zipfldr.dll'),
], ids=["live", "recorded", "live-share", "recorded-share", "live-server", "live-pipe", "live-account", "live-quoted", "recorded-quoted"])
def test_windows_paths_read_the_same_live_and_recorded(sent, kept):
    from pandemonium_blue.normalize.mappers import map_wazuh
    ev = map_wazuh({"timestamp": "2026-12-25T11:00:00.000+0000", "id": "1.9",
                    "agent": {"id": "002", "name": "DC-01", "ip": "10.10.30.10"},
                    "rule": {"id": "61603", "level": 3, "description": "Sysmon", "groups": ["sysmon"]},
                    "data": {"win": {"system": {"eventID": "1"}, "eventdata": {"image": sent, "commandLine": sent}}}},
                   "t:1").event
    assert ev.details["image"] == kept and ev.details["command"] == kept


@pytest.mark.parametrize("fields, kept", [
    ({"image": r"C:\\a\\x.exe", "commandLine": r"C:\\Windows\\new\tname.exe"}, "C:\\Windows\\new\tname.exe"),
    ({"image": r"C:\\Windows\\PSEXESVC.exe", "commandLine": r"\\PSEXESVC\n1"}, "\\PSEXESVC\n1"),
    ({"image": r"C:\Windows\x.exe", "commandLine": r"\\srv\new\tools"}, r"\\srv\new\tools"),
    ({"image": r"C:\temp\new.exe", "commandLine": r"copy \\srv\new C:\temp"}, r"copy \\srv\new C:\temp"),
    ({"image": r"C:\Windows\x.exe", "commandLine": r"x C:\\temp\new"}, r"x C:\\temp\new"),
], ids=["live-tab", "live-pipe-newline", "recorded-share", "recorded-letters", "recorded-mixed"])
def test_a_control_character_does_not_leave_a_live_path_doubled(fields, kept):
    from pandemonium_blue.normalize.mappers import _live_eventdata
    assert _live_eventdata(fields)["commandLine"] == kept


@pytest.mark.parametrize("kind, key", [("CONFIG_CHANGE", None), ("SYSCALL", "pdm_canary")])
def test_loading_an_audit_rule_is_not_a_touch_of_what_it_watches(kind, key):
    from pandemonium_blue.normalize.mappers import map_wazuh
    ev = map_wazuh({"timestamp": "2026-12-25T20:00:00.000+0000", "id": "1.10", "agent": {"id": "001", "name": "WS-01"},
                    "rule": {"id": "80705", "level": 3, "description": "Auditd: Configuration changed.", "groups": ["audit"]},
                    "decoder": {"name": "auditd"}, "location": "/var/log/audit/audit.log",
                    "data": {"audit": {"type": kind, "key": "pdm_canary"}}}, "t:1").event
    assert ev.details.get("audit_key") == key
