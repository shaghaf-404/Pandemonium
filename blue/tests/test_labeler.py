"""Labeler: ground truth from Red's step log, CIC-IDS2017 and UNSW-NB15."""
import json
from datetime import timedelta
from pathlib import Path

import pytest

from pandemonium_blue.correlate import group_events
from pandemonium_blue.events import BlueEvent, Endpoint
from pandemonium_blue.metrics.labeler import (CIC_SCHEDULE, Labeler, RedStepTruth, ScheduleTruth,
                                              load_cic_flows, load_unsw_gt)
from pandemonium_blue.normalize import (AssetInventory, Normalizer, RunWindows, StepLog, replay_dir_records)

FIX = Path(__file__).parent / "fixtures"
ASSETS = Path(__file__).resolve().parents[1] / "configs" / "assets" / "lab-assets.json"
_n = 0


def ev(src, sport, dst, dport, ts, *, proto="tcp", dataset=None, run=None, kind="event", start=None, end=None,
       asset=None, src_asset=None):
    global _n
    _n += 1
    network = {"start": start, "end": end} if start else None
    return BlueEvent(event_id=f"evt-{_n:016x}", timestamp=ts, sensor="zeek", category="flow", raw_ref=f"t:{_n}",
                     source=Endpoint(ip=src, port=sport, asset_id=src_asset), destination=Endpoint(ip=dst, port=dport, asset_id=asset),
                     protocol=proto, dataset=dataset, exercise_run_id=run, kind=kind, network=network)


# --------------------------------------------------------------------------- Red step log

def _red(tmp_path):
    steps = tmp_path / "steps.jsonl"
    steps.write_text("\n".join(json.dumps(s) for s in [
        {"exercise_run_id": "run-0042", "finding_id": "find-a", "step": 1, "name": "nmap sweep",
         "technique": "T1046", "source_ip": "203.0.113.10", "target_ip": ["172.16.10.10", "172.16.10.20"],
         "t_start": "2026-01-01T10:00:00Z", "t_end": "2026-01-01T10:02:00Z"},
        {"exercise_run_id": "run-0042", "finding_id": "find-b", "step": 2, "name": "sqli",
         "technique": "T1190", "source_ip": "203.0.113.10", "target_asset": "WEB-01", "target_port": 443,
         "t_start": "2026-01-01T10:05:00Z", "t_end": "2026-01-01T10:06:00Z"},
        {"exercise_run_id": "run-0042", "finding_id": "find-c", "step": 3, "name": "failed spray",
         "source_ip": "203.0.113.10", "target_ip": "10.10.30.10", "status": "failed",
         "t_start": "2026-01-01T10:07:00Z", "t_end": "2026-01-01T10:08:00Z"},
    ]) + "\n")
    runs = tmp_path / "runs.jsonl"
    runs.write_text(json.dumps({"exercise_run_id": "run-0042", "t_open": "2026-01-01T09:55:00Z",
                                "t_close": "2026-01-01T10:30:00Z"}) + "\n")
    return RedStepTruth(StepLog.load(steps), RunWindows.load(runs), slack=timedelta(seconds=5))


def test_red_steps_label_lab_events(tmp_path):
    lab = Labeler([_red(tmp_path)])
    scan = lab.label(ev("203.0.113.10", 40000, "172.16.10.20", 22, "2026-01-01T10:01:00Z", run="run-0042"))
    assert (scan.label, scan.finding_id, scan.attack_class, scan.mitre_technique) == \
        ("malicious", "find-a", "nmap sweep", "T1046")
    reply = lab.label(ev("172.16.10.10", 443, "203.0.113.10", 40001, "2026-01-01T10:05:30Z", run="run-0042",
                         src_asset="WEB-01"))
    assert reply.label == "malicious" and reply.finding_id == "find-b"  # the reply, matched by asset
    wrong_port = lab.label(ev("203.0.113.10", 40002, "172.16.10.10", 8080, "2026-01-01T10:05:30Z",
                              run="run-0042", asset="WEB-01"))
    assert wrong_port.label == "benign"
    benign = lab.label(ev("10.10.20.21", 50000, "10.10.30.10", 53, "2026-01-01T10:01:00Z", run="run-0042"))
    assert benign.label == "benign" and benign.label_source == "red-steplog"
    failed = lab.label(ev("203.0.113.10", 40003, "10.10.30.10", 445, "2026-01-01T10:07:30Z", run="run-0042"))
    assert failed.label == "benign"  # a failed step is not ground truth for an attack
    outside = lab.label(ev("203.0.113.10", 1, "172.16.10.10", 22, "2026-01-02T00:00:00Z"))
    assert outside.label is None and lab.stats.unlabeled["no_ground_truth"] == 1
    other_run = lab.label(ev("203.0.113.10", 40000, "172.16.10.20", 22, "2026-01-01T10:01:00Z", run="run-0043"))
    assert other_run.label is None


def test_state_and_metrics_are_never_labeled(tmp_path):
    lab = Labeler([_red(tmp_path)])
    e = lab.label(ev("203.0.113.10", 1, "172.16.10.10", 22, "2026-01-01T10:01:00Z", run="run-0042", kind="metric"))
    assert e.label is None and lab.stats.unlabeled["kind:metric"] == 1


def test_labels_are_rebuilt_not_trusted(tmp_path):
    e = ev("10.10.20.21", 1, "10.10.30.10", 53, "2026-01-01T10:01:00Z", run="run-0042")
    e.label, e.label_source = "malicious", "hand"
    assert Labeler([_red(tmp_path)]).label(e).label == "benign"


def test_smoke_replay_end_to_end(tmp_path):
    steps = tmp_path / "s.jsonl"
    steps.write_text(json.dumps({"exercise_run_id": "run-0001", "finding_id": "find-1", "source_ip": "198.51.100.10",
                                 "target_asset": "WEB-01", "t_start": "2026-01-01T00:00:00Z",
                                 "t_end": "2026-01-01T00:00:01Z", "technique": "T1190"}) + "\n")
    norm = Normalizer(assets=AssetInventory.load(ASSETS))
    events = list(norm.run(replay_dir_records(FIX / "smoke")))
    lab = Labeler([RedStepTruth(StepLog.load(steps))])
    labeled = list(lab.run(events))
    mal = [e for e in labeled if e.label == "malicious"]
    assert mal and all(e.finding_id == "find-1" for e in mal)
    assert {e.sensor for e in mal} == {"suricata", "zeek"}
    # DNS from WS-01 has no run id and no window: Red's log does not cover it.
    assert all(e.label is None for e in labeled if e.category == "dns")
    groups = group_events(labeled)
    web = [g for g in groups if g.asset_id == "WEB-01"]
    assert len(web) == 1 and web[0].finding_ids == {"find-1"} and web[0].alerts == 2


# --------------------------------------------------------------------------- CIC-IDS2017

CIC_HEADER = ("id,Flow ID,Src IP,Src Port,Dst IP,Dst Port,Protocol,Timestamp,Flow Duration,"
              "Total Fwd Packet,Label,Attempted Category")


def _cic_csv(tmp_path, rows):
    p = tmp_path / "tuesday.csv"
    p.write_text(CIC_HEADER + "\n" + "\n".join(rows) + "\n", encoding="cp1252")
    return p


def test_cic_corrected_flows(tmp_path):
    csv_path = _cic_csv(tmp_path, [
        "1,x,172.16.0.1,52000,192.168.10.50,21,6,2017-07-04 12:20:00.000000,5000000,10,FTP-Patator,-1",
        "2,x,172.16.0.1,52001,192.168.10.50,21,6,2017-07-04 12:21:00.000000,100,1,FTP-Patator - Attempted,0",
        "3,x,192.168.10.3,53,192.168.10.5,60000,17,2017-07-04 12:20:00.000000,1000,1,BENIGN,-1",
        "4,x,bad-ip,1,192.168.10.5,1,6,2017-07-04 12:20:00,1,1,BENIGN,-1",
    ])
    table = load_cic_flows([csv_path])
    assert table.rows == 3 and table.bad_rows == 1
    lab = Labeler([table])
    ds = "cic-ids2017/tuesday"
    hit = lab.label(ev("172.16.0.1", 52000, "192.168.10.50", 21, "2017-07-04T12:20:03Z", dataset=ds,
                       start="2017-07-04T12:20:00.5Z", end="2017-07-04T12:20:04Z"))
    assert (hit.label, hit.attack_class, hit.label_source, hit.mitre_technique) == \
        ("malicious", "FTP-Patator", "cic-ids2017-cns2022", "T1110")
    rev = lab.label(ev("192.168.10.50", 21, "172.16.0.1", 52000, "2017-07-04T12:20:01Z", dataset=ds))
    assert rev.label == "malicious"
    att = lab.label(ev("172.16.0.1", 52001, "192.168.10.50", 21, "2017-07-04T12:21:00Z", dataset=ds))
    assert att.label == "benign" and att.attack_class == "FTP-Patator - Attempted" and lab.stats.attempted == 1
    udp = lab.label(ev("192.168.10.5", 60000, "192.168.10.3", 53, "2017-07-04T12:20:00Z", dataset=ds, proto="udp"))
    assert udp.label == "benign" and udp.attack_class is None
    too_late = lab.label(ev("172.16.0.1", 52000, "192.168.10.50", 21, "2017-07-04T13:00:00Z", dataset=ds))
    assert too_late.label == "benign"  # covered by the dataset, but no flow record then
    lab_event = lab.label(ev("172.16.0.1", 52000, "192.168.10.50", 21, "2017-07-04T12:20:03Z"))
    assert lab_event.label is None  # dataset ground truth never touches lab events


def test_cic_attempted_policies(tmp_path):
    p = _cic_csv(tmp_path, ["2,x,172.16.0.1,52001,192.168.10.50,21,6,2017-07-04 12:21:00,100,1,"
                            "FTP-Patator - Attempted,0"])
    e = lambda: ev("172.16.0.1", 52001, "192.168.10.50", 21, "2017-07-04T12:21:00Z", dataset="cic-ids2017/tuesday")
    assert Labeler([load_cic_flows([p], attempted="malicious")]).label(e()).label == "malicious"
    sched = ScheduleTruth.load_cic(CIC_SCHEDULE)
    skipped = Labeler([load_cic_flows([p], attempted="skip"), sched]).label(e())
    assert skipped.label == "malicious" and skipped.label_source == "cic-ids2017-schedule"
    with pytest.raises(ValueError):
        load_cic_flows([p], attempted="maybe")


def test_original_cic_csv_local_time(tmp_path):
    p = tmp_path / "Tuesday-WorkingHours.pcap_ISCX.csv"
    p.write_text(" Source IP, Source Port, Destination IP, Destination Port, Protocol, Timestamp, Flow Duration, Label\n"
                 "172.16.0.1,52000,192.168.10.50,21,6,04/07/2017 09:20:00,1000000,FTP-Patator\n", encoding="cp1252")
    with pytest.raises(ValueError):
        load_cic_flows([p])  # different column names: refuse rather than guess


def test_cic_schedule_fallback():
    sched = ScheduleTruth.load_cic(CIC_SCHEDULE)
    assert len(sched.rules) >= 15
    lab = Labeler([sched])
    ds = "cic-ids2017/wednesday"
    hulk = lab.label(ev("172.16.0.1", 41000, "192.168.10.50", 80, "2017-07-05T13:50:00Z", dataset=ds))
    assert hulk.attack_class == "DoS Hulk" and hulk.mitre_technique == "T1499"
    hb = lab.label(ev("172.16.0.1", 45000, "192.168.10.51", 444, "2017-07-05T18:20:00Z", dataset=ds))
    assert hb.attack_class == "Heartbleed"
    normal = lab.label(ev("192.168.10.9", 50000, "192.168.10.3", 53, "2017-07-05T13:50:00Z", dataset=ds, proto="udp"))
    assert normal.label == "benign"
    scan = lab.label(ev("192.168.10.8", 50000, "192.168.10.12", 445, "2017-07-06T18:10:00Z",
                        dataset="cic-ids2017/thursday"))
    assert scan.attack_class in ("Infiltration", "Infiltration - Portscan")


# --------------------------------------------------------------------------- UNSW-NB15

def test_unsw_ground_truth(tmp_path):
    gt = tmp_path / "NUSW-NB15_GT.csv"
    gt.write_text(
        "Start time,Last time,Attack category,Attack subcategory,Protocol,Source IP,Source Port,"
        "Destination IP,Destination Port,Attack Name,Attack Reference,.\n"
        "1421927414,1421927416,Reconnaissance,HTTP,tcp,175.45.176.1,13284,149.171.126.16,80,Domino Web Server,-,1\n"
        "1421927420,1421927420,Exploits,Unix 'r' Service,udp,175.45.176.0,0x000b,149.171.126.10,53,x,-,1\n"
        "oops,,,,,,,,,,,\n", encoding="utf-8")
    table = load_unsw_gt([tmp_path])
    assert table.rows == 2 and table.bad_rows == 1
    lab = Labeler([table])
    ds = "unsw-nb15/2015-01-22"
    recon = lab.label(ev("175.45.176.1", 13284, "149.171.126.16", 80, "2015-01-22T11:50:15Z", dataset=ds))
    assert recon.label == "malicious" and recon.attack_class == "Reconnaissance: HTTP"
    assert recon.mitre_technique == "T1595"
    hexport = lab.label(ev("175.45.176.0", 11, "149.171.126.10", 53, "2015-01-22T11:50:20Z", dataset=ds, proto="udp"))
    assert hexport.label == "malicious"
    wrong_proto = lab.label(ev("175.45.176.0", 11, "149.171.126.10", 53, "2015-01-22T11:50:20Z", dataset=ds))
    assert wrong_proto.label == "benign"
    normal = lab.label(ev("59.166.0.1", 1000, "149.171.126.3", 22, "2015-01-22T11:50:15Z", dataset=ds))
    assert normal.label == "benign"
    assert lab.stats.as_dict()["labels"] == {"benign": 2, "malicious": 2}
