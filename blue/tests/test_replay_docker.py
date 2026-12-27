"""Replay the generated pcaps through the real Suricata and Zeek images.

This is the Phase 1 rule-test pattern: a capture that must trigger and a
benign one that must not. Skipped when Docker is not available; CI runs it
in the `replay` job.
"""
import json

import pytest

from pandemonium_blue.replay import pcapgen
from pandemonium_blue.replay.compose import docker_available
from pandemonium_blue.replay.runner import Replayer

pytestmark = pytest.mark.docker

if not docker_available():
    pytest.skip("Docker is not available", allow_module_level=True)


@pytest.fixture(scope="module")
def replays(tmp_path_factory):
    base = tmp_path_factory.mktemp("replay")
    pcap_dir = base / "pcaps"
    pcapgen.build_smoke("run-0042").write(pcap_dir / "smoke.pcap")
    pcapgen.build_benign().write(pcap_dir / "benign.pcap")
    r = Replayer(data_dir=base / "var", verbose=False)
    return {name: r.offline(pcap_dir / f"{name}.pcap") for name in ("smoke", "benign")}


def test_smoke_triggers_both_smoke_rules(replays):
    alerts = replays["smoke"].record["suricata"]["alerts"]
    sids = {k.split(":", 1)[0] for k in alerts}
    assert {"9000001", "9000002"} <= sids


def test_benign_triggers_nothing(replays):
    assert replays["benign"].alert_count == 0


def test_zeek_logs_run_id_and_community_id_matches_suricata(replays):
    out = replays["smoke"].out_dir
    http = [json.loads(line) for line in (out / "zeek" / "http.log").read_text().splitlines()]
    assert http[0]["exercise_run_id"] == "run-0042"
    assert http[0]["_sensor"] == "ids-01" and http[0]["_path"] == "http"

    conn = [json.loads(line) for line in (out / "zeek" / "conn.log").read_text().splitlines()]
    zeek_ids = {c["community_id"] for c in conn}
    eve = [json.loads(line) for line in (out / "suricata" / "eve.json").read_text().splitlines()]
    suri_ids = {e["community_id"] for e in eve if e.get("event_type") == "flow"}
    assert zeek_ids == suri_ids and len(zeek_ids) == 2


def test_suricata_logs_run_id_header(replays):
    eve = [json.loads(line) for line in (replays["smoke"].out_dir / "suricata" / "eve.json").read_text().splitlines()]
    http = next(e for e in eve if e["event_type"] == "http")
    headers = {h["name"]: h["value"] for h in http["http"]["request_headers"]}
    assert headers["X-Exercise-Run-Id"] == "run-0042"


def test_offline_replay_keeps_pcap_time(replays):
    eve = (replays["smoke"].out_dir / "suricata" / "eve.json").read_text().splitlines()
    first = json.loads(eve[0])
    assert first["timestamp"].startswith("2026-01-01T00:00:00")


def test_replay_record_is_complete(replays):
    rec = json.loads((replays["smoke"].out_dir / "replay.json").read_text())
    assert rec["pcap"]["sha256"] == replays["smoke"].record["pcap"]["sha256"]
    assert set(rec["images"]) == {"suricata", "zeek"}
    assert rec["zeek"]["http"] == 1


def _object_requests(path, ids):
    """One client on WS-01 opens /resource/<id> once for each id, with Python's own user agent."""
    b = pcapgen.PcapBuilder()
    for n, i in enumerate(ids):
        b.tcp_session("10.10.20.21", 42000 + n, "10.10.30.20", 80,
                      pcapgen._http_request(f"/resource/{i}", "app-01.lab", "Python-urllib/3.13"), pcapgen._http_response("{}"))
        b.gap(1)
    b.write(path)
    return path


def test_object_enumeration_alerts_on_the_third_request(tmp_path):
    r = Replayer(data_dir=tmp_path / "var", verbose=False)
    two = r.offline(_object_requests(tmp_path / "two.pcap", [1001, 1002])).record["suricata"]["alerts"]
    three = r.offline(_object_requests(tmp_path / "three.pcap", [1001, 1002, 1003])).record["suricata"]["alerts"]
    assert not [k for k in two if k.startswith("9000501:")]
    assert [n for k, n in three.items() if k.startswith("9000501:")] == [1]
