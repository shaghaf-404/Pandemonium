"""Replay command lines are built correctly, without running Docker."""
import json
from pathlib import Path

import pytest

from pandemonium_blue.replay import runner
from pandemonium_blue.replay.compose import Compose


def test_suricata_offline_args_default():
    args = runner.suricata_offline_args("a.pcap")
    assert args[:2] == ["-r", "/pcap/a.pcap"]
    assert "--include" in args and "/etc/pandemonium/suricata/pandemonium.yaml" in args
    assert ["--runmode", "single"] == args[args.index("--runmode"):args.index("--runmode") + 2]
    assert not any(a.startswith("vars.address-groups.HOME_NET") for a in args)


def test_suricata_offline_home_net_override():
    args = runner.suricata_offline_args("a.pcap", ["192.168.10.0/24", "10.0.0.0/8"])
    assert "vars.address-groups.HOME_NET=[192.168.10.0/24,10.0.0.0/8]" in args


def test_zeek_offline_args_local_nets():
    args = runner.zeek_offline_args("b.pcap", ["149.171.126.0/24"])
    assert args[:4] == ["zeek", "-C", "-r", "/pcap/b.pcap"]
    assert args[-1] == "Site::local_nets += { 149.171.126.0/24 }"


@pytest.mark.parametrize("kwargs,flag", [
    ({}, "--multiplier=1"),
    ({"multiplier": 4}, "--multiplier=4"),
    ({"mbps": 50}, "--mbps=50"),
    ({"topspeed": True}, "--topspeed"),
])
def test_tcpreplay_speed(kwargs, flag):
    args = runner.tcpreplay_args("c.pcap", **kwargs)
    assert args[0] == flag and args[-1] == "/pcap/c.pcap"


def test_tcpreplay_rejects_two_speeds():
    with pytest.raises(ValueError):
        runner.tcpreplay_args("c.pcap", multiplier=2, topspeed=True)


def test_compose_run_service():
    cmd = Compose(project_dir=Path("/x/blue")).run_service("zeek-offline", ["zeek", "-r", "/pcap/a"])
    assert cmd[:2] == ["docker", "compose"]
    assert cmd[cmd.index("--profile") + 1] == "replay"
    assert cmd[-4:] == ["zeek-offline", "zeek", "-r", "/pcap/a"]
    assert "--rm" in cmd and "--no-deps" in cmd


@pytest.mark.parametrize("raw,clean", [
    ("Monday-WorkingHours", "Monday-WorkingHours"),
    ("22-1-2015/10", "22-1-2015-10"),
    ("../../etc", "etc"),
    ("///", "replay"),
])
def test_safe_name(raw, clean):
    assert runner.safe_name(raw) == clean


def test_output_dir(tmp_path):
    r = runner.Replayer(data_dir=tmp_path, verbose=False)
    assert r.output_dir("s1") == tmp_path / "offline" / "s1"


def test_ingest_appends_only_alerts_and_notices(tmp_path):
    out = tmp_path / "offline" / "run"
    (out / "suricata").mkdir(parents=True)
    (out / "zeek").mkdir(parents=True)
    (out / "suricata" / "eve.json").write_text(
        json.dumps({"event_type": "flow"}) + "\n" + json.dumps({"event_type": "alert", "alert": {}}) + "\n")
    (out / "zeek" / "notice.log").write_text(json.dumps({"_path": "notice", "note": "X"}) + "\n")
    r = runner.Replayer(data_dir=tmp_path, verbose=False)
    assert r.ingest_into_wazuh(out, "run") == {"suricata": 1, "zeek": 1}
    assert r.ingest_into_wazuh(out, "run2") == {"suricata": 1, "zeek": 1}
    lines = (tmp_path / "ingest" / "suricata-eve.json").read_text().splitlines()
    assert [json.loads(x)["pandemonium_replay"] for x in lines] == ["run", "run2"]
    assert "pandemonium_replay" not in (out / "suricata" / "eve.json").read_text()


def test_summarize_eve_counts(tmp_path):
    eve = tmp_path / "eve.json"
    lines = [
        {"event_type": "alert", "alert": {"signature_id": 9000001, "signature": "x"}},
        {"event_type": "alert", "alert": {"signature_id": 9000001, "signature": "x"}},
        {"event_type": "flow"},
    ]
    eve.write_text("\n".join(json.dumps(x) for x in lines) + "\nnot json\n", encoding="utf-8")
    s = runner.summarize_eve(eve)
    assert s["event_types"] == {"alert": 2, "flow": 1}
    assert s["alerts"] == {"9000001:x": 2}
    assert s["bad_lines"] == 1


def test_config_fingerprint_covers_every_sensor_config():
    fp = runner.config_fingerprint()
    assert "configs/suricata/pandemonium.yaml" in fp
    assert "configs/suricata/rules/local.rules" in fp
    assert "configs/zeek/site/pandemonium.zeek" in fp
    assert all(len(v) == 64 for v in fp.values())


def test_offline_refuses_to_overwrite(tmp_path):
    pcap = tmp_path / "a.pcap"
    pcap.write_bytes(b"x")
    out = tmp_path / "offline" / "a"
    out.mkdir(parents=True)
    (out / "old").write_text("keep me")
    with pytest.raises(FileExistsError):
        runner.Replayer(data_dir=tmp_path, verbose=False).offline(pcap)
