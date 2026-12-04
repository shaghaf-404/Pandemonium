"""normalize, label and correlate from the command line, as a teammate runs them."""
import json
import shutil
from pathlib import Path

from pandemonium_blue.cli import main

FIX = Path(__file__).parent / "fixtures"


def test_normalize_label_correlate(tmp_path, capsys):
    out = tmp_path / "smoke"
    steps = tmp_path / "steps.jsonl"
    steps.write_text(json.dumps({"exercise_run_id": "run-0001", "finding_id": "find-1", "source_ip": "198.51.100.10",
                                 "target_asset": "WEB-01", "t_start": "2026-01-01T00:00:00Z",
                                 "t_end": "2026-01-01T00:00:01Z"}) + "\n")
    runs = tmp_path / "runs.jsonl"
    runs.write_text(json.dumps({"exercise_run_id": "run-0001", "t_open": "2025-12-31T23:59:00Z",
                                "t_close": "2026-01-01T00:10:00Z"}) + "\n")
    assert main(["normalize", str(FIX / "smoke"), "--wazuh-file", str(FIX / "wazuh-alerts.json"),
                 "--runs", str(runs), "--out", str(out), "--strict"]) == 0
    summary = json.loads((out / "normalize.json").read_text())
    st = summary["stats"]
    assert st["accounted"] and st["rejected_total"] == 0 and st["emitted"] > 10
    assert [s["input"].rsplit("/", 1)[-1] for s in summary["sources"]] == ["smoke", "wazuh-alerts.json"]
    assert (out / "rejects.jsonl").read_text() == ""

    assert main(["label", str(out / "events.jsonl"), "--steplog", str(steps), "--runs", str(runs)]) == 0
    labels = json.loads((out / "labeled.labels.json").read_text())
    assert labels["stats"]["labels"]["malicious"] >= 6
    assert labels["output_sha256"] and labels["ground_truth"][0]["source"] == "red-steplog"

    assert main(["correlate", str(out / "labeled.jsonl")]) == 0
    groups = [json.loads(l) for l in (out / "groups.jsonl").read_text().splitlines()]
    web = next(g for g in groups if g["asset_id"] == "WEB-01" and g["exercise_run_id"] == "run-0001")
    assert web["finding_ids"] == ["find-1"] and web["alerts"] == 2
    assert "every record accounted for: yes" in capsys.readouterr().out


def test_strict_fails_on_rejects(tmp_path):
    eve = tmp_path / "eve.json"
    eve.write_text("{bad\n")
    assert main(["normalize", "--eve", str(eve), "--out", str(tmp_path / "o")]) == 0
    assert main(["normalize", "--eve", str(eve), "--out", str(tmp_path / "o"), "--strict"]) == 1
    rej = json.loads((tmp_path / "o" / "rejects.jsonl").read_text())
    assert rej["reason"] == "json" and rej["raw_ref"].endswith(":1")


def test_dataset_folder_tags_events(tmp_path):
    day = tmp_path / "cic-ids2017" / "tuesday" / "Tuesday-WorkingHours"
    shutil.copytree(FIX / "smoke", day)
    meta = json.loads((day / "replay.json").read_text())
    meta["dataset"] = {"id": "cic-ids2017", "day": "tuesday"}
    (day / "replay.json").write_text(json.dumps(meta))
    out = tmp_path / "n"
    assert main(["normalize", str(tmp_path / "cic-ids2017"), "--out", str(out), "--no-assets"]) == 0
    events = [json.loads(l) for l in (out / "events.jsonl").read_text().splitlines()]
    assert events and {e["dataset"] for e in events} == {"cic-ids2017/tuesday"}
    assert main(["label", str(out / "events.jsonl"), "--cic-schedule"]) == 0
    labels = json.loads((out / "labeled.labels.json").read_text())["stats"]
    assert labels["labels"].get("benign", 0) > 0 and "malicious" not in labels["labels"]


def test_label_needs_ground_truth(tmp_path, capsys):
    f = tmp_path / "e.jsonl"
    f.write_text("")
    assert main(["label", str(f)]) == 2
    assert "no ground truth" in capsys.readouterr().err
