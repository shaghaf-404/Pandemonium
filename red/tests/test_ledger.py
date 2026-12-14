"""Tests for the audit ledger."""
from __future__ import annotations

import json

from pandemonium_red.ledger import RunLedger


def test_records_events_with_run_id_and_round():
    led = RunLedger("run-0042")
    led.record("recon", "WEB-01", "service discovery", "open", round=1)
    led.record("publish", "WEB-01", "report to GRC", "published", detail="find-x", round=1)

    assert len(led.events) == 2
    assert led.events[0].exercise_run_id == "run-0042"
    assert led.events[0].stage == "recon"
    assert led.events[1].outcome == "published"
    assert led.events[0].ts  # timestamp was stamped


def test_counts_tallies_by_outcome():
    led = RunLedger("run-1")
    led.record("recon", "a", "x", "open")
    led.record("recon", "b", "x", "none")
    led.record("web_scan", "a", "x", "vuln")
    assert led.counts() == {"open": 1, "none": 1, "vuln": 1}


def test_jsonl_is_one_valid_json_object_per_line():
    led = RunLedger("run-1")
    led.record("recon", "a", "x", "open")
    led.record("web_scan", "a", "x", "vuln")
    lines = led.to_jsonl().splitlines()
    assert len(lines) == 2
    for line in lines:
        json.loads(line)  # each line parses


def test_write_creates_file(tmp_path):
    led = RunLedger("run-1")
    led.record("recon", "a", "x", "open")
    path = led.write(tmp_path / "out" / "ledger.jsonl")
    assert path.exists()
    assert json.loads(path.read_text(encoding="utf-8").splitlines()[0])["stage"] == "recon"
