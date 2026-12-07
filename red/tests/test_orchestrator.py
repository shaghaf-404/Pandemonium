"""Tests for the orchestrator — the full closed loop, offline.

A fake executor returns canned scan output so one round runs end to end with no
network: gateway (fixture) -> propose -> verify -> publish (to a temp folder).
The guarantees under test: out-of-scope targets are dropped, only confirmed
findings are published, and nothing is written when the scan can't confirm.
"""
from __future__ import annotations

import json

from pandemonium_red.allowlist import Allowlist
from pandemonium_red.executor import Executor, ToolResult
from pandemonium_red.gateway import Gateway
from pandemonium_red.orchestrator import Campaign, RoundResult

LAB = Allowlist.from_entries(["172.16.10.0/24"])

ASSETS = {
    "assets": [
        {"asset_id": "WEB-01", "ip_or_url": "http://172.16.10.10:3000", "criticality_tier": "high"},
        {"asset_id": "AI-01", "ip_or_url": "http://172.16.10.20", "criticality_tier": "medium"},
        # DC-01 is outside the lab allowlist and must be dropped before any scan.
        {"asset_id": "DC-01", "ip_or_url": "10.10.30.10", "criticality_tier": "critical"},
    ]
}


class FakeExecutor(Executor):
    def __init__(self, raw: str, ok: bool = True) -> None:
        super().__init__(LAB)
        self._raw = raw
        self._ok = ok

    def _run(self, tool: str, target: str, **kwargs) -> ToolResult:
        return ToolResult(tool=tool, target=target, ok=self._ok, raw=self._raw)


def _gateway(tmp_path):
    fixture = tmp_path / "assets.json"
    fixture.write_text(json.dumps(ASSETS), encoding="utf-8")
    return Gateway(
        exercise_run_id="run-0001",
        mode="standalone",
        fixture=fixture,
        allowlist=LAB,
        out_dir=tmp_path / "out",
    )


def test_full_loop_publishes_only_verified(tmp_path):
    camp = Campaign(_gateway(tmp_path), FakeExecutor("3000/tcp open http"))
    res = camp.run_round()

    assert isinstance(res, RoundResult)
    assert res.targets == 2        # DC-01 filtered out by the allowlist
    assert res.verified == 2
    assert res.rejected == 0
    assert res.published == 2
    # Two findings written to the standalone out folder.
    assert len(list((tmp_path / "out").glob("*.json"))) == 2
    # Each published finding carries real evidence.
    assert all("open" in f.verified_poc.lower() for f in res.findings)


def test_nothing_published_when_scan_cannot_confirm(tmp_path):
    camp = Campaign(_gateway(tmp_path), FakeExecutor("3000/tcp closed http"))
    res = camp.run_round()

    assert res.targets == 2
    assert res.verified == 0
    assert res.rejected == 2
    assert res.published == 0
    assert not list((tmp_path / "out").glob("*.json"))


def test_targets_ordered_most_critical_first(tmp_path):
    camp = Campaign(_gateway(tmp_path), FakeExecutor("open"))
    res = camp.run_round()
    order = [f.target_asset for f in res.findings]
    assert order == ["WEB-01", "AI-01"]  # high before medium
