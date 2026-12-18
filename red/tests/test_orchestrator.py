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
from pandemonium_red.ledger import RunLedger
from pandemonium_red.orchestrator import Campaign, CampaignResult, RoundResult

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


# --- multi-step attack chaining (M03) -----------------------------------

class ChainExecutor(Executor):
    """Tool-aware fake: recon shows an open service, web_scan shows a vuln."""

    def __init__(self, recon="22/tcp open ssh", web=None) -> None:
        super().__init__(LAB)
        self._recon = recon
        self._web = web

    def _run(self, tool: str, target: str, **kwargs) -> ToolResult:
        # A real nuclei match line names the URL it matched, on the scanned target.
        web = self._web if self._web is not None else f"[CVE-1] [http] [high] {target}/x"
        raw = web if "web" in tool.lower() else self._recon
        return ToolResult(tool=tool, target=target, ok=True, raw=raw)


def test_campaign_builds_two_step_chain_when_vuln_found(tmp_path):
    res = Campaign(_gateway(tmp_path), ChainExecutor()).run_campaign()
    assert res.targets == 2
    assert res.verified == 2
    assert res.published == 2
    web = res.findings[0]
    # One finding, a real two-step kill-chain.
    assert [s.order for s in web.chain] == [1, 2]
    assert web.chain[0].technique == "T1046"   # recon
    assert web.chain[1].technique == "T1190"   # escalation
    assert web.is_verified
    assert "high" in web.verified_poc.lower()


def test_campaign_stops_at_recon_when_nothing_live(tmp_path):
    # recon finds nothing open -> we never escalate, nothing is verified.
    res = Campaign(_gateway(tmp_path), ChainExecutor(recon="all ports closed")).run_campaign()
    assert res.verified == 0
    assert res.published == 0
    # The chain has only the recon step; no web scan was attempted.
    assert all(len(f.chain) == 1 for f in res.findings)


# --- multi-round chess campaign -----------------------------------------

def test_chess_converges_after_resolving_everything(tmp_path):
    res = Campaign(_gateway(tmp_path), ChainExecutor()).run_chess(rounds=5)
    assert isinstance(res, CampaignResult)
    # Round 1 resolves both in-scope assets; round 2 has nothing left,
    # so the campaign stops early instead of playing all 5 rounds.
    assert len(res.rounds) == 1
    # The chain's evidence is a nuclei template match: a vulnerability was *detected*, but
    # nothing was exploited, so no asset counts as compromised (TASK 011).
    assert res.compromised == []
    assert sorted(res.detected) == ["AI-01", "WEB-01"]
    assert res.published == 2


def test_chess_records_an_audit_ledger(tmp_path):
    ledger = RunLedger("run-0001")
    Campaign(_gateway(tmp_path), ChainExecutor(), ledger=ledger).run_chess(rounds=3)
    stages = {e.stage for e in ledger.events}
    assert {"recon", "web_scan", "verify", "publish"} <= stages
    # Every event is tagged with the run id and a round number >= 1.
    assert all(e.exercise_run_id == "run-0001" for e in ledger.events)
    assert all(e.round >= 1 for e in ledger.events)
