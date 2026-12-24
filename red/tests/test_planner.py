"""Tests for the planner (the brain) and its safety clamps.

No model and no network: the RulePlanner is deterministic, and the LLMPlanner's
single network call is patched. What matters most is proven directly — the
planner can never redirect to a new host and never emits an unknown tool.
"""
from __future__ import annotations

from pandemonium_red.gateway import AssetProfile
from pandemonium_red.planner import (
    DEFAULT_TOOL,
    AttackAction,
    FallbackPlanner,
    LLMPlanner,
    RulePlanner,
    build_planner,
)

WEB = AssetProfile(asset_id="WEB-01", ip_or_url="http://172.16.10.10:3000", criticality_tier="high")


def test_rule_planner_adapts_on_failure():
    p = RulePlanner()
    first = p.propose(WEB, history=[])
    assert first.technique == "T1190"  # bold move first

    second = p.propose(WEB, history=[first])
    assert second.technique == "T1046"  # different move after failure

    # Out of ideas once both have been tried.
    assert p.propose(WEB, history=[first, second]) is None


def test_action_to_finding_pins_target_and_technique():
    action = AttackAction(
        asset_id="WEB-01",
        target="http://172.16.10.10:3000",
        tool="recon",
        technique="T1046",
        title="Exposed service on WEB-01",
    )
    f = action.to_finding("run-0001")
    assert f.target_asset == "WEB-01"
    assert f.exercise_run_id == "run-0001"
    assert f.exploit_status == "unverified"  # never trusted before verification
    assert f.chain[0].target == "http://172.16.10.10:3000"


def test_llm_planner_parses_json_action(monkeypatch):
    p = LLMPlanner()
    monkeypatch.setattr(
        p, "_ask",
        lambda prompt: '{"tool":"recon","technique":"t1046","title":"x","rationale":"r"}',
    )
    action = p.propose(WEB, history=[])
    assert action.technique == "T1046"
    assert action.target == WEB.ip_or_url  # pinned to the asset


def test_llm_planner_clamps_unknown_tool_and_ignores_model_target(monkeypatch):
    p = LLMPlanner()
    # Model tries an unknown tool AND a different host — both must be neutralised.
    monkeypatch.setattr(
        p, "_ask",
        lambda prompt: '{"tool":"nuke","technique":"T1190","target":"8.8.8.8","title":"x"}',
    )
    action = p.propose(WEB, history=[])
    assert action.tool == DEFAULT_TOOL        # unknown tool clamped
    assert action.target == WEB.ip_or_url     # model's host ignored


def test_llm_planner_returns_none_on_bad_output(monkeypatch):
    p = LLMPlanner()
    monkeypatch.setattr(p, "_ask", lambda prompt: "not json at all")
    assert p.propose(WEB, history=[]) is None


def test_build_planner_picks_the_right_brain():
    assert isinstance(build_planner("rule"), RulePlanner)
    assert isinstance(build_planner("llm"), FallbackPlanner)
    assert isinstance(build_planner(), RulePlanner)  # default is offline-safe


def test_fallback_uses_backup_when_primary_is_silent():
    class _Silent(RulePlanner):
        def propose(self, asset, history):
            return None

    fb = FallbackPlanner(_Silent(), RulePlanner())
    action = fb.propose(WEB, history=[])
    assert action is not None  # the rule backup filled the gap
    assert action.technique == "T1190"


def test_fallback_prefers_primary_when_it_answers():
    fb = FallbackPlanner(RulePlanner(), RulePlanner())
    assert fb.propose(WEB, history=[]).technique == "T1190"


def test_available_false_when_ollama_down():
    # Since TASK 010 the planner talks through the backend client, not urllib: point it
    # at a port nothing listens on (no patching of urlopen needed or possible).
    import socket

    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    assert LLMPlanner(base_url=f"http://127.0.0.1:{port}").available() is False
