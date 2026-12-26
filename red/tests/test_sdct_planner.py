"""Planner-driven selection of the access-control execution strategy (SDCT).

The planner owns the decision of when to run Scenario-Driven Counterfactual
Testing versus Traditional Mode. These tests pin that policy: SDCT is chosen for
stateful/ownership workflows, Traditional when conventional authorization
suffices, both when justified, and never merely because an endpoint exists —
with the rationale recorded.
"""
from __future__ import annotations

from pandemonium_red.engines import (AccessControlConfig, ObjectProbe,
                                      SyntheticAccount, default_engines)
from pandemonium_red.engines.context import ApplicationContext
from pandemonium_red.gateway import AssetProfile
from pandemonium_red.planner import (RulePlanner, StrategyDecision, StrategyEvidence,
                                      select_access_strategy)

WEB = AssetProfile("AC-01", "http://127.0.0.1:9/", "high")


def _ctx(endpoints=(), openapi=None):
    ctx = ApplicationContext(asset_id="AC-01", base_url="http://127.0.0.1:9/")
    for url in endpoints:
        ctx.add_endpoint(url, "POST")
    ctx.openapi = openapi
    return ctx


def _evidence(**kw):
    return StrategyEvidence(**kw)


# -- select_access_strategy: the four preferences ------------------------

def test_traditional_preference_runs_only_traditional():
    d = select_access_strategy(_evidence(configured_traditional=True), "traditional")
    assert (d.runs_traditional, d.runs_sdct) == (True, False)
    assert d.mode == "traditional"


def test_sdct_preference_runs_only_sdct_with_heuristic():
    d = select_access_strategy(_evidence(configured_traditional=True), "sdct")
    assert (d.runs_traditional, d.runs_sdct, d.allow_heuristic) == (False, True, True)


def test_both_preference_runs_both():
    d = select_access_strategy(_evidence(configured_traditional=True, has_openapi=True), "both")
    assert d.runs_traditional and d.runs_sdct and d.mode == "both"


# -- auto: evidence decides ---------------------------------------------

def test_auto_picks_sdct_on_workflow_evidence():
    d = select_access_strategy(
        _evidence(configured_traditional=True, has_openapi=True), "auto")
    assert d.runs_sdct and d.runs_traditional and d.mode == "both"
    assert d.rationale["confidence"] == "high"


def test_auto_picks_traditional_when_no_workflow_evidence():
    # conventional authz probes configured, but nothing suggests a workflow
    d = select_access_strategy(_evidence(configured_traditional=True), "auto")
    assert d.runs_traditional and not d.runs_sdct
    assert "no business-workflow evidence" in d.rationale["uncertainty"]


def test_auto_does_not_pick_sdct_just_because_endpoints_exist():
    # endpoints present but none state-dependent, no spec, no scenario
    ev = _evidence(configured_traditional=True, methods=("GET",), endpoint_count=12)
    d = select_access_strategy(ev, "auto")
    assert not d.runs_sdct, "SDCT must need a workflow signal, not just endpoints"


def test_auto_none_when_nothing_configured_and_no_evidence():
    d = select_access_strategy(_evidence(), "auto")
    assert d.mode == "none" and not d.runs_sdct and not d.runs_traditional


def test_rationale_records_indicators_and_budget():
    ev = _evidence(has_scenarios=True, stateful_endpoints=("/book/pay",), methods=("POST",))
    d = select_access_strategy(ev, "auto")
    r = d.rationale
    assert any("scenario" in i for i in r["indicators"])
    assert r["confidence"] == "high"
    assert r["allocated_budget"]  # a budget is recorded when SDCT runs


# -- StrategyEvidence.from_context --------------------------------------

def test_evidence_detects_openapi_link_and_stateful_endpoints():
    ctx = _ctx(endpoints=["http://h/openapi.json", "http://h/booking/pay",
                          "http://h/static/logo.png"])
    config = AccessControlConfig()
    ev = StrategyEvidence.from_context(ctx, config)
    assert ev.has_openapi
    assert any("pay" in u for u in ev.stateful_endpoints)
    assert ev.workflow_signal


def test_evidence_flat_site_has_no_workflow_signal():
    ctx = _ctx(endpoints=["http://h/about", "http://h/contact"])
    ev = StrategyEvidence.from_context(ctx, AccessControlConfig())
    assert not ev.workflow_signal


# -- RulePlanner integration --------------------------------------------

def _config_with_scenarios():
    return AccessControlConfig(
        accounts=[SyntheticAccount("alice", "p", "user", []),
                  SyntheticAccount("bob", "p", "user", [])],
        sdct=True)


def test_planner_selects_engine_for_sdct_only_config():
    # a config with no traditional probe but SDCT enabled is still selectable
    engines = default_engines(access_control_config=_config_with_scenarios())
    action = RulePlanner(engines).propose(
        AssetProfile("AC-01", "http://127.0.0.1:9/", "high"), [])
    assert action.engine == "access-control"
    assert action.strategy == "sdct"


def test_planner_prefers_both_when_traditional_and_sdct_configured():
    config = AccessControlConfig(
        accounts=[SyntheticAccount("alice", "p", "user", ["1"]),
                  SyntheticAccount("bob", "p", "user", ["2"])],
        objects=[ObjectProbe("o", "http://127.0.0.1:9/r/{object_id}", "1", "2", "alice", "bob")],
        sdct=True)
    engines = default_engines(access_control_config=config)
    action = RulePlanner(engines).propose(WEB, [])
    assert action.engine == "access-control"
    assert action.strategy == "both"


def test_planner_defaults_to_auto_for_traditional_only_config():
    config = AccessControlConfig(
        accounts=[SyntheticAccount("alice", "p", "user", ["1"]),
                  SyntheticAccount("bob", "p", "user", ["2"])],
        objects=[ObjectProbe("o", "http://127.0.0.1:9/r/{object_id}", "1", "2", "alice", "bob")])
    engines = default_engines(access_control_config=config)
    action = RulePlanner(engines).propose(WEB, [])
    assert action.strategy == "auto"


def test_planner_skips_engine_when_not_eligible():
    engines = default_engines()  # unconfigured, SDCT off
    action = RulePlanner(engines).propose(WEB, [])
    assert action.engine != "access-control"
