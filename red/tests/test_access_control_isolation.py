"""C1/M1 regressions: causal workflow attribution and mutation isolation.

C1: a workflow finding must prove that the *final request under test* caused the
transition. Another actor changing the state at the same time is not a finding.

M1: a parameter probe must never leave shared state changed by default, and an
endpoint alias must not bypass that protection.
"""
from __future__ import annotations

import json
import pathlib

import pytest

from pandemonium_red.allowlist import Allowlist
from pandemonium_red.cli import main as cli_main
from pandemonium_red.engines import (
    AccessControlConfig,
    AccessControlEngine,
    ApplicationContext,
    HttpClient,
    ParameterProbe,
    RequestBudget,
    RequestStep,
    SessionManager,
    SyntheticAccount,
    TestStatus,
    WorkflowProbe,
    default_engines,
    to_finding,
)
from pandemonium_red.executor import DryRunExecutor
from pandemonium_red.gateway import Gateway, GatewayError
from pandemonium_red.orchestrator import Campaign
from pandemonium_red.planner import RulePlanner
from pandemonium_red.trust import authorization_differential_problems, record_problems


def _config(base, access_apps, **kwargs):
    accounts = [SyntheticAccount(username=name, password=data["password"],
                                 role=data["role"], owns=list(data["owns"]))
                for name, data in access_apps.ACCOUNTS.items()]
    return AccessControlConfig(login_url=base + "/login", accounts=accounts, **kwargs)


def _run(base, access_apps, *, max_requests=240, **kwargs):
    budget = RequestBudget(max_requests=max_requests, per_target=max_requests)
    http = HttpClient(Allowlist.from_entries(["127.0.0.1/32"]), budget,
                      timeout=2.0, total_timeout=4.0)
    ctx = ApplicationContext(asset_id="AC-LAB", base_url=base).crawl(http)
    return AccessControlEngine(_config(base, access_apps, **kwargs)).run(
        ctx, SessionManager(), http, budget)


def _gw(tmp_path):
    return Gateway(exercise_run_id="run-0001", mode="standalone", out_dir=tmp_path / "out")


def _assert_not_publishable(tmp_path, result):
    assert not any(e.kind == "diff" for e in result.evidence)
    finding = to_finding(result, exercise_run_id="run-0001", asset_id="AC-LAB")
    assert not finding.is_verified
    with pytest.raises(GatewayError):
        _gw(tmp_path).publish_finding(finding)


def _workflow(base, **over):
    return WorkflowProbe(
        "approval", base + "/workflow/final", "alice", base + "/workflow/state",
        valid_steps=(
            RequestStep("POST", base + "/workflow/request", user="bob"),
            RequestStep("POST", base + "/workflow/approve", {"target": "bob"}, user="admin"),
        ),
        control_user="bob", **over)


def _price(base, *, name="price", endpoint="/order/price", read="/order", value="1",
           forbidden="1", original="100", restore="/order/price", restore_price="100", **over):
    if restore:
        over.setdefault("restore_url", base + restore)
        over.setdefault("restore_data", {"price": restore_price})
    return ParameterProbe(name, base + endpoint, "alice", {"price": value}, base + read,
                          "price", original, forbidden, **over)


def _posts(app, prefix="/"):
    return [r for r in app.state["requests"]
            if r["method"] == "POST" and r["path"].startswith(prefix) and r["path"] != "/login"]


def _alice_price(app):
    return app.state["orders"]["alice"]["price"]


# --- C1: the transition must be caused by the request under test ------------

@pytest.mark.parametrize("attribution", ["version", "confirmation_reads"])
@pytest.mark.parametrize("honour", [True, False])
@pytest.mark.parametrize("race", ["complete-before", "noop-then-complete"])
def test_external_actor_transition_is_never_a_finding(
        serve_access_app, access_apps, tmp_path, race, honour, attribution):
    app, base = serve_access_app("vulnerable")
    app.state.update(race=race, honour_if_match=honour)
    result = _run(base, access_apps, workflows=[_workflow(base, attribution=attribution)])[0]
    assert app.state["workflows"]["alice"] == "completed"      # the race really happened
    assert result.status == TestStatus.INCONCLUSIVE
    _assert_not_publishable(tmp_path, result)


@pytest.mark.parametrize("honour", [True, False])
def test_external_approval_does_not_make_a_secure_workflow_vulnerable(
        serve_access_app, access_apps, tmp_path, honour):
    app, base = serve_access_app("secure")
    app.state.update(race="approve-before", honour_if_match=honour)
    result = _run(base, access_apps, workflows=[_workflow(base)])[0]
    assert result.status == TestStatus.INCONCLUSIVE
    _assert_not_publishable(tmp_path, result)


def test_server_ignoring_the_precondition_is_inconclusive(
        serve_access_app, access_apps, tmp_path):
    app, base = serve_access_app("vulnerable")
    app.state["honour_if_match"] = False
    result = _run(base, access_apps, workflows=[_workflow(base)])[0]
    assert result.status == TestStatus.INCONCLUSIVE
    assert "If-Match" in result.observations["reason"]
    _assert_not_publishable(tmp_path, result)


def test_denied_transition_is_still_rejected_without_precondition_support(
        serve_access_app, access_apps):
    app, base = serve_access_app("secure")
    app.state["honour_if_match"] = False
    result = _run(base, access_apps, workflows=[_workflow(base)])[0]
    assert result.status == TestStatus.REJECTED


def test_causally_bound_transition_is_verified_and_published(
        serve_access_app, access_apps, tmp_path):
    app, base = serve_access_app("vulnerable")
    result = _run(base, access_apps, workflows=[_workflow(base)])[0]
    assert result.status == TestStatus.VERIFIED
    finals = [r for r in _posts(app, "/workflow/final") if r["user"] == "alice"]
    assert [r["headers"]["if-match"] for r in finals] == ['"alice:pending"']
    finding = to_finding(result, exercise_run_id="run-0001", asset_id="AC-LAB")
    assert finding.is_verified and record_problems(finding) == []
    _gw(tmp_path).publish_finding(finding)


@pytest.mark.parametrize("race", ["complete-before", "noop-then-complete"])
@pytest.mark.parametrize("attribution", ["version", "confirmation_reads"])
def test_campaign_does_not_publish_an_external_transition(
        tmp_path, serve_access_app, access_apps, race, attribution):
    app, base = serve_access_app("vulnerable")
    app.state["race"] = race
    allowlist = Allowlist.from_entries(["127.0.0.1/32"])
    fixture = tmp_path / "assets.json"
    fixture.write_text(json.dumps({"assets": [{
        "asset_id": "AC-01", "ip_or_url": base + "/", "criticality_tier": "high"}]}),
        encoding="utf-8")
    engines = default_engines(access_control_config=_config(
        base, access_apps, workflows=[_workflow(base, attribution=attribution)]))
    campaign = Campaign(
        Gateway(exercise_run_id="run-0001", mode="standalone", fixture=fixture,
                allowlist=allowlist, out_dir=tmp_path / "out"),
        DryRunExecutor(allowlist), planner=RulePlanner(engines), engines=engines)
    outcome = campaign.run_round(max_attempts=1)
    assert (outcome.attempts, outcome.verified, outcome.published) == (1, 0, 0)
    assert not list((tmp_path / "out").glob("*.json"))


@pytest.mark.parametrize("change", [
    {"attribution": "confirmation_reads"},
    {"precondition_version": "other"},
    {"precondition_version": None},
    {"response_version": '"alice:pending"'},
    {"response_version": None},
    {"control": {"stale_precondition_status": 200}},
    {"control": {"stale_precondition_status": None}},
])
def test_trust_layer_requires_causal_workflow_evidence(serve_access_app, access_apps, change):
    _, base = serve_access_app("vulnerable")
    result = _run(base, access_apps, workflows=[_workflow(base)])[0]
    data = next(e.differential for e in result.evidence if e.kind == "diff")
    assert authorization_differential_problems("workflow", data) == []
    changed = {**data, **change}
    if "control" in change:
        changed["control"] = {**data["control"], **change["control"]}
    assert authorization_differential_problems("workflow", changed)


# --- M1: no probe leaves shared state changed by default --------------------

def test_mutation_without_isolation_sends_nothing(serve_access_app, access_apps, tmp_path):
    app, base = serve_access_app("vulnerable")
    result = _run(base, access_apps, parameters=[_price(base, restore="")])[0]
    assert result.status == TestStatus.INCONCLUSIVE
    assert _posts(app) == [] and _alice_price(app) == 100
    _assert_not_publishable(tmp_path, result)


def test_restored_mutation_is_verified_and_leaves_no_change(
        serve_access_app, access_apps, tmp_path):
    app, base = serve_access_app("vulnerable")
    result = _run(base, access_apps, parameters=[_price(base)])[0]
    assert result.status == TestStatus.VERIFIED
    assert result.observations["server_state_after"] == "1"
    assert _alice_price(app) == 100
    finding = to_finding(result, exercise_run_id="run-0001", asset_id="AC-LAB")
    assert finding.is_verified and record_problems(finding) == []
    _gw(tmp_path).publish_finding(finding)


def test_broken_restoration_is_found_before_the_mutation(
        serve_access_app, access_apps, tmp_path):
    app, base = serve_access_app("vulnerable")
    result = _run(base, access_apps, parameters=[_price(base, restore_price="abc")])[0]
    assert result.status == TestStatus.INCONCLUSIVE
    assert _alice_price(app) == 100
    assert not [r for r in _posts(app) if r["path"] != "/order/price"]
    assert len(_posts(app)) == 1                                # only the rehearsal
    _assert_not_publishable(tmp_path, result)


def test_restoration_to_a_wrong_value_is_reported(serve_access_app, access_apps, tmp_path):
    app, base = serve_access_app("vulnerable")
    results = _run(base, access_apps, parameters=[
        _price(base, restore_price="50"),
        _price(base, name="later", original="50"),
    ])
    assert [r.status for r in results] == [TestStatus.INCONCLUSIVE] * 2
    assert results[0].observations["state_left_changed"] is True
    assert len(_posts(app)) == 1                                # no tampered request
    _assert_not_publishable(tmp_path, results[0])


def test_noop_restoration_is_reported_and_blocks_later_mutations(
        serve_access_app, access_apps, tmp_path):
    app, base = serve_access_app("vulnerable")
    results = _run(base, access_apps, parameters=[
        _price(base, restore="/echo/price"),
        _price(base, name="alias", endpoint="/v2/order/price", read="/v2/order",
               original="1", value="2", forbidden="2", restore_price="1"),
    ])
    assert [r.status for r in results] == [TestStatus.INCONCLUSIVE] * 2
    assert results[0].observations["state_left_changed"] is True
    assert _alice_price(app) == 1                               # reported, not hidden
    assert _posts(app, "/v2/") == []
    for result in results:
        _assert_not_publishable(tmp_path, result)


@pytest.mark.parametrize("endpoint", ["/order/price/error", "/order/price/drop"])
def test_state_is_restored_when_the_mutation_response_fails(
        serve_access_app, access_apps, tmp_path, endpoint):
    app, base = serve_access_app("vulnerable")
    result = _run(base, access_apps, parameters=[_price(base, endpoint=endpoint)])[0]
    assert _posts(app)                                          # restoration was sent
    assert _alice_price(app) == 100
    assert result.status == TestStatus.INCONCLUSIVE
    assert not result.observations.get("state_left_changed")
    _assert_not_publishable(tmp_path, result)


def test_unexpected_state_change_is_restored(serve_access_app, access_apps, tmp_path):
    app, base = serve_access_app("vulnerable")
    result = _run(base, access_apps, parameters=[_price(base, value="7")])[0]
    assert result.status == TestStatus.INCONCLUSIVE
    assert result.observations["server_state_after"] == "7"
    assert _alice_price(app) == 100
    _assert_not_publishable(tmp_path, result)


@pytest.mark.parametrize("read", ["/order", "/v2/order"])
def test_endpoint_alias_cannot_bypass_the_mutation_guard(
        serve_access_app, access_apps, tmp_path, read):
    app, base = serve_access_app("vulnerable")
    results = _run(base, access_apps, parameters=[
        _price(base, restore="", disposable=True),
        _price(base, name="alias", endpoint="/v2/order/price", read=read, original="1",
               value="2", forbidden="2", restore="", disposable=True),
    ])
    assert [r.status for r in results] == [TestStatus.VERIFIED, TestStatus.INCONCLUSIVE]
    assert _posts(app, "/v2/") == [] and _alice_price(app) == 1
    _assert_not_publishable(tmp_path, results[1])


def test_restored_probes_can_share_the_same_state(serve_access_app, access_apps):
    app, base = serve_access_app("vulnerable")
    results = _run(base, access_apps, parameters=[
        _price(base),
        _price(base, name="alias", endpoint="/v2/order/price", read="/v2/order"),
    ])
    assert [r.status for r in results] == [TestStatus.VERIFIED] * 2
    assert _alice_price(app) == 100


def test_no_mutation_is_sent_without_budget_to_restore_it(serve_access_app, access_apps):
    # Whatever point the budget runs out at, the price is never left changed.
    for limit in range(8, 30):
        app, base = serve_access_app("vulnerable")
        result = _run(base, access_apps, max_requests=limit, parameters=[_price(base)])[0]
        assert _alice_price(app) == 100, limit
        assert result.status in (TestStatus.INCONCLUSIVE, TestStatus.VERIFIED)
    assert result.status == TestStatus.VERIFIED                 # the largest budget is enough


def _operator_config(**parameter):
    return {
        "accounts": [{"username": "alice", "token": "lab"}],
        "parameters": [{
            "name": "p", "endpoint": "http://127.0.0.1:9/x", "user": "alice",
            "params": {"price": "1"}, "read_url": "http://127.0.0.1:9/me",
            "state_field": "price", "original_value": "100", "forbidden_value": "1",
            **parameter}],
    }


def test_operator_config_requires_explicit_isolation():
    with pytest.raises(ValueError, match="restore_url"):
        AccessControlConfig.from_dict(_operator_config())
    with pytest.raises(ValueError, match="disposable"):
        AccessControlConfig.from_dict(_operator_config(disposable="false"))
    assert AccessControlConfig.from_dict(
        _operator_config(disposable=True)).parameters[0].disposable is True
    restored = AccessControlConfig.from_dict(_operator_config(
        restore_url="http://127.0.0.1:9/x", restore_data={"price": "100"}))
    assert restored.parameters[0].disposable is False


@pytest.mark.parametrize("change", [
    {"isolation": None}, {"isolation": "none"}, {"restored_digest": "0" * 64},
    {"restored_digest": None}, {"restore_status": 500}, {"restored_status": None},
])
def test_trust_layer_requires_mutation_isolation(serve_access_app, access_apps, change):
    _, base = serve_access_app("vulnerable")
    result = _run(base, access_apps, parameters=[_price(base)])[0]
    data = next(e.differential for e in result.evidence if e.kind == "diff")
    assert authorization_differential_problems("parameter_tampering", data) == []
    assert authorization_differential_problems("parameter_tampering", {**data, **change})


@pytest.mark.parametrize("restore,warned", [("/order/price", False), ("/echo/price", True)])
def test_cli_warns_when_target_state_was_left_changed(
        serve_access_app, access_apps, tmp_path, capsys, restore, warned):
    app, base = serve_access_app("vulnerable")
    config = tmp_path / "access.json"
    config.write_text(json.dumps({
        "login_url": base + "/login",
        "accounts": [{"username": "alice", "password": access_apps.ACCOUNTS["alice"]["password"]}],
        "parameters": [{
            "name": "price", "endpoint": base + "/order/price", "user": "alice",
            "params": {"price": "1"}, "read_url": base + "/order", "state_field": "price",
            "original_value": "100", "forbidden_value": "1",
            "restore_url": base + restore, "restore_data": {"price": "100"}}],
    }), encoding="utf-8")
    allowlist = pathlib.Path(__file__).resolve().parent.parent / "config" / "allowlist.example.yaml"
    assert cli_main(["--allowlist", str(allowlist), "accesscheck", base, "--config", str(config),
                     "--run-id", "run-0001", "--out", str(tmp_path / "out")]) == 0
    assert ("left changed" in capsys.readouterr().out) is warned
    assert (_alice_price(app) != 100) is warned
