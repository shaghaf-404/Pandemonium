"""Adversarial regressions for the TASK014.2 evidence/workflow/trust fixes.

Each test drives the real engine through the loopback fixture and the real
``to_finding`` / ``Gateway.publish_finding`` path. None of these tests assert on
a private helper alone: a false-positive finding that can reach the publication
sink is the failure mode under test.
"""
from __future__ import annotations

import json

import pytest

from pandemonium_red.allowlist import Allowlist
from pandemonium_red.engines import (
    AccessControlConfig,
    AccessControlEngine,
    ApplicationContext,
    HttpClient,
    ObjectProbe,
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
from pandemonium_red.trust import record_problems, resource_in_request


def _accounts(access_apps):
    return [SyntheticAccount(username=name, password=data["password"],
                             role=data["role"], owns=list(data["owns"]))
            for name, data in access_apps.ACCOUNTS.items()]


def _run(base, access_apps, **kwargs):
    config = AccessControlConfig(
        login_url=base + "/login", accounts=_accounts(access_apps), **kwargs)
    budget = RequestBudget(max_requests=240, per_target=160)
    http = HttpClient(Allowlist.from_entries(["127.0.0.1/32"]), budget,
                      timeout=2.0, total_timeout=4.0)
    ctx = ApplicationContext(asset_id="AC-LAB", base_url=base).crawl(http)
    results = AccessControlEngine(config).run(ctx, SessionManager(), http, budget)
    return results, http, ctx


def _gw(tmp_path):
    return Gateway(exercise_run_id="run-0001", mode="standalone",
                   out_dir=tmp_path / "out")


def _assert_not_publishable(tmp_path, result):
    finding = to_finding(result, exercise_run_id="run-0001", asset_id="AC-LAB")
    assert not finding.is_verified
    with pytest.raises(GatewayError):
        _gw(tmp_path).publish_finding(finding)
    return finding


def test_reflected_owner_marker_is_not_cross_user_access(
        serve_access_app, access_apps, tmp_path):
    _, base = serve_access_app("vulnerable")
    results, _, _ = _run(base, access_apps, objects=[
        ObjectProbe(
            "reflected-owner",
            base + "/resource/reflect/{object_id}?owner=alice",
            "1001", "1002", "alice", "bob", own_marker="alice",
        ),
    ])
    result = results[0]
    assert result.status == TestStatus.INCONCLUSIVE
    assert "reflected" in result.observations["reason"]
    assert not any(e.kind == "diff" for e in result.evidence)
    _assert_not_publishable(tmp_path, result)


def test_stale_workflow_version_is_not_attributable(
        serve_access_app, access_apps, tmp_path):
    _, base = serve_access_app("vulnerable")
    results, _, _ = _run(base, access_apps, workflows=[
        WorkflowProbe(
            "stale-version", base + "/workflow/final", "alice",
            base + "/workflow/state/stale",
            valid_steps=(
                RequestStep("POST", base + "/workflow/request", user="bob"),
                RequestStep("POST", base + "/workflow/approve", {"target": "bob"},
                            user="admin"),
            ),
            control_user="bob",
        ),
    ])
    result = results[0]
    assert result.status == TestStatus.INCONCLUSIVE
    assert not any(e.kind == "diff" for e in result.evidence)
    _assert_not_publishable(tmp_path, result)


def test_confirmation_reads_cannot_attribute_a_transition(
        serve_access_app, access_apps, tmp_path):
    _, base = serve_access_app("vulnerable")
    results, _, _ = _run(base, access_apps, workflows=[
        WorkflowProbe(
            "reads", base + "/workflow/final", "alice",
            base + "/workflow/state/stale",
            valid_steps=(
                RequestStep("POST", base + "/workflow/request", user="bob"),
                RequestStep("POST", base + "/workflow/approve", {"target": "bob"},
                            user="admin"),
            ),
            control_user="bob", attribution="confirmation_reads",
        ),
    ])
    result = results[0]
    assert result.status == TestStatus.INCONCLUSIVE
    assert "which actor" in result.observations["reason"]
    assert not any(e.kind == "diff" for e in result.evidence)
    _assert_not_publishable(tmp_path, result)


def test_authorization_evidence_without_attestation_cannot_verify(
        serve_access_app, access_apps, tmp_path):
    _, base = serve_access_app("vulnerable")
    results, _, _ = _run(base, access_apps, objects=[
        ObjectProbe("alice-resource", base + "/resource/{object_id}",
                    "1001", "1002", "alice", "bob"),
    ])
    result = results[0]
    assert result.status == TestStatus.VERIFIED
    diff = next(e for e in result.evidence if e.kind == "diff")
    diff.attestation = ""
    diff.attestation_payload = None
    _assert_not_publishable(tmp_path, result)


def test_authorization_attestation_cannot_be_replayed(
        serve_access_app, access_apps, tmp_path):
    _, base = serve_access_app("vulnerable")
    results, _, _ = _run(base, access_apps, objects=[
        ObjectProbe("alice-resource", base + "/resource/{object_id}",
                    "1001", "1002", "alice", "bob"),
    ])
    finding = to_finding(results[0], exercise_run_id="run-0001", asset_id="AC-LAB")
    assert finding.is_verified and record_problems(finding) == []
    gateway = _gw(tmp_path)
    gateway.publish_finding(finding)
    with pytest.raises(GatewayError, match="replayed"):
        gateway.publish_finding(finding)


def test_operator_sensitive_value_is_redacted_from_publication(
        serve_access_app, access_apps, tmp_path):
    _, base = serve_access_app("vulnerable")
    results, _, _ = _run(
        base, access_apps,
        sensitive_fields=("price",),
        parameters=[
            ParameterProbe("price", base + "/order/price", "alice", {"price": "1"},
                           base + "/order", "price", "100", "1",
                           restore_url=base + "/order/price", restore_data={"price": "100"}),
        ],
    )
    result = results[0]
    assert result.status == TestStatus.VERIFIED
    finding = to_finding(result, exercise_run_id="run-0001", asset_id="AC-LAB")
    assert finding.is_verified
    out = _gw(tmp_path).publish_finding(finding)
    payload = json.loads(open(out["written"], encoding="utf-8").read())
    serialized = json.dumps(payload)
    assert "initial-lab-pass" not in serialized
    diff = payload["verification"]["differential"]
    assert diff["sensitive"] is True
    assert diff["original"] != "100" and diff["after"] != "1"
    assert diff["original"].startswith("<redacted:") and diff["after"].startswith("<redacted:")
    assert payload["confirmation"] == "exploit"


def test_contradictory_ownership_is_rejected_before_network_use(access_apps):
    config = AccessControlConfig(
        login_url="http://127.0.0.1:9/login",
        accounts=_accounts(access_apps),
        objects=[ObjectProbe("wrong-owner", "http://127.0.0.1:9/resource/{object_id}",
                             "1002", "1001", "alice", "bob")],
    )
    with pytest.raises(ValueError, match="not owned"):
        config.validated()


def test_campaign_does_not_publish_a_reflected_owner_finding(
        tmp_path, serve_access_app, access_apps):
    _, base = serve_access_app("vulnerable")
    config = AccessControlConfig(
        login_url=base + "/login",
        accounts=_accounts(access_apps),
        objects=[ObjectProbe(
            "reflected-owner",
            base + "/resource/reflect/{object_id}?owner=alice",
            "1001", "1002", "alice", "bob", own_marker="alice",
        )],
    )
    allowlist = Allowlist.from_entries(["127.0.0.1/32"])
    fixture = tmp_path / "assets.json"
    fixture.write_text(json.dumps({"assets": [{
        "asset_id": "AC-01", "ip_or_url": base.rstrip("/") + "/",
        "criticality_tier": "high",
    }]}), encoding="utf-8")
    gateway = Gateway(exercise_run_id="run-0001", mode="standalone",
                      fixture=fixture, allowlist=allowlist, out_dir=tmp_path / "out")
    engines = default_engines(access_control_config=config)
    campaign = Campaign(gateway, DryRunExecutor(allowlist),
                        planner=RulePlanner(engines), engines=engines)
    result = campaign.run_round(max_attempts=1)
    assert result.attempts == 1
    assert result.verified == 0
    assert result.published == 0
    assert not list((tmp_path / "out").glob("*.json"))


def test_engine_run_state_does_not_leak_between_runs(serve_access_app, access_apps):
    _, base = serve_access_app("vulnerable")
    config = AccessControlConfig(
        login_url=base + "/login",
        accounts=_accounts(access_apps),
        objects=[ObjectProbe("alice-resource", base + "/resource/{object_id}",
                             "1001", "1002", "alice", "bob")],
    )
    engine = AccessControlEngine(config)

    def one_run(run_id):
        budget = RequestBudget(max_requests=100, per_target=60)
        http = HttpClient(Allowlist.from_entries(["127.0.0.1/32"]), budget,
                          timeout=2.0, total_timeout=4.0)
        ctx = ApplicationContext(asset_id="AC-LAB", base_url=base,
                                 exercise_run_id=run_id).crawl(http)
        return engine.run(ctx, SessionManager(), http, budget)

    first = one_run("run-0001")
    second = one_run("run-0002")
    assert first[0].status == TestStatus.VERIFIED
    assert second[0].status == TestStatus.VERIFIED
    assert first[0].exercise_run_id == "run-0001"
    assert second[0].exercise_run_id == "run-0002"


def test_resource_identity_requires_an_exact_path_segment():
    base = "http://127.0.0.1:8090/resource/1001"
    assert resource_in_request("1001", base)
    assert not resource_in_request("100", base)
    assert not resource_in_request("1001x", base)
    assert resource_in_request("1001", "http://127.0.0.1:8090/r?id=1001")
    assert not resource_in_request("100", "http://127.0.0.1:8090/r?id=1001")
