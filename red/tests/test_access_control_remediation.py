"""Regression tests for the adversarial findings against M02-03.

These are deliberately hostile local fixtures: denial pages that still contain a
marker, a state change that is not attributable, a failed login that still sets a
cookie, and a secret-bearing state field. None may become a published exploit.
"""
from __future__ import annotations

import json

import pytest

from pandemonium_red.allowlist import Allowlist
from pandemonium_red.engines import (
    AccessControlConfig,
    AccessControlEngine,
    ApplicationContext,
    Evidence,
    HttpClient,
    ObjectProbe,
    ParameterProbe,
    RequestBudget,
    RequestStep,
    SessionManager,
    SyntheticAccount,
    TestResult,
    TestStatus,
    VerticalProbe,
    VulnCategory,
    WorkflowProbe,
    to_finding,
)
from pandemonium_red.engines.access_control import _field_value
from pandemonium_red.gateway import Gateway, GatewayError
from pandemonium_red.trust import record_problems


def _accounts(access_apps):
    return [SyntheticAccount(username=name, password=data["password"],
                             role=data["role"], owns=list(data["owns"]))
            for name, data in access_apps.ACCOUNTS.items()]


def _run(base, access_apps, **kwargs):
    config = AccessControlConfig(
        login_url=base + "/login", accounts=_accounts(access_apps), **kwargs)
    budget = RequestBudget(max_requests=200, per_target=120)
    http = HttpClient(Allowlist.from_entries(["127.0.0.1/32"]), budget,
                      timeout=2.0, total_timeout=4.0)
    ctx = ApplicationContext(asset_id="AC-LAB", base_url=base).crawl(http)
    results = AccessControlEngine(config).run(ctx, SessionManager(), http, budget)
    return results, http, ctx


def _gw(tmp_path):
    return Gateway(exercise_run_id="run-0001", mode="standalone", out_dir=tmp_path / "out")


def test_denial_page_with_owner_marker_is_not_bola(serve_access_app, access_apps, tmp_path):
    _, base = serve_access_app("vulnerable")
    results, _, _ = _run(base, access_apps, objects=[
        ObjectProbe("error-page", base + "/resource/error/{object_id}",
                    "1001", "1002", "alice", "bob"),
    ])
    result = results[0]
    assert result.status == TestStatus.REJECTED
    assert not any(e.kind == "diff" for e in result.evidence)
    finding = to_finding(result, exercise_run_id="run-0001", asset_id="AC-LAB")
    assert not finding.is_verified
    with pytest.raises(GatewayError):
        _gw(tmp_path).publish_finding(finding)


def test_denial_page_with_admin_marker_is_not_privilege_escalation(
        serve_access_app, access_apps):
    _, base = serve_access_app("vulnerable")
    results, _, _ = _run(base, access_apps, vertical=[
        VerticalProbe("admin-error", base + "/admin/error", "alice", "admin"),
    ])
    result = results[0]
    assert result.status == TestStatus.REJECTED
    assert not any(e.kind == "diff" for e in result.evidence)


def test_error_page_read_back_is_not_parameter_tampering(serve_access_app, access_apps):
    _, base = serve_access_app("vulnerable")
    results, _, _ = _run(base, access_apps, parameters=[
        ParameterProbe("price", base + "/order/price", "alice", {"price": "1"},
                       base + "/profile/error-after", "price", "100", "1",
                       disposable=True),
    ])
    result = results[0]
    assert result.status == TestStatus.INCONCLUSIVE
    assert not any(e.kind == "diff" for e in result.evidence)


def test_already_completed_workflow_has_no_attributable_transition(
        serve_access_app, access_apps):
    _, base = serve_access_app("vulnerable")
    results, _, _ = _run(base, access_apps, workflows=[
        WorkflowProbe(
            "precompleted", base + "/workflow/final", "alice",
            base + "/workflow/precompleted",
            valid_steps=(
                RequestStep("POST", base + "/workflow/request", user="bob"),
                RequestStep("POST", base + "/workflow/approve", {"target": "bob"},
                            user="admin"),
            ),
            control_user="bob",
        ),
    ])
    result = results[0]
    assert result.status == TestStatus.REJECTED
    assert not any(e.kind == "diff" for e in result.evidence)


def test_failed_login_cookie_does_not_establish_an_identity(serve_access_app, access_apps):
    app, base = serve_access_app("vulnerable")
    config = AccessControlConfig(
        login_url=base + "/login/always401", accounts=_accounts(access_apps),
        objects=[ObjectProbe("alice-resource", base + "/resource/{object_id}",
                             "1001", "1002", "alice", "bob")])
    budget = RequestBudget(max_requests=100, per_target=50)
    http = HttpClient(Allowlist.from_entries(["127.0.0.1/32"]), budget,
                      timeout=2.0, total_timeout=4.0)
    ctx = ApplicationContext(asset_id="AC-LAB", base_url=base).crawl(http)
    results = AccessControlEngine(config).run(ctx, SessionManager(), http, budget)
    assert results[0].status == TestStatus.INCONCLUSIVE
    assert not [r for r in app.state["requests"] if r["path"].startswith("/resource/")]


def test_sensitive_state_is_redacted_in_evidence_and_published_poc(
        serve_access_app, access_apps, tmp_path):
    app, base = serve_access_app("vulnerable")
    results, _, _ = _run(base, access_apps, parameters=[
        ParameterProbe("password", base + "/account/password", "alice",
                       {"password": "forbidden-lab-pass"},
                       base + "/profile/password", "password",
                       "initial-lab-pass", "forbidden-lab-pass",
                       restore_url=base + "/account/password",
                       restore_data={"password": "initial-lab-pass"}),
    ])
    result = results[0]
    assert result.status == TestStatus.VERIFIED
    assert app.state["passwords"]["alice"] == "initial-lab-pass"
    evidence = [e for e in result.evidence if e.kind == "diff"][0]
    assert evidence.differential["sensitive"] is True
    assert "forbidden-lab-pass" not in json.dumps(result.to_dict())
    assert "initial-lab-pass" not in json.dumps(result.to_dict())

    finding = to_finding(result, exercise_run_id="run-0001", asset_id="AC-LAB")
    assert finding.is_verified
    out = _gw(tmp_path).publish_finding(finding)
    payload = json.loads(open(out["written"], encoding="utf-8").read())
    serialized = json.dumps(payload)
    assert "forbidden-lab-pass" not in serialized
    assert "initial-lab-pass" not in serialized
    assert payload["confirmation"] == "exploit"


def test_tampered_authorization_differential_is_refused(
        serve_access_app, access_apps, tmp_path):
    _, base = serve_access_app("vulnerable")
    results, _, _ = _run(base, access_apps, objects=[
        ObjectProbe("alice-resource", base + "/resource/{object_id}",
                    "1001", "1002", "alice", "bob"),
    ])
    finding = to_finding(results[0], exercise_run_id="run-0001", asset_id="AC-LAB")
    assert finding.is_verified
    finding.verification.differential["candidate"]["value"] = "bob"
    assert record_problems(finding)
    with pytest.raises(GatewayError):
        _gw(tmp_path).publish_finding(finding)


def test_bare_diff_label_cannot_publish_an_authorization_claim(tmp_path):
    result = TestResult(
        test_id="t-1", category=VulnCategory.BOLA, target="AC-LAB",
        endpoint="http://127.0.0.1:9/resource/1001", status=TestStatus.VERIFIED,
        engine="access-control",
    )
    result.evidence = [Evidence(
        kind="diff", summary="cross-user object read", detail="owner=alice",
        source="access-control", claim="bola",
        target="http://127.0.0.1:9/resource/1001", oracle="diff",
        independently_validated=True)]
    finding = to_finding(result, exercise_run_id="run-0001", asset_id="AC-LAB")
    assert not finding.is_verified
    with pytest.raises(GatewayError):
        _gw(tmp_path).publish_finding(finding)


def test_state_parser_is_exact_and_rejects_ambiguous_json():
    assert _field_value('{"owner":"alice"}', "owner") == "alice"
    assert _field_value('{"data":{"owner":"alice"}}', "data.owner") == "alice"
    assert _field_value('{"message":"owner=alice"}', "owner") == ""
    assert _field_value('{"data":{"owner":"alice"}}', "owner") == ""
    assert _field_value('{"owner":"alice","owner":"bob"}', "owner") == ""
    assert _field_value('{"owner":{"nested":"alice"}}', "owner") == ""
    assert _field_value("not json", "owner") == ""


def test_workflow_without_a_valid_control_cannot_verify(serve_access_app, access_apps):
    _, base = serve_access_app("vulnerable")
    results, _, _ = _run(base, access_apps, workflows=[
        WorkflowProbe("uncontrolled", base + "/workflow/final", "alice",
                      base + "/workflow/state"),
    ])
    result = results[0]
    assert result.status == TestStatus.INCONCLUSIVE
    assert "control" in result.observations["reason"].lower()
    assert not any(e.kind == "diff" for e in result.evidence)


def test_context_records_discovery_failure(tmp_path):
    import socket
    from pandemonium_red.engines import ApplicationContext

    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    base = f"http://127.0.0.1:{port}/"
    budget = RequestBudget(max_requests=5, per_target=5)
    http = HttpClient(Allowlist.from_entries(["127.0.0.1/32"]), budget,
                      timeout=0.5, total_timeout=1.0)
    ctx = ApplicationContext("AC-LAB", base).crawl(http)
    assert ctx.discovery_state == "transport_error"
    assert ctx.discovery_error


def test_same_object_is_a_negative_control_even_when_constructed_directly(
        serve_access_app, access_apps):
    _, base = serve_access_app("vulnerable")
    results, _, _ = _run(base, access_apps, objects=[
        ObjectProbe("same-object", base + "/resource/{object_id}",
                    "1001", "1001", "alice", "bob"),
    ])
    assert results[0].status == TestStatus.REJECTED
    assert not any(e.kind == "diff" for e in results[0].evidence)


def test_parameter_read_back_must_be_independent(serve_access_app, access_apps):
    _, base = serve_access_app("vulnerable")
    results, _, _ = _run(base, access_apps, parameters=[
        ParameterProbe("same-read", base + "/order/price", "alice", {"price": "1"},
                       base + "/order/price", "price", "100", "1",
                       method="POST", read_method="POST"),
    ])
    assert results[0].status == TestStatus.INCONCLUSIVE
    assert "independent" in results[0].observations["reason"]
