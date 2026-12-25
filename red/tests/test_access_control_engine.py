"""Unit and local-corpus tests for the M02-03 access-control engine.

Every test uses the loopback multi-user fixture; no external target or network
is involved. Positive, negative, inconclusive and false-positive controls are
kept separate so a status code or reflected string can never be mistaken for an
authorization proof.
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
    VerticalProbe,
    VulnCategory,
    WorkflowProbe,
    to_finding,
)
from pandemonium_red.gateway import Gateway, GatewayError


def _accounts(access_apps):
    return [
        SyntheticAccount(username=name, password=data["password"],
                         role=data["role"], owns=list(data["owns"]))
        for name, data in access_apps.ACCOUNTS.items()
    ]


def _config(base: str, access_apps, **kwargs) -> AccessControlConfig:
    return AccessControlConfig(
        login_url=base + "/login", accounts=_accounts(access_apps), **kwargs)


def _run(base: str, config: AccessControlConfig, *, budget=None, timeout: float = 2.0,
         entries=("127.0.0.1/32",), headers=None):
    allowlist = Allowlist.from_entries(list(entries))
    budget = budget or RequestBudget(max_requests=200, per_target=120)
    http = HttpClient(allowlist, budget, timeout=timeout, total_timeout=timeout + 2,
                      default_headers=headers)
    ctx = ApplicationContext(asset_id="AC-LAB", base_url=base).crawl(http)
    results = AccessControlEngine(config).run(ctx, SessionManager(), http, budget)
    return results, budget, http, ctx


def _assert_diff(result, claim: str):
    assert result.status == TestStatus.VERIFIED
    supporting = [e for e in result.evidence if e.kind == "diff"
                  and e.oracle == "authz_diff" and e.claim == claim]
    assert supporting
    assert supporting[0].source == "access-control"
    assert supporting[0].independently_validated is True


# --- horizontal object access ---------------------------------------------


def test_horizontal_bola_detects_cross_user_object(serve_access_app, access_apps):
    _, base = serve_access_app("vulnerable")
    config = _config(base, access_apps, objects=[
        ObjectProbe("alice-resource", base + "/resource/{object_id}",
                    "1001", "1002", "alice", "bob"),
    ])
    results, _, _, _ = _run(base, config)
    assert len(results) == 1
    result = results[0]
    _assert_diff(result, "bola")
    assert result.category == VulnCategory.BOLA
    assert result.auth_context == "bob"
    assert result.observations["cross_marker"] == "alice"
    assert result.cwe_id == "CWE-639"

    finding = to_finding(result, exercise_run_id="run-0001", asset_id="AC-LAB")
    assert finding.is_verified
    assert finding.confirmation == "exploit"
    assert finding.verification.claim == "bola"
    assert finding.verification.oracle == "authz_diff"
    assert finding.verification.source == "access-control"
    assert finding.exercise_run_id == "run-0001"
    assert finding.target_asset == "AC-LAB"


def test_horizontal_idor_category_is_supported(serve_access_app, access_apps):
    _, base = serve_access_app("vulnerable")
    config = _config(base, access_apps, objects=[
        ObjectProbe("alice-resource", base + "/resource/{object_id}",
                    "1001", "1002", "alice", "bob", category=VulnCategory.IDOR),
    ])
    results, _, _, _ = _run(base, config)
    _assert_diff(results[0], "idor")
    assert results[0].category == VulnCategory.IDOR


def test_cross_user_access_is_rejected_by_the_secure_control(serve_access_app, access_apps):
    _, base = serve_access_app("secure")
    config = _config(base, access_apps, objects=[
        ObjectProbe("alice-resource", base + "/resource/{object_id}",
                    "1001", "1002", "alice", "bob"),
    ])
    results, _, _, _ = _run(base, config)
    assert results[0].status == TestStatus.REJECTED
    assert results[0].observations["cross_status"] == 403
    assert not any(e.kind == "diff" for e in results[0].evidence)


def test_public_resource_is_not_a_cross_user_finding(serve_access_app, access_apps):
    _, base = serve_access_app("vulnerable")
    config = _config(base, access_apps, objects=[
        ObjectProbe("public-resource", base + "/resource/{object_id}",
                    "3000", "1001", "bob", "alice", public=True),
    ])
    results, _, _, _ = _run(base, config)
    assert results[0].status == TestStatus.REJECTED
    assert "public" in results[0].observations["result"]


def test_ambiguous_owner_is_inconclusive(serve_access_app, access_apps):
    _, base = serve_access_app("vulnerable")
    config = _config(base, access_apps, objects=[
        ObjectProbe("ambiguous-resource", base + "/resource/{object_id}",
                    "2000", "1001", "bob", "alice"),
    ])
    results, _, _, _ = _run(base, config)
    assert results[0].status == TestStatus.INCONCLUSIVE
    assert "baseline" in results[0].observations["reason"]


def test_same_principal_is_a_negative_control(serve_access_app, access_apps):
    _, base = serve_access_app("vulnerable")
    config = _config(base, access_apps, objects=[
        ObjectProbe("own-resource", base + "/resource/{object_id}",
                    "1001", "1001", "alice", "alice"),
    ])
    results, _, _, _ = _run(base, config)
    assert results[0].status == TestStatus.REJECTED
    assert "same principal" in results[0].observations["result"]


# --- vertical access -------------------------------------------------------


def test_vertical_privilege_escalation_is_verified(serve_access_app, access_apps):
    _, base = serve_access_app("vulnerable")
    config = _config(base, access_apps, vertical=[
        VerticalProbe("admin-panel", base + "/admin", "alice", "admin"),
    ])
    results, _, _, _ = _run(base, config)
    _assert_diff(results[0], "privilege_escalation")
    assert results[0].observations["low_marker"] == "admin"
    assert results[0].cwe_id == "CWE-862"


def test_vertical_access_is_rejected_by_the_secure_control(serve_access_app, access_apps):
    _, base = serve_access_app("secure")
    config = _config(base, access_apps, vertical=[
        VerticalProbe("admin-panel", base + "/admin", "alice", "admin"),
    ])
    results, _, _, _ = _run(base, config)
    assert results[0].status == TestStatus.REJECTED
    assert results[0].observations["low_status"] == 403


def test_admin_access_is_a_negative_control(serve_access_app, access_apps):
    _, base = serve_access_app("vulnerable")
    config = _config(base, access_apps, vertical=[
        VerticalProbe("admin-panel", base + "/admin", "admin", "admin"),
    ])
    results, _, _, _ = _run(base, config)
    assert results[0].status == TestStatus.REJECTED
    assert "same" in results[0].observations["result"]


# --- hidden parameters and business rules ---------------------------------


def test_role_parameter_tampering_is_verified(serve_access_app, access_apps):
    app, base = serve_access_app("vulnerable")
    config = _config(base, access_apps, parameters=[
        ParameterProbe("role", base + "/account/role", "alice", {"role": "admin"},
                       base + "/profile", "role", "user", "admin",
                       restore_url=base + "/account/role", restore_data={"role": "user"}),
    ])
    results, _, _, _ = _run(base, config)
    _assert_diff(results[0], "parameter_tampering")
    assert results[0].observations["server_state_after"] == "admin"
    assert app.state["roles"]["alice"] == "user"            # restored
    assert results[0].cwe_id == "CWE-472"


def test_price_parameter_tampering_is_verified(serve_access_app, access_apps):
    app, base = serve_access_app("vulnerable")
    config = _config(base, access_apps, parameters=[
        ParameterProbe("price", base + "/order/price", "alice", {"price": "1"},
                       base + "/order", "price", "100", "1",
                       restore_url=base + "/order/price", restore_data={"price": "100"}),
    ])
    results, _, _, _ = _run(base, config)
    _assert_diff(results[0], "parameter_tampering")
    assert results[0].observations["server_state_after"] == "1"
    assert app.state["orders"]["alice"]["price"] == 100     # restored


def test_business_rule_violation_is_verified(serve_access_app, access_apps):
    app, base = serve_access_app("vulnerable")
    config = _config(base, access_apps, parameters=[
        ParameterProbe("ownership", base + "/order/owner", "alice",
                       {"owner_id": "bob"}, base + "/order", "owner", "alice", "bob",
                       rule="Ownership transfer requires an administrator",
                       restore_url=base + "/order/owner",
                       restore_data={"owner_id": "alice"}),
    ])
    results, _, _, _ = _run(base, config)
    _assert_diff(results[0], "parameter_tampering")
    assert results[0].title == "Ownership transfer requires an administrator"
    assert results[0].observations["server_state_after"] == "bob"
    assert app.state["orders"]["alice"]["owner"] == "alice"  # restored


def test_tampering_is_rejected_by_the_secure_control(serve_access_app, access_apps):
    _, base = serve_access_app("secure")
    config = _config(base, access_apps, parameters=[
        ParameterProbe("role", base + "/account/role", "alice", {"role": "admin"},
                       base + "/profile", "role", "user", "admin", disposable=True),
        ParameterProbe("price", base + "/order/price", "alice", {"price": "1"},
                       base + "/order", "price", "100", "1", disposable=True),
    ])
    results, _, _, _ = _run(base, config)
    assert all(r.status == TestStatus.REJECTED for r in results)
    assert all(r.observations["mutation_status"] == 403 for r in results)


def test_reflected_input_without_state_change_is_not_a_finding(serve_access_app, access_apps):
    _, base = serve_access_app("vulnerable")
    config = _config(base, access_apps, parameters=[
        ParameterProbe("echo", base + "/echo/price", "alice", {"price": "1"},
                       base + "/order", "price", "100", "1",
                       restore_url=base + "/order/price", restore_data={"price": "100"}),
    ])
    results, _, _, _ = _run(base, config)
    assert results[0].status == TestStatus.REJECTED
    assert results[0].observations["forbidden_value_reflected"] is True
    assert results[0].observations["server_state_after"] == "100"


# --- workflow --------------------------------------------------------------


def test_workflow_step_skipping_is_verified(serve_access_app, access_apps):
    _, base = serve_access_app("vulnerable")
    config = _config(base, access_apps, workflows=[
        WorkflowProbe(
            "approval", base + "/workflow/final", "alice", base + "/workflow/state",
            valid_steps=(
                RequestStep("POST", base + "/workflow/request", user="bob"),
                RequestStep("POST", base + "/workflow/approve", {"target": "bob"},
                            user="admin"),
            ),
            control_user="bob",
        ),
    ])
    results, _, _, _ = _run(base, config)
    _assert_diff(results[0], "workflow")
    assert results[0].observations["after"] == "completed"
    assert results[0].cwe_id == "CWE-841"


def test_workflow_skipping_is_rejected_by_the_secure_control(serve_access_app, access_apps):
    _, base = serve_access_app("secure")
    config = _config(base, access_apps, workflows=[
        WorkflowProbe(
            "approval", base + "/workflow/final", "alice", base + "/workflow/state",
            valid_steps=(
                RequestStep("POST", base + "/workflow/request", user="bob"),
                RequestStep("POST", base + "/workflow/approve", {"target": "bob"},
                            user="admin"),
            ),
            control_user="bob",
        ),
    ])
    results, _, _, _ = _run(base, config)
    assert results[0].status == TestStatus.REJECTED
    assert results[0].observations["after"] == "pending"


def test_valid_workflow_sequence_is_a_negative_control(serve_access_app, access_apps):
    _, base = serve_access_app("secure")
    config = _config(base, access_apps, workflows=[
        WorkflowProbe(
            "approval", base + "/workflow/final", "alice", base + "/workflow/state",
            valid_steps=(
                RequestStep("POST", base + "/workflow/request", user="bob"),
                RequestStep("POST", base + "/workflow/approve", {"target": "bob"},
                            user="admin"),
            ),
            control_user="bob",
        ),
    ])
    results, _, _, _ = _run(base, config)
    assert len(results) == 1
    assert results[0].status == TestStatus.REJECTED   # skipping is blocked
    assert results[0].observations["after"] == "pending"


# --- safety and failure modes ---------------------------------------------


def test_login_failure_is_inconclusive(serve_access_app, access_apps):
    _, base = serve_access_app("vulnerable")
    config = _config(base, access_apps, objects=[
        ObjectProbe("alice-resource", base + "/resource/{object_id}",
                    "1001", "1002", "alice", "bob"),
    ])
    config.accounts = [
        SyntheticAccount("alice", "wrong-password", "user", ["1001"]),
        SyntheticAccount("bob", "bob-lab-pass", "user", ["1002"]),
    ]
    results, _, _, _ = _run(base, config)
    assert results[0].status == TestStatus.INCONCLUSIVE
    assert "unavailable" in results[0].observations["reason"]


def test_request_budget_exhaustion_is_inconclusive(serve_access_app, access_apps):
    _, base = serve_access_app("vulnerable")
    config = _config(base, access_apps, objects=[
        ObjectProbe("alice-resource", base + "/resource/{object_id}",
                    "1001", "1002", "alice", "bob"),
    ])
    results, _, _, _ = _run(base, config, budget=RequestBudget(max_requests=1, per_target=1))
    assert results[0].status == TestStatus.INCONCLUSIVE
    assert "budget" in results[0].observations["reason"].lower()


def test_out_of_scope_target_sends_no_request(serve_access_app, access_apps):
    app, base = serve_access_app("vulnerable")
    config = _config(base, access_apps, objects=[
        ObjectProbe("alice-resource", base + "/resource/{object_id}",
                    "1001", "1002", "alice", "bob"),
    ])
    allowlist = Allowlist.from_entries(["10.0.0.0/8"])
    budget = RequestBudget(max_requests=50, per_target=20)
    http = HttpClient(allowlist, budget, timeout=1.0, total_timeout=2.0)
    results = AccessControlEngine(config).run(
        ApplicationContext("AC-LAB", base), SessionManager(), http, budget)
    assert results[0].status == TestStatus.INCONCLUSIVE
    assert app.state["requests"] == []


def test_credentials_and_session_tokens_are_not_in_results(serve_access_app, access_apps):
    app, base = serve_access_app("vulnerable")
    config = _config(base, access_apps, objects=[
        ObjectProbe("alice-resource", base + "/resource/{object_id}",
                    "1001", "1002", "alice", "bob"),
    ])
    results, _, _, _ = _run(base, config)
    payload = json.dumps([r.to_dict() for r in results])
    for password in ("alice-lab-pass", "bob-lab-pass", "admin-lab-pass"):
        assert password not in payload
    for sid in app.state["sessions"]:
        assert sid not in payload


def test_session_identities_are_not_mixed(serve_access_app, access_apps):
    app, base = serve_access_app("vulnerable")
    config = _config(base, access_apps, objects=[
        ObjectProbe("alice-resource", base + "/resource/{object_id}",
                    "1001", "1002", "alice", "bob"),
    ])
    _run(base, config)
    resource_requests = [r for r in app.state["requests"]
                         if r["path"].startswith("/resource/")]
    assert resource_requests
    assert {r["user"] for r in resource_requests if r["path"].startswith("/resource/1001")} \
        <= {"alice", "bob", None}
    assert "admin" not in {r["user"] for r in resource_requests}


def test_exercise_correlation_headers_are_sent(serve_access_app, access_apps):
    app, base = serve_access_app("vulnerable")
    config = _config(base, access_apps, objects=[
        ObjectProbe("alice-resource", base + "/resource/{object_id}",
                    "1001", "1002", "alice", "bob"),
    ])
    _run(base, config, headers={"X-Exercise-Run-ID": "run-0001",
                                "X-Attack-Stage": "accesscheck"})
    assert app.state["requests"]
    assert all(r["headers"].get("x-exercise-run-id") == "run-0001"
               for r in app.state["requests"])
    assert all(r["headers"].get("x-attack-stage") == "accesscheck"
               for r in app.state["requests"])


def test_gateway_refuses_rejected_and_tampered_findings(tmp_path, serve_access_app, access_apps):
    _, base = serve_access_app("secure")
    config = _config(base, access_apps, objects=[
        ObjectProbe("alice-resource", base + "/resource/{object_id}",
                    "1001", "1002", "alice", "bob"),
    ])
    results, _, _, _ = _run(base, config)
    rejected = to_finding(results[0], exercise_run_id="run-0001", asset_id="AC-LAB")
    gateway = Gateway(exercise_run_id="run-0001", mode="standalone", out_dir=tmp_path)
    with pytest.raises(GatewayError):
        gateway.publish_finding(rejected)

    app2, base2 = serve_access_app("vulnerable")
    config2 = _config(base2, access_apps, objects=[
        ObjectProbe("alice-resource", base2 + "/resource/{object_id}",
                    "1001", "1002", "alice", "bob"),
    ])
    verified_results, _, _, _ = _run(base2, config2)
    finding = to_finding(verified_results[0], exercise_run_id="run-0001", asset_id="AC-LAB")
    assert finding.is_verified
    finding.verified_poc += "\nTAMPERED"
    with pytest.raises(GatewayError):
        gateway.publish_finding(finding)


def test_config_rejects_unsafe_methods_and_missing_fields():
    with pytest.raises(ValueError, match="unsupported access-control method"):
        AccessControlConfig.from_dict({
            "objects": [{
                "template": "http://127.0.0.1:9999/r/{object_id}",
                "object_id": "1", "own_object_id": "2",
                "owner": "alice", "attacker": "bob", "method": "DELETE",
            }],
        })
    with pytest.raises(ValueError, match="requires 'object_id'"):
        AccessControlConfig.from_dict({
            "objects": [{
                "template": "http://127.0.0.1:9999/r/{object_id}",
                "own_object_id": "2", "owner": "alice", "attacker": "bob",
            }],
        })


def test_config_from_dict_builds_probes():
    config = AccessControlConfig.from_dict({
        "login_url": "http://127.0.0.1:9999/login",
        "accounts": [
            {"username": "alice", "password": "x", "role": "user",
             "owns": ["1001"]},
            {"username": "bob", "password": "x", "role": "user",
             "owns": ["1002"]},
            {"username": "admin", "password": "x", "role": "admin",
             "owns": ["9001"]},
        ],
        "objects": [{"name": "o", "template": "http://127.0.0.1:9999/r/{object_id}",
                     "object_id": "1002", "own_object_id": "1001",
                     "owner": "bob", "attacker": "alice"}],
        "vertical": [{"name": "v", "endpoint": "http://127.0.0.1:9999/admin",
                      "low_user": "alice", "admin_user": "admin"}],
        "parameters": [{"name": "p", "endpoint": "http://127.0.0.1:9999/x",
                        "user": "alice", "params": {"role": "admin"},
                        "read_url": "http://127.0.0.1:9999/me",
                        "state_field": "role", "original_value": "user",
                        "forbidden_value": "admin",
                        "restore_url": "http://127.0.0.1:9999/x",
                        "restore_data": {"role": "user"}}],
        "workflows": [{"name": "w", "final_url": "http://127.0.0.1:9999/f",
                       "user": "alice", "state_url": "http://127.0.0.1:9999/s",
                       "control_user": "bob",
                       "valid_steps": [{"url": "http://127.0.0.1:9999/request"}]}],
    })
    assert config.configured
    assert config.objects[0].category == VulnCategory.BOLA
    assert config.vertical[0].category == VulnCategory.PRIVILEGE_ESCALATION
    assert config.parameters[0].category == VulnCategory.PARAMETER_TAMPERING
    assert config.workflows[0].category == VulnCategory.WORKFLOW
