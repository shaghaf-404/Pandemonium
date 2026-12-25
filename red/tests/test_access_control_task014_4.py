"""TASK014.4 regressions: cookie policy, resource identity, control completeness, reflection."""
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
    WorkflowProbe,
    to_finding,
)
from pandemonium_red.engines.access_control import (
    AccessControlError,
    _ambiguous_identity_params,
    _with_params,
)
from pandemonium_red.gateway import Gateway, GatewayError
from pandemonium_red.trust import (
    authorization_differential_problems,
    resource_identity_problems,
    resource_in_request,
)

BASE = "http://127.0.0.1:9"


def _accounts(access_apps, overrides=None):
    overrides = overrides or {}
    out = []
    for name, data in access_apps.ACCOUNTS.items():
        kw = dict(username=name, password=data["password"], role=data["role"],
                  owns=list(data["owns"]))
        kw.update(overrides.get(name, {}))
        out.append(SyntheticAccount(**kw))
    return out


def _run(base, access_apps, *, accounts=None, max_requests=240, **kwargs):
    budget = RequestBudget(max_requests=max_requests, per_target=max_requests)
    http = HttpClient(Allowlist.from_entries(["127.0.0.1/32"]), budget,
                      timeout=2.0, total_timeout=4.0)
    ctx = ApplicationContext(asset_id="AC-LAB", base_url=base).crawl(http)
    cfg = AccessControlConfig(login_url=base + "/login",
                              accounts=accounts if accounts is not None
                              else _accounts(access_apps), **kwargs)
    return AccessControlEngine(cfg).run(ctx, SessionManager(), http, budget)


def _gw(tmp_path):
    return Gateway(exercise_run_id="run-0001", mode="standalone", out_dir=tmp_path / "out")


def _obj(base, *, template="/resource/{object_id}", object_id="1001", own="1002",
         owner="alice", attacker="bob", **over):
    return ObjectProbe("obj", base + template, object_id, own, owner, attacker, **over)


def _assert_not_publishable(tmp_path, result):
    finding = to_finding(result, exercise_run_id="run-0001", asset_id="AC-LAB")
    assert not finding.is_verified
    with pytest.raises(GatewayError):
        _gw(tmp_path).publish_finding(finding)


def _cookie_headers(app, path_prefix):
    return [r["headers"].get("cookie", "")
            for r in app.state["requests"] if r["path"].startswith(path_prefix)]


# ---------------------------------------------------------------------------
# Condition A — cookie precedence and identity isolation
# ---------------------------------------------------------------------------

def test_authenticated_session_cookie_is_sent(serve_access_app, access_apps):
    app, base = serve_access_app("vulnerable")
    result = _run(base, access_apps, objects=[_obj(base)])[0]
    assert result.status == TestStatus.VERIFIED
    cookies = _cookie_headers(app, "/resource/1001")
    assert any("sid=" in c for c in cookies)


def test_probe_cookie_is_merged_not_dropped(serve_access_app, access_apps):
    app, base = serve_access_app("vulnerable")
    result = _run(base, access_apps,
                  objects=[_obj(base, cookies={"tracking": "abc"})])[0]
    assert result.status == TestStatus.VERIFIED
    cookies = _cookie_headers(app, "/resource/1001")
    assert cookies and all("tracking=abc" in c for c in cookies)
    assert any("sid=" in c for c in cookies)          # identity is not downgraded


def test_same_name_cookie_conflict_is_refused(serve_access_app, access_apps, tmp_path):
    app, base = serve_access_app("vulnerable")
    result = _run(base, access_apps,
                  objects=[_obj(base, cookies={"sid": "attacker-chosen"})])[0]
    assert result.status == TestStatus.INCONCLUSIVE
    assert "cookie" in result.observations["reason"].lower()
    assert not [r for r in app.state["requests"] if r["path"].startswith("/resource/")]
    _assert_not_publishable(tmp_path, result)


def test_multiple_probe_cookies_are_sent(serve_access_app, access_apps):
    app, base = serve_access_app("vulnerable")
    result = _run(base, access_apps,
                  objects=[_obj(base, cookies={"a": "1", "b": "2"})])[0]
    assert result.status == TestStatus.VERIFIED
    cookies = _cookie_headers(app, "/resource/1001")
    assert any("a=1" in c and "b=2" in c for c in cookies)


def test_probe_cookie_header_and_dict_are_merged(serve_access_app, access_apps):
    app, base = serve_access_app("vulnerable")
    result = _run(base, access_apps,
                  objects=[_obj(base, headers={"Cookie": "h=1"}, cookies={"c": "2"})])[0]
    assert result.status == TestStatus.VERIFIED
    cookies = _cookie_headers(app, "/resource/1001")
    assert any("h=1" in c and "c=2" in c for c in cookies)


def test_conflicting_cookie_header_and_dict_is_refused(serve_access_app, access_apps):
    _, base = serve_access_app("vulnerable")
    result = _run(base, access_apps,
                  objects=[_obj(base, headers={"Cookie": "marker=1"},
                                cookies={"marker": "2"})])[0]
    assert result.status == TestStatus.INCONCLUSIVE
    assert "cookie" in result.observations["reason"].lower()


def test_probe_authorization_cannot_override_cookie_identity(
        serve_access_app, access_apps, tmp_path):
    _, base = serve_access_app("vulnerable")
    result = _run(base, access_apps, objects=[
        _obj(base, headers={"Authorization": "Bearer attacker-chosen"})])[0]
    assert result.status == TestStatus.INCONCLUSIVE
    assert "authorization" in result.observations["reason"].lower()
    _assert_not_publishable(tmp_path, result)


def test_unsafe_cookie_value_is_refused(serve_access_app, access_apps):
    _, base = serve_access_app("vulnerable")
    result = _run(base, access_apps, objects=[
        _obj(base, cookies={"marker": "a; b=injected"})])[0]
    assert result.status == TestStatus.INCONCLUSIVE
    assert "cookie" in result.observations["reason"].lower()


def test_bearer_identity_is_preserved_and_probe_cookie_sent(serve_access_app, access_apps):
    app, base = serve_access_app("vulnerable")
    accounts = _accounts(access_apps, {"alice": {"token": "alice-bearer-token",
                                                 "password": ""}})
    result = _run(base, access_apps, accounts=accounts,
                  objects=[_obj(base, owner="bob", attacker="alice",
                                object_id="1002", own="1001",
                                cookies={"tracking": "abc"})])[0]
    assert result.status == TestStatus.VERIFIED
    requests = [r for r in app.state["requests"] if r["path"] == "/resource/1002"]
    assert requests
    assert any(r["headers"].get("authorization") == "Bearer alice-bearer-token"
               for r in requests)
    assert any("tracking=abc" in r["headers"].get("cookie", "") for r in requests)


def test_bearer_identity_cannot_be_shadowed_by_a_session_cookie(
        serve_access_app, access_apps, tmp_path):
    app, base = serve_access_app("vulnerable")
    accounts = _accounts(access_apps, {"alice": {"token": "alice-bearer-token",
                                                 "password": ""}})
    result = _run(base, access_apps, accounts=accounts,
                  objects=[_obj(base, owner="bob", attacker="alice",
                                object_id="1002", own="1001",
                                cookies={"sid": "attacker-chosen"})])[0]
    assert result.status == TestStatus.INCONCLUSIVE
    assert "bearer" in result.observations["reason"].lower() \
        or "shadow" in result.observations["reason"].lower()
    assert not [r for r in app.state["requests"]
                if r["path"] == "/resource/1002" and r["headers"].get("authorization")]
    _assert_not_publishable(tmp_path, result)


def test_no_cross_probe_cookie_leakage(serve_access_app, access_apps):
    app, base = serve_access_app("vulnerable")
    _run(base, access_apps, objects=[
        _obj(base, template="/resource/{object_id}", cookies={"marker": "first"}),
        _obj(base, template="/genuine/{object_id}", cookies={"marker": "second"}),
    ])
    resource = _cookie_headers(app, "/resource/1001")
    genuine = _cookie_headers(app, "/genuine/1001")
    assert resource and genuine
    assert all("marker=first" in c for c in resource)
    assert all("marker=second" in c for c in genuine)
    assert not any("marker=second" in c for c in resource)
    assert not any("marker=first" in c for c in genuine)


# ---------------------------------------------------------------------------
# Condition B + trust — duplicate parameters and unambiguous resource identity
# ---------------------------------------------------------------------------

def test_with_params_preserves_unrelated_duplicates_and_replaces_targeted():
    url = "http://h/p?id=1001&id=1002&tag=a&tag=b"
    assert _with_params(url, {}) == url
    replaced = _with_params(url, {"id": "1001"})
    assert replaced.count("id=") == 1 and "tag=a" in replaced and "tag=b" in replaced


@pytest.mark.parametrize("url", [
    "http://h/r?id=1001&id=1002",
    "http://h/r?id=1001&%69d=1002",
    "http://h/r?id=1001&ID=1002",
])
def test_engine_refuses_duplicate_conflicting_identity_parameter(
        serve_access_app, access_apps, tmp_path, url):
    app, base = serve_access_app("vulnerable")
    result = _run(base, access_apps,
                  objects=[_obj(base, template=url.replace("http://h", ""))])[0]
    assert result.status == TestStatus.INCONCLUSIVE
    assert not [r for r in app.state["requests"] if r["path"].startswith("/r")]
    _assert_not_publishable(tmp_path, result)


def test_same_value_duplicate_identity_parameter_is_unambiguous(
        serve_access_app, access_apps, tmp_path):
    _, base = serve_access_app("vulnerable")
    result = _run(base, access_apps, objects=[
        _obj(base, template="/resource/{object_id}?id={object_id}&id={object_id}")])[0]
    assert result.status == TestStatus.VERIFIED
    finding = to_finding(result, exercise_run_id="run-0001", asset_id="AC-LAB")
    assert finding.is_verified
    _gw(tmp_path).publish_finding(finding)


def test_conflicting_path_and_query_identity_is_refused(
        serve_access_app, access_apps, tmp_path):
    _, base = serve_access_app("vulnerable")
    result = _run(base, access_apps, objects=[
        _obj(base, template="/resource/{object_id}?id=1002")])[0]
    assert result.status == TestStatus.INCONCLUSIVE
    assert not any(e.kind == "diff" for e in result.evidence)
    _assert_not_publishable(tmp_path, result)


def test_safe_unrelated_duplicate_parameter_is_allowed(
        serve_access_app, access_apps, tmp_path):
    _, base = serve_access_app("vulnerable")
    result = _run(base, access_apps, objects=[
        _obj(base, template="/resource/{object_id}?tag=a&tag=b")])[0]
    assert result.status == TestStatus.VERIFIED
    finding = to_finding(result, exercise_run_id="run-0001", asset_id="AC-LAB")
    assert finding.is_verified
    _gw(tmp_path).publish_finding(finding)


@pytest.mark.parametrize("url,expected", [
    ("http://h/r?id=1001&id=1002", False),
    ("http://h/r?id=1001&%69d=1002", False),
    ("http://h/r?id=1001&ID=1002", False),
    ("http://h/r/1001?id=1002", False),
    ("http://h/r?id=1001&id=1001", True),
    ("http://h/r/1001?id=1001", True),
    ("http://h/r/1001?tag=a&tag=b", True),
])
def test_trust_resource_identity_is_unambiguous(url, expected):
    assert resource_in_request("1001", url) is expected
    assert (resource_identity_problems("1001", url) == []) is expected


def test_trust_rejects_ambiguous_authorization_differential(serve_access_app, access_apps):
    _, base = serve_access_app("vulnerable")
    result = _run(base, access_apps, objects=[_obj(base)])[0]
    data = next(e.differential for e in result.evidence if e.kind == "diff")
    assert authorization_differential_problems("bola", data) == []
    ambiguous = json.loads(json.dumps(data))
    ambiguous["request"]["url"] = base + "/resource/1001?id=1001&id=1002"
    assert resource_identity_problems("1001", ambiguous["request"]["url"])
    problems = authorization_differential_problems("bola", ambiguous)
    assert any("not bound" in p or "identity" in p for p in problems)


def test_ambiguous_evidence_cannot_be_published(serve_access_app, access_apps, tmp_path):
    _, base = serve_access_app("vulnerable")
    result = _run(base, access_apps, objects=[
        _obj(base, template="/resource/{object_id}?id=1002")])[0]
    assert result.status == TestStatus.INCONCLUSIVE
    _assert_not_publishable(tmp_path, result)


def test_ambiguous_identity_helper_matches_trust():
    assert _ambiguous_identity_params("http://h/r?id=1&id=2")
    assert not _ambiguous_identity_params("http://h/r?id=1&id=1")
    assert not _ambiguous_identity_params("http://h/r?tag=a&tag=b")


# ---------------------------------------------------------------------------
# Condition C — workflow control completeness
# ---------------------------------------------------------------------------

def _wf(base, *, steps, required, user="alice", control_user="bob", **over):
    return WorkflowProbe("w", base + "/workflow/final", user, base + "/workflow/state",
                         valid_steps=tuple(steps), required_steps=tuple(required),
                         control_user=control_user, **over)


def _request(base):
    return RequestStep("POST", base + "/workflow/request", user="bob")


def _approve(base):
    return RequestStep("POST", base + "/workflow/approve", {"target": "bob"}, user="admin")


def test_approve_only_control_is_incomplete(serve_access_app, access_apps, tmp_path):
    app, base = serve_access_app("vulnerable")
    result = _run(base, access_apps, workflows=[_wf(
        base, steps=[_approve(base)],
        required=[base + "/workflow/request", base + "/workflow/approve"])])[0]
    assert result.status == TestStatus.INCONCLUSIVE
    assert "incomplete" in result.observations["reason"].lower()
    assert app.state["workflows"]["alice"] == "pending"
    _assert_not_publishable(tmp_path, result)


def test_missing_prerequisite_control_is_incomplete(serve_access_app, access_apps):
    app, base = serve_access_app("vulnerable")
    result = _run(base, access_apps, workflows=[_wf(
        base, steps=[_request(base)],
        required=[base + "/workflow/request", base + "/workflow/approve"])])[0]
    assert result.status == TestStatus.INCONCLUSIVE
    assert "incomplete" in result.observations["reason"].lower()
    assert app.state["workflows"]["alice"] == "pending"


def test_reordered_control_is_incomplete(serve_access_app, access_apps):
    app, base = serve_access_app("vulnerable")
    result = _run(base, access_apps, workflows=[_wf(
        base, steps=[_approve(base), _request(base)],
        required=[base + "/workflow/request", base + "/workflow/approve"])])[0]
    assert result.status == TestStatus.INCONCLUSIVE
    assert "incomplete" in result.observations["reason"].lower()
    assert app.state["workflows"]["alice"] == "pending"


def test_noop_control_is_incomplete(serve_access_app, access_apps):
    app, base = serve_access_app("vulnerable")
    result = _run(base, access_apps, workflows=[_wf(
        base, steps=[_request(base)], required=[base + "/workflow/request"])])[0]
    assert result.status == TestStatus.INCONCLUSIVE
    assert "did not advance" in result.observations["reason"]
    assert app.state["workflows"]["alice"] == "pending"


def test_control_request_exception_is_inconclusive(serve_access_app, access_apps, tmp_path):
    app, base = serve_access_app("vulnerable")
    bogus = RequestStep("POST", base + "/workflow/missing", user="bob")
    result = _run(base, access_apps, workflows=[_wf(
        base, steps=[bogus, _approve(base)],
        required=[bogus.url, base + "/workflow/approve"])])[0]
    assert result.status == TestStatus.INCONCLUSIVE
    assert "failed" in result.observations["reason"].lower()
    assert app.state["workflows"]["alice"] == "pending"
    _assert_not_publishable(tmp_path, result)


def test_failed_control_blocks_later_workflow_probes(serve_access_app, access_apps):
    app, base = serve_access_app("vulnerable")
    bogus = RequestStep("POST", base + "/workflow/missing", user="bob")
    results = _run(base, access_apps, workflows=[
        _wf(base, steps=[_request(base), bogus],
            required=[base + "/workflow/request", bogus.url]),
        _wf(base, steps=[_request(base), _approve(base)],
            required=[base + "/workflow/request", base + "/workflow/approve"]),
    ])
    assert [r.status for r in results] == [TestStatus.INCONCLUSIVE, TestStatus.INCONCLUSIVE]
    assert "proven safe" in results[1].observations["reason"]
    assert app.state["workflows"]["alice"] == "pending"


def test_duplicate_control_step_is_rejected_at_config(access_apps):
    cfg = AccessControlConfig(
        login_url=BASE + "/login",
        accounts=[SyntheticAccount("alice"), SyntheticAccount("bob"),
                  SyntheticAccount("admin", role="admin")],
        workflows=[_wf(BASE, steps=[_request(BASE), _request(BASE), _approve(BASE)],
                       required=[BASE + "/workflow/request"])])
    with pytest.raises(ValueError, match="duplicate step"):
        cfg.validated(strict=False)


def test_final_request_in_control_steps_is_rejected_at_config():
    with pytest.raises(ValueError, match="final request"):
        AccessControlConfig.from_dict({
            "login_url": BASE + "/login",
            "accounts": [{"username": "alice", "token": "t"},
                         {"username": "bob", "token": "t"},
                         {"username": "admin", "token": "t", "role": "admin"}],
            "workflows": [{
                "final_url": BASE + "/final", "user": "alice",
                "state_url": BASE + "/state", "control_user": "bob",
                "valid_steps": [{"url": BASE + "/final"}],
            }],
        })


def test_complete_control_still_verifies(serve_access_app, access_apps, tmp_path):
    _, base = serve_access_app("vulnerable")
    result = _run(base, access_apps, workflows=[_wf(
        base, steps=[_request(base), _approve(base)],
        required=[base + "/workflow/request", base + "/workflow/approve"])])[0]
    assert result.status == TestStatus.VERIFIED
    finding = to_finding(result, exercise_run_id="run-0001", asset_id="AC-LAB")
    assert finding.is_verified
    _gw(tmp_path).publish_finding(finding)


def test_failed_parameter_restoration_blocks_later_probes(serve_access_app, access_apps):
    app, base = serve_access_app("vulnerable")
    results = _run(base, access_apps, parameters=[
        ParameterProbe("price", base + "/order/price", "alice", {"price": "1"},
                       base + "/order", "price", "100", "1",
                       restore_url=base + "/order/price",
                       restore_data={"price": "50"}),
        ParameterProbe("later", base + "/order/price", "alice", {"price": "1"},
                       base + "/order", "price", "100", "1",
                       restore_url=base + "/order/price",
                       restore_data={"price": "100"}),
    ])
    assert results[0].status == TestStatus.INCONCLUSIVE
    assert results[0].observations["state_left_changed"] is True
    assert results[1].status == TestStatus.INCONCLUSIVE
    assert app.state["orders"]["alice"]["price"] == 50


# ---------------------------------------------------------------------------
# Condition D — reflection regression coverage (engine decision path)
# ---------------------------------------------------------------------------

def test_cookie_reflection_is_not_ownership_proof(serve_access_app, access_apps, tmp_path):
    _, base = serve_access_app("vulnerable")
    result = _run(base, access_apps, objects=[_obj(
        base, template="/reflect/cookie/{object_id}", cookies={"marker": "alice"})])[0]
    assert result.status == TestStatus.INCONCLUSIVE
    assert "reflected" in result.observations["reason"]
    assert not any(e.kind == "diff" for e in result.evidence)
    _assert_not_publishable(tmp_path, result)


def test_form_body_reflection_is_not_ownership_proof(serve_access_app, access_apps):
    _, base = serve_access_app("vulnerable")
    result = _run(base, access_apps, objects=[_obj(
        base, template="/reflect/form/{object_id}", method="POST",
        data={"marker": "alice"})])[0]
    assert result.status == TestStatus.INCONCLUSIVE
    assert "reflected" in result.observations["reason"]


def test_json_body_reflection_is_not_ownership_proof(serve_access_app, access_apps):
    _, base = serve_access_app("vulnerable")
    result = _run(base, access_apps, objects=[_obj(
        base, template="/reflect/json/{object_id}", method="POST",
        headers={"Content-Type": "application/json"}, data={"marker": "alice"})])[0]
    assert result.status == TestStatus.INCONCLUSIVE
    # The fixture only reflects "alice" if it parsed a real JSON body.
    assert "reflected" in result.observations["reason"]


def test_query_reflection_with_encoded_value_is_not_proof(serve_access_app, access_apps):
    _, base = serve_access_app("vulnerable")
    # %61lice decodes to alice: the encoded attacker input must still be seen as supplied.
    result = _run(base, access_apps, objects=[_obj(
        base, template="/reflect/query/{object_id}?marker=%61lice")])[0]
    assert result.status == TestStatus.INCONCLUSIVE
    assert "reflected" in result.observations["reason"]


def test_html_and_javascript_reflection_is_not_structured_evidence(
        serve_access_app, access_apps, tmp_path):
    _, base = serve_access_app("vulnerable")
    result = _run(base, access_apps, objects=[_obj(
        base, template="/reflect/html/{object_id}?marker=alice")])[0]
    assert result.status == TestStatus.INCONCLUSIVE
    assert not any(e.kind == "diff" for e in result.evidence)
    _assert_not_publishable(tmp_path, result)


def test_genuine_violation_is_not_suppressed_by_unrelated_reflection(
        serve_access_app, access_apps, tmp_path):
    _, base = serve_access_app("vulnerable")
    result = _run(base, access_apps, objects=[_obj(
        base, template="/genuine/{object_id}?marker=attacker-echo")])[0]
    assert result.status == TestStatus.VERIFIED
    finding = to_finding(result, exercise_run_id="run-0001", asset_id="AC-LAB")
    assert finding.is_verified
    _gw(tmp_path).publish_finding(finding)


def test_request_inputs_record_encoded_values():
    supplied = AccessControlEngine._request_inputs(
        {"marker": "a b"}, "http://h/?q=c%20d", {"X": "e%2Ff"}, {"c": "g%20h"})
    assert "a b" in supplied
    assert "c d" in supplied
    assert "e/f" in supplied
    assert "g h" in supplied
    assert AccessControlEngine._reflected("c d", supplied)


# ---------------------------------------------------------------------------
# Trust-layer direct: ambiguous resource cannot be made publishable
# ---------------------------------------------------------------------------

def test_trust_resource_problems_are_specific():
    assert "conflicting values" in resource_identity_problems(
        "1001", "http://h/r?id=1001&id=1002")[0]
    assert "different resource" in resource_identity_problems(
        "1001", "http://h/r/1001?id=1002")[0]
    assert resource_identity_problems("1001", "http://h/r/1001?id=1001") == []
