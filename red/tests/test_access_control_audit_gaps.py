"""Regressions for the remaining TASK014.2 audit findings: M3, L1, L2 and config."""
from __future__ import annotations

import copy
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
    ObjectProbe,
    RequestBudget,
    RequestStep,
    SessionManager,
    SyntheticAccount,
    TestStatus,
    WorkflowProbe,
    to_finding,
)
from pandemonium_red.engines.access_control import _field_value
from pandemonium_red.findings import ChainStep, Finding
from pandemonium_red.gateway import Gateway, GatewayError
from pandemonium_red.report import to_markdown
from pandemonium_red.trust import authorization_differential_problems


def _run(base, access_apps, **kwargs):
    accounts = [SyntheticAccount(username=name, password=data["password"],
                                 role=data["role"], owns=list(data["owns"]))
                for name, data in access_apps.ACCOUNTS.items()]
    budget = RequestBudget(max_requests=240, per_target=240)
    http = HttpClient(Allowlist.from_entries(["127.0.0.1/32"]), budget,
                      timeout=2.0, total_timeout=4.0)
    ctx = ApplicationContext(asset_id="AC-LAB", base_url=base).crawl(http)
    config = AccessControlConfig(login_url=base + "/login", accounts=accounts, **kwargs)
    return AccessControlEngine(config).run(ctx, SessionManager(), http, budget)


def _object(base, **over):
    return ObjectProbe("alice-resource", base + "/resource/{object_id}",
                       "1001", "1002", "alice", "bob", **over)


def _finding(base, access_apps):
    result = _run(base, access_apps, objects=[_object(base)])[0]
    assert result.status == TestStatus.VERIFIED
    return to_finding(result, exercise_run_id="run-0001", asset_id="AC-LAB")


def _gw(out):
    return Gateway(exercise_run_id="run-0001", mode="standalone", out_dir=out)


# --- M3: only a well-formed JSON media type is structured evidence -----------

@pytest.mark.parametrize("value", [
    "application/json", "Application/JSON", "application/json; charset=utf-8",
    'application/json;charset="utf-8"', "application/json ; a=b; charset=utf-8",
    "application/problem+json; charset=utf-8", "application/json;",
])
def test_well_formed_json_content_types_are_accepted(value):
    assert _field_value('{"owner":"alice"}', "owner", value) == "alice"


@pytest.mark.parametrize("value", [
    "", "text/html", "text/plain", "application/jsonx", "application/json charset=utf-8",
    "application/json; charset", "application/json; charset=", "application/json; =utf-8",
    "application/json; charset = utf-8", 'application/json; charset="utf-8',
    "application/json; charset=utf-8 junk", "application/json, text/html",
    "application/json; charset=utf-8, text/html", "application/json\n; charset=utf-8",
    "application/json; charset=utf-8; bad",
])
def test_malformed_content_types_are_not_structured_json(value):
    assert _field_value('{"owner":"alice"}', "owner", value) == ""


def test_content_type_matching_is_linear():
    import time
    started = time.perf_counter()
    for filler in (" " * 60000, "; " * 30000, "; a=b" * 12000, ';a="' + "\\" * 60000):
        _field_value("{}", "owner", "application/json;" + filler + "!!(")
    assert time.perf_counter() - started < 2


def test_malformed_content_type_cannot_produce_a_finding(
        serve_access_app, access_apps, tmp_path):
    app, base = serve_access_app("vulnerable")
    app.state["content_type"] = "application/json; charset"
    result = _run(base, access_apps, objects=[_object(base)])[0]
    assert result.status == TestStatus.INCONCLUSIVE
    with pytest.raises(GatewayError):
        _gw(tmp_path).publish_finding(
            to_finding(result, exercise_run_id="run-0001", asset_id="AC-LAB"))


# --- L1: the Markdown report uses the shared redaction policy ----------------

@pytest.mark.parametrize("status", ["verified", "unverified", "rejected"])
def test_markdown_report_redacts_known_secrets(status):
    secret = "AUDIT-APIKEY-7f3a9c"
    finding = Finding(
        target_asset=f"WEB-{secret}", title=f"title {secret}", exploit_status=status,
        mitre_technique_id=f"T{secret}", status_note=f"note {secret}",
        verified_poc=f"[high] proof {secret}",
        chain=[ChainStep(1, "WEB-01", f"T1190 {secret}", f"used {secret}", f"saw {secret}")],
        sensitive_values=(secret,))
    markdown = to_markdown([finding], "run-0001")
    assert secret not in markdown
    assert "<redacted:" in markdown
    if status == "verified":
        assert "HIGH" in markdown                 # redaction does not change the severity
    assert secret in finding.verified_poc         # the finding itself is not mutated


# --- L2: one observation is published once, whatever the Gateway --------------

def test_replay_is_refused_by_another_gateway(serve_access_app, access_apps, tmp_path):
    _, base = serve_access_app("vulnerable")
    finding = _finding(base, access_apps)
    _gw(tmp_path / "one").publish_finding(finding)
    with pytest.raises(GatewayError, match="replayed"):
        _gw(tmp_path / "two").publish_finding(finding)
    assert not (tmp_path / "two").exists()


def test_same_evidence_under_a_new_finding_id_is_refused(
        serve_access_app, access_apps, tmp_path):
    _, base = serve_access_app("vulnerable")
    finding = _finding(base, access_apps)
    renamed = copy.deepcopy(finding)
    renamed.finding_id = "find-00000000"
    _gw(tmp_path / "one").publish_finding(finding)
    with pytest.raises(GatewayError, match="replayed"):
        _gw(tmp_path / "two").publish_finding(renamed)


def test_a_failed_publication_can_be_retried_but_not_renamed(
        serve_access_app, access_apps, tmp_path, monkeypatch):
    _, base = serve_access_app("vulnerable")
    finding = _finding(base, access_apps)
    renamed = copy.deepcopy(finding)
    renamed.finding_id = "find-00000000"
    down = Gateway(exercise_run_id="run-0001", mode="integrated")

    def fail(path, body):
        raise GatewayError("GRC is down")
    monkeypatch.setattr(down, "_post", fail)
    with pytest.raises(GatewayError, match="down"):
        down.publish_finding(finding)
    # GRC may have stored it before the failure: only the same id is idempotent there.
    with pytest.raises(GatewayError, match="replayed"):
        _gw(tmp_path).publish_finding(renamed)
    _gw(tmp_path).publish_finding(finding)
    with pytest.raises(GatewayError, match="replayed"):
        _gw(tmp_path).publish_finding(finding)


def test_fresh_evidence_for_the_same_issue_is_not_a_replay(
        serve_access_app, access_apps, tmp_path):
    _, base = serve_access_app("vulnerable")
    for _ in range(2):
        _gw(tmp_path).publish_finding(_finding(base, access_apps))
    assert len(list(tmp_path.glob("*.json"))) == 2


# --- configuration: contradictions are refused before any request ------------

URL = "http://127.0.0.1:9"


def _operator(**over):
    config = {
        "login_url": URL + "/login",
        "accounts": [{"username": name, "password": "x"} for name in ("alice", "bob", "admin")],
        "objects": [{"template": URL + "/r/{object_id}", "object_id": "1001",
                     "own_object_id": "1002", "owner": "alice", "attacker": "bob"}],
        "workflows": [{"final_url": URL + "/final", "user": "alice",
                       "state_url": URL + "/state", "control_user": "bob",
                       "valid_steps": [
                           {"url": URL + "/request", "user": "bob"},
                           {"url": URL + "/approve", "user": "admin"}]}],
    }
    config.update(over)
    return config


def test_the_base_operator_config_is_valid():
    assert AccessControlConfig.from_dict(_operator()).configured


@pytest.mark.parametrize("marker", ["alice", "admin", "someone-else"])
def test_contradictory_own_marker_is_rejected(marker):
    config = _operator()
    config["objects"][0]["own_marker"] = marker
    with pytest.raises(ValueError, match="own_marker"):
        AccessControlConfig.from_dict(config)
    config["objects"][0]["own_marker"] = "bob"
    assert AccessControlConfig.from_dict(config).objects[0].own_marker == "bob"


@pytest.mark.parametrize("fields", [
    "price", {"price": True}, 5, None, True, ["price", 5], ["price", None], [""], ["  "],
    [["price"]],
])
@pytest.mark.parametrize("key", ["sensitive_fields", "sensitive_names"])
def test_invalid_sensitive_fields_are_rejected(key, fields):
    with pytest.raises(ValueError, match="sensitive_fields"):
        AccessControlConfig.from_dict(_operator(**{key: fields}))


def test_both_sensitive_field_keys_are_honoured():
    config = AccessControlConfig.from_dict(
        _operator(sensitive_fields=["Price"], sensitive_names=["pin"]))
    assert config.sensitive_fields == ("price", "pin")


@pytest.mark.parametrize("step,reason", [
    ({"url": URL + "/request", "user": "alice"}, "target principal"),
    ({"url": URL + "/final", "user": "bob"}, "final request"),
])
def test_control_steps_that_cannot_be_prerequisites_are_rejected(step, reason):
    config = _operator()
    config["workflows"][0]["valid_steps"].append(step)
    with pytest.raises(ValueError, match=reason):
        AccessControlConfig.from_dict(config)


def test_a_sequence_that_changes_nothing_is_not_a_control(
        serve_access_app, access_apps, tmp_path):
    app, base = serve_access_app("vulnerable")
    # The approval step is missing: the remaining step leaves the workflow as it was.
    result = _run(base, access_apps, workflows=[WorkflowProbe(
        "approval", base + "/workflow/final", "alice", base + "/workflow/state",
        valid_steps=(RequestStep("POST", base + "/workflow/request", user="bob"),),
        control_user="bob")])[0]
    assert result.status == TestStatus.INCONCLUSIVE
    assert "did not advance" in result.observations["reason"]
    assert app.state["workflows"]["alice"] == "pending"      # target never touched
    assert not [r for r in app.state["requests"] if r["path"] == "/workflow/final"]


def test_an_own_marker_equal_to_the_owner_is_no_differential(serve_access_app, access_apps):
    app, base = serve_access_app("vulnerable")
    # Every object belongs to alice, so bob reading 1001 crosses no boundary.
    access_apps.RESOURCE_OWNERS["1002"] = "alice"
    try:
        result = _run(base, access_apps, objects=[_object(base, own_marker="alice")])[0]
    finally:
        access_apps.RESOURCE_OWNERS["1002"] = "bob"
    assert result.status == TestStatus.INCONCLUSIVE
    assert not any(e.kind == "diff" for e in result.evidence)


def test_trust_layer_refuses_a_baseline_that_equals_the_owner(serve_access_app, access_apps):
    _, base = serve_access_app("vulnerable")
    data = _finding(base, access_apps).verification.differential
    assert authorization_differential_problems("bola", data) == []
    same = json.loads(json.dumps(data))
    same["baseline_expected"] = same["baseline"]["value"] = same["owner"]
    assert authorization_differential_problems("bola", same)


def test_cli_and_reports_redact_a_sensitive_value_in_the_rule_text(
        serve_access_app, access_apps, tmp_path, capsys):
    _, base = serve_access_app("vulnerable")
    config = tmp_path / "access.json"
    config.write_text(json.dumps({
        "login_url": base + "/login",
        "accounts": [{"username": "alice", "password": access_apps.ACCOUNTS["alice"]["password"]}],
        "sensitive_fields": ["price"],
        "parameters": [{
            "name": "price", "endpoint": base + "/order/price", "user": "alice",
            "params": {"price": "7654321"}, "read_url": base + "/order", "state_field": "price",
            "original_value": "100", "forbidden_value": "7654321",
            "rule": "price must never become 7654321",
            "restore_url": base + "/order/price", "restore_data": {"price": "100"}}],
    }), encoding="utf-8")
    allowlist = pathlib.Path(__file__).resolve().parent.parent / "config" / "allowlist.example.yaml"
    assert cli_main(["--allowlist", str(allowlist), "accesscheck", base, "--config", str(config),
                     "--run-id", "run-0001", "--out", str(tmp_path / "out")]) == 0
    output = capsys.readouterr().out
    assert "1 verified" in output and "7654321" not in output
    written = list((tmp_path / "out").iterdir())
    assert len(written) == 3                       # finding, Markdown and SARIF
    assert all("7654321" not in path.read_text(encoding="utf-8") for path in written)
