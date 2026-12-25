"""Regressions from the PR reviews: credentials in URLs and llmcheck config errors."""
from __future__ import annotations

import json
import time
from urllib.parse import quote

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
    SessionManager,
    SyntheticAccount,
    TestStatus,
    to_finding,
)
from pandemonium_red.findings import ChainStep, Finding
from pandemonium_red.gateway import Gateway
from pandemonium_red.redaction import redact, redact_structure
from pandemonium_red.report import to_markdown, to_sarif
from pandemonium_red.trust import make_record

SECRET = "SYNTHETIC-KEY-7f3a9c"


# --- credentials in URLs -----------------------------------------------------

@pytest.mark.parametrize("url", [
    f"http://h/x?api_key={SECRET}",
    f"http://h/x?a=1&access_token={SECRET}&b=2",
    f"http://h/x?API%5FKEY={SECRET}",
    f"/x?api_key={SECRET}",
    f"GET http://h/x?token={SECRET} returned 200",
    f"http://h/cb#access_token={SECRET}",
    f"http://h/x?a=1;api_key={SECRET}",
    f"http://h/go?url=http://i/y?api_key={SECRET}&b=2",
    f"http://h/go?url=http%3A%2F%2Fi%2Fy%3Fapi_key%3D{SECRET}&b=2",
    f"http://h/go?data=api_key%3D{SECRET}",
    f"http://h/x?api_key=1&api_key={SECRET}",
])
def test_credentials_in_urls_are_redacted_in_any_field(url):
    out = redact_structure({"target": url, "chain": [{"evidence": url}]})
    assert SECRET not in json.dumps(out)
    assert "redacted" in out["target"]
    assert out["chain"][0]["evidence"] == out["target"]


def test_only_the_credential_is_replaced():
    out = redact_structure(f"http://h/x?id=1001&api_key={SECRET}&view=a%20b&url=http%3A%2F%2Fi%2F")
    assert out == f"http://h/x?id=1001&api_key={redact(SECRET)}&view=a%20b&url=http%3A%2F%2Fi%2F"


def test_operator_named_parameters_are_redacted_in_urls():
    url = "http://h/x?member_ref=SYNTHETIC&id=1"
    assert redact_structure(url) == url
    out = redact_structure(url, ("Member_Ref",))
    assert "SYNTHETIC" not in out and out.endswith("&id=1")


@pytest.mark.parametrize("text", [
    "http://h/resource/1001?id=1001&view=full",
    "price changed from 100 to 1",
    "a=1 b=2",
    "http://h/x?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E",
])
def test_text_without_credentials_is_unchanged(text):
    assert redact_structure(text) == text


def test_redaction_is_idempotent():
    once = redact_structure(f"http://h/x?api_key={SECRET}&b=2")
    assert redact_structure(once) == once


@pytest.mark.parametrize("unit", ["?a=", "&a=%3D", "?a=%253D", "?", "&key="])
def test_url_redaction_handles_hostile_text_quickly(unit):
    started = time.monotonic()
    redact_structure(unit * 40_000)
    assert time.monotonic() - started < 3


def test_probe_url_credentials_do_not_reach_any_output(serve_access_app, access_apps, tmp_path):
    _, base = serve_access_app()
    accounts = [SyntheticAccount(username=name, password=data["password"],
                                 role=data["role"], owns=list(data["owns"]))
                for name, data in access_apps.ACCOUNTS.items()]
    budget = RequestBudget(max_requests=240, per_target=240)
    http = HttpClient(Allowlist.from_entries(["127.0.0.1/32"]), budget,
                      timeout=2.0, total_timeout=4.0)
    ctx = ApplicationContext(asset_id="AC-LAB", base_url=base).crawl(http)
    probe = ObjectProbe("alice-resource",
                        base + "/resource/{object_id}?view=full&api_key=" + SECRET,
                        "1001", "1002", "alice", "bob")
    result = AccessControlEngine(AccessControlConfig(
        login_url=base + "/login", accounts=accounts, objects=[probe],
    )).run(ctx, SessionManager(), http, budget)[0]
    assert result.status == TestStatus.VERIFIED

    finding = to_finding(result, exercise_run_id="run-0001", asset_id="AC-LAB")
    path = Gateway(exercise_run_id="run-0001", mode="standalone",
                   out_dir=tmp_path).publish_finding(finding)
    published = "".join(p.read_text(encoding="utf-8") for p in tmp_path.glob("*.json"))
    assert path and "view=full" in published          # the rest of the URL is kept
    for output in (published, json.dumps(result.to_dict()), json.dumps(finding.to_dict()),
                   json.dumps(to_sarif([finding], "run-0001")),
                   to_markdown([finding], "run-0001")):
        assert SECRET not in output


@pytest.mark.parametrize("levels", [2, 3], ids=["double-encoded", "triple-encoded"])
def test_nested_encoded_urls_are_redacted_in_every_serialized_output(levels, tmp_path):
    inner = f"https://i/y?api_key={SECRET}&b=2"
    nested = inner
    for _ in range(levels):
        nested = quote(nested, safe="")
    url = f"http://h/go?next={nested}&x=1"

    redacted = redact_structure({"target": url, "chain": [{"evidence": url}]})
    assert SECRET not in json.dumps(redacted)
    assert "redacted" in redacted["target"]

    proof = "synthetic nested-url proof"
    finding = Finding(
        target_asset="WEB-01",
        title="synthetic nested-url finding",
        finding_id=f"find-nested{levels}",
        exercise_run_id="run-0001",
        exploit_status="verified",
        verified_poc=proof,
        chain=[ChainStep(1, "http://h", "T1190", "synthetic step", url)],
    )
    finding.verification = make_record(
        claim="open_service", oracle="port_state_rescan",
        source="verifier:open-service", asset="WEB-01", target="http://h",
        observed="synthetic open service", poc=proof,
        independently_validated=True, exercise_run_id="run-0001",
    )

    out = tmp_path / f"level-{levels}"
    Gateway(exercise_run_id="run-0001", mode="standalone", out_dir=out).publish_finding(finding)
    payload = "".join(path.read_text(encoding="utf-8") for path in out.glob("*.json"))
    for serialized in (payload, json.dumps(finding.to_dict()),
                       json.dumps(to_sarif([finding], "run-0001")),
                       to_markdown([finding], "run-0001")):
        assert SECRET not in serialized


# --- llmcheck / run --llm-config configuration errors ------------------------

BAD_CONFIGS = {
    "empty object": {},
    "no targets": {"targets": []},
    "not an object": [],
    "missing provider": {"targets": [{"name": "x", "kind": "chatbot"}]},
    "unsupported provider": {"targets": [{"name": "x", "provider": {
        "kind": "nope", "url": "http://127.0.0.1:9/"}}]},
    "missing canary": {"targets": [{"name": "x", "checks": ["direct_injection"], "provider": {
        "kind": "http-chat", "url": "http://127.0.0.1:9/"}}]},
    "targets is a number": {"targets": 5},
    "null limit": {"targets": [], "max_probes": None},
}


@pytest.mark.parametrize("command", [
    ["llmcheck", "--config"], ["run", "--brain", "rule", "--llm-config"]],
    ids=["llmcheck", "run"])
@pytest.mark.parametrize("name", BAD_CONFIGS)
def test_a_bad_llm_config_is_a_clear_error_and_sends_nothing(
        command, name, tmp_path, capsys, monkeypatch):
    sent = []
    monkeypatch.setattr("socket.create_connection", lambda *a, **k: sent.append(a))
    monkeypatch.setattr("socket.socket.connect", lambda *a, **k: sent.append(a))
    config = tmp_path / "llm.json"
    config.write_text(json.dumps(BAD_CONFIGS[name]), encoding="utf-8")
    code = cli_main([*command, str(config), "--out", str(tmp_path / "out")])
    assert code == 2
    assert "LLM/RAG config could not be loaded" in capsys.readouterr().out
    assert sent == []


@pytest.mark.parametrize("command", [
    ["llmcheck", "--config"], ["run", "--brain", "rule", "--llm-config"]],
    ids=["llmcheck", "run"])
@pytest.mark.parametrize("field", ["max_probes", "inference_timeout"])
def test_huge_exponent_config_is_a_clear_error_without_a_traceback(
        command, field, tmp_path, capsys):
    config = tmp_path / "llm-huge.json"
    config.write_text(json.dumps({"targets": [], field: 1e999}), encoding="utf-8")
    code = cli_main([*command, str(config), "--out", str(tmp_path / "out")])
    captured = capsys.readouterr()
    assert code == 2
    assert "LLM/RAG config could not be loaded" in captured.out
    assert "Traceback" not in captured.out
    assert "Traceback" not in captured.err
