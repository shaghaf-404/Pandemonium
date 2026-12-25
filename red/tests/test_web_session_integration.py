"""End-to-end integration: Planner -> EngineRegistry -> engine -> evidence -> Gateway.

The integrations exercise the real ``Campaign`` loop, the real ``RulePlanner``,
the real ``EngineRegistry`` and the real trust boundary. The only fakes are the
local HTTP fixtures (loopback) and, where a test needs a fallback tool, a small
executor that returns canned scanner output.
"""
from __future__ import annotations

import json
import pathlib
import socket

import pytest

from pandemonium_red.allowlist import Allowlist
from pandemonium_red.cli import main as cli_main
from pandemonium_red.engines import (
    EngineRegistry,
    RequestBudget,
    SessionProbe,
    StoredXSSSink,
    default_engines,
)
from pandemonium_red.executor import DryRunExecutor, Executor, ToolResult
from pandemonium_red.gateway import AssetProfile, Gateway, GatewayError
from pandemonium_red.orchestrator import Campaign, RoundResult
from pandemonium_red.planner import AttackAction, RulePlanner

SCHEMA = pathlib.Path(__file__).resolve().parent.parent / "schemas" / "finding.schema.json"
PASSWORD = "LabPass-DoNotLog-42"


def _gateway(tmp_path, base, allowlist, run_id="run-0001"):
    fixture = tmp_path / "assets.json"
    fixture.write_text(json.dumps({"assets": [
        {"asset_id": "WEB-01", "ip_or_url": base.rstrip("/") + "/", "criticality_tier": "high"}
    ]}), encoding="utf-8")
    return Gateway(exercise_run_id=run_id, mode="standalone", fixture=fixture,
                   allowlist=allowlist, out_dir=tmp_path / "out")


def _configured_engines(base):
    return default_engines(
        [StoredXSSSink(base + "/comment", base + "/comments", "comment")],
        [SessionProbe(base + "/login", base + "/account", base + "/logout", "alice", PASSWORD)],
    )


def _published(tmp_path):
    out = tmp_path / "out"
    return sorted(out.glob("*.json")) if out.exists() else []


class _ScannerExecutor(Executor):
    def _run(self, tool, target, **kwargs):
        raw = (f"[CVE-1] [http] [high] {target.rstrip('/')}/x"
               if "web" in tool.lower() else "3000/tcp open http")
        return ToolResult(tool=tool, target=target, ok=True, raw=raw)


# --- planner hook -----------------------------------------------------------


def test_rule_planner_selects_the_registered_engine_only_for_http_assets():
    engines = default_engines()
    planner = RulePlanner(engines)
    web = AssetProfile("WEB-01", "http://172.16.10.10:3000", "high")
    first = planner.propose(web, [])
    assert first.engine == "web-session" and first.tool == ""
    # The same playbook adapts to the executor tools when the engine finds nothing.
    assert planner.propose(web, [first]).tool == "web_scan"
    assert planner.propose(web, [first, planner.propose(web, [first])]).tool == "recon"

    bare = AssetProfile("DC-01", "10.10.30.10", "critical")
    assert planner.propose(bare, []).engine == ""  # engines speak HTTP only


def test_planner_without_a_registry_is_unchanged():
    planner = RulePlanner()
    web = AssetProfile("WEB-01", "http://172.16.10.10:3000", "high")
    assert planner.propose(web, []).tool == "web_scan"


# --- full loop --------------------------------------------------------------


def test_campaign_runs_the_engine_and_publishes_verified_findings(tmp_path, serve_webapp):
    app, base = serve_webapp("vuln")
    allowlist = Allowlist.from_entries(["127.0.0.1/32"])
    engines = _configured_engines(base)
    campaign = Campaign(_gateway(tmp_path, base, allowlist), DryRunExecutor(allowlist),
                        planner=RulePlanner(engines), engines=engines)
    result = campaign.run_round()

    assert result.attempts == 1  # the engine action alone was enough
    assert result.verified == 8 and result.published == 8
    assert len(_published(tmp_path)) == 8
    assert result.exploit_confirmed == 6
    assert result.detected_only == 2
    assert any(f.confirmation == "configuration" for f in result.findings)

    claimed = set()
    for path in _published(tmp_path):
        payload = json.loads(path.read_text())
        assert payload["provenance"] == "verified"
        assert payload["exercise_run_id"] == "run-0001"
        assert payload["target_asset"] == "WEB-01"
        assert payload["exploit_status"] == "verified"
        assert payload["verification_state"] == "verified"
        record = payload["verification"]
        assert record["source"] == "web-session"
        assert record["independently_validated"] is True
        assert record["oracle"] in {"dom", "diff", "header"}
        assert payload["confirmation"] == (
            "configuration" if record["claim"] in {"security_headers", "cookie_configuration"}
            else "exploit")
        assert PASSWORD not in json.dumps(payload)
        claimed.add(record["claim"])
    assert claimed == {"xss", "sqli", "session_fixation", "session_lifecycle",
                       "security_headers", "cookie_configuration"}

    # The engine's HTTP traffic went through the shared client and kept the tags.
    tags = [(r["headers"].get("x-exercise-run-id"), r["headers"].get("x-attack-stage"))
            for r in app.state["requests"]]
    assert ("run-0001", "recon") in tags


def test_gateway_rejects_a_tampered_engine_verification_record(tmp_path, serve_webapp):
    app, base = serve_webapp("vuln")
    allowlist = Allowlist.from_entries(["127.0.0.1/32"])
    gateway = _gateway(tmp_path, base, allowlist)
    engines = _configured_engines(base)
    result = Campaign(gateway, DryRunExecutor(allowlist),
                      planner=RulePlanner(engines), engines=engines).run_round()
    finding = next(f for f in result.findings if f.confirmation == "exploit")
    finding.verification.binding = "tampered"
    with pytest.raises(GatewayError):
        gateway.publish_finding(finding)


def test_published_payload_validates_against_the_frozen_schema(tmp_path, serve_webapp):
    jsonschema = pytest.importorskip("jsonschema")
    app, base = serve_webapp("vuln")
    allowlist = Allowlist.from_entries(["127.0.0.1/32"])
    engines = _configured_engines(base)
    Campaign(_gateway(tmp_path, base, allowlist), DryRunExecutor(allowlist),
             planner=RulePlanner(engines), engines=engines).run_round()
    schema = json.loads(SCHEMA.read_text())
    validator = jsonschema.Draft7Validator(schema)
    for path in _published(tmp_path):
        validator.validate(json.loads(path.read_text()))


def test_clean_app_produces_no_published_findings(tmp_path, serve_webapp):
    app, base = serve_webapp("clean")
    allowlist = Allowlist.from_entries(["127.0.0.1/32"])
    engines = _configured_engines(base)
    result = Campaign(_gateway(tmp_path, base, allowlist), DryRunExecutor(allowlist),
                      planner=RulePlanner(engines), engines=engines).run_round()
    assert result.verified == 0 and result.published == 0
    assert _published(tmp_path) == []
    # The engine still produced (rejected) evidence-backed results.
    assert any(f.title.startswith("No reflected XSS") for f in result.findings)


def test_engine_falls_through_to_executor_tools_when_it_finds_nothing(tmp_path, serve_webapp):
    app, base = serve_webapp("clean")
    allowlist = Allowlist.from_entries(["127.0.0.1/32"])
    engines = _configured_engines(base)
    result = Campaign(_gateway(tmp_path, base, allowlist), _ScannerExecutor(allowlist),
                      planner=RulePlanner(engines), engines=engines).run_round()
    # Engine proposed first (and rejected), then the scanner tool confirmed.
    assert result.attempts >= 2
    assert result.verified == 1 and result.published == 1
    assert any(f.chain and f.chain[0].technique == "T1190" for f in result.findings if f.is_verified)


def test_engine_is_not_run_for_a_target_outside_the_allowlist(tmp_path, serve_webapp):
    app, base = serve_webapp("vuln")
    lab = Allowlist.from_entries(["10.0.0.0/8"])
    engines = default_engines()
    campaign = Campaign(_gateway(tmp_path, base, None), DryRunExecutor(lab),
                        planner=RulePlanner(engines), engines=engines)
    result = campaign.run_round()
    assert result.verified == 0 and result.published == 0
    notes = [f.status_note for f in result.findings if f.status_note]
    assert any("outside the allowlist" in note for note in notes)
    assert app.state["requests"] == []


def test_engine_skips_discovery_when_the_application_does_not_answer(tmp_path):
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    base = f"http://127.0.0.1:{port}/"
    allowlist = Allowlist.from_entries(["127.0.0.1/32"])
    engines = default_engines()
    result = Campaign(_gateway(tmp_path, base, allowlist), DryRunExecutor(allowlist),
                      planner=RulePlanner(engines), engines=engines).run_round()
    assert result.verified == 0 and result.published == 0
    assert any("discovery failed" in (f.status_note or "")
               or "did not answer discovery" in (f.status_note or "") for f in result.findings)


def test_unknown_engine_name_is_reported_not_executed(tmp_path, serve_webapp):
    app, base = serve_webapp("vuln")
    allowlist = Allowlist.from_entries(["127.0.0.1/32"])
    campaign = Campaign(_gateway(tmp_path, base, allowlist), DryRunExecutor(allowlist),
                        planner=RulePlanner(EngineRegistry()), engines=EngineRegistry())
    asset = AssetProfile("WEB-01", base + "/", "high")
    action = AttackAction(asset_id="WEB-01", target=base + "/", tool="",
                          engine="not-registered", technique="T1190", title="x")
    findings = campaign._run_engine(action, asset, "recon", RoundResult())
    assert len(findings) == 1 and "not registered" in findings[0].status_note


def test_engine_respects_a_small_request_budget(tmp_path, serve_webapp):
    app, base = serve_webapp("vuln")
    allowlist = Allowlist.from_entries(["127.0.0.1/32"])
    engines = _configured_engines(base)
    budget = RequestBudget(max_requests=8, per_target=8)
    result = Campaign(_gateway(tmp_path, base, allowlist), DryRunExecutor(allowlist),
                      planner=RulePlanner(engines), engines=engines,
                      budget=budget).run_round()
    assert 0 < budget.used <= 8
    assert result.published == len(_published(tmp_path))


# --- CLI manual entry point -------------------------------------------------


def test_cli_webcheck_runs_the_engine_against_the_local_corpus(tmp_path, serve_webapp, capsys):
    app, base = serve_webapp("vuln")
    code = cli_main([
        "webcheck", base, "--asset-id", "WEB-01", "--run-id", "run-0003",
        "--out", str(tmp_path / "out"),
        "--login-url", base + "/login", "--protected-url", base + "/account",
        "--logout-url", base + "/logout", "--session-user", "alice",
        "--session-pass", PASSWORD,
        "--stored-write", base + "/comment", "--stored-read", base + "/comments",
    ])
    captured = capsys.readouterr()
    assert code == 0
    assert "web-session: 8 verified" in captured.out
    assert (tmp_path / "out" / "report-run-0003.md").is_file()
    assert len(list((tmp_path / "out").glob("find-*.json"))) == 8
    assert PASSWORD not in captured.out


def test_cli_webcheck_refuses_an_out_of_scope_target(tmp_path, capsys):
    code = cli_main(["webcheck", "http://8.8.8.8/", "--out", str(tmp_path / "out")])
    captured = capsys.readouterr()
    assert code == 1
    assert "refused" in captured.out.lower()
    assert not (tmp_path / "out").exists() or not list((tmp_path / "out").glob("*.json"))
