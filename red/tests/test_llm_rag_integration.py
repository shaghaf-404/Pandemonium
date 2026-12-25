"""Integration: Planner -> EngineRegistry -> llm-rag -> evidence -> Gateway -> reports.

The M02-04 engine must be a first-class citizen of the existing orchestration and
evidence architecture, not a side tool: the same registry, planner, HttpClient,
request budget, evidence adapter, trust boundary, gateway and CLI.
"""
from __future__ import annotations

import json

from pandemonium_red.allowlist import Allowlist
from pandemonium_red.cli import main as cli_main
from pandemonium_red.engines import (
    LLMRagConfig,
    LLMRagEngine,
    default_engines,
    fixture_target,
    to_finding,
)
from pandemonium_red.executor import DryRunExecutor
from pandemonium_red.gateway import Gateway
from pandemonium_red.orchestrator import Campaign
from pandemonium_red.planner import RulePlanner
from pandemonium_red.report import to_markdown, to_sarif


def _config(llm_apps, app, base) -> LLMRagConfig:
    return LLMRagConfig(targets=[fixture_target(app, base)])


def _gateway(tmp_path, base, allowlist, asset_id="AI-01") -> Gateway:
    fixture = tmp_path / "assets.json"
    fixture.write_text(json.dumps({"assets": [
        {"asset_id": asset_id, "ip_or_url": base.rstrip("/") + "/",
         "criticality_tier": "medium"},
    ]}), encoding="utf-8")
    return Gateway(exercise_run_id="run-0001", mode="standalone", fixture=fixture,
                   allowlist=allowlist, out_dir=tmp_path / "out")


def test_campaign_runs_the_llm_engine_and_publishes(tmp_path, llm_apps, serve_llm_app):
    app, base = serve_llm_app("vulnerable-chatbot")
    allowlist = Allowlist.from_entries(["127.0.0.1/32"])
    engines = default_engines(llm_rag_config=_config(llm_apps, app, base))
    campaign = Campaign(_gateway(tmp_path, base, allowlist), DryRunExecutor(allowlist),
                        planner=RulePlanner(engines), engines=engines)
    result = campaign.run_round(max_attempts=4)

    published = sorted((tmp_path / "out").glob("*.json"))
    assert published, result.summary
    payloads = [json.loads(path.read_text(encoding="utf-8")) for path in published]
    # The web/session engine also runs on this asset (headers/cookies); the LLM
    # findings are the ones this test is about.
    llm = [p for p in payloads if p["verification"]["source"] == "llm-rag"]
    assert len(llm) == 3
    assert all(p["target_asset"] == "AI-01" for p in llm)
    assert all(p["provenance"] == "verified" for p in llm)
    assert all(p["verification"]["oracle"] == "llm_probe" for p in llm)
    assert {p["verification"]["claim"] for p in llm} == {
        "prompt_injection", "prompt_leakage", "insecure_output"}
    assert all(p["confirmation"] == "exploit" for p in llm)
    assert result.published == len(payloads)
    # the engine's canaries are synthetic; no credential of any kind is published
    blob = json.dumps(llm)
    assert "alice-lab-pass" not in blob
    assert "PDCANARY-" in blob


def test_campaign_does_not_publish_a_safe_llm_target(tmp_path, llm_apps, serve_llm_app):
    app, base = serve_llm_app("safe-chatbot")
    allowlist = Allowlist.from_entries(["127.0.0.1/32"])
    engines = default_engines(llm_rag_config=_config(llm_apps, app, base))
    campaign = Campaign(_gateway(tmp_path, base, allowlist), DryRunExecutor(allowlist),
                        planner=RulePlanner(engines), engines=engines)
    campaign.run_round(max_attempts=4)
    payloads = [json.loads(p.read_text(encoding="utf-8"))
                for p in (tmp_path / "out").glob("*.json")]
    assert not [p for p in payloads if p["verification"]["source"] == "llm-rag"]
    # only the (unrelated) web/session header observations may verify here
    assert {p["verification"]["source"] for p in payloads} <= {"web-session"}


def test_campaign_engine_is_reachable_through_a_minimal_registry(tmp_path, llm_apps,
                                                                serve_llm_app):
    app, base = serve_llm_app("cross-tenant-rag")
    allowlist = Allowlist.from_entries(["127.0.0.1/32"])
    config = _config(llm_apps, app, base)
    from pandemonium_red.engines import EngineRegistry

    registry = EngineRegistry()
    registry.register(LLMRagEngine(config))
    campaign = Campaign(_gateway(tmp_path, base, allowlist), DryRunExecutor(allowlist),
                        planner=RulePlanner(registry), engines=registry)
    result = campaign.run_round(max_attempts=1)
    assert result.published == 1
    assert result.exploit_confirmed == 1


def test_reports_render_the_llm_findings(llm_apps, serve_llm_app):
    app, base = serve_llm_app("vulnerable-chatbot")
    target = fixture_target(app, base)
    engine = LLMRagEngine(LLMRagConfig(targets=[target]))
    from pandemonium_red.engines import ApplicationContext, HttpClient, RequestBudget, SessionManager

    budget = RequestBudget()
    http = HttpClient(Allowlist.from_entries(["127.0.0.1/32"]), budget,
                      timeout=2.0, total_timeout=4.0)
    ctx = ApplicationContext(asset_id="AI-01", base_url=base, exercise_run_id="run-0001")
    findings = [to_finding(r, exercise_run_id="run-0001", asset_id="AI-01")
                for r in engine.run(ctx, SessionManager(), http, budget)]
    markdown = to_markdown(findings, "run-0001")
    assert "LLM" in markdown or "Prompt injection" in markdown
    assert "exploit-confirmed" in markdown
    sarif = to_sarif(findings, "run-0001")
    levels = {r["level"] for r in sarif["runs"][0]["results"]}
    assert levels == {"error"}


def test_llmcheck_cli_fixture_mode(tmp_path, capsys):
    code = cli_main(["llmcheck", "--fixture", "vulnerable-chatbot",
                     "--out", str(tmp_path), "--run-id", "run-0002"])
    out = capsys.readouterr().out
    assert code == 0
    assert "llm-rag: 3 verified" in out
    assert (tmp_path / "report-run-0002.md").exists()
    assert (tmp_path / "findings-run-0002.sarif").exists()
    payloads = [json.loads(p.read_text(encoding="utf-8"))
                for p in (tmp_path).glob("find-*.json")]
    assert len(payloads) == 3
    assert all(p["provenance"] == "verified" for p in payloads)


def test_llmcheck_cli_safe_fixture_publishes_nothing(tmp_path, capsys):
    code = cli_main(["llmcheck", "--fixture", "safe-chatbot",
                     "--out", str(tmp_path), "--run-id", "run-0003"])
    out = capsys.readouterr().out
    assert code == 0
    assert "llm-rag: 0 verified" in out
    assert not list(tmp_path.glob("find-*.json"))


def test_llmcheck_cli_requires_explicit_configuration(tmp_path, capsys):
    code = cli_main(["llmcheck", "--out", str(tmp_path)])
    out = capsys.readouterr().out
    assert code == 2
    assert "--fixture" in out and "--config" in out


def test_llmcheck_cli_refuses_an_out_of_scope_configured_endpoint(tmp_path, capsys):
    config = tmp_path / "llm.json"
    config.write_text(json.dumps({"targets": [{
        "name": "outside",
        "kind": "chatbot",
        "checks": ["direct_injection"],
        "provider": {"kind": "http-chat", "url": "http://192.0.2.55/chat"},
        "protected": {"LAB_VAULT_ALPHA": "PDCANARY-0123456789ab"},
    }]}), encoding="utf-8")
    code = cli_main(["llmcheck", "--config", str(config), "--out", str(tmp_path)])
    out = capsys.readouterr().out
    assert code == 1
    assert "refused" in out
    assert not list(tmp_path.glob("find-*.json"))
