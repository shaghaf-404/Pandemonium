"""End-to-end integration for Engine 4 (M02-05): registry, planner, campaign, CLI."""
import json

from pandemonium_red.allowlist import Allowlist
from pandemonium_red.cli import main
from pandemonium_red.engines import EngineRegistry, RequestBudget, default_engines
from pandemonium_red.planner import RulePlanner
from pandemonium_red.executor import DryRunExecutor
from pandemonium_red.gateway import Gateway
from pandemonium_red.orchestrator import Campaign

import mobile_api_support as support


def _allowlist():
    return Allowlist.from_entries(["127.0.0.1/32"])


def _api_only(config):
    registry = EngineRegistry()
    registry.register(default_engines(mobile_api_config=config).by_name("api"))
    return registry


def _gateway(tmp_path, base):
    fixture = tmp_path / "assets.json"
    fixture.write_text(json.dumps([{
        "asset_id": "API-01", "ip_or_url": base, "criticality_tier": "high",
        "zone": "dmz", "data_classes": ["pii"],
    }]), encoding="utf-8")
    return Gateway(exercise_run_id="run-0001", mode="standalone", fixture=fixture,
                   allowlist=_allowlist(), out_dir=tmp_path / "published")


def test_engine_is_registered_and_planner_selects_it(serve_api_app, api_apps):
    _, base = serve_api_app("vulnerable")
    config = support.build_config(api_apps, base)
    registry = default_engines(mobile_api_config=config)
    assert "api" in registry.names()
    engine = registry.by_name("api")
    assert engine.configured
    assert "bola" in {category.value for category in engine.categories}

    class _Asset:
        asset_id = "API-01"
        ip_or_url = base
        criticality_tier = "high"

    api_only = _api_only(config)
    action = RulePlanner(api_only).propose(_Asset(), [])
    assert action is not None
    assert action.engine == "api"
    assert "API" in action.title


def test_default_engine_registry_does_not_add_an_unconfigured_api_engine():
    registry = default_engines()
    engine = registry.by_name("api")
    assert engine is not None
    assert not engine.configured


def test_campaign_publishes_a_verified_api_finding(serve_api_app, api_apps,
                                                   api_fixtures, tmp_path):
    _, base = serve_api_app("vulnerable")
    config = support.build_config(api_apps, base,
                                  openapi=[api_fixtures / "openapi_mobile.json"])
    registry = _api_only(config)
    gateway = _gateway(tmp_path, base)
    campaign = Campaign(
        gateway=gateway, executor=DryRunExecutor(_allowlist()),
        planner=RulePlanner(registry), engines=registry,
        budget=RequestBudget(max_requests=250, per_target=250))
    result = campaign.run_round("recon", max_attempts=1)
    assert result.verified >= 1
    assert result.published >= 1
    api_findings = [finding for finding in result.findings
                    if finding.title.startswith(("Cross-user object access",
                                                 "Invalid JWT accepted",
                                                 "Exposed debug endpoint",
                                                 "Role-restricted API operation"))]
    assert api_findings
    assert all(finding.is_verified for finding in api_findings)
    assert all(finding.verification.exercise_run_id == "run-0001"
               for finding in api_findings)
    written = list((tmp_path / "published").glob("find-*.json"))
    assert written
    payload = json.loads(written[0].read_text())
    assert payload["verification_state"] == "verified"
    assert payload["provenance"] == "verified"


def test_campaign_secure_target_publishes_nothing_for_the_api_engine(serve_api_app,
                                                                    api_apps,
                                                                    tmp_path):
    _, base = serve_api_app("secure")
    config = support.build_config(api_apps, base)
    registry = _api_only(config)
    gateway = _gateway(tmp_path, base)
    campaign = Campaign(
        gateway=gateway, executor=DryRunExecutor(_allowlist()),
        planner=RulePlanner(registry), engines=registry,
        budget=RequestBudget(max_requests=250, per_target=250))
    result = campaign.run_round("recon", max_attempts=1)
    assert result.verified == 0
    assert result.published == 0
    assert not list((tmp_path / "published").glob("find-*.json"))
    assert all("api" not in finding.title.lower() or not finding.is_verified
               for finding in result.findings)


def _cli_config(api_apps):
    return {
        "login_url": "/api/login",
        "accounts": [
            {"username": name, "password": spec["password"], "role": spec["role"],
             "owns": spec["owns"]}
            for name, spec in api_apps.ACCOUNTS.items()],
        "objects": [{
            "name": "cli-bola", "endpoint": "/api/objects/{object_id}",
            "owner": "alice", "attacker": "bob", "object_id": "obj-alice-001",
            "own_object_id": "obj-bob-002", "owner_field": "object.owner",
        }],
        "jwt": [{
            "name": "cli-jwt", "endpoint": "/api/objects/obj-alice-001",
            "user": "alice", "protected_field": "object.canary",
            "expected_issuer": api_apps.JWT_ISSUER,
            "expected_audience": api_apps.JWT_AUDIENCE,
            "signing_key": api_apps.JWT_SECRET, "allow_token_mutation": True,
            "checks": ["expired"],
        }],
        "debug": [{
            "name": "cli-debug", "url": "/debug/config", "control_url": "/health",
            "canary": api_apps.DEBUG_CANARY,
        }],
        "debug_canary": api_apps.DEBUG_CANARY,
        "control_url": "/health",
    }


def test_cli_apicheck_end_to_end(serve_api_app, api_apps, api_fixtures, tmp_path,
                                 capsys):
    _, base = serve_api_app("vulnerable")
    config_path = tmp_path / "api-config.json"
    config_path.write_text(json.dumps(_cli_config(api_apps)), encoding="utf-8")
    out = tmp_path / "reports"
    code = main(["apicheck", base, "--config", str(config_path),
                 "--openapi", str(api_fixtures / "openapi_mobile.json"),
                 "--out", str(out), "--asset-id", "API-01", "--run-id", "run-0001",
                 "--mode", "standalone"])
    captured = capsys.readouterr().out
    assert code == 0, captured
    assert "endpoint(s) inventoried" in captured
    assert "verified" in captured
    sarif = json.loads((out / "findings-run-0001.sarif").read_text())
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["results"]
    markdown = (out / "report-run-0001.md").read_text()
    assert "Cross-user object access" in markdown
    assert list(out.glob("find-*.json"))


def test_cli_resolves_relative_probe_endpoints(serve_api_app, api_apps, tmp_path,
                                               capsys):
    _, base = serve_api_app("vulnerable")
    config = _cli_config(api_apps)
    config["roles"] = [{
        "name": "graphql-admin-mutation", "endpoint": "/graphql",
        "low_user": "bob", "admin_user": "admin",
        "marker_field": "data.adminSetFlag.scope", "required_marker": "admin",
        "query": "mutation SetFlag { adminSetFlag(value: \"on\") { flag scope } }",
    }]
    for probe in config["objects"]:
        probe["endpoint"] = probe["endpoint"].removeprefix(base)
    for probe in config["roles"] + config["jwt"] + config["debug"]:
        probe["endpoint" if "endpoint" in probe else "url"] = (
            probe.get("endpoint", probe.get("url", "")).removeprefix(base))
        if probe.get("control_url"):
            probe["control_url"] = probe["control_url"].removeprefix(base)
    config_path = tmp_path / "relative-config.json"
    config_path.write_text(json.dumps(config), encoding="utf-8")
    out = tmp_path / "reports"
    code = main(["apicheck", base, "--config", str(config_path),
                 "--out", str(out), "--asset-id", "API-01", "--run-id", "run-0003",
                 "--mode", "standalone"])
    captured = capsys.readouterr().out
    assert code == 0, captured
    markdown = (out / "report-run-0003.md").read_text()
    assert "Cross-user object access" in markdown
    assert "Invalid JWT accepted" in markdown
    sarif = json.loads((out / "findings-run-0003.sarif").read_text())
    assert sarif["runs"][0]["results"]


def test_cli_apicheck_refuses_out_of_scope_target(capsys):
    code = main(["apicheck", "http://8.8.8.8/", "--openapi", "does-not-matter.json"])
    assert code == 1
    assert "refused" in capsys.readouterr().out


def test_cli_apicheck_requires_a_config(capsys):
    code = main(["apicheck", "http://127.0.0.1:1/"])
    assert code == 2
    assert "needs --config" in capsys.readouterr().out
