"""Integration: Planner -> EngineRegistry -> access-control -> evidence -> Gateway."""
from __future__ import annotations

import json
import pathlib

from pandemonium_red.allowlist import Allowlist
from pandemonium_red.cli import main as cli_main
from pandemonium_red.engines import (
    AccessControlConfig,
    EngineRegistry,
    ObjectProbe,
    SyntheticAccount,
    default_engines,
)
from pandemonium_red.executor import DryRunExecutor
from pandemonium_red.gateway import AssetProfile, Gateway
from pandemonium_red.orchestrator import Campaign
from pandemonium_red.planner import RulePlanner


def _config(base, access_apps) -> AccessControlConfig:
    accounts = [
        SyntheticAccount(name, data["password"], data["role"], list(data["owns"]))
        for name, data in access_apps.ACCOUNTS.items()
    ]
    return AccessControlConfig(
        login_url=base + "/login", accounts=accounts,
        objects=[ObjectProbe("alice-resource", base + "/resource/{object_id}",
                             "1001", "1002", "alice", "bob")],
    )


def _gateway(tmp_path, base, allowlist, asset_id="AC-01"):
    fixture = tmp_path / "assets.json"
    fixture.write_text(json.dumps({"assets": [
        {"asset_id": asset_id, "ip_or_url": base.rstrip("/") + "/",
         "criticality_tier": "high"},
    ]}), encoding="utf-8")
    return Gateway(exercise_run_id="run-0001", mode="standalone", fixture=fixture,
                   allowlist=allowlist, out_dir=tmp_path / "out")


def test_planner_selects_access_control_only_when_configured(serve_access_app, access_apps):
    _, base = serve_access_app("vulnerable")
    asset = AssetProfile("AC-01", base, "high")
    unconfigured = default_engines()
    assert unconfigured.by_name("access-control") is not None
    assert not unconfigured.by_name("access-control").configured
    assert RulePlanner(unconfigured).propose(asset, []).engine == "web-session"

    configured = default_engines(access_control_config=_config(base, access_apps))
    first = RulePlanner(configured).propose(asset, [])
    assert first.engine == "access-control"
    assert "access-control" in first.title.lower() or "access-control" in first.rationale


def test_campaign_runs_access_control_and_publishes_verified_findings(
        tmp_path, serve_access_app, access_apps):
    _, base = serve_access_app("vulnerable")
    allowlist = Allowlist.from_entries(["127.0.0.1/32"])
    config = _config(base, access_apps)
    engines = default_engines(access_control_config=config)
    campaign = Campaign(
        _gateway(tmp_path, base, allowlist), DryRunExecutor(allowlist),
        planner=RulePlanner(engines), engines=engines)
    result = campaign.run_round()

    assert result.attempts == 1
    assert result.verified == 1
    assert result.published == 1
    assert result.exploit_confirmed == 1
    paths = sorted((tmp_path / "out").glob("*.json"))
    assert len(paths) == 1
    payload = json.loads(paths[0].read_text(encoding="utf-8"))
    assert payload["provenance"] == "verified"
    assert payload["exercise_run_id"] == "run-0001"
    assert payload["target_asset"] == "AC-01"
    assert payload["exploit_status"] == "verified"
    assert payload["verification_state"] == "verified"
    assert payload["confirmation"] == "exploit"
    assert payload["verification"]["source"] == "access-control"
    assert payload["verification"]["oracle"] == "authz_diff"
    assert payload["verification"]["claim"] == "bola"
    assert "alice-lab-pass" not in json.dumps(payload)


def test_campaign_does_not_publish_a_rejected_access_finding(
        tmp_path, serve_access_app, access_apps):
    _, base = serve_access_app("secure")
    allowlist = Allowlist.from_entries(["127.0.0.1/32"])
    config = _config(base, access_apps)
    engines = default_engines(access_control_config=config)
    campaign = Campaign(
        _gateway(tmp_path, base, allowlist), DryRunExecutor(allowlist),
        planner=RulePlanner(engines), engines=engines)
    result = campaign.run_round(max_attempts=1)

    assert result.attempts == 1
    assert result.verified == 0
    assert result.published == 0
    assert not list((tmp_path / "out").glob("*.json"))


def test_campaign_engine_is_reachable_through_a_minimal_registry(
        tmp_path, serve_access_app, access_apps):
    _, base = serve_access_app("vulnerable")
    allowlist = Allowlist.from_entries(["127.0.0.1/32"])
    config = _config(base, access_apps)
    from pandemonium_red.engines import AccessControlEngine
    engines = EngineRegistry()
    engines.register(AccessControlEngine(config))
    campaign = Campaign(
        _gateway(tmp_path, base, allowlist), DryRunExecutor(allowlist),
        planner=RulePlanner(engines), engines=engines)
    result = campaign.run_round()
    assert result.published == 1


def test_accesscheck_cli_runs_the_registered_engine(tmp_path, serve_access_app, access_apps):
    _, base = serve_access_app("vulnerable")
    config_path = tmp_path / "access.json"
    config_path.write_text(json.dumps({
        "login_url": base + "/login",
        "accounts": [
            {"username": name, "password": data["password"],
             "role": data["role"], "owns": data["owns"]}
            for name, data in access_apps.ACCOUNTS.items()
        ],
        "objects": [{
            "name": "alice-resource",
            "template": base + "/resource/{object_id}",
            "object_id": "1001", "own_object_id": "1002",
            "owner": "alice", "attacker": "bob",
        }],
    }), encoding="utf-8")
    out = tmp_path / "out"
    allowlist_path = (pathlib.Path(__file__).resolve().parent.parent
                      / "config" / "allowlist.example.yaml")
    code = cli_main([
        "--allowlist", str(allowlist_path),
        "accesscheck", base,
        "--config", str(config_path),
        "--asset-id", "AC-CLI",
        "--run-id", "run-0001",
        "--out", str(out),
    ])
    assert code == 0
    published = list(out.glob("*.json"))
    assert len(published) == 1
    payload = json.loads(published[0].read_text(encoding="utf-8"))
    assert payload["verification"]["source"] == "access-control"
    assert payload["target_asset"] == "AC-CLI"


def test_accesscheck_cli_rejects_a_malformed_config(tmp_path):
    config_path = tmp_path / "bad-access.json"
    config_path.write_text(json.dumps({"objects": [{
        "template": "http://127.0.0.1:1/r/{object_id}",
        "own_object_id": "2", "owner": "alice", "attacker": "bob",
    }]}), encoding="utf-8")
    allowlist_path = (pathlib.Path(__file__).resolve().parent.parent
                      / "config" / "allowlist.example.yaml")
    code = cli_main([
        "--allowlist", str(allowlist_path),
        "accesscheck", "http://127.0.0.1:1",
        "--config", str(config_path),
        "--out", str(tmp_path / "out"),
    ])
    assert code == 2
