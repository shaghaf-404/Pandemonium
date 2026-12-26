"""End-to-end SDCT: Planner -> engine -> SDCT -> evidence -> Gateway / CLI.

These exercise SDCT through the SAME pipeline every other engine uses — the
planner selects it, the orchestrator channels the strategy, and verified
counterfactuals are published as ordinary findings — and prove that the default
path against a non-workflow target is unchanged (no SDCT findings appear).
"""
from __future__ import annotations

import json
import pathlib

from pandemonium_red.allowlist import Allowlist
from pandemonium_red.cli import main as cli_main
from pandemonium_red.engines import (AccessControlConfig, ObjectProbe,
                                      SyntheticAccount, default_engines)
from pandemonium_red.executor import DryRunExecutor
from pandemonium_red.gateway import AssetProfile, Gateway
from pandemonium_red.orchestrator import Campaign
from pandemonium_red.planner import RulePlanner

_ALLOWLIST = (pathlib.Path(__file__).resolve().parent.parent
              / "config" / "allowlist.example.yaml")


def _booking_config(base, booking_apps) -> AccessControlConfig:
    accounts = [SyntheticAccount(name, data["password"], data["role"], [])
                for name, data in booking_apps.ACCOUNTS.items()]
    return AccessControlConfig(login_url=base + "/login", accounts=accounts, sdct=True)


def _gateway(tmp_path, base, allowlist, asset_id):
    fixture = tmp_path / "assets.json"
    fixture.write_text(json.dumps({"assets": [
        {"asset_id": asset_id, "ip_or_url": base.rstrip("/") + "/",
         "criticality_tier": "high"}]}), encoding="utf-8")
    return Gateway(exercise_run_id="run-0001", mode="standalone", fixture=fixture,
                   allowlist=allowlist, out_dir=tmp_path / "out")


# -- planner selects SDCT for a workflow target -------------------------

def test_planner_selects_sdct_strategy_for_a_booking_target(serve_booking_app, booking_apps):
    _, base = serve_booking_app("vulnerable")
    engines = default_engines(access_control_config=_booking_config(base, booking_apps))
    action = RulePlanner(engines).propose(AssetProfile("BOOK-01", base, "high"), [])
    assert action.engine == "access-control"
    assert action.strategy == "sdct"          # sdct=True, no traditional objects


# -- full campaign publishes verified counterfactuals -------------------

def test_campaign_publishes_sdct_verified_findings(tmp_path, serve_booking_app, booking_apps):
    _, base = serve_booking_app("vulnerable")
    allowlist = Allowlist.from_entries(["127.0.0.1/32"])
    engines = default_engines(access_control_config=_booking_config(base, booking_apps))
    campaign = Campaign(_gateway(tmp_path, base, allowlist, "BOOK-01"), DryRunExecutor(allowlist),
                        planner=RulePlanner(engines), engines=engines)
    result = campaign.run_round()

    assert result.attempts == 1
    assert result.verified == 4 and result.published == 4
    payloads = [json.loads(p.read_text(encoding="utf-8"))
                for p in sorted((tmp_path / "out").glob("*.json"))]
    assert len(payloads) == 4
    # four distinct business-rule violations, each its own counterfactual.
    assert len({p["title"] for p in payloads}) == 4
    claims = set()
    for payload in payloads:
        assert payload["provenance"] == "verified"
        assert payload["verification_state"] == "verified"
        assert payload["confirmation"] == "exploit"
        assert payload["target_asset"] == "BOOK-01"
        # proof is the engine's typed differential oracle with a bound
        # attestation and independent validation — never a bare status code.
        verification = payload["verification"]
        assert verification["source"] == "access-control"
        assert verification["oracle"] == "authz_diff"
        assert verification["independently_validated"] is True
        assert verification["differential"]["version"] == "authz-v1"
        assert verification.get("binding")        # engine-issued attestation binding
        claims.add(verification["claim"])
    # the counterfactuals exercised object, workflow and parameter authorization.
    assert {"bola", "workflow", "parameter_tampering"} <= claims


# -- CLI one-shot path (what the interactive console delegates to) ------

def test_accesscheck_cli_runs_sdct(tmp_path, serve_booking_app, booking_apps):
    config_path = tmp_path / "sdct.json"
    _, base = serve_booking_app("vulnerable")
    config_path.write_text(json.dumps({
        "login_url": base + "/login", "sdct": True,
        "accounts": [{"username": n, "password": d["password"], "role": d["role"]}
                     for n, d in booking_apps.ACCOUNTS.items()],
    }), encoding="utf-8")
    out = tmp_path / "out"
    code = cli_main([
        "--allowlist", str(_ALLOWLIST),
        "accesscheck", base,
        "--config", str(config_path),
        "--strategy", "sdct",
        "--asset-id", "BOOK-CLI",
        "--run-id", "run-0001",
        "--out", str(out),
    ])
    assert code == 0
    published = list(out.glob("*.json"))
    assert len(published) == 4
    payload = json.loads(published[0].read_text(encoding="utf-8"))
    assert payload["verification"]["source"] == "access-control"
    assert payload["target_asset"] == "BOOK-CLI"


# -- regression: the default path on a non-workflow target is unchanged --

def test_default_strategy_adds_no_sdct_findings_on_plain_target(
        tmp_path, serve_access_app, access_apps):
    _, base = serve_access_app("vulnerable")
    allowlist = Allowlist.from_entries(["127.0.0.1/32"])
    # a traditional-only config (objects, no sdct flag): behaviour must match the
    # pre-SDCT baseline exactly — one verified traditional finding, no SDCT.
    config = AccessControlConfig(
        login_url=base + "/login",
        accounts=[SyntheticAccount(n, d["password"], d["role"], list(d["owns"]))
                  for n, d in access_apps.ACCOUNTS.items()],
        objects=[ObjectProbe("alice-resource", base + "/resource/{object_id}",
                             "1001", "1002", "alice", "bob")])
    engines = default_engines(access_control_config=config)
    campaign = Campaign(_gateway(tmp_path, base, allowlist, "AC-01"), DryRunExecutor(allowlist),
                        planner=RulePlanner(engines), engines=engines)
    result = campaign.run_round()
    assert result.published == 1
    payload = json.loads(next((tmp_path / "out").glob("*.json")).read_text(encoding="utf-8"))
    assert "counterfactual" not in json.dumps(payload)
    assert "sdct" not in json.dumps(payload).lower()
