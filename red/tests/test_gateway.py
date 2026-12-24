"""Tests for the Red cross-course gateway (API-01/02/03), standalone mode.

Run with: python tests/test_gateway.py   (or: python -m pytest)
"""
from __future__ import annotations

import json
import os
import pathlib
import shutil
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from pandemonium_red.allowlist import Allowlist  # noqa: E402
from pandemonium_red.findings import ChainStep, Finding  # noqa: E402
from pandemonium_red.gateway import Gateway, GatewayError  # noqa: E402
from pandemonium_red.trust import make_record  # noqa: E402

OUT = pathlib.Path("out_test")


def _verified(**kw) -> Finding:
    """A finding that is verified the way the verification layer would leave it."""
    f = Finding(
        target_asset="WEB-01",
        title="Verified access-control issue",
        exercise_run_id="run-0001",
        exploit_status="verified",
        verified_poc="oob-callback-0001",
        chain=[ChainStep(order=1, target="http://172.16.10.10:3000", technique="T1190")],
        **kw,
    )
    f.verification = make_record(
        claim="ssrf", oracle="oob", source="api", asset="WEB-01",
        target="http://172.16.10.10:3000", observed="callback token received",
        poc=f.verified_poc, independently_validated=True)
    return f


def _gw() -> Gateway:
    return Gateway(exercise_run_id="run-0001", mode="standalone", out_dir=OUT)


def test_headers_carry_run_and_stage():
    h = _gw().headers("exploit")
    assert h["X-Exercise-Run-ID"] == "run-0001"
    assert h["X-Attack-Stage"] == "exploit"


def test_standalone_falls_back_to_builtin_assets_when_fixture_missing():
    # Simulates a plain `pip install` where the sample fixture isn't on disk:
    # the gateway must still yield the built-in lab assets, not crash.
    gw = Gateway(exercise_run_id="run-0001", mode="standalone", fixture="does/not/exist.json")
    profiles = gw.get_profiles()
    assert {p.asset_id for p in profiles} == {"DC-01", "APP-01", "WEB-01", "AI-01"}


def test_profiles_prioritized_critical_first():
    targets = _gw().prioritized_targets(in_scope_only=False)
    assert targets[0].criticality_tier == "critical"
    order = ["critical", "high", "medium", "low"]
    ranks = [order.index(t.criticality_tier) for t in targets]
    assert ranks == sorted(ranks)


def test_allowlist_filters_out_of_scope():
    g = _gw()
    g.allowlist = Allowlist.from_entries(["10.10.30.0/24"])  # servers VLAN only
    ids = [t.asset_id for t in g.prioritized_targets(in_scope_only=True)]
    assert "DC-01" in ids and "APP-01" in ids
    assert "WEB-01" not in ids  # DMZ is outside this allowlist


def test_publish_rejects_unverified():
    f = Finding(target_asset="WEB-01", title="unverified thing", exercise_run_id="run-0001")
    try:
        _gw().publish_finding(f)
    except GatewayError:
        pass
    else:
        raise AssertionError("published an unverified finding")


def test_publish_verified_writes_tagged_finding():
    shutil.rmtree(OUT, ignore_errors=True)
    f = _verified()
    res = _gw().publish_finding(f)
    data = json.loads(pathlib.Path(res["written"]).read_text())
    assert data["provenance"] == "verified"
    assert data["exercise_run_id"] == "run-0001"
    assert data["target_asset"] == "WEB-01"
    shutil.rmtree(OUT, ignore_errors=True)


def test_verified_finding_matches_frozen_schema():
    try:
        import jsonschema
    except ModuleNotFoundError:
        print("  (skipped schema check: jsonschema not installed)")
        return
    schema_path = pathlib.Path(__file__).resolve().parent.parent / "schemas" / "finding.schema.json"
    schema = json.loads(schema_path.read_text())
    f = _verified()
    payload = f.to_dict()
    payload["provenance"] = "verified"
    jsonschema.Draft7Validator(schema).validate(payload)


if __name__ == "__main__":
    import traceback

    failed = 0
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            try:
                fn()
                print(f"ok    {name}")
            except Exception:  # noqa: BLE001
                failed += 1
                print(f"FAIL  {name}")
                traceback.print_exc()
    raise SystemExit(1 if failed else 0)
