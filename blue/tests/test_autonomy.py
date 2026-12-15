"""Tiered autonomy (SRS M07-02) and the drift guard that holds it back (E02-01)."""
import pytest

from pandemonium_blue.soar import abuse, autonomy
from pandemonium_blue.soar.engine import SoarError

RULE_HIGH = {"detection_id": "det-1", "layer": "rule", "detector": "sigma:x", "severity": "high",
             "explanation": {"kind": "rule", "matched": {"x": 1}}}
RULE_MED = {**RULE_HIGH, "detection_id": "det-2", "severity": "medium"}


def _ml(score, uncertain=False):
    u = {"uncertain": uncertain, "reasons": ["unseen_pattern"] if uncertain else []}
    return {"detection_id": f"det-ml{score}", "layer": "ml", "detector": "ml:xgb", "severity": "high",
            "explanation": {"kind": "ml", "score": score, "threshold": 0.5, "uncertainty": u}}


@pytest.fixture
def soar(tmp_path, monkeypatch):
    monkeypatch.setenv("FORTIGATE_TOKEN", "test-token-not-real")
    s, _ = abuse._soar(tmp_path)
    s.cfg.autonomy = {"enabled": True, "tiers": ["medium", "low"], "min_confidence": 0.9,
                      "playbooks": ["block_ip_edge", "rate_limit_llm_endpoint"]}
    return s


def _case(s, crit, asset="WS-01", src="203.0.113.10"):
    return abuse._case(s, {"source_ip": src, "asset_id": asset, "asset_criticality": crit,
                           "mitre_techniques": ["T1190"]}, "lab")


def test_tier3_high_confidence_is_contained_by_policy(soar):
    cid = _case(soar, "medium")
    r = autonomy.run(soar, cid, [RULE_HIGH])
    assert r["auto"] and r["tier_level"] == 3
    a = r["action"]
    assert a["playbook"] == "block_ip_edge" and a["state"] == "rendered"      # default_mode dry-run
    votes = soar.store.approvals(a["action_id"], "apply")
    assert [v["analyst"] for v in votes] == ["policy:autonomy"]
    events = [x["event"] for x in soar.store.audit_rows(case_id=cid)]
    assert "auto_approved" in events and soar.store.verify_audit()["ok"]


@pytest.mark.parametrize("crit", ["high", "critical"])
def test_tier1_and_2_always_wait_for_a_human(soar, crit):
    cid = _case(soar, crit, asset="WEB-01")
    r = autonomy.run(soar, cid, [RULE_HIGH, _ml(0.99)])
    assert not r["auto"] and r["action"] is None
    assert any("needs a human" in x for x in r["reasons"])
    assert soar.store.actions(case_id=cid) == []


def test_low_confidence_waits(soar):
    r = autonomy.run(soar, _case(soar, "low"), [RULE_MED])
    assert not r["auto"] and "below" in r["reasons"][0]


def test_uncertain_ml_blocks_autonomy_even_at_high_score(soar):
    r = autonomy.run(soar, _case(soar, "medium"), [_ml(0.98, uncertain=True)])
    assert not r["auto"] and any("possible drift" in x for x in r["reasons"])


def test_tainted_evidence_blocks_autonomy(soar):
    cid = _case(soar, "medium")
    soar.store.update("cases", "case_id", cid, taint={"tainted": True, "patterns": ["prompt_injection"]})
    assert not autonomy.run(soar, cid, [RULE_HIGH])["auto"]


def test_disabled_or_halted_waits(soar):
    soar.cfg.autonomy = {**soar.cfg.autonomy, "enabled": False}
    assert not autonomy.run(soar, _case(soar, "low"), [RULE_HIGH])["auto"]
    soar.cfg.autonomy = {**soar.cfg.autonomy, "enabled": True}
    soar.cfg.kill_switch_file.parent.mkdir(parents=True, exist_ok=True)
    soar.cfg.kill_switch_file.write_text("halt")
    r = autonomy.run(soar, _case(soar, "low"), [RULE_HIGH])
    assert not r["auto"] and "kill switch is on" in r["reasons"]


def test_high_impact_playbook_is_left_for_an_analyst(soar):
    cid = abuse._case(soar, {"source_ip": "203.0.113.10", "user": "jdoe", "asset_id": "WS-01",
                             "asset_criticality": "medium", "mitre_techniques": ["T1110.003"]}, "lab")
    r = autonomy.run(soar, cid, [RULE_HIGH])
    assert not r["auto"] and r["action"]["playbook"] == "disable_ad_account"
    assert r["action"]["state"] == "proposed"


def test_policy_cannot_be_used_by_a_person_or_on_critical_assets(soar):
    cid = _case(soar, "medium")
    a = soar.propose(cid, "block_ip_edge")
    with pytest.raises(SoarError):
        soar.approve(a["action_id"], "policy:autonomy", a["params_hash"])
    crit = _case(soar, "critical", asset="APP-01", src="203.0.113.11")
    b = soar.propose(crit, "block_ip_edge")
    with pytest.raises(SoarError, match="needs_humans"):
        soar.policy_approve(b["action_id"], "policy:autonomy")


def test_config_refuses_autonomy_on_tier_1_or_2():
    with pytest.raises(ValueError):
        autonomy.Policy.from_config({"enabled": True, "tiers": ["high"]})


# ---------------------------------------------------------------------- drift guard (E02-01)

def test_drift_flags_near_threshold_and_unseen_patterns():
    np = pytest.importorskip("numpy")
    from pandemonium_blue.detect.ml import drift
    rng = np.random.default_rng(0)
    X = rng.normal(0, 1, size=(2000, 5))
    names = [f"f{i}" for i in range(5)]
    b = drift.feature_bounds(X, names)
    usual = np.zeros(5)
    assert not drift.assess(usual, 0.95, 0.5, names, b)["uncertain"]
    assert drift.assess(usual, 0.52, 0.5, names, b)["reasons"] == ["near_threshold"]
    odd = np.array([9.0, -9.0, 0, 0, 0])
    r = drift.assess(odd, 0.99, 0.5, names, b)
    assert r["uncertain"] and "unseen_pattern" in r["reasons"] and r["outside_training_range"] == ["f0", "f1"]


def test_ml_detections_carry_the_drift_verdict():
    np = pytest.importorskip("numpy")
    from pandemonium_blue.detect.ml import drift
    xgboost = pytest.importorskip("xgboost")
    pytest.importorskip("shap")
    from pandemonium_blue.detect.ml.features import FeatureSet
    from pandemonium_blue.detect.ml.shap_explain import ml_detections
    rng = np.random.default_rng(1)
    X = rng.normal(0, 1, size=(400, 4))
    y = (X[:, 0] > 0.5).astype(int)
    m = xgboost.XGBClassifier(n_estimators=20, max_depth=3).fit(X, y)
    test = np.array([[2.0, 0, 0, 0], [30.0, 40.0, 0, 0]])
    n = len(test)
    fs = FeatureSet(X=test, y=np.ones(n, dtype=int), ts=np.arange(n, dtype=float), split=np.array(["test"] * n),
                    attack=np.array(["x"] * n), flow=np.array(["f"] * n), src=np.array(["1.1.1.1"] * n),
                    dst=np.array(["2.2.2.2"] * n), event_id=np.array([f"evt-{i:016x}" for i in range(n)]),
                    dataset="t", features=["a", "b", "c", "d"])
    dets = ml_detections(fs, m, 0.5, np.arange(n), bounds=drift.feature_bounds(X, fs.features))
    by_id = {d["event_ids"][0]: d["explanation"]["uncertainty"] for d in dets}
    assert by_id["evt-0000000000000001"]["uncertain"]                     # far outside training
    assert "unseen_pattern" not in by_id.get("evt-0000000000000000", {"reasons": []})["reasons"]
