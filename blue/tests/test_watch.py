"""Going live: the case watcher, the per-playbook live switch, the readiness check,
the GRC asset import and the ML threshold retune.

Wazuh is faked with a list of alerts, so no stack is needed.
"""
import json
from datetime import datetime, timezone

import pytest

from pandemonium_blue.soar import abuse, config, readiness, watch
from pandemonium_blue.soar.engine import SoarError

T0 = datetime(2026, 12, 8, 10, 0, 0, tzinfo=timezone.utc).timestamp()


def _alert(n, level=12, src="203.0.113.66", dst="172.16.10.10", minute=0):
    return {"timestamp": f"2026-12-08T10:{minute:02d}:{n % 60:02d}.000+0000", "id": f"17000{n}",
            "rule": {"id": "100200", "level": level, "description": "sshd: brute force trying to get access",
                     "groups": ["syslog", "sshd", "authentication_failures"], "mitre": {"id": ["T1110"]}},
            "agent": {"id": "004", "name": "web-01", "ip": dst},
            "data": {"srcip": src, "dstip": dst, "srcuser": "admin"},
            "location": "/var/log/auth.log", "full_log": f"Failed password for admin from {src} #{n}"}


class FakeIndexer:
    def __init__(self):
        self.alerts = []
        self.asked = []

    def __call__(self, since):
        self.asked.append(since)
        return [(f"wazuh-alerts/_doc/{a['id']}", a) for a in self.alerts]


@pytest.fixture
def soar(tmp_path, monkeypatch):
    monkeypatch.setenv("FORTIGATE_TOKEN", "test-token-not-real")
    s, _ = abuse._soar(tmp_path)
    return s


def _watcher(soar, fetch, clock=T0 + 600, **kw):
    return watch.Watcher(soar, fetch, env="lab", window=3600, clock=lambda: clock, log=lambda m: None, **kw)


def test_watcher_opens_one_case_and_never_proposes(soar):
    fetch = FakeIndexer()
    fetch.alerts = [_alert(i) for i in range(3)] + [_alert(9, level=3)]
    r = _watcher(soar, fetch).poll()
    assert r["opened"] == 1 and r["events"] == 4
    case = soar.store.cases()[0]
    assert case["facts"]["source_ip"] == "203.0.113.66"
    assert case["dataset"] == "live/lab" and case["status"] == "open"
    assert soar.store.actions() == []                       # nothing proposed, approved or applied
    opened = [r for r in soar.store.audit_rows() if r["event"] == "case_opened"]
    assert [r["actor"] for r in opened] == ["soar:watcher"]
    assert soar.store.verify_audit()["ok"]


def test_watcher_does_not_repeat_and_adds_new_evidence(soar):
    fetch = FakeIndexer()
    fetch.alerts = [_alert(i) for i in range(3)]
    w = _watcher(soar, fetch)
    w.poll()
    assert w.poll()["opened"] == 0                          # same alerts again: nothing new
    fetch.alerts.append(_alert(4, minute=5))
    r = w.poll()
    assert r["opened"] == 0 and r["added"] == 1
    cid = soar.store.cases()[0]["case_id"]
    assert (soar.vault.folder(cid) / "detections-002.jsonl").exists()
    again = _watcher(soar, fetch).poll()                    # a restart keeps the cursor and what it handled
    assert again["opened"] == 0 and len(soar.store.cases()) == 1
    assert fetch.asked[-1] == "2026-12-08T10:05:04.000+0000"


def test_a_loopback_address_does_not_open_a_second_case(soar):
    """Windows logs ::1 for its own local actions; the next alert may have no address at all."""
    fetch = FakeIndexer()
    fetch.alerts = [_alert(1, src=None)]
    w = _watcher(soar, fetch)
    assert w.poll()["opened"] == 1
    fetch.alerts.append(_alert(2, src="::1", minute=1))
    r = w.poll()
    assert r["opened"] == 0 and r["added"] == 1
    assert soar.store.cases()[0]["facts"]["source_ip"] is None


def test_low_severity_alone_opens_nothing(soar):
    fetch = FakeIndexer()
    fetch.alerts = [_alert(i, level=3) for i in range(3)]
    assert _watcher(soar, fetch).poll()["opened"] == 0


def test_triage_is_attached_as_advice_and_its_failure_is_harmless(soar):
    fetch = FakeIndexer()
    fetch.alerts = [_alert(1)]
    rec = {"status": "accepted", "output": {"verdict": "malicious", "playbook": {"name": "block_ip_edge"}}}
    _watcher(soar, fetch, triage=lambda inc, d, e, **kw: rec).poll()
    case = soar.store.cases()[0]
    assert case["triage"]["output"]["verdict"] == "malicious"
    assert json.loads((soar.vault.folder(case["case_id"]) / "triage.json").read_text())["provenance"] == "ai_inferred"

    fetch.alerts = [_alert(2, src="203.0.113.77")]
    def broken(*a, **kw):
        raise RuntimeError("ollama is down")
    _watcher(soar, fetch, triage=broken).poll()
    assert len(soar.store.cases()) == 2


def test_live_needs_the_playbook_on_the_trusted_list(soar):
    env = soar.cfg.env("lab")
    env.live_playbooks = set()
    cid = abuse._case(soar, {"source_ip": "203.0.113.10", "asset_id": "WEB-01", "asset_criticality": "high",
                             "mitre_techniques": ["T1190"], "target_ip": "172.16.10.10"})
    with pytest.raises(SoarError, match="playbook_dry_run_only"):
        soar.propose(cid, "block_ip_edge", mode="live")
    assert soar.propose(cid, "block_ip_edge", mode="dry-run")["mode"] == "dry-run"
    env.live_playbooks = {"block_ip_edge"}
    cid2 = abuse._case(soar, {"source_ip": "203.0.113.11", "asset_id": "WEB-01", "asset_criticality": "high",
                              "mitre_techniques": ["T1190"], "target_ip": "172.16.10.10"})
    assert soar.propose(cid2, "block_ip_edge", mode="live")["mode"] == "live"


def test_shipped_config_starts_the_range_in_dry_run():
    cfg = config.load()
    assert cfg.default_mode == "dry-run"
    assert cfg.env("lab").live_playbooks == set()
    assert cfg.env("docker").live_playbooks is None


def test_check_lists_missing_keys(monkeypatch):
    for k in ("FORTIGATE_TOKEN", "AD_USER", "AD_PASSWORD"):
        monkeypatch.delenv(k, raising=False)
    rows = readiness.check("lab")
    fails = {name for status, name, _ in rows if status == "FAIL"}
    assert "adapter fortigate" in fails and "adapter ad" in fails
    monkeypatch.setenv("FORTIGATE_TOKEN", "x")
    rows = readiness.check("lab")
    assert ("PASS", "adapter fortigate", "keys set: FORTIGATE_TOKEN") in rows


def test_env_file_fills_missing_variables_only(tmp_path, monkeypatch):
    f = tmp_path / "range.env"
    f.write_text("# comment\nRANGE_TEST_A='one'\nRANGE_TEST_B=two\nRANGE_TEST_EMPTY=\n", encoding="utf-8")
    monkeypatch.delenv("RANGE_TEST_A", raising=False)
    monkeypatch.setenv("RANGE_TEST_B", "shell wins")
    loaded = config.load_secrets(f)
    import os
    assert loaded == ["RANGE_TEST_A"] and os.environ["RANGE_TEST_A"] == "one"
    assert os.environ["RANGE_TEST_B"] == "shell wins" and "RANGE_TEST_EMPTY" not in os.environ
    monkeypatch.delenv("RANGE_TEST_A")


def test_asset_import_validates_then_writes(tmp_path):
    dest = tmp_path / "assets.json"
    dest.write_text(json.dumps({"assets": [{"asset_id": "DC-01", "criticality_tier": "high"}],
                                "hosts": [{"name": "RED-01"}]}), encoding="utf-8")
    bad = tmp_path / "bad.csv"
    bad.write_text("asset_id,criticality_tier,rto_minutes,wrt_minutes,rpo_minutes,mtd_minutes,applicable_standards\n"
                   "dc-01,urgent,60,30,15,240,ISO/IEC 27001\n", encoding="utf-8")
    r = readiness.import_assets(bad, dest)
    assert r["errors"] and not r["written"]
    good = tmp_path / "grc.csv"
    good.write_text("asset_id,ip,zone,criticality_tier,rto_minutes,wrt_minutes,rpo_minutes,mtd_minutes,applicable_standards\n"
                    "DC-01,10.10.30.10,servers,critical,30,30,15,120,ISO/IEC 27001;Egypt PDPL\n"
                    "WEB-01,172.16.10.10,dmz,high,60,30,15,240,ISO/IEC 27001\n", encoding="utf-8")
    r = readiness.import_assets(good, dest)
    assert r["written"] and r["critical"] == ["DC-01"]
    assert r["changes"]["added"] == ["WEB-01"] and r["changes"]["criticality"] == ["DC-01: high -> critical"]
    doc = json.loads(dest.read_text(encoding="utf-8"))
    assert doc["hosts"] == [{"name": "RED-01"}]
    assert doc["assets"][0]["applicable_standards"] == ["ISO/IEC 27001", "Egypt PDPL"]
    assert doc["assets"][0]["rto_minutes"] == 30


def test_retune_moves_thresholds_and_keeps_the_trained_models(tmp_path):
    np = pytest.importorskip("numpy")
    pytest.importorskip("sklearn")
    from pandemonium_blue.detect.ml.features import FeatureSet
    from pandemonium_blue.detect.ml.retune import retune
    from pandemonium_blue.detect.ml.train import train

    rng = np.random.default_rng(1)

    def fs(name, shift):
        n = 600
        y = (rng.random(n) < 0.3).astype(np.int8)
        X = rng.normal(size=(n, 4)) + y[:, None] * shift
        split = np.array(["train"] * 360 + ["val"] * 120 + ["test"] * 120)
        e = np.array([f"e{i}" for i in range(n)])
        return FeatureSet(X=X, y=y, ts=np.arange(n, dtype=float), split=split, attack=np.array([""] * n), flow=e,
                          src=e, dst=e, event_id=e, dataset=name, features=["a", "b", "c", "d"])
    pub, own = tmp_path / "public.npz", tmp_path / "own.npz"
    fs("public", 3.0).save(pub)
    fs("own", 1.0).save(own)
    models = tmp_path / "pooled"
    train([pub], models, models=("rf",))
    before = (models / "meta.json").read_text()
    r = retune([own], models, tmp_path / "site")
    assert (models / "meta.json").read_text() == before
    meta = json.loads((tmp_path / "site" / "meta.json").read_text())
    assert meta["models"]["rf"]["threshold"] == r["models"]["rf"]["threshold"]
    assert meta["models"]["rf"]["trained_threshold"] == r["models"]["rf"]["old_threshold"]
    assert "test_new" in r["models"]["rf"]
    with pytest.raises(ValueError):
        retune([own], models, models)
