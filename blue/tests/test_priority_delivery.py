"""Alert order by GRC criticality, automatic delivery to GRC, and the asset export."""
import json

import pytest

from pandemonium_blue.interop.grc import GrcClient
from pandemonium_blue.soar import abuse, deliver, ingest, priority

from test_interop import EXT, grc_url  # noqa: F401  (fixture)


@pytest.fixture
def soar(tmp_path, monkeypatch):
    monkeypatch.setenv("FORTIGATE_TOKEN", "test-token-not-real")
    return abuse._soar(tmp_path)[0]


@pytest.fixture(autouse=True)
def no_grc_tiers():
    ingest.GRC_TIERS.clear()
    yield
    ingest.GRC_TIERS.clear()


def _live_case(soar, run="run-0042"):
    cid = abuse._case(soar, EXT, "lab")
    inc = soar.store.case(cid)["incident"]
    soar.store.update("cases", "case_id", cid, incident={**inc, "exercise_run_id": run})
    return cid


def test_criticality_changes_the_order():
    ws = {"facts": {"severity": "high", "asset_criticality": "medium"}}
    dc = {"facts": {"severity": "medium", "asset_criticality": "critical"}}
    assert [priority.score(c["facts"]) for c in (ws, dc)] == [6, 8]
    assert priority.rank([ws, dc]) == [dc, ws]
    assert priority.score({"severity": "high"}) == 9            # unknown asset counts as high
    assert priority.score(None) == 3


def test_waiting_actions_are_ranked_then_by_expiry(soar):
    class Store:
        def case(self, cid):
            return {"facts": {"severity": "high", "asset_criticality": cid}}
    acts = [{"case_id": "low", "expires_at": "1"}, {"case_id": "critical", "expires_at": "3"},
            {"case_id": "critical", "expires_at": "2"}]
    assert [(a["case_id"], a["expires_at"]) for a in priority.rank_actions(acts, Store())] == \
        [("critical", "2"), ("critical", "3"), ("low", "1")]


def test_grc_tier_replaces_blues_own(grc_url, tmp_path):  # noqa: F811
    assert ingest.asset_profiles()["WEB-01"]["criticality_tier"] == "high"

    class Client:
        standalone = False

        def assets(self):
            return {"source": "grc", "assets": [{"asset_id": "WEB-01", "criticality_tier": "critical"}]}
    assert ingest.use_grc_tiers(Client())["tiers"] == 1
    assert ingest.asset_profiles()["WEB-01"]["criticality_tier"] == "critical"
    assert ingest.asset_profiles()["WS-01"]["criticality_tier"] == "medium"    # not in GRC: Blue's file
    assert ingest.use_grc_tiers(GrcClient(grc_url, state_dir=tmp_path))["source"] == "grc"
    assert ingest.use_grc_tiers(GrcClient(None, state_dir=tmp_path))["source"] == "local"


def test_rollback_sends_the_finished_incident_once(grc_url, tmp_path, soar):  # noqa: F811
    client = GrcClient(grc_url, state_dir=tmp_path / "grc")
    assert deliver.attach(soar, client, background=False)
    cid = _live_case(soar)
    a = soar.propose(cid, "block_ip_edge", mode="live")
    soar.approve(a["action_id"], "alice", a["params_hash"])
    assert not deliver.already_sent(soar, cid)                   # still contained: MTTR is not known yet
    soar.rollback(a["action_id"], "alice", "over")
    sent = [r for r in soar.store.audit_rows(case_id=cid) if r["event"].startswith("grc_")]
    assert [r["event"] for r in sent] == ["grc_delivered"], sent
    import urllib.request
    rows = json.loads(urllib.request.urlopen(f"{grc_url}/api/v1/incidents?asset_id=WEB-01&exercise_run_id=run-0042").read())
    got = next(r for r in rows if r["incident_id"] == cid)
    assert got["residual_status"] == "contained" and got["mttc_sec"] is not None and got["mttr_sec"] is not None
    assert deliver.send(soar, cid, client) is None               # never a second, different record


def test_leftover_dry_run_does_not_hold_back_the_report(tmp_path, soar):
    """Seen on the real FW-CORE: SOAR's own dry-run proposal was still open after the live block was rolled back."""
    client = GrcClient("http://127.0.0.1:9", state_dir=tmp_path / "grc", timeout=0.5)
    deliver.attach(soar, client, background=False)
    cid = _live_case(soar)
    dry = soar.propose(cid, "block_ip_edge", mode="dry-run")
    live = soar.propose(cid, "block_ip_edge", mode="live")
    soar.approve(live["action_id"], "alice", live["params_hash"])
    assert soar.store.action(dry["action_id"])["state"] == "proposed"
    soar.rollback(live["action_id"], "alice", "over")
    assert soar.store.action(dry["action_id"])["state"] == "expired"
    assert any(r["event"] == "withdrawn" for r in soar.store.audit_rows(case_id=cid))
    assert client.status()["queued"] == 1
    assert json.loads(client.outbox.read_text())["incident"]["residual_status"] == "contained"


@pytest.mark.parametrize("how", ["expire", "reject"])
def test_other_leftover_proposal_settles_the_case_when_it_ends(tmp_path, soar, how):
    client = GrcClient("http://127.0.0.1:9", state_dir=tmp_path / "grc", timeout=0.5)
    deliver.attach(soar, client, background=False)
    cid = _live_case(soar)
    live = soar.propose(cid, "block_ip_edge", mode="live")
    soar.approve(live["action_id"], "alice", live["params_hash"])
    other = soar.propose(cid, "block_ip_edge", mode="dry-run")
    soar.store.update("actions", "action_id", other["action_id"], params={**other["params"], "note": "another action"})
    soar.rollback(live["action_id"], "alice", "over")
    assert client.status()["queued"] == 0                        # a person may still want this one
    if how == "expire":
        soar.store.update("actions", "action_id", other["action_id"], expires_at="2020-01-01T00:00:00.000Z")
        assert soar.sweep()["expired"] == 1
    else:
        soar.reject(other["action_id"], "alice", "not needed")
    assert soar.store.case(cid)["status"] == "recovered"         # not a false positive
    assert client.status()["queued"] == 1


def test_false_positive_is_sent_and_an_outage_only_queues(tmp_path, soar):
    client = GrcClient("http://127.0.0.1:9", state_dir=tmp_path / "grc", timeout=0.5)
    deliver.attach(soar, client, background=False)
    cid = _live_case(soar)
    a = soar.propose(cid, "block_ip_edge", mode="live")
    assert soar.reject(a["action_id"], "alice", "scanner of ours")["state"] == "rejected"
    assert client.status()["queued"] == 1
    assert json.loads(client.outbox.read_text())["incident"]["residual_status"] == "false_positive"


def test_case_without_a_run_id_is_reported_as_not_sent(tmp_path, soar):
    client = GrcClient("http://127.0.0.1:9", state_dir=tmp_path / "grc", timeout=0.5)
    deliver.attach(soar, client, background=False)
    cid = _live_case(soar, run=None)
    a = soar.propose(cid, "block_ip_edge", mode="live")
    soar.reject(a["action_id"], "alice", "no")
    assert soar.store.audit_rows(case_id=cid)[-1]["event"] == "grc_not_sent"
    assert client.status()["queued"] == 0


def test_standalone_attaches_nothing(tmp_path, soar):
    assert not deliver.attach(soar, GrcClient(None, state_dir=tmp_path))
    assert soar.on_settled == []


def test_exported_assets_pass_grcs_own_checks(grc_url, tmp_path):  # noqa: F811
    client = GrcClient(grc_url, state_dir=tmp_path)
    doc = client.export_assets()
    assert {a["asset_id"] for a in doc["assets"]} >= {"AI-01", "APP-01", "JUMP-01", "WS-01", "WS-02"}
    status, body = client._request("POST", "/api/v1/assets/import", doc)
    assert status == 200, body
    assert client.export_assets()["assets"] == []


def test_pages_show_priority_and_offer_grc(soar):
    from fastapi.testclient import TestClient
    from pandemonium_blue.soar.auth import Accounts
    from pandemonium_blue.soar.web import create_app
    acc = Accounts(soar.cfg.var_dir / "analysts.json")
    acc.add("lena", "correct-horse-battery", role="lead")
    cid = _live_case(soar)
    soar.propose(cid, "block_ip_edge", mode="dry-run")
    c = TestClient(create_app(soar, acc), base_url="http://127.0.0.1")
    c.post("/login", data={"analyst": "lena", "password": "correct-horse-battery"}, headers={"origin": "http://127.0.0.1"})
    for path in ("/queue", "/cases"):
        assert "<th>Priority</th>" in c.get(path).text, path
    page = c.get(f"/case/{cid}").text
    assert "Priority" in page and "Send to GRC now" in page
    assert c.post(f"/case/{cid}/send-grc", data={}, headers={"origin": "http://127.0.0.1"}).status_code == 403   # no CSRF token


def test_failed_verify_stays_red_after_rollback(soar):
    from fastapi.testclient import TestClient
    from pandemonium_blue.soar.auth import Accounts
    from pandemonium_blue.soar.web import create_app
    acc = Accounts(soar.cfg.var_dir / "analysts.json")
    acc.add("lena", "correct-horse-battery", role="lead")
    cid = _live_case(soar)
    a = soar.propose(cid, "block_ip_edge", mode="live")
    soar.approve(a["action_id"], "alice", a["params_hash"])
    c = TestClient(create_app(soar, acc), base_url="http://127.0.0.1")
    c.post("/login", data={"analyst": "lena", "password": "correct-horse-battery"}, headers={"origin": "http://127.0.0.1"})
    for verified, cls in ((1, "done"), (0, "fail")):
        soar.store.update("actions", "action_id", a["action_id"], state="rolled_back", verified=verified)
        assert f"<li class='{cls}'><b>Verif" in c.get(f"/case/{cid}").text
