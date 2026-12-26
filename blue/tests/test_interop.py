"""Blue <-> GRC over the real GRC API (SRS API-01, API-04, A-04, E08-01) and the virtual-patch re-test (M07-04).

The GRC tests start GRC's own server (grc/server.py) on a free port with a
throw-away database, so a field-name mismatch between the two sides fails
here, not in the demo.
"""
import io
import json
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from pandemonium_blue.interop import grc as grc_mod, retest
from pandemonium_blue.interop.grc import GrcClient, GrcError, normalize_profile
from pandemonium_blue.soar import abuse, report

ROOT = Path(__file__).resolve().parents[2]
GRC_SERVER = ROOT / "grc" / "server.py"
EXT = {"source_ip": "203.0.113.10", "asset_id": "WEB-01", "asset_criticality": "high", "mitre_techniques": ["T1190"]}


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def grc_url(tmp_path_factory):
    pytest.importorskip("jsonschema")
    pytest.importorskip("referencing")
    if not GRC_SERVER.exists():
        pytest.skip("grc/server.py is not in this checkout")
    port = _free_port()
    db = tmp_path_factory.mktemp("grc") / "grc.db"
    proc = subprocess.Popen([sys.executable, str(GRC_SERVER), "--port", str(port), "--db", str(db), "--no-seed"],
                            cwd=GRC_SERVER.parent, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    url = f"http://127.0.0.1:{port}"
    for _ in range(100):
        try:
            urllib.request.urlopen(url + "/api/v1/assets/profile", timeout=1).read()
            break
        except OSError:
            if proc.poll() is not None:
                pytest.skip("GRC server did not start: " + proc.stdout.read().decode(errors="replace")[-400:])
            time.sleep(0.1)
    yield url
    proc.terminate()
    proc.wait(10)


@pytest.fixture
def soar(tmp_path, monkeypatch):
    monkeypatch.setenv("FORTIGATE_TOKEN", "test-token-not-real")
    s, dev = abuse._soar(tmp_path)
    return s


def _incident(iid="inc-a1", **kw):
    return {"incident_id": iid, "exercise_run_id": "run-0042", "asset_id": "WEB-01", "detected": True,
            "provenance": "verified", "t_detect": "2026-12-14T10:00:05Z", "t_attack_start": "2026-12-14T10:00:00Z",
            "mttd_sec": 5.0, "mitre_techniques": ["T1190"], **kw}


# ---------------------------------------------------------------------- asset profiles (API-01)

def test_numeric_tiers_map_both_ways():
    assert normalize_profile({"asset_id": "A-1", "criticality_level": 1})["criticality_tier"] == "critical"
    assert normalize_profile({"asset_id": "A-1", "criticality_tier": "low"})["criticality_level"] == 4
    with pytest.raises(GrcError):
        normalize_profile({"asset_id": "A-1", "criticality_level": 2, "criticality_tier": "low"})
    with pytest.raises(GrcError):
        normalize_profile({"asset_id": "A-1", "criticality_level": 7})


def test_assets_from_grc_then_stale_cache_when_grc_is_down(grc_url, tmp_path):
    live = GrcClient(grc_url, state_dir=tmp_path).assets()
    assert live["source"] == "grc" and not live["stale"] and live["assets"]
    for a in live["assets"]:
        assert grc_mod.LEVEL_BY_TIER[a["criticality_tier"]] == a["criticality_level"]
    down = GrcClient(f"http://127.0.0.1:{_free_port()}", state_dir=tmp_path, timeout=1).assets()
    assert down["source"] == "cache" and down["stale"] and "unreachable" in down["why"]
    assert [a["asset_id"] for a in down["assets"]] == [a["asset_id"] for a in live["assets"]]


def test_standalone_mode_uses_local_inventory_and_writes_incidents_to_file(tmp_path):
    c = GrcClient(None, state_dir=tmp_path)
    assert c.assets()["source"] == "local"
    d = c.post_incident(_incident())
    assert d.status == "standalone"
    assert json.loads((tmp_path / "standalone.jsonl").read_text())["incident"]["incident_id"] == "inc-a1"


# ---------------------------------------------------------------------- incidents (API-04)

def test_incident_delivered_then_resend_is_idempotent(grc_url, tmp_path):
    c = GrcClient(grc_url, state_dir=tmp_path)
    assert c.post_incident(_incident("inc-b1")).status == "delivered"
    assert c.post_incident(_incident("inc-b1")).status == "duplicate"           # known locally, not resent
    fresh = GrcClient(grc_url, state_dir=tmp_path / "other")                  # another Blue box resends it
    d = fresh.post_incident(_incident("inc-b1"))
    assert (d.status, d.http) == ("duplicate", 200)


def test_changed_record_under_same_id_is_a_parked_conflict(grc_url, tmp_path):
    c = GrcClient(grc_url, state_dir=tmp_path)
    assert c.post_incident(_incident("inc-c1")).status == "delivered"
    d = c.post_incident(_incident("inc-c1", summary="changed after sending"))
    assert (d.status, d.http) == ("conflict", 409)
    assert json.loads(c.rejected_file.read_text())["http"] == 409


def test_malformed_incident_is_rejected_with_422_and_not_retried(grc_url, tmp_path):
    c = GrcClient(grc_url, state_dir=tmp_path)
    d = c.post_incident({"incident_id": "not-an-id", "exercise_run_id": "run-0042"})
    assert (d.status, d.http) == ("rejected", 422)
    assert c.status()["queued"] == 0 and c.status()["rejected"] == 1


def test_outage_queues_then_flush_delivers_in_order(grc_url, tmp_path):
    down = GrcClient(f"http://127.0.0.1:{_free_port()}", state_dir=tmp_path, timeout=1)
    for i in ("inc-d1", "inc-d2", "inc-d3"):
        assert down.post_incident(_incident(i)).status == "queued"
    assert down.status()["queued"] == 3
    up = GrcClient(grc_url, state_dir=tmp_path)
    done = up.flush()
    assert [d.incident_id for d in done] == ["inc-d1", "inc-d2", "inc-d3"]
    assert {d.status for d in done} == {"delivered"} and up.status()["queued"] == 0
    risk = json.loads(urllib.request.urlopen(f"{grc_url}/api/v1/risk?asset_id=WEB-01&exercise_run_id=run-0042").read())
    assert risk["asset_id"] == "WEB-01"


class _Answer:
    def __init__(self, status):
        self.status = status

    def read(self):
        return b"{}"

    __enter__ = lambda self: self
    __exit__ = lambda self, *a: None


@pytest.mark.parametrize("status", [401, 403])
def test_missing_token_keeps_the_incident_until_the_token_is_set(tmp_path, status):
    seen = []

    def signed_in_grc(req, timeout):
        seen.append(req.get_header("Authorization"))
        if seen[-1] != "Bearer blue-test-token":
            raise urllib.error.HTTPError(req.full_url, status, "no", {}, io.BytesIO(b'{"error": "needs a service token"}'))
        return _Answer(201)

    kw = {"state_dir": tmp_path, "opener": signed_in_grc}
    first = GrcClient("http://grc.test", **kw)
    d = first.post_incident(_incident("inc-t1"))
    assert (d.status, d.http) == ("queued", status) and grc_mod.TOKEN_ENV in d.detail
    assert first.status()["rejected"] == 0
    signed = GrcClient("http://grc.test", token="blue-test-token", **kw)
    assert [x.status for x in signed.flush()] == ["delivered"] and signed.status()["queued"] == 0
    assert seen == [None, "Bearer blue-test-token"]
    assert "blue-test-token" not in repr(signed) + "".join(p.read_text() for p in tmp_path.iterdir())


def test_token_comes_from_the_environment(monkeypatch):
    monkeypatch.setenv(grc_mod.URL_ENV, "http://grc.test")
    monkeypatch.setenv(grc_mod.TOKEN_ENV, " abc ")
    assert GrcClient.from_env().token == "abc"
    monkeypatch.setenv(grc_mod.TOKEN_ENV, "")
    assert GrcClient.from_env().token is None


def test_case_report_sends_incident_with_xai_to_grc(grc_url, tmp_path, soar):
    cid = abuse._case(soar, EXT, "lab")
    case = soar.store.case(cid)
    soar.store.update("cases", "case_id", cid, incident={**case["incident"], "exercise_run_id": "run-0042"})
    soar._vault(cid, "detections.jsonl", [{"detection_id": "det-1", "layer": "rule", "detector": "web_sqli",
                                           "rule_title": "SQL injection", "mitre_techniques": ["T1190"],
                                           "explanation": {"kind": "rule", "matched": {"http.uri": "' OR 1=1--"}}}],
                "test", "")
    a = soar.propose(cid, "block_ip_edge", mode="live")
    soar.approve(a["action_id"], "alice", a["params_hash"])
    client = GrcClient(grc_url, state_dir=tmp_path)
    out = report.write(soar, cid, out_dir=tmp_path / "reports", grc_client=client)
    assert out["delivery"]["status"] == "delivered", out["delivery"]
    assert out["grc"]["explanation"][0]["matched"] == {"http.uri": "' OR 1=1--"}
    assert any(r["event"] == "grc_delivered" for r in soar.store.audit_rows(case_id=cid))
    shown = json.loads(urllib.request.urlopen(f"{grc_url}/api/v1/incidents?asset_id=WEB-01&exercise_run_id=run-0042").read())
    seen = next(i for i in shown if i["incident_id"] == cid)["explanation"]
    assert seen["available"] and "SQL injection" in seen["text"]            # not "Explanation not provided"
    assert seen["recommended_response"]["name"] == "block_ip_edge"


RULE = {"detection_id": "det-1", "layer": "rule", "detector": "sigma:x", "rule_title": "Port scan",
        "explanation": {"kind": "correlation", "count": 40, "threshold": {"gte": 20}, "timespan_sec": 60}}
ML = {"detection_id": "det-2", "layer": "ml", "detector": "ml:xgb",
      "explanation": {"kind": "ml", "model": "xgb", "score": 0.95, "threshold": 0.47,
                      "top_features": [{"feature": "src_dports_300", "value": 40.0, "shap": 1.4}]}}
HONEY = {"detection_id": "det-3", "layer": "deception", "detector": "sigma:h", "rule_title": "Honey account used",
         "explanation": {"kind": "rule", "matched": {"user": "svc-backup"}}}
SENSOR = {"detection_id": "det-4", "layer": "sensor", "detector": "sensor:suricata:2010937", "rule_title": "ET SCAN",
          "explanation": {"kind": "sensor", "sensor": "suricata", "rule": "ET SCAN"}}


@pytest.mark.parametrize("dets,kind,score", [([RULE], "correlation", None), ([ML], "ml", 0.95),
                                             ([ML, RULE], "correlation", 0.95), ([HONEY], "deception", None),
                                             ([SENSOR], "rule", None)])
def test_xai_explanation_fits_grc_schema(dets, kind, score):
    xai = report.xai_explanation(dets, {"playbook": "block_ip_edge", "reason": "External attacker."})
    assert (xai["kind"], xai.get("score")) == (kind, score)
    assert xai["evidence"] == [d["detection_id"] for d in dets] and xai["containment_rationale"] == "External attacker."
    schema = ROOT / "grc" / "schemas" / "xai_explanation.schema.json"
    if not schema.exists():
        pytest.skip("grc/schemas/xai_explanation.schema.json is not in this checkout")
    jsonschema = pytest.importorskip("jsonschema")
    from referencing import Registry, Resource
    common = json.loads((ROOT / "contracts" / "schemas" / "common.schema.json").read_text(encoding="utf-8"))
    registry = Registry().with_resource(common["$id"], Resource.from_contents(common))
    jsonschema.Draft7Validator(json.loads(schema.read_text(encoding="utf-8")), registry=registry).validate(xai)


def test_incident_without_stored_detections_is_still_built():
    data = {"case": {"case_id": "inc-1", "status": "open", "incident": {"exercise_run_id": "run-0042", "t_detect": "2026-12-14T10:00:05"},
                     "facts": {"asset_id": "WEB-01"}}, "actions": [], "events": []}
    rec = report.contract_incident(data)
    assert rec["incident_id"] == "inc-1" and "explanation" not in rec and "xai_explanation" not in rec


def test_an_event_seen_by_two_detectors_is_listed_once():
    data = {"case": {"case_id": "inc-1", "status": "open", "incident": {"exercise_run_id": "run-0042", "t_detect": "2026-12-14T10:00:05"},
                     "facts": {"asset_id": "WEB-01"}}, "actions": [], "events": [{"event_id": e} for e in ("b", "a", "b")]}
    assert report.contract_incident(data)["evidence_event_ids"] == ["b", "a"]


# ---------------------------------------------------------------------- virtual patch (M07-04)

def test_poc_sources_in_order():
    f = {"finding_id": "f1", "poc_request": {"method": "post", "url": "http://172.16.10.10/login", "expect": "Welcome"},
         "verified_poc": "curl http://x/"}
    assert retest.poc_from_finding(f).source == "poc_request"
    p = retest.poc_from_finding({"verified_poc": "proof:\ncurl -s -X POST -H 'X-Exercise-Run-Id: run-0042' "
                                                 "-d \"q=' OR 1=1\" http://172.16.10.10/search"})
    assert (p.source, p.method, p.body, p.headers["X-Exercise-Run-Id"]) == ("verified_poc", "POST", "q=' OR 1=1", "run-0042")
    t = retest.poc_from_finding({"chain": [{"order": 1, "target": "172.16.10.10:22"}]})
    assert (t.source, t.hostport) == ("target", "172.16.10.10:22")
    assert retest.poc_from_finding({"finding_id": "f"}) is None


@pytest.mark.parametrize("answer,expect,result", [
    ((None, None, "timed out"), None, "mitigated"),
    ((403, "blocked", None), None, "mitigated"),
    ((200, "rows: admin", None), None, "not_mitigated"),
    ((200, "Welcome admin", None), "Welcome", "not_mitigated"),
    ((200, "Login failed", None), "Welcome", "mitigated"),
])
def test_judge(answer, expect, result):
    poc = retest.Poc(url="http://172.16.10.10/", expect=expect)
    assert retest.judge(poc, status=answer[0], body=answer[1], error=answer[2])[0] == result


def test_retest_records_result_and_reaches_grc_record(soar):
    cid = abuse._case(soar, EXT, "lab")
    a = soar.propose(cid, "block_ip_edge", mode="live")
    soar.approve(a["action_id"], "alice", a["params_hash"])
    finding = {"finding_id": "find-1a2b", "verified_poc": "curl -s http://172.16.10.10/search?q=1", "poc_expect": "rows:"}
    r = retest.run(soar, a["action_id"], finding, sender=lambda poc: (None, None, "connection timed out"))
    assert (r["result"], r["method"]) == ("mitigated", "verified_poc")
    data = report.build(soar, cid)
    data["case"]["incident"]["exercise_run_id"] = "run-0042"
    rec = report.contract_incident(data)
    assert rec["virtual_patch"][0]["result"] == "mitigated"
    assert {"control_id": "blue.virtual_patch.find-1a2b", "result": "contained"} in rec["control_effectiveness"]


def test_only_a_finding_whose_latest_retest_fails_is_linked(soar):
    cid = abuse._case(soar, EXT, "lab")
    a = soar.propose(cid, "block_ip_edge", mode="live")
    soar.approve(a["action_id"], "alice", a["params_hash"])
    finding = {"finding_id": "find-1a2b", "verified_poc": "curl -s http://172.16.10.10/search?q=1", "poc_expect": "rows:"}

    def linked():
        data = report.build(soar, cid)
        data["case"]["incident"]["exercise_run_id"] = "run-0042"
        return report.contract_incident(data)["finding_ids"]

    assert linked() == []
    retest.run(soar, a["action_id"], finding, sender=lambda poc: (None, None, "connection timed out"))
    assert linked() == ["find-1a2b"]
    retest.run(soar, a["action_id"], finding, sender=lambda poc: (200, "rows: admin", None))
    assert linked() == []


def test_retest_never_sends_outside_the_allowlist(soar):
    cid = abuse._case(soar, EXT, "lab")
    a = soar.propose(cid, "block_ip_edge", mode="live")
    soar.approve(a["action_id"], "alice", a["params_hash"])
    sent = []
    r = retest.run(soar, a["action_id"], {"finding_id": "f", "verified_poc": "curl http://8.8.8.8/"},
                   sender=lambda poc: sent.append(poc) or (200, "", None))
    assert r["result"] == "refused" and not sent


def test_retest_in_range_is_rendered_for_red_not_sent(soar):
    cid = abuse._case(soar, EXT, "lab")
    a = soar.propose(cid, "block_ip_edge", mode="live")
    soar.approve(a["action_id"], "alice", a["params_hash"])
    r = retest.run(soar, a["action_id"], {"finding_id": "f", "verified_poc": "curl http://172.16.10.10/"}, live=True)
    assert r["result"] == "inconclusive" and "curl" in r["detail"]


def test_case_page_shows_the_virtual_patch_result(soar):
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient
    from pandemonium_blue.soar.auth import Accounts
    from pandemonium_blue.soar.web import create_app

    acc = Accounts(soar.cfg.var_dir / "analysts.json")
    acc.add("alice", "correct horse battery", "lead")
    cid = abuse._case(soar, EXT, "lab")
    a = soar.propose(cid, "block_ip_edge", mode="live")
    soar.approve(a["action_id"], "alice", a["params_hash"])
    retest.run(soar, a["action_id"], {"finding_id": "find-9z", "verified_poc": "curl -s http://172.16.10.10/x"},
               sender=lambda poc: (403, "blocked", None))
    c = TestClient(create_app(soar, acc), base_url="http://127.0.0.1:8765")
    c.post("/login", data={"analyst": "alice", "password": "correct horse battery"},
           headers={"Origin": "http://127.0.0.1:8765"})
    page = c.get(f"/case/{cid}").text
    assert "Virtual patch" in page and "find-9z" in page and "mitigated" in page
