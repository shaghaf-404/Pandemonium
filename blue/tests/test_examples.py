"""The mock peer payloads, the OpenAPI file and .env.example must match the code."""
import json
import re
from pathlib import Path

import pytest
import yaml

jsonschema = pytest.importorskip("jsonschema")
from referencing import Registry, Resource  # noqa: E402

BLUE = Path(__file__).resolve().parents[1]
ROOT = BLUE.parent
PEERS = BLUE / "examples" / "peers"
SPEC = yaml.safe_load((BLUE / "docs" / "openapi.yaml").read_text(encoding="utf-8"))
SCHEMAS = {p.name: json.loads(p.read_text(encoding="utf-8")) for p in
           [*(ROOT / "contracts" / "schemas").glob("*.json"), *(ROOT / "red" / "schemas").glob("*.json"),
            *(ROOT / "grc" / "schemas").glob("*.json")]}
REGISTRY = Registry().with_resources((s["$id"], Resource.from_contents(s)) for s in SCHEMAS.values())


def _rows(name):
    text = (PEERS / name).read_text(encoding="utf-8")
    data = [json.loads(x) for x in text.splitlines()] if name.endswith(".jsonl") else json.loads(text)
    return data if isinstance(data, list) else [data]


# ---------------------------------------------------------------------- mock payloads

@pytest.mark.parametrize("name,schema", [
    ("grc-assets-profile.json", "asset_profile.schema.json"),
    ("red-finding.json", "finding.schema.json"),
    ("red-finding-dockerlab.json", "finding.schema.json"),
    ("red-steps.jsonl", "red_step.schema.json"),
    ("run-windows.jsonl", "run_window.schema.json"),
    ("blue-incident.json", "incident.schema.json"),
])
def test_example_matches_its_schema(name, schema):
    if schema not in SCHEMAS:
        pytest.skip(f"{schema} is not in this checkout")
    for row in _rows(name):
        jsonschema.Draft7Validator(SCHEMAS[schema], registry=REGISTRY).validate(row)


def test_example_incident_explanation_matches_grc_schema():
    if "xai_explanation.schema.json" not in SCHEMAS:
        pytest.skip("GRC's explanation schema is not in this checkout")
    xai = _rows("blue-incident.json")[0]["xai_explanation"]
    jsonschema.Draft7Validator(SCHEMAS["xai_explanation.schema.json"], registry=REGISTRY).validate(xai)


def test_example_assets_and_poc_are_usable_by_blue():
    from pandemonium_blue.interop import retest
    from pandemonium_blue.interop.grc import normalize_profile
    assets = [normalize_profile(a) for a in _rows("grc-assets-profile.json")]
    known = {a["asset_id"] for a in json.loads((BLUE / "configs" / "assets" / "lab-assets.json").read_text())["assets"]}
    assert {a["asset_id"] for a in assets} == known
    poc = retest.poc_from_finding(_rows("red-finding.json")[0])
    assert (poc.source, poc.host) == ("verified_poc", "172.16.10.10")


def test_smoke_fixture_and_step_log_run_end_to_end(tmp_path):
    from pandemonium_blue.cli import main
    out = tmp_path / "smoke"
    assert main(["normalize", str(BLUE / "tests" / "fixtures" / "smoke"), "--out", str(out), "--strict"]) == 0
    assert main(["label", str(out / "events.jsonl"), "--steplog", str(PEERS / "red-steps.jsonl"),
                 "--runs", str(PEERS / "run-windows.jsonl")]) == 0
    labels = [json.loads(x).get("label") for x in (out / "labeled.jsonl").read_text(encoding="utf-8").splitlines()]
    assert (len(labels), labels.count("malicious"), labels.count("benign")) == (15, 8, 5)   # as examples/peers/README.md says
    assert main(["detect", str(out / "labeled.jsonl"), "--out", str(tmp_path / "det")]) == 0
    assert len((tmp_path / "det" / "detections.jsonl").read_text(encoding="utf-8").splitlines()) == 2


# ---------------------------------------------------------------------- OpenAPI

def _nullable(node):
    """OpenAPI 3.0 ``nullable`` as JSON Schema, for validating real answers."""
    if isinstance(node, list):
        return [_nullable(x) for x in node]
    if not isinstance(node, dict):
        return node
    out = {k: _nullable(v) for k, v in node.items() if k != "nullable"}
    if node.get("nullable") and isinstance(out.get("type"), str):
        out["type"] = [out["type"], "null"]
    return out


def _check(schema, value):
    jsonschema.Draft7Validator(_nullable(SPEC["components"]["schemas"][schema])).validate(value)


@pytest.fixture
def client(tmp_path, monkeypatch):
    pytest.importorskip("fastapi")
    pytest.importorskip("httpx")
    from fastapi.testclient import TestClient
    from pandemonium_blue.soar import abuse
    from pandemonium_blue.soar.auth import Accounts
    from pandemonium_blue.soar.web import create_app
    monkeypatch.setenv("FORTIGATE_TOKEN", "test-token-not-real")
    soar, _ = abuse._soar(tmp_path)
    acc = Accounts(tmp_path / "analysts.json")
    acc.add("alice", "correct horse battery", "lead")
    case = abuse._case(soar, {"source_ip": "203.0.113.10", "asset_id": "WEB-01", "asset_criticality": "high",
                              "mitre_techniques": ["T1190"]}, "lab")
    action = soar.propose(case, "block_ip_edge", mode="live")
    c = TestClient(create_app(soar, acc), base_url="http://127.0.0.1:8765")
    return c, action["action_id"]


def test_openapi_lists_exactly_the_json_routes(client):
    c, _ = client
    served = {r.path for r in c.app.routes if getattr(r, "path", "").startswith("/api/") or getattr(r, "path", "") == "/healthz"}
    assert served == set(SPEC["paths"])


def test_answers_match_openapi(client):
    c, action_id = client
    _check("Liveness", c.get("/healthz").json())
    for path in ("/api/health", "/api/summary", f"/api/action/{action_id}", "/api/events"):
        r = c.get(path)
        assert r.status_code == 401
        _check("Error", r.json())
    c.post("/login", data={"analyst": "alice", "password": "correct horse battery"}, headers={"Origin": "http://127.0.0.1:8765"})
    _check("Health", c.get("/api/health").json())
    _check("Summary", c.get("/api/summary").json())
    _check("Action", c.get(f"/api/action/{action_id}").json())
    missing = c.get("/api/action/act-nope")
    assert missing.status_code == 404
    _check("Error", missing.json())


# ---------------------------------------------------------------------- .env.example

def test_env_example_covers_compose_and_has_no_dead_settings():
    example = set(re.findall(r"^#?\s?([A-Z][A-Z0-9_]+)=", (BLUE / ".env.example").read_text(encoding="utf-8"), re.M))
    used = set(re.findall(r"\$\{([A-Z0-9_]+)", (BLUE / "docker-compose.yml").read_text(encoding="utf-8")))
    per_run = {"PCAP_DIR", "REPLAY_OUT"}            # set by `pandemonium-blue replay` for each run
    assert used - per_run <= example
    code = "\n".join(p.read_text(encoding="utf-8") for p in (BLUE / "pandemonium_blue").rglob("*.py"))
    assert not {k for k in example - used if k not in code}
