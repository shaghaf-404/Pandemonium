"""Every shared schema must be valid, and the examples must validate."""
import json
from pathlib import Path

import pytest

jsonschema = pytest.importorskip("jsonschema")

ROOT = Path(__file__).resolve().parents[2]
CONTRACTS = ROOT / "contracts" / "schemas"
ALL_SCHEMAS = sorted(CONTRACTS.glob("*.json")) + sorted((ROOT / "blue" / "schemas").glob("*.json"))


def _load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _validator(name: str):
    from referencing import Registry, Resource
    from referencing.jsonschema import DRAFT7

    schemas = {p.name: _load(p) for p in CONTRACTS.glob("*.json")}
    registry = Registry().with_resources(
        (s["$id"], Resource.from_contents(s, default_specification=DRAFT7)) for s in schemas.values()
    )
    return jsonschema.Draft7Validator(schemas[name], registry=registry)


@pytest.mark.parametrize("path", ALL_SCHEMAS, ids=lambda p: p.name)
def test_schema_is_valid(path):
    jsonschema.Draft7Validator.check_schema(_load(path))


def test_incident_example():
    incident = {
        "incident_id": "inc-5e6f7a8b",
        "exercise_run_id": "run-0042",
        "asset_id": "WEB-01",
        "finding_ids": ["find-1a2b3c4d"],
        "mitre_techniques": ["T1190"],
        "detected": True,
        "detection_layers": ["rule", "ml"],
        "provenance": "human_approved",
        "t_attack_start": "2026-12-04T10:00:00Z",
        "t_detect": "2026-12-04T10:00:42Z",
        "t_contain": "2026-12-04T10:03:00Z",
        "mttd_sec": 42,
        "mttc_sec": 138,
        "containment_action": "block_ip_edge",
        "residual_status": "contained",
        "control_effectiveness": [{"control_id": "FW-EDGE-WAF", "result": "contained"}],
    }
    _validator("incident.schema.json").validate(incident)


def test_incident_rejects_bad_run_id():
    bad = {"incident_id": "inc-1", "exercise_run_id": "42", "asset_id": "WEB-01",
           "detected": True, "provenance": "verified", "t_detect": "2026-12-04T10:00:42Z"}
    with pytest.raises(jsonschema.ValidationError):
        _validator("incident.schema.json").validate(bad)


def test_asset_profile_example():
    _validator("asset_profile.schema.json").validate({
        "asset_id": "APP-01", "criticality_tier": "critical",
        "rto_minutes": 60, "wrt_minutes": 30, "rpo_minutes": 15, "mtd_minutes": 120,
        "data_classes": ["pii"], "applicable_standards": ["ISO27001:2022"],
    })


def test_treatment_example():
    _validator("treatment.schema.json").validate({
        "treatment_id": "trt-9c0d1e2f", "exercise_run_id": "run-0042", "asset_id": "WEB-01",
        "decision": "mitigate", "action": "firewall_rule",
        "parameters": {"src": "203.0.113.10", "dst": "WEB-01", "port": 443, "verdict": "deny"},
        "provenance": "human_approved", "status": "proposed",
    })
