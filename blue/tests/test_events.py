import json
from pathlib import Path

import pytest

from pandemonium_blue import BlueEvent, make_event_id
from pandemonium_blue.events import Endpoint

SCHEMA = Path(__file__).resolve().parents[1] / "schemas" / "blue_event.schema.json"


def _event(**over):
    raw = {"rule": {"id": 31103}, "agent": {"name": "WEB-01"}, "data": {"srcip": "203.0.113.10"}}
    fields = dict(
        timestamp="2026-12-04T10:00:00Z",
        sensor="wazuh",
        category="web_attack",
        raw_ref="wazuh-alerts-4.x-2026.12.04/_doc/abc123",
        exercise_run_id="run-0001",
        source=Endpoint(ip="203.0.113.10", host="RED-01"),
        destination=Endpoint(ip="172.16.10.10", port=443, asset_id="WEB-01"),
        mitre_technique="T1190",
    )
    fields.update(over)
    return BlueEvent.from_raw(raw, **fields)


def test_event_id_is_stable_and_order_independent():
    a = make_event_id({"x": 1, "y": {"b": 2, "a": 1}})
    b = make_event_id({"y": {"a": 1, "b": 2}, "x": 1})
    assert a == b
    assert a.startswith("evt-") and len(a) == 20


def test_different_records_get_different_ids():
    assert make_event_id({"x": 1}) != make_event_id({"x": 2})


def test_rejects_unknown_sensor():
    with pytest.raises(ValueError):
        _event(sensor="splunk")


def test_rejects_bad_label():
    with pytest.raises(ValueError):
        _event(label="suspicious")


def test_round_trips_to_json():
    d = json.loads(_event().to_json())
    assert d["destination"]["asset_id"] == "WEB-01"
    assert "asset_id" not in d["source"]


def test_matches_json_schema():
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    jsonschema.validate(_event().to_dict(), schema)
