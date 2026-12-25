"""Out-of-order, duplicate and malformed event reconciliation tests."""
from __future__ import annotations

import json

import pytest

from pandemonium_orchestrator.events import (
    EventBuffer,
    EventSourceError,
    load_document,
    records_for_round,
    reconcile,
)
from helpers import FIXTURE, incident


def test_events_are_reconciled_by_run_and_timestamp_regardless_of_arrival_order():
    early = incident("run-1001", "inc-00000001", "2026-12-23T15:00:05Z")
    late = incident("run-1001", "inc-00000002", "2026-12-23T15:00:06Z")
    rows, buffer = reconcile([late, early], "run-1001", "incidents")

    assert [row["incident_id"] for row in rows] == ["inc-00000001", "inc-00000002"]
    assert buffer.duplicates == 0
    assert all(row["exercise_run_id"] == "run-1001" for row in rows)


def test_duplicate_incident_is_not_double_counted_and_conflicts_are_recorded():
    first = incident("run-1001", "inc-00000001", "2026-12-23T15:00:05Z")
    duplicate = incident("run-1001", "inc-00000001", "2026-12-23T15:00:05Z")
    conflict = dict(duplicate, summary="different synthetic payload")
    buffer = EventBuffer("run-1001")
    assert buffer.add("incidents", first) is True
    assert buffer.add("incidents", duplicate) is False
    assert buffer.add("incidents", conflict) is False
    assert buffer.duplicates == 2
    assert buffer.conflicts == 1
    assert len(buffer.ordered("incidents")) == 1


def test_event_from_a_different_run_is_refused_instead_of_mixed():
    with pytest.raises(EventSourceError):
        EventBuffer("run-1001").add(
            "incidents", incident("run-9999", "inc-00000001", "2026-12-23T15:00:05Z")
        )


def test_missing_run_id_is_stamped_by_the_orchestrator_owner():
    record = incident("run-1001", "inc-00000001", "2026-12-23T15:00:05Z")
    record.pop("exercise_run_id")
    rows, _ = reconcile([record], "run-1001", "incidents")
    assert rows[0]["exercise_run_id"] == "run-1001"


def test_fixture_round_selection_and_jsonl_loading(tmp_path):
    document = load_document(FIXTURE)
    assert len(records_for_round(document, "findings", 1)) == 1
    assert records_for_round(document, "findings", 2)[0]["finding_id"] == "find-5e6f7a8b"

    path = tmp_path / "events.jsonl"
    path.write_text(
        "\n".join(json.dumps(incident("run-1001", f"inc-0000000{i}", f"2026-12-23T15:00:0{i}Z"))
                  for i in (2, 1)),
        encoding="utf-8",
    )
    rows, _ = reconcile(load_document(path), "run-1001", "incidents")
    assert [row["incident_id"] for row in rows] == ["inc-00000001", "inc-00000002"]
