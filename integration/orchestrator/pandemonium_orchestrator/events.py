"""Event ingestion, reconciliation and out-of-order handling.

Blue and Red may deliver records in any order, with duplicates, or with a
missing run id when the orchestrator is the owner of the round.  ``EventBuffer``
normalizes the run id, de-duplicates by the contract's event id, and sorts by a
contract timestamp (incident ``t_detect`` / finding ``created_at`` or first
chain step ``t_start``).  It never invents a timestamp or a containment result.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from .client import PeerResponse, ResilientClient
from .timeutil import parse_timestamp


class EventSourceError(ValueError):
    pass


def _event_id(kind: str, record: dict) -> str:
    key = "incident_id" if kind == "incidents" else "finding_id"
    value = record.get(key)
    if not isinstance(value, str) or not value.strip():
        raise EventSourceError(f"{kind} record has no {key}")
    return value.strip()


def _event_time(kind: str, record: dict) -> str:
    if kind == "incidents":
        for key in ("t_detect", "t_attack_start"):
            if record.get(key):
                return str(record[key])
        return ""
    if record.get("created_at"):
        return str(record["created_at"])
    chain = record.get("chain")
    if isinstance(chain, list) and chain:
        first = sorted(
            (step for step in chain if isinstance(step, dict)),
            key=lambda step: step.get("order", 0),
        )
        if first and first[0].get("t_start"):
            return str(first[0]["t_start"])
    return ""


@dataclass
class EventBuffer:
    run_id: str
    _items: dict[tuple[str, str], dict] = field(default_factory=dict)
    duplicates: int = 0
    conflicts: int = 0

    def add(self, kind: str, record: dict) -> bool:
        if not isinstance(record, dict):
            raise EventSourceError(f"{kind} record must be an object")
        event_id = _event_id(kind, record)
        copied = dict(record)
        existing_run = copied.get("exercise_run_id")
        if existing_run not in (None, "", self.run_id):
            raise EventSourceError(
                f"{kind} {event_id} belongs to {existing_run}, not {self.run_id}"
            )
        copied["exercise_run_id"] = self.run_id
        key = (kind, event_id)
        if key in self._items:
            self.duplicates += 1
            if self._items[key] != copied:
                self.conflicts += 1
            return False
        self._items[key] = copied
        return True

    def ordered(self, kind: str | None = None) -> list[dict]:
        rows = [
            (event_kind, record)
            for (event_kind, _), record in self._items.items()
            if kind is None or event_kind == kind
        ]
        rows.sort(key=lambda item: (
            parse_timestamp(_event_time(item[0], item[1])) is None,
            parse_timestamp(_event_time(item[0], item[1])) or 0,
            _event_id(item[0], item[1]),
        ))
        return [record for _, record in rows]


def load_document(path: Path | str) -> Any:
    """Read JSON or JSONL from a local fixture; never touches the network."""
    path = Path(path)
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise EventSourceError(f"cannot read {path}: {exc}") from exc
    try:
        return json.loads(text)
    except ValueError:
        rows = []
        for line in text.splitlines():
            if not line.strip():
                continue
            try:
                rows.append(json.loads(line))
            except ValueError as exc:
                raise EventSourceError(f"invalid JSON/JSONL in {path}: {exc}") from exc
        return rows


def records_for_round(document: Any, kind: str, round_number: int) -> list[dict]:
    """Select a round's records from a fixture document.

    Supported shapes:
    * a list of records;
    * ``{"findings": [...], "incidents": [...]}``;
    * ``{"rounds": [{"findings": [...], "incidents": [...]}, ...]}``.
    """
    if isinstance(document, dict) and isinstance(document.get("rounds"), list):
        rounds = document["rounds"]
        if not rounds:
            return []
        index = min(max(round_number - 1, 0), len(rounds) - 1)
        selected = rounds[index]
        if isinstance(selected, list):
            return [item for item in selected if isinstance(item, dict)]
        if isinstance(selected, dict):
            value = selected.get(kind, [])
            return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []
        return []
    if isinstance(document, dict) and isinstance(document.get(kind), list):
        return [item for item in document[kind] if isinstance(item, dict)]
    if isinstance(document, list):
        return [item for item in document if isinstance(item, dict)]
    return []


@dataclass
class FileEventSource:
    path: Path | str
    kind: str

    def fetch(self, run_id: str, round_number: int = 1) -> list[dict]:
        document = load_document(self.path)
        return records_for_round(document, self.kind, round_number)


@dataclass
class HttpEventSource:
    client: ResilientClient
    path: str
    kind: str

    def fetch(self, run_id: str, round_number: int = 1) -> list[dict]:
        response: PeerResponse = self.client.get_json(self.path)
        body = response.body
        if isinstance(body, dict) and isinstance(body.get("rounds"), list):
            return records_for_round(body, self.kind, round_number)
        if isinstance(body, dict) and isinstance(body.get(self.kind), list):
            return [item for item in body[self.kind] if isinstance(item, dict)]
        if isinstance(body, list):
            return [item for item in body if isinstance(item, dict)]
        raise EventSourceError(f"peer returned no {self.kind} array")


def reconcile(records: Iterable[dict], run_id: str, kind: str) -> tuple[list[dict], EventBuffer]:
    """Stamp, deduplicate and order records for one run."""
    buffer = EventBuffer(run_id)
    for record in records:
        buffer.add(kind, record)
    return buffer.ordered(kind), buffer
