"""Append-only JSONL audit ledger.

Each line is one step.  ``fsync`` makes the evidence durable before the next
network action, and a malformed/partial line is ignored when reading rather
than corrupting the rest of the round.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Iterable

from .timeutil import now


class LedgerError(ValueError):
    pass


class Ledger:
    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def record(self, step: str, status: str, detail: str = "", **fields: Any) -> dict:
        if not step or not status:
            raise LedgerError("step and status are required")
        entry = {
            "ts": now(),
            "step": str(step),
            "status": str(status),
            "detail": str(detail),
            **fields,
        }
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry, sort_keys=True, allow_nan=False) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        return entry

    def events(self) -> list[dict]:
        if not self.path.exists():
            return []
        rows: list[dict] = []
        for line in self.path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            try:
                value = json.loads(line)
            except ValueError:
                continue
            if isinstance(value, dict):
                rows.append(value)
        return rows

    def last(self) -> dict | None:
        events = self.events()
        return events[-1] if events else None


def write_jsonl(path: Path | str, rows: Iterable[dict]) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, sort_keys=True, allow_nan=False) + "\n")
        handle.flush()
        os.fsync(handle.fileno())
    return path
