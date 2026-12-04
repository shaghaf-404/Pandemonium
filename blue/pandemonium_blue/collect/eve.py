"""Suricata eve.json reader."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Container, Iterator

from ._lines import iter_lines


def read_eve(path: str | Path, event_types: Container[str] | None = None, start_line: int = 1,
             errors: list[str] | None = None) -> Iterator[tuple[str, dict[str, Any]]]:
    """Yield ``("<path>:<line>", record)`` for each eve.json record.

    ``event_types`` filters, for example ``{"alert"}`` or ``{"flow"}``.
    Lines that are not JSON are skipped and, if ``errors`` is given, their
    ``raw_ref`` is appended to it so the normalizer can count rejects.
    """
    path = Path(path)
    for number, text in iter_lines(path, start_line):
        ref = f"{path.as_posix()}:{number}"
        try:
            record = json.loads(text)
        except json.JSONDecodeError:
            if errors is not None:
                errors.append(ref)
            continue
        if not isinstance(record, dict):
            if errors is not None:
                errors.append(ref)
            continue
        if event_types is not None and record.get("event_type") not in event_types:
            continue
        yield ref, record
