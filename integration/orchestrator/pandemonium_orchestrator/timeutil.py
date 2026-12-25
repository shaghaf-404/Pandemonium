"""UTC timestamp helpers shared by the orchestrator."""
from __future__ import annotations

import re
import time
from datetime import datetime, timezone

RUN_RE = re.compile(r"^run-[0-9]{4,}$")


def now() -> str:
    """UTC ISO 8601 with a ``Z`` suffix, second precision (contract format)."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_timestamp(value: object) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def new_run_id() -> str:
    """A fresh contract-valid run id, unique enough for a lab session."""
    return "run-" + time.strftime("%Y%m%d%H%M%S", time.gmtime()) + str(time.time_ns() % 10000).zfill(4)
