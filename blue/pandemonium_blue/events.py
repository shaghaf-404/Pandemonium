"""The normalized Blue event, the one shape every detector reads.

Each sensor's raw record is mapped into a :class:`BlueEvent` before rules or
ML see it. The ``event_id`` is a stable hash of the raw record, so a replayed
or duplicated record always gets the same id and is never counted twice.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from typing import Any

SENSORS = ("wazuh", "suricata", "zeek", "fortigate", "opnsense", "ad", "app")
PROVENANCE = ("ai_inferred", "verified", "human_approved")
LABELS = (None, "malicious", "benign")


def make_event_id(raw: dict[str, Any]) -> str:
    """Stable id for a raw record: the same record always hashes the same.

    Keys are sorted so field order in the source log does not change the id.
    """
    canonical = json.dumps(raw, sort_keys=True, separators=(",", ":"), default=str)
    return "evt-" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


@dataclass
class Endpoint:
    ip: str | None = None
    host: str | None = None
    port: int | None = None
    asset_id: str | None = None


@dataclass
class BlueEvent:
    """One normalized telemetry record."""

    event_id: str
    timestamp: str
    sensor: str
    category: str
    raw_ref: str
    exercise_run_id: str | None = None
    source: Endpoint = field(default_factory=Endpoint)
    destination: Endpoint = field(default_factory=Endpoint)
    asset_criticality: str | None = None
    mitre_technique: str | None = None
    label: str | None = None  # set by the labeler only
    finding_id: str | None = None
    late: bool = False

    def __post_init__(self) -> None:
        if self.sensor not in SENSORS:
            raise ValueError(f"unknown sensor {self.sensor!r}; expected one of {SENSORS}")
        if self.label not in LABELS:
            raise ValueError(f"label must be one of {LABELS}, got {self.label!r}")

    @classmethod
    def from_raw(cls, raw: dict[str, Any], **fields: Any) -> "BlueEvent":
        """Build an event whose id is derived from ``raw``."""
        return cls(event_id=make_event_id(raw), **fields)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["source"].pop("asset_id", None)
        return d

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True)
