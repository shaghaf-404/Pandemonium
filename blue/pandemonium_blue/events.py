"""The normalized Blue event, the one shape every detector reads.

Each sensor's raw record is mapped into a :class:`BlueEvent` before rules or
ML see it. The ``event_id`` is a stable hash of the raw record, so a replayed
or duplicated record always gets the same id and is never counted twice.

The core fields are the ones in the master plan (run id, endpoints, asset,
sensor, category, technique, raw_ref, label, finding_id, late). The rest are
optional and filled where the sensor has them: ``kind`` and ``severity`` for
triage, ``community_id`` and ``flow_ref`` to join one flow across sensors,
``network`` for the flow features ML reads, ``details`` for the few
protocol fields rules match on (URL, user agent, DNS query, TLS SNI), and the ``*_source`` fields that
record how the run id and the label were decided, so every join and every
label can be explained in the report.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field, fields
from typing import Any

SENSORS = ("wazuh", "suricata", "zeek", "fortigate", "opnsense", "ad", "app")
PROVENANCE = ("ai_inferred", "verified", "human_approved")
LABELS = (None, "malicious", "benign")
#: ECS ``event.kind``: an alert from a rule, a plain observation, a sensor
#: metric, or a state snapshot (for example a configuration assessment).
KINDS = ("alert", "event", "metric", "state")
SEVERITIES = (None, "low", "medium", "high", "critical")
CRITICALITY = (None, "low", "medium", "high", "critical")
#: How the exercise_run_id was found, in the master plan's order of preference.
RUN_ID_SOURCES = (None, "header", "flow", "steplog", "window", "fixed")

#: Flow features kept in ``network``. Counts are from the source's point of
#: view: ``*_out`` is what the source sent, ``*_in`` what it received.
NETWORK_FIELDS = ("start", "end", "duration", "bytes_out", "bytes_in", "packets_out", "packets_in",
                  "state", "history", "local_source", "local_destination")


_CORE = frozenset({"event_id", "timestamp", "sensor", "category", "raw_ref", "exercise_run_id", "source",
                   "destination", "asset_criticality", "mitre_technique", "label", "finding_id", "late", "kind"})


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
    user: str | None = None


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
    # Optional enrichment (Phase 2 normalizer).
    kind: str = "event"
    observer: str | None = None
    via: str | None = None
    protocol: str | None = None
    app_protocol: str | None = None
    community_id: str | None = None
    flow_ref: str | None = None
    severity: str | None = None
    rule_id: str | None = None
    rule_name: str | None = None
    message: str | None = None
    network: dict[str, Any] | None = None
    details: dict[str, Any] | None = None
    dataset: str | None = None
    run_id_source: str | None = None
    #: Red's X-Attack-Stage header (SRS M01-03). Like exercise_run_id it is for
    #: correlation and scoring only and never reaches an ML feature (DEP-02).
    attack_stage: str | None = None
    # Set by the labeler only.
    label_source: str | None = None
    attack_class: str | None = None

    def __post_init__(self) -> None:
        if self.sensor not in SENSORS:
            raise ValueError(f"unknown sensor {self.sensor!r}; expected one of {SENSORS}")
        if self.label not in LABELS:
            raise ValueError(f"label must be one of {LABELS}, got {self.label!r}")
        if self.kind not in KINDS:
            raise ValueError(f"kind must be one of {KINDS}, got {self.kind!r}")
        if isinstance(self.source, dict):
            self.source = Endpoint(**self.source)
        if isinstance(self.destination, dict):
            self.destination = Endpoint(**self.destination)

    @classmethod
    def from_raw(cls, raw: dict[str, Any], **fields: Any) -> "BlueEvent":
        """Build an event whose id is derived from ``raw``."""
        return cls(event_id=make_event_id(raw), **fields)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "BlueEvent":
        """Rebuild an event from :meth:`to_dict` output (unknown keys are an error)."""
        known = {f.name for f in fields(cls)}
        extra = set(data) - known
        if extra:
            raise ValueError(f"unknown event fields: {sorted(extra)}")
        return cls(**data)

    @property
    def asset_id(self) -> str | None:
        """The asset this event is about: the destination, else the source."""
        return self.destination.asset_id or self.source.asset_id

    def to_dict(self) -> dict[str, Any]:
        """Plain dict for JSON. Empty optional fields are left out to keep files small."""
        d: dict[str, Any] = {}
        for name in _FIELD_NAMES:
            value = getattr(self, name)
            if isinstance(value, Endpoint):
                value = {k: v for k, v in vars(value).items() if v is not None}
            elif isinstance(value, dict):
                value = dict(value)
            if value is not None or name in _CORE:
                d[name] = value
        return d

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True)


_FIELD_NAMES = tuple(f.name for f in fields(BlueEvent))
