"""The SRS canonical event (M05-04): Blue's normalized events under the field names the SRS lists.

Blue's internal :class:`~pandemonium_blue.events.BlueEvent` nests endpoints
(``source.ip``), which every detector already reads. The Enterprise SRS v2.0
names a flat canonical schema instead: ``timestamp_utc, src_ip, dst_ip,
host_id, user, process, mitre_hint, raw_log``. :func:`to_srs` gives each event
in exactly that shape (plus the few fields correlation needs), and
``schemas/srs_event.schema.json`` freezes it. The mapping to Elastic Common
Schema and OCSF is in ``docs/srs-event-schema.md`` and :data:`FIELD_MAP`.

    pandemonium-blue srs-export var/normalized/run-0042/events.jsonl out.jsonl
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterable, Iterator

#: SRS field -> (Blue field it comes from, ECS field, OCSF field).
FIELD_MAP: dict[str, tuple[str, str, str]] = {
    "event_id": ("event_id", "event.id", "metadata.uid"),
    "timestamp_utc": ("timestamp", "@timestamp", "time"),
    "src_ip": ("source.ip", "source.ip", "src_endpoint.ip"),
    "src_port": ("source.port", "source.port", "src_endpoint.port"),
    "dst_ip": ("destination.ip", "destination.ip", "dst_endpoint.ip"),
    "dst_port": ("destination.port", "destination.port", "dst_endpoint.port"),
    "host_id": ("destination.asset_id | source.asset_id | observer", "host.id", "device.uid"),
    "user": ("destination.user | source.user", "user.name", "actor.user.name"),
    "process": ("details.image | details.command", "process.executable / process.command_line", "process.file.path / process.cmd_line"),
    "mitre_hint": ("mitre_technique", "threat.technique.id", "attacks[].technique.uid"),
    "raw_log": ("raw_ref (the original line, when the file is at hand)", "event.original", "raw_data"),
    "sensor": ("sensor", "observer.type / event.module", "metadata.product.name"),
    "category": ("category", "event.category", "category_name"),
    "severity": ("severity", "event.severity", "severity"),
    "exercise_run_id": ("exercise_run_id", "labels.exercise_run_id", "metadata.correlation_uid"),
    "attack_stage": ("attack_stage", "labels.attack_stage", "metadata.labels"),
}


def _get(d: dict[str, Any], dotted: str) -> Any:
    for part in dotted.split("."):
        if not isinstance(d, dict):
            return None
        d = d.get(part)
    return d


def _first(event: dict[str, Any], *paths: str) -> Any:
    for p in paths:
        v = _get(event, p)
        if v not in (None, ""):
            return v
    return None


class RawLines:
    """Looks up ``path:line`` raw references so ``raw_log`` can carry the original record."""

    def __init__(self, base: Path | None = None, max_bytes: int = 4096):
        self.base = base
        self.max_bytes = max_bytes
        self._cache: dict[str, list[str]] = {}

    def __call__(self, raw_ref: str | None) -> str | None:
        if not raw_ref or ":" not in raw_ref:
            return None
        path, _, line = raw_ref.rpartition(":")
        if not line.isdigit():
            return None
        p = Path(path) if Path(path).is_absolute() or self.base is None else self.base / path
        key = str(p)
        if key not in self._cache:
            try:
                self._cache[key] = p.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                self._cache[key] = []
        lines = self._cache[key]
        n = int(line)
        if 1 <= n <= len(lines):
            return lines[n - 1][: self.max_bytes]
        return None


def to_srs(event: dict[str, Any], raw_lines: RawLines | None = None) -> dict[str, Any]:
    """One Blue event (as :meth:`BlueEvent.to_dict` writes it) in the SRS canonical shape."""
    ts = str(event.get("timestamp") or "")
    if ts and not ts.endswith("Z") and "+" not in ts[10:]:
        ts += "Z"
    details = event.get("details") or {}
    raw = raw_lines(event.get("raw_ref")) if raw_lines else None
    out = {
        "event_id": event.get("event_id"),
        "timestamp_utc": ts,
        "src_ip": _first(event, "source.ip"),
        "src_port": _first(event, "source.port"),
        "dst_ip": _first(event, "destination.ip"),
        "dst_port": _first(event, "destination.port"),
        "host_id": _first(event, "destination.asset_id", "source.asset_id", "destination.host", "observer"),
        "user": _first(event, "destination.user", "source.user"),
        "process": details.get("command") or details.get("image"),
        "mitre_hint": event.get("mitre_technique"),
        "raw_log": raw if raw is not None else event.get("raw_ref"),
        "raw_log_kind": "original" if raw is not None else "reference",
        "sensor": event.get("sensor"),
        "category": event.get("category"),
        "severity": event.get("severity"),
        "exercise_run_id": event.get("exercise_run_id"),
        "attack_stage": event.get("attack_stage"),
    }
    return out


def export(events: Iterable[dict[str, Any]], raw_lines: RawLines | None = None) -> Iterator[dict[str, Any]]:
    for e in events:
        yield to_srs(e, raw_lines)


def export_file(src: str | Path, dst: str | Path, *, resolve_raw: bool = True) -> int:
    src, dst = Path(src), Path(dst)
    rl = RawLines() if resolve_raw else None
    n = 0
    dst.parent.mkdir(parents=True, exist_ok=True)
    with open(src, encoding="utf-8") as fin, open(dst, "w", encoding="utf-8") as fout:
        for line in fin:
            if line.strip():
                fout.write(json.dumps(to_srs(json.loads(line), rl), sort_keys=True) + "\n")
                n += 1
    return n
