"""The normalizer: raw sensor records in, validated Blue events out.

For every record it runs, in order:

1. **map** with the sensor's mapper (``mappers.py``); a record that cannot be
   read is *rejected* with a reason, a record that is valid but not an event
   (Suricata stats, Zeek loaded_scripts) is *skipped* with a reason;
2. **dedup** on ``event_id`` (the same raw record twice, for example a
   re-replayed pcap) and on the observation key (the same Suricata alert read
   from eve.json and again from Wazuh);
3. **late**: an event that reached the collector more than ``late_window``
   after it ended is kept and flagged ``late``, never dropped silently;
4. **enrich** with the run id (``enrich.RunResolver``) and the assets
   (``enrich.AssetInventory``), and the dataset id for public-dataset replays;
5. **validate** against ``schemas/blue_event.schema.json``; a failure is a
   reject with the schema error as the reason.

Every record ends up in exactly one bucket (emitted, duplicate, skipped or
rejected), and :class:`NormalizeStats` proves it: the Phase 2 gate, "100% of
events validate or are counted as rejected", is ``stats.accounted``.
"""
from __future__ import annotations

import hashlib
import json
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, TextIO

from ..collect import read_eve, read_zeek_log
from ..collect._lines import iter_lines
from ..events import BlueEvent
from .enrich import AssetInventory, RunResolver
from .mappers import Mapped, MappingError, Skip, map_record
from .validate import validate_event

#: Zeek logs are read with conn.log last, so the run id found on an HTTP
#: request (http.log) is known by the time its connection record is mapped.
ZEEK_LOG_ORDER = ("http", "ssl", "dns", "ftp", "smtp", "ssh", "rdp", "kerberos", "ntlm", "smb_files",
                  "smb_mapping", "dce_rpc", "files", "x509", "notice", "weird", "dhcp", "snmp", "sip",
                  "software", "known_hosts", "known_services", "known_certs", "capture_loss", "stats", "conn")

RawRecord = tuple[str, str, Any]  # (collector, raw_ref, record or parse-error marker)
_BAD_JSON = object()


@dataclass
class NormalizeStats:
    read: int = 0
    emitted: int = 0
    duplicates: int = 0
    cross_path_duplicates: int = 0
    late: int = 0
    clock_skew: int = 0
    skipped: Counter = field(default_factory=Counter)
    rejected: Counter = field(default_factory=Counter)
    by_sensor: Counter = field(default_factory=Counter)
    by_kind: Counter = field(default_factory=Counter)
    by_category: Counter = field(default_factory=Counter)
    run_id_sources: Counter = field(default_factory=Counter)
    with_asset: int = 0

    @property
    def rejected_total(self) -> int:
        return sum(self.rejected.values())

    @property
    def skipped_total(self) -> int:
        return sum(self.skipped.values())

    @property
    def accounted(self) -> bool:
        """Every record read is emitted, a duplicate, skipped or rejected."""
        return self.read == (self.emitted + self.duplicates + self.cross_path_duplicates
                             + self.skipped_total + self.rejected_total)

    @property
    def integrity_rate(self) -> float:
        """Share of event records (not skipped) that came out valid: the S7 metric."""
        events = self.read - self.skipped_total - self.duplicates - self.cross_path_duplicates
        return self.emitted / events if events else 1.0

    def as_dict(self) -> dict[str, Any]:
        return {
            "read": self.read, "emitted": self.emitted, "duplicates": self.duplicates,
            "cross_path_duplicates": self.cross_path_duplicates, "late": self.late,
            "clock_skew": self.clock_skew,
            "skipped": dict(sorted(self.skipped.items())), "skipped_total": self.skipped_total,
            "rejected": dict(sorted(self.rejected.items())), "rejected_total": self.rejected_total,
            "accounted": self.accounted, "integrity_rate": round(self.integrity_rate, 6),
            "by_sensor": dict(sorted(self.by_sensor.items())), "by_kind": dict(sorted(self.by_kind.items())),
            "by_category": dict(self.by_category.most_common()),
            "run_id_sources": dict(sorted(self.run_id_sources.items())), "with_asset": self.with_asset,
        }


@dataclass
class Reject:
    raw_ref: str
    reason: str
    detail: str = ""

    def to_dict(self) -> dict[str, str]:
        return {"raw_ref": self.raw_ref, "reason": self.reason, "detail": self.detail[:500]}


class Normalizer:
    """Streaming normalizer. Feed it ``(collector, raw_ref, record)`` triples."""

    def __init__(self, *, assets: AssetInventory | None = None, runs: RunResolver | None = None,
                 late_window: float = 120.0, skew_tolerance: float = 5.0, dataset: str | None = None,
                 cross_path_dedup: bool = True, include_state: bool = True, include_metrics: bool = False,
                 now: Callable[[], datetime] | None = None, on_reject: Callable[[Reject], None] | None = None):
        self.assets = assets
        self.runs = runs or RunResolver()
        self.late_window = timedelta(seconds=late_window)
        self.skew_tolerance = timedelta(seconds=skew_tolerance)
        self.dataset = dataset
        self.cross_path_dedup = cross_path_dedup
        self.include_state = include_state
        self.include_metrics = include_metrics
        #: Arrival clock for records with no collector timestamp (live tailing).
        self.now = now
        self.on_reject = on_reject
        self.stats = NormalizeStats()
        self._seen_ids: set[bytes] = set()
        self._seen_obs: dict[bytes, str] = {}

    # -- public -----------------------------------------------------------------

    def process(self, collector: str, raw_ref: str, record: Any) -> BlueEvent | None:
        """Normalize one record; returns the event, or None if it was not emitted."""
        self.stats.read += 1
        if record is _BAD_JSON:
            return self._reject(raw_ref, "json", "line is not a JSON object")
        try:
            mapped = map_record(collector, record, raw_ref)
        except Skip as skip:
            self.stats.skipped[skip.reason] += 1
            return None
        except MappingError as exc:
            return self._reject(raw_ref, f"map:{collector}", str(exc))
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            return self._reject(raw_ref, f"map:{collector}", f"{type(exc).__name__}: {exc}")
        return self._finish(mapped)

    def run(self, records: Iterable[RawRecord]) -> Iterator[BlueEvent]:
        for collector, ref, record in records:
            event = self.process(collector, ref, record)
            if event is not None:
                yield event

    # -- steps ------------------------------------------------------------------

    def _finish(self, mapped: Mapped) -> BlueEvent | None:
        event = mapped.event
        if event.kind == "metric" and not self.include_metrics:
            self.stats.skipped[f"{event.sensor}:metric"] += 1
            return None
        if event.kind == "state" and not self.include_state:
            self.stats.skipped[f"{event.sensor}:state"] += 1
            return None

        digest = bytes.fromhex(event.event_id[4:])
        if digest in self._seen_ids:
            self.stats.duplicates += 1
            return None
        if self.cross_path_dedup and mapped.obs_key is not None:
            # Only a copy that came by a *different* path is the same observation;
            # two look-alike records on one path (two replays of one pcap) are two events.
            obs = hashlib.blake2b(repr(mapped.obs_key).encode(), digest_size=12).digest()
            path = event.via or ""
            first_path = self._seen_obs.get(obs)
            if first_path is not None and first_path != path:
                self.stats.cross_path_duplicates += 1
                self._seen_ids.add(digest)
                return None
            self._seen_obs.setdefault(obs, path)
        self._seen_ids.add(digest)

        arrival = mapped.arrival or (self.now() if self.now else None)
        if arrival is not None:
            happened = mapped.end_time or mapped.event_time
            if arrival - happened > self.late_window:
                event.late = True
            if mapped.event_time - arrival > self.skew_tolerance:
                self.stats.clock_skew += 1

        if self.dataset and event.dataset is None:
            event.dataset = self.dataset
        self.runs.resolve(event, mapped.event_time, mapped.end_time)
        if self.assets is not None:
            self.assets.enrich(event)

        errors = validate_event(event.to_dict())
        if errors:
            return self._reject(event.raw_ref, "schema", "; ".join(errors[:5]))

        s = self.stats
        s.emitted += 1
        s.late += event.late
        s.by_sensor[event.sensor] += 1
        s.by_kind[event.kind] += 1
        s.by_category[event.category] += 1
        s.run_id_sources[event.run_id_source or "none"] += 1
        s.with_asset += event.asset_id is not None
        return event

    def _reject(self, raw_ref: str, reason: str, detail: str) -> None:
        self.stats.rejected[reason] += 1
        if self.on_reject:
            self.on_reject(Reject(raw_ref, reason, detail))
        return None


# ------------------------------------------------------------------------- sources

def _json_lines(path: Path, collector: str) -> Iterator[RawRecord]:
    for number, text in iter_lines(path):
        ref = f"{path.as_posix()}:{number}"
        try:
            rec = json.loads(text)
        except json.JSONDecodeError:
            yield collector, ref, _BAD_JSON
            continue
        yield collector, ref, rec if isinstance(rec, dict) else _BAD_JSON


def eve_records(path: str | Path) -> Iterator[RawRecord]:
    """Every line of an eve.json, bad lines included (as rejects)."""
    errors: list[str] = []
    path = Path(path)
    # read_eve drops bad lines into `errors`; re-interleave them so they are counted.
    for ref, rec in read_eve(path, errors=errors):
        while errors:
            yield "suricata", errors.pop(0), _BAD_JSON
        yield "suricata", ref, rec
    for ref in errors:
        yield "suricata", ref, _BAD_JSON


def zeek_records(path: str | Path) -> Iterator[RawRecord]:
    """One Zeek log, or every known log of a Zeek output folder (conn.log last)."""
    path = Path(path)
    if path.is_dir():
        known = [path / f"{name}.log" for name in ZEEK_LOG_ORDER]
        others = sorted(p for p in path.glob("*.log") if p not in known and p.stem != "conn")
        files = [p for p in known if p.is_file() and p.stem != "conn"] + others
        if (path / "conn.log").is_file():
            files.append(path / "conn.log")
    else:
        files = [path]
    for log in files:
        errors: list[str] = []
        for ref, rec in read_zeek_log(log, errors=errors):
            while errors:
                yield "zeek", errors.pop(0), _BAD_JSON
            yield "zeek", ref, rec
        for ref in errors:
            yield "zeek", ref, _BAD_JSON


def wazuh_file_records(path: str | Path) -> Iterator[RawRecord]:
    """Wazuh alerts.json (one alert per line), or an indexer export (hits or a list)."""
    path = Path(path)
    head = path.read_text(encoding="utf-8-sig", errors="replace")[:1].strip() if path.stat().st_size else ""
    if head == "[" or (head == "{" and _is_single_json(path)):
        data = json.loads(path.read_text(encoding="utf-8-sig"))
        hits = data.get("hits", {}).get("hits", []) if isinstance(data, dict) else data
        for i, hit in enumerate(hits):
            if isinstance(hit, dict) and "_source" in hit:
                yield "wazuh", f"{hit.get('_index', '?')}/_doc/{hit.get('_id', i)}", hit["_source"]
            else:
                yield "wazuh", f"{path.as_posix()}[{i}]", hit if isinstance(hit, dict) else _BAD_JSON
        return
    yield from _json_lines(path, "wazuh")


def _is_single_json(path: Path) -> bool:
    try:
        json.loads(path.read_text(encoding="utf-8-sig"))
        return True
    except json.JSONDecodeError:
        return False


def replay_dir_records(folder: str | Path) -> Iterator[RawRecord]:
    """An offline replay output folder: suricata/eve.json first, then zeek/."""
    folder = Path(folder)
    eve = folder / "suricata" / "eve.json"
    if eve.is_file():
        yield from eve_records(eve)
    if (folder / "zeek").is_dir():
        yield from zeek_records(folder / "zeek")


def replay_dataset_id(folder: str | Path) -> str | None:
    """``cic-ids2017/tuesday`` from a dataset replay's replay.json, if it is one."""
    meta = Path(folder) / "replay.json"
    if not meta.is_file():
        return None
    try:
        ds = json.loads(meta.read_text(encoding="utf-8")).get("dataset") or {}
    except json.JSONDecodeError:
        return None
    if ds.get("id"):
        return f"{ds['id']}/{ds['day']}" if ds.get("day") else ds["id"]
    return None


# ------------------------------------------------------------------------- writing

class EventWriter:
    """events.jsonl and rejects.jsonl, written as the normalizer goes."""

    def __init__(self, out_dir: str | Path):
        self.out_dir = Path(out_dir)
        self.out_dir.mkdir(parents=True, exist_ok=True)
        self.events_path = self.out_dir / "events.jsonl"
        self.rejects_path = self.out_dir / "rejects.jsonl"
        self._events: TextIO = self.events_path.open("w", encoding="utf-8", newline="\n")
        self._rejects: TextIO = self.rejects_path.open("w", encoding="utf-8", newline="\n")

    def event(self, event: BlueEvent) -> None:
        self._events.write(event.to_json() + "\n")

    def reject(self, reject: Reject) -> None:
        self._rejects.write(json.dumps(reject.to_dict(), sort_keys=True) + "\n")

    def close(self, stats: NormalizeStats, extra: dict[str, Any] | None = None) -> Path:
        self._events.close()
        self._rejects.close()
        summary = {
            "generated": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "events_file": self.events_path.name,
            "events_sha256": _sha256(self.events_path),
            **(extra or {}),
            "stats": stats.as_dict(),
        }
        path = self.out_dir / "normalize.json"
        path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
        return path


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while block := fh.read(1 << 20):
            h.update(block)
    return h.hexdigest()


def read_events(path: str | Path) -> Iterator[BlueEvent]:
    """Load events.jsonl written by :class:`EventWriter`."""
    for _, text in iter_lines(Path(path)):
        yield BlueEvent.from_dict(json.loads(text))
