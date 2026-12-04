"""The labeler: marks each normalized event ``malicious`` or ``benign`` from ground truth.

Labels are never set by hand and never by detection. They come from
published or recorded ground truth, rebuilt the same way on every run:

``red-steplog``
    Lab runs. Red's step log gives start, end, source and target per step;
    an event inside a step's window between that source and target is
    malicious and carries the step's ``finding_id``. Any other event of a run
    the log covers is benign (SIM-EXT and normal user traffic). These labels
    score live detection; they are not a training set.

``cic-ids2017-cns2022``
    The corrected CIC-IDS2017 flow labels (Liu, Engelen et al., IEEE CNS
    2022), joined to our own Suricata and Zeek output on the 5-tuple and
    overlapping time.

``cic-ids2017-schedule``
    The published CIC-IDS2017 attack schedule (attacker, victim, window), the
    coarse fallback when the corrected CSVs are not downloaded.

``unsw-nb15-gt``
    UNSW-NB15_GT.csv, the IXIA ground truth: 5-tuple and start/last time.

Several sources can be stacked. For each event, the first source that finds
a matching ground-truth record decides; an explicit benign record stops the
search too. If sources cover the event but none has a record for it, it is
benign. Events no source covers, and sensor metrics and state, stay
unlabeled (``label`` is None), so they never count as negatives by accident.
"""
from __future__ import annotations

import csv
import ipaddress
import json
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator, Protocol, Sequence

from ..events import BlueEvent
from ..normalize._util import MappingError, parse_time, proto_name
from ..normalize.enrich import RunWindows, StepLog

BLUE_DIR = Path(__file__).resolve().parents[2]
CIC_SCHEDULE = BLUE_DIR / "datasets" / "labels" / "cic-ids2017-schedule.json"
LABELED_KINDS = frozenset({"event", "alert"})
ATTEMPTED_POLICIES = ("benign", "malicious", "skip")


@dataclass
class Match:
    label: str  # "malicious" or "benign"
    attack_class: str | None = None
    technique: str | None = None
    finding_id: str | None = None
    #: An "attempted" attack flow (CNS 2022): no effective payload.
    attempted: bool = False


class GroundTruth(Protocol):
    name: str

    def covers(self, event: BlueEvent) -> bool: ...

    def match(self, event: BlueEvent, start: datetime, end: datetime) -> Match | None: ...


def event_span(event: BlueEvent) -> tuple[datetime, datetime]:
    """When the event's activity started and ended (a flow's span, else its timestamp)."""
    ts = parse_time(event.timestamp)
    net = event.network or {}
    start = parse_time(net.get("start")) or ts
    end = parse_time(net.get("end")) or ts
    return min(start, ts), max(end, ts)


def _net(text: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    return ipaddress.ip_network(text, strict=False)


def _in(ip: str | None, nets: Sequence) -> bool:
    if not ip:
        return False
    addr = ipaddress.ip_address(ip)
    return any(addr in n for n in nets)


# --------------------------------------------------------------------------- Red step log

class RedStepTruth:
    """Lab runs: Red's step log (and the orchestrator's run windows for scope)."""

    name = "red-steplog"

    def __init__(self, steplog: StepLog, windows: RunWindows | None = None,
                 slack: timedelta = timedelta(seconds=5)):
        self.steplog = steplog
        self.windows = windows
        self.slack = slack
        self.runs = set(steplog.runs) | ({w.exercise_run_id for w in windows.windows} if windows else set())

    def covers(self, event: BlueEvent) -> bool:
        if event.dataset:
            return False
        if event.exercise_run_id:
            return event.exercise_run_id in self.runs
        if self.windows is not None:
            return bool(self.windows.at(parse_time(event.timestamp)))
        return False

    def match(self, event: BlueEvent, start: datetime, end: datetime) -> Match | None:
        step = self.steplog.match(event, start, self.slack, end)
        if step is None or step.status == "failed":
            return None
        return Match("malicious", attack_class=step.name or step.technique, technique=step.technique,
                     finding_id=step.finding_id)


# --------------------------------------------------------------------------- window rules

@dataclass
class WindowRule:
    label: str
    start: datetime
    end: datetime
    attackers: list
    victims: list
    ports: frozenset[int] = frozenset()
    technique: str | None = None

    def matches(self, event: BlueEvent, start: datetime, end: datetime, slack: timedelta) -> bool:
        if end < self.start - slack or start > self.end + slack:
            return False
        for a, v in ((event.source, event.destination), (event.destination, event.source)):
            if _in(a.ip, self.attackers) and _in(v.ip, self.victims):
                if self.ports and v.port is not None and v.port not in self.ports:
                    continue
                return True
        return False


class ScheduleTruth:
    """Attack windows with attacker and victim addresses (the CIC-IDS2017 schedule)."""

    def __init__(self, dataset: str, rules: list[WindowRule], name: str,
                 slack: timedelta = timedelta(seconds=300), scope_any: bool = False):
        self.dataset = dataset
        self.rules = sorted(rules, key=lambda r: r.start)
        self.name = name
        self.slack = slack
        self.scope_any = scope_any

    @classmethod
    def load_cic(cls, path: str | Path = CIC_SCHEDULE, **kw: Any) -> "ScheduleTruth":
        spec = json.loads(Path(path).read_text(encoding="utf-8"))
        groups = spec.get("attackers", {})
        rules = []
        for a in spec["attacks"]:
            attackers = groups[a["attackers"]] if isinstance(a["attackers"], str) else a["attackers"]
            rules.append(WindowRule(
                label=a["label"], start=parse_time(a["start"]), end=parse_time(a["end"]),
                attackers=[_net(x) for x in attackers], victims=[_net(x) for x in a["victims"]],
                ports=frozenset(a.get("ports", [])), technique=a.get("technique"),
            ))
        return cls(spec["dataset"], rules, name="cic-ids2017-schedule", **kw)

    def covers(self, event: BlueEvent) -> bool:
        return _dataset_in_scope(event, self.dataset, self.scope_any)

    def match(self, event: BlueEvent, start: datetime, end: datetime) -> Match | None:
        for rule in self.rules:
            if rule.start - self.slack > end:
                break
            if rule.matches(event, start, end, self.slack):
                return Match("malicious", attack_class=rule.label, technique=rule.technique)
        return None


def _dataset_in_scope(event: BlueEvent, dataset: str, scope_any: bool) -> bool:
    if event.dataset:
        return event.dataset == dataset or event.dataset.startswith(dataset + "/")
    return scope_any


# --------------------------------------------------------------------------- flow tables

@dataclass
class FlowRecord:
    start: datetime
    end: datetime
    label: str
    attack_class: str | None
    attempted: bool = False
    technique: str | None = None


def _norm_header(name: str) -> str:
    return re.sub(r"\s+", " ", name.replace("﻿", "").strip().lower())


def _flow_key(proto: str | None, a_ip: str, a_port: int | None, b_ip: str, b_port: int | None) -> tuple:
    ends = sorted([(a_ip, a_port if a_port is not None else -1), (b_ip, b_port if b_port is not None else -1)])
    return (proto, ends[0], ends[1])


class FlowTable:
    """Ground-truth flows indexed by direction-free 5-tuple, matched on overlapping time."""

    def __init__(self, dataset: str, name: str, tolerance: timedelta, scope_any: bool = False,
                 has_proto: bool = True):
        self.dataset = dataset
        self.name = name
        self.tolerance = tolerance
        self.scope_any = scope_any
        self.has_proto = has_proto
        self._index: dict[tuple, list[FlowRecord]] = defaultdict(list)
        self.rows = 0
        self.bad_rows = 0
        self.span: tuple[datetime, datetime] | None = None

    def add(self, proto: str | None, a_ip: str, a_port: int | None, b_ip: str, b_port: int | None,
            rec: FlowRecord) -> None:
        self._index[_flow_key(proto if self.has_proto else None, a_ip, a_port, b_ip, b_port)].append(rec)
        self.rows += 1
        lo, hi = self.span or (rec.start, rec.end)
        self.span = (min(lo, rec.start), max(hi, rec.end))

    def covers(self, event: BlueEvent) -> bool:
        return _dataset_in_scope(event, self.dataset, self.scope_any)

    def match(self, event: BlueEvent, start: datetime, end: datetime) -> Match | None:
        src, dst = event.source, event.destination
        if not src.ip or not dst.ip:
            return None
        proto = (event.protocol or "").lower() or None if self.has_proto else None
        recs = self._index.get(_flow_key(proto, src.ip, src.port, dst.ip, dst.port))
        if not recs and proto is not None:
            recs = self._index.get(_flow_key(None, src.ip, src.port, dst.ip, dst.port))
        if not recs:
            return None
        best, best_overlap = None, None
        for rec in recs:
            lo = max(start, rec.start - self.tolerance)
            hi = min(end, rec.end + self.tolerance)
            if lo > hi:
                continue
            overlap = (hi - lo).total_seconds()
            # Prefer the record that overlaps most; on a tie, the attack.
            if (best is None or overlap > best_overlap
                    or (overlap == best_overlap and best.label == "benign" and rec.label != "benign")):
                best, best_overlap = rec, overlap
        if best is None:
            return None
        return Match(best.label, attack_class=best.attack_class, technique=best.technique,
                     attempted=best.attempted)


def _parse_csv_time(text: str, utc_offset: timedelta) -> datetime:
    """CIC CSVs use ISO, ``dd/mm/yyyy hh:mm[:ss]`` (with or without AM/PM) or epochs."""
    text = text.strip()
    if "/" in text:
        for fmt in ("%d/%m/%Y %I:%M:%S %p", "%d/%m/%Y %I:%M %p", "%d/%m/%Y %H:%M:%S", "%d/%m/%Y %H:%M",
                    "%m/%d/%Y %H:%M:%S", "%m/%d/%Y %H:%M"):
            try:
                naive = datetime.strptime(text, fmt)
            except ValueError:
                continue
            return (naive - utc_offset).replace(tzinfo=timezone.utc)
        raise MappingError(f"bad CSV timestamp {text!r}")
    dt = parse_time(text)
    if dt is None:
        raise MappingError("empty CSV timestamp")
    if utc_offset and not re.search(r"(Z|[+-]\d\d:?\d\d)$", text) and not _is_number(text):
        dt = dt - utc_offset
    return dt


def _is_number(text: str) -> bool:
    try:
        float(text)
        return True
    except ValueError:
        return False


def _port(value: str | None) -> int | None:
    if value is None:
        return None
    v = value.strip().lower()
    if v in ("", "-"):
        return None
    try:
        return int(v, 16) if v.startswith("0x") else int(float(v))
    except ValueError:
        return None


def _ip(value: str | None) -> str | None:
    if not value:
        return None
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None


_CIC_ATTEMPT_RE = re.compile(r"\s*-\s*attempted.*$", re.IGNORECASE)
_CIC_TECHNIQUE = {
    "ftp-patator": "T1110", "ssh-patator": "T1110", "web attack - brute force": "T1110",
    "web attack - xss": "T1189", "web attack - sql injection": "T1190", "heartbleed": "T1190",
    "dos hulk": "T1499", "dos goldeneye": "T1499", "dos slowloris": "T1499", "dos slowhttptest": "T1499",
    "ddos": "T1498", "portscan": "T1046", "infiltration - portscan": "T1046", "infiltration": "T1204",
    "botnet": "T1071", "bot": "T1071",
}


def load_cic_flows(paths: Iterable[str | Path], *, attempted: str = "benign", utc_offset_hours: float = 0.0,
                   tolerance: float = 2.0, scope_any: bool = False) -> FlowTable:
    """Corrected CIC-IDS2017 CSVs (CNS 2022: monday.csv ... friday.csv), or the original ones.

    ``attempted`` decides "<attack> - Attempted" flows, which the CNS 2022
    authors say must never be a class of their own: ``benign`` (default, they
    carry no effective attack payload), ``malicious``, or ``skip`` (left out
    of the table, so the event falls through to the next ground truth).
    The corrected CSVs are in UTC; the original CIC CSVs are local time, pass
    ``utc_offset_hours=-3`` for those.
    """
    if attempted not in ATTEMPTED_POLICIES:
        raise ValueError(f"attempted must be one of {ATTEMPTED_POLICIES}")
    table = FlowTable("cic-ids2017", "cic-ids2017-cns2022", timedelta(seconds=tolerance), scope_any)
    offset = timedelta(hours=utc_offset_hours)
    for path in _expand(paths, "*.csv"):
        with Path(path).open("r", encoding="cp1252", errors="replace", newline="") as fh:
            reader = csv.reader(fh)
            header = [_norm_header(h) for h in next(reader, [])]
            col = {name: i for i, name in enumerate(header)}
            need = ("src ip", "dst ip", "timestamp", "label")
            missing = [n for n in need if n not in col]
            if missing:
                raise ValueError(f"{path}: not a CIC flow CSV, missing columns {missing}")
            c_sp, c_dp = col.get("src port"), col.get("dst port")
            c_proto, c_dur = col.get("protocol"), col.get("flow duration")
            c_att = col.get("attempted category")
            table.has_proto = table.has_proto and c_proto is not None
            for row in reader:
                try:
                    label_text = row[col["label"]].strip()
                    src, dst = _ip(row[col["src ip"]]), _ip(row[col["dst ip"]])
                    if not src or not dst or not label_text:
                        raise MappingError("missing address or label")
                    start = _parse_csv_time(row[col["timestamp"]], offset)
                    dur_us = float(row[c_dur]) if c_dur is not None and row[c_dur].strip() else 0.0
                    end = start + timedelta(microseconds=max(dur_us, 0.0))
                except (MappingError, ValueError, IndexError):
                    table.bad_rows += 1
                    continue
                is_attempt = bool(_CIC_ATTEMPT_RE.search(label_text)) or (
                    c_att is not None and row[c_att].strip() not in ("", "-1"))
                base = _CIC_ATTEMPT_RE.sub("", label_text)
                if base.upper() == "BENIGN":
                    rec = FlowRecord(start, end, "benign", None)
                else:
                    if is_attempt and attempted == "skip":
                        continue
                    lab = "benign" if (is_attempt and attempted == "benign") else "malicious"
                    rec = FlowRecord(start, end, lab, label_text if is_attempt else base, is_attempt,
                                     _CIC_TECHNIQUE.get(base.lower()))
                proto = proto_name(row[c_proto].strip()) if c_proto is not None else None
                table.add(proto, src, _port(row[c_sp]) if c_sp is not None else None,
                          dst, _port(row[c_dp]) if c_dp is not None else None, rec)
    return table


_UNSW_TECHNIQUE = {
    "reconnaissance": "T1595", "exploits": "T1190", "dos": "T1499", "fuzzers": "T1595.002",
    "backdoor": "T1505", "backdoors": "T1505", "shellcode": "T1203", "worms": "T1210",
    "analysis": "T1046", "generic": None,
}


def load_unsw_gt(paths: Iterable[str | Path], *, tolerance: float = 1.0, scope_any: bool = False) -> FlowTable:
    """UNSW-NB15_GT.csv (some copies are named NUSW-NB15_GT.csv): one row per attack flow.

    Columns: Start time, Last time (Unix seconds), Attack category, Attack
    subcategory, Protocol, Source IP, Source Port, Destination IP,
    Destination Port, Attack Name, Attack Reference. Everything in the
    capture without a row is benign.
    """
    # Times are whole seconds, so the default tolerance covers rounding.
    table = FlowTable("unsw-nb15", "unsw-nb15-gt", timedelta(seconds=max(tolerance, 1.0)), scope_any)
    for path in _expand(paths, "*GT*.csv"):
        with Path(path).open("r", encoding="utf-8-sig", errors="replace", newline="") as fh:
            reader = csv.reader(fh)
            header = [_norm_header(h) for h in next(reader, [])]
            col = {name: i for i, name in enumerate(header)}
            need = ("start time", "last time", "attack category", "source ip", "destination ip")
            missing = [n for n in need if n not in col]
            if missing:
                raise ValueError(f"{path}: not UNSW-NB15_GT.csv, missing columns {missing}")
            for row in reader:
                try:
                    start = parse_time(row[col["start time"]])
                    end = parse_time(row[col["last time"]]) or start
                    src, dst = _ip(row[col["source ip"]]), _ip(row[col["destination ip"]])
                    if start is None or not src or not dst:
                        raise MappingError("missing time or address")
                except (MappingError, IndexError):
                    table.bad_rows += 1
                    continue
                cat = row[col["attack category"]].strip()
                sub = row[col["attack subcategory"]].strip() if "attack subcategory" in col else ""
                proto = proto_name(row[col["protocol"]].strip()) if "protocol" in col else None
                rec = FlowRecord(start, max(start, end), "malicious", f"{cat}: {sub}" if sub else cat,
                                 technique=_UNSW_TECHNIQUE.get(cat.lower()))
                table.add(proto, src, _port(row[col["source port"]]) if "source port" in col else None,
                          dst, _port(row[col["destination port"]]) if "destination port" in col else None, rec)
    return table


def _expand(paths: Iterable[str | Path], pattern: str) -> Iterator[Path]:
    for p in paths:
        p = Path(p)
        if p.is_dir():
            yield from sorted(x for x in p.glob(pattern) if x.is_file())
        else:
            yield p


# --------------------------------------------------------------------------- labeler

@dataclass
class LabelStats:
    seen: int = 0
    labeled: Counter = field(default_factory=Counter)
    by_source: Counter = field(default_factory=Counter)
    by_class: Counter = field(default_factory=Counter)
    unlabeled: Counter = field(default_factory=Counter)
    attempted: int = 0
    by_dataset: dict[str, Counter] = field(default_factory=lambda: defaultdict(Counter))

    def as_dict(self) -> dict[str, Any]:
        return {
            "seen": self.seen,
            "labels": dict(sorted(self.labeled.items())),
            "malicious_share": round(self.labeled["malicious"] / max(1, sum(self.labeled.values())), 6),
            "by_source": dict(sorted(self.by_source.items())),
            "by_attack_class": dict(self.by_class.most_common()),
            "attempted_flows": self.attempted,
            "unlabeled": dict(sorted(self.unlabeled.items())),
            "by_dataset": {k: dict(sorted(v.items())) for k, v in sorted(self.by_dataset.items())},
        }


class Labeler:
    def __init__(self, truths: Sequence[GroundTruth], kinds: Iterable[str] = LABELED_KINDS,
                 keep_existing: bool = False):
        self.truths = list(truths)
        self.kinds = frozenset(kinds)
        self.keep_existing = keep_existing
        self.stats = LabelStats()

    def label(self, event: BlueEvent) -> BlueEvent:
        """Set ``label``, ``label_source``, ``attack_class`` (and ``finding_id``) in place."""
        s = self.stats
        s.seen += 1
        bucket = event.dataset or event.exercise_run_id and "lab" or "none"
        if self.keep_existing and event.label is not None:
            s.labeled[event.label] += 1
            s.by_dataset[bucket][event.label] += 1
            return event
        event.label = event.label_source = event.attack_class = None
        if event.kind not in self.kinds:
            s.unlabeled[f"kind:{event.kind}"] += 1
            return event
        covering = [t for t in self.truths if t.covers(event)]
        if not covering:
            s.unlabeled["no_ground_truth"] += 1
            return event
        start, end = event_span(event)
        decided: tuple[GroundTruth, Match] | None = None
        for truth in covering:
            m = truth.match(event, start, end)
            if m is not None:
                decided = (truth, m)
                break
        if decided is None:
            event.label, event.label_source = "benign", covering[0].name
        else:
            truth, m = decided
            event.label, event.label_source, event.attack_class = m.label, truth.name, m.attack_class
            if m.label == "malicious":
                if m.finding_id:
                    event.finding_id = m.finding_id
                if m.technique and event.mitre_technique is None and re.match(r"^T\d{4}(\.\d{3})?$", m.technique):
                    event.mitre_technique = m.technique
            s.attempted += m.attempted
            if m.attack_class:
                s.by_class[m.attack_class] += 1
        s.labeled[event.label] += 1
        s.by_source[f"{event.label_source}:{event.label}"] += 1
        s.by_dataset[bucket][event.label] += 1
        return event

    def run(self, events: Iterable[BlueEvent]) -> Iterator[BlueEvent]:
        for event in events:
            yield self.label(event)
