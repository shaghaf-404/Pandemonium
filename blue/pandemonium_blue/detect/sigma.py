"""A small Sigma engine that runs rules directly on Blue events.

Blue's rules are Sigma (the source of truth, vendor neutral) and they match
the normalized event (``schemas/blue_event.schema.json``), so the same rule
runs on a replayed public dataset, on the lab's live stream and on a saved
test sample. Field names are dotted paths into the event, for example
``details.url``, ``destination.port`` or ``network.state``.

Supported, from the Sigma specification:

* ``logsource``: ``product: pandemonium``, ``category`` is the event
  category, ``service`` is the sensor (``zeek``, ``suricata``, ``wazuh``, ``ad``, ``app``).
* Detection items: maps (all fields must match), lists of maps (any map),
  keyword lists (full-text, any of), ``null`` for a missing field.
* Value modifiers: ``contains``, ``startswith``, ``endswith``, ``all``, ``re``
  (with ``i``, ``m``, ``s``), ``cidr``, ``gt``, ``gte``, ``lt``, ``lte``,
  ``exists``. Plain strings compare case-insensitively with ``*`` and ``?``
  wildcards, as Sigma defines.
* Conditions: ``and``, ``or``, ``not``, brackets, ``1 of x*``, ``all of x*``,
  ``1 of them``, ``all of them``.
* Correlation rules (Sigma v2): ``event_count``, ``value_count`` and
  ``temporal`` with ``group-by`` and ``timespan``, in the same YAML file as
  their base rules (multi-document) or in another file.

Anything else (an unknown modifier, a bad condition) is an error at load
time, so a rule never silently matches nothing.
"""
from __future__ import annotations

import fnmatch
import hashlib
import ipaddress
import re
import uuid
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator

import yaml

Event = dict[str, Any]
Matcher = Callable[[Event], bool]

LEVELS = ("informational", "low", "medium", "high", "critical")
#: Sigma level to the severity scale the Blue event and incident use.
SEVERITY = {"informational": "low", "low": "low", "medium": "medium", "high": "high", "critical": "critical"}
_TECH_RE = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.I)
_TACTICS = {
    "reconnaissance", "resource_development", "initial_access", "execution", "persistence",
    "privilege_escalation", "defense_evasion", "credential_access", "discovery", "lateral_movement",
    "collection", "command_and_control", "exfiltration", "impact",
}
_MODIFIERS = {"contains", "startswith", "endswith", "all", "re", "i", "m", "s", "cidr", "gt", "gte", "lt", "lte",
              "exists"}
_DURATION_RE = re.compile(r"^(\d+)([smhd])$")


class SigmaError(ValueError):
    """A rule this engine cannot load. The message names the file."""


# --------------------------------------------------------------------------- field access

def field_value(event: Event, path: str) -> Any:
    cur: Any = event
    for part in path.split("."):
        if not isinstance(cur, dict):
            return None
        cur = cur.get(part)
        if cur is None:
            return None
    return cur


def parse_ts(value: Any) -> float:
    """Event timestamp to epoch seconds (Blue writes UTC ISO with ``Z``)."""
    if isinstance(value, (int, float)):
        return float(value)
    text = str(value)
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        from ..normalize._util import parse_time
        dt = parse_time(value)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def iso_ts(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def parse_duration(text: Any) -> float:
    m = _DURATION_RE.match(str(text).strip())
    if not m:
        raise SigmaError(f"bad timespan {text!r}: use 30s, 5m, 1h or 1d")
    return int(m.group(1)) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]


# --------------------------------------------------------------------------- value matchers

def _wildcard_regex(pattern: str) -> re.Pattern:
    out, i = [], 0
    while i < len(pattern):
        c = pattern[i]
        if c == "\\" and i + 1 < len(pattern) and pattern[i + 1] in "*?\\":
            out.append(re.escape(pattern[i + 1]))
            i += 2
            continue
        out.append(".*" if c == "*" else "." if c == "?" else re.escape(c))
        i += 1
    return re.compile("^" + "".join(out) + "$", re.I | re.S)


def _as_text(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    return str(value)


def _number(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _value_test(pattern: Any, mods: list[str], where: str) -> Callable[[Any], bool]:
    """A test for one scalar event value against one rule value."""
    if "re" in mods:
        flags = (re.I if "i" in mods else 0) | (re.M if "m" in mods else 0) | (re.S if "s" in mods else 0)
        try:
            rx = re.compile(str(pattern), flags)
        except re.error as exc:
            raise SigmaError(f"{where}: bad regex {pattern!r}: {exc}") from exc
        return lambda v: rx.search(_as_text(v)) is not None
    if "cidr" in mods:
        try:
            net = ipaddress.ip_network(str(pattern), strict=False)
        except ValueError as exc:
            raise SigmaError(f"{where}: bad cidr {pattern!r}") from exc

        def in_net(v: Any) -> bool:
            try:
                return ipaddress.ip_address(str(v)) in net
            except ValueError:
                return False
        return in_net
    for op in ("gt", "gte", "lt", "lte"):
        if op in mods:
            limit = _number(pattern)
            if limit is None:
                raise SigmaError(f"{where}: {op} needs a number, got {pattern!r}")
            cmp = {"gt": lambda a: a > limit, "gte": lambda a: a >= limit,
                   "lt": lambda a: a < limit, "lte": lambda a: a <= limit}[op]

            def numeric(v: Any, cmp=cmp) -> bool:
                n = _number(v)
                return n is not None and cmp(n)
            return numeric
    if pattern is None:
        return lambda v: False  # handled by the caller (null means "field absent")
    text = _as_text(pattern)
    if "contains" in mods:
        text = f"*{text}*"
    elif "startswith" in mods:
        text = f"{text}*"
    elif "endswith" in mods:
        text = f"*{text}"
    if "*" in text or "?" in text:
        rx = _wildcard_regex(text)
        return lambda v: rx.match(_as_text(v)) is not None
    low = text.lower()
    return lambda v: _as_text(v).lower() == low


def _field_matcher(spec: str, values: Any, where: str) -> Matcher:
    path, *mods = spec.split("|")
    unknown = [m for m in mods if m not in _MODIFIERS]
    if unknown:
        raise SigmaError(f"{where}: unsupported modifier(s) {unknown} on {spec!r}")
    if "exists" in mods:
        want = bool(values)
        return lambda e: (field_value(e, path) is not None) == want
    vals = values if isinstance(values, list) else [values]
    if not vals:
        raise SigmaError(f"{where}: empty value list for {spec!r}")
    want_null = any(v is None for v in vals)
    tests = [_value_test(v, mods, where) for v in vals if v is not None]
    need_all = "all" in mods

    def one(v: Any) -> bool:
        if need_all:
            return all(t(v) for t in tests)
        return any(t(v) for t in tests)

    def match(e: Event) -> bool:
        v = field_value(e, path)
        if v is None or v == "" or v == []:
            return want_null
        if isinstance(v, list):
            return any(one(x) for x in v if x is not None)
        if isinstance(v, dict):
            return False
        return bool(tests) and one(v)
    return match


def _keyword_matcher(words: list[Any], where: str) -> Matcher:
    tests = [_value_test(w, ["contains"], where) for w in words]

    def texts(e: Event) -> Iterator[str]:
        for key in ("message", "rule_name"):
            if e.get(key):
                yield e[key]
        for v in (e.get("details") or {}).values():
            if isinstance(v, str):
                yield v

    return lambda e: any(t(x) for x in texts(e) for t in tests)


def _item_matcher(item: Any, where: str) -> Matcher:
    """One named detection item: a map, a list of maps, or a keyword list."""
    if isinstance(item, dict):
        parts = [_field_matcher(str(k), v, where) for k, v in item.items()]
        if not parts:
            raise SigmaError(f"{where}: empty selection")
        return lambda e: all(p(e) for p in parts)
    if isinstance(item, list) and item and all(isinstance(x, dict) for x in item):
        alts = [_item_matcher(x, where) for x in item]
        return lambda e: any(a(e) for a in alts)
    if isinstance(item, list) and item and all(not isinstance(x, (dict, list)) for x in item):
        return _keyword_matcher(item, where)
    if isinstance(item, (str, int, float)):
        return _keyword_matcher([item], where)
    raise SigmaError(f"{where}: cannot read detection item {item!r}")


def _item_fields(item: Any) -> list[str]:
    if isinstance(item, dict):
        return [str(k).split("|")[0] for k in item]
    if isinstance(item, list):
        return [f for x in item for f in _item_fields(x)]
    return []


# --------------------------------------------------------------------------- condition

_TOKEN_RE = re.compile(r"\s*(\(|\)|[A-Za-z0-9_*]+)")


def _tokens(text: str, where: str) -> list[str]:
    pos, out = 0, []
    text = text.strip()
    while pos < len(text):
        m = _TOKEN_RE.match(text, pos)
        if not m:
            raise SigmaError(f"{where}: cannot parse condition at {text[pos:]!r}")
        out.append(m.group(1))
        pos = m.end()
    return out


class _Condition:
    """Recursive-descent parser: ``or`` < ``and`` < ``not`` < atoms."""

    def __init__(self, text: str, items: dict[str, Matcher], where: str):
        if "|" in text:
            raise SigmaError(f"{where}: aggregations in conditions are not Sigma any more; "
                             "write a correlation rule instead")
        self.toks, self.i, self.items, self.where = _tokens(text, where), 0, items, where
        self.used: set[str] = set()
        self.fn = self._or()
        if self.i != len(self.toks):
            raise SigmaError(f"{where}: unexpected {self.toks[self.i]!r} in condition")

    def _peek(self) -> str | None:
        return self.toks[self.i].lower() if self.i < len(self.toks) else None

    def _take(self) -> str:
        if self.i >= len(self.toks):
            raise SigmaError(f"{self.where}: condition ends too early")
        tok = self.toks[self.i]
        self.i += 1
        return tok

    def _or(self) -> Matcher:
        parts = [self._and()]
        while self._peek() == "or":
            self._take()
            parts.append(self._and())
        return parts[0] if len(parts) == 1 else (lambda e, ps=parts: any(p(e) for p in ps))

    def _and(self) -> Matcher:
        parts = [self._not()]
        while self._peek() == "and":
            self._take()
            parts.append(self._not())
        return parts[0] if len(parts) == 1 else (lambda e, ps=parts: all(p(e) for p in ps))

    def _not(self) -> Matcher:
        if self._peek() == "not":
            self._take()
            inner = self._not()
            return lambda e: not inner(e)
        return self._atom()

    def _select(self, pattern: str) -> list[Matcher]:
        names = list(self.items) if pattern.lower() == "them" else [
            n for n in self.items if fnmatch.fnmatchcase(n, pattern)]
        if not names:
            raise SigmaError(f"{self.where}: {pattern!r} names no detection item")
        self.used.update(names)
        return [self.items[n] for n in names]

    def _atom(self) -> Matcher:
        tok = self._take()
        low = tok.lower()
        if tok == "(":
            inner = self._or()
            if self._take() != ")":
                raise SigmaError(f"{self.where}: missing ')'")
            return inner
        if low in ("1", "all") and self._peek() == "of":
            self._take()
            group = self._select(self._take())
            if low == "1":
                return lambda e, g=group: any(m(e) for m in g)
            return lambda e, g=group: all(m(e) for m in g)
        if tok not in self.items:
            raise SigmaError(f"{self.where}: condition names unknown item {tok!r}")
        self.used.add(tok)
        return self.items[tok]


# --------------------------------------------------------------------------- rules

@dataclass
class SigmaRule:
    id: str
    title: str
    path: str
    level: str
    logsource: dict[str, str]
    matcher: Matcher
    name: str | None = None
    status: str | None = None
    description: str = ""
    tags: list[str] = field(default_factory=list)
    falsepositives: list[str] = field(default_factory=list)
    fields_used: list[str] = field(default_factory=list)
    #: False when a correlation uses this rule only as a building block.
    generate: bool = True

    @property
    def techniques(self) -> list[str]:
        return [m.group(1).upper() for t in self.tags if (m := _TECH_RE.match(t))]

    @property
    def tactics(self) -> list[str]:
        return [t.split(".", 1)[1] for t in self.tags if t.startswith("attack.") and t.split(".", 1)[1] in _TACTICS]

    @property
    def layer(self) -> str:
        return "deception" if "pandemonium.deception" in self.tags else "rule"

    @property
    def severity(self) -> str:
        return SEVERITY[self.level]

    def applies(self, event: Event) -> bool:
        ls = self.logsource
        if "service" in ls and event.get("sensor") != ls["service"]:
            return False
        if "category" in ls and event.get("category") != ls["category"]:
            return False
        return True

    def matches(self, event: Event) -> bool:
        return self.applies(event) and self.matcher(event)

    def evidence(self, event: Event) -> dict[str, Any]:
        """The event values this rule looked at: the rule's own explanation."""
        out = {}
        for path in self.fields_used:
            v = field_value(event, path)
            if v is not None:
                out[path] = v
        return out


@dataclass
class CorrelationRule:
    id: str
    title: str
    path: str
    level: str
    type: str
    rules: list[str]
    group_by: list[str]
    timespan: float
    threshold: dict[str, Any]
    name: str | None = None
    status: str | None = None
    description: str = ""
    tags: list[str] = field(default_factory=list)
    falsepositives: list[str] = field(default_factory=list)
    generate: bool = False
    value_field: str | None = None

    techniques = SigmaRule.techniques
    tactics = SigmaRule.tactics
    layer = SigmaRule.layer
    severity = SigmaRule.severity

    def satisfied(self, n: int) -> bool:
        t = self.threshold
        return all({"gt": n > v, "gte": n >= v, "eq": n == v}[op] for op, v in t.items())


def _check_meta(doc: dict[str, Any], where: str) -> None:
    for key in ("title", "id", "level"):
        if not doc.get(key):
            raise SigmaError(f"{where}: missing {key}")
    try:
        uuid.UUID(str(doc["id"]))
    except ValueError as exc:
        raise SigmaError(f"{where}: id must be a UUID") from exc
    if doc["level"] not in LEVELS:
        raise SigmaError(f"{where}: level must be one of {LEVELS}")


def _parse_rule(doc: dict[str, Any], where: str) -> SigmaRule:
    _check_meta(doc, where)
    ls = doc.get("logsource") or {}
    if ls.get("product") != "pandemonium":
        raise SigmaError(f"{where}: logsource.product must be 'pandemonium' (rules run on Blue events)")
    det = dict(doc.get("detection") or {})
    cond = det.pop("condition", None)
    det.pop("timeframe", None)
    if not cond:
        raise SigmaError(f"{where}: detection.condition missing")
    if isinstance(cond, list):
        cond = " or ".join(f"({c})" for c in cond)
    items = {name: _item_matcher(item, f"{where}:{name}") for name, item in det.items()}
    parsed = _Condition(str(cond), items, where)
    unused = set(items) - parsed.used
    if unused:
        raise SigmaError(f"{where}: detection items not used by the condition: {sorted(unused)}")
    fields_used = list(dict.fromkeys(f for item in det.values() for f in _item_fields(item)))
    return SigmaRule(
        id=str(doc["id"]), title=doc["title"], path=where, level=doc["level"],
        logsource={k: str(v) for k, v in ls.items() if k in ("category", "service")},
        matcher=parsed.fn, name=doc.get("name"), status=doc.get("status"),
        description=doc.get("description") or "", tags=[str(t).lower() for t in doc.get("tags") or []],
        falsepositives=list(doc.get("falsepositives") or []), fields_used=fields_used,
    )


def _parse_correlation(doc: dict[str, Any], where: str) -> CorrelationRule:
    _check_meta(doc, where)
    corr = doc["correlation"] or {}
    ctype = corr.get("type")
    if ctype not in ("event_count", "value_count", "temporal"):
        raise SigmaError(f"{where}: correlation type {ctype!r} not supported")
    rules = corr.get("rules") or []
    if isinstance(rules, str):
        rules = [rules]
    if not rules:
        raise SigmaError(f"{where}: correlation needs rules")
    group_by = corr.get("group-by") or []
    if isinstance(group_by, str):
        group_by = [group_by]
    cond = dict(corr.get("condition") or {})
    value_field = cond.pop("field", None)
    if ctype == "value_count" and not value_field:
        raise SigmaError(f"{where}: value_count needs condition.field")
    if ctype == "temporal":
        cond = cond or {"gte": len(rules)}
    if not cond or set(cond) - {"gt", "gte", "eq"}:
        raise SigmaError(f"{where}: correlation condition must use gt, gte or eq (got {cond})")
    return CorrelationRule(
        id=str(doc["id"]), title=doc["title"], path=where, level=doc["level"], type=ctype,
        rules=[str(r) for r in rules], group_by=[str(g) for g in group_by],
        timespan=parse_duration(corr.get("timespan")), threshold={k: int(v) for k, v in cond.items()},
        name=doc.get("name"), status=doc.get("status"), description=doc.get("description") or "",
        tags=[str(t).lower() for t in doc.get("tags") or []], falsepositives=list(doc.get("falsepositives") or []),
        generate=bool(corr.get("generate", False)), value_field=value_field,
    )


@dataclass
class RuleSet:
    rules: list[SigmaRule]
    correlations: list[CorrelationRule]

    @classmethod
    def load(cls, *paths: str | Path) -> "RuleSet":
        files: list[Path] = []
        for p in paths:
            p = Path(p)
            files.extend(sorted(p.rglob("*.yml")) if p.is_dir() else [p])
        rules: list[SigmaRule] = []
        corrs: list[CorrelationRule] = []
        for f in files:
            try:
                docs = [d for d in yaml.safe_load_all(f.read_text(encoding="utf-8")) if d]
            except yaml.YAMLError as exc:
                raise SigmaError(f"{f}: {exc}") from exc
            for n, doc in enumerate(docs):
                where = f"{f.as_posix()}#{n}" if len(docs) > 1 else f.as_posix()
                if not isinstance(doc, dict):
                    raise SigmaError(f"{where}: not a mapping")
                if "correlation" in doc:
                    corrs.append(_parse_correlation(doc, where))
                else:
                    rules.append(_parse_rule(doc, where))
        ids = Counter([r.id for r in rules] + [c.id for c in corrs])
        dupes = [i for i, n in ids.items() if n > 1]
        if dupes:
            raise SigmaError(f"duplicate rule ids: {dupes}")
        by_ref = {r.id: r for r in rules}
        by_ref.update({r.name: r for r in rules if r.name})
        for c in corrs:
            for ref in c.rules:
                if ref not in by_ref:
                    raise SigmaError(f"{c.path}: correlation refers to unknown rule {ref!r}")
                if not c.generate:
                    by_ref[ref].generate = False
        return cls(rules, corrs)

    def base_rule(self, ref: str) -> SigmaRule:
        for r in self.rules:
            if r.id == ref or r.name == ref:
                return r
        raise KeyError(ref)

    def __len__(self) -> int:
        return len(self.rules) + len(self.correlations)


# --------------------------------------------------------------------------- running

def _detection_id(detector: str, key: str) -> str:
    return "det-" + hashlib.sha256(f"{detector}|{key}".encode()).hexdigest()[:16]


def _endpoint(event: Event, side: str) -> dict[str, Any]:
    ep = event.get(side) or {}
    return {k: v for k, v in ep.items() if k in ("ip", "port", "asset_id", "user", "host") and v is not None}


def make_detection(rule: SigmaRule | CorrelationRule, first: Event, *, t_first: float, t_detect: float,
                   event_ids: list[str], evidence_count: int, explanation: dict[str, Any],
                   key: str) -> dict[str, Any]:
    """One detection record (``schemas/detection.schema.json``)."""
    return {
        "detection_id": _detection_id(rule.id, key),
        "layer": rule.layer,
        "detector": f"sigma:{rule.id}",
        "rule_id": rule.id,
        "rule_title": rule.title,
        "severity": rule.severity,
        "mitre_techniques": rule.techniques,
        "tactics": rule.tactics,
        "timestamp": iso_ts(t_first),
        "t_detect": iso_ts(t_detect),
        "exercise_run_id": first.get("exercise_run_id"),
        "dataset": first.get("dataset"),
        "source": _endpoint(first, "source"),
        "destination": _endpoint(first, "destination"),
        "asset_id": (first.get("destination") or {}).get("asset_id") or (first.get("source") or {}).get("asset_id"),
        "event_ids": event_ids,
        "evidence_count": evidence_count,
        "explanation": explanation,
    }


@dataclass(slots=True)
class _Hit:
    t: float
    event_id: str
    flow: str | None
    group: tuple
    value: Any
    rule_ref: str
    event: Event | None  # kept for the first hit of each group only


class Detector:
    """Runs a :class:`RuleSet` over a stream of event dicts.

    Plain rules report as soon as an event matches. Correlation rules collect
    their base rules' hits and are evaluated in :meth:`finish`, in time order,
    so the input does not have to be sorted.

    ``flagged`` maps each rule id to the flows (Community ID, else flow_ref,
    else event id) its detections cover; the evaluation scores rules at flow
    level from it.
    """

    def __init__(self, ruleset: RuleSet, *, max_evidence: int = 50, track_flows: bool = True):
        self.ruleset = ruleset
        self.max_evidence = max_evidence
        self.track_flows = track_flows
        self.flagged: dict[str, set[str]] = defaultdict(set)
        self.matched = Counter()
        #: (rule id, label) -> evidence events, for the per-rule precision table.
        self.evidence_labels: Counter = Counter()
        self.seen = 0
        self._index: dict[tuple, list[SigmaRule]] = {}
        self._hits: dict[str, list[_Hit]] = defaultdict(list)
        self._open: dict[tuple[str, str], dict[str, Any]] = {}
        self._feeds: dict[str, list[CorrelationRule]] = defaultdict(list)
        for c in ruleset.correlations:
            for ref in c.rules:
                base = ruleset.base_rule(ref)
                self._feeds[base.id].append(c)

    def _rules_for(self, event: Event) -> list[SigmaRule]:
        key = (event.get("sensor"), event.get("category"))
        rules = self._index.get(key)
        if rules is None:
            probe = {"sensor": key[0], "category": key[1]}
            rules = [r for r in self.ruleset.rules if r.applies(probe)]
            self._index[key] = rules
        return rules

    @staticmethod
    def flow_key(event: Event) -> str:
        return event.get("community_id") or event.get("flow_ref") or event["event_id"]

    def process(self, event: Event) -> list[dict[str, Any]]:
        self.seen += 1
        out = []
        for rule in self._rules_for(event):
            if not rule.matcher(event):
                continue
            self.matched[rule.id] += 1
            if rule.generate:
                self.evidence_labels[(rule.id, event.get("label"))] += 1
                flow = self.flow_key(event)
                if self.track_flows:
                    self.flagged[rule.id].add(flow)
                # Both sensors log the same flow (Zeek http and Suricata http, for example):
                # one detection per rule and flow, with every matching event as evidence.
                det = self._open.get((rule.id, flow))
                if det is not None:
                    det["evidence_count"] += 1
                    if len(det["event_ids"]) < self.max_evidence:
                        det["event_ids"].append(event["event_id"])
                    continue
                t = parse_ts(event["timestamp"])
                det = make_detection(
                    rule, event, t_first=t, t_detect=t, event_ids=[event["event_id"]], evidence_count=1,
                    explanation={"kind": "rule", "matched": rule.evidence(event)}, key=event["event_id"])
                self._open[(rule.id, flow)] = det
                out.append(det)
            for corr in self._feeds.get(rule.id, ()):
                group = tuple(_as_text(field_value(event, g)) if field_value(event, g) is not None else None
                              for g in corr.group_by)
                if any(g is None for g in group):
                    continue
                value = field_value(event, corr.value_field) if corr.value_field else None
                if corr.type == "value_count" and value is None:
                    continue
                slim = {k: event.get(k) for k in ("source", "destination", "exercise_run_id", "dataset", "label")}
                self._hits[corr.id].append(_Hit(parse_ts(event["timestamp"]), event["event_id"],
                                                self.flow_key(event), group, value, rule.id, slim))
        return out

    def run(self, events: Iterable[Event]) -> Iterator[dict[str, Any]]:
        for e in events:
            yield from self.process(e)
        yield from self.finish()

    def finish(self) -> list[dict[str, Any]]:
        out = []
        for corr in self.ruleset.correlations:
            hits = self._hits.pop(corr.id, [])
            by_group: dict[tuple, list[_Hit]] = defaultdict(list)
            for h in hits:
                by_group[h.group].append(h)
            for group, rows in by_group.items():
                rows.sort(key=lambda h: h.t)
                out.extend(self._evaluate(corr, group, rows))
        return out

    def _measure(self, corr: CorrelationRule, window: deque, values: Counter, rules: Counter) -> int:
        if corr.type == "event_count":
            return len(window)
        if corr.type == "value_count":
            return len(values)
        return len(rules)  # temporal: how many of the referenced rules were seen

    def _evaluate(self, corr: CorrelationRule, group: tuple, rows: list[_Hit]) -> list[dict[str, Any]]:
        """Sliding window over one group's hits; adjacent firing windows merge into one detection."""
        dets: list[dict[str, Any]] = []
        window: deque[_Hit] = deque()
        values: Counter = Counter()
        rules: Counter = Counter()
        current: dict[str, Any] | None = None
        marked_upto = -1.0  # time of the last hit already counted as evidence
        index_of = {id(h): i for i, h in enumerate(rows)}
        last_marked_index = -1
        for h in rows:
            window.append(h)
            if corr.type == "value_count":
                values[_as_text(h.value)] += 1
            rules[h.rule_ref] += 1
            while window and h.t - window[0].t > corr.timespan:
                old = window.popleft()
                if corr.type == "value_count":
                    k = _as_text(old.value)
                    values[k] -= 1
                    if values[k] <= 0:
                        del values[k]
                rules[old.rule_ref] -= 1
                if rules[old.rule_ref] <= 0:
                    del rules[old.rule_ref]
            n = self._measure(corr, window, values, rules)
            if not corr.satisfied(n):
                continue
            if current is None or window[0].t - marked_upto > corr.timespan:
                first = window[0]
                current = make_detection(
                    corr, first.event or {}, t_first=first.t, t_detect=h.t, event_ids=[], evidence_count=0,
                    explanation={"kind": "correlation", "type": corr.type,
                                 "group": dict(zip(corr.group_by, group)), "count": n,
                                 "threshold": corr.threshold, "timespan_sec": corr.timespan,
                                 **({"field": corr.value_field} if corr.value_field else {})},
                    key=f"{group}|{first.t}")
                dets.append(current)
            else:
                current["explanation"]["count"] = max(current["explanation"]["count"], n)
            start = max(index_of[id(window[0])], last_marked_index + 1)
            for i in range(start, index_of[id(h)] + 1):
                hit = rows[i]
                current["evidence_count"] += 1
                self.evidence_labels[(corr.id, (hit.event or {}).get("label"))] += 1
                if len(current["event_ids"]) < self.max_evidence:
                    current["event_ids"].append(hit.event_id)
                if self.track_flows and hit.flow:
                    self.flagged[corr.id].add(hit.flow)
            last_marked_index = index_of[id(h)]
            marked_upto = h.t
        return dets
