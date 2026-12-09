"""Rule tests: every Sigma rule ships with events that must fire it and events that must not.

The test for ``rules/sigma/<area>/<name>.yml`` is ``rules/tests/<name>.yml``::

    positive:                       # each case must produce a detection from this file
      - name: UNION SELECT in the query string
        event: {category: http, details: {url: "/item?id=1 union select 1,2"}}
      - name: 40 ports in 20 seconds
        repeat: 40                  # the same event 40 times ...
        every: 0.5                  # ... half a second apart ...
        vary: {destination.port: 1000}   # ... with port 1000, 1001, ... (a string is formatted with {i})
        event: {source: {ip: 10.0.0.5}, destination: {ip: 10.0.0.9}}
    negative:                       # each case must produce none
      - name: a normal page
        events:                     # several explicit events, `at` is seconds from the start
          - {at: 0, category: http, details: {url: /index.html}}

Missing fields get defaults (a Zeek flow event at 2026-01-01T10:00:00Z), so a
case only states what the rule looks at. Every built event must still be a
valid Blue event; the pytest suite checks that against the JSON Schema.
"""
from __future__ import annotations

import copy
import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from .sigma import Detector, RuleSet, iso_ts

RULES_DIR = Path(__file__).parent / "rules"
SIGMA_DIR = RULES_DIR / "sigma"
TESTS_DIR = RULES_DIR / "tests"
T0 = 1767261600.0  # 2026-01-01T10:00:00Z


def _set(event: dict[str, Any], dotted: str, value: Any) -> None:
    cur = event
    parts = dotted.split(".")
    for p in parts[:-1]:
        cur = cur.setdefault(p, {})
    cur[parts[-1]] = value


def _merge(base: dict[str, Any], over: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(base)
    for k, v in over.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _merge(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


def _default(stem: str, case: str, i: int, offset: float) -> dict[str, Any]:
    h = hashlib.sha256(f"{stem}|{case}|{i}".encode()).hexdigest()[:16]
    return {"event_id": f"evt-{h}", "timestamp": iso_ts(T0 + offset), "sensor": "zeek", "category": "flow",
            "raw_ref": f"test:{stem}:{i}", "kind": "event", "late": False,
            "source": {"ip": "203.0.113.10", "port": 40000}, "destination": {"ip": "10.20.0.10", "port": 80}}


def build_events(stem: str, case: dict[str, Any]) -> list[dict[str, Any]]:
    """Expand one test case into Blue event dicts."""
    name = str(case.get("name", "case"))
    events: list[dict[str, Any]] = []
    if "repeat" in case:
        every = float(case.get("every", 1))
        vary = case.get("vary") or {}
        sequence = case.get("sequence") or {}
        for i in range(int(case["repeat"])):
            e = _merge(_default(stem, name, i, i * every), case.get("event") or {})
            for path, base in vary.items():
                _set(e, path, base + i if isinstance(base, int) else str(base).format(i=i))
            for path, values in sequence.items():
                _set(e, path, values[i % len(values)])
            events.append(e)
    else:
        raw = case.get("events") or [case.get("event")]
        for i, item in enumerate(raw):
            item = dict(item or {})
            at = float(item.pop("at", i))
            events.append(_merge(_default(stem, name, i, at), item))
    return events


@dataclass
class CaseResult:
    rule_file: str
    kind: str  # positive or negative
    name: str
    fired: list[str]
    ok: bool


def reportable_ids(ruleset: RuleSet) -> set[str]:
    return {r.id for r in ruleset.rules if r.generate} | {c.id for c in ruleset.correlations}


def run_events(ruleset: RuleSet, events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    det = Detector(ruleset)
    out = []
    for e in events:
        out.extend(det.process(e))
    out.extend(det.finish())
    return out


def test_path_for(rule_path: Path) -> Path:
    return TESTS_DIR / rule_path.name


def check_rule_file(rule_path: Path, ruleset: RuleSet | None = None) -> list[CaseResult]:
    """Run one rule file's test cases. A missing test file is an error.

    The whole rule set runs (a correlation may build on a base rule in
    another file), but only detections from this file's rules count.
    """
    ruleset = ruleset or RuleSet.load(SIGMA_DIR)
    mine = rule_path.resolve().as_posix()
    ids = {i for i in reportable_ids(ruleset)
           if any(r.id == i and Path(r.path.split("#")[0]).resolve().as_posix() == mine
                  for r in [*ruleset.rules, *ruleset.correlations])}
    test_path = test_path_for(rule_path)
    if not test_path.is_file():
        raise FileNotFoundError(f"{rule_path.name} has no test file {test_path}")
    spec = yaml.safe_load(test_path.read_text(encoding="utf-8")) or {}
    results = []
    for kind in ("positive", "negative"):
        for case in spec.get(kind) or []:
            fired = sorted({d["rule_id"] for d in run_events(ruleset, build_events(rule_path.stem, case))} & ids)
            ok = bool(fired) if kind == "positive" else not fired
            results.append(CaseResult(rule_path.name, kind, str(case.get("name", "")), fired, ok))
    return results


def rule_files() -> list[Path]:
    return sorted(SIGMA_DIR.rglob("*.yml"))


def run_all() -> list[CaseResult]:
    out: list[CaseResult] = []
    ruleset = RuleSet.load(SIGMA_DIR)
    for f in rule_files():
        out.extend(check_rule_file(f, ruleset))
    return out
