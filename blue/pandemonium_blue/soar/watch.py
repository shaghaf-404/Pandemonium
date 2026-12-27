"""The watcher: new Wazuh alerts in, SOAR cases out, with no one running a command.

Every ``interval`` seconds it:

1. pulls the alerts the Wazuh indexer stored since the last poll (a cursor in
   ``var/soar/watch.json``, so a restart neither skips nor repeats alerts);
2. normalizes them into Blue events, the same way ``pandemonium-blue normalize``
   does, and keeps the last ``window`` seconds of them in memory, so
   correlation rules (a password spray is many failures, not one) see enough;
3. runs the Sigma rules over that window, and turns the sensors' own serious
   alerts (Wazuh, Suricata, Zeek, at ``min_severity`` or above) into
   detections too;
4. groups the new detections into incidents by asset and attacker, exactly as
   the offline pipeline does;
5. opens a case for each new incident, or adds the evidence to the open case
   of the same attacker and asset if it was seen within ``window`` seconds;
6. asks the local LLM for its triage of each new case, stored as
   ``ai_inferred`` (advice only), when Ollama is up. In the running watcher this
   happens on a thread of its own, one case at a time and the newest first, so
   a slow answer never delays the next poll or the policy in step 7.

7. hands each new case to the tiered-autonomy policy (``autonomy.py``, SRS
   M07-02): only a low-impact playbook on a Tier 3/4 asset, at high
   deterministic confidence and with no uncertain ML, runs without a human.

Everything else waits in the console queue for an analyst. The LLM's advice
never proposes, approves or applies anything.
"""
from __future__ import annotations

import hashlib
import json
import os
import queue
import threading
import time
from collections import deque
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterable

from ..correlate import incidents_from_detections
from ..detect.sigma import Detector, RuleSet, iso_ts, parse_ts
from ..detect import lateral
from ..detect.ruletest import SIGMA_DIR
from ..normalize import AssetInventory, Normalizer
from ..replay.compose import BLUE_DIR
from . import ingest

ACTOR = "soar:watcher"
SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
SENSOR_ALERTS = ("wazuh", "suricata", "zeek", "ad", "fortigate", "opnsense")
GROUND_TRUTH = ("label", "label_source", "attack_class")
RUN_ENV = "PANDEMONIUM_RUN_ID"
ASSETS_FILE = BLUE_DIR / "configs" / "assets" / "lab-assets.json"

Fetch = Callable[[str | None], Iterable[tuple[str, dict[str, Any]]]]


def _utc(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def indexer_fetch(page_size: int = 500, limit: int = 20_000) -> Fetch:
    """Alerts from the Wazuh indexer (settings from WAZUH_INDEXER_* like the rest of Blue)."""
    from ..collect import WazuhIndexer
    ix = WazuhIndexer.from_env(ca_default=BLUE_DIR / "configs" / "wazuh" / "certs" / "root-ca.pem")

    def fetch(since: str | None):
        return ix.iter_alerts(since=since, page_size=page_size, limit=limit)
    return fetch


class FileFetch:
    """New lines of a JSON-lines log (Zeek http.log layout and the like), from where the last poll stopped.

    The read position is kept in ``offset_file``, so a restart neither skips nor repeats lines.
    """

    def __init__(self, path: Path, offset_file: Path, collector: str = "zeek"):
        self.path, self.offset_file, self.collector = Path(path), Path(offset_file), collector

    def __call__(self, since):
        try:
            pos = int(self.offset_file.read_text(encoding="utf-8").strip() or 0)
        except (OSError, ValueError):
            pos = 0
        if not self.path.exists():
            return []
        size = self.path.stat().st_size
        if size < pos:                  # the log was cleared: start again from the top
            pos = 0
        with open(self.path, "rb") as f:
            f.seek(pos)
            data = f.read()
        end = data.rfind(b"\n") + 1     # only whole lines; a half-written one waits for the next poll
        out = []
        for i, line in enumerate(data[:end].splitlines()):
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            out.append((self.collector, f"{self.path.name}:{pos}+{i}", rec))
        self.offset_file.parent.mkdir(parents=True, exist_ok=True)
        self.offset_file.write_text(str(pos + end), encoding="utf-8")
        return out


def sensor_detection(event: dict[str, Any]) -> dict[str, Any]:
    """A detection record for a sensor's own alert (a Wazuh rule, an ET Open signature, a Zeek notice)."""
    t = event["timestamp"]
    detector = f"sensor:{event.get('sensor')}:{event.get('rule_id') or 'alert'}"
    src, dst = event.get("source") or {}, event.get("destination") or {}
    keep = ("ip", "port", "asset_id", "user", "host")
    return {
        "detection_id": "det-" + hashlib.sha256(f"{detector}|{event['event_id']}".encode()).hexdigest()[:16],
        "layer": "sensor", "detector": detector, "rule_id": event.get("rule_id"),
        "rule_title": event.get("rule_name") or event.get("message") or detector,
        "severity": event.get("severity"),
        "mitre_techniques": [event["mitre_technique"]] if event.get("mitre_technique") else [],
        "tactics": [], "timestamp": t, "t_detect": t,
        "exercise_run_id": event.get("exercise_run_id"), "dataset": event.get("dataset"),
        "source": {k: v for k, v in src.items() if k in keep and v is not None},
        "destination": {k: v for k, v in dst.items() if k in keep and v is not None},
        "asset_id": dst.get("asset_id") or src.get("asset_id"),
        "event_ids": [event["event_id"]], "evidence_count": 1,
        "explanation": {"kind": "sensor", "sensor": event.get("sensor"), "rule": event.get("rule_name")},
    }


class Watcher:
    def __init__(self, soar, fetch: Fetch, *, env: str = "lab", window: float = 900.0,
                 min_severity: str = "high", state_path: Path | None = None, triage: Callable | None = None,
                 rules_dir: Path = SIGMA_DIR, assets_file: Path = ASSETS_FILE,
                 clock: Callable[[], float] = time.time, log: Callable[[str], None] = print):
        self.soar, self.fetch, self.env = soar, fetch, env
        soar.cfg.env(env)                       # fail now on an unknown environment
        self.window = float(window)
        self.min_rank = SEVERITY_RANK[min_severity]
        self.state_path = state_path or (Path(soar.cfg.var_dir) / "watch.json")
        self.triage, self.clock, self.log = triage, clock, log
        self.ruleset = RuleSet.load(rules_dir)
        assets = AssetInventory.load(assets_file) if Path(assets_file).is_file() else None
        self.norm = Normalizer(assets=assets, now=lambda: datetime.now(timezone.utc))
        self.buffer: deque[dict[str, Any]] = deque()
        self.buffered: set[str] = set()
        self.state = self._load()
        self._jobs: queue.LifoQueue | None = None   # set by run(): triage then no longer blocks a poll

    # -- state --------------------------------------------------------------------

    def _load(self) -> dict[str, Any]:
        try:
            st = json.loads(self.state_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            st = {}
        st.setdefault("cursor", None)
        st.setdefault("seen", {})          # detection id -> epoch it was handled
        st.setdefault("open", {})          # "asset|attacker" -> {"case_id", "last"}
        return st

    def _save(self) -> None:
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.state, indent=1, sort_keys=True), encoding="utf-8")
        tmp.replace(self.state_path)

    def _prune(self, now: float) -> None:
        keep = now - 2 * self.window
        self.state["seen"] = {k: v for k, v in self.state["seen"].items() if v >= keep}
        self.state["open"] = {k: v for k, v in self.state["open"].items() if v["last"] >= now - self.window}
        while self.buffer and parse_ts(self.buffer[0]["timestamp"]) < now - self.window:
            self.buffered.discard(self.buffer.popleft()["event_id"])

    # -- one poll ---------------------------------------------------------------------

    def poll(self) -> dict[str, int]:
        now = self.clock()
        since = self.state["cursor"] or _utc(now - self.window)
        self.cursor_seen = self.state["cursor"]
        new_events = 0
        self._prune(now)        # before the fetch: an alert that arrives late is still checked once
        for item in self.fetch(since):
            collector, ref, alert = item if len(item) == 3 else ("wazuh", *item)
            ev = self.norm.process(collector, ref, alert)
            ts = alert.get("timestamp") or alert.get("@timestamp") if collector == "wazuh" else None
            if ts and (self.state["cursor"] is None or str(ts) > self.state["cursor"]):
                self.state["cursor"] = str(ts)
            if ev is None:
                continue
            d = ev.to_dict()
            if d["event_id"] in self.buffered:
                continue
            if ts and self.cursor_seen and str(ts) <= self.cursor_seen and parse_ts(d["timestamp"]) < now - self.window:
                continue            # the fetch starts at the last alert handled, so that one comes back every time
            for k in GROUND_TRUTH:
                d.pop(k, None)
            self.buffer.append(d)
            self.buffered.add(d["event_id"])
            new_events += 1
        self.buffer = deque(sorted(self.buffer, key=lambda e: e["timestamp"]))

        fresh = [d for d in self.detect() if d["detection_id"] not in self.state["seen"]]
        opened = added = 0
        for inc in incidents_from_detections(fresh, gap=self.window):
            members = [d for d in fresh if d["detection_id"] in set(inc["detection_ids"])]
            ids = {e for d in members for e in d.get("event_ids", [])}
            events = [e for e in self.buffer if e["event_id"] in ids][:60]
            key = f"{inc.get('asset_id') or ''}|{inc.get('source_ip') or ''}"
            prev = self.state["open"].get(key)
            if prev and self.soar.store.case(prev["case_id"]) and \
                    self.soar.store.case(prev["case_id"])["status"] in ("open", "dry_run"):
                self.soar.add_evidence(prev["case_id"], members, events, actor=ACTOR)
                prev["last"] = now
                added += 1
            else:
                inc["dataset"] = inc.get("dataset") or f"live/{self.env}"
                # a run id seen in the traffic wins; else the exercise's own, shared by Red, Blue and GRC
                inc["exercise_run_id"] = inc.get("exercise_run_id") or os.environ.get(RUN_ENV) or None
                env = self.soar.cfg.env(self.env)
                facts = ingest.facts_from(inc, members, events, env)
                case = self.soar.open_case(inc, facts, self.env, events=events, detections=members,
                                           dataset=f"live/{self.env}", actor=ACTOR)
                self.state["open"][key] = {"case_id": case["case_id"], "last": now}
                opened += 1
                self.log(f"case {case['case_id']}: {inc['summary']}")
                if self.triage and self._jobs is not None:
                    self._jobs.put((case["case_id"], inc, members, events))
                elif self.triage:
                    self._triage(case["case_id"], inc, members, events)
                self._autonomy(case["case_id"], members)
            for d in members:
                self.state["seen"][d["detection_id"]] = now
        self._save()
        return {"events": new_events, "buffered": len(self.buffer), "detections": len(fresh),
                "opened": opened, "added": added}

    def _autonomy(self, case_id: str, detections: list[dict[str, Any]]) -> None:
        from . import autonomy
        try:
            r = autonomy.run(self.soar, case_id, detections)
        except Exception as exc:    # the policy must never stop the watcher; the case still waits for a human
            self.log(f"  autonomy skipped for {case_id}: {exc}")
            return
        if r["auto"] and r["action"]:
            self.log(f"  auto-contained {case_id}: {r['action']['playbook']} ({r['action']['state']}), "
                     f"confidence {r['confidence']}, tier {r['tier_level']}")

    def detect(self) -> list[dict[str, Any]]:
        det = Detector(self.ruleset)
        out = list(det.run(self.buffer))
        out += lateral.detect(self.buffer, window=self.window)
        for e in self.buffer:
            if e.get("kind") == "alert" and e.get("sensor") in SENSOR_ALERTS and \
                    SEVERITY_RANK.get(e.get("severity") or "", 0) >= self.min_rank:
                out.append(sensor_detection(e))
        return out

    def _triage(self, case_id: str, inc: dict[str, Any], dets: list[dict[str, Any]], events: list[dict[str, Any]]) -> None:
        try:
            facts = (self.soar.store.case(case_id) or {}).get("facts") or {}
            rec = self.triage(inc, dets, events, **playbook_options(facts, self.soar.cfg.env(self.env)))
        except Exception as exc:        # the LLM is advice; a failure never stops the watcher
            self.log(f"  triage skipped for {case_id}: {exc}")
            return
        if rec:
            self.soar.set_triage(case_id, rec, actor=ACTOR)
            out = rec.get("output") or {}
            self.log(f"  triage ({rec.get('status')}): {out.get('verdict')}, playbook {(out.get('playbook') or {}).get('name')}")

    def _triage_worker(self) -> None:
        while True:
            job = self._jobs.get()
            try:
                self._triage(*job)
            except Exception as exc:    # storing the advice failed: the case stands without it
                self.log(f"  triage not stored for {job[0]}: {exc}")
            finally:
                self._jobs.task_done()

    def run(self, interval: float = 30.0, once: bool = False) -> None:
        if self.triage and not once and self._jobs is None:
            self._jobs = queue.LifoQueue()
            threading.Thread(target=self._triage_worker, name="triage", daemon=True).start()
        while True:
            started = self.clock()
            try:
                r = self.poll()
                if r["events"] or r["opened"] or r["added"]:
                    self.log(f"{_utc(started)[:19]}Z  {r['events']} new events, {r['detections']} new detections, "
                             f"{r['opened']} cases opened, {r['added']} updated")
            except Exception as exc:    # the indexer being down for a minute must not kill the watcher
                self.log(f"{_utc(started)[:19]}Z  poll failed: {exc}")
                if once:
                    raise
            if once:
                return
            time.sleep(max(1.0, interval - (self.clock() - started)))


# Live triage runs on the analyst's CPU, where writing is the slow part (about 5 tokens a second).
# It reads a smaller bundle than the offline evaluation and cites short labels (D1, E1)
# that are mapped back to the real ids afterwards: a real id costs about ten tokens each time.
LIVE = {"detections": 4, "events": 4, "rag_k": 2, "max_pinned": 1, "max_cites": 2, "next_steps": True,
        "options": {"temperature": 0, "seed": 7, "num_ctx": 4096, "num_predict": 600}}


def alias_bundle(bundle: dict[str, Any]) -> tuple[dict[str, Any], dict[str, str]]:
    """The bundle with short labels in place of detection and event ids, and the way back."""
    fwd: dict[str, str] = {bundle["incident"]["incident_id"]: "I1"}
    for i, d in enumerate(bundle["detections"], 1):
        fwd.setdefault(d["detection_id"], f"D{i}")
    for i, ev in enumerate(bundle["events"], 1):
        fwd.setdefault(ev["event_id"], f"E{i}")
    out = json.loads(json.dumps(bundle))
    out["incident"]["incident_id"] = "I1"
    for d in out["detections"]:
        d["detection_id"] = fwd[d["detection_id"]]
        d["event_ids"] = [fwd.get(x, x) for x in d.get("event_ids") or []]
    for ev in out["events"]:
        ev["event_id"] = fwd[ev["event_id"]]
    return out, {v: k for k, v in fwd.items()}


def unalias(value: Any, back: dict[str, str]) -> Any:
    if isinstance(value, dict):
        return {k: unalias(v, back) for k, v in value.items()}
    if isinstance(value, list):
        return [unalias(v, back) for v in value]
    return back.get(value, value) if isinstance(value, str) else value


def playbook_options(facts: dict[str, Any], env) -> dict[str, Any]:
    """What SOAR's rules allow for this case, handed to the AI so it ranks real options."""
    from .playbooks import select
    # only playbooks this environment has a device for: offering one it cannot run is not advice
    options = {pb: why for pb, why in select(facts, env) if pb in env.playbook_adapters}
    if not options:
        options = {"none": "no playbook this environment can run fits the case"}
    return {"options": options, "facts": facts}


def settle_playbook(output: Any, options: dict[str, str] | None) -> Any:
    """The playbook comes from SOAR's rules, not from the small model: it reads the
    evidence well enough to summarise it, but picks a playbook barely better than chance.
    The model's own pick is kept beside it as ``ai_playbook``."""
    if not isinstance(output, dict) or not options:
        return output
    ai = output.get("playbook") if isinstance(output.get("playbook"), dict) else {}
    pick = next((p for p in options if p != "none"), "none")
    if output.get("verdict") == "benign":
        pick = "none"
    output["ai_playbook"] = ai.get("name")
    output["playbook"] = {"name": pick, "evidence": ai.get("evidence") or [], "source": "soar_rules",
                          "reason": "the AI calls this benign" if pick == "none" and output.get("verdict") == "benign"
                          else options.get(pick, "no playbook this environment can run fits the case")}
    return output


def llm_triage(model: str | None = None) -> Callable | None:
    """The Phase 4 triage for one live incident, or None when Ollama or the ATT&CK index is not there."""
    try:
        from ..triage.attack import load_kb
        from ..triage.bundle import asset_context, detection_view, observed, pick_detections, sanitize_event
        from ..triage.ollama import DEFAULT_MODEL, Ollama
        from ..triage.rag import AttackIndex
        from ..triage.runner import triage_one
        from ..triage.validate import Validator
        client = Ollama()
        model = model or DEFAULT_MODEL
        if not client.has_model(model):
            return None
        kb = load_kb()
        index = AttackIndex.load(kb=kb)
        if index.vectors:
            index.attach(client)
        rag = "hybrid" if index.vectors else "bm25"
        validator = Validator(kb)
    except Exception:
        return None

    def run(inc, dets, events, options: dict[str, str] | None = None, facts: dict[str, Any] | None = None):
        """``options`` are the playbooks SOAR's rules find possible for this case (name: why);
        the AI then chooses only among them, or none."""
        picked = pick_detections(inc, {d["detection_id"]: d for d in dets}, LIVE["detections"])
        shown = [sanitize_event(e) for e in events[:LIVE["events"]]]
        header = {"incident_id": inc["incident_id"], "host": inc.get("asset_id") or inc.get("source_ip"),
                  "source_ip": inc.get("source_ip"), "first_seen": inc.get("t_first"), "last_seen": inc.get("t_last"),
                  "severity": inc.get("severity"), "detections_total": len(inc["detection_ids"]),
                  "detectors": inc.get("detectors"), "layers": inc.get("detection_layers"),
                  "rule_techniques": inc.get("mitre_techniques"), "observed_in_events_shown": observed(shown)}
        for k in ("user", "process", "asset_id"):
            if (facts or {}).get(k):
                header[k] = facts[k]
        header["asset"] = asset_context((facts or {}).get("asset_id") or inc.get("asset_id"))
        if options:
            header["containment_options"] = options
        header["containment_status"] = "nothing has been contained, blocked or isolated yet"
        bundle = {"incident": {k: v for k, v in header.items() if v not in (None, [], {})},
                  "detections": [detection_view(d) for d in picked], "events": shown}
        short, back = alias_bundle(bundle)
        rec = triage_one(short, client=client, model=model, index=index, validator=validator, rag_mode=rag,
                         playbooks=list(options) if options else None,
                         **{k: LIVE[k] for k in ("rag_k", "max_pinned", "max_cites", "next_steps", "options")})
        out = {k: rec.get(k) for k in ("model", "mode", "rag_mode", "status", "output", "provenance",
                                       "first_pass_valid", "repaired")}
        out["output"] = settle_playbook(unalias(out["output"], back), options)
        out["seconds"] = round(sum(a.get("seconds") or 0 for a in rec.get("attempts") or []), 1)
        return out
    return run
