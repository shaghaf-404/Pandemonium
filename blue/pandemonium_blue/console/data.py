"""Read-only access to what every Blue stage has written to disk.

The console never makes numbers up: each page reads the files the CLI
commands produce (experiments/, var/, the rule and playbook folders) and
says which command to run when a file is not there yet. Files are cached on
their modification time, so a page reload after a new run shows the new run.
Large files (the labeled event streams are gigabytes) are never read; their
own summary JSON is.
"""
from __future__ import annotations

import csv
import json
import os
import threading
from pathlib import Path
from typing import Any, Callable

import yaml

from ..replay.compose import BLUE_DIR

EXP = BLUE_DIR / "experiments"
VAR = BLUE_DIR / "var"
PKG = Path(__file__).resolve().parent.parent
RULES_DIR = PKG / "detect" / "rules"
TOKENS_FILE = PKG / "detect" / "deception" / "honeytokens.yaml"
MODEL_CARDS = BLUE_DIR / "docs" / "model_cards"
DATASETS = ("cic-friday", "unsw-0122")
DATASET_NAMES = {"cic-friday": "CIC-IDS2017 Friday (corrected labels)", "unsw-0122": "UNSW-NB15 22 Jan 2015"}


def figures() -> dict[str, Path]:
    """Figures the console may serve, by file name. Nothing else on disk is reachable."""
    return {p.name: p for d in ("e1-rules-vs-ml", "e5-explanations") for p in (EXP / d / "figures").glob("*.png")}


_cache: dict[tuple[str, str], tuple[float, Any]] = {}
_lock = threading.Lock()


def _cached(path: Path, kind: str, load: Callable[[Path], Any]) -> Any:
    try:
        mtime = path.stat().st_mtime
    except OSError:
        return None
    key = (str(path), kind)
    with _lock:
        hit = _cache.get(key)
        if hit and hit[0] == mtime:
            return hit[1]
    try:
        value = load(path)
    except (OSError, ValueError, yaml.YAMLError):
        return None
    with _lock:
        _cache[key] = (mtime, value)
    return value


def csv_rows(path: Path) -> list[dict[str, str]] | None:
    return _cached(path, "csv", lambda p: list(csv.DictReader(p.open(encoding="utf-8", newline=""))))


def json_file(path: Path) -> Any:
    return _cached(path, "json", lambda p: json.loads(p.read_text(encoding="utf-8")))


def jsonl(path: Path, limit: int | None = None) -> list[dict[str, Any]] | None:
    def load(p: Path):
        out = []
        with p.open(encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    out.append(json.loads(line))
                    if limit and len(out) >= limit:
                        break
        return out
    return _cached(path, f"jsonl{limit}", load)


def text(path: Path) -> str | None:
    return _cached(path, "text", lambda p: p.read_text(encoding="utf-8"))


def file_info(path: Path) -> dict[str, Any] | None:
    try:
        st = path.stat()
    except OSError:
        return None
    return {"path": path, "size": st.st_size, "mtime": st.st_mtime}


def num(v: Any) -> float | None:
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


# ---------------------------------------------------------------------- stage 2: telemetry and normalize

def normalize_stats() -> dict[str, dict[str, Any]]:
    out = {}
    for d in sorted((VAR / "normalized").glob("*")) if (VAR / "normalized").exists() else []:
        s = json_file(d / "normalize.json")
        if s:
            labels = json_file(d / "labeled.labels.json")
            out[d.name] = {"stats": s.get("stats") or {}, "sources": s.get("sources") or [], "generated": s.get("generated"),
                           "labels": labels}
    return out


def sensor_files() -> list[dict[str, Any]]:
    rows = []
    for sensor, folder in (("suricata", VAR / "suricata"), ("zeek", VAR / "zeek"), ("wazuh ingest", VAR / "ingest")):
        for p in sorted(folder.glob("*")) if folder.exists() else []:
            if p.is_file():
                info = file_info(p)
                if info:
                    rows.append({"sensor": sensor, **info})
    return rows


def recent_suricata_alerts(n: int = 25) -> list[dict[str, Any]]:
    """The last alerts in the live eve.json, read from the end of the file only."""
    path = VAR / "suricata" / "eve.json"
    try:
        size = path.stat().st_size
        with path.open("rb") as f:
            f.seek(max(0, size - 512 * 1024))
            tail = f.read().decode("utf-8", "replace").splitlines()[1:]
    except OSError:
        return []
    out = []
    for line in reversed(tail):
        if '"event_type":"alert"' not in line.replace(" ", ""):
            continue
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        out.append(ev)
        if len(out) >= n:
            break
    return out


# ---------------------------------------------------------------------- stage 3: detection

def rules() -> list[dict[str, Any]]:
    out = []
    tests_dir = RULES_DIR / "tests"
    for p in sorted((RULES_DIR / "sigma").rglob("*.yml")):
        docs = _cached(p, "yaml-all", lambda q: [d for d in yaml.safe_load_all(q.read_text(encoding="utf-8")) if isinstance(d, dict)])
        if not docs:
            continue
        r = docs[-1]   # a file with a base rule and a correlation reports the correlation (the last document)
        t = _cached(tests_dir / p.name, "yaml", lambda q: yaml.safe_load(q.read_text(encoding="utf-8"))) or {}
        tags = r.get("tags") or []
        out.append({
            "file": f"{p.parent.name}/{p.name}", "group": p.parent.name, "id": r.get("id"), "title": r.get("title"),
            "level": r.get("level"), "status": r.get("status"),
            "techniques": [x.split(".", 1)[1].upper() for x in tags if x.startswith("attack.t")],
            "tactics": [x.split(".", 1)[1] for x in tags if x.startswith("attack.") and not x.startswith("attack.t")],
            "correlation": "correlation" in r, "ids": [d.get("id") for d in docs if d.get("id")],
            "tests_pos": len(t.get("positive") or []), "tests_neg": len(t.get("negative") or []),
            "description": (r.get("description") or "").strip(),
            "falsepositives": r.get("falsepositives") or [],
        })
    return out


def detect_summary(ds: str) -> dict[str, Any] | None:
    return json_file(VAR / "detect" / ds / "detect.json")


def incidents() -> list[dict[str, Any]]:
    out = []
    for ds in DATASETS:
        for inc in jsonl(VAR / "detect" / ds / "incidents.jsonl") or []:
            out.append({**inc, "_ds": ds})
    for d in sorted((VAR / "redcheck" / "detect").glob("*")) if (VAR / "redcheck" / "detect").exists() else []:
        for inc in jsonl(d / "incidents.jsonl") or []:
            out.append({**inc, "_ds": f"redcheck/{d.name}"})
    return out


def detections_for(incident: dict[str, Any], limit: int = 60) -> list[dict[str, Any]]:
    ds = incident.get("_ds", "")
    path = (VAR / "redcheck" / "detect" / ds.split("/", 1)[1] / "detections.jsonl") if ds.startswith("redcheck/") \
        else VAR / "detect" / ds / "detections.jsonl"
    wanted = set(incident.get("detection_ids") or [])
    rows = [d for d in jsonl(path) or [] if d.get("detection_id") in wanted]
    return rows[:limit]


def tokens() -> list[dict[str, Any]]:
    data = _cached(TOKENS_FILE, "yaml", lambda q: yaml.safe_load(q.read_text(encoding="utf-8"))) or {}
    return data.get("tokens") or []


def model_cards() -> dict[str, str]:
    return {p.stem: text(p) or "" for p in sorted(MODEL_CARDS.glob("*.md"))}


# ---------------------------------------------------------------------- stage 5: triage

def triage_summary() -> dict[str, Any] | None:
    return json_file(EXP / "e6-llm-triage" / "summary.json")


def triage_runs() -> list[str]:
    names = set()
    for ds in DATASETS:
        names |= {p.stem for p in (VAR / "triage" / ds / "runs").glob("*.jsonl")} if (VAR / "triage" / ds / "runs").exists() else set()
    return sorted(names)


def triage_for(incident_id: str, run: str) -> dict[str, Any] | None:
    for ds in DATASETS:
        for r in jsonl(VAR / "triage" / ds / "runs" / f"{run}.jsonl") or []:
            if r.get("incident_id") == incident_id:
                return {**r, "_ds": ds}
    return None


def reference_for(incident_id: str) -> dict[str, Any] | None:
    for ds in DATASETS:
        for r in jsonl(VAR / "triage" / ds / "reference.jsonl") or []:
            if r.get("incident_id") == incident_id:
                return r
    return None


# ---------------------------------------------------------------------- experiments

def exp_csv(*parts: str) -> list[dict[str, str]] | None:
    return csv_rows(EXP.joinpath(*parts))


def exp_json(*parts: str) -> Any:
    return json_file(EXP.joinpath(*parts))


def ollama_models_dir() -> Path:
    return Path(os.environ.get("OLLAMA_MODELS") or VAR / "ollama" / "models")
