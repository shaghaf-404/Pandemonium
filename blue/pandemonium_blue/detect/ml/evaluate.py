"""Score every detection layer on the same held-out flows (experiments E1 and E4).

The unit is one Zeek connection in a ``test`` block. Each layer marks it as
an alert or not:

* Sensor alerts: an ET Open (Suricata) or Zeek notice alert on the same flow.
* Sigma rules: any Blue rule detection whose evidence includes the flow.
* All rules: either of the two.
* RandomForest, XGBoost, Isolation Forest: score at or above the frozen threshold.
* Combined: all rules OR XGBoost.

Rules are never trained, so only the test blocks are used for them too: every
layer is scored on exactly the same rows. Incident level: a layer's alerts are
grouped by source host with a 15-minute gap; an incident is a true positive
when it holds at least one malicious flow. An attack episode (malicious flows
of one attack family from one source, same gap) counts as detected when any
of its flows raised an alert.
"""
from __future__ import annotations

import csv
import ipaddress
import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

import numpy as np

from . import plots
from .features import BLOCK_SEC, FeatureSet
from .train import best_f1_threshold, load_model, model_scores

MODEL_NAMES = {"rf": "RandomForest", "xgb": "XGBoost", "iforest": "Isolation Forest"}
#: Address ranges the dataset authors document as attacker hosts. Used only to
#: break down false positives (label noise), never to label or to detect.
KNOWN_ATTACKER_NETS = {"unsw": ["175.45.176.0/24"]}
INCIDENT_GAP = 900.0


def family(attack: str) -> str:
    return attack.split(":", 1)[0].strip()


def metrics(y: np.ndarray, pred: np.ndarray, hours: float) -> dict[str, Any]:
    y, pred = y.astype(bool), pred.astype(bool)
    tp, fp = int((pred & y).sum()), int((pred & ~y).sum())
    fn, tn = int((~pred & y).sum()), int((~pred & ~y).sum())
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": round(p, 4), "recall": round(r, 4),
            "f1": round(2 * p * r / (p + r), 4) if p + r else 0.0,
            "accuracy": round((tp + tn) / max(len(y), 1), 4), "fpr": round(fp / (fp + tn), 5) if fp + tn else 0.0,
            "fp_per_hour": round(fp / hours, 1) if hours else None}


def _groups(idx: np.ndarray, ts: np.ndarray, keys: np.ndarray, gap: float) -> list[np.ndarray]:
    """Split rows into runs per key, cutting where the time gap exceeds ``gap``."""
    out = []
    by_key: dict[Any, list[int]] = defaultdict(list)
    for i in idx[np.argsort(ts[idx], kind="stable")]:
        by_key[keys[i]].append(i)
    for rows in by_key.values():
        cur = [rows[0]]
        for a, b in zip(rows, rows[1:]):
            if ts[b] - ts[a] > gap:
                out.append(np.array(cur))
                cur = []
            cur.append(b)
        out.append(np.array(cur))
    return out


def incident_metrics(fs: FeatureSet, test: np.ndarray, alert: np.ndarray) -> dict[str, Any]:
    flagged = test[alert[test]]
    incidents = _groups(flagged, fs.ts, fs.src, INCIDENT_GAP) if len(flagged) else []
    tp_inc = sum(int(fs.y[g].any()) for g in incidents)
    mal = test[fs.y[test] == 1]
    fam = np.array([family(a) for a in fs.attack])
    keys = np.char.add(np.char.add(fam.astype(str), "|"), fs.src.astype(str))
    episodes = _groups(mal, fs.ts, keys, INCIDENT_GAP) if len(mal) else []
    found = sum(int(alert[g].any()) for g in episodes)
    return {"incidents": len(incidents), "incidents_tp": tp_inc, "incidents_fp": len(incidents) - tp_inc,
            "incident_precision": round(tp_inc / len(incidents), 4) if incidents else 0.0,
            "episodes": len(episodes), "episodes_detected": found,
            "episode_recall": round(found / len(episodes), 4) if episodes else 0.0}


def _in_nets(ips: np.ndarray, nets: list[str]) -> np.ndarray:
    parsed = [ipaddress.ip_network(n) for n in nets]
    cache: dict[str, bool] = {}

    def hit(ip: str) -> bool:
        if ip not in cache:
            try:
                a = ipaddress.ip_address(ip)
                cache[ip] = any(a in n for n in parsed)
            except ValueError:
                cache[ip] = False
        return cache[ip]
    return np.fromiter((hit(str(x)) for x in ips), dtype=bool, count=len(ips))


def flag_mask(fs: FeatureSet, flows: set[str]) -> np.ndarray:
    return np.fromiter((f in flows for f in fs.flow), dtype=bool, count=len(fs.flow))


def load_flagged(path: Path) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    if path.is_file():
        with path.open(encoding="utf-8") as fh:
            for line in fh:
                row = json.loads(line)
                out[row["detector"]] = set(row["flows"])
    return out


def _attacker_nets(key: str) -> list[str]:
    return next((v for k, v in KNOWN_ATTACKER_NETS.items() if key.startswith(k)), [])


def evaluate_dataset(key: str, fs: FeatureSet, models_dir: Path, detect_dir: Path, out: Path,
                     rule_titles: dict[str, str]) -> dict[str, Any]:
    meta = json.loads((models_dir / "meta.json").read_text(encoding="utf-8"))
    test = np.flatnonzero(fs.mask("test"))
    y = fs.y[test]
    hours = len(np.unique(((fs.ts[test] - fs.ts.min()) // BLOCK_SEC))) * BLOCK_SEC / 3600
    flagged = load_flagged(detect_dir / "flagged.jsonl")
    sigma_sets = {k: v for k, v in flagged.items() if k.startswith("sigma:")}
    sensor = flag_mask(fs, set().union(*[v for k, v in flagged.items() if k.startswith("sensor:")]))
    sigma = flag_mask(fs, set().union(*sigma_sets.values())) if sigma_sets else np.zeros(len(fs.y), bool)

    layers: dict[str, np.ndarray] = {"Sensor alerts (ET Open, Zeek)": sensor, "Sigma rules (Blue)": sigma,
                                     "All rules": sensor | sigma}
    curves, ml_scores = {}, {}
    for name, info in meta["models"].items():
        model = load_model(name, models_dir)
        score = model_scores(name, model, fs.X).astype(np.float64)
        ml_scores[name] = score
        layers[MODEL_NAMES[name]] = score >= info["threshold"]
        from sklearn.metrics import precision_recall_curve
        prec, rec, _ = precision_recall_curve(y, score[test])
        op = metrics(y, layers[MODEL_NAMES[name]][test], hours)
        curves[MODEL_NAMES[name]] = (rec, prec, (op["recall"], op["precision"]))
    if "xgb" in meta["models"]:
        layers["Combined (all rules OR XGBoost)"] = layers["All rules"] | layers["XGBoost"]

    nets = _attacker_nets(key)
    attacker = (_in_nets(fs.src, nets) | _in_nets(fs.dst, nets)) if nets else np.zeros(len(fs.y), bool)
    rows = []
    for name, alert in layers.items():
        m = metrics(y, alert[test], hours)
        m.update(incident_metrics(fs, test, alert))
        if nets:
            m["fp_touching_attacker_net"] = int((alert[test] & (y == 0) & attacker[test]).sum())
            # Sensitivity check: every flow to or from the attacker hosts counted as malicious.
            alt = metrics(y | attacker[test], alert[test], hours)
            m.update({f"{k}_attacker_relabel": alt[k] for k in ("precision", "recall", "f1", "fp")})
        rows.append({"dataset": key, "layer": name, **m})

    fam = np.array([family(a) for a in fs.attack[test]])
    families = [f for f, _ in Counter(fam[y == 1].tolist()).most_common()]
    heat = np.full((len(families), len(layers)), np.nan)
    fam_rows = []
    for i, f in enumerate(families):
        sel = (fam == f) & (y == 1)
        for j, (name, alert) in enumerate(layers.items()):
            heat[i, j] = alert[test][sel].mean()
            fam_rows.append({"dataset": key, "attack_family": f, "flows": int(sel.sum()), "layer": name,
                             "recall": round(float(heat[i, j]), 4)})

    # Per-rule precision on the whole capture (rules are not trained, so all blocks count).
    per_rule = []
    for det, flows in sorted(sigma_sets.items()):
        mask = flag_mask(fs, flows)
        if not mask.any():
            continue
        r = {"dataset": key, "rule_id": det.split(":", 1)[1], "title": rule_titles.get(det.split(":", 1)[1], det),
             "flows": int(mask.sum()), "malicious": int(fs.y[mask].sum()), "benign": int((fs.y[mask] == 0).sum())}
        r["precision"] = round(r["malicious"] / r["flows"], 4)
        if nets:
            r["benign_touching_attacker_net"] = int((mask & (fs.y == 0) & attacker).sum())
        per_rule.append(r)

    figs = out / "figures"
    names = [n for n in layers if n in ("All rules", "XGBoost", "RandomForest", "Isolation Forest",
                                        "Combined (all rules OR XGBoost)")]
    plots.confusion_grid({n: tuple(next(r for r in rows if r["layer"] == n)[k] for k in ("tp", "fp", "fn", "tn"))
                          for n in names}, f"{fs.dataset}: test blocks, per flow", figs / f"confusion_{key}.png")
    rule_points = {n: (next(r for r in rows if r["layer"] == n)["recall"],
                       next(r for r in rows if r["layer"] == n)["precision"]) for n in ("All rules",)}
    plots.pr_curves(curves, f"{fs.dataset}: precision and recall on test blocks", figs / f"pr_{key}.png",
                    points=rule_points)
    if families:
        plots.recall_heatmap(families, list(layers), heat, [int(((fam == f) & (y == 1)).sum()) for f in families],
                             f"{fs.dataset}: recall per attack family", figs / f"recall_by_family_{key}.png")
    return {"rows": rows, "families": fam_rows, "per_rule": per_rule, "scores": ml_scores, "layers": layers,
            "test_hours": round(hours, 2)}


def psi(a: np.ndarray, b: np.ndarray, bins: int = 10) -> float:
    """Population Stability Index of b against a, on a's quantile bins."""
    edges = np.unique(np.quantile(a, np.linspace(0, 1, bins + 1)))
    if len(edges) < 3:
        # Too few distinct values for quantile bins (flags, ports): compare value frequencies.
        values = np.unique(np.concatenate([a, b]))
        pa = np.array([(a == v).mean() for v in values])
        pb = np.array([(b == v).mean() for v in values])
        if len(values) > 2 * bins:  # a nearly constant feature with a long tail
            edges = np.r_[-np.inf, np.unique(np.quantile(np.concatenate([a, b]), np.linspace(0, 1, bins + 1)))[1:-1], np.inf]
            pa = np.histogram(a, edges)[0] / len(a)
            pb = np.histogram(b, edges)[0] / len(b)
    else:
        edges[0], edges[-1] = -np.inf, np.inf
        pa = np.histogram(a, edges)[0] / len(a)
        pb = np.histogram(b, edges)[0] / len(b)
    pa, pb = np.clip(pa, 1e-4, None), np.clip(pb, 1e-4, None)
    return float(np.sum((pb - pa) * np.log(pb / pa)))


def cross_dataset(sets: dict[str, FeatureSet], cross_dirs: dict[str, Path]) -> list[dict[str, Any]]:
    """E4: a model trained on one dataset, tested on the other dataset's test blocks."""
    rows = []
    for train_key, mdir in cross_dirs.items():
        meta = json.loads((mdir / "meta.json").read_text(encoding="utf-8"))
        for name, info in meta["models"].items():
            model = load_model(name, mdir)
            for test_key, fs in sets.items():
                test = fs.mask("test")
                score = model_scores(name, model, fs.X[test])
                hours = test.sum() and len(np.unique((fs.ts[test] - fs.ts.min()) // BLOCK_SEC)) * BLOCK_SEC / 3600
                m = metrics(fs.y[test], score >= info["threshold"], hours)
                # What the model could do with a threshold re-tuned on the target's own val blocks.
                val = fs.mask("val")
                thr, _ = best_f1_threshold(fs.y[val], model_scores(name, model, fs.X[val]))
                tuned = metrics(fs.y[test], score >= thr, hours)
                rows.append({"train": train_key, "test": test_key, "model": MODEL_NAMES[name],
                             "same_dataset": train_key == test_key, **m, "f1_retuned_threshold": tuned["f1"],
                             "recall_retuned_threshold": tuned["recall"]})
    return rows


def drift_table(sets: dict[str, FeatureSet], features: list[str], top: list[str]) -> list[dict[str, Any]]:
    keys = list(sets)
    rows = []
    for f in top:
        j = features.index(f)
        row = {"feature": f}
        for a in keys:
            for b in keys:
                if a < b:
                    row[f"psi_{a}_vs_{b}"] = round(psi(sets[a].X[sets[a].mask('train'), j],
                                                       sets[b].X[sets[b].mask('train'), j]), 3)
        for k in keys:
            row[f"psi_{k}_train_vs_test"] = round(psi(sets[k].X[sets[k].mask('train'), j],
                                                      sets[k].X[sets[k].mask('test'), j]), 3)
        rows.append(row)
    return rows


def write_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    keys: list[str] = []
    for r in rows:
        keys.extend(k for k in r if k not in keys)
    with path.open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=keys)
        w.writeheader()
        w.writerows(rows)
