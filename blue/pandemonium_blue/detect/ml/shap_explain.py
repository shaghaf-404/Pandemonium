"""SHAP explanations for the ML layer.

Every flow XGBoost alerts on becomes a detection with its top 5 SHAP
features (the feature, its value on this flow, and how far it pushed the
score), which is what the approval UI shows next to the alert. Exact
TreeSHAP comes from XGBoost itself (``pred_contribs``), so it is fast enough
for every alert; the ``shap`` package draws the global summary.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import numpy as np

from ..sigma import iso_ts
from .features import FeatureSet

TOP_K = 5


def shap_values(model: Any, X: np.ndarray) -> np.ndarray:
    """Per-row SHAP values in log-odds (last column, the bias, dropped)."""
    import xgboost as xgb
    booster = model.get_booster()
    contribs = booster.predict(xgb.DMatrix(X, feature_names=None), pred_contribs=True)
    return contribs[:, :-1]


def top_features(values: np.ndarray, row: np.ndarray, names: list[str], k: int = TOP_K) -> list[dict[str, Any]]:
    order = np.argsort(-np.abs(values))[:k]
    return [{"feature": names[j], "value": round(float(row[j]), 4), "shap": round(float(values[j]), 4)} for j in order]


def ml_detections(fs: FeatureSet, model: Any, threshold: float, rows: np.ndarray, *, model_name: str = "xgb",
                  batch: int = 20_000, bounds: dict[str, list[float]] | None = None) -> list[dict[str, Any]]:
    """Detection records for the given rows that score at or above the threshold.

    Each carries ``explanation.uncertainty`` from the drift guard (``drift.py``):
    a detection near the threshold or on a pattern unlike the training data is
    marked uncertain, and SOAR then waits for a human.
    """
    from .drift import assess
    out = []
    for start in range(0, len(rows), batch):
        idx = rows[start:start + batch]
        score = model.predict_proba(fs.X[idx])[:, 1]
        hit = idx[score >= threshold]
        if not len(hit):
            continue
        sv = shap_values(model, fs.X[hit])
        hit_scores = score[score >= threshold]
        for n, i in enumerate(hit):
            det_id = "det-" + hashlib.sha256(f"ml:{model_name}|{fs.event_id[i]}".encode()).hexdigest()[:16]
            out.append({
                "detection_id": det_id, "layer": "ml", "detector": f"ml:{model_name}", "rule_id": None,
                "rule_title": "XGBoost flow model", "severity": "high" if hit_scores[n] >= 0.9 else "medium",
                "mitre_techniques": [], "tactics": [], "timestamp": iso_ts(float(fs.ts[i])),
                "t_detect": iso_ts(float(fs.ts[i])), "exercise_run_id": None, "dataset": fs.dataset,
                "source": {"ip": str(fs.src[i])}, "destination": {"ip": str(fs.dst[i])}, "asset_id": None,
                "event_ids": [str(fs.event_id[i])], "evidence_count": 1,
                "explanation": {"kind": "ml", "model": model_name, "score": round(float(hit_scores[n]), 4),
                                "threshold": round(float(threshold), 4),
                                "top_features": top_features(sv[n], fs.X[i], fs.features),
                                "uncertainty": assess(fs.X[i], float(hit_scores[n]), threshold, fs.features, bounds)},
            })
    return out


def global_importance(model: Any, X: np.ndarray, names: list[str], top: int = 20) -> list[tuple[str, float]]:
    sv = shap_values(model, X)
    mean = np.abs(sv).mean(axis=0)
    order = np.argsort(-mean)[:top]
    return [(names[j], float(mean[j])) for j in order]


def beeswarm(model: Any, X: np.ndarray, names: list[str], path: Path, title: str) -> None:
    """The shap package's summary plot (one dot per flow and feature)."""
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    import shap
    sv = shap_values(model, X)
    shap.summary_plot(sv, X, feature_names=names, max_display=15, show=False, plot_size=(7.5, 5.5))
    plt.title(title, fontsize=10, fontweight="bold")
    path.parent.mkdir(parents=True, exist_ok=True)
    plt.savefig(path, dpi=200, bbox_inches="tight")
    plt.close("all")


def example_markdown(fs: FeatureSet, det: dict[str, Any], attack: str) -> str:
    e = det["explanation"]
    lines = [f"**{attack}** flow {det['source']['ip']} -> {det['destination']['ip']} at {det['timestamp']}: "
             f"score {e['score']} (threshold {e['threshold']}).", "",
             "| feature | value on this flow | SHAP (log-odds) |", "|---|---:|---:|"]
    lines += [f"| `{t['feature']}` | {t['value']:g} | {t['shap']:+.3f} |" for t in e["top_features"]]
    return "\n".join(lines)


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        for r in rows:
            fh.write(json.dumps(r, sort_keys=True) + "\n")
