"""Retune the frozen ML thresholds on your own labelled traffic.

The models were trained on public datasets, so each threshold is the best F1
point on *their* validation blocks. On a different network the score
distribution moves, and a threshold that caught almost everything there can
miss or over-alert here. This keeps the trained models as they are and moves
only the thresholds:

1. load the models from ``--models`` (default ``var/ml/models/pooled``);
2. score your feature file(s) (``ml features`` on traffic labelled with Red's
   step log), using the ``train`` and ``val`` blocks to pick each threshold by
   best F1, and the ``test`` blocks only to report the result;
3. write a new model folder (default ``var/ml/models/site``): the same model
   files with the new thresholds in ``meta.json``, plus the old ones, so the
   change can be compared and undone. The source folder is never changed.

    pandemonium-blue ml retune var/ml/features/range-run-01.npz
"""
from __future__ import annotations

import json
import shutil
import time
from pathlib import Path
from typing import Any

import numpy as np

from .features import FeatureSet
from .train import best_f1_threshold, load_model, model_scores

MIN_EACH = 20     # fewer attack or benign flows than this and the new threshold means nothing


def _metrics(y: np.ndarray, alert: np.ndarray) -> dict[str, Any]:
    tp = int((alert & (y == 1)).sum())
    fp = int((alert & (y == 0)).sum())
    fn = int((~alert & (y == 1)).sum())
    tn = int((~alert & (y == 0)).sum())
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": round(prec, 4), "recall": round(rec, 4),
            "f1": round(f1, 4)}


def retune(feature_files: list[str | Path], models_dir: str | Path, out_dir: str | Path) -> dict[str, Any]:
    src, out = Path(models_dir), Path(out_dir)
    if src.resolve() == out.resolve():
        raise ValueError("write the retuned thresholds to a new folder; the trained one stays as it is")
    meta = json.loads((src / "meta.json").read_text(encoding="utf-8"))
    sets = [FeatureSet.load(f) for f in feature_files]
    for fs in sets:
        if fs.features != meta["features"]:
            raise ValueError(f"{fs.dataset}: built with a different feature list than the models; "
                             "rebuild it with this version of `ml features`")
    tune = [~fs.mask("test") for fs in sets]
    test = [fs.mask("test") for fs in sets]
    X = np.vstack([fs.X[m] for fs, m in zip(sets, tune)])
    y = np.concatenate([fs.y[m] for fs, m in zip(sets, tune)]).astype(np.int64)
    Xt = np.vstack([fs.X[m] for fs, m in zip(sets, test)])
    yt = np.concatenate([fs.y[m] for fs, m in zip(sets, test)]).astype(np.int64)
    if int(y.sum()) < MIN_EACH or int((y == 0).sum()) < MIN_EACH:
        raise ValueError(f"need at least {MIN_EACH} attack and {MIN_EACH} benign flows outside the test blocks "
                         f"to retune; have {int(y.sum())} attack and {int((y == 0).sum())} benign")
    out.mkdir(parents=True, exist_ok=True)
    report: dict[str, Any] = {
        "retuned": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "from": src.as_posix(),
        "datasets": [{"name": fs.dataset, "file": Path(f).as_posix(), "tune_rows": int(m.sum()),
                      "test_rows": int(t.sum())} for fs, f, m, t in zip(sets, feature_files, tune, test)],
        "tune_rows": int(len(y)), "tune_attack": int(y.sum()), "test_rows": int(len(yt)), "test_attack": int(yt.sum()),
        "models": {},
    }
    new_meta = {**meta, "models": {}, "retuned": report}
    for name, info in meta["models"].items():
        model = load_model(name, src)
        s = model_scores(name, model, X)
        thr, f1 = best_f1_threshold(y, s)
        row: dict[str, Any] = {"old_threshold": info["threshold"], "threshold": thr,
                               "tune_old": _metrics(y, s >= info["threshold"]), "tune_new": _metrics(y, s >= thr)}
        if len(yt):
            st = model_scores(name, model, Xt)
            row["test_old"] = _metrics(yt, st >= info["threshold"])
            row["test_new"] = _metrics(yt, st >= thr)
        report["models"][name] = row
        shutil.copy2(src / info["file"], out / info["file"])
        new_meta["models"][name] = {**info, "threshold": thr, "trained_threshold": info["threshold"],
                                    "tune_f1": round(f1, 4)}
    (out / "meta.json").write_text(json.dumps(new_meta, indent=2) + "\n", encoding="utf-8")
    (out / "retune.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report
