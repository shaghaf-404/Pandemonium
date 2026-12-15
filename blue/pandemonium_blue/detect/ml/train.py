"""Train the three flow models: RandomForest, XGBoost and Isolation Forest.

* RandomForest: the supervised baseline.
* XGBoost: the best-accuracy candidate, and the model SHAP explains per alert.
* Isolation Forest: unsupervised, fitted on benign training flows only, so it
  can flag attacks it never saw (its score is how anomalous a flow is).

Training uses only the ``train`` blocks of each dataset; each model's alert
threshold is the one with the best F1 on the ``val`` blocks, and it is frozen
before anything touches the ``test`` blocks (``evaluate.py``).

When several datasets are pooled, each dataset gets the same total weight, so
CIC-IDS2017 Friday (about a million flows) does not drown UNSW-NB15 (40,000).

    pandemonium-blue ml train var/ml/features/cic-friday.npz var/ml/features/unsw-0122.npz --out var/ml/models/pooled
"""
from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path
from typing import Any

import numpy as np

from .drift import feature_bounds
from .features import FeatureSet

SEED = 411
MODELS = ("rf", "xgb", "iforest")
#: Cap on training rows per dataset (stratified), so training fits a 16 GB laptop.
MAX_TRAIN_ROWS = 400_000


def _stratified_cap(y: np.ndarray, idx: np.ndarray, cap: int, rng: np.random.Generator) -> np.ndarray:
    if len(idx) <= cap:
        return idx
    out = []
    for cls in (0, 1):
        members = idx[y[idx] == cls]
        take = int(round(cap * len(members) / len(idx)))
        out.append(rng.choice(members, size=min(take, len(members)), replace=False))
    return np.sort(np.concatenate(out))


def pooled(sets: list[FeatureSet], split: str, *, cap: int | None = None, seed: int = SEED
           ) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """X, y and per-row weight (each dataset sums to 1) for one split of several datasets."""
    rng = np.random.default_rng(seed)
    xs, ys, ws = [], [], []
    for fs in sets:
        idx = np.flatnonzero(fs.mask(split))
        if cap:
            idx = _stratified_cap(fs.y, idx, cap, rng)
        if len(idx) == 0:
            continue
        xs.append(fs.X[idx])
        ys.append(fs.y[idx])
        ws.append(np.full(len(idx), 1.0 / len(idx), dtype=np.float64))
    X, y, w = np.vstack(xs), np.concatenate(ys), np.concatenate(ws)
    return X, y, w * (len(w) / w.sum())


def best_f1_threshold(y: np.ndarray, score: np.ndarray) -> tuple[float, float]:
    """Threshold on ``score`` with the best F1 (ties go to the higher threshold)."""
    order = np.argsort(-score, kind="stable")
    s, t = score[order], y[order].astype(np.int64)
    tp = np.cumsum(t)
    fp = np.cumsum(1 - t)
    pos = t.sum()
    if pos == 0:
        return float(s.max() + 1e-9), 0.0
    last = np.r_[np.flatnonzero(np.diff(s) != 0), len(s) - 1]  # cut only between distinct scores
    prec = tp[last] / (tp[last] + fp[last])
    rec = tp[last] / pos
    denom = prec + rec
    f1 = np.divide(2 * prec * rec, denom, out=np.zeros_like(denom, dtype=np.float64), where=denom > 0)
    best = int(np.argmax(f1))
    return float(s[last[best]]), float(f1[best])


SWEEP = (0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9)


def threshold_sweep(y: np.ndarray, score: np.ndarray, thresholds=SWEEP) -> list[dict[str, float]]:
    """Precision, recall, F1 and FPR on the validation rows at fixed thresholds (alert when score >= t)."""
    y = y.astype(bool)
    out = []
    for t in thresholds:
        hit = score >= t
        tp, fp = int((hit & y).sum()), int((hit & ~y).sum())
        fn, tn = int((~hit & y).sum()), int((~hit & ~y).sum())
        p = tp / (tp + fp) if tp + fp else 0.0
        r = tp / (tp + fn) if tp + fn else 0.0
        out.append({"threshold": t, "precision": round(p, 4), "recall": round(r, 4),
                    "f1": round(2 * p * r / (p + r), 4) if p + r else 0.0,
                    "fpr": round(fp / (fp + tn), 5) if fp + tn else 0.0, "tp": tp, "fp": fp, "fn": fn, "tn": tn})
    return out


def model_scores(name: str, model: Any, X: np.ndarray) -> np.ndarray:
    if name == "iforest":
        return -model.score_samples(X)
    return model.predict_proba(X)[:, 1]


def _fit_rf(X, y, w, Xv=None, yv=None, step: int = 20, total: int = 200):
    """RandomForest grown ``step`` trees at a time, printing val F1 after each step."""
    from sklearn.ensemble import RandomForestClassifier
    m = RandomForestClassifier(n_estimators=step, max_depth=24, min_samples_leaf=2, max_features="sqrt",
                               n_jobs=-1, random_state=SEED, warm_start=True)
    started = time.time()
    for n in range(step, total + 1, step):
        m.set_params(n_estimators=n)
        m.fit(X, y, sample_weight=w)
        msg = f"    rf  trees {n:>3}/{total}"
        if Xv is not None:
            _, f1 = best_f1_threshold(yv, m.predict_proba(Xv)[:, 1])
            msg += f"  val F1 {f1:.4f}"
        print(f"{msg}  ({time.time() - started:.0f} s)", flush=True)
    return m


def _fit_xgb(X, y, w, Xv, yv, wv):
    from xgboost import XGBClassifier
    m = XGBClassifier(n_estimators=600, max_depth=8, learning_rate=0.08, subsample=0.8, colsample_bytree=0.8,
                      min_child_weight=1.0, tree_method="hist", eval_metric="aucpr", early_stopping_rounds=40,
                      n_jobs=-1, random_state=SEED)
    print("    xgb round  validation aucpr (stops after 40 rounds without improvement)", flush=True)
    m.fit(X, y, sample_weight=w, eval_set=[(Xv, yv)], sample_weight_eval_set=[wv], verbose=10)
    best = int(getattr(m, "best_iteration", 0) or 0)
    stopped = m.get_booster().num_boosted_rounds()
    why = "early stop" if stopped < 600 else "hit the 600-round cap"
    print(f"    xgb {why} at round {stopped}; keeping round {best} (aucpr {m.best_score:.4f})", flush=True)
    return m


def _fit_iforest(X, y, w):
    from sklearn.ensemble import IsolationForest
    benign = X[y == 0]
    m = IsolationForest(n_estimators=300, max_samples=min(4096, len(benign)), contamination="auto",
                        n_jobs=-1, random_state=SEED)
    print(f"    iforest fitting {m.n_estimators} trees on {len(benign):,} benign rows", flush=True)
    m.fit(benign)
    return m


def save_model(name: str, model: Any, out: Path) -> str:
    if name == "xgb":
        path = out / "xgb.json"
        model.save_model(path)
    else:
        import joblib
        path = out / f"{name}.joblib"
        joblib.dump(model, path, compress=3)
    return path.name


def load_model(name: str, out: Path) -> Any:
    if name == "xgb":
        from xgboost import XGBClassifier
        m = XGBClassifier()
        m.load_model(out / "xgb.json")
        return m
    import joblib
    return joblib.load(out / f"{name}.joblib")  # our own file, written by save_model


def _digest(fs: FeatureSet) -> str:
    h = hashlib.sha256()
    h.update(fs.X[: min(len(fs.X), 50_000)].tobytes())
    h.update(fs.y.tobytes())
    return h.hexdigest()[:16]


def train(feature_files: list[str | Path], out_dir: str | Path, *, models: tuple[str, ...] = MODELS,
          cap: int = MAX_TRAIN_ROWS) -> dict[str, Any]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    sets = [FeatureSet.load(f) for f in feature_files]
    feats = sets[0].features
    if any(fs.features != feats for fs in sets):
        raise ValueError("feature files were built with different feature lists; rebuild them")
    X, y, w = pooled(sets, "train", cap=cap)
    Xv, yv, wv = pooled(sets, "val")
    meta: dict[str, Any] = {
        "trained": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "seed": SEED,
        "datasets": [{"name": fs.dataset, "file": Path(f).as_posix(), "digest": _digest(fs),
                      "train_rows": int(fs.mask("train").sum()), "val_rows": int(fs.mask("val").sum()),
                      "test_rows": int(fs.mask("test").sum())} for fs, f in zip(sets, feature_files)],
        "features": feats, "train_rows_used": int(len(y)), "train_malicious": int(y.sum()),
        "val_rows": int(len(yv)), "val_malicious": int(yv.sum()), "models": {},
        # Training range of each feature, for the drift guard at scoring time (drift.py, SRS E02-01).
        "feature_bounds": feature_bounds(X, feats),
    }
    print(f"  {len(y):,} training rows ({int(y.sum()):,} malicious), {len(yv):,} validation rows "
          f"({int(yv.sum()):,} malicious), {X.shape[1]} features", flush=True)
    for name in models:
        started = time.time()
        print(f"  [{name}] training", flush=True)
        if name == "rf":
            model = _fit_rf(X, y, w, Xv, yv)
        elif name == "xgb":
            model = _fit_xgb(X, y, w, Xv, yv, wv)
        elif name == "iforest":
            model = _fit_iforest(X, y, w)
        else:
            raise ValueError(f"unknown model {name!r}")
        sv = model_scores(name, model, Xv)
        thr, f1 = best_f1_threshold(yv, sv)
        meta["models"][name] = {"file": save_model(name, model, out), "threshold": thr, "val_f1": round(f1, 4),
                                "fit_seconds": round(time.time() - started, 1),
                                "threshold_sweep": threshold_sweep(yv, sv)}
        if name == "xgb":
            meta["models"][name]["best_iteration"] = int(getattr(model, "best_iteration", 0) or 0)
        print(f"  {name}: val F1 {f1:.4f} at threshold {thr:.4f} ({time.time() - started:.0f} s)", flush=True)
    (out / "meta.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    return meta
