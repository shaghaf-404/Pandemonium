"""A small bank of real test-block flows for the console's ML lab.

The feature files are hundreds of megabytes, far too big to open on every
page view, so ``console samples`` copies a few hundred held-out test flows
per dataset into ``var/console/ml-samples.npz``: some from every attack
family, some benign, and the flows XGBoost got wrong (missed attacks and
false alarms), since those are the ones worth looking at. The lab then
scores them live with the pooled models and their frozen thresholds, and
lets an analyst change feature values and score again.

Nothing here is synthetic: every row is a flow from the replayed public
datasets, with its ground-truth label.
"""
from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Any

from ..replay.compose import BLUE_DIR

VAR = BLUE_DIR / "var"
FEATURES = VAR / "ml" / "features"
MODELS = VAR / "ml" / "models" / "pooled"
BANK = VAR / "console" / "ml-samples.npz"
DATASETS = ("cic-friday", "unsw-0122")
MODEL_NAMES = {"xgb": "XGBoost", "rf": "RandomForest", "iforest": "Isolation Forest"}
SEED = 411

_lock = threading.Lock()
_cache: dict[str, Any] = {}


def family(attack: str) -> str:
    return "benign" if attack in ("", "benign", "BENIGN") else attack.split(":")[0].strip()


def build(per_family: int = 40, benign: int = 160, edge: int = 40, out: Path = BANK,
          features: Path = FEATURES, models: Path = MODELS) -> dict[str, Any]:
    """Write the sample bank. Returns counts per dataset."""
    import numpy as np

    from ..detect.ml.features import FeatureSet
    from ..detect.ml.train import load_model, model_scores

    meta = json.loads((models / "meta.json").read_text(encoding="utf-8"))
    xgb = load_model("xgb", models)
    thr = float(meta["models"]["xgb"]["threshold"])
    rng = np.random.default_rng(SEED)
    parts: dict[str, list] = {k: [] for k in ("X", "y", "attack", "src", "dst", "event_id", "ts", "dataset", "why")}
    counts = {}
    for ds in DATASETS:
        path = features / f"{ds}.npz"
        if not path.is_file():
            continue
        fs = FeatureSet.load(path)
        test = np.where(fs.mask("test"))[0]
        score = model_scores("xgb", xgb, fs.X[test])
        alert = score >= thr
        y = fs.y[test].astype(bool)
        fam = np.array([family(str(a)) for a in fs.attack[test]])
        chosen: dict[int, str] = {}

        def take(mask, n: int, why: str) -> None:
            idx = np.where(mask)[0]
            idx = [i for i in idx if int(i) not in chosen]
            if len(idx) > n:
                idx = rng.choice(idx, n, replace=False)
            for i in idx:
                chosen[int(i)] = why

        take(y & ~alert, edge, "missed by XGBoost")
        take(~y & alert, edge, "false alarm by XGBoost")
        for f in sorted(set(fam[y])):
            take(y & (fam == f), per_family, f"{f} sample")
        take(~y & ~alert, benign, "benign sample")
        rows = sorted(chosen)
        sel = test[rows]
        parts["X"].append(fs.X[sel])
        parts["y"].append(fs.y[sel])
        parts["attack"].append(fs.attack[sel].astype(str))
        parts["src"].append(fs.src[sel].astype(str))
        parts["dst"].append(fs.dst[sel].astype(str))
        parts["event_id"].append(fs.event_id[sel].astype(str))
        parts["ts"].append(fs.ts[sel])
        parts["dataset"].append(np.array([ds] * len(sel)))
        parts["why"].append(np.array([chosen[i] for i in rows]))
        counts[ds] = {"rows": len(sel), "malicious": int(fs.y[sel].sum()), "test_rows": int(len(test))}
        feature_names = fs.features
        del fs
    if not counts:
        raise FileNotFoundError(f"no feature files in {features}; run `pandemonium-blue ml features` first")
    out.parent.mkdir(parents=True, exist_ok=True)
    np.savez_compressed(out, features=np.array(feature_names), **{k: np.concatenate(v) for k, v in parts.items()})
    return counts


# --------------------------------------------------------------------- serving


def available() -> tuple[bool, str]:
    if not BANK.is_file():
        return False, "pandemonium-blue console samples"
    if not (MODELS / "meta.json").is_file():
        return False, "pandemonium-blue ml train"
    try:
        import numpy  # noqa: F401
        import xgboost  # noqa: F401
        import sklearn  # noqa: F401
    except ImportError:
        return False, 'pip install -e ".[ml]"'
    return True, ""


def _load() -> dict[str, Any]:
    """Bank, models and the bank's scores, loaded once per file version."""
    import numpy as np

    from ..detect.ml.train import load_model, model_scores

    key = (BANK.stat().st_mtime_ns, (MODELS / "meta.json").stat().st_mtime_ns)
    with _lock:
        if _cache.get("key") == key:
            return _cache["data"]
        z = np.load(BANK, allow_pickle=False)
        bank = {k: z[k] for k in z.files}
        meta = json.loads((MODELS / "meta.json").read_text(encoding="utf-8"))
        models, thresholds = {}, {}
        for name in MODEL_NAMES:
            if name in meta.get("models", {}):
                models[name] = load_model(name, MODELS)
                thresholds[name] = float(meta["models"][name]["threshold"])
        scores = {n: model_scores(n, m, bank["X"]) for n, m in models.items()}
        data = {"bank": bank, "features": [str(f) for f in bank["features"]], "models": models,
                "thresholds": thresholds, "scores": scores, "meta": meta}
        _cache.update(key=key, data=data)
        return data


def outcome(label: int, alert: bool) -> str:
    if label and alert:
        return "caught"
    if label:
        return "missed"
    return "false alarm" if alert else "passed clean"


def rows(dataset: str | None = None, fam: str | None = None, result: str | None = None) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    d = _load()
    b, out = d["bank"], []
    for i in range(len(b["y"])):
        ds = str(b["dataset"][i])
        if dataset and ds != dataset:
            continue
        f = family(str(b["attack"][i]))
        if fam and f != fam:
            continue
        sc = {n: float(d["scores"][n][i]) for n in d["models"]}
        res = outcome(int(b["y"][i]), sc.get("xgb", 0) >= d["thresholds"].get("xgb", 1))
        if result and res != result:
            continue
        out.append({"i": i, "dataset": ds, "label": int(b["y"][i]), "attack": str(b["attack"][i]), "family": f,
                    "src": str(b["src"][i]), "dst": str(b["dst"][i]), "event_id": str(b["event_id"][i]),
                    "why": str(b["why"][i]), "scores": sc, "result": res})
    return out, d


def families() -> dict[str, list[str]]:
    d = _load()
    out: dict[str, set[str]] = {}
    for ds, a in zip(d["bank"]["dataset"], d["bank"]["attack"]):
        out.setdefault(str(ds), set()).add(family(str(a)))
    return {k: sorted(v) for k, v in out.items()}


def score_row(x, d: dict[str, Any] | None = None) -> dict[str, Any]:
    """Scores, verdicts and XGBoost SHAP for one feature vector."""
    import numpy as np

    from ..detect.ml.shap_explain import shap_values
    from ..detect.ml.train import model_scores

    d = d or _load()
    X = np.asarray(x, dtype=np.float32).reshape(1, -1)
    res = {}
    for n, m in d["models"].items():
        s = float(model_scores(n, m, X)[0])
        res[n] = {"score": s, "threshold": d["thresholds"][n], "alert": s >= d["thresholds"][n]}
    shap = []
    if "xgb" in d["models"]:
        sv = shap_values(d["models"]["xgb"], X)[0]
        order = np.argsort(-np.abs(sv))
        shap = [{"feature": d["features"][j], "value": float(X[0, j]), "shap": float(sv[j]), "j": int(j)} for j in order]
    return {"models": res, "shap": shap}


def sample(i: int) -> tuple[dict[str, Any], dict[str, Any]]:
    d = _load()
    b = d["bank"]
    if not 0 <= i < len(b["y"]):
        raise IndexError(i)
    info = {"i": i, "dataset": str(b["dataset"][i]), "label": int(b["y"][i]), "attack": str(b["attack"][i]),
            "family": family(str(b["attack"][i])), "src": str(b["src"][i]), "dst": str(b["dst"][i]),
            "event_id": str(b["event_id"][i]), "why": str(b["why"][i]), "ts": float(b["ts"][i]),
            "x": [float(v) for v in b["X"][i]]}
    return info, d
