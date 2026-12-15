"""Concept-drift guard at scoring time (SRS E02-01, the CNC 411 stretch).

The models were trained on CIC-IDS2017 and UNSW-NB15. On an attack variant
they never saw (other timing, other encoding, another source) a model can be
confidently wrong. Before an ML detection is allowed to drive containment,
each scored flow is checked two ways:

* **near the threshold**: the score is within ``band`` of the frozen
  threshold, so a small change in the traffic would flip the verdict;
* **unseen pattern**: more than ``max_outside`` of its features fall outside
  the range seen in training (the 0.5th to 99.5th percentile of each feature
  on the ``train`` blocks, kept in ``meta.json`` as ``feature_bounds``).

Either one marks the detection ``uncertain``. An uncertain detection is still
shown to the analyst with its SHAP explanation, but SOAR never contains it
automatically (``soar/autonomy.py``): it waits for a human, which is the safe
fallback the SRS asks for instead of a misclassification or a false
containment.
"""
from __future__ import annotations

from typing import Any

import numpy as np

BAND = 0.05
MAX_OUTSIDE = 0.2
LOW_Q, HIGH_Q = 0.5, 99.5


def feature_bounds(X: np.ndarray, names: list[str]) -> dict[str, list[float]]:
    """Per-feature training range (0.5th and 99.5th percentile)."""
    if not len(X):
        return {}
    lo = np.percentile(X, LOW_Q, axis=0)
    hi = np.percentile(X, HIGH_Q, axis=0)
    return {n: [float(a), float(b)] for n, a, b in zip(names, lo, hi)}


def bounds_from_featureset(fs) -> dict[str, list[float]]:
    """Bounds from a feature set's own ``train`` blocks (for models trained before bounds were saved)."""
    return feature_bounds(fs.X[fs.mask("train")], fs.features)


def assess(row: np.ndarray, score: float, threshold: float, names: list[str],
           bounds: dict[str, list[float]] | None, *, band: float = BAND, max_outside: float = MAX_OUTSIDE
           ) -> dict[str, Any]:
    reasons: list[str] = []
    margin = float(score) - float(threshold)
    if abs(margin) < band:
        reasons.append("near_threshold")
    outside: list[str] = []
    if bounds:
        for n, v in zip(names, row):
            b = bounds.get(n)
            if b is not None and (v < b[0] or v > b[1]):
                outside.append(n)
        known = sum(1 for n in names if n in bounds)
        if known and len(outside) / known > max_outside:
            reasons.append("unseen_pattern")
    return {"uncertain": bool(reasons), "reasons": reasons, "margin": round(margin, 4),
            "outside_training_range": outside[:10], "outside_share": round(len(outside) / max(len(names), 1), 3)}
