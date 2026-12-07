"""Report figures (static PNG for the CNC 411 report), one look for all of them.

Colors: categorical hues in a fixed order (a layer always keeps its color),
one-hue blue ramp for magnitude, thin marks, recessive grid, no dual axes.
"""
from __future__ import annotations

from pathlib import Path
from typing import Sequence

import numpy as np

CATEGORICAL = ["#257de0", "#f47230", "#00b894", "#f2a600", "#ee7fac", "#008a17", "#6a4ce2", "#ec4647"]
BLUES = ["#ffffff", "#cce3fd", "#9dc8f7", "#6aabf1", "#338ced", "#2370cd", "#1757ac", "#0e3d7e"]
TEXT, MUTED, GRID = "#1f1f1f", "#6b6b6b", "#e6e6e6"


def _plt():
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    plt.rcParams.update({
        "font.size": 9, "axes.edgecolor": GRID, "axes.labelcolor": TEXT, "xtick.color": MUTED,
        "ytick.color": MUTED, "axes.titlesize": 10, "axes.titleweight": "bold", "axes.spines.top": False,
        "axes.spines.right": False, "axes.grid": True, "grid.color": GRID, "grid.linewidth": 0.6,
        "legend.frameon": False, "savefig.dpi": 200, "savefig.bbox": "tight",
    })
    return plt


def _blues():
    from matplotlib.colors import LinearSegmentedColormap
    return LinearSegmentedColormap.from_list("blue_ramp", BLUES)


def confusion_grid(mats: dict[str, tuple[int, int, int, int]], title: str, path: Path) -> None:
    """One small confusion matrix per layer (tp, fp, fn, tn), shares of the true class."""
    plt = _plt()
    n = len(mats)
    cols = min(4, n)
    rows = (n + cols - 1) // cols
    fig, axes = plt.subplots(rows, cols, figsize=(2.6 * cols, 2.5 * rows), squeeze=False)
    for ax in axes.flat[n:]:
        ax.axis("off")
    for ax, (name, (tp, fp, fn, tn)) in zip(axes.flat, mats.items()):
        m = np.array([[tn, fp], [fn, tp]], dtype=float)
        share = m / np.maximum(m.sum(axis=1, keepdims=True), 1)
        ax.imshow(share, cmap=_blues(), vmin=0, vmax=1)
        ax.grid(False)
        for (i, j), v in np.ndenumerate(m):
            ax.text(j, i, f"{int(v):,}\n{share[i, j]:.1%}", ha="center", va="center", fontsize=7.5,
                    color="white" if share[i, j] > 0.55 else TEXT)
        ax.set_xticks([0, 1], ["benign", "alert"])
        ax.set_yticks([0, 1], ["benign", "malicious"])
        ax.set_xlabel("predicted")
        ax.set_title(name, fontsize=9)
    fig.suptitle(title, fontsize=11, fontweight="bold", color=TEXT)
    fig.tight_layout()
    path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(path)
    plt.close(fig)


def pr_curves(curves: dict[str, tuple[np.ndarray, np.ndarray, tuple[float, float]]], title: str,
              path: Path, points: dict[str, tuple[float, float]] | None = None) -> None:
    """Precision-recall curve per model; a dot marks the frozen threshold. Rule layers are single points."""
    plt = _plt()
    fig, ax = plt.subplots(figsize=(5.2, 3.8))
    for k, (name, (rec, prec, op)) in enumerate(curves.items()):
        c = CATEGORICAL[k % len(CATEGORICAL)]
        ax.plot(rec, prec, color=c, lw=2, label=name)
        ax.plot([op[0]], [op[1]], "o", ms=8, color=c, mec="white", mew=2)
    for k, (name, (r, p)) in enumerate((points or {}).items(), start=len(curves)):
        ax.plot([r], [p], "D", ms=8, color=CATEGORICAL[k % len(CATEGORICAL)], mec="white", mew=2, label=name)
    ax.set_xlim(0, 1.02)
    ax.set_ylim(0, 1.02)
    ax.set_xlabel("recall")
    ax.set_ylabel("precision")
    ax.set_title(title)
    ax.legend(loc="lower left", fontsize=8)
    fig.savefig(path)
    plt.close(fig)


def recall_heatmap(rows: Sequence[str], cols: Sequence[str], values: np.ndarray, counts: Sequence[int],
                   title: str, path: Path) -> None:
    """Recall per attack family (rows) and layer (columns)."""
    plt = _plt()
    fig, ax = plt.subplots(figsize=(1.1 * len(cols) + 3.2, 0.36 * len(rows) + 1.4))
    ax.imshow(np.nan_to_num(values, nan=0.0), cmap=_blues(), vmin=0, vmax=1, aspect="auto")
    ax.grid(False)
    for (i, j), v in np.ndenumerate(values):
        if not np.isnan(v):
            ax.text(j, i, f"{v:.0%}", ha="center", va="center", fontsize=7.5, color="white" if v > 0.55 else TEXT)
    ax.set_xticks(range(len(cols)), cols, rotation=30, ha="right")
    ax.set_yticks(range(len(rows)), [f"{r} ({n:,})" for r, n in zip(rows, counts)])
    ax.set_title(title)
    fig.savefig(path)
    plt.close(fig)


def bar_importance(names: Sequence[str], values: Sequence[float], title: str, path: Path, xlabel: str) -> None:
    plt = _plt()
    fig, ax = plt.subplots(figsize=(5.6, 0.28 * len(names) + 1.0))
    y = np.arange(len(names))[::-1]
    ax.barh(y, values, color=CATEGORICAL[0], height=0.6)
    ax.set_yticks(y, names)
    ax.set_xlabel(xlabel)
    ax.set_title(title)
    ax.grid(axis="y", visible=False)
    fig.savefig(path)
    plt.close(fig)
