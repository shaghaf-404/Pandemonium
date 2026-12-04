"""Scoring: confusion matrix and response times (MTTD, MTTC, MTTR).

These are the headline numbers in the CNC 411 report, so they live in code
and are rebuilt the same way on every run.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime


@dataclass
class ConfusionMatrix:
    tp: int = 0
    fp: int = 0
    tn: int = 0
    fn: int = 0

    def add(self, predicted: bool, actual: bool) -> None:
        if predicted and actual:
            self.tp += 1
        elif predicted and not actual:
            self.fp += 1
        elif not predicted and actual:
            self.fn += 1
        else:
            self.tn += 1

    @staticmethod
    def _ratio(num: int, den: int) -> float:
        return num / den if den else 0.0

    @property
    def precision(self) -> float:
        return self._ratio(self.tp, self.tp + self.fp)

    @property
    def recall(self) -> float:
        return self._ratio(self.tp, self.tp + self.fn)

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if (p + r) else 0.0

    @property
    def accuracy(self) -> float:
        return self._ratio(self.tp + self.tn, self.tp + self.tn + self.fp + self.fn)

    @property
    def fpr(self) -> float:
        return self._ratio(self.fp, self.fp + self.tn)

    def as_dict(self) -> dict[str, float]:
        return {
            "tp": self.tp, "fp": self.fp, "tn": self.tn, "fn": self.fn,
            "precision": self.precision, "recall": self.recall, "f1": self.f1,
            "accuracy": self.accuracy, "fpr": self.fpr,
        }


def _parse(ts: str | None) -> datetime | None:
    if not ts:
        return None
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def _seconds(start: str | None, end: str | None) -> float | None:
    a, b = _parse(start), _parse(end)
    if a is None or b is None:
        return None
    delta = (b - a).total_seconds()
    if delta < 0:
        raise ValueError(f"end {end} is before start {start}")
    return delta


def durations(
    t_attack_start: str | None,
    t_detect: str | None,
    t_contain: str | None = None,
    t_recover: str | None = None,
) -> dict[str, float | None]:
    """MTTD, MTTC and MTTR in seconds for one incident. Missing stages give None."""
    return {
        "mttd_sec": _seconds(t_attack_start, t_detect),
        "mttc_sec": _seconds(t_detect, t_contain),
        "mttr_sec": _seconds(t_contain, t_recover),
    }
