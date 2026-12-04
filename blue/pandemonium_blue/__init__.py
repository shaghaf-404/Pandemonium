"""Pandemonium Blue: the vendor-neutral SOC pipeline (CNC 411).

Collect, normalize, detect and explain, triage, approve and contain, then
verify and report. Collection, normalization, labeling and the metrics exist
so far; the other stages are empty packages that later phases fill in.
"""
from __future__ import annotations

from .events import PROVENANCE, SENSORS, BlueEvent, make_event_id
from .metrics import ConfusionMatrix, durations

__all__ = [
    "BlueEvent",
    "make_event_id",
    "SENSORS",
    "PROVENANCE",
    "ConfusionMatrix",
    "durations",
]

__version__ = "0.1.0"
