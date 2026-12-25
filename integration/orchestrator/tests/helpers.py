"""Synthetic fixtures and assertions shared by the E08 tests."""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
FIXTURE = Path(__file__).resolve().parent / "fixtures" / "demo-rounds.json"


def load_fixture() -> dict:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def incident(run_id: str, incident_id: str, t_detect: str, *, contained: bool = True) -> dict:
    record = {
        "incident_id": incident_id,
        "exercise_run_id": run_id,
        "asset_id": "WEB-01",
        "finding_ids": ["find-1a2b3c4d"],
        "detected": True,
        "provenance": "verified",
        "severity": "high",
        "detection_layers": ["rule"],
        "summary": "synthetic E08 incident",
        "evidence_event_ids": ["synthetic-blue-event-e08"],
        "mitre_techniques": ["T1190"],
        "t_attack_start": "2026-12-23T15:00:00Z",
        "t_detect": t_detect,
        "t_approve": "2026-12-23T15:01:00Z",
        "t_contain": "2026-12-23T15:02:00Z",
        "t_recover": "2026-12-23T15:05:00Z",
        "containment_action": "isolate_host_core",
        "approved_by": ["synthetic-analyst"],
        "residual_status": "contained" if contained else "partially_contained",
    }
    return record


def finding(run_id: str, finding_id: str = "find-1a2b3c4d") -> dict:
    return {
        "finding_id": finding_id,
        "exercise_run_id": run_id,
        "target_asset": "WEB-01",
        "title": "synthetic E08 finding",
        "exploit_status": "verified",
        "cwe_id": "CWE-284",
        "stride_category": "Elevation of Privilege",
        "mitre_technique_id": "T1190",
        "provenance": "verified",
        "confirmation": "exploit",
        "verification_state": "verified",
        "verified_poc": "synthetic E08 proof",
        "chain": [
            {
                "order": 1,
                "target": "WEB-01",
                "technique": "T1190",
                "description": "synthetic step",
                "evidence": "synthetic-red-step-e08",
                "t_start": "2026-12-23T15:00:00Z",
                "t_end": "2026-12-23T15:00:02Z",
            }
        ],
    }
