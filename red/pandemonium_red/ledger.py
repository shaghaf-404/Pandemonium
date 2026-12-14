"""The run ledger — an audit trail of every action, keyed by exercise_run_id.

Every meaningful move (recon, web scan, verification, publish) is recorded as a
structured event with the run id, round number, stage, target, outcome and a
UTC timestamp. The ledger writes to JSONL (one event per line) so the Blue team
can correlate what Red did against their own telemetry via the shared
``exercise_run_id``, and so the whole engagement is auditable after the fact.

This module only records; it never runs or decides anything.
"""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class LedgerEvent:
    """One recorded action in the engagement."""

    exercise_run_id: str
    round: int
    stage: str      # recon | web_scan | verify | publish
    target: str
    action: str
    outcome: str    # open | none | vuln | confirmed | published | rejected | blocked
    detail: str = ""
    ts: str = field(default_factory=_now)

    def to_dict(self) -> dict:
        return asdict(self)


class RunLedger:
    """Collects events for one exercise run and writes them as JSONL."""

    def __init__(self, exercise_run_id: str) -> None:
        self.exercise_run_id = exercise_run_id
        self.events: list[LedgerEvent] = []

    def record(
        self,
        stage: str,
        target: str,
        action: str,
        outcome: str,
        detail: str = "",
        round: int = 0,
    ) -> LedgerEvent:
        event = LedgerEvent(
            exercise_run_id=self.exercise_run_id,
            round=round,
            stage=stage,
            target=target,
            action=action,
            outcome=outcome,
            detail=detail,
        )
        self.events.append(event)
        return event

    def counts(self) -> dict[str, int]:
        """Tally of events by outcome — handy for a one-line summary."""
        tally: dict[str, int] = {}
        for e in self.events:
            tally[e.outcome] = tally.get(e.outcome, 0) + 1
        return tally

    def to_jsonl(self) -> str:
        return "\n".join(json.dumps(e.to_dict()) for e in self.events)

    def write(self, path) -> Path:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        text = self.to_jsonl()
        path.write_text(text + "\n" if text else "", encoding="utf-8")
        return path
