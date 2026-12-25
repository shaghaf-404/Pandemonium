"""Closed-loop E08 orchestrator: GRC -> Red -> Blue -> GRC.

One round is deliberately a sequence of independently degradable steps.  A
malformed record, a rejected POST, a peer outage or an open circuit breaker
adds a degradation marker and the round continues to close with whatever
evidence it has.  The orchestrator never fabricates a finding, incident,
containment result or risk score.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from .client import (
    CircuitOpen,
    PeerError,
    PeerProtocolError,
    PeerRejected,
    PeerUnavailable,
    ResilientClient,
    query_path,
)
from .contracts import ContractError, Contracts
from .events import (
    EventBuffer,
    EventSourceError,
    HttpEventSource,
    load_document,
    records_for_round,
)
from .ledger import Ledger, write_jsonl
from .red import RedRunner
from .timeutil import RUN_RE, new_run_id, now


def _num(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    return None


def _posture(body: Any) -> dict[str, float | None]:
    posture = body.get("posture") if isinstance(body, dict) else None
    if not isinstance(posture, dict):
        return {"inherent": None, "residual": None}
    return {
        "inherent": _num(posture.get("inherent")),
        "residual": _num(posture.get("residual")),
    }


def _compact_traceability(body: Any) -> dict[str, Any]:
    if not isinstance(body, dict):
        return {}
    return {
        "items": len(body.get("items") or []),
        "nodes": len(body.get("nodes") or []),
        "edges": len(body.get("edges") or []),
    }


def _compact_audit(body: Any) -> dict[str, Any]:
    if not isinstance(body, dict):
        return {}
    entries = body.get("entries")
    return {
        "chain_valid": bool(body.get("chain_valid")),
        "entries": len(entries) if isinstance(entries, list) else 0,
    }


@dataclass
class OrchestratorResult:
    rounds: list[dict]
    summary: dict
    report_path: Path
    markdown_path: Path
    ledger_path: Path

    def to_dict(self) -> dict:
        return {
            "rounds": self.rounds,
            "summary": self.summary,
            "report_path": str(self.report_path),
            "markdown_path": str(self.markdown_path),
            "ledger_path": str(self.ledger_path),
        }


class Orchestrator:
    def __init__(
        self,
        grc_url: str,
        *,
        asset_id: str = "WEB-01",
        out_dir: Path | str = "out",
        ledger_path: Path | str | None = None,
        rounds: int = 2,
        scenario: str = "S1",
        findings_files: Iterable[Path | str] = (),
        incidents_files: Iterable[Path | str] = (),
        incidents_urls: Iterable[str] = (),
        run_ids: Iterable[str] = (),
        client: ResilientClient | None = None,
        contracts: Contracts | None = None,
        red_runner: RedRunner | None = None,
    ) -> None:
        self.grc_url = grc_url.rstrip("/")
        self.asset_id = asset_id
        self.out_dir = Path(out_dir)
        self.out_dir.mkdir(parents=True, exist_ok=True)
        self.ledger_path = Path(ledger_path) if ledger_path else self.out_dir / "ledger.jsonl"
        self.ledger = Ledger(self.ledger_path)
        self.rounds = max(1, int(rounds))
        self.scenario = scenario
        self.findings_files = [Path(path) for path in findings_files]
        self.incidents_files = [Path(path) for path in incidents_files]
        self.incidents_urls = [str(url) for url in incidents_urls]
        self.run_ids = list(run_ids)
        self.client = client or ResilientClient(self.grc_url)
        self.contracts = contracts or Contracts()
        self.red_runner = red_runner
        self.run_windows_path = self.out_dir / "run-windows.jsonl"

    # -- public ------------------------------------------------------------

    def run(self) -> OrchestratorResult:
        results: list[dict] = []
        previous_delta: float | None = None
        for round_number in range(1, self.rounds + 1):
            result = self.run_round(round_number, previous_delta=previous_delta)
            results.append(result)
            if result.get("risk_delta") is not None:
                previous_delta = float(result["risk_delta"])
        summary = self._summary(results)
        report_path = self.out_dir / "report.json"
        markdown_path = self.out_dir / "after-action.md"
        report = {
            "generated_at": now(),
            "grc_url": self.grc_url,
            "asset_id": self.asset_id,
            "rounds": results,
            "summary": summary,
            "ledger": str(self.ledger_path),
        }
        report_path.write_text(json.dumps(report, indent=2, sort_keys=True, default=str) + "\n", encoding="utf-8")
        markdown_path.write_text(self._markdown(report), encoding="utf-8")
        self.ledger.record(
            "report",
            "ok",
            f"wrote {report_path.name} and {markdown_path.name}",
            report=str(report_path),
            markdown=str(markdown_path),
        )
        return OrchestratorResult(
            rounds=results,
            summary=summary,
            report_path=report_path,
            markdown_path=markdown_path,
            ledger_path=self.ledger_path,
        )

    def run_round(self, round_number: int, *, previous_delta: float | None = None) -> dict:
        run_id = self._run_id(round_number)
        t_open = now()
        window = {"exercise_run_id": run_id, "t_open": t_open, "scenario": self.scenario}
        degraded: list[str] = []
        try:
            self.contracts.validate("run_window", window)
        except ContractError as exc:
            self.ledger.record("open_run", "degraded", str(exc), round=round_number, exercise_run_id=run_id)
            degraded.append("run_window")
        else:
            self.ledger.record("open_run", "ok", "round opened", round=round_number,
                               exercise_run_id=run_id, run_window=window)
            write_jsonl(self.run_windows_path, [window])

        assets = self._fetch_assets(round_number, run_id, degraded)
        findings_raw = self._load_findings(round_number, run_id, degraded)
        findings, finding_buffer, rejected_findings = self._normalise(
            "findings", findings_raw, run_id, round_number, degraded
        )
        posted_findings, accepted_findings, rejected_finding_posts = self._post_findings(
            findings, run_id, round_number, degraded
        )

        before = self._risk(run_id, round_number, "risk_before", degraded)
        incidents_raw = self._load_incidents(round_number, run_id, degraded)
        incidents, incident_buffer, rejected_incidents = self._normalise(
            "incidents", incidents_raw, run_id, round_number, degraded
        )
        posted_incidents, accepted_incidents, rejected_incident_posts = self._post_incidents(
            incidents, run_id, round_number, degraded
        )
        treatments = self._get_optional(
            query_path("/api/v1/treatments", {"exercise_run_id": run_id, "asset_id": self.asset_id}),
            round_number, "treatments", degraded,
        )
        after = self._risk(run_id, round_number, "risk_after", degraded)
        observability = self._observability(run_id, round_number, degraded)

        t_close = now()
        window["t_close"] = t_close
        risk_before = before.get("inherent")
        risk_after = after.get("residual")
        risk_delta = (
            round(risk_after - risk_before, 4)
            if risk_before is not None and risk_after is not None else None
        )
        adaptation = (
            round(risk_delta - previous_delta, 4)
            if risk_delta is not None and previous_delta is not None else None
        )
        contained = sum(
            1 for incident in accepted_incidents
            if incident.get("detected") is True
            and incident.get("residual_status") == "contained"
            and incident.get("t_contain")
            and incident.get("containment_action")
        )
        status = "degraded" if degraded else "ok"
        result = {
            "round": round_number,
            "exercise_run_id": run_id,
            "status": status,
            "degraded": sorted(set(degraded)),
            "run_window": window,
            "assets": assets,
            "findings": accepted_findings,
            "findings_posted": posted_findings,
            "findings_rejected": rejected_findings + rejected_finding_posts,
            "incidents": accepted_incidents,
            "incidents_posted": posted_incidents,
            "incidents_rejected": rejected_incidents + rejected_incident_posts,
            "contained": contained,
            "treatments": treatments if isinstance(treatments, list) else [],
            "risk_before": risk_before,
            "risk_after": risk_after,
            "risk_delta": risk_delta,
            "adaptation_vs_previous": adaptation,
            "event_counts": {
                "findings": len(findings),
                "finding_duplicates": finding_buffer.duplicates,
                "incidents": len(incidents),
                "incident_duplicates": incident_buffer.duplicates,
                "incident_conflicts": incident_buffer.conflicts,
            },
            "observability": observability,
        }
        self.ledger.record(
            "close_run",
            status,
            "run window closed",
            round=round_number,
            exercise_run_id=run_id,
            findings_posted=posted_findings,
            incidents_posted=posted_incidents,
            contained=contained,
            risk_before=risk_before,
            risk_after=risk_after,
            risk_delta=risk_delta,
            degraded=sorted(set(degraded)),
            run_window=window,
        )
        self.ledger.record(
            "adaptation",
            "ok",
            "Red evasion and Blue adaptation for this round",
            round=round_number,
            exercise_run_id=run_id,
            risk_delta=risk_delta,
            adaptation_vs_previous=adaptation,
            contained=contained,
        )
        return result

    # -- steps -------------------------------------------------------------

    def _run_id(self, round_number: int) -> str:
        if round_number <= len(self.run_ids):
            value = self.run_ids[round_number - 1]
        else:
            value = new_run_id()
        if not isinstance(value, str) or not RUN_RE.fullmatch(value):
            raise ValueError(f"invalid exercise_run_id {value!r}; expected run-<digits>")
        return value

    def _fetch_assets(self, round_number: int, run_id: str, degraded: list[str]) -> list[dict]:
        try:
            response = self.client.get_json("/api/v1/assets/profile")
        except PeerError as exc:
            self.ledger.record("assets", "degraded", str(exc), round=round_number, exercise_run_id=run_id)
            degraded.append("assets")
            return []
        body = response.body
        if not isinstance(body, list):
            self.ledger.record("assets", "degraded", "GRC did not return an asset array",
                               round=round_number, exercise_run_id=run_id)
            degraded.append("assets")
            return []
        valid: list[dict] = []
        for item in body:
            try:
                valid.append(self.contracts.validate("asset_profile", item))
            except ContractError as exc:
                self.ledger.record("asset", "rejected", str(exc), round=round_number,
                                   exercise_run_id=run_id, asset_id=item.get("asset_id") if isinstance(item, dict) else None)
        self.ledger.record("assets", "ok" if valid else "degraded",
                           f"{len(valid)} valid asset profile(s)",
                           round=round_number, exercise_run_id=run_id, count=len(valid))
        if not valid:
            degraded.append("assets")
        return valid

    def _load_findings(self, round_number: int, run_id: str, degraded: list[str]) -> list[dict]:
        if self.findings_files:
            path = self.findings_files[min(round_number - 1, len(self.findings_files) - 1)]
            try:
                rows = records_for_round(load_document(path), "findings", round_number)
            except (EventSourceError, OSError) as exc:
                self.ledger.record("red", "degraded", f"finding fixture failed: {exc}",
                                   round=round_number, exercise_run_id=run_id)
                degraded.append("red")
                return []
            self.ledger.record("red", "ok", f"loaded {len(rows)} finding(s) from {path}",
                               round=round_number, exercise_run_id=run_id, source=str(path))
            return rows
        if self.red_runner is not None and self.red_runner.configured:
            result = self.red_runner.run(run_id, evade=round_number > 1)
            self.ledger.record(
                "red", result.status, result.detail or "Red command completed",
                round=round_number, exercise_run_id=run_id,
                returncode=result.returncode, stdout_tail=result.stdout_tail,
                stderr_tail=result.stderr_tail, findings=len(result.findings),
            )
            if result.status != "ok":
                degraded.append("red")
            return result.findings
        self.ledger.record("red", "skipped", "no findings fixture or --red-target configured",
                           round=round_number, exercise_run_id=run_id)
        return []

    def _load_incidents(self, round_number: int, run_id: str, degraded: list[str]) -> list[dict]:
        rows: list[dict] = []
        for path in self.incidents_files:
            try:
                rows.extend(records_for_round(load_document(path), "incidents", round_number))
            except (EventSourceError, OSError) as exc:
                self.ledger.record("blue", "degraded", f"incident fixture failed: {exc}",
                                   round=round_number, exercise_run_id=run_id)
                degraded.append("blue")
        for url in self.incidents_urls:
            try:
                rows.extend(HttpEventSource(self.client, url, "incidents").fetch(run_id, round_number))
            except (PeerError, EventSourceError) as exc:
                self.ledger.record("blue", "degraded", f"incident endpoint failed: {exc}",
                                   round=round_number, exercise_run_id=run_id)
                degraded.append("blue")
        if not self.incidents_files and not self.incidents_urls:
            self.ledger.record("blue", "skipped", "no Blue incident source configured",
                               round=round_number, exercise_run_id=run_id)
        else:
            self.ledger.record("blue", "ok" if rows else "degraded",
                               f"loaded {len(rows)} incident record(s)",
                               round=round_number, exercise_run_id=run_id, count=len(rows))
        return rows

    def _normalise(
        self,
        kind: str,
        records: list[dict],
        run_id: str,
        round_number: int,
        degraded: list[str],
    ) -> tuple[list[dict], EventBuffer, int]:
        buffer = EventBuffer(run_id)
        rejected = 0
        for record in records:
            try:
                candidate = dict(record)
                existing_run = candidate.get("exercise_run_id")
                if existing_run not in (None, "", run_id):
                    raise EventSourceError(
                        f"{kind} record {candidate.get('incident_id') or candidate.get('finding_id')} "
                        f"belongs to {existing_run}, not {run_id}"
                    )
                candidate["exercise_run_id"] = run_id
                if kind == "findings" and not candidate.get("target_asset"):
                    candidate["target_asset"] = self.asset_id
                contract_kind = "finding" if kind == "findings" else "incident"
                self.contracts.validate(contract_kind, candidate)
                buffer.add(kind, candidate)
            except (ContractError, EventSourceError, ValueError) as exc:
                rejected += 1
                self.ledger.record(
                    f"{kind[:-1]}",
                    "rejected",
                    str(exc),
                    round=round_number,
                    exercise_run_id=run_id,
                    event_id=record.get("incident_id") or record.get("finding_id"),
                )
        ordered = buffer.ordered(kind)
        self.ledger.record(
            f"{kind}_reconcile",
            "ok",
            f"{len(ordered)} unique, {buffer.duplicates} duplicate(s), {rejected} rejected",
            round=round_number,
            exercise_run_id=run_id,
            ordered=[item.get("incident_id") or item.get("finding_id") for item in ordered],
            duplicates=buffer.duplicates,
            conflicts=buffer.conflicts,
            rejected=rejected,
        )
        if rejected or buffer.conflicts:
            degraded.append(f"{kind}_rejected")
        return ordered, buffer, rejected

    def _post_findings(
        self, findings: list[dict], run_id: str, round_number: int, degraded: list[str]
    ) -> tuple[int, list[dict], int]:
        posted = 0
        rejected = 0
        accepted: list[dict] = []
        for finding in findings:
            event_id = finding["finding_id"]
            key = f"{run_id}:finding:{event_id}"
            try:
                response = self.client.post_json("/api/v1/findings", finding, idempotency_key=key)
            except PeerRejected as exc:
                self.ledger.record("finding", "rejected", str(exc), round=round_number,
                                   exercise_run_id=run_id, event_id=event_id,
                                   idempotency_key=key, http=exc.status)
                rejected += 1
                degraded.append("findings_rejected")
                continue
            except (PeerUnavailable, CircuitOpen, PeerProtocolError) as exc:
                self.ledger.record("finding", "degraded", str(exc), round=round_number,
                                   exercise_run_id=run_id, event_id=event_id,
                                   idempotency_key=key)
                degraded.append("findings_peer")
                break
            posted += 1
            accepted.append(finding)
            self.ledger.record("finding", "ok", "finding accepted",
                               round=round_number, exercise_run_id=run_id,
                               event_id=event_id, http=response.status,
                               idempotency_key=key, attempts=response.attempts)
        return posted, accepted, rejected

    def _post_incidents(
        self, incidents: list[dict], run_id: str, round_number: int, degraded: list[str]
    ) -> tuple[int, list[dict], int]:
        posted = 0
        rejected = 0
        accepted: list[dict] = []
        for incident in incidents:
            event_id = incident["incident_id"]
            key = f"{run_id}:incident:{event_id}"
            try:
                response = self.client.post_json("/api/v1/incidents", incident, idempotency_key=key)
            except PeerRejected as exc:
                self.ledger.record("incident", "rejected", str(exc), round=round_number,
                                   exercise_run_id=run_id, event_id=event_id,
                                   idempotency_key=key, http=exc.status)
                rejected += 1
                degraded.append("incidents_rejected")
                continue
            except (PeerUnavailable, CircuitOpen, PeerProtocolError) as exc:
                self.ledger.record("incident", "degraded", str(exc), round=round_number,
                                   exercise_run_id=run_id, event_id=event_id,
                                   idempotency_key=key)
                degraded.append("incidents_peer")
                break
            posted += 1
            accepted.append(incident)
            self.ledger.record("incident", "ok", "incident accepted",
                               round=round_number, exercise_run_id=run_id,
                               event_id=event_id, http=response.status,
                               idempotency_key=key, attempts=response.attempts,
                               residual_status=incident.get("residual_status"),
                               containment_action=incident.get("containment_action"))
        return posted, accepted, rejected

    def _risk(self, run_id: str, round_number: int, step: str, degraded: list[str]) -> dict:
        path = query_path("/api/v1/risk", {"asset_id": self.asset_id, "exercise_run_id": run_id})
        try:
            response = self.client.get_json(path)
        except PeerError as exc:
            self.ledger.record(step, "degraded", str(exc), round=round_number,
                               exercise_run_id=run_id, asset_id=self.asset_id)
            degraded.append(step)
            return {"inherent": None, "residual": None}
        posture = _posture(response.body)
        self.ledger.record(step, "ok", "risk posture read", round=round_number,
                           exercise_run_id=run_id, asset_id=self.asset_id,
                           inherent=posture["inherent"], residual=posture["residual"])
        return posture

    def _get_optional(self, path: str, round_number: int, step: str, degraded: list[str]) -> Any:
        try:
            response = self.client.get_json(path)
        except PeerError as exc:
            self.ledger.record(step, "degraded", str(exc), round=round_number)
            degraded.append(step)
            return None
        self.ledger.record(step, "ok", "read-only GRC view", round=round_number)
        return response.body

    def _observability(self, run_id: str, round_number: int, degraded: list[str]) -> dict:
        params = {"asset_id": self.asset_id, "exercise_run_id": run_id}
        after_action = self._get_optional(
            query_path("/api/v1/after-action", params), round_number, "after_action", degraded
        )
        incidents = self._get_optional(
            query_path("/api/v1/incidents", params), round_number, "incidents_view", degraded
        )
        traceability = self._get_optional(
            query_path("/api/v1/traceability", params), round_number, "traceability", degraded
        )
        audit = self._get_optional("/api/v1/audit-log", round_number, "audit_log", degraded)
        return {
            "after_action": after_action if isinstance(after_action, dict) else {},
            "incidents_view": [
                {
                    "incident_id": item.get("incident_id"),
                    "residual_status": item.get("residual_status"),
                    "containment_action": item.get("containment_action"),
                }
                for item in (incidents if isinstance(incidents, list) else [])
                if isinstance(item, dict)
            ],
            "traceability": _compact_traceability(traceability),
            "audit_log": _compact_audit(audit),
        }

    # -- report ------------------------------------------------------------

    def _summary(self, rounds: list[dict]) -> dict:
        if not rounds:
            return {}
        deltas = [r.get("risk_delta") for r in rounds if r.get("risk_delta") is not None]
        first_before = rounds[0].get("risk_before")
        last_after = rounds[-1].get("risk_after")
        overall = (
            round(last_after - first_before, 4)
            if first_before is not None and last_after is not None else None
        )
        adaptation = None
        if len(deltas) >= 2:
            adaptation = round(deltas[-1] - deltas[0], 4)
        return {
            "rounds": len(rounds),
            "risk_before": first_before,
            "risk_after": last_after,
            "risk_delta": overall,
            "round_deltas": deltas,
            "adaptation_vs_first_round": adaptation,
            "degraded_rounds": sum(1 for r in rounds if r.get("degraded")),
            "findings_posted": sum(int(r.get("findings_posted", 0)) for r in rounds),
            "incidents_posted": sum(int(r.get("incidents_posted", 0)) for r in rounds),
            "contained_incidents": sum(int(r.get("contained", 0)) for r in rounds),
        }

    def _markdown(self, report: dict) -> str:
        summary = report.get("summary") or {}
        lines = [
            "# E08 Closed-Loop After-Action",
            "",
            f"- Asset: `{report.get('asset_id')}`",
            f"- Generated: `{report.get('generated_at')}`",
            f"- GRC: `{report.get('grc_url')}`",
            f"- Overall risk: **{summary.get('risk_before')} -> {summary.get('risk_after')} "
            f"(delta {summary.get('risk_delta')})**",
            f"- Evasion adaptation vs round 1: **{summary.get('adaptation_vs_first_round')}**",
            f"- Findings posted: {summary.get('findings_posted')}; incidents posted: "
            f"{summary.get('incidents_posted')}; contained: {summary.get('contained_incidents')}",
            "",
            "| Round | Run | Risk before | Risk after | Delta | Findings | Incidents | Contained | Status |",
            "|---:|---|---:|---:|---:|---:|---:|---:|---|",
        ]
        for row in report.get("rounds", []):
            lines.append(
                f"| {row.get('round')} | `{row.get('exercise_run_id')}` | "
                f"{row.get('risk_before')} | {row.get('risk_after')} | {row.get('risk_delta')} | "
                f"{row.get('findings_posted')} | {row.get('incidents_posted')} | "
                f"{row.get('contained')} | {row.get('status')} |"
            )
        degraded = [
            f"round {row.get('round')}: {', '.join(row.get('degraded') or [])}"
            for row in report.get("rounds", []) if row.get("degraded")
        ]
        lines += ["", "## Resilience observations", ""]
        if degraded:
            lines.extend(f"- {item}" for item in degraded)
        else:
            lines.append("- No degraded steps; every peer call completed within its budget.")
        lines += [
            "",
            "## Evasion round",
            "",
            "Round 2 is the adaptation round. Red is run with the evasion profile (or the",
            "operator-provided round-2 finding fixture), Blue's incidents are reconciled again,",
            "and GRC recomputes residual risk. A positive adaptation value means the round-2",
            "risk delta was worse for the defender than round 1.",
            "",
            "The machine-readable record is `report.json`; every step is in `ledger.jsonl`.",
            "",
        ]
        return "\n".join(lines)
