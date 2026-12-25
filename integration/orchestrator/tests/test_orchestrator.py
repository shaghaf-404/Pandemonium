"""End-to-end E08 tests against a real local GRC and controlled outage paths."""
from __future__ import annotations

import json

import pytest

from pandemonium_orchestrator.client import PeerRejected, ResilientClient
from pandemonium_orchestrator.contracts import Contracts
from pandemonium_orchestrator.orchestrator import Orchestrator
from helpers import FIXTURE, finding


def test_closed_loop_round_one_and_evasion_round_two(grc_server, tmp_path):
    contracts = Contracts()
    out = tmp_path / "out"
    orchestrator = Orchestrator(
        grc_server,
        asset_id="WEB-01",
        out_dir=out,
        rounds=2,
        findings_files=[FIXTURE],
        incidents_files=[FIXTURE],
        run_ids=["run-1001", "run-1002"],
        contracts=contracts,
        client=ResilientClient(grc_server, timeout=1.0, attempts=2, backoff=0.0),
    )

    result = orchestrator.run()

    assert result.summary["rounds"] == 2
    assert result.summary["risk_before"] == 20.0
    assert result.summary["risk_after"] == 20.0
    assert result.summary["risk_delta"] == 0.0
    assert result.summary["round_deltas"] == [-12.0, 0.0]
    assert result.summary["adaptation_vs_first_round"] == 12.0
    assert result.summary["findings_posted"] == 2
    assert result.summary["incidents_posted"] == 2
    assert result.summary["contained_incidents"] == 1

    first, second = result.rounds
    assert first["status"] == "ok"
    assert first["risk_before"] == 20.0
    assert first["risk_after"] == 8.0
    assert first["contained"] == 1
    assert second["status"] == "ok"
    assert second["risk_before"] == 20.0
    assert second["risk_after"] == 20.0
    assert second["contained"] == 0
    assert second["adaptation_vs_previous"] == 12.0
    assert first["observability"]["audit_log"]["chain_valid"] is True
    assert first["observability"]["traceability"]["items"] == 1
    assert first["observability"]["incidents_view"][0]["incident_id"] == "inc-1a2b3c4d"

    assert result.report_path.is_file()
    assert result.markdown_path.is_file()
    report = json.loads(result.report_path.read_text(encoding="utf-8"))
    assert report["summary"]["adaptation_vs_first_round"] == 12.0
    assert "E08 Closed-Loop After-Action" in result.markdown_path.read_text(encoding="utf-8")
    ledger = [json.loads(line) for line in result.ledger_path.read_text(encoding="utf-8").splitlines()]
    assert any(row["step"] == "close_run" and row["status"] == "ok" for row in ledger)
    assert all(row.get("idempotency_key", "").startswith("run-") for row in ledger if row["step"] in {"finding", "incident"})


def test_retried_post_does_not_double_apply_in_real_grc(grc_server):
    contracts = Contracts()
    client = ResilientClient(grc_server, timeout=1.0, attempts=2, backoff=0.0)
    record = finding("run-2001")
    contracts.validate("finding", record)
    key = "run-2001:finding:find-1a2b3c4d"

    first = client.post_json("/api/v1/findings", record, idempotency_key=key)
    second = client.post_json("/api/v1/findings", record, idempotency_key=key)

    assert first.status == 201
    assert second.status == 200
    risk = client.get_json("/api/v1/risk?asset_id=WEB-01&exercise_run_id=run-2001")
    assert len(risk.body["findings"]) == 1
    assert risk.body["findings"][0]["finding_id"] == "find-1a2b3c4d"


def test_server_422_is_recorded_and_the_round_still_closes(grc_server, tmp_path):
    # This record is contract-valid but names an asset GRC does not know. GRC
    # answers 422; the finding still posts and the round closes as degraded.
    bad_incident = {
        "incident_id": "inc-0000bad1",
        "asset_id": "NOPE-99",
        "finding_ids": ["find-1a2b3c4d"],
        "detected": True,
        "provenance": "verified",
        "severity": "high",
        "t_attack_start": "2026-12-23T15:00:00Z",
        "t_detect": "2026-12-23T15:00:10Z",
        "t_contain": "2026-12-23T15:00:20Z",
        "containment_action": "isolate_host_core",
        "residual_status": "contained",
    }
    source = tmp_path / "mixed-round.json"
    source.write_text(json.dumps({
        "rounds": [{"findings": [finding("run-4001")], "incidents": [bad_incident]}]
    }), encoding="utf-8")

    result = Orchestrator(
        grc_server,
        out_dir=tmp_path / "out",
        rounds=1,
        findings_files=[source],
        incidents_files=[source],
        run_ids=["run-4001"],
        client=ResilientClient(grc_server, timeout=1.0, attempts=2, backoff=0.0),
    ).run()

    row = result.rounds[0]
    assert row["findings_posted"] == 1
    assert row["incidents_posted"] == 0
    assert row["incidents_rejected"] == 1
    assert row["status"] == "degraded"
    assert "incidents_rejected" in row["degraded"]
    assert result.report_path.is_file()


def test_malformed_payload_is_422_and_does_not_crash_the_client(grc_server):
    client = ResilientClient(grc_server, timeout=1.0, attempts=2, backoff=0.0)
    with pytest.raises(PeerRejected) as caught:
        client.post_json(
            "/api/v1/incidents",
            {"incident_id": "inc-bad", "asset_id": "WEB-01"},
            idempotency_key="run-2002:incident:inc-bad",
        )
    assert caught.value.status == 422
    assert client.circuit_open is False
    assert client.get_json("/api/v1/health").status == 200


def test_peer_outage_degrades_round_without_hanging(tmp_path):
    out = tmp_path / "out"
    dead = "http://127.0.0.1:1"
    orchestrator = Orchestrator(
        dead,
        out_dir=out,
        rounds=1,
        findings_files=[FIXTURE],
        incidents_files=[FIXTURE],
        run_ids=["run-3001"],
        client=ResilientClient(
            dead,
            timeout=0.2,
            attempts=1,
            backoff=0.0,
            breaker_threshold=2,
            breaker_cooldown=60.0,
        ),
    )

    result = orchestrator.run()

    assert result.summary["rounds"] == 1
    assert result.summary["degraded_rounds"] == 1
    assert result.rounds[0]["status"] == "degraded"
    assert result.report_path.is_file()
    assert result.ledger_path.is_file()
    assert "assets" in result.rounds[0]["degraded"]
    assert "risk_before" in result.rounds[0]["degraded"]
