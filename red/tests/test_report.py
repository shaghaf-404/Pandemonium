"""Tests for the reporting module (SARIF + Markdown)."""
from __future__ import annotations

import json

from pandemonium_red.findings import ChainStep, Finding
from pandemonium_red.orchestrator import RoundResult
from pandemonium_red.report import severity_of, to_markdown, to_sarif, write_reports


def _verified_finding() -> Finding:
    return Finding(
        target_asset="WEB-01",
        title="Exploitable web vulnerability on WEB-01",
        mitre_technique_id="T1190",
        exploit_status="verified",
        verified_poc="[CVE-2024-0001] [http] [high] http://172.16.10.10:3000/admin",
        chain=[
            ChainStep(order=1, target="http://172.16.10.10:3000", technique="T1046",
                      description="Service discovery", evidence="3000/tcp open http"),
            ChainStep(order=2, target="http://172.16.10.10:3000", technique="T1190",
                      description="Web vulnerability scan", evidence="[high] /admin"),
        ],
    )


def test_severity_read_from_evidence():
    assert severity_of(_verified_finding()) == "high"
    assert severity_of(Finding(target_asset="X", title="y")) == "info"


def test_sarif_bundles_all_findings():
    sarif = to_sarif([_verified_finding(), _verified_finding()], "run-0001")
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 2
    assert sarif["runs"][0]["automationDetails"]["id"] == "run-0001"
    # It must be valid JSON-serialisable.
    json.dumps(sarif)


def test_markdown_has_sections_and_chain():
    md = to_markdown([_verified_finding()], "run-0001")
    assert "# Pandemonium Red" in md
    assert "Executive summary" in md
    assert "Attack chain" in md
    assert "T1190" in md
    assert "HIGH" in md
    assert "MITRE ATT&CK coverage" in md


def test_write_reports_creates_both_files(tmp_path):
    result = RoundResult(targets=1, verified=1, published=1, findings=[_verified_finding()])
    paths = write_reports(result, "run-0001", tmp_path / "out")
    assert paths["markdown"].exists()
    assert paths["sarif"].exists()
    assert paths["markdown"].name == "report-run-0001.md"
    # SARIF file is valid JSON.
    json.loads(paths["sarif"].read_text(encoding="utf-8"))
