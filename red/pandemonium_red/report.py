"""Turn a round's findings into deliverables: a SARIF log and a report.

Two outputs, from the same findings:
  * ``to_sarif``     — one SARIF 2.1.0 log (the industry format security tools
    ingest), bundling every finding as a result.
  * ``to_markdown``  — a human-readable engagement report: executive summary,
    severity breakdown, each finding's attack chain and evidence, and the
    MITRE ATT&CK techniques exercised.

``write_reports`` writes both to an output folder and returns their paths. This
module only formats what already happened; it never runs or decides anything.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from .findings import Finding

_SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]

# What each confirmation level means, in the words the report uses.
_CONFIRMATION_TEXT = {
    "exploit": "exploit-confirmed (a claim-specific oracle reproduced the weakness)",
    "exposure": "exposure-confirmed (service re-scanned and reachable; not exploited)",
    "configuration": "configuration-confirmed (response headers show a weak configuration; not exploited)",
    "scanner": "scanner-detected (a scanner template matched; not exploited)",
}


def severity_of(finding: Finding) -> str:
    """Best-effort severity, read from the evidence a scan actually produced."""
    blob = (finding.verified_poc + " " + " ".join(s.evidence for s in finding.chain)).lower()
    for sev in _SEVERITY_ORDER:
        if f"[{sev}]" in blob:
            return sev
    return "info"


def _techniques(views: list[dict]) -> list[str]:
    seen: list[str] = []
    for view in views:
        for step in view["chain"]:
            t = step["technique"]
            if t and t.startswith("T") and t not in seen:
                seen.append(t)
    return seen


def to_sarif(findings: list[Finding], run_id: str) -> dict:
    """Bundle every finding into a single SARIF 2.1.0 log."""
    results = [f.to_sarif()["runs"][0]["results"][0] for f in findings]
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {"driver": {"name": "Pandemonium-Red", "informationUri":
                                    "https://github.com/shaghaf-404/pandemonium", "rules": []}},
                "automationDetails": {"id": run_id},
                "results": results,
            }
        ],
    }


def to_markdown(findings: list[Finding], run_id: str, result=None) -> str:
    """Render a professional engagement report as Markdown.

    Text comes from ``Finding.to_dict()``, the redacted form that JSON and SARIF
    use, never from the raw finding.
    """
    verified = [f for f in findings if f.is_verified]
    unverified = [f for f in findings if not f.is_verified]
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    # Severity tally over verified findings.
    tally = {s: 0 for s in _SEVERITY_ORDER}
    for f in verified:
        tally[severity_of(f)] += 1

    lines: list[str] = []
    lines.append("# Pandemonium Red — Engagement Report")
    lines.append("")
    lines.append(f"**Run:** `{run_id}`  ·  **Generated:** {now}")
    lines.append("")
    lines.append("## Executive summary")
    lines.append("")
    lines.append(f"- Targets attacked: **{len(findings)}**")
    lines.append(f"- Verified findings: **{len(verified)}**")
    for level in ("exploit", "configuration", "exposure", "scanner"):
        count = sum(1 for f in verified if f.confirmation == level)
        if count:
            lines.append(f"  - {_CONFIRMATION_TEXT[level].split(' (')[0]}: **{count}**")
    if unverified:
        inconclusive = sum(1 for f in unverified if f.verification_state == "inconclusive")
        lines.append(f"- Not verified (not counted above): **{len(unverified)}**"
                     + (f", of which **{inconclusive}** inconclusive" if inconclusive else ""))
    if result is not None:
        lines.append(f"- Published to GRC: **{result.published}**")
    lines.append("")
    lines.append("| Severity | Count |")
    lines.append("|---|---|")
    for sev in _SEVERITY_ORDER:
        if tally[sev]:
            lines.append(f"| {sev.capitalize()} | {tally[sev]} |")
    if not verified:
        lines.append("| _none_ | 0 |")
    lines.append("")

    lines.append("## Findings")
    lines.append("")
    if not verified:
        lines.append("_No verified findings in this run._")
        lines.append("")
    for i, f in enumerate(verified, 1):
        view = f.to_dict()
        lines.append(f"### {i}. {view['title']}  ·  `{severity_of(f).upper()}`")
        lines.append("")
        lines.append(f"- **Asset:** {view['target_asset']}")
        lines.append(f"- **Technique:** {view['mitre_technique_id'] or '—'}")
        lines.append(f"- **Status:** {f.exploit_status}")
        lines.append("- **Confirmation:** " + _CONFIRMATION_TEXT.get(
            f.confirmation, "none (no valid verification record)"))
        lines.append(f"- **Finding ID:** `{view['finding_id']}`")
        lines.append("")
        lines.append("**Attack chain**")
        lines.append("")
        lines.append("| Step | Technique | Action | Evidence |")
        lines.append("|---|---|---|---|")
        for step in view["chain"]:
            ev = (step["evidence"] or "").splitlines()
            snippet = (ev[0] if ev else "").strip()[:80]
            lines.append(f"| {step['order']} | {step['technique']} | "
                         f"{step['description']} | `{snippet}` |")
        lines.append("")
        if view["verified_poc"]:
            lines.append("**Proof**")
            lines.append("")
            lines.append("```")
            lines.append(view["verified_poc"].strip())
            lines.append("```")
            lines.append("")

    if unverified:
        lines.append("## Not verified")
        lines.append("")
        lines.append("_These were attempted but are not confirmed vulnerabilities, and are not published to GRC._")
        lines.append("")
        lines.append("| Asset | Finding | State | Why |")
        lines.append("|---|---|---|---|")
        for f in unverified:
            view = f.to_dict()
            why = " ".join((view["status_note"] or "no reason recorded").split())
            why = why[:160].replace("|", "/")
            title = " ".join(view["title"].split())[:80].replace("|", "/")
            lines.append(f"| {view['target_asset']} | {title} | {f.verification_state} | {why} |")
        lines.append("")

    techs = _techniques([f.to_dict() for f in findings])
    lines.append("## MITRE ATT&CK coverage")
    lines.append("")
    lines.append(", ".join(f"`{t}`" for t in techs) if techs else "_none_")
    lines.append("")
    return "\n".join(lines)


def write_reports(result, run_id: str, out_dir: Path) -> dict:
    """Write the Markdown report and SARIF log; return their paths."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    md_path = out_dir / f"report-{run_id}.md"
    sarif_path = out_dir / f"findings-{run_id}.sarif"
    md_path.write_text(to_markdown(result.findings, run_id, result), encoding="utf-8")
    sarif_path.write_text(
        json.dumps(to_sarif(result.findings, run_id), indent=2), encoding="utf-8"
    )
    return {"markdown": md_path, "sarif": sarif_path}
