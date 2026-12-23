"""Regression tests for exposing the hypothesis-drop notice to callers.

``WebSessionEngine.discover`` reserves slots for operator-configured probes and,
when generated endpoint hypotheses overflow the global cap, drops the surplus and
records a note in ``last_discovery_note``. These tests pin that the note:

* is emitted only when generated hypotheses were actually dropped;
* states how many *generated* hypotheses were dropped and that configured probes
  were kept (never implies configured probes were skipped);
* reaches a caller as an informational, *unverified* finding — never a
  vulnerability — and survives the normal run -> report path without being lost.

All offline / loopback only.
"""
from __future__ import annotations

import json
import pathlib

from pandemonium_red.allowlist import Allowlist
from pandemonium_red.engines import (
    ApplicationContext,
    EngineRegistry,
    RequestBudget,
    SessionManager,
    SessionProbe,
    WebSessionEngine,
)
from pandemonium_red.engines.base import Hypothesis, TestEngine, TestResult, VulnCategory
from pandemonium_red.engines.web_session import _MAX_HYPOTHESES
from pandemonium_red.executor import DryRunExecutor
from pandemonium_red.gateway import AssetProfile, Gateway
from pandemonium_red.orchestrator import Campaign, RoundResult, discovery_note_finding
from pandemonium_red.report import to_markdown


# --- fixtures-in-code: application contexts that force / avoid a drop --------

def _ctx_forcing_drop(asset_id: str = "WEB-01", base: str = "http://app.local/") -> ApplicationContext:
    """8 GET endpoints x 3 params -> 48 generated hypotheses (XSS+SQLI per GET
    param), well above the ``_MAX_HYPOTHESES`` cap once configured probes reserve
    their slots, so ``discover`` must drop generated candidates."""
    ctx = ApplicationContext(asset_id=asset_id, base_url=base)
    for i in range(8):  # _MAX_ENDPOINTS
        ctx.add_endpoint(f"{base}p{i}?a=1&b=2&c=3", "GET", params=["a", "b", "c"])
    return ctx


def _ctx_no_drop(asset_id: str = "WEB-01", base: str = "http://app.local/") -> ApplicationContext:
    """A single GET endpoint with one param -> 2 generated hypotheses, far under
    the cap, so nothing is dropped and no notice should be produced."""
    ctx = ApplicationContext(asset_id=asset_id, base_url=base)
    ctx.add_endpoint(f"{base}one?q=1", "GET", params=["q"])
    return ctx


# --- 1. dropped + notice is visible to the caller ---------------------------

def test_drop_sets_note_and_caller_surfaces_it_as_unverified():
    engine = WebSessionEngine()
    hypotheses = engine.discover(_ctx_forcing_drop())

    note = engine.last_discovery_note
    assert note, "a drop must leave a non-empty discovery note"
    # 3 configured (headers/cookies/methods); 48 generated; slots = 40-3 = 37;
    # so 48-37 = 11 generated hypotheses are dropped.
    assert "dropped 11 generated endpoint hypothesis(es)" in note
    assert "kept all 3 configured probe(s)" in note
    # The count is framed as generated-only, and configured probes are "kept"
    # first — the note must not read as if configured probes were scheduled out.
    assert note.index("kept all") < note.index("dropped")
    # Total proposed is clamped to the global cap, never more.
    assert len(hypotheses) == _MAX_HYPOTHESES

    # The caller turns the note into an informational finding that is NOT a
    # vulnerability: unverified, never published, carries the note verbatim.
    finding = discovery_note_finding("WEB-01", "run-0001", note)
    assert finding.is_verified is False
    assert finding.verification_state == "unverified"
    assert finding.confirmation == "none"
    assert "dropped 11 generated endpoint hypothesis(es)" in finding.status_note


# --- 2. no drop -> no (misleading) notice -----------------------------------

def test_no_drop_leaves_note_empty_and_emits_no_notice():
    engine = WebSessionEngine()
    hypotheses = engine.discover(_ctx_no_drop())

    assert engine.last_discovery_note == ""
    assert len(hypotheses) < _MAX_HYPOTHESES
    # A caller keys off a truthy note; empty means it adds nothing.
    assert not engine.last_discovery_note


# --- 3. configured probes stay prioritized and scheduled under overflow -----

def test_configured_probes_prioritized_under_overflow():
    probe = SessionProbe(
        login_url="http://app.local/login",
        protected_url="http://app.local/account",
        logout_url="http://app.local/logout",
        username="alice",
    )
    engine = WebSessionEngine(session_probes=[probe])
    hypotheses = engine.discover(_ctx_forcing_drop())

    checks = [h.data.get("check") for h in hypotheses]
    configured = ["security_headers", "cookies", "http_methods",
                  "session_fixation", "session_lifecycle"]
    # Every configured check is scheduled (none dropped) ...
    for check in configured:
        assert check in checks, f"configured check {check!r} must survive the cap"
    # ... and they come first, ahead of any generated hypothesis.
    assert checks[:len(configured)] == configured
    # Still clamped to the cap, and the note reflects the new configured count.
    assert len(hypotheses) == _MAX_HYPOTHESES
    assert "kept all 5 configured probe(s)" in engine.last_discovery_note


# --- 4. notice survives the real run -> report path (orchestrator) ----------

class _DroppingStub(TestEngine):
    """Minimal engine that records a drop notice and proposes no hypotheses, so
    the only finding produced is the coverage notice itself. Named ``web-session``
    so the real ``RulePlanner`` would route to it; here it is driven directly."""

    name = "web-session"
    categories = (VulnCategory.XSS,)
    NOTE = ("kept all 3 configured probe(s); dropped 7 generated endpoint "
            "hypothesis(es) to stay within _MAX_HYPOTHESES=40")

    def discover(self, ctx) -> list[Hypothesis]:
        self.last_discovery_note = self.NOTE
        return []

    def test(self, hypothesis, session, http, budget) -> TestResult:  # pragma: no cover
        raise AssertionError("no hypotheses were proposed, so test must not run")


def _gateway(tmp_path, base, allowlist, run_id="run-0001"):
    fixture = tmp_path / "assets.json"
    fixture.write_text(json.dumps({"assets": [
        {"asset_id": "WEB-01", "ip_or_url": base.rstrip("/") + "/", "criticality_tier": "high"}
    ]}), encoding="utf-8")
    return Gateway(exercise_run_id=run_id, mode="standalone", fixture=fixture,
                   allowlist=allowlist, out_dir=tmp_path / "out")


def test_notice_survives_orchestrator_run_and_reporting(tmp_path, serve_webapp):
    _app, base = serve_webapp("clean")
    allowlist = Allowlist.from_entries(["127.0.0.1/32"])
    registry = EngineRegistry()
    registry.register(_DroppingStub())
    campaign = Campaign(_gateway(tmp_path, base, allowlist), DryRunExecutor(allowlist),
                        engines=registry)

    from pandemonium_red.planner import AttackAction
    asset = AssetProfile("WEB-01", base.rstrip("/") + "/", "high")
    action = AttackAction(asset_id="WEB-01", target=base.rstrip("/") + "/", tool="",
                          technique="web-session", title="Web & Session engine",
                          engine="web-session")
    result = RoundResult()
    findings = campaign._run_engine(action, asset, "recon", result)

    # The coverage notice reached the caller as exactly one informational finding.
    notes = [f for f in findings if _DroppingStub.NOTE in (f.status_note or "")]
    assert len(notes) == 1
    note = notes[0]
    assert note.is_verified is False
    assert note.verification_state == "unverified"
    assert note.target_asset == "WEB-01"

    # It was never published and never counted as a verified vulnerability.
    assert result.verified == 0
    assert result.published == 0
    assert list((tmp_path / "out").glob("*.json")) == []

    # It survives into the rendered report, in the non-verified section only.
    markdown = to_markdown(findings, "run-0001")
    assert "dropped 7 generated endpoint hypothesis(es)" in markdown
    assert "## Not verified" in markdown
    # Nothing in this run is a verified finding.
    assert "_No verified findings in this run._" in markdown
