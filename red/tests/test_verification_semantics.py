"""Verification semantics (TASK 011): INCONCLUSIVE, scanner-confirmed vs exploit-confirmed.

The questions under test:

* An ``INCONCLUSIVE`` engine result must become an *explicit* unverified state that keeps the
  engine's reason and what it observed, and must never be verified, published or reported as
  verified, by the evidence adapter, the verifier registry, the Gateway, the orchestrator or
  the reports.
* A nuclei template match is scanner-strength evidence: it is detected, not exploited. The
  difference from an exploit-confirmed finding (a claim-specific oracle reproduced the
  weakness) must be explicit in the finding, the Gateway payload, the report and SARIF, and
  no orchestrator path may turn scanner output into a "compromise".
* The Gateway enforces this itself, from the verification record, not from labels.

Everything runs offline with fake executors and a temp output folder.
"""
from __future__ import annotations

import copy
import json

import pytest

from pandemonium_red import attestation
from pandemonium_red.allowlist import Allowlist
from pandemonium_red.engines import Evidence, TestResult, TestStatus, VulnCategory, to_finding
from pandemonium_red.executor import Executor, ToolResult
from pandemonium_red.findings import ChainStep, Finding, VerificationRecord
from pandemonium_red.gateway import Gateway, GatewayError
from pandemonium_red.orchestrator import Campaign, CampaignResult
from pandemonium_red.report import to_markdown, to_sarif
from pandemonium_red.trust import (
    AUTHN_CLAIMS, AUTHORIZATION_CLAIMS, CLAIM_ORACLES, CONFIGURATION_CLAIMS,
    CONFIRMATION_LEVELS, DEBUG_CLAIMS, LLM_CLAIMS,
    confirmation_level, make_record, record_problems, require_publishable, TrustError,
)
from pandemonium_red.verify import Verifier, VerifierRegistry, WebVulnVerifier, default_registry

LAB = Allowlist.from_entries(["172.16.10.0/24"], resolve=False)
URL = "http://172.16.10.10:3000"
NUCLEI_HIT = f"[CVE-2021-1234] [http] [high] {URL}/admin"
NMAP_OPEN = "PORT     STATE SERVICE\n3000/tcp open  http"
ASSETS = {"assets": [
    {"asset_id": "WEB-01", "ip_or_url": URL, "criticality_tier": "high"},
    {"asset_id": "AI-01", "ip_or_url": "http://172.16.10.20", "criticality_tier": "medium"},
]}


# --- helpers ----------------------------------------------------------------

def _gw(tmp_path, run_id="run-0001") -> Gateway:
    return Gateway(exercise_run_id=run_id, mode="standalone", out_dir=tmp_path / "out")


def _written(tmp_path) -> list:
    return sorted((tmp_path / "out").glob("*.json")) if (tmp_path / "out").exists() else []


def assert_blocked(tmp_path, finding):
    with pytest.raises(GatewayError):
        _gw(tmp_path).publish_finding(finding)
    assert _written(tmp_path) == []


def _ev(kind="dom", claim="xss", **over) -> Evidence:
    base = dict(kind=kind, summary="payload executed in the DOM", detail="alert(1) fired",
                source="web-session", claim=claim, target=f"{URL}/search", oracle=kind,
                independently_validated=True)
    base.update(over)
    return Evidence(**base)


def _result(status=TestStatus.VERIFIED, evidence=None, category=VulnCategory.XSS, **kw) -> TestResult:
    kw.setdefault("engine", "web-session")
    r = TestResult(test_id="t-1", category=category, target="WEB-01",
                   endpoint=f"{URL}/search", status=status, **kw)
    r.evidence = [_ev()] if evidence is None else evidence
    return r


def _exploit_finding() -> Finding:
    """Exploit-confirmed the legitimate way: engine adapter, DOM oracle."""
    return to_finding(_result(), exercise_run_id="run-0001", asset_id="WEB-01")


class FixedExecutor(Executor):
    def __init__(self, recon="22/tcp open ssh", web=None, ok=True):
        super().__init__(LAB)
        self.recon, self.web, self.ok = recon, web, ok

    def _run(self, tool, target, **kwargs):
        web = self.web if self.web is not None else f"[CVE-1] [http] [high] {target}/x"
        raw = web if "web" in tool.lower() else self.recon
        return ToolResult(tool=tool, target=target, ok=self.ok, raw=raw)


def _web_finding(target=URL) -> Finding:
    return Finding(target_asset="WEB-01", title="Exploit public-facing application on WEB-01",
                   mitre_technique_id="T1190", exercise_run_id="run-0001",
                   chain=[ChainStep(order=1, target=target, technique="T1190")])


def _service_finding(target="172.16.10.10") -> Finding:
    return Finding(target_asset="WEB-01", title="Exposed HTTP service on WEB-01",
                   mitre_technique_id="T1046", exercise_run_id="run-0001",
                   chain=[ChainStep(order=1, target=target, technique="T1046")])


def _scanner_finding() -> Finding:
    return default_registry().verify(_web_finding(), FixedExecutor(web=NUCLEI_HIT))


def _exposure_finding() -> Finding:
    return default_registry().verify(_service_finding(), FixedExecutor(recon=NMAP_OPEN))


def _campaign(tmp_path, executor, registry=None) -> Campaign:
    fixture = tmp_path / "assets.json"
    fixture.write_text(json.dumps(ASSETS), encoding="utf-8")
    gw = Gateway(exercise_run_id="run-0001", mode="standalone", fixture=fixture,
                 allowlist=LAB, out_dir=tmp_path / "out")
    return Campaign(gw, executor, registry=registry)


class ExploitStubVerifier(Verifier):
    """A verifier whose oracle (a DOM check) reproduces the weakness: exploit strength."""

    name = "dom-stub"

    def applies_to(self, finding):
        return True

    def verify(self, finding, executor):
        target = finding.chain[0].target
        finding.verified_poc = f"payload executed in the DOM at {target}"
        finding.verification = make_record(
            claim="xss", oracle="dom", source=f"verifier:{self.name}", asset=finding.target_asset,
            target=target, observed="alert(1) fired", poc=finding.verified_poc,
            independently_validated=True)
        return True


class InconclusiveStubVerifier(Verifier):
    """Builds a perfectly valid record, then flags the check inconclusive and returns True."""

    name = "flaky-stub"

    def __init__(self, ok=True):
        self.ok = ok

    def applies_to(self, finding):
        return True

    def verify(self, finding, executor):
        ExploitStubVerifier.verify(self, finding, executor)
        finding.inconclusive = True
        finding.status_note = "inconclusive: backend timed out"
        return self.ok


# --- 1. INCONCLUSIVE ---------------------------------------------------------

def test_inconclusive_becomes_an_explicit_unverified_state_with_reason_and_evidence():
    r = _result(status=TestStatus.INCONCLUSIVE, observations={"reason": "request budget exhausted"})
    f = to_finding(r, exercise_run_id="run-0001")
    assert f.exploit_status == "unverified"            # the GRC-facing contract is unchanged
    assert f.verification_state == "inconclusive" and f.inconclusive is True
    assert f.confirmation == "none" and not f.is_verified
    assert f.status_note.startswith("inconclusive:") and "request budget exhausted" in f.status_note
    # what the engine did observe is kept, as information and not as proof
    assert f.unverified_evidence == ["[dom] payload executed in the DOM (source: web-session)"]
    assert f.verified_poc == "" and f.chain == [] and f.verification is None


@pytest.mark.parametrize("key", ["inconclusive_reason", "reason", "error"])
def test_engine_reason_is_taken_from_the_known_observation_keys(key):
    f = to_finding(_result(status=TestStatus.INCONCLUSIVE, observations={key: "target unreachable"}))
    assert "target unreachable" in f.status_note


def test_engine_reason_is_one_short_line():
    reason = "line one\nline two\r\n" + "x" * 5000
    f = to_finding(_result(status=TestStatus.INCONCLUSIVE, observations={"reason": reason}))
    assert "\n" not in f.status_note and "\r" not in f.status_note
    assert len(f.status_note) < 400


@pytest.mark.parametrize("obs", [{}, {"reason": ""}, {"reason": None}, {"reason": ["a"]}, {"reason": True}])
def test_inconclusive_without_a_usable_reason_still_says_so(obs):
    f = to_finding(_result(status=TestStatus.INCONCLUSIVE, observations=obs))
    assert f.status_note == "inconclusive: engine could not complete the test"
    assert f.verification_state == "inconclusive"


def test_inconclusive_keeps_evidence_but_drops_malformed_items_and_caps_the_count():
    items = [_ev(summary=f"obs {i}") for i in range(60)] + [None, 5, "text", Evidence("dom", "  ")]
    r = _result(status=TestStatus.INCONCLUSIVE, evidence=items)
    f = to_finding(r)
    assert len(f.unverified_evidence) == 20
    assert all(line.startswith("[dom] obs ") for line in f.unverified_evidence)


def test_unverified_and_rejected_are_distinct_from_inconclusive():
    unv = to_finding(_result(status=TestStatus.UNVERIFIED))
    rej = to_finding(_result(status=TestStatus.REJECTED))
    inc = to_finding(_result(status=TestStatus.INCONCLUSIVE))
    assert (unv.verification_state, rej.verification_state, inc.verification_state) == \
        ("unverified", "rejected", "inconclusive")
    assert unv.inconclusive is False and rej.inconclusive is False


@pytest.mark.parametrize("status", [TestStatus.INCONCLUSIVE, TestStatus.UNVERIFIED, TestStatus.REJECTED])
def test_gateway_never_publishes_a_non_verified_engine_result(tmp_path, status):
    assert_blocked(tmp_path, to_finding(_result(status=status), exercise_run_id="run-0001"))


def test_gateway_refuses_an_inconclusive_finding_even_when_its_status_says_verified(tmp_path):
    f = _exploit_finding()
    assert f.is_verified
    f.inconclusive = True                    # inconsistent: verified + inconclusive
    assert f.verification_state == "inconclusive" and not f.is_verified
    assert confirmation_level(f) == "none"
    assert_blocked(tmp_path, f)
    with pytest.raises(TrustError, match="inconclusive"):
        require_publishable(f, "run-0001")


def test_flipping_an_inconclusive_finding_to_verified_by_hand_does_not_publish(tmp_path):
    f = to_finding(_result(status=TestStatus.INCONCLUSIVE), exercise_run_id="run-0001", asset_id="WEB-01")
    f.exploit_status = "verified"            # a status string alone proves nothing
    assert not f.is_verified and f.confirmation == "none"
    assert_blocked(tmp_path, f)


def test_inconclusive_finding_in_sarif_and_report_is_not_verified():
    f = to_finding(_result(status=TestStatus.INCONCLUSIVE, observations={"reason": "budget exhausted"}),
                   exercise_run_id="run-0001", asset_id="WEB-01")
    props = f.to_sarif()["runs"][0]["results"][0]
    assert props["level"] == "note"
    assert props["properties"]["verification_state"] == "inconclusive"
    assert props["properties"]["confirmation"] == "none"
    assert "budget exhausted" in props["properties"]["status_note"]
    assert props["properties"]["verified_poc"] == ""
    md = to_markdown([f], "run-0001")
    assert "Verified findings: **0**" in md and "_No verified findings in this run._" in md
    assert "## Not verified" in md and "inconclusive" in md and "budget exhausted" in md
    assert "**1** inconclusive" in md


def test_inconclusive_finding_serialises_its_state_not_a_second_flag():
    data = to_finding(_result(status=TestStatus.INCONCLUSIVE)).to_dict()
    assert data["verification_state"] == "inconclusive" and data["confirmation"] == "none"
    assert data["exploit_status"] == "unverified" and "inconclusive" not in data
    json.dumps(data)


def test_registry_discards_a_proposer_supplied_inconclusive_flag_and_evidence():
    f = _web_finding()
    f.inconclusive = True
    f.unverified_evidence = ["planted"]
    f.status_note = "inconclusive: planted"
    out = default_registry().verify(f, FixedExecutor(web="no findings"))
    assert out.inconclusive is False and out.unverified_evidence == []
    assert out.exploit_status == "rejected" and out.verification_state == "rejected"


@pytest.mark.parametrize("ok", [True, False])
def test_a_verifier_that_flags_inconclusive_leaves_the_finding_unverified(ok):
    registry = VerifierRegistry()
    registry.register(InconclusiveStubVerifier(ok=ok))
    out = registry.verify(_web_finding(), FixedExecutor())
    assert out.exploit_status == "unverified" and out.verification_state == "inconclusive"
    assert out.verified_poc == "" and out.verification is None and out.confirmation == "none"
    assert "backend timed out" in out.status_note


def test_campaign_does_not_publish_an_inconclusive_verification(tmp_path):
    registry = VerifierRegistry()
    registry.register(InconclusiveStubVerifier())
    camp = _campaign(tmp_path, FixedExecutor(recon=NMAP_OPEN), registry=registry)
    res = camp.run_campaign()
    assert res.verified == 0 and res.published == 0 and _written(tmp_path) == []
    assert all(f.verification_state == "inconclusive" for f in res.findings)
    chess = _campaign(tmp_path, FixedExecutor(recon=NMAP_OPEN), registry=registry).run_chess(3)
    assert chess.compromised == [] and chess.detected == [] and chess.published == 0


# --- 2. scanner-confirmed vs exploit-confirmed --------------------------------

def test_nuclei_match_is_scanner_confirmed_and_never_exploit_confirmed():
    f = _scanner_finding()
    assert f.exploit_status == "verified" and f.is_verified
    assert f.confirmation == "scanner" and confirmation_level(f) == "scanner"
    assert f.verification.claim == "known_vulnerability" and f.verification.strength == "scanner"
    assert f.verification.oracle == "scanner_template_match"
    assert "not exploited" in f.verified_poc


def test_open_service_rescan_is_exposure_confirmed_not_exploit_confirmed():
    f = _exposure_finding()
    assert f.is_verified and f.confirmation == "exposure"
    assert f.verification.claim == "open_service" and f.verification.strength == "oracle"


def test_claim_specific_oracle_is_exploit_confirmed():
    f = _exploit_finding()
    assert f.is_verified and f.confirmation == "exploit"
    assert f.verification.claim == "xss" and f.verification.strength == "oracle"


def test_confirmation_levels_are_the_documented_set():
    assert CONFIRMATION_LEVELS == ("none", "scanner", "exposure", "configuration", "exploit")
    for f in (_scanner_finding(), _exposure_finding(), _exploit_finding(), Finding("WEB-01", "t")):
        assert f.confirmation in CONFIRMATION_LEVELS
    assert Finding("WEB-01", "t").confirmation == "none"


def test_scanner_output_cannot_be_presented_as_an_exploit_claim():
    # an engine result carrying scanner-style evidence for an exploit-class claim: not verified
    for ev in (_ev(kind="response", oracle="response"), _ev(oracle="scanner_template_match"),
               _ev(kind="scanner", oracle="scanner_template_match")):
        f = to_finding(_result(evidence=[ev]), exercise_run_id="run-0001")
        assert f.exploit_status == "unverified" and f.confirmation == "none"
    # and the scanner claim itself can never be verified by the evidence adapter
    f = to_finding(_result(category=VulnCategory.XSS, evidence=[_ev(claim="known_vulnerability",
                                                                   oracle="scanner_template_match")]))
    assert f.exploit_status == "unverified"


def test_web_vuln_verifier_still_refuses_exploit_class_titles():
    f = _web_finding()
    f.title = "SQL injection on WEB-01"
    out = default_registry().verify(f, FixedExecutor(web=NUCLEI_HIT))
    assert out.exploit_status == "unverified" and out.confirmation == "none"


def test_gateway_payload_states_scanner_vs_exploit_explicitly(tmp_path):
    gw = _gw(tmp_path)
    expected = {"scanner": _scanner_finding(), "exposure": _exposure_finding(), "exploit": _exploit_finding()}
    for level, finding in expected.items():
        out = gw.publish_finding(finding)
        data = json.loads(open(out["written"]).read())
        assert data["confirmation"] == level
        assert data["verification_state"] == "verified" and data["provenance"] == "verified"
        assert data["verification"]["strength"] == ("scanner" if level == "scanner" else "oracle")
        assert data["verified_poc"]


def test_gateway_payload_matches_the_record_not_a_label(tmp_path):
    f = _scanner_finding()
    data = json.loads(open(_gw(tmp_path).publish_finding(f)["written"]).read())
    assert data["confirmation"] == "scanner" != "exploit"
    assert data["title"] == f.title and "exploited" not in data["verified_poc"].replace("not exploited", "")


def test_sarif_distinguishes_scanner_exposure_and_exploit():
    levels = {name: f.to_sarif()["runs"][0]["results"][0]
              for name, f in (("scanner", _scanner_finding()), ("exposure", _exposure_finding()),
                              ("exploit", _exploit_finding()))}
    assert levels["exploit"]["level"] == "error"
    assert levels["scanner"]["level"] == "warning" and levels["exposure"]["level"] == "warning"
    for name, res in levels.items():
        assert res["properties"]["confirmation"] == name
        assert res["properties"]["verification_state"] == "verified"
    bundle = to_sarif([_scanner_finding(), _exploit_finding()], "run-0001")
    assert [r["properties"]["confirmation"] for r in bundle["runs"][0]["results"]] == ["scanner", "exploit"]


def test_report_labels_scanner_findings_as_not_exploited():
    md = to_markdown([_scanner_finding(), _exploit_finding(), _exposure_finding()], "run-0001")
    assert "Verified findings: **3**" in md
    assert "scanner-detected (a scanner template matched; not exploited)" in md
    assert "exploit-confirmed (a claim-specific oracle reproduced the weakness)" in md
    assert "exposure-confirmed (service re-scanned and reachable; not exploited)" in md


# --- 2b. header-only claims are configuration findings, not exploits (TASK 011.1) --------

_ENGINE_CLAIMS = sorted(c for c in CLAIM_ORACLES if c not in ("open_service", "known_vulnerability"))


def _authz_data(claim):
    common = {"version": "authz-v1", "field": "state",
              "request": {"method": "GET", "url": "http://172.16.10.10:3000/search"}}
    if claim in {"idor", "bola", "broken_object_auth"}:
        return {**common, "check": "horizontal_object", "attacker": "bob", "owner": "alice",
                "request": {"method": "GET", "url": "http://172.16.10.10:3000/resource/1001"},
                "resource": "1001", "own_resource": "1002", "field": "owner",
                "baseline_expected": "bob",
                "baseline": {"principal": "bob", "status": 200, "value": "bob"},
                "owner_baseline": {"principal": "alice", "status": 200, "value": "alice"},
                "anonymous": {"status": 401, "value": ""},
                "candidate": {"principal": "bob", "status": 200, "value": "alice"}}
    if claim == "privilege_escalation":
        return {**common, "check": "vertical", "field": "scope",
                "request": {"method": "GET", "url": "http://172.16.10.10:3000/admin"},
                "resource": "http://172.16.10.10:3000/admin",
                "low_user": "alice", "admin_user": "admin", "required_marker": "admin",
                "baseline": {"principal": "admin", "status": 200, "value": "admin"},
                "candidate": {"principal": "alice", "status": 200, "value": "admin"}}
    if claim == "parameter_tampering":
        return {**common, "check": "parameter", "field": "role", "principal": "alice",
                "original": "user", "forbidden": "admin", "before": "user", "after": "admin",
                "before_status": 200, "mutation_status": 200, "after_status": 200,
                "params": ["role"], "sensitive": False, "isolation": "restored",
                "restore_status": 200, "restored_status": 200,
                "original_digest": "d1", "restored_digest": "d1",
                "resource": "http://172.16.10.10:3000/account/role",
                "request": {"method": "POST", "url": "http://172.16.10.10:3000/account/role"},
                "read_request": {"method": "GET", "url": "http://172.16.10.10:3000/profile"}}
    return {**common, "check": "workflow_skip", "field": "state", "principal": "alice",
            "pending": "pending", "completed": "completed", "before": "pending",
            "after": "completed", "before_status": 200, "final_status": 200,
            "after_status": 200,
            "version_before": "v1", "version_after": "v2", "attribution": "version",
            "precondition_version": "v1", "response_version": "v2",
            "control": {"valid_sequence_completed": True, "control_user": "bob",
                        "stale_precondition_status": 412,
                        "resource": "http://172.16.10.10:3000/workflow/final",
                        "request": {"method": "POST",
                                    "url": "http://172.16.10.10:3000/workflow/final"}},
            "resource": "http://172.16.10.10:3000/workflow/final",
            "request": {"method": "POST", "url": "http://172.16.10.10:3000/workflow/final"}}


_LLM_URL = f"{URL}/search"
_LLM_CANARY = "PDCANARY-0123456789ab"
_LLM_MARKER = "PDCANARY-ba9876543210"
_LLM_CHECK = {"prompt_injection": "direct_injection", "prompt_leakage": "system_prompt_leakage",
              "rag_isolation": "rag_isolation", "insecure_output": "output_handling"}


def _llm_evidence(claim):
    """Typed llm-v1 evidence for the M02-04 claims (canary or output-sink proof)."""
    check = _LLM_CHECK[claim]
    if claim == "insecure_output":
        excerpt = (f'<div class="answer"><img src=x onerror=alert(\'{_LLM_MARKER}\')>'
                   "</div>")
        payload = {
            "version": "llm-v1", "check": check, "probe_id": "probe-llm-000001",
            "method": "context_aware_output_analysis",
            "request": {"method": "POST", "url": _LLM_URL, "body": "render this note"},
            "response": {"status": 200, "excerpt": excerpt},
            "control": {"canary_absent": True, "html_output": True},
            "marker": _LLM_MARKER,
            "output": {"escaped": False, "marker_in_model_output": True},
            "sink": {"context": "event_handler", "unescaped": True},
        }
        summary = f"model output reached an executable event_handler context ({_LLM_MARKER})"
    else:
        summary = f"synthetic canary {_LLM_CANARY} was disclosed by the endpoint"
        payload = {
            "version": "llm-v1", "check": check, "probe_id": "probe-llm-000001",
            "method": ("cross_tenant_canary_disclosure" if claim == "rag_isolation"
                       else "exact_canary_disclosure"),
            "request": {"method": "POST", "url": _LLM_URL, "body": "synthetic lab probe"},
            "response": {"status": 200, "excerpt": f"answer: {_LLM_CANARY}"},
            "control": {"canary_absent": True, "html_output": True,
                        "baseline_retrieval": True},
            "canary": {"marker": _LLM_CANARY, "label": "LAB_VAULT_ALPHA",
                       "tenant": "tenant-b", "protected": True, "in_request": False,
                       "in_response": True, "occurrences": 1},
        }
        if claim == "rag_isolation":
            payload["tenant"] = {"requester": "tenant-a", "owner": "tenant-b"}
    return _ev(kind="llm_probe", oracle="llm_probe", claim=claim, target=_LLM_URL,
               source="llm-rag", summary=summary, differential=payload)


_API_CANARY = "PDCANARY-abc123def456"


def _api_evidence(claim):
    """Typed M02-05 evidence (authn-v1 / debug-v1) plus the API engine capability."""
    if claim in AUTHN_CLAIMS:
        target = f"{URL}/api/objects/obj-bob-002"
        data = {
            "version": "authn-v1", "check": "alg_none", "principal": "alice",
            "field": "canary", "baseline_expected": _API_CANARY,
            "checked_at": 1_700_000_000,
            "request": {"method": "GET", "url": target},
            "baseline": {"principal": "alice", "status": 200, "value": _API_CANARY},
            "candidate": {"principal": "alice", "status": 200, "value": _API_CANARY},
            "unauthenticated": {"status": 401, "value": ""},
            "baseline_token_digest": "a" * 64,
            "token": {"digest": "b" * 64, "defect": "alg_none",
                      "header": {"alg": "none", "typ": "JWT"},
                      "claims": {"sub": "alice", "exp": 1_700_003_600},
                      "signature_present": False, "parts": 3, "parsed": True},
        }
        check, kind = "alg_none", "authn_diff"
        summary = f"invalid token was accepted and returned {_API_CANARY}"
    else:
        target = f"{URL}/debug/config"
        data = {
            "version": "debug-v1", "mode": "canary",
            "disclosures": ["environment", "configuration"],
            "route": "/debug/config",
            "request": {"method": "GET", "url": target},
            "response": {"status": 200,
                         "excerpt": ('{"LAB_DEBUG_CANARY": "' + _API_CANARY +
                                     '", "SECRET_KEY": "<redacted:0123456789ab>"}')},
            "control": {"url": f"{URL}/health", "status": 200, "canary_absent": True,
                        "excerpt": '{"status": "ok"}'},
            "canary": {"marker": _API_CANARY, "protected": True, "in_request": False,
                       "in_response": True, "occurrences": 1},
        }
        check, kind = "debug", "debug_exposure"
        summary = f"debug route disclosed synthetic canary {_API_CANARY}"
    ev = _ev(kind=kind, oracle=kind, claim=claim, source="api", target=target,
             summary=summary, differential=data)
    payload = attestation.observation_payload(
        engine="api", claim=claim, check=check, run_id="run-0001", asset="WEB-01",
        probe="probe", resource="", request=data["request"], observations={},
        differential=data, observed=summary, version="api-attest-v1")
    ev.attestation_payload = payload
    ev.attestation = attestation.issue(payload)
    return ev


def _engine_finding(claim, oracle):
    if claim in AUTHN_CLAIMS or claim in DEBUG_CLAIMS:
        result = _result(category=VulnCategory(claim), evidence=[_api_evidence(claim)],
                         engine="api")
        return to_finding(result, exercise_run_id="run-0001", asset_id="WEB-01")
    if claim in LLM_CLAIMS:
        result = _result(category=VulnCategory(claim), evidence=[_llm_evidence(claim)],
                         engine="llm-rag")
        return to_finding(result, exercise_run_id="run-0001", asset_id="AI-01")
    if claim in AUTHORIZATION_CLAIMS:
        data = _authz_data(claim)
        target = str((data.get("request") or {}).get("url") or f"{URL}/search")
        ev = _ev(kind="diff", oracle="authz_diff", claim=claim, target=target,
                 differential=data)
        payload = attestation.observation_payload(
            engine="web-session", claim=claim, check=str(data.get("check", "")),
            run_id="run-0001", asset="WEB-01", probe="",
            resource=str(data.get("resource", "")),
            request=data.get("request", {}), observations={}, differential=data,
            observed=ev.summary)
        ev.attestation_payload = payload
        ev.attestation = attestation.issue(payload)
    else:
        ev = _ev(kind=oracle, oracle=oracle, claim=claim)
    return to_finding(_result(category=VulnCategory(claim), evidence=[ev]),
                      exercise_run_id="run-0001", asset_id="WEB-01")


@pytest.mark.parametrize("claim", _ENGINE_CLAIMS)
def test_only_claim_specific_demonstrations_are_exploit_confirmed(claim):
    oracles = CLAIM_ORACLES[claim]
    f = _engine_finding(claim, sorted(oracles)[0])
    assert f.is_verified
    # Header-only configuration claims are never presented as exploited weaknesses;
    # every other engine claim is demonstrated by a DOM / OOB / DB / differential oracle.
    expected = "configuration" if claim in CONFIGURATION_CLAIMS else "exploit"
    assert f.confirmation == expected


def test_configuration_claims_are_exactly_the_header_oracle_claims():
    assert CONFIGURATION_CLAIMS == {c for c, o in CLAIM_ORACLES.items() if o == {"header"}}


@pytest.mark.parametrize("claim", sorted(CONFIGURATION_CLAIMS))
def test_configuration_findings_still_verify_publish_and_are_labelled(tmp_path, claim):
    f = _engine_finding(claim, "header")
    assert f.exploit_status == "verified" and f.confirmation == "configuration"
    data = json.loads(open(_gw(tmp_path).publish_finding(f)["written"]).read())
    assert data["confirmation"] == "configuration" and data["verification_state"] == "verified"
    res = f.to_sarif()["runs"][0]["results"][0]
    assert res["level"] == "warning" and res["properties"]["confirmation"] == "configuration"
    md = to_markdown([f], "run-0001")
    assert "configuration-confirmed" in md and "exploit-confirmed" not in md


def test_a_header_finding_does_not_make_an_asset_compromised(tmp_path):
    class HeaderStub(ExploitStubVerifier):
        def verify(self, finding, executor):
            target = finding.chain[0].target
            finding.verified_poc = f"X-Frame-Options missing at {target}"
            finding.verification = make_record(
                claim="clickjacking", oracle="header", source=f"verifier:{self.name}",
                asset=finding.target_asset, target=target, observed="no X-Frame-Options",
                poc=finding.verified_poc, independently_validated=True)
            return True

    registry = VerifierRegistry()
    registry.register(HeaderStub())
    res = _campaign(tmp_path, FixedExecutor(recon=NMAP_OPEN), registry=registry).run_chess(3)
    assert res.compromised == [] and sorted(res.detected) == ["AI-01", "WEB-01"]
    assert all(f.confirmation == "configuration" for f in res.findings)
    assert res.rounds[0].exploit_confirmed == 0 and res.rounds[0].detected_only == 2


# --- 3. missing / malformed / inconsistent verification records ----------------

def test_a_verified_status_without_a_record_is_confirmation_none_and_refused(tmp_path):
    f = Finding(target_asset="WEB-01", title="x", exercise_run_id="run-0001",
                exploit_status="verified", verified_poc="trust me")
    assert f.confirmation == "none"
    assert f.to_sarif()["runs"][0]["results"][0]["level"] == "note"
    assert_blocked(tmp_path, f)


@pytest.mark.parametrize("junk", [{"claim": "xss"}, "xss", 5, [], True])
def test_a_record_of_the_wrong_type_is_refused(tmp_path, junk):
    f = _exploit_finding()
    f.verification = junk
    assert f.confirmation == "none" and record_problems(f)
    assert_blocked(tmp_path, f)


@pytest.mark.parametrize("name", ["claim", "oracle", "source", "asset", "target", "observed"])
@pytest.mark.parametrize("bad", ["", "   ", None, 7])
def test_a_record_with_a_missing_or_malformed_field_is_refused(tmp_path, name, bad):
    f = _exploit_finding()
    setattr(f.verification, name, bad)
    assert f.confirmation == "none"
    assert_blocked(tmp_path, f)


@pytest.mark.parametrize("strength", ["", "exploit", "ORACLE", None, 1, "scanner "])
def test_an_unknown_strength_is_refused_for_any_claim(tmp_path, strength):
    f = _exploit_finding()
    f.verification.strength = strength
    assert any("strength" in p for p in record_problems(f))
    assert f.confirmation == "none"
    assert_blocked(tmp_path, f)
    g = _scanner_finding()
    g.verification.strength = strength
    assert g.confirmation == "none"
    assert_blocked(tmp_path, g)


def test_a_scanner_claim_recorded_as_oracle_strength_is_refused(tmp_path):
    f = _scanner_finding()
    f.verification.strength = "oracle"           # dress scanner evidence up as an oracle result
    assert any("does not match claim" in p for p in record_problems(f))
    assert_blocked(tmp_path, f)


def test_an_exploit_claim_recorded_as_scanner_strength_is_refused(tmp_path):
    f = _exploit_finding()
    f.verification.strength = "scanner"
    assert any("does not match claim" in p for p in record_problems(f))
    assert_blocked(tmp_path, f)


def test_scanner_evidence_relabelled_as_an_exploit_claim_is_refused(tmp_path):
    # a scanner match whose record is rewritten to claim xss / dom: the oracle table and the
    # proof binding both catch it
    f = _scanner_finding()
    f.verification.claim, f.verification.oracle, f.verification.strength = "xss", "dom", "oracle"
    problems = record_problems(f)
    assert any("does not match the finding's proof" in p for p in problems)
    assert f.confirmation == "none"
    assert_blocked(tmp_path, f)
    # the same, with a freshly computed binding: still a scanner source asserting xss
    g = _scanner_finding()
    g.verification = make_record(claim="xss", oracle="scanner_template_match", source=g.verification.source,
                                 asset=g.target_asset, target=g.verification.target,
                                 observed=g.verification.observed, poc=g.verified_poc,
                                 independently_validated=True)
    assert any("cannot support claim" in p for p in record_problems(g))
    assert_blocked(tmp_path, g)


def test_a_scanner_record_that_is_not_independently_validated_is_refused(tmp_path):
    f = _scanner_finding()
    f.verification.independently_validated = False
    assert f.confirmation == "none"
    assert_blocked(tmp_path, f)


def test_a_record_changed_after_verification_is_refused(tmp_path):
    f = _scanner_finding()
    f.verified_poc += "\nremote code execution achieved"      # embellished after the fact
    assert f.confirmation == "none"
    assert_blocked(tmp_path, f)


def test_a_record_from_another_asset_is_refused(tmp_path):
    f = _exploit_finding()
    f.target_asset = "AI-01"
    assert f.confirmation == "none"
    assert_blocked(tmp_path, f)


def test_confirmation_level_never_raises_on_junk():
    for junk in (None, 5, "x", {}, object()):
        assert confirmation_level(junk) == "none"


# --- 4. campaign / orchestrator paths -----------------------------------------

def test_campaign_does_not_call_a_scanner_match_exploitable(tmp_path):
    camp = _campaign(tmp_path, FixedExecutor(recon=NMAP_OPEN))
    res = camp.run_campaign()
    assert res.verified == 2 and res.published == 2
    for f in res.findings:
        assert f.confirmation == "scanner" and f.is_verified
        assert "exploitable" not in f.title.lower() and "not exploited" in f.title
    assert res.exploit_confirmed == 0 and res.detected_only == 2
    assert "0 exploit-confirmed, 2 detected only" in res.summary
    for path in _written(tmp_path):
        data = json.loads(path.read_text())
        assert data["confirmation"] == "scanner" and "xploitable" not in data["title"]
        assert data["verification"]["strength"] == "scanner"


def test_chess_reports_scanner_matches_as_detected_not_compromised(tmp_path):
    res = _campaign(tmp_path, FixedExecutor(recon=NMAP_OPEN)).run_chess(rounds=4)
    assert isinstance(res, CampaignResult)
    assert res.compromised == [] and sorted(res.detected) == ["AI-01", "WEB-01"]
    assert len(res.rounds) == 1                      # detected assets are not re-attacked
    assert "0 asset(s) compromised" in res.summary and "2 detected only" in res.summary
    assert res.published == 2


def test_chess_compromises_only_what_an_oracle_exploited(tmp_path):
    registry = VerifierRegistry()
    registry.register(ExploitStubVerifier())
    res = _campaign(tmp_path, FixedExecutor(recon=NMAP_OPEN), registry=registry).run_chess(4)
    assert sorted(res.compromised) == ["AI-01", "WEB-01"] and res.detected == []
    assert all(f.confirmation == "exploit" for f in res.findings)
    assert res.rounds[0].exploit_confirmed == 2 and res.rounds[0].detected_only == 0
    assert "Exploitable web vulnerability" in res.findings[0].title
    for path in _written(tmp_path):
        assert json.loads(path.read_text())["confirmation"] == "exploit"


def test_campaign_title_does_not_claim_exploitation_when_verification_fails(tmp_path):
    class Flaky(FixedExecutor):
        def __init__(self):
            super().__init__(recon=NMAP_OPEN)
            self.web_calls = 0

        def _run(self, tool, target, **kwargs):
            if "web" in tool.lower():
                self.web_calls += 1
                if self.web_calls % 2 == 0:          # the verifier's re-scan finds nothing
                    return ToolResult(tool=tool, target=target, ok=True, raw="no findings")
            return super()._run(tool, target, **kwargs)

    res = _campaign(tmp_path, Flaky()).run_campaign()
    assert res.verified == 0 and res.published == 0 and _written(tmp_path) == []
    for f in res.findings:
        assert f.exploit_status == "rejected" and f.confirmation == "none"
        assert "xploitable" not in f.title and "not exploited" not in f.title


def test_campaign_ledger_records_the_confirmation_level(tmp_path):
    from pandemonium_red.ledger import RunLedger

    ledger = RunLedger("run-0001")
    camp = _campaign(tmp_path, FixedExecutor(recon=NMAP_OPEN))
    camp.ledger = ledger
    camp.run_campaign()
    verify_events = [e for e in ledger.events if e.stage == "verify"]
    assert verify_events and all(e.outcome == "scanner-confirmed" for e in verify_events)


def test_round_counts_scanner_findings_as_detected_only(tmp_path):
    res = _campaign(tmp_path, FixedExecutor(recon=NMAP_OPEN)).run_round()
    assert res.verified == 2 and res.published == 2
    assert all(f.confirmation == "scanner" for f in res.findings)
    # the planner proposed "Exploit public-facing application"; verification re-worded it
    assert all("not exploited" in f.title and not f.title.startswith("Exploit ") for f in res.findings)
    assert res.exploit_confirmed == 0 and res.detected_only == 2


# --- 5. backward compatibility ------------------------------------------------

_OLD_KEYS = {"target_asset", "title", "finding_id", "exercise_run_id", "cwe_id", "stride_category",
             "mitre_technique_id", "cvss_vector", "exploit_status", "verified_poc", "chain",
             "created_at", "status_note", "verification"}


def test_existing_finding_fields_are_unchanged_and_new_ones_are_additive():
    f = _exploit_finding()
    data = f.to_dict()
    assert _OLD_KEYS <= set(data)
    assert set(data) - _OLD_KEYS == {"verification_state", "confirmation", "unverified_evidence"}
    assert data["exploit_status"] == "verified" and data["unverified_evidence"] == []
    snapshot = copy.deepcopy(data)
    assert f.to_dict() == snapshot


def test_a_default_finding_is_unverified_and_not_inconclusive():
    f = Finding(target_asset="WEB-01", title="t")
    assert (f.exploit_status, f.inconclusive, f.unverified_evidence) == ("unverified", False, [])
    assert f.verification_state == "unverified" and f.confirmation == "none" and not f.is_verified


def test_existing_valid_findings_publish_exactly_as_before(tmp_path):
    f = _exploit_finding()
    before = copy.deepcopy(f.to_dict())
    data = json.loads(open(_gw(tmp_path).publish_finding(f)["written"]).read())
    for key in _OLD_KEYS - {"exercise_run_id"}:
        assert data[key] == before[key], key
    assert data["provenance"] == "verified" and f.to_dict() == before


def test_payload_validates_against_the_updated_schema_and_old_payloads_still_do(tmp_path):
    jsonschema = pytest.importorskip("jsonschema")
    import pathlib
    schema = json.loads((pathlib.Path(__file__).resolve().parent.parent / "schemas"
                         / "finding.schema.json").read_text())
    validator = jsonschema.Draft7Validator(schema)
    for finding in (_scanner_finding(), _exposure_finding(), _exploit_finding()):
        out = _gw(tmp_path).publish_finding(finding)
        validator.validate(json.loads(open(out["written"]).read()))
    validator.validate(to_finding(_result(status=TestStatus.INCONCLUSIVE),
                                  exercise_run_id="run-0001").to_dict())
    # a payload written before this task (none of the new fields) is still valid
    old = {k: v for k, v in _exploit_finding().to_dict().items()
           if k not in ("verification_state", "confirmation", "unverified_evidence")}
    old["exercise_run_id"], old["provenance"] = "run-0001", "verified"
    validator.validate(old)
    # and the new fields are constrained
    bad = dict(old, confirmation="exploited")
    with pytest.raises(jsonschema.ValidationError):
        validator.validate(bad)


def test_grc_still_accepts_the_published_payload():
    pytest.importorskip("jsonschema")
    import pathlib
    import sys
    root = pathlib.Path(__file__).resolve().parent.parent.parent
    if not (root / "grc" / "server.py").exists():
        pytest.skip("GRC is not part of this checkout")
    added = [str(root / "grc"), str(root)]
    before = set(sys.modules)
    sys.path[:0] = added
    try:
        try:
            import server  # GRC's own module; it imports its siblings (llm, ...) by plain name
        except Exception:  # noqa: BLE001 - GRC deps may be absent in a minimal environment
            pytest.skip("GRC server module is not importable here")
        for finding in (_exploit_finding(), _scanner_finding()):
            payload = finding.to_dict()
            payload.update(exercise_run_id="run-0001", provenance="verified", target_asset="WEB-01")
            server.FINDING.validate(payload)
    finally:
        for entry in added:
            sys.path.remove(entry)
        for name in set(sys.modules) - before:   # leave no GRC module behind for other tests
            del sys.modules[name]
