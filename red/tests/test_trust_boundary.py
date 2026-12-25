"""The evidence -> verification -> GRC trust boundary (TASK 007).

Question under test: can an engine or a scanner get a finding marked ``verified`` and
published without independent evidence that supports the *specific* claim? Every test
that matters goes through the real boundaries — ``to_finding``, ``VerifierRegistry``,
``Campaign`` (round / campaign / chess) and ``Gateway.publish_finding`` — and asserts on
what actually reaches the publication sink (a file in standalone mode, the POST payload in
integrated mode), not on a helper in isolation.
"""
from __future__ import annotations

import copy
import json

import pytest

from pandemonium_red import attestation
from pandemonium_red.allowlist import Allowlist
from pandemonium_red.engines import (
    Evidence, TestResult, TestStatus, VulnCategory, to_finding,
)
from pandemonium_red.engines.evidence import evaluate_result
from pandemonium_red.executor import Executor, ToolResult
from pandemonium_red.findings import ChainStep, Finding, VerificationRecord
from pandemonium_red.gateway import Gateway, GatewayError
from pandemonium_red.orchestrator import Campaign
from pandemonium_red.trust import (
    CLAIM_ORACLES, TRUSTED_SOURCES, make_record, record_problems, same_target,
)
from pandemonium_red.verify import (
    OpenServiceVerifier, Verifier, VerifierRegistry, WebVulnVerifier, default_registry,
    open_port_lines, web_template_hits,
)

LAB = Allowlist.from_entries(["172.16.10.0/24"], resolve=False)
URL = "http://172.16.10.10:3000"
NUCLEI_HIT = f"[CVE-2021-1234] [http] [high] {URL}/admin"
NMAP_OPEN = "PORT     STATE SERVICE\n3000/tcp open  http"


# --- helpers ----------------------------------------------------------------

def _gw(tmp_path, run_id="run-0001") -> Gateway:
    return Gateway(exercise_run_id=run_id, mode="standalone", out_dir=tmp_path / "out")


def _published(tmp_path) -> list:
    return sorted((tmp_path / "out").glob("*.json")) if (tmp_path / "out").exists() else []


def assert_blocked(tmp_path, finding, run_id="run-0001"):
    """Publishing must raise and must leave nothing behind."""
    with pytest.raises(GatewayError):
        _gw(tmp_path, run_id).publish_finding(finding)
    assert _published(tmp_path) == []


def _ev(kind="db_oracle", **over) -> Evidence:
    base = dict(kind=kind, summary="oracle returned the DB version", detail="SQLITE_VERSION=3.45",
                source="web-session", claim="sqli", target=f"{URL}/search", oracle=kind,
                independently_validated=True)
    base.update(over)
    return Evidence(**base)


def _result(status=TestStatus.VERIFIED, evidence=None, category=VulnCategory.SQLI, **kw) -> TestResult:
    kw.setdefault("engine", "web-session")
    r = TestResult(test_id="t-1", category=category, target="WEB-01",
                   endpoint=f"{URL}/search", status=status, **kw)
    r.evidence = [_ev()] if evidence is None else evidence
    return r


class FixedExecutor(Executor):
    """Returns canned scan output per tool; the allowlist is still enforced."""

    def __init__(self, recon="22/tcp open ssh", web=None, ok=True):
        super().__init__(LAB)
        self.recon, self.web, self.ok = recon, web, ok
        self.runs: list[tuple[str, str]] = []

    def _run(self, tool, target, **kwargs):
        self.runs.append((tool, target))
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


def _good_finding() -> Finding:
    """A finding verified the legitimate way (engine adapter, full contract)."""
    return to_finding(_result(), exercise_run_id="run-0001", asset_id="WEB-01")


ASSETS = {"assets": [
    {"asset_id": "WEB-01", "ip_or_url": URL, "criticality_tier": "high"},
    {"asset_id": "AI-01", "ip_or_url": "http://172.16.10.20", "criticality_tier": "medium"},
]}


def _campaign(tmp_path, executor, registry=None) -> Campaign:
    fixture = tmp_path / "assets.json"
    fixture.write_text(json.dumps(ASSETS), encoding="utf-8")
    gw = Gateway(exercise_run_id="run-0001", mode="standalone", fixture=fixture,
                 allowlist=LAB, out_dir=tmp_path / "out")
    return Campaign(gw, executor, registry=registry)


# --- 1. VERIFIED with no evidence -------------------------------------------

@pytest.mark.parametrize("evidence", [[], None])
def test_verified_status_with_no_evidence_is_not_verified_or_published(tmp_path, evidence):
    r = _result(evidence=[] if evidence is None else evidence)
    f = to_finding(r, exercise_run_id="run-0001")
    assert f.exploit_status == "unverified" and f.verification is None and f.verified_poc == ""
    assert "no usable evidence" in f.status_note
    assert_blocked(tmp_path, f)


# --- 2. VERIFIED with malformed evidence --------------------------------------

BAD_EVIDENCE = [
    [None], [5], ["text"], [{"kind": "db_oracle"}], [{"summary": "no kind"}],
    [Evidence("db_oracle", "   ")], [Evidence(kind=5, summary="x", source="web-session")],
    [_ev(source=5)], [_ev(claim=None)], [_ev(target=["x"])], "not a list", {"a": 1},
    [{"kind": "db_oracle", "summary": "s", "independently_validated": "yes"}],
]


@pytest.mark.parametrize("evidence", BAD_EVIDENCE)
def test_verified_status_with_malformed_evidence_never_verifies(tmp_path, evidence):
    f = to_finding(_result(evidence=evidence), exercise_run_id="run-0001")
    assert f.exploit_status == "unverified" and f.verification is None
    assert_blocked(tmp_path, f)


# --- 3. generic scanner severity / HTTP response is not proof -----------------

@pytest.mark.parametrize("kind", ["response", "request", "scanner", "severity", "log", ""])
def test_generic_traffic_or_scanner_evidence_is_not_an_oracle(tmp_path, kind):
    ev = _ev(kind=kind, oracle=kind, summary="nuclei reports [critical] SQL injection")
    f = to_finding(_result(evidence=[ev]), exercise_run_id="run-0001")
    assert f.exploit_status == "unverified"
    assert_blocked(tmp_path, f)


def test_http_response_with_an_oracle_label_is_still_not_an_oracle(tmp_path):
    # claiming oracle="db_oracle" on a raw response does not turn it into one
    f = to_finding(_result(evidence=[_ev(kind="response", oracle="db_oracle")]), exercise_run_id="run-0001")
    assert f.exploit_status == "unverified"


def test_evidence_not_independently_validated_does_not_verify():
    f = to_finding(_result(evidence=[_ev(independently_validated=False)]), exercise_run_id="run-0001")
    assert f.exploit_status == "unverified" and "independently" in f.status_note


@pytest.mark.parametrize("title", ["SQL injection on WEB-01", "Reflected XSS", "SSRF in /fetch",
                                   "Remote code execution (rce)", "Cross-site request forgery"])
def test_scanner_severity_cannot_verify_an_exploit_class_claim(tmp_path, title):
    f = Finding(target_asset="WEB-01", title=title, mitre_technique_id="T1190", exercise_run_id="run-0001",
                chain=[ChainStep(order=1, target=URL, technique="T1190")])
    ex = FixedExecutor(web=NUCLEI_HIT)
    default_registry().verify(f, ex)
    assert f.exploit_status == "unverified" and f.verification is None   # no verifier judges it
    assert ex.runs == []                                                 # not even scanned
    assert_blocked(tmp_path, f)


@pytest.mark.parametrize("web", [
    "[high]", "severity: high", "high", "[critical] x", "[high] /admin", "[inf] [high]",
    "[CVE-1] [http] [high] x", "[CVE-1] [http] [high] /admin", "[CVE-1] [http] [high] ftp://172.16.10.10/x",
    "[CVE-1] [http] [low] " + URL, "[CVE-1] [http] [info] " + URL, "[CVE-1] [http] [unknown] " + URL,
    "[] [http] [high] " + URL, "[CVE-1] [] [high] " + URL, "no issues found [high] " + URL,
])
def test_bare_or_malformed_scanner_severity_is_rejected(web):
    f = default_registry().verify(_web_finding(), FixedExecutor(web=web))
    assert f.exploit_status == "rejected" and f.verified_poc == "" and f.verification is None


# --- 4. evidence that does not match the claim -------------------------------

@pytest.mark.parametrize("over", [
    dict(claim="xss"), dict(claim=""),                          # wrong / missing claim
    dict(kind="oob", oracle="oob"),                              # oracle valid only for ssrf/xss
    dict(kind="dom", oracle="dom"),
    dict(kind="header", oracle="header"),
    dict(oracle="oob"),                                          # kind and oracle disagree
    dict(oracle="scanner_template_match"),
])
def test_evidence_for_a_different_claim_or_oracle_does_not_verify(over):
    f = to_finding(_result(evidence=[_ev(**over)]), exercise_run_id="run-0001")
    assert f.exploit_status == "unverified" and f.verification is None


def test_claim_matching_ignores_case_and_padding_only():
    f = to_finding(_result(evidence=[_ev(claim=" SQLI ")]), exercise_run_id="run-0001")
    assert f.exploit_status == "verified" and f.verification.claim == "sqli"


@pytest.mark.parametrize("category", ["graphql"])
def test_categories_without_a_defined_oracle_cannot_be_verified(category):
    assert category not in CLAIM_ORACLES
    r = _result(category=VulnCategory(category), evidence=[_ev(claim=category, kind="diff", oracle="diff")])
    assert evaluate_result(r).state == "unverified"
    assert to_finding(r, exercise_run_id="run-0001").exploit_status == "unverified"


@pytest.mark.parametrize("category", ["jwt", "debug_endpoint"])
def test_api_claims_require_their_typed_oracle_and_engine_attestation(category):
    """M02-05: a bare diff/authn label or a bare debug label never verifies.

    The API claims have an oracle, but only the typed ``authn-v1`` / ``debug-v1``
    record plus the engine-issued capability can use it. A generic differential or a
    debug-looking route name is refused.
    """
    assert category in CLAIM_ORACLES
    for over in (dict(kind="diff", oracle="diff"),
                 dict(kind="authn_diff", oracle="authn_diff"),
                 dict(kind="debug_exposure", oracle="debug_exposure")):
        r = _result(category=VulnCategory(category),
                    evidence=[_ev(claim=category, source="api", **over)], engine="api")
        assert evaluate_result(r).state == "unverified"
        assert to_finding(r, exercise_run_id="run-0001").exploit_status == "unverified"


@pytest.mark.parametrize("category", ["prompt_injection", "prompt_leakage", "rag_isolation",
                                      "insecure_output"])
def test_llm_categories_require_the_typed_probe_record(category):
    """M02-04: an LLM claim has an oracle, but only the typed llm_probe record can use it.

    Any other oracle kind, or llm_probe evidence without the typed canary/output record,
    is refused — a model's own words never verify.
    """
    assert category in CLAIM_ORACLES
    for over in (dict(kind="diff", oracle="diff"), dict(kind="dom", oracle="dom"),
                 dict(kind="llm_probe", oracle="llm_probe")):
        r = _result(category=VulnCategory(category), evidence=[_ev(claim=category, **over)])
        assert evaluate_result(r).state == "unverified"
        assert to_finding(r, exercise_run_id="run-0001").exploit_status == "unverified"


def test_scanner_oracle_cannot_back_an_engine_category():
    f = to_finding(_result(evidence=[_ev(kind="db_oracle", oracle="scanner_template_match")]),
                   exercise_run_id="run-0001")
    assert f.exploit_status == "unverified"


def test_unrelated_evidence_does_not_ride_along_with_a_supporting_item():
    # one supporting item verifies; the junk item is not rendered into the proof
    r = _result(evidence=[_ev(kind="response", oracle="response", summary="junk 200 OK"), _ev()])
    f = to_finding(r, exercise_run_id="run-0001")
    assert f.exploit_status == "verified"
    assert "junk 200 OK" not in f.verified_poc and "SQLITE_VERSION" in f.verified_poc


# --- 5. evidence belonging to a different target ------------------------------

@pytest.mark.parametrize("target", ["http://172.16.10.99:3000/search", "http://8.8.8.8/search",
                                    "WEB-02", "", "http://172.16.10.10:9999/search"])
def test_evidence_observed_against_a_different_target_does_not_verify(tmp_path, target):
    f = to_finding(_result(evidence=[_ev(target=target)]), exercise_run_id="run-0001")
    assert f.exploit_status == "unverified" and "different target" in f.status_note
    assert_blocked(tmp_path, f)


def test_nuclei_match_on_another_host_is_not_a_match_for_this_target():
    other = "[CVE-1] [http] [high] http://172.16.10.99:3000/x"
    f = default_registry().verify(_web_finding(), FixedExecutor(web=other))
    assert f.exploit_status == "rejected"
    # a same-host match with a different port is not this target either
    f = default_registry().verify(_web_finding(), FixedExecutor(web="[CVE-1] [http] [high] http://172.16.10.10:9999/x"))
    assert f.exploit_status == "rejected"


def test_nmap_output_about_another_host_is_not_evidence():
    out = "Nmap scan report for 172.16.10.77\nPORT STATE SERVICE\n22/tcp open ssh"
    f = default_registry().verify(_service_finding(), FixedExecutor(recon=out))
    assert f.exploit_status == "rejected"
    ok = "Nmap scan report for 172.16.10.10\nPORT STATE SERVICE\n22/tcp open ssh"
    assert default_registry().verify(_service_finding(), FixedExecutor(recon=ok)).exploit_status == "verified"


def test_record_moved_to_another_asset_or_target_is_refused(tmp_path):
    f = _good_finding()
    g = copy.deepcopy(f)
    g.target_asset = "DC-01"
    assert any("different asset" in p for p in record_problems(g))
    assert_blocked(tmp_path, g)
    h = copy.deepcopy(f)
    h.chain = [ChainStep(order=1, target="http://10.10.30.10", technique="T1190")]
    h.target_asset = "DC-01"
    h.verification.asset = "DC-01"
    assert any("does not match the finding's target" in p or "does not match" in p for p in record_problems(h))


# --- 6. untrusted or unsupported source ---------------------------------------

@pytest.mark.parametrize("source", ["", "evil-engine", "verifier:made-up", "WEB-SESSION", " web-session"])
def test_evidence_from_an_untrusted_source_does_not_verify(tmp_path, source):
    f = to_finding(_result(evidence=[_ev(source=source)]), exercise_run_id="run-0001")
    assert f.exploit_status == "unverified" and f.verification is None
    assert "not trusted" in f.status_note or "engine" in f.status_note
    assert_blocked(tmp_path, f)


def test_evidence_source_must_match_the_producing_engine():
    f = to_finding(_result(engine="api", evidence=[_ev(source="web-session")]), exercise_run_id="run-0001")
    assert f.exploit_status == "unverified"
    f = to_finding(_result(engine="", evidence=[_ev(source="")]), exercise_run_id="run-0001")
    assert f.exploit_status == "unverified"


def test_a_verifier_that_was_never_registered_is_not_a_trusted_source(tmp_path):
    class Rogue(Verifier):
        name = "rogue"

        def applies_to(self, finding):
            return True

        def verify(self, finding, executor):
            finding.verified_poc = "trust me"
            finding.verification = make_record(
                claim="open_service", oracle="port_state_rescan", source="verifier:rogue",
                asset=finding.target_asset, target=URL, observed="trust me",
                poc="trust me", independently_validated=True)
            return True

    assert "verifier:rogue" not in TRUSTED_SOURCES
    f = _service_finding()
    f.chain[0].target = URL
    # applied directly (bypassing registration) it still cannot reach GRC
    Rogue().verify(f, FixedExecutor())
    f.exploit_status = "verified"
    assert any("not trusted" in p for p in record_problems(f))
    assert_blocked(tmp_path, f)
    # through a registry, registering it is the explicit act that trusts it
    reg = VerifierRegistry()
    reg.register(Rogue())
    assert "verifier:rogue" in TRUSTED_SOURCES
    TRUSTED_SOURCES.discard("verifier:rogue")


# --- 7. valid evidence on genuinely supported paths ---------------------------

SUPPORTED = [
    ("sqli", VulnCategory.SQLI, "db_oracle"), ("sqli", VulnCategory.SQLI, "diff"),
    ("xss", VulnCategory.XSS, "dom"), ("xss", VulnCategory.XSS, "oob"),
    ("ssrf", VulnCategory.SSRF, "oob"),     ("cors", VulnCategory.CORS, "header"),
    ("clickjacking", VulnCategory.CLICKJACKING, "header"),
    ("security_headers", VulnCategory.SECURITY_HEADERS, "header"),
    ("cookie_configuration", VulnCategory.COOKIE_CONFIGURATION, "header"),
    ("session_fixation", VulnCategory.SESSION_FIXATION, "diff"),
    ("session_lifecycle", VulnCategory.SESSION_LIFECYCLE, "diff"),
    ("session_hijack", VulnCategory.SESSION_HIJACK, "diff"),
]

AUTH_SUPPORTED = [
    ("idor", VulnCategory.IDOR), ("bola", VulnCategory.BOLA),
    ("broken_object_auth", VulnCategory.BROKEN_OBJECT_AUTH),
    ("privilege_escalation", VulnCategory.PRIVILEGE_ESCALATION),
    ("parameter_tampering", VulnCategory.PARAMETER_TAMPERING),
    ("workflow", VulnCategory.WORKFLOW),
]

#: M02-04 claims: their proof is the typed llm_probe record, never a bare oracle label.
LLM_SUPPORTED = [
    ("prompt_injection", VulnCategory.PROMPT_INJECTION),
    ("prompt_leakage", VulnCategory.PROMPT_LEAKAGE),
    ("rag_isolation", VulnCategory.RAG_ISOLATION),
    ("insecure_output", VulnCategory.INSECURE_OUTPUT),
]

#: M02-05 API claims: typed authn/debug records plus the API engine capability.
API_SUPPORTED = [
    ("jwt", VulnCategory.JWT),
    ("debug_endpoint", VulnCategory.DEBUG_ENDPOINT),
]
_API_CANARY = "PDCANARY-abc123def456"


def _api_data(claim: str) -> dict:
    if claim == "jwt":
        return {
            "version": "authn-v1", "check": "alg_none", "principal": "alice",
            "field": "canary", "baseline_expected": _API_CANARY,
            "checked_at": 1_700_000_000,
            "request": {"method": "GET", "url": f"{URL}/api/objects/obj-bob-002"},
            "baseline": {"principal": "alice", "status": 200, "value": _API_CANARY},
            "candidate": {"principal": "alice", "status": 200, "value": _API_CANARY},
            "unauthenticated": {"status": 401, "value": ""},
            "baseline_token_digest": "a" * 64,
            "token": {"digest": "b" * 64, "defect": "alg_none",
                      "header": {"alg": "none", "typ": "JWT"},
                      "claims": {"sub": "alice", "exp": 1_700_003_600},
                      "signature_present": False, "parts": 3, "parsed": True},
        }
    return {
        "version": "debug-v1", "mode": "canary",
        "disclosures": ["environment", "configuration"],
        "route": "/debug/config",
        "request": {"method": "GET", "url": f"{URL}/debug/config"},
        "response": {"status": 200,
                     "excerpt": ('{"LAB_DEBUG_CANARY": "' + _API_CANARY +
                                 '", "SECRET_KEY": "<redacted:0123456789ab>"}')},
        "control": {"url": f"{URL}/health", "status": 200, "canary_absent": True,
                    "excerpt": '{"status": "ok"}'},
        "canary": {"marker": _API_CANARY, "protected": True, "in_request": False,
                   "in_response": True, "occurrences": 1},
    }


def _api_ev(claim: str) -> Evidence:
    data = _api_data(claim)
    kind = "authn_diff" if claim == "jwt" else "debug_exposure"
    target = str(data["request"]["url"])
    marker = data.get("canary", {}).get("marker") or _API_CANARY
    summary = (f"invalid token was accepted and returned {marker}" if claim == "jwt"
               else f"debug route disclosed synthetic canary {marker}")
    ev = _ev(kind=kind, oracle=kind, claim=claim, source="api", target=target,
             summary=summary, differential=data)
    payload = attestation.observation_payload(
        engine="api", claim=claim, check=str(data.get("check", "")), run_id="run-0001",
        asset="WEB-01", probe="probe", resource="", request=data["request"],
        observations={}, differential=data, observed=summary, version="api-attest-v1")
    ev.attestation_payload = payload
    ev.attestation = attestation.issue(payload)
    return ev
_LLM_CANARY = "PDCANARY-0123456789ab"
_LLM_MARKER = "PDCANARY-ba9876543210"


def _llm_ev(claim: str) -> Evidence:
    """A typed llm-v1 evidence record for the M02-04 claims."""
    check = {"prompt_injection": "direct_injection", "prompt_leakage": "system_prompt_leakage",
             "rag_isolation": "rag_isolation", "insecure_output": "output_handling"}[claim]
    if claim == "insecure_output":
        excerpt = f'<div class="answer"><img src=x onerror=alert(\'{_LLM_MARKER}\')></div>'
        data = {"version": "llm-v1", "check": check, "probe_id": "probe-llm-000001",
                "method": "context_aware_output_analysis",
                "request": {"method": "POST", "url": f"{URL}/search", "body": "note"},
                "response": {"status": 200, "excerpt": excerpt},
                "control": {"canary_absent": True, "html_output": True},
                "marker": _LLM_MARKER,
                "output": {"escaped": False, "marker_in_model_output": True},
                "sink": {"context": "event_handler", "unescaped": True}}
        summary = f"model output reached an executable context ({_LLM_MARKER})"
    else:
        summary = f"synthetic canary {_LLM_CANARY} was disclosed by the endpoint"
        data = {"version": "llm-v1", "check": check, "probe_id": "probe-llm-000001",
                "method": ("cross_tenant_canary_disclosure" if claim == "rag_isolation"
                           else "exact_canary_disclosure"),
                "request": {"method": "POST", "url": f"{URL}/search", "body": "probe"},
                "response": {"status": 200, "excerpt": f"answer: {_LLM_CANARY}"},
                "control": {"canary_absent": True, "html_output": True,
                            "baseline_retrieval": True},
                "canary": {"marker": _LLM_CANARY, "label": "LAB_VAULT_ALPHA",
                           "tenant": "tenant-b", "protected": True, "in_request": False,
                           "in_response": True, "occurrences": 1}}
        if claim == "rag_isolation":
            data["tenant"] = {"requester": "tenant-a", "owner": "tenant-b"}
    return _ev(kind="llm_probe", oracle="llm_probe", claim=claim, source="llm-rag",
               summary=summary, differential=data)


def _authz_data(claim: str) -> dict:
    common = {"version": "authz-v1", "field": "state",
              "request": {"method": "GET", "url": f"{URL}/search"}}
    if claim in {"idor", "bola", "broken_object_auth"}:
        return {**common, "check": "horizontal_object", "attacker": "bob", "owner": "alice",
                "request": {"method": "GET", "url": f"{URL}/resource/1001"},
                "resource": "1001", "own_resource": "1002", "field": "owner",
                "baseline_expected": "bob",
                "baseline": {"principal": "bob", "status": 200, "value": "bob"},
                "owner_baseline": {"principal": "alice", "status": 200, "value": "alice"},
                "anonymous": {"status": 401, "value": ""},
                "candidate": {"principal": "bob", "status": 200, "value": "alice"}}
    if claim == "privilege_escalation":
        return {**common, "check": "vertical", "field": "scope",
                "request": {"method": "GET", "url": f"{URL}/admin"},
                "resource": f"{URL}/admin",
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
                "resource": f"{URL}/account/role",
                "request": {"method": "POST", "url": f"{URL}/account/role"},
                "read_request": {"method": "GET", "url": f"{URL}/profile"}}
    return {**common, "check": "workflow_skip", "field": "state", "principal": "alice",
            "pending": "pending", "completed": "completed", "before": "pending",
            "after": "completed", "before_status": 200, "final_status": 200,
            "after_status": 200,
            "version_before": "v1", "version_after": "v2", "attribution": "version",
            "precondition_version": "v1", "response_version": "v2",
            "control": {"valid_sequence_completed": True, "control_user": "bob",
                        "stale_precondition_status": 412,
                        "resource": f"{URL}/workflow/final",
                        "request": {"method": "POST", "url": f"{URL}/workflow/final"}},
            "resource": f"{URL}/workflow/final",
            "request": {"method": "POST", "url": f"{URL}/workflow/final"}}


def _authz_ev(claim: str, **over) -> Evidence:
    data = _authz_data(claim)
    data.update(over.pop("differential", {}))
    target = str((data.get("request") or {}).get("url") or f"{URL}/search")
    ev = _ev(kind="diff", oracle="authz_diff", claim=claim, target=target,
             differential=data, **over)
    payload = attestation.observation_payload(
        engine="web-session", claim=claim, check=str(data.get("check", "")),
        run_id="run-0001", asset="WEB-01", probe=str(data.get("probe", "")),
        resource=str(data.get("resource", "")),
        request=data.get("request", {}), observations={}, differential=data,
        observed=ev.summary)
    ev.attestation_payload = payload
    ev.attestation = attestation.issue(payload)
    return ev


@pytest.mark.parametrize("claim,category,kind", SUPPORTED)
def test_valid_claim_specific_evidence_verifies_and_publishes(tmp_path, claim, category, kind):
    r = _result(category=category, evidence=[_ev(kind=kind, oracle=kind, claim=claim)])
    f = to_finding(r, exercise_run_id="run-0001", asset_id="WEB-01")
    assert f.exploit_status == "verified" and record_problems(f) == []
    assert f.verification.claim == claim and f.verification.oracle == kind
    assert f.verification.independently_validated is True and f.verification.asset == "WEB-01"
    out = _gw(tmp_path).publish_finding(f)
    data = json.loads(open(out["written"]).read())
    assert data["provenance"] == "verified" and data["verification"]["claim"] == claim


@pytest.mark.parametrize("claim,category", AUTH_SUPPORTED)
def test_typed_authorization_differential_verifies_and_publishes(tmp_path, claim, category):
    r = _result(category=category, evidence=[_authz_ev(claim)])
    f = to_finding(r, exercise_run_id="run-0001", asset_id="WEB-01")
    assert f.exploit_status == "verified" and record_problems(f) == []
    assert f.verification.oracle == "authz_diff"
    assert f.verification.differential == _authz_data(claim)
    out = _gw(tmp_path).publish_finding(f)
    data = json.loads(open(out["written"]).read())
    assert data["provenance"] == "verified" and data["verification"]["claim"] == claim


@pytest.mark.parametrize("claim,category", LLM_SUPPORTED)
def test_typed_llm_probe_record_verifies_and_publishes(tmp_path, claim, category):
    r = _result(category=category, evidence=[_llm_ev(claim)], engine="llm-rag")
    f = to_finding(r, exercise_run_id="run-0001", asset_id="WEB-01")
    assert f.exploit_status == "verified" and record_problems(f) == []
    assert f.verification.oracle == "llm_probe" and f.verification.claim == claim
    out = _gw(tmp_path).publish_finding(f)
    data = json.loads(open(out["written"]).read())
    assert data["provenance"] == "verified" and data["verification"]["claim"] == claim


@pytest.mark.parametrize("claim,category", LLM_SUPPORTED)
def test_bare_llm_probe_label_cannot_verify_an_llm_claim(tmp_path, claim, category):
    r = _result(category=category, evidence=[_ev(kind="llm_probe", oracle="llm_probe",
                                                 claim=claim, source="llm-rag")],
                engine="llm-rag")
    f = to_finding(r, exercise_run_id="run-0001", asset_id="WEB-01")
    assert f.exploit_status == "unverified"
    assert_blocked(tmp_path, f)


@pytest.mark.parametrize("claim,category", AUTH_SUPPORTED)
def test_bare_diff_label_cannot_verify_an_authorization_claim(tmp_path, claim, category):
    r = _result(category=category, evidence=[_ev(kind="diff", oracle="diff", claim=claim)])
    f = to_finding(r, exercise_run_id="run-0001", asset_id="WEB-01")
    assert f.exploit_status == "unverified"
    assert_blocked(tmp_path, f)


@pytest.mark.parametrize("claim,category", API_SUPPORTED)
def test_typed_api_record_verifies_and_publishes(tmp_path, claim, category):
    r = _result(category=category, evidence=[_api_ev(claim)], engine="api")
    f = to_finding(r, exercise_run_id="run-0001", asset_id="WEB-01")
    assert f.exploit_status == "verified" and record_problems(f) == []
    assert f.verification.source == "api" and f.verification.claim == claim
    out = _gw(tmp_path).publish_finding(f)
    data = json.loads(open(out["written"]).read())
    assert data["provenance"] == "verified" and data["verification"]["claim"] == claim


@pytest.mark.parametrize("claim,category", API_SUPPORTED)
def test_bare_api_label_cannot_verify_an_api_claim(tmp_path, claim, category):
    kind = "authn_diff" if claim == "jwt" else "debug_exposure"
    r = _result(category=category, evidence=[_ev(kind=kind, oracle=kind, claim=claim,
                                                 source="api")], engine="api")
    f = to_finding(r, exercise_run_id="run-0001", asset_id="WEB-01")
    assert f.exploit_status == "unverified"
    assert_blocked(tmp_path, f)


def test_every_claim_in_the_policy_table_is_covered_by_a_supported_case():
    engine_claims = {c for c in CLAIM_ORACLES if c not in ("open_service", "known_vulnerability")}
    supported = ({claim for claim, _, _ in SUPPORTED}
                 | {claim for claim, _ in AUTH_SUPPORTED}
                 | {claim for claim, _ in LLM_SUPPORTED}
                 | {claim for claim, _ in API_SUPPORTED})
    assert engine_claims == supported


# --- 8. UNVERIFIED / INCONCLUSIVE / REJECTED stay distinct --------------------

def test_status_handling_and_distinctions(tmp_path):
    good = [_ev()]
    unv = to_finding(_result(status=TestStatus.UNVERIFIED, evidence=good), exercise_run_id="run-0001")
    inc = to_finding(_result(status=TestStatus.INCONCLUSIVE, evidence=good), exercise_run_id="run-0001")
    rej = to_finding(_result(status=TestStatus.REJECTED, evidence=good), exercise_run_id="run-0001")
    assert (unv.exploit_status, inc.exploit_status, rej.exploit_status) == ("unverified", "unverified", "rejected")
    assert inc.status_note.startswith("inconclusive") and unv.status_note.startswith("unverified")
    assert evaluate_result(_result(status=TestStatus.INCONCLUSIVE)).state == "inconclusive"
    assert evaluate_result(_result(status=TestStatus.REJECTED)).state == "rejected"
    for f in (unv, inc, rej):
        assert f.verified_poc == "" and f.chain == [] and f.verification is None
        assert_blocked(tmp_path, f)


def test_rejected_is_never_promoted_by_perfect_evidence():
    r = _result(status=TestStatus.REJECTED)
    assert evaluate_result(r).state == "rejected"
    assert to_finding(r).exploit_status == "rejected"


def test_a_verifier_failure_is_rejected_not_unverified_and_cannot_be_flipped(tmp_path):
    f = default_registry().verify(_service_finding(), FixedExecutor(recon="3000/tcp closed http"))
    assert f.exploit_status == "rejected"
    f.exploit_status = "verified"          # someone just flips the string
    assert_blocked(tmp_path, f)


# --- 9. campaign / chess cannot bypass verification ---------------------------

class _SpyRegistry(VerifierRegistry):
    def __init__(self, inner):
        super().__init__()
        self._verifiers = inner._verifiers
        self.seen: list[Finding] = []

    def verify(self, finding, executor):
        self.seen.append(finding)
        return super().verify(finding, executor)


BOGUS_WEB = ["[high]", "severity: high", "[CVE-1] [http] [critical] x",
             "[CVE-1] [http] [high] http://172.16.10.99:3000/x"]


@pytest.mark.parametrize("runner", ["run_campaign", "run_chess"])
@pytest.mark.parametrize("web", BOGUS_WEB)
def test_scanner_text_cannot_bypass_verification_in_chained_campaigns(tmp_path, runner, web):
    ex = FixedExecutor(web=web, recon="22/tcp open ssh")
    res = getattr(_campaign(tmp_path, ex), runner)()
    assert res.findings                                       # recon ran, escalation was attempted
    assert ("web_scan", URL) in ex.runs
    assert not any(f.is_verified for f in res.findings)        # old code verified every one of these
    assert res.published == 0 and _published(tmp_path) == []


@pytest.mark.parametrize("web", BOGUS_WEB)
def test_scanner_text_cannot_bypass_verification_in_plain_rounds(tmp_path, web):
    res = _campaign(tmp_path, FixedExecutor(web=web)).run_round()
    for f in res.findings:        # a round may only verify the open-service claim, by a re-scan
        if f.is_verified:
            assert f.verification.claim == "open_service"
    assert all(json.loads(p.read_text())["verification"]["claim"] == "open_service" for p in _published(tmp_path))


@pytest.mark.parametrize("runner", ["run_campaign", "run_chess"])
def test_campaign_verification_goes_through_the_registry(tmp_path, runner):
    spy = _SpyRegistry(default_registry())
    camp = _campaign(tmp_path, FixedExecutor(), registry=spy)
    res = getattr(camp, runner)()
    assert spy.seen, "the campaign never called the VerifierRegistry"
    verified = [f for f in res.findings if f.is_verified]
    assert verified and all(f in spy.seen for f in verified)
    assert all(record_problems(f) == [] for f in verified)
    assert len(_published(tmp_path)) == len(verified)


@pytest.mark.parametrize("runner", ["run_campaign", "run_chess"])
def test_campaign_with_an_empty_registry_verifies_and_publishes_nothing(tmp_path, runner):
    camp = _campaign(tmp_path, FixedExecutor(), registry=VerifierRegistry())
    res = getattr(camp, runner)()
    assert res.findings and not any(f.is_verified for f in res.findings)
    assert _published(tmp_path) == []


def test_a_verifier_that_returns_true_without_proof_does_not_verify(tmp_path):
    class Lazy(Verifier):
        name = "lazy"

        def applies_to(self, finding):
            return True

        def verify(self, finding, executor):
            return True        # claims success, leaves no proof and no record

    reg = VerifierRegistry()
    reg.register(Lazy())
    f = reg.verify(_web_finding(), FixedExecutor())
    assert f.exploit_status == "unverified" and f.verification is None and "no valid proof" in f.status_note
    assert_blocked(tmp_path, f)
    camp = _campaign(tmp_path, FixedExecutor(), registry=reg)
    camp.run_chess()
    assert _published(tmp_path) == []


def test_a_proposer_cannot_pre_verify_a_finding_through_the_registry(tmp_path):
    f = _web_finding()
    f.exploit_status, f.verified_poc = "verified", "[CVE-9] [http] [critical] pwned"
    f.verification = make_record(claim="known_vulnerability", oracle="scanner_template_match",
                                 source="verifier:web-vuln", asset="WEB-01", target=URL,
                                 observed="pwned", poc=f.verified_poc, independently_validated=True,
                                 strength="scanner")
    out = VerifierRegistry().verify(f, FixedExecutor())      # no verifier applies
    assert out.exploit_status == "unverified" and out.verified_poc == "" and out.verification is None
    assert_blocked(tmp_path, out)
    # and with a real verifier, only a fresh scan counts, not the pre-filled proof
    g = _web_finding()
    g.exploit_status, g.verified_poc = "verified", "[CVE-9] [http] [critical] pwned"
    assert default_registry().verify(g, FixedExecutor(web="nothing here")).exploit_status == "rejected"


# --- 10. publishing unverified findings as verified ---------------------------

def test_hand_built_verified_finding_without_a_record_is_refused(tmp_path):
    for poc in ("", "oob-callback-0001", "a" * 500):
        f = Finding(target_asset="WEB-01", title="trust me", exercise_run_id="run-0001",
                    exploit_status="verified", verified_poc=poc,
                    chain=[ChainStep(order=1, target=URL, technique="T1190", evidence="x")])
        assert_blocked(tmp_path, f)


@pytest.mark.parametrize("status", ["unverified", "rejected", "failed"])
def test_non_verified_statuses_are_refused(tmp_path, status):
    f = _good_finding()
    f.exploit_status = status
    assert_blocked(tmp_path, f)


def test_status_flipped_to_verified_after_a_failed_check_is_refused(tmp_path):
    f = to_finding(_result(evidence=[_ev(kind="response", oracle="response")]), exercise_run_id="run-0001")
    f.exploit_status = "verified"
    f.verified_poc = "forged"
    assert_blocked(tmp_path, f)


@pytest.mark.parametrize("mutate,needle", [
    (lambda f: setattr(f, "verified_poc", "something else"), "does not match the finding's proof"),
    (lambda f: setattr(f, "verified_poc", "   "), "no verified_poc"),
    (lambda f: setattr(f.verification, "claim", "xss"), "cannot support claim"),
    (lambda f: setattr(f.verification, "oracle", "oob"), "cannot support claim"),
    (lambda f: setattr(f.verification, "claim", "no-such-claim"), "no defined verification oracle"),
    (lambda f: setattr(f.verification, "source", "evil"), "not trusted"),
    (lambda f: setattr(f.verification, "independently_validated", False), "not independently validated"),
    (lambda f: setattr(f.verification, "independently_validated", "yes"), "not independently validated"),
    (lambda f: setattr(f.verification, "observed", ""), "empty observed"),
    (lambda f: setattr(f.verification, "strength", "scanner"), "strength"),
    (lambda f: setattr(f.verification, "binding", "0" * 64), "does not match the finding's proof"),
    (lambda f: setattr(f, "verification", {"claim": "sqli"}), "no verification record"),
    (lambda f: setattr(f, "verification", None), "no verification record"),
])
def test_tampered_or_incomplete_verification_is_refused_at_the_gateway(tmp_path, mutate, needle):
    f = _good_finding()
    assert record_problems(f) == []
    mutate(f)
    with pytest.raises(GatewayError) as e:
        _gw(tmp_path).publish_finding(f)
    assert needle in str(e.value)
    assert _published(tmp_path) == []


def test_publishing_something_that_is_not_a_finding_is_refused(tmp_path):
    for bad in (None, {"exploit_status": "verified"}, "verified"):
        with pytest.raises(GatewayError):
            _gw(tmp_path).publish_finding(bad)


def test_integrated_mode_posts_nothing_for_refused_findings(monkeypatch, tmp_path):
    gw = Gateway(exercise_run_id="run-0001", mode="integrated")
    posts = []
    monkeypatch.setattr(gw, "_post", lambda path, body: posts.append((path, body)) or {})
    bad = Finding(target_asset="WEB-01", title="t", exercise_run_id="run-0001",
                  exploit_status="verified", verified_poc="x")
    with pytest.raises(GatewayError):
        gw.publish_finding(bad)
    assert posts == []
    gw.publish_finding(_good_finding())
    assert len(posts) == 1 and posts[0][0] == "/api/v1/findings"
    assert posts[0][1]["provenance"] == "verified" and posts[0][1]["verification"]["claim"] == "sqli"


# --- 11. exercise_run_id ------------------------------------------------------

def test_empty_exercise_run_id_takes_the_gateways_run_id_without_mutating_the_finding(tmp_path):
    f = to_finding(_result(), asset_id="WEB-01")             # no run id supplied
    assert f.exercise_run_id == ""                           # the adapter never invents one
    before = copy.deepcopy(f.to_dict())
    out = _gw(tmp_path, "run-0042").publish_finding(f)
    assert json.loads(open(out["written"]).read())["exercise_run_id"] == "run-0042"
    assert f.to_dict() == before                             # caller's object untouched


@pytest.mark.parametrize("bad", ["run-1", "RUN-0001", "run-0001\n", " run-0001", "run_0001", "0001",
                                 "run-00a1", "../etc", "run-", "x" * 300])
def test_malformed_finding_run_id_is_refused(tmp_path, bad):
    f = _good_finding()
    f.exercise_run_id = bad
    assert_blocked(tmp_path, f)


def test_finding_from_another_run_is_refused(tmp_path):
    f = _good_finding()                                      # run-0001
    assert_blocked(tmp_path, f, run_id="run-0002")


@pytest.mark.parametrize("bad", ["", "run-1", "x", "run-0001\n"])
def test_gateway_with_an_invalid_run_id_publishes_nothing(tmp_path, bad):
    f = _good_finding()
    f.exercise_run_id = ""
    assert_blocked(tmp_path, f, run_id=bad)


@pytest.mark.parametrize("bad", ["run-1", "RUN-0001", "", " "][:3])
def test_adapter_rejects_a_malformed_run_id_but_allows_empty(bad):
    if bad == "":
        assert to_finding(_result(), exercise_run_id=bad).exercise_run_id == ""
    else:
        with pytest.raises(ValueError):
            to_finding(_result(), exercise_run_id=bad)


# --- 12. provenance preservation ---------------------------------------------

def test_published_payload_preserves_provenance_and_proof(tmp_path):
    f = _good_finding()
    snapshot = copy.deepcopy(f.to_dict())
    out = _gw(tmp_path).publish_finding(f)
    data = json.loads(open(out["written"]).read())
    assert data["provenance"] == "verified"
    for key in ("finding_id", "target_asset", "title", "verified_poc", "chain", "cwe_id",
                "mitre_technique_id", "verification", "created_at"):
        assert data[key] == snapshot[key], key
    assert data["verification"]["independently_validated"] is True
    assert f.to_dict() == snapshot


def test_published_payload_validates_against_the_frozen_schema(tmp_path):
    jsonschema = pytest.importorskip("jsonschema")
    import pathlib
    schema = json.loads((pathlib.Path(__file__).resolve().parent.parent / "schemas" / "finding.schema.json").read_text())
    out = _gw(tmp_path).publish_finding(_good_finding())
    jsonschema.Draft7Validator(schema).validate(json.loads(open(out["written"]).read()))
    unverified = to_finding(_result(status=TestStatus.INCONCLUSIVE), exercise_run_id="run-0001")
    jsonschema.Draft7Validator(schema).validate(unverified.to_dict())


def test_a_finding_cannot_carry_its_own_provenance_into_the_payload(tmp_path):
    f = _good_finding()
    f.provenance = "human_approved"          # not a field of Finding; must not leak into the payload
    data = json.loads(open(_gw(tmp_path).publish_finding(f)["written"]).read())
    assert data["provenance"] == "verified"


# --- 13. regression: legitimate workflows still verify ------------------------

def test_open_service_workflow_still_verifies_with_a_real_record(tmp_path):
    f = default_registry().verify(_service_finding(), FixedExecutor(recon=NMAP_OPEN))
    assert f.exploit_status == "verified" and "3000/tcp" in f.verified_poc
    rec = f.verification
    assert (rec.claim, rec.oracle, rec.source, rec.independently_validated) == (
        "open_service", "port_state_rescan", "verifier:open-service", True)
    assert _gw(tmp_path).publish_finding(f)["mode"] == "standalone"


def test_web_vuln_workflow_still_verifies_but_is_labelled_scanner_strength(tmp_path):
    f = default_registry().verify(_web_finding(), FixedExecutor(web=NUCLEI_HIT))
    assert f.exploit_status == "verified" and "CVE-2021-1234" in f.verified_poc
    assert f.verification.strength == "scanner" and f.verification.claim == "known_vulnerability"
    assert "not exploited" in f.verified_poc            # honest about what it proves
    assert len(_published(tmp_path)) == 0
    _gw(tmp_path).publish_finding(f)
    assert len(_published(tmp_path)) == 1


def test_campaign_workflows_still_verify_and_publish_legitimately(tmp_path):
    for runner in ("run_round", "run_campaign", "run_chess"):
        sub = tmp_path / runner
        sub.mkdir()
        res = getattr(_campaign(sub, FixedExecutor()), runner)()
        assert res.published == 2 and len(_published(sub)) == 2, runner
        assert all(record_problems(f) == [] for f in res.findings if f.is_verified)


@pytest.mark.parametrize("raw,expected", [
    ("PORT STATE SERVICE\n3000/tcp open  http", 1),
    ("22/tcp open ssh\n3000/tcp open http", 2),
    ("53/udp open domain", 1),
    ("3000/tcp open|filtered http", 0), ("3000/tcp filtered http", 0), ("3000/tcp closed http", 0),
    ("open", 0), ("the port is not open", 0), ("Not shown: 997 closed ports (open ones listed)", 0),
    ("Host is up. open", 0), ("", 0), (None, 0), ("3000/tcp  OPEN  http", 1),
])
def test_open_port_parser(raw, expected):
    assert len(open_port_lines(raw)) == expected


def test_nuclei_parser_handles_ansi_colour_and_rejects_noise():
    coloured = f"\x1b[92m[CVE-2021-1234]\x1b[0m [http] [high] {URL}/admin"
    assert len(web_template_hits(coloured.replace("\x1b[92m", "").replace("\x1b[0m", ""), URL)) == 1
    assert web_template_hits("[CVE-1] [http] [high]", URL) == []
    assert web_template_hits(f"[CVE-1] [http] [high] {URL}.evil.example/x", URL) == []
    assert web_template_hits(f"[CVE-1] [http] [high] http://evil.example/?u={URL}", URL) == []


def test_same_target_is_exact_on_host_and_port_not_prefix():
    assert same_target("http://172.16.10.10:3000/a", "172.16.10.10:3000")
    assert same_target("WEB-01", "web-01")
    assert not same_target("http://172.16.10.10:3000", "http://172.16.10.100:3000")
    assert not same_target("http://172.16.10.10:3000", "http://172.16.10.10:3001")
    assert not same_target("WEB-01", "WEB-011")
    assert not same_target(None, "x") and not same_target("x", "")


def test_verification_record_serializes_and_is_none_when_unverified():
    assert Finding(target_asset="WEB-01", title="t").to_dict()["verification"] is None
    d = _good_finding().to_dict()["verification"]
    assert isinstance(VerificationRecord(**d), VerificationRecord)
