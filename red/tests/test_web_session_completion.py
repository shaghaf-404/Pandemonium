"""Completion tests for the Web & Session engine (TASK016).

Every target is a loopback fixture or a local OOB listener.  The suite covers
positive detection, safe/control negatives, false-positive regressions,
inconclusive cases, evidence/trust integration and the real orchestration path.
"""
from __future__ import annotations

import json
import urllib.request

import pytest

from pandemonium_red.allowlist import Allowlist
from pandemonium_red.browser import BrowserOracle, BrowserUnavailable
from pandemonium_red.cli import main as cli_main
from pandemonium_red.cvss import base_score, score_for_category
from pandemonium_red.engines import (
    ApplicationContext,
    CORSProbe,
    ClickjackingProbe,
    HttpClient,
    OOBServer,
    RequestBudget,
    SessionHijackProbe,
    SessionManager,
    SQLiProbe,
    SSRFProbe,
    TestStatus,
    VulnCategory,
    WebSessionEngine,
    default_engines,
    to_finding,
)
from pandemonium_red.engines.web_session import _attribute_payload, _analyze_dom
from pandemonium_red.executor import DryRunExecutor
from pandemonium_red.gateway import Gateway
from pandemonium_red.orchestrator import Campaign
from pandemonium_red.planner import RulePlanner
from pandemonium_red.trust import record_problems

PASSWORD = "LabPass-DoNotLog-42"


def _pick(results, check, *, endpoint_contains="", param=None):
    matched = [r for r in results
               if r.observations.get("check") == check
               and endpoint_contains in r.endpoint
               and (param is None or r.observations.get("param") == param)]
    assert matched, f"no {check!r} result in {[(r.observations.get('check'), r.endpoint) for r in results]}"
    return matched[0]


def _run(base, *, engine_kwargs=None, endpoints=()):
    allowlist = Allowlist.from_entries(["127.0.0.1/32"])
    budget = RequestBudget(max_requests=300, per_target=240)
    http = HttpClient(allowlist, budget, timeout=3.0, total_timeout=5.0)
    ctx = ApplicationContext("WEB-LOCAL", base.rstrip("/") + "/").crawl(http)
    for url, params in endpoints:
        ctx.add_endpoint(url, params=params)
    engine = WebSessionEngine(**(engine_kwargs or {}))
    return engine.run(ctx, SessionManager(), http, budget), budget, http


def _finding(result, claim=None):
    finding = to_finding(result, exercise_run_id="run-0001", asset_id="WEB-LOCAL")
    if claim is not None:
        assert finding.verification.claim == claim
    assert record_problems(finding) == []
    return finding


# --- CVSS ------------------------------------------------------------------


def test_cvss_scores_match_published_reference_vectors():
    assert base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N") == 6.1
    assert base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N") == 0.0


def test_cvss_is_carried_on_exploit_findings_but_not_configuration_claims():
    vector, score = score_for_category(VulnCategory.SQLI)
    assert vector and score == 9.8
    assert score_for_category(VulnCategory.SECURITY_HEADERS) == (None, None)
    assert score_for_category(VulnCategory.CORS) == (None, None)


# --- attribute XSS ---------------------------------------------------------


@pytest.mark.parametrize("quote,vector", [('"', "attr_double"), ("'", "attr_single")])
def test_attribute_breakout_oracle_is_context_aware(quote, vector):
    token = "ATTRTOKEN"
    payload = _attribute_payload(token, quote)
    body = (f'<html><body><input value="{payload}"></body></html>'
            if quote == '"' else f"<html><body><input value='{payload}'></body></html>")
    executed, parsed = _analyze_dom(body, token, vector)
    assert executed and parsed
    assert _analyze_dom(body.replace("<", "&lt;").replace(">", "&gt;"), token, vector)[0] is None


def test_reflected_attribute_xss_verified_and_clean_rejected(serve_webapp):
    app, base = serve_webapp("vuln")
    endpoints = [(base + "/attribute-quoted?q=hi", ["q"]),
                 (base + "/attribute-single?q=hi", ["q"])]
    results, _b, _h = _run(base, endpoints=endpoints)
    for endpoint in ("/attribute-quoted", "/attribute-single"):
        result = _pick(results, "reflected_xss", endpoint_contains=endpoint)
        assert result.status == TestStatus.VERIFIED
        assert result.observations["vector"].startswith("attr_")
        finding = _finding(result, "xss")
        assert finding.confirmation == "exploit"
        assert finding.cvss_vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"

    app, clean_base = serve_webapp("clean")
    clean_results, _b, _h = _run(
        clean_base,
        endpoints=[(clean_base + "/attribute-quoted?q=hi", ["q"]),
                   (clean_base + "/attribute-single?q=hi", ["q"])],
    )
    for endpoint in ("/attribute-quoted", "/attribute-single"):
        result = _pick(clean_results, "reflected_xss", endpoint_contains=endpoint)
        assert result.status == TestStatus.REJECTED


# --- SSRF ------------------------------------------------------------------


def test_ssrf_oob_callback_verifies_only_the_exact_token(serve_webapp):
    app, base = serve_webapp("vuln")
    with OOBServer() as oob:
        results, _b, _h = _run(base, engine_kwargs={
            "ssrf_probes": [SSRFProbe(base + "/fetch", "url", oob.base_url,
                                      poll_timeout=1.0)],
            "oob_server": oob,
        })
    result = _pick(results, "ssrf", endpoint_contains="/fetch")
    assert result.status == TestStatus.VERIFIED
    assert result.observations["callback_count"] >= 1
    assert any(e.kind == "oob" and e.independently_validated for e in result.evidence)
    finding = _finding(result, "ssrf")
    assert finding.confirmation == "exploit"
    assert finding.cvss_vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:N/A:N"


def test_ssrf_delayed_callback_is_observed(serve_webapp):
    app, base = serve_webapp("vuln")
    with OOBServer() as oob:
        results, _b, _h = _run(base, engine_kwargs={
            "ssrf_probes": [SSRFProbe(base + "/fetch?delay=0.2", "url", oob.base_url,
                                      poll_timeout=1.0)],
            "oob_server": oob,
        })
    assert _pick(results, "ssrf").status == TestStatus.VERIFIED


def test_ssrf_without_callback_is_inconclusive_not_a_finding(serve_webapp):
    app, base = serve_webapp("clean")
    with OOBServer() as oob:
        results, _b, _h = _run(base, engine_kwargs={
            "ssrf_probes": [SSRFProbe(base + "/fetch-safe", "url", oob.base_url,
                                      poll_timeout=0.2)],
            "oob_server": oob,
        })
    result = _pick(results, "ssrf")
    assert result.status == TestStatus.INCONCLUSIVE
    assert to_finding(result, asset_id="WEB-LOCAL").exploit_status == "unverified"


def test_ssrf_reflected_callback_is_not_proof(serve_webapp):
    app, base = serve_webapp("vuln")
    with OOBServer() as oob:
        results, _b, _h = _run(base, engine_kwargs={
            "ssrf_probes": [SSRFProbe(base + "/echo", "msg", oob.base_url,
                                      poll_timeout=0.2)],
            "oob_server": oob,
        })
    result = _pick(results, "ssrf")
    assert result.status == TestStatus.INCONCLUSIVE
    assert result.observations["reflected_without_callback"] is True


def test_ssrf_ignores_an_unrelated_oob_token(serve_webapp):
    app, base = serve_webapp("vuln")
    with OOBServer() as oob:
        # A callback for another token proves nothing about this probe.
        with urllib.request.urlopen(oob.url("unrelated-token"), timeout=1.0) as reply:
            reply.read()
        results, _b, _h = _run(base, engine_kwargs={
            "ssrf_probes": [SSRFProbe(base + "/fetch-safe", "url", oob.base_url,
                                      poll_timeout=0.2)],
            "oob_server": oob,
        })
    result = _pick(results, "ssrf")
    assert result.status == TestStatus.INCONCLUSIVE
    assert result.observations["callback_count"] == 0


def test_ssrf_rejects_non_http_callback_and_missing_listener(serve_webapp):
    app, base = serve_webapp("vuln")
    results, _b, _h = _run(base, engine_kwargs={
        "ssrf_probes": [SSRFProbe(base + "/fetch", "url", "file:///tmp/lab")],
    })
    assert _pick(results, "ssrf").status == TestStatus.INCONCLUSIVE
    with OOBServer() as oob:
        results, _b, _h = _run(base, engine_kwargs={
            "ssrf_probes": [SSRFProbe(base + "/fetch", "url", oob.base_url)],
            "oob_server": None,
        })
    assert _pick(results, "ssrf").status == TestStatus.INCONCLUSIVE


# --- CORS ------------------------------------------------------------------


def test_unsafe_cors_with_readable_canary_is_configuration_not_exploit(serve_webapp):
    app, base = serve_webapp("vuln")
    results, _b, _h = _run(base, engine_kwargs={
        "cors_probes": [CORSProbe(base + "/cors/unsafe", canary="CORS-CANARY")],
    })
    result = _pick(results, "cors", endpoint_contains="/cors/unsafe")
    assert result.status == TestStatus.VERIFIED
    assert result.observations["unsafe_credentialed"] is True
    assert result.observations["sensitive_response_exposed"] is True
    finding = _finding(result, "cors")
    assert finding.confirmation == "configuration"
    assert finding.cvss_vector is None


def test_null_origin_cors_is_unsafe_when_credentialed_and_readable(serve_webapp):
    app, base = serve_webapp("vuln")
    results, _b, _h = _run(base, engine_kwargs={
        "cors_probes": [CORSProbe(base + "/cors/null", canary="CORS-CANARY",
                                  origins=("null",), preflight=False)],
    })
    assert _pick(results, "cors").status == TestStatus.VERIFIED


def test_safe_and_wildcard_without_credentials_are_not_findings(serve_webapp):
    app, base = serve_webapp("vuln")
    results, _b, _h = _run(base, engine_kwargs={
        "cors_probes": [
            CORSProbe(base + "/cors/safe", canary="CORS-CANARY"),
            CORSProbe(base + "/cors/wildcard", canary="CORS-CANARY"),
        ],
    })
    assert _pick(results, "cors", endpoint_contains="/cors/safe").status == TestStatus.REJECTED
    assert _pick(results, "cors", endpoint_contains="/cors/wildcard").status == TestStatus.REJECTED


def test_unsafe_cors_without_a_readable_canary_is_unverified(serve_webapp):
    app, base = serve_webapp("vuln")
    results, _b, _h = _run(base, engine_kwargs={
        "cors_probes": [CORSProbe(base + "/cors/unsafe", canary="")],
    })
    result = _pick(results, "cors")
    assert result.status == TestStatus.UNVERIFIED
    assert to_finding(result, asset_id="WEB-LOCAL").exploit_status == "unverified"


# --- clickjacking ----------------------------------------------------------


def test_framing_policy_across_a_redirect_is_inconclusive(serve_webapp):
    app, base = serve_webapp("vuln")
    results, _b, _h = _run(base, engine_kwargs={
        "clickjacking_probes": [ClickjackingProbe(base + "/frame/redirect")],
    })
    assert _pick(results, "clickjacking").status == TestStatus.INCONCLUSIVE


def test_framing_policy_weakness_is_configuration_and_safe_is_rejected(serve_webapp):
    app, base = serve_webapp("vuln")
    results, _b, _h = _run(base, engine_kwargs={
        "clickjacking_probes": [
            ClickjackingProbe(base + "/frame/unsafe"),
            ClickjackingProbe(base + "/frame/safe"),
            ClickjackingProbe(base + "/frame/conflict"),
            ClickjackingProbe(base + "/frame/allowlist"),
        ],
    })
    unsafe = _pick(results, "clickjacking", endpoint_contains="/frame/unsafe")
    safe = _pick(results, "clickjacking", endpoint_contains="/frame/safe")
    conflict = _pick(results, "clickjacking", endpoint_contains="/frame/conflict")
    allowlist = _pick(results, "clickjacking", endpoint_contains="/frame/allowlist")
    assert unsafe.status == TestStatus.VERIFIED
    assert safe.status == TestStatus.REJECTED
    assert conflict.status == TestStatus.VERIFIED
    assert allowlist.status == TestStatus.REJECTED
    assert _finding(unsafe, "clickjacking").confirmation == "configuration"


# --- advanced SQLi ---------------------------------------------------------


def test_error_based_sqli_requires_baseline_and_control_to_be_clean(serve_webapp):
    app, base = serve_webapp("vuln")
    results, _b, _h = _run(base, engine_kwargs={
        "sqli_probes": [SQLiProbe(base + "/sqli/error", "id", modes=("error",))],
    })
    result = _pick(results, "sqli_advanced", endpoint_contains="/sqli/error")
    assert result.status == TestStatus.VERIFIED
    assert result.observations["error_based"]["probe_error_repeated"] is True
    assert _finding(result, "sqli").confirmation == "exploit"


def test_time_based_sqli_requires_a_repeatable_delay(serve_webapp):
    app, base = serve_webapp("vuln")
    results, _b, _h = _run(base, engine_kwargs={
        "sqli_probes": [SQLiProbe(base + "/sqli/time", "id", modes=("time",),
                                  time_payload="SLEEP", delay_seconds=0.3,
                                  samples=3)],
    })
    result = _pick(results, "sqli_advanced", endpoint_contains="/sqli/time")
    assert result.status == TestStatus.VERIFIED
    assert result.observations["time_based"]["repeatable"] is True


def test_time_based_sqli_without_a_delay_is_rejected(serve_webapp):
    app, base = serve_webapp("vuln")
    results, _b, _h = _run(base, engine_kwargs={
        "sqli_probes": [SQLiProbe(base + "/sqli/error", "id", modes=("time",),
                                  time_payload="SLEEP", delay_seconds=0.3,
                                  samples=2)],
    })
    assert _pick(results, "sqli_advanced").status == TestStatus.REJECTED


def test_clean_error_and_time_sqli_are_rejected(serve_webapp):
    app, base = serve_webapp("clean")
    results, _b, _h = _run(base, engine_kwargs={
        "sqli_probes": [
            SQLiProbe(base + "/sqli/error", "id", modes=("error",)),
            SQLiProbe(base + "/sqli/time", "id", modes=("time",),
                      time_payload="SLEEP", delay_seconds=0.3, samples=2),
        ],
    })
    assert _pick(results, "sqli_advanced", endpoint_contains="/sqli/error").status == TestStatus.REJECTED
    assert _pick(results, "sqli_advanced", endpoint_contains="/sqli/time").status == TestStatus.REJECTED


def test_error_string_alone_is_not_verified_without_a_control(serve_webapp):
    app, base = serve_webapp("vuln")
    # The default generated boolean check on /brittle remains a rejection: the
    # error message alone is not proof (regression for the earlier false positive).
    results, _b, _h = _run(base)
    result = _pick(results, "sqli", endpoint_contains="/brittle")
    assert result.status == TestStatus.REJECTED


# --- session hijacking -----------------------------------------------------


def test_session_hijack_verified_on_vulnerable_and_rejected_on_clean(serve_webapp):
    app, base = serve_webapp("vuln")
    results, _b, _h = _run(base, engine_kwargs={
        "session_hijack_probes": [SessionHijackProbe(
            base + "/login", base + "/account", base + "/logout", "alice", PASSWORD)],
    })
    result = _pick(results, "session_hijack")
    assert result.status == TestStatus.VERIFIED
    assert result.observations["old_session_valid"] is True
    finding = _finding(result, "session_hijack")
    assert finding.confirmation == "exploit"
    assert PASSWORD not in json.dumps(result.to_dict())

    app, clean_base = serve_webapp("clean")
    clean_results, _b, _h = _run(clean_base, engine_kwargs={
        "session_hijack_probes": [SessionHijackProbe(
            clean_base + "/login", clean_base + "/account", clean_base + "/logout",
            "alice", PASSWORD)],
    })
    clean = _pick(clean_results, "session_hijack")
    assert clean.status == TestStatus.REJECTED
    assert clean.observations["rotation_observed"] is True


# --- browser capability boundary -------------------------------------------


def test_browser_oracle_refuses_out_of_scope_before_importing_playwright():
    allowlist = Allowlist.from_entries(["127.0.0.1/32"])
    oracle = BrowserOracle(allowlist)
    with pytest.raises(ValueError, match="outside the allowlist"):
        oracle.verify_xss("http://8.8.8.8/", "token")


def test_unavailable_browser_falls_back_to_the_offline_oracle(serve_webapp):
    app, base = serve_webapp("vuln")

    class _Unavailable:
        def verify_xss(self, _url, _token):
            raise BrowserUnavailable("not installed in this lab image")

        def frameable(self, _url):
            raise BrowserUnavailable("not installed in this lab image")

    results, _b, _h = _run(base, engine_kwargs={"browser": _Unavailable()})
    result = _pick(results, "reflected_xss", endpoint_contains="/echo")
    assert result.status == TestStatus.VERIFIED
    assert "unavailable" in result.observations["browser_oracle"]


@pytest.mark.skipif(not BrowserOracle.available(), reason="Playwright is an optional capability")
def test_real_browser_frameability_is_reported_separately(serve_webapp):
    app, base = serve_webapp("vuln")
    allowlist = Allowlist.from_entries(["127.0.0.1/32"])
    results, _b, _h = _run(base, engine_kwargs={
        "browser": BrowserOracle(allowlist),
        "clickjacking_probes": [ClickjackingProbe(base + "/frame/unsafe",
                                                   use_browser=True)],
    })
    result = _pick(results, "clickjacking")
    assert result.status == TestStatus.VERIFIED
    assert result.observations["browser"]["frameable"] is True


@pytest.mark.skipif(not BrowserOracle.available(), reason="Playwright is an optional capability")
def test_real_browser_confirms_xss_execution_and_rejects_clean(serve_webapp):
    app, base = serve_webapp("vuln")
    allowlist = Allowlist.from_entries(["127.0.0.1/32"])
    results, _b, _h = _run(base, engine_kwargs={"browser": BrowserOracle(allowlist)})
    result = _pick(results, "reflected_xss", endpoint_contains="/echo")
    assert result.status == TestStatus.VERIFIED
    assert "dialog fired" in result.observations.get("browser_oracle", "")

    app, clean_base = serve_webapp("clean")
    clean_results, _b, _h = _run(clean_base, engine_kwargs={"browser": BrowserOracle(allowlist)})
    assert _pick(clean_results, "reflected_xss", endpoint_contains="/echo").status == TestStatus.REJECTED


# --- real orchestration path ------------------------------------------------


def _gateway(tmp_path, base, allowlist):
    fixture = tmp_path / "assets.json"
    fixture.write_text(json.dumps({"assets": [
        {"asset_id": "WEB-01", "ip_or_url": base.rstrip("/") + "/",
         "criticality_tier": "high"}
    ]}), encoding="utf-8")
    return Gateway(exercise_run_id="run-0001", mode="standalone", fixture=fixture,
                   allowlist=allowlist, out_dir=tmp_path / "out")


def test_campaign_runs_new_checks_through_registry_and_publishes(tmp_path, serve_webapp):
    app, base = serve_webapp("vuln")
    allowlist = Allowlist.from_entries(["127.0.0.1/32"])
    with OOBServer() as oob:
        engines = default_engines(
            cors_probes=[CORSProbe(base + "/cors/unsafe", canary="CORS-CANARY")],
            clickjacking_probes=[ClickjackingProbe(base + "/frame/unsafe")],
            ssrf_probes=[SSRFProbe(base + "/fetch", "url", oob.base_url)],
            oob_server=oob,
        )
        campaign = Campaign(_gateway(tmp_path, base, allowlist),
                            DryRunExecutor(allowlist),
                            planner=RulePlanner(engines), engines=engines)
        result = campaign.run_round()

    claims = {f.verification.claim for f in result.findings if f.is_verified}
    assert {"cors", "clickjacking", "ssrf"} <= claims
    assert result.published >= 3
    assert all(f.exercise_run_id == "run-0001" for f in result.findings if f.is_verified)


def test_cli_webcheck_exposes_new_configured_checks(tmp_path, serve_webapp, capsys):
    app, base = serve_webapp("vuln")
    code = cli_main([
        "webcheck", base, "--asset-id", "WEB-01", "--run-id", "run-0005",
        "--out", str(tmp_path / "out"),
        "--cors-url", base + "/cors/unsafe", "--cors-canary", "CORS-CANARY",
        "--clickjacking-url", base + "/frame/unsafe",
        "--ssrf-url", base + "/fetch", "--ssrf-param", "url",
    ])
    captured = capsys.readouterr()
    assert code == 0
    assert "cors" in captured.out
    assert "clickjacking" in captured.out
    assert "ssrf" in captured.out
    assert (tmp_path / "out" / "report-run-0005.md").is_file()
