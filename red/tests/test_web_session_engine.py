"""Unit and corpus tests for the Web & Session engine.

All targets are the local loopback fixtures in ``fixtures/apps/webapps.py`` or
tiny inline servers. Nothing leaves the machine; no public target is touched.
"""
from __future__ import annotations

import json
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from pandemonium_red.allowlist import Allowlist
from pandemonium_red.engines import (
    ApplicationContext,
    HttpClient,
    RequestBudget,
    SessionManager,
    SessionProbe,
    StoredXSSSink,
    TestStatus,
    VulnCategory,
    WebSessionEngine,
    default_engines,
    to_finding,
)
from pandemonium_red.engines.web_session import dom_execution
from pandemonium_red.gateway import Gateway, GatewayError
from pandemonium_red.trust import CLAIM_ORACLES, CONFIGURATION_CLAIMS, record_problems

PASSWORD = "LabPass-DoNotLog-42"


def _pick(results, check, *, param=None, endpoint_contains=""):
    matched = [r for r in results
               if r.observations.get("check") == check
               and (param is None or r.observations.get("param") == param)
               and endpoint_contains in r.endpoint]
    assert matched, f"no {check!r} result (param={param!r}) in {[(r.observations.get('check'), r.endpoint) for r in results]}"
    return matched[0]


def _sinks(base):
    return [StoredXSSSink(base + "/comment", base + "/comments", "comment")]


def _probes(base):
    return [SessionProbe(base + "/login", base + "/account", base + "/logout",
                         "alice", PASSWORD)]


# --- registration / discovery ----------------------------------------------


def test_engine_is_in_the_real_registry_and_categories():
    registry = default_engines()
    engine = registry.by_name("web-session")
    assert isinstance(engine, WebSessionEngine)
    assert engine in registry.for_category(VulnCategory.XSS)
    assert engine in registry.for_category(VulnCategory.SQLI)
    assert VulnCategory.SESSION_FIXATION in engine.categories
    assert VulnCategory.SESSION_LIFECYCLE in engine.categories
    assert "web-session" in registry.names()


def test_discover_covers_reflection_sqli_headers_and_optional_checks(webapps, serve_webapp):
    app, base = serve_webapp("vuln")
    allowlist = Allowlist.from_entries(["127.0.0.1/32"])
    http = HttpClient(allowlist, RequestBudget())
    ctx = ApplicationContext("WEB-LOCAL", base + "/").crawl(http)

    plain = WebSessionEngine().discover(ctx)
    checks = {h.data["check"] for h in plain}
    assert {"security_headers", "cookies", "http_methods", "reflected_xss", "sqli"} <= checks
    assert "stored_xss" not in checks and "session_fixation" not in checks

    configured = WebSessionEngine(_sinks(base), _probes(base)).discover(ctx)
    configured_checks = {h.data["check"] for h in configured}
    assert {"stored_xss", "session_fixation", "session_lifecycle"} <= configured_checks


def test_every_engine_claim_has_a_defined_oracle():
    for category in WebSessionEngine.categories:
        assert category.value in CLAIM_ORACLES
    for category in (VulnCategory.SECURITY_HEADERS, VulnCategory.COOKIE_CONFIGURATION):
        assert category.value in CONFIGURATION_CLAIMS


# --- DOM oracle -------------------------------------------------------------


@pytest.mark.parametrize("body,vector,expected", [
    ('<p>"><script>alert("TOK")</script></p>', "html", True),
    ('<input value=""><script>alert("TOK")</script>">', "html", True),
    ('<p>&lt;script&gt;alert("TOK")&lt;/script&gt;</p>', "html", False),
    ('<textarea>"><script>alert("TOK")</script></textarea>', "html", False),
    ('<script>var q = ""><script>alert("TOK")</script>";</script>', "html", False),
    ('<script>var q = "";alert("TOK");//";</script>', "js", True),
    ('<script>var q = "&quot;;alert(&quot;TOK&quot;);//";</script>', "js", False),
    ('<p>";alert("TOK");//</p>', "js", False),
])
def test_dom_execution_is_context_aware(body, vector, expected):
    got = dom_execution(body, "TOK", vector)
    assert bool(got) is expected


# --- A. reflected XSS -------------------------------------------------------


def test_reflected_xss_verified_on_vulnerable_fixture(serve_webapp, engine_runner):
    app, base = serve_webapp("vuln")
    results, _budget, _ctx = engine_runner(base)

    result = _pick(results, "reflected_xss", param="msg")
    assert result.status == TestStatus.VERIFIED
    assert result.category == VulnCategory.XSS
    oracle = [e for e in result.evidence if e.kind == "dom"]
    assert oracle and oracle[0].independently_validated is True
    assert oracle[0].source == "web-session" and oracle[0].claim == "xss"

    finding = to_finding(result, exercise_run_id="run-0001", asset_id="WEB-LOCAL")
    assert finding.is_verified and finding.confirmation == "exploit"
    assert record_problems(finding) == []


def test_reflected_xss_rejected_on_clean_fixture(serve_webapp, engine_runner):
    app, base = serve_webapp("clean")
    results, _budget, _ctx = engine_runner(base)
    for param in ("q", "msg"):
        result = _pick(results, "reflected_xss", param=param)
        assert result.status == TestStatus.REJECTED
        assert to_finding(result, asset_id="WEB-LOCAL").exploit_status == "rejected"


def test_reflected_but_inert_is_a_rejected_false_positive(serve_webapp, engine_runner):
    app, base = serve_webapp("clean")
    results, _budget, _ctx = engine_runner(base)
    result = _pick(results, "reflected_xss", param="q")
    # The clean app does reflect the marker, but HTML-encoded: not executable.
    assert result.observations["reflected"] is True
    assert result.observations["executed"] == ""
    assert result.status == TestStatus.REJECTED
    finding = to_finding(result, exercise_run_id="run-0001", asset_id="WEB-LOCAL")
    assert not finding.is_verified and finding.confirmation == "none"


# --- A. stored XSS ----------------------------------------------------------


def test_stored_xss_verified_at_an_approved_sink(serve_webapp, engine_runner):
    app, base = serve_webapp("vuln")
    results, _budget, _ctx = engine_runner(base, sinks=_sinks(base))
    result = _pick(results, "stored_xss")
    assert result.status == TestStatus.VERIFIED
    assert result.observations["write_status"] < 400
    assert any(e.kind == "dom" and e.independently_validated for e in result.evidence)
    finding = to_finding(result, exercise_run_id="run-0001", asset_id="WEB-LOCAL")
    assert finding.is_verified and finding.confirmation == "exploit"


def test_stored_xss_rejected_when_rendered_encoded(serve_webapp, engine_runner):
    app, base = serve_webapp("clean")
    results, _budget, _ctx = engine_runner(base, sinks=_sinks(base))
    result = _pick(results, "stored_xss")
    assert result.status == TestStatus.REJECTED
    assert result.observations["reflected"] is True  # stored, but escaped on render


# --- A. SQL injection -------------------------------------------------------


def test_boolean_sqli_differential_verified(serve_webapp, engine_runner):
    app, base = serve_webapp("vuln")
    results, _budget, _ctx = engine_runner(base)
    result = _pick(results, "sqli", param="id", endpoint_contains="/profile")
    assert result.status == TestStatus.VERIFIED
    assert result.observations["true_coverage"] >= 0.90
    assert result.observations["false_coverage"] <= 0.60
    oracle = [e for e in result.evidence if e.kind == "diff"]
    assert oracle and oracle[0].independently_validated is True
    finding = to_finding(result, exercise_run_id="run-0001", asset_id="WEB-LOCAL")
    assert finding.is_verified and finding.cwe_id == "CWE-89"
    assert finding.confirmation == "exploit"
    assert finding.verification.claim == "sqli"
    assert finding.verification.oracle == "diff"
    assert record_problems(finding) == []


def test_reflected_parameter_is_not_a_sqli_differential(serve_webapp, engine_runner):
    app, base = serve_webapp("vuln")
    results, _budget, _ctx = engine_runner(base)
    result = _pick(results, "sqli", param="q")
    assert result.status == TestStatus.REJECTED
    assert to_finding(result, asset_id="WEB-LOCAL").exploit_status == "rejected"


def test_database_error_message_alone_is_rejected(serve_webapp, engine_runner):
    """``/brittle`` returns "SQL syntax error" for any quote — that is not proof."""
    app, base = serve_webapp("vuln")
    results, _budget, _ctx = engine_runner(base)
    result = _pick(results, "sqli", param="id", endpoint_contains="/brittle")
    assert result.status == TestStatus.REJECTED
    assert to_finding(result, asset_id="WEB-LOCAL").exploit_status == "rejected"


def test_sqli_rejected_on_clean_fixture(serve_webapp, engine_runner):
    app, base = serve_webapp("clean")
    results, _budget, _ctx = engine_runner(base)
    for param in ("q", "msg", "id"):
        assert _pick(results, "sqli", param=param).status == TestStatus.REJECTED


# --- A. headers / cookies / methods (configuration, never exploits) ---------


@pytest.mark.parametrize("check,claim", [
    ("security_headers", "security_headers"),
    ("cookies", "cookie_configuration"),
])
def test_configuration_checks_verify_only_at_configuration_level(
        tmp_path, serve_webapp, engine_runner, check, claim):
    app, base = serve_webapp("vuln")
    results, _budget, _ctx = engine_runner(base)
    result = _pick(results, check)
    assert result.status == TestStatus.VERIFIED

    finding = to_finding(result, exercise_run_id="run-0001", asset_id="WEB-LOCAL")
    assert finding.is_verified and finding.confirmation == "configuration"
    assert finding.verification.claim == claim
    assert finding.verification.oracle == "header"
    assert record_problems(finding) == []
    gateway = Gateway(exercise_run_id="run-0001", mode="standalone", out_dir=tmp_path / "out")
    gateway.publish_finding(finding)  # configuration-confirmed, never exploit-confirmed


def test_http_method_exposure_is_not_verified(tmp_path, serve_webapp, engine_runner):
    app, base = serve_webapp("vuln")
    results, _budget, _ctx = engine_runner(base)
    result = _pick(results, "http_methods")
    assert result.status == TestStatus.UNVERIFIED
    finding = to_finding(result, exercise_run_id="run-0001", asset_id="WEB-LOCAL")
    assert finding.confirmation == "none"
    gateway = Gateway(exercise_run_id="run-0001", mode="standalone", out_dir=tmp_path / "out")
    with pytest.raises(GatewayError):
        gateway.publish_finding(finding)


def test_missing_cookie_flags_are_reported_as_configuration(serve_webapp, engine_runner):
    app, base = serve_webapp("vuln")
    results, _budget, _ctx = engine_runner(base)
    result = _pick(results, "cookies")
    issues = "; ".join(i for w in result.observations["weaknesses"] for i in w["issues"])
    assert "HttpOnly" in issues and "SameSite" in issues
    finding = to_finding(result, exercise_run_id="run-0001", asset_id="WEB-LOCAL")
    assert finding.confirmation == "configuration" and not finding.inconclusive


def test_clean_fixture_has_no_header_cookie_or_method_weakness(serve_webapp, engine_runner):
    app, base = serve_webapp("clean")
    results, _budget, _ctx = engine_runner(base)
    assert _pick(results, "security_headers").status == TestStatus.REJECTED
    assert _pick(results, "cookies").status == TestStatus.REJECTED
    assert _pick(results, "http_methods").status == TestStatus.REJECTED


def test_secure_flag_is_not_required_over_plain_http(serve_webapp, engine_runner):
    app, base = serve_webapp("clean")
    results, _budget, _ctx = engine_runner(base)
    result = _pick(results, "cookies")
    assert result.status == TestStatus.REJECTED  # clean cookie has no Secure (http) but no weakness


# --- B. session security ----------------------------------------------------


def test_session_fixation_verified_on_vulnerable_fixture(serve_webapp, engine_runner):
    app, base = serve_webapp("vuln")
    results, _budget, _ctx = engine_runner(base, probes=_probes(base))
    result = _pick(results, "session_fixation")
    assert result.status == TestStatus.VERIFIED
    assert result.observations["authentication_accepted"] is True
    assert result.observations["attacker_id"].startswith("<redacted:")
    oracle = [e for e in result.evidence if e.kind == "diff"]
    assert oracle and oracle[0].independently_validated
    finding = to_finding(result, exercise_run_id="run-0001", asset_id="WEB-LOCAL")
    assert finding.is_verified and finding.cwe_id == "CWE-384"
    assert finding.confirmation == "exploit"
    assert finding.verification.claim == "session_fixation"


def test_session_fixation_rejected_when_the_id_rotates(serve_webapp, engine_runner):
    app, base = serve_webapp("clean")
    results, _budget, _ctx = engine_runner(base, probes=_probes(base))
    result = _pick(results, "session_fixation")
    assert result.status == TestStatus.REJECTED
    assert result.observations["authentication_accepted"] is False


def test_logout_invalidation_verified_on_vulnerable_fixture(serve_webapp, engine_runner):
    app, base = serve_webapp("vuln")
    results, _budget, _ctx = engine_runner(base, probes=_probes(base))
    result = _pick(results, "session_lifecycle")
    assert result.status == TestStatus.VERIFIED
    assert result.observations["session_still_valid"] is True
    assert result.observations["session_id"].startswith("<redacted:")


def test_logout_invalidation_rejected_on_clean_fixture(serve_webapp, engine_runner):
    app, base = serve_webapp("clean")
    results, _budget, _ctx = engine_runner(base, probes=_probes(base))
    result = _pick(results, "session_lifecycle")
    assert result.status == TestStatus.REJECTED
    assert result.observations["session_still_valid"] is False


def test_session_checks_are_inconclusive_without_a_working_login(serve_webapp, engine_runner):
    app, base = serve_webapp("vuln")
    probes = [SessionProbe(base + "/missing", base + "/account", base + "/logout",
                           "alice", PASSWORD)]
    results, _budget, _ctx = engine_runner(base, probes=probes)
    for check in ("session_fixation", "session_lifecycle"):
        assert _pick(results, check).status == TestStatus.INCONCLUSIVE


def test_inconclusive_engine_result_cannot_be_published(tmp_path, serve_webapp, engine_runner):
    app, base = serve_webapp("vuln")
    probes = [SessionProbe(base + "/missing", base + "/account", base + "/logout",
                           "alice", PASSWORD)]
    results, _budget, _ctx = engine_runner(base, probes=probes)
    result = _pick(results, "session_fixation")
    finding = to_finding(result, exercise_run_id="run-0001", asset_id="WEB-LOCAL")
    assert finding.verification_state == "inconclusive"
    assert finding.inconclusive is True and not finding.is_verified
    assert finding.verification is None
    gateway = Gateway(exercise_run_id="run-0001", mode="standalone", out_dir=tmp_path / "out")
    with pytest.raises(GatewayError):
        gateway.publish_finding(finding)


# --- safety / failure handling ---------------------------------------------


def test_budget_exhaustion_is_inconclusive_not_a_crash(serve_webapp, engine_runner):
    app, base = serve_webapp("vuln")
    results, budget, _ctx = engine_runner(base, budget=RequestBudget(max_requests=0))
    assert budget.used == 0
    assert results and all(r.status == TestStatus.INCONCLUSIVE for r in results)


def test_out_of_scope_target_is_refused_before_any_socket(monkeypatch, serve_webapp, engine_runner):
    app, base = serve_webapp("vuln")

    def _boom(*a, **k):
        raise AssertionError(f"network activity attempted: {a!r}")

    monkeypatch.setattr(socket, "create_connection", _boom)
    results, _budget, _ctx = engine_runner(base, entries=("10.0.0.0/8",))
    assert results and all(r.status == TestStatus.INCONCLUSIVE for r in results)
    assert any("TargetNotAllowed" in r.observations.get("reason", "") for r in results)


def test_unreachable_target_is_inconclusive():
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    allowlist = Allowlist.from_entries(["127.0.0.1/32"])
    budget = RequestBudget()
    http = HttpClient(allowlist, budget, timeout=0.5, total_timeout=1.0)
    ctx = ApplicationContext("WEB-LOCAL", f"http://127.0.0.1:{port}/")
    engine = WebSessionEngine()
    results = engine.run(ctx, SessionManager(), http, budget)
    assert results and all(r.status == TestStatus.INCONCLUSIVE for r in results)


def test_timeout_is_inconclusive():
    class Slow(BaseHTTPRequestHandler):
        def do_GET(self):
            time.sleep(1.5)
            body = b"slow"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Slow)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
    try:
        base = f"http://127.0.0.1:{server.server_address[1]}"
        allowlist = Allowlist.from_entries(["127.0.0.1/32"])
        budget = RequestBudget()
        http = HttpClient(allowlist, budget, timeout=0.2, total_timeout=0.4)
        engine = WebSessionEngine()
        hypothesis = engine.discover(ApplicationContext("WEB-LOCAL", base))[0]
        result = engine.test(hypothesis, SessionManager(), http, budget)
        assert result.status == TestStatus.INCONCLUSIVE
        assert "HttpTimeoutError" in result.observations["reason"]
    finally:
        server.shutdown()
        server.server_close()


def test_secrets_are_redacted_from_results(serve_webapp, engine_runner):
    app, base = serve_webapp("vuln")
    results, _budget, _ctx = engine_runner(base, probes=_probes(base))
    blob = json.dumps([r.to_dict() for r in results])
    assert PASSWORD not in blob
    assert "pandemo" not in _pick(results, "session_fixation").observations["attacker_id"]
    # Every verified result still converts to a publishable finding.
    for result in results:
        if result.status == TestStatus.VERIFIED:
            finding = to_finding(result, exercise_run_id="run-0001", asset_id="WEB-LOCAL")
            assert record_problems(finding) == []
            assert PASSWORD not in json.dumps(finding.to_dict())


def test_engine_does_not_use_a_parallel_classification_field():
    result = WebSessionEngine()._result(
        WebSessionEngine()._hypothesis("WEB-LOCAL", VulnCategory.XSS,
                                      "http://127.0.0.1/", "q", {"check": "x"}, "x"),
        TestStatus.REJECTED)
    assert not hasattr(result, "classification")


# --- shared plumbing regressions -------------------------------------------


def test_repeated_set_cookie_headers_are_preserved():
    class TwoCookies(BaseHTTPRequestHandler):
        def do_GET(self):
            body = b"ok"
            self.send_response(200)
            self.send_header("Set-Cookie", "a=1; HttpOnly")
            self.send_header("Set-Cookie", "b=2; SameSite=Lax")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), TwoCookies)
    threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
    try:
        http = HttpClient(Allowlist.from_entries(["127.0.0.1/32"]), RequestBudget())
        resp = http.get(f"http://127.0.0.1:{server.server_address[1]}/")
        assert resp.header_values("Set-Cookie") == ["a=1; HttpOnly", "b=2; SameSite=Lax"]
        assert resp.header("set-cookie")  # mapping still behaves like dict.getheaders()
    finally:
        server.shutdown()
        server.server_close()
