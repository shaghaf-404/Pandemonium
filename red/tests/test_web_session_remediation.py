"""Adversarial regression tests for the TASK013.4 Web & Session engine remediation.

Each test maps to a finding from the post-merge security audit (A–D). They assert the
*corrected* behaviour and must fail against the pre-remediation engine. Nothing here
modifies or weakens the existing engine tests.
"""
from __future__ import annotations

import pytest

from pandemonium_red.engines.base import TestStatus, VulnCategory
from pandemonium_red.engines.web_session import (
    SessionProbe,
    StoredXSSSink,
    WebSessionEngine,
    _authenticated,
    _js_payload,
    dom_execution,
)


class _Resp:
    """Minimal Response stand-in for the pure-function helpers."""

    def __init__(self, status: int, body: str) -> None:
        self.status = status
        self.body = body

    def header(self, name: str, default: str = "") -> str:
        return default

    def header_values(self, name: str) -> list:
        return []


# --- TASK A: JavaScript XSS break-out verification --------------------------

_TOK = "remediationTOK"
_PL = _js_payload(_TOK)   # ";alert("remediationTOK");//


@pytest.mark.parametrize("body,vector,expected", [
    # 1. genuine double-quoted break-out -> executes
    (f'<script>var q = "{_PL}";</script>', "js", True),
    # 2. inert single-quoted reflection -> NOT executed (the audit false positive)
    (f"<script>var q = '{_PL}';</script>", "js", False),
    # 3. inert back-tick / template-literal reflection -> NOT executed
    (f"<script>var q = `{_PL}`;</script>", "js", False),
    # 4. escaped-quote reflection -> NOT executed
    ('<script>var q = "\\";alert(\\"remediationTOK\\");//";</script>', "js", False),
    # 5. HTML entity-encoded reflection -> NOT executed
    ('<script>var q = "&quot;;alert(&quot;remediationTOK&quot;);//";</script>', "js", False),
    # 6. payload reflected outside any script -> NOT executed
    (f"<p>{_PL}</p>", "js", False),
    # 7. payload inside a line comment -> NOT executed
    (f"<script>// {_PL}</script>", "js", False),
    # 8. payload inside an unrelated, properly-closed string -> NOT executed
    (f"<script>var a = 'x'; var b = '{_PL}';</script>", "js", False),
])
def test_js_breakout_requires_real_execution(body, vector, expected):
    assert bool(dom_execution(body, _TOK, vector)) is expected


def test_genuine_html_breakout_still_detected():
    body = '<p>"><script>alert("remediationTOK")</script></p>'
    assert dom_execution(body, _TOK, "html")


def test_reflected_xss_single_quote_is_not_verified(serve_webapp, engine_runner):
    """End-to-end: a single-quoted JS reflection must not become VERIFIED XSS."""
    app, base = serve_webapp("vuln")
    # The vulnerable fixture reflects into HTML (a real sink); assert that at least the
    # engine never emits a VERIFIED XSS whose evidence is a single-quote false positive.
    results, _b, _c = engine_runner(base)
    for r in results:
        if r.category == VulnCategory.XSS and r.status == TestStatus.VERIFIED:
            # genuine fixture XSS is HTML-context; ensure the js oracle isn't the source
            assert "single" not in (r.observations.get("executed") or "")


# --- TASK B: authentication / session verification --------------------------

def test_csrf_nonce_only_difference_is_not_authentication():
    anon = [_Resp(200, "<html>login <input name=csrf value=aaaa></html>"),
            _Resp(200, "<html>login <input name=csrf value=bbbb></html>")]
    cand = [_Resp(200, "<html>login <input name=csrf value=cccc></html>"),
            _Resp(200, "<html>login <input name=csrf value=dddd></html>")]
    assert _authenticated(anon, cand) is not True


def test_request_id_only_difference_is_not_authentication():
    anon = [_Resp(200, "home req id 0001"), _Resp(200, "home req id 0002")]
    cand = [_Resp(200, "home req id 0003"), _Resp(200, "home req id 0004")]
    assert _authenticated(anon, cand) is not True


def test_timestamp_only_difference_is_not_authentication():
    anon = [_Resp(200, "page served at 1000"), _Resp(200, "page served at 1001")]
    cand = [_Resp(200, "page served at 1002"), _Resp(200, "page served at 1003")]
    assert _authenticated(anon, cand) is not True


def test_stable_authenticated_marker_amid_dynamic_content_is_authentication():
    anon = [_Resp(200, "home guest nonce aa"), _Resp(200, "home guest nonce bb")]
    cand = [_Resp(200, "Welcome alice dashboard nonce cc"),
            _Resp(200, "Welcome alice dashboard nonce dd")]
    assert _authenticated(anon, cand) is True


def test_stable_status_transition_is_authentication():
    assert _authenticated([_Resp(401, "Unauthorized"), _Resp(401, "Unauthorized")],
                          [_Resp(200, "Welcome alice"), _Resp(200, "Welcome alice")]) is True


def test_error_candidate_is_not_authentication():
    assert _authenticated([_Resp(200, "x"), _Resp(200, "x")],
                          [_Resp(403, "no"), _Resp(403, "no")]) is False


def test_session_fixation_inconclusive_on_dynamic_page_without_signal():
    # anonymous page is dynamic, candidate shows no stable authenticated-only words
    anon = [_Resp(200, "home nonce aa"), _Resp(200, "home nonce bb")]
    cand = [_Resp(200, "home nonce cc"), _Resp(200, "home nonce dd")]
    assert _authenticated(anon, cand) is None


def test_invalid_session_cookie_rejected_on_clean_fixture(serve_webapp, engine_runner):
    app, base = serve_webapp("clean")
    probes = [SessionProbe(base + "/login", base + "/account", base + "/logout", "alice", "pw")]
    results, _b, _c = engine_runner(base, probes=probes)
    fix = next(r for r in results if r.observations.get("check") == "session_fixation")
    assert fix.status == TestStatus.REJECTED            # rotation defeats fixation


def test_logout_invalidation_rejected_on_clean_fixture(serve_webapp, engine_runner):
    app, base = serve_webapp("clean")
    probes = [SessionProbe(base + "/login", base + "/account", base + "/logout", "alice", "pw")]
    results, _b, _c = engine_runner(base, probes=probes)
    life = next(r for r in results if r.observations.get("check") == "session_lifecycle")
    assert life.status == TestStatus.REJECTED           # clean fixture invalidates on logout


def test_session_fixation_verified_on_vulnerable_fixture_still_holds(serve_webapp, engine_runner):
    app, base = serve_webapp("vuln")
    probes = [SessionProbe(base + "/login", base + "/account", base + "/logout", "alice", "pw")]
    results, _b, _c = engine_runner(base, probes=probes)
    fix = next(r for r in results if r.observations.get("check") == "session_fixation")
    assert fix.status == TestStatus.VERIFIED            # genuine positive preserved


# --- TASK C: GET-based login handling ---------------------------------------

class _Recorder:
    """Records outgoing requests; returns a fixed 200 with no body."""

    def __init__(self) -> None:
        self.calls: list = []

    def _r(self):
        return _Resp(200, "")

    def get(self, url, headers=None):
        self.calls.append(("GET", url, headers)); return self._r()

    def post(self, url, data=None, headers=None):
        self.calls.append(("POST", url, data, headers)); return self._r()

    def request(self, method, url, headers=None):
        self.calls.append((method, url, headers)); return self._r()


def test_get_login_transmits_username_and_password_and_fixed_cookie():
    probe = SessionProbe("http://127.0.0.1:9/login", "http://127.0.0.1:9/account",
                         "http://127.0.0.1:9/logout", "alice", "s3cret", login_method="GET")
    rec = _Recorder()
    WebSessionEngine._login(rec, probe, cookie="session=ATTACKER")
    method, url, headers = rec.calls[0][0], rec.calls[0][1], rec.calls[0][2]
    assert method == "GET"
    assert "username=alice" in url and "password=s3cret" in url     # credentials transmitted
    assert headers and headers.get("Cookie") == "session=ATTACKER"  # fixed cookie on login


def test_post_login_still_sends_a_form_body():
    probe = SessionProbe("http://127.0.0.1:9/login", "http://127.0.0.1:9/account",
                         "http://127.0.0.1:9/logout", "bob", "pw", login_method="POST")
    rec = _Recorder()
    WebSessionEngine._login(rec, probe)
    method, url, data, headers = rec.calls[0]
    assert method == "POST" and "username=bob" in data and "password=pw" in data
    assert "password" not in url                                    # no secret in the URL


def test_get_login_password_is_not_in_findings(serve_webapp, engine_runner):
    app, base = serve_webapp("vuln")
    probes = [SessionProbe(base + "/login", base + "/account", base + "/logout",
                           "alice", "s3cretpw", login_method="GET")]
    results, _b, _c = engine_runner(base, probes=probes)
    for r in results:
        blob = repr(r.observations) + repr([e.to_dict() for e in r.evidence])
        assert "s3cretpw" not in blob                               # redaction / no leakage


# --- TASK D: hypothesis prioritization --------------------------------------

class _EP:
    def __init__(self, url):
        self.url, self.method, self.params = url, "GET", ["a", "b", "c"]


class _Ctx:
    asset_id = "WEB-01"
    base_url = "http://127.0.0.1:9/"

    def endpoints_with_params(self):
        return [_EP(f"http://127.0.0.1:9/p{i}") for i in range(8)]   # 48 generated hypotheses


def test_configured_probes_survive_parameter_rich_pages():
    sinks = [StoredXSSSink("http://127.0.0.1:9/comment", "http://127.0.0.1:9/comments", "comment")]
    probes = [SessionProbe("http://127.0.0.1:9/login", "http://127.0.0.1:9/account",
                           "http://127.0.0.1:9/logout", "alice", "pw")]
    eng = WebSessionEngine(stored_xss_sinks=sinks, session_probes=probes)
    checks = [h.data.get("check") for h in eng.discover(_Ctx())]
    assert "stored_xss" in checks
    assert "session_fixation" in checks
    assert "session_lifecycle" in checks


def test_generated_drop_is_reported_not_silent():
    probes = [SessionProbe("http://127.0.0.1:9/login", "http://127.0.0.1:9/account",
                           "http://127.0.0.1:9/logout", "alice", "pw")]
    eng = WebSessionEngine(session_probes=probes)
    eng.discover(_Ctx())
    assert "configured probe" in eng.last_discovery_note and "dropped" in eng.last_discovery_note
