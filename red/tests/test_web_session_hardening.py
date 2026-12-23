"""Defense-in-depth hardening tests for TASK013.4 (Fix 1 + Fix 2).

Fix 1 — a standalone 3xx candidate status never proves authentication.
Fix 2 — credential-bearing URLs are sanitized out of exception diagnostics before
         they can reach observations / evidence / serialized findings.

New file only; it does not modify or weaken any existing test.
"""
from __future__ import annotations

import pytest

from pandemonium_red.engines.base import Hypothesis, TestStatus, VulnCategory
from pandemonium_red.engines.http import RedirectError
from pandemonium_red.engines.web_session import (
    SessionProbe,
    WebSessionEngine,
    _authenticated,
    _sanitize_diagnostic,
)


class _R:
    def __init__(self, status: int, body: str) -> None:
        self.status, self.body = status, body


# --- Fix 1: 3xx is never standalone proof of authentication -----------------

def test_anonymous_200_candidate_302_is_inconclusive():
    assert _authenticated([_R(200, "home"), _R(200, "home")],
                          [_R(302, ""), _R(302, "")]) is None


def test_anonymous_200_candidate_307_is_inconclusive():
    assert _authenticated([_R(200, "home"), _R(200, "home")],
                          [_R(307, ""), _R(307, "")]) is None


def test_redirect_with_stable_authenticated_content_is_authentication():
    # a 3xx MAY contribute only alongside an independent stable authenticated-only signal
    assert _authenticated(
        [_R(200, "guest landing page"), _R(200, "guest landing page")],
        [_R(302, "Welcome alice dashboard"), _R(302, "Welcome alice dashboard")]) is True


def test_existing_401_to_200_authentication_preserved():
    assert _authenticated([_R(401, "Unauthorized"), _R(401, "Unauthorized")],
                          [_R(200, "Welcome alice account"), _R(200, "Welcome alice account")]) is True


def test_dynamic_anonymous_responses_still_inconclusive():
    assert _authenticated([_R(200, "token 11"), _R(200, "token 22")],
                          [_R(200, "token 33"), _R(200, "token 44")]) is None


def test_all_3xx_statuses_rejected_as_standalone_proof():
    for code in (301, 302, 303, 307, 308):
        assert _authenticated([_R(200, "home"), _R(200, "home")],
                              [_R(code, ""), _R(code, "")]) is None


# --- Fix 2: credential sanitization of exception diagnostics -----------------

@pytest.mark.parametrize("key", ["password", "token", "session_id", "secret",
                                 "api_key", "csrf", "otp", "bearer"])
def test_sensitive_query_value_is_redacted(key):
    out = _sanitize_diagnostic(f"err http://h/login?{key}=TOPSECRET&q=keep")
    assert "TOPSECRET" not in out
    assert f"{key}=<redacted>" in out
    assert "q=keep" in out                       # non-sensitive parameter stays diagnosable


def test_multiple_sensitive_params_all_redacted_host_and_path_kept():
    out = _sanitize_diagnostic(
        "RedirectError: loop at http://web-01.lab:8080/app/login"
        "?username=alice&password=PW1&token=TK2&session_id=SE3&page=4")
    for secret in ("PW1", "TK2", "SE3"):
        assert secret not in out
    assert "username=alice" in out and "page=4" in out      # diagnosable, non-secret
    assert "web-01.lab:8080/app/login" in out and "RedirectError" in out  # host/path/category kept


def test_url_fragment_is_stripped():
    out = _sanitize_diagnostic("http://h/p?user=bob#sensitive-fragment-value")
    assert "sensitive-fragment-value" not in out
    assert "user=bob" in out


def test_non_sensitive_diagnostic_is_unchanged():
    msg = "request failed safely: ConnectionRefusedError: [Errno 111] Connection refused"
    assert _sanitize_diagnostic(msg) == msg


class _RaisingHttp:
    """HttpClient stand-in whose first request raises a RedirectError carrying a
    password-bearing URL — the exact latent leak Fix 2 closes."""

    def __init__(self, message: str) -> None:
        self._message = message

    def get(self, url, headers=None):
        raise RedirectError(self._message)

    def post(self, url, data=None, headers=None):
        raise RedirectError(self._message)


def _serialize(result) -> str:
    blob = repr(result.observations)
    blob += repr([e.to_dict() for e in result.evidence])
    blob += repr(result.to_dict())
    return blob


def test_get_login_exception_does_not_leak_password_end_to_end():
    probe = SessionProbe("http://127.0.0.1:9/login", "http://127.0.0.1:9/account",
                         "http://127.0.0.1:9/logout", "alice", "SUPERSECRETPW",
                         login_method="GET")
    http = _RaisingHttp(
        "more than 3 redirects (last: http://127.0.0.1:9/login"
        "?username=alice&password=SUPERSECRETPW)")
    eng = WebSessionEngine()
    for check in ("session_fixation", "session_lifecycle"):
        h = Hypothesis(category=VulnCategory.SESSION_FIXATION, target="X",
                       endpoint=probe.protected_url, rationale="x", param="",
                       data={"check": check, "probe": probe})
        result = eng.test(h, None, http, _Budget())
        assert result.status == TestStatus.INCONCLUSIVE
        blob = _serialize(result)
        assert "SUPERSECRETPW" not in blob            # secret never serialized
        assert "127.0.0.1:9/login" in blob            # host/path retained for diagnosis
        assert "password=<redacted>" in blob          # redaction visible


class _Budget:
    """Minimal budget: never exceeds, records nothing."""
    used = 0

    def spend(self, *a, **k):
        return None
