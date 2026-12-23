"""Regression tests for the two P2 Codex findings on PR #27.

Finding 1 — credential redaction must honour a probe's custom ``pass_field``.
Finding 2 — mixed success/failure candidate samples must be INCONCLUSIVE, not ``False``.

New file; it does not modify or weaken any existing test.
"""
from __future__ import annotations

from urllib.parse import quote_plus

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
    def __init__(self, status: int, body: str = "x") -> None:
        self.status, self.body = status, body


class _Budget:
    used = 0

    def spend(self, *a, **k):
        return None


class _RaisingHttp:
    """HttpClient stand-in whose every request raises a RedirectError carrying a
    credential-bearing URL — the exact latent leak the sanitizer must close."""

    def __init__(self, message: str) -> None:
        self._message = message

    def get(self, url, headers=None):
        raise RedirectError(self._message)

    def post(self, url, data=None, headers=None):
        raise RedirectError(self._message)


def _serialize(result) -> str:
    return (repr(result.observations)
            + repr([e.to_dict() for e in result.evidence])
            + repr(result.to_dict()))


# --- Finding 1: custom pass_field redaction ---------------------------------

def test_sanitizer_redacts_arbitrary_configured_field_names():
    for field in ("pin", "passcode_custom", "my_login_secret"):
        text = f"err http://h/login?username=alice&{field}=THE_SECRET_VALUE&page=2"
        out = _sanitize_diagnostic(text, [field])
        assert "THE_SECRET_VALUE" not in out
        assert f"{field}=<redacted>" in out
        assert "username=alice" in out and "page=2" in out     # non-sensitive kept


def test_sanitizer_handles_url_encoded_and_case_variant_field_names():
    # URL-encoded field name in the URL, raw name in extra_keys
    enc = quote_plus("my login secret")                          # 'my+login+secret'
    out = _sanitize_diagnostic(f"http://h/l?{enc}=P%40ss+w0rd&q=keep", ["my login secret"])
    assert "P%40ss+w0rd" not in out and "my+login+secret=<redacted>" in out and "q=keep" in out
    # case-insensitive match
    out2 = _sanitize_diagnostic("http://h/l?MyPin=SEKRET", ["mypin"])
    assert "SEKRET" not in out2 and "MyPin=<redacted>" in out2


def test_get_login_custom_pin_field_does_not_leak_end_to_end():
    probe = SessionProbe("http://127.0.0.1:9/login", "http://127.0.0.1:9/account",
                         "http://127.0.0.1:9/logout", "alice", "SECRETPIN1234",
                         login_method="GET", pass_field="pin")
    # the engine builds ?username=alice&pin=SECRETPIN1234 ; the client raises with that URL
    http = _RaisingHttp(
        "more than 3 redirects (last: http://127.0.0.1:9/login"
        "?username=alice&pin=SECRETPIN1234)")
    eng = WebSessionEngine()
    for check in ("session_fixation", "session_lifecycle"):
        h = Hypothesis(category=VulnCategory.SESSION_FIXATION, target="X",
                       endpoint=probe.protected_url, rationale="x", param="",
                       data={"check": check, "probe": probe})
        result = eng.test(h, None, http, _Budget())
        blob = _serialize(result)
        assert result.status == TestStatus.INCONCLUSIVE
        assert "SECRETPIN1234" not in blob            # custom-field password never serialized
        assert "pin=<redacted>" in blob               # redaction visible
        assert "127.0.0.1:9/login" in blob            # host/path retained for diagnosis


def test_default_password_field_still_redacted_without_extra_keys():
    out = _sanitize_diagnostic("http://h/login?password=STILLSECRET&user=bob")
    assert "STILLSECRET" not in out and "password=<redacted>" in out and "user=bob" in out


# --- Finding 2: mixed candidate samples -> INCONCLUSIVE ---------------------

_ANON = [_R(200, "home"), _R(200, "home")]


def test_mixed_200_500_is_inconclusive():
    assert _authenticated(_ANON, [_R(200, "ok"), _R(500, "err")]) is None


def test_mixed_200_503_is_inconclusive():
    assert _authenticated(_ANON, [_R(200, "ok"), _R(503, "err")]) is None


def test_consistent_failure_401_500_is_false_documented():
    # Documented interpretation: every candidate sample >= 400 means no sample
    # demonstrated access, so it is a consistent failure -> False (not a mixture).
    assert _authenticated(_ANON, [_R(401, "no"), _R(500, "err")]) is False


def test_consistent_failure_401_401_is_false():
    assert _authenticated(_ANON, [_R(401, "no"), _R(401, "no")]) is False


def test_mixed_failure_order_independent():
    assert _authenticated(_ANON, [_R(500, "err"), _R(200, "ok")]) is None


def test_existing_stable_401_to_200_positive_preserved():
    assert _authenticated([_R(401, "no"), _R(401, "no")],
                          [_R(200, "Welcome alice account"), _R(200, "Welcome alice account")]) is True


def test_existing_stable_3xx_only_inconclusive_preserved():
    for code in (301, 302, 303, 307, 308):
        assert _authenticated(_ANON, [_R(code, ""), _R(code, "")]) is None


def test_stable_authenticated_content_signal_still_required_and_honored():
    # all-success candidates with a stable auth-only marker amid noise -> True (unchanged)
    assert _authenticated([_R(200, "guest a"), _R(200, "guest b")],
                          [_R(200, "Welcome alice dashboard x"),
                           _R(200, "Welcome alice dashboard y")]) is True
    # all-success but no stable signal on a static page -> False (unchanged)
    assert _authenticated(_ANON, [_R(200, "home"), _R(200, "home")]) is False
