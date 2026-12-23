"""Shared secret-redaction helpers for Red diagnostics and evidence.

The same policy is used by the Web & Session engine and the access-control
engine so a secret cannot be safe in one output path and raw in another.
"""
from __future__ import annotations

import hashlib
import re
from urllib.parse import unquote_plus

#: Query/parameter names whose VALUES must never reach a log, observation or finding.
SENSITIVE_KEY_RE = re.compile(
    r"(?i)(pass|pwd|secret|token|auth|api[_-]?key|apikey|session|sid|sess|"
    r"csrf|xsrf|otp|passcode|credential|cookie|bearer|key)")
#: A ``name=value`` pair anywhere in free text (keys stop at ? & = # or whitespace).
_QUERY_PAIR_RE = re.compile(r"([^\s?&=#]+)=([^\s&#]*)")


def redact(value: str) -> str:
    """Stable, non-reversible placeholder for a secret (never log the value)."""
    if not value:
        return ""
    return "<redacted:" + hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:12] + ">"


def is_sensitive_name(name: object) -> bool:
    """True when a field/parameter name looks credential- or session-bearing."""
    text = str(name or "").strip()
    return bool(text and (SENSITIVE_KEY_RE.search(text) or SENSITIVE_KEY_RE.search(unquote_plus(text))))


def sanitize_diagnostic(text: str, extra_keys: "tuple | list | set" = ()) -> str:
    """Make an exception/diagnostic string safe to store.

    Credential-bearing URLs can reach here when the HTTP client embeds a full
    request URL in an error (a redirect error, an unresolved host). This drops URL
    fragments and redacts the value of any sensitive ``name=value`` pair — passwords,
    tokens, secrets, session identifiers and the like — while leaving the host, path,
    error category and non-sensitive parameters intact for diagnosis.

    ``extra_keys`` names additional parameter keys to redact whatever they are called
    (e.g. an operator-configured ``pass_field`` such as ``pin`` or ``my_login_secret``
    that the global pattern would not recognise). Keys are compared case-insensitively
    and after URL-decoding, so an encoded field name (``my%20login%20secret``) still
    matches.
    """
    text = re.sub(r"(https?://\S*?)#\S*", r"\1", text or "")   # strip URL fragments
    extra = {str(k).strip().lower() for k in extra_keys if k and str(k).strip()}

    def _repl(match: "re.Match") -> str:
        key = match.group(1)
        decoded = unquote_plus(key).lower()
        sensitive = (SENSITIVE_KEY_RE.search(key) or SENSITIVE_KEY_RE.search(decoded)
                     or key.lower() in extra or decoded in extra)
        return f"{key}=<redacted>" if sensitive else match.group(0)

    return _QUERY_PAIR_RE.sub(_repl, text)
