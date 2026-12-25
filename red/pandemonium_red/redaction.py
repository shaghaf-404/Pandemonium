"""Shared secret-redaction helpers for Red diagnostics and evidence.

The same policy is used by the Web & Session engine and the access-control
engine so a secret cannot be safe in one output path and raw in another.
"""
from __future__ import annotations

import hashlib
import re
from urllib.parse import quote, unquote_plus

#: Query/parameter names whose VALUES must never reach a log, observation or finding.
SENSITIVE_KEY_RE = re.compile(
    r"(?i)(pass|pwd|secret|token|auth|api[_-]?key|apikey|session|sid|sess|"
    r"csrf|xsrf|otp|passcode|credential|cookie|bearer|key)")
#: A ``name=value`` pair anywhere in free text (keys stop at ? & = # or whitespace).
_QUERY_PAIR_RE = re.compile(r"([^\s?&=#]+)=([^\s&#]*)")
#: The start of a URL query or fragment parameter (``?name=``, ``&name=``, ...).
_URL_PARAM_RE = re.compile(r"[?&;#]([^?&;#=\s\"<>]+)=")
#: A parameter value; a credential may itself contain ``?`` or ``;``.
_URL_VALUE_RE = re.compile(r"[^&#\s\"<>]*")
_URL_PLAIN_VALUE_RE = re.compile(r"[^?&;#\s\"<>]*")
_MAX_URL_NESTING = 6


def _fully_decode(value: str) -> str:
    """Decode nested URL layers, bounded to avoid unbounded hostile input."""
    decoded = value
    for _ in range(_MAX_URL_NESTING):
        candidate = unquote_plus(decoded)
        if candidate == decoded:
            break
        decoded = candidate
    return decoded


def redact(value: str) -> str:
    """Stable, non-reversible placeholder for a secret (never log the value)."""
    if not value:
        return ""
    return "<redacted:" + hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:12] + ">"


def normalize_sensitive_names(names: "tuple | list | set" = ()) -> tuple[str, ...]:
    """Normalize operator-supplied sensitive field names.

    Names are compared case-insensitively and after URL-decoding.  Empty and
    duplicate names are dropped, and the result is deterministic.
    """
    if isinstance(names, str):
        names = (names,)
    out: list[str] = []
    for name in names or ():
        text = unquote_plus(str(name or "").strip()).lower()
        if text and text not in out:
            out.append(text)
    return tuple(out)


def is_sensitive_name(name: object, extra_names: "tuple | list | set" = ()) -> bool:
    """True when a field/parameter name looks credential- or session-bearing."""
    text = str(name or "").strip()
    if not text:
        return False
    if SENSITIVE_KEY_RE.search(text) or SENSITIVE_KEY_RE.search(unquote_plus(text)):
        return True
    decoded = unquote_plus(text).strip().lower()
    return decoded in normalize_sensitive_names(extra_names)


def redact_values(value: object, secrets: "tuple | list | set" = ()) -> object:
    """Return a copy with known secret values replaced throughout a structure.

    This is intentionally value-based: a secret can leak through a field whose
    name is not itself sensitive (``required_marker``, ``before``, a chain step,
    a status note, etc.).  Both the literal and URL-encoded forms are removed.
    """
    if isinstance(secrets, str):
        secrets = (secrets,)
    needles = [str(s) for s in (secrets or ()) if s not in (None, "")]
    encoded = [quote(n, safe="") for n in needles]
    all_needles = tuple(dict.fromkeys(needles + encoded))
    if not all_needles:
        return value

    def _string(text: str) -> str:
        for needle in all_needles:
            if needle and needle in text:
                text = text.replace(needle, redact(needle))
        return text

    def _walk(item: object) -> object:
        if isinstance(item, str):
            return _string(item)
        if isinstance(item, dict):
            return {k: _walk(v) for k, v in item.items()}
        if isinstance(item, (list, tuple)):
            return [_walk(v) for v in item]
        return item

    return _walk(value)


def redact_url_parameters(text: str, sensitive_names: "tuple | list | set" = (),
                          _depth: int = 0) -> str:
    """Redact credential values in URL parameters anywhere inside ``text``.

    The rest of the URL is kept as written. A URL nested in another parameter is
    covered too, whether or not it is percent-encoded.
    """
    if "=" not in text:
        return text
    out: list[str] = []
    pos = 0
    while match := _URL_PARAM_RE.search(text, pos):
        start = match.end()
        out.append(text[pos:start])
        if is_sensitive_name(match.group(1), sensitive_names):
            secret = _URL_VALUE_RE.match(text, start)
            out.append(redact(secret.group()))
            pos = secret.end()
            continue
        plain = _URL_PLAIN_VALUE_RE.match(text, start)
        nested = plain.group()
        if _depth < _MAX_URL_NESTING and "%" in nested:
            # Decode every nested layer, not just the outer one, so double- and
            # triple-encoded credentials expose their parameter delimiters.
            decoded = "?" + _fully_decode(nested)
            cleaned = redact_url_parameters(decoded, sensitive_names, _depth + 1)
            if cleaned != decoded:
                nested = quote(cleaned[1:], safe="")
        out.append(nested)
        pos = plain.end()
    out.append(text[pos:])
    return "".join(out)


def redact_structure(value: object, sensitive_names: "tuple | list | set" = (),
                     secrets: "tuple | list | set" = ()) -> object:
    """Redact a serialized structure by field name and by known secret value.

    Field-name redaction is useful for a value whose exact secret is not known
    at the serialization boundary; value redaction is the final backstop for a
    secret copied into a differently named field. Credentials in URL parameters
    are redacted in every string, because a URL is stored under neutral names.
    """
    extra = normalize_sensitive_names(sensitive_names)

    def _walk(item: object, inherited_sensitive: bool = False) -> object:
        if isinstance(item, str):
            if inherited_sensitive and item:
                return redact(item)
            return redact_url_parameters(item, extra)
        if isinstance(item, dict):
            out = {}
            for key, val in item.items():
                sensitive = inherited_sensitive or is_sensitive_name(key, extra)
                # Structural field names describe evidence, not secret values.
                if key in {"field", "state_field", "marker_field", "owner_field",
                           "check", "claim", "oracle", "source", "target", "asset",
                           "version", "principal", "control_user", "low_user",
                           "admin_user", "attacker", "owner"}:
                    sensitive = inherited_sensitive
                out[key] = _walk(val, sensitive)
            return out
        if isinstance(item, (list, tuple)):
            return [_walk(v, inherited_sensitive) for v in item]
        return item

    return redact_values(_walk(value), secrets)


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
    if isinstance(extra_keys, str):
        extra_keys = (extra_keys,)
    extra = {str(k).strip().lower() for k in extra_keys if k and str(k).strip()}

    def _repl(match: "re.Match") -> str:
        key = match.group(1)
        decoded = unquote_plus(key).lower()
        sensitive = (SENSITIVE_KEY_RE.search(key) or SENSITIVE_KEY_RE.search(decoded)
                     or key.lower() in extra or decoded in extra)
        return f"{key}=<redacted>" if sensitive else match.group(0)

    return _QUERY_PAIR_RE.sub(_repl, text)
