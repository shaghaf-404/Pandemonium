"""Strict target validation for tool execution.

``Executor.run`` calls :func:`validate_target` *before* the allowlist check and
before anything is sent to HexStrike. The allowlist only looks at the host; this
module validates the **whole** string so that nothing but a plain, well-formed
lab target can reach a scanner command line.

Supported target contract (derived from the existing callers and tests):

* ``host``, ``host:port``, ``IPv4``, ``IPv4:port``, ``[IPv6]``, ``[IPv6]:port``,
  and a bare ``IPv6`` (no port);
* ``http://`` or ``https://`` followed by one of the above and an optional
  path made only of ``A-Z a-z 0-9 . _ ~ -`` segments.

Everything else is refused: other schemes, userinfo (``user@``), query strings,
fragments, backslashes, quotes, whitespace, control or non-ASCII characters,
shell metacharacters, ``%``-escapes, ``.``/``..`` path segments, empty segments,
leading-zero or non-dotted-quad IPv4 spellings (``0x7f000001``, ``127.1``),
IPv6 zone ids, invalid ports and malformed host names.

A valid target is returned in canonical form; an invalid one is *never*
repaired or rewritten into a different target.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

from .exceptions import TargetNotAllowedError

MAX_TARGET_LENGTH = 2048
_SCHEMES = ("http", "https")

# Whitelist for the whole string: printable ASCII only, and only characters a
# plain host / port / bracketed IPv6 / simple path can contain.
_ALLOWED_CHARS = re.compile(r"^[A-Za-z0-9._~:/\[\]-]+$")
_PATH = re.compile(r"^(?:/[A-Za-z0-9._~-]*)*$")
_LABEL = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_IPV4_LIKE = re.compile(r"^[0-9.]+$")
_OCTET = re.compile(r"^(?:0|[1-9][0-9]{0,2})$")


class InvalidTargetError(TargetNotAllowedError):
    """The target string itself is malformed or unsafe.

    Subclasses :class:`TargetNotAllowedError` so every existing handler treats
    it as a refusal. If it is raised, nothing was sent anywhere.
    """


@dataclass(frozen=True)
class ValidatedTarget:
    """A target that passed validation, split into trusted parts."""

    scheme: str | None   # "http", "https", or None for host / host:port forms
    host: str            # lowercase hostname, dotted-quad IPv4, or compressed IPv6
    port: int | None
    path: str            # "" or a safe path starting with "/"
    canonical: str       # the only string that may be used from here on

    @property
    def is_ipv6(self) -> bool:
        return ":" in self.host


def _bad(target, reason: str):
    return InvalidTargetError(str(target)[:200] if isinstance(target, str) else repr(target)[:200], reason)


def _parse_port(target: str, text: str) -> int:
    if not text.isascii() or not text.isdigit() or len(text) > 5:
        raise _bad(target, f"invalid port {text!r}")
    if len(text) > 1 and text.startswith("0"):
        raise _bad(target, "port must not have leading zeros")
    port = int(text)
    if not 1 <= port <= 65535:
        raise _bad(target, f"port {port} is out of range 1-65535")
    return port


def _parse_host(target: str, host: str) -> str:
    """Validate a non-IPv6 host and return its canonical (lowercase) form."""
    if not host:
        raise _bad(target, "missing host")
    if _IPV4_LIKE.fullmatch(host):
        octets = host.split(".")
        if len(octets) != 4 or not all(_OCTET.fullmatch(o) and int(o) <= 255 for o in octets):
            raise _bad(target, "malformed IPv4 address (only plain dotted-quad is accepted)")
        try:
            return str(ipaddress.IPv4Address(host))
        except ValueError:
            raise _bad(target, "malformed IPv4 address") from None
    if len(host) > 253:
        raise _bad(target, "host name too long")
    labels = host.split(".")
    if not all(_LABEL.fullmatch(label) for label in labels):
        raise _bad(target, "malformed host name")
    last = labels[-1]
    if last.isdigit() or last.lower().startswith("0x"):
        raise _bad(target, "numeric or hex host spelling is ambiguous")
    return host.lower()


def _parse_ipv6(target: str, text: str) -> str:
    try:
        return str(ipaddress.IPv6Address(text))
    except ValueError as exc:
        raise _bad(target, f"malformed IPv6 address: {exc}") from None


def validate_target(target: str) -> ValidatedTarget:
    """Validate ``target`` completely; return its canonical form or raise.

    Raises :class:`InvalidTargetError` (a ``TargetNotAllowedError``) for
    anything outside the contract described in the module docstring.
    """
    if not isinstance(target, str):
        raise _bad(target, "target must be a string")
    if not target:
        raise _bad(target, "empty target")
    if len(target) > MAX_TARGET_LENGTH:
        raise _bad(target, "target too long")
    if not _ALLOWED_CHARS.fullmatch(target):
        if any(ch.isspace() or ord(ch) < 0x21 or ord(ch) == 0x7F for ch in target):
            raise _bad(target, "whitespace or control characters are not allowed")
        if not target.isascii():
            raise _bad(target, "non-ASCII characters are not allowed (use punycode)")
        for ch, why in (("@", "embedded credentials / userinfo"), ("?", "query strings"),
                        ("#", "fragments"), ("\\", "backslashes"), ("%", "percent-escapes")):
            if ch in target:
                raise _bad(target, f"{why} are not allowed")
        raise _bad(target, "contains characters outside the allowed set (shell metacharacters?)")

    # -- scheme ------------------------------------------------------------
    scheme: str | None = None
    rest = target
    if "://" in target:
        scheme_text, rest = target.split("://", 1)
        scheme = scheme_text.lower()
        if scheme not in _SCHEMES:
            raise _bad(target, f"unsupported scheme {scheme_text!r} (only http and https)")
        if not rest or rest.startswith(("/", ":")) or "://" in rest:
            raise _bad(target, "malformed authority section")

    # -- authority / path --------------------------------------------------
    if scheme is None:
        authority, path = rest, ""
        if "/" in rest:
            raise _bad(target, "a path needs an explicit http:// or https:// scheme")
    else:
        slash = rest.find("/")
        authority, path = (rest, "") if slash == -1 else (rest[:slash], rest[slash:])
    if path:
        if not _PATH.fullmatch(path) or "//" in path:
            raise _bad(target, "malformed path")
        if any(seg in (".", "..") for seg in path.split("/")):
            raise _bad(target, "'.' and '..' path segments are not allowed")

    port: int | None = None
    if authority.startswith("["):
        close = authority.find("]")
        if close == -1:
            raise _bad(target, "unterminated IPv6 bracket")
        host = _parse_ipv6(target, authority[1:close])
        tail = authority[close + 1:]
        if tail:
            if not tail.startswith(":"):
                raise _bad(target, "unexpected characters after IPv6 address")
            port = _parse_port(target, tail[1:])
    elif authority.count(":") > 1:
        if scheme is not None:
            raise _bad(target, "IPv6 addresses must be written in [brackets] inside a URL")
        host = _parse_ipv6(target, authority)
    else:
        host_text, sep, port_text = authority.partition(":")
        host = _parse_host(target, host_text)
        if sep:
            port = _parse_port(target, port_text)

    shown_host = f"[{host}]" if ":" in host else host
    canonical = (f"{scheme}://" if scheme else "") + shown_host
    if port is not None:
        canonical += f":{port}"
    canonical += path
    return ValidatedTarget(scheme=scheme, host=host, port=port, path=path, canonical=canonical)
