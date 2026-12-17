"""Default-deny argument validation for tool execution.

``Executor.run`` passes every keyword argument through :func:`validate_tool_args`
before anything is built for HexStrike. Only the arguments listed below exist;
everything else is refused, and the values that survive are normalized copies,
never the caller's objects.

Accepted arguments (derived from what ``HexStrikeExecutor`` actually consumes;
no production caller passes any today, so these are the compatible maximum):

``recon`` / ``nmap``
    ``scan_type``       one of ``-sV`` (default), ``-sT``, ``-sS``
    ``ports``           ``""`` or a port list/ranges: ``"80,443,3000-3010"`` or a
                        list of ints/strings; each port 1-65535, at most 50 items
    ``additional_args`` space-separated *exact* flags from a fixed set:
                        ``-Pn -n -F --open -T0..-T5 --max-retries 0..5``

``web_scan`` / ``nuclei``
    ``severity``        comma list / list from info, low, medium, high, critical
    ``tags``            ``""`` or up to 20 lowercase tags ``[a-z0-9][a-z0-9_-]{0,39}``;
                        tags that imply denial of service or brute forcing are refused
    ``additional_args`` exact flags from a fixed set: ``-silent -nc
                        -rl|-rate-limit 1..150 -timeout 1..60 -retries 0..5``

``additional_args`` is therefore not a command channel: it is tokenised on single
spaces and every token must be one of the exact flags above (with its numeric value
where the flag takes one). Quotes, shell metacharacters, paths, ``-H``, ``-u``,
``-t``, output or config flags are not in the set and are refused. Callers can never
reach protected settings (target, endpoint, base URL, timeout, evasion); naming one is
refused explicitly.
"""
from __future__ import annotations

import re
from typing import Any, Mapping

from .exceptions import PandemoniumRedError


class InvalidToolArgumentError(PandemoniumRedError):
    """A tool argument is unknown, malformed, out of bounds, or conflicting.

    Raised before anything is built for HexStrike: if you see this, nothing was
    sent anywhere.
    """


#: tool name accepted by ``Executor.run`` -> the argument family that governs it.
#: Must stay in step with ``HexStrikeExecutor._TOOL_ROUTES`` (a test enforces that).
TOOL_FAMILIES: dict[str, str] = {
    "recon": "nmap",
    "nmap": "nmap",
    "web_scan": "nuclei",
    "nuclei": "nuclei",
}

#: settings that belong to the executor, never to a caller.
PROTECTED_NAMES = frozenset({
    "tool", "target", "endpoint", "base_url", "url", "path", "timeout", "evasion",
    "headers", "body", "command", "cmd", "shell", "env", "cwd", "output", "template",
    "templates", "config", "proxy",
})

_ACCEPTED: dict[str, frozenset[str]] = {
    "nmap": frozenset({"scan_type", "ports", "additional_args"}),
    "nuclei": frozenset({"severity", "tags", "additional_args"}),
}

NMAP_SCAN_TYPES = ("-sV", "-sT", "-sS")
NUCLEI_SEVERITIES = ("info", "low", "medium", "high", "critical")
#: Nuclei tags that mean denial of service / brute forcing: out of scope for this lab agent.
FORBIDDEN_NUCLEI_TAGS = frozenset({"dos", "intrusive", "fuzz", "bruteforce", "brute-force"})

MAX_PORT_ITEMS = 50
MAX_TAGS = 20
MAX_ADDITIONAL_ARGS_LEN = 200
MAX_PORTS_LEN = 256
MAX_TAGS_LEN = 400
MAX_SEVERITY_LEN = 64

_TAG = re.compile(r"[a-z0-9][a-z0-9_-]{0,39}")
_PORT_ITEM = re.compile(r"([0-9]{1,5})(?:-([0-9]{1,5}))?")
_ARG_CHARS = re.compile(r"[A-Za-z0-9 _-]+")
_SAFE_TEXT = re.compile(r"[\x21-\x7E]*")  # printable ASCII, no space/control

# additional_args: exact flags. value -> (min, max) when the flag takes an integer.
_NMAP_FLAGS = {"-Pn": None, "-n": None, "-F": None, "--open": None, "--max-retries": (0, 5)}
_NMAP_T = re.compile(r"-T([0-5])")
_NUCLEI_FLAGS = {"-silent": None, "-nc": None, "-rl": (1, 150), "-rate-limit": (1, 150),
                 "-timeout": (1, 60), "-retries": (0, 5)}
_NUCLEI_CANON = {"-rate-limit": "-rl"}  # same flag, two spellings


def _fail(msg: str) -> InvalidToolArgumentError:
    return InvalidToolArgumentError(msg)


def _need_str(name: str, value: Any, max_len: int) -> str:
    if not isinstance(value, str):
        raise _fail(f"{name} must be a string, got {type(value).__name__}")
    if len(value) > max_len:
        raise _fail(f"{name} is too long ({len(value)} > {max_len} characters)")
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in value):
        raise _fail(f"{name} contains control characters")
    if not value.isascii():
        raise _fail(f"{name} contains non-ASCII characters")
    return value


def _need_items(name: str, value: Any, max_len: int) -> list[Any]:
    """A comma-separated string or a list/tuple, as a plain list of raw items."""
    if isinstance(value, str):
        text = _need_str(name, value, max_len)
        return [] if text == "" else text.split(",")
    if isinstance(value, (list, tuple)):
        if len(value) > max(MAX_PORT_ITEMS, MAX_TAGS):
            raise _fail(f"{name} has too many items")
        return list(value)
    raise _fail(f"{name} must be a string or a list, got {type(value).__name__}")


# --- per-argument validators (each returns a normalized value) -------------

def _scan_type(value: Any) -> str:
    text = _need_str("scan_type", value, 8)
    if text not in NMAP_SCAN_TYPES:
        raise _fail(f"scan_type {text!r} is not supported; use one of {', '.join(NMAP_SCAN_TYPES)}")
    return text


def _ports(value: Any) -> str:
    items = _need_items("ports", value, MAX_PORTS_LEN)
    if len(items) > MAX_PORT_ITEMS:
        raise _fail(f"ports has more than {MAX_PORT_ITEMS} items")
    out: list[str] = []
    for item in items:
        if isinstance(item, bool) or not isinstance(item, (int, str)):
            raise _fail(f"port entry {item!r} must be an int or a string")
        text = str(item)
        m = _PORT_ITEM.fullmatch(text)
        if not m:
            raise _fail(f"malformed port entry {text!r}")
        lo = int(m.group(1))
        hi = int(m.group(2)) if m.group(2) else lo
        if not (1 <= lo <= 65535 and 1 <= hi <= 65535) or lo > hi:
            raise _fail(f"port entry {text!r} is out of range (1-65535, low <= high)")
        if any(len(g) > 1 and g.startswith("0") for g in m.groups() if g):
            raise _fail(f"port entry {text!r} has leading zeros")
        out.append(f"{lo}-{hi}" if m.group(2) else str(lo))
    return ",".join(out)


def _severity(value: Any) -> str:
    items = _need_items("severity", value, MAX_SEVERITY_LEN)
    seen: list[str] = []
    for item in items:
        if not isinstance(item, str):
            raise _fail(f"severity entry {item!r} must be a string")
        sev = item.strip().lower() if item == item.strip() else None
        if sev not in NUCLEI_SEVERITIES:
            raise _fail(f"severity {item!r} is not one of {', '.join(NUCLEI_SEVERITIES)}")
        if sev not in seen:
            seen.append(sev)
    if not seen:
        raise _fail("severity must not be empty")
    return ",".join(seen)


def _tags(value: Any) -> str:
    items = _need_items("tags", value, MAX_TAGS_LEN)
    seen: list[str] = []
    for item in items:
        if not isinstance(item, str):
            raise _fail(f"tag {item!r} must be a string")
        tag = item.lower()
        if not _TAG.fullmatch(tag):
            raise _fail(f"malformed tag {item!r} (lowercase letters, digits, '-' and '_'; max 40)")
        if tag in FORBIDDEN_NUCLEI_TAGS:
            raise _fail(f"tag {item!r} is not allowed (denial-of-service / brute-force class)")
        if tag not in seen:
            seen.append(tag)
    if len(seen) > MAX_TAGS:
        raise _fail(f"too many tags (max {MAX_TAGS})")
    return ",".join(seen)


def _int_token(flag: str, text: str, bounds: tuple[int, int]) -> int:
    if not text.isascii() or not text.isdigit() or (len(text) > 1 and text.startswith("0")):
        raise _fail(f"{flag} needs a plain integer value, got {text!r}")
    n = int(text)
    if not bounds[0] <= n <= bounds[1]:
        raise _fail(f"{flag} value {n} is out of range {bounds[0]}-{bounds[1]}")
    return n


def _additional_args(family: str, value: Any) -> str:
    if isinstance(value, (list, tuple)):
        if not all(isinstance(t, str) for t in value):
            raise _fail("additional_args list must contain only strings")
        text = " ".join(value)
        if any(" " in t or t == "" for t in value):
            raise _fail("additional_args list items must be single, non-empty tokens")
    else:
        text = value
    text = _need_str("additional_args", text, MAX_ADDITIONAL_ARGS_LEN)
    if not _ARG_CHARS.fullmatch(text) and text != "":
        raise _fail("additional_args contains characters outside [A-Za-z0-9 _-] "
                    "(quotes, shell metacharacters and paths are not allowed)")
    tokens = text.split(" ") if text else []
    if any(t == "" for t in tokens):
        raise _fail("additional_args must use single spaces between tokens")

    flags = _NMAP_FLAGS if family == "nmap" else _NUCLEI_FLAGS
    out: list[str] = []
    seen: set[str] = set()
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        m = _NMAP_T.fullmatch(tok) if family == "nmap" else None
        if m:
            key, bounds = "-T", None
        elif tok in flags:
            key, bounds = _NUCLEI_CANON.get(tok, tok), flags[tok]
        else:
            raise _fail(f"additional_args flag {tok!r} is not allowed for {family}")
        if key in seen:
            raise _fail(f"additional_args repeats or conflicts on {key!r}")
        seen.add(key)
        if bounds is None:
            out.append(tok)
        else:
            if i + 1 >= len(tokens):
                raise _fail(f"{tok} needs a value")
            out += [tok, str(_int_token(tok, tokens[i + 1], bounds))]
            i += 1
        i += 1
    return " ".join(out)


_VALIDATORS = {
    "scan_type": lambda fam, v: _scan_type(v),
    "ports": lambda fam, v: _ports(v),
    "severity": lambda fam, v: _severity(v),
    "tags": lambda fam, v: _tags(v),
    "additional_args": _additional_args,
}


def validate_tool_args(tool: str, kwargs: Mapping[str, Any] | None) -> dict[str, Any]:
    """Return a validated, normalized *copy* of ``kwargs`` for ``tool``.

    Raises :class:`InvalidToolArgumentError` for anything unknown, protected,
    mistyped, out of bounds, malformed or contradictory. The input mapping and
    any list inside it are never modified. Idempotent: validating an already
    validated result returns an equal dict.

    A tool name that has no argument family is only accepted with *no* arguments
    (so the executor can still report "unknown tool" itself); with arguments it is
    refused, because there is nothing to validate them against.
    """
    kwargs = dict(kwargs or {})
    if not isinstance(tool, str):
        raise _fail(f"tool name must be a string, got {type(tool).__name__}")
    family = TOOL_FAMILIES.get(tool.lower())
    if family is None:
        if kwargs:
            raise _fail(f"tool {tool!r} takes no arguments; got {sorted(map(str, kwargs))}")
        return {}

    accepted = _ACCEPTED[family]
    for name in kwargs:
        if not isinstance(name, str):
            raise _fail(f"argument names must be strings, got {type(name).__name__}")
        if name in PROTECTED_NAMES:
            raise _fail(f"{name!r} is a protected execution setting and cannot be supplied")
        if name not in accepted:
            raise _fail(f"unknown argument {name!r} for {tool!r}; accepted: {', '.join(sorted(accepted))}")

    clean = {name: _VALIDATORS[name](family, value) for name, value in kwargs.items()}

    # combinations
    if family == "nmap":
        args = clean.get("additional_args", "").split()
        if "-F" in args and clean.get("ports"):
            raise _fail("'-F' (fast scan) conflicts with an explicit ports list")
    return clean
