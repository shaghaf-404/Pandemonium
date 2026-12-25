"""Small parsers shared by the sensor mappers.

Sensors disagree on almost every format: Suricata writes ``+0000`` offsets,
Zeek writes ISO with ``Z`` or epoch floats (TSV), Wazuh re-serialises every
decoded value as a string. These helpers turn all of it into one shape.
"""
from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timedelta, timezone
from typing import Any

_RUN_ID_RE = re.compile(r"run-[0-9]{4,}")
_RUN_HEADER_RE = re.compile(r"(?im)^x-exercise-run-id:\s*(run-[0-9]{4,})")
#: Red's X-Attack-Stage header (SRS M01-03): a short stage name such as
#: "recon", "initial-access" or "3". Kept for scoring, never an ML feature.
_STAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$")
_STAGE_HEADER_RE = re.compile(r"(?im)^x-attack-stage:[ \t]*([A-Za-z0-9][A-Za-z0-9_.:-]{0,63})[ \t]*\r?$")
_TECHNIQUE_RE = re.compile(r"^T[0-9]{4}(\.[0-9]{3})?$")
_ASSET_RE = re.compile(r"^[A-Z0-9][A-Z0-9-]*$")
_OFFSET_RE = re.compile(r"([+-])(\d{2}):?(\d{2})$")

IANA_PROTO = {1: "icmp", 6: "tcp", 17: "udp", 47: "gre", 50: "esp", 58: "ipv6-icmp", 132: "sctp"}


class MappingError(ValueError):
    """A record that claims to be a known type but cannot be mapped."""


def parse_time(value: Any) -> datetime | None:
    """Parse any sensor timestamp into an aware UTC datetime.

    Accepts ISO 8601 with ``Z``, ``+00:00`` or ``+0000`` offsets, naive ISO
    (taken as UTC), and epoch seconds as int, float or numeric string.
    Returns None for empty values; raises MappingError for garbage.
    """
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        raise MappingError(f"bad timestamp {value!r}")
    if isinstance(value, (int, float)):
        return _from_epoch(float(value))
    text = str(value).strip()
    try:
        return _from_epoch(float(text))
    except ValueError:
        pass
    iso = text.replace(" ", "T", 1) if "T" not in text and " " in text else text
    if iso.endswith(("Z", "z")):
        iso = iso[:-1] + "+00:00"
    else:
        m = _OFFSET_RE.search(iso)
        if m and "T" in iso and iso.index("T") < m.start():
            iso = iso[: m.start()] + f"{m.group(1)}{m.group(2)}:{m.group(3)}"
    # Python 3.10 fromisoformat wants 0, 3 or 6 fraction digits.
    iso = re.sub(r"\.(\d+)", lambda f: "." + (f.group(1) + "000000")[:6], iso, count=1)
    try:
        dt = datetime.fromisoformat(iso)
    except ValueError as exc:
        raise MappingError(f"bad timestamp {value!r}") from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _from_epoch(seconds: float) -> datetime:
    # Accept ms, us and ns epochs as well (CSV exports use all of them).
    while seconds > 1e11:
        seconds /= 1000.0
    if seconds < 0:
        raise MappingError(f"negative epoch {seconds}")
    return datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=seconds)


def iso(dt: datetime | None) -> str | None:
    """UTC ISO 8601 with microseconds and a ``Z``: the one format Blue writes."""
    if dt is None:
        return None
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def to_int(value: Any) -> int | None:
    """Int from an int, float or numeric string (Wazuh sends ``"80"``). None if absent."""
    if value is None or value == "" or value == "-":
        return None
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    try:
        f = float(str(value).strip())
    except ValueError:
        text = str(value).strip().lower()
        if text.startswith("0x"):
            return int(text, 16)
        raise MappingError(f"not a number: {value!r}") from None
    return int(f)


def to_float(value: Any) -> float | None:
    if value is None or value == "" or value == "-":
        return None
    try:
        return float(value)
    except (TypeError, ValueError) as exc:
        raise MappingError(f"not a number: {value!r}") from exc


def to_bool(value: Any) -> bool | None:
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("true", "t", "1", "yes")


def clean_ip(value: Any) -> str | None:
    """Canonical IP text, or None. Raises MappingError for a non-IP value.

    IPv4-mapped IPv6 (``::ffff:10.10.20.21``, as Windows logs it) becomes the
    plain IPv4 address, so it matches the asset inventory and the other sensors.
    """
    if value is None or value in ("", "-"):
        return None
    try:
        addr = ipaddress.ip_address(str(value).strip())
    except ValueError as exc:
        raise MappingError(f"not an IP address: {value!r}") from exc
    mapped = getattr(addr, "ipv4_mapped", None)
    return str(mapped or addr)


def clean_port(value: Any) -> int | None:
    port = to_int(value)
    if port is None:
        return None
    if not 0 <= port <= 65535:
        raise MappingError(f"port out of range: {value!r}")
    return port


def proto_name(value: Any) -> str | None:
    """``tcp``/``udp``/... from a name or an IANA number."""
    if value is None or value == "":
        return None
    if isinstance(value, int) or str(value).isdigit():
        n = int(value)
        return IANA_PROTO.get(n, str(n))
    return str(value).strip().lower()


def technique(value: Any) -> str | None:
    """First valid ATT&CK id in a value that may be a string, list or comma list."""
    if value is None:
        return None
    items = value if isinstance(value, (list, tuple)) else str(value).split(",")
    for item in items:
        t = str(item).strip().upper()
        if _TECHNIQUE_RE.match(t):
            return t
    return None


def run_id_in(*texts: Any) -> str | None:
    """First ``run-NNNN`` token in any of the given strings."""
    for text in texts:
        if text:
            m = _RUN_ID_RE.search(str(text))
            if m:
                return m.group(0)
    return None


def run_id_from_header_block(text: Any) -> str | None:
    """Run id from an ``X-Exercise-Run-Id:`` line in raw request text."""
    if not text:
        return None
    m = _RUN_HEADER_RE.search(str(text))
    return m.group(1) if m else None


def attack_stage(value: Any) -> str | None:
    """A clean X-Attack-Stage value, or None (anything odd is dropped, not guessed)."""
    if value is None:
        return None
    text = str(value).strip()
    return text.lower() if _STAGE_RE.match(text) else None


def stage_from_header_block(text: Any) -> str | None:
    """Attack stage from an ``X-Attack-Stage:`` line in raw request text."""
    if not text:
        return None
    m = _STAGE_HEADER_RE.search(str(text))
    return m.group(1).lower() if m else None


def severity_from_level(level: Any) -> str | None:
    """Wazuh rule level (0 to 15) to Blue severity."""
    n = to_int(level)
    if n is None:
        return None
    if n >= 12:
        return "critical"
    if n >= 8:
        return "high"
    if n >= 4:
        return "medium"
    return "low"


def severity_from_suricata(sev: Any) -> str | None:
    """Suricata alert severity, 1 is the worst."""
    n = to_int(sev)
    if n is None:
        return None
    return {1: "high", 2: "medium"}.get(n, "low")


def asset_id_like(name: Any) -> str | None:
    """``web-01.dmz.lab`` to ``WEB-01``: the asset id form of a host name, or None."""
    if not name:
        return None
    first = str(name).strip().split(".")[0].upper()
    return first if _ASSET_RE.match(first) else None


def get(record: dict[str, Any], dotted: str, default: Any = None) -> Any:
    """``get(r, "a.b.c")`` that tolerates missing levels and flat dotted keys (Zeek)."""
    if dotted in record:
        return record[dotted]
    cur: Any = record
    for part in dotted.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return default
        cur = cur[part]
    return cur
