"""Zeek log reader for both JSON logs (what Blue writes) and classic TSV logs.

TSV support is there for third-party captures that were processed with stock
Zeek, for example the Bro files shipped with UNSW-NB15.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterator

from ._lines import iter_lines

_TSV_UNSET = "-"
_TSV_EMPTY = "(empty)"


def _tsv_value(raw: str, ztype: str, set_sep: str) -> Any:
    if raw == _TSV_UNSET:
        return None
    if ztype.startswith(("set[", "vector[")):
        if raw == _TSV_EMPTY:
            return []
        inner = ztype[ztype.index("[") + 1:-1]
        return [_tsv_value(v, inner, set_sep) for v in raw.split(set_sep)]
    if ztype in ("count", "int", "port"):
        return int(raw)
    if ztype in ("double", "interval", "time"):
        return float(raw)
    if ztype == "bool":
        return raw == "T"
    return raw


def read_zeek_log(path: str | Path, start_line: int = 1,
                  errors: list[str] | None = None) -> Iterator[tuple[str, dict[str, Any]]]:
    """Yield ``("<path>:<line>", record)`` for a Zeek log in JSON or TSV format.

    JSON records come back as written. TSV records are typed from the
    ``#types`` header and get ``_path`` from ``#path``, so both formats look
    the same downstream.
    """
    path = Path(path)
    separator, set_sep, fields, types, log_path = "\t", ",", [], [], path.stem
    # Headers are always read, even when resuming, so TSV fields stay typed.
    for number, text in iter_lines(path):
        ref = f"{path.as_posix()}:{number}"
        if not text.startswith("#") and number < start_line:
            continue
        if text.startswith("#"):
            if text.startswith("#separator"):
                separator = text.split(" ", 1)[1].encode().decode("unicode_escape")
            else:
                key, _, rest = text.partition(separator)
                if key == "#set_separator":
                    set_sep = rest
                elif key == "#fields":
                    fields = rest.split(separator)
                elif key == "#types":
                    types = rest.split(separator)
                elif key == "#path":
                    log_path = rest
            continue
        if text.startswith("{"):
            try:
                record = json.loads(text)
            except json.JSONDecodeError:
                if errors is not None:
                    errors.append(ref)
                continue
            record.setdefault("_path", log_path)
            yield ref, record
            continue
        if not fields:
            if errors is not None:
                errors.append(ref)
            continue
        values = text.split(separator)
        if len(values) != len(fields):
            if errors is not None:
                errors.append(ref)
            continue
        record = {"_path": log_path}
        for name, ztype, raw in zip(fields, types or ["string"] * len(fields), values):
            try:
                record[name] = _tsv_value(raw, ztype, set_sep)
            except ValueError:
                record[name] = raw
        yield ref, record


def read_zeek_dir(folder: str | Path, logs: tuple[str, ...] = ("conn", "dns", "http", "ssl", "notice", "weird"),
                  ) -> Iterator[tuple[str, dict[str, Any]]]:
    """Read the named logs from a Zeek output folder, one log after another."""
    folder = Path(folder)
    for name in logs:
        log = folder / f"{name}.log"
        if log.is_file():
            yield from read_zeek_log(log)
