"""Shared line reader that tolerates a half-written last line."""
from __future__ import annotations

from pathlib import Path
from typing import Iterator


def iter_lines(path: Path, start_line: int = 1) -> Iterator[tuple[int, str]]:
    """Yield ``(line_number, text)`` for complete lines only.

    A sensor that is still writing leaves the last line without a newline;
    that line is skipped, not half-parsed, and is read on the next pass.
    """
    with Path(path).open("r", encoding="utf-8", errors="replace", newline="") as fh:
        for number, line in enumerate(fh, start=1):
            if number < start_line:
                continue
            if not line.endswith("\n"):
                return
            text = line.rstrip("\r\n")
            if text:
                yield number, text
