"""Where Red finds its on-disk runtime assets (config/, fixtures/, schemas/).

Those directories live next to the package in the repository, not inside it,
so a plain wheel install does not carry them. Every consumer has a built-in
fallback, so Red works without them; a deployment that does ship them (the
Docker image) points ``PANDEMO_ASSETS_DIR`` at the directory that contains
``config/``, ``fixtures/`` and ``schemas/``.

Without the variable the behaviour is unchanged: the repository checkout
(the parent of this package) is used.
"""
from __future__ import annotations

import os
from pathlib import Path

ASSETS_ENV = "PANDEMO_ASSETS_DIR"


def assets_root() -> Path:
    override = os.environ.get(ASSETS_ENV, "").strip()
    if override:
        return Path(override).expanduser().resolve()
    return Path(__file__).resolve().parent.parent
