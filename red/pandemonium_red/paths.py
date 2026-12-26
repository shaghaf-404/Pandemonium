"""Where Red finds its on-disk runtime assets (config/, fixtures/, schemas/).

Those directories live next to the package in the repository, not inside it,
so the wheel build (see ``setup.py``) copies them into ``pandemonium_red/
_assets/`` and :func:`assets_root` falls back to that copy. A deployment can
still point ``PANDEMO_ASSETS_DIR`` at a directory that contains ``config/``,
``fixtures/`` and ``schemas/`` to override both.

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
    # Source tree / editable install: the assets sit next to the package.
    external = Path(__file__).resolve().parent.parent
    if (external / "fixtures").is_dir():
        return external
    # Installed wheel: setup.py bundled a copy inside the package.
    bundled = Path(__file__).resolve().parent / "_assets"
    if (bundled / "fixtures").is_dir():
        return bundled
    return external
