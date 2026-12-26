"""Build shim: keep all metadata in pyproject.toml, but bundle the repo-root
runtime assets (config/, fixtures/, schemas/) into the wheel.

Those directories live next to the package in the source tree, not inside it, so
an ordinary wheel would not carry them and `pandemo llmcheck --fixture`,
`apicheck`/`accesscheck` example configs and the finding schema would be missing
after `pip install`. Here we copy them into `pandemonium_red/_assets/` as the
wheel is built; `pandemonium_red.paths.assets_root()` falls back to that location
when the source-tree copy is absent (i.e. in an installed wheel).
"""
from __future__ import annotations

import shutil
from pathlib import Path

from setuptools import setup
from setuptools.command.build_py import build_py

_ASSET_DIRS = ("config", "fixtures", "schemas")
_IGNORE = shutil.ignore_patterns("__pycache__", "*.py[cod]")


class build_py_with_assets(build_py):
    """Copy the runtime asset dirs into the built package under `_assets/`."""

    def run(self):
        super().run()
        root = Path(__file__).resolve().parent
        dest_base = Path(self.build_lib) / "pandemonium_red" / "_assets"
        for name in _ASSET_DIRS:
            src = root / name
            if not src.is_dir():
                continue
            dest = dest_base / name
            if dest.exists():
                shutil.rmtree(dest)
            shutil.copytree(src, dest, ignore=_IGNORE)


setup(cmdclass={"build_py": build_py_with_assets})
