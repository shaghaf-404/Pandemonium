"""Load and validate the shared Pandemonium interop contracts.

The schemas are the source of truth.  This module only reads them; it never
copies or redefines their fields.  ``jsonschema`` is the only third-party
dependency, and it is installed with the package and the container image.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

try:
    from jsonschema import Draft7Validator, RefResolver
except ImportError as exc:  # pragma: no cover - exercised only in a broken install
    raise RuntimeError(
        "pandemonium-orchestrator requires jsonschema>=4.0; install the package "
        "with `pip install .`"
    ) from exc


CONTRACT_FILES = (
    "common.schema.json",
    "asset_profile.schema.json",
    "run_window.schema.json",
    "red_step.schema.json",
    "incident.schema.json",
    "treatment.schema.json",
)
FINDING_SCHEMA = Path("red") / "schemas" / "finding.schema.json"


class ContractError(ValueError):
    """A record does not satisfy the shared contract it claims to use."""


def repo_root() -> Path:
    """Find the checkout root without depending on the current working directory."""
    override = os.environ.get("PANDEMONIUM_REPO_ROOT", "").strip()
    if override:
        return Path(override).resolve()
    for parent in Path(__file__).resolve().parents:
        if (parent / "contracts" / "schemas" / "common.schema.json").is_file():
            return parent
    raise ContractError(
        "could not locate contracts/schemas/common.schema.json; set PANDEMONIUM_REPO_ROOT"
    )


class Contracts:
    """A small, reusable collection of schema validators."""

    def __init__(self, root: Path | str | None = None) -> None:
        self.root = Path(root).resolve() if root is not None else repo_root()
        self._schemas: dict[str, tuple[dict, Path]] = {}
        self._store: dict[str, dict] = {}
        self._validators: dict[str, Draft7Validator] = {}
        self._load()

    def _load(self) -> None:
        schema_dir = self.root / "contracts" / "schemas"
        paths = [schema_dir / name for name in CONTRACT_FILES]
        paths.append(self.root / FINDING_SCHEMA)
        for path in paths:
            if not path.is_file():
                raise ContractError(f"missing contract schema: {path}")
            schema = json.loads(path.read_text(encoding="utf-8"))
            key = path.name.removesuffix(".schema.json")
            self._schemas[key] = (schema, path)
            self._store[path.as_uri()] = schema
            self._store[path.name] = schema
            if isinstance(schema.get("$id"), str):
                self._store[schema["$id"]] = schema
            self._store[f"https://pandemonium.lab/schemas/{path.name}"] = schema

    def _validator(self, kind: str) -> Draft7Validator:
        if kind not in self._schemas:
            raise ContractError(f"unknown contract {kind!r}; known: {', '.join(sorted(self._schemas))}")
        if kind not in self._validators:
            schema, path = self._schemas[kind]
            base = schema.get("$id") or path.as_uri()
            resolver = RefResolver(base_uri=base, referrer=schema, store=self._store)
            self._validators[kind] = Draft7Validator(schema, resolver=resolver)
        return self._validators[kind]

    def validate(self, kind: str, record: Any) -> Any:
        """Validate one record and return it unchanged."""
        errors = sorted(self._validator(kind).iter_errors(record), key=lambda e: list(e.path))
        if errors:
            first = errors[0]
            where = "$" + "".join(f"[{part!r}]" for part in first.path)
            raise ContractError(f"{kind} contract failure at {where}: {first.message}")
        return record

    def validate_many(self, kind: str, records: Any) -> list[Any]:
        if not isinstance(records, list):
            raise ContractError(f"{kind} records must be a JSON array")
        return [self.validate(kind, record) for record in records]

    @property
    def kinds(self) -> tuple[str, ...]:
        return tuple(sorted(self._schemas))
