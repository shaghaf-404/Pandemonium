"""JSON Schema check for normalized events, with no third-party dependency.

The normalizer validates every event before it leaves, so the check has to be
fast and always available (the sensors' hosts do not get ``jsonschema``). This
module implements the subset of draft-07 that ``schemas/blue_event.schema.json``
uses: ``type``, ``enum``, ``pattern``, ``required``, ``properties``,
``additionalProperties``, ``items``, ``minimum``, ``maximum``, ``minLength``
and local ``$ref``. A test runs the real ``jsonschema`` package over the same
cases so the two cannot drift apart.
"""
from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any, Callable

SCHEMA_PATH = Path(__file__).resolve().parents[2] / "schemas" / "blue_event.schema.json"

_TYPES = {
    "object": lambda v: isinstance(v, dict),
    "array": lambda v: isinstance(v, list),
    "string": lambda v: isinstance(v, str),
    "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
    "number": lambda v: isinstance(v, (int, float)) and not isinstance(v, bool),
    "boolean": lambda v: isinstance(v, bool),
    "null": lambda v: v is None,
}


class SchemaValidator:
    """Compiles the schema once into nested checker functions, then runs them per event."""

    def __init__(self, schema: dict[str, Any]):
        self.schema = schema
        self._check = self._compile(schema)

    def errors(self, instance: Any) -> list[str]:
        """Every violation as ``"<json path>: <reason>"``; empty when valid."""
        out: list[str] = []
        self._check(instance, "$", out)
        return out

    def _resolve(self, ref: str) -> dict[str, Any]:
        if not ref.startswith("#/"):
            raise ValueError(f"only local $ref is supported, got {ref}")
        node: Any = self.schema
        for part in ref[2:].split("/"):
            node = node[part]
        return node

    def _compile(self, schema: dict[str, Any]) -> Callable[[Any, str, list], None]:
        if "$ref" in schema:
            schema = self._resolve(schema["$ref"])
        checks: list[Callable[[Any, str, list], None]] = []
        types = schema.get("type")
        type_ok: Callable[[Any, str, list], bool] | None = None
        if types is not None:
            names = types if isinstance(types, list) else [types]
            tests = [_TYPES[t] for t in names]
            label = "/".join(names)

            def check_type(v: Any, path: str, out: list, tests=tests, label=label) -> bool:
                for t in tests:
                    if t(v):
                        return True
                out.append(f"{path}: expected {label}, got {type(v).__name__}")
                return False
            type_ok = check_type
        if "enum" in schema:
            allowed = schema["enum"]

            def enum(v: Any, path: str, out: list) -> None:
                if v not in allowed:
                    out.append(f"{path}: {v!r} not one of {allowed}")
            checks.append(enum)
        pattern, min_len = schema.get("pattern"), schema.get("minLength", 0)
        if pattern or min_len:
            rx = re.compile(pattern) if pattern else None

            def string(v: Any, path: str, out: list) -> None:
                if isinstance(v, str):
                    if rx is not None and not rx.search(v):
                        out.append(f"{path}: {v!r} does not match {pattern}")
                    if len(v) < min_len:
                        out.append(f"{path}: shorter than {min_len}")
            checks.append(string)
        lo, hi = schema.get("minimum"), schema.get("maximum")
        if lo is not None or hi is not None:
            def number(v: Any, path: str, out: list) -> None:
                if isinstance(v, (int, float)) and not isinstance(v, bool):
                    if lo is not None and v < lo:
                        out.append(f"{path}: {v} < {lo}")
                    if hi is not None and v > hi:
                        out.append(f"{path}: {v} > {hi}")
            checks.append(number)
        if "properties" in schema or "required" in schema or "additionalProperties" in schema:
            required = tuple(schema.get("required", ()))
            props = {k: self._compile(v) for k, v in schema.get("properties", {}).items()}
            extra = schema.get("additionalProperties", True)
            extra_check = self._compile(extra) if isinstance(extra, dict) else None

            def obj(v: Any, path: str, out: list) -> None:
                if not isinstance(v, dict):
                    return
                for key in required:
                    if key not in v:
                        out.append(f"{path}: missing required {key!r}")
                for key, item in v.items():
                    check = props.get(key)
                    if check is not None:
                        check(item, f"{path}.{key}", out)
                    elif extra is False:
                        out.append(f"{path}: unexpected field {key!r}")
                    elif extra_check is not None:
                        extra_check(item, f"{path}.{key}", out)
            checks.append(obj)
        if isinstance(schema.get("items"), dict):
            item_check = self._compile(schema["items"])

            def array(v: Any, path: str, out: list) -> None:
                if isinstance(v, list):
                    for i, item in enumerate(v):
                        item_check(item, f"{path}[{i}]", out)
            checks.append(array)

        def run(v: Any, path: str, out: list) -> None:
            if type_ok is not None and not type_ok(v, path, out):
                return
            for c in checks:
                c(v, path, out)
        return run


@lru_cache(maxsize=4)
def load_validator(path: str | Path = SCHEMA_PATH) -> SchemaValidator:
    return SchemaValidator(json.loads(Path(path).read_text(encoding="utf-8")))


def validate_event(event: dict[str, Any]) -> list[str]:
    """Errors for one event dict against the Blue event schema."""
    return load_validator().errors(event)
