"""Small helpers shared by every module: request fields and UTC timestamps."""

import os
from datetime import datetime, timezone
from pathlib import Path


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def text_field(value, field):
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} must be a nonempty string")
    return value.strip()


def objects(value, field, limit=200):
    if not isinstance(value, list) or len(value) > limit or any(not isinstance(item, dict) for item in value):
        raise ValueError(f"{field} must contain at most {limit} objects")
    return value


def index(items, field):
    result = {}
    for item in items:
        key = text_field(item.get(field), field)
        if key in result:
            raise ValueError(f"Duplicate {field}: {key}")
        result[key] = item
    return result


def load_env(path=Path(__file__).resolve().parent / ".env"):
    """Read NAME=value lines from grc/.env. Variables already set in the shell win."""
    if not path.is_file():
        return
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        name, separator, value = line.strip().partition("=")
        if separator and not name.startswith("#"):
            os.environ.setdefault(name.strip(), value.strip().strip("\"'"))
