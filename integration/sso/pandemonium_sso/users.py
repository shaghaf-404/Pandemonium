"""Synthetic users for the local SSO demo.

No production identity provider is contacted and no real account is stored.
Passwords use the repository's synthetic ``PDCANARY-`` marker so secret
scanning can distinguish them from credentials.  An operator may replace the
built-in set with ``PANDEMONIUM_SSO_USERS`` (JSON) or a JSON file.
"""
from __future__ import annotations

import hmac
import json
import os
from dataclasses import dataclass, field
from pathlib import Path

from .rbac import normalize_roles

#: Built-in demo identities.  Every password is a synthetic, non-working value.
DEMO_USERS: dict[str, dict[str, object]] = {
    "operator-01": {"password": "PDCANARY-000000000001", "roles": ("operator",)},
    "analyst-01": {"password": "PDCANARY-000000000002", "roles": ("analyst",)},
    "ciso-01": {"password": "PDCANARY-000000000003", "roles": ("ciso",)},
    "auditor-01": {"password": "PDCANARY-000000000004", "roles": ("auditor",)},
}

USERS_ENV = "PANDEMONIUM_SSO_USERS"
USERS_FILE_ENV = "PANDEMONIUM_SSO_USERS_FILE"


class UserStoreError(ValueError):
    """The synthetic user store is malformed."""


@dataclass(frozen=True)
class User:
    username: str
    password: str = field(repr=False, compare=False)
    roles: tuple[str, ...]
    display_name: str = ""

    def verify_password(self, candidate: str) -> bool:
        return hmac.compare_digest(self.password, str(candidate or ""))


def _user_from_mapping(username: object, entry: object) -> User:
    name = str(username or "").strip()
    if not name:
        raise UserStoreError("each user needs a non-empty username")
    if not isinstance(entry, dict):
        raise UserStoreError(f"user {name!r} must be an object")
    password = entry.get("password")
    if not isinstance(password, str) or not password:
        raise UserStoreError(f"user {name!r} needs a password")
    try:
        roles = normalize_roles(entry.get("roles") or ())
    except ValueError as exc:
        raise UserStoreError(f"user {name!r}: {exc}") from exc
    if not roles:
        raise UserStoreError(f"user {name!r} needs at least one E04 role")
    return User(username=name, password=password, roles=roles,
                display_name=str(entry.get("display_name") or name))


def users_from_mapping(data: object) -> dict[str, User]:
    if not isinstance(data, dict):
        raise UserStoreError("the user store must be a JSON object")
    users = {name: _user_from_mapping(name, entry) for name, entry in data.items()}
    if not users:
        raise UserStoreError("the user store is empty")
    return users


def load_users(raw: str | None = None, path: str | None = None) -> dict[str, User]:
    """Load the synthetic store from JSON, a file, or the built-in demo set."""
    raw = raw if raw is not None else os.getenv(USERS_ENV, "")
    path = path if path is not None else os.getenv(USERS_FILE_ENV, "")
    if raw and path:
        raise UserStoreError(f"set only one of {USERS_ENV} and {USERS_FILE_ENV}")
    if raw:
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise UserStoreError(f"{USERS_ENV} is not valid JSON: {exc}") from exc
        return users_from_mapping(data)
    if path:
        try:
            text = Path(path).read_text(encoding="utf-8")
        except OSError as exc:
            raise UserStoreError(f"cannot read {USERS_FILE_ENV}: {exc}") from exc
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise UserStoreError(f"{USERS_FILE_ENV} is not valid JSON: {exc}") from exc
        return users_from_mapping(data)
    return users_from_mapping(DEMO_USERS)
