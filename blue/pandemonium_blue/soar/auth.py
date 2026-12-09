"""Analyst accounts for the approval UI: PBKDF2 password hashes in var/soar/analysts.json.

Approvals carry an analyst's name into the audit chain and the GRC record,
so the UI only takes them from a logged-in analyst. Passwords are never
stored or logged; five failed logons lock the name for a minute. Roles are
those of the Blue console (console/roles.py); a disabled account cannot log on.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import threading
import time
from pathlib import Path
from typing import Any

from ..console.roles import LEGACY, ROLES as _ROLES, normalize

NAME_RE = re.compile(r"^[a-z][a-z0-9._-]{1,31}$")
ROLES = _ROLES + tuple(LEGACY)
ITERATIONS = 310_000


class Accounts:
    def __init__(self, path: Path):
        self.path = Path(path)
        self._fails: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def _load(self) -> dict[str, Any]:
        if not self.path.exists():
            return {"analysts": {}}
        return json.loads(self.path.read_text(encoding="utf-8"))

    def names(self) -> list[str]:
        return sorted(self._load()["analysts"])

    def role(self, name: str) -> str | None:
        rec = self._load()["analysts"].get(name)
        return normalize(rec.get("role")) if rec else None

    def records(self) -> list[dict[str, Any]]:
        """Name, role and status of every account (never the hash)."""
        return [{"name": n, "role": normalize(r.get("role")), "disabled": bool(r.get("disabled"))}
                for n, r in sorted(self._load()["analysts"].items())]

    def disabled(self, name: str) -> bool:
        return bool((self._load()["analysts"].get(name) or {}).get("disabled"))

    def _save(self, data: dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")
        tmp.replace(self.path)

    @staticmethod
    def _check_admin_left(data: dict[str, Any]) -> None:
        had = any(normalize(r.get("role")) == "admin" for r in data.get("_before", {}).values())
        data.pop("_before", None)
        if had and not any(normalize(r.get("role")) == "admin" and not r.get("disabled") for r in data["analysts"].values()):
            raise ValueError("this would leave no active admin account")

    def set_role(self, name: str, role: str) -> None:
        if role not in ROLES:
            raise ValueError(f"role must be one of {_ROLES}")
        self._guarded(name, role=normalize(role))

    def set_disabled(self, name: str, disabled: bool) -> None:
        self._guarded(name, disabled=bool(disabled))

    def remove(self, name: str) -> None:
        with self._lock:
            data = self._load()
            data["_before"] = json.loads(json.dumps(data["analysts"]))
            if data["analysts"].pop(name, None) is None:
                raise ValueError(f"no account {name!r}")
            self._check_admin_left(data)
            self._save(data)

    def set_password(self, name: str, password: str) -> None:
        if len(password) < 10:
            raise ValueError("password must be at least 10 characters")
        salt = secrets.token_bytes(16)
        digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, ITERATIONS)
        self._guarded(name, salt=salt.hex(), hash=digest.hex(), iterations=ITERATIONS)

    def _guarded(self, name: str, **fields: Any) -> None:
        with self._lock:
            data = self._load()
            if name not in data["analysts"]:
                raise ValueError(f"no account {name!r}")
            data["_before"] = json.loads(json.dumps(data["analysts"]))
            data["analysts"][name].update(fields)
            self._check_admin_left(data)
            self._save(data)

    def add(self, name: str, password: str, role: str = "analyst") -> None:
        if not NAME_RE.fullmatch(name) or name.startswith("soar"):
            raise ValueError(f"analyst name must match {NAME_RE.pattern} and not start with 'soar'")
        if role not in ROLES:
            raise ValueError(f"role must be one of {_ROLES}")
        if len(password) < 10:
            raise ValueError("password must be at least 10 characters")
        salt = secrets.token_bytes(16)
        digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, ITERATIONS)
        with self._lock:
            data = self._load()
            data["analysts"][name] = {"salt": salt.hex(), "hash": digest.hex(), "iterations": ITERATIONS,
                                      "role": normalize(role)}
            self._save(data)

    def check(self, name: str, password: str) -> bool:
        with self._lock:
            recent = [t for t in self._fails.get(name, []) if time.time() - t < 60]
            self._fails[name] = recent
            if len(recent) >= 5:
                return False
        rec = self._load()["analysts"].get(name)
        if rec is not None and rec.get("disabled"):
            rec = None
        if rec is None:
            hashlib.pbkdf2_hmac("sha256", password.encode(), b"0" * 16, ITERATIONS)   # same time for unknown names
            ok = False
        else:
            got = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(rec["salt"]), rec["iterations"])
            ok = hmac.compare_digest(got.hex(), rec["hash"])
        if not ok:
            with self._lock:
                self._fails.setdefault(name, []).append(time.time())
        return ok

    def locked(self, name: str) -> bool:
        return len([t for t in self._fails.get(name, []) if time.time() - t < 60]) >= 5
