"""Analyst accounts for the approval UI: PBKDF2 password hashes in var/soar/analysts.json.

Approvals carry an analyst's name into the audit chain and the GRC record,
so the UI only takes them from a logged-in analyst. Passwords are never
stored or logged; five failed logons lock the name for a minute.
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

NAME_RE = re.compile(r"^[a-z][a-z0-9._-]{1,31}$")
ROLES = ("analyst", "lead")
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
        return (self._load()["analysts"].get(name) or {}).get("role")

    def add(self, name: str, password: str, role: str = "analyst") -> None:
        if not NAME_RE.fullmatch(name) or name.startswith("soar"):
            raise ValueError(f"analyst name must match {NAME_RE.pattern} and not start with 'soar'")
        if role not in ROLES:
            raise ValueError(f"role must be one of {ROLES}")
        if len(password) < 10:
            raise ValueError("password must be at least 10 characters")
        salt = secrets.token_bytes(16)
        digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, ITERATIONS)
        data = self._load()
        data["analysts"][name] = {"salt": salt.hex(), "hash": digest.hex(), "iterations": ITERATIONS, "role": role}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")

    def check(self, name: str, password: str) -> bool:
        with self._lock:
            recent = [t for t in self._fails.get(name, []) if time.time() - t < 60]
            self._fails[name] = recent
            if len(recent) >= 5:
                return False
        rec = self._load()["analysts"].get(name)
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
