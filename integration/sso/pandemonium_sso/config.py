"""Environment configuration for the SSO gateway."""
from __future__ import annotations

import os
from dataclasses import dataclass

DEFAULT_ISSUER = "http://localhost:8080"
DEFAULT_TTL_SECONDS = 900
DEFAULT_LEEWAY_SECONDS = 5
DEFAULT_KEY_SIZE = 2048
MAX_TTL_SECONDS = 3600
MIN_TTL_SECONDS = 60


def env_flag(name: str, default: bool = False) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _bounded_int(name: str, default: int, low: int, high: int) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ValueError(f"{name} must be an integer") from exc
    if not low <= value <= high:
        raise ValueError(f"{name} must be between {low} and {high}")
    return value


@dataclass(frozen=True)
class Settings:
    issuer: str = DEFAULT_ISSUER
    audience: str | None = None
    ttl_seconds: int = DEFAULT_TTL_SECONDS
    leeway_seconds: int = DEFAULT_LEEWAY_SECONDS
    key_size: int = DEFAULT_KEY_SIZE
    users_json: str = ""
    users_file: str = ""
    private_key_pem: str = ""
    public_key_pem: str = ""
    host: str = "0.0.0.0"
    port: int = 8080

    def validated(self) -> "Settings":
        if not self.issuer.strip():
            raise ValueError("PANDEMONIUM_SSO_ISSUER must not be empty")
        if not MIN_TTL_SECONDS <= self.ttl_seconds <= MAX_TTL_SECONDS:
            raise ValueError(f"token lifetime must be between {MIN_TTL_SECONDS} and "
                             f"{MAX_TTL_SECONDS} seconds")
        if not 0 <= self.leeway_seconds <= 60:
            raise ValueError("clock leeway must be between 0 and 60 seconds")
        if self.key_size not in (2048, 3072, 4096):
            raise ValueError("PANDEMONIUM_SSO_KEY_SIZE must be 2048, 3072 or 4096")
        if not 1 <= self.port <= 65535:
            raise ValueError("PANDEMONIUM_SSO_PORT must be between 1 and 65535")
        return self

    @classmethod
    def from_env(cls) -> "Settings":
        return cls(
            issuer=os.getenv("PANDEMONIUM_SSO_ISSUER", DEFAULT_ISSUER).strip(),
            audience=(os.getenv("PANDEMONIUM_SSO_AUDIENCE", "").strip() or None),
            ttl_seconds=_bounded_int("PANDEMONIUM_SSO_TTL_SECONDS", DEFAULT_TTL_SECONDS,
                                     MIN_TTL_SECONDS, MAX_TTL_SECONDS),
            leeway_seconds=_bounded_int("PANDEMONIUM_SSO_LEEWAY_SECONDS",
                                        DEFAULT_LEEWAY_SECONDS, 0, 60),
            key_size=_bounded_int("PANDEMONIUM_SSO_KEY_SIZE", DEFAULT_KEY_SIZE,
                                  2048, 4096),
            users_json=os.getenv("PANDEMONIUM_SSO_USERS", ""),
            users_file=os.getenv("PANDEMONIUM_SSO_USERS_FILE", ""),
            private_key_pem=os.getenv("PANDEMONIUM_SSO_PRIVATE_KEY", ""),
            public_key_pem=os.getenv("PANDEMONIUM_SSO_PUBLIC_KEY", ""),
            host=os.getenv("PANDEMONIUM_SSO_HOST", "0.0.0.0"),
            port=_bounded_int("PANDEMONIUM_SSO_PORT", 8080, 1, 65535),
        ).validated()
