"""JWT issue/verify primitives shared by the gateway and the verifier library."""
from __future__ import annotations

import time
import uuid
from dataclasses import dataclass

import jwt

from .keys import SigningKey
from .rbac import normalize_roles, permissions_for
from .users import User

ALGORITHM = "RS256"


@dataclass(frozen=True)
class TokenConfig:
    issuer: str
    ttl_seconds: int = 900
    audience: str | None = None


@dataclass(frozen=True)
class IssuedToken:
    token: str
    expires_at: int
    claims: dict


def issue_token(key: SigningKey, config: TokenConfig, user: User,
                *, now: int | None = None) -> IssuedToken:
    """Issue a short-lived RS256 token carrying the E04 roles and permissions."""
    issued_at = int(time.time() if now is None else now)
    expires_at = issued_at + int(config.ttl_seconds)
    claims = {
        "sub": user.username,
        "roles": list(normalize_roles(user.roles)),
        "permissions": list(permissions_for(user.roles)),
        "iss": config.issuer,
        "iat": issued_at,
        "exp": expires_at,
        "jti": uuid.uuid4().hex,
    }
    if config.audience:
        claims["aud"] = config.audience
    token = jwt.encode(claims, key.private_key, algorithm=ALGORITHM,
                       headers={"kid": key.kid})
    return IssuedToken(token=token, expires_at=expires_at, claims=claims)
