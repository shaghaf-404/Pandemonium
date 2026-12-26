"""Reusable RS256 verifier and opt-in integration helpers.

Red, Blue and GRC can import this module without importing FastAPI, Flask or
any other web framework.  ``TokenVerifier`` validates the signature, issuer,
required claims and optional audience; ``authenticate`` adds role/permission
checks; ``require_roles`` is a tiny decorator for a function that receives the
request headers.  ``install_fastapi_middleware`` is available for a host that
uses FastAPI, but it does nothing unless ``PANDEMONIUM_SSO_ENABLED`` is truthy.
"""
from __future__ import annotations

import json
import os
import threading
import urllib.request
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from functools import wraps
from inspect import signature
from typing import Any, Callable

import jwt

from .config import env_flag
from .rbac import normalize_roles, permissions_for
from .tokens import ALGORITHM

SSO_ENABLED_ENV = "PANDEMONIUM_SSO_ENABLED"
JWKS_ENV = "PANDEMONIUM_SSO_JWKS_URL"
PUBLIC_KEY_ENV = "PANDEMONIUM_SSO_PUBLIC_KEY"
ISSUER_ENV = "PANDEMONIUM_SSO_ISSUER"
AUDIENCE_ENV = "PANDEMONIUM_SSO_AUDIENCE"
_MAX_JWKS_BYTES = 256 * 1024


class SSOError(Exception):
    """Base class for safe, caller-facing SSO failures."""

    status_code = 401


class AuthenticationError(SSOError):
    status_code = 401


class AuthorizationError(SSOError):
    status_code = 403


@dataclass(frozen=True)
class Identity:
    sub: str
    roles: tuple[str, ...]
    permissions: tuple[str, ...]
    issuer: str
    issued_at: int
    expires_at: int
    claims: dict

    def has_role(self, *roles: str) -> bool:
        return bool(set(self.roles) & set(normalize_roles(roles)))

    def has_permission(self, *permissions: str) -> bool:
        return set(permissions) <= set(self.permissions)


def sso_enabled() -> bool:
    """The single opt-in switch.  It is false unless explicitly enabled."""
    return env_flag(SSO_ENABLED_ENV, False)


def _pem_from_env(value: str) -> str:
    return (value or "").replace("\\n", "\n")


class TokenVerifier:
    """Verify a token with a local public key or a JWKS document.

    ``jwks`` accepts an already-fetched JWKS object (used by tests and by an
    app that caches the document itself); ``jwks_url`` fetches it over HTTP with
    a short timeout and caches the result.  Supplying a public key avoids a
    network call entirely.
    """

    def __init__(self, *, issuer: str, audience: str | None = None,
                 public_key: str | bytes | None = None,
                 jwks: dict | None = None, jwks_url: str | None = None,
                 leeway: int = 5, timeout: float = 2.0):
        if not issuer or not issuer.strip():
            raise ValueError("issuer is required")
        if not (public_key or jwks or jwks_url):
            raise ValueError("public_key, jwks or jwks_url is required")
        self.issuer = issuer.strip()
        self.audience = audience
        self.public_key = public_key
        self.jwks_url = jwks_url
        self.leeway = max(0, int(leeway))
        self.timeout = max(0.1, float(timeout))
        self._jwks = jwks
        self._lock = threading.Lock()

    @classmethod
    def from_env(cls) -> "TokenVerifier":
        issuer = os.getenv(ISSUER_ENV, "http://localhost:8080").strip()
        public_key = _pem_from_env(os.getenv(PUBLIC_KEY_ENV, ""))
        jwks_url = os.getenv(JWKS_ENV, "").strip()
        if not public_key and not jwks_url:
            jwks_url = issuer.rstrip("/") + "/auth/jwks.json"
        return cls(issuer=issuer,
                   audience=(os.getenv(AUDIENCE_ENV, "").strip() or None),
                   public_key=public_key or None, jwks_url=jwks_url or None)

    def _load_jwks(self) -> dict:
        if self._jwks is not None:
            return self._jwks
        if not self.jwks_url:
            raise AuthenticationError("no JWKS source configured")
        with self._lock:
            if self._jwks is not None:
                return self._jwks
            try:
                request = urllib.request.Request(
                    self.jwks_url, headers={"Accept": "application/json"})
                with urllib.request.urlopen(request, timeout=self.timeout) as response:
                    body = response.read(_MAX_JWKS_BYTES + 1)
            except Exception as exc:  # network failures are authentication failures here
                raise AuthenticationError("JWKS endpoint is unavailable") from exc
            if len(body) > _MAX_JWKS_BYTES:
                raise AuthenticationError("JWKS document is too large")
            try:
                data = json.loads(body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise AuthenticationError("JWKS endpoint returned invalid JSON") from exc
            if not isinstance(data, dict) or not isinstance(data.get("keys"), list):
                raise AuthenticationError("JWKS endpoint returned no keys")
            self._jwks = data
            return data

    def _key_for(self, token: str) -> Any:
        if self.public_key:
            return self.public_key
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError as exc:
            raise AuthenticationError("malformed token header") from exc
        kid = header.get("kid")
        jwks = self._load_jwks()
        for candidate in jwks.get("keys", []):
            if not isinstance(candidate, dict):
                continue
            if kid and candidate.get("kid") != kid:
                continue
            try:
                return jwt.PyJWK(candidate).key
            except jwt.PyJWTError as exc:
                raise AuthenticationError("invalid JWKS signing key") from exc
        raise AuthenticationError("no matching signing key")

    def verify(self, token: str) -> Identity:
        if not isinstance(token, str) or not token.strip():
            raise AuthenticationError("missing bearer token")
        try:
            claims = jwt.decode(
                token,
                self._key_for(token),
                algorithms=[ALGORITHM],
                issuer=self.issuer,
                audience=self.audience,
                leeway=self.leeway,
                options={"require": ["exp", "iat", "iss", "sub"]},
            )
        except jwt.ExpiredSignatureError as exc:
            raise AuthenticationError("token has expired") from exc
        except jwt.InvalidIssuerError as exc:
            raise AuthenticationError("token issuer is not trusted") from exc
        except jwt.InvalidAudienceError as exc:
            raise AuthenticationError("token audience is not trusted") from exc
        except jwt.InvalidSignatureError as exc:
            raise AuthenticationError("token signature is invalid") from exc
        except jwt.InvalidTokenError as exc:
            raise AuthenticationError("token is invalid") from exc

        sub = claims.get("sub")
        if not isinstance(sub, str) or not sub.strip():
            raise AuthenticationError("token has no subject")
        try:
            roles = normalize_roles(claims.get("roles") or ())
        except ValueError as exc:
            raise AuthenticationError("token carries an unknown role") from exc
        if not roles:
            raise AuthenticationError("token carries no roles")
        try:
            issued_at = int(claims["iat"])
            expires_at = int(claims["exp"])
        except (KeyError, TypeError, ValueError) as exc:
            raise AuthenticationError("token has invalid timestamps") from exc
        return Identity(sub=sub, roles=roles, permissions=permissions_for(roles),
                        issuer=str(claims["iss"]), issued_at=issued_at,
                        expires_at=expires_at, claims=claims)


def verify_token(token: str, *, issuer: str, public_key: str | bytes | None = None,
                 jwks: dict | None = None, jwks_url: str | None = None,
                 audience: str | None = None, leeway: int = 5) -> Identity:
    """Convenience wrapper for callers that do not need to reuse a verifier."""
    return TokenVerifier(issuer=issuer, audience=audience, public_key=public_key,
                         jwks=jwks, jwks_url=jwks_url, leeway=leeway).verify(token)


def _header_value(headers: object, name: str) -> str:
    if headers is None:
        return ""
    if isinstance(headers, Mapping):
        for key, value in headers.items():
            if str(key).lower() == name.lower():
                return str(value or "")
        return ""
    getter = getattr(headers, "get", None)
    if callable(getter):
        return str(getter(name) or getter(name.lower()) or "")
    return ""


def bearer_token(headers: object) -> str:
    value = _header_value(headers, "authorization").strip()
    scheme, _, token = value.partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        raise AuthenticationError("missing bearer token")
    return token.strip()


def authenticate(headers: object, verifier: TokenVerifier, *,
                 required_roles: Iterable[str] = (),
                 required_permissions: Iterable[str] = ()) -> Identity:
    """Validate the token and enforce roles/permissions, or raise ``SSOError``."""
    identity = verifier.verify(bearer_token(headers))
    roles = tuple(required_roles or ())
    if roles and not identity.has_role(*roles):
        raise AuthorizationError(
            f"role required: one of {', '.join(normalize_roles(roles))}")
    permissions = tuple(required_permissions or ())
    if permissions and not identity.has_permission(*permissions):
        missing = sorted(set(permissions) - set(identity.permissions))
        raise AuthorizationError(f"permission required: {', '.join(missing)}")
    return identity


def optional_identity(headers: object, verifier: TokenVerifier | None = None) -> Identity | None:
    """Return an identity when SSO is enabled, or ``None`` without changing auth.

    This is the smallest hook for a console that wants to accept an SSO token in
    addition to its existing session/token authentication.
    """
    if not sso_enabled():
        return None
    return authenticate(headers, verifier or TokenVerifier.from_env())


def _headers_from_call(args: tuple, kwargs: dict) -> object:
    if "headers" in kwargs:
        return kwargs["headers"]
    for value in args:
        if isinstance(value, Mapping) or hasattr(value, "headers"):
            return value.headers if hasattr(value, "headers") else value
    return {}


def _call_with_identity(function: Callable, args: tuple, kwargs: dict,
                        identity: Identity) -> Any:
    parameters = signature(function).parameters
    if "sso_identity" in parameters:
        kwargs["sso_identity"] = identity
    elif "identity" in parameters:
        kwargs["identity"] = identity
    elif any(p.kind is p.VAR_KEYWORD for p in parameters.values()):
        kwargs["sso_identity"] = identity
    return function(*args, **kwargs)


def require_roles(*roles: str, verifier: TokenVerifier | None = None,
                  enabled: bool | None = None) -> Callable:
    """Decorator enforcing at least one E04 role when SSO is enabled.

    The decorated function receives the request headers as its first mapping
    argument (or a ``headers=`` keyword).  If it accepts ``sso_identity`` or
    ``identity``, the validated identity is passed in.  When the opt-in flag is
    false, the original function is called unchanged.
    """
    def decorator(function: Callable) -> Callable:
        @wraps(function)
        def wrapped(*args, **kwargs):
            if not (sso_enabled() if enabled is None else enabled):
                return function(*args, **kwargs)
            gate = verifier or TokenVerifier.from_env()
            identity = authenticate(_headers_from_call(args, kwargs), gate,
                                    required_roles=roles)
            return _call_with_identity(function, args, kwargs, identity)
        return wrapped
    return decorator


def require_permissions(*permissions: str, verifier: TokenVerifier | None = None,
                        enabled: bool | None = None) -> Callable:
    """Decorator enforcing all named permissions when SSO is enabled."""
    def decorator(function: Callable) -> Callable:
        @wraps(function)
        def wrapped(*args, **kwargs):
            if not (sso_enabled() if enabled is None else enabled):
                return function(*args, **kwargs)
            gate = verifier or TokenVerifier.from_env()
            identity = authenticate(_headers_from_call(args, kwargs), gate,
                                    required_permissions=permissions)
            return _call_with_identity(function, args, kwargs, identity)
        return wrapped
    return decorator


def install_fastapi_middleware(app: Any, *, verifier: TokenVerifier | None = None,
                               required_roles: Iterable[str] = (),
                               required_permissions: Iterable[str] = (),
                               allow_anonymous: bool = True) -> bool:
    """Attach optional SSO validation to a FastAPI app.

    Returns ``False`` without touching the app when the opt-in flag is off.
    When a token is present it is validated; an invalid token is rejected with
    ``401`` and the identity is stored on ``request.state.sso_identity``.  A
    missing token is allowed unless roles/permissions are required or
    ``allow_anonymous`` is false.  Existing app authentication is untouched.
    """
    if not sso_enabled():
        return False
    from fastapi.responses import JSONResponse

    gate = verifier or TokenVerifier.from_env()
    roles = tuple(required_roles or ())
    permissions = tuple(required_permissions or ())
    anonymous = allow_anonymous and not roles and not permissions

    @app.middleware("http")
    async def pandemonium_sso_middleware(request, call_next):
        header = request.headers.get("authorization")
        if not header and anonymous:
            return await call_next(request)
        try:
            identity = authenticate(request.headers, gate, required_roles=roles,
                                    required_permissions=permissions)
        except SSOError as exc:
            return JSONResponse({"detail": str(exc)},
                                status_code=exc.status_code,
                                headers={"WWW-Authenticate": "Bearer"})
        request.state.sso_identity = identity
        return await call_next(request)

    return True


# Singular aliases keep simple imports readable.
require_role = require_roles
require_permission = require_permissions
