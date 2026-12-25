"""The small FastAPI authentication gateway.

Endpoints:

* ``POST /auth/login``  — synthetic username/password -> short-lived RS256 JWT
* ``GET  /auth/verify`` — validate the bearer token
* ``GET  /auth/me``     — caller identity, E04 roles and permissions
* ``GET  /auth/jwks.json`` (also ``/.well-known/jwks.json``) — public key
* ``GET  /healthz``     — container health
"""
from __future__ import annotations

from typing import Any
from urllib.parse import parse_qs

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from .config import Settings
from .keys import SigningKey
from .tokens import TokenConfig, issue_token
from .users import User, load_users
from .verify import Identity, SSOError, TokenVerifier, authenticate


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=128)
    password: str = Field(min_length=1, max_length=256)


class LoginResponse(BaseModel):
    access_token: str
    token: str
    token_type: str = "Bearer"
    expires_in: int
    roles: list[str]
    permissions: list[str]
    issuer: str
    key_id: str


class IdentityResponse(BaseModel):
    valid: bool = True
    sub: str
    roles: list[str]
    permissions: list[str]
    issuer: str
    issued_at: int
    expires_at: int


def _identity_response(identity: Identity) -> dict[str, Any]:
    return {
        "valid": True,
        "sub": identity.sub,
        "roles": list(identity.roles),
        "permissions": list(identity.permissions),
        "issuer": identity.issuer,
        "issued_at": identity.issued_at,
        "expires_at": identity.expires_at,
    }


def _load_signing_key(settings: Settings) -> SigningKey:
    if settings.private_key_pem:
        private_pem = settings.private_key_pem.replace("\\n", "\n")
        public_pem = settings.public_key_pem.replace("\\n", "\n") or None
        return SigningKey.from_pem(private_pem, public_pem)
    return SigningKey.generate(settings.key_size)


def create_app(settings: Settings | None = None, *,
               keypair: SigningKey | None = None,
               users: dict[str, User] | None = None) -> FastAPI:
    settings = (settings or Settings.from_env()).validated()
    keypair = keypair or _load_signing_key(settings)
    users = users or load_users(settings.users_json or None, settings.users_file or None)
    verifier = TokenVerifier(
        issuer=settings.issuer, audience=settings.audience,
        public_key=keypair.public_pem(), leeway=settings.leeway_seconds,
    )
    token_config = TokenConfig(issuer=settings.issuer,
                               ttl_seconds=settings.ttl_seconds,
                               audience=settings.audience)

    app = FastAPI(title="Pandemonium SSO", version="0.1.0",
                  docs_url="/docs", redoc_url=None, openapi_url="/openapi.json")
    app.state.settings = settings
    app.state.keypair = keypair
    app.state.users = users
    app.state.verifier = verifier

    def identity_from_request(request: Request, token: str | None = None) -> Identity:
        headers = request.headers if not token else {"Authorization": f"Bearer {token}"}
        try:
            return authenticate(headers, verifier)
        except SSOError as exc:
            raise HTTPException(status_code=exc.status_code, detail=str(exc),
                                headers={"WWW-Authenticate": "Bearer"}) from exc

    @app.get("/healthz")
    def healthz() -> dict:
        return {"status": "ok"}

    @app.get("/")
    def index() -> dict:
        return {
            "service": "pandemonium-sso",
            "issuer": settings.issuer,
            "endpoints": ["/auth/login", "/auth/verify", "/auth/me",
                          "/auth/jwks.json", "/.well-known/jwks.json", "/healthz"],
            "roles": ["operator", "analyst", "ciso", "auditor"],
        }

    @app.post("/auth/login", response_model=LoginResponse)
    async def login(request: Request) -> LoginResponse:
        content_type = request.headers.get("content-type", "").lower()
        if "application/json" in content_type:
            try:
                payload = await request.json()
            except ValueError as exc:
                raise HTTPException(status_code=422, detail="invalid JSON body") from exc
        else:
            # Support the URL-encoded form post used by curl demos without
            # pulling in the optional multipart parser dependency.
            raw = (await request.body())[:65536].decode("utf-8", "replace")
            payload = {key: values[0] for key, values in parse_qs(raw, keep_blank_values=True).items()}
        try:
            body = LoginRequest.model_validate(payload)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail="username and password are required") from exc
        user = users.get(body.username)
        # Compare even for an unknown user so the response does not reveal which
        # half of the pair was wrong.
        password_ok = user.verify_password(body.password) if user else False
        if not user or not password_ok:
            raise HTTPException(status_code=401, detail="invalid username or password",
                                headers={"WWW-Authenticate": "Bearer"})
        issued = issue_token(keypair, token_config, user)
        return LoginResponse(
            access_token=issued.token,
            token=issued.token,
            expires_in=settings.ttl_seconds,
            roles=list(user.roles),
            permissions=sorted(issued.claims["permissions"]),
            issuer=settings.issuer,
            key_id=keypair.kid,
        )

    @app.get("/auth/verify", response_model=IdentityResponse)
    def verify(request: Request, token: str | None = None) -> IdentityResponse:
        return IdentityResponse(**_identity_response(identity_from_request(request, token)))

    @app.get("/auth/me", response_model=IdentityResponse)
    def me(request: Request, token: str | None = None) -> IdentityResponse:
        return IdentityResponse(**_identity_response(identity_from_request(request, token)))

    @app.get("/auth/jwks.json")
    @app.get("/.well-known/jwks.json")
    @app.get("/auth/.well-known/jwks.json")
    def jwks() -> dict:
        return {"keys": [keypair.public_jwk()]}

    @app.exception_handler(SSOError)
    async def sso_error_handler(_request: Request, exc: SSOError) -> JSONResponse:
        return JSONResponse({"detail": str(exc)}, status_code=exc.status_code,
                            headers={"WWW-Authenticate": "Bearer"})

    return app


app = create_app()
