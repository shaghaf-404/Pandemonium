from __future__ import annotations

import time

import jwt
import pytest

from pandemonium_sso.verify import (
    AuthenticationError,
    AuthorizationError,
    TokenVerifier,
    authenticate,
    install_fastapi_middleware,
    optional_identity,
    require_permissions,
    require_roles,
    sso_enabled,
)

ISSUER = "http://sso.test"


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _manual_token(app, *, issuer: str = ISSUER, exp: int | None = None,
                  roles: list[str] | None = None) -> str:
    now = int(time.time())
    claims = {
        "sub": "ciso-01",
        "roles": roles or ["ciso"],
        "iss": issuer,
        "iat": now - 60,
        "exp": exp if exp is not None else now + 600,
        "jti": "synthetic-test-token",
    }
    return jwt.encode(claims, app.state.keypair.private_key, algorithm="RS256",
                      headers={"kid": app.state.keypair.kid})


def test_login_issues_a_short_lived_rs256_jwt_with_e04_roles(client, app):
    response = client.post("/auth/login", json={
        "username": "ciso-01", "password": "PDCANARY-000000000003"})
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["token_type"] == "Bearer"
    assert body["expires_in"] == 900
    assert body["roles"] == ["ciso"]
    assert "approve_policy" in body["permissions"]

    token = body["access_token"]
    header = jwt.get_unverified_header(token)
    assert header["alg"] == "RS256"
    assert header["kid"] == app.state.keypair.kid
    claims = jwt.decode(token, app.state.keypair.public_key, algorithms=["RS256"],
                        issuer=ISSUER, options={"verify_aud": False})
    assert claims["sub"] == "ciso-01"
    assert claims["roles"] == ["ciso"]
    assert claims["iss"] == ISSUER
    assert claims["iat"] > 0
    assert claims["exp"] - claims["iat"] == 900
    assert claims["exp"] <= int(time.time()) + 900


def test_login_accepts_a_form_post_as_well_as_json(client):
    response = client.post("/auth/login", data={
        "username": "auditor-01", "password": "PDCANARY-000000000004"})
    assert response.status_code == 200, response.text
    assert response.json()["roles"] == ["auditor"]


def test_login_rejects_bad_credentials_without_revealing_which_part_failed(client):
    for body in (
        {"username": "ciso-01", "password": "wrong"},
        {"username": "nobody", "password": "PDCANARY-000000000003"},
    ):
        response = client.post("/auth/login", json=body)
        assert response.status_code == 401
        assert response.json()["detail"] == "invalid username or password"


def test_verify_and_me_accept_the_same_token(client, token):
    verify = client.get("/auth/verify", headers=_bearer(token))
    me = client.get("/auth/me", headers=_bearer(token))
    assert verify.status_code == me.status_code == 200
    assert verify.json() == me.json()
    assert verify.json()["sub"] == "ciso-01"
    assert verify.json()["roles"] == ["ciso"]


def test_verify_rejects_tampered_token(client, token):
    parts = token.split(".")
    signature = parts[2]
    parts[2] = ("A" if signature[0] != "A" else "B") + signature[1:]
    response = client.get("/auth/verify", headers=_bearer(".".join(parts)))
    assert response.status_code == 401


def test_verify_rejects_expired_token(client, app):
    now = int(time.time())
    expired = _manual_token(app, exp=now - 120)
    response = client.get("/auth/verify", headers=_bearer(expired))
    assert response.status_code == 401
    assert "expired" in response.json()["detail"]


def test_verify_rejects_wrong_issuer(client, app):
    wrong = _manual_token(app, issuer="http://evil.example")
    response = client.get("/auth/verify", headers=_bearer(wrong))
    assert response.status_code == 401
    assert "issuer" in response.json()["detail"]


def test_jwks_publishes_only_the_public_key_and_verifies_without_the_secret(client, token):
    response = client.get("/.well-known/jwks.json")
    assert response.status_code == 200
    document = response.json()
    assert len(document["keys"]) == 1
    jwk = document["keys"][0]
    assert jwk["kty"] == "RSA"
    assert jwk["alg"] == "RS256"
    assert jwk["kid"]
    assert "d" not in jwk and "p" not in jwk and "q" not in jwk

    verifier = TokenVerifier(issuer=ISSUER, jwks=document)
    identity = authenticate(_bearer(token), verifier, required_permissions=["read_audit"])
    assert identity.sub == "ciso-01"
    assert identity.has_permission("read_audit")


def test_rbac_denies_a_user_without_the_required_permission(client, app):
    auditor = client.post("/auth/login", json={
        "username": "auditor-01", "password": "PDCANARY-000000000004"}).json()["access_token"]
    verifier = TokenVerifier(issuer=ISSUER, public_key=app.state.keypair.public_pem())

    with pytest.raises(AuthorizationError) as exc:
        authenticate(_bearer(auditor), verifier,
                     required_permissions=["approve_risk_decision"])
    assert exc.value.status_code == 403

    with pytest.raises(AuthorizationError):
        authenticate(_bearer(auditor), verifier, required_roles=["ciso"])


def test_permission_decorator_is_framework_agnostic_and_enforces_403(app):
    verifier = TokenVerifier(issuer=ISSUER, public_key=app.state.keypair.public_pem())

    @require_permissions("approve_policy", verifier=verifier, enabled=True)
    def approve(headers, sso_identity=None):
        return sso_identity.sub

    auditor = jwt.encode({
        "sub": "auditor-01", "roles": ["auditor"], "iss": ISSUER,
        "iat": int(time.time()) - 30, "exp": int(time.time()) + 300,
    }, app.state.keypair.private_key, algorithm="RS256",
        headers={"kid": app.state.keypair.kid})
    with pytest.raises(AuthorizationError) as exc:
        approve(_bearer(auditor))
    assert exc.value.status_code == 403


def test_cross_app_demo_same_token_is_accepted_for_red_blue_and_grc(client, token):
    jwks = client.get("/auth/jwks.json").json()
    consumers = {
        "red": ("run_red_engines", "read_red_findings"),
        "blue": ("operate_blue", "read_blue_console"),
        "grc": ("read_grc", "read_audit"),
    }
    for app_name, permissions in consumers.items():
        verifier = TokenVerifier(issuer=ISSUER, jwks=jwks)
        identity = authenticate(_bearer(token), verifier,
                                required_permissions=permissions)
        assert identity.sub == "ciso-01", app_name
        assert identity.has_permission(*permissions), app_name


def test_cross_app_demo_auditor_is_denied_operational_permissions(client, app):
    token = client.post("/auth/login", json={
        "username": "auditor-01", "password": "PDCANARY-000000000004"}).json()["access_token"]
    verifier = TokenVerifier(issuer=ISSUER, public_key=app.state.keypair.public_pem())
    with pytest.raises(AuthorizationError) as exc:
        authenticate(_bearer(token), verifier, required_permissions=["run_red_engines"])
    assert exc.value.status_code == 403


def test_sso_is_opt_in_and_disabled_by_default(monkeypatch, app):
    monkeypatch.delenv("PANDEMONIUM_SSO_ENABLED", raising=False)
    assert sso_enabled() is False
    assert install_fastapi_middleware(app) is False

    @require_roles("ciso", verifier=app.state.verifier)
    def existing_route(headers):
        return "unchanged"

    assert existing_route({}) == "unchanged"


def test_optional_identity_respects_the_flag(monkeypatch, app, token):
    monkeypatch.delenv("PANDEMONIUM_SSO_ENABLED", raising=False)
    assert optional_identity(_bearer(token), app.state.verifier) is None

    monkeypatch.setenv("PANDEMONIUM_SSO_ENABLED", "true")
    identity = optional_identity(_bearer(token), app.state.verifier)
    assert identity is not None and identity.sub == "ciso-01"


def test_enabled_decorator_injects_identity(monkeypatch, app, token):
    monkeypatch.setenv("PANDEMONIUM_SSO_ENABLED", "true")
    assert sso_enabled() is True

    @require_roles("ciso", verifier=app.state.verifier)
    def protected(headers, sso_identity=None):
        return sso_identity.sub

    assert protected(_bearer(token)) == "ciso-01"


def test_opt_in_fastapi_middleware_rejects_missing_or_invalid_token(monkeypatch, app, token):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    monkeypatch.setenv("PANDEMONIUM_SSO_ENABLED", "true")
    mini = FastAPI()

    @mini.get("/")
    def root():
        return {"ok": True}

    assert install_fastapi_middleware(
        mini, verifier=app.state.verifier, required_permissions=["read_audit"])
    client = TestClient(mini)
    assert client.get("/").status_code == 401
    assert client.get("/", headers=_bearer(token)).status_code == 200
    assert client.get("/", headers=_bearer(token + "x")).status_code == 401


def test_missing_bearer_token_is_401(client):
    response = client.get("/auth/me")
    assert response.status_code == 401
    assert "bearer" in response.json()["detail"].lower()


def test_unknown_role_in_a_signed_token_is_rejected(client, app):
    token = _manual_token(app, roles=["root"])
    response = client.get("/auth/verify", headers=_bearer(token))
    assert response.status_code == 401
    assert "role" in response.json()["detail"].lower()


def test_verifier_rejects_an_unsigned_token(app):
    token = jwt.encode({
        "sub": "ciso-01", "roles": ["ciso"], "iss": ISSUER,
        "iat": int(time.time()), "exp": int(time.time()) + 300,
    }, None, algorithm="none", headers={"kid": app.state.keypair.kid})
    verifier = TokenVerifier(issuer=ISSUER, public_key=app.state.keypair.public_pem())
    with pytest.raises(AuthenticationError):
        verifier.verify(token)
