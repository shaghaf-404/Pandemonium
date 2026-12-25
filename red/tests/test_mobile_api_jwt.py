"""Synthetic JWT corpus and validation-model tests for Engine 4 (M02-05)."""
import base64
import hashlib
import hmac
import json
import time

import pytest

from pandemonium_red.engines.mobile_api import _JWT_CHECKS, _decode_jwt

import mobile_api_support as support


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _token(claims: dict, key: str = "", header: dict | None = None) -> str:
    head = _b64(json.dumps(header or {"alg": "HS256", "typ": "JWT"},
                           sort_keys=True).encode())
    body = _b64(json.dumps(claims, sort_keys=True).encode())
    signature = hmac.new((key or "").encode(), f"{head}.{body}".encode(),
                         hashlib.sha256).digest() if key else b""
    return f"{head}.{body}.{_b64(signature)}"


def _claims(module, **changes):
    now = int(time.time())
    claims = {
        "sub": "alice", "role": "user", "iss": module.JWT_ISSUER,
        "aud": module.JWT_AUDIENCE, "iat": now - 5, "nbf": now - 1,
        "exp": now + 600,
    }
    claims.update(changes)
    return claims


@pytest.mark.parametrize("defect", list(_JWT_CHECKS))
def test_every_defect_is_derivable_from_the_recorded_token(defect, api_apps,
                                                          serve_api_app):
    _, base = serve_api_app("vulnerable")
    config = support.build_config(api_apps, base)
    engine = support.MobileApiEngine(config)
    engine._base_url = base
    engine._run_id = "run-0001"
    probe = config.jwt[0]
    token = api_apps.issue_token("alice")
    header, claims, parts = _decode_jwt(token)
    assert parts == 3
    candidate, record, _ = engine._mutated_token(probe, defect, header, claims)
    assert candidate
    checked_at = int(time.time())
    if defect == "expired":
        assert record["claims"]["exp"] <= checked_at
    elif defect == "not_yet_valid":
        assert record["claims"]["nbf"] > checked_at
    elif defect == "wrong_issuer":
        assert record["claims"]["iss"] != record["expected_issuer"]
    elif defect == "wrong_audience":
        assert record["claims"]["aud"] != record["expected_audience"]
    elif defect == "invalid_signature":
        assert record["signature_valid"] is False
    elif defect == "alg_none":
        assert record["header"]["alg"] == "none"
        assert record["signature_present"] is False
    elif defect == "malformed":
        assert record["parsed"] is False
        assert _decode_jwt(candidate)[0] is None
    # The attestation never carries the raw token.
    assert candidate not in json.dumps(record)
    assert token not in json.dumps(record)


def test_missing_exp_is_accepted_only_by_the_insecure_fixture(api_apps,
                                                              serve_api_app):
    _, vulnerable = serve_api_app("vulnerable")
    _, secure = serve_api_app("secure")
    token = _token(_claims(api_apps, exp=None), api_apps.JWT_SECRET)
    # `exp=None` is serialized as null, which is not a numeric expiry.
    for base, expected in ((vulnerable, 200), (secure, 401)):
        status = _get_status(f"{base}/api/objects/obj-alice-001", token)
        assert status == expected


def test_invalid_signature_is_rejected_by_both_profiles(api_apps, serve_api_app):
    _, vulnerable = serve_api_app("vulnerable")
    _, secure = serve_api_app("secure")
    token = _token(_claims(api_apps), "wrong-synthetic-key")
    assert _get_status(f"{vulnerable}/api/objects/obj-alice-001", token) == 401
    assert _get_status(f"{secure}/api/objects/obj-alice-001", token) == 401


def test_alg_none_is_accepted_only_by_the_insecure_fixture(api_apps, serve_api_app):
    _, vulnerable = serve_api_app("vulnerable")
    _, secure = serve_api_app("secure")
    token = _token(_claims(api_apps), header={"alg": "none", "typ": "JWT"})
    assert _get_status(f"{vulnerable}/api/objects/obj-alice-001", token) == 200
    assert _get_status(f"{secure}/api/objects/obj-alice-001", token) == 401


def test_expired_and_not_yet_valid_are_rejected_by_secure(api_apps, serve_api_app):
    _, vulnerable = serve_api_app("vulnerable")
    _, secure = serve_api_app("secure")
    now = int(time.time())
    for claims in (_claims(api_apps, exp=now - 60),
                   _claims(api_apps, nbf=now + 60, exp=now + 600)):
        token = _token(claims, api_apps.JWT_SECRET)
        assert _get_status(f"{vulnerable}/api/objects/obj-alice-001", token) == 200
        assert _get_status(f"{secure}/api/objects/obj-alice-001", token) == 401


def test_wrong_issuer_and_audience_are_rejected_by_secure(api_apps, serve_api_app):
    _, vulnerable = serve_api_app("vulnerable")
    _, secure = serve_api_app("secure")
    for claims in (_claims(api_apps, iss="other-issuer"),
                   _claims(api_apps, aud="other-audience")):
        token = _token(claims, api_apps.JWT_SECRET)
        assert _get_status(f"{vulnerable}/api/objects/obj-alice-001", token) == 200
        assert _get_status(f"{secure}/api/objects/obj-alice-001", token) == 401


def test_malformed_token_is_rejected_by_both(api_apps, serve_api_app):
    _, vulnerable = serve_api_app("vulnerable")
    _, secure = serve_api_app("secure")
    token = "not.a.jwt.at.all"
    assert _get_status(f"{vulnerable}/api/objects/obj-alice-001", token) == 401
    assert _get_status(f"{secure}/api/objects/obj-alice-001", token) == 401


def test_bearer_token_material_is_never_stored_in_engine_results(serve_api_app,
                                                               api_apps):
    _, base = serve_api_app("vulnerable")
    _, results, _, _ = support.run_engine(support.build_config(api_apps, base))
    tokens = {api_apps.issue_token("alice")}
    blob = json.dumps([result.to_dict() for result in results], default=str)
    for token in tokens:
        assert token not in blob
    assert api_apps.JWT_SECRET not in blob
    # The identity's claims are evidence; the credential itself is not.
    expired = next(result for result in results
                   if result.observations.get("defect") == "expired")
    assert expired.status.value == "verified"
    assert expired.sensitive_values


def _get_status(url: str, token: str) -> int:
    import urllib.error
    import urllib.request

    request = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"})
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status
    except urllib.error.HTTPError as exc:
        return exc.code
