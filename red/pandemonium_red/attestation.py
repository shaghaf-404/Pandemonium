"""Engine-issued evidence attestations for authorization findings.

This module is deliberately small and process-local.  The HMAC key is generated
once at import time and is never exposed through the public data model.  An
engine that actually observed an authorization differential issues an opaque
token over a canonical, non-secret description of that observation.  The
evidence adapter verifies the token before it creates a finding, and the
Gateway verifies the finding-level token before publication.

This is a capability boundary, not protection against arbitrary code running in
the same Python process.  Code that can import this module can call ``issue``;
the security property is that *merely constructing* an ``Evidence``,
``VerificationRecord`` or differential does not create a publishable finding.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import threading
import uuid

_KEY = secrets.token_bytes(32)
_VERSION = "authz-attest-v1"
_RECORD_VERSION = "authz-record-attest-v1"

#: nonce -> (finding id, state). Tokens are only valid in the process holding
#: ``_KEY``, so a ledger with the same lifetime covers every Gateway that could
#: accept them; a later process refuses the old token itself.
_PUBLICATIONS: dict[str, tuple[str, str]] = {}
_PUBLICATIONS_LOCK = threading.Lock()


def canonical(value: object) -> str:
    """Canonical JSON used for digests and HMAC input."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, default=str)


def digest(value: object) -> str:
    return hashlib.sha256(canonical(value).encode("utf-8", "replace")).hexdigest()


def issue(payload: dict) -> str:
    """Issue an opaque attestation token for a canonical payload."""
    body = canonical(payload).encode("utf-8", "replace")
    return "att-v1:" + hmac.new(_KEY, body, hashlib.sha256).hexdigest()


def verify(payload: object, token: object) -> bool:
    """Constant-time verification of an attestation token."""
    if not isinstance(payload, dict) or not isinstance(token, str):
        return False
    if not token.startswith("att-v1:"):
        return False
    expected = issue(payload)
    return hmac.compare_digest(expected, token)


def claim_publication(nonce: str, finding_id: str) -> bool:
    """Reserve one observation for one publication; False when it is a replay.

    After a failed attempt only the same finding may try again: the receiver may
    have stored it already, and repeating the same finding id is idempotent there.
    """
    with _PUBLICATIONS_LOCK:
        previous = _PUBLICATIONS.get(nonce)
        if previous is not None and previous != (finding_id, "failed"):
            return False
        _PUBLICATIONS[nonce] = (finding_id, "claimed")
        return True


def publication_failed(nonce: str, finding_id: str) -> None:
    """Allow ``finding_id`` to retry an observation it could not publish."""
    with _PUBLICATIONS_LOCK:
        if _PUBLICATIONS.get(nonce) == (finding_id, "claimed"):
            _PUBLICATIONS[nonce] = (finding_id, "failed")


def observation_payload(*, engine: str, claim: str, check: str, run_id: str,
                        asset: str, probe: str, resource: str, request: dict,
                        observations: object, differential: object,
                        observed: str, version: str = _VERSION) -> dict:
    """Build the non-secret payload an engine signs after a real observation."""
    return {
        "version": version,
        "engine": engine,
        "claim": claim,
        "check": check,
        "run_id": run_id,
        "asset": asset,
        "probe": probe,
        "resource": resource,
        "request": request,
        "observations_digest": digest(observations),
        "differential_digest": digest(differential),
        "observed_digest": digest(observed),
        "nonce": uuid.uuid4().hex,
    }


def record_payload(*, evidence: dict, claim: str, oracle: str, source: str,
                   asset: str, target: str, run_id: str, observed: str,
                   poc: str, differential: object) -> dict:
    """Build the finding-level payload that binds evidence to a publication."""
    return {
        "version": _RECORD_VERSION,
        "evidence_attestation": evidence.get("attestation", ""),
        "evidence_payload": evidence.get("attestation_payload", {}),
        "evidence_nonce": evidence.get("attestation_payload", {}).get("nonce", ""),
        "claim": claim,
        "oracle": oracle,
        "source": source,
        "asset": asset,
        "target": target,
        "run_id": run_id,
        "observed_digest": digest(observed),
        "poc_digest": digest(poc),
        "differential_digest": digest(differential),
        "resource": evidence.get("attestation_payload", {}).get("resource", ""),
        "request": evidence.get("attestation_payload", {}).get("request", {}),
        "probe": evidence.get("attestation_payload", {}).get("probe", ""),
    }
