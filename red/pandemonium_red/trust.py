"""The verification trust boundary: what may count as proof of a vulnerability claim.

Three rules, enforced here and used by the verifiers, the engine evidence adapter
and ``Gateway.publish_finding``:

1. **Verification is claim-specific.** Each vulnerability claim (``CLAIM_ORACLES``)
   lists the oracles that can support it. A scanner severity, an HTTP response, a
   non-empty evidence list or a generic "success" message supports none of them.
   Authorization claims additionally require a typed differential
   (``AUTHORIZATION_CLAIMS``): choosing the ``diff`` label is not enough.
2. **Evidence has a contract.** A ``verified`` status needs a ``VerificationRecord``:
   claim, oracle, trusted source, asset, the target the observation was made against,
   what was observed, and whether it was independently validated.
3. **The gateway re-checks.** ``require_publishable`` is the last gate before GRC; it
   does not trust the ``exploit_status`` string, only a consistent record.

Limits (be honest about them): this is policy plus consistency checking inside one
process. Code that can construct a ``VerificationRecord`` by hand can still lie; the
guarantee is that no *Red code path* produces ``verified`` without going through a check,
and that accidental or model-proposed ``verified`` values cannot reach GRC. The oracle
table below is a policy choice that the team should review; categories without an entry
can never be verified by the evidence adapter.
"""
from __future__ import annotations

import hashlib
import json
import re

from . import attestation
from .exceptions import PandemoniumRedError
from .findings import Finding, VerificationRecord
from .redaction import is_sensitive_name
from .target import InvalidTargetError, validate_target


class TrustError(PandemoniumRedError):
    """A finding or evidence record fails the verification trust boundary."""


#: Oracle kinds. ``request`` / ``response`` are raw traffic and are NEVER an oracle.
#: ``authz_diff`` is the typed authorization differential; ``diff`` is the generic
#: differential oracle used by Web & Session.
ORACLE_KINDS = frozenset({"db_oracle", "oob", "dom", "diff", "header", "authz_diff"})

#: claim -> oracles that can independently support it.
#:  * open_service / known_vulnerability are the two claims the built-in verifiers make.
#:    "known_vulnerability" is a scanner template match (strength "scanner"); it can
#:    support only that claim, never an exploit-class claim such as sqli or xss.
#:  * Engine categories map to the evidence kinds already defined in ``engines.base``
#:    (db_oracle | oob | dom | diff | header). Authorization claims use the stricter
#:    ``AUTHORIZATION_CLAIMS`` contract below; a bare ``diff`` label is not enough.
#:    Categories without an entry cannot be verified by the adapter.
CLAIM_ORACLES: dict[str, frozenset[str]] = {
    "open_service": frozenset({"port_state_rescan"}),
    "known_vulnerability": frozenset({"scanner_template_match"}),
    "xss": frozenset({"dom", "oob"}),
    "sqli": frozenset({"db_oracle", "diff"}),
    "ssrf": frozenset({"oob"}),
    "session_fixation": frozenset({"diff"}),
    "session_lifecycle": frozenset({"diff"}),
    "cors": frozenset({"header"}),
    "clickjacking": frozenset({"header"}),
    "security_headers": frozenset({"header"}),
    "cookie_configuration": frozenset({"header"}),
    # Authorization claims use the typed contract; the oracle name makes a bare
    # ``diff`` label visibly insufficient.
    "idor": frozenset({"authz_diff"}),
    "bola": frozenset({"authz_diff"}),
    "broken_object_auth": frozenset({"authz_diff"}),
    "privilege_escalation": frozenset({"authz_diff"}),
    "parameter_tampering": frozenset({"authz_diff"}),
    "workflow": frozenset({"authz_diff"}),
}

#: Claims whose proof must be a typed differential, not an engine-selected label.
AUTHORIZATION_CLAIMS = frozenset({
    "idor", "bola", "broken_object_auth",
    "privilege_escalation", "parameter_tampering", "workflow",
})
AUTHORIZATION_ORACLE = "authz_diff"
_AUTHORIZATION_CHECK = {
    "idor": "horizontal_object",
    "bola": "horizontal_object",
    "broken_object_auth": "horizontal_object",
    "privilege_escalation": "vertical",
    "parameter_tampering": "parameter",
    "workflow": "workflow_skip",
}


def claim_oracles(claim: str) -> frozenset[str] | None:
    """Oracles accepted for a claim, including the strict authorization contract."""
    if claim in AUTHORIZATION_CLAIMS:
        return frozenset({AUTHORIZATION_ORACLE})
    return CLAIM_ORACLES.get(claim)

#: claims backed only by a scanner's own output.
SCANNER_CLAIMS = frozenset({"known_vulnerability"})

#: Sources allowed to produce verifying evidence. Engines and verifiers are trusted by
#: name; ``VerifierRegistry.register`` adds ``verifier:<name>`` for each verifier.
TRUSTED_SOURCES: set[str] = {
    "verifier:open-service",
    "verifier:web-vuln",
    "web-session",
    "access-control",
    "llm-rag",
    "api",
}

RUN_ID_RE = re.compile(r"run-[0-9]{4,}")  # same pattern as finding.schema.json / GRC

_MAX_TEXT = 4000


def trust_source(name: str) -> None:
    """Allow ``name`` to produce verifying evidence (a deliberate, explicit act)."""
    if not isinstance(name, str) or not name.strip():
        raise ValueError("source name must be a non-empty string")
    TRUSTED_SOURCES.add(name.strip())


def is_trusted_source(name: object) -> bool:
    return isinstance(name, str) and name in TRUSTED_SOURCES


def valid_run_id(value: object) -> bool:
    return isinstance(value, str) and RUN_ID_RE.fullmatch(value) is not None


# --- target comparison -----------------------------------------------------

def _host_port(value: str) -> tuple[str, int | None] | None:
    try:
        t = validate_target(value)
    except (InvalidTargetError, ValueError, TypeError):
        return None
    port = t.port if t.port is not None else {"http": 80, "https": 443}.get(t.scheme)
    return t.host, port


def same_target(a: object, b: object) -> bool:
    """True when two target strings denote the same host and port.

    Asset ids (``WEB-01``) and other non-address strings match only exactly
    (case-insensitively). URLs and addresses are compared by host and effective
    port, never by prefix or substring.
    """
    if not isinstance(a, str) or not isinstance(b, str):
        return False
    a, b = a.strip(), b.strip()
    if not a or not b:
        return False
    if a.lower() == b.lower():
        return True
    pa, pb = _host_port(a), _host_port(b)
    if pa is None or pb is None:
        return False
    return pa[0] == pb[0] and (pa[1] == pb[1] or pa[1] is None or pb[1] is None)


# --- typed authorization evidence ------------------------------------------

def _is_2xx(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 200 <= value < 300


def same_request_target(a: object, b: object) -> bool:
    """Exact normalized URL comparison for an authorization observation.

    Host-only comparison is not enough for object/workflow identity: two paths on
    the same host can represent different resources.
    """
    if not isinstance(a, str) or not isinstance(b, str):
        return False
    try:
        from urllib.parse import urlsplit, urlunsplit
        pa, pb = urlsplit(a.strip()), urlsplit(b.strip())
    except ValueError:
        return False
    if not pa.scheme or not pa.netloc or not pb.scheme or not pb.netloc:
        return a.strip() == b.strip()
    def norm(parts):
        scheme = parts.scheme.lower()
        host = (parts.hostname or "").lower()
        port = parts.port
        if port is None:
            port = {"http": 80, "https": 443}.get(scheme)
        path = parts.path or "/"
        return scheme, host, port, path, parts.query
    return norm(pa) == norm(pb)


#: Query parameter names that can carry a resource/object identity. Names are
#: compared after percent-decoding and case-folding, so ``id``/``ID``/``%69d``
#: are the same identity parameter and a duplicate with a different value is
#: ambiguous. Parameters outside this set are "unrelated" and may legitimately
#: repeat (e.g. ``tag=a&tag=b``).
_IDENTITY_PARAM_NAMES = frozenset({
    "id", "ids", "object_id", "objectid", "oid", "uid",
    "user", "user_id", "userid", "account", "account_id", "accountid",
    "resource", "resource_id", "resourceid", "resid", "key", "pk",
    "order", "order_id", "orderid", "item", "item_id", "itemid",
    "profile", "profile_id", "profileid", "record", "record_id", "recordid",
    "doc", "doc_id", "document", "document_id", "file", "file_id", "fileid",
})


def resource_identity_problems(resource: object, request_url: object) -> list[str]:
    """Reasons the request target does not name exactly one resource identity.

    The check is independent of the engine: it re-parses the request URL and
    refuses ambiguous identity evidence, so an upstream component cannot make
    ambiguous evidence look trustworthy. Empty list means unambiguous.
    """
    if not isinstance(resource, str) or not resource.strip():
        return ["no resource identity"]
    if not isinstance(request_url, str) or not request_url.strip():
        return ["no request target"]
    try:
        from urllib.parse import parse_qsl, unquote, unquote_plus, urlsplit
        parts = urlsplit(request_url)
    except ValueError:
        return ["request target is not a parseable URL"]
    res = unquote(resource.strip())
    problems: list[str] = []
    groups: dict[str, list[str]] = {}
    for name, value in parse_qsl(parts.query, keep_blank_values=True):
        # parse_qsl already percent-decodes; decode again defensively and fold case
        # so ``%69d``, ``id`` and ``ID`` share one group.
        key = unquote_plus(name).strip().lower()
        groups.setdefault(key, []).append(unquote_plus(value))
    for key, values in groups.items():
        if key in _IDENTITY_PARAM_NAMES and len(set(values)) > 1:
            problems.append(
                f"request target has conflicting values for identity parameter {key!r}")
    path = unquote(parts.path or "")
    segments = [segment for segment in path.split("/") if segment]
    in_path = res == path or res in segments
    if in_path:
        for key, values in groups.items():
            if key in _IDENTITY_PARAM_NAMES and any(value != res for value in values):
                problems.append(
                    f"request target names a different resource in parameter {key!r} "
                    "than in the path")
    return problems


def resource_in_request(resource: object, request_url: object) -> bool:
    """True when the resource identity is unambiguously bound to the request target."""
    if not isinstance(resource, str) or not resource.strip():
        return False
    if not isinstance(request_url, str) or not request_url.strip():
        return False
    try:
        from urllib.parse import parse_qsl, unquote, urlsplit
        parts = urlsplit(request_url)
    except ValueError:
        return False
    if resource_identity_problems(resource, request_url):
        return False
    resource = unquote(resource.strip())
    path = unquote(parts.path or "")
    if resource == path:
        return True
    segments = [segment for segment in path.split("/") if segment]
    if resource in segments:
        return True
    query_values = [unquote(value) for _, value in parse_qsl(parts.query, keep_blank_values=True)]
    if resource in query_values:
        return True
    # A full URL resource identity is acceptable only when it is the request target.
    return same_request_target(resource, request_url)


def _obs_problem(label: str, obs: object, *, principal: str | None = None,
                 value: str | None = None) -> str:
    if not isinstance(obs, dict):
        return f"{label} observation is not an object"
    if not _is_2xx(obs.get("status")):
        return f"{label} observation is not a successful HTTP response"
    if principal is not None and obs.get("principal") != principal:
        return f"{label} observation belongs to the wrong principal"
    if value is not None and obs.get("value") != value:
        return f"{label} observation does not contain the required value"
    return ""


def authorization_differential_problems(claim: str, data: object, *, target: str = "") -> list[str]:
    """Validate the typed differential required for authorization claims.

    This is intentionally stricter than the generic evidence table: the engine
    cannot make an authorization claim publishable by choosing ``diff`` alone.
    """
    if claim not in AUTHORIZATION_CLAIMS:
        return []
    if not isinstance(data, dict):
        return ["authorization claim has no typed differential evidence"]
    problems: list[str] = []
    if data.get("version") != "authz-v1":
        problems.append("authorization differential has an unsupported version")
    expected_check = _AUTHORIZATION_CHECK.get(claim)
    if data.get("check") != expected_check:
        problems.append(f"authorization differential check does not match claim {claim!r}")
    field = data.get("field")
    if (not isinstance(field, str) or not field.strip()
            or any(not part.strip() for part in field.split("."))):
        problems.append("authorization differential has no unambiguous field")
    request = data.get("request")
    if not isinstance(request, dict) or request.get("method") not in {"GET", "POST"}:
        problems.append("authorization differential has no valid request")
    elif not isinstance(request.get("url"), str) or not request["url"].strip():
        problems.append("authorization differential request has no URL")
    elif target and not same_target(request["url"], target):
        problems.append("authorization differential request target does not match evidence target")

    if expected_check == "horizontal_object":
        for name in ("attacker", "owner", "resource", "own_resource", "baseline_expected"):
            if not isinstance(data.get(name), str) or not data[name].strip():
                problems.append(f"authorization differential has no {name}")
        if data.get("attacker") == data.get("owner"):
            problems.append("authorization differential uses the same attacker and owner")
        if data.get("baseline_expected") == data.get("owner"):
            problems.append("authorization differential baseline already carries the owner marker")
        if data.get("resource") == data.get("own_resource"):
            problems.append("authorization differential uses the same target and own resource")
        if not resource_in_request(data.get("resource"), data.get("request", {}).get("url")
                                   if isinstance(data.get("request"), dict) else ""):
            problems.append("authorization differential resource is not bound to the request target")
        baseline = data.get("baseline")
        owner_baseline = data.get("owner_baseline")
        candidate = data.get("candidate")
        anonymous = data.get("anonymous")
        problems.append(_obs_problem("attacker baseline", baseline,
                                     principal=data.get("attacker"),
                                     value=data.get("baseline_expected")))
        problems.append(_obs_problem("owner baseline", owner_baseline,
                                     principal=data.get("owner"), value=data.get("owner")))
        problems.append(_obs_problem("cross-user candidate", candidate,
                                     principal=data.get("attacker"), value=data.get("owner")))
        if not isinstance(anonymous, dict):
            problems.append("authorization differential has no anonymous observation")
        elif _is_2xx(anonymous.get("status")) and anonymous.get("value") == data.get("owner"):
            problems.append("anonymous request already exposes the owner marker")
    elif expected_check == "vertical":
        for name in ("low_user", "admin_user", "required_marker"):
            if not isinstance(data.get(name), str) or not data[name].strip():
                problems.append(f"authorization differential has no {name}")
        if data.get("low_user") == data.get("admin_user"):
            problems.append("authorization differential uses the same low and admin user")
        resource = data.get("resource")
        if not isinstance(resource, str) or not resource.strip():
            problems.append("authorization differential has no resource")
        elif not resource_in_request(resource, data.get("request", {}).get("url")
                                     if isinstance(data.get("request"), dict) else ""):
            problems.append("authorization differential resource is not bound to the request target")
        problems.append(_obs_problem("admin baseline", data.get("baseline"),
                                     principal=data.get("admin_user"),
                                     value=data.get("required_marker")))
        problems.append(_obs_problem("low-privilege candidate", data.get("candidate"),
                                     principal=data.get("low_user"),
                                     value=data.get("required_marker")))
    elif expected_check == "parameter":
        for name in ("principal", "original", "forbidden", "before", "after"):
            if not isinstance(data.get(name), str) or not data[name].strip():
                problems.append(f"authorization differential has no {name}")
        resource = data.get("resource")
        if not isinstance(resource, str) or not resource.strip():
            problems.append("authorization differential has no resource")
        elif not resource_in_request(resource, data.get("request", {}).get("url")
                                     if isinstance(data.get("request"), dict) else ""):
            problems.append("authorization differential resource is not bound to the request target")
        if data.get("before") == data.get("after"):
            problems.append("authorization differential did not observe a state change")
        if data.get("before") != data.get("original"):
            problems.append("authorization differential baseline does not match the original value")
        if data.get("after") != data.get("forbidden"):
            problems.append("authorization differential result does not match the forbidden value")
        for name in ("before_status", "mutation_status", "after_status"):
            if not _is_2xx(data.get(name)):
                problems.append(f"authorization differential {name} is not successful")
        read_request = data.get("read_request")
        if not isinstance(read_request, dict) or not isinstance(read_request.get("url"), str):
            problems.append("authorization differential has no independent read request")
        elif isinstance(request, dict) and read_request.get("url") == request.get("url") \
                and read_request.get("method") == request.get("method"):
            problems.append("authorization differential read-back is not independent of the mutation")
        isolation = data.get("isolation")
        if isolation == "restored":
            for name in ("restore_status", "restored_status"):
                if not _is_2xx(data.get(name)):
                    problems.append(f"authorization differential {name} is not successful")
            digest = data.get("restored_digest")
            if not isinstance(digest, str) or not digest or digest != data.get("original_digest"):
                problems.append("authorization differential does not prove the original "
                                "value was restored")
        elif isolation != "disposable":
            problems.append("authorization differential has no mutation isolation")
        params = data.get("params")
        if not isinstance(params, list) or not params:
            problems.append("authorization differential has no submitted parameters")
        elif data.get("sensitive") is not True and any(is_sensitive_name(p) for p in params):
            problems.append("sensitive authorization parameters require a redacted differential")
        if data.get("sensitive") is True:
            for name in ("original_digest", "forbidden_digest", "before_digest", "after_digest"):
                if not isinstance(data.get(name), str) or not data[name]:
                    problems.append(f"sensitive authorization differential has no {name}")
            if data.get("before_digest") == data.get("after_digest"):
                problems.append("sensitive authorization differential digests are unchanged")
            if data.get("before_digest") != data.get("original_digest"):
                problems.append("sensitive authorization differential baseline digest mismatch")
            if data.get("after_digest") != data.get("forbidden_digest"):
                problems.append("sensitive authorization differential result digest mismatch")
    elif expected_check == "workflow_skip":
        for name in ("principal", "pending", "completed", "before", "after"):
            if not isinstance(data.get(name), str):
                problems.append(f"authorization differential has no {name}")
        resource = data.get("resource")
        if not isinstance(resource, str) or not resource.strip():
            problems.append("workflow differential has no resource identity")
        elif not resource_in_request(resource, data.get("request", {}).get("url")
                                     if isinstance(data.get("request"), dict) else ""):
            problems.append("workflow differential resource is not bound to the request target")
        if data.get("pending") == data.get("completed"):
            problems.append("authorization differential has the same pending and completed value")
        if data.get("before") != data.get("pending"):
            problems.append("workflow differential did not start in the configured pending state")
        if data.get("after") != data.get("completed"):
            problems.append("workflow differential did not end in the configured completed state")
        if data.get("before") == data.get("after"):
            problems.append("workflow differential did not observe a transition")
        for name in ("before_status", "final_status", "after_status"):
            if not _is_2xx(data.get(name)):
                problems.append(f"workflow differential {name} is not successful")
        control = data.get("control")
        if not isinstance(control, dict) or control.get("valid_sequence_completed") is not True:
            problems.append("workflow differential has no successful valid-sequence control")
        else:
            if control.get("control_user") == data.get("principal"):
                problems.append("workflow control must use a distinct principal")
            if control.get("resource") != resource:
                problems.append("workflow control is bound to a different resource")
            if control.get("resource") and not resource_in_request(
                    control.get("resource"), control.get("request", {}).get("url", "")):
                problems.append("workflow control resource is not bound to its request target")
        # Only a conditional request ties the transition to the tested request:
        # reading the state again cannot tell it apart from another actor's change.
        if data.get("attribution") != "version":
            problems.append("workflow differential has an unsupported attribution mode")
        versions = {name: data.get(name) for name in (
            "version_before", "version_after", "precondition_version", "response_version")}
        for name, version in versions.items():
            if not isinstance(version, str) or not version.strip():
                problems.append(f"workflow differential has no {name}")
        if versions["version_before"] == versions["version_after"]:
            problems.append("workflow differential version did not change")
        if versions["precondition_version"] != versions["version_before"]:
            problems.append("workflow final request was not conditional on the pending version")
        if versions["response_version"] != versions["version_after"]:
            problems.append("workflow final response does not carry the resulting version")
        if not isinstance(control, dict) or control.get("stale_precondition_status") != 412:
            problems.append("workflow control does not prove the precondition is enforced")
    return [p for p in problems if p]


# --- the record -------------------------------------------------------------

def _digest(asset: str, claim: str, oracle: str, target: str, observed: str, poc: str,
            differential: dict | None = None) -> str:
    typed = json.dumps(differential or {}, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    blob = "\x1f".join([asset, claim, oracle, target, observed, poc, typed]).encode("utf-8", "replace")
    return hashlib.sha256(blob).hexdigest()


def make_record(*, claim: str, oracle: str, source: str, asset: str, target: str,
                observed: str, poc: str, independently_validated: bool,
                strength: str = "oracle", differential: dict | None = None,
                exercise_run_id: str = "", attestation: str = "",
                attestation_payload: dict | None = None,
                sensitive_values: tuple = (), sensitive_fields: tuple = ()) -> VerificationRecord:
    """Build a record bound to the asset and the proof text it supports."""
    observed = (observed or "").strip()[:_MAX_TEXT]
    return VerificationRecord(
        claim=claim, oracle=oracle, source=source, asset=asset, target=target,
        observed=observed, independently_validated=bool(independently_validated),
        strength=strength, binding=_digest(asset, claim, oracle, target, observed, poc.strip(), differential),
        differential=differential, exercise_run_id=exercise_run_id,
        attestation=attestation, attestation_payload=attestation_payload,
        sensitive_values=tuple(sensitive_values), sensitive_fields=tuple(sensitive_fields),
    )


# Claims that show a service is reachable, not that a weakness was exploited.
EXPOSURE_CLAIMS = frozenset({"open_service"})
# Claims whose "header" oracle only inspects response headers / configuration (a permissive
# CORS policy, missing frame protection, missing security headers, weak cookie attributes).
# That shows a weak configuration, not that an attack was demonstrated, so it is never ``exploit``.
CONFIGURATION_CLAIMS = frozenset({"cors", "clickjacking", "security_headers",
                                 "cookie_configuration"})
STRENGTHS = ("oracle", "scanner")
CONFIRMATION_LEVELS = ("none", "scanner", "exposure", "configuration", "exploit")
#: Verified, but detected only: no level in here means anything was exploited.
DETECTED_LEVELS = ("scanner", "exposure", "configuration")


def _authorization_attestation_problems(rec: VerificationRecord,
                                        finding: Finding) -> list[str]:
    """Validate the engine-issued capability on an authorization record.

    The record must carry a signed payload that binds the claim, oracle, source,
    asset, run, target, observed proof, PoC and differential.  A syntactically
    consistent record built by hand has no valid token and is refused.
    """
    if not isinstance(rec.attestation_payload, dict) or not rec.attestation:
        return ["authorization evidence has no engine-issued attestation"]
    payload = rec.attestation_payload
    problems: list[str] = []
    if not attestation.verify(payload, rec.attestation):
        problems.append("authorization attestation signature is invalid")
    if payload.get("version") != "authz-record-attest-v1":
        problems.append("authorization attestation has an unsupported record version")
    for field_name, expected in (
        ("claim", rec.claim), ("oracle", rec.oracle), ("source", rec.source),
        ("asset", rec.asset), ("target", rec.target), ("run_id", rec.exercise_run_id),
    ):
        if payload.get(field_name) != expected:
            problems.append(f"authorization attestation {field_name} does not match the record")
    if payload.get("observed_digest") != attestation.digest(rec.observed):
        problems.append("authorization attestation observed proof does not match the record")
    poc = finding.verified_poc if isinstance(finding.verified_poc, str) else ""
    if payload.get("poc_digest") != attestation.digest(poc.strip()):
        problems.append("authorization attestation proof text does not match the finding")
    if payload.get("differential_digest") != attestation.digest(rec.differential or {}):
        problems.append("authorization attestation differential does not match the record")
    request = payload.get("request")
    if not isinstance(request, dict) or not isinstance(request.get("url"), str):
        problems.append("authorization attestation has no request target")
    elif not same_request_target(request.get("url"), rec.target):
        problems.append("authorization attestation request target does not match the record")
    resource = payload.get("resource")
    if not isinstance(resource, str) or not resource.strip():
        problems.append("authorization attestation has no resource identity")
    elif isinstance(request, dict) and not resource_in_request(resource, request.get("url")):
        problems.append("authorization attestation resource is not bound to the request target")
    evidence_payload = payload.get("evidence_payload")
    evidence_token = payload.get("evidence_attestation")
    if not isinstance(evidence_payload, dict) or not isinstance(evidence_token, str):
        problems.append("authorization attestation has no evidence capability")
    else:
        if not attestation.verify(evidence_payload, evidence_token):
            problems.append("authorization evidence capability signature is invalid")
        if evidence_payload.get("nonce") != payload.get("evidence_nonce"):
            problems.append("authorization evidence capability nonce does not match")
        if evidence_payload.get("claim") != rec.claim:
            problems.append("authorization evidence capability supports a different claim")
        if evidence_payload.get("engine") != rec.source:
            problems.append("authorization evidence capability belongs to a different engine")
        if evidence_payload.get("asset") not in (rec.asset, ""):
            problems.append("authorization evidence capability belongs to a different asset")
        if evidence_payload.get("run_id") not in (rec.exercise_run_id, ""):
            problems.append("authorization evidence capability belongs to a different run")
        if evidence_payload.get("resource") != resource:
            problems.append("authorization evidence capability belongs to a different resource")
        if evidence_payload.get("differential_digest") != attestation.digest(rec.differential or {}):
            problems.append("authorization evidence capability differential does not match")
        if evidence_payload.get("observed_digest") != attestation.digest(rec.observed):
            problems.append("authorization evidence capability observation does not match")
    return problems


def record_problems(finding: Finding) -> list[str]:
    """Every reason the finding's verification record does not hold up (empty = valid)."""
    rec = finding.verification
    if not isinstance(rec, VerificationRecord):
        return ["no verification record (a 'verified' status alone proves nothing)"]
    problems: list[str] = []
    for name in ("claim", "oracle", "source", "asset", "target", "observed"):
        value = getattr(rec, name)
        if not isinstance(value, str) or not value.strip():
            problems.append(f"verification record has an empty {name}")
    if problems:
        return problems
    oracles = claim_oracles(rec.claim)
    if oracles is None:
        problems.append(f"claim {rec.claim!r} has no defined verification oracle")
    elif rec.oracle not in oracles:
        problems.append(f"oracle {rec.oracle!r} cannot support claim {rec.claim!r}")
    if rec.claim in AUTHORIZATION_CLAIMS:
        problems.extend(authorization_differential_problems(rec.claim, rec.differential,
                                                            target=rec.target))
        problems.extend(_authorization_attestation_problems(rec, finding))
    if not is_trusted_source(rec.source):
        problems.append(f"evidence source {rec.source!r} is not trusted")
    if rec.independently_validated is not True:
        problems.append("evidence is not independently validated")
    if rec.strength not in STRENGTHS:
        problems.append(f"unknown verification strength {rec.strength!r}")
    elif (rec.claim in SCANNER_CLAIMS) != (rec.strength == "scanner"):
        problems.append(f"strength {rec.strength!r} does not match claim {rec.claim!r}")
    if rec.asset != finding.target_asset:
        problems.append("verification record belongs to a different asset")
    poc = finding.verified_poc if isinstance(finding.verified_poc, str) else ""
    if not poc.strip():
        problems.append("verified finding has no verified_poc")
    elif rec.binding != _digest(rec.asset, rec.claim, rec.oracle, rec.target, rec.observed,
                                poc.strip(), rec.differential):
        problems.append("verification record does not match the finding's proof (changed after verification?)")
    if not any(same_target(rec.target, c.target) for c in finding.chain) and \
            not same_target(rec.target, finding.target_asset):
        problems.append("evidence target does not match the finding's target")
    return problems


def confirmation_level(finding: Finding) -> str:
    """``none`` | ``scanner`` | ``exposure`` | ``configuration`` | ``exploit`` for a finding, from its record.

    Anything that is not ``verified`` (or is flagged inconclusive), or whose record does
    not hold up, is ``none``. Otherwise the level follows the record's claim: a scanner
    claim is ``scanner``, an exposure claim is ``exposure``, a header/configuration claim is
    ``configuration``, every other claim was reproduced by its own oracle and is ``exploit``. A scanner match is never ``exploit``.
    """
    if not isinstance(finding, Finding) or not finding.is_verified or record_problems(finding):
        return "none"
    claim = finding.verification.claim
    if claim in SCANNER_CLAIMS:
        return "scanner"
    if claim in EXPOSURE_CLAIMS:
        return "exposure"
    if claim in CONFIGURATION_CLAIMS:
        return "configuration"
    return "exploit"


def require_publishable(finding: Finding, run_id: str) -> str:
    """Raise ``TrustError`` unless ``finding`` may be published; return the run id to use.

    A finding with an empty ``exercise_run_id`` takes the publishing gateway's own run
    id (the gateway is what tags all of this run's traffic); a different non-empty id is
    refused rather than overwritten, and a malformed id is refused rather than guessed.
    """
    if not isinstance(finding, Finding):
        raise TrustError(f"cannot publish a {type(finding).__name__}")
    if finding.exploit_status != "verified":
        raise TrustError(
            f"refusing to publish finding {finding.finding_id}: exploit_status "
            f"is {finding.exploit_status!r}, not 'verified'"
        )
    if finding.inconclusive:
        raise TrustError(
            f"refusing to publish finding {finding.finding_id}: it is flagged inconclusive, "
            "which a 'verified' status cannot override"
        )
    problems = record_problems(finding)
    if problems:
        raise TrustError(
            f"refusing to publish finding {finding.finding_id}: not backed by valid "
            f"verification — {'; '.join(problems)}"
        )
    if not valid_run_id(run_id):
        raise TrustError(f"gateway exercise_run_id {run_id!r} is not a valid run id (run-NNNN)")
    own = finding.exercise_run_id
    if own in ("", None):
        return run_id
    if not valid_run_id(own):
        raise TrustError(f"finding {finding.finding_id} has a malformed exercise_run_id {own!r}")
    if own != run_id:
        raise TrustError(
            f"finding {finding.finding_id} belongs to run {own!r}, not this gateway's run {run_id!r}"
        )
    rec = finding.verification
    if rec is not None and rec.claim in AUTHORIZATION_CLAIMS and rec.exercise_run_id:
        if rec.exercise_run_id != run_id:
            raise TrustError(
                f"authorization evidence for {finding.finding_id} belongs to run "
                f"{rec.exercise_run_id!r}, not this gateway's run {run_id!r}"
            )
    return own

