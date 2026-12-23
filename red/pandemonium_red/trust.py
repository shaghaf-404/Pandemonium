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
        if data.get("resource") == data.get("own_resource"):
            problems.append("authorization differential uses the same target and own resource")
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
        elif control.get("control_user") == data.get("principal"):
            problems.append("workflow control must use a distinct principal")
    return [p for p in problems if p]


# --- the record -------------------------------------------------------------

def _digest(asset: str, claim: str, oracle: str, target: str, observed: str, poc: str,
            differential: dict | None = None) -> str:
    typed = json.dumps(differential or {}, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    blob = "\x1f".join([asset, claim, oracle, target, observed, poc, typed]).encode("utf-8", "replace")
    return hashlib.sha256(blob).hexdigest()


def make_record(*, claim: str, oracle: str, source: str, asset: str, target: str,
                observed: str, poc: str, independently_validated: bool,
                strength: str = "oracle", differential: dict | None = None) -> VerificationRecord:
    """Build a record bound to the asset and the proof text it supports."""
    observed = (observed or "").strip()[:_MAX_TEXT]
    return VerificationRecord(
        claim=claim, oracle=oracle, source=source, asset=asset, target=target,
        observed=observed, independently_validated=bool(independently_validated),
        strength=strength, binding=_digest(asset, claim, oracle, target, observed, poc.strip(), differential),
        differential=differential,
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
    return own

