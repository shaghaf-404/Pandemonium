"""The verification trust boundary: what may count as proof of a vulnerability claim.

Three rules, enforced here and used by the verifiers, the engine evidence adapter
and ``Gateway.publish_finding``:

1. **Verification is claim-specific.** Each vulnerability claim (``CLAIM_ORACLES``)
   lists the oracles that can support it. A scanner severity, an HTTP response, a
   non-empty evidence list or a generic "success" message supports none of them.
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
import re

from .exceptions import PandemoniumRedError
from .findings import Finding, VerificationRecord
from .target import InvalidTargetError, validate_target


class TrustError(PandemoniumRedError):
    """A finding or evidence record fails the verification trust boundary."""


#: Oracle kinds. ``request`` / ``response`` are raw traffic and are NEVER an oracle.
ORACLE_KINDS = frozenset({"db_oracle", "oob", "dom", "diff", "header"})

#: claim -> oracles that can independently support it.
#:  * open_service / known_vulnerability are the two claims the built-in verifiers make.
#:    "known_vulnerability" is a scanner template match (strength "scanner"); it can
#:    support only that claim, never an exploit-class claim such as sqli or xss.
#:  * Engine categories map to the evidence kinds already defined in ``engines.base``
#:    (db_oracle | oob | dom | diff | header). Authorization claims use a controlled
#:    differential (``diff``); categories without an entry (prompt_injection,
#:    prompt_leakage, rag_isolation, insecure_output, jwt, graphql, debug_endpoint)
#:    cannot be verified by the adapter.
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
    "idor": frozenset({"diff"}),
    "bola": frozenset({"diff"}),
    "broken_object_auth": frozenset({"diff"}),
    "privilege_escalation": frozenset({"diff"}),
    "parameter_tampering": frozenset({"diff"}),
    "workflow": frozenset({"diff"}),
}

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


# --- the record -------------------------------------------------------------

def _digest(asset: str, claim: str, oracle: str, target: str, observed: str, poc: str) -> str:
    blob = "\x1f".join([asset, claim, oracle, target, observed, poc]).encode("utf-8", "replace")
    return hashlib.sha256(blob).hexdigest()


def make_record(*, claim: str, oracle: str, source: str, asset: str, target: str,
                observed: str, poc: str, independently_validated: bool,
                strength: str = "oracle") -> VerificationRecord:
    """Build a record bound to the asset and the proof text it supports."""
    observed = (observed or "").strip()[:_MAX_TEXT]
    return VerificationRecord(
        claim=claim, oracle=oracle, source=source, asset=asset, target=target,
        observed=observed, independently_validated=bool(independently_validated),
        strength=strength, binding=_digest(asset, claim, oracle, target, observed, poc.strip()),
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
    oracles = CLAIM_ORACLES.get(rec.claim)
    if oracles is None:
        problems.append(f"claim {rec.claim!r} has no defined verification oracle")
    elif rec.oracle not in oracles:
        problems.append(f"oracle {rec.oracle!r} cannot support claim {rec.claim!r}")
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
    elif rec.binding != _digest(rec.asset, rec.claim, rec.oracle, rec.target, rec.observed, poc.strip()):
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

