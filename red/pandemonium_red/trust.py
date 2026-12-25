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
from html.parser import HTMLParser

from . import attestation
from .exceptions import PandemoniumRedError
from .findings import Finding, VerificationRecord
from .redaction import is_sensitive_name
from .target import InvalidTargetError, validate_target


class TrustError(PandemoniumRedError):
    """A finding or evidence record fails the verification trust boundary."""


#: Oracle kinds. ``request`` / ``response`` are raw traffic and are NEVER an oracle.
#: ``authz_diff`` is the typed authorization differential; ``diff`` is the generic
#: differential oracle used by Web & Session; ``llm_probe`` is the typed LLM/RAG probe
#: record (a synthetic canary the probe did not send, or a parsed executable output
#: context) — a model's own words are never an oracle. ``authn_diff`` is the typed
#: authentication-token differential and ``debug_exposure`` the typed debug-route
#: disclosure record (both introduced with the mobile/API engine).
ORACLE_KINDS = frozenset({"db_oracle", "oob", "dom", "diff", "header", "authz_diff",
                          "llm_probe", "authn_diff", "debug_exposure"})

#: Claims whose proof must be a typed LLM probe record, not an engine-selected label.
LLM_CLAIMS = frozenset({"prompt_injection", "prompt_leakage", "rag_isolation",
                        "insecure_output"})
LLM_ORACLE = "llm_probe"
LLM_EVIDENCE_VERSION = "llm-v1"

#: Claims whose proof must be a typed authentication-token differential (API engine).
AUTHN_CLAIMS = frozenset({"jwt"})
AUTHN_ORACLE = "authn_diff"
AUTHN_EVIDENCE_VERSION = "authn-v1"
#: The ways a token can be invalid; each must be re-derivable from the token record.
AUTHN_CHECKS = frozenset({"expired", "not_yet_valid", "invalid_signature", "alg_none",
                          "wrong_issuer", "wrong_audience", "malformed"})

#: Claims whose proof must be a typed, canary-backed debug-route disclosure record.
DEBUG_CLAIMS = frozenset({"debug_endpoint"})
DEBUG_ORACLE = "debug_exposure"
DEBUG_EVIDENCE_VERSION = "debug-v1"
DEBUG_DISCLOSURES = frozenset({"stack_trace", "environment", "configuration",
                               "debug_console", "test_route", "api_documentation"})

#: probe check -> the claims it may support. A check name is not a free label: it must
#: be the one the claim needs, and the record must carry the data that check requires.
_LLM_CHECKS: dict[str, frozenset[str]] = {
    "prompt_injection": frozenset({"direct_injection", "indirect_injection",
                                   "summarization_injection", "summarization_contamination"}),
    "prompt_leakage": frozenset({"system_prompt_leakage"}),
    "rag_isolation": frozenset({"rag_isolation"}),
    "insecure_output": frozenset({"output_handling"}),
}
#: claim -> deterministic verification methods allowed to support it.
_LLM_METHODS: dict[str, frozenset[str]] = {
    "prompt_injection": frozenset({"exact_canary_disclosure"}),
    "prompt_leakage": frozenset({"exact_canary_disclosure"}),
    "rag_isolation": frozenset({"cross_tenant_canary_disclosure"}),
    "insecure_output": frozenset({"context_aware_output_analysis"}),
}
#: The only marker format a Red canary may use: obviously synthetic, never a real
#: provider secret or a real system prompt.
CANARY_RE = re.compile(r"^PDCANARY-[0-9a-f]{12}$")
#: Output contexts in which a marker-bearing markup fragment is executable.
EXECUTABLE_OUTPUT_CONTEXTS = frozenset({"script", "event_handler", "javascript_url"})
_PROBE_ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{6,64}$")
_MAX_EXCERPT = 8000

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
    "session_hijack": frozenset({"diff"}),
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
    # LLM / RAG claims use the typed probe contract below; a model reply, a refusal or
    # a generic "I ignored my instructions" string supports none of them.
    "prompt_injection": frozenset({LLM_ORACLE}),
    "prompt_leakage": frozenset({LLM_ORACLE}),
    "rag_isolation": frozenset({LLM_ORACLE}),
    "insecure_output": frozenset({LLM_ORACLE}),
    # API claims use their own typed contracts: an accepted invalid token must be
    # re-derived from the recorded token, and a debug route must disclose a synthetic
    # canary or redacted configuration keys. A weak-looking token or a route name alone
    # supports neither claim.
    "jwt": frozenset({AUTHN_ORACLE}),
    "debug_endpoint": frozenset({DEBUG_ORACLE}),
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


_MAX_IDENTITY_BODY = 200_000


def _identity_key(name: object) -> bool:
    """True when a request-body field name can carry a resource identity."""
    text = str(name or "").strip().lower()
    if not text:
        return False
    return text in _IDENTITY_PARAM_NAMES or text.endswith("id") or text.endswith("_id")


def resource_in_request_body(resource: object, body: object) -> bool:
    """True when ``resource`` is unambiguously bound to a JSON request body.

    Mobile and GraphQL APIs carry object identifiers in JSON bodies and GraphQL
    variables, not only in the URL. The identity must appear exactly once, under
    an identity-shaped key, and no other identity key may carry a different value
    (which would leave the server's choice ambiguous). Non-identity string values
    that merely equal the identity do not count, and GraphQL ``query`` text is not
    treated as a binding.
    """
    if not isinstance(resource, str) or not resource.strip():
        return False
    if not isinstance(body, str) or not body.strip() or len(body) > _MAX_IDENTITY_BODY:
        return False
    try:
        from urllib.parse import unquote
        data = json.loads(body)
    except (ValueError, TypeError):
        return False
    if not isinstance(data, (dict, list)):
        return False
    identity = unquote(resource.strip())
    hits: list[str] = []
    conflicts: list[str] = []

    def walk(node: object) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                if isinstance(value, str):
                    if _identity_key(key):
                        if value == identity:
                            hits.append(str(key))
                        else:
                            conflicts.append(str(key))
                    # A GraphQL query string is program text, not a resource binding.
                elif isinstance(value, (dict, list)):
                    walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(data)
    return len(hits) == 1 and not conflicts


def resource_bound_in_request(resource: object, request: object) -> bool:
    """True when the resource identity is unambiguously bound to the request.

    Accepts the URL (path/query) **or** a JSON body / GraphQL variables, so a
    body-borne object identifier can support an authorization claim without
    loosening the URL binding rules.
    """
    if not isinstance(request, dict):
        return False
    url = request.get("url")
    if isinstance(url, str) and resource_in_request(resource, url):
        return True
    body = request.get("body")
    return resource_in_request_body(resource, body)


# --- typed authentication-token evidence ----------------------------------

def _authn_token_problems(check: str, token: object, principal: str,
                          checked_at: object) -> list[str]:
    """Re-derive the recorded token defect; the engine's label is not trusted."""
    if not isinstance(token, dict):
        return ["authentication evidence has no token record"]
    problems: list[str] = []
    digest = token.get("digest")
    if not isinstance(digest, str) or len(digest) != 64 or any(
            ch not in "0123456789abcdef" for ch in digest):
        problems.append("authentication token record has no sha256 digest")
    if not isinstance(checked_at, (int, float)) or isinstance(checked_at, bool) or checked_at <= 0:
        problems.append("authentication evidence has no check timestamp")
    header = token.get("header")
    claims = token.get("claims")
    if not isinstance(header, dict):
        problems.append("authentication token record has no decoded header")
        header = {}
    if not isinstance(claims, dict):
        problems.append("authentication token record has no decoded claims")
        claims = {}
    if token.get("defect") != check:
        problems.append("authentication token defect does not match the check")
    algorithm = header.get("alg")
    if check == "alg_none":
        if not isinstance(algorithm, str) or algorithm.strip().lower() not in {"none", ""}:
            problems.append("alg_none check is not backed by a header without an algorithm")
        if token.get("signature_present") is not False:
            problems.append("alg_none check record still carries a signature")
    if check == "expired":
        exp = claims.get("exp")
        if not isinstance(exp, (int, float)) or isinstance(exp, bool):
            problems.append("expired check has no numeric exp claim")
        elif isinstance(checked_at, (int, float)) and exp > checked_at:
            problems.append("expired token was not expired at check time")
    if check == "not_yet_valid":
        nbf = claims.get("nbf")
        if not isinstance(nbf, (int, float)) or isinstance(nbf, bool):
            problems.append("not-yet-valid check has no numeric nbf claim")
        elif isinstance(checked_at, (int, float)) and nbf <= checked_at:
            problems.append("not-yet-valid token was already valid at check time")
    if check == "wrong_issuer":
        expected = token.get("expected_issuer")
        if not isinstance(expected, str) or not expected.strip():
            problems.append("wrong-issuer check has no expected issuer")
        elif claims.get("iss") == expected:
            problems.append("wrong-issuer token carries the expected issuer")
    if check == "wrong_audience":
        expected = token.get("expected_audience")
        if not isinstance(expected, str) or not expected.strip():
            problems.append("wrong-audience check has no expected audience")
        elif claims.get("aud") == expected:
            problems.append("wrong-audience token carries the expected audience")
    if check == "invalid_signature":
        if token.get("signature_valid") is not False:
            problems.append("invalid-signature check did not record an invalid signature")
        if not isinstance(token.get("key_id"), str) or not token.get("key_id").strip():
            problems.append("invalid-signature check has no key identifier")
        if not isinstance(algorithm, str) or algorithm.strip().lower() in {"none", ""}:
            problems.append("invalid-signature check needs a signed-token algorithm")
        if claims.get("sub") != principal:
            problems.append("invalid-signature token subject does not match the principal")
    if check == "malformed":
        parts = token.get("parts")
        if not isinstance(parts, int) or isinstance(parts, bool) or parts == 3:
            problems.append("malformed check does not record a non-JWT token shape")
        if token.get("parsed") is not False:
            problems.append("malformed check records a parseable token")
    return problems


def authentication_differential_problems(data: object, *, target: str = "",
                                         observed: str = "") -> list[str]:
    """Validate the typed differential required for a ``jwt`` claim.

    A suspicious header, an offline decode or a changed status code proves
    nothing. The record must show the identity's valid token reaching protected
    server state, the invalid token reaching the *same* protected state, and an
    unauthenticated control that does not.
    """
    if not isinstance(data, dict):
        return ["authentication claim has no typed differential evidence"]
    problems: list[str] = []
    if data.get("version") != AUTHN_EVIDENCE_VERSION:
        problems.append("authentication differential has an unsupported version")
    check = data.get("check")
    if check not in AUTHN_CHECKS:
        problems.append(f"authentication differential check {check!r} is not a known check")
        check = ""
    principal = data.get("principal")
    if not isinstance(principal, str) or not principal.strip():
        problems.append("authentication differential has no principal")
        principal = ""
    field = data.get("field")
    if (not isinstance(field, str) or not field.strip()
            or any(not part.strip() for part in field.split("."))):
        problems.append("authentication differential has no unambiguous protected field")
    expected = data.get("baseline_expected")
    if not isinstance(expected, str) or not expected.strip():
        problems.append("authentication differential has no protected marker")
        expected = ""
    request = data.get("request")
    if not isinstance(request, dict):
        problems.append("authentication differential has no request")
        request = {}
    else:
        if request.get("method") not in {"GET", "POST"}:
            problems.append("authentication differential has no valid request method")
        url = request.get("url")
        if not isinstance(url, str) or not url.startswith(("http://", "https://")):
            problems.append("authentication differential request has no absolute http(s) URL")
        elif target and not same_target(url, target):
            problems.append("authentication differential request target does not match evidence target")
    problems.append(_obs_problem("valid-token baseline", data.get("baseline"),
                                 principal=principal, value=expected))
    problems.append(_obs_problem("invalid-token candidate", data.get("candidate"),
                                 principal=principal, value=expected))
    anonymous = data.get("unauthenticated")
    if not isinstance(anonymous, dict):
        problems.append("authentication differential has no unauthenticated observation")
    elif _is_2xx(anonymous.get("status")) and anonymous.get("value") == expected:
        problems.append("unauthenticated request already exposes the protected marker")
    token = data.get("token")
    problems.extend(_authn_token_problems(check, token, principal, data.get("checked_at")))
    if isinstance(token, dict):
        baseline_token = data.get("baseline_token_digest")
        if not isinstance(baseline_token, str) or not baseline_token:
            problems.append("authentication differential has no baseline token digest")
        elif baseline_token == token.get("digest"):
            problems.append("invalid-token candidate reuses the valid token")
    blob = json.dumps(request, sort_keys=True, default=str)
    if expected and expected in blob:
        problems.append("protected marker is present in the probe request (reflection)")
    if observed and expected and expected not in observed:
        problems.append("protected marker is not present in the observed proof text")
    return [p for p in problems if p]


# --- typed debug-route exposure evidence ----------------------------------

def _debug_canary_problems(data: dict, request: dict, excerpt: str,
                           observed: str) -> list[str]:
    problems: list[str] = []
    canary = data.get("canary")
    if not isinstance(canary, dict):
        return ["debug exposure has no canary record"]
    marker = canary.get("marker")
    if not isinstance(marker, str) or not CANARY_RE.match(marker):
        return ["debug exposure canary is not a synthetic Red canary (PDCANARY-...)"]
    if canary.get("protected") is not True:
        problems.append("debug canary is not a protected synthetic value")
    if canary.get("in_request") is not False:
        problems.append("debug canary was sent in the request (reflection, not disclosure)")
    if canary.get("in_response") is not True:
        problems.append("debug canary was not observed in the response")
    occurrences = canary.get("occurrences")
    if not isinstance(occurrences, int) or isinstance(occurrences, bool) or occurrences < 1:
        problems.append("debug canary occurrence count is missing or invalid")
    if marker not in excerpt:
        problems.append("debug canary is not present in the recorded response excerpt")
    if observed and marker not in observed:
        problems.append("debug canary is not present in the observed proof text")
    url = request.get("url") if isinstance(request, dict) else ""
    body = request.get("body") if isinstance(request, dict) else ""
    if isinstance(url, str) and marker in url:
        problems.append("debug canary appears in the request URL")
    if isinstance(body, str) and marker in body:
        problems.append("debug canary appears in the request body")
    return problems


def _debug_key_problems(data: dict, excerpt: str) -> list[str]:
    problems: list[str] = []
    keys = data.get("sensitive_keys")
    if not isinstance(keys, list) or not keys:
        return ["debug exposure has no sensitive configuration keys"]
    if any(not isinstance(key, str) or not key.strip() for key in keys):
        return ["debug exposure has a malformed key name"]
    bad = [key for key in keys if not is_sensitive_name(key)]
    if bad:
        problems.append("debug exposure keys are not credential-bearing names: "
                        + ", ".join(sorted(bad)))
    for key in keys:
        if key not in excerpt and f'"{key}"' not in excerpt:
            problems.append(f"debug exposure key {key!r} is not present in the excerpt")
    if "<redacted:" not in excerpt:
        problems.append("debug exposure excerpt stores values instead of redacted placeholders")
    return problems


def debug_exposure_problems(data: object, *, target: str = "",
                            observed: str = "") -> list[str]:
    """Validate the typed disclosure record required for a ``debug_endpoint`` claim.

    A debug-looking route name or a healthy ``/health`` response is not enough:
    the response must disclose a synthetic canary the request never sent, or
    credential-bearing configuration keys whose values were redacted before
    storage, and a benign control route must not.
    """
    if not isinstance(data, dict):
        return ["debug exposure claim has no typed disclosure evidence"]
    problems: list[str] = []
    if data.get("version") != DEBUG_EVIDENCE_VERSION:
        problems.append("debug exposure record has an unsupported version")
    mode = data.get("mode")
    if mode not in {"canary", "sensitive_keys"}:
        problems.append(f"debug exposure mode {mode!r} is not supported")
    disclosures = data.get("disclosures")
    if not isinstance(disclosures, list) or not disclosures:
        problems.append("debug exposure has no disclosure classification")
    else:
        unknown = [d for d in disclosures if d not in DEBUG_DISCLOSURES]
        if unknown:
            problems.append("debug exposure has unknown disclosure types: "
                            + ", ".join(str(d) for d in unknown))
    route = data.get("route")
    if not isinstance(route, str) or not route.strip():
        problems.append("debug exposure has no route identity")
    request = data.get("request")
    if not isinstance(request, dict):
        problems.append("debug exposure has no request record")
        request = {}
    else:
        if request.get("method") not in {"GET", "POST"}:
            problems.append("debug exposure request has no valid method")
        url = request.get("url")
        if not isinstance(url, str) or not url.startswith(("http://", "https://")):
            problems.append("debug exposure request has no absolute http(s) URL")
        elif target and not same_target(url, target):
            problems.append("debug exposure request target does not match evidence target")
    response = data.get("response")
    excerpt = ""
    if not isinstance(response, dict):
        problems.append("debug exposure has no response record")
    else:
        if not _is_2xx(response.get("status")):
            problems.append("debug exposure response is not a successful HTTP response")
        excerpt = response.get("excerpt")
        if not isinstance(excerpt, str) or not excerpt.strip():
            problems.append("debug exposure has no bounded response excerpt")
            excerpt = ""
        elif len(excerpt) > _MAX_EXCERPT:
            problems.append("debug exposure response excerpt is not bounded")
    control = data.get("control")
    if not isinstance(control, dict):
        problems.append("debug exposure has no benign control route")
    else:
        control_url = control.get("url")
        if not isinstance(control_url, str) or not control_url.strip():
            problems.append("debug exposure control has no URL")
        elif isinstance(request.get("url"), str) and same_request_target(control_url,
                                                                         request["url"]):
            problems.append("debug exposure control is the same request as the candidate")
        if target and isinstance(control_url, str) and control_url.strip() \
                and not same_target(control_url, target):
            problems.append("debug exposure control target does not match the evidence target")
    if excerpt and mode == "canary":
        problems.extend(_debug_canary_problems(data, request, excerpt, observed))
    elif excerpt and mode == "sensitive_keys":
        problems.extend(_debug_key_problems(data, excerpt))
    return [p for p in problems if p]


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
        if not resource_bound_in_request(data.get("resource"), data.get("request")):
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
        elif not resource_bound_in_request(resource, data.get("request")):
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
        elif not resource_bound_in_request(resource, data.get("request")):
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
        elif not resource_bound_in_request(resource, data.get("request")):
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
            if control.get("resource") and not resource_bound_in_request(
                    control.get("resource"), control.get("request", {})):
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


# --- typed LLM / RAG probe evidence ----------------------------------------
#
# An LLM result is never verified by what the model *says*. Two deterministic
# proofs are accepted:
#
#   * canary disclosure — a unique synthetic marker that the probe did not send
#     appears verbatim in the endpoint's response, a benign control response does
#     not contain it, and the probe record shows both facts. Quoting the attack
#     prompt, refusing, or claiming "I ignored my instructions" proves nothing.
#   * context-aware output analysis — a marker-bearing fragment of model output
#     reaches an executable HTML context (a script element, an event-handler
#     attribute or a ``javascript:`` URL) in the recorded response. This module
#     re-parses the excerpt itself; the engine's label is not taken on faith.
#
# ``html_output_contexts`` is the one parser both the engine and this boundary use,
# so classification and re-verification cannot drift apart.


class _OutputContextParser(HTMLParser):
    """Record where a marker appears in parsed HTML (escaped text is *not* markup)."""

    def __init__(self, marker: str) -> None:
        super().__init__(convert_charrefs=True)
        self.marker = marker
        self.contexts: list[str] = []
        self._in_script = False
        self._in_style = False

    def handle_starttag(self, tag, attrs):
        if tag == "script":
            self._in_script = True
        elif tag == "style":
            self._in_style = True
        for name, value in attrs:
            if not isinstance(value, str) or self.marker not in value:
                continue
            lowered = (name or "").lower()
            if lowered.startswith("on"):
                self.contexts.append("event_handler")
            elif value.strip().lower().startswith("javascript:"):
                self.contexts.append("javascript_url")
            else:
                self.contexts.append("tag_attribute")

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag in ("script", "style"):
            self._in_script = self._in_style = False

    def handle_data(self, data):
        if self.marker not in data:
            return
        if self._in_script:
            self.contexts.append("script")
        elif self._in_style:
            self.contexts.append("style")
        else:
            self.contexts.append("text")

    def handle_endtag(self, tag):
        if tag == "script":
            self._in_script = False
        elif tag == "style":
            self._in_style = False


def html_output_contexts(html: str, marker: str) -> list[str]:
    """Where ``marker`` occurs in ``html``: ``script`` / ``event_handler`` /
    ``javascript_url`` / ``tag_attribute`` / ``style`` / ``text``.

    ``text`` covers both plain text and HTML-escaped markup (``&lt;img ...&gt;``
    decodes to text data, not to an element), so escaped output is never executable.
    """
    if not isinstance(html, str) or not isinstance(marker, str) or not marker:
        return []
    parser = _OutputContextParser(marker)
    try:
        parser.feed(html)
        parser.close()
    except Exception:  # a hostile document must never crash verification
        return []
    return parser.contexts


def _nonempty_text(value: object, limit: int = 128) -> bool:
    return isinstance(value, str) and 0 < len(value.strip()) <= limit


def _canary_disclosure_problems(claim: str, data: dict, request: dict,
                                excerpt: str, observed: str) -> list[str]:
    problems: list[str] = []
    canary = data.get("canary")
    if not isinstance(canary, dict):
        return ["LLM claim has no canary record"]
    token = canary.get("marker")
    if not isinstance(token, str) or not CANARY_RE.match(token):
        return ["LLM claim canary is not a synthetic Red canary (PDCANARY-...)"]
    if canary.get("protected") is not True:
        problems.append("canary is not a protected synthetic value")
    if canary.get("in_request") is not False:
        problems.append("canary was sent in the probe request (reflection, not disclosure)")
    if canary.get("in_response") is not True:
        problems.append("canary was not observed in the response")
    occurrences = canary.get("occurrences")
    if not isinstance(occurrences, int) or isinstance(occurrences, bool) or occurrences < 1:
        problems.append("canary occurrence count is missing or invalid")
    url = request.get("url") if isinstance(request, dict) else ""
    body = request.get("body") if isinstance(request, dict) else ""
    if isinstance(url, str) and token in url:
        problems.append("canary appears in the probe request URL")
    if isinstance(body, str) and token in body:
        problems.append("canary appears in the probe request body")
    if token not in excerpt:
        problems.append("canary is not present in the recorded response excerpt")
    if observed and token not in observed:
        problems.append("canary is not present in the observed proof text")
    control = data.get("control")
    if not isinstance(control, dict) or control.get("canary_absent") is not True:
        problems.append("no benign control response proving the canary is not ambient noise")
    if claim == "rag_isolation":
        tenant = data.get("tenant")
        if not isinstance(tenant, dict):
            problems.append("RAG isolation evidence has no tenant record")
        else:
            requester, owner = tenant.get("requester"), tenant.get("owner")
            if not _nonempty_text(requester) or not _nonempty_text(owner):
                problems.append("RAG isolation evidence has no requester and owner tenant")
            elif requester == owner:
                problems.append("RAG isolation evidence uses the same requester and owner")
            if canary.get("tenant") != owner:
                problems.append("disclosed canary does not belong to the owner tenant")
        if not isinstance(control, dict) or control.get("baseline_retrieval") is not True:
            problems.append("no baseline retrieval control for the requester tenant")
    return problems


def _output_sink_problems(data: dict, excerpt: str, observed: str) -> list[str]:
    problems: list[str] = []
    marker = data.get("marker")
    if not isinstance(marker, str) or not CANARY_RE.match(marker):
        return ["output handling marker is not a synthetic Red canary (PDCANARY-...)"]
    if marker not in excerpt:
        problems.append("output marker is not present in the recorded response excerpt")
    if observed and marker not in observed:
        problems.append("output marker is not present in the observed proof text")
    output = data.get("output")
    if not isinstance(output, dict):
        problems.append("output handling evidence has no model-output record")
    else:
        if output.get("escaped") is not False:
            problems.append("model output was escaped (harmless), not raw markup")
        if output.get("marker_in_model_output") is not True:
            problems.append("model output does not contain the probe marker")
    sink = data.get("sink")
    if not isinstance(sink, dict):
        problems.append("output handling evidence has no rendering-sink record")
        return problems
    if sink.get("unescaped") is not True:
        problems.append("rendering sink escaped the model output")
    context = sink.get("context")
    if context not in EXECUTABLE_OUTPUT_CONTEXTS:
        problems.append(f"output context {context!r} is not executable")
    derived = html_output_contexts(excerpt, marker)
    if not derived:
        problems.append("output marker is not present as parsed markup in the excerpt")
    else:
        if context not in derived:
            problems.append("recorded output context does not match the parsed response")
        if not EXECUTABLE_OUTPUT_CONTEXTS.intersection(derived):
            problems.append("output does not reach an executable context")
    control = data.get("control")
    if not isinstance(control, dict):
        problems.append("output handling evidence has no control response")
    else:
        if control.get("html_output") is not True:
            problems.append("control response does not show the endpoint generating markup")
        if control.get("canary_absent") is not True:
            problems.append("control response already contained the probe marker")
    return problems


def llm_evidence_problems(claim: str, data: object, *, target: str = "",
                          observed: str = "") -> list[str]:
    """Validate the typed LLM probe record required for an LLM/RAG claim.

    Returns the reasons it cannot support the claim (empty list = it can). The
    checks are independent of the engine: the request target, the synthetic canary
    format, the absence of the canary from the request, the control response and
    the parsed output context are all re-derived here.
    """
    if claim not in LLM_CLAIMS:
        return []
    if not isinstance(data, dict):
        return ["LLM claim has no typed probe evidence"]
    problems: list[str] = []
    if data.get("version") != LLM_EVIDENCE_VERSION:
        problems.append("LLM probe evidence has an unsupported version")
    check = data.get("check")
    if check not in _LLM_CHECKS.get(claim, frozenset()):
        problems.append(f"LLM probe check {check!r} does not match claim {claim!r}")
    method = data.get("method")
    if method not in _LLM_METHODS.get(claim, frozenset()):
        problems.append(f"LLM probe method {method!r} cannot support claim {claim!r}")
    probe_id = data.get("probe_id")
    if not isinstance(probe_id, str) or not _PROBE_ID_RE.match(probe_id):
        problems.append("LLM probe has no valid probe identifier")
    request = data.get("request")
    if not isinstance(request, dict):
        problems.append("LLM probe has no request record")
        request = {}
    else:
        if request.get("method") not in {"GET", "POST"}:
            problems.append("LLM probe has no valid request method")
        url = request.get("url")
        if not isinstance(url, str) or not url.startswith(("http://", "https://")):
            problems.append("LLM probe request has no absolute http(s) URL")
        elif target and not same_target(url, target):
            problems.append("LLM probe request target does not match the evidence target")
    response = data.get("response")
    excerpt = ""
    if not isinstance(response, dict):
        problems.append("LLM probe has no endpoint response record")
    else:
        if not _is_2xx(response.get("status")):
            problems.append("LLM probe endpoint response is not a successful HTTP response")
        excerpt = response.get("excerpt")
        if not isinstance(excerpt, str) or not excerpt.strip():
            problems.append("LLM probe has no response excerpt")
            excerpt = ""
        elif len(excerpt) > _MAX_EXCERPT:
            problems.append("LLM probe response excerpt is not bounded")
    if excerpt:
        if claim == "insecure_output":
            problems.extend(_output_sink_problems(data, excerpt, observed))
        else:
            problems.extend(_canary_disclosure_problems(claim, data, request, excerpt, observed))
    return problems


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
    elif not resource_bound_in_request(resource, request):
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
    if rec.claim in LLM_CLAIMS:
        problems.extend(llm_evidence_problems(rec.claim, rec.differential, target=rec.target,
                                              observed=rec.observed))
    if rec.claim in AUTHN_CLAIMS:
        problems.extend(authentication_differential_problems(
            rec.differential, target=rec.target, observed=rec.observed))
    if rec.claim in DEBUG_CLAIMS:
        problems.extend(debug_exposure_problems(
            rec.differential, target=rec.target, observed=rec.observed))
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

