"""Mobile backend & API traffic analyzer (SRS M02-05).

The engine ingests an API description (OpenAPI 3.x JSON or YAML) and/or captured
mobile REST/GraphQL traffic (HAR or JSON records), builds one normalized endpoint
inventory, and then tests that inventory through the shared :class:`HttpClient`
(allowlist, DNS pinning, budget, timeouts, response limits).

Four independent checks run on top of the inventory:

* **BOLA / broken object-level authorization** — two controlled identities, each
  with a known object; the attacker's own object, the owner's object as the owner,
  an anonymous request and the owner's object as the attacker are compared. Only a
  response that carries the owner's *server-side* marker verifies; a changed status
  code or a reflected identifier never does. Identifiers may sit in the path, the
  query string, a JSON body or GraphQL variables.
* **JWT / bearer validation** — a synthetic valid token reaches protected server
  state, a token with exactly one deliberate defect (expired, not-yet-valid,
  alg=none, wrong issuer, wrong audience, invalid signature, malformed) reaches the
  same state, and an unauthenticated control does not. Offline decoding or a
  suspicious header is never a finding by itself.
* **Exposed debug routes** — only explicitly configured or already-discovered
  routes are requested (no brute forcing). A route verifies only when it discloses
  a synthetic canary the request never sent, or credential-bearing configuration
  keys whose values are redacted before storage; a healthy health endpoint does not.
* **GraphQL** — operation/variable extraction, variable-borne object identifiers,
  authorization-sensitive mutations (vertical differential) and opt-in
  introspection. Introspection being enabled is reported as information, never as a
  vulnerability, and introspection being disabled is never treated as proof of
  security.

Imported documents, captured traffic and endpoint responses are untrusted data.
Nothing in them can change scope, policy or execution controls: the allowlist,
budget and probe configuration are the only authority. Secrets are redacted at
ingestion and again at serialization; raw tokens are never stored.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import http.client as http_client
import json
import re
import secrets
import time
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import (parse_qsl, unquote, unquote_plus, urlencode, urljoin,
                          urlsplit, urlunsplit)

from .. import attestation
from ..exceptions import PandemoniumRedError
from ..redaction import (is_sensitive_name, normalize_sensitive_names, redact,
                         redact_structure, sanitize_diagnostic)
from ..trust import (AUTHN_EVIDENCE_VERSION, AUTHN_ORACLE, AUTHORIZATION_ORACLE,
                     DEBUG_EVIDENCE_VERSION, DEBUG_ORACLE,
                     authentication_differential_problems,
                     authorization_differential_problems, debug_exposure_problems,
                     resource_identity_problems, resource_in_request_body,
                     same_request_target, same_target)
from .access_control import (
    _check_cookie_pair, _check_sensitive_fields, _error_response,
    _json_object, _merge_cookie_maps, _method, _now, _ok, _parse_cookie_header,
    _render, _required, _response_field, _validate_field_path, _validate_url,
    _with_params,
)
from .base import Hypothesis, TestEngine, TestResult, TestStatus, VulnCategory, new_test_id
from .budget import BudgetExceeded
from .http import HttpClient, HttpPolicyError, Response
from .session import AuthContext, SessionManager, SyntheticAccount

__all__ = [
    "ApiInputError",
    "ApiEngineError",
    "ApiEndpoint",
    "ApiObjectProbe",
    "ApiRoleProbe",
    "CapturedRequest",
    "DebugProbe",
    "JWTProbe",
    "MobileApiConfig",
    "MobileApiEngine",
    "OpenAPIOperation",
    "OpenAPISpec",
    "build_inventory",
    "load_openapi_file",
    "load_traffic_file",
    "parse_openapi",
    "parse_traffic",
]

# --- limits (untrusted input) ---------------------------------------------

_MAX_SPEC_BYTES = 2_000_000
_MAX_TRAFFIC_BYTES = 5_000_000
_MAX_OPERATIONS = 500
_MAX_RECORDS = 2_000
_MAX_ENDPOINTS = 400
_MAX_HYPOTHESES = 60
_MAX_BODY_RECORD = 4_000
_MAX_EXCERPT = 2_000
_MAX_CLAIMS = 40
_SAFE_METHODS = frozenset({"GET", "POST"})
_HTTP_METHODS = ("get", "post", "put", "patch", "delete", "head", "options")
_REQUEST_ERRORS = (PandemoniumRedError, HttpPolicyError, OSError,
                   http_client.HTTPException, ValueError, KeyError)

_DEBUG_PATH_HINTS = ("debug", "actuator", "__debug__", "phpinfo", "console", "env",
                     "config", "swagger", "openapi.json", "swagger-ui", "metrics",
                     "dev", "test", "graphiql", "health")
_HEALTH_HINTS = ("health", "healthz", "livez", "readyz", "ping")
_DOC_HINTS = ("swagger", "openapi", "docs", "graphiql")
_TEST_HINTS = ("test", "dev", "__debug__")

_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*")
_BEARER_RE = re.compile(r"(?i)^\s*bearer\s+(\S+)\s*$")
_ID_SEGMENT_RE = re.compile(r"^(?=.*\d)[A-Za-z0-9._~-]{1,64}$")
_GRAPHQL_OP_RE = re.compile(r"^\s*(query|mutation|subscription)\s*([A-Za-z0-9_]*)")


class ApiInputError(PandemoniumRedError):
    """A supplied API description or traffic capture could not be ingested safely."""


class ApiEngineError(PandemoniumRedError):
    """A configured API probe could not be used safely."""


# --- ingestion models ------------------------------------------------------

@dataclass(frozen=True)
class OpenAPIOperation:
    """One operation extracted from an OpenAPI 3.x document."""

    method: str
    path: str
    operation_id: str = ""
    path_params: tuple = ()
    query_params: tuple = ()
    header_params: tuple = ()
    cookie_params: tuple = ()
    body_fields: tuple = ()
    response_fields: tuple = ()
    security: tuple = ()          # security requirement names
    tags: tuple = ()
    summary: str = ""
    description: str = ""


@dataclass(frozen=True)
class OpenAPISpec:
    """A parsed OpenAPI document plus what could not be resolved."""

    title: str = ""
    version: str = ""
    servers: tuple = ()
    operations: tuple = ()
    security_schemes: dict = field(default_factory=dict)
    bearer_schemes: tuple = ()
    warnings: tuple = ()
    label: str = ""

    def documented(self, method: str, path: str) -> OpenAPIOperation | None:
        for op in self.operations:
            if op.method.upper() == method.upper() and op.path == path:
                return op
        return None


@dataclass(frozen=True)
class CapturedRequest:
    """One redacted request/response record from captured mobile traffic."""

    method: str
    url: str
    headers: dict = field(default_factory=dict)
    body: str = ""
    status: int = 0
    response_headers: dict = field(default_factory=dict)
    response_body: str = ""
    auth_scheme: str = "none"
    query_params: tuple = ()
    body_params: tuple = ()
    object_ids: tuple = ()
    graphql: dict | None = None
    source: str = ""
    warnings: tuple = ()
    #: Where token material appeared in the capture (computed before redaction).
    leak_indicators: tuple = ()


@dataclass
class ApiEndpoint:
    """One normalized inventory entry (deduplicated across sources)."""

    method: str
    path: str                 # normalized path template, leading '/'
    base_url: str
    params: tuple = ()
    auth: str = "unknown"     # bearer | cookie | api_key | basic | none | unknown
    auth_contexts: tuple = ()
    kind: str = "rest"        # rest | graphql
    documented: bool | None = None
    sources: tuple = ()
    operation_id: str = ""
    tags: tuple = ()
    security: tuple = ()
    graphql_operation: str = ""
    graphql_operations: tuple = ()
    object_params: tuple = ()

    @property
    def key(self) -> tuple:
        # GraphQL operations share one endpoint: merging them keeps the operation
        # inventory on a single documented entry.
        return (self.method.upper(), self.path, self.kind)

    @property
    def url(self) -> str:
        return urljoin(self.base_url.rstrip("/") + "/", self.path.lstrip("/"))


@dataclass(frozen=True)
class ApiObjectProbe:
    """Cross-user object access where the object identifier can live anywhere."""

    name: str
    endpoint: str                          # absolute URL (may contain {object_id})
    owner: str
    attacker: str
    object_id: str
    own_object_id: str
    location: str = "path"                 # path | query | json | graphql
    param: str = "object_id"
    owner_field: str = "owner"
    own_marker: str = ""
    method: str = "GET"
    query: str = ""                        # GraphQL document for location="graphql"
    data: dict = field(default_factory=dict)
    headers: dict = field(default_factory=dict)
    cookies: dict = field(default_factory=dict)
    public: bool = False
    category: VulnCategory = VulnCategory.BOLA
    cwe: str = "CWE-639"


@dataclass(frozen=True)
class ApiRoleProbe:
    """A low-privilege identity attempting a role-restricted API operation."""

    name: str
    endpoint: str
    low_user: str
    admin_user: str
    marker_field: str
    required_marker: str
    method: str = "POST"
    query: str = ""                        # GraphQL mutation document
    variables: dict = field(default_factory=dict)
    data: dict = field(default_factory=dict)
    headers: dict = field(default_factory=dict)
    cookies: dict = field(default_factory=dict)
    cwe: str = "CWE-862"


@dataclass(frozen=True)
class JWTProbe:
    """One protected endpoint and the synthetic identities/keys used to test it."""

    name: str
    endpoint: str
    user: str
    protected_field: str = "canary"
    checks: tuple = ("alg_none", "expired", "invalid_signature", "wrong_issuer",
                     "wrong_audience", "not_yet_valid", "malformed")
    method: str = "GET"
    data: dict = field(default_factory=dict)
    headers: dict = field(default_factory=dict)
    cookies: dict = field(default_factory=dict)
    expected_issuer: str = ""
    expected_audience: str = ""
    expected_value: str = ""
    signing_key: str = ""                 # synthetic HS256 key, lab fixtures only
    algorithm: str = "HS256"
    allow_token_mutation: bool = False    # explicit opt-in; never for real accounts
    cwe: str = "CWE-347"


@dataclass(frozen=True)
class DebugProbe:
    """One explicitly approved debug/development route (never brute-forced)."""

    name: str
    url: str
    control_url: str = ""
    method: str = "GET"
    canary: str = ""
    headers: dict = field(default_factory=dict)
    cookies: dict = field(default_factory=dict)
    user: str = ""
    required_disclosures: tuple = ()
    cwe: str = "CWE-489"


@dataclass
class MobileApiConfig:
    """Operator-supplied ingestion sources, identities and API probes."""

    openapi: list = field(default_factory=list)     # dicts, files or documents
    traffic: list = field(default_factory=list)     # dicts, files or documents
    graphql_endpoints: list = field(default_factory=list)
    base_url: str = ""
    login_url: str = ""
    login_as_json: bool = True
    user_field: str = "username"
    pass_field: str = "password"
    token_field: str = "token"
    accounts: list = field(default_factory=list)
    objects: list = field(default_factory=list)
    roles: list = field(default_factory=list)
    jwt: list = field(default_factory=list)
    debug: list = field(default_factory=list)
    #: Extra explicitly approved debug URLs (absolute) beyond configured probes.
    debug_paths: list = field(default_factory=list)
    control_url: str = ""
    #: Synthetic canary the lab fixture returns from a debug route. Never a secret.
    debug_canary: str = ""
    introspection: bool = False
    introspection_endpoint: str = ""
    max_records: int = _MAX_RECORDS
    max_endpoints: int = _MAX_ENDPOINTS
    sensitive_fields: tuple = ()

    @property
    def configured(self) -> bool:
        return bool(self.openapi or self.traffic or self.graphql_endpoints
                    or self.objects or self.roles or self.jwt or self.debug
                    or self.debug_paths or self.introspection)

    def validated(self, *, strict: bool = False) -> "MobileApiConfig":
        """Reject contradictory identities and malformed probes before network use."""
        names = {a.username for a in self.accounts}
        _check_sensitive_fields(self.sensitive_fields)
        for account in self.accounts:
            if not str(account.username or "").strip():
                raise ValueError("account username must not be empty")
        if (self.objects or self.roles or self.jwt) and not names:
            raise ValueError("API authorization/token probes require configured accounts")
        for probe in self.objects:
            for name in (probe.owner, probe.attacker):
                if name not in names:
                    raise ValueError(f"object probe references unknown principal {name!r}")
            if probe.location not in {"path", "query", "json", "graphql"}:
                raise ValueError(f"object probe {probe.name!r} has an unsupported location")
            if probe.location == "path" and "{object_id}" not in probe.endpoint:
                raise ValueError("path object probe endpoint must contain {object_id}")
            if probe.location == "graphql" and not probe.query.strip():
                raise ValueError("graphql object probe requires a query document")
            if probe.location in {"json", "graphql"} and probe.method.upper() != "POST":
                raise ValueError("body-borne object probes must use POST")
            if probe.method.upper() not in _SAFE_METHODS:
                raise ValueError("object probes only support GET and POST")
        for probe in self.roles:
            for name in (probe.low_user, probe.admin_user):
                if name not in names:
                    raise ValueError(f"role probe references unknown principal {name!r}")
            if probe.low_user == probe.admin_user:
                raise ValueError("role probe needs distinct low_user and admin_user")
            if probe.method.upper() not in _SAFE_METHODS:
                raise ValueError("role probes only support GET and POST")
        for probe in self.jwt:
            if probe.user not in names:
                raise ValueError(f"JWT probe references unknown principal {probe.user!r}")
            unknown = [c for c in probe.checks if c not in _JWT_CHECKS]
            if unknown:
                raise ValueError("JWT probe has unsupported checks: " + ", ".join(unknown))
            if probe.method.upper() not in _SAFE_METHODS:
                raise ValueError("JWT probes only support GET and POST")
            if strict and probe.checks and not probe.allow_token_mutation:
                raise ValueError(
                    f"JWT probe {probe.name!r} would mutate a token; set "
                    "\"allow_token_mutation\": true for a synthetic lab target")
            if strict and probe.checks and not (probe.expected_issuer
                                                or probe.expected_audience
                                                or probe.signing_key):
                raise ValueError(
                    "JWT probe needs a synthetic signing key and/or expected "
                    "issuer/audience before token mutation")
        for probe in self.debug:
            if probe.user and probe.user not in names:
                raise ValueError(f"debug probe references unknown principal {probe.user!r}")
            if probe.method.upper() not in _SAFE_METHODS:
                raise ValueError("debug probes only support GET and POST")
            unknown = [d for d in probe.required_disclosures if d not in _DEBUG_DISCLOSURES]
            if unknown:
                raise ValueError("debug probe has unknown disclosures: "
                                 + ", ".join(unknown))
        for url in self.debug_paths:
            _probe_endpoint(url, "debug path")
        if self.introspection_endpoint:
            _relative_or_absolute(self.introspection_endpoint, "introspection endpoint")
        return self

    @classmethod
    def from_dict(cls, data: dict) -> "MobileApiConfig":
        """Load an operator-supplied M02-05 JSON config (synthetic lab data only)."""
        if not isinstance(data, dict):
            raise ValueError("API config must be a JSON object")
        openapi = data.get("openapi", data.get("openapi_specs", data.get("specs", [])))
        if isinstance(openapi, (str, dict)):
            openapi = [openapi]
        traffic = data.get("traffic", data.get("captured_traffic", []))
        if isinstance(traffic, (str, dict)):
            traffic = [traffic]
        graphql = data.get("graphql_endpoints", [])
        if isinstance(graphql, str):
            graphql = [graphql]
        for value, flag in ((openapi, "openapi"), (traffic, "traffic"),
                            (graphql, "graphql_endpoints")):
            if not isinstance(value, list):
                raise ValueError(f"API config {flag} must be a list")

        accounts = []
        for item in data.get("accounts", []) or []:
            if not isinstance(item, dict) or not item.get("username"):
                raise ValueError("each account needs a username")
            username = str(item["username"]).strip()
            if any(a.username == username for a in accounts):
                raise ValueError(f"duplicate account username {username!r}")
            accounts.append(SyntheticAccount(
                username=username, password=str(item.get("password", "")),
                role=str(item.get("role", "user")),
                owns=[str(v) for v in item.get("owns", []) or []],
                token=str(item["token"]) if item.get("token") else None,
                cookies={str(k): str(v) for k, v in (item.get("cookies") or {}).items()},
            ))

        def _headers(item: dict) -> dict:
            return {str(k): str(v) for k, v in (item.get("headers") or {}).items()}

        def _cookies(item: dict) -> dict:
            return {str(k): str(v) for k, v in (item.get("cookies") or {}).items()}

        objects = []
        for item in data.get("objects", []) or []:
            if not isinstance(item, dict):
                raise ValueError("object probe must be an object")
            endpoint = _probe_endpoint(item.get("endpoint") or item.get("template"),
                                       "object probe endpoint")
            category = str(item.get("category", "bola")).strip().lower()
            if category not in {"bola", "idor", "broken_object_auth"}:
                raise ValueError(f"object probe category {category!r} is not supported")
            location = str(item.get("location", "path")).strip().lower()
            objects.append(ApiObjectProbe(
                name=str(item.get("name", "object")), endpoint=endpoint,
                owner=_required(item, "owner", "object probe"),
                attacker=_required(item, "attacker", "object probe"),
                object_id=_required(item, "object_id", "object probe"),
                own_object_id=_required(item, "own_object_id", "object probe"),
                location=location,
                param=_validate_field_path(str(item.get("param", "object_id")),
                                           "object probe param"),
                owner_field=_validate_field_path(str(item.get("owner_field", "owner")),
                                                 "object probe owner_field"),
                own_marker=str(item.get("own_marker", "")),
                method=_method(item.get("method"),
                               "POST" if location in {"json", "graphql"} else "GET"),
                query=str(item.get("query", "")),
                data={str(k): str(v) for k, v in (item.get("data") or {}).items()},
                headers=_headers(item), cookies=_cookies(item),
                public=bool(item.get("public", False)),
                category=VulnCategory(category),
                cwe=str(item.get("cwe", "CWE-639")),
            ))

        roles = []
        for item in data.get("roles", []) or []:
            if not isinstance(item, dict):
                raise ValueError("role probe must be an object")
            roles.append(ApiRoleProbe(
                name=str(item.get("name", "role")),
                endpoint=_probe_endpoint(_required(item, "endpoint", "role probe"),
                                         "role probe endpoint"),
                low_user=_required(item, "low_user", "role probe"),
                admin_user=_required(item, "admin_user", "role probe"),
                marker_field=_validate_field_path(
                    _required(item, "marker_field", "role probe"),
                    "role probe marker_field"),
                required_marker=_required({"v": item.get("required_marker", "admin")},
                                          "v", "role probe"),
                method=_method(item.get("method"), "POST"),
                query=str(item.get("query", "")),
                variables={str(k): str(v) for k, v in (item.get("variables") or {}).items()},
                data={str(k): str(v) for k, v in (item.get("data") or {}).items()},
                headers=_headers(item), cookies=_cookies(item),
                cwe=str(item.get("cwe", "CWE-862")),
            ))

        jwt = []
        for item in data.get("jwt", []) or []:
            if not isinstance(item, dict):
                raise ValueError("JWT probe must be an object")
            checks = item.get("checks", list(_JWT_CHECKS))
            if isinstance(checks, str):
                checks = [checks]
            if not isinstance(checks, list):
                raise ValueError("JWT probe checks must be a list")
            allow_mutation = item.get("allow_token_mutation", False)
            if not isinstance(allow_mutation, bool):
                raise ValueError("JWT probe allow_token_mutation must be true or false")
            jwt.append(JWTProbe(
                name=str(item.get("name", "jwt")),
                endpoint=_probe_endpoint(_required(item, "endpoint", "JWT probe"),
                                         "JWT probe endpoint"),
                user=_required(item, "user", "JWT probe"),
                protected_field=_validate_field_path(
                    str(item.get("protected_field", "canary")),
                    "JWT probe protected_field"),
                checks=tuple(str(c).strip().lower() for c in checks),
                method=_method(item.get("method"), "GET"),
                data={str(k): str(v) for k, v in (item.get("data") or {}).items()},
                headers=_headers(item), cookies=_cookies(item),
                expected_issuer=str(item.get("expected_issuer", "")),
                expected_audience=str(item.get("expected_audience", "")),
                expected_value=str(item.get("expected_value", "")),
                signing_key=str(item.get("signing_key", "")),
                algorithm=str(item.get("algorithm", "HS256")).upper(),
                allow_token_mutation=allow_mutation,
                cwe=str(item.get("cwe", "CWE-347")),
            ))

        debug = []
        for item in data.get("debug", []) or []:
            if not isinstance(item, dict):
                raise ValueError("debug probe must be an object")
            control_url = str(item.get("control_url", "")).strip()
            if control_url:
                control_url = _probe_endpoint(control_url, "debug control_url")
            debug.append(DebugProbe(
                name=str(item.get("name", "debug")),
                url=_probe_endpoint(_required(item, "url", "debug probe"), "debug probe url"),
                control_url=control_url,
                method=_method(item.get("method"), "GET"),
                canary=str(item.get("canary", "")),
                headers=_headers(item), cookies=_cookies(item),
                user=str(item.get("user", "")),
                required_disclosures=tuple(str(d).strip().lower()
                                           for d in (item.get("required_disclosures") or [])),
                cwe=str(item.get("cwe", "CWE-489")),
            ))

        sensitive_fields: list[str] = []
        for key in ("sensitive_fields", "sensitive_names"):
            if key in data:
                _check_sensitive_fields(data[key])
                sensitive_fields.extend(data[key])

        base_url = str(data.get("base_url", "")).strip()
        if base_url:
            base_url = _validate_url(base_url, "base_url")
        login_url = _relative_or_absolute(data.get("login_url", ""), "login_url")
        introspection_endpoint = _relative_or_absolute(
            data.get("introspection_endpoint", ""), "introspection_endpoint")
        return cls(
            openapi=list(openapi), traffic=list(traffic),
            graphql_endpoints=list(graphql), base_url=base_url,
            login_url=login_url, login_as_json=bool(data.get("login_as_json", True)),
            user_field=_validate_field_path(str(data.get("user_field", "username")),
                                            "user_field"),
            pass_field=_validate_field_path(str(data.get("pass_field", "password")),
                                            "pass_field"),
            token_field=_validate_field_path(str(data.get("token_field", "token")),
                                             "token_field"),
            accounts=accounts, objects=objects, roles=roles, jwt=jwt, debug=debug,
            debug_paths=[str(url) for url in (data.get("debug_paths") or [])],
            control_url=(_probe_endpoint(str(data["control_url"]), "control_url")
                         if data.get("control_url") else ""),
            debug_canary=str(data.get("debug_canary", "")),
            introspection=bool(data.get("introspection", False)),
            introspection_endpoint=introspection_endpoint,
            max_records=int(data.get("max_records", _MAX_RECORDS)),
            max_endpoints=int(data.get("max_endpoints", _MAX_ENDPOINTS)),
            sensitive_fields=normalize_sensitive_names(sensitive_fields),
        ).validated(strict=True)


#: Ways a synthetic token can be made invalid. Kept in sync with ``trust.AUTHN_CHECKS``.
_JWT_CHECKS = ("expired", "not_yet_valid", "invalid_signature", "alg_none",
               "wrong_issuer", "wrong_audience", "malformed")

_DEBUG_DISCLOSURES = ("stack_trace", "environment", "configuration", "debug_console",
                      "test_route", "api_documentation")


# --- safe document loading -------------------------------------------------

def _text_of(document: object, label: str, max_bytes: int) -> str:
    if isinstance(document, bytes):
        if len(document) > max_bytes:
            raise ApiInputError(f"{label} is larger than the {max_bytes} byte limit")
        return document.decode("utf-8", "replace")
    if isinstance(document, str):
        if len(document.encode("utf-8", "replace")) > max_bytes:
            raise ApiInputError(f"{label} is larger than the {max_bytes} byte limit")
        return document
    raise ApiInputError(f"{label} must be a mapping, a document string or a file path")


def _read_source_file(path: Path, label: str, max_bytes: int) -> str:
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise ApiInputError(f"{label} could not be read: {type(exc).__name__}") from exc
    if size > max_bytes:
        raise ApiInputError(f"{label} is larger than the {max_bytes} byte limit")
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise ApiInputError(f"{label} could not be read: {type(exc).__name__}") from exc


def _looks_like_document(value: str) -> bool:
    head = value.lstrip()[:16].lower()
    return head.startswith(("{", "[", "openapi:", "swagger:", "---", "log:", "requests:"))


def load_input(source: object, label: str, max_bytes: int) -> object:
    """Resolve a dict / file path / document string without trusting the content."""
    if isinstance(source, dict):
        return source
    if isinstance(source, Path):
        return _read_source_file(source, label, max_bytes)
    if isinstance(source, bytes):
        return _text_of(source, label, max_bytes)
    if not isinstance(source, str):
        raise ApiInputError(f"{label} must be a mapping, file path or document")
    text = source.strip()
    if not text:
        raise ApiInputError(f"{label} is empty")
    if _looks_like_document(text):
        return _text_of(text, label, max_bytes)
    path = Path(text)
    if path.exists() and path.is_file():
        return _read_source_file(path, label, max_bytes)
    if "\n" not in text and len(text) < 4096:
        raise ApiInputError(f"{label} file does not exist: {text[:200]}")
    return _text_of(text, label, max_bytes)


# --- YAML (safe subset) ----------------------------------------------------

def _strip_yaml_comment(line: str) -> str:
    out: list[str] = []
    quote_ch = ""
    for index, ch in enumerate(line):
        if quote_ch:
            if ch == quote_ch:
                quote_ch = ""
        elif ch in "\"'":
            quote_ch = ch
        elif ch == "#" and (index == 0 or line[index - 1] in " \t"):
            break
        out.append(ch)
    return "".join(out).rstrip()


def _yaml_scalar(text: str, label: str) -> object:
    value = text.strip()
    if value == "":
        return None
    if value in {"~", "null", "Null", "NULL"}:
        return None
    if value in {"true", "True", "TRUE"}:
        return True
    if value in {"false", "False", "FALSE"}:
        return False
    if value.startswith('"'):
        try:
            return json.loads(value)
        except ValueError as exc:
            raise ApiInputError(f"{label} has a malformed quoted scalar") from exc
    if value.startswith("'"):
        if len(value) < 2 or not value.endswith("'"):
            raise ApiInputError(f"{label} has a malformed quoted scalar")
        return value[1:-1].replace("''", "'")
    if value.startswith(("&", "*", "!", "|", ">", "%", "@", "`")):
        raise ApiInputError(
            f"{label} uses a YAML feature the safe parser does not support "
            "(anchors, aliases, tags or block scalars)")
    if value.startswith("[") or value.startswith("{"):
        return _yaml_flow(value, label)
    try:
        return int(value)
    except ValueError:
        pass
    try:
        return float(value)
    except ValueError:
        pass
    return value


def _split_flow(text: str) -> list[str]:
    parts: list[str] = []
    depth = 0
    quote_ch = ""
    current: list[str] = []
    for ch in text:
        if quote_ch:
            current.append(ch)
            if ch == quote_ch:
                quote_ch = ""
            continue
        if ch in "\"'":
            quote_ch = ch
        elif ch in "[{":
            depth += 1
        elif ch in "]}":
            depth -= 1
        elif ch == "," and depth == 0:
            parts.append("".join(current).strip())
            current = []
            continue
        current.append(ch)
    if "".join(current).strip():
        parts.append("".join(current).strip())
    return parts


def _yaml_flow(text: str, label: str) -> object:
    if text.startswith("[") and text.endswith("]"):
        return [_yaml_scalar(part, label) for part in _split_flow(text[1:-1])]
    if text.startswith("{") and text.endswith("}"):
        out: dict = {}
        for part in _split_flow(text[1:-1]):
            key, sep, value = _split_key(part)
            if not sep:
                raise ApiInputError(f"{label} has a malformed inline mapping")
            out[str(_yaml_scalar(key, label))] = _yaml_scalar(value, label)
        return out
    raise ApiInputError(f"{label} has a malformed inline collection")


def _split_key(text: str) -> tuple[str, str, str]:
    quote_ch = ""
    for index, ch in enumerate(text):
        if quote_ch:
            if ch == quote_ch:
                quote_ch = ""
            continue
        if ch in "\"'":
            quote_ch = ch
        elif ch == ":" and (index + 1 == len(text) or text[index + 1] in " \t"):
            return text[:index].strip(), ":", text[index + 1:].strip()
    return text, "", ""


def _mini_yaml(text: str, label: str) -> object:
    """Parse the YAML subset OpenAPI documents use, without executing anything.

    Supports block mappings/sequences, quoted/plain scalars, inline flow
    collections and comments. Anchors, aliases, explicit tags and block scalars
    are refused rather than interpreted.
    """
    lines: list[tuple[int, str]] = []
    for raw in str(text).splitlines():
        expanded = raw.replace("\t", "    ")
        content = _strip_yaml_comment(expanded)
        if not content.strip():
            continue
        if content.strip() in {"---", "..."}:
            continue
        indent = len(content) - len(content.lstrip(" "))
        lines.append((indent, content.strip()))
    if not lines:
        return None

    def parse_block(index: int, indent: int) -> tuple[object, int]:
        if index >= len(lines):
            return None, index
        if lines[index][1].startswith("-"):
            return parse_sequence(index, indent)
        return parse_mapping(index, indent)

    def parse_sequence(index: int, indent: int) -> tuple[list, int]:
        items: list = []
        while index < len(lines):
            level, content = lines[index]
            if level != indent or not content.startswith("-"):
                break
            rest = content[1:].strip()
            index += 1
            if rest == "":
                if index < len(lines) and lines[index][0] > indent:
                    value, index = parse_block(index, lines[index][0])
                else:
                    value = None
                items.append(value)
                continue
            key, sep, val = _split_key(rest)
            if sep and not rest.startswith(("\"", "'")):
                item: dict = {}
                item[key] = _yaml_scalar(val, label) if val else None
                if not val and index < len(lines) and lines[index][0] > indent:
                    nested, index = parse_block(index, lines[index][0])
                    item[key] = nested
                while index < len(lines) and lines[index][0] > indent:
                    nested_map, index = parse_mapping(index, lines[index][0])
                    if not isinstance(nested_map, dict):
                        raise ApiInputError(f"{label} has a malformed sequence item")
                    item.update(nested_map)
                items.append(item)
            else:
                if rest.startswith(("[", "{")):
                    items.append(_yaml_scalar(rest, label))
                elif index < len(lines) and lines[index][0] > indent:
                    nested, index = parse_block(index, lines[index][0])
                    items.append(nested)
                else:
                    items.append(_yaml_scalar(rest, label))
        return items, index

    def parse_mapping(index: int, indent: int) -> tuple[dict, int]:
        out: dict = {}
        while index < len(lines):
            level, content = lines[index]
            if level != indent or content.startswith("-"):
                break
            key, sep, val = _split_key(content)
            if not sep:
                raise ApiInputError(f"{label} has a line that is not a mapping entry")
            index += 1
            if val:
                out[key] = _yaml_scalar(val, label)
            elif index < len(lines) and lines[index][0] > indent:
                nested, index = parse_block(index, lines[index][0])
                out[key] = nested
            else:
                out[key] = None
        return out, index

    value, end = parse_block(0, lines[0][0])
    if end != len(lines):
        raise ApiInputError(f"{label} has inconsistent YAML indentation")
    return value


def _parse_yaml(text: str, label: str) -> object:
    try:
        import yaml  # optional dependency (declared as the "yaml" extra)
    except ImportError:
        return _mini_yaml(text, label)
    try:
        return yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ApiInputError(f"{label} is not valid YAML: {type(exc).__name__}") from exc


# --- OpenAPI ---------------------------------------------------------------

def _clean_text(value: object, limit: int = 300) -> str:
    if not isinstance(value, str):
        return ""
    cleaned = "".join(ch if ch.isprintable() or ch == " " else " " for ch in value)
    return " ".join(cleaned.split())[:limit]


def _pointer(root: object, ref: str) -> object:
    node = root
    for token in ref[2:].split("/"):
        token = token.replace("~1", "/").replace("~0", "~")
        if isinstance(node, dict) and token in node:
            node = node[token]
        elif isinstance(node, list) and token.isdigit() and int(token) < len(node):
            node = node[int(token)]
        else:
            raise KeyError(token)
    return node


def _resolve_refs(node: object, root: object, warnings: list, seen: frozenset,
                  depth: int = 0) -> object:
    if depth > 30:
        warnings.append("document nesting is too deep; the section was ignored")
        return {}
    if isinstance(node, dict):
        ref = node.get("$ref")
        if isinstance(ref, str):
            if not ref.startswith("#/"):
                warnings.append(f"unresolved external reference {ref[:120]}")
                return {}
            if ref in seen:
                warnings.append(f"cyclic reference {ref[:120]}")
                return {}
            try:
                target = _pointer(root, ref)
            except (KeyError, IndexError):
                warnings.append(f"unresolved reference {ref[:120]}")
                return {}
            return _resolve_refs(target, root, warnings, seen | {ref}, depth + 1)
        return {key: _resolve_refs(value, root, warnings, seen, depth + 1)
                for key, value in node.items()}
    if isinstance(node, list):
        return [_resolve_refs(item, root, warnings, seen, depth + 1) for item in node]
    return node


def _schema_fields(schema: object, warnings: list, prefix: str = "",
                   depth: int = 0) -> tuple:
    if depth > 3 or not isinstance(schema, dict):
        return ()
    fields: list[str] = []
    properties = schema.get("properties")
    if isinstance(properties, dict):
        for name, sub in properties.items():
            path = f"{prefix}{name}"
            fields.append(path)
            fields.extend(_schema_fields(sub, warnings, path + ".", depth + 1))
    items = schema.get("items")
    if isinstance(items, dict):
        fields.extend(_schema_fields(items, warnings, prefix, depth + 1))
    all_of = schema.get("allOf")
    if isinstance(all_of, list):
        for part in all_of:
            fields.extend(_schema_fields(part, warnings, prefix, depth + 1))
    return tuple(dict.fromkeys(fields))[:_MAX_CLAIMS]


def _server_urls(root: dict, warnings: list) -> tuple:
    servers: list[str] = []
    for server in root.get("servers") or []:
        if not isinstance(server, dict):
            continue
        raw = server.get("url")
        if not isinstance(raw, str):
            continue
        url = raw
        variables = server.get("variables")
        if isinstance(variables, dict):
            for name, spec in variables.items():
                if isinstance(spec, dict) and "default" in spec:
                    url = url.replace("{" + str(name) + "}", str(spec["default"]))
        parts = urlsplit(url)
        if parts.scheme in {"http", "https"} and parts.netloc:
            servers.append(urlunsplit((parts.scheme, parts.netloc, parts.path.rstrip("/"),
                                       "", "")))
        else:
            warnings.append(f"relative or unsupported server URL was ignored: {url[:120]}")
    return tuple(dict.fromkeys(servers))


def _security_schemes(root: dict, warnings: list) -> tuple[dict, tuple]:
    components = root.get("components")
    raw = components.get("securitySchemes") if isinstance(components, dict) else None
    raw = _resolve_refs(raw or {}, root, warnings, frozenset())
    schemes: dict = {}
    bearer: list[str] = []
    if not isinstance(raw, dict):
        return {}, ()
    for name, spec in raw.items():
        if not isinstance(spec, dict):
            continue
        kind = str(spec.get("type", ""))
        scheme = str(spec.get("scheme", ""))
        entry = {"type": kind, "scheme": scheme.lower()}
        if spec.get("bearerFormat"):
            entry["bearerFormat"] = _clean_text(spec.get("bearerFormat"), 60)
        if spec.get("in"):
            entry["in"] = _clean_text(spec.get("in"), 20)
        if spec.get("name"):
            entry["name"] = _clean_text(spec.get("name"), 60)
        schemes[name] = entry
        if (kind == "http" and scheme.lower() == "bearer") \
                or kind in {"oauth2", "openIdConnect"} \
                or (kind == "apiKey" and str(spec.get("name", "")).lower() == "authorization"):
            bearer.append(name)
    return schemes, tuple(bearer)


def _operation_auth(security: object, schemes: dict, bearer: tuple) -> str:
    if not isinstance(security, list) or not security:
        return "none"
    for requirement in security:
        names = requirement.keys() if isinstance(requirement, dict) else [requirement]
        for name in names:
            if name in bearer:
                return "bearer"
            spec = schemes.get(name) or {}
            if spec.get("type") == "apiKey":
                return "api_key"
    return "unknown"


def parse_openapi(document: object, *, label: str = "openapi") -> OpenAPISpec:
    """Parse an OpenAPI 3.x JSON or YAML document into a safe, flat model.

    Unsafe deserialization is never used (``yaml.safe_load`` only, or the built-in
    subset parser). Malformed documents raise :class:`ApiInputError`; unresolved or
    external references and unsupported schema features are kept as warnings, not
    guessed.
    """
    if isinstance(document, (str, bytes)):
        text = _text_of(document, label, _MAX_SPEC_BYTES)
        stripped = text.lstrip()
        if stripped.startswith(("{", "[")):
            try:
                root = json.loads(text)
            except ValueError as exc:
                raise ApiInputError(f"{label} is not valid JSON") from exc
        else:
            root = _parse_yaml(text, label)
    else:
        root = document
    if not isinstance(root, dict):
        raise ApiInputError(f"{label} is not an OpenAPI object")
    version = str(root.get("openapi", ""))
    if not version.startswith("3."):
        if "swagger" in root:
            raise ApiInputError(f"{label} is Swagger 2.0; OpenAPI 3.x is required")
        raise ApiInputError(f"{label} is not an OpenAPI 3.x document")
    warnings: list[str] = []
    info = root.get("info") if isinstance(root.get("info"), dict) else {}
    servers = _server_urls(root, warnings)
    schemes, bearer = _security_schemes(root, warnings)
    global_security = root.get("security")
    paths = root.get("paths")
    if paths is not None and not isinstance(paths, dict):
        raise ApiInputError(f"{label} has a malformed 'paths' section")
    operations: list[OpenAPIOperation] = []
    for path, item in (paths or {}).items():
        if not isinstance(path, str) or not path.startswith("/"):
            warnings.append("a path entry without a leading '/' was ignored")
            continue
        item = _resolve_refs(item, root, warnings, frozenset())
        if not isinstance(item, dict):
            continue
        path_params = item.get("parameters") if isinstance(item.get("parameters"), list) else []
        for method in _HTTP_METHODS:
            op = item.get(method)
            if not isinstance(op, dict):
                continue
            if len(operations) >= _MAX_OPERATIONS:
                warnings.append(f"operation cap ({_MAX_OPERATIONS}) reached")
                break
            params = _resolve_refs(list(path_params) + list(op.get("parameters") or []),
                                   root, warnings, frozenset())
            groups: dict[str, list[str]] = {"path": [], "query": [], "header": [], "cookie": []}
            for param in params if isinstance(params, list) else []:
                if not isinstance(param, dict) or not param.get("name"):
                    continue
                where = str(param.get("in", ""))
                if where in groups:
                    groups[where].append(_clean_text(param.get("name"), 80))
            body_fields: tuple = ()
            request_body = _resolve_refs(op.get("requestBody"), root, warnings, frozenset())
            if isinstance(request_body, dict):
                content = request_body.get("content")
                if isinstance(content, dict) and content:
                    media = content.get("application/json") or next(iter(content.values()))
                    if isinstance(media, dict):
                        body_fields = _schema_fields(media.get("schema"), warnings)
            response_fields: list[str] = []
            responses = _resolve_refs(op.get("responses"), root, warnings, frozenset())
            if isinstance(responses, dict):
                for response in responses.values():
                    if not isinstance(response, dict):
                        continue
                    content = response.get("content")
                    if isinstance(content, dict):
                        for media in content.values():
                            if isinstance(media, dict):
                                response_fields.extend(
                                    _schema_fields(media.get("schema"), warnings))
            security = op.get("security", global_security)
            auth_names = tuple(sorted(str(name) for req in (security or [])
                                      if isinstance(req, dict) for name in req))
            operations.append(OpenAPIOperation(
                method=method.upper(), path=path,
                operation_id=_clean_text(op.get("operationId"), 100),
                path_params=tuple(groups["path"]), query_params=tuple(groups["query"]),
                header_params=tuple(groups["header"]), cookie_params=tuple(groups["cookie"]),
                body_fields=body_fields,
                response_fields=tuple(dict.fromkeys(response_fields))[:_MAX_CLAIMS],
                security=auth_names,
                tags=tuple(_clean_text(tag, 60) for tag in (op.get("tags") or [])
                           if isinstance(tag, str)),
                summary=_clean_text(op.get("summary") or op.get("description"), 300),
                description=_clean_text(op.get("description"), 600),
            ))
    return OpenAPISpec(
        title=_clean_text(info.get("title"), 120),
        version=_clean_text(info.get("version"), 60),
        servers=servers, operations=tuple(operations), security_schemes=schemes,
        bearer_schemes=bearer, warnings=tuple(dict.fromkeys(warnings)), label=label,
    )


def load_openapi_file(path: object, *, label: str = "") -> OpenAPISpec:
    """Load and parse an OpenAPI file (JSON or YAML)."""
    text = load_input(path, label or "openapi", _MAX_SPEC_BYTES)
    return parse_openapi(text, label=label or str(path))


# --- captured traffic ------------------------------------------------------

_SENSITIVE_HEADERS = frozenset({
    "authorization", "cookie", "set-cookie", "proxy-authorization", "x-api-key",
    "api-key", "x-auth-token", "x-access-token", "x-csrf-token",
})
_IDENTITY_BODY_NAMES = frozenset({
    "id", "ids", "object_id", "objectid", "oid", "uid", "user", "user_id", "userid",
    "account", "account_id", "accountid", "resource", "resource_id", "resourceid",
    "resid", "key", "pk", "order", "order_id", "orderid", "item", "item_id", "itemid",
    "profile", "profile_id", "profileid", "record", "record_id", "recordid",
    "doc", "doc_id", "document", "document_id", "file", "file_id", "fileid",
})


def _identity_name(name: object) -> bool:
    text = str(name or "").strip().lower()
    return bool(text) and (text in _IDENTITY_BODY_NAMES or text.endswith("id")
                           or text.endswith("_id"))


def _redact_header_value(name: str, value: object) -> str:
    text = str(value)
    if name.strip().lower() in _SENSITIVE_HEADERS or is_sensitive_name(name):
        return redact(text) if text else ""
    return text


def _redact_headers(headers: dict) -> dict:
    return {str(name): _redact_header_value(str(name), value)
            for name, value in headers.items()}


def _redact_body_text(text: object, limit: int = _MAX_BODY_RECORD) -> str:
    """Redact credential values in a captured body, then bound it.

    JSON bodies are redacted by field name; bearer-looking strings are masked
    wherever they appear; ``name=value`` pairs with sensitive names are masked in
    free text. The result never contains an access/refresh token or password.
    """
    if text is None:
        return ""
    if isinstance(text, (dict, list)):
        rendered = json.dumps(redact_structure(text), sort_keys=True)
    else:
        raw = str(text)
        try:
            data = json.loads(raw)
        except (ValueError, TypeError):
            rendered = sanitize_diagnostic(raw, extra_keys=())
        else:
            rendered = json.dumps(redact_structure(data), sort_keys=True)
    rendered = _JWT_RE.sub(lambda match: redact(match.group(0)), rendered)
    return rendered[:limit]


def _object_ids_in_url(url: str) -> tuple:
    ids: list[str] = []
    try:
        parts = urlsplit(url)
    except ValueError:
        return ()
    for name, value in parse_qsl(parts.query, keep_blank_values=True):
        if _identity_name(name) and value:
            ids.append(unquote(value))
    for segment in parts.path.split("/"):
        if not segment:
            continue
        decoded = unquote(segment)
        if _ID_SEGMENT_RE.match(decoded) and not re.fullmatch(r"v\d+", decoded, re.I):
            ids.append(decoded)
    return tuple(dict.fromkeys(ids))


def _object_ids_in_body(body: str) -> tuple:
    try:
        data = json.loads(body or "")
    except (ValueError, TypeError):
        return ()
    found: list[str] = []

    def walk(node: object) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                if isinstance(value, str) and _identity_name(key):
                    found.append(value)
                elif isinstance(value, (dict, list)):
                    walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(data)
    return tuple(dict.fromkeys(found))


def _parse_graphql(body: object) -> dict | None:
    try:
        data = json.loads(body or "")
    except (ValueError, TypeError):
        return None
    if not isinstance(data, dict):
        return None
    query = data.get("query")
    if not isinstance(query, str) or not query.strip():
        return None
    match = _GRAPHQL_OP_RE.match(query)
    variables = data.get("variables")
    return {
        "type": (match.group(1) if match else "query"),
        "name": (match.group(2) if match else ""),
        "variables": sorted(str(k) for k in variables) if isinstance(variables, dict) else [],
        "has_variables": isinstance(variables, dict) and bool(variables),
    }


def _header_map(raw: object) -> dict:
    headers: dict = {}
    if isinstance(raw, dict):
        for name, value in raw.items():
            headers[str(name)] = str(value)
    elif isinstance(raw, list):
        for item in raw:
            if isinstance(item, dict) and item.get("name") is not None:
                headers[str(item["name"])] = str(item.get("value", ""))
    return headers


def _auth_scheme(headers: dict) -> str:
    for name, value in headers.items():
        lowered = name.lower()
        if lowered == "authorization":
            text = str(value).strip().lower()
            if text.startswith("bearer"):
                return "bearer"
            if text.startswith("basic"):
                return "basic"
            return "other" if text else "none"
        if lowered == "cookie" and value:
            return "cookie"
        if lowered in {"x-api-key", "api-key"} and value:
            return "api_key"
    return "none"


def _redact_url(url: str) -> str:
    """Store a capture URL with sensitive query values and userinfo removed."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return ""
    host = parts.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = host + (f":{parts.port}" if parts.port else "")
    query = [(name, redact(value) if is_sensitive_name(name) and value else value)
             for name, value in parse_qsl(parts.query, keep_blank_values=True)]
    return urlunsplit((parts.scheme, netloc, parts.path or "/", urlencode(query), ""))


def _leak_indicators(url: str, response_body: object, response_headers: dict) -> tuple:
    """Where token material appears in a captured exchange, without keeping it."""
    found: list[str] = []
    try:
        for name, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True):
            if is_sensitive_name(name):
                found.append("token_in_url")
    except ValueError:
        pass
    text = str(response_body or "")
    if _JWT_RE.search(text):
        found.append("token_in_response")
    else:
        try:
            data = json.loads(text)
        except (ValueError, TypeError):
            data = None
        if isinstance(data, dict) and any(is_sensitive_name(key) for key in data):
            found.append("token_in_response")
    for name in (response_headers or {}):
        if str(name).lower() == "set-cookie":
            found.append("token_in_response_header")
    return tuple(dict.fromkeys(found))


def _is_json_object(text: str) -> bool:
    try:
        return isinstance(json.loads(text), dict)
    except (ValueError, TypeError):
        return False


def _body_params(body: str) -> tuple:
    if not isinstance(body, str) or not _is_json_object(body):
        return ()
    data = json.loads(body)
    return tuple(sorted(str(key) for key in data.keys()))


def _record_from_dict(record: dict, source: str) -> CapturedRequest:
    method = _method(record.get("method") or record.get("http_method"), "GET")
    url = record.get("url") or record.get("request_url") or ""
    if not isinstance(url, str) or not url.strip():
        raise ValueError("captured record has no URL")
    headers_raw = (_header_map(record.get("headers"))
                   or _header_map(record.get("request_headers")))
    body = record.get("body", record.get("data", record.get("postData", "")))
    if isinstance(body, (dict, list)):
        body = json.dumps(body)
    elif not isinstance(body, str):
        body = ""
    response = record.get("response") if isinstance(record.get("response"), dict) else {}
    response_body = record.get("response_body",
                               response.get("body", response.get("content", "")))
    if isinstance(response_body, (dict, list)):
        response_body = json.dumps(response_body)
    elif not isinstance(response_body, str):
        response_body = ""
    status = record.get("status", record.get("http_status", response.get("status", 0)))
    try:
        status = int(status)
    except (TypeError, ValueError):
        status = 0
    response_headers = _header_map(record.get("response_headers")
                                   or response.get("headers"))
    object_ids = tuple(dict.fromkeys(
        _object_ids_in_url(url) + _object_ids_in_body(body)))
    return CapturedRequest(
        method=method, url=_redact_url(url), headers=_redact_headers(headers_raw),
        body=_redact_body_text(body), status=status,
        response_headers=_redact_headers(response_headers),
        response_body=_redact_body_text(response_body),
        auth_scheme=_auth_scheme(headers_raw),
        query_params=tuple(dict.fromkeys(
            name for name, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True))),
        body_params=_body_params(body),
        object_ids=object_ids,
        graphql=_parse_graphql(body), source=source,
        leak_indicators=_leak_indicators(url, response_body, response_headers),
    )


def _record_from_har(entry: object, source: str) -> CapturedRequest:
    if not isinstance(entry, dict):
        raise ValueError("HAR entry is not an object")
    request = entry.get("request")
    if not isinstance(request, dict):
        raise ValueError("HAR entry has no request")
    headers = _header_map(request.get("headers"))
    url = request.get("url", "")
    if not isinstance(url, str) or not url.strip():
        raise ValueError("HAR request has no URL")
    post = request.get("postData") if isinstance(request.get("postData"), dict) else {}
    body = post.get("text", "")
    if not body and isinstance(post.get("params"), list):
        params = {str(p.get("name")): str(p.get("value", ""))
                  for p in post["params"] if isinstance(p, dict) and p.get("name")}
        body = json.dumps(params) if params else ""
    response = entry.get("response") if isinstance(entry.get("response"), dict) else {}
    content = response.get("content") if isinstance(response.get("content"), dict) else {}
    response_body = content.get("text", "")
    status = response.get("status", 0)
    try:
        status = int(status)
    except (TypeError, ValueError):
        status = 0
    response_headers = _header_map(response.get("headers"))
    return CapturedRequest(
        method=_method(request.get("method"), "GET"), url=_redact_url(url),
        headers=_redact_headers(headers), body=_redact_body_text(body), status=status,
        response_headers=_redact_headers(response_headers),
        response_body=_redact_body_text(response_body),
        auth_scheme=_auth_scheme(headers),
        query_params=tuple(dict.fromkeys(
            name for name, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True))),
        body_params=_body_params(body),
        object_ids=tuple(dict.fromkeys(
            _object_ids_in_url(url) + _object_ids_in_body(body))),
        graphql=_parse_graphql(body), source=source,
        leak_indicators=_leak_indicators(url, response_body, response_headers),
    )


def parse_traffic(document: object, *, label: str = "traffic",
                  max_records: int = _MAX_RECORDS) -> list[CapturedRequest]:
    """Parse HAR or JSON request/response records, redacting secrets by default.

    Malformed records are skipped (and noted), not fatal. Both the request and the
    response are treated as untrusted text: they are bounded, never executed, and
    any token/password value is replaced before the record is kept.
    """
    if isinstance(document, (str, bytes)):
        text = _text_of(document, label, _MAX_TRAFFIC_BYTES)
        try:
            data = json.loads(text)
        except ValueError as exc:
            raise ApiInputError(f"{label} is not valid JSON") from exc
    else:
        data = document
    if isinstance(data, dict) and isinstance(data.get("log"), dict):
        records = data["log"].get("entries")
        if not isinstance(records, list):
            raise ApiInputError(f"{label} HAR document has no log.entries list")
        parser = _record_from_har
    elif isinstance(data, dict) and isinstance(data.get("requests"), list):
        records, parser = data["requests"], _record_from_dict
    elif isinstance(data, dict) and isinstance(data.get("records"), list):
        records, parser = data["records"], _record_from_dict
    elif isinstance(data, list):
        records, parser = data, _record_from_dict
    elif isinstance(data, dict) and ("url" in data or "request_url" in data):
        records, parser = [data], _record_from_dict
    else:
        raise ApiInputError(f"{label} is not a HAR export or a JSON record list")
    if len(records) > max_records:
        records = records[:max_records]
    out: list[CapturedRequest] = []
    skipped: list[str] = []
    for index, record in enumerate(records):
        try:
            parsed = parser(record, label)
        except (ValueError, TypeError, KeyError, AttributeError) as exc:
            skipped.append(f"{label}[{index}]: {type(exc).__name__}")
            continue
        if skipped:
            parsed = CapturedRequest(**{**parsed.__dict__,
                                        "warnings": parsed.warnings + tuple(skipped)})
            skipped = []
        out.append(parsed)
    if skipped and out:
        first = out[0]
        out[0] = CapturedRequest(**{**first.__dict__,
                                    "warnings": first.warnings + tuple(skipped)})
    return out


def load_traffic_file(path: object, *, label: str = "",
                      max_records: int = _MAX_RECORDS) -> list[CapturedRequest]:
    payload = load_input(path, label or "traffic", _MAX_TRAFFIC_BYTES)
    return parse_traffic(payload, label=label or str(path), max_records=max_records)


# --- endpoint inventory ----------------------------------------------------

def _template_regex(template: str) -> re.Pattern:
    segments = template.strip("/").split("/")
    pattern = "/" + "/".join(
        "[^/]+" if segment.startswith("{") and segment.endswith("}") else re.escape(segment)
        for segment in segments)
    return re.compile("^" + pattern + "/?$")


def _normalize_path(path: str) -> str:
    segments = []
    for segment in (path or "/").split("/"):
        if not segment:
            continue
        decoded = unquote(segment)
        if _ID_SEGMENT_RE.match(decoded) and not re.fullmatch(r"v\d+", decoded, re.I):
            segments.append("{id}")
        else:
            segments.append(decoded)
    return "/" + "/".join(segments)


def _probe_endpoint(value: object, field: str) -> str:
    """Absolute URL, or a path resolved against the run's base URL."""
    text = str(value or "").strip()
    if text.startswith("/") and not text.startswith("//"):
        return text
    return _validate_url(text, field)


def _relative_or_absolute(value: object, label: str) -> str:
    """Accept an absolute http(s) URL or a same-target path (resolved later)."""
    text = str(value or "").strip()
    if not text:
        return ""
    if text.lower().startswith(("http://", "https://")):
        return _validate_url(text, label)
    if not text.startswith("/") or any(ch in text for ch in "\r\n\t "):
        raise ValueError(f"{label} must be an absolute http(s) URL or a path starting with /")
    return text


def _path_of(url: str) -> str:
    try:
        return urlsplit(url).path or "/"
    except ValueError:
        return "/"


def _origin(url: str) -> str:
    try:
        parts = urlsplit(url)
    except ValueError:
        return ""
    if parts.scheme not in {"http", "https"} or not parts.netloc:
        return ""
    return f"{parts.scheme}://{parts.netloc}"


def build_inventory(openapi_specs: list, captured: list, *, base_url: str = "",
                    graphql_endpoints: tuple = (),
                    max_endpoints: int = _MAX_ENDPOINTS) -> tuple[list[ApiEndpoint], list[str]]:
    """Build one deduplicated endpoint inventory from specs and captured traffic.

    Equivalent endpoints merge across sources while keeping every source label,
    method, parameter name and authentication context. An endpoint seen in traffic
    but absent from a supplied specification is marked undocumented; when no
    specification was supplied, documentation status stays unknown (``None``).
    """
    specs = [spec for spec in openapi_specs if isinstance(spec, OpenAPISpec)]
    warnings: list[str] = []
    inventory: dict[tuple, ApiEndpoint] = {}
    matchers = [(op.method, _template_regex(op.path), op)
                for spec in specs for op in spec.operations]
    have_spec = bool(specs)

    def add(method: str, path: str, origin: str, *, documented, source: str,
            params=(), auth: str = "unknown", kind: str = "rest",
            operation: OpenAPIOperation | None = None,
            graphql_operation: str = "", object_params=()) -> None:
        endpoint = ApiEndpoint(
            method=method.upper(), path=path, base_url=origin,
            params=tuple(dict.fromkeys(str(p) for p in params if p)),
            auth=auth, auth_contexts=(auth,), kind=kind, documented=documented,
            sources=(source,),
            operation_id=operation.operation_id if operation else "",
            tags=operation.tags if operation else (),
            security=operation.security if operation else (),
            graphql_operation=graphql_operation,
            graphql_operations=tuple(x for x in (graphql_operation,) if x),
            object_params=tuple(dict.fromkeys(str(p) for p in object_params if p)),
        )
        existing = inventory.get(endpoint.key)
        if existing is None:
            inventory[endpoint.key] = endpoint
            return
        existing.sources = tuple(dict.fromkeys(existing.sources + endpoint.sources))
        existing.params = tuple(dict.fromkeys(existing.params + endpoint.params))
        existing.object_params = tuple(dict.fromkeys(
            existing.object_params + endpoint.object_params))
        existing.auth_contexts = tuple(dict.fromkeys(
            existing.auth_contexts + endpoint.auth_contexts))
        existing.graphql_operations = tuple(dict.fromkeys(
            existing.graphql_operations + endpoint.graphql_operations))
        if not existing.graphql_operation and endpoint.graphql_operation:
            existing.graphql_operation = endpoint.graphql_operation
        if endpoint.documented is True:
            existing.documented = True
        elif endpoint.documented is False and existing.documented is None:
            existing.documented = False
        rank = {"unknown": 0, "none": 1, "other": 2, "basic": 3, "api_key": 4,
                "cookie": 5, "bearer": 6}
        if rank.get(endpoint.auth, 0) > rank.get(existing.auth, 0):
            existing.auth = endpoint.auth

    for spec in specs:
        # An explicit operator base_url wins; otherwise the first spec server is used.
        origin = _origin(base_url) or (_origin(spec.servers[0]) if spec.servers else "")
        for op in spec.operations:
            auth = _operation_auth(list(op.security), spec.security_schemes,
                                   spec.bearer_schemes)
            params = (op.path_params + op.query_params + op.header_params
                      + op.body_fields + op.response_fields)
            request_names = (op.path_params + op.query_params + op.body_fields)
            objects = tuple(name for name in request_names
                            if str(name).split(".")[-1].strip().lower()
                            in _IDENTITY_BODY_NAMES)
            kind = "graphql" if ("graphql" in op.path.lower()
                                 or "graphql" in spec.title.lower()) else "rest"
            add(op.method, op.path, origin, documented=True, source=spec.label or "openapi",
                params=params, auth=auth, kind=kind, operation=op,
                object_params=objects)

    for record in captured:
        path = _path_of(record.url)
        operation = None
        for method, matcher, candidate in matchers:
            if method == record.method and matcher.match(path):
                operation = candidate
                break
        documented = True if operation is not None else (False if have_spec else None)
        origin = _origin(record.url) or _origin(base_url)
        kind = "graphql" if record.graphql else "rest"
        op_name = (f"{record.graphql['type']}:{record.graphql['name']}"
                   if record.graphql else "")
        params = tuple(record.query_params) + tuple(record.body_params)
        object_params = tuple(name for name in params if _identity_name(name))
        add(record.method, operation.path if operation else _normalize_path(path),
            origin, documented=documented, source=record.source or "traffic",
            params=params, auth=record.auth_scheme, kind=kind, operation=operation,
            graphql_operation=op_name, object_params=object_params)

    for endpoint_url in graphql_endpoints:
        if str(endpoint_url).startswith("/") and not str(endpoint_url).startswith("//"):
            endpoint_url = (_origin(base_url) + str(endpoint_url)) if _origin(base_url) else ""
        origin = _origin(endpoint_url)
        if not origin:
            warnings.append("configured GraphQL endpoint is not an absolute http(s) URL")
            continue
        add("POST", _path_of(endpoint_url), origin, documented=None,
            source="configured", kind="graphql", auth="unknown")

    endpoints = sorted(inventory.values(),
                       key=lambda e: (e.path, e.method, e.kind, e.graphql_operation))
    if len(endpoints) > max_endpoints:
        warnings.append(f"endpoint cap ({max_endpoints}) reached; inventory was truncated")
        endpoints = endpoints[:max_endpoints]
    return endpoints, warnings


# --- the engine ------------------------------------------------------------

_MAX_DEBUG_PROBES = 20
_MAX_LEAK_RESULTS = 5


class MobileApiEngine(TestEngine):
    """M02-05: mobile backend & API traffic analysis through the shared layers."""

    name = "api"
    categories = (
        VulnCategory.BOLA,
        VulnCategory.BROKEN_OBJECT_AUTH,
        VulnCategory.IDOR,
        VulnCategory.PRIVILEGE_ESCALATION,
        VulnCategory.JWT,
        VulnCategory.DEBUG_ENDPOINT,
        VulnCategory.GRAPHQL,
    )

    def __init__(self, config: MobileApiConfig | None = None) -> None:
        self.config = config or MobileApiConfig()
        self._run_id = ""
        self._base_url = self.config.base_url
        self._sensitive_names: tuple[str, ...] = normalize_sensitive_names(
            self.config.sensitive_fields)
        self._auth_errors: dict[str, str] = {}
        self._inventory: list[ApiEndpoint] = []
        self._captured: list[CapturedRequest] = []
        self._ingest_warnings: list[str] = []
        self._inventory_ready = False
        self._seen_findings: dict[tuple, str] = {}
        #: Last built endpoint inventory (read-only for callers/CLI).
        self.inventory: list[ApiEndpoint] = []
        #: Endpoints observed in traffic but absent from a supplied specification.
        self.undocumented_endpoints: list[ApiEndpoint] = []
        #: Non-fatal ingestion observations (unresolved refs, skipped records, caps).
        self.ingest_warnings: list[str] = []

    @property
    def configured(self) -> bool:
        return self.config.configured

    # -- inventory ---------------------------------------------------------

    def _ensure_inventory(self, ctx) -> None:
        if self._inventory_ready:
            return
        base = self.config.base_url or str(getattr(ctx, "base_url", "") or "")
        self._base_url = base
        specs: list[OpenAPISpec] = []
        captured: list[CapturedRequest] = []
        for index, source in enumerate(self.config.openapi):
            label = self._source_label(source, "openapi", index)
            try:
                document = load_input(source, label, _MAX_SPEC_BYTES)
                specs.append(parse_openapi(document, label=label))
            except ApiInputError as exc:
                self._ingest_warnings.append(sanitize_diagnostic(str(exc))[:300])
        for index, source in enumerate(self.config.traffic):
            label = self._source_label(source, "traffic", index)
            try:
                document = load_input(source, label, _MAX_TRAFFIC_BYTES)
                captured.extend(parse_traffic(document, label=label,
                                              max_records=self.config.max_records))
            except ApiInputError as exc:
                self._ingest_warnings.append(sanitize_diagnostic(str(exc))[:300])
        inventory, warnings = build_inventory(
            specs, captured, base_url=base,
            graphql_endpoints=tuple(self.config.graphql_endpoints),
            max_endpoints=self.config.max_endpoints)
        self._inventory = inventory
        self.inventory = inventory
        self._captured = captured
        self.undocumented_endpoints = [e for e in inventory if e.documented is False]
        for spec in specs:
            warnings.extend(spec.warnings)
        self._ingest_warnings.extend(warnings)
        self.ingest_warnings = list(dict.fromkeys(self._ingest_warnings))
        self._inventory_ready = True
        self._collect_token_leaks()

    @staticmethod
    def _source_label(source: object, kind: str, index: int) -> str:
        if isinstance(source, str) and "\n" not in source and (
                source.endswith((".json", ".yaml", ".yml", ".har")) or "/" in source):
            return f"{kind}:{Path(source).name}"
        return f"{kind}[{index}]"

    def _collect_token_leaks(self) -> None:
        found: list[dict] = []
        seen: set = set()
        for record in self._captured:
            for indicator in record.leak_indicators:
                key = (record.source, _path_of(record.url), indicator)
                if key in seen:
                    continue
                seen.add(key)
                found.append({"source": record.source, "path": _path_of(record.url),
                              "where": indicator})
        self._token_leaks = found[:_MAX_LEAK_RESULTS]
        extra = len(found) - len(self._token_leaks)
        if extra > 0:
            self._ingest_warnings.append(
                f"{extra} additional token-leak indication(s) were not reported")

    def _token_leak_results(self) -> list[TestResult]:
        results: list[TestResult] = []
        for leak in self._token_leaks:
            hypothesis = Hypothesis(
                category=VulnCategory.JWT, target=str(getattr(self, "_asset", "")),
                endpoint=leak["path"], rationale="Token material in captured traffic",
                data={"check": "token_leakage", "leak": leak},
                preconditions=["captured traffic was supplied"],
            )
            result = self._result(
                hypothesis, TestStatus.INCONCLUSIVE,
                title="Bearer token material observed in captured mobile traffic",
                observations={"check": "token_leakage", "source": leak["source"],
                              "where": leak["where"],
                              "reason": ("a captured exchange carries token material; "
                                         "this is a transport-hygiene observation, not a "
                                         "server-side validation bypass")})
            result.requests_used = 0
            result.t_end = _now()
            results.append(result)
        return results

    # -- discovery ---------------------------------------------------------

    def discover(self, ctx) -> list[Hypothesis]:
        self._asset = str(getattr(ctx, "asset_id", "") or "")
        self._base_url = self.config.base_url or str(getattr(ctx, "base_url", "") or "")
        try:
            self._ensure_inventory(ctx)
        except ApiInputError as exc:  # defensive: ingestion never kills a run
            self._ingest_warnings.append(sanitize_diagnostic(str(exc))[:300])
        hypotheses: list[Hypothesis] = []
        for probe in self.config.objects:
            hypotheses.append(Hypothesis(
                category=probe.category, target=self._asset,
                endpoint=self._object_url(probe, probe.object_id),
                param=probe.object_id, rationale=f"Cross-user object access: {probe.name}",
                data={"check": "bola", "probe": probe},
                preconditions=["two controlled identities", "known object ownership"]))
        for probe in self.config.roles:
            hypotheses.append(Hypothesis(
                category=VulnCategory.PRIVILEGE_ESCALATION, target=self._asset,
                endpoint=self._resolve(probe.endpoint),
                rationale=f"Role-restricted API operation: {probe.name}",
                data={"check": "role", "probe": probe},
                preconditions=["low-privilege and admin identities"]))
        for probe in self.config.jwt:
            for defect in probe.checks:
                hypotheses.append(Hypothesis(
                    category=VulnCategory.JWT, target=self._asset,
                    endpoint=self._resolve(probe.endpoint),
                    rationale=f"JWT validation ({defect}): {probe.name}",
                    data={"check": "jwt", "probe": probe, "defect": defect},
                    preconditions=["valid synthetic token", "synthetic signing key"]))
        for probe in self._debug_probes(ctx):
            hypotheses.append(Hypothesis(
                category=VulnCategory.DEBUG_ENDPOINT, target=self._asset,
                endpoint=probe.url, rationale=f"Exposed debug route: {probe.name}",
                data={"check": "debug", "probe": probe},
                preconditions=["explicitly approved route"]))
        if self.config.introspection:
            endpoint = self.config.introspection_endpoint
            if not endpoint:
                for candidate in self._inventory:
                    if candidate.kind == "graphql":
                        endpoint = candidate.url
                        break
            if endpoint:
                endpoint = self._resolve(endpoint)
                hypotheses.append(Hypothesis(
                    category=VulnCategory.GRAPHQL, target=self._asset, endpoint=endpoint,
                    rationale="GraphQL introspection availability",
                    data={"check": "introspection", "probe": endpoint},
                    preconditions=["explicit introspection opt-in"]))
        if len(hypotheses) > _MAX_HYPOTHESES:
            dropped = len(hypotheses) - _MAX_HYPOTHESES
            self.last_discovery_note = (
                f"API engine: {dropped} hypothesis(es) dropped to stay within the "
                f"{_MAX_HYPOTHESES}-probe capacity cap")
            hypotheses = hypotheses[:_MAX_HYPOTHESES]
        # Prioritise proven-value checks: BOLA, then roles, then tokens, then debug.
        order = {"bola": 0, "role": 1, "jwt": 2, "debug": 3, "introspection": 4}
        hypotheses.sort(key=lambda h: order.get(h.data.get("check"), 9))
        return hypotheses

    def _debug_probes(self, ctx) -> list[DebugProbe]:
        base = self.config.base_url or str(getattr(ctx, "base_url", "") or "")
        probes = [DebugProbe(**{**probe.__dict__, "url": self._resolve(probe.url),
                                "control_url": (self._resolve(probe.control_url)
                                                if probe.control_url else "")})
                  for probe in self.config.debug]
        seen = {probe.url for probe in probes}
        health_urls = [endpoint.url for endpoint in self._inventory
                       if any(hint in endpoint.path.lower() for hint in _HEALTH_HINTS)]
        default_control = base.rstrip("/") + "/" if base else ""
        configured = self.config.control_url
        for url in self.config.debug_paths:
            resolved = self._resolve(url)
            if resolved in seen:
                continue
            seen.add(resolved)
            probes.append(DebugProbe(name=_path_of(resolved), url=resolved,
                                     canary=self.config.debug_canary))
        for endpoint in self._inventory:
            if len(probes) >= _MAX_DEBUG_PROBES:
                self._ingest_warnings.append(
                    f"debug route candidate cap ({_MAX_DEBUG_PROBES}) reached")
                break
            if endpoint.method != "GET" or endpoint.url in seen:
                continue
            lowered = endpoint.path.lower()
            if not any(hint in lowered for hint in _DEBUG_PATH_HINTS):
                continue
            if not same_target(endpoint.url, base):
                continue
            seen.add(endpoint.url)
            probes.append(DebugProbe(name=endpoint.path, url=endpoint.url,
                                     canary=self.config.debug_canary))

        def control_for(probe: DebugProbe) -> str:
            if probe.control_url:
                return probe.control_url
            if configured:
                resolved = self._resolve(configured)
                if not same_request_target(resolved, probe.url):
                    return resolved
            for health in health_urls:
                if not same_request_target(health, probe.url):
                    return health
            return default_control

        return [DebugProbe(**{**probe.__dict__, "control_url": control_for(probe)})
                for probe in probes]

    # -- execution ---------------------------------------------------------

    def run(self, ctx, session, http: HttpClient, budget) -> list[TestResult]:
        self.config.validated(strict=False)
        self._asset = str(getattr(ctx, "asset_id", "") or "")
        self._run_id = str(getattr(ctx, "exercise_run_id", "") or "")
        self._base_url = self.config.base_url or str(getattr(ctx, "base_url", "") or "")
        self._sensitive_names = normalize_sensitive_names(
            tuple(getattr(self.config, "sensitive_fields", ()) or ()))
        self._seen_findings = {}
        self._inventory_ready = False
        self._ingest_warnings = []
        self._token_leaks = []
        self.ingest_warnings = []
        self.last_discovery_note = ""
        self._prepare_identities(session, http)
        results: list[TestResult] = []
        for hypothesis in self.discover(ctx):
            result = self.test(hypothesis, session, http, budget)
            if result.status == TestStatus.VERIFIED:
                key = self._finding_key(result)
                if key in self._seen_findings:
                    result.status = TestStatus.REJECTED
                    result.observations["reason"] = (
                        "duplicate API finding already reported by an earlier probe")
                    result.observations["duplicate_of"] = self._seen_findings[key]
                    result.evidence = [e for e in result.evidence
                                       if e.kind not in {"diff", "authn_diff", "debug_exposure"}]
                else:
                    self._seen_findings[key] = result.test_id
            results.append(result)
        results.extend(self._token_leak_results())
        return results

    def _finding_key(self, result: TestResult) -> tuple:
        diff = next((e.differential for e in result.evidence
                     if isinstance(e.differential, dict)), {})
        # The endpoint is part of the identity: the same object reached through a
        # different documented interface is a separate authorization decision.
        return (self._run_id, result.target, result.category.value, result.endpoint,
                str(diff.get("resource", "")), str(diff.get("check", "")))

    def _prepare_identities(self, session: SessionManager, http: HttpClient) -> None:
        self._auth_errors = {}
        if session is None:
            for account in self.config.accounts:
                self._auth_errors[account.username] = "no session manager"
            return
        for account in self.config.accounts:
            if account.username not in session.accounts:
                session.add_account(account)
            stored = session.accounts[account.username]
            if stored.token or stored.cookies:
                continue
            if not self.config.login_url:
                self._auth_errors[account.username] = "no login URL or preloaded credential"
                continue
            try:
                session.login(
                    http, self._resolve(self.config.login_url), account.username,
                    as_json=self.config.login_as_json,
                    token_field=self.config.token_field,
                    user_field=self.config.user_field,
                    pass_field=self.config.pass_field)
            except _REQUEST_ERRORS as exc:
                self._auth_errors[account.username] = sanitize_diagnostic(
                    f"{type(exc).__name__}: {exc}",
                    extra_keys=tuple(self._sensitive_names)
                    + (self.config.pass_field, self.config.token_field))
                continue
            if session.auth(account.username).is_anonymous:
                self._auth_errors[account.username] = "login did not establish a session"

    def _auth(self, session: SessionManager, username: str) -> AuthContext:
        if not username:
            return session.anonymous()
        error = self._auth_errors.get(username)
        if error:
            raise ApiEngineError(f"identity {username!r} unavailable: {error}")
        try:
            auth = session.auth(username)
        except KeyError as exc:
            raise ApiEngineError(f"identity {username!r} is not configured") from exc
        if auth.is_anonymous:
            raise ApiEngineError(f"identity {username!r} has no authenticated context")
        return auth

    def test(self, hypothesis: Hypothesis, session, http: HttpClient, budget) -> TestResult:
        started = getattr(budget, "used", 0)
        check = hypothesis.data.get("check")
        probe = hypothesis.data.get("probe")
        try:
            if check == "bola":
                result = self._bola(hypothesis, probe, http, session)
            elif check == "role":
                result = self._role(hypothesis, probe, http, session)
            elif check == "jwt":
                result = self._jwt(hypothesis, probe, http, session,
                                   defect=hypothesis.data.get("defect", ""))
            elif check == "debug":
                result = self._debug(hypothesis, probe, http, session)
            elif check == "introspection":
                result = self._introspection(hypothesis, probe, http, session)
            else:
                result = self._inconclusive(hypothesis, f"unknown API check {check!r}")
        except BudgetExceeded as exc:
            result = self._inconclusive(hypothesis, f"request budget exhausted: {exc}")
        except _REQUEST_ERRORS as exc:
            result = self._inconclusive(
                hypothesis, sanitize_diagnostic(
                    f"request failed safely: {type(exc).__name__}: {exc}",
                    extra_keys=tuple(self._sensitive_names)
                    + (self.config.pass_field, self.config.token_field)))
        result.requests_used = max(0, getattr(budget, "used", 0) - started)
        result.t_end = _now()
        result.engine = self.name
        return result

    # -- result builders ---------------------------------------------------

    def _result(self, h: Hypothesis, status: TestStatus, *, title: str = "",
                observations: dict | None = None, cwe: str | None = None,
                auth: str = "anonymous") -> TestResult:
        return TestResult(
            test_id=new_test_id(), category=h.category, target=h.target,
            endpoint=h.endpoint, status=status, auth_context=auth,
            title=title or h.rationale, observations=dict(observations or {}),
            preconditions=list(h.preconditions), cwe_id=cwe, engine=self.name,
            t_start=_now(), exercise_run_id=self._run_id,
            sensitive_fields=tuple(self._sensitive_names))

    def _inconclusive(self, h: Hypothesis, reason: str, *,
                      observations: dict | None = None) -> TestResult:
        reason = sanitize_diagnostic(reason, extra_keys=tuple(self._sensitive_names))
        observed = {"check": h.data.get("check", ""), "reason": reason}
        observed.update(observations or {})
        result = self._result(h, TestStatus.INCONCLUSIVE, observations=observed)
        result.add_evidence("response", "test could not complete", reason,
                            independently_validated=False,
                            sensitive_values=result.sensitive_values,
                            sensitive_fields=result.sensitive_fields)
        return result

    def _rejected(self, h: Hypothesis, reason: str, probe: object,
                  note: str, *, observations: dict | None = None) -> TestResult:
        observed = {"check": h.data.get("check", ""), "reason": reason,
                    "probe": getattr(probe, "name", str(probe))}
        observed.update(observations or {})
        result = self._result(h, TestStatus.REJECTED, observations=observed)
        result.add_evidence("response", reason, note, independently_validated=False,
                            sensitive_values=result.sensitive_values,
                            sensitive_fields=result.sensitive_fields)
        return result

    def _http_metadata(self, result: TestResult, resp: Response, note: str) -> None:
        result.add_evidence(
            "response", note,
            sanitize_diagnostic(
                f"status={resp.status} bytes={len(resp.body or '')} url={resp.url}",
                extra_keys=tuple(self._sensitive_names)),
            independently_validated=False,
            sensitive_values=result.sensitive_values,
            sensitive_fields=result.sensitive_fields)

    # -- request plumbing --------------------------------------------------

    def _identity_headers(self, auth: AuthContext | None, headers: dict | None,
                          cookies: dict | None) -> dict:
        """Merge one identity with explicitly configured request context.

        A conflicting Authorization value, or a cookie that would shadow a bearer
        identity, is refused instead of guessed. Cookies never leak between probes:
        every call builds a fresh mapping.
        """
        out: dict[str, str] = {}
        probe_cookie_header = ""
        probe_authz: str | None = None
        for key, value in (headers or {}).items():
            lowered = str(key).lower()
            if lowered == "cookie":
                probe_cookie_header = str(value)
            elif lowered == "authorization":
                probe_authz = str(value)
            else:
                out[str(key)] = str(value)
        for name, value in (cookies or {}).items():
            _check_cookie_pair(str(name), str(value))
        auth_headers = dict(getattr(auth, "headers", {}) or {}) if auth is not None else {}
        auth_cookie = _parse_cookie_header(auth_headers.get("Cookie", "")) \
            if auth_headers.get("Cookie") else {}
        auth_authz = auth_headers.get("Authorization")
        if auth_authz and probe_authz and auth_authz != probe_authz:
            raise ApiEngineError("probe Authorization conflicts with the configured identity")
        if auth_cookie and probe_authz:
            raise ApiEngineError("probe Authorization conflicts with a cookie identity")
        merged = _merge_cookie_maps(
            auth_cookie,
            _parse_cookie_header(probe_cookie_header) if probe_cookie_header else {},
            {str(k): str(v) for k, v in (cookies or {}).items()})
        for key, value in auth_headers.items():
            if str(key).lower() not in {"cookie", "authorization"}:
                out[str(key)] = str(value)
        chosen = auth_authz or probe_authz
        if chosen:
            out["Authorization"] = chosen
        if merged:
            out["Cookie"] = "; ".join(f"{k}={v}" for k, v in merged.items())
        return out

    def _send(self, http: HttpClient, method: str, url: str, *,
              json_body: dict | None = None, form: dict | None = None,
              auth: AuthContext | None = None, headers: dict | None = None,
              cookies: dict | None = None) -> Response:
        method = _method(method, "GET")
        request_headers = self._identity_headers(auth, headers, cookies)
        if method == "GET":
            return http.get(_with_params(url, form or {}), auth=None,
                            headers=request_headers)
        if json_body is not None:
            request_headers["Content-Type"] = "application/json"
            return http.request(method, url, data=json.dumps(json_body), auth=None,
                                headers=request_headers)
        request_headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
        return http.request(method, url, data=urlencode(form or {}), auth=None,
                            headers=request_headers)

    @staticmethod
    def _request_record(method: str, url: str, body: dict | None = None) -> dict:
        record = {"method": method.upper(), "url": url}
        if body is not None:
            record["body"] = json.dumps(body, sort_keys=True)[:_MAX_BODY_RECORD]
        return record

    @staticmethod
    def _request_values(body: dict | None, url: str, headers: dict | None,
                        cookies: dict | None) -> set:
        values: set[str] = set()

        def add(value: object) -> None:
            text = str(value)
            if text:
                values.add(text)
                values.add(unquote_plus(text))

        for value in (body or {}).values() if isinstance(body, dict) else []:
            add(value)
        try:
            for _, value in parse_qsl(urlsplit(url).query, keep_blank_values=True):
                add(value)
        except ValueError:
            pass
        for value in (headers or {}).values():
            add(value)
        for value in (cookies or {}).values():
            add(value)
        return values

    @staticmethod
    def _reflected(value: str, supplied: set) -> bool:
        return bool(value) and (value in supplied or unquote_plus(value) in supplied)

    def _add_typed_evidence(self, result: TestResult, *, claim: str, check: str,
                            probe_name: str, request: dict, resource: str,
                            observations: dict, differential: dict, summary: str,
                            detail: str) -> None:
        """Attach a signed observation capability to a typed claim's evidence."""
        if claim in {"bola", "idor", "broken_object_auth", "privilege_escalation"}:
            oracle = AUTHORIZATION_ORACLE
            version = "authz-attest-v1"
            problems = authorization_differential_problems(
                claim, differential, target=str(request.get("url", "")))
        elif claim == "jwt":
            oracle = AUTHN_ORACLE
            version = "api-attest-v1"
            problems = authentication_differential_problems(
                differential, target=str(request.get("url", "")), observed=summary)
        else:
            oracle = DEBUG_ORACLE
            version = "api-attest-v1"
            problems = debug_exposure_problems(
                differential, target=str(request.get("url", "")), observed=summary)
        if problems:
            raise ApiEngineError("typed evidence is ambiguous: " + "; ".join(problems))
        payload = attestation.observation_payload(
            engine=self.name, claim=claim, check=check, run_id=self._run_id,
            asset=result.target, probe=probe_name, resource=resource, request=request,
            observations=observations, differential=differential, observed=summary,
            version=version)
        result.add_evidence(
            oracle, summary, detail, oracle=oracle, independently_validated=True,
            differential=differential, attestation=attestation.issue(payload),
            attestation_payload=payload, sensitive_values=result.sensitive_values,
            sensitive_fields=result.sensitive_fields)


    # -- A. BOLA / broken object-level authorization -----------------------

    def _resolve(self, url: object) -> str:
        text = str(url or "")
        if text.startswith("/") and not text.startswith("//"):
            if not self._base_url:
                raise ApiEngineError("a relative probe endpoint needs a base URL")
            return self._base_url.rstrip("/") + text
        return text

    def _object_url(self, probe: ApiObjectProbe, object_id: str) -> str:
        endpoint = self._resolve(probe.endpoint)
        if probe.location == "path":
            return _render(endpoint, object_id)
        if probe.location == "query":
            return _with_params(endpoint, {probe.param: object_id})
        return endpoint

    def _object_body(self, probe: ApiObjectProbe, object_id: str) -> dict | None:
        if probe.location == "json":
            return {probe.param: object_id, **probe.data}
        if probe.location == "graphql":
            return {"query": probe.query,
                    "variables": {**probe.data, probe.param: object_id}}
        return None

    def _send_object(self, http: HttpClient, probe: ApiObjectProbe, object_id: str,
                     auth: AuthContext) -> tuple[Response, str, dict | None]:
        url = self._object_url(probe, object_id)
        body = self._object_body(probe, object_id)
        if probe.location in {"json", "graphql"}:
            response = self._send(http, "POST", url, json_body=body, auth=auth,
                                  headers=probe.headers, cookies=probe.cookies)
            return response, url, body
        if probe.method.upper() == "POST" and probe.data:
            body = dict(probe.data)
            response = self._send(http, "POST", url, json_body=body, auth=auth,
                                  headers=probe.headers, cookies=probe.cookies)
            return response, url, body
        response = self._send(http, probe.method, url,
                              form=probe.data if probe.method.upper() == "GET" else None,
                              auth=auth, headers=probe.headers, cookies=probe.cookies)
        return response, url, None

    def _bola(self, h: Hypothesis, probe: ApiObjectProbe, http: HttpClient,
              session: SessionManager) -> TestResult:
        if probe.attacker == probe.owner:
            return self._rejected(h, "attacker and owner are the same principal", probe,
                                  "same principal is a negative control")
        if probe.object_id == probe.own_object_id:
            return self._rejected(h, "target and own object identifiers are the same", probe,
                                  "same object is a negative control")
        own_marker = probe.own_marker or probe.attacker
        attacker_auth = self._auth(session, probe.attacker)
        owner_auth = self._auth(session, probe.owner)

        own_url = self._object_url(probe, probe.own_object_id)
        target_url = self._object_url(probe, probe.object_id)
        own_body = self._object_body(probe, probe.own_object_id)
        target_body = self._object_body(probe, probe.object_id)
        # Refuse an ambiguous identity before any request: path/query identifiers must
        # be named once; body/GraphQL identifiers must be the only identity value.
        for url, resource in ((own_url, probe.own_object_id),
                              (target_url, probe.object_id)):
            if probe.location in {"path", "query"}:
                problems = resource_identity_problems(resource, url)
                if problems:
                    return self._inconclusive(
                        h, "ambiguous request target refused: " + "; ".join(problems))
        for body, resource in ((own_body, probe.own_object_id),
                               (target_body, probe.object_id)):
            if body is not None and not resource_in_request_body(resource,
                                                                 json.dumps(body)):
                return self._inconclusive(
                    h, "request body does not bind the object identifier unambiguously")

        supplied = self._request_values(probe.data, target_url, probe.headers, probe.cookies)
        supplied.update({probe.object_id, probe.own_object_id})
        if probe.public:
            anonymous, _, _ = self._send_object(http, probe, probe.object_id,
                                                session.anonymous())
            value = _response_field(anonymous, probe.owner_field)
            observations = {
                "check": "bola", "probe": probe.name, "attacker": probe.attacker,
                "owner": probe.owner, "object_id": probe.object_id,
                "owner_field": probe.owner_field, "public": True,
                "anonymous_status": anonymous.status,
                "anonymous_marker": self._safe(probe.owner_field, value)}
            return self._rejected(h, "resource is configured as public by design", probe,
                                  "public resources are not cross-user findings",
                                  observations=observations)

        own, _, _ = self._send_object(http, probe, probe.own_object_id, attacker_auth)
        owned, _, _ = self._send_object(http, probe, probe.object_id, owner_auth)
        anonymous, _, _ = self._send_object(http, probe, probe.object_id,
                                            session.anonymous())
        cross, cross_url, cross_body = self._send_object(http, probe, probe.object_id,
                                                         attacker_auth)

        own_value = _response_field(own, probe.owner_field)
        owner_value = _response_field(owned, probe.owner_field)
        anon_value = _response_field(anonymous, probe.owner_field)
        cross_value = _response_field(cross, probe.owner_field)
        sensitive = is_sensitive_name(probe.owner_field, self._sensitive_names)
        sensitive_values = tuple(dict.fromkeys(
            (own_value, owner_value, anon_value, cross_value))) if sensitive else ()
        observations = {
            "check": "bola", "probe": probe.name, "attacker": probe.attacker,
            "owner": probe.owner, "object_id": probe.object_id,
            "own_object_id": probe.own_object_id, "owner_field": probe.owner_field,
            "location": probe.location,
            "own_status": own.status, "owner_status": owned.status,
            "anonymous_status": anonymous.status, "cross_status": cross.status,
            "own_marker": self._safe(probe.owner_field, own_value),
            "owner_marker": self._safe(probe.owner_field, owner_value),
            "anonymous_marker": self._safe(probe.owner_field, anon_value),
            "cross_marker": self._safe(probe.owner_field, cross_value)}

        if _error_response(own) or own_value != own_marker:
            return self._inconclusive(
                h, "attacker's own-object baseline was not a structured success",
                observations=observations)
        if _error_response(owned) or owner_value != probe.owner:
            return self._inconclusive(
                h, "owner's authorized baseline was not a structured success",
                observations=observations)
        if _ok(anonymous) and not _error_response(anonymous) and anon_value == probe.owner:
            return self._inconclusive(
                h, "anonymous access returned the owner marker; no cross-user boundary",
                observations=observations)
        if not _ok(cross) or _error_response(cross):
            return self._rejected(h, "cross-user request was denied or errored", probe,
                                  "authorization enforced or response was not usable",
                                  observations=observations)
        if self._reflected(cross_value, supplied):
            return self._inconclusive(
                h, "cross-user marker is reflected from attacker-controlled input; "
                   "authoritative server state is not established",
                observations=observations)
        if own_marker == probe.owner:
            return self._inconclusive(
                h, "attacker's own object carries the owner's marker; there is no "
                   "cross-user boundary to compare", observations=observations)
        if cross_value != probe.owner:
            if not cross_value:
                return self._inconclusive(
                    h, "cross-user response did not expose the structured owner field",
                    observations=observations)
            return self._rejected(h, "cross-user response did not return the owner marker",
                                  probe, "response content did not prove ownership",
                                  observations=observations)

        request = self._request_record(probe.method, cross_url, cross_body)
        differential = {
            "version": "authz-v1", "check": "horizontal_object",
            "attacker": probe.attacker, "owner": probe.owner,
            "resource": probe.object_id, "own_resource": probe.own_object_id,
            "field": probe.owner_field, "baseline_expected": own_marker,
            "baseline": {"principal": probe.attacker, "status": own.status,
                         "value": own_value},
            "owner_baseline": {"principal": probe.owner, "status": owned.status,
                               "value": owner_value},
            "anonymous": {"status": anonymous.status, "value": anon_value},
            "candidate": {"principal": probe.attacker, "status": cross.status,
                          "value": cross_value},
            "request": request,
        }
        result = self._result(
            h, TestStatus.VERIFIED,
            title=f"Cross-user object access: {probe.name}",
            observations=observations, cwe=probe.cwe, auth=probe.attacker)
        result.sensitive_values = sensitive_values
        self._add_typed_evidence(
            result, claim=h.category.value, check="horizontal_object",
            probe_name=probe.name, request=request, resource=probe.object_id,
            observations=observations, differential=differential,
            summary=f"{probe.attacker} read {probe.owner}'s object {probe.object_id}",
            detail=f"location={probe.location} own_status={own.status} "
                   f"owner_status={owned.status} cross_status={cross.status} "
                   f"owner_field={probe.owner_field} "
                   f"cross_marker={self._safe(probe.owner_field, cross_value)}")
        self._http_metadata(result, cross, "cross-user request")
        return result

    # -- B. role-restricted operation (GraphQL mutation / function authz) ---

    def _send_role(self, http: HttpClient, probe: ApiRoleProbe, auth: AuthContext
                   ) -> tuple[Response, str, dict | None]:
        body = ({"query": probe.query, "variables": dict(probe.variables)}
                if probe.query else (dict(probe.data) if probe.data else None))
        endpoint = self._resolve(probe.endpoint)
        if probe.method.upper() == "GET":
            return (self._send(http, "GET", endpoint, form=body, auth=auth,
                               headers=probe.headers, cookies=probe.cookies),
                    endpoint, None)
        response = self._send(http, "POST", endpoint, json_body=body, auth=auth,
                              headers=probe.headers, cookies=probe.cookies)
        return response, endpoint, body

    def _role(self, h: Hypothesis, probe: ApiRoleProbe, http: HttpClient,
              session: SessionManager) -> TestResult:
        if probe.low_user == probe.admin_user:
            return self._rejected(h, "low and admin identities are the same", probe,
                                  "same principal is a negative control")
        low_auth = self._auth(session, probe.low_user)
        admin_auth = self._auth(session, probe.admin_user)
        admin, url, body = self._send_role(http, probe, admin_auth)
        low, _, _ = self._send_role(http, probe, low_auth)
        admin_value = _response_field(admin, probe.marker_field)
        low_value = _response_field(low, probe.marker_field)
        sensitive = is_sensitive_name(probe.marker_field, self._sensitive_names)
        sensitive_values = tuple(dict.fromkeys(
            (admin_value, low_value, probe.required_marker))) if sensitive else ()
        observations = {
            "check": "role", "probe": probe.name, "low_user": probe.low_user,
            "admin_user": probe.admin_user, "marker_field": probe.marker_field,
            "required_marker": self._safe(probe.marker_field, probe.required_marker),
            "admin_status": admin.status, "low_status": low.status,
            "admin_marker": self._safe(probe.marker_field, admin_value),
            "low_marker": self._safe(probe.marker_field, low_value)}
        supplied = self._request_values(body, url, probe.headers, probe.cookies)
        if _error_response(admin) or admin_value != probe.required_marker:
            return self._inconclusive(
                h, "admin baseline was not a structured success with the protected marker",
                observations=observations)
        if self._reflected(admin_value, supplied):
            return self._inconclusive(
                h, "admin marker is reflected from attacker-controlled input; "
                   "authoritative server state is not established",
                observations=observations)
        if not _ok(low) or _error_response(low):
            return self._rejected(h, "low-privilege operation was denied or errored", probe,
                                  "authorization enforced or response was not usable",
                                  observations=observations)
        if self._reflected(low_value, supplied):
            return self._inconclusive(
                h, "low-privilege marker is reflected from attacker-controlled input; "
                   "authoritative server state is not established",
                observations=observations)
        if low_value != probe.required_marker:
            if not low_value:
                return self._inconclusive(
                    h, "low-privilege response did not expose the protected field",
                    observations=observations)
            return self._rejected(h, "low-privilege request did not reach the protected marker",
                                  probe, "protected state not reached",
                                  observations=observations)
        request = self._request_record(probe.method, url, body)
        differential = {
            "version": "authz-v1", "check": "vertical",
            "low_user": probe.low_user, "admin_user": probe.admin_user,
            "field": probe.marker_field, "required_marker": probe.required_marker,
            "resource": _path_of(self._resolve(probe.endpoint)),
            "baseline": {"principal": probe.admin_user, "status": admin.status,
                         "value": admin_value},
            "candidate": {"principal": probe.low_user, "status": low.status,
                          "value": low_value},
            "request": request,
        }
        result = self._result(
            h, TestStatus.VERIFIED,
            title=f"Role-restricted API operation reachable by a low-privilege identity: "
                  f"{probe.name}",
            observations=observations, cwe=probe.cwe, auth=probe.low_user)
        result.sensitive_values = sensitive_values
        self._add_typed_evidence(
            result, claim=h.category.value, check="vertical", probe_name=probe.name,
            request=request, resource=_path_of(self._resolve(probe.endpoint)),
            observations=observations, differential=differential,
            summary=f"{probe.low_user} reached the protected marker",
            detail=f"admin_status={admin.status} low_status={low.status} "
                   f"marker_field={probe.marker_field} "
                   f"low_marker={self._safe(probe.marker_field, low_value)}")
        self._http_metadata(result, low, "low-privilege request")
        return result

    def _safe(self, field: str, value: str) -> str:
        return (redact(value) if is_sensitive_name(field, self._sensitive_names) and value
                else value)


    # -- C. JWT / bearer token validation ----------------------------------

    def _jwt_request(self, http: HttpClient, probe: JWTProbe,
                     headers: dict) -> Response:
        endpoint = self._resolve(probe.endpoint)
        if probe.method.upper() == "GET":
            return http.get(_with_params(endpoint, probe.data or {}),
                            headers=headers, auth=None)
        headers = {**headers, "Content-Type": "application/json"}
        return http.request(probe.method, endpoint,
                            data=json.dumps(probe.data or {}), headers=headers, auth=None)

    def _jwt(self, h: Hypothesis, probe: JWTProbe, http: HttpClient,
             session: SessionManager, *, defect: str) -> TestResult:
        if not probe.allow_token_mutation:
            return self._inconclusive(
                h, "token mutation is not enabled for this probe; refusing to forge "
                   "tokens without an explicit synthetic-target opt-in")
        if defect not in _JWT_CHECKS:
            return self._inconclusive(h, f"unknown JWT check {defect!r}")
        auth = self._auth(session, probe.user)
        auth_headers = dict(getattr(auth, "headers", {}) or {})
        match = _BEARER_RE.match(auth_headers.get("Authorization", ""))
        if match is None:
            return self._inconclusive(
                h, "the configured identity is not bearer-authenticated")
        valid_token = match.group(1)
        header, claims, parts = _decode_jwt(valid_token)
        if parts != 3 or not isinstance(header, dict) or not isinstance(claims, dict):
            return self._inconclusive(h, "the identity's token is not a parseable JWT")

        endpoint = self._resolve(probe.endpoint)
        baseline = self._send(http, probe.method, endpoint,
                              json_body=(probe.data if probe.method.upper() != "GET" else None),
                              form=(probe.data if probe.method.upper() == "GET" else None),
                              auth=auth, headers=probe.headers, cookies=probe.cookies)
        expected = _response_field(baseline, probe.protected_field)
        observations = {
            "check": "jwt", "defect": defect, "probe": probe.name,
            "principal": probe.user, "protected_field": probe.protected_field,
            "baseline_status": baseline.status,
            "baseline_marker": self._safe(probe.protected_field, expected),
            "algorithm": str(header.get("alg", "")),
        }
        if not _ok(baseline) or _error_response(baseline):
            return self._inconclusive(
                h, "valid-token baseline was not a structured success",
                observations=observations)
        if not expected:
            return self._inconclusive(
                h, "valid-token baseline did not expose the protected field",
                observations=observations)
        if probe.expected_value and expected != probe.expected_value:
            return self._inconclusive(
                h, "valid-token baseline did not return the configured protected value",
                observations=observations)

        anonymous = self._send(http, probe.method, endpoint,
                               json_body=(probe.data if probe.method.upper() != "GET" else None),
                               form=(probe.data if probe.method.upper() == "GET" else None),
                               auth=session.anonymous(), headers=probe.headers,
                               cookies=probe.cookies)
        anon_value = _response_field(anonymous, probe.protected_field)
        observations.update({"anonymous_status": anonymous.status,
                             "anonymous_marker": self._safe(probe.protected_field,
                                                            anon_value)})
        if _ok(anonymous) and not _error_response(anonymous) and anon_value == expected:
            return self._inconclusive(
                h, "the protected marker is reachable without a token; the endpoint "
                   "does not require authentication", observations=observations)

        built = self._mutated_token(probe, defect, header, claims)
        if built[0] is None:
            return self._inconclusive(h, built[2], observations=observations)
        candidate_token, token_record = built[0], built[1]
        checked_at = int(time.time())
        candidate_headers = {
            str(k): str(v) for k, v in (probe.headers or {}).items()
            if str(k).lower() not in {"authorization", "cookie"}}
        for key, value in auth_headers.items():
            if str(key).lower() not in {"authorization", "cookie"}:
                candidate_headers[str(key)] = str(value)
        candidate_headers["Authorization"] = f"Bearer {candidate_token}"
        candidate = self._jwt_request(http, probe, candidate_headers)
        candidate_value = _response_field(candidate, probe.protected_field)
        supplied = self._request_values(probe.data, endpoint,
                                        probe.headers, probe.cookies)
        observations.update({
            "candidate_status": candidate.status,
            "candidate_marker": self._safe(probe.protected_field, candidate_value),
            "token_digest": token_record.get("digest", ""),
            "token_header": token_record.get("header", {}),
            "token_claims": redact_structure(token_record.get("claims", {})),
            "signature_valid": token_record.get("signature_valid"),
        })
        if not _ok(candidate) or _error_response(candidate):
            return self._rejected(
                h, "the server rejected the invalid token", probe,
                f"status={candidate.status}; the token defect was refused",
                observations=observations)
        if self._reflected(candidate_value, supplied):
            return self._inconclusive(
                h, "candidate marker is reflected from probe input; server state is not "
                   "established", observations=observations)
        if not candidate_value:
            return self._inconclusive(
                h, "the invalid token was accepted but no protected state was returned",
                observations=observations)
        if candidate_value != expected:
            return self._rejected(
                h, "the invalid token did not reach the valid identity's protected state",
                probe, "accepted response did not contain the protected marker",
                observations=observations)

        request = self._request_record(probe.method, endpoint,
                                       probe.data if probe.method.upper() != "GET" else None)
        differential = {
            "version": AUTHN_EVIDENCE_VERSION, "check": defect,
            "principal": probe.user, "field": probe.protected_field,
            "baseline_expected": expected, "checked_at": checked_at,
            "request": request,
            "baseline": {"principal": probe.user, "status": baseline.status,
                         "value": expected},
            "candidate": {"principal": probe.user, "status": candidate.status,
                          "value": candidate_value},
            "unauthenticated": {"status": anonymous.status, "value": anon_value},
            "baseline_token_digest": _digest_token(valid_token),
            "token": {**token_record, "defect": defect},
        }
        result = self._result(
            h, TestStatus.VERIFIED,
            title=f"Invalid JWT accepted ({defect}): {probe.name}",
            observations=observations, cwe=probe.cwe, auth=probe.user)
        result.sensitive_values = (valid_token, candidate_token)
        self._add_typed_evidence(
            result, claim="jwt", check=defect, probe_name=probe.name, request=request,
            resource=_path_of(endpoint), observations=observations,
            differential=differential,
            summary=f"invalid JWT ({defect}) was accepted and returned the protected "
                    f"marker {expected}",
            detail=f"baseline_status={baseline.status} candidate_status={candidate.status} "
                   f"anonymous_status={anonymous.status} algorithm={header.get('alg', '')} "
                   f"token_digest={token_record.get('digest', '')[:16]}")
        self._http_metadata(result, candidate, "invalid-token request")
        return result

    def _mutated_token(self, probe: JWTProbe, defect: str, header: dict,
                       claims: dict) -> tuple:
        """Build one deliberately invalid token from the identity's own token.

        Only synthetic lab keys are used; the raw token is never recorded. Every
        defect is re-derivable from the recorded header/claims by the trust layer.
        """
        now = int(time.time())
        algorithm = str(header.get("alg") or probe.algorithm or "HS256").upper()
        typ = str(header.get("typ") or "JWT")
        if defect == "malformed":
            candidate = (f"PDLAB-NOT-A-JWT.{secrets.token_hex(6)}."
                         f"{secrets.token_hex(6)}.{secrets.token_hex(6)}")
            return candidate, {
                "digest": _digest_token(candidate), "header": {}, "claims": {},
                "defect": defect, "parsed": False,
                "parts": len(candidate.split(".")), "signature_present": False,
            }, ""
        if defect == "alg_none":
            new_header = {"alg": "none", "typ": typ}
            candidate = _encode_jwt(new_header, claims, signature=b"")
            return candidate, {
                "digest": _digest_token(candidate), "header": new_header,
                "claims": redact_structure(dict(claims)), "defect": defect,
                "parsed": True, "parts": 3, "signature_present": False,
                "signature_valid": False, "key_id": "none",
            }, ""
        if not probe.signing_key:
            return None, None, ("no synthetic signing key is configured for this probe; "
                                "refusing to guess a key")
        if algorithm not in _HMAC_ALGORITHMS:
            return None, None, (f"only HMAC synthetic keys are supported for mutation "
                                f"(got {algorithm})")
        new_claims = dict(claims)
        key = probe.signing_key
        signature_valid = True
        key_id = "synthetic-lab-key"
        expected_issuer = ""
        expected_audience = ""
        if defect == "expired":
            new_claims["exp"] = now - 120
            new_claims["nbf"] = min(int(claims.get("nbf", now - 300)), now - 240)
        elif defect == "not_yet_valid":
            new_claims["nbf"] = now + 3600
            new_claims["exp"] = now + 7200
        elif defect == "wrong_issuer":
            expected_issuer = probe.expected_issuer or str(claims.get("iss")
                                                           or "pandemonium-expected")
            new_claims["iss"] = expected_issuer + "-untrusted"
        elif defect == "wrong_audience":
            expected_audience = probe.expected_audience or str(claims.get("aud")
                                                              or "pandemonium-api")
            new_claims["aud"] = expected_audience + "-other"
        elif defect == "invalid_signature":
            key = secrets.token_hex(16)
            signature_valid = False
            key_id = "wrong-key-" + secrets.token_hex(4)
        new_header = {**header, "alg": algorithm, "typ": typ}
        candidate = _encode_jwt(new_header, new_claims,
                                key=key.encode("utf-8"), algorithm=algorithm)
        return candidate, {
            "digest": _digest_token(candidate), "header": new_header,
            "claims": redact_structure(new_claims), "defect": defect,
            "parsed": True, "parts": 3, "signature_present": True,
            "signature_valid": signature_valid, "key_id": key_id,
            "expected_issuer": expected_issuer,
            "expected_audience": expected_audience,
        }, ""


    # -- D. exposed debug / development routes -----------------------------

    def _debug(self, h: Hypothesis, probe: DebugProbe, http: HttpClient,
               session: SessionManager) -> TestResult:
        auth = self._auth(session, probe.user) if probe.user else session.anonymous()
        response = self._send(http, probe.method, probe.url, auth=auth,
                              headers=probe.headers, cookies=probe.cookies)
        body = response.body or ""
        observations = {"check": "debug", "probe": probe.name,
                        "route": _path_of(probe.url), "status": response.status}
        if not _ok(response):
            return self._rejected(
                h, f"route did not return a usable success (status={response.status})",
                probe, f"status={response.status}; no exposure observed",
                observations=observations)
        if not body.strip():
            return self._rejected(h, "route returned an empty response", probe,
                                  "an empty route is not a disclosure",
                                  observations=observations)

        control_url = probe.control_url or self.config.control_url
        if not control_url or same_request_target(control_url, probe.url):
            return self._inconclusive(
                h, "no distinct benign control route is configured; cannot prove the "
                   "disclosure is not ambient", observations=observations)
        control = self._send(http, "GET", control_url, auth=session.anonymous())
        control_body = control.body or ""
        observations["control_status"] = control.status

        canary = probe.canary or self.config.debug_canary
        disclosures = _classify_disclosures(body, probe.url)
        required = set(probe.required_disclosures)
        request_values = self._request_values(None, probe.url, probe.headers, probe.cookies)
        if canary and canary in body:
            if self._reflected(canary, request_values):
                return self._inconclusive(
                    h, "the canary was sent in the request (reflection, not disclosure)",
                    observations=observations)
            if canary in control_body:
                return self._inconclusive(
                    h, "the control route already contains the canary; the disclosure is "
                       "ambient", observations=observations)
            disclosures = disclosures or ["configuration"]
            if required and not required.issubset(set(disclosures)):
                return self._inconclusive(
                    h, "the route did not disclose the required indicator classes",
                    observations={**observations, "disclosures": sorted(disclosures)})
            mode = "canary"
            excerpt = _safe_excerpt(body)
            differential = {
                "version": DEBUG_EVIDENCE_VERSION, "mode": mode,
                "disclosures": sorted(disclosures), "route": _path_of(probe.url),
                "request": {"method": probe.method, "url": probe.url},
                "response": {"status": response.status, "excerpt": excerpt},
                "control": {"url": control_url, "status": control.status,
                            "canary_absent": canary not in control_body,
                            "excerpt": _safe_excerpt(control_body)},
                "canary": {"marker": canary, "protected": True, "in_request": False,
                           "in_response": True, "occurrences": body.count(canary)},
            }
            summary = (f"debug route {_path_of(probe.url)} disclosed synthetic canary "
                       f"{canary}")
            detail = (f"status={response.status} disclosures={sorted(disclosures)} "
                      f"control_status={control.status}")
        else:
            keys = _sensitive_keys_in_body(body)
            if not keys:
                return self._rejected(
                    h, "route exists but discloses no sensitive information", probe,
                    "a route name alone is not evidence; the body held no canary and no "
                    "credential-bearing configuration",
                    observations={**observations,
                                  "disclosures": sorted(disclosures)})
            disclosures = disclosures or ["configuration"]
            if required and not required.issubset(set(disclosures)):
                return self._inconclusive(
                    h, "the route did not disclose the required indicator classes",
                    observations={**observations, "disclosures": sorted(disclosures)})
            control_keys = _sensitive_keys_in_body(control_body)
            if control_keys:
                return self._inconclusive(
                    h, "the control route also exposes sensitive configuration",
                    observations={**observations, "control_keys": len(control_keys)})
            mode = "sensitive_keys"
            excerpt = _redacted_excerpt(body)
            differential = {
                "version": DEBUG_EVIDENCE_VERSION, "mode": mode,
                "disclosures": sorted(disclosures), "route": _path_of(probe.url),
                "request": {"method": probe.method, "url": probe.url},
                "response": {"status": response.status, "excerpt": excerpt},
                "control": {"url": control_url, "status": control.status,
                            "canary_absent": True, "excerpt": _safe_excerpt(control_body)},
                "sensitive_keys": keys,
            }
            summary = (f"debug route {_path_of(probe.url)} disclosed sensitive "
                       f"configuration keys: {', '.join(keys[:5])}")
            detail = (f"status={response.status} disclosures={sorted(disclosures)} "
                      f"keys={keys[:10]} values=redacted")
        result = self._result(
            h, TestStatus.VERIFIED,
            title=f"Exposed debug endpoint discloses sensitive information: "
                  f"{_path_of(probe.url)}",
            observations={**observations, "mode": mode,
                          "disclosures": sorted(disclosures)},
            cwe=probe.cwe)
        self._add_typed_evidence(
            result, claim="debug_endpoint", check="debug_exposure",
            probe_name=probe.name, request={"method": probe.method, "url": probe.url},
            resource=_path_of(probe.url), observations=observations,
            differential=differential, summary=summary, detail=detail)
        self._http_metadata(result, response, "debug route request")
        return result

    # -- E. GraphQL introspection (information only) -----------------------

    def _introspection(self, h: Hypothesis, endpoint: str, http: HttpClient,
                       session: SessionManager) -> TestResult:
        endpoint = self._resolve(endpoint)
        query = {"query": "{ __schema { queryType { name } } }"}
        response = self._send(http, "POST", endpoint, json_body=query,
                              auth=session.anonymous())
        observations = {"check": "introspection", "status": response.status,
                        "endpoint": _path_of(endpoint)}
        if not _ok(response):
            return self._rejected(h, "GraphQL endpoint did not answer introspection",
                                  endpoint, f"status={response.status}",
                                  observations=observations)
        data = _json_object(response.body or "", response.header("Content-Type")) or {}
        schema = None
        if isinstance(data.get("data"), dict):
            schema = data["data"].get("__schema")
        if isinstance(schema, dict):
            observations.update({"introspection": "enabled",
                                 "query_type": str((schema.get("queryType") or {}).get("name", ""))})
            result = self._result(
                h, TestStatus.INCONCLUSIVE,
                title="GraphQL introspection is enabled",
                observations={**observations,
                              "reason": ("schema introspection is enabled; this is "
                                         "information exposure only, not a verified "
                                         "authorization or data-access flaw")})
            result.add_evidence(
                "response", "GraphQL introspection responded with a schema",
                "introspection enabled is reported as information, never as proof of a "
                "vulnerability", independently_validated=False,
                sensitive_values=result.sensitive_values,
                sensitive_fields=result.sensitive_fields)
            return result
        observations.update({"introspection": "disabled"})
        result = self._result(
            h, TestStatus.REJECTED,
            title="GraphQL introspection is disabled",
            observations={**observations,
                          "reason": ("introspection is disabled; that is not proof the "
                                     "API is secure")})
        result.add_evidence(
            "response", "GraphQL introspection was refused or returned no schema",
            "disabled introspection is the expected hardening, not a security guarantee",
            independently_validated=False, sensitive_values=result.sensitive_values,
            sensitive_fields=result.sensitive_fields)
        return result


# --- JWT helpers (synthetic lab tokens only) -------------------------------

_HMAC_ALGORITHMS = {"HS256": hashlib.sha256, "HS384": hashlib.sha384,
                    "HS512": hashlib.sha512}


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(text: str) -> bytes:
    padded = text + "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def _encode_jwt(header: dict, claims: dict, *, key: bytes = b"",
                algorithm: str = "HS256", signature: bytes | None = None) -> str:
    head = _b64url(json.dumps(header, sort_keys=True, separators=(",", ":")).encode())
    body = _b64url(json.dumps(claims, sort_keys=True, separators=(",", ":")).encode())
    signing_input = f"{head}.{body}".encode("ascii")
    if signature is not None:
        sig = signature
    elif algorithm in _HMAC_ALGORITHMS and key:
        sig = hmac.new(key, signing_input, _HMAC_ALGORITHMS[algorithm]).digest()
    else:
        sig = b""
    return f"{head}.{body}.{_b64url(sig)}"


def _decode_jwt(token: object) -> tuple[dict | None, dict | None, int]:
    parts = str(token or "").split(".")
    if len(parts) != 3:
        return None, None, len(parts)
    try:
        header = json.loads(_b64url_decode(parts[0]))
        claims = json.loads(_b64url_decode(parts[1]))
    except (ValueError, TypeError):
        return None, None, 3
    return (header if isinstance(header, dict) else None,
            claims if isinstance(claims, dict) else None, 3)


def _digest_token(token: object) -> str:
    return hashlib.sha256(str(token or "").encode("utf-8", "replace")).hexdigest()


# --- debug-route classification -------------------------------------------

def _sensitive_keys_in_body(text: object) -> list[str]:
    """Credential-bearing configuration key names present in a response body."""
    body = str(text or "")
    found: list[str] = []
    skip_value = {"bearer", "basic", "none", "true", "false", "null", "undefined",
                  "disabled", "enabled", "redacted"}
    skip_suffix = ("_type", "_scheme", "_header", "_format", "_length", "_enabled",
                   "_required", "_count")

    def consider(name: object, value: object) -> None:
        key = str(name or "").strip()
        if not key or not is_sensitive_name(key):
            return
        if key.lower().endswith(skip_suffix):
            return
        if isinstance(value, bool) or value is None:
            return
        rendered = str(value).strip()
        if not rendered or rendered.lower() in skip_value:
            return
        if rendered.startswith("<redacted"):
            return
        if len(rendered) < 6:
            return
        found.append(key)

    try:
        data = json.loads(body)
    except (ValueError, TypeError):
        data = None
    if isinstance(data, (dict, list)):
        def walk(node: object) -> None:
            if isinstance(node, dict):
                for key, value in node.items():
                    if isinstance(value, (dict, list)):
                        walk(value)
                    else:
                        consider(key, value)
            elif isinstance(node, list):
                for item in node:
                    walk(item)
        walk(data)
    else:
        for match in re.finditer(r"(?m)^\s*([A-Za-z][A-Za-z0-9_.-]{2,})\s*[=:]\s*(\S+)",
                                 body):
            consider(match.group(1), match.group(2))
        for match in re.finditer(r'"([A-Za-z][A-Za-z0-9_.-]{2,})"\s*:\s*"([^"]+)"', body):
            consider(match.group(1), match.group(2))
    return sorted(dict.fromkeys(found))


def _classify_disclosures(text: object, path: str) -> list[str]:
    """Classify what a route actually disclosed (never from the route name alone)."""
    body = str(text or "")
    low = body.lower()
    lowered_path = str(path or "").lower()
    found: list[str] = []
    if ("traceback (most recent call last)" in low or '"stack"' in low
            or "stacktrace" in low or " at java." in low
            or "exception in thread" in low):
        found.append("stack_trace")
    if "environ" in low or re.search(
            r"(?m)^\s*(PATH|HOME|PYTHONPATH|LD_LIBRARY_PATH|NODE_ENV|USER|SHELL)\s*[:=]",
            body):
        found.append("environment")
    if _sensitive_keys_in_body(body):
        found.append("configuration")
    if any(marker in low for marker in ("werkzeug debugger", "django debug",
                                        "debug toolbar", "debug console", "graphiql",
                                        "playground", "__debug__")):
        found.append("debug_console")
    if any(hint in lowered_path for hint in _TEST_HINTS):
        found.append("test_route")
    if any(marker in low for marker in ("swagger", "openapi", "__schema",
                                        "api documentation")):
        found.append("api_documentation")
    elif any(hint in lowered_path for hint in _DOC_HINTS):
        found.append("api_documentation")
    return sorted(dict.fromkeys(found))


def _safe_excerpt(text: object, limit: int = _MAX_EXCERPT) -> str:
    """Bound a response excerpt and mask any token-like string."""
    body = str(text or "")
    body = _JWT_RE.sub(lambda match: redact(match.group(0)), body)
    body = sanitize_diagnostic(body, extra_keys=())
    return body[:limit]


def _redacted_excerpt(text: object, limit: int = _MAX_EXCERPT) -> str:
    """Bound an excerpt whose credential values are replaced by redaction markers."""
    body = str(text or "")
    try:
        data = json.loads(body)
    except (ValueError, TypeError):
        rendered = sanitize_diagnostic(body, extra_keys=())
    else:
        rendered = json.dumps(redact_structure(data), sort_keys=True)
    rendered = _JWT_RE.sub(lambda match: redact(match.group(0)), rendered)
    return rendered[:limit]
