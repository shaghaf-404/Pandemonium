"""Business logic and access-control probing (SRS M02-03).

The engine tests *authorization decisions*, not response shapes. Every check is
configured with synthetic principals and known ownership/state, so a finding
needs a controlled differential:

* horizontal object access: A's own object, B's object as B, and B's object as A
  are compared; A's cross-user response must contain B's stable owner marker;
* vertical access: an admin baseline must expose the protected marker, then the
  low-privilege request must expose the same marker;
* parameter/business-rule tampering: a server-side read-back must change to the
  forbidden value; reflected input alone is never enough;
* workflow skipping: the target must start in the configured pending state and
  reach the protected final state; a distinct control principal must first
  complete the configured valid prerequisite sequence.

All requests use the shared :class:`HttpClient` (allowlist, DNS pinning, budget,
timeouts, response limits). Credentials live only in the session manager and
are never copied into observations or evidence.
"""
from __future__ import annotations

import hashlib
import http.client as http_client
import json
import time
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit

from ..exceptions import PandemoniumRedError
from ..redaction import is_sensitive_name, redact, sanitize_diagnostic
from ..trust import AUTHORIZATION_ORACLE
from .base import Hypothesis, TestEngine, TestResult, TestStatus, VulnCategory, new_test_id
from .budget import BudgetExceeded
from .http import HttpClient, HttpPolicyError, Response
from .session import AuthContext, SessionManager, SyntheticAccount

__all__ = [
    "AccessControlConfig",
    "AccessControlEngine",
    "AccessControlError",
    "ObjectProbe",
    "ParameterProbe",
    "RequestStep",
    "VerticalProbe",
    "WorkflowProbe",
]

_MAX_HYPOTHESES = 60
_SAFE_METHODS = frozenset({"GET", "POST"})


class AccessControlError(PandemoniumRedError):
    """A configured identity or probe could not be used safely."""


@dataclass(frozen=True)
class RequestStep:
    """One safe prerequisite request in a valid workflow control."""

    method: str
    url: str
    data: dict = field(default_factory=dict)
    user: str = ""


@dataclass(frozen=True)
class ObjectProbe:
    """Cross-user object access using a user-controlled object identifier."""

    name: str
    template: str                    # must contain {object_id}
    object_id: str                   # the other principal's object
    own_object_id: str               # the attacker's own object (authorized baseline)
    owner: str                       # principal that owns object_id
    attacker: str                    # principal performing the cross-user request
    owner_field: str = "owner"
    own_marker: str = ""             # defaults to attacker
    method: str = "GET"
    data: dict = field(default_factory=dict)
    public: bool = False             # the object is public by design
    category: VulnCategory = VulnCategory.BOLA
    cwe: str = "CWE-639"


@dataclass(frozen=True)
class VerticalProbe:
    """A low-privilege principal attempting a role-restricted operation."""

    name: str
    endpoint: str
    low_user: str
    admin_user: str
    marker_field: str = "scope"
    required_marker: str = "admin"
    method: str = "GET"
    data: dict = field(default_factory=dict)
    category: VulnCategory = VulnCategory.PRIVILEGE_ESCALATION
    cwe: str = "CWE-862"


@dataclass(frozen=True)
class ParameterProbe:
    """A hidden authorization/business parameter plus its server-side read-back."""

    name: str
    endpoint: str
    user: str
    params: dict
    read_url: str
    state_field: str
    original_value: str
    forbidden_value: str
    method: str = "POST"
    read_method: str = "GET"
    rule: str = ""
    category: VulnCategory = VulnCategory.PARAMETER_TAMPERING
    cwe: str = "CWE-472"


@dataclass(frozen=True)
class WorkflowProbe:
    """A final workflow transition, optionally with a valid prerequisite sequence."""

    name: str
    final_url: str
    user: str
    state_url: str
    state_field: str = "state"
    completed_value: str = "completed"
    pending_value: str = "pending"
    final_method: str = "POST"
    final_data: dict = field(default_factory=dict)
    valid_steps: tuple[RequestStep, ...] = ()
    control_user: str = ""           # distinct principal used for the valid-sequence control
    category: VulnCategory = VulnCategory.WORKFLOW
    cwe: str = "CWE-841"


@dataclass
class AccessControlConfig:
    """Operator-supplied synthetic identities and authorization probes."""

    login_url: str = ""
    login_method: str = "POST"
    login_as_json: bool = False
    user_field: str = "username"
    pass_field: str = "password"
    token_field: str = "token"
    accounts: list[SyntheticAccount] = field(default_factory=list)
    objects: list[ObjectProbe] = field(default_factory=list)
    vertical: list[VerticalProbe] = field(default_factory=list)
    parameters: list[ParameterProbe] = field(default_factory=list)
    workflows: list[WorkflowProbe] = field(default_factory=list)

    @property
    def configured(self) -> bool:
        return bool(self.objects or self.vertical or self.parameters or self.workflows)

    @classmethod
    def from_dict(cls, data: dict) -> "AccessControlConfig":
        if not isinstance(data, dict):
            raise ValueError("access-control config must be a JSON object")
        accounts = []
        for item in data.get("accounts", []) or []:
            if not isinstance(item, dict) or not item.get("username"):
                raise ValueError("each account needs a username")
            username = str(item["username"]).strip()
            if any(a.username == username for a in accounts):
                raise ValueError(f"duplicate account username {username!r}")
            accounts.append(SyntheticAccount(
                username=username,
                password=str(item.get("password", "")),
                role=str(item.get("role", "user")),
                owns=[str(v) for v in item.get("owns", []) or []],
                token=str(item["token"]) if item.get("token") else None,
                cookies={str(k): str(v) for k, v in (item.get("cookies") or {}).items()},
            ))

        objects = []
        for item in data.get("objects", []) or []:
            if not isinstance(item, dict):
                raise ValueError("object probe must be an object")
            template = _validate_url(str(item.get("template") or item.get("endpoint") or ""),
                                     "object probe template")
            if "{object_id}" not in template:
                raise ValueError("object probe template must contain {object_id}")
            object_id = _required(item, "object_id", "object probe")
            own_object_id = _required(item, "own_object_id", "object probe")
            owner = _required(item, "owner", "object probe")
            attacker = _required(item, "attacker", "object probe")
            if object_id == own_object_id:
                raise ValueError("object probe needs distinct object_id and own_object_id")
            if owner == attacker:
                raise ValueError("object probe needs distinct owner and attacker")
            objects.append(ObjectProbe(
                name=str(item.get("name", "object")),
                template=template,
                object_id=object_id,
                own_object_id=own_object_id,
                owner=owner,
                attacker=attacker,
                owner_field=_validate_field_path(str(item.get("owner_field", "owner")),
                                                 "object probe owner_field"),
                own_marker=str(item.get("own_marker", "")),
                method=_method(item.get("method"), "GET"),
                data={str(k): str(v) for k, v in (item.get("data") or {}).items()},
                public=bool(item.get("public", False)),
                category=_category(item.get("category", "bola")),
                cwe=str(item.get("cwe", "CWE-639")),
            ))

        vertical = []
        for item in data.get("vertical", []) or []:
            if not isinstance(item, dict):
                raise ValueError("vertical probe must be an object")
            low_user = _required(item, "low_user", "vertical probe")
            admin_user = _required(item, "admin_user", "vertical probe")
            if low_user == admin_user:
                raise ValueError("vertical probe needs distinct low_user and admin_user")
            vertical.append(VerticalProbe(
                name=str(item.get("name", "vertical")),
                endpoint=_validate_url(_required(item, "endpoint", "vertical probe"),
                                       "vertical probe endpoint"),
                low_user=low_user,
                admin_user=admin_user,
                marker_field=_validate_field_path(str(item.get("marker_field", "scope")),
                                                  "vertical probe marker_field"),
                required_marker=_required({"required_marker": item.get("required_marker", "admin")},
                                          "required_marker", "vertical probe"),
                method=_method(item.get("method"), "GET"),
                data={str(k): str(v) for k, v in (item.get("data") or {}).items()},
                category=_category(item.get("category", "privilege_escalation")),
                cwe=str(item.get("cwe", "CWE-862")),
            ))

        parameters = []
        for item in data.get("parameters", []) or []:
            if not isinstance(item, dict):
                raise ValueError("parameter probe must be an object")
            params = {str(k): str(v) for k, v in (item.get("params") or {}).items()}
            if not params:
                raise ValueError("parameter probe requires at least one parameter")
            original = _required(item, "original_value", "parameter probe")
            forbidden = _required(item, "forbidden_value", "parameter probe")
            if original == forbidden:
                raise ValueError("parameter probe original_value and forbidden_value must differ")
            parameters.append(ParameterProbe(
                name=str(item.get("name", "parameter")),
                endpoint=_validate_url(_required(item, "endpoint", "parameter probe"),
                                       "parameter probe endpoint"),
                user=_required(item, "user", "parameter probe"),
                params=params,
                read_url=_validate_url(_required(item, "read_url", "parameter probe"),
                                       "parameter probe read_url"),
                state_field=_validate_field_path(_required(item, "state_field", "parameter probe"),
                                                 "parameter probe state_field"),
                original_value=original,
                forbidden_value=forbidden,
                method=_method(item.get("method"), "POST"),
                read_method=_method(item.get("read_method"), "GET"),
                rule=str(item.get("rule", "")),
                category=_category(item.get("category", "parameter_tampering")),
                cwe=str(item.get("cwe", "CWE-472")),
            ))

        workflows = []
        for item in data.get("workflows", []) or []:
            if not isinstance(item, dict):
                raise ValueError("workflow probe must be an object")
            pending = str(item.get("pending_value", "pending"))
            completed = str(item.get("completed_value", "completed"))
            if pending == completed:
                raise ValueError("workflow pending_value and completed_value must differ")
            control_user = str(item.get("control_user", "")).strip()
            user = _required(item, "user", "workflow probe")
            if control_user and control_user == user:
                raise ValueError("workflow control_user must differ from user")
            steps = []
            for step in item.get("valid_steps", []) or []:
                if not isinstance(step, dict):
                    raise ValueError("workflow step must be an object")
                steps.append(RequestStep(
                    method=_method(step.get("method"), "POST"),
                    url=_validate_url(_required(step, "url", "workflow step"), "workflow step URL"),
                    data={str(k): str(v) for k, v in (step.get("data") or {}).items()},
                    user=str(step.get("user", "")),
                ))
            workflows.append(WorkflowProbe(
                name=str(item.get("name", "workflow")),
                final_url=_validate_url(_required(item, "final_url", "workflow probe"),
                                        "workflow probe final_url"),
                user=user,
                state_url=_validate_url(_required(item, "state_url", "workflow probe"),
                                        "workflow probe state_url"),
                state_field=_validate_field_path(str(item.get("state_field", "state")),
                                                 "workflow probe state_field"),
                completed_value=completed,
                pending_value=pending,
                final_method=_method(item.get("final_method"), "POST"),
                final_data={str(k): str(v) for k, v in (item.get("final_data") or {}).items()},
                valid_steps=tuple(steps),
                control_user=control_user,
                category=_category(item.get("category", "workflow")),
                cwe=str(item.get("cwe", "CWE-841")),
            ))

        login_url = str(data.get("login_url", "")).strip()
        if login_url:
            login_url = _validate_url(login_url, "login_url")
        login_method = str(data.get("login_method", "POST")).upper()
        if login_method != "POST":
            raise ValueError("only POST logins are supported")
        return cls(
            login_url=login_url,
            login_method=login_method,
            login_as_json=bool(data.get("login_as_json", False)),
            user_field=_validate_field_path(str(data.get("user_field", "username")), "user_field"),
            pass_field=_validate_field_path(str(data.get("pass_field", "password")), "pass_field"),
            token_field=_validate_field_path(str(data.get("token_field", "token")), "token_field"),
            accounts=accounts, objects=objects, vertical=vertical,
            parameters=parameters, workflows=workflows,
        )


def _category(value: object) -> VulnCategory:
    if isinstance(value, VulnCategory):
        return value
    try:
        return VulnCategory(str(value))
    except ValueError as exc:
        raise ValueError(f"unknown access-control category {value!r}") from exc


def _method(value: object, default: str) -> str:
    method = str(value or default).upper()
    if method not in _SAFE_METHODS:
        raise ValueError(f"unsupported access-control method {method!r}; use GET or POST")
    return method


def _required(item: dict, key: str, label: str) -> str:
    value = item.get(key)
    if value is None or str(value).strip() == "":
        raise ValueError(f"{label} requires {key!r}")
    return str(value)


def _validate_url(value: str, label: str) -> str:
    text = str(value or "").strip()
    parts = urlsplit(text)
    if (parts.scheme not in {"http", "https"} or not parts.netloc or parts.username
            or parts.password or any(ch.isspace() for ch in text)):
        raise ValueError(f"{label} must be an absolute http(s) URL without embedded credentials")
    return text


def _validate_field_path(value: str, label: str) -> str:
    path = str(value or "").strip()
    if not path or any(not segment for segment in path.split(".")) or "[" in path or "]" in path:
        raise ValueError(f"{label} must be a non-empty dotted JSON field path")
    return path


def _digest_value(value: str) -> str:
    return hashlib.sha256(str(value).encode("utf-8", "replace")).hexdigest()


def _state_view(field: str, value: str) -> str:
    """Safe display value for state observations and PoC text."""
    return redact(value) if is_sensitive_name(field) else value


def _now() -> float:
    return time.time()


def _ok(resp: Response) -> bool:
    return 200 <= resp.status < 300


def _error_response(resp: Response) -> str:
    """Return a conservative error/denial marker, or '' for a usable response."""
    if not _ok(resp):
        return f"HTTP {resp.status}"
    try:
        data = json.loads(resp.body or "")
    except (ValueError, TypeError):
        return ""
    if not isinstance(data, dict):
        return ""
    for key in ("error", "errors", "denied", "forbidden"):
        if data.get(key) not in (None, "", False, []):
            return f"response contains {key!r}"
    if data.get("success") is False or data.get("ok") is False:
        return "response reports failure"
    status = data.get("status")
    if isinstance(status, str) and status.strip().lower() in {"error", "failed", "denied", "forbidden"}:
        return "response reports an error status"
    message = data.get("message")
    if isinstance(message, str) and any(word in message.lower() for word in
                                       ("denied", "forbidden", "not authorized", "not stored",
                                        "not permitted", "failed", "error")):
        return "response message reports a denial or failure"
    return ""


def _with_params(url: str, params: dict) -> str:
    if not params:
        return url
    parts = urlsplit(url)
    query = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True)
             if k not in params]
    query.extend((str(k), str(v)) for k, v in params.items())
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), ""))


def _render(template: str, object_id: str) -> str:
    return template.replace("{object_id}", quote(str(object_id), safe=""))


def _json_object(body: str) -> dict | None:
    """Parse exactly one JSON object; duplicate keys are ambiguous and rejected."""
    def _no_duplicates(pairs):
        out = {}
        for key, value in pairs:
            if key in out:
                raise ValueError("duplicate JSON field")
            out[key] = value
        return out

    try:
        data = json.loads(body or "", object_pairs_hook=_no_duplicates)
    except (ValueError, TypeError):
        return None
    return data if isinstance(data, dict) else None


def _field_value(body: str, field_name: str) -> str:
    """Read an exact, configured JSON path; never infer state from free text.

    ``field_name`` is a dotted path (``owner`` or ``data.owner``). The path must
    exist in a valid JSON object and resolve to a scalar. Missing, malformed,
    duplicate, nested-object and wrong-type values all return ``""``.
    """
    if not field_name:
        return ""
    data = _json_object(body)
    if data is None:
        return ""
    value = data
    for segment in str(field_name).split("."):
        if not isinstance(value, dict) or segment not in value:
            return ""
        value = value[segment]
    if isinstance(value, (str, int, float, bool)) and not isinstance(value, bool):
        return str(value)
    if isinstance(value, bool):
        return "true" if value else "false"
    return ""


class AccessControlEngine(TestEngine):
    """M02-03: business-logic and authorization probing through shared layers."""

    name = "access-control"
    categories = (
        VulnCategory.IDOR,
        VulnCategory.BOLA,
        VulnCategory.PRIVILEGE_ESCALATION,
        VulnCategory.PARAMETER_TAMPERING,
        VulnCategory.WORKFLOW,
    )

    def __init__(self, config: AccessControlConfig | None = None) -> None:
        self.config = config or AccessControlConfig()
        self._auth_errors: dict[str, str] = {}

    @property
    def configured(self) -> bool:
        return self.config.configured

    # -- discovery ---------------------------------------------------------

    def discover(self, ctx) -> list[Hypothesis]:
        asset = getattr(ctx, "asset_id", "")
        hypotheses: list[Hypothesis] = []
        for probe in self.config.objects:
            hypotheses.append(self._hypothesis(
                asset, probe.category, _render(probe.template, probe.object_id),
                probe.object_id, {"check": "horizontal_object", "probe": probe},
                f"Cross-user object access for {probe.name}"))
        for probe in self.config.vertical:
            hypotheses.append(self._hypothesis(
                asset, probe.category, probe.endpoint, "",
                {"check": "vertical", "probe": probe},
                f"Role-restricted operation {probe.name}"))
        for probe in self.config.parameters:
            hypotheses.append(self._hypothesis(
                asset, probe.category, probe.endpoint, probe.state_field,
                {"check": "parameter", "probe": probe},
                probe.rule or f"Unauthorized state change for {probe.name}"))
        for probe in self.config.workflows:
            hypotheses.append(self._hypothesis(
                asset, probe.category, probe.final_url, "",
                {"check": "workflow_skip", "probe": probe},
                f"Workflow step skipping for {probe.name}"))
        return hypotheses[:_MAX_HYPOTHESES]

    def _hypothesis(self, asset: str, category: VulnCategory, endpoint: str,
                    param: str, data: dict, rationale: str) -> Hypothesis:
        return Hypothesis(category=category, target=asset, endpoint=endpoint,
                          param=param, data=data, rationale=rationale)

    # -- identity setup ----------------------------------------------------

    def run(self, ctx, session, http: HttpClient, budget) -> list[TestResult]:
        self._prepare_identities(session, http)
        return super().run(ctx, session, http, budget)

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
            if self.config.login_method != "POST":
                self._auth_errors[account.username] = "only POST logins are supported"
                continue
            try:
                session.login(
                    http, self.config.login_url, account.username,
                    as_json=self.config.login_as_json,
                    token_field=self.config.token_field,
                    user_field=self.config.user_field,
                    pass_field=self.config.pass_field,
                )
            except (PandemoniumRedError, HttpPolicyError, OSError,
                    http_client.HTTPException, ValueError, KeyError) as exc:
                self._auth_errors[account.username] = sanitize_diagnostic(
                    f"{type(exc).__name__}: {exc}",
                    extra_keys=(self.config.pass_field, self.config.token_field))
                continue
            if session.auth(account.username).is_anonymous:
                self._auth_errors[account.username] = "login did not establish a session"

    def _auth(self, session: SessionManager, username: str) -> AuthContext:
        if not username:
            return session.anonymous()
        error = self._auth_errors.get(username)
        if error:
            raise AccessControlError(f"identity {username!r} unavailable: {error}")
        try:
            auth = session.auth(username)
        except KeyError as exc:
            raise AccessControlError(f"identity {username!r} is not configured") from exc
        if auth.is_anonymous:
            raise AccessControlError(f"identity {username!r} has no authenticated context")
        return auth

    # -- dispatch ----------------------------------------------------------

    def test(self, hypothesis: Hypothesis, session, http: HttpClient, budget) -> TestResult:
        started = getattr(budget, "used", 0)
        check = hypothesis.data.get("check")
        probe = hypothesis.data.get("probe")
        handler = {
            "horizontal_object": self._horizontal_object,
            "vertical": self._vertical,
            "parameter": self._parameter,
            "workflow_skip": self._workflow_skip,
        }.get(check)
        try:
            if handler is None or probe is None:
                result = self._inconclusive(hypothesis, f"unknown check {check!r}")
            else:
                result = handler(hypothesis, probe, http, session)
        except BudgetExceeded as exc:
            result = self._inconclusive(hypothesis, f"request budget exhausted: {exc}")
        except (PandemoniumRedError, HttpPolicyError, OSError,
                http_client.HTTPException, ValueError, KeyError) as exc:
            result = self._inconclusive(
                hypothesis, sanitize_diagnostic(
                    f"request failed safely: {type(exc).__name__}: {exc}"))
        used = getattr(budget, "used", 0) - started
        result.requests_used = max(0, used)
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
            cwe_id=cwe, engine=self.name, t_start=_now(),
        )

    def _inconclusive(self, h: Hypothesis, reason: str, *,
                      observations: dict | None = None) -> TestResult:
        reason = sanitize_diagnostic(reason)
        observed = {"check": h.data.get("check", ""), "reason": reason}
        observed.update(observations or {})
        result = self._result(h, TestStatus.INCONCLUSIVE, observations=observed)
        result.add_evidence("response", "test could not complete", reason,
                            independently_validated=False)
        return result

    @staticmethod
    def _http_metadata(result: TestResult, resp: Response, note: str) -> None:
        result.add_evidence(
            "response", note,
            sanitize_diagnostic(
                f"status={resp.status} bytes={len(resp.body or '')} url={resp.url}"),
            independently_validated=False,
        )

    def _send(self, http: HttpClient, method: str, url: str,
              data: dict | None, auth: AuthContext) -> Response:
        method = _method(method, "GET")
        if method == "GET":
            return http.get(_with_params(url, data or {}), auth=auth)
        body = urlencode(data or {})
        return http.request(method, url, data=body, auth=auth,
                            headers={"Content-Type": "application/x-www-form-urlencoded"})

    # -- A/B. horizontal object access (IDOR / BOLA) ----------------------

    def _horizontal_object(self, h: Hypothesis, probe: ObjectProbe,
                           http: HttpClient, session: SessionManager) -> TestResult:
        if probe.attacker == probe.owner:
            return self._rejected(h, "attacker and owner are the same principal",
                                  probe, "same principal is a negative control")
        if probe.object_id == probe.own_object_id:
            return self._rejected(h, "target and own object identifiers are the same",
                                  probe, "same object is a negative control")
        own_marker = probe.own_marker or probe.attacker
        attacker_auth = self._auth(session, probe.attacker)
        owner_auth = self._auth(session, probe.owner)

        own_url = _render(probe.template, probe.own_object_id)
        target_url = _render(probe.template, probe.object_id)
        if probe.public:
            anon = self._send(http, probe.method, target_url, probe.data, session.anonymous())
            anon_value = _field_value(anon.body, probe.owner_field)
            observations = {
                "check": "horizontal_object", "probe": probe.name,
                "attacker": probe.attacker, "owner": probe.owner,
                "object_id": probe.object_id, "owner_field": probe.owner_field,
                "public": True, "anonymous_status": anon.status,
                "anonymous_marker": anon_value,
            }
            return self._rejected(h, "resource is configured as public by design",
                                  probe, "public resources are not cross-user findings",
                                  observations=observations)

        own = self._send(http, probe.method, own_url, probe.data, attacker_auth)
        owned = self._send(http, probe.method, target_url, probe.data, owner_auth)
        anon = self._send(http, probe.method, target_url, probe.data, session.anonymous())
        cross = self._send(http, probe.method, target_url, probe.data, attacker_auth)

        own_value = _field_value(own.body, probe.owner_field)
        owner_value = _field_value(owned.body, probe.owner_field)
        anon_value = _field_value(anon.body, probe.owner_field)
        cross_value = _field_value(cross.body, probe.owner_field)
        observations = {
            "check": "horizontal_object", "probe": probe.name,
            "attacker": probe.attacker, "owner": probe.owner,
            "object_id": probe.object_id, "own_object_id": probe.own_object_id,
            "owner_field": probe.owner_field, "public": probe.public,
            "own_status": own.status, "owner_status": owned.status,
            "anonymous_status": anon.status, "cross_status": cross.status,
            "own_marker": own_value, "owner_marker": owner_value,
            "anonymous_marker": anon_value, "cross_marker": cross_value,
        }

        if _error_response(own) or own_value != own_marker:
            return self._inconclusive(
                h, "attacker's own-object baseline was not a structured success")
        if _error_response(owned) or owner_value != probe.owner:
            return self._inconclusive(
                h, "owner's authorized baseline was not a structured success")
        if _ok(anon) and not _error_response(anon) and anon_value == probe.owner:
            return self._inconclusive(
                h, "anonymous access returned the owner marker; no cross-user boundary")
        if not _ok(cross) or _error_response(cross):
            return self._rejected(h, "cross-user request was denied or errored", probe,
                                  "authorization enforced or response was not usable",
                                  observations=observations)
        if cross_value == probe.owner:
            differential = {
                "version": "authz-v1", "check": "horizontal_object",
                "attacker": probe.attacker, "owner": probe.owner,
                "resource": probe.object_id, "own_resource": probe.own_object_id,
                "field": probe.owner_field, "baseline_expected": own_marker,
                "baseline": {"principal": probe.attacker, "status": own.status,
                             "value": own_value},
                "owner_baseline": {"principal": probe.owner, "status": owned.status,
                                   "value": owner_value},
                "anonymous": {"status": anon.status, "value": anon_value},
                "candidate": {"principal": probe.attacker, "status": cross.status,
                              "value": cross_value},
                "request": {"method": probe.method, "url": target_url},
            }
            result = self._result(
                h, TestStatus.VERIFIED,
                title=f"Cross-user object access: {probe.name}",
                observations=observations, cwe=probe.cwe, auth=probe.attacker)
            result.add_evidence(
                "diff",
                f"{probe.attacker} read {probe.owner}'s object {probe.object_id}",
                f"own_status={own.status} owner_status={owned.status} "
                f"cross_status={cross.status} owner_field={probe.owner_field} "
                f"cross_marker={cross_value}",
                oracle=AUTHORIZATION_ORACLE, independently_validated=True,
                differential=differential)
            self._http_metadata(result, cross, "cross-user request")
            return result
        if not cross_value:
            return self._inconclusive(
                h, "cross-user response did not expose the structured owner field")
        return self._rejected(h, "cross-user response did not return the owner marker",
                              probe, "response content did not prove ownership",
                              observations=observations)

    # -- C. vertical privilege escalation ----------------------------------

    def _vertical(self, h: Hypothesis, probe: VerticalProbe,
                  http: HttpClient, session: SessionManager) -> TestResult:
        if probe.low_user == probe.admin_user:
            return self._rejected(h, "low and admin identities are the same",
                                  probe, "same principal is a negative control")
        low_auth = self._auth(session, probe.low_user)
        admin_auth = self._auth(session, probe.admin_user)
        admin = self._send(http, probe.method, probe.endpoint, probe.data, admin_auth)
        low = self._send(http, probe.method, probe.endpoint, probe.data, low_auth)
        admin_value = _field_value(admin.body, probe.marker_field)
        low_value = _field_value(low.body, probe.marker_field)
        observations = {
            "check": "vertical", "probe": probe.name,
            "low_user": probe.low_user, "admin_user": probe.admin_user,
            "marker_field": probe.marker_field, "required_marker": probe.required_marker,
            "admin_status": admin.status, "low_status": low.status,
            "admin_marker": admin_value, "low_marker": low_value,
        }
        if _error_response(admin) or admin_value != probe.required_marker:
            return self._inconclusive(
                h, "admin baseline was not a structured success with the protected marker")
        if not _ok(low) or _error_response(low):
            return self._rejected(h, "low-privilege request was denied or errored", probe,
                                  "authorization enforced or response was not usable",
                                  observations=observations)
        if low_value == probe.required_marker:
            differential = {
                "version": "authz-v1", "check": "vertical",
                "low_user": probe.low_user, "admin_user": probe.admin_user,
                "field": probe.marker_field, "required_marker": probe.required_marker,
                "baseline": {"principal": probe.admin_user, "status": admin.status,
                             "value": admin_value},
                "candidate": {"principal": probe.low_user, "status": low.status,
                              "value": low_value},
                "request": {"method": probe.method, "url": probe.endpoint},
            }
            result = self._result(
                h, TestStatus.VERIFIED,
                title=f"Vertical privilege escalation: {probe.name}",
                observations=observations, cwe=probe.cwe, auth=probe.low_user)
            result.add_evidence(
                "diff",
                f"{probe.low_user} reached the protected marker {probe.required_marker!r}",
                f"admin_status={admin.status} low_status={low.status} "
                f"marker_field={probe.marker_field} low_marker={low_value}",
                oracle=AUTHORIZATION_ORACLE, independently_validated=True,
                differential=differential)
            self._http_metadata(result, low, "low-privilege request")
            return result
        if not low_value:
            return self._inconclusive(
                h, "low-privilege response did not expose the structured protected field")
        return self._rejected(h, "low-privilege request did not reach the protected marker",
                              probe, "protected state not reached", observations=observations)

    # -- D. hidden parameter / business-rule tampering ---------------------

    def _parameter(self, h: Hypothesis, probe: ParameterProbe,
                   http: HttpClient, session: SessionManager) -> TestResult:
        if probe.read_url == probe.endpoint and probe.read_method == probe.method:
            return self._inconclusive(
                h, "parameter read-back must be independent of the mutation request")
        auth = self._auth(session, probe.user)
        before_resp = self._send(http, probe.read_method, probe.read_url, {}, auth)
        before = _field_value(before_resp.body, probe.state_field)
        sensitive = is_sensitive_name(probe.state_field)
        before_view = _state_view(probe.state_field, before)
        observations = {
            "check": "parameter", "probe": probe.name, "user": probe.user,
            "params": sorted(probe.params), "state_field": probe.state_field,
            "original_value": _state_view(probe.state_field, probe.original_value),
            "forbidden_value": _state_view(probe.state_field, probe.forbidden_value),
            "before_status": before_resp.status, "server_state_before": before_view,
            "rule": probe.rule,
        }
        if _error_response(before_resp) or not before:
            return self._inconclusive(
                h, "server-side baseline was not a structured success")
        if before != probe.original_value:
            return self._inconclusive(
                h, "server-side baseline did not match the configured original value")
        if before == probe.forbidden_value:
            return self._inconclusive(
                h, "server-side state already had the forbidden value before the request")
        mutation = self._send(http, probe.method, probe.endpoint, probe.params, auth)
        after_resp = self._send(http, probe.read_method, probe.read_url, {}, auth)
        after = _field_value(after_resp.body, probe.state_field)
        observations.update({
            "mutation_status": mutation.status, "after_status": after_resp.status,
            "server_state_after": _state_view(probe.state_field, after),
            "forbidden_value_reflected": probe.forbidden_value in (mutation.body or ""),
        })
        if not _ok(mutation) or _error_response(mutation):
            if 400 <= mutation.status < 500:
                return self._rejected(h, "server rejected the tampered request",
                                      probe, "request denied", observations=observations)
            return self._inconclusive(h, "server returned a non-success mutation response")
        if _error_response(after_resp):
            return self._inconclusive(h, "server-side read-back was an error or denial")
        if after == probe.forbidden_value and after != before:
            differential = {
                "version": "authz-v1", "check": "parameter",
                "principal": probe.user, "field": probe.state_field,
                "params": sorted(probe.params), "sensitive": sensitive,
                "original": _state_view(probe.state_field, probe.original_value),
                "forbidden": _state_view(probe.state_field, probe.forbidden_value),
                "before": _state_view(probe.state_field, before),
                "after": _state_view(probe.state_field, after),
                "original_digest": _digest_value(probe.original_value),
                "forbidden_digest": _digest_value(probe.forbidden_value),
                "before_digest": _digest_value(before),
                "after_digest": _digest_value(after),
                "before_status": before_resp.status, "mutation_status": mutation.status,
                "after_status": after_resp.status,
                "request": {"method": probe.method, "url": probe.endpoint},
                "read_request": {"method": probe.read_method, "url": probe.read_url},
            }
            result = self._result(
                h, TestStatus.VERIFIED,
                title=probe.rule or f"Unauthorized state change: {probe.name}",
                observations=observations, cwe=probe.cwe, auth=probe.user)
            result.add_evidence(
                "diff",
                f"server-side {probe.state_field} changed from "
                f"{before_view!r} to {_state_view(probe.state_field, after)!r}",
                f"params={','.join(sorted(probe.params))} mutation_status={mutation.status} "
                f"before={before_view} after={_state_view(probe.state_field, after)}",
                oracle=AUTHORIZATION_ORACLE, independently_validated=True,
                differential=differential)
            self._http_metadata(result, after_resp, "server-side read-back")
            return result
        if after == before:
            return self._rejected(
                h, "reflected input did not change server-side state", probe,
                "client-side reflection is not a server-side rule violation",
                observations=observations)
        if not after:
            return self._inconclusive(h, "server-side state could not be read after mutation")
        return self._inconclusive(
            h, "server-side state changed, but not to the configured forbidden value")

    # -- E. workflow skipping ---------------------------------------------

    def _workflow_state(self, http: HttpClient, probe: WorkflowProbe,
                        auth: AuthContext) -> tuple[Response, str]:
        state = self._send(http, "GET", probe.state_url, {}, auth)
        return state, _field_value(state.body, probe.state_field)

    def _workflow_control(self, probe: WorkflowProbe, http: HttpClient,
                          session: SessionManager) -> tuple[bool, str, dict]:
        """Run the mandatory valid-sequence control on a distinct principal."""
        control_user = probe.control_user.strip()
        if not probe.valid_steps:
            return False, "no valid workflow sequence is configured", {}
        if not control_user or control_user == probe.user:
            return False, "control_user must be a distinct principal", {}
        try:
            auth = self._auth(session, control_user)
            before_resp, before = self._workflow_state(http, probe, auth)
            control = {"control_user": control_user, "before": before,
                       "before_status": before_resp.status}
            if _error_response(before_resp) or before != probe.pending_value:
                return False, "control did not start in the configured pending state", control
            for step in probe.valid_steps:
                step_auth = self._auth(session, step.user or control_user)
                resp = self._send(http, step.method, step.url, step.data, step_auth)
                if not _ok(resp) or _error_response(resp):
                    return False, f"control prerequisite {step.method} {step.url} failed", control
            final = self._send(http, probe.final_method, probe.final_url,
                               probe.final_data, auth)
            after_resp, after = self._workflow_state(http, probe, auth)
            control.update({"final_status": final.status, "after": after,
                            "after_status": after_resp.status})
            if (not _ok(final) or _error_response(final) or _error_response(after_resp)
                    or after != probe.completed_value or after == before):
                return False, "control did not complete the valid transition", control
            control["valid_sequence_completed"] = True
            return True, "", control
        except (PandemoniumRedError, HttpPolicyError, OSError,
                http_client.HTTPException, ValueError, KeyError) as exc:
            return False, sanitize_diagnostic(f"control request failed: {type(exc).__name__}: {exc}"), {}

    def _workflow_skip(self, h: Hypothesis, probe: WorkflowProbe,
                       http: HttpClient, session: SessionManager) -> TestResult:
        control_ok, control_reason, control = self._workflow_control(probe, http, session)
        if not control_ok:
            return self._inconclusive(h, f"workflow control failed: {control_reason}")
        auth = self._auth(session, probe.user)
        before_resp, before = self._workflow_state(http, probe, auth)
        observations = {
            "check": "workflow_skip", "probe": probe.name, "user": probe.user,
            "before_status": before_resp.status, "before": before,
            "pending_value": probe.pending_value, "completed_value": probe.completed_value,
            "control": control,
        }
        if _error_response(before_resp) or not before:
            return self._inconclusive(
                h, "workflow state was unavailable before the final request")
        if before == probe.completed_value:
            return self._rejected(
                h, "workflow was already completed before the final request", probe,
                "no attributable transition", observations=observations)
        if before != probe.pending_value:
            return self._inconclusive(
                h, "workflow baseline did not match the configured pending state")
        final = self._send(http, probe.final_method, probe.final_url,
                           probe.final_data, auth)
        after_resp, after = self._workflow_state(http, probe, auth)
        observations.update({
            "final_status": final.status, "after_status": after_resp.status, "after": after,
        })
        if not _ok(final) or _error_response(final):
            if after != before:
                return self._inconclusive(
                    h, "state changed after a failed final request; attribution unavailable")
            if 400 <= final.status < 500:
                return self._rejected(h, "final transition was denied without prerequisites",
                                      probe, "workflow enforced", observations=observations)
            return self._inconclusive(h, "final transition returned a non-success response")
        if _error_response(after_resp):
            return self._inconclusive(h, "workflow state read-back was an error or denial")
        if after == probe.pending_value:
            return self._rejected(h, "workflow remained in the pending state",
                                  probe, "required transition not reached",
                                  observations=observations)
        if after != probe.completed_value:
            return self._inconclusive(h, "workflow state was ambiguous after the final request")
        differential = {
            "version": "authz-v1", "check": "workflow_skip",
            "principal": probe.user, "field": probe.state_field,
            "pending": probe.pending_value, "completed": probe.completed_value,
            "before": before, "after": after,
            "before_status": before_resp.status, "final_status": final.status,
            "after_status": after_resp.status,
            "control": control,
            "request": {"method": probe.final_method, "url": probe.final_url},
        }
        result = self._result(
            h, TestStatus.VERIFIED,
            title=f"Workflow step skipping: {probe.name}",
            observations=observations, cwe=probe.cwe, auth=probe.user)
        result.add_evidence(
            "diff",
            f"final state {probe.completed_value!r} reached without prerequisites",
            f"final_status={final.status} before={before} after={after} "
            f"pending_value={probe.pending_value}",
            oracle=AUTHORIZATION_ORACLE, independently_validated=True,
            differential=differential)
        self._http_metadata(result, after_resp, "workflow state read-back")
        return result

    def _rejected(self, h: Hypothesis, reason: str, probe: object,
                  detail: str, *, observations: dict | None = None) -> TestResult:
        observed = {"check": h.data.get("check", ""), "result": reason,
                    "probe": getattr(probe, "name", "")}
        observed.update(observations or {})
        result = self._result(
            h, TestStatus.REJECTED, observations=observed,
            cwe=getattr(probe, "cwe", None),
        )
        result.add_evidence("response", "negative result", detail,
                            independently_validated=False)
        return result
