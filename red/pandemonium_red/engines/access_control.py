"""Business logic and access-control probing (SRS M02-03).

The engine tests *authorization decisions*, not response shapes. Every check is
configured with synthetic principals and known ownership/state, so a finding
needs a controlled differential:

* horizontal object access: A's own object, B's object as B, and B's object as A
  are compared; A's cross-user response must contain B's stable owner marker;
* vertical access: an admin baseline must expose the protected marker, then the
  low-privilege request must expose the same marker;
* parameter/business-rule tampering: a server-side read-back must change to the
  forbidden value; reflected input alone is never enough. The original value is
  restored and read back, unless the operator declares the state disposable;
* workflow skipping: the target must start in the configured pending state and
  reach the protected final state; a distinct control principal must first
  complete the configured valid prerequisite sequence. The final request is
  conditional (``If-Match``), so only a transition it caused can verify.

All requests use the shared :class:`HttpClient` (allowlist, DNS pinning, budget,
timeouts, response limits). Credentials live only in the session manager and
are never copied into observations or evidence.
"""
from __future__ import annotations

import hashlib
import http.client as http_client
import json
import re
import secrets
import time
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, quote, unquote_plus, urlencode, urlsplit, urlunsplit

from .. import attestation
from ..exceptions import PandemoniumRedError
from ..redaction import (is_sensitive_name, normalize_sensitive_names, redact,
                         sanitize_diagnostic)
from ..trust import (AUTHORIZATION_ORACLE, authorization_differential_problems,
                     resource_identity_problems, same_request_target)
from .base import Hypothesis, TestEngine, TestResult, TestStatus, VulnCategory, new_test_id
from .budget import BudgetExceeded
from .http import HttpClient, HttpPolicyError, Response, _parse_request_url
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
_RESTORE_ATTEMPTS = 2
#: Failures of one request that must end in a safe result, never in a crash.
_REQUEST_ERRORS = (PandemoniumRedError, HttpPolicyError, OSError,
                   http_client.HTTPException, ValueError, KeyError)


class AccessControlError(PandemoniumRedError):
    """A configured identity or probe could not be used safely."""


@dataclass(frozen=True)
class RequestStep:
    """One safe prerequisite request in a valid workflow control."""

    method: str
    url: str
    data: dict = field(default_factory=dict)
    user: str = ""
    resource: str = ""
    headers: dict = field(default_factory=dict)
    cookies: dict = field(default_factory=dict)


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
    headers: dict = field(default_factory=dict)
    cookies: dict = field(default_factory=dict)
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
    headers: dict = field(default_factory=dict)
    cookies: dict = field(default_factory=dict)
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
    headers: dict = field(default_factory=dict)
    cookies: dict = field(default_factory=dict)
    #: Explicitly configured restoration operation.  No restoration request is
    #: invented when this is absent: the probe then sends nothing at all, unless
    #: the operator declares the target state ``disposable``.
    restore_url: str = ""
    restore_method: str = "POST"
    restore_data: dict = field(default_factory=dict)
    disposable: bool = False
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
    #: Ordered step URLs that must appear in ``valid_steps`` for the control to be
    #: complete. Empty means every configured step is required. A declared step
    #: that is missing or out of order makes the control incomplete (inconclusive),
    #: so an approve-only control cannot verify a workflow finding.
    required_steps: tuple[str, ...] = ()
    control_user: str = ""           # distinct principal used for the valid-sequence control
    resource: str = ""               # logical workflow/object identity
    control_resource: str = ""       # must identify the same resource as resource
    state_version_header: str = "ETag"
    state_version_field: str = ""
    state_confirm_reads: int = 2
    #: ``version`` can verify; ``confirmation_reads`` observes a transition but
    #: cannot attribute it, so it is never better than INCONCLUSIVE.
    attribution: str = "version"
    headers: dict = field(default_factory=dict)
    cookies: dict = field(default_factory=dict)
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
    #: Operator-defined field names whose values must be redacted everywhere.
    sensitive_fields: tuple = ()
    #: Optional SDCT inputs (additive, never required). ``scenarios`` holds
    #: operator-supplied business-workflow descriptions the discoverer may use as
    #: a ``human_approved`` source; ``sdct`` opts the engine in to SDCT even when
    #: no traditional probe is configured. Both default off, so an existing config
    #: behaves exactly as before.
    scenarios: list = field(default_factory=list)
    sdct: bool = False

    @property
    def configured(self) -> bool:
        return bool(self.objects or self.vertical or self.parameters or self.workflows)

    @property
    def sdct_enabled(self) -> bool:
        """True when SDCT may run even without traditional probes."""
        return bool(self.sdct or self.scenarios)

    @property
    def strategy_eligible(self) -> bool:
        """True when the planner may select the engine (traditional or SDCT)."""
        return self.configured or self.sdct_enabled

    def validated(self, *, strict: bool = False) -> "AccessControlConfig":
        """Reject contradictory identities and incomplete probes before network use.

        ``strict`` additionally requires complete workflow controls.  It is used
        for operator JSON, while the Python probe API keeps its historical
        ability to run a deliberately incomplete workflow and return
        ``INCONCLUSIVE`` (the engine still fails closed).
        """
        names = {a.username for a in self.accounts}
        if self.configured and not names:
            raise ValueError("access-control probes require configured accounts")
        _check_sensitive_fields(self.sensitive_fields)
        for account in self.accounts:
            if not account.username.strip():
                raise ValueError("account username must not be empty")
        for probe in self.objects:
            for name in (probe.owner, probe.attacker):
                if name not in names:
                    raise ValueError(f"object probe references unknown principal {name!r}")
            if probe.object_id == probe.own_object_id or probe.owner == probe.attacker:
                # Explicit negative controls are evaluated by the engine and
                # must return REJECTED rather than fail configuration loading.
                continue
            if strict and probe.own_marker and probe.own_marker != probe.attacker:
                # owner_field names a principal: it must read as the owner on the
                # target object, so it can only read as the attacker on their own.
                raise ValueError("object probe own_marker contradicts the attacker "
                                 f"{probe.attacker!r}")
            owner = next((a for a in self.accounts if a.username == probe.owner), None)
            attacker = next((a for a in self.accounts if a.username == probe.attacker), None)
            if (not probe.public and owner and owner.owns
                    and probe.object_id not in owner.owns):
                raise ValueError("object probe target is not owned by the configured owner")
            if attacker and attacker.owns and probe.own_object_id not in attacker.owns:
                raise ValueError("object probe own object is not owned by the attacker")
        for probe in self.vertical:
            for name in (probe.low_user, probe.admin_user):
                if name not in names:
                    raise ValueError(f"vertical probe references unknown principal {name!r}")
        for probe in self.parameters:
            if probe.user not in names:
                raise ValueError(f"parameter probe references unknown principal {probe.user!r}")
            if probe.restore_url and not probe.disposable and not probe.restore_data:
                raise ValueError("parameter restoration requires restore_data")
            if strict and not probe.disposable and not probe.restore_url:
                raise ValueError(
                    "parameter probe requires restore_url and restore_data, "
                    "or an explicit \"disposable\": true")
        for probe in self.workflows:
            for name in (probe.user, probe.control_user):
                if name and name not in names:
                    raise ValueError(f"workflow probe references unknown principal {name!r}")
            seen_steps: set[tuple[str, str]] = set()
            for step in probe.valid_steps:
                if step.user and step.user not in names:
                    raise ValueError(f"workflow step references unknown principal {step.user!r}")
                if step.user == probe.user:
                    raise ValueError("workflow control steps must not act as the "
                                     f"target principal {probe.user!r}")
                if (step.method.upper() == probe.final_method.upper()
                        and same_request_target(step.url, probe.final_url)):
                    raise ValueError("workflow valid_steps must not contain the final request")
                if step.resource and step.resource != (probe.resource or _resource_from_url(probe.final_url)):
                    raise ValueError("workflow step resource does not match the target resource")
                step_key = (step.method.upper(), step.url)
                if step_key in seen_steps:
                    raise ValueError("workflow valid_steps contains a duplicate step")
                seen_steps.add(step_key)
            for required_step in probe.required_steps:
                if not isinstance(required_step, str) or not required_step.strip():
                    raise ValueError("workflow required_steps must be non-empty URLs")
                if (probe.final_method.upper() == "POST"
                        and same_request_target(required_step, probe.final_url)):
                    raise ValueError("workflow required_steps must not contain the final request")
            if probe.control_resource and probe.resource and probe.control_resource != probe.resource:
                raise ValueError("workflow control_resource must match resource")
            if strict:
                if not probe.control_user:
                    raise ValueError("workflow probe requires control_user")
                if not probe.valid_steps:
                    raise ValueError("workflow probe requires a valid prerequisite sequence")
                if probe.attribution not in {"version", "confirmation_reads"}:
                    raise ValueError("workflow probe has an unsupported attribution mode")
        return self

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
                headers={str(k): str(v) for k, v in (item.get("headers") or {}).items()},
                cookies={str(k): str(v) for k, v in (item.get("cookies") or {}).items()},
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
                headers={str(k): str(v) for k, v in (item.get("headers") or {}).items()},
                cookies={str(k): str(v) for k, v in (item.get("cookies") or {}).items()},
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
            disposable = item.get("disposable", False)
            if not isinstance(disposable, bool):
                raise ValueError("parameter probe disposable must be true or false")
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
                headers={str(k): str(v) for k, v in (item.get("headers") or {}).items()},
                cookies={str(k): str(v) for k, v in (item.get("cookies") or {}).items()},
                restore_url=(_validate_url(str(item["restore_url"]), "parameter restore_url")
                             if item.get("restore_url") else ""),
                restore_method=_method(item.get("restore_method"), "POST"),
                restore_data={str(k): str(v) for k, v in (item.get("restore_data") or {}).items()},
                disposable=disposable,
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
                    resource=str(step.get("resource", "")),
                    headers={str(k): str(v) for k, v in (step.get("headers") or {}).items()},
                    cookies={str(k): str(v) for k, v in (step.get("cookies") or {}).items()},
                ))
            required = tuple(
                _validate_url(str(step_url), "workflow required step")
                for step_url in (item.get("required_steps") or []))
            if not required:
                required = tuple(step.url for step in steps)
            final_url = _validate_url(_required(item, "final_url", "workflow probe"),
                                      "workflow probe final_url")
            state_url = _validate_url(_required(item, "state_url", "workflow probe"),
                                      "workflow probe state_url")
            resource = str(item.get("resource", "")).strip() or _resource_from_url(final_url)
            control_resource = str(item.get("control_resource", "")).strip() or resource
            if control_resource != resource:
                raise ValueError("workflow control_resource must match resource")
            attribution = str(item.get("attribution", "version")).strip().lower()
            if attribution not in {"version", "confirmation_reads"}:
                raise ValueError("workflow attribution must be 'version' or 'confirmation_reads'")
            confirm_reads = int(item.get("state_confirm_reads", 2))
            if confirm_reads < 2 or confirm_reads > 4:
                raise ValueError("workflow state_confirm_reads must be between 2 and 4")
            workflows.append(WorkflowProbe(
                name=str(item.get("name", "workflow")),
                final_url=final_url,
                user=user,
                state_url=state_url,
                state_field=_validate_field_path(str(item.get("state_field", "state")),
                                                 "workflow probe state_field"),
                completed_value=completed,
                pending_value=pending,
                final_method=_method(item.get("final_method"), "POST"),
                final_data={str(k): str(v) for k, v in (item.get("final_data") or {}).items()},
                valid_steps=tuple(steps),
                required_steps=required,
                control_user=control_user,
                resource=resource,
                control_resource=control_resource,
                state_version_header=str(item.get("state_version_header", "ETag")).strip(),
                state_version_field=(_validate_field_path(str(item["state_version_field"]),
                                                          "workflow state_version_field")
                                     if item.get("state_version_field") else ""),
                state_confirm_reads=confirm_reads,
                attribution=attribution,
                headers={str(k): str(v) for k, v in (item.get("headers") or {}).items()},
                cookies={str(k): str(v) for k, v in (item.get("cookies") or {}).items()},
                category=_category(item.get("category", "workflow")),
                cwe=str(item.get("cwe", "CWE-841")),
            ))

        sensitive_fields: list[str] = []
        for key in ("sensitive_fields", "sensitive_names"):
            if key in data:
                _check_sensitive_fields(data[key])
                sensitive_fields.extend(data[key])

        login_url = str(data.get("login_url", "")).strip()
        if login_url:
            login_url = _validate_url(login_url, "login_url")
        login_method = str(data.get("login_method", "POST")).upper()
        if login_method != "POST":
            raise ValueError("only POST logins are supported")

        # SDCT inputs (additive). Scenario descriptions are kept as plain dicts;
        # the discoverer validates each one when it tries to build a workflow, so
        # a malformed scenario is skipped with a note, never crashing the load.
        scenarios_raw = data.get("scenarios", []) or []
        if not isinstance(scenarios_raw, list):
            raise ValueError("scenarios must be a list")
        scenarios = [s for s in scenarios_raw if isinstance(s, dict)]
        sdct_flag = data.get("sdct", False)
        if not isinstance(sdct_flag, bool):
            raise ValueError("sdct must be true or false")

        return cls(
            login_url=login_url,
            login_method=login_method,
            login_as_json=bool(data.get("login_as_json", False)),
            user_field=_validate_field_path(str(data.get("user_field", "username")), "user_field"),
            pass_field=_validate_field_path(str(data.get("pass_field", "password")), "pass_field"),
            token_field=_validate_field_path(str(data.get("token_field", "token")), "token_field"),
            accounts=accounts, objects=objects, vertical=vertical,
            parameters=parameters, workflows=workflows,
            sensitive_fields=normalize_sensitive_names(sensitive_fields),
            scenarios=scenarios, sdct=sdct_flag,
        ).validated(strict=True)


def _check_sensitive_fields(value: object) -> None:
    """A wrong shape would silently redact nothing, so it is an error."""
    if (not isinstance(value, (list, tuple, set, frozenset))
            or any(not isinstance(name, str) or not name.strip() for name in value)):
        raise ValueError("sensitive_fields must be a list of non-empty field names")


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


def _resource_from_url(url: str) -> str:
    """A stable, request-bound resource identity for a workflow URL."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return url
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", parts.query, ""))


def _digest_value(value: str) -> str:
    return hashlib.sha256(str(value).encode("utf-8", "replace")).hexdigest()


def _state_view(field: str, value: str, extra_names: tuple = ()) -> str:
    """Safe display value for state observations and PoC text."""
    return redact(value) if is_sensitive_name(field, extra_names) else value


def _now() -> float:
    return time.time()


def _ok(resp: Response) -> bool:
    return 200 <= resp.status < 300


_TOKEN = r"[!#$%&'*+.^_`|~0-9A-Za-z-]+"
_QUOTED = r'"(?:[^"\\\x00-\x08\x0a-\x1f\x7f]|\\[^\x00-\x08\x0a-\x1f\x7f])*"'
#: A JSON media type with well-formed parameters (RFC 9110, 5.6.6 and 8.3.1).
_JSON_MEDIA_RE = re.compile(
    r"application/(?:[a-z0-9.!#$&^_-]+\+)?json[ \t]*"
    rf"(?:;[ \t]*(?:{_TOKEN}=(?:{_TOKEN}|{_QUOTED})[ \t]*)?)*", re.I)


def _json_content_type(resp: Response) -> bool:
    """Explicit JSON media-type policy; well-formed parameters are allowed."""
    value = resp.header("Content-Type") if hasattr(resp, "header") else ""
    if not isinstance(value, str):
        return False
    return bool(_JSON_MEDIA_RE.fullmatch(value.strip()))


def _json_object(body: str, content_type: str | None = None) -> dict | None:
    """Parse exactly one JSON object; duplicate keys are ambiguous and rejected.

    When ``content_type`` is supplied, a JSON media type is mandatory.  The
    legacy two-argument helper call (no content type) still parses for direct
    unit use, but every engine observation supplies the response header.
    """
    if content_type is not None:
        if not isinstance(content_type, str) or not _JSON_MEDIA_RE.fullmatch(content_type.strip()):
            return None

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


def _field_value(body: str, field_name: str, content_type: str | None = None) -> str:
    """Read an exact, configured JSON path; never infer state from free text.

    ``field_name`` is a dotted path (``owner`` or ``data.owner``). The path must
    exist in a valid JSON object and resolve to a scalar. Missing, malformed,
    duplicate, nested-object and wrong-type values all return ``""``.
    """
    if not field_name:
        return ""
    data = _json_object(body, content_type)
    if data is None:
        return ""
    value = data
    for segment in str(field_name).split("."):
        if not isinstance(value, dict) or segment not in value:
            return ""
        value = value[segment]
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (str, int, float)):
        return str(value)
    return ""


def _response_field(resp: Response, field_name: str) -> str:
    return _field_value(resp.body, field_name, resp.header("Content-Type"))


def _denial_marker(value: object, path: str, depth: int, nodes: list[int]) -> str:
    """Recursively find denial/error signals in a structured response."""
    nodes[0] += 1
    if depth > 8 or nodes[0] > 500:
        return f"response structure is too deep or too large at {path}"
    if isinstance(value, dict):
        for key, item in value.items():
            key_l = str(key).strip().lower()
            if key_l in {"error", "errors", "denied", "forbidden", "unauthorized",
                         "not_authorized", "not_permitted", "not_stored"}:
                if item not in (None, "", False, [], {}):
                    return f"response contains {path + '.' if path else ''}{key}"
            if key_l == "success" and item is False:
                return f"response reports failure at {path + '.' if path else ''}{key}"
            if key_l == "ok" and item is False:
                return f"response reports failure at {path + '.' if path else ''}{key}"
            if key_l == "status" and isinstance(item, str) and item.strip().lower() in {
                    "error", "failed", "failure", "denied", "forbidden", "unauthorized",
                    "not authorized", "not permitted"}:
                return f"response reports an error status at {path + '.' if path else ''}{key}"
            if key_l == "message" and isinstance(item, str) and any(
                    word in item.lower() for word in
                    ("denied", "forbidden", "not authorized", "not stored",
                     "not permitted", "failed", "error")):
                return f"response message reports a denial or failure at {path + '.' if path else ''}{key}"
            found = _denial_marker(item, f"{path}.{key}" if path else str(key), depth + 1, nodes)
            if found:
                return found
    elif isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            found = _denial_marker(item, f"{path}[{index}]", depth + 1, nodes)
            if found:
                return found
    return ""


def _error_response(resp: Response) -> str:
    """Return a conservative error/denial marker, or '' for a usable response."""
    if not _ok(resp):
        return f"HTTP {resp.status}"
    if not _json_content_type(resp):
        return ""
    data = _json_object(resp.body or "", resp.header("Content-Type"))
    if data is None:
        return ""
    return _denial_marker(data, "", 0, [0])


def _with_params(url: str, params: dict) -> str:
    if not params:
        return url
    parts = urlsplit(url)
    query = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True)
             if k not in params]
    query.extend((str(k), str(v)) for k, v in params.items())
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), ""))


#: Query parameter names that can carry a resource/object identity (kept in sync
#: with ``trust._IDENTITY_PARAM_NAMES``). A repeated identity parameter with a
#: different value is ambiguous, so the engine refuses to send the request.
_IDENTITY_PARAMS = frozenset({
    "id", "ids", "object_id", "objectid", "oid", "uid",
    "user", "user_id", "userid", "account", "account_id", "accountid",
    "resource", "resource_id", "resourceid", "resid", "key", "pk",
    "order", "order_id", "orderid", "item", "item_id", "itemid",
    "profile", "profile_id", "profileid", "record", "record_id", "recordid",
    "doc", "doc_id", "document", "document_id", "file", "file_id", "fileid",
})

#: Cookie names that commonly carry an authentication/session identity. A probe
#: cookie with one of these names is refused for a bearer identity, because the
#: server could treat it as the session and downgrade the tested identity.
_SESSION_COOKIE_NAMES = frozenset({
    "sid", "session", "sessionid", "session_id", "sess", "jsessionid",
    "phpsessid", "aspsessionid", "token", "auth", "authorization",
    "access_token", "refresh_token", "id_token",
})

_COOKIE_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")


def _check_cookie_pair(name: str, value: str) -> None:
    """Refuse a cookie that could inject extra cookies or headers."""
    if not _COOKIE_NAME_RE.fullmatch(name or ""):
        raise AccessControlError(f"unsafe cookie name {name!r}")
    if any(ch in value for ch in ";,\r\n\0") or any(ch.isspace() for ch in value):
        raise AccessControlError(f"unsafe value for cookie {name!r}")


def _ambiguous_identity_params(url: str) -> str:
    """A reason the URL repeats an identity parameter with conflicting values, or ''."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return "request target is not a parseable URL"
    groups: dict[str, set[str]] = {}
    for name, value in parse_qsl(parts.query, keep_blank_values=True):
        key = unquote_plus(name).strip().lower()
        groups.setdefault(key, set()).add(unquote_plus(value))
    for key, values in groups.items():
        if key in _IDENTITY_PARAMS and len(values) > 1:
            return f"identity parameter {key!r} has conflicting values"
    return ""


def _assert_unambiguous_url(url: str) -> None:
    reason = _ambiguous_identity_params(url)
    if reason:
        raise AccessControlError(f"ambiguous request target refused: {reason}")


def _parse_cookie_header(value: str) -> dict[str, str]:
    jar: dict[str, str] = {}
    for piece in str(value or "").split(";"):
        piece = piece.strip()
        if not piece:
            continue
        name, sep, val = piece.partition("=")
        name, val = name.strip(), val.strip()
        if not sep or not name:
            raise AccessControlError("malformed Cookie header in a configured request")
        _check_cookie_pair(name, val)
        jar[name] = val
    return jar


def _merge_cookie_maps(*maps: dict[str, str]) -> dict[str, str]:
    """Merge cookie jars, refusing a same-name cookie set to two different values."""
    merged: dict[str, str] = {}
    index: dict[str, str] = {}
    for jar in maps:
        for name, value in jar.items():
            _check_cookie_pair(str(name), str(value))
            low = name.lower()
            if low in index:
                if merged[index[low]] != value:
                    raise AccessControlError(
                        f"cookie {name!r} is configured with two different values; "
                        "refusing an ambiguous identity")
            else:
                index[low] = name
                merged[name] = value
    return merged


def _render(template: str, object_id: str) -> str:
    return template.replace("{object_id}", quote(str(object_id), safe=""))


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
        self._run_id = ""
        self._sensitive_names: tuple[str, ...] = normalize_sensitive_names(
            self.config.sensitive_fields)
        #: Name of the probe that left server state changed in this run, if any.
        self._state_changed_by: str | None = None
        #: True once a workflow control failed after changing control state; later
        #: workflow probes are refused because that state cannot be proven safe.
        self._workflow_control_dirty: bool = False
        self._seen_findings: dict[tuple, str] = {}
        #: The GRC asset id for the current run (used by SDCT-built hypotheses).
        self._asset: str = ""
        #: SDCT run record and the planner-owned strategy decision, for the CLI.
        self.last_sdct_plan = None
        self.last_strategy_decision = None

    @property
    def configured(self) -> bool:
        return self.config.configured

    @property
    def sdct_enabled(self) -> bool:
        return self.config.sdct_enabled

    @property
    def strategy_eligible(self) -> bool:
        return self.config.strategy_eligible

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
        self.config.validated(strict=False)
        self._run_id = str(getattr(ctx, "exercise_run_id", "") or "")
        self._sensitive_names = normalize_sensitive_names(
            tuple(getattr(self.config, "sensitive_fields", ()) or ()))
        self._state_changed_by = None
        self._workflow_control_dirty = False
        self._seen_findings = {}
        self._asset = str(getattr(ctx, "asset_id", "") or "")
        self.last_sdct_plan = None
        self._prepare_identities(session, http)

        # The planner owns strategy selection: delegate to its policy with the
        # evidence this engine can see. Traditional Mode is unchanged and runs
        # exactly as before; SDCT is additive and only runs when selected.
        from ..planner import StrategyEvidence, select_access_strategy  # lazy: avoid cycle
        preference = str(getattr(ctx, "strategy", "") or "").strip().lower() or "auto"
        decision = select_access_strategy(
            StrategyEvidence.from_context(ctx, self.config), preference)
        self.last_strategy_decision = decision

        results: list[TestResult] = []
        if decision.runs_traditional and self.configured:
            results.extend(self._run_traditional(ctx, session, http, budget))
        if decision.runs_sdct:
            from .sdct import SdctRunner  # lazy: avoid import cycle at module load
            results.extend(SdctRunner(
                self, ctx, allow_heuristic=decision.allow_heuristic
            ).run(session, http, budget))
        return results

    def _run_traditional(self, ctx, session, http: HttpClient, budget) -> list[TestResult]:
        """Traditional Mode: the existing configured-probe pipeline (unchanged)."""
        results: list[TestResult] = []
        for hypothesis in self.discover(ctx):
            result = self.test(hypothesis, session, http, budget)
            if result.status == TestStatus.VERIFIED:
                key = self._finding_key(result)
                if key in self._seen_findings:
                    result.status = TestStatus.REJECTED
                    result.observations["reason"] = (
                        "duplicate state transition already reported by an earlier probe")
                    result.observations["duplicate_of"] = self._seen_findings[key]
                    result.evidence = [e for e in result.evidence if e.kind != "diff"]
                else:
                    self._seen_findings[key] = result.test_id
            results.append(result)
        return results

    def _finding_key(self, result: TestResult) -> tuple:
        diff = next((e.differential for e in result.evidence
                     if e.kind == "diff" and isinstance(e.differential, dict)), {})
        return (self._run_id, result.target, result.category.value,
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
                    extra_keys=tuple(self._sensitive_names) +
                    (self.config.pass_field, self.config.token_field))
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
                    f"request failed safely: {type(exc).__name__}: {exc}",
                    extra_keys=tuple(self._sensitive_names) +
                    (self.config.pass_field, self.config.token_field)))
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
            exercise_run_id=self._run_id,
            sensitive_fields=tuple(self._sensitive_names),
        )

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

    def _http_metadata(self, result: TestResult, resp: Response, note: str) -> None:
        result.add_evidence(
            "response", note,
            sanitize_diagnostic(
                f"status={resp.status} bytes={len(resp.body or '')} url={resp.url}",
                extra_keys=tuple(self._sensitive_names)),
            independently_validated=False,
            sensitive_values=result.sensitive_values,
            sensitive_fields=result.sensitive_fields,
        )

    def _effective_headers(self, auth: AuthContext | None, headers: dict | None,
                           cookies: dict | None) -> dict:
        """Merge the authenticated identity with explicitly configured request context.

        The authenticated identity is never silently replaced or downgraded: probe
        cookies are merged with the identity's own cookies, a same-name conflict is
        refused, and a session-like probe cookie is refused for a bearer identity
        (it could shadow the token at the server). Every call builds a fresh mapping,
        so cookies cannot leak between probes. The returned headers carry the merged
        ``Cookie``/``Authorization``; the transport is then called without ``auth``
        so it cannot override them.
        """
        probe_headers: dict[str, str] = {}
        probe_cookie_parts: list[str] = []
        probe_authz: str | None = None
        for key, value in (headers or {}).items():
            lower = str(key).lower()
            if lower == "cookie":
                probe_cookie_parts.append(str(value))
            elif lower == "authorization":
                probe_authz = str(value)
            else:
                probe_headers[str(key)] = str(value)
        probe_cookie_map: dict[str, str] = {}
        for name, value in (cookies or {}).items():
            _check_cookie_pair(str(name), str(value))
            probe_cookie_map[str(name)] = str(value)
        probe_cookies = _merge_cookie_maps(
            *([_parse_cookie_header(part) for part in probe_cookie_parts] +
              [probe_cookie_map])
        ) if (probe_cookie_parts or probe_cookie_map) else {}

        auth_headers = dict(getattr(auth, "headers", {}) or {}) if auth is not None else {}
        auth_cookie_header: str | None = None
        auth_authz: str | None = None
        auth_extra: dict[str, str] = {}
        for key, value in auth_headers.items():
            lower = str(key).lower()
            if lower == "cookie":
                auth_cookie_header = str(value)
            elif lower == "authorization":
                auth_authz = str(value)
            else:
                auth_extra[str(key)] = str(value)
        auth_cookies = _parse_cookie_header(auth_cookie_header) if auth_cookie_header else {}

        if auth_authz and probe_authz and auth_authz != probe_authz:
            raise AccessControlError(
                "probe Authorization conflicts with the authenticated identity")
        if auth_cookies and probe_authz:
            raise AccessControlError(
                "probe Authorization conflicts with a cookie-authenticated identity")
        if auth_authz and not auth_cookies and probe_cookies:
            shadow = sorted(n for n in probe_cookies if n.lower() in _SESSION_COOKIE_NAMES)
            if shadow:
                raise AccessControlError(
                    "probe cookie(s) " + ", ".join(shadow) +
                    " could shadow a bearer-token identity; refusing an ambiguous identity")
        merged = _merge_cookie_maps(auth_cookies, probe_cookies)

        out = dict(probe_headers)
        out.update(auth_extra)
        chosen_authz = auth_authz or probe_authz
        if chosen_authz:
            out["Authorization"] = chosen_authz
        if merged:
            out["Cookie"] = "; ".join(f"{k}={v}" for k, v in merged.items())
        return out

    def _send(self, http: HttpClient, method: str, url: str,
              data: dict | None, auth: AuthContext,
              headers: dict | None = None, cookies: dict | None = None) -> Response:
        method = _method(method, "GET")
        request_headers = self._effective_headers(auth, headers, cookies)
        if method == "GET":
            target = _with_params(url, data or {})
            _assert_unambiguous_url(target)
            return http.get(target, auth=None, headers=request_headers)
        _assert_unambiguous_url(url)
        if request_headers.get("Content-Type", "").lower().startswith("application/json"):
            body = json.dumps(data or {})
        else:
            body = urlencode(data or {})
            request_headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
        return http.request(method, url, data=body, auth=None, headers=request_headers)

    def _safe(self, field: str, value: str) -> str:
        return _state_view(field, value, self._sensitive_names)

    @staticmethod
    def _safe_value(value: str, sensitive: bool) -> str:
        return redact(value) if sensitive and value else value

    @staticmethod
    def _request_inputs(data: dict | None, url: str,
                        headers: dict | None = None,
                        cookies: dict | None = None) -> set[str]:
        values: set[str] = set()
        def add(value: object) -> None:
            text = str(value)
            if text:
                values.add(text)
                values.add(unquote_plus(text))
        for value in (data or {}).values():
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
    def _reflected(value: str, supplied: set[str]) -> bool:
        if not value:
            return False
        return value in supplied or unquote_plus(value) in supplied

    def _add_auth_evidence(self, result: TestResult, h: Hypothesis, probe: object,
                           *, claim: str, check: str, resource: str,
                           request: dict, observations: dict, differential: dict,
                           summary: str, detail: str) -> None:
        """Attach a real observation capability to an authorization evidence item."""
        # Fail closed on ambiguous evidence before a result can be marked verified:
        # the same typed-differential contract the trust layer enforces is checked
        # here, so a duplicate/conflicting resource identity is inconclusive rather
        # than merely unpublishable.
        problems = authorization_differential_problems(
            claim, differential, target=str(request.get("url", "")))
        if problems:
            raise AccessControlError(
                "authorization evidence is ambiguous: " + "; ".join(problems))
        payload = attestation.observation_payload(
            engine=self.name, claim=claim, check=check, run_id=self._run_id,
            asset=h.target, probe=getattr(probe, "name", ""), resource=resource,
            request=request, observations=observations,
            differential=differential, observed=summary)
        token = attestation.issue(payload)
        result.add_evidence(
            "diff", summary, detail, oracle=AUTHORIZATION_ORACLE,
            independently_validated=True, differential=differential,
            attestation=token, attestation_payload=payload,
            sensitive_values=result.sensitive_values,
            sensitive_fields=result.sensitive_fields,
        )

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
        # Refuse an ambiguous target before any request is sent: the resource id
        # must be named exactly once (no conflicting duplicate or path/query pair).
        for check_url, check_resource in ((own_url, probe.own_object_id),
                                          (target_url, probe.object_id)):
            problems = resource_identity_problems(check_resource, check_url)
            if problems:
                return self._inconclusive(
                    h, "ambiguous request target refused: " + "; ".join(problems))
        request_headers = probe.headers
        request_cookies = probe.cookies
        supplied = self._request_inputs(probe.data, target_url, request_headers, request_cookies)
        supplied.update({probe.object_id, probe.own_object_id})
        if probe.public:
            anon = self._send(http, probe.method, target_url, probe.data, session.anonymous(),
                              request_headers, request_cookies)
            anon_value = _response_field(anon, probe.owner_field)
            observations = {
                "check": "horizontal_object", "probe": probe.name,
                "attacker": probe.attacker, "owner": probe.owner,
                "object_id": probe.object_id, "owner_field": probe.owner_field,
                "public": True, "anonymous_status": anon.status,
                "anonymous_marker": self._safe(probe.owner_field, anon_value),
            }
            return self._rejected(h, "resource is configured as public by design",
                                  probe, "public resources are not cross-user findings",
                                  observations=observations)

        own = self._send(http, probe.method, own_url, probe.data, attacker_auth,
                         request_headers, request_cookies)
        owned = self._send(http, probe.method, target_url, probe.data, owner_auth,
                           request_headers, request_cookies)
        anon = self._send(http, probe.method, target_url, probe.data, session.anonymous(),
                          request_headers, request_cookies)
        cross = self._send(http, probe.method, target_url, probe.data, attacker_auth,
                           request_headers, request_cookies)

        own_value = _response_field(own, probe.owner_field)
        owner_value = _response_field(owned, probe.owner_field)
        anon_value = _response_field(anon, probe.owner_field)
        cross_value = _response_field(cross, probe.owner_field)
        sensitive = is_sensitive_name(probe.owner_field, self._sensitive_names)
        sensitive_values = tuple(dict.fromkeys(
            (own_value, owner_value, anon_value, cross_value))) if sensitive else ()
        observations = {
            "check": "horizontal_object", "probe": probe.name,
            "attacker": probe.attacker, "owner": probe.owner,
            "object_id": probe.object_id, "own_object_id": probe.own_object_id,
            "owner_field": probe.owner_field, "public": probe.public,
            "own_status": own.status, "owner_status": owned.status,
            "anonymous_status": anon.status, "cross_status": cross.status,
            "own_marker": self._safe(probe.owner_field, own_value),
            "owner_marker": self._safe(probe.owner_field, owner_value),
            "anonymous_marker": self._safe(probe.owner_field, anon_value),
            "cross_marker": self._safe(probe.owner_field, cross_value),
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
        if self._reflected(cross_value, supplied):
            return self._inconclusive(
                h, "cross-user marker is reflected from attacker-controlled input; "
                   "authoritative server state is not established", observations=observations)
        if own_marker == probe.owner:
            return self._inconclusive(
                h, "attacker's own object carries the owner's marker; there is no "
                   "cross-user boundary to compare", observations=observations)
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
            result.sensitive_values = sensitive_values
            self._add_auth_evidence(
                result, h, probe, claim=h.category.value, check="horizontal_object",
                resource=probe.object_id,
                request={"method": probe.method, "url": target_url},
                observations=observations, differential=differential,
                summary=f"{probe.attacker} read {probe.owner}'s object {probe.object_id}",
                detail=f"own_status={own.status} owner_status={owned.status} "
                       f"cross_status={cross.status} owner_field={probe.owner_field} "
                       f"cross_marker={self._safe(probe.owner_field, cross_value)}")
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
        request_headers = probe.headers
        request_cookies = probe.cookies
        supplied = self._request_inputs(probe.data, probe.endpoint,
                                        request_headers, request_cookies)
        admin = self._send(http, probe.method, probe.endpoint, probe.data, admin_auth,
                           request_headers, request_cookies)
        low = self._send(http, probe.method, probe.endpoint, probe.data, low_auth,
                         request_headers, request_cookies)
        admin_value = _response_field(admin, probe.marker_field)
        low_value = _response_field(low, probe.marker_field)
        sensitive = is_sensitive_name(probe.marker_field, self._sensitive_names)
        sensitive_values = tuple(dict.fromkeys(
            (admin_value, low_value, probe.required_marker))) if sensitive else ()
        observations = {
            "check": "vertical", "probe": probe.name,
            "low_user": probe.low_user, "admin_user": probe.admin_user,
            "marker_field": probe.marker_field,
            "required_marker": self._safe(probe.marker_field, probe.required_marker),
            "admin_status": admin.status, "low_status": low.status,
            "admin_marker": self._safe(probe.marker_field, admin_value),
            "low_marker": self._safe(probe.marker_field, low_value),
        }
        if _error_response(admin) or admin_value != probe.required_marker:
            return self._inconclusive(
                h, "admin baseline was not a structured success with the protected marker")
        if self._reflected(admin_value, supplied):
            return self._inconclusive(
                h, "admin marker is reflected from attacker-controlled input; "
                   "authoritative server state is not established", observations=observations)
        if not _ok(low) or _error_response(low):
            return self._rejected(h, "low-privilege request was denied or errored", probe,
                                  "authorization enforced or response was not usable",
                                  observations=observations)
        if self._reflected(low_value, supplied):
            return self._inconclusive(
                h, "low-privilege marker is reflected from attacker-controlled input; "
                   "authoritative server state is not established", observations=observations)
        if low_value == probe.required_marker:
            differential = {
                "version": "authz-v1", "check": "vertical",
                "low_user": probe.low_user, "admin_user": probe.admin_user,
                "field": probe.marker_field, "required_marker": probe.required_marker,
                "resource": probe.endpoint,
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
            result.sensitive_values = sensitive_values
            self._add_auth_evidence(
                result, h, probe, claim=h.category.value, check="vertical",
                resource=probe.endpoint,
                request={"method": probe.method, "url": probe.endpoint},
                observations=observations, differential=differential,
                summary=f"{probe.low_user} reached the protected marker",
                detail=f"admin_status={admin.status} low_status={low.status} "
                       f"marker_field={probe.marker_field} "
                       f"low_marker={self._safe(probe.marker_field, low_value)}")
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
        if self._state_changed_by is not None:
            # Routes, hosts and field names can all alias one server-side value,
            # so no later baseline in this run is known to be independent.
            return self._inconclusive(
                h, f"probe {self._state_changed_by!r} left server state changed; an "
                   "independent original baseline is no longer available in this run")
        if not probe.disposable and not probe.restore_url:
            return self._inconclusive(
                h, "parameter probe is not disposable and has no configured restoration")
        auth = self._auth(session, probe.user)
        request_headers = probe.headers
        request_cookies = probe.cookies
        before_resp = self._send(http, probe.read_method, probe.read_url, {}, auth,
                                 request_headers, request_cookies)
        before = _response_field(before_resp, probe.state_field)
        sensitive = (is_sensitive_name(probe.state_field, self._sensitive_names)
                     or any(is_sensitive_name(param, self._sensitive_names)
                            for param in probe.params))
        before_view = self._safe_value(before, sensitive)
        observations = {
            "check": "parameter", "probe": probe.name, "user": probe.user,
            "params": sorted(probe.params), "state_field": probe.state_field,
            "original_value": self._safe_value(probe.original_value, sensitive),
            "forbidden_value": self._safe_value(probe.forbidden_value, sensitive),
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
        if probe.restore_url:
            reason = self._restoration_unavailable(probe, http, auth, sensitive, observations)
            if reason:
                return self._inconclusive(h, reason, observations=observations)

        mutation = after_resp = None
        failure = after = ""
        try:
            mutation = self._send(http, probe.method, probe.endpoint, probe.params, auth,
                                  request_headers, request_cookies)
            after_resp = self._send(http, probe.read_method, probe.read_url, {}, auth,
                                    request_headers, request_cookies)
            after = _response_field(after_resp, probe.state_field)
        except _REQUEST_ERRORS as exc:
            # The server may have applied the write before the request failed.
            failure = f"{type(exc).__name__}: {exc}"
        unchanged = (after_resp is not None and not _error_response(after_resp)
                     and after == before)
        observations.update({
            "mutation_status": mutation.status if mutation else 0,
            "after_status": after_resp.status if after_resp else 0,
            "server_state_after": self._safe_value(after, sensitive),
            "forbidden_value_reflected": probe.forbidden_value in (
                (mutation.body if mutation else "") or ""),
        })
        restored = False
        if not unchanged:
            restored = bool(probe.restore_url) and self._restore(
                probe, http, auth, sensitive, observations)
            if not restored:
                self._state_changed_by = probe.name
                observations["state_left_changed"] = True
        if probe.restore_url and not unchanged and not restored:
            return self._inconclusive(
                h, "state was changed but restoration could not be verified",
                observations=observations)
        if failure:
            return self._inconclusive(
                h, f"request failed safely: {failure}", observations=observations)
        if not _ok(mutation) or _error_response(mutation):
            if 400 <= mutation.status < 500 and unchanged:
                return self._rejected(h, "server rejected the tampered request",
                                      probe, "request denied", observations=observations)
            return self._inconclusive(h, "server returned a non-success mutation response",
                                      observations=observations)
        if _error_response(after_resp):
            return self._inconclusive(h, "server-side read-back was an error or denial",
                                      observations=observations)
        if after == probe.forbidden_value and after != before:
            differential = {
                "version": "authz-v1", "check": "parameter",
                "principal": probe.user, "field": probe.state_field,
                "params": sorted(probe.params), "sensitive": sensitive,
                "original": self._safe_value(probe.original_value, sensitive),
                "forbidden": self._safe_value(probe.forbidden_value, sensitive),
                "before": self._safe_value(before, sensitive),
                "after": self._safe_value(after, sensitive),
                "original_digest": _digest_value(probe.original_value),
                "forbidden_digest": _digest_value(probe.forbidden_value),
                "before_digest": _digest_value(before),
                "after_digest": _digest_value(after),
                "before_status": before_resp.status, "mutation_status": mutation.status,
                "after_status": after_resp.status,
                "isolation": "restored" if restored else "disposable",
                "resource": probe.endpoint,
                "request": {"method": probe.method, "url": probe.endpoint},
                "read_request": {"method": probe.read_method, "url": probe.read_url},
            }
            if restored:
                differential.update({
                    "restore_status": observations["restore_status"],
                    "restored_status": observations["restored_status"],
                    # _restore() only succeeds on an exact match with this value.
                    "restored_digest": _digest_value(probe.original_value),
                })
            result = self._result(
                h, TestStatus.VERIFIED,
                title=probe.rule or f"Unauthorized state change: {probe.name}",
                observations=observations, cwe=probe.cwe, auth=probe.user)
            result.sensitive_values = tuple(dict.fromkeys(
                (probe.original_value, probe.forbidden_value, before, after))) if sensitive else ()
            self._add_auth_evidence(
                result, h, probe, claim=h.category.value, check="parameter",
                resource=probe.endpoint,
                request={"method": probe.method, "url": probe.endpoint},
                observations=observations, differential=differential,
                summary=f"server-side {probe.state_field} changed from "
                        f"{before_view!r} to {self._safe_value(after, sensitive)!r}",
                detail=f"params={','.join(sorted(probe.params))} "
                       f"mutation_status={mutation.status} before={before_view} "
                       f"after={self._safe_value(after, sensitive)}")
            self._http_metadata(result, after_resp, "server-side read-back")
            return result
        if after == before:
            return self._rejected(
                h, "reflected input did not change server-side state", probe,
                "client-side reflection is not a server-side rule violation",
                observations=observations)
        if not after:
            return self._inconclusive(h, "server-side state could not be read after mutation",
                                      observations=observations)
        return self._inconclusive(
            h, "server-side state changed, but not to the configured forbidden value",
            observations=observations)

    def _restoration_unavailable(self, probe: ParameterProbe, http: HttpClient,
                                 auth: AuthContext, sensitive: bool,
                                 observations: dict) -> str:
        """Why the mutation must not be sent, or '' when it can be undone.

        Runs while the state still holds its original value. A disposable probe
        skips the rehearsal: its operator accepted that state may stay changed.
        """
        rehearsal = 0 if probe.disposable else 3
        needed = rehearsal + 2 + 2 * _RESTORE_ATTEMPTS
        budget = getattr(http, "budget", None)
        if budget is not None:
            hosts = {_parse_request_url(url).host
                     for url in (probe.endpoint, probe.read_url, probe.restore_url)}
            if min([budget.remaining(), *map(budget.remaining_for, hosts)]) < needed:
                return ("request budget is too low to change the state and restore it "
                        f"({needed} requests needed)")
        if rehearsal and not self._restore(probe, http, auth, sensitive, observations,
                                           attempts=1):
            try:
                intact = _response_field(
                    self._send(http, probe.read_method, probe.read_url, {}, auth,
                               probe.headers, probe.cookies),
                    probe.state_field) == probe.original_value
            except _REQUEST_ERRORS:
                intact = False
            if not intact:
                # The configured restoration itself writes a different value.
                self._state_changed_by = probe.name
                observations["state_left_changed"] = True
                return ("the configured restoration did not preserve the original value; "
                        "the tampered request was not sent")
            return ("restoration rehearsal failed on the unchanged state; "
                    "the tampered request was not sent")
        for key in ("restore_status", "restored_status", "restored_value"):
            observations.pop(key, None)
        return ""

    def _restore(self, probe: ParameterProbe, http: HttpClient, auth: AuthContext,
                 sensitive: bool, observations: dict, *,
                 attempts: int = _RESTORE_ATTEMPTS) -> bool:
        """Send the configured restoration and prove it with a server read-back."""
        for _ in range(attempts):
            try:
                restore = self._send(http, probe.restore_method, probe.restore_url,
                                     probe.restore_data, auth, probe.headers, probe.cookies)
                read = self._send(http, probe.read_method, probe.read_url, {}, auth,
                                  probe.headers, probe.cookies)
            except _REQUEST_ERRORS:
                continue
            value = _response_field(read, probe.state_field)
            observations.update({
                "restore_status": restore.status, "restored_status": read.status,
                "restored_value": self._safe_value(value, sensitive),
            })
            if (_ok(restore) and not _error_response(restore)
                    and not _error_response(read) and value == probe.original_value):
                observations.pop("cleanup_error", None)
                return True
        observations["cleanup_error"] = "restoration could not be verified"
        return False

    # -- E. workflow skipping ---------------------------------------------

    def _workflow_state(self, http: HttpClient, probe: WorkflowProbe,
                        auth: AuthContext) -> tuple[Response, str, str]:
        state = self._send(http, "GET", probe.state_url, {}, auth,
                           probe.headers, probe.cookies)
        value = _response_field(state, probe.state_field)
        return state, value, self._workflow_version(state, probe)

    @staticmethod
    def _workflow_version(resp: Response, probe: WorkflowProbe) -> str:
        """The server-issued state version, as an entity-tag usable in ``If-Match``."""
        if probe.state_version_header:
            version = str(resp.header(probe.state_version_header) or "").strip()
            if version:
                return version
        if probe.state_version_field:
            version = _response_field(resp, probe.state_version_field)
            if version:
                return f'"{version}"'
        return ""

    def _send_final(self, probe: WorkflowProbe, http: HttpClient, auth: AuthContext,
                    version: str) -> Response:
        """Send the final transition, conditional on ``version`` when one is known."""
        headers = {k: v for k, v in probe.headers.items() if k.lower() != "if-match"}
        if version:
            headers["If-Match"] = version
        return self._send(http, probe.final_method, probe.final_url, probe.final_data,
                          auth, headers, probe.cookies)

    def _confirmed_workflow_state(self, http: HttpClient, probe: WorkflowProbe,
                                  auth: AuthContext) -> tuple[str, Response | None, str, str]:
        """Read a state endpoint repeatedly and reject stale/ambiguous observations."""
        reads = max(2, min(int(probe.state_confirm_reads or 2), 4))
        first_resp: Response | None = None
        first_value = first_version = ""
        for index in range(reads):
            resp, value, version = self._workflow_state(http, probe, auth)
            if index == 0:
                first_resp, first_value, first_version = resp, value, version
                if _error_response(resp) or not value:
                    return "workflow state was unavailable or an error", resp, value, version
            else:
                if _error_response(resp):
                    return "workflow state confirmation was an error", resp, value, version
                if value != first_value:
                    return "workflow state changed between confirmation reads", resp, value, version
                if version != first_version:
                    return "workflow state version changed between confirmation reads", resp, value, version
            if index + 1 < reads:
                time.sleep(0.01)
        if probe.attribution == "version" and not first_version:
            return ("workflow state endpoint provides no version/ETag; "
                    "reliable attribution is unavailable"), first_resp, first_value, first_version
        return "", first_resp, first_value, first_version

    def _workflow_control(self, probe: WorkflowProbe, http: HttpClient,
                          session: SessionManager) -> tuple[bool, str, dict]:
        """Run the mandatory valid-sequence control on a distinct principal.

        The control also establishes whether the final endpoint evaluates
        ``If-Match``: the same request with a version that cannot exist must be
        refused with 412 and change nothing. Without that, a later success does
        not show which actor caused the transition.
        """
        control_user = probe.control_user.strip()
        if not probe.valid_steps:
            return False, "no valid workflow sequence is configured", {}
        if not control_user or control_user == probe.user:
            return False, "control_user must be a distinct principal", {}
        required = tuple(s for s in (probe.required_steps or ())) or tuple(
            step.url for step in probe.valid_steps)
        valid_urls = [step.url for step in probe.valid_steps]
        seen: set[tuple[str, str]] = set()
        for step in probe.valid_steps:
            key = (step.method.upper(), step.url)
            if key in seen:
                return False, "control sequence repeats a step; it is ambiguous", {}
            seen.add(key)
        cursor = 0
        for required_url in required:
            while cursor < len(valid_urls) and valid_urls[cursor] != required_url:
                cursor += 1
            if cursor >= len(valid_urls):
                return False, ("control sequence is incomplete: required step "
                               f"{required_url!r} is missing or out of order"), {}
            cursor += 1
        executed = 0

        def _fail(reason: str, control: dict) -> tuple[bool, str, dict]:
            # Once any control step ran, the control principal's state may be
            # partially changed; later workflow probes are refused (fail-closed).
            if executed:
                self._workflow_control_dirty = True
            return False, reason, control

        try:
            auth = self._auth(session, control_user)
            reason, before_resp, before, before_version = self._confirmed_workflow_state(
                http, probe, auth)
            control = {
                "control_user": control_user,
                "resource": probe.control_resource or probe.resource or
                _resource_from_url(probe.final_url),
                "request": {"method": probe.final_method, "url": probe.final_url},
                "before": before, "before_status": before_resp.status if before_resp else 0,
                "before_version": before_version,
            }
            if reason or before != probe.pending_value:
                return False, reason or "control did not start in the configured pending state", control
            for step in probe.valid_steps:
                executed += 1
                step_auth = self._auth(session, step.user or control_user)
                resp = self._send(http, step.method, step.url, step.data, step_auth,
                                  step.headers, step.cookies)
                if not _ok(resp) or _error_response(resp):
                    return _fail(f"control prerequisite {step.method} {step.url} failed", control)
            reason, _, ready, final_before = self._confirmed_workflow_state(http, probe, auth)
            if reason:
                return _fail(reason, control)
            if ready == probe.pending_value or (ready, final_before) == (before, before_version):
                return _fail("the configured valid_steps did not advance the workflow; "
                             "the sequence is incomplete or its state is not observable", control)
            final = None
            if probe.attribution == "version":
                stale = self._send_final(probe, http, auth,
                                         f'"pandemonium-stale-{secrets.token_hex(8)}"')
                control["stale_precondition_status"] = stale.status
                reason, _, ready, final_before = self._confirmed_workflow_state(
                    http, probe, auth)
                if reason:
                    return _fail(reason, control)
                if ready == probe.completed_value:
                    # If-Match was ignored: the valid sequence has just completed.
                    final = stale
                    control["stale_precondition_status"] = 0
            if final is None:
                final = self._send_final(
                    probe, http, auth,
                    final_before if probe.attribution == "version" else "")
            reason, after_resp, after, after_version = self._confirmed_workflow_state(
                http, probe, auth)
            control.update({"final_status": final.status, "after": after,
                            "response_version": self._workflow_version(final, probe),
                            "after_status": after_resp.status if after_resp else 0,
                            "after_version": after_version})
            version_unchanged = (probe.attribution == "version" and before_version
                                 and after_version and before_version == after_version)
            if (reason or not _ok(final) or _error_response(final)
                    or after != probe.completed_value or after == before
                    or version_unchanged):
                return _fail(reason or "control did not complete the valid transition", control)
            self._workflow_control_dirty = False
            control["valid_sequence_completed"] = True
            return True, "", control
        except (PandemoniumRedError, HttpPolicyError, OSError,
                http_client.HTTPException, ValueError, KeyError) as exc:
            if executed:
                self._workflow_control_dirty = True
            return False, sanitize_diagnostic(
                f"control request failed: {type(exc).__name__}: {exc}",
                extra_keys=tuple(self._sensitive_names)), {}

    def _workflow_skip(self, h: Hypothesis, probe: WorkflowProbe,
                       http: HttpClient, session: SessionManager) -> TestResult:
        if self._workflow_control_dirty:
            return self._inconclusive(
                h, "an earlier workflow control left control state that could not be "
                   "proven safe; refusing further workflow probes in this run")
        control_ok, control_reason, control = self._workflow_control(probe, http, session)
        if not control_ok:
            return self._inconclusive(h, f"workflow control failed: {control_reason}")
        auth = self._auth(session, probe.user)
        reason, before_resp, before, before_version = self._confirmed_workflow_state(
            http, probe, auth)
        resource = probe.resource or _resource_from_url(probe.final_url)
        sensitive = (is_sensitive_name(probe.state_field, self._sensitive_names)
                     or any(is_sensitive_name(param, self._sensitive_names)
                            for param in probe.final_data))
        safe_control = dict(control)
        for key in ("before", "after"):
            if isinstance(safe_control.get(key), str):
                safe_control[key] = self._safe_value(safe_control[key], sensitive)
        observations = {
            "check": "workflow_skip", "probe": probe.name, "user": probe.user,
            "before_status": before_resp.status if before_resp else 0,
            "before": self._safe_value(before, sensitive),
            "pending_value": self._safe_value(probe.pending_value, sensitive),
            "completed_value": self._safe_value(probe.completed_value, sensitive),
            "before_version": before_version, "control": safe_control,
        }
        if reason:
            return self._inconclusive(h, reason, observations=observations)
        if before == probe.completed_value:
            return self._rejected(
                h, "workflow was already completed before the final request", probe,
                "no attributable transition", observations=observations)
        if before != probe.pending_value:
            return self._inconclusive(
                h, "workflow baseline did not match the configured pending state")
        supplied = self._request_inputs(probe.final_data, probe.final_url,
                                        probe.headers, probe.cookies)
        precondition = before_version if probe.attribution == "version" else ""
        final = self._send_final(probe, http, auth, precondition)
        response_version = self._workflow_version(final, probe)
        reason, after_resp, after, after_version = self._confirmed_workflow_state(
            http, probe, auth)
        observations.update({
            "final_status": final.status,
            "precondition_version": precondition, "response_version": response_version,
            "after_status": after_resp.status if after_resp else 0,
            "after": self._safe_value(after, sensitive),
            "after_version": after_version,
        })
        if final.status == 412:
            return self._inconclusive(
                h, "workflow state changed before the final request was applied; "
                   "another actor is modifying it", observations=observations)
        if not _ok(final) or _error_response(final):
            if after != before:
                return self._inconclusive(
                    h, "state changed after a failed final request; attribution unavailable",
                    observations=observations)
            if 400 <= final.status < 500:
                return self._rejected(h, "final transition was denied without prerequisites",
                                      probe, "workflow enforced", observations=observations)
            return self._inconclusive(h, "final transition returned a non-success response")
        if reason:
            return self._inconclusive(h, reason, observations=observations)
        if self._reflected(after, supplied):
            return self._inconclusive(
                h, "workflow state is reflected from attacker-controlled input; "
                   "attribution is unavailable", observations=observations)
        if after == probe.pending_value:
            return self._rejected(h, "workflow remained in the pending state",
                                  probe, "required transition not reached",
                                  observations=observations)
        if after != probe.completed_value:
            return self._inconclusive(h, "workflow state was ambiguous after the final request")
        reason = self._unattributable(probe, control, before_version, after_version,
                                      response_version)
        if reason:
            return self._inconclusive(h, reason, observations=observations)
        differential = {
            "version": "authz-v1", "check": "workflow_skip",
            "principal": probe.user, "field": probe.state_field,
            "pending": probe.pending_value, "completed": probe.completed_value,
            "before": before, "after": after,
            "before_status": before_resp.status if before_resp else 0,
            "final_status": final.status,
            "after_status": after_resp.status if after_resp else 0,
            "version_before": before_version, "version_after": after_version,
            "attribution": probe.attribution,
            "precondition_version": precondition, "response_version": response_version,
            "resource": resource,
            "control": safe_control,
            "request": {"method": probe.final_method, "url": probe.final_url},
        }
        result = self._result(
            h, TestStatus.VERIFIED,
            title=f"Workflow step skipping: {probe.name}",
            observations=observations, cwe=probe.cwe, auth=probe.user)
        result.sensitive_values = tuple(dict.fromkeys(
            (probe.pending_value, probe.completed_value, before, after))) if sensitive else ()
        self._add_auth_evidence(
            result, h, probe, claim=h.category.value, check="workflow_skip",
            resource=resource,
            request={"method": probe.final_method, "url": probe.final_url},
            observations=observations, differential=differential,
            summary=f"final state {self._safe(probe.state_field, probe.completed_value)!r} "
                    f"reached without prerequisites",
            detail=f"final_status={final.status} before={self._safe(probe.state_field, before)} "
                   f"after={self._safe(probe.state_field, after)} "
                   f"pending_value={self._safe(probe.state_field, probe.pending_value)} "
                   f"version_before={before_version} version_after={after_version}")
        self._http_metadata(result, after_resp, "workflow state read-back")
        return result

    @staticmethod
    def _unattributable(probe: WorkflowProbe, control: dict, before_version: str,
                        after_version: str, response_version: str) -> str:
        """Why the observed transition is not proven to be ours, or ''.

        The server must (1) evaluate ``If-Match``, so an accepted request was
        applied to the exact pending version that was read, and (2) return the
        resulting version, which must be the one read back afterwards. A change
        by anyone else before, during or after the request breaks one of them.
        """
        if probe.attribution != "version":
            return ("repeated reads cannot show which actor caused the transition; "
                    "use version attribution")
        if control.get("stale_precondition_status") != 412:
            return ("final endpoint does not enforce If-Match; the transition "
                    "cannot be attributed to the tested request")
        if not before_version or before_version == after_version:
            return "workflow version did not change; transition is not attributable"
        if not response_version or response_version != after_version:
            return ("final response does not carry the resulting state version; "
                    "the transition cannot be attributed to the tested request")
        return ""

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
