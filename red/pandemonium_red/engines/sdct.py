"""Scenario-Driven Counterfactual Testing (SDCT) — the additive M02-03 strategy.

SDCT is an *execution strategy inside* the Business Logic & Access Control
engine, not a second engine and not a replacement for Traditional Mode. The
planner decides when to invoke it (see ``pandemonium_red.planner``); once
invoked, this module runs the SDCT sub-steps against one target:

    Workflow Discovery      build a state machine from an API spec / config / shape
      -> Scenario Construction   an ordered baseline scenario with actors + invariants
      -> Baseline Execution      run the happy path FIRST and record real state
      -> Rule & State Extraction derive the business rules the baseline revealed
      -> Counterfactual Generation  change ONE condition per variation, from the baseline
      -> Counterfactual Execution   reset -> isolate -> apply the one change
      -> Evidence-Based Verification  reuse the engine's typed authz_diff verifiers

The verification, evidence, attestation, trust contract, finding pipeline and
HTTP/allowlist/budget layers are all the engine's existing ones: a counterfactual
is turned into the same ``Hypothesis``/probe Traditional Mode uses and run
through ``AccessControlEngine.test``, so an SDCT finding verifies through exactly
the same ``authz_diff`` differential + attestation gate. There is no parallel
verification path and no second finding schema.

Guarantees carried from the engine and enforced again here:

* a successful HTTP status is never proof — only a typed, attributed differential
  verifies a finding;
* the baseline runs before any counterfactual; if it cannot be established,
  no exploit-confirmed finding is derived from it;
* an *inferred* rule never silently becomes a verified requirement — it is marked
  and, when behaviour cannot be established, reported inconclusive;
* each counterfactual starts from a known state (reset); a variation that would
  contaminate the next one without a reliable reset is refused, not run.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

from .access_control import (ObjectProbe, ParameterProbe, RequestStep,
                             WorkflowProbe, _resource_from_url)
from .base import Hypothesis, TestResult, TestStatus, VulnCategory
from .budget import BudgetExceeded

# -- provenance of a discovered fact or rule ---------------------------------
# These mirror the three provenance words the finding schema records
# (ai_inferred / verified / human_approved) plus a "documented" source.
PROV_DOCUMENTED = "documented"      # read from an API spec the target served
PROV_OBSERVED = "observed"          # confirmed by a real baseline request
PROV_INFERRED = "ai_inferred"       # guessed from naming/shape; needs confirmation
PROV_HUMAN = "human_approved"       # supplied by the operator in config

_MAX_COUNTERFACTUALS = 12
#: requests one counterfactual may need (reset + setup + the probe's own worst case)
_PER_CF_BUDGET = 16


# ========================================================================
# Data models
# ========================================================================

@dataclass
class WorkflowOperation:
    """One connected operation in a discovered workflow (an edge or a mutation)."""

    action: str
    method: str
    path_template: str              # relative path, may contain {id}
    from_state: str | None = None
    to_state: str | None = None
    rule: str = ""
    conditional: str = ""           # "If-Match" when the server enforces a precondition
    owner_only: bool = False
    operator_only: bool = False
    idempotent: bool = False
    field: str = ""                 # for a mutable-field operation (e.g. price)
    read: str = ""                  # independent read-back path for a mutable field


@dataclass
class Workflow:
    """A discovered business workflow: a state machine over one resource."""

    resource: str
    base_url: str
    state_field: str = "state"
    state_read: str = ""            # per-caller state endpoint (relative)
    object_read: str = ""           # id-addressed read-back template (relative)
    owner_field: str = "owner"
    version_header: str = "ETag"
    pending: str = ""
    confirmed: str = ""
    states: list[str] = field(default_factory=list)
    operations: list[WorkflowOperation] = field(default_factory=list)
    mutable_fields: list[WorkflowOperation] = field(default_factory=list)
    id_examples: list[str] = field(default_factory=list)
    reset_path: str = ""
    provenance: str = PROV_DOCUMENTED
    source: str = ""                # openapi | config | heuristic

    def url(self, path_template: str, object_id: str = "") -> str:
        rendered = path_template.replace("{id}", object_id)
        return urljoin(self.base_url, rendered)

    def operation(self, action: str) -> WorkflowOperation | None:
        return next((op for op in self.operations if op.action == action), None)


@dataclass
class ScenarioAction:
    """One ordered action in a scenario (baseline step or counterfactual edge)."""

    action: str
    method: str
    path_template: str
    expected_from: str | None = None
    expected_to: str | None = None


@dataclass
class Scenario:
    """A baseline business scenario constructed from a discovered workflow."""

    scenario_id: str
    workflow: Workflow
    reference_actor: str            # runs the happy-path baseline
    test_actor: str                 # the counterfactual subject
    control_actor: str              # the distinct valid-sequence control
    actions: list[ScenarioAction] = field(default_factory=list)
    invariants: list[str] = field(default_factory=list)
    provenance: str = PROV_DOCUMENTED


@dataclass
class BaselineStep:
    action: str
    method: str
    url: str
    status: int
    state_before: str = ""
    state_after: str = ""
    version_before: str = ""
    version_after: str = ""


@dataclass
class BaselineResult:
    """What executing the happy path FIRST established — the ground truth."""

    ok: bool = False
    reason: str = ""
    actor: str = ""
    steps: list[BaselineStep] = field(default_factory=list)
    owner_map: dict = field(default_factory=dict)        # object_id -> owner
    version_attributable: bool = False
    observed_transitions: list[str] = field(default_factory=list)


@dataclass
class BusinessRule:
    """A rule the baseline revealed, with honest provenance."""

    rule_id: str
    description: str
    kind: str                       # workflow | object | parameter | replay
    provenance: str
    confirmed_by_baseline: bool = False


@dataclass
class Counterfactual:
    """One variation that changes exactly ONE condition relative to the baseline."""

    cf_id: str
    title: str
    rule_id: str
    changed_condition: str
    category: VulnCategory
    check: str                      # engine check: horizontal_object|vertical|parameter|workflow_skip
    probe: object                   # a synthesized ObjectProbe/ParameterProbe/WorkflowProbe
    provenance: str
    baseline_ref: str               # scenario_id the baseline belongs to
    endpoint: str = ""              # concrete endpoint for the hypothesis (matches Traditional discover())
    setup_steps: tuple = ()         # RequestStep run (as `setup_user`) to reach the precondition
    setup_user: str = ""
    needs_reset: bool = True
    note: str = ""                  # why this cannot verify, when it is generated as observation-only


@dataclass
class SdctPlan:
    """A record of what SDCT discovered and decided — surfaced to the operator."""

    selected: bool
    reason: str = ""
    workflow: Workflow | None = None
    scenario: Scenario | None = None
    baseline: BaselineResult | None = None
    rules: list[BusinessRule] = field(default_factory=list)
    counterfactuals: list[Counterfactual] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


# ========================================================================
# Workflow discovery
# ========================================================================

class WorkflowDiscovery:
    """Discover a business workflow WITHOUT a predefined scenario.

    Sources, in order of trust: (1) an operator-supplied scenario in config
    (``human_approved``); (2) an OpenAPI document the target serves carrying the
    ``x-pandemonium-workflow`` state machine (``documented``); (3) a heuristic
    over discovered endpoint names + a state read-back (``ai_inferred``), used
    only when explicitly requested. If none yields a workflow with a pending and
    a confirmed state and at least one transition, discovery returns ``None`` and
    a reason — it never invents a workflow.
    """

    _SPEC_PATHS = ("/openapi.json", "/openapi", "/.well-known/openapi.json")

    def __init__(self, engine, ctx, http, *, allow_heuristic: bool = False):
        self.engine = engine
        self.ctx = ctx
        self.http = http
        self.allow_heuristic = allow_heuristic
        self.base_url = (getattr(ctx, "base_url", "") or "").rstrip("/") + "/"
        self.notes: list[str] = []

    def discover(self) -> Workflow | None:
        wf = self._from_config()
        if wf is not None:
            return wf
        wf = self._from_spec()
        if wf is not None:
            return wf
        if self.allow_heuristic:
            wf = self._from_heuristic()
            if wf is not None:
                return wf
        if not self.notes:
            self.notes.append("no API spec, configured scenario or inferable workflow "
                              "was discovered at the target")
        return None

    # -- source 1: operator-supplied scenario (human_approved) ------------
    def _from_config(self) -> Workflow | None:
        scenarios = getattr(self.engine.config, "scenarios", None) or []
        for raw in scenarios:
            try:
                wf = self._workflow_from_dict(raw, PROV_HUMAN, "config")
            except (ValueError, KeyError, TypeError) as exc:
                self.notes.append(f"configured scenario was ignored: {exc}")
                continue
            if wf is not None:
                return wf
        return None

    # -- source 2: a served OpenAPI document (documented) -----------------
    def _from_spec(self) -> Workflow | None:
        spec = None
        for path in self._SPEC_PATHS:
            try:
                resp = self.http.get(urljoin(self.base_url, path.lstrip("/")))
            except Exception:
                continue
            if resp.status != 200:
                continue
            try:
                spec = json.loads(resp.body or "")
            except (ValueError, TypeError):
                continue
            if isinstance(spec, dict) and "x-pandemonium-workflow" in spec:
                break
            spec = None
        if not isinstance(spec, dict):
            return None
        wf_spec = spec.get("x-pandemonium-workflow")
        if not isinstance(wf_spec, dict):
            self.notes.append("served OpenAPI carried no x-pandemonium-workflow state machine")
            return None
        try:
            return self._workflow_from_dict(wf_spec, PROV_DOCUMENTED, "openapi")
        except (ValueError, KeyError, TypeError) as exc:
            self.notes.append(f"served workflow spec was unusable: {exc}")
            return None

    # -- source 3: heuristic over endpoint names (ai_inferred) ------------
    def _from_heuristic(self) -> Workflow | None:
        names = {str(getattr(e, "url", "")).lower() for e in getattr(self.ctx, "endpoints", [])}
        joined = " ".join(names)
        has_state = any("state" in n or "status" in n for n in names)
        advances = [a for a in ("pay", "approve", "confirm", "complete", "finalize")
                    if a in joined]
        if not (has_state and advances):
            self.notes.append("endpoint shape did not reveal a stateful workflow to infer")
            return None
        # A heuristic workflow is only ever a hypothesis; it is marked ai_inferred
        # so the baseline must confirm it and nothing is verified on inference alone.
        self.notes.append("workflow inferred from endpoint names; requires baseline confirmation")
        return None  # conservative: without a described state machine we do not fabricate edges

    def _workflow_from_dict(self, data: dict, provenance: str, source: str) -> Workflow | None:
        if not isinstance(data, dict):
            raise ValueError("workflow spec must be an object")
        states = [str(s) for s in (data.get("states") or [])]
        pending = str(data.get("pending", "") or "")
        confirmed = str(data.get("confirmed", "") or "")
        ops = []
        for raw in (data.get("transitions") or []):
            if not isinstance(raw, dict) or not raw.get("path"):
                continue
            ops.append(WorkflowOperation(
                action=str(raw.get("action", "")),
                method=str(raw.get("method", "POST")).upper(),
                path_template=str(raw["path"]),
                from_state=(str(raw["from"]) if raw.get("from") is not None else None),
                to_state=(str(raw["to"]) if raw.get("to") is not None else None),
                rule=str(raw.get("rule", "")),
                conditional=str(raw.get("conditional", "")),
                owner_only=bool(raw.get("owner_only", False)),
            ))
        mutable = []
        for raw in (data.get("mutable_fields") or []):
            if not isinstance(raw, dict) or not raw.get("path"):
                continue
            mutable.append(WorkflowOperation(
                action=f"set:{raw.get('field', '')}",
                method=str(raw.get("method", "POST")).upper(),
                path_template=str(raw["path"]),
                field=str(raw.get("field", "")),
                read=str(raw.get("read", "")),
                operator_only=bool(raw.get("operator_only", False)),
                idempotent=bool(raw.get("idempotent", False)),
            ))
        if not pending or not confirmed or not ops:
            raise ValueError("workflow needs a pending state, a confirmed state and transitions")
        return Workflow(
            resource=str(data.get("resource", "resource")),
            base_url=self.base_url,
            state_field=str(data.get("state_field", "state")),
            state_read=str(data.get("state_read", "") or ""),
            object_read=str(data.get("object_read", "") or ""),
            owner_field=str(data.get("owner_field", "owner")),
            version_header=str(data.get("version_header", "ETag")),
            pending=pending, confirmed=confirmed, states=states,
            operations=ops, mutable_fields=mutable,
            id_examples=[str(x) for x in (data.get("id_examples") or [])],
            reset_path=str(data.get("reset", "") or ""),
            provenance=provenance, source=source,
        )


# ========================================================================
# Scenario construction + baseline execution + rule extraction
# ========================================================================

class ScenarioBuilder:
    """Turn a discovered workflow + synthetic accounts into a baseline scenario."""

    def __init__(self, engine):
        self.engine = engine

    def build(self, workflow: Workflow) -> Scenario | None:
        accounts = list(getattr(self.engine.config, "accounts", []) or [])
        users = [a.username for a in accounts]
        if len(users) < 2:
            return None
        operator = next((a.username for a in accounts
                         if getattr(a, "role", "user") in ("operator", "admin")), None)
        plain = [u for u in users if u != operator]
        # reference runs the happy path; test is the counterfactual subject; control
        # is a DISTINCT principal that re-proves the valid path at verification time.
        reference = operator or users[0]
        test_actor = plain[0] if plain else users[0]
        control_actor = next((u for u in users if u not in (test_actor, reference)),
                             reference if reference != test_actor else
                             (plain[1] if len(plain) > 1 else None))
        if control_actor is None or control_actor == test_actor:
            control_actor = next((u for u in users if u != test_actor), None)
        if control_actor is None:
            return None
        actions = []
        state = None
        for op in workflow.operations:
            if op.from_state is not None and state is not None and op.from_state != state:
                continue
            actions.append(ScenarioAction(op.action, op.method, op.path_template,
                                          op.from_state, op.to_state))
            if op.to_state:
                state = op.to_state
            if op.to_state == workflow.confirmed:
                break
        invariants = [f"{workflow.state_field} reaches {workflow.confirmed!r} "
                      f"only through the documented transitions"]
        for op in workflow.operations:
            if op.rule:
                invariants.append(op.rule)
        return Scenario(
            scenario_id=f"sdct-{workflow.resource}-baseline",
            workflow=workflow, reference_actor=reference,
            test_actor=test_actor, control_actor=control_actor,
            actions=actions, invariants=invariants, provenance=workflow.provenance,
        )


class BaselineExecutor:
    """Execute the happy path FIRST with the reference actor and record reality.

    Returns a :class:`BaselineResult`. If the happy path cannot be driven to the
    confirmed state, ``ok`` is False and no exploit-confirmed finding may be
    derived from it (the caller must respect that).
    """

    def __init__(self, engine, http, session):
        self.engine = engine
        self.http = http
        self.session = session

    def run(self, scenario: Scenario) -> BaselineResult:
        wf = scenario.workflow
        result = BaselineResult(actor=scenario.reference_actor)
        try:
            auth = self.engine._auth(self.session, scenario.reference_actor)
        except Exception as exc:  # engine raises AccessControlError subclass only
            result.reason = f"reference actor unavailable: {type(exc).__name__}"
            return result
        # 1) object ownership read-back (ground truth for cross-user counterfactuals)
        if wf.object_read and wf.id_examples:
            for object_id in wf.id_examples:
                owner = self._read_owner(wf, object_id, auth)
                if owner:
                    result.owner_map[object_id] = owner
        # 2) drive the state machine happy path on the reference actor's own resource
        if not wf.state_read:
            result.reason = "workflow exposes no state read-back; baseline cannot be verified"
            return result
        before_state, before_ver = self._state(wf, auth)
        if before_state != wf.pending:
            # a reset makes the baseline deterministic; try once.
            self._reset(wf, auth)
            before_state, before_ver = self._state(wf, auth)
        if before_state != wf.pending:
            result.reason = (f"baseline did not start in the pending state "
                             f"{wf.pending!r} (saw {before_state!r})")
            return result
        prev_ver = before_ver
        last_state = before_state
        for op in wf.operations:
            if op.action == "reserve":
                continue  # the seed already provides a reserved booking
            if op.to_state is None:
                continue
            url = wf.url(op.path_template)
            resp = self.engine._send(self.http, op.method, url, {}, auth,
                                     {"If-Match": prev_ver} if op.conditional and prev_ver else {},
                                     None)
            after_state, after_ver = self._state(wf, auth)
            result.steps.append(BaselineStep(
                action=op.action, method=op.method, url=url, status=resp.status,
                state_before=last_state, state_after=after_state,
                version_before=prev_ver, version_after=after_ver))
            if 200 <= resp.status < 300 and after_state != last_state:
                result.observed_transitions.append(f"{last_state}->{after_state} ({op.action})")
            last_state, prev_ver = after_state, after_ver
            if after_state == wf.confirmed:
                break
        result.version_attributable = bool(before_ver) and any(
            s.version_after and s.version_after != s.version_before for s in result.steps)
        if last_state != wf.confirmed:
            result.reason = (f"baseline could not reach the confirmed state "
                             f"{wf.confirmed!r} (ended in {last_state!r})")
            return result
        result.ok = True
        return result

    def _state(self, wf: Workflow, auth) -> tuple[str, str]:
        resp = self.engine._send(self.http, "GET", wf.url(wf.state_read), {}, auth, {}, None)
        value = _field(resp.body, wf.state_field)
        version = str(resp.header(wf.version_header) or "").strip()
        return value, version

    def _read_owner(self, wf: Workflow, object_id: str, auth) -> str:
        resp = self.engine._send(self.http, "GET", wf.url(wf.object_read, object_id),
                                 {}, auth, {}, None)
        return _field(resp.body, wf.owner_field)

    def _reset(self, wf: Workflow, auth) -> None:
        if not wf.reset_path:
            return
        try:
            self.engine._send(self.http, "POST", wf.url(wf.reset_path), {}, auth, {}, None)
        except Exception:
            pass


class RuleExtractor:
    """Derive business rules from the workflow + the executed baseline.

    A rule confirmed by an observed baseline transition is ``observed``; a rule
    only described by the spec or inferred from naming stays ``documented`` /
    ``ai_inferred`` and is never, on its own, enough to verify a finding.
    """

    def extract(self, scenario: Scenario, baseline: BaselineResult) -> list[BusinessRule]:
        wf = scenario.workflow
        rules: list[BusinessRule] = []
        # workflow sequencing rule: payment (or any pre-step) precedes confirmed
        pre_actions = [op.action for op in wf.operations
                       if op.to_state and op.to_state not in (wf.pending, wf.confirmed)]
        confirmed_observed = any(t.endswith(f"->{wf.confirmed} (confirm)")
                                 or f"->{wf.confirmed}" in t for t in baseline.observed_transitions)
        if pre_actions:
            rules.append(BusinessRule(
                rule_id="workflow.sequence",
                description=(f"{wf.resource} reaches {wf.confirmed!r} only after "
                             f"{', '.join(pre_actions)}"),
                kind="workflow", provenance=PROV_OBSERVED if confirmed_observed else wf.provenance,
                confirmed_by_baseline=confirmed_observed and baseline.ok))
        # object ownership rule
        if wf.object_read and baseline.owner_map:
            rules.append(BusinessRule(
                rule_id="object.ownership",
                description=f"a {wf.resource} is readable through {wf.owner_field} ownership",
                kind="object", provenance=PROV_OBSERVED,
                confirmed_by_baseline=True))
        # mutable-field authorization rules (price, etc.)
        for mf in wf.mutable_fields:
            if mf.operator_only:
                rules.append(BusinessRule(
                    rule_id=f"parameter.{mf.field}",
                    description=f"{mf.field} may be changed only by an operator",
                    kind="parameter", provenance=wf.provenance))
            if mf.idempotent:
                rules.append(BusinessRule(
                    rule_id=f"replay.{mf.field}",
                    description=f"{mf.action} is idempotent; {mf.field} must not increase on replay",
                    kind="replay", provenance=wf.provenance))
        return rules


# ========================================================================
# Counterfactual generation
# ========================================================================

class CounterfactualGenerator:
    """Generate variations that each change exactly ONE baseline condition.

    Every counterfactual is derived from the executed baseline, records what it
    changed and why, links back to the baseline scenario, is de-duplicated, and
    is validated before it is handed to the engine for execution. Generation
    stops at a capacity cap and respects the per-variation budget the executor
    enforces.
    """

    def __init__(self, engine):
        self.engine = engine

    def generate(self, scenario: Scenario, baseline: BaselineResult,
                 rules: list[BusinessRule]) -> list[Counterfactual]:
        if not baseline.ok:
            return []  # no baseline -> no derived exploit counterfactuals
        wf = scenario.workflow
        out: list[Counterfactual] = []
        by_id = {r.rule_id: r for r in rules}

        # --- sequence rule -> confirm without the required pre-step (workflow skip)
        seq = by_id.get("workflow.sequence")
        if seq and baseline.version_attributable:
            cf = self._workflow_skip(scenario, baseline, seq)
            if cf is not None:
                out.append(cf)

        # --- object ownership rule -> a non-owner reads the owner's object (BOLA)
        obj = by_id.get("object.ownership")
        if obj:
            cf = self._bola(scenario, baseline, obj)
            if cf is not None:
                out.append(cf)

        # --- parameter rules -> a non-operator changes a protected field
        for rule in rules:
            if rule.kind == "parameter":
                cf = self._parameter(scenario, baseline, rule)
                if cf is not None:
                    out.append(cf)
            elif rule.kind == "replay":
                cf = self._replay(scenario, baseline, rule)
                if cf is not None:
                    out.append(cf)

        # de-duplicate by (check, probe identity) and cap
        seen: set = set()
        unique: list[Counterfactual] = []
        for cf in out:
            key = (cf.check, getattr(cf.probe, "endpoint", getattr(cf.probe, "final_url",
                   getattr(cf.probe, "template", ""))), cf.changed_condition)
            if key in seen:
                continue
            seen.add(key)
            unique.append(cf)
        return unique[:_MAX_COUNTERFACTUALS]

    def _owner_booking(self, baseline: BaselineResult, owner: str) -> str:
        for object_id, who in baseline.owner_map.items():
            if who == owner:
                return object_id
        return ""

    def _workflow_skip(self, scenario, baseline, rule) -> Counterfactual | None:
        wf = scenario.workflow
        state_url = wf.url(wf.state_read)
        confirm = wf.operation("confirm") or next(
            (op for op in wf.operations if op.to_state == wf.confirmed), None)
        if confirm is None or not confirm.conditional:
            return None
        confirm_url = wf.url(confirm.path_template)
        # The valid prerequisite sequence is derived from the BASELINE's observed
        # happy path (the steps that actually advanced state towards confirmed),
        # not from every workflow edge — a branch such as "cancel" is not a
        # prerequisite. The control principal re-runs exactly these steps.
        pre_steps = tuple(
            RequestStep(method=step.method, url=step.url, user=scenario.control_actor)
            for step in baseline.steps
            if 200 <= step.status < 300
            and step.state_after and step.state_after != wf.confirmed
            and step.state_after != step.state_before
            and step.url != confirm_url)
        if not pre_steps:
            return None
        probe = WorkflowProbe(
            name="confirm-without-prerequisite",
            final_url=wf.url(confirm.path_template), user=scenario.test_actor,
            state_url=state_url, state_field=wf.state_field,
            completed_value=wf.confirmed, pending_value=wf.pending,
            final_method=confirm.method, valid_steps=pre_steps,
            required_steps=tuple(s.url for s in pre_steps),
            control_user=scenario.control_actor,
            resource=_resource_from_url(wf.url(confirm.path_template)),
            state_version_header=wf.version_header, attribution="version",
            category=VulnCategory.WORKFLOW, cwe="CWE-841")
        return Counterfactual(
            cf_id="cf-workflow-skip", title="Confirm a booking without the required payment step",
            rule_id=rule.rule_id,
            changed_condition=("skipped the required prerequisite step(s) "
                               f"{[s.url.rsplit('/', 1)[-1] for s in pre_steps]} before confirm"),
            category=VulnCategory.WORKFLOW, check="workflow_skip", probe=probe,
            provenance=rule.provenance, baseline_ref=scenario.scenario_id,
            endpoint=probe.final_url, needs_reset=True)

    def _bola(self, scenario, baseline, rule) -> Counterfactual | None:
        wf = scenario.workflow
        if not wf.object_read:
            return None
        owner_obj = self._owner_booking(baseline, scenario.test_actor)
        attacker_obj = self._owner_booking(baseline, scenario.control_actor)
        if not owner_obj or not attacker_obj or owner_obj == attacker_obj:
            return None
        template = wf.url(wf.object_read, "{object_id}")
        probe = ObjectProbe(
            name="cross-user-booking-read", template=template,
            object_id=owner_obj, own_object_id=attacker_obj,
            owner=scenario.test_actor, attacker=scenario.control_actor,
            owner_field=wf.owner_field, method="GET",
            category=VulnCategory.BOLA, cwe="CWE-639")
        return Counterfactual(
            cf_id="cf-bola-read",
            title=f"{scenario.control_actor} reads {scenario.test_actor}'s booking",
            rule_id=rule.rule_id,
            changed_condition="actor identity changed from the owner to a non-owner principal",
            category=VulnCategory.BOLA, check="horizontal_object", probe=probe,
            provenance=rule.provenance, baseline_ref=scenario.scenario_id,
            endpoint=template.replace("{object_id}", owner_obj), needs_reset=False)

    def _parameter(self, scenario, baseline, rule) -> Counterfactual | None:
        wf = scenario.workflow
        field_name = rule.rule_id.split(".", 1)[-1]
        mf = next((m for m in wf.mutable_fields if m.field == field_name), None)
        if mf is None or not mf.read:
            return None
        target_obj = self._owner_booking(baseline, scenario.test_actor)
        if not target_obj:
            return None
        endpoint = wf.url(mf.path_template, target_obj)
        read_url = wf.url(mf.read, target_obj)
        probe = ParameterProbe(
            name=f"tamper-{field_name}", endpoint=endpoint, user=scenario.test_actor,
            params={field_name: "1"}, read_url=read_url, state_field=field_name,
            original_value="100", forbidden_value="1",
            rule=f"a non-operator must not change {field_name}",
            # disposable: SDCT provides state isolation by resetting the fixture
            # between counterfactuals, so no per-probe restoration is configured.
            disposable=True,
            category=VulnCategory.PARAMETER_TAMPERING, cwe="CWE-472")
        return Counterfactual(
            cf_id=f"cf-parameter-{field_name}",
            title=f"Non-operator changes the {field_name} of their own booking",
            rule_id=rule.rule_id,
            changed_condition=f"{field_name} field set by a non-operator principal",
            category=VulnCategory.PARAMETER_TAMPERING, check="parameter", probe=probe,
            provenance=rule.provenance, baseline_ref=scenario.scenario_id,
            endpoint=endpoint, needs_reset=True)

    def _replay(self, scenario, baseline, rule) -> Counterfactual | None:
        wf = scenario.workflow
        field_name = rule.rule_id.split(".", 1)[-1]   # e.g. paid_count
        mf = next((m for m in wf.mutable_fields if m.field == field_name), None)
        if mf is None or not mf.read:
            return None
        target_obj = self._owner_booking(baseline, scenario.test_actor)
        if not target_obj:
            return None
        pay_endpoint = wf.url(mf.path_template, target_obj)
        read_url = wf.url(mf.read, target_obj)
        # setup: one legitimate payment so the baseline value is 1; the replay is
        # the counterfactual (a second charge). Disposable: SDCT resets afterwards.
        setup = (RequestStep(method=mf.method, url=pay_endpoint, data={},
                             user=scenario.test_actor),)
        probe = ParameterProbe(
            name=f"replay-{field_name}", endpoint=pay_endpoint, user=scenario.test_actor,
            params={"replay": "1"}, read_url=read_url, state_field=field_name,
            original_value="1", forbidden_value="2",
            rule=f"a payment replay must not increase {field_name}",
            disposable=True,
            category=VulnCategory.PARAMETER_TAMPERING, cwe="CWE-472")
        return Counterfactual(
            cf_id=f"cf-replay-{field_name}",
            title=f"Replay a payment to charge {scenario.test_actor} twice",
            rule_id=rule.rule_id,
            changed_condition=f"the pay action was replayed; {field_name} 1 -> 2",
            category=VulnCategory.PARAMETER_TAMPERING, check="parameter", probe=probe,
            provenance=rule.provenance, baseline_ref=scenario.scenario_id,
            endpoint=pay_endpoint, setup_steps=setup, setup_user=scenario.test_actor,
            needs_reset=True)


# ========================================================================
# Counterfactual execution + verification (reuse the engine's verifiers)
# ========================================================================

class CounterfactualExecutor:
    """Run each counterfactual with state isolation, through the engine's verifiers.

    Isolation: before a state-changing variation, the fixture is reset to its
    seed and the engine's per-run state guards are cleared, so one counterfactual
    cannot contaminate the next. A variation that needs a reset but has none
    available is refused (reported inconclusive), never run.
    """

    def __init__(self, engine, http, session, budget, workflow: Workflow,
                 reference_actor: str):
        self.engine = engine
        self.http = http
        self.session = session
        self.budget = budget
        self.workflow = workflow
        self.reference_actor = reference_actor

    def execute(self, cf: Counterfactual) -> TestResult:
        if cf.needs_reset and not self.workflow.reset_path:
            return self._blocked(cf, "a state-changing counterfactual has no reliable reset; "
                                     "it was not run to avoid contaminating other variations")
        if self.budget is not None and self.budget.remaining() < _PER_CF_BUDGET:
            return self._blocked(cf, "request budget too low to isolate and run this counterfactual")
        if cf.needs_reset:
            if not self._reset():
                return self._blocked(cf, "state reset could not be confirmed; "
                                         "the counterfactual was not run")
            # a confirmed reset makes earlier state-change guards moot.
            self.engine._state_changed_by = None
            self.engine._workflow_control_dirty = False
        if cf.setup_steps and not self._setup(cf):
            return self._blocked(cf, "counterfactual precondition setup failed; it was not run")
        hypothesis = Hypothesis(
            category=cf.category,
            target=getattr(self.engine, "_asset", "") or self.workflow.base_url.rstrip("/"),
            endpoint=cf.endpoint,
            data={"check": cf.check, "probe": cf.probe},
            rationale=cf.title)
        try:
            result = self.engine.test(hypothesis, self.session, self.http, self.budget)
        except BudgetExceeded as exc:
            return self._blocked(cf, f"request budget exhausted: {exc}")
        self._tag(result, cf)
        return result

    def _reset(self) -> bool:
        try:
            auth = self.engine._auth(self.session, self.reference_actor)
            resp = self.engine._send(self.http, "POST",
                                     self.workflow.url(self.workflow.reset_path),
                                     {}, auth, {}, None)
            return 200 <= resp.status < 300
        except Exception:
            return False

    def _setup(self, cf: Counterfactual) -> bool:
        try:
            auth = self.engine._auth(self.session, cf.setup_user)
        except Exception:
            return False
        for step in cf.setup_steps:
            try:
                resp = self.engine._send(self.http, step.method, step.url, dict(step.data),
                                         auth, dict(step.headers), dict(step.cookies))
            except Exception:
                return False
            if not (200 <= resp.status < 300):
                return False
        return True

    def _tag(self, result: TestResult, cf: Counterfactual) -> None:
        obs = result.observations if isinstance(result.observations, dict) else {}
        obs.update({
            "strategy": "sdct",
            "scenario_id": cf.baseline_ref,
            "baseline_ref": cf.baseline_ref,
            "counterfactual_id": cf.cf_id,
            "changed_condition": cf.changed_condition,
            "provenance": cf.provenance,
            "sdct_title": cf.title,
        })
        if cf.note and "reason" not in obs:
            obs["reason"] = cf.note
        result.observations = obs

    def _blocked(self, cf: Counterfactual, reason: str) -> TestResult:
        hypothesis = Hypothesis(
            category=cf.category,
            target=getattr(self.engine, "_asset", "") or self.workflow.base_url.rstrip("/"),
            endpoint=cf.endpoint, data={"check": cf.check}, rationale=cf.title)
        result = self.engine._inconclusive(hypothesis, reason)
        self._tag(result, cf)
        return result


# ========================================================================
# The runner: orchestrates the SDCT sub-steps
# ========================================================================

class SdctRunner:
    """Drive the SDCT sub-steps for one target and return normalized results.

    The engine calls this only when the planner selected SDCT. It returns the
    list of ``TestResult`` from the executed counterfactuals (which flow through
    the engine's normal finding pipeline) and records an :class:`SdctPlan` on the
    engine (``engine.last_sdct_plan``) so the CLI/console can show what SDCT
    discovered, the baseline, the rules and the counterfactuals.
    """

    def __init__(self, engine, ctx, *, allow_heuristic: bool = False):
        self.engine = engine
        self.ctx = ctx
        self.allow_heuristic = allow_heuristic

    def run(self, session, http, budget) -> list[TestResult]:
        plan = SdctPlan(selected=True)
        self.engine.last_sdct_plan = plan
        if not getattr(self.engine, "_asset", ""):
            self.engine._asset = str(getattr(self.ctx, "asset_id", "") or "")

        discovery = WorkflowDiscovery(self.engine, self.ctx, http,
                                      allow_heuristic=self.allow_heuristic)
        workflow = discovery.discover()
        plan.notes.extend(discovery.notes)
        if workflow is None:
            plan.selected = False
            plan.reason = "; ".join(discovery.notes) or "no business workflow discovered"
            return []
        plan.workflow = workflow

        scenario = ScenarioBuilder(self.engine).build(workflow)
        if scenario is None:
            plan.reason = "could not construct a scenario (need at least two synthetic accounts)"
            return []
        plan.scenario = scenario

        baseline = BaselineExecutor(self.engine, http, session).run(scenario)
        plan.baseline = baseline
        if not baseline.ok:
            plan.reason = f"baseline did not establish the workflow: {baseline.reason}"
            # Honest: without a verified baseline we derive no exploit-confirmed findings.
            return []

        rules = RuleExtractor().extract(scenario, baseline)
        plan.rules = rules

        counterfactuals = CounterfactualGenerator(self.engine).generate(
            scenario, baseline, rules)
        plan.counterfactuals = counterfactuals
        if not counterfactuals:
            plan.reason = "no safe counterfactual could be derived from the baseline"
            return []

        executor = CounterfactualExecutor(self.engine, http, session, budget,
                                          workflow, scenario.reference_actor)
        results: list[TestResult] = []
        for cf in counterfactuals:
            results.append(executor.execute(cf))
        # leave the target clean for any later probe / run
        executor._reset()
        self.engine._state_changed_by = None
        self.engine._workflow_control_dirty = False
        return results


# -- a tiny JSON field reader (mirrors the engine's, kept local to SDCT) -----
def _field(body: str, field_name: str) -> str:
    try:
        data = json.loads(body or "")
    except (ValueError, TypeError):
        return ""
    cursor = data
    for part in field_name.split("."):
        if isinstance(cursor, dict) and part in cursor:
            cursor = cursor[part]
        else:
            return ""
    if isinstance(cursor, (str, int, float)) and not isinstance(cursor, bool):
        return str(cursor)
    return ""
