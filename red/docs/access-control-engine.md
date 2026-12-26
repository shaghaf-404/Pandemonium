# Business Logic & Access Control Engine (M02-03)

`pandemonium_red/engines/access_control.py` implements SRS **M02-03** as the
second native Red engine. It is registered in the shared `EngineRegistry` and
runs through the same planner, `HttpClient`, `RequestBudget`, evidence adapter,
verification policy and Gateway used by the Web & Session engine.

## What it tests

| Requirement | Implementation | Verification |
|---|---|---|
| Horizontal IDOR | `ObjectProbe` with `category=idor` | A's own object, B's object as B, and B's object as A; A's response must expose B's stable owner marker. |
| BOLA | `ObjectProbe` with `category=bola` | Same controlled differential, using a user-controlled object identifier. |
| Vertical IDOR / privilege escalation | `VerticalProbe` | Admin baseline must expose the protected marker; the low-privilege request must expose the same marker. |
| Hidden parameter tampering | `ParameterProbe` | Server-side read-back must change to the configured forbidden value, and the original value must then be restored and read back. Reflected input alone is rejected. |
| Business-rule violations | `ParameterProbe` with `rule` | A protected owner/price/state field must actually change server-side. |
| Workflow-step skipping | `WorkflowProbe` | The target principal must start pending, the final request must reach completed, a distinct control principal must first complete the configured valid sequence, and the transition must be bound to the tested request (`If-Match`). |

`200 OK`, a missing/extra header, a reflected value, or a status-code change is
never proof by itself. The engine requires the configured ownership or state
observation and records it as typed `diff` evidence with oracle `authz_diff`.
A bare `diff` label is not enough: `trust.AUTHORIZATION_CLAIMS` validates the
differential (principals, exact field, baselines, candidate, control and
request target) before a finding can verify. Denial/error pages are rejected
even when they contain the expected marker.

The table above is *Traditional Mode*. The engine also offers an additive,
planner-selected **Scenario-Driven Counterfactual Testing (SDCT)** strategy that
discovers a workflow, runs a baseline first, and derives and verifies
single-condition counterfactuals through these same oracles — see
[Scenario-Driven Counterfactual Testing (SDCT)](#scenario-driven-counterfactual-testing-sdct).

## Integration path

```
RulePlanner
  -> EngineRegistry.by_name("access-control")   (only when configured)
  -> AccessControlEngine.run(ctx, SessionManager, HttpClient, RequestBudget)
  -> TestResult (typed authz_diff evidence)
  -> evidence.to_finding
  -> Gateway.publish_finding                    (verified only)
  -> JSON / SARIF reporting
```

`default_engines(access_control_config=...)` registers the engine. The planner
selects it only when `AccessControlConfig.configured` is true, so an
unconfigured run keeps the existing Web & Session first action.

All network traffic goes through the shared `HttpClient`: target validation,
allowlist/DNS pinning, request budget, timeouts and response-size limits are
unchanged. No alternative transport, socket, or shell execution was added.

## Configuration

The config is operator-supplied JSON with disposable lab identities only. A
minimal vulnerable-fixture config:

```json
{
  "login_url": "http://127.0.0.1:8090/login",
  "accounts": [
    {"username": "alice", "password": "alice-lab-pass", "role": "user", "owns": ["1001"]},
    {"username": "bob",   "password": "bob-lab-pass",   "role": "user", "owns": ["1002"]},
    {"username": "admin", "password": "admin-lab-pass", "role": "admin", "owns": ["9001"]}
  ],
  "objects": [
    {
      "name": "alice-resource",
      "template": "http://127.0.0.1:8090/resource/{object_id}",
      "object_id": "1001",
      "own_object_id": "1002",
      "owner": "alice",
      "attacker": "bob",
      "category": "bola"
    }
  ],
  "vertical": [
    {
      "name": "admin-panel",
      "endpoint": "http://127.0.0.1:8090/admin",
      "low_user": "alice",
      "admin_user": "admin",
      "marker_field": "scope",
      "required_marker": "admin"
    }
  ],
  "parameters": [
    {
      "name": "role",
      "endpoint": "http://127.0.0.1:8090/account/role",
      "user": "alice",
      "params": {"role": "admin"},
      "read_url": "http://127.0.0.1:8090/profile",
      "state_field": "role",
      "original_value": "user",
      "forbidden_value": "admin",
      "restore_url": "http://127.0.0.1:8090/account/role",
      "restore_data": {"role": "user"},
      "disposable": true
    },
    {
      "name": "price",
      "endpoint": "http://127.0.0.1:8090/order/price",
      "user": "alice",
      "params": {"price": "1"},
      "read_url": "http://127.0.0.1:8090/order",
      "state_field": "price",
      "original_value": "100",
      "forbidden_value": "1",
      "restore_url": "http://127.0.0.1:8090/order/price",
      "restore_data": {"price": "100"},
      "disposable": true
    }
  ],
  "workflows": [
    {
      "name": "approval",
      "final_url": "http://127.0.0.1:8090/workflow/final",
      "user": "alice",
      "state_url": "http://127.0.0.1:8090/workflow/state",
      "state_field": "state",
      "completed_value": "completed",
      "pending_value": "pending",
      "control_user": "bob",
      "resource": "http://127.0.0.1:8090/workflow/final",
      "control_resource": "http://127.0.0.1:8090/workflow/final",
      "attribution": "version",
      "state_version_header": "ETag",
      "state_confirm_reads": 2,
      "valid_steps": [
        {"method": "POST", "url": "http://127.0.0.1:8090/workflow/request", "user": "bob"},
        {"method": "POST", "url": "http://127.0.0.1:8090/workflow/approve",
         "data": {"target": "bob"}, "user": "admin"}
      ]
    }
  ],
  "sensitive_fields": ["price"]
}
```

`login_url` may be omitted when every account already has a preloaded token or
cookie. Only POST logins are supported, and only a 2xx response may establish
an identity: a 3xx/4xx/5xx login is cleared even if it sets a cookie. The engine
never puts passwords, cookies, bearer tokens or authorization headers into
observations/evidence. A state field whose name looks credential- or
session-bearing (for example `password`, `token`, `api_key`) is redacted in
observations, evidence and the published PoC; only one-way digests remain.
`sensitive_fields` adds operator-defined names to that policy for the whole run.
It must be a list of non-empty names; any other shape is an error.
`from_dict` rejects contradictory account ownership, incomplete workflow
controls and probes that cannot be undone before any request is made.

### Probe rules

- `ObjectProbe.template` must contain `{object_id}`. `object_id` belongs to
  `owner`; `own_object_id` belongs to `attacker`; ids and principals must differ.
  `owner_field` is an exact dotted JSON path (for example `owner` or `data.owner`).
  Missing, duplicate-key, nested-object, error-page and free-text values are not
  ownership proof, nor is a response without a well-formed JSON `Content-Type`.
  `own_marker` is optional and must name the attacker.
- `public: true` marks a resource that is public by design; it is a negative
  control and is never reported as cross-user access.
- `ParameterProbe` requires a server-side `read_url`, `state_field` and
  distinct `original_value`/`forbidden_value`. The original value must be
  observed before the mutation; reflected-only changes and error/denial
  read-backs are rejected.
- `ParameterProbe` changes server state, so it must be undoable. Configure
  `restore_url` and `restore_data`; without them, and without an explicit
  `"disposable": true`, config loading fails and the engine sends nothing.
  - The restoration is rehearsed on the unchanged state first. If it fails, the
    tampered request is never sent. Enough budget for the restoration is
    checked before the mutation.
  - Any change is restored and read back, including after an error, a dropped
    connection or an unexpected value. A finding needs a proven restoration.
  - If restoration fails, the result is inconclusive with
    `state_left_changed: true`: **reset the target by hand**.
  - `disposable: true` declares throwaway state: it skips the rehearsal and
    allows a probe without a restoration. Use it on a lab whose secure variant
    also refuses the restoration request, otherwise that control is
    inconclusive instead of rejected.
  - Once any probe leaves state changed, later parameter probes in the run are
    inconclusive and send nothing, because another route, host or field name
    may be an alias for the same value.
- `WorkflowProbe` needs a distinct `control_user` and a `valid_steps` sequence.
  The engine first proves the valid sequence reaches the completed state on the
  control principal, then checks that the target principal's state was pending
  before the final request. Without a successful control the result is
  inconclusive, never verified. Steps must not act as the target principal or
  repeat the final request, and together they must visibly advance the control
  principal's state or version. A forgotten step cannot be seen in the config
  itself, only in the control. A workflow that was already completed before
  the final request is rejected as non-attributable.
- Workflow state is read at least twice (`state_confirm_reads`) and must be
  stable. `attribution: "version"` requires the state response to carry an
  `ETag` (or `state_version_field`) that changes across the transition; a
  missing or unchanged version is inconclusive. `resource` and
  `control_resource` bind the target and control to the same logical workflow
  resource.
- A version change alone does not show *who* changed the state. A workflow
  finding therefore also requires all of the following, or it is inconclusive:
  - the final endpoint enforces `If-Match`: during the control, a version that
    cannot exist must be refused with `412`;
  - the target's final request is sent with `If-Match` set to the pending
    version that was read, so an earlier change by another actor is refused;
  - the final response carries the resulting version (same header or field),
    and it equals the version read back afterwards.
- `attribution: "confirmation_reads"` still reports a denied transition as
  rejected, but it cannot attribute a transition and never verifies.
- Probe methods are restricted to `GET` and `POST`; config loading rejects
  anything else so a malformed config cannot trigger a destructive method.

## Scenario-Driven Counterfactual Testing (SDCT)

SDCT is an **additive execution strategy _inside_ this engine** — not a new
engine and not a replacement for the checks above (referred to here as
*Traditional Mode*). Where Traditional Mode runs operator-configured probes,
SDCT discovers a business workflow, runs its **baseline (happy-path) scenario
first**, derives business rules and state transitions from what the baseline
actually did, generates **counterfactual variations that each change exactly one
condition**, executes them with **per-variation state isolation**, and verifies
each one through the **same** typed `authz_diff` verifiers and attestation that
Traditional Mode uses. A successful HTTP status is never, on its own, proof.

Traditional Mode is unchanged: with no SDCT configuration and no workflow
signal, the engine behaves exactly as before.

### Planner-owned strategy selection

The planner owns the policy decision; the engine owns the mechanism (see
`select_access_strategy`/`StrategyEvidence` in `planner.py`). The engine reads
the chosen strategy from `ctx.strategy` and delegates:

| `--strategy` | Runs |
|---|---|
| `auto` (default) | Traditional (if configured) and SDCT **only** when evidence shows a workflow signal (a served `x-pandemonium-workflow` spec, a configured scenario, or a workflow-shaped crawl). SDCT is never invoked just because endpoints exist. |
| `traditional` | Traditional Mode only. |
| `sdct` | SDCT only. |
| `both` | Both. |

`AccessControlConfig` gains `sdct: true` (opt-in) and an optional `scenarios`
list (operator-supplied workflows). Either makes the engine *strategy-eligible*
so the planner proposes it even without Traditional `objects`; an explicit
`sdct`/`scenarios` config makes the planner's preference `sdct` (or `both` when
Traditional probes are also configured).

### Workflow discovery (no predefined scenario required)

`WorkflowDiscovery` tries sources in order of trust and records the provenance
of what it uses, honestly:

1. **`human_approved`** — an operator-supplied `scenarios` entry in config.
2. **`documented`** — an OpenAPI document the target serves carrying the
   `x-pandemonium-workflow` state machine.
3. **`ai_inferred`** — a conservative heuristic over discovered endpoint names,
   used only when explicitly allowed; it requires baseline confirmation.

If no source yields a workflow with a pending state, a confirmed state and at
least one transition, discovery returns `None` **with a reason** and SDCT does
not run — it never invents a workflow.

### Baseline first, then controlled counterfactuals

`BaselineExecutor` drives the discovered happy path to the confirmed state and
records the owner map and observed transitions. Only if the baseline reaches the
confirmed state does `CounterfactualGenerator` derive variations, each flipping a
single condition that the baseline established:

- **workflow-skip** — skip a prerequisite step the baseline performed (verified
  via `_workflow_skip`, with a distinct control principal).
- **cross-user object read (BOLA)** — read another principal's object (`_horizontal_object`).
- **parameter/business-rule** — set a protected field (e.g. `price`) as a
  non-privileged principal (`_parameter`).
- **replay** — repeat an idempotent-only action (e.g. `pay`) and require a
  server-side change (`_parameter`).

`CounterfactualExecutor` isolates each variation: before a state-changing
variation it resets the fixture to its seed and clears the engine's per-run
state guards, so one counterfactual cannot contaminate the next. A variation
that needs a reset but has none available, or that cannot fit the per-variation
request budget, is reported **inconclusive** and **not run** — budget exhaustion
is never laundered into an exploit claim.

### Verification reuses the existing oracle

Each counterfactual is turned into the engine's own `Hypothesis` and run through
the existing verified handlers, so an SDCT finding is indistinguishable from a
Traditional one downstream: same typed `authz_diff` differential, same
`independently_validated` evidence, same engine- and Gateway-level attestation.
There is no second, parallel verification path.

### End-to-end example (booking workflow fixture)

`fixtures/apps/booking_app.py` is a synthetic reserve → pay → confirm booking
service (vulnerable and secure modes, disposable seed state, `/reset`). It serves
its own `x-pandemonium-workflow` spec, so SDCT needs no scenario config:

```json
{
  "login_url": "http://127.0.0.1:8097/login",
  "sdct": true,
  "accounts": [
    {"username": "alice", "password": "alice-lab-pass", "role": "user"},
    {"username": "bob",   "password": "bob-lab-pass",   "role": "user"},
    {"username": "admin", "password": "admin-lab-pass", "role": "operator"}
  ]
}
```

```bash
pandemo accesscheck http://127.0.0.1:8097 --config lab-sdct.json --strategy sdct \
  --asset-id BOOK-01 --run-id run-0001 --out out/
```

Against the vulnerable fixture this discovers the workflow, confirms the
baseline, and publishes four verified counterfactuals — cross-user read,
workflow-step skip, non-operator price change, and payment replay — each with a
typed `authz_diff` differential and a bound attestation. Against the secure
fixture the baseline still runs, the same four counterfactuals are constructed
and executed, and all four are **rejected**. The one-shot CLI path is what the
interactive `pandemo` console delegates to, so the same run works from the
console and under Docker (`pandemo lab up` publishes `book-01` on port 8097).

The run also prints a strategy summary and an SDCT plan (discovered workflow,
provenance, baseline outcome, and each counterfactual's changed condition and
result), surfaced from `engine.last_sdct_plan`.

## Evidence and finding metadata

Verified access-control findings carry:

- `claim`: `idor`, `bola`, `privilege_escalation`, `parameter_tampering` or
  `workflow`
- `oracle`: `authz_diff` (kind `diff`)
- `source`: `access-control`
- synthetic `auth_context` (username only)
- observations: endpoint/method, principals, owner/state values, baseline and
  cross-user/read-back statuses (credential/session-like state is redacted)
- typed `differential`: version, check, principals, exact field, baseline and
  candidate observations, request target, and for workflow the mandatory control
- CWE mapping: `CWE-639` (object access), `CWE-862` (missing authorization),
  `CWE-472` (parameter tampering), `CWE-841` (workflow)
- `exercise_run_id`, target asset and evidence target from the existing
  `to_finding`/Gateway path
- an engine-issued attestation over the canonical evidence payload; the
  adapter re-validates it and the Gateway verifies a second, finding-level
  attestation over the record, PoC and differential before publication

`Gateway.publish_finding` still re-checks the verification record and binding;
a modified proof is refused, and one authorization observation is published
once, whichever Gateway is used. Attestations are only valid in the process that
issued them. If a publication fails, the same finding can be retried. Rejected
and inconclusive results never publish.

## Negative, inconclusive and false-positive controls

The local corpus covers:

- secure app denies cross-user and role-restricted requests (rejected)
- public resource (rejected)
- reflected price/role input without state change (rejected)
- ambiguous resource without an owner marker (inconclusive)
- same-principal object access and admin-on-admin access (rejected)
- valid workflow sequence (rejected)
- failed login (including a 401 that sets a cookie), exhausted budget,
  unreachable/out-of-scope target (inconclusive)
- denial pages that contain the owner/admin marker (rejected)
- error-page read-back after a successful mutation (inconclusive)
- already-completed workflow with no attributable transition (rejected)
- credentials/session tokens and sensitive state absent from results and PoCs
- correlation headers present on every request
- session identities not mixed between principals

## Local corpus and manual run

Start the vulnerable fixture:

```bash
cd red
python fixtures/apps/access_control_app.py vulnerable --port 8090
```

Save the JSON above as `/tmp/access-control.json`, then run:

```bash
python -m pandemonium_red.cli accesscheck http://127.0.0.1:8090 \
  --config /tmp/access-control.json \
  --asset-id AC-LAB \
  --run-id run-0001 \
  --out /tmp/access-out
```

For the secure control, start `python fixtures/apps/access_control_app.py secure
--port 8091`, replace the port in the config, and run the same command. The
secure app should produce rejected checks and no published findings. The fixture
is stateful: restart it before each run (or use a fresh port) so a price change
or completed workflow from a previous run does not become a false baseline.

Run the tests:

```bash
python -m pytest -q tests/test_access_control_engine.py tests/test_access_control_integration.py
python -m pytest -q tests/test_access_control_remediation.py tests/test_trust_boundary.py
python -m pytest -q tests/test_access_control_isolation.py tests/test_access_control_audit_gaps.py
python -m pytest -q
```

## Traceability

| Requirement | Implementation | Test evidence | Status |
|---|---|---|---|
| Horizontal IDOR | `ObjectProbe`, `_horizontal_object` | `test_horizontal_idor_category_is_supported`; secure/public/ambiguous tests | Implemented |
| BOLA | `ObjectProbe`, `_horizontal_object` | `test_horizontal_bola_detects_cross_user_object` | Implemented |
| Vertical IDOR | `VerticalProbe`, `_vertical` | `test_vertical_privilege_escalation_is_verified`; secure/admin controls | Implemented |
| Price/role tampering | `ParameterProbe`, `_parameter` | `test_role_parameter_tampering_is_verified`, `test_price_parameter_tampering_is_verified`, secure/reflected tests | Implemented |
| Workflow skipping | `WorkflowProbe`, `_workflow_skip` | `test_workflow_step_skipping_is_verified`; secure/valid controls | Implemented |
| Business rules | `ParameterProbe.rule`, `_parameter` | `test_business_rule_violation_is_verified` | Implemented |
| Deterministic verification | typed `authz_diff` + `AUTHORIZATION_CLAIMS` + Gateway | `test_*_is_verified`, `test_typed_authorization_differential_verifies_and_publishes`, Gateway tamper/rejected tests | Implemented |
| Adversarial false positives | exact JSON state, denial-page rejection, mandatory workflow control | `tests/test_access_control_remediation.py` | Implemented |
| Causal workflow attribution | `_send_final`, `_unattributable`, `trust.py` | `test_external_actor_transition_is_never_a_finding`, `test_campaign_does_not_publish_an_external_transition` | Implemented |
| Mutation isolation | `_restoration_unavailable`, `_restore`, `trust.py` | `tests/test_access_control_isolation.py` | Implemented |
| Content type, report redaction, replay and config checks | `_JSON_MEDIA_RE`, `report.to_markdown`, `attestation.claim_publication`, `validated` | `tests/test_access_control_audit_gaps.py` | Implemented |
| Allowlist enforcement | shared `HttpClient` | `test_out_of_scope_target_sends_no_request`; existing HTTP security suite | Implemented |
| Credential redaction | shared `redaction` + result/evidence builders | `test_credentials_and_session_tokens_are_not_in_results`, `test_sensitive_state_is_redacted_in_evidence_and_published_poc` | Implemented |
| SDCT planner selection | `select_access_strategy`, `StrategyEvidence`, `AttackAction.strategy` | `tests/test_sdct_planner.py` | Implemented |
| SDCT workflow discovery (spec/config, no invention) | `WorkflowDiscovery`, `ScenarioBuilder` | `tests/test_sdct_discovery.py` | Implemented |
| SDCT baseline-first + counterfactuals + isolation + budget | `BaselineExecutor`, `CounterfactualGenerator`, `CounterfactualExecutor`, `SdctRunner` | `tests/test_sdct_engine.py` | Implemented |
| SDCT end-to-end (campaign + CLI) and non-workflow regression | engine `run` strategy branch, `cli._run_accesscheck` | `tests/test_sdct_integration.py` | Implemented |
| SDCT booking workflow fixture | `fixtures/apps/booking_app.py` | served `x-pandemonium-workflow`, used across the SDCT suite | Implemented |

## Resolved audit conditions

The independent audit of this engine, at commit f50dcba, returned ACCEPT WITH CONDITIONS. All four conditions it raised were resolved in commit 7a04e34 and are covered by regression tests, pending an independent re-audit. Probe cookies are no longer dropped: they are merged with the authenticated account cookies, and a same-name conflict is refused. A duplicate identity query parameter such as id=1001 and id=1002 is now refused as inconclusive instead of being accepted. Workflow control gained a required_steps field, so every declared business step must appear before a control counts as complete. Dedicated reflection regression tests were added for values reflected from cookies, form bodies, JSON bodies and encoded query parameters.

## Deferred capabilities

- Advanced authentication bypass, JWT/API-specific authorization and SSRF.
- Testing the target for race conditions and time-of-check/time-of-use bugs.
- Workflow findings on targets without `If-Match` support (inconclusive). The
  attribution also relies on the state version covering the prerequisites and
  on the server applying the precondition atomically.
- Attributing a parameter change when another actor writes the same forbidden
  value between the tampered request and its read-back.
- Business logic requiring real transactions, payments or persistent production
  data. Probes are read-only or operate on disposable fixture state.
- Automatic discovery of ownership from arbitrary responses; ownership must be
  configured or supplied by a stable field.
- Multi-hop workflows beyond the configured prerequisite sequence.
- SDCT discovers workflows from a served `x-pandemonium-workflow` spec or an
  operator-supplied scenario. The `ai_inferred` heuristic over raw endpoint
  names is intentionally conservative and currently returns no workflow on its
  own (it requires baseline confirmation); richer inference is future work. SDCT
  reads business rules from the baseline only — it does not learn rules from
  documentation prose or across multiple baselines.
- CSRF, clickjacking and session-cookie checks (owned by Web & Session).
- Stateful probes share the target's mutable state. Use a fresh fixture (or
  order probes deliberately) when several checks mutate the same field; the
  engine reads a baseline before each mutation, requires the expected pending
  baseline for workflows, and reports a changed/ambiguous baseline as
  inconclusive rather than inventing a finding.
