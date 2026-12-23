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
| Hidden parameter tampering | `ParameterProbe` | Server-side read-back must change to the configured forbidden value. Reflected input alone is rejected. |
| Business-rule violations | `ParameterProbe` with `rule` | A protected owner/price/state field must actually change server-side. |
| Workflow-step skipping | `WorkflowProbe` | The final state must be reached without prerequisites; a valid prerequisite sequence is a negative control. |

`200 OK`, a missing/extra header, a reflected value, or a status-code change is
never proof by itself. The engine requires the configured ownership or state
observation and records it as `diff` evidence. A finding cannot be verified
without that evidence contract (`trust.CLAIM_ORACLES`).

## Integration path

```
RulePlanner
  -> EngineRegistry.by_name("access-control")   (only when configured)
  -> AccessControlEngine.run(ctx, SessionManager, HttpClient, RequestBudget)
  -> TestResult (diff evidence)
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
      "forbidden_value": "admin"
    },
    {
      "name": "price",
      "endpoint": "http://127.0.0.1:8090/order/price",
      "user": "alice",
      "params": {"price": "1"},
      "read_url": "http://127.0.0.1:8090/order",
      "state_field": "price",
      "original_value": "100",
      "forbidden_value": "1"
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
      "pending_value": "pending"
    }
  ]
}
```

`login_url` may be omitted when every account already has a preloaded token or
cookie. Only POST logins are supported. The engine never puts passwords,
cookies, bearer tokens or authorization headers into observations/evidence.

### Probe rules

- `ObjectProbe.template` must contain `{object_id}`. `object_id` belongs to
  `owner`; `own_object_id` belongs to `attacker`. `owner_field` must be a stable
  server-side owner marker (JSON key or a simple field pattern).
- `public: true` marks a resource that is public by design; it is a negative
  control and is never reported as cross-user access.
- `ParameterProbe` requires a server-side `read_url`, `state_field` and
  `original_value`. The original value must be observed before the mutation;
  reflected-only changes are rejected.
- `WorkflowProbe.valid_steps` is optional. When present, the engine also runs
  the valid sequence and expects a normal completion; that control is rejected,
  not reported as a bypass.
- Probe methods are restricted to `GET` and `POST`; config loading rejects
  anything else so a malformed config cannot trigger a destructive method.

## Evidence and finding metadata

Verified access-control findings carry:

- `claim`: `idor`, `bola`, `privilege_escalation`, `parameter_tampering` or
  `workflow`
- `oracle`: `diff`
- `source`: `access-control`
- synthetic `auth_context` (username only)
- observations: endpoint/method, principals, owner/state values, baseline and
  cross-user/read-back statuses
- CWE mapping: `CWE-639` (object access), `CWE-862` (missing authorization),
  `CWE-472` (parameter tampering), `CWE-841` (workflow)
- `exercise_run_id`, target asset and evidence target from the existing
  `to_finding`/Gateway path

`Gateway.publish_finding` still re-checks the verification record and binding;
a modified proof is refused. Rejected and inconclusive results never publish.

## Negative, inconclusive and false-positive controls

The local corpus covers:

- secure app denies cross-user and role-restricted requests (rejected)
- public resource (rejected)
- reflected price/role input without state change (rejected)
- ambiguous resource without an owner marker (inconclusive)
- same-principal object access and admin-on-admin access (rejected)
- valid workflow sequence (rejected)
- failed login, exhausted budget, unreachable/out-of-scope target (inconclusive)
- credentials/session tokens absent from results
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
secure app should produce rejected checks and no published findings.

Run the tests:

```bash
python -m pytest -q tests/test_access_control_engine.py tests/test_access_control_integration.py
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
| Deterministic verification | `diff` evidence + `CLAIM_ORACLES` + Gateway | `test_*_is_verified`, Gateway tamper/rejected tests | Implemented |
| Allowlist enforcement | shared `HttpClient` | `test_out_of_scope_target_sends_no_request`; existing HTTP security suite | Implemented |
| Credential redaction | result/evidence builders | `test_credentials_and_session_tokens_are_not_in_results` | Implemented |

## Deferred capabilities

- Advanced authentication bypass, JWT/API-specific authorization and SSRF.
- Race conditions, concurrent state transitions and time-of-check/time-of-use.
- Business logic requiring real transactions, payments or persistent production
  data. Probes are read-only or operate on disposable fixture state.
- Automatic discovery of ownership from arbitrary responses; ownership must be
  configured or supplied by a stable field.
- Multi-hop workflows beyond the configured prerequisite sequence.
- CSRF, clickjacking and session-cookie checks (owned by Web & Session).
- Stateful probes share the target's mutable state. Use a fresh fixture (or
  order probes deliberately) when several checks mutate the same field; the
  engine reads a baseline before each mutation and reports a changed baseline as
  inconclusive rather than inventing a finding.
