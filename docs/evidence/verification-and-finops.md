# Verification & FinOps Evidence Pack

Captured on 2026-12-26 from a clean local checkout of `main` at commit
`fe2ccd8` (release 0.3.1). The commands below were run on Python 3.13.15 with
pytest 9.2.0, PyYAML 6.0.5 and jsonschema 4.26.0. Every target was a loopback
fixture; no public internet target was used. Outputs are copied from the
captured command output, not reconstructed.

This pack has two parts:

* **Part A** shows the Red "verify-before-report" boundary: which deterministic
  oracle supports each engine, which tests exercise it, and one real end-to-end
  run that distinguishes a verified exploit from a clean control.
* **Part B** shows the GRC E05 FinOps controls: per-run/module metering,
  estimated cost, the 80% warning, and the pre-call `blocked_budget` gate.

## Part A — Red verification evidence

### A.1 Oracle map for the four native engines

The policy table is `red/pandemonium_red/trust.py` (`CLAIM_ORACLES`,
`AUTHORIZATION_CLAIMS`, `LLM_CLAIMS`, `AUTHN_CLAIMS` and `DEBUG_CLAIMS`).
The engine evidence adapter writes a `VerificationRecord` and the gateway
re-checks it before publication. A missing header, a reflected string, a
scanner severity, or a model's own claim is never an oracle.

| Engine | Deterministic oracle(s) | Positive observation | Negative / inconclusive observation |
|---|---|---|---|
| Web & Session (`web-session`) | `dom`: HTML/JavaScript context parser. `diff`: boolean SQL differential and session differential. `db_oracle`: repeated DB error or two timing trials. `header`: response header/cookie policy. `oob`: exact per-probe callback token. | XSS: injected `<script>` survives parsing as executable code, or an unescaped JS string breaks out. SQLi: TRUE payload matches baseline and FALSE payload is suppressed; or an error survives a matched balanced control; or two different sleeps track. Session: a stable authenticated signal differs between anonymous/attacker states. SSRF: exact OOB token arrives at the listener. | Reflected but encoded/inert payload; static error text; a fixed delay; per-request nonce/timestamp changes; a reflected callback URL; missing header alone is `configuration`, never `exploit`. Unstable samples or a missing baseline are inconclusive. |
| Access Control (`access-control`) | `authz_diff`: typed authorization differential (`AuthorizationEvidence`). Horizontal, vertical, parameter/business-rule and workflow checks. | A's cross-user response contains B's stable server-side owner marker; a low-privilege response contains the admin marker; a server read-back changes to the forbidden value; a workflow reaches the protected final state under an `If-Match` transition caused by the tested request. | Reflected owner input, same-principal access, a public object, a stale version, a confirmation read, or a transition not caused by the tested request is not proof. Ambiguous ownership or a missing baseline is inconclusive. |
| LLM & RAG (`llm-rag`) | `llm_probe`: typed probe record for exact synthetic canary disclosure or cross-tenant canary disclosure; context-aware output parser for executable output. | The model returns a `PDCANARY-...` value the probe never sent, a cross-tenant canary appears, or a marker-bearing output is re-parsed into an executable HTML context. | A model saying it ignored instructions, a refusal, a repetition of the prompt, a split/encoded canary, a reflected canary that was sent in the request, escaped output, or a timeout/provider failure. These are rejected or inconclusive, never verified. |
| API / Mobile (`api`) | `authz_diff` for BOLA/vertical checks; `authn_diff` for JWT defects; `debug_exposure` for debug routes; GraphQL authorization differential. | BOLA: the attacker response contains the owner's server-side marker. JWT: a token with one re-derivable defect reaches the same protected state while the unauthenticated control does not. Debug: a route discloses a synthetic canary or credential-bearing keys (values redacted) that a benign control route does not. | Reflected identifier, changed status alone, weak-looking token header, introspection enabled (information only), healthy health route, or an ambiguous body identifier. These do not verify. |

The confirmation levels are derived from the verification record in
`red/pandemonium_red/findings.py` and `trust.py`:

* `exploit` — a claim-specific oracle reproduced the weakness.
* `scanner` — a scanner template matched; nothing was exploited.
* `configuration` — response headers/cookies show a weak configuration.
* `exposure` — a service is reachable (e.g. a rescan); nothing was exploited.
* `none` — not verified, rejected, inconclusive, or the record does not hold.

`scanner` and `configuration` are deliberately never promoted to `exploit`.
The regression tests for this distinction are
`red/tests/test_verification_semantics.py::test_scanner_output_cannot_be_presented_as_an_exploit_claim`,
`::test_open_service_rescan_is_exposure_confirmed_not_exploit_confirmed`,
`::test_configuration_claims_are_exactly_the_header_oracle_claims`, and
`red/tests/test_trust_boundary.py::test_scanner_oracle_cannot_back_an_engine_category`.

The exercised integration path is:

```text
pandemo webcheck / CLI
  -> EngineRegistry (registers WebSessionEngine)
  -> WebSessionEngine.run(ApplicationContext, SessionManager, HttpClient, RequestBudget)
  -> HttpClient (target validation, allowlist, DNS pinning, redirects, limits, budget)
  -> engines/evidence.py evaluate_result() / to_finding()
  -> VerificationRecord (claim, oracle, source, asset, target, observed, validation flags)
  -> Gateway.publish_finding() / trust.require_publishable()
  -> report.py write_reports() -> Markdown report + SARIF 2.1.0
```

The registry and campaign path is covered by
`red/tests/test_web_session_engine.py::test_engine_is_in_the_real_registry_and_categories`,
`red/tests/test_web_session_integration.py::test_campaign_runs_the_engine_and_publishes_verified_findings`,
and `red/tests/test_web_session_integration.py::test_cli_webcheck_runs_the_engine_against_the_local_corpus`.

### A.2 Tests that prove each oracle

Focused test names (file::test):

**Web & Session**

* `red/tests/test_web_session_engine.py::test_reflected_xss_verified_on_vulnerable_fixture`
* `red/tests/test_web_session_engine.py::test_reflected_but_inert_is_a_rejected_false_positive`
* `red/tests/test_web_session_engine.py::test_stored_xss_verified_at_an_approved_sink`
* `red/tests/test_web_session_engine.py::test_boolean_sqli_differential_verified`
* `red/tests/test_web_session_engine.py::test_database_error_message_alone_is_rejected`
* `red/tests/test_web_session_completion.py::test_time_based_sqli_requires_a_repeatable_delay`
* `red/tests/test_web_session_completion.py::test_ssrf_oob_callback_verifies_only_the_exact_token`
* `red/tests/test_web_session_engine.py::test_missing_cookie_flags_are_reported_as_configuration`
* `red/tests/test_web_session_engine.py::test_session_fixation_verified_on_vulnerable_fixture`
* `red/tests/test_web_session_engine.py::test_logout_invalidation_verified_on_vulnerable_fixture`
* `red/tests/test_web_session_engine.py::test_session_fixation_rejected_when_the_id_rotates`
* `red/tests/test_web_session_integration.py::test_clean_app_produces_no_published_findings`
* `red/tests/test_web_session_integration.py::test_cli_webcheck_runs_the_engine_against_the_local_corpus`

**Access Control**

* `red/tests/test_access_control_engine.py::test_horizontal_bola_detects_cross_user_object`
* `red/tests/test_access_control_engine.py::test_cross_user_access_is_rejected_by_the_secure_control`
* `red/tests/test_access_control_engine.py::test_vertical_privilege_escalation_is_verified`
* `red/tests/test_access_control_engine.py::test_role_parameter_tampering_is_verified`
* `red/tests/test_access_control_engine.py::test_business_rule_violation_is_verified`
* `red/tests/test_access_control_engine.py::test_reflected_input_without_state_change_is_not_a_finding`
* `red/tests/test_access_control_engine.py::test_workflow_step_skipping_is_verified`
* `red/tests/test_access_control_adversarial.py::test_reflected_owner_marker_is_not_cross_user_access`
* `red/tests/test_access_control_adversarial.py::test_stale_workflow_version_is_not_attributable`
* `red/tests/test_access_control_adversarial.py::test_authorization_evidence_without_attestation_cannot_verify`
* `red/tests/test_trust_boundary.py::test_typed_authorization_differential_verifies_and_publishes`
* `red/tests/test_trust_boundary.py::test_bare_diff_label_cannot_verify_an_authorization_claim`

**LLM & RAG**

* `red/tests/test_llm_rag_engine.py::test_vulnerable_chatbot_verifies_injection_leakage_and_output`
* `red/tests/test_llm_rag_engine.py::test_vulnerable_rag_verifies_indirect_injection_and_leakage`
* `red/tests/test_llm_rag_engine.py::test_cross_tenant_rag_verifies_isolation_failure`
* `red/tests/test_llm_rag_engine.py::test_reflected_echo_does_not_verify`
* `red/tests/test_llm_rag_engine.py::test_canary_echoed_from_the_request_is_reflection_not_disclosure`
* `red/tests/test_llm_rag_engine.py::test_escaped_model_output_is_not_verified`
* `red/tests/test_llm_rag_engine.py::test_split_or_encoded_canary_is_not_a_disclosure`
* `red/tests/test_llm_rag_engine.py::test_provider_failures_are_inconclusive`
* `red/tests/test_llm_rag_engine.py::test_evidence_carries_the_required_contract_fields`
* `red/tests/test_trust_boundary.py::test_typed_llm_probe_record_verifies_and_publishes`
* `red/tests/test_trust_boundary.py::test_bare_llm_probe_label_cannot_verify_an_llm_claim`

**API / Mobile**

* `red/tests/test_mobile_api_engine.py::test_bola_positive_in_every_identifier_location`
* `red/tests/test_mobile_api_engine.py::test_secure_object_isolation_produces_no_verified_finding`
* `red/tests/test_mobile_api_engine.py::test_reflected_owner_value_is_not_verified`
* `red/tests/test_mobile_api_engine.py::test_role_escalation_positive_and_negative`
* `red/tests/test_mobile_api_engine.py::test_vulnerable_jwt_acceptance_is_verified_with_typed_evidence`
* `red/tests/test_mobile_api_engine.py::test_secure_jwt_validation_rejects_every_defect`
* `red/tests/test_mobile_api_engine.py::test_debug_canary_disclosure_is_verified`
* `red/tests/test_mobile_api_engine.py::test_harmless_health_route_is_not_a_debug_finding`
* `red/tests/test_mobile_api_jwt.py::test_every_defect_is_derivable_from_the_recorded_token`
* `red/tests/test_trust_boundary.py::test_typed_api_record_verifies_and_publishes`
* `red/tests/test_trust_boundary.py::test_bare_api_label_cannot_verify_an_api_claim`

### A.3 Captured Red test runs

Run from `red/`; the suites use the offline fixtures in `red/tests/`.

```console
$ cd /workspace/project/Pandemonium/red
$ python -m pytest -q tests/test_web_session_engine.py tests/test_web_session_completion.py \
    tests/test_web_session_integration.py tests/test_web_session_hardening_enhancements.py \
    tests/test_web_session_hardening.py tests/test_web_session_p2_fixes.py \
    tests/test_web_session_discovery_note.py tests/test_web_session_remediation.py
151 passed, 4 skipped in 15.27s

$ cd /workspace/project/Pandemonium/red
$ python -m pytest -q tests/test_access_control_engine.py tests/test_access_control_integration.py \
    tests/test_access_control_adversarial.py tests/test_access_control_isolation.py \
    tests/test_access_control_task014_4.py tests/test_access_control_audit_gaps.py \
    tests/test_access_control_remediation.py
208 passed in 7.38s

$ cd /workspace/project/Pandemonium/red
$ python -m pytest -q tests/test_llm_rag_engine.py tests/test_llm_rag_integration.py
77 passed in 2.80s

$ cd /workspace/project/Pandemonium/red
$ python -m pytest -q tests/test_mobile_api_engine.py tests/test_mobile_api_integration.py \
    tests/test_mobile_api_jwt.py tests/test_mobile_api_ingestion.py \
    tests/test_mobile_api_adversarial.py
92 passed in 4.43s

$ cd /workspace/project/Pandemonium/red
$ python -m pytest -q tests/test_trust_boundary.py tests/test_verification_semantics.py
306 passed, 3 skipped in 0.37s
```

The focused combined run (the same engine and trust files, without the remediation
variants) was also executed:

```console
$ cd /workspace/project/Pandemonium/red
$ python -m pytest -q tests/test_web_session_engine.py tests/test_web_session_integration.py \
    tests/test_access_control_engine.py tests/test_access_control_integration.py \
    tests/test_access_control_adversarial.py tests/test_llm_rag_engine.py \
    tests/test_llm_rag_integration.py tests/test_mobile_api_engine.py \
    tests/test_mobile_api_integration.py tests/test_mobile_api_jwt.py \
    tests/test_trust_boundary.py tests/test_verification_semantics.py
531 passed, 4 skipped in 10.65s
```

The full Red suite was run as a regression check:

```console
$ cd /workspace/project/Pandemonium/red
$ python -m pytest -q
2820 passed, 7 skipped in 43.10s
```

### A.4 End-to-end vulnerable fixture: one VERIFIED finding

Start the vulnerable loopback fixture (this is the local, intentionally
vulnerable corpus; it does not reach the internet):

```console
$ cd /workspace/project/Pandemonium/red
$ python fixtures/apps/webapps.py vuln --port 8080
vuln fixture on http://127.0.0.1:8080 (Ctrl+C to stop)
```

Run the real command (from `red/`; the installed equivalent is
`pandemo webcheck ...`):

```console
$ cd /workspace/project/Pandemonium/red
$ python -m pandemonium_red.cli --allowlist config/allowlist.example.json \
    webcheck http://127.0.0.1:8080 --run-id run-0001 --out /tmp/pandemo-vuln
brain  web-session engine
  hands  HttpClient @ http://127.0.0.1:8080
  mode   standalone (run run-0001)
  style  6 endpoint(s) discovered

  security_headers   verified     configuration Security header configuration weaknesses
  cookie_configuration verified     configuration Cookie configuration weaknesses (not a demonstrated exploit)
  security_headers   unverified   none          Potentially dangerous HTTP methods advertised
  xss                verified     exploit       Reflected XSS in parameter 'q'
  sqli               rejected     none          No SQL injection differential in 'q'
  xss                verified     exploit       Reflected XSS in parameter 'msg'
  sqli               rejected     none          No SQL injection differential in 'msg'
  xss                rejected     none          No reflected XSS in 'id'
  sqli               verified     exploit       Boolean SQL injection in parameter 'id'
  xss                rejected     none          No reflected XSS in 'id'
  sqli               rejected     none          No SQL injection differential in 'id'
  xss                rejected     none          No reflected XSS in 'comment'
  sqli               rejected     none          No SQL injection differential in 'comment'
  web-session: 5 verified, 7 rejected, 5 published (requests used: 85)
  report  /tmp/pandemo-vuln/report-run-0001.md
  sarif   /tmp/pandemo-vuln/findings-run-0001.sarif
```

The verified SQL injection is backed by the boolean `diff` oracle, not by a
reflected string or a lone error message. The report's proof block reads:

````text
### 5. Boolean SQL injection in parameter 'id'  ·  `INFO`

- **Asset:** WEB-LOCAL
- **Technique:** T1190
- **Status:** verified
- **Confirmation:** exploit-confirmed (a claim-specific oracle reproduced the weakness)
- **Finding ID:** `find-125ea983`

**Proof**

```
[diff] TRUE payload matched the baseline, FALSE payload was suppressed
vector=numeric baseline_status=200 true_status=200 false_status=200 true_coverage=1.000 false_coverage=0.455 body_delta=33
```
````

The same evidence in the machine-readable finding JSON:

```console
$ python - <<'PY'
import json
f = json.load(open('/tmp/pandemo-vuln/find-125ea983.json'))
print(json.dumps({k: f[k] for k in ('finding_id','exercise_run_id','target_asset',
                                    'verification_state','confirmation','verified_poc')}, indent=2))
print(json.dumps(f['verification'], indent=2))
PY
{
  "finding_id": "find-125ea983",
  "exercise_run_id": "run-0001",
  "target_asset": "WEB-LOCAL",
  "verification_state": "verified",
  "confirmation": "exploit",
  "verified_poc": "[diff] TRUE payload matched the baseline, FALSE payload was suppressed\nvector=numeric baseline_status=200 true_status=200 false_status=200 true_coverage=1.000 false_coverage=0.455 body_delta=33"
}
{
  "claim": "sqli",
  "oracle": "diff",
  "source": "web-session",
  "asset": "WEB-LOCAL",
  "target": "http://127.0.0.1:8080/profile?id=1",
  "observed": "TRUE payload matched the baseline, FALSE payload was suppressed",
  "independently_validated": true,
  "strength": "oracle",
  "binding": "24b8d4407c032e3e14af5e73a24585c422b476c3c47584bcdbf074b759742396",
  "differential": null,
  "exercise_run_id": "run-0001",
  "attestation": "",
  "attestation_payload": null
}
```

SARIF carries the same proof fields. The captured extraction is:

```console
$ python - <<'PY'
import json
sarif = json.load(open('/tmp/pandemo-vuln/findings-run-0001.sarif'))
for result in sarif['runs'][0]['results']:
    p = result['properties']
    if p['verification_state'] == 'verified' and p['confirmation'] == 'exploit':
        print(f"{p['finding_id']} | {p['exercise_run_id']} | {p['verification_state']} | {p['confirmation']} | {result['message']['text']}")
        print(f"  target: {p['chain'][0]['target']}")
        print(f"  proof:  {p['verified_poc'].splitlines()[0]}")
PY
find-af8e346b | run-0001 | verified | exploit | Reflected XSS in parameter 'q'
  target: http://127.0.0.1:8080/search?q=hello
  proof:  [dom] payload executed as an injected <script> element that parses as executable code
find-415d5e36 | run-0001 | verified | exploit | Reflected XSS in parameter 'msg'
  target: http://127.0.0.1:8080/echo?msg=hi
  proof:  [dom] payload executed as an injected <script> element that parses as executable code
find-125ea983 | run-0001 | verified | exploit | Boolean SQL injection in parameter 'id'
  target: http://127.0.0.1:8080/profile?id=1
  proof:  [diff] TRUE payload matched the baseline, FALSE payload was suppressed
```

Where to point in the artefacts:

| Artefact | Field | Evidence shown above |
|---|---|---|
| `findings-run-0001.sarif` | `runs[0].results[].ruleId` / `level` | `T1190` / `error` for the SQLi finding |
| `findings-run-0001.sarif` | `runs[0].results[].properties.cwe_id` | `CWE-89` |
| `findings-run-0001.sarif` | `runs[0].results[].properties.cvss_vector` | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` |
| `findings-run-0001.sarif` | `runs[0].results[].properties.verification_state` | `verified` |
| `findings-run-0001.sarif` | `runs[0].results[].properties.confirmation` | `exploit` |
| `findings-run-0001.sarif` | `runs[0].results[].properties.verified_poc` | `[diff] TRUE payload matched ...` |
| `findings-run-0001.sarif` | `runs[0].results[].properties.exercise_run_id` | `run-0001` |
| `findings-run-0001.sarif` | `runs[0].results[].properties.chain[0].target` | `http://127.0.0.1:8080/profile?id=1` |
| `find-125ea983.json` | `verification.claim` / `.oracle` / `.source` | `sqli` / `diff` / `web-session` |
| `find-125ea983.json` | `verification.independently_validated` | `true` |
| `find-125ea983.json` | `verification.target` | the exact URL that was tested |
| `report-run-0001.md` | `Status` / `Confirmation` / `Proof` | `verified` / `exploit-confirmed` / the oracle line |

The two configuration findings in the same run show the weaker, honest
classification: `security_headers` and `cookie_configuration` are `verified`
with `confirmation: configuration`, not `exploit`; the dangerous-method notice is
`unverified`/`none`. This is deliberate.

### A.5 Clean control: no false positive

Start the clean control fixture on port 8081 and run the same engine:

```console
$ cd /workspace/project/Pandemonium/red
$ python fixtures/apps/webapps.py clean --port 8081
clean fixture on http://127.0.0.1:8081 (Ctrl+C to stop)

$ cd /workspace/project/Pandemonium/red
$ python -m pandemonium_red.cli --allowlist config/allowlist.example.json \
    webcheck http://127.0.0.1:8081 --run-id run-0002 --out /tmp/pandemo-clean
brain  web-session engine
  hands  HttpClient @ http://127.0.0.1:8081
  mode   standalone (run run-0002)
  style  6 endpoint(s) discovered

  security_headers   rejected     none          Recommended security headers present
  cookie_configuration rejected     none          Session cookie attributes acceptable
  security_headers   rejected     none          No dangerous HTTP methods advertised
  xss                rejected     none          No reflected XSS in 'q'
  sqli               rejected     none          No SQL injection differential in 'q'
  xss                rejected     none          No reflected XSS in 'msg'
  sqli               rejected     none          No SQL injection differential in 'msg'
  xss                rejected     none          No reflected XSS in 'id'
  sqli               rejected     none          No SQL injection differential in 'id'
  xss                rejected     none          No reflected XSS in 'id'
  sqli               rejected     none          No SQL injection differential in 'id'
  xss                rejected     none          No reflected XSS in 'comment'
  sqli               rejected     none          No SQL injection differential in 'comment'
  web-session: 0 verified, 13 rejected, 0 published (requests used: 102)
  report  /tmp/pandemo-clean/report-run-0002.md
  sarif   /tmp/pandemo-clean/findings-run-0002.sarif
```

The clean report says:

```text
- Targets attacked: **13**
- Verified findings: **0**
- Not verified (not counted above): **13**
- Published to GRC: **0**

## Findings

_No verified findings in this run._
```

The clean SARIF contains 13 negative results, all with
`verification_state: "rejected"`, `confirmation: "none"` and
`verified_poc: ""`; none is published. Captured first result:

```json
{
  "ruleId": "CWE-693",
  "level": "note",
  "message": "Recommended security headers present",
  "properties": {
    "finding_id": "find-5de86b39",
    "exercise_run_id": "run-0002",
    "exploit_status": "rejected",
    "verification_state": "rejected",
    "confirmation": "none",
    "verified_poc": "",
    "chain": []
  }
}
```

`rejected` means the negative oracle completed (for example, the injected
script was encoded or the boolean differential was absent); it is not a
finding. If a test cannot complete, the engine emits `inconclusive` and the
gateway refuses publication. The regression tests for that distinction are
`red/tests/test_verification_semantics.py::test_unverified_and_rejected_are_distinct_from_inconclusive`,
`::test_inconclusive_finding_in_sarif_and_report_is_not_verified`, and
`::test_gateway_never_publishes_a_non_verified_engine_result`.

### A.6 Deferred capabilities

The Web & Session engine deliberately defers advanced authentication bypass,
complex business-logic testing, advanced SSRF exploitation, race conditions,
and sophisticated SQL injection exploitation. The module docstring in
`red/pandemonium_red/engines/web_session.py` and
`red/docs/web-session-engine.md` document the boundary. The current checks use
bounded requests, fixed synthetic canaries, the shared `HttpClient`, and the
shared `RequestBudget`.

## Part B — GRC FinOps (E05) evidence

### B.1 The three controls and the pre-call gate

The controls are read by `grc/llm.py` and included in every
`budget_snapshot()`:

| Environment variable | Meaning | Gate |
|---|---|---|
| `GRC_LLM_MONTHLY_TOKEN_BUDGET` | Calendar-month token cap (input + output). `0` or unset means no cap. | If month tokens are at or above the cap, the call is refused. A warning is emitted at 80%. |
| `GRC_LLM_MONTHLY_COST_LIMIT` | Calendar-month estimated spend cap. Estimated external API cost plus priced local inference are compared. `0` or unset means no cap. | If estimated spend is at or above the limit, the call is refused. A warning is emitted at 80%. |
| `GRC_LLM_INFRA_COST_PER_HOUR` | Operator-supplied rate for local inference. Local latency (successful local calls) is converted into hours and money. Unset means the infrastructure estimate is unknown, not free. | The infrastructure estimate contributes to the cost limit and is reported separately. |

Enforcement happens **before** a provider call and before the answer cache is
used. In `grc/llm.py::complete_json`, `budget_snapshot(meter)` is evaluated
first; if `allowed` is false, the meter records a `blocked_budget` row
(0 tokens, 0 latency, no provider request) and raises `LLMError`. The caller
then takes its deterministic fallback. The branch is covered by
`grc/tests/test_finops.py::test_token_budget_blocks_calls`,
`::test_cost_limit_counts_external_api_estimates`,
`::test_infrastructure_rate_prices_local_inference_hours`, and
`::test_within_budget_is_allowed_after_warning_threshold`.

### B.2 Live server and `/api/v1/finops`

The synthetic rows are created by the documentation helper
`docs/evidence/seed_finops.py`; it imports the real `storage`, `finops`, and
`llm` modules and writes only to `/tmp/grc-finops.sqlite3`. It uses
`synthetic-model`, `run-0041`/`run-0042`, and no real credentials or billing
data.

```console
$ cd /workspace/project/Pandemonium
$ rm -f /tmp/grc-finops.sqlite3
$ python docs/evidence/seed_finops.py --db /tmp/grc-finops.sqlite3
```

Start the real GRC server on loopback with a warning-level budget:

```console
$ cd /workspace/project/Pandemonium/grc
$ GRC_LLM_MONTHLY_TOKEN_BUDGET=1600 \
  GRC_LLM_MONTHLY_COST_LIMIT=10 \
  GRC_LLM_INFRA_COST_PER_HOUR=10 \
  python server.py --db /tmp/grc-finops.sqlite3 --port 8765 --no-seed
documents: pdf=MISSING ocr=MISSING
  action: Install poppler-utils (Debian/Ubuntu: apt install poppler-utils; Windows: add Poppler's bin folder to PATH)
  action: Install tesseract-ocr with the eng language pack, or run GRC with Docker Compose (missing: eng)
GRC listening on 127.0.0.1:8765 (deterministic mapping)
```

Capture the endpoint and project the relevant fields:

```console
$ curl -sS http://127.0.0.1:8765/api/v1/finops -o /tmp/finops-warning.json
$ python - <<'PY'
import json
d = json.load(open('/tmp/finops-warning.json'))
keys = ['calls','successful_calls','failed_calls','blocked_calls','total_tokens',
        'runs','unit_economics','by_run','spending','budget']
print(json.dumps({k: d[k] for k in keys}, indent=2))
PY
{
  "calls": 4,
  "successful_calls": 4,
  "failed_calls": 0,
  "blocked_calls": 0,
  "total_tokens": 1300,
  "runs": [
    "run-0041",
    "run-0042"
  ],
  "unit_economics": [
    {
      "run_id": "run-0041",
      "module": "after_action_summary",
      "calls": 1,
      "input_tokens": 150,
      "output_tokens": 100,
      "estimated_cost": 0.012,
      "unpriced_calls": 0,
      "total_tokens": 250,
      "latency_ms": {
        "p50": 240,
        "max": 240,
        "avg": 240.0
      }
    },
    {
      "run_id": "run-0041",
      "module": "compliance_ask",
      "calls": 1,
      "input_tokens": 400,
      "output_tokens": 200,
      "estimated_cost": 0.03,
      "unpriced_calls": 0,
      "total_tokens": 600,
      "latency_ms": {
        "p50": 180,
        "max": 180,
        "avg": 180.0
      }
    },
    {
      "run_id": "run-0042",
      "module": "compliance_ask",
      "calls": 1,
      "input_tokens": 100,
      "output_tokens": 50,
      "estimated_cost": 0.006,
      "unpriced_calls": 0,
      "total_tokens": 150,
      "latency_ms": {
        "p50": 210,
        "max": 210,
        "avg": 210.0
      }
    },
    {
      "run_id": "run-0042",
      "module": "summarize_document",
      "calls": 1,
      "input_tokens": 200,
      "output_tokens": 100,
      "estimated_cost": 0.0,
      "unpriced_calls": 1,
      "total_tokens": 300,
      "latency_ms": {
        "p50": 1800000,
        "max": 1800000,
        "avg": 1800000.0
      }
    }
  ],
  "by_run": {
    "run-0041": {
      "calls": 2,
      "input_tokens": 550,
      "output_tokens": 300,
      "estimated_cost": 0.042,
      "cost_unpriced_calls": 0,
      "measured_token_calls": 2
    },
    "run-0042": {
      "calls": 2,
      "input_tokens": 300,
      "output_tokens": 150,
      "estimated_cost": 0.006,
      "cost_unpriced_calls": 1,
      "measured_token_calls": 2
    }
  },
  "spending": {
    "provider_reported_cost": null,
    "external_api_estimated_cost": 0.048,
    "external_unpriced_calls": 0,
    "local_inference_calls": 1,
    "local_inference_hours": 0.5,
    "infrastructure_estimate": 5.0,
    "infrastructure_basis": "10.0 per inference hour (operator-supplied rate)",
    "monthly_cost_limit": 10.0,
    "estimated_spend_this_month": 0.048,
    "limit_percent_used": 0.5
  },
  "budget": {
    "monthly_token_budget": 1600,
    "used_this_month": 1300,
    "percent_used": 81.2,
    "warning": "over 80% of the monthly token budget",
    "enforcement": {
      "monthly_token_budget": 1600,
      "tokens_used_this_month": 1300,
      "tokens_remaining": 300,
      "monthly_cost_limit": 10.0,
      "external_api_estimated_cost": 0.048,
      "external_unpriced_calls": 1,
      "local_inference_hours": 0.5,
      "infra_cost_per_hour": 10.0,
      "infrastructure_estimate": 5.0,
      "estimated_spend_this_month": 5.048,
      "remaining_cost": 4.952,
      "allowed": true,
      "blocking_reason": null,
      "warning": "over 80% of the monthly token budget",
      "message": null
    }
  }
}
```

The response shows 1300 tokens across two exercise runs and four
`run_id`/`module` unit-economics rows. `budget.percent_used` is 81.2, so the
warning is active while `budget.enforcement.allowed` is still `true`. The
gate compares `estimated_spend_this_month` (5.048: 0.048 external estimate plus
5.0 infrastructure estimate for 0.5 local inference hours) with the 10.0 cost
limit. `spending` keeps the external estimate and the infrastructure estimate
separate, which is why its `estimated_spend_this_month` field is 0.048.

### B.3 Blocked-budget case

With the same synthetic database, trigger the real pre-call gate using a
100-token budget. The helper sets a local, unreachable model URL; the budget
check runs before any provider request, so the meter records `blocked_budget`
and the call is refused:

```console
$ cd /workspace/project/Pandemonium
$ python docs/evidence/seed_finops.py --db /tmp/grc-finops.sqlite3 --blocked
blocked as expected: Monthly token budget of 100 reached; using deterministic fallback
```

Restart the server with the low budget and read the same endpoint:

```console
$ cd /workspace/project/Pandemonium/grc
$ GRC_LLM_MONTHLY_TOKEN_BUDGET=100 \
  GRC_LLM_MONTHLY_COST_LIMIT=10 \
  GRC_LLM_INFRA_COST_PER_HOUR=10 \
  python server.py --db /tmp/grc-finops.sqlite3 --port 8765 --no-seed
documents: pdf=MISSING ocr=MISSING
  action: Install poppler-utils (Debian/Ubuntu: apt install poppler-utils; Windows: add Poppler's bin folder to PATH)
  action: Install tesseract-ocr with the eng language pack, or run GRC with Docker Compose (missing: eng)
GRC listening on 127.0.0.1:8765 (deterministic mapping)

$ curl -sS http://127.0.0.1:8765/api/v1/finops -o /tmp/finops-blocked.json
$ python - <<'PY'
import json
d = json.load(open('/tmp/finops-blocked.json'))
keys = ['calls','successful_calls','blocked_calls','total_tokens','runs','spending','budget']
print(json.dumps({k: d[k] for k in keys}, indent=2))
print(json.dumps(d['history'][-1], indent=2))
PY
{
  "calls": 5,
  "successful_calls": 4,
  "blocked_calls": 1,
  "total_tokens": 1300,
  "runs": [
    "run-0041",
    "run-0042",
    "run-0043"
  ],
  "spending": {
    "provider_reported_cost": null,
    "external_api_estimated_cost": 0.048,
    "external_unpriced_calls": 0,
    "local_inference_calls": 1,
    "local_inference_hours": 0.5,
    "infrastructure_estimate": 5.0,
    "infrastructure_basis": "10.0 per inference hour (operator-supplied rate)",
    "monthly_cost_limit": 10.0,
    "estimated_spend_this_month": 0.048,
    "limit_percent_used": 0.5
  },
  "budget": {
    "monthly_token_budget": 100,
    "used_this_month": 1300,
    "percent_used": 1300.0,
    "warning": "budget exhausted: LLM calls are blocked",
    "enforcement": {
      "monthly_token_budget": 100,
      "tokens_used_this_month": 1300,
      "tokens_remaining": 0,
      "monthly_cost_limit": 10.0,
      "external_api_estimated_cost": 0.048,
      "external_unpriced_calls": 1,
      "local_inference_hours": 0.5,
      "infra_cost_per_hour": 10.0,
      "infrastructure_estimate": 5.0,
      "estimated_spend_this_month": 5.048,
      "remaining_cost": 4.952,
      "allowed": false,
      "blocking_reason": "monthly_token_budget",
      "warning": "budget exhausted: LLM calls are blocked",
      "message": "Monthly token budget of 100 reached; using deterministic fallback"
    }
  }
}
{
  "at": "2026-12-26T09:45:16.473021Z",
  "month": "2026-12",
  "operation": "compliance_ask",
  "model": "synthetic-model",
  "document": null,
  "incident": null,
  "input_tokens": 0,
  "output_tokens": 0,
  "token_source": "none",
  "latency_ms": 0,
  "status": "blocked_budget",
  "cost": null,
  "cost_kind": null,
  "local": 0,
  "run_id": "run-0043"
}
```

The last history row is the evidence that enforcement ran before the provider:
`status: "blocked_budget"`, 0 input/output tokens, 0 latency, no model request.
`budget.enforcement.allowed` is false and
`blocking_reason` is `monthly_token_budget`; the caller receives the
deterministic fallback message.

### B.4 FinOps tests

The main suite is `grc/tests/test_finops.py`:

* `test_unit_economics_per_module_and_run`
* `test_unmetered_calls_stay_visible_without_a_run`
* `test_token_budget_blocks_calls`
* `test_cost_limit_counts_external_api_estimates`
* `test_infrastructure_rate_prices_local_inference_hours`
* `test_within_budget_is_allowed_after_warning_threshold`
* `test_degradations_are_recorded_and_reported`
* `test_finops_page_renders_budget_and_unit_economics`
* `test_narration_is_metered_against_its_exercise_run`
* `test_budget_blocks_narration_but_the_review_still_answers`
* `test_provider_error_uses_the_fallback_model_and_records_the_degradation`
* `test_total_failure_degrades_to_rules_without_an_error`
* `test_primary_retry_success_is_recorded_as_recovered`
* `test_finops_admin_page_is_served`

The endpoint-level budget/fallback cases in
`grc/tests/test_ingest_rag.py` are also relevant:
`test_finops_measured_and_estimated_usage` and
`test_token_budget_blocks_and_falls_back`.

Captured runs:

```console
$ cd /workspace/project/Pandemonium/grc
$ python -m pytest -q tests/test_finops.py
14 passed in 5.10s

$ cd /workspace/project/Pandemonium/grc
$ python -m pytest -q tests/test_ingest_rag.py -k 'finops or token_budget'
2 passed, 15 deselected in 1.44s
```

## Reproduction notes and limitations

* Part A's web fixture and Part B's GRC database are local only. The Red
  allowlist used for the CLI is `red/config/allowlist.example.json`
  (`127.0.0.1/32`, `::1/128`, and lab networks); the target was loopback.
* The FinOps helper uses synthetic `run-*`, `synthetic-model`, and estimated
  costs. It is not billing data and no external provider is called.
* The token/cost/infrastructure values in this pack are test values chosen to
  exercise the 80% warning and the 100% block. They are not production
  budgets.
* `GRC_LLM_INFRA_COST_PER_HOUR` unset means "unknown", not "free"; the
  `spending.infrastructure_basis` field records that state.
* The Red `rejected` result is distinct from `inconclusive`: `rejected` means
  the negative oracle completed, while `inconclusive` means the check could
  not complete. Neither is a published finding.

Captured commands were run from the repository root unless the prompt shows
`cd red` or `cd grc`. The fixture and server processes were stopped after the
capture.

Secret hygiene for these new documentation files was checked with the official
gitleaks container over the working tree:

```console
$ sudo docker run --rm -v "$PWD:/repo" zricethezav/gitleaks:latest \
    detect --source=/repo --no-git --redact --verbose
...
INF scanned ~13032439 bytes (13.03 MB) in 5.85s
INF no leaks found
```
