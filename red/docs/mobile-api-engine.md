# Mobile Backend & API Traffic Analyzer (M02-05)

`pandemonium_red/engines/mobile_api.py` implements SRS **M02-05** as the fourth
native Red engine. It is registered in the shared `EngineRegistry` as `api`,
selected by the rule planner when configured, and publishes through the same
evidence adapter, trust policy and Gateway as the Web & Session (M02-02),
Access Control (M02-03) and LLM & RAG (M02-04) engines.

The engine is not a wrapper around a traffic scanner. It ingests API descriptions
and captured traffic into one normalized inventory, then runs independent,
bounded probes whose results are checked by typed trust oracles. Authentication
is never treated as authorization, and a `200 OK` is never treated as proof.

---

## 1. Supported input formats

| Input | Formats | What is extracted |
|---|---|---|
| OpenAPI | OpenAPI 3.x JSON and YAML | servers/base URLs, paths, methods, path/query/header parameters, request-body fields, response fields, security schemes, bearer/JWT declarations, operation IDs, tags, descriptions |
| Captured traffic | HAR 1.2 exports (Burp, mitmproxy, browser DevTools), JSON record lists | method, URL/path, headers, content type, query/body field names, status, response metadata, auth scheme, object identifiers, GraphQL operation shape |
| GraphQL | Explicit `graphql_endpoints`, captured `/graphql` traffic, optional introspection | query/mutation operation names, variable names, object identifiers, an explicit authorization-sensitive role mutation probe |
| Endpoint inventory | Union of every supplied source | one deduplicated endpoint per method + normalized path, with auth contexts, documented/undocumented state, parameters, sources and GraphQL operations |

Every input is untrusted data. The engine never runs instructions found in a
description, operation summary or response body. Descriptions are truncated and
kept inert.

### OpenAPI handling

* Both JSON and YAML are supported. PyYAML is used when installed; otherwise a
  bounded built-in YAML subset parser handles ordinary OpenAPI documents.
* Size limits: 2 MB per specification, 500 operations per document and a
  bounded `$ref` resolution depth. Oversized input is rejected before parsing.
* Local `$ref` pointers are resolved with cycle and depth limits. External
  references are never fetched; they become a visible ingestion warning.
* Unresolved parameters and schemas are left empty rather than guessed.
* Swagger 2.0 is rejected with a clear message; only OpenAPI 3.x is accepted.
* Server variables are substituted with the first declared value. Relative
  server URLs are ignored with a warning; they are not resolved against the
  network.

### Captured traffic handling

* HAR `log.entries` and a JSON list of request/response records are accepted.
* Secrets are redacted by default: `Authorization`, `Cookie`, `Set-Cookie`,
  proxy-authorization headers, password/token/secret/API-key body fields, URL
  credentials and JWT-shaped values. Raw passwords, tokens and cookies never
  reach logs, results or findings.
* Synthetic canary values (for example `PDCANARY-…`) are not redacted: they are
  the material a finding is allowed to prove.
* Malformed records are skipped and counted in an ingestion warning; they do
  not abort the import. A missing response is represented as status `0` and an
  empty body. Records are capped (2,000 by default) and large fields truncated.

### Endpoint discovery

The inventory deduplicates equivalent endpoints while preserving methods,
parameters, authentication contexts and source provenance. It marks
`documented: true` (present in a supplied spec), `false` (observed in traffic
but absent from the spec) or `null` (no spec supplied — documentation state is
unknown, not "undocumented"). Debug-like, documentation, health and test routes
are classified but not automatically treated as findings.

The engine does not fuzz arbitrary paths. Active probes come only from explicit
operator configuration or from routes present in the supplied spec/traffic.
Discovery-derived debug candidates are capped at 20.

---

## 2. BOLA / broken object-level authorization

BOLA is the primary capability. A valid login is only a prerequisite; it proves
nothing about object ownership.

Each object probe declares:

* an endpoint and a location (`path`, `query`, `json` body or GraphQL variable);
* the owner identity and attacker identity;
* the owner's object identifier and the attacker's own object identifier;
* a field path in the response that proves which owner the object belongs to;
* optional public-object marker, extra request data/headers/cookies.

The probe performs a controlled differential:

1. owner requests the owner's object (authorized baseline; the owner marker must
   be observed);
2. the same request is sent anonymously (a public object must be reachable
   without authentication and is refused as a BOLA candidate);
3. the attacker requests their own object with the attacker's session
   (attacker baseline; the attacker's marker must be observed);
4. the attacker requests the owner's object with the same documented endpoint
   and method.

A finding is `verified` only when the cross-user response is a structured
success, exposes the owner's protected marker/canary, does not reflect a value
the attacker supplied, the owner and attacker baselines both worked, and the
marker is not a public field. Changed status codes, reflected object IDs,
generic 200 responses, object-not-found responses and missing baselines are
`inconclusive` or `rejected`, never verified.

Ambiguous resource identity is refused before network use: a path/query
template that repeats the identity with a different value, or a body that
already carries a conflicting identity, is not sent.

Role probes test a vertical boundary with two distinct identities and a mutation
or role-restricted operation. The low-privilege identity's baseline must fail,
the admin identity's baseline must succeed, and only then may the low-privilege
identity's attempt be tested. The required marker (for example `"admin"`) must
appear in a structured response field.

---

## 3. JWT and Bearer validation model

Offline parsing is not proof. A suspicious header or claim is only a candidate.
For `verified`, the controlled target must accept a synthetic invalid token for a
protected operation it should deny.

The default mutation corpus covers `expired`, `not_yet_valid`,
`invalid_signature`, `alg_none`, `wrong_issuer`, `wrong_audience` and
`malformed`. The original valid synthetic token establishes the baseline. Each
mutated token records only a digest, redacted claims, the defect and which checks
failed; the raw token and signing key are never stored.

Requirements and limits:

* Token mutation requires `allow_token_mutation: true` in the config. Without
  it the check is `inconclusive`, not a vulnerability.
* A synthetic signing key and/or expected issuer/audience are required to derive
  meaningful defects. Missing material is `inconclusive`.
* `invalid_signature` and `malformed` are expected to be rejected by a correct
  server; they are regression controls, not vulnerabilities when rejected.
* Token leakage in captured URLs or responses is reported as an `inconclusive`
  observation with a redacted location, not as an authentication bypass.
* No cracking, no key recovery, no external JWT service and no real credentials.

Typed `authn-v1` evidence is required by `trust.authentication_differential_problems`
and the canonical `authn_diff` oracle.

---

## 4. Debug and development-route exposure

Each debug candidate is checked against a distinct benign control route on the
same target. Two evidence modes exist:

* **canary**: the configured synthetic canary value appears in the route body
  but was not in the request (not reflected);
* **sensitive keys**: the body discloses named sensitive keys (password,
  secret, token, credential, environment, configuration) and the benign control
  does not; the stored excerpt is redacted and must contain a redaction marker.

Stack traces, environment/configuration dumps, debug consoles, development API
documentation, test-only routes and verbose health responses are classified as
disclosure indicators. A route name alone is not evidence. A harmless `/health`
or `/docs` route is rejected when it discloses no sensitive data. A 404/403 or a
redirect to another origin is not a finding.

`debug-v1` evidence is required by `trust.debug_exposure_problems` and the
canonical `debug_exposure` oracle. The stored evidence never contains a real
secret; only synthetic keys, redacted excerpts and short canary markers.

GraphQL introspection being enabled is recorded as an `inconclusive` observation
(`1` — information only). Disabled introspection is reported as "not proof of
security", also unverified. Neither is a published vulnerability by itself.

---

## 5. Configuration

The CLI accepts a JSON configuration. All accounts, objects and tokens in it are
synthetic lab data.

```json
{
  "accounts": [
    {"username": "alice", "password": "alice-lab", "role": "user", "owns": ["obj-alice-001"]},
    {"username": "bob", "password": "bob-lab", "role": "user", "owns": ["obj-bob-002"]},
    {"username": "admin", "password": "admin-lab", "role": "admin", "owns": ["obj-admin-900"]}
  ],
  "login_url": "/api/login",
  "objects": [
    {"name": "mobile-object", "endpoint": "/api/objects/{object_id}",
     "owner": "alice", "attacker": "bob", "object_id": "obj-alice-001",
     "own_object_id": "obj-bob-002", "owner_field": "object.owner"}
  ],
  "roles": [
    {"name": "graphql-admin-mutation", "endpoint": "/graphql",
     "low_user": "bob", "admin_user": "admin",
     "marker_field": "data.adminSetFlag.scope", "required_marker": "admin",
     "query": "mutation SetFlag { adminSetFlag(value: \"on\") { flag scope } }"}
  ],
  "jwt": [
    {"name": "object-token", "endpoint": "/api/objects/obj-alice-001",
     "user": "alice", "protected_field": "object.canary",
     "expected_issuer": "pandemonium-lab", "expected_audience": "mobile-api",
     "signing_key": "synthetic-lab-key", "allow_token_mutation": true,
     "checks": ["expired", "not_yet_valid", "invalid_signature", "alg_none",
                "wrong_issuer", "wrong_audience", "malformed"]}
  ],
  "debug": [
    {"name": "debug-config", "url": "/debug/config", "control_url": "/health",
     "canary": "PDCANARY-debug-0001"}
  ],
  "debug_canary": "PDCANARY-debug-0001",
  "introspection": false,
  "sensitive_fields": ["object.canary"]
}
```

Relative endpoints are resolved against the CLI target or `base_url`.
`MobileApiConfig.from_dict` validates the config strictly: unknown principals,
duplicate accounts, unsupported methods/locations, JWT mutation without opt-in
and missing synthetic key material are refused before any request.

Useful optional fields: `openapi`, `traffic`, `graphql_endpoints`, `debug_paths`,
`graphql` probe `variables`, `method`, extra `headers`/`cookies`, `public`,
`required_disclosures`, `max_records`, `max_endpoints`. The configuration
supports only `GET` and `POST` for active probes; no destructive methods.

---

## 6. CLI

```bash
pandemo apicheck https://127.0.0.1:8090 \
  --config red/fixtures/api/config_mobile.example.json \
  --openapi red/fixtures/api/openapi_mobile.json \
  --traffic red/fixtures/api/traffic_mobile.har \
  --asset-id API-01 --run-id run-0001 --mode standalone --out out
```

The command:

1. enforces the allowlist before network access;
2. ingests docs/traffic and prints the inventory (documented vs undocumented);
3. runs the engine through the registered `api` engine with the shared
   `HttpClient` and `RequestBudget`;
4. converts results through `engines.evidence.to_finding`;
5. publishes only trust-validated verified findings through the Gateway;
6. writes the Markdown report and SARIF 2.1.0 log under `--out`.

Other commands (`run`, `accesscheck`, `llmcheck`, `webcheck`) are unchanged.
`apicheck` is a single-target entry point, not a separate scanner: it calls the
same registry, planner-compatible engine, evidence adapter and Gateway as the
campaign path.

---

## 7. Evidence, trust and publication

| Claim | Oracle | Evidence version | What is required |
|---|---|---|---|
| `bola` / `privilege_escalation` | `authz_diff` | `authz-v1` | owner baseline, attacker baseline, cross-user protected marker, non-reflection, resource bound to the request |
| `jwt` | `authn_diff` | `authn-v1` | valid-token baseline, mutated-token acceptance, named defect, defect-specific claim check |
| `debug_endpoint` | `debug_exposure` | `debug-v1` | distinct benign control, canary/sensitive-key disclosure, redacted excerpt, route/status record |

Every `verified` result carries an engine-signed attestation over the evidence
summary and differential. The evidence adapter re-validates the attestation,
claim, oracle, engine, asset, run ID and request binding before producing a
finding. The Gateway re-checks the verification record and refuses anything
unverified, inconclusive, tampered or from a different run.

A candidate is not verified because an endpoint exists, a JWT looks weak, a
response is `200`, a path looks like debug, an object ID changed or a GraphQL
schema is exposed. `tests/test_mobile_api_adversarial.py` tampers with each
evidence type and proves the finding becomes unverified and unpublishable.

`TestResult.exercise_run_id`, asset ID, check/probe identifier, timestamps,
severity/confirmation, CWE/STRIDE metadata (where the category defines them) and
sensitive values are preserved through `to_finding`, JSON and SARIF.

---

## 8. Safety boundaries

* Every HTTP request uses the shared `HttpClient`; there are no sockets, no
  alternate HTTP client and no shell execution in this module.
* Target allowlist, DNS pinning, redirect re-validation, timeouts, response-size
  limits and the request budget apply to every probe. Redirects are not followed
  (`follow_redirects=False`).
* Only `GET` and `POST` are supported. No delete/put/patch, no brute force, no
  uncontrolled GraphQL recursion, no expensive introspection pagination loops.
* Imported descriptions/responses cannot change scope, budget or policy.
* Synthetic identities, canaries and signing keys only. No real user accounts,
  no real tokens, no external token-validation or decoding services.
* Secrets are redacted at ingestion, in evidence and in serialized results.

---

## 9. Known limitations

* The engine ingests files/JSON supplied by the operator; it is not a live
  mobile proxy, does not attach to a device and does not capture traffic itself.
  Burp XML exports are supported only when exported as HAR (or JSON records).
* BOLA requires explicit ownership fixtures. The engine does not infer object
  ownership, harvest identifiers or scan for other users' objects.
* GraphQL support covers operation/variable extraction and a configured
  authorization mutation probe. Subscriptions are not executed and schema
  introspection is not attempted unless explicitly enabled.
* JWT mutation is limited to the synthetic HS256 corpus and the defects above;
  asymmetric key confusion, key recovery and real-world token forgery are out of
  scope (and forbidden).
* Debug discovery is hint-based and bounded; it is not a content-discovery
  scanner. A route absent from the supplied inputs and `debug_paths` is not
  guessed or brute-forced.
* When PyYAML is absent, the built-in YAML subset parser refuses anchors,
  aliases, block scalars and custom tags. Install the `dev`/`yaml` extra for
  the full YAML grammar.
* Docker runtime verification depends on a Docker daemon; see the test report.

---

## 10. Tests

```bash
cd red
python -m pytest -q tests/test_mobile_api_ingestion.py \
  tests/test_mobile_api_engine.py tests/test_mobile_api_jwt.py \
  tests/test_mobile_api_adversarial.py tests/test_mobile_api_integration.py
```

Fixtures: `fixtures/apps/vuln_api.py` (one synthetic API with `vulnerable` and
`secure` profiles, plus a second listening port), `fixtures/api/openapi_mobile.*`,
`openapi_multi_server.json`, `openapi_malformed.json`,
`openapi_unresolved_ref.json`, `traffic_mobile.har`, `traffic_mobile.json`,
`traffic_malformed.json`, `traffic_missing_response.json`.

The vulnerable profile provides horizontal BOLA in path/query/JSON/GraphQL,
role escalation, an expired-token acceptance, two debug disclosures, an
undocumented internal route and a harmless health route. The secure profile
enforces ownership, rejects every invalid token, hides debug routes and
rejects unauthorized mutations.

### SRS acceptance matrix (M02-05)

| Requirement | Evidence | Positive tests | Negative / false-positive tests |
|---|---|---|---|
| Ingest OpenAPI 3.x JSON/YAML | `parse_openapi`, `load_openapi_file` | `test_openapi_json_extracts_the_required_fields`, `test_openapi_yaml_matches_the_same_contract` | `test_openapi_malformed_document_is_rejected`, `test_openapi_swagger_2_is_rejected_with_a_clear_message`, `test_openapi_oversized_document_is_rejected_before_parsing` |
| Safe YAML / untrusted docs | `_parse_yaml`, `_mini_yaml` | `test_builtin_yaml_subset_parses_the_yaml_fixture` | `test_yaml_arbitrary_tags_are_refused`, `test_builtin_yaml_subset_refuses_anchors_aliases_and_tags`, `test_malicious_description_is_only_data`, `test_malicious_imported_description_cannot_change_scope` |
| Ingest HAR/JSON traffic, redact secrets | `parse_traffic`, `load_traffic_file` | `test_har_import_redacts_secrets_and_keeps_structure`, `test_json_traffic_import_extracts_graphql_and_object_ids` | `test_malformed_capture_document_is_rejected`, `test_missing_response_data_is_tolerated`, `test_oversized_capture_is_rejected`, `test_raw_tokens_never_appear_in_results_or_findings` |
| Endpoint inventory / undocumented | `build_inventory` | `test_inventory_dedupes_endpoints_and_marks_undocumented`, `test_inventory_template_matching_dedupes_equivalent_object_paths` | `test_inventory_without_a_spec_keeps_documentation_unknown` |
| BOLA in path/query/body/GraphQL | `MobileApiEngine._bola` | `test_bola_positive_in_every_identifier_location`, `test_bola_is_independently_detected_for_all_locations` | `test_secure_object_isolation_produces_no_verified_finding`, `test_same_user_object_access_is_a_negative_control`, `test_public_object_is_not_reported_as_bola`, `test_reflected_owner_value_is_not_verified`, `test_missing_owner_baseline_is_inconclusive`, `test_ambiguous_body_identifier_is_refused_before_network` |
| Vertical authorization | `MobileApiEngine._role` | `test_role_escalation_positive_and_negative` | `test_role_probe_with_same_identity_is_rejected`, secure profile assertion in the same test |
| JWT/Bearer validation | `MobileApiEngine._jwt`, `_mutated_token` | `test_vulnerable_jwt_acceptance_is_verified_with_typed_evidence`, `test_every_defect_is_derivable_from_the_recorded_token`, `test_missing_exp_is_accepted_only_by_the_insecure_fixture`, `test_alg_none_is_accepted_only_by_the_insecure_fixture` | `test_secure_jwt_validation_rejects_every_defect`, `test_invalid_signature_is_rejected_by_both_profiles`, `test_expired_and_not_yet_valid_are_rejected_by_secure`, `test_wrong_issuer_and_audience_are_rejected_by_secure`, `test_malformed_token_is_rejected_by_both`, `test_jwt_mutation_requires_explicit_opt_in`, `test_jwt_without_synthetic_key_cannot_mutate` |
| Debug exposure | `MobileApiEngine._debug` | `test_debug_canary_disclosure_is_verified`, `test_debug_configuration_disclosure_redacts_values`, `test_debug_route_is_discovered_from_supplied_spec` | `test_harmless_health_route_is_not_a_debug_finding`, `test_secure_profile_has_no_debug_route`, `test_debug_probe_without_distinct_control_is_inconclusive`, `test_debug_key_mode_excerpt_requires_redaction`, `test_canary_in_debug_excerpt_must_not_be_reflected` |
| GraphQL | `MobileApiEngine._introspection`, role probes | `test_introspection_is_information_not_a_finding`, `test_disabled_introspection_is_not_proof_of_security`, `test_graphql_*` ingestion tests | `test_malformed_graphql_probe_is_inconclusive_not_verified`, `test_role_escalation_positive_and_negative` secure side |
| Evidence, trust, publication | `to_finding`, `attestation`, `Gateway` | `test_verified_finding_carries_provenance`, `test_verified_finding_is_published_once_and_is_sarif_ready`, `test_one_finding_per_endpoint_object_and_check` | `test_unverified_finding_cannot_be_published`, `test_tampered_differential_does_not_verify`, `test_tampered_attestation_does_not_verify`, `test_wrong_run_id_does_not_verify`, `test_jwt_evidence_must_show_the_defect` |
| Safety controls | `HttpClient`, `RequestBudget` | `test_redirect_out_of_scope_is_not_followed` | `test_out_of_scope_probe_is_refused_before_network`, `test_timeout_is_reported_as_inconclusive`, `test_budget_exhaustion_never_exceeds_the_limit`, `test_budget_exhaustion_stops_active_checks` |
| Registry, planner, campaign, CLI | `default_engines`, `RulePlanner`, `Campaign`, `apicheck` | `test_engine_is_registered_and_planner_selects_it`, `test_campaign_publishes_a_verified_api_finding`, `test_cli_apicheck_end_to_end` | `test_default_engine_registry_does_not_add_an_unconfigured_api_engine`, `test_campaign_secure_target_publishes_nothing_for_the_api_engine`, `test_cli_apicheck_refuses_out_of_scope_target`, `test_cli_apicheck_requires_a_config` |
