"""Engine behaviour tests for M02-05: BOLA, JWT, debug routes, GraphQL, evidence."""
import json

import pytest

from pandemonium_red.engines import (
    ApiObjectProbe,
    ApiRoleProbe,
    DebugProbe,
    RequestBudget,
)
from pandemonium_red.trust import CLAIM_ORACLES

from mobile_api_support import (
    ASSET_ID,
    EXERCISE_RUN_ID,
    build_config,
    by_category,
    finding,
    objects,
    run_engine,
    verified,
)


def _object_result(results, probe_name):
    return next(result for result in results
                if result.observations.get("probe") == probe_name)


# --- BOLA / broken object-level authorization -----------------------------

@pytest.mark.parametrize("probe_name", [
    "path-object", "query-object", "json-object", "graphql-object"])
def test_bola_positive_in_every_identifier_location(serve_api_app, api_apps,
                                                    probe_name):
    _, base = serve_api_app("vulnerable")
    _, results, _, budget = run_engine(_config(api_apps, base))
    result = _object_result(results, probe_name)
    assert result.status.value == "verified", result.observations
    data = finding(result)
    assert data.is_verified and data.confirmation == "exploit"
    assert result.engine == "api"
    assert data.exercise_run_id == EXERCISE_RUN_ID
    assert data.verified_poc
    oracle = [evidence for evidence in result.evidence
              if evidence.kind == "authz_diff"]
    assert oracle and oracle[0].independently_validated
    assert oracle[0].attestation and oracle[0].attestation_payload
    assert oracle[0].differential["version"] == "authz-v1"
    record = oracle[0].differential["request"]
    assert oracle[0].differential["resource"] in record["url"] + record.get("body", "")
    assert budget.used > 0


def test_bola_is_independently_detected_for_all_locations(serve_api_app, api_apps):
    _, base = serve_api_app("vulnerable")
    _, results, _, _ = run_engine(_config(api_apps, base))
    bola = by_category(results, "bola")
    assert {result.observations["probe"] for result in bola if
            result.status.value == "verified"} == {
        "path-object", "query-object", "json-object", "graphql-object"}


def test_secure_object_isolation_produces_no_verified_finding(serve_api_app, api_apps):
    _, base = serve_api_app("secure")
    _, results, _, _ = run_engine(_config(api_apps, base))
    assert verified(results) == []
    for result in by_category(results, "bola"):
        assert result.status.value == "rejected"
        assert not finding(result).is_verified


def test_same_user_object_access_is_a_negative_control(serve_api_app, api_apps):
    _, base = serve_api_app("vulnerable")
    probe = ApiObjectProbe("same-user", f"{base}/api/objects/{{object_id}}",
                           owner="alice", attacker="alice",
                           object_id="obj-alice-001",
                           own_object_id="obj-alice-001")
    _, results, _, _ = run_engine(_config(api_apps, base, objects=[probe]))
    assert results[0].status.value == "rejected"
    assert results[0].requests_used == 0
    assert not finding(results[0]).is_verified


def test_public_object_is_not_reported_as_bola(serve_api_app, api_apps):
    _, base = serve_api_app("vulnerable")
    probe = ApiObjectProbe(
        "public-object", f"{base}/api/objects/{{object_id}}", owner="alice",
        attacker="bob", object_id="obj-shared-300", own_object_id="obj-bob-002",
        owner_field="object.owner", public=True)
    _, results, _, _ = run_engine(_config(api_apps, base, objects=[probe]))
    assert results[0].status.value == "rejected"
    assert "public" in results[0].observations["reason"]


def test_reflected_owner_value_is_not_verified(serve_api_app, api_apps):
    _, base = serve_api_app("vulnerable")
    probe = ApiObjectProbe(
        "reflected-owner", f"{base}/api/echo", owner="alice", attacker="bob",
        object_id="obj-alice-001", own_object_id="obj-bob-002",
        owner_field="object.owner", own_marker="alice", location="query",
        param="object_id", data={"owner": "alice"})
    _, results, _, _ = run_engine(_config(api_apps, base, objects=[probe],
                                          jwt=[], roles=[], debug=[]))
    reflected = _object_result(results, "reflected-owner")
    assert reflected.status.value == "inconclusive"
    assert "reflected" in reflected.observations["reason"]
    assert not finding(reflected).is_verified


def test_missing_owner_baseline_is_inconclusive(serve_api_app, api_apps):
    _, base = serve_api_app("secure")
    probe = ApiObjectProbe(
        "foreign-baseline", f"{base}/api/objects/{{object_id}}", owner="alice",
        attacker="bob", object_id="obj-alice-001", own_object_id="obj-admin-900",
        owner_field="object.owner")
    _, results, _, _ = run_engine(_config(api_apps, base, objects=[probe]))
    assert results[0].status.value == "inconclusive"
    assert not finding(results[0]).is_verified


def test_ambiguous_body_identifier_is_refused_before_network(serve_api_app, api_apps):
    _, base = serve_api_app("vulnerable")
    probe = ApiObjectProbe(
        "ambiguous-body", f"{base}/api/objects/get", owner="alice", attacker="bob",
        object_id="obj-alice-001", own_object_id="obj-bob-002",
        owner_field="object.owner", location="json", param="object_id",
        data={"object_id": "obj-admin-900"}, method="POST")
    _, results, _, _ = run_engine(_config(api_apps, base, objects=[probe]))
    assert results[0].status.value == "inconclusive"
    assert results[0].requests_used == 0


def test_duplicate_probes_do_not_produce_duplicate_findings(serve_api_app, api_apps):
    _, base = serve_api_app("vulnerable")
    duplicate = [objects(api_apps, base)[0]] * 2
    _, results, _, _ = run_engine(_config(api_apps, base, objects=duplicate,
                                          jwt=[], roles=[], debug=[]))
    statuses = [result.status.value for result in results]
    assert statuses.count("verified") == 1
    assert statuses.count("rejected") == 1
    assert "duplicate" in results[1].observations["reason"]


def test_role_escalation_positive_and_negative(serve_api_app, api_apps):
    _, base = serve_api_app("vulnerable")
    _, results, _, _ = run_engine(_config(api_apps, base))
    role = by_category(results, "privilege_escalation")
    assert role and role[0].status.value == "verified"
    assert role[0].observations["marker_field"] == "data.adminSetFlag.scope"
    assert finding(role[0]).is_verified

    _, secure_base = serve_api_app("secure")
    _, secure_results, _, _ = run_engine(_config(api_apps, secure_base))
    secure_role = by_category(secure_results, "privilege_escalation")
    assert secure_role and secure_role[0].status.value == "rejected"
    assert not finding(secure_role[0]).is_verified


def test_role_probe_with_same_identity_is_rejected(serve_api_app, api_apps):
    _, base = serve_api_app("vulnerable")
    probe = ApiRoleProbe("same-role", f"{base}/graphql", low_user="bob",
                         admin_user="bob", marker_field="data.adminSetFlag.scope",
                         required_marker="admin",
                         query=("mutation SetFlag { adminSetFlag(value: \"on\") "
                                "{ flag scope } }"))
    with pytest.raises(ValueError, match="distinct"):
        run_engine(_config(api_apps, base, roles=[probe]))


# --- JWT / bearer validation ----------------------------------------------

def test_vulnerable_jwt_acceptance_is_verified_with_typed_evidence(serve_api_app,
                                                                  api_apps):
    _, base = serve_api_app("vulnerable")
    _, results, _, _ = run_engine(_config(api_apps, base))
    jwt_results = {result.observations["defect"]: result
                   for result in by_category(results, "jwt")
                   if result.observations.get("check") == "jwt"}
    for defect in ("expired", "not_yet_valid", "alg_none", "wrong_issuer",
                   "wrong_audience"):
        assert jwt_results[defect].status.value == "verified", defect
        assert finding(jwt_results[defect]).is_verified
    for defect in ("invalid_signature", "malformed"):
        assert jwt_results[defect].status.value == "rejected", defect
    expired = jwt_results["expired"]
    oracle = next(evidence for evidence in expired.evidence
                  if evidence.kind == "authn_diff")
    assert oracle.independently_validated and oracle.attestation
    assert oracle.differential["version"] == "authn-v1"
    assert oracle.differential["check"] == "expired"
    assert oracle.differential["token"]["claims"]["exp"] <= \
        oracle.differential["checked_at"]
    assert "Bearer" not in oracle.differential["request"].get("body", "")
    assert CLAIM_ORACLES["jwt"] == {"authn_diff"}


def test_secure_jwt_validation_rejects_every_defect(serve_api_app, api_apps):
    _, base = serve_api_app("secure")
    _, results, _, _ = run_engine(_config(api_apps, base))
    jwt_results = [result for result in by_category(results, "jwt")
                   if result.observations.get("check") == "jwt"]
    assert jwt_results
    assert all(result.status.value == "rejected" for result in jwt_results)
    assert all(not finding(result).is_verified for result in jwt_results)


def test_jwt_mutation_requires_explicit_opt_in(serve_api_app, api_apps):
    _, base = serve_api_app("vulnerable")
    config = _config(api_apps, base, objects=[], roles=[], debug=[])
    config.jwt[0] = type(config.jwt[0])(
        **{**config.jwt[0].__dict__, "allow_token_mutation": False})
    _, results, budget = run_engine(config)[:3]
    jwt_results = [result for result in by_category(results, "jwt")
                   if result.observations.get("check") == "jwt"]
    assert jwt_results
    assert all(result.status.value == "inconclusive" for result in jwt_results)
    assert all("explicit" in result.observations["reason"] for result in jwt_results)
    assert all(result.requests_used == 0 for result in jwt_results)


def test_jwt_without_synthetic_key_cannot_mutate(serve_api_app, api_apps):
    _, base = serve_api_app("vulnerable")
    base_config = _config(api_apps, base, objects=[], roles=[], debug=[])
    probe = type(base_config.jwt[0])(
        **{**base_config.jwt[0].__dict__, "signing_key": "",
           "checks": ("expired",)})
    _, results, _, _ = run_engine(_config(api_apps, base, objects=[], roles=[],
                                          debug=[], jwt=[probe]))
    jwt_result = next(result for result in results
                      if result.observations.get("check") == "jwt")
    assert jwt_result.status.value == "inconclusive"
    assert "signing key" in jwt_result.observations["reason"]


def test_raw_tokens_never_appear_in_results_or_findings(serve_api_app, api_apps):
    _, base = serve_api_app("vulnerable")
    engine, results, _, _ = run_engine(_config(api_apps, base))
    blob = json.dumps([result.to_dict() for result in results], default=str)
    valid_token = api_apps.issue_token("alice")
    assert valid_token not in blob
    assert "pandemonium-lab-hs256-synthetic-key" not in blob
    for result in verified(by_category(results, "jwt")):
        assert result.sensitive_values
        for value in result.sensitive_values:
            assert value not in blob


def test_token_leak_in_captured_traffic_is_inconclusive(serve_api_app, api_apps,
                                                        api_fixtures):
    _, base = serve_api_app("vulnerable")
    config = _config(api_apps, base, jwt=[],
                     traffic=[api_fixtures / "traffic_mobile.har"])
    _, results, _, _ = run_engine(config)
    leaks = [result for result in results
             if result.observations.get("check") == "token_leakage"]
    assert leaks
    assert all(result.status.value == "inconclusive" for result in leaks)
    blob = json.dumps([result.to_dict() for result in results], default=str)
    assert "eyJhbGci" not in blob
    assert all("token_in_" in result.observations["where"] for result in leaks)


# --- debug / development route exposure -----------------------------------

def test_debug_canary_disclosure_is_verified(serve_api_app, api_apps):
    _, base = serve_api_app("vulnerable")
    _, results, _, _ = run_engine(_config(api_apps, base))
    config_result = _object_result(results, "debug-config")
    assert config_result.status.value == "verified"
    oracle = next(evidence for evidence in config_result.evidence
                  if evidence.kind == "debug_exposure")
    assert oracle.independently_validated and oracle.attestation
    assert oracle.differential["mode"] == "canary"
    assert oracle.differential["canary"]["in_request"] is False
    assert api_apps.DEBUG_CANARY in oracle.differential["canary"]["marker"]
    assert finding(config_result).is_verified


def test_debug_configuration_disclosure_redacts_values(serve_api_app, api_apps):
    _, base = serve_api_app("vulnerable")
    _, results, _, _ = run_engine(_config(api_apps, base))
    stack = _object_result(results, "debug-stack")
    assert stack.status.value == "verified"
    oracle = next(evidence for evidence in stack.evidence
                  if evidence.kind == "debug_exposure")
    assert oracle.differential["mode"] == "sensitive_keys"
    assert "DB_PASSWORD" in oracle.differential["sensitive_keys"]
    serialized = json.dumps(stack.to_dict(), default=str)
    assert "lab-db-password-456" not in serialized
    assert "lab-api-token-def456" not in serialized
    assert "<redacted:" in oracle.differential["response"]["excerpt"]
    assert finding(stack).is_verified


def test_harmless_health_route_is_not_a_debug_finding(serve_api_app, api_apps):
    _, base = serve_api_app("vulnerable")
    probe = DebugProbe("health-only", f"{base}/health",
                       control_url=f"{base}/api/login")
    _, results, _, _ = run_engine(_config(api_apps, base, debug=[probe]))
    health = _object_result(results, "health-only")
    assert health.status.value == "rejected"
    assert "no sensitive information" in health.observations["reason"]
    assert not finding(health).is_verified


def test_debug_required_disclosure_must_be_observed(serve_api_app, api_apps):
    _, base = serve_api_app("vulnerable")
    probe = DebugProbe("debug-doc", f"{base}/debug/config",
                       control_url=f"{base}/health",
                       required_disclosures=("api_documentation",))
    _, results, _, _ = run_engine(_config(api_apps, base, debug=[probe]))
    result = _object_result(results, "debug-doc")
    assert result.status.value == "inconclusive"
    assert "required indicator" in result.observations["reason"]
    assert not finding(result).is_verified


def test_secure_profile_has_no_debug_route(serve_api_app, api_apps):
    _, base = serve_api_app("secure")
    _, results, _, _ = run_engine(_config(api_apps, base))
    debug_results = by_category(results, "debug_endpoint")
    assert debug_results
    assert all(result.status.value == "rejected" for result in debug_results)


def test_debug_probe_without_distinct_control_is_inconclusive(serve_api_app, api_apps):
    _, base = serve_api_app("vulnerable")
    probe = DebugProbe("self-control", f"{base}/debug/config",
                       control_url=f"{base}/debug/config")
    _, results, _, _ = run_engine(_config(api_apps, base, debug=[probe]))
    control = _object_result(results, "self-control")
    assert control.status.value == "inconclusive"
    assert "control" in control.observations["reason"]


def test_debug_route_is_discovered_from_supplied_spec(serve_api_app, api_apps,
                                                      api_fixtures):
    _, base = serve_api_app("vulnerable")
    config = _config(api_apps, base, debug=[],
                     openapi=[api_fixtures / "openapi_mobile.json"])
    engine, results, _, _ = run_engine(config)
    routes = {result.endpoint for result in results
              if result.observations.get("check") == "debug"}
    assert f"{base}/debug/config" in routes
    assert f"{base}/health" in routes
    discovered = [result for result in results
                  if result.endpoint == f"{base}/debug/config"]
    assert discovered and discovered[0].status.value == "verified"
    health = [result for result in results if result.endpoint == f"{base}/health"]
    assert health and health[0].status.value == "rejected"
    assert "/debug/config" in [endpoint.path for endpoint in engine.inventory]


# --- GraphQL ---------------------------------------------------------------

def test_configured_graphql_endpoint_is_analyzed_without_traffic(serve_api_app,
                                                                api_apps):
    _, base = serve_api_app("vulnerable")
    config = _config(api_apps, base, objects=[], roles=[], jwt=[], debug=[],
                     introspection=True, graphql_endpoints=["/graphql"])
    _, results, _, _ = run_engine(config)
    introspection = [result for result in results
                     if result.observations.get("check") == "introspection"]
    assert introspection and introspection[0].status.value == "inconclusive"


def test_introspection_is_information_not_a_finding(serve_api_app, api_apps):
    _, base = serve_api_app("vulnerable")
    _, results, _, _ = run_engine(_config(api_apps, base, introspection=True,
                                          introspection_endpoint=f"{base}/graphql"))
    introspection = [result for result in results
                     if result.observations.get("check") == "introspection"]
    assert introspection and introspection[0].status.value == "inconclusive"
    assert introspection[0].observations["introspection"] == "enabled"
    assert not finding(introspection[0]).is_verified


def test_disabled_introspection_is_not_proof_of_security(serve_api_app, api_apps):
    _, base = serve_api_app("secure")
    _, results, _, _ = run_engine(_config(api_apps, base, introspection=True,
                                          introspection_endpoint=f"{base}/graphql"))
    introspection = [result for result in results
                     if result.observations.get("check") == "introspection"]
    assert introspection and introspection[0].status.value == "rejected"
    assert "not proof" in introspection[0].observations["reason"]


def test_malformed_graphql_probe_is_inconclusive_not_verified(serve_api_app,
                                                               api_apps):
    _, base = serve_api_app("vulnerable")
    probe = ApiRoleProbe("malformed", f"{base}/graphql", low_user="bob",
                         admin_user="admin", marker_field="data.adminSetFlag.scope",
                         required_marker="admin", query="")
    _, results, _, _ = run_engine(_config(api_apps, base, objects=[], debug=[],
                                          roles=[probe]))
    malformed = _object_result(results, "malformed")
    assert malformed.status.value == "inconclusive"
    assert not finding(malformed).is_verified


# --- result/finding provenance --------------------------------------------

def test_verified_finding_carries_provenance(serve_api_app, api_apps):
    _, base = serve_api_app("vulnerable")
    _, results, _, _ = run_engine(_config(api_apps, base))
    result = _object_result(results, "path-object")
    data = finding(result)
    assert result.engine == "api"
    assert data.exercise_run_id == EXERCISE_RUN_ID
    assert data.target_asset == ASSET_ID
    assert data.cwe_id == "CWE-639"
    payload = data.to_dict()
    assert payload["exercise_run_id"] == EXERCISE_RUN_ID
    assert payload["verification_state"] == "verified"
    evidence = next(item for item in result.evidence if item.oracle == "authz_diff")
    assert evidence.differential["resource"] == "obj-alice-001"
    assert evidence.attestation_payload["run_id"] == EXERCISE_RUN_ID
    assert evidence.attestation_payload["asset"] == ASSET_ID


def test_budget_exhaustion_stops_active_checks(serve_api_app, api_apps):
    _, base = serve_api_app("vulnerable")
    budget = RequestBudget(max_requests=3, per_target=3)
    _, results, _, _ = run_engine(_config(api_apps, base), budget=budget)
    assert results
    assert budget.used <= 3
    assert any(result.status.value == "inconclusive" for result in results)


def _config(api_apps, base, **overrides):
    return build_config(api_apps, base, **overrides)
