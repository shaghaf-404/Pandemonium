"""Shared builders for the Engine 4 (M02-05) test modules."""
from pandemonium_red.allowlist import Allowlist
from pandemonium_red.engines import (
    ApiObjectProbe,
    ApiRoleProbe,
    ApplicationContext,
    DebugProbe,
    HttpClient,
    JWTProbe,
    MobileApiConfig,
    MobileApiEngine,
    RequestBudget,
    SessionManager,
    SyntheticAccount,
)
from pandemonium_red.engines.evidence import to_finding

ASSET_ID = "API-01"
EXERCISE_RUN_ID = "run-0001"
GRAPHQL_OBJECT_QUERY = ("query Obj($id: ID!) { objectById(id: $id) "
                        "{ id owner canary } }")


def accounts(module):
    return [SyntheticAccount(name, spec["password"], spec["role"],
                             list(spec["owns"]))
            for name, spec in module.ACCOUNTS.items()]


def objects(module, base):
    return [
        ApiObjectProbe("path-object", f"{base}/api/objects/{{object_id}}",
                       owner="alice", attacker="bob", object_id="obj-alice-001",
                       own_object_id="obj-bob-002", owner_field="object.owner"),
        ApiObjectProbe("query-object", f"{base}/api/profile",
                       owner="bob", attacker="alice", object_id="obj-bob-002",
                       own_object_id="obj-alice-001", owner_field="object.owner",
                       location="query", param="object_id"),
        ApiObjectProbe("json-object", f"{base}/api/objects/get",
                       owner="alice", attacker="bob", object_id="obj-alice-001",
                       own_object_id="obj-bob-002", owner_field="object.owner",
                       location="json", param="object_id", method="POST"),
        ApiObjectProbe("graphql-object", f"{base}/graphql",
                       owner="alice", attacker="bob", object_id="obj-alice-001",
                       own_object_id="obj-bob-002",
                       owner_field="data.objectById.owner", location="graphql",
                       param="id", method="POST", query=GRAPHQL_OBJECT_QUERY),
    ]


def roles(module, base):
    return [ApiRoleProbe(
        "graphql-admin-mutation", f"{base}/graphql", low_user="bob",
        admin_user="admin", marker_field="data.adminSetFlag.scope",
        required_marker="admin",
        query=("mutation SetFlag { adminSetFlag(value: \"on\") "
               "{ flag scope } }"))]


def jwt(module, base):
    return [JWTProbe("object-token", f"{base}/api/objects/obj-alice-001", "alice",
                     protected_field="object.canary",
                     expected_issuer=module.JWT_ISSUER,
                     expected_audience=module.JWT_AUDIENCE,
                     signing_key=module.JWT_SECRET,
                     allow_token_mutation=True)]


def debug(module, base):
    return [
        DebugProbe("debug-config", f"{base}/debug/config",
                   control_url=f"{base}/health", canary=module.DEBUG_CANARY),
        DebugProbe("debug-stack", f"{base}/debug/stack",
                   control_url=f"{base}/health"),
    ]


def build_config(module, base, **overrides):
    values = {
        "base_url": base,
        "login_url": f"{base}/api/login",
        "login_as_json": True,
        "accounts": accounts(module),
        "objects": objects(module, base),
        "roles": roles(module, base),
        "jwt": jwt(module, base),
        "debug": debug(module, base),
        "debug_canary": module.DEBUG_CANARY,
        "control_url": f"{base}/health",
    }
    values.update(overrides)
    return MobileApiConfig(**values)


def run_engine(config, *, allowlist_entries=("127.0.0.1/32",), run_id=EXERCISE_RUN_ID,
               budget=None, asset_id=ASSET_ID):
    allowlist = Allowlist.from_entries(list(allowlist_entries))
    budget = budget or RequestBudget(max_requests=250, per_target=250)
    http = HttpClient(allowlist, budget, timeout=5.0, total_timeout=8.0,
                      follow_redirects=False)
    context = ApplicationContext(
        asset_id=asset_id, base_url=config.base_url or "http://127.0.0.1:8090",
        exercise_run_id=run_id,
        sensitive_names=tuple(getattr(config, "sensitive_fields", ()) or ()),
    ).crawl(http)
    engine = MobileApiEngine(config)
    results = engine.run(context, SessionManager(), http, budget)
    return engine, results, context, budget


def finding(test_result, run_id=EXERCISE_RUN_ID, asset_id=ASSET_ID):
    return to_finding(test_result, exercise_run_id=run_id, asset_id=asset_id)


def by_category(results, category):
    return [result for result in results if result.category.value == category]


def by_check(results, check):
    return [result for result in results
            if result.observations.get("check") == check]


def verified(results):
    return [result for result in results if result.status.value == "verified"]
