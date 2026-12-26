"""SDCT engine mechanics: baseline-first, counterfactuals, evidence, isolation.

Every assertion runs against the local synthetic booking-workflow fixture (or the
existing access-control fixture). No network, no external target, no real data.

The non-negotiable invariant under test: SDCT only ever reports a *verified*
business-rule violation through the engine's existing differential verifiers and
attestation — a successful HTTP status is never, on its own, treated as proof.
"""
from __future__ import annotations

from pandemonium_red.allowlist import Allowlist
from pandemonium_red.engines import (AccessControlConfig, ApplicationContext,
                                      HttpClient, ObjectProbe, RequestBudget,
                                      SessionManager, TestStatus)
from pandemonium_red.engines.access_control import AccessControlEngine
from pandemonium_red.engines.session import SyntheticAccount

_ACCOUNT_SPECS = [("alice", "alice-lab-pass", "user"),
                  ("bob", "bob-lab-pass", "user"),
                  ("admin", "admin-lab-pass", "operator")]


def _fresh_accounts():
    # Fresh objects per run: ``login()`` caches the cookie/token on the account,
    # so reusing instances across servers would carry a dead session forward.
    return [SyntheticAccount(n, p, r, []) for n, p, r in _ACCOUNT_SPECS]


def _run(base, *, strategy="sdct", sdct=True, scenarios=None, objects=None,
         accounts=None, budget=None, timeout=3.0):
    cfg = AccessControlConfig(
        login_url=base + "/login", sdct=sdct,
        scenarios=scenarios or [], objects=objects or [],
        accounts=accounts if accounts is not None else _fresh_accounts())
    allowlist = Allowlist.from_entries(["127.0.0.1/32"])
    budget = budget or RequestBudget(max_requests=400, per_target=400)
    http = HttpClient(allowlist, budget, timeout=timeout, total_timeout=timeout + 3,
                      follow_redirects=False)
    ctx = ApplicationContext(asset_id="BOOK-01", base_url=base).crawl(http)
    ctx.strategy = strategy
    engine = AccessControlEngine(cfg)
    session = SessionManager()
    results = engine.run(ctx, session, http, budget)
    return results, engine, http, session


def _by_cf(results):
    return {r.observations.get("counterfactual_id"): r
            for r in results if isinstance(r.observations, dict)
            and r.observations.get("strategy") == "sdct"}


# ====================================================================
# Baseline-first (PHASE 4) — the most important behaviour
# ====================================================================

def test_baseline_runs_first_and_reaches_confirmed(serve_booking_app):
    _, base = serve_booking_app("vulnerable")
    _, engine, _, _ = _run(base)
    plan = engine.last_sdct_plan
    assert plan is not None and plan.selected
    assert plan.baseline is not None and plan.baseline.ok
    # the baseline drove the happy path to the confirmed state before any
    # counterfactual was generated (observed_transitions are "from->to (action)").
    confirmed = plan.workflow.confirmed
    assert any(f"->{confirmed}" in t for t in plan.baseline.observed_transitions)


def test_no_counterfactuals_without_a_confirmed_baseline(serve_booking_app):
    # A single account cannot build a control/test scenario, so SDCT must not
    # proceed to counterfactuals; it reports why instead of guessing.
    _, base = serve_booking_app("vulnerable")
    _, engine, _, _ = _run(base, accounts=[SyntheticAccount("alice", "alice-lab-pass", "user", [])])
    plan = engine.last_sdct_plan
    assert plan is not None and not plan.counterfactuals
    assert plan.notes or plan.reason


# ====================================================================
# Counterfactual generation + evidence-based verification (PHASE 5/7)
# ====================================================================

def test_vulnerable_counterfactuals_are_verified_with_differentials(serve_booking_app):
    _, base = serve_booking_app("vulnerable")
    results, engine, _, _ = _run(base)
    cfs = _by_cf(results)
    assert {"cf-workflow-skip", "cf-bola-read", "cf-parameter-price",
            "cf-replay-paid_count"} <= set(cfs)
    for cf_id, result in cfs.items():
        assert result.status == TestStatus.VERIFIED, cf_id
        # proof is a typed authz_diff differential issued by the engine, not a
        # bare status: there is a diff/authz_diff evidence item.
        diffs = [e for e in result.evidence
                 if e.kind == "diff" and e.oracle == "authz_diff"]
        assert diffs, cf_id
        assert diffs[0].independently_validated is True, cf_id


def test_secure_counterfactuals_are_rejected(serve_booking_app):
    _, base = serve_booking_app("secure")
    results, engine, _, _ = _run(base)
    cfs = _by_cf(results)
    assert cfs, "SDCT still constructs and runs the counterfactuals against the secure app"
    for cf_id, result in cfs.items():
        assert result.status == TestStatus.REJECTED, \
            f"{cf_id} must NOT be verified against the hardened app (got {result.status})"


def test_counterfactuals_carry_provenance_and_baseline_reference(serve_booking_app):
    _, base = serve_booking_app("vulnerable")
    results, _, _, _ = _run(base)
    cfs = _by_cf(results)
    for result in cfs.values():
        obs = result.observations
        assert obs["changed_condition"]          # the single condition that changed
        assert obs["baseline_ref"]               # ties back to the baseline scenario
        assert obs["provenance"] in {"documented", "observed", "ai_inferred", "human_approved"}


# ====================================================================
# State isolation + budget (PHASE 6)
# ====================================================================

def test_state_is_reset_between_runs_and_after_the_run(serve_booking_app):
    _, base = serve_booking_app("vulnerable")
    results, engine, http, session = _run(base)
    # every state-changing counterfactual either reset first or was refused;
    # none was skipped silently with a spurious verification.
    for cf in engine.last_sdct_plan.counterfactuals:
        if cf.needs_reset:
            assert engine.last_sdct_plan.workflow.reset_path
    # after the whole run the fixture is back at its seed (bk-alice reserved).
    auth = engine._auth(session, "alice")
    resp = http.request("GET", base + "/bookings/bk-alice", auth=auth)
    assert resp.status == 200 and '"reserved"' in resp.body


def test_tight_budget_blocks_counterfactuals_without_false_positives(serve_booking_app):
    _, base = serve_booking_app("vulnerable")
    # Enough to discover + run the baseline, but below _PER_CF_BUDGET for each
    # variation, so none can be isolated and executed.
    results, engine, _, _ = _run(base, budget=RequestBudget(max_requests=24, per_target=24))
    assert engine.last_sdct_plan.baseline.ok           # baseline still ran first
    cfs = _by_cf(results)
    assert cfs                                          # the variations were generated
    # Every variation that cannot be isolated is reported INCONCLUSIVE, never
    # VERIFIED: budget exhaustion must never be laundered into an exploit claim.
    assert all(r.status == TestStatus.INCONCLUSIVE for r in cfs.values())


# ====================================================================
# Backward compatibility / regression (PHASE 2, 9)
# ====================================================================

def test_auto_strategy_adds_no_sdct_findings_without_a_workflow(serve_access_app, access_apps):
    # Default "auto" against the plain access-control fixture (no workflow spec,
    # no scenarios) must behave exactly as before: traditional probes only, and
    # zero SDCT results — SDCT is never invoked just because endpoints exist.
    _, base = serve_access_app("vulnerable")
    accounts = [SyntheticAccount(n, d["password"], d["role"], list(d["owns"]))
                for n, d in access_apps.ACCOUNTS.items()]
    objects = [ObjectProbe("alice-resource", base + "/resource/{object_id}",
                           "1001", "1002", "alice", "bob")]
    results, engine, _, _ = _run(base, strategy="auto", sdct=False,
                              objects=objects, accounts=accounts)
    assert not _by_cf(results)                       # no SDCT counterfactuals
    assert engine.last_sdct_plan is None or not engine.last_sdct_plan.selected
    assert engine.last_strategy_decision.runs_traditional
    assert any(r.status == TestStatus.VERIFIED for r in results)  # traditional intact


def test_traditional_only_strategy_skips_sdct_on_a_workflow_target(serve_booking_app):
    _, base = serve_booking_app("vulnerable")
    results, engine, _, _ = _run(base, strategy="traditional", sdct=True)
    assert not _by_cf(results)
    assert engine.last_sdct_plan is None or not engine.last_sdct_plan.selected


# ====================================================================
# Privacy: no credential leakage into results (safety constraint)
# ====================================================================

def test_results_do_not_leak_account_passwords(serve_booking_app):
    _, base = serve_booking_app("vulnerable")
    results, engine, _, _ = _run(base)
    secrets = [p for _, p, _ in _ACCOUNT_SPECS]
    blob = repr([(r.status, r.observations, [e.detail for e in r.evidence])
                 for r in results])
    for secret in secrets:
        assert secret not in blob
