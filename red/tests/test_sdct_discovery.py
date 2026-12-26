"""SDCT workflow discovery and scenario construction (local fixtures only).

Discovery must build a workflow WITHOUT a predefined scenario from a served
OpenAPI document, accept an operator-supplied scenario, and — crucially — refuse
to invent a workflow when the evidence is insufficient, reporting the limitation.
"""
from __future__ import annotations

from pandemonium_red.allowlist import Allowlist
from pandemonium_red.engines import (AccessControlConfig, ApplicationContext,
                                      HttpClient, RequestBudget, SessionManager)
from pandemonium_red.engines.access_control import AccessControlEngine
from pandemonium_red.engines.sdct import (PROV_DOCUMENTED, PROV_HUMAN, ScenarioBuilder,
                                          WorkflowDiscovery)
from pandemonium_red.engines.session import SyntheticAccount

ACCOUNTS = [SyntheticAccount("alice", "alice-lab-pass", "user", []),
            SyntheticAccount("bob", "bob-lab-pass", "user", []),
            SyntheticAccount("admin", "admin-lab-pass", "operator", [])]


def _engine(base, extra=None):
    cfg = AccessControlConfig(login_url=base + "/login", sdct=True, accounts=list(ACCOUNTS),
                              **(extra or {}))
    return AccessControlEngine(cfg)


def _http():
    budget = RequestBudget()
    return HttpClient(Allowlist.from_entries(["127.0.0.1/32"]), budget,
                      timeout=5.0, total_timeout=8.0, follow_redirects=False), budget


def _ctx(base):
    http, _ = _http()
    return ApplicationContext(asset_id="BOOK-01", base_url=base).crawl(http)


# -- discovery from a served OpenAPI (documented) -----------------------

def test_discovers_booking_workflow_from_served_openapi(serve_booking_app):
    _, base = serve_booking_app("vulnerable")
    http, _ = _http()
    wf = WorkflowDiscovery(_engine(base), _ctx(base), http).discover()
    assert wf is not None
    assert wf.resource == "booking" and wf.source == "openapi"
    assert wf.provenance == PROV_DOCUMENTED
    assert wf.pending == "reserved" and wf.confirmed == "confirmed"
    actions = {op.action for op in wf.operations}
    assert {"pay", "confirm"} <= actions
    assert wf.state_read and wf.object_read and wf.reset_path


def test_discovery_refuses_to_invent_a_workflow(serve_access_app):
    # the access-control fixture serves no OpenAPI workflow and no scenario:
    # discovery must return None and record why, never fabricate a workflow.
    _, base = serve_access_app("vulnerable")
    http, _ = _http()
    disc = WorkflowDiscovery(_engine(base), _ctx(base), http)
    assert disc.discover() is None
    assert disc.notes and any("no" in n.lower() for n in disc.notes)


# -- discovery from an operator-supplied scenario (human_approved) ------

def test_discovers_from_configured_scenario(serve_booking_app):
    _, base = serve_booking_app("vulnerable")
    scenario = {
        "resource": "booking", "state_field": "state",
        "state_read": "/booking/state", "object_read": "/bookings/{id}",
        "owner_field": "owner", "version_header": "ETag", "reset": "/reset",
        "pending": "reserved", "confirmed": "confirmed",
        "states": ["reserved", "paid", "confirmed"],
        "id_examples": ["bk-alice", "bk-bob"],
        "transitions": [
            {"action": "pay", "method": "POST", "path": "/booking/pay",
             "from": "reserved", "to": "paid"},
            {"action": "confirm", "method": "POST", "path": "/booking/confirm",
             "from": "paid", "to": "confirmed", "conditional": "If-Match"},
        ],
    }
    engine = _engine(base, {"scenarios": [scenario]})
    http, _ = _http()
    wf = WorkflowDiscovery(engine, _ctx(base), http).discover()
    assert wf is not None and wf.source == "config" and wf.provenance == PROV_HUMAN


def test_malformed_scenario_is_skipped_with_a_note(serve_booking_app):
    _, base = serve_booking_app("vulnerable")
    engine = _engine(base, {"scenarios": [{"resource": "x"}]})  # no pending/confirmed/transitions
    http, _ = _http()
    disc = WorkflowDiscovery(engine, _ctx(base), http)
    wf = disc.discover()  # falls through to the served spec
    assert wf is not None and wf.source == "openapi"
    assert any("scenario was ignored" in n for n in disc.notes)


# -- scenario construction ----------------------------------------------

def test_scenario_picks_distinct_actors(serve_booking_app):
    _, base = serve_booking_app("vulnerable")
    engine = _engine(base)
    http, _ = _http()
    wf = WorkflowDiscovery(engine, _ctx(base), http).discover()
    scenario = ScenarioBuilder(engine).build(wf)
    assert scenario is not None
    assert scenario.test_actor != scenario.control_actor
    assert scenario.reference_actor  # an actor that runs the baseline
    assert scenario.invariants  # at least the "reaches confirmed only through transitions"


def test_scenario_needs_two_accounts(serve_booking_app):
    _, base = serve_booking_app("vulnerable")
    cfg = AccessControlConfig(login_url=base + "/login", sdct=True,
                              accounts=[SyntheticAccount("solo", "p", "user", [])])
    engine = AccessControlEngine(cfg)
    http, _ = _http()
    wf = WorkflowDiscovery(engine, _ctx(base), http).discover()
    assert ScenarioBuilder(engine).build(wf) is None
