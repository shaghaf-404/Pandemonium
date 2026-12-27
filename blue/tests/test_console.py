"""The Blue console: roles, what each role may see and do, account admin, and every page rendering."""
from __future__ import annotations

import re

import pytest

from pandemonium_blue.console import health, mlbank, roles
from pandemonium_blue.soar import abuse
from pandemonium_blue.soar.auth import Accounts

fastapi = pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from pandemonium_blue.soar.web import create_app  # noqa: E402

BASE = "http://127.0.0.1:8765"
ORIGIN = {"Origin": BASE}
PW = "console-test-pass-1"
EXT = {"source_ip": "203.0.113.10", "asset_id": "WEB-01", "asset_criticality": "high", "mitre_techniques": ["T1190"]}
PAGES = ["/", "/health", "/telemetry", "/incidents", "/rules", "/ml", "/deception", "/redcheck", "/triage", "/queue", "/cases",
         "/playbooks", "/vault", "/reports", "/soar-results", "/audit", "/admin/accounts",
         "/outcomes", "/lab/rules", "/lab/ml", "/lab/soar"]


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("FORTIGATE_TOKEN", "test-token-not-real")
    monkeypatch.setattr(health, "check_all", lambda force=False: [])   # no Docker or Ollama in unit tests
    monkeypatch.setattr(mlbank, "BANK", tmp_path / "no-bank.npz")        # the ML lab shows how to build its flows
    s, _ = abuse._soar(tmp_path)
    acc = Accounts(tmp_path / "accounts.json")
    for name in roles.ROLES:
        acc.add(f"u-{name}", PW, name)
    return s, acc, create_app(s, acc)


def logon(app, name: str) -> TestClient:
    c = TestClient(app, base_url=BASE)
    r = c.post("/login", data={"analyst": name, "password": PW}, headers=ORIGIN, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/", r.headers.get("location")
    return c


def csrf(c: TestClient, page: str = "/") -> str:
    return re.search(r"name='csrf' value='([^']+)'", c.get(page).text).group(1)


def test_role_matrix_separates_duties():
    assert roles.can("tier2", "approve") and roles.can("lead", "resume")
    assert not roles.can("tier1", "approve") and roles.can("tier1", "propose_dry_run") and not roles.can("tier1", "propose_live")
    assert not roles.can("viewer", "view_evidence")
    assert roles.can("admin", "manage_accounts") and not any(roles.can("admin", p) for p in ("approve", "propose_dry_run", "rollback"))
    assert roles.normalize("analyst") == "tier2"   # accounts made before the console


@pytest.mark.parametrize("role", roles.ROLES)
def test_every_page_answers_for_every_role(env, role):
    s, acc, app = env
    c = logon(app, f"u-{role}")
    for page in PAGES:
        r = c.get(page)
        perm = {"/incidents": "view_evidence", "/queue": "view_evidence", "/cases": "view_evidence", "/vault": "view_evidence",
                "/reports": "view_evidence", "/audit": "view_audit", "/admin/accounts": "manage_accounts",
                "/lab/soar": "propose_dry_run"}.get(page, "view_metrics")
        assert r.status_code == (200 if roles.can(role, perm) else 403), (role, page, r.status_code)
        assert "Content-Security-Policy" in r.headers
        assert "<script>" not in r.text and " style=" not in r.text   # the CSP allows neither


def test_nav_shows_only_what_the_role_may_open(env):
    _, _, app = env
    page = logon(app, "u-viewer").get("/").text
    assert "/rules" in page and "/cases" not in page and "/admin/accounts" not in page


def test_tier1_and_admin_cannot_approve_but_tier2_can(env):
    s, _, app = env
    a = s.propose(abuse._case(s, EXT, "lab"), "block_ip_edge")
    url = f"/action/{a['action_id']}/approve"
    for who in ("u-tier1", "u-admin", "u-viewer"):
        c = logon(app, who)
        r = c.post(url, data={"csrf": csrf(c), "params_hash": a["params_hash"]}, headers=ORIGIN, follow_redirects=False)
        assert r.status_code == 403 and s.store.action(a["action_id"])["state"] == "proposed", who
    c = logon(app, "u-tier2")
    c.post(url, data={"csrf": csrf(c), "params_hash": a["params_hash"]}, headers=ORIGIN, follow_redirects=False)
    assert s.store.approvals(a["action_id"], "apply")[0]["analyst"] == "u-tier2"
    assert any(r["event"] == "forbidden" for r in s.store.audit_rows())


def test_tier1_may_propose_dry_run_only(env):
    s, _, app = env
    cid = abuse._case(s, EXT, "lab")
    c = logon(app, "u-tier1")
    tok = csrf(c, f"/case/{cid}")
    assert "<option>live</option>" not in c.get(f"/case/{cid}").text
    r = c.post(f"/case/{cid}/propose", data={"csrf": tok, "playbook": "block_ip_edge", "mode": "live"}, headers=ORIGIN,
               follow_redirects=False)
    assert r.status_code == 403 and not s.store.actions(case_id=cid)
    c.post(f"/case/{cid}/propose", data={"csrf": tok, "playbook": "block_ip_edge", "mode": "dry-run"}, headers=ORIGIN)
    assert [a["mode"] for a in s.store.actions(case_id=cid)] == ["dry-run"]


def test_kill_switch_responder_halts_only_lead_resumes(env):
    s, _, app = env
    c = logon(app, "u-responder")
    c.post("/halt", data={"csrf": csrf(c)}, headers=ORIGIN)
    assert s.cfg.halted
    assert c.post("/resume", data={"csrf": csrf(c)}, headers=ORIGIN).status_code == 403 and s.cfg.halted
    c = logon(app, "u-lead")
    c.post("/resume", data={"csrf": csrf(c)}, headers=ORIGIN)
    assert not s.cfg.halted


def test_admin_manages_accounts_and_sessions_follow(env):
    s, acc, app = env
    admin = logon(app, "u-admin")
    page = admin.post("/admin/accounts/add", data={"csrf": csrf(admin), "name": "newbie", "role": "tier1"}, headers=ORIGIN).text
    pw = re.search(r"class='secret'>([^<]+)<", page).group(1)
    assert acc.role("newbie") == "tier1" and acc.check("newbie", pw)
    victim = logon(app, "u-tier2")
    admin.post("/admin/accounts/u-tier2/disable", data={"csrf": csrf(admin)}, headers=ORIGIN)
    assert victim.get("/cases", follow_redirects=False).status_code == 303   # session dropped
    r = TestClient(app, base_url=BASE).post("/login", data={"analyst": "u-tier2", "password": PW}, headers=ORIGIN,
                                            follow_redirects=False)
    assert "Wrong" in r.headers["location"]
    page = admin.post("/admin/accounts/u-admin/role", data={"csrf": csrf(admin), "role": "viewer"}, headers=ORIGIN).text
    assert "no active admin" in page and acc.role("u-admin") == "admin"
    lead = logon(app, "u-lead")
    assert lead.post("/admin/accounts/add", data={"csrf": csrf(lead), "name": "x2", "role": "admin"}, headers=ORIGIN).status_code == 403
    assert "x2" not in acc.names()


def test_last_admin_cannot_be_removed(tmp_path):
    acc = Accounts(tmp_path / "a.json")
    acc.add("root", PW, "admin")
    acc.add("ops", PW, "lead")
    with pytest.raises(ValueError):
        acc.remove("root")
    with pytest.raises(ValueError):
        acc.set_disabled("root", True)
    acc.set_role("ops", "admin")
    acc.remove("root")
    assert acc.records() == [{"name": "ops", "role": "admin", "disabled": False}]


def test_health_probe_is_public_and_says_nothing_else(env):
    _, _, app = env
    r = TestClient(app, base_url=BASE).get("/healthz")
    assert r.json() == {"ok": True, "service": "blue-console"}
    assert TestClient(app, base_url=BASE).get("/api/health").status_code == 401


def test_figures_are_whitelisted(env):
    _, _, app = env
    c = logon(app, "u-viewer")
    assert c.get("/figure/..%2F..%2Fsoar.db").status_code == 404
    assert c.get("/figure/analysts.json").status_code == 404
    assert TestClient(app, base_url=BASE).get("/figure/x.png").status_code == 401


def test_rule_lab_runs_a_shipped_case_and_your_own_events(env):
    _, _, app = env
    c = logon(app, "u-viewer")
    page = c.get("/lab/rules").text
    preset = re.search(r"<option value='(web_sqli:positive:\d+)' selected>", page).group(1)
    case = "name: mine\nevent:\n  category: http\n  details:\n    method: GET\n    url: /item?id=1 union select 1,2\n"
    r = c.post("/lab/rules", data={"csrf": csrf(c, "/lab/rules"), "preset": preset, "case": case}, headers=ORIGIN)
    assert r.status_code == 200 and "as expected" in r.text and "T1190" in r.text
    quiet = c.post("/lab/rules", data={"csrf": csrf(c, "/lab/rules"), "case": "event: {category: http, details: {url: /index.html}}"},
                   headers=ORIGIN)
    assert "No rule fired" in quiet.text
    bad = c.post("/lab/rules", data={"csrf": csrf(c, "/lab/rules"), "case": "repeat: 999999\nevent: {}"}, headers=ORIGIN)
    assert "at most" in bad.text


def test_ml_lab_says_how_to_build_its_flows(env):
    _, _, app = env
    r = logon(app, "u-viewer").get("/lab/ml")
    assert r.status_code == 200 and "console samples" in r.text
    assert mlbank.outcome(1, True) == "caught" and mlbank.outcome(1, False) == "missed"
    assert mlbank.outcome(0, True) == "false alarm" and mlbank.family("Fuzzers: SMB") == "Fuzzers"


def test_containment_lab_refuses_tricks_and_renders_without_sending(env):
    s, _, app = env
    c = logon(app, "u-tier1")
    tok = csrf(c, "/lab/soar")
    r = c.post("/lab/soar", data={"csrf": tok, "env": "lab", "pb": "block_ip_edge", "p_ip": "0.0.0.0/0"}, headers=ORIGIN)
    assert "Refused" in r.text
    r = c.post("/lab/soar", data={"csrf": tok, "env": "lab", "pb": "disable_ad_account", "p_user": "administrator"}, headers=ORIGIN)
    assert "Refused" in r.text
    r = c.post("/lab/soar", data={"csrf": tok, "env": "docker", "pb": "block_ip_edge", "p_ip": "172.30.98.66"}, headers=ORIGIN)
    assert "Allowed" in r.text and "iptables" in r.text and "Roll back" in r.text
    assert not s.store.actions()   # the lab never creates an action
    events = [a["event"] for a in s.store.audit_rows()]
    assert "lab_refused" in events and "lab_rendered" in events
    # tier 1 may not raise a live case; tier 2 may, and cannot approve its own
    r = c.post("/lab/soar/raise", data={"csrf": tok, "env": "docker", "pb": "block_ip_edge", "p_ip": "172.30.98.66"}, headers=ORIGIN)
    assert r.status_code == 403
    c2 = logon(app, "u-tier2")
    r = c2.post("/lab/soar/raise", data={"csrf": csrf(c2, "/lab/soar"), "env": "docker", "pb": "block_ip_edge", "p_ip": "172.30.98.66"},
                headers=ORIGIN, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/case/man-")
    (a,) = s.store.actions()
    assert a["mode"] == "live" and a["env"] == "docker" and a["proposed_by"] == "u-tier2" and a["state"] == "proposed"


def test_ai_advice_card_updates_in_place(env, monkeypatch):
    """Asking the AI starts a background job; the card fragment shows it running, then the advice, with no reload."""
    import threading

    from pandemonium_blue.soar import watch
    s, _, app = env
    cid = abuse._case(s, EXT, "lab")
    gate = threading.Event()

    def fake(inc, dets, events, **kw):
        gate.wait(5)
        return {"model": "test", "status": "accepted", "provenance": "ai_inferred",
                "output": {"summary": [{"claim": "Password guessing from one address.", "evidence": []}],
                           "verdict": "malicious", "confidence": "high", "technique": {"id": "T1110"},
                           "playbook": {"name": "disable_ad_account"}}}
    monkeypatch.setattr(watch, "llm_triage", lambda model=None: fake)
    c = logon(app, "u-tier1")
    page = c.get(f"/case/{cid}").text
    assert f"data-fragment='/fragment/triage/{cid}'" in page and "Ask the AI for advice" in page
    c.post(f"/case/{cid}/triage", data={"csrf": csrf(c, f"/case/{cid}")}, headers=ORIGIN, follow_redirects=False)
    assert "data-running" in c.get(f"/fragment/triage/{cid}").text
    gate.set()
    for _ in range(50):
        if s.store.case(cid).get("triage"):
            break
        threading.Event().wait(0.1)
    frag = c.get(f"/fragment/triage/{cid}").text
    assert "Password guessing" in frag and "data-running" not in frag
    assert TestClient(app, base_url=BASE).get(f"/fragment/triage/{cid}").status_code == 401


def test_live_triage_uses_short_labels_and_maps_them_back():
    from pandemonium_blue.soar.watch import alias_bundle, unalias
    bundle = {"incident": {"incident_id": "inc-1"},
              "detections": [{"detection_id": "det-aaaa", "event_ids": ["evt-bbbb"]}],
              "events": [{"event_id": "evt-bbbb", "note": "det-aaaa stays as text"}]}
    short, back = alias_bundle(bundle)
    assert short["detections"][0] == {"detection_id": "D1", "event_ids": ["E1"]}
    assert short["events"][0]["event_id"] == "E1" and bundle["events"][0]["event_id"] == "evt-bbbb"
    out = unalias({"summary": [{"claim": "D1 means x", "evidence": ["D1", "E1"]}]}, back)
    assert out["summary"][0] == {"claim": "D1 means x", "evidence": ["det-aaaa", "evt-bbbb"]}


def test_ai_may_only_pick_playbooks_soar_allows():
    from pandemonium_blue.triage.prompt import output_schema
    names = output_schema(playbooks=["disable_ad_account", "block_ip_edge"])["properties"]["playbook"]["properties"]["name"]["enum"]
    assert set(names) == {"disable_ad_account", "block_ip_edge", "none"}
    assert "kill_process_isolate_endpoint" in output_schema()["properties"]["playbook"]["properties"]["name"]["enum"]


def test_soar_rules_settle_the_playbook_not_the_model():
    from pandemonium_blue.soar.watch import settle_playbook
    opts = {"disable_ad_account": "credential abuse with account alice"}
    out = settle_playbook({"verdict": "malicious", "playbook": {"name": "none", "evidence": ["det-1"]}}, opts)
    assert out["playbook"]["name"] == "disable_ad_account" and out["playbook"]["source"] == "soar_rules"
    assert out["ai_playbook"] == "none" and out["playbook"]["evidence"] == ["det-1"]
    benign = settle_playbook({"verdict": "benign", "playbook": {"name": "disable_ad_account"}}, opts)
    assert benign["playbook"]["name"] == "none"


def test_propose_lists_every_playbook_with_the_best_fit_first(env):
    s, _, app = env
    cid = abuse._case(s, EXT, "lab")
    page = logon(app, "u-tier1").get(f"/case/{cid}").text
    sel = page[page.index("name='playbook'"):page.index("</select>", page.index("name='playbook'"))]
    for book in s.books:
        assert f"value='{book}'" in sel
    labels = re.findall(r"<option[^>]*>([^<]*)</option>", sel)
    assert labels[0].startswith("let SOAR pick") and labels[1].endswith("(best fit)")


def test_overview_does_not_call_step_5_unstarted_inside_docker(env, monkeypatch):
    """The containers can't see the containment lab, so they say nothing about its state."""
    def step5(page: str) -> str:
        return page.split("Approve and contain", 1)[1].split("</li>", 1)[0]
    _, _, app = env
    c = logon(app, "u-tier2")
    monkeypatch.delenv("BLUE_IN_DOCKER", raising=False)
    assert "class='badge" in step5(c.get("/").text)
    monkeypatch.setenv("BLUE_IN_DOCKER", "1")
    assert "class='badge" not in step5(c.get("/").text)
