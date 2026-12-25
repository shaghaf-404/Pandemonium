"""The Blue console (FastAPI): every Blue stage on one role-based site, with the SOAR
approval queue, case view, Approve / Reject / Roll back and live progress.

The read-only pages for telemetry, detection, triage and results live in
console/pages.py; this module keeps the log-on, the session and every
state-changing route. Roles and what each may do: console/roles.py.

``pandemonium-blue soar serve`` binds to 127.0.0.1 by default. In the lab it
runs on SOAR-01 in the SOC VLAN, which Red cannot reach.

Red controls text that ends up on these pages (URLs, user agents, prompts,
user names), so:

* every value is HTML-escaped on output, and the Content-Security-Policy
  allows scripts only from /static (no inline script), so stored XSS in
  evidence cannot run;
* every POST needs the session's CSRF token and a same-origin Origin header;
  the session cookie is HttpOnly and SameSite=Strict;
* the Approve form carries the parameter hash the analyst saw; the engine
  refuses the approval if the parameters changed since;
* approvals, rejections and rollbacks come only from logged-in analysts, and
  the engine (not the page) enforces two distinct analysts for critical assets.
"""
from __future__ import annotations

import asyncio
import html
import json
import secrets
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response, StreamingResponse

from ..console import labs, layout, pages
from ..console import roles as R
from . import deliver, priority, report
from .auth import Accounts
from .engine import ACTIVE, Soar, SoarError
from .playbooks import select as pb_select

STATIC = Path(__file__).with_name("static")
SESSION_TTL = 8 * 3600
STEPS = [("proposed", "Propose"), ("approved", "Approve"), ("applying", "Apply"), ("verify", "Verify"), ("rollback", "Roll back")]
e = html.escape
TAINT_BADGE = " <span class='badge bad'>tainted</span>"


def create_app(soar: Soar, accounts: Accounts | None = None) -> FastAPI:
    app = FastAPI(title="Pandemonium Blue SOAR", docs_url=None, redoc_url=None, openapi_url=None)
    accounts = accounts or Accounts(soar.cfg.var_dir / "analysts.json")
    sessions: dict[str, dict[str, Any]] = {}
    app.state.soar, app.state.sessions, app.state.accounts = soar, sessions, accounts

    @app.middleware("http")
    async def headers(request: Request, call_next):
        resp = await call_next(request)
        resp.headers["Content-Security-Policy"] = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
                                                   "connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "same-origin"
        resp.headers["Cache-Control"] = "no-store"
        return resp

    # ------------------------------------------------------------------ session helpers

    def who(request: Request) -> dict[str, Any] | None:
        sid = request.cookies.get("soar_session", "")
        s = sessions.get(sid)
        if s and s["expires"] > time.time():
            return s
        sessions.pop(sid, None)
        return None

    async def form(request: Request) -> dict[str, str]:
        body = (await request.body())[:65536].decode("utf-8", "replace")
        return {k: v[0] for k, v in parse_qs(body, keep_blank_values=True).items()}

    def same_origin(request: Request) -> bool:
        # Browsers always send Origin on a POST; "null" (sandboxed frame,
        # file://, opaque redirect) is refused. A client that sends neither
        # Origin nor Referer is not a browser and still needs the CSRF token.
        origin = request.headers.get("origin") or request.headers.get("referer") or ""
        host = request.headers.get("host", "")
        if origin == "null":
            return False
        return not origin or origin.split("//", 1)[-1].split("/", 1)[0] == host

    async def posted(request: Request) -> tuple[dict[str, Any] | None, dict[str, str], Response | None]:
        s = who(request)
        if s is None:
            return None, {}, RedirectResponse("/login", 303)
        f = await form(request)
        if not same_origin(request) or not secrets.compare_digest(f.get("csrf", ""), s["csrf"]):
            return None, f, PlainTextResponse("bad CSRF token or origin", 403)
        return s, f, None

    def page(title: str, body: str, s: dict[str, Any] | None, data_attrs: str = "", active: str = "") -> HTMLResponse:
        return HTMLResponse(layout.frame(title, body, s, active=active, halted=soar.cfg.halted, data_attrs=data_attrs))

    def forbidden(s: dict[str, Any], what: str) -> HTMLResponse:
        soar._audit(s["analyst"], "forbidden", what=what, role=s["role"])
        body = (f"<h1>Not available to your role</h1><p>{e(R.label(s['role']))} accounts cannot {e(what)}. "
                f"Ask an administrator if you need it.</p>")
        resp = page("Not allowed", body, s)
        resp.status_code = 403
        return resp

    def need(request: Request, perm: str = "view_metrics", what: str = "open this page"):
        s = who(request)
        if s is None:
            return None, RedirectResponse("/login", 303)
        if not R.can(s["role"], perm):
            return s, forbidden(s, what)
        return s, None

    # ------------------------------------------------------------------ login

    @app.get("/login", response_class=HTMLResponse)
    def login_form(request: Request, msg: str = ""):
        err = f"<p class='signin-error'>{e(msg)}</p>" if msg else ""
        stages = "".join(f"<li><span>{n}</span>{e(t)}</li>" for n, t in enumerate(
            ("Collect: Wazuh, Suricata, Zeek", "Normalize and label", "Detect: Sigma rules, ML, honeytokens",
             "Triage: local LLM with cited evidence", "Contain: only after an analyst approves", "Verify, roll back, report"), 1))
        body = f"""<div class="signin">
<div class="signin-intro"><span class="eyebrow">Pandemonium cyber range</span><h1>Blue Team SOC console</h1>
<p>One place to watch the whole Blue pipeline, test it by hand and approve containment.</p><ol class="signin-stages">{stages}</ol></div>
<form method="post" action="/login" class="signin-card"><h2>Sign in</h2>{err}
<label>Username<input name="analyst" autocomplete="username" autofocus required></label>
<label>Password<input name="password" type="password" autocomplete="current-password" required></label>
<button class="go">Sign in</button>
<p class="note">No account yet? The first passwords are in <code>var\\soar\\analysts-initial.txt</code>; an administrator adds others under Admin, Accounts.</p></form>
</div>"""
        return page("Sign in", body, None)

    @app.post("/login")
    async def login(request: Request):
        f = await form(request)
        name = f.get("analyst", "").strip().lower()
        if not same_origin(request):
            return PlainTextResponse("bad origin", 403)
        if accounts.locked(name):
            soar._audit(name or "?", "login_locked")
            return RedirectResponse("/login?msg=Too+many+failed+sign-ins%3B+wait+a+minute", 303)
        if not accounts.check(name, f.get("password", "")):   # a disabled account never passes
            soar._audit(name or "?", "login_failed")
            return RedirectResponse("/login?msg=Wrong+name+or+password", 303)
        sid = secrets.token_urlsafe(32)
        sessions[sid] = {"analyst": name, "role": accounts.role(name) or "viewer", "csrf": secrets.token_urlsafe(24),
                         "expires": time.time() + SESSION_TTL}
        soar._audit(name, "login")
        resp = RedirectResponse("/", 303)
        resp.set_cookie("soar_session", sid, httponly=True, samesite="strict", max_age=SESSION_TTL)
        return resp

    @app.post("/logout")
    async def logout(request: Request):
        s, _, err = await posted(request)
        if err:
            return err
        sessions.pop(request.cookies.get("soar_session", ""), None)
        resp = RedirectResponse("/login", 303)
        resp.delete_cookie("soar_session")
        return resp

    # ------------------------------------------------------------------ views

    def badge(state: str) -> str:
        cls = {"contained": "good", "rolled_back": "muted", "rendered": "info", "proposed": "warn", "approved": "warn",
               "applying": "warn", "verify_failed": "bad", "apply_failed": "bad", "refused": "bad", "rejected": "muted",
               "expired": "muted", "rollback_failed": "bad", "applied_unverified": "warn"}.get(state, "info")
        return f"<span class='badge {cls}'>{e(state)}</span>"

    def queue_html() -> str:
        rows = []
        for a in priority.rank_actions(soar.store.actions(states=("proposed", "approved", "applying")), soar.store):
            c = soar.store.case(a["case_id"]) or {}
            votes = [v["analyst"] for v in soar.store.approvals(a["action_id"], "apply") if v["decision"] == "approve"]
            tainted = (c.get("taint") or {}).get("tainted")
            rows.append(f"<tr><td>{e(priority.label(c.get('facts')))}</td>"
                        f"<td><a href='/case/{e(a['case_id'])}'>{e(a['case_id'])}</a>{TAINT_BADGE if tainted else ''}</td>"
                        f"<td>{e(a['playbook'])}</td><td><code>{e(json.dumps(a['params']))}</code></td><td>{e(a['mode'])}</td>"
                        f"<td>{e((c.get('facts') or {}).get('asset_id') or '-')} {e((c.get('facts') or {}).get('asset_criticality') or '')}</td>"
                        f"<td>{len(votes)}/{a['required_approvals']} {e(', '.join(votes))}</td><td>{badge(a['state'])}</td>"
                        f"<td>{e(a['expires_at'][11:19])}</td></tr>")
        active = []
        for a in soar.store.actions(states=ACTIVE):
            active.append(f"<tr><td><a href='/case/{e(a['case_id'])}'>{e(a['case_id'])}</a></td><td>{e(a['playbook'])}</td>"
                          f"<td><code>{e(json.dumps(a['params']))}</code></td><td>{badge(a['state'])}</td>"
                          f"<td>{e((a.get('t_contain') or '')[:19])}</td><td>{e((a.get('ttl_until') or '-')[:19])}</td></tr>")
        sm = soar.summary()
        tiles = "".join(f"<div class='tile'><b>{n}</b><span>{e(k)}</span></div>" for k, n in sorted(sm["by_state"].items()))
        return (f"<div class='tiles'><div class='tile'><b>{sm['cases']}</b><span>cases</span></div>{tiles}</div>"
                f"<h2>Waiting for approval</h2><p class='muted'>Most urgent first: severity x the asset's criticality.</p><table><tr><th>Priority</th><th>Incident</th><th>Playbook</th><th>Parameters</th><th>Mode</th>"
                f"<th>Asset</th><th>Approvals</th><th>State</th><th>Expires (UTC)</th></tr>"
                + ("".join(rows) or "<tr><td colspan=9 class='muted'>Nothing waiting.</td></tr>") + "</table>"
                f"<h2>Containment in place</h2><table><tr><th>Incident</th><th>Playbook</th><th>Parameters</th><th>State</th>"
                f"<th>Contained at</th><th>Lifts at</th></tr>"
                + ("".join(active) or "<tr><td colspan=6 class='muted'>None.</td></tr>") + "</table>")

    @app.get("/queue", response_class=HTMLResponse)
    def queue(request: Request):
        s, redirect = need(request, "view_evidence", "see the approval queue")
        if redirect:
            return redirect
        return page("Approval queue", f"<h1>Approval queue</h1><div id='queue' data-fragment='/fragment/queue'>{queue_html()}</div>",
                    s, active="/queue")

    @app.get("/fragment/queue", response_class=HTMLResponse)
    def queue_fragment(request: Request):
        s = who(request)
        if not s or not R.can(s["role"], "view_evidence"):
            return PlainTextResponse("sign in first", 401)
        return HTMLResponse(queue_html())

    @app.get("/cases", response_class=HTMLResponse)
    def cases(request: Request, env: str = ""):
        s, redirect = need(request, "view_evidence", "see incident cases")
        if redirect:
            return redirect
        rows = []
        for c in priority.rank(soar.store.cases()):
            if env and c["env"] != env:
                continue
            f = c["facts"]
            tri = ((c.get("triage") or {}).get("output") or {})
            rows.append(f"<tr><td>{e(priority.label(f))}</td>"
                        f"<td><a href='/case/{e(c['case_id'])}'>{e(c['case_id'])}</a></td><td>{e(c['env'])}</td>"
                        f"<td>{e(c.get('dataset') or '')}</td><td>{e(f.get('source_ip') or '-')}</td><td>{e(f.get('asset_id') or '-')}</td>"
                        f"<td>{e(', '.join(f.get('mitre_techniques') or []))}</td><td>{e(tri.get('verdict') or '-')}</td>"
                        f"<td>{TAINT_BADGE if (c.get('taint') or {}).get('tainted') else ''}</td><td>{badge(c['status'])}</td></tr>")
        envs = " ".join(f"<a href='/cases?env={k}'>{k}</a>" for k in soar.cfg.environments)
        return page("Cases", f"<h1>Cases</h1><p class='filters'>Environment: <a href='/cases'>all</a> {envs}. Most urgent first.</p><table><tr><th>Priority</th><th>Incident</th><th>Env</th>"
                             f"<th>Source</th><th>Attacker</th><th>Asset</th><th>Techniques</th><th>LLM verdict</th><th>Tainted</th>"
                             f"<th>Status</th></tr>{''.join(rows) or '<tr><td colspan=10 class=muted>No cases yet. Run pandemonium-blue soar ingest datasets or soar drill.</td></tr>'}</table>",
                    s, active="/cases")

    def steps_html(a: dict[str, Any]) -> str:
        order = ["proposed", "approved", "applying", "verify", "rollback"]
        st = a["state"]
        reached = {"proposed": 1, "approved": 2, "applying": 3, "refused": 2, "apply_failed": 3, "rendered": 4,
                   "contained": 4, "applied_unverified": 4, "verify_failed": 4, "rolling_back": 5, "rolled_back": 5,
                   "rollback_failed": 5, "rejected": 1, "expired": 1}.get(st, 1)
        bad = st in ("refused", "apply_failed", "verify_failed", "rollback_failed", "rejected", "expired")
        times = {"proposed": a["created_at"], "approved": a["t_approve"], "applying": a["t_contain"], "verify": a["t_verify"],
                 "rollback": a["t_recover"]}
        out = []
        for i, (key, label) in enumerate(STEPS, 1):
            cls = "done" if i < reached or (i == reached and not bad and st not in ("proposed", "approved", "applying", "rolling_back")) else (
                "fail" if i == reached and bad else ("now" if i == reached else ""))
            if key == "verify" and a["verified"] == 0:      # stays red after a rollback
                cls = "fail"
            out.append(f"<li class='{cls}'><b>{e(label)}</b><small>{e((times.get(key) or '')[11:23])}</small></li>")
        return f"<ol class='steps' data-action='{e(a['action_id'])}'>{''.join(out)}</ol>"

    def action_html(a: dict[str, Any], s: dict[str, Any], case: dict[str, Any]) -> str:
        votes = soar.store.approvals(a["action_id"])
        vrows = "".join(f"<li>{e(v['ts'][11:19])} {e(v['analyst'])}: {e(v['kind'])} {e(v['decision'])} "
                        f"{'(' + e(v['comment']) + ')' if v.get('comment') else ''}</li>" for v in votes)
        book = soar.books[a["playbook"]]
        forms = ""
        csrf = f"<input type='hidden' name='csrf' value='{e(s['csrf'])}'>"
        role = s["role"]
        if a["state"] == "proposed" and R.can(role, "approve"):
            mine = any(v["analyst"] == s["analyst"] for v in votes)
            forms += (f"<form method='post' action='/action/{e(a['action_id'])}/approve' class='inline'>{csrf}"
                      f"<input type='hidden' name='params_hash' value='{e(a['params_hash'])}'>"
                      f"<input name='comment' placeholder='comment (optional)' maxlength='200'>"
                      f"<button class='go' {'disabled' if mine else ''}>Approve {e(a['playbook'])}</button></form>"
                      f"<form method='post' action='/action/{e(a['action_id'])}/reject' class='inline'>{csrf}"
                      f"<input name='reason' placeholder='why (logged as false positive)' required maxlength='200'>"
                      f"<button class='stop'>Reject</button></form>")
            if mine:
                forms += "<p class='muted'>You approved this. A second analyst has to approve it too.</p>"
        elif a["state"] == "proposed":
            forms += f"<p class='muted'>Waiting for a tier 2 analyst, responder or lead to approve.</p>"
        if (a["state"] in ("contained", "applied_unverified", "verify_failed", "rendered", "rollback_failed") and book.rollback_supported
                and R.can(role, "rollback")):
            forms += (f"<form method='post' action='/action/{e(a['action_id'])}/rollback' class='inline'>{csrf}"
                      f"<input name='reason' placeholder='why roll back' required maxlength='200'><button>Roll back</button></form>")
        calls = []
        for o in a["outcomes"]:
            checks = "".join(f"<li class='{'good' if c['passed'] else ('muted' if c['passed'] is None else 'bad')}'>"
                             f"{e(c['check'])}: {e(str(c['detail']))}</li>" for c in o.get("checks", []))
            parts = []
            for c in o.get("calls", []):
                status = "rendered" if not c["sent"] else ("ok" if c["ok"] else "FAILED")
                output = f"<pre>{e(str(c['output'])[:1500])}</pre>" if c.get("output") else ""
                parts.append(f"<details><summary>{e(c['call']['purpose'])} ({status})</summary>"
                             f"<pre>{e(c['call']['rendered'])}</pre>{output}</details>")
            body = "".join(parts)
            calls.append(f"<h4>{e(o['step'])}: {e({True: 'ok', False: 'FAILED', None: 'not executed'}[o['ok']])}</h4>"
                         f"{'<p>' + e(o['note']) + '</p>' if o.get('note') else ''}{body}<ul class='checks'>{checks}</ul>")
        tl = soar.timeline(a, case)
        auto = ""
        if any(str(v["analyst"]).startswith("policy:") for v in votes):
            auto = ("<p class='note'>Contained by policy: Tier 3/4 asset, high detection confidence, no drift or "
                    "tainted evidence (configs/soar/soar.yaml, <code>autonomy</code>). Roll back works as for any action.</p>")
        from ..interop import retest
        try:
            rt = retest.results(soar.store, a["action_id"])
        except Exception:   # an older state database: no retest table yet
            rt = []
        if rt:
            rrows = "".join(f"<tr><td>{e(r['at'][11:19])}</td><td>{e(r['finding_id'])}</td>"
                            f"<td class='{'good' if r['result'] == 'mitigated' else ('bad' if r['result'] == 'still_vulnerable' else 'muted')}'>"
                            f"{e(r['result'])}</td><td>{e(r['method'])}</td><td>{e(str(r.get('detail') or ''))[:200]}</td></tr>"
                            for r in rt)
            auto += ("<h4>Virtual patch: Red's PoC re-run after containment</h4><table class='compact'><tr><th>Time</th>"
                     f"<th>Finding</th><th>Result</th><th>How</th><th>Detail</th></tr>{rrows}</table>")
        return (f"<section class='card action' id='{e(a['action_id'])}'><h3>{e(a['playbook'])} {badge(a['state'])} "
                f"<small>{e(a['action_id'])} | {e(a['mode'])} | {e(a['adapter'])}</small></h3>{steps_html(a)}"
                f"<p>{e(book.title)}. {e(a.get('reason') or '')}</p>"
                f"<p>Parameters <code>{e(json.dumps(a['params']))}</code> hash <code>{e(a['params_hash'])}</code>. "
                f"Needs {a['required_approvals']} approval(s) from different analysts.</p>"
                f"<p class='muted'>Verifies by: {e('; '.join(book.verify))} Rollback: {e(book.rollback.get('note', ''))}</p>"
                f"<ul class='votes'>{vrows}</ul>{auto}{forms}"
                f"<p class='muted'>Approval wait {e(str(tl['approval_wait_sec']))} s, apply {e(str(tl['apply_sec']))} s, "
                f"verify {e(str(tl['verify_sec']))} s, MTTR {e(str(tl['mttr_sec']))} s</p>{''.join(calls)}"
                f"{'<p class=bad>' + e(a['error']) + '</p>' if a.get('error') else ''}</section>")

    @app.get("/case/{case_id}", response_class=HTMLResponse)
    def case_view(request: Request, case_id: str, msg: str = ""):
        s, redirect = need(request, "view_evidence", "open incident cases")
        if redirect:
            return redirect
        c = soar.store.case(case_id)
        if c is None:
            return PlainTextResponse("no such case", 404)
        f, inc = c["facts"], c["incident"]
        tnt = c.get("taint") or {}
        warn = ""
        if tnt.get("tainted"):
            warn = (f"<div class='banner bad'>Evidence talks to the model or analyst ({e(', '.join(tnt['patterns']))}). "
                    f"The LLM triage below is untrusted for this case.</div><ul class='hits'>"
                    + "".join(f"<li><code>{e(h['event_id'])}</code> {e(h['field'])}: <q>{e(h['excerpt'])}</q></li>" for h in tnt["hits"][:8])
                    + "</ul>")
        triage = f"<div id='triage' data-fragment='/fragment/triage/{e(case_id)}'>{triage_html(c, s)}</div>"
        folder = soar.vault.folder(case_id)
        dets = []
        if (folder / "detections.jsonl").exists():
            for line in (folder / "detections.jsonl").read_text(encoding="utf-8").splitlines()[:25]:
                d = json.loads(line)
                dets.append(f"<tr><td>{e(d.get('detection_id', ''))}</td><td>{e(d.get('layer', ''))}</td>"
                            f"<td>{e(d.get('rule_title') or d.get('detector') or '')}</td><td>{e(', '.join(d.get('mitre_techniques') or []))}</td>"
                            f"<td><code>{e(json.dumps(d.get('explanation') or d.get('why') or {})[:220])}</code></td></tr>")
        evs = []
        if (folder / "events.jsonl").exists():
            for line in (folder / "events.jsonl").read_text(encoding="utf-8").splitlines()[:30]:
                ev = json.loads(line)
                evs.append(f"<tr><td><code>{e(ev.get('event_id', ''))}</code></td><td>{e(str(ev.get('timestamp', ''))[:23])}</td>"
                           f"<td>{e(ev.get('sensor', ''))}/{e(ev.get('category', ''))}</td>"
                           f"<td>{e(str((ev.get('source') or {}).get('ip')))} -> {e(str((ev.get('destination') or {}).get('ip')))}:{e(str((ev.get('destination') or {}).get('port')))}</td>"
                           f"<td><code>{e(json.dumps(ev.get('details') or ev.get('message') or ev.get('raw') or '')[:240])}</code></td></tr>")
        acts = "".join(action_html(a, s, c) for a in sorted(soar.store.actions(case_id=case_id), key=lambda x: x["created_at"]))
        env_c = soar.cfg.env(c["env"])
        # only playbooks this environment has a device for; SOAR's own pick for the case comes first
        # every playbook: SOAR's best fit first, then other fits, then the rest; one with no device here is listed but disabled
        cand = [p for p, _ in pb_select(f, env_c)]
        runnable = [p for p in cand if p in env_c.playbook_adapters]
        order = runnable + [p for p in cand if p not in runnable] + sorted(p for p in soar.books if p not in cand)

        def label(p: str) -> str:
            if p not in env_c.playbook_adapters:
                return f"{p} (no device for it in {c['env']})"
            if runnable and p == runnable[0]:
                return f"{p} (best fit)"
            return f"{p} (also fits)" if p in cand else p
        opts = "".join(f"<option value='{e(p)}'{' disabled' if p not in env_c.playbook_adapters else ''}>{e(label(p))}</option>"
                       for p in order if p in soar.books)
        modes = "<option>dry-run</option>" + ("<option>live</option>" if R.can(s["role"], "propose_live") else "")
        propose = (f"<form method='post' action='/case/{e(case_id)}/propose' class='inline card'>"
                   f"<input type='hidden' name='csrf' value='{e(s['csrf'])}'><b>Propose containment</b> "
                   f"<select name='playbook'><option value=''>let SOAR pick (the best fit)</option>{opts}</select> "
                   f"<select name='mode'>{modes}</select> <button>Propose</button></form>") if R.can(s["role"], "propose_dry_run") else ""
        kv = "".join(f"<tr><th>{e(k)}</th><td>{e(str(v))}</td></tr>" for k, v in [
            ("Status", c["status"]), ("Environment", c["env"]), ("Source", c.get("dataset")), ("Attacker", f.get("source_ip")),
            ("Target", f.get("target_ip")), ("Asset", f"{f.get('asset_id')} ({f.get('asset_criticality')}"
                                                             + (", from GRC)" if f.get("criticality_source") == "grc" else ")")),
            ("Priority", priority.label(f)), ("User", f.get("user")),
            ("Process", f.get("process")), ("Techniques", ", ".join(f.get("mitre_techniques") or [])),
            ("Detected", inc.get("t_detect")), ("Summary", inc.get("summary"))])
        grc = next((r for r in reversed(soar.store.audit_rows(case_id=case_id)) if r["event"].startswith("grc_")), None)
        grc_html = f"<p>GRC: {e(grc['event'][4:].replace('_', ' '))} at {e(grc['ts'][:19])} {e(str((grc['data'] or {}).get('detail') or ''))}</p>" if grc else ""
        if R.can(s["role"], "rollback") and not deliver.already_sent(soar, case_id):
            grc_html += (f"<form method='post' action='/case/{e(case_id)}/send-grc' class='inline'>"
                         f"<input type='hidden' name='csrf' value='{e(s['csrf'])}'><button>Send to GRC now</button> "
                         f"<span class='muted'>GRC keeps the first record it gets. A settled case is sent by itself.</span></form>")
        body = (f"<h1>Incident {e(case_id)} {badge(c['status'])}</h1>{'<p class=bad>' + e(msg) + '</p>' if msg else ''}{warn}"
                f"<div class='grid'><table class='kv'>{kv}</table>{triage}</div>{propose}"
                f"<div id='actions' data-fragment='/fragment/case/{e(case_id)}'>{acts}</div>"
                f"<h2>Detections</h2><table><tr><th>Id</th><th>Layer</th><th>Detector</th><th>Technique</th><th>Why</th></tr>{''.join(dets)}</table>"
                f"<h2>Evidence events</h2><table><tr><th>Id</th><th>Time</th><th>Sensor</th><th>Flow</th><th>Details</th></tr>{''.join(evs)}</table>"
                f"<p><a href='/report/{e(case_id)}'>NIST 800-61r3 incident report</a> | vault: <code>{e(str(folder))}</code></p>{grc_html}")
        return page(f"Incident {case_id}", body, s, f"data-case='{e(case_id)}'", active="/cases")

    @app.get("/fragment/case/{case_id}", response_class=HTMLResponse)
    def case_fragment(request: Request, case_id: str):
        s = who(request)
        c = soar.store.case(case_id)
        if not s or not c or not R.can(s["role"], "view_evidence"):
            return PlainTextResponse("", 401)
        return HTMLResponse("".join(action_html(a, s, c) for a in sorted(soar.store.actions(case_id=case_id), key=lambda x: x["created_at"])))

    @app.get("/report/{case_id}", response_class=HTMLResponse)
    def report_view(request: Request, case_id: str):
        s, redirect = need(request, "view_evidence", "read incident reports")
        if redirect:
            return redirect
        if soar.store.case(case_id) is None:
            return PlainTextResponse("no such case", 404)
        return HTMLResponse(report.to_html(report.build(soar, case_id), css_href="/report.css", back=f"/case/{case_id}"))

    @app.get("/report.css")
    def report_css():
        return Response(report.CSS, media_type="text/css")

    @app.get("/audit", response_class=HTMLResponse)
    def audit(request: Request):
        s, redirect = need(request, "view_audit", "read the audit log")
        if redirect:
            return redirect
        chain = soar.store.verify_audit()
        rows = "".join(f"<tr><td>{r['seq']}</td><td>{e(r['ts'])}</td><td>{e(r['actor'])}</td><td>{e(r['event'])}</td>"
                       f"<td>{e(r.get('case_id') or '')}</td><td><code>{e(json.dumps(r['data'])[:200])}</code></td>"
                       f"<td><code>{e(r['hash'][:12])}</code></td></tr>" for r in reversed(soar.store.audit_rows()[-300:]))
        state = f"<span class='badge {'good' if chain['ok'] else 'bad'}'>{'chain intact' if chain['ok'] else 'CHAIN BROKEN at ' + str(chain.get('broken_at'))}</span>"
        halt = ""
        act = "resume" if soar.cfg.halted else "halt"
        if R.can(s["role"], act):
            halt = (f"<form method='post' action='/{act}' class='inline'><input type='hidden' name='csrf' value='{e(s['csrf'])}'>"
                    f"<button class='{'go' if act == 'resume' else 'stop'}'>{'Resume containment' if act == 'resume' else 'Kill switch: stop all containment'}</button></form>")
        return page("Audit", f"<h1>Audit log {state}</h1><p>{chain['rows']} rows, head <code>{e(str(chain.get('head', ''))[:16])}</code></p>{halt}"
                             f"<table><tr><th>#</th><th>When</th><th>Who</th><th>Event</th><th>Case</th><th>Data</th><th>Hash</th></tr>{rows}</table>", s, active="/audit")

    # ------------------------------------------------------------------ actions

    def run_bg(action_id: str) -> None:
        threading.Thread(target=lambda: _safe(soar.execute, action_id), daemon=True).start()

    triage_jobs: dict[str, str] = {}

    def triage_html(c: dict[str, Any], s: dict[str, Any]) -> str:
        case_id = c["case_id"]
        tnt = c.get("taint") or {}
        tri = (c.get("triage") or {}).get("output") or {}
        if tri:
            pb = tri.get("playbook") or {}
            if pb.get("source") == "soar_rules":
                suggest = (f"<p>Playbook <b>{e(str(pb.get('name')))}</b>, picked by SOAR's rules: {e(str(pb.get('reason') or ''))}."
                           + (f" <small>(the AI alone said {e(str(tri.get('ai_playbook')))})</small>"
                              if tri.get("ai_playbook") and tri.get("ai_playbook") != pb.get("name") else "") + "</p>")
            else:
                suggest = f"<p>The AI suggests <b>{e(str(pb.get('name')))}</b>.</p>"
            return (f"<div class='card {'untrusted' if tnt.get('tainted') else ''}'><h3>LLM triage <span class='badge info'>ai_inferred, advisory</span></h3>"
                    + "".join(f"<p>{e(x.get('claim', ''))} <small>{e(', '.join(x.get('evidence') or []))}</small></p>" for x in tri.get("summary") or [])
                    + f"<p>Verdict <b>{e(str(tri.get('verdict')))}</b>, confidence {e(str(tri.get('confidence')))}, technique "
                      f"{e(str((tri.get('technique') or {}).get('id')))}.</p>{suggest}"
                    + ("<p><b>Recommended next steps</b></p><ol class='steps'>"
                       + "".join(f"<li>{e(str(x))}</li>" for x in tri.get("next_steps") or []) + "</ol>"
                       if tri.get("next_steps") else "")
                    +
                    "<p class='muted'>Advice only: it cannot approve, reject or close anything.</p></div>")
        job = triage_jobs.get(case_id)
        if job == "running":
            return ("<div data-running='1'><p class='muted'>No AI advice for this incident yet.</p>"
                    "<p class='muted'><span class='spin'></span> The AI is reading the evidence now. "
                    "The advice appears here by itself when it is ready, usually within a minute or two.</p></div>")
        ask = ""
        if R.can(s["role"], "propose_dry_run"):
            ask = (f"<form method='post' action='/case/{e(case_id)}/triage' class='inline'>"
                   f"<input type='hidden' name='csrf' value='{e(s['csrf'])}'><button>Ask the AI for advice</button></form>"
                   "<p class='muted'>The local AI reads the evidence and suggests a verdict and a playbook. "
                   "The advice appears here by itself when it is ready.</p>")
        if job:
            ask = f"<p class='bad'>{e(job)}</p>" + ask
        return f"<div><p class='muted'>No AI advice for this incident yet.</p>{ask}</div>"

    @app.get("/fragment/triage/{case_id}", response_class=HTMLResponse)
    def triage_fragment(request: Request, case_id: str):
        s = who(request)
        c = soar.store.case(case_id)
        if not s or not c or not R.can(s["role"], "view_evidence"):
            return PlainTextResponse("", 401)
        return HTMLResponse(triage_html(c, s))

    def _vault_lines(case_id: str, prefix: str) -> list[dict[str, Any]]:
        out = []
        for path in sorted(soar.vault.folder(case_id).glob(f"{prefix}*.jsonl")):
            out.extend(json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip())
        return out

    def _triage_job(case_id: str, analyst: str) -> None:
        from . import watch
        try:
            fn = watch.llm_triage()
            if fn is None:
                triage_jobs[case_id] = ("The local AI is not running. Start it with `pandemonium-blue console llm` "
                                        "(or run-blue with the full, demo, soc or local profile), then ask again.")
                soar._audit(f"soar:triage/{analyst}", "triage_failed", case_id, reason="llm_unavailable")
                return
            c = soar.store.case(case_id)
            if c.get("triage"):         # the watcher got there first
                triage_jobs.pop(case_id, None)
                return
            rec = fn(c["incident"], _vault_lines(case_id, "detections"), _vault_lines(case_id, "events"),
                     **watch.playbook_options(c["facts"], soar.cfg.env(c["env"])))
            if not (soar.store.case(case_id) or {}).get("triage"):
                soar.set_triage(case_id, rec, actor=f"soar:triage/{analyst}")
            triage_jobs.pop(case_id, None)
        except Exception as exc:     # advice only: a failure is shown, never raised
            triage_jobs[case_id] = f"The AI could not finish: {type(exc).__name__}: {str(exc)[:200]}"
            soar._audit(f"soar:triage/{analyst}", "triage_failed", case_id, reason=type(exc).__name__)

    @app.post("/case/{case_id}/triage")
    async def ask_triage(request: Request, case_id: str):
        s, f, err = await posted(request)
        if err:
            return err
        if not R.can(s["role"], "propose_dry_run"):
            return forbidden(s, "ask the AI for advice")
        c = soar.store.case(case_id)
        if c is None:
            return PlainTextResponse("unknown case", 404)
        if not c.get("triage") and triage_jobs.get(case_id) != "running":
            triage_jobs[case_id] = "running"
            soar._audit(s["analyst"], "triage_requested", case_id)
            threading.Thread(target=_triage_job, args=(case_id, s["analyst"]), daemon=True).start()
        return RedirectResponse(f"/case/{case_id}", 303)

    @app.post("/case/{case_id}/propose")
    async def propose(request: Request, case_id: str):
        s, f, err = await posted(request)
        if err:
            return err
        if not R.can(s["role"], "propose_live" if f.get("mode") == "live" else "propose_dry_run"):
            return forbidden(s, f"propose {f.get('mode') or 'dry-run'} containment")
        try:
            soar.propose(case_id, f.get("playbook") or None, mode=f.get("mode") or None, actor=f"soar:proposer/{s['analyst']}")
            return RedirectResponse(f"/case/{case_id}", 303)
        except SoarError as exc:
            return RedirectResponse(f"/case/{case_id}?msg={_q(str(exc))}", 303)

    @app.post("/action/{action_id}/approve")
    async def approve(request: Request, action_id: str):
        s, f, err = await posted(request)
        if err:
            return err
        if not R.can(s["role"], "approve"):
            return forbidden(s, "approve containment")
        a = soar.store.action(action_id)
        if a is None:
            return PlainTextResponse("no such action", 404)
        try:
            a = soar.approve(action_id, s["analyst"], f.get("params_hash", ""), f.get("comment", ""), execute=False)
            if a["state"] == "approved":
                run_bg(action_id)
        except SoarError as exc:
            return RedirectResponse(f"/case/{a['case_id']}?msg={_q(str(exc))}", 303)
        return RedirectResponse(f"/case/{a['case_id']}#{action_id}", 303)

    @app.post("/action/{action_id}/reject")
    async def reject(request: Request, action_id: str):
        s, f, err = await posted(request)
        if err:
            return err
        if not R.can(s["role"], "reject"):
            return forbidden(s, "reject proposals")
        a = soar.store.action(action_id)
        if a is None:
            return PlainTextResponse("no such action", 404)
        try:
            soar.reject(action_id, s["analyst"], f.get("reason", "")[:200] or "rejected")
        except SoarError as exc:
            return RedirectResponse(f"/case/{a['case_id']}?msg={_q(str(exc))}", 303)
        return RedirectResponse(f"/case/{a['case_id']}", 303)

    @app.post("/action/{action_id}/rollback")
    async def rollback(request: Request, action_id: str):
        s, f, err = await posted(request)
        if err:
            return err
        if not R.can(s["role"], "rollback"):
            return forbidden(s, "roll back containment")
        a = soar.store.action(action_id)
        if a is None:
            return PlainTextResponse("no such action", 404)

        def go():
            _safe(soar.rollback, action_id, s["analyst"], f.get("reason", "")[:200])
        threading.Thread(target=go, daemon=True).start()
        return RedirectResponse(f"/case/{a['case_id']}#{action_id}", 303)

    @app.post("/case/{case_id}/send-grc")
    async def send_grc(request: Request, case_id: str):
        s, _, err = await posted(request)
        if err:
            return err
        if not R.can(s["role"], "rollback"):
            return forbidden(s, "send incidents to GRC")
        if soar.store.case(case_id) is None:
            return PlainTextResponse("no such case", 404)
        soar._audit(s["analyst"], "send_to_grc", case_id)
        threading.Thread(target=lambda: _safe(deliver.send, soar, case_id), daemon=True).start()
        return RedirectResponse(f"/case/{case_id}", 303)

    @app.post("/halt")
    async def halt(request: Request):
        s, _, err = await posted(request)
        if err:
            return err
        if not R.can(s["role"], "halt"):
            return forbidden(s, "use the kill switch")
        soar.cfg.kill_switch_file.parent.mkdir(parents=True, exist_ok=True)
        soar.cfg.kill_switch_file.write_text(f"halted by {s['analyst']}\n", encoding="utf-8")
        soar._audit(s["analyst"], "kill_switch_on")
        return RedirectResponse("/audit", 303)

    @app.post("/resume")
    async def resume(request: Request):
        s, _, err = await posted(request)
        if err:
            return err
        if not R.can(s["role"], "resume"):
            return forbidden(s, "resume containment after a halt")
        soar.cfg.kill_switch_file.unlink(missing_ok=True)
        soar._audit(s["analyst"], "kill_switch_off")
        return RedirectResponse("/audit", 303)

    # ------------------------------------------------------------------ API + live stream

    @app.get("/api/summary")
    def api_summary(request: Request):
        if not who(request):
            return JSONResponse({"error": "sign in first"}, 401)
        return soar.summary()

    @app.get("/api/action/{action_id}")
    def api_action(request: Request, action_id: str):
        s = who(request)
        if not s or not R.can(s["role"], "view_evidence"):
            return JSONResponse({"error": "sign in first"}, 401)
        a = soar.store.action(action_id)
        return JSONResponse(a if a else {"error": "no such action"}, 200 if a else 404)

    @app.get("/api/events")
    async def events(request: Request, since: int = -1):
        s = who(request)
        if not s or not (R.can(s["role"], "view_evidence") or R.can(s["role"], "view_audit")):
            return JSONResponse({"error": "sign in first"}, 401)
        # a new page starts with the last few events so the feed is never blank
        start = max(0, soar.store.audit_head()["seq"] - 15) if since < 0 else since

        async def stream():
            last = start
            yield "retry: 2000\n\n"
            while not await request.is_disconnected():
                for r in soar.store.audit_rows(since=last):
                    last = r["seq"]
                    msg = {"seq": r["seq"], "ts": r["ts"], "actor": r["actor"], "event": r["event"],
                           "case_id": r.get("case_id"), "action_id": r.get("action_id")}
                    yield f"id: {r['seq']}\ndata: {json.dumps(msg)}\n\n"
                await asyncio.sleep(0.7)
        return StreamingResponse(stream(), media_type="text/event-stream")

    ctx = pages.Ctx(soar=soar, accounts=accounts, sessions=sessions, who=who, need=need, posted=posted,
                    page=page, forbidden=forbidden)
    pages.register(app, ctx)
    labs.register(app, ctx)

    @app.get("/static/{name}")
    def static(name: str):
        if name not in ("app.css", "app.js"):
            return PlainTextResponse("not found", 404)
        kind = "text/css" if name.endswith(".css") else "application/javascript"
        return Response((STATIC / name).read_text(encoding="utf-8"), media_type=kind)

    return app


def _q(text: str) -> str:
    from urllib.parse import quote_plus
    return quote_plus(text[:200])


def _safe(fn, *args) -> None:
    try:
        fn(*args)
    except Exception as exc:   # surfaced through the audit log and the action's state
        print(f"soar background step failed: {exc}")
