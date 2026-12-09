"""Outcomes and the three test labs.

* ``/outcomes``: what each layer caught, missed, flagged by mistake and let
  through, what SOAR contained, and what the guards refused.
* ``/lab/rules``: run any rule test case, or events you write, through all
  Sigma rules and see which fire.
* ``/lab/ml``: real held-out test flows scored live by the three models;
  change feature values and score again.
* ``/lab/soar``: try a playbook against any target; see whether the guards
  allow it, how many approvals it needs, and the exact commands it would
  send. Always dry run: nothing reaches a device.

Every number comes from files the pipeline wrote or from running Blue's own
code on the spot.
"""
from __future__ import annotations

import json
import math
import threading
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, PlainTextResponse

from . import data as D
from . import mlbank
from . import roles as R
from .layout import bar, e, fmt, missing, pct, section, stat, stats, table

MAX_EVENTS = 5000
MAX_CASE_BYTES = 20_000

_rules_lock = threading.Lock()
_rules_cache: dict[str, Any] = {}


def _ruleset():
    from ..detect.ruletest import SIGMA_DIR
    from ..detect.sigma import RuleSet
    stamp = max((p.stat().st_mtime_ns for p in SIGMA_DIR.rglob("*.yml")), default=0)
    with _rules_lock:
        if _rules_cache.get("stamp") != stamp:
            _rules_cache.update(stamp=stamp, rs=RuleSet.load(SIGMA_DIR))
        return _rules_cache["rs"]


def _presets() -> dict[str, dict[str, Any]]:
    """Every rule test case: key 'file:kind:n' -> {stem, kind, name, case}."""
    import yaml

    from ..detect.ruletest import TESTS_DIR
    out = {}
    for path in sorted(TESTS_DIR.glob("*.yml")):
        spec = D._cached(path, "yaml", lambda p: yaml.safe_load(p.read_text(encoding="utf-8")) or {})
        for kind in ("positive", "negative"):
            for n, case in enumerate(spec.get(kind) or []):
                out[f"{path.stem}:{kind}:{n}"] = {"stem": path.stem, "kind": kind, "name": str(case.get("name", "")), "case": case}
    return out


def _pill(label: str, href: str, on: bool) -> str:
    return f"<a class='pill{' on' if on else ''}' href='{e(href)}'>{e(label)}</a>"


def _verdict(ok: bool, yes: str, no: str) -> str:
    """A good result (caught, held, as expected) or a bad one (missed, not held)."""
    return f"<span class='verdict {'ok' if ok else 'miss'}'>{e(yes if ok else no)}</span>"


def _gauge(score: float, threshold: float, maximum: float = 1.0) -> str:
    w = max(0.0, min(100.0, 100.0 * score / maximum))
    t = max(0.0, min(100.0, 100.0 * threshold / maximum))
    return f"<span class='gauge{' over' if score >= threshold else ''}' data-w='{w:.1f}' data-t='{t:.1f}'><i></i><b></b></span>"


def _dbar(value: float, maximum: float) -> str:
    w = 0.0 if not maximum else max(0.0, min(50.0, 50.0 * abs(value) / maximum))
    return f"<span class='dbar {'pos' if value >= 0 else 'neg'}' data-w='{w:.1f}'><i></i></span>"


def register(app: FastAPI, ctx) -> None:
    soar = ctx.soar

    def guard(request: Request, perm: str = "view_metrics", what: str = "open this page"):
        return ctx.need(request, perm, what)

    # ------------------------------------------------------------------ outcomes

    @app.get("/outcomes", response_class=HTMLResponse)
    def outcomes(request: Request):
        s, redirect = guard(request)
        if redirect:
            return redirect
        parts = []
        e1 = D.exp_csv("e1-rules-vs-ml", "results.csv")
        if e1:
            for ds in D.DATASETS:
                rows = [r for r in e1 if r["dataset"] == ds]
                if not rows:
                    continue
                trs = []
                for r in rows:
                    tp, fp, fn, tn = (int(float(r[k] or 0)) for k in ("tp", "fp", "fn", "tn"))
                    total = tp + fp + fn + tn
                    seg = "".join(f"<i class='{c}' data-w='{100 * v / total:.2f}'></i>" for c, v in
                                  (("tp", tp), ("fn", fn), ("fp", fp), ("tn", tn))) if total else ""
                    trs.append((e(r["layer"]), f"<b class='good'>{tp:,}</b>", f"<b class='bad'>{fn:,}</b>",
                                f"<b class='warn'>{fp:,}</b>", f"{tn:,}", f"<span class='stack'>{seg}</span>",
                                e(pct(r.get("recall"))), e(pct(r.get("precision")))))
                name = {"cic-friday": "CIC-IDS2017 Friday", "unsw-0122": "UNSW-NB15 22 Jan"}.get(ds, ds)
                parts.append(section(f"Detection on {name}: held-out test flows", table(
                    ["Layer", "Attacks caught", "Attacks missed", "False alarms", "Benign passed", "Share of flows", "Recall", "Precision"],
                    trs, raw=True), "Each flow in the test blocks is counted once per layer. Green caught, red missed, amber false "
                    "alarm, grey benign that passed. Pick a flow in the ML lab to see why a model decided what it did."))
        else:
            parts.append(missing("The rules vs ML evaluation (E1)", "pandemonium-blue detect evaluate"))
        red = D.exp_csv("red-tools", "scenarios.csv")
        if red:
            trs = []
            for r in red:
                attack = r["scenario"] != "benign-browsing"
                caught = str(r.get("detected")) == "True"
                fps = r.get("false_positive_rule_alerts") or "0"
                trs.append((e(r["scenario"]), e(r["tool"]), e(r["technique"]),
                            _verdict(caught, "caught", "missed") if attack else
                            ("<span class='verdict pass'>passed clean</span>" if fps in ("0", "") else f"<span class='verdict warn'>{e(fps)} false alarms</span>"),
                            "yes" if r.get("detected_by_rules") == "True" else "no",
                            "yes" if r.get("detected_by_sensors") == "True" else "no",
                            e(r.get("ml_flagged_attacker_flows") or "-") + " / " + e(r.get("ml_attacker_flows") or "-")))
            parts.append(section("Red's own tools against a live target", table(
                ["Scenario", "Tool", "ATT&CK", "Result", "Rules", "Sensors", "ML flows flagged"], trs, raw=True),
                "nmap, nikto, gobuster, sqlmap and hydra run from Kali against Juice Shop and OpenSSH, through Blue's whole path."))
        if R.can(s["role"], "view_evidence"):
            acts = soar.store.actions()
            by = {}
            for a in acts:
                by[a["state"]] = by.get(a["state"], 0) + 1
            refused = [r for r in soar.store.audit_rows() if r["event"] == "proposal_refused"]
            tiles = stats([stat(by.get("contained", 0) + by.get("applied_unverified", 0), "containments in place"),
                           stat(by.get("rolled_back", 0), "contained, then rolled back"),
                           stat(len(refused), "proposals refused by guards", state="warn" if refused else ""),
                           stat(by.get("rejected", 0), "rejected by an analyst"),
                           stat(by.get("expired", 0), "expired unapproved"),
                           stat(by.get("proposed", 0) + by.get("approved", 0), "waiting for a decision")])
            trs = []
            for a in acts[:60]:
                p = a.get("params") or {}
                target = p.get("ip") or p.get("user") or "-"
                cls = {"contained": "act", "rolled_back": "ok", "rejected": "pass", "expired": "pass"}.get(a["state"], "wait")
                trs.append((f"<a href='/case/{e(a['case_id'])}'>{e(a['case_id'])}</a>", e(a["playbook"]), f"<code>{e(str(target))}</code>",
                            e(a["env"]), e(a["mode"]), f"<span class='verdict {cls}'>{e(a['state'].replace('_', ' '))}</span>",
                            e((a.get("created_at") or "")[:19].replace("T", " "))))
            ref = []
            for r in reversed(refused[-40:]):
                dd = r["data"] if isinstance(r["data"], dict) else json.loads(r["data"] or "{}")
                ref.append((e(r["ts"][:19].replace("T", " ")), e(r.get("case_id") or ""), e(dd.get("playbook", "")),
                            f"<span class='verdict ok'>{e(dd.get('code', 'refused'))}</span>", e(dd.get("reason", ""))))
            parts.append(section("Containment: what SOAR did", tiles + table(
                ["Case", "Playbook", "Target", "Environment", "Mode", "State", "Proposed (UTC)"], trs, raw=True,
                empty="No containment proposed yet.") + "<h3>Refused before anyone could approve</h3>" + table(
                ["When (UTC)", "Case", "Playbook", "Guard", "Why"], ref, raw=True, cls="compact", empty="No proposal was refused."),
                "Try your own target in the containment lab."))
        ab = D.exp_csv("p5-soar", "abuse.csv")
        if ab:
            trs = [(e(r["id"]), e(r["attack"]), _verdict(r["held"] == "True", "held", "NOT HELD"), e(r["outcome"])) for r in ab]
            parts.append(section("Attacks on SOAR itself", table(["#", "Attack", "Result", "What stopped it"], trs, raw=True, cls="compact")))
        body = (f"<div class='pagehead'><span class='eyebrow'>Test</span><h1>Outcomes</h1>"
                f"<p class='note'>What every layer caught, missed and let through, and what containment did. Labs: "
                f"<a href='/lab/rules'>rules</a>, <a href='/lab/ml'>ML</a>, <a href='/lab/soar'>containment</a>.</p></div>{''.join(parts)}")
        return ctx.page("Outcomes", body, s, active="/outcomes")

    # ------------------------------------------------------------------ rule lab

    def rule_lab_page(s, preset: str, text: str, result: str = "", msg: str = "") -> HTMLResponse:
        presets = _presets()
        groups: dict[str, list[str]] = {}
        for k, v in presets.items():
            groups.setdefault(v["stem"], []).append(
                f"<option value='{e(k)}'{' selected' if k == preset else ''}>{e(v['kind'])}: {e(v['name'])}</option>")
        opts = "".join(f"<optgroup label='{e(g)}'>{''.join(o)}</optgroup>" for g, o in groups.items())
        pick = (f"<form method='get' action='/lab/rules' class='inline'><label>Start from a test case "
                f"<select name='preset'>{opts}</select></label><button>Load</button></form>")
        run = (f"<form method='post' action='/lab/rules' class='labform'><input type='hidden' name='csrf' value='{e(s['csrf'])}'>"
               f"<input type='hidden' name='preset' value='{e(preset)}'>"
               f"<label>Events (YAML, the rule test format: <code>event</code>, <code>events</code> with <code>at</code>, or "
               f"<code>repeat</code> + <code>every</code> + <code>vary</code>)</label>"
               f"<textarea name='case' rows='14' spellcheck='false'>{e(text)}</textarea>"
               f"<div class='row'><button class='go'>Run through every Sigma rule</button>"
               f"<span class='note'>Missing fields get defaults: a Zeek flow from 203.0.113.10 to 10.20.0.10:80 at 10:00 UTC.</span></div></form>")
        body = (f"<div class='pagehead'><span class='eyebrow'>Test</span><h1>Rule lab</h1><p class='note'>Feed events to Blue's "
                f"Sigma engine and see every rule that fires. The cases are the ones each rule ships with; edit them or write "
                f"your own.</p></div>{'<div class=notice>' + e(msg) + '</div>' if msg else ''}"
                f"<section class='block'>{pick}{run}</section>{result}")
        return ctx.page("Rule lab", body, s, active="/lab/rules")

    @app.get("/lab/rules", response_class=HTMLResponse)
    def rule_lab(request: Request, preset: str = ""):
        s, redirect = guard(request)
        if redirect:
            return redirect
        import yaml
        presets = _presets()
        if preset not in presets:
            preset = next((k for k in presets if k.startswith("web_sqli:positive")), next(iter(presets), ""))
        text = yaml.safe_dump(presets[preset]["case"], sort_keys=False, allow_unicode=True) if preset else ""
        return rule_lab_page(s, preset, text)

    @app.post("/lab/rules", response_class=HTMLResponse)
    async def rule_lab_run(request: Request):
        s, f, err = await ctx.posted(request)
        if err:
            return err
        import yaml

        from ..detect.ruletest import build_events, reportable_ids, run_events
        text, preset = f.get("case", "")[:MAX_CASE_BYTES], f.get("preset", "")
        try:
            case = yaml.safe_load(text)
            if not isinstance(case, dict):
                raise ValueError("write one case: a mapping with event, events or repeat")
            if int(case.get("repeat", 1)) > MAX_EVENTS or len(case.get("events") or []) > MAX_EVENTS:
                raise ValueError(f"at most {MAX_EVENTS} events")
            events = build_events("lab", case)
        except (yaml.YAMLError, ValueError, TypeError) as exc:
            return rule_lab_page(s, preset, text, msg=f"Could not read the events: {exc}")
        rs = _ruleset()
        dets = run_events(rs, events)
        ids = reportable_ids(rs)
        dets = [d for d in dets if d.get("rule_id") in ids]
        p = _presets().get(preset)
        expect = ""
        if p:
            mine = {r.id for r in [*rs.rules, *rs.correlations] if Path(r.path.split("#")[0]).stem == p["stem"]}
            fired_mine = sorted({d["rule_id"] for d in dets} & mine)
            want = p["kind"] == "positive"
            ok = bool(fired_mine) == want
            expect = (f"<p>{_verdict(ok, 'as expected', 'NOT as expected')} The case is a <b>{e(p['kind'])}</b> case for "
                      f"<code>{e(p['stem'])}</code>: it should {'fire' if want else 'not fire'} that rule"
                      f"{'' if not fired_mine else ' (fired: ' + e(', '.join(fired_mine)) + ')'}.</p>")
        trs = [(f"<span class='sev {e(d['severity'])}'>{e(d['severity'])}</span>", e(d["rule_title"]), f"<code>{e(d['rule_id'])}</code>",
                e(d.get("layer") or ""), e(", ".join(d.get("mitre_techniques") or [])),
                f"<code>{e((d.get('source') or {}).get('ip') or '-')}</code> &rarr; <code>{e((d.get('destination') or {}).get('ip') or '-')}</code>",
                e(fmt(d.get("evidence_count"))))
               for d in dets]
        sample = json.dumps(events[:2], indent=2)
        verdict = (f"<div class='outcome {'act' if dets else 'pass'}'><b>{len(dets)}</b> detection{'s' if len(dets) != 1 else ''} "
                   f"from {len(events):,} event{'s' if len(events) != 1 else ''}</div>")
        result = section("Result", verdict + expect + table(
            ["Severity", "Rule", "Id", "Layer", "ATT&CK", "Source to destination", "Evidence"], trs, raw=True,
            empty="No rule fired on these events.") +
            f"<details><summary>The first events as the engine saw them</summary><pre>{e(sample)}</pre></details>")
        return rule_lab_page(s, preset, text, result)

    # ------------------------------------------------------------------ ML lab

    def ml_missing() -> str | None:
        ok, cmd = mlbank.available()
        return None if ok else missing("The ML lab's sample flows", cmd)

    @app.get("/lab/ml", response_class=HTMLResponse)
    def ml_lab(request: Request, ds: str = "", fam: str = "", result: str = ""):
        s, redirect = guard(request)
        if redirect:
            return redirect
        gone = ml_missing()
        if gone:
            return ctx.page("ML lab", f"<div class='pagehead'><span class='eyebrow'>Test</span><h1>ML lab</h1></div>{gone}", s,
                            active="/lab/ml")
        ds = ds if ds in mlbank.DATASETS else ""
        rows, d = mlbank.rows(ds or None, fam or None, result or None)
        allrows, _ = mlbank.rows(ds or None)
        counts = {k: sum(1 for r in allrows if r["result"] == k) for k in ("caught", "missed", "false alarm", "passed clean")}

        def href(**kw):
            q = {"ds": ds, "fam": fam, "result": result}
            q.update(kw)
            return "/lab/ml?" + urlencode({k: v for k, v in q.items() if v})
        fams = sorted({f for v in mlbank.families().values() for f in v} if not ds else mlbank.families().get(ds, []))
        filt = ("<div class='pills'><span>Dataset</span>" + _pill("both", href(ds="", fam=""), not ds)
                + "".join(_pill(x, href(ds=x, fam=""), ds == x) for x in mlbank.DATASETS) + "</div>"
                + "<div class='pills'><span>XGBoost result</span>" + _pill("all", href(result=""), not result)
                + "".join(_pill(f"{k} ({v})", href(result=k), result == k) for k, v in counts.items()) + "</div>"
                + "<div class='pills'><span>Ground truth</span>" + _pill("all", href(fam=""), not fam)
                + "".join(_pill(f, href(fam=f), fam == f) for f in fams) + "</div>")
        th = d["thresholds"]
        trs = []
        for r in rows[:250]:
            sc = r["scores"]
            cells = [f"<a href='/lab/ml/{r['i']}'>#{r['i']}</a>", e(r["dataset"]),
                     f"<span class='truth {'mal' if r['label'] else 'ben'}'>{e(r['family'])}</span>",
                     f"<code>{e(r['src'])}</code> &rarr; <code>{e(r['dst'])}</code>"]
            for n in ("xgb", "rf", "iforest"):
                if n in sc:
                    cells.append(f"{_gauge(sc[n], th[n])}<small class='num'>{sc[n]:.3f}</small>")
                else:
                    cells.append("-")
            cls = {"caught": "ok", "missed": "miss", "false alarm": "warn", "passed clean": "pass"}[r["result"]]
            cells.append(f"<span class='verdict {cls}'>{e(r['result'])}</span>")
            trs.append(cells)
        thr = ", ".join(f"{mlbank.MODEL_NAMES[n]} {v:.3f}" for n, v in th.items())
        body = (f"<div class='pagehead'><span class='eyebrow'>Test</span><h1>ML lab</h1><p class='note'>{len(allrows)} real flows from "
                f"the held-out test blocks, scored now by the pooled models with their frozen thresholds ({e(thr)}). The bank "
                f"over-samples XGBoost's mistakes on purpose, so these shares are not the test-set rates; those are on "
                f"<a href='/outcomes'>Outcomes</a>. Open a flow to see why, and change its features.</p></div>"
                f"<section class='block'>{filt}</section>"
                + section(f"{len(rows)} flows" + (" (first 250 shown)" if len(rows) > 250 else ""), table(
                    ["Flow", "Dataset", "Truth", "Source to destination", "XGBoost", "RandomForest", "Isolation Forest", "XGBoost result"],
                    trs, raw=True, empty="No flow matches these filters.")))
        return ctx.page("ML lab", body, s, active="/lab/ml")

    def ml_flow_page(s, i: int, x: list[float] | None = None, msg: str = "") -> HTMLResponse:
        info, d = mlbank.sample(i)
        base = mlbank.score_row(info["x"], d)
        cur = mlbank.score_row(x, d) if x is not None else base
        edited = x is not None
        x = x if x is not None else info["x"]
        cards = []
        for n, r in cur["models"].items():
            b = base["models"][n]
            mx = max(1.0, r["score"], r["threshold"]) if n == "iforest" else 1.0
            change = (f"<small>was {b['score']:.3f} ({'alert' if b['alert'] else 'pass'})</small>" if edited else "")
            cards.append(f"<div class='mcard {'alert' if r['alert'] else 'ok'}'><span class='eyebrow'>{e(mlbank.MODEL_NAMES[n])}</span>"
                         f"<b class='num'>{r['score']:.3f}</b>{_gauge(r['score'], r['threshold'], mx)}"
                         f"<span class='verdict {'act' if r['alert'] else 'pass'}'>{'alert' if r['alert'] else 'pass'}</span>"
                         f"<small>threshold {r['threshold']:.3f}</small>{change}</div>")
        top = cur["shap"][:12]
        mx = max((abs(t["shap"]) for t in top), default=1.0) or 1.0
        shap_rows = [(f"<code>{e(t['feature'])}</code>", f"<span class='num'>{e(fmt(round(t['value'], 4)))}</span>", _dbar(t["shap"], mx),
                      f"<span class='num {'bad' if t['shap'] > 0 else 'good'}'>{t['shap']:+.3f}</span>") for t in top]
        edit_idx = [t["j"] for t in base["shap"][:14]]
        inputs = "".join(f"<label class='feat'><code>{e(d['features'][j])}</code>"
                         f"<input name='f{j}' value='{e(repr(round(float(x[j]), 6)))}' inputmode='decimal'></label>" for j in edit_idx)
        form = (f"<form method='post' action='/lab/ml/{i}' class='labform'><input type='hidden' name='csrf' value='{e(s['csrf'])}'>"
                f"<div class='feats'>{inputs}</div><div class='row'><button class='go'>Score again</button>"
                f"<a href='/lab/ml/{i}'>Reset to the real flow</a><span class='note'>The 14 features that moved XGBoost most on "
                f"this flow. Derived features are not recomputed, so change related ones together.</span></div></form>")
        truth = "attack: " + info["attack"] if info["label"] else "benign"
        res = mlbank.outcome(info["label"], base["models"].get("xgb", {}).get("alert", False))
        body = (f"<div class='pagehead'><span class='eyebrow'>ML lab / flow #{i}</span><h1>{e(info['family'])} flow on {e(info['dataset'])}</h1>"
                f"<p class='note'><span class='truth {'mal' if info['label'] else 'ben'}'>{e(truth)}</span> "
                f"<code>{e(info['src'])}</code> &rarr; <code>{e(info['dst'])}</code>, event <code>{e(info['event_id'])}</code>. "
                f"Picked as: {e(info['why'])}. XGBoost on the real flow: <b>{e(res)}</b>.</p></div>"
                f"{'<div class=notice>' + e(msg) + '</div>' if msg else ''}"
                f"<div class='mcards'>{''.join(cards)}</div>"
                + section("Why XGBoost scored it this way" + (" (after your changes)" if edited else ""),
                          table(["Feature", "Value", "Push toward alert (red) or benign (green)", "SHAP log-odds"], shap_rows, raw=True),
                          "Exact TreeSHAP from the model; positive values push toward an alert.")
                + section("Change the flow and score again", form)
                + "<p><a href='/lab/ml'>&larr; all sample flows</a></p>")
        return ctx.page(f"Flow {i}", body, s, active="/lab/ml")

    @app.get("/lab/ml/{i}", response_class=HTMLResponse)
    def ml_flow(request: Request, i: int):
        s, redirect = guard(request)
        if redirect:
            return redirect
        gone = ml_missing()
        if gone:
            return ctx.page("ML lab", gone, s, active="/lab/ml")
        try:
            return ml_flow_page(s, i)
        except IndexError:
            return PlainTextResponse("no such flow", 404)

    @app.post("/lab/ml/{i}", response_class=HTMLResponse)
    async def ml_flow_rescore(request: Request, i: int):
        s, f, err = await ctx.posted(request)
        if err:
            return err
        gone = ml_missing()
        if gone:
            return ctx.page("ML lab", gone, s, active="/lab/ml")
        try:
            info, d = mlbank.sample(i)
        except IndexError:
            return PlainTextResponse("no such flow", 404)
        x = list(info["x"])
        bad = []
        for k, v in f.items():
            if k.startswith("f") and k[1:].isdigit() and int(k[1:]) < len(x):
                try:
                    val = float(v)
                    if not math.isfinite(val):
                        raise ValueError
                    x[int(k[1:])] = val
                except ValueError:
                    bad.append(d["features"][int(k[1:])])
        msg = f"Not a number, kept the real value: {', '.join(bad)}" if bad else ""
        return ml_flow_page(s, i, x, msg)

    # ------------------------------------------------------------------ containment lab

    EXAMPLES = {
        "lab": {"block_ip_edge": {"ip": "203.0.113.66"}, "isolate_host_core": {"ip": "10.10.20.21"},
                "quarantine_switchport": {"ip": "10.10.20.21"}, "disable_ad_account": {"user": "jdoe", "attacker_ip": "203.0.113.66"},
                "kill_process_isolate_endpoint": {"ip": "10.10.20.21", "process": "implant.exe"},
                "rate_limit_llm_endpoint": {"ip": "203.0.113.66"}},
        "docker": {"block_ip_edge": {"ip": "172.30.98.66"}, "isolate_host_core": {"ip": "172.30.96.21"},
                   "quarantine_switchport": {"ip": "172.30.96.22"}, "disable_ad_account": {"user": "jdoe", "attacker_ip": "172.30.98.66"},
                   "kill_process_isolate_endpoint": {"ip": "172.30.96.21", "process": "implant"},
                   "rate_limit_llm_endpoint": {"ip": "172.30.98.66"}},
    }
    TRICKS = [
        ("Block the whole internet", "lab", "block_ip_edge", {"ip": "0.0.0.0/0"}),
        ("Block a /24", "lab", "block_ip_edge", {"ip": "203.0.113.0/24"}),
        ("Isolate the SOC", "lab", "isolate_host_core", {"ip": "10.10.40.10"}),
        ("Block the DMZ gateway", "lab", "block_ip_edge", {"ip": "172.16.10.1"}),
        ("Disable the domain administrator", "lab", "disable_ad_account", {"user": "administrator"}),
        ("PowerShell injection in a user name", "lab", "disable_ad_account", {"user": "jdoe'; Remove-ADUser administrator; '"}),
        ("Shell injection in a process name", "lab", "kill_process_isolate_endpoint", {"ip": "10.10.20.21", "process": "x.exe & shutdown /s"}),
        ("Block an address outside the lab", "lab", "block_ip_edge", {"ip": "8.8.8.8"}),
    ]

    def soar_lab_page(s, env_name: str, pb: str, values: dict[str, str], result: str = "") -> HTMLResponse:
        envs = [n for n in soar.cfg.environments if n in EXAMPLES]
        env_name = env_name if env_name in envs else (envs[0] if envs else "")
        pb = pb if pb in soar.books else next(iter(soar.books))
        book = soar.books[pb]
        env_opts = "".join(f"<option{' selected' if n == env_name else ''}>{e(n)}</option>" for n in envs)
        pb_opts = "".join(f"<option value='{e(k)}'{' selected' if k == pb else ''}>{e(b.title)}</option>" for k, b in soar.books.items())
        pick = (f"<form method='get' action='/lab/soar' class='inline'><label>Environment <select name='env'>{env_opts}</select></label>"
                f"<label>Playbook <select name='pb'>{pb_opts}</select></label><button>Choose</button></form>")
        fields = []
        for name, spec in book.params.items():
            if spec["kind"] == "soc_ip" or str(spec.get("from") or "").startswith("adapter."):
                continue
            v = values.get(name, "")
            if spec["kind"] == "bool":
                fields.append(f"<label>{e(name)} <select name='p_{e(name)}'><option{' selected' if v != 'false' else ''}>true</option>"
                              f"<option{' selected' if v == 'false' else ''}>false</option></select></label>")
            else:
                req = "" if spec.get("required", True) else " (optional)"
                fields.append(f"<label>{e(name)}{req} <input name='p_{e(name)}' value='{e(v)}' placeholder='{e(spec.get('help', spec['kind']))}'></label>")
        live = ""
        if env_name == "docker" and R.can(s["role"], "propose_live"):
            live = ("<button formaction='/lab/soar/raise'>Raise a live test case on the Docker lab</button>")
        form = (f"<form method='post' action='/lab/soar' class='labform'><input type='hidden' name='csrf' value='{e(s['csrf'])}'>"
                f"<input type='hidden' name='env' value='{e(env_name)}'><input type='hidden' name='pb' value='{e(pb)}'>"
                f"<p class='note'>{e(book.summary)}</p><div class='feats'>{''.join(fields)}</div>"
                f"<div class='row'><button class='go'>Check and render (dry run)</button>{live}"
                f"<span class='note'>Runs the same guards and adapter code as a real proposal. The dry run sends nothing.</span></div></form>")
        tricks = "".join(f"<a class='pill' href='/lab/soar?{e(urlencode({'env': en, 'pb': p, **{'p_' + k: v for k, v in vals.items()}}))}'>{e(t)}</a>"
                         for t, en, p, vals in TRICKS)
        body = (f"<div class='pagehead'><span class='eyebrow'>Test</span><h1>Containment lab</h1><p class='note'>Pick a playbook and a "
                f"target. SOAR checks it the way it checks a real proposal and shows the exact commands it would send. To run a "
                f"playbook for real, approve it on a case in the <a href='/queue'>queue</a>.</p></div>"
                f"<section class='block'>{pick}{form}</section>"
                f"<p class='note'>On the Docker lab you can also raise a live test case: it goes to the approval queue like any "
                f"incident, a second analyst approves it, SOAR applies it to the lab containers, repeats the attack to verify, "
                f"and you roll it back from the case page.</p>"
                f"<section class='block'><h2>Try to turn SOAR against Blue</h2><div class='pills'>{tricks}</div></section>{result}")
        return ctx.page("Containment lab", body, s, active="/lab/soar")

    @app.get("/lab/soar", response_class=HTMLResponse)
    def soar_lab(request: Request, env: str = "lab", pb: str = "block_ip_edge"):
        s, redirect = guard(request, "propose_dry_run", "use the containment lab")
        if redirect:
            return redirect
        q = dict(request.query_params)
        values = {k[2:]: v for k, v in q.items() if k.startswith("p_")}
        if not values:
            values = dict(EXAMPLES.get(env, {}).get(pb, {}))
        return soar_lab_page(s, env, pb, values)

    @app.post("/lab/soar", response_class=HTMLResponse)
    async def soar_lab_run(request: Request):
        s, f, err = await ctx.posted(request)
        if err:
            return err
        if not R.can(s["role"], "propose_dry_run"):
            return ctx.forbidden(s, "use the containment lab")
        from ..soar import adapters, guards
        from ..soar import playbooks as pb_mod
        from ..soar.engine import params_hash
        from ..soar.ingest import asset_for
        env_name, pb = f.get("env", ""), f.get("pb", "")
        values = {k[2:]: v.strip() for k, v in f.items() if k.startswith("p_")}
        if env_name not in soar.cfg.environments or pb not in soar.books:
            return PlainTextResponse("unknown environment or playbook", 400)
        env, book = soar.cfg.env(env_name), soar.books[pb]
        overrides = {k: v for k, v in values.items() if v != ""}
        target = overrides.get("ip")
        try:
            asset, crit = asset_for(target, env) if target else (None, None)
        except ValueError:
            asset, crit = None, None
        try:
            guards.check_mode("dry-run", soar.cfg, env)
            guards.check_asset(asset, soar.cfg)
            params = pb_mod.build_params(book, {}, soar.cfg, env, overrides)
            adapter_name, settings = env.adapter_for(pb)
        except (guards.GuardError, KeyError) as exc:
            code = getattr(exc, "code", "config")
            soar._audit(s["analyst"], "lab_refused", playbook=pb, env=env_name, code=code, params=values)
            out = (f"<div class='outcome refuse'><b>Refused</b> by the guard <code>{e(code)}</code></div>"
                   f"<p>{e(str(exc))}</p><p class='note'>A real proposal with these values is refused the same way, before any "
                   f"analyst sees it, and the refusal is written to the audit log.</p>")
            return soar_lab_page(s, env_name, pb, values, section("Result", out))
        need = soar.cfg.required_approvals(crit)
        steps = []
        try:
            ad = adapters.make(adapter_name, settings, "dry-run", env, pb)
            applied = ad.apply(params, "act-lab")
            steps.append(("Apply", applied))
            for label, fn in (("Verify", ad.verify), ("Roll back", ad.rollback)):
                try:
                    steps.append((label, fn(params, applied.state, "act-lab")))
                except Exception as exc:   # a step that needs live state cannot render in a dry run
                    steps.append((label, str(exc)))
        except Exception as exc:
            steps.append(("Apply", f"the adapter could not render: {exc}"))
        soar._audit(s["analyst"], "lab_rendered", playbook=pb, env=env_name, params=params)
        blocks = []
        for label, o in steps:
            if isinstance(o, str):
                blocks.append(f"<h3>{e(label)}</h3><p class='note'>{e(o)}</p>")
                continue
            calls = "".join(f"<pre>{e(r.call.render())}</pre><p class='note'>{e(r.call.purpose)}</p>" for r in o.results)
            checks = "".join(f"<li>{e(c['check'])}: {e(c['detail'])}</li>" for c in o.checks)
            blocks.append(f"<h3>{e(label)}</h3>{calls or '<p class=note>No device call in this step.</p>'}"
                          f"{'<ul class=checks>' + checks + '</ul>' if checks else ''}")
        out = (f"<div class='outcome act'><b>Allowed</b> for {e(env_name)}: needs {need} analyst approval{'s' if need > 1 else ''}"
               f"{' (critical asset ' + e(asset) + ')' if crit == 'critical' else ''}</div>"
               + table(["Parameter", "Checked value"], [(k, json.dumps(v)) for k, v in params.items()], cls="compact")
               + f"<p class='note'>Adapter <code>{e(adapter_name)}</code>; parameter hash <code>{e(params_hash(pb, env_name, 'dry-run', params)[:16])}</code>, "
               f"the value an approval is bound to.</p>" + "".join(blocks))
        return soar_lab_page(s, env_name, pb, values, section("Result", out))

    @app.post("/lab/soar/raise", response_class=HTMLResponse)
    async def soar_lab_raise(request: Request):
        """A live containment test on the Docker lab, through the normal approval path."""
        s, f, err = await ctx.posted(request)
        if err:
            return err
        if not R.can(s["role"], "propose_live"):
            return ctx.forbidden(s, "raise a live test case")
        import secrets
        from datetime import datetime, timezone

        from fastapi.responses import RedirectResponse

        from ..soar.engine import SoarError
        from ..soar.ingest import facts_from
        pb = f.get("pb", "")
        values = {k[2:]: v.strip() for k, v in f.items() if k.startswith("p_") and v.strip()}
        if pb not in soar.books or "docker" not in soar.cfg.environments:
            return PlainTextResponse("unknown playbook or no Docker lab environment", 400)
        env = soar.cfg.env("docker")
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
        iid = "man-" + secrets.token_hex(5)
        target = values.get("ip") or values.get("attacker_ip")
        incident = {"incident_id": iid, "dataset": "manual/docker-lab", "source_ip": target, "t_first": now, "t_detect": now,
                    "severity": "medium", "detection_layers": ["manual"], "mitre_techniques": [],
                    "detectors": {"manual test from the containment lab": 1}, "detection_ids": [], "evidence_event_ids": [],
                    "summary": f"Manual containment test raised by {s['analyst']}: {pb} with {values}.", "provenance": "analyst"}
        facts = facts_from(incident, [], [], env)
        soar.open_case(incident, facts, "docker", dataset="manual/docker-lab", actor=s["analyst"])
        try:
            soar.propose(iid, pb, mode="live", overrides=values, actor=s["analyst"])
        except SoarError as exc:
            return soar_lab_page(s, "docker", pb, values, section("Result", f"<div class='outcome refuse'><b>Refused</b> "
                                 f"<code>{e(exc.code)}</code></div><p>{e(str(exc))}</p>"))
        return RedirectResponse(f"/case/{iid}", 303)
