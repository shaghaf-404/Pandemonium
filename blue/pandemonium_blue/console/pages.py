"""Console pages for every Blue stage (read-only), the health view and account admin.

Each page reads what the CLI wrote (see data.py) and shows the command to
run when something is missing. Evidence pages (incidents, raw alerts, LLM
claims) need the ``view_evidence`` permission; metrics pages are open to
every role, viewers included.
"""
from __future__ import annotations

import json
import os
import platform
import re
import secrets
import sys
import time
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response

from ..soar import priority
from . import data as D
from . import health as H
from . import roles as R
from .layout import bar, e, fmt, kv, missing, pct, section, stat, state_badge, stats, table

STARTED = time.time()


@dataclass
class Ctx:
    soar: Any
    accounts: Any
    sessions: dict[str, dict[str, Any]]
    who: Callable
    need: Callable
    posted: Callable
    page: Callable
    forbidden: Callable


def _ts(epoch: float | None) -> str:
    if not epoch:
        return "-"
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _size(n: int | None) -> str:
    if n is None:
        return "-"
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:,.0f} {unit}" if unit == "B" else f"{n:,.1f} {unit}"
        n /= 1024
    return str(n)


def md_html(text: str) -> str:
    """Just enough Markdown for the model cards: headings, tables, lists, paragraphs, code."""
    out, para, rows, items, code = [], [], [], [], None

    def inline(t: str) -> str:
        t = e(t)
        t = re.sub(r"`([^`]+)`", r"<code>\1</code>", t)
        return re.sub(r"\*\*([^*]+)\*\*", r"<b>\1</b>", t)

    def flush():
        if para:
            out.append(f"<p>{inline(' '.join(para))}</p>")
            para.clear()
        if rows:
            body = [r for r in rows if not re.fullmatch(r"\|?[\s:|-]+\|?", r)]
            cells = [[c.strip() for c in r.strip().strip("|").split("|")] for r in body]
            if cells:
                out.append("<table><thead><tr>" + "".join(f"<th>{inline(c)}</th>" for c in cells[0]) + "</tr></thead><tbody>"
                           + "".join("<tr>" + "".join(f"<td>{inline(c)}</td>" for c in r) + "</tr>" for r in cells[1:])
                           + "</tbody></table>")
            rows.clear()
        if items:
            out.append("<ul>" + "".join(f"<li>{inline(i)}</li>" for i in items) + "</ul>")
            items.clear()

    for line in text.splitlines():
        if code is not None:
            if line.startswith("```"):
                out.append(f"<pre>{e(chr(10).join(code))}</pre>")
                code = None
            else:
                code.append(line)
            continue
        if line.startswith("```"):
            flush()
            code = []
        elif line.startswith("#"):
            flush()
            level = min(4, len(line) - len(line.lstrip("#")) + 1)
            out.append(f"<h{level}>{inline(line.lstrip('#').strip())}</h{level}>")
        elif line.strip().startswith("|"):
            if para or items:
                flush()
            rows.append(line)
        elif re.match(r"^\s*[-*] ", line):
            if para or rows:
                flush()
            items.append(re.sub(r"^\s*[-*] ", "", line))
        elif not line.strip():
            flush()
        else:
            if rows or items:
                flush()
            para.append(line.strip())
    flush()
    return "".join(out)


def register(app: FastAPI, ctx: Ctx) -> None:
    soar = ctx.soar

    def guard(request: Request, perm: str = "view_metrics", what: str = "open this page"):
        return ctx.need(request, perm, what)

    def can(s, perm: str) -> bool:
        return bool(s) and R.can(s["role"], perm)

    # ------------------------------------------------------------------ health (no log-on for the bare probe)

    @app.get("/healthz")
    def healthz():
        """Liveness for the launcher: says only that the console answers."""
        return JSONResponse({"ok": True, "service": "blue-console"})

    @app.get("/api/health")
    def api_health(request: Request):
        if not ctx.who(request):
            return JSONResponse({"error": "sign in first"}, 401)
        rows = H.check_all()
        return {"checks": rows, "summary": H.summary(rows), "halted": soar.cfg.halted}

    @app.get("/health", response_class=HTMLResponse)
    def health_page(request: Request):
        s, redirect = guard(request)
        if redirect:
            return redirect
        rows = H.check_all()
        groups: dict[str, list[dict[str, Any]]] = {}
        for r in rows:
            groups.setdefault(r["group"], []).append(r)
        blocks = []
        for g, items in groups.items():
            trs = [(e(r["name"]), state_badge(r["state"]),
                    (f"<a href='{e(r['url'])}' rel='noopener'>{e(r['detail'])}</a>" if r.get("url") else e(r["detail"])))
                   for r in items]
            blocks.append(section(g.capitalize(), table(["Component", "State", "Detail"], trs, raw=True, cls="compact")))
        chain = soar.store.verify_audit()
        console = kv([("Process", os.getpid()), ("Up since", _ts(STARTED)), ("Python", platform.python_version()),
                      ("Data folder", str(soar.cfg.var_dir)), ("Audit chain", "intact" if chain["ok"] else f"broken at {chain.get('broken_at')}"),
                      ("Audit rows", chain["rows"]), ("Kill switch", "ON" if soar.cfg.halted else "off"),
                      ("Default containment mode", soar.cfg.default_mode)])
        sm = H.summary(rows)
        tiles = stats(stat(f"{v['up']}/{v['up'] + v['down'] + v['off']}", f"{k} up", state="bad" if v["down"] else "")
                      for k, v in sm.items())
        note = ("'off' means not started, which is expected for parts you did not launch (run-blue.ps1 -Profile picks them). "
                "'down' means started but failing.")
        body = (f"<h1>System health</h1><p class='note'>{e(note)} Checked {e(_ts(time.time()))}; refreshes every 15 s.</p>"
                f"<div data-refresh='15'></div>{tiles}{''.join(blocks)}{section('Console', console)}")
        return ctx.page("System health", body, s, active="/health")

    # ------------------------------------------------------------------ overview

    @app.get("/", response_class=HTMLResponse)
    def overview(request: Request):
        s, redirect = guard(request)
        if redirect:
            return redirect
        norm = D.normalize_stats()
        events = sum((v["stats"].get("emitted") or 0) for k, v in norm.items() if k in D.DATASETS)
        dets = {ds: D.detect_summary(ds) or {} for ds in D.DATASETS}
        n_det = sum(d.get("detections") or 0 for d in dets.values())
        incs = D.incidents()
        rules = D.rules()
        n_tests = sum(r["tests_pos"] + r["tests_neg"] for r in rules)
        tri = (D.triage_summary() or {}).get("overall") or {}
        p5 = D.exp_json("p5-soar", "summary.json") or {}
        red = D.exp_json("red-tools", "summary.json") or {}
        sm = soar.summary()
        hrows = H.check_all()
        up = sum(1 for r in hrows if r["state"] == "up")
        down = sum(1 for r in hrows if r["state"] == "down")
        chain = soar.store.verify_audit()
        dr = p5.get("drills") or {}
        ab = p5.get("abuse") or {}
        tiles = stats([
            stat(f"{up}/{len(hrows)}", "services up", "see System health" if down else "", "bad" if down else ""),
            stat(events or "-", "events normalized", "CIC-IDS2017 Friday + UNSW-NB15"),
            stat(len(rules), "Sigma rules", f"{n_tests} test cases"),
            stat(n_det or "-", "rule detections", "on the two datasets"),
            stat(len(incs) or "-", "incidents", "datasets and Red tool check"),
            stat(pct(tri.get("citation_validity")) if tri else "-", "LLM citation validity",
                 f"verdict agreement {pct(tri.get('verdict_agreement'))}" if tri else "run triage eval"),
            stat(f"{dr.get('contained', '-')}/{dr.get('runs', '-')}", "SOAR drills contained", "verified and rolled back"),
            stat(f"{ab.get('held', '-')}/{ab.get('cases', '-')}", "attacks on SOAR held"),
            stat(f"{red.get('attacks_detected', '-')}/{red.get('attacks', '-')}", "Red tools detected",
                 f"{red.get('benign_false_positive_alerts', '-')} false alarms on benign traffic" if red else ""),
            stat("intact" if chain["ok"] else "BROKEN", "audit chain", f"{chain['rows']} rows", "" if chain["ok"] else "bad"),
        ])
        stages = [
            ("1", "Collect", "Wazuh 4.14, Suricata 8.0, Zeek 8.0 on one tap; Sysmon and auditd configs for the lab hosts.", "/telemetry",
             "telemetry"),
            ("2", "Normalize and label", f"{fmt(events)} events in one strict schema, deduplicated, labeled from the dataset ground truth.",
             "/telemetry", None),
            ("3", "Detect and explain", f"{len(rules)} Sigma rules, RF/XGBoost/IsolationForest with SHAP, {len(D.tokens())} honeytokens.",
             "/rules", None),
            ("4", "Triage", "Local qwen2.5:3b on CPU, ATT&CK v20.1 retrieval, every claim must cite evidence ids.", "/triage", "triage"),
            ("5", "Approve and contain", f"{len(soar.books)} playbooks, analyst approval, verify and rollback, kill switch.", "/playbooks",
             None if H.in_docker() else "containment lab"),
            ("6", "Verify and report", "Hash-chained audit log, evidence vault, NIST SP 800-61r3 report, GRC incident record.",
             "/soar-results", None),
        ]
        hs = H.summary(hrows)
        flow = []
        for n, name, what, link, group in stages:
            g = hs.get(group or "", {})
            st = "" if not group else (f"<span class='badge {'good' if g.get('up') and not g.get('down') else ('bad' if g.get('down') else 'muted')}'>"
                                       f"{'running' if g.get('up') and not g.get('down') else ('failing' if g.get('down') else 'not started')}</span>")
            flow.append(f"<li><a href='{link}'><span class='n'>{n}</span><b>{e(name)}</b></a>{st}<p>{e(what)}</p></li>")
        queue = ""
        if can(s, "view_evidence"):
            waiting = priority.rank_actions(soar.store.actions(states=("proposed", "approved", "applying")), soar.store)
            queue = section("Waiting for a decision", table(
                ["Incident", "Playbook", "Mode", "State", "Expires (UTC)"],
                [(f"<a href='/case/{e(a['case_id'])}'>{e(a['case_id'])}</a>", e(a["playbook"]), e(a["mode"]),
                  f"<span class='badge warn'>{e(a['state'])}</span>", e(a["expires_at"][11:19])) for a in waiting[:10]],
                raw=True, empty="Nothing is waiting for approval."))
        recent = ""
        if can(s, "view_audit") or can(s, "view_evidence"):
            rows = soar.store.audit_rows()[-12:]
            recent = section("Latest activity", table(["When (UTC)", "Who", "Event", "Case"],
                             [(r["ts"][:19].replace("T", " "), r["actor"], r["event"], r.get("case_id") or "") for r in reversed(rows)],
                             cls="compact"))
        cases_state = ", ".join(f"{v} {k}" for k, v in sorted(sm["by_state"].items())) or "none yet"
        body = (f"<h1>Overview</h1><p class='note'>Every number on this console is read from files the Blue pipeline wrote on this "
                f"machine. SOAR store: {sm['cases']} cases, actions {e(cases_state)}.</p>{tiles}"
                f"<section class='block'><h2>Pipeline</h2><ol class='flow'>{''.join(flow)}</ol></section>{queue}{recent}")
        return ctx.page("Overview", body, s, active="/")

    # ------------------------------------------------------------------ telemetry

    @app.get("/telemetry", response_class=HTMLResponse)
    def telemetry(request: Request):
        s, redirect = guard(request)
        if redirect:
            return redirect
        norm = D.normalize_stats()
        parts = []
        hrows = [r for r in H.check_all() if r["group"] == "telemetry"]
        parts.append(section("Sensors", table(["Component", "State", "Detail"],
                                              [(e(r["name"]), state_badge(r["state"]),
                                                f"<a href='{e(r['url'])}' rel='noopener'>{e(r['detail'])}</a>" if r.get("url") else e(r["detail"]))
                                               for r in hrows], raw=True, cls="compact"),
                             "Wazuh manager, indexer and dashboard, the sensor tap, Suricata and Zeek (docker compose project pandemonium-blue)."))
        if not norm:
            parts.append(missing("Normalized events", "pandemonium-blue normalize <replay folder> --out var/normalized/<name>"))
        rows = []
        for name, v in norm.items():
            st = v["stats"]
            rows.append((name, D.DATASET_NAMES.get(name, ", ".join(x.get("dataset") or "" for x in v["sources"]) or "-"),
                         st.get("read"), st.get("emitted"), st.get("duplicates"), st.get("skipped_total"), st.get("rejected_total"),
                         pct(st.get("integrity_rate"), 2), ", ".join(f"{k} {fmt(n)}" for k, n in (st.get("by_sensor") or {}).items())))
        if rows:
            parts.append(section("Normalized event streams", table(
                ["Run", "Source", "Read", "Emitted", "Duplicates", "Skipped", "Rejected", "Accounted", "By sensor"], rows),
                "Every record read is emitted, counted as a duplicate, skipped (sensor housekeeping) or rejected by the strict schema."))
        for name in D.DATASETS:
            v = norm.get(name)
            if not v:
                continue
            cats = Counter(v["stats"].get("by_category") or {}).most_common(14)
            mx = max([n for _, n in cats] + [1])
            lab = v.get("labels") or {}
            lab_counts = lab.get("labels") or lab.get("counts") or {}
            note = ("Labels: " + ", ".join(f"{k} {fmt(n)}" for k, n in lab_counts.items())) if isinstance(lab_counts, dict) and lab_counts else ""
            parts.append(section(f"{D.DATASET_NAMES[name]}: events by category",
                                 table(["Category", "Events", ""], [(e(c), e(fmt(n)), bar(n, mx)) for c, n in cats], raw=True, cls="compact"),
                                 note))
        files = D.sensor_files()
        parts.append(section("Live sensor files", table(["Sensor", "File", "Size", "Last written"],
                                                         [(f["sensor"], f["path"].name, _size(f["size"]), _ts(f["mtime"])) for f in files],
                                                         empty="No live sensor output yet: run pandemonium-blue stack up."),
                             "What the running sensors write under var/. Wazuh tails var/ingest/."))
        if can(s, "view_evidence"):
            alerts = D.recent_suricata_alerts()
            parts.append(section("Latest Suricata alerts (live tap)", table(
                ["Time", "Signature", "Severity", "Source", "Destination"],
                [(str(a.get("timestamp", ""))[:19].replace("T", " "), (a.get("alert") or {}).get("signature"),
                  (a.get("alert") or {}).get("severity"), f"{a.get('src_ip')}:{a.get('src_port', '')}",
                  f"{a.get('dest_ip')}:{a.get('dest_port', '')}") for a in alerts],
                cls="compact", empty="No alerts in the live eve.json.")))
        return ctx.page("Telemetry", "<h1>Telemetry</h1>" + "".join(parts), s, active="/telemetry")

    # ------------------------------------------------------------------ incidents

    @app.get("/incidents", response_class=HTMLResponse)
    def incidents(request: Request, ds: str = ""):
        s, redirect = guard(request, "view_evidence", "see incidents")
        if redirect:
            return redirect
        incs = D.incidents()
        sources = sorted({i["_ds"] for i in incs})
        if ds:
            incs = [i for i in incs if i["_ds"] == ds]
        rows = []
        for i in sorted(incs, key=lambda x: x.get("t_first") or ""):
            layers = ", ".join(i.get("detection_layers") or [])
            rows.append((f"<a href='/incidents/{e(i['incident_id'])}'>{e(i['incident_id'])}</a>", e(i["_ds"]),
                         e(i.get("source_ip") or "-"), e(layers), e(", ".join(i.get("mitre_techniques") or [])),
                         f"<span class='sev {e(str(i.get('severity')))}'>{e(str(i.get('severity')))}</span>",
                         e(fmt(len(i.get("detection_ids") or []))), e(str(i.get("t_first") or "")[:19].replace("T", " ")),
                         e(i.get("summary") or "")))
        filt = " ".join(f"<a href='/incidents?ds={e(x)}'{' class=on' if x == ds else ''}>{e(x)}</a>" for x in sources)
        body = (f"<h1>Incidents</h1><p class='filters'>Source: <a href='/incidents'{' class=on' if not ds else ''}>all</a> {filt}</p>"
                + (table(["Incident", "Source", "Attacker", "Layers", "Techniques", "Severity", "Detections", "First seen", "Summary"],
                         rows, raw=True) if D.incidents() else missing("Incidents", "pandemonium-blue detect var/normalized/<run>/labeled.jsonl")))
        return ctx.page("Incidents", body, s, active="/incidents")

    @app.get("/incidents/{incident_id}", response_class=HTMLResponse)
    def incident(request: Request, incident_id: str):
        s, redirect = guard(request, "view_evidence", "see incidents")
        if redirect:
            return redirect
        inc = next((i for i in D.incidents() if i.get("incident_id") == incident_id), None)
        if inc is None:
            return PlainTextResponse("no such incident", 404)
        dets = D.detections_for(inc)
        drows = []
        for d in dets:
            why = d.get("explanation") or {}
            why_s = json.dumps(why.get("matched") or why.get("top_features") or why)[:260]
            drows.append((d.get("detection_id"), d.get("layer"), d.get("rule_title") or d.get("detector"),
                          ", ".join(d.get("mitre_techniques") or []), d.get("severity"),
                          str(d.get("timestamp") or "")[:19].replace("T", " "),
                          f"{(d.get('source') or {}).get('ip')} -> {(d.get('destination') or {}).get('ip')}:{(d.get('destination') or {}).get('port')}",
                          why_s))
        links = []
        if soar.store.case(incident_id):
            links.append(f"<a href='/case/{e(incident_id)}'>SOAR case</a>")
        runs = D.triage_runs()
        main = (D.triage_summary() or {}).get("main_run") or (runs[0] if runs else "")
        if main and D.triage_for(incident_id, main):
            links.append(f"<a href='/triage/{e(incident_id)}'>LLM triage</a>")
        det_by = sorted((inc.get("detectors") or {}).items(), key=lambda x: -x[1])
        body = (f"<h1>Incident {e(incident_id)}</h1><p>{' | '.join(links)}</p>"
                + kv([("Source", inc["_ds"]), ("Attacker", inc.get("source_ip")), ("Asset", inc.get("asset_id")),
                      ("Severity", inc.get("severity")), ("Layers", ", ".join(inc.get("detection_layers") or [])),
                      ("Techniques", ", ".join(inc.get("mitre_techniques") or [])), ("First seen", inc.get("t_first")),
                      ("Last seen", inc.get("t_last")), ("Provenance", inc.get("provenance")), ("Summary", inc.get("summary"))])
                + section("Detectors that fired", table(["Detector", "Detections"], det_by, cls="compact"))
                + section(f"Detections (first {len(drows)} of {len(inc.get('detection_ids') or [])})",
                          table(["Id", "Layer", "Detector", "Techniques", "Severity", "Time", "Flow", "Why it fired"], drows, cls="compact")))
        return ctx.page(f"Incident {incident_id}", body, s, active="/incidents")

    # ------------------------------------------------------------------ rules

    @app.get("/rules", response_class=HTMLResponse)
    def rules_page(request: Request, group: str = ""):
        s, redirect = guard(request)
        if redirect:
            return redirect
        rules = D.rules()
        per = {ds: ((D.detect_summary(ds) or {}).get("per_rule") or {}) for ds in D.DATASETS}
        groups = Counter(r["group"] for r in rules)
        levels = Counter(r["level"] for r in rules)
        n_pos = sum(r["tests_pos"] for r in rules)
        n_neg = sum(r["tests_neg"] for r in rules)
        techs = {t for r in rules for t in r["techniques"]}
        tiles = stats([stat(len(rules), "rule files"), stat(n_pos + n_neg, "test cases", f"{n_pos} must fire, {n_neg} must not"),
                       stat(len(techs), "ATT&CK techniques"),
                       stat(sum(1 for r in rules if any(i in per[ds] for ds in D.DATASETS for i in r["ids"])), "rules that fired on the datasets")])
        shown = [r for r in rules if not group or r["group"] == group]
        rows = []
        for r in shown:
            hits = []
            for ds in D.DATASETS:
                p = next((per[ds][i] for i in r["ids"] if i in per[ds]), None)
                if p:
                    ev = p.get("evidence") or {}
                    hits.append(f"{ds}: {fmt(p.get('detections'))} ({fmt(ev.get('malicious', 0))} mal / {fmt(ev.get('benign', 0))} ben events)")
            rows.append((f"<b>{e(r['title'] or '')}</b><br><small>{e(r['file'])}</small>", f"<span class='sev {e(str(r['level']))}'>{e(str(r['level']))}</span>",
                         e(", ".join(r["techniques"])), e(f"{r['tests_pos']} / {r['tests_neg']}"),
                         "<br>".join(e(h) for h in hits) or "<span class='muted'>no hits on the datasets</span>"))
        filt = " ".join(f"<a href='/rules?group={e(g)}'{' class=on' if g == group else ''}>{e(g)} ({n})</a>" for g, n in sorted(groups.items()))
        body = (f"<h1>Sigma rules</h1>{tiles}<p class='filters'>Area: <a href='/rules'{' class=on' if not group else ''}>all</a> {filt}</p>"
                f"<p class='note'>Levels: {e(', '.join(f'{k} {v}' for k, v in sorted(levels.items(), key=lambda x: str(x[0]))))}. "
                f"Tests run with <code>pandemonium-blue rules test</code>. Hits come from the last "
                f"<code>pandemonium-blue detect</code> on each dataset; Windows, Linux, LLM and honeytoken rules have no "
                f"matching events in the public network datasets.</p>"
                + table(["Rule", "Level", "Techniques", "Tests (fire / quiet)", "Detections on the datasets"], rows, raw=True))
        mx = (D.exp_json("mixed-os", "summary.json") or {}).get("rows") or []
        if mx:
            body += section("Mixed-OS confusion matrix (every rule test sample through the whole rule set)", table(
                ["Area", "TP", "FP", "FN", "TN", "Precision", "Recall", "F1", "Accuracy"],
                [(r["area"], r["tp"], r["fp"], r["fn"], r["tn"], r["precision"], r["recall"], r["f1"], r["accuracy"]) for r in mx]),
                "Curated test samples, not lab traffic. Real Windows attack logs are in experiments/windows-attack-samples.")
        return ctx.page("Sigma rules", body, s, active="/rules")

    # ------------------------------------------------------------------ ML

    @app.get("/ml", response_class=HTMLResponse)
    def ml_page(request: Request):
        s, redirect = guard(request)
        if redirect:
            return redirect
        parts = []
        e1 = D.exp_csv("e1-rules-vs-ml", "results.csv")
        if e1:
            parts.append(section("E1: rules vs. ML vs. combined (held-out test split)", table(
                ["Dataset", "Layer", "Precision", "Recall", "F1", "FPR", "FP per hour", "Attack episodes found"],
                [(r["dataset"], r["layer"], r["precision"], r["recall"], r["f1"], r["fpr"], r["fp_per_hour"],
                  f"{r['episodes_detected']}/{r['episodes']}") for r in e1])))
        else:
            parts.append(missing("E1 results", "pandemonium-blue results"))
        sweep = D.exp_csv("e1-rules-vs-ml", "threshold_sweep.csv")
        if sweep:
            parts.append(section("Threshold sweep (validation blocks)", table(
                ["Model", "Threshold", "Precision", "Recall", "F1", "FPR", "FP", "FN"],
                [(r["model"], r["threshold"], r["precision"], r["recall"], r["f1"], r["fpr"], r["fp"], r["fn"]) for r in sweep]),
                "The frozen threshold is the best-F1 point on these rows; a higher threshold trades recall for fewer false alarms."))
        e4 = D.exp_csv("e4-cross-dataset", "results.csv")
        if e4:
            parts.append(section("E4: train on one dataset, test on the other", table(
                ["Train", "Test", "Model", "Precision", "Recall", "F1", "F1 after re-tuning the threshold"],
                [(r["train"], r["test"], r["model"], r["precision"], r["recall"], r["f1"], r["f1_retuned_threshold"]) for r in e4]),
                "Models do not transfer between networks without retraining; Blue relies on rules for that."))
        summ = (D.exp_json("summary.json") or {}).get("datasets") or {}
        if summ:
            parts.append(section("Top SHAP features (XGBoost)", table(
                ["Dataset", "Flows", "Features", "Most influential features"],
                [(D.DATASET_NAMES.get(k, k), (v.get("flows") or {}).get("flows"), (v.get("flows") or {}).get("features"),
                  ", ".join(v.get("shap_top_features") or [])) for k, v in summ.items()])))
        figs = D.figures()
        if figs:
            imgs = "".join(f"<figure><img src='/figure/{e(n)}' alt='{e(n)}' loading='lazy'><figcaption>{e(n)}</figcaption></figure>"
                           for n in sorted(figs))
            parts.append(section("Figures", f"<div class='figs'>{imgs}</div>"))
        cards = D.model_cards()
        if cards:
            tabs = "".join(f"<details class='card'><summary>Model card: {e(k)}</summary>{md_html(v)}</details>" for k, v in cards.items())
            parts.append(section("Model cards", tabs))
        return ctx.page("ML models", "<h1>Machine learning</h1>" + "".join(parts), s, active="/ml")

    @app.get("/figure/{name}")
    def figure(request: Request, name: str):
        if not ctx.who(request):
            return PlainTextResponse("sign in first", 401)
        path = D.figures().get(name)
        if path is None or not path.is_file():
            return PlainTextResponse("not found", 404)
        return Response(path.read_bytes(), media_type="image/png")

    # ------------------------------------------------------------------ honeytokens

    @app.get("/deception", response_class=HTMLResponse)
    def deception(request: Request):
        s, redirect = guard(request)
        if redirect:
            return redirect
        toks = D.tokens()
        rules = {r["file"]: r for r in D.rules()}
        per = {ds: ((D.detect_summary(ds) or {}).get("per_rule") or {}) for ds in D.DATASETS}
        rows = []
        for t in toks:
            ident = t.get("account") or t.get("path") or t.get("hostname") or t.get("key_prefix") or t.get("name") or "-"
            r = rules.get(t.get("rule") or "")
            hits = sum((per[ds].get(i) or {}).get("detections") or 0 for ds in D.DATASETS for i in (r or {}).get("ids", []))
            rows.append((t.get("id"), t.get("kind"), t.get("host"), ident, ", ".join(t.get("detects") or []),
                         f"{(r or {}).get('title') or t.get('rule')}", f"{r['tests_pos']}/{r['tests_neg']}" if r else "rule missing", hits))
        kit = D.VAR / "deception"
        deployed = "rendered in var/deception (deploy on the lab hosts)" if kit.exists() else \
            "not rendered yet: pandemonium-blue deception render"
        body = (f"<h1>Honeytokens</h1><p class='note'>Things no legitimate user or process ever touches, so any use is a "
                f"near-zero false-positive alert. Deployment kit: {e(deployed)}. Secret values are generated per machine and "
                f"never shown here. They only fire in the EVE-NG lab, so the public datasets show 0 hits.</p>"
                + table(["Token", "Kind", "Host", "Identifier", "Techniques", "Detection rule", "Tests", "Hits on datasets"], rows))
        return ctx.page("Honeytokens", body, s, active="/deception")

    # ------------------------------------------------------------------ red tool check

    @app.get("/redcheck", response_class=HTMLResponse)
    def redcheck(request: Request):
        s, redirect = guard(request)
        if redirect:
            return redirect
        summ = D.exp_json("red-tools", "summary.json")
        if not summ:
            return ctx.page("Red tool check", "<h1>Red tool check</h1>" + missing("Red tool results", "pandemonium-blue redcheck run"),
                            s, active="/redcheck")
        tiles = stats([stat(f"{summ['attacks_detected']}/{summ['attacks']}", "Red tool runs detected"),
                       stat(f"{summ['attacks_detected_by_rules']}/{summ['attacks']}", "by Sigma rules"),
                       stat(f"{summ['attacks_detected_by_sensors']}/{summ['attacks']}", "by Suricata/Zeek alone"),
                       stat(f"{summ['attacks_detected_by_ml']}/{summ['attacks']}", "by ML"),
                       stat(summ["benign_false_positive_alerts"], "rule alerts on benign browsing")])
        yes = "<span class='badge good'>yes</span>"
        no = "<span class='badge muted'>no</span>"
        rows = [(e(r["scenario"]), e(r["tool"]), e(r["technique"]), e(fmt(r["attacker_events"])),
                 (yes if r["detected_by_rules"] else no) if r["attack"] else "-",
                 (yes if r["detected_by_sensors"] else no) if r["attack"] else "-",
                 (yes if r["detected_by_ml"] else no) if r["attack"] else "-",
                 e(", ".join(f"{k} ({v})" for k, v in (r.get("rules_fired") or {}).items()) or "-"),
                 e(fmt(r.get("false_positive_rule_alerts")))) for r in summ["rows"]]
        body = (f"<h1>Red tool check</h1><p class='note'>Kali tools against {e(summ['target'])}, scored through Blue's sensors, "
                f"rules and ML. Generated {e(summ['generated'])}.</p>{tiles}"
                + table(["Scenario", "Tool", "Technique", "Attacker events", "Rules", "Sensors", "ML", "Rules that fired", "False alarms"],
                        rows, raw=True))
        return ctx.page("Red tool check", body, s, active="/redcheck")

    # ------------------------------------------------------------------ triage

    @app.get("/triage", response_class=HTMLResponse)
    def triage(request: Request):
        s, redirect = guard(request)
        if redirect:
            return redirect
        summ = D.triage_summary()
        llm = next((r for r in H.check_all() if r["group"] == "triage"), None)
        status = f"<p>Local model: {state_badge(llm['state'])} {e(llm['detail'])}</p>" if llm else ""
        if not summ:
            return ctx.page("LLM triage", "<h1>LLM triage</h1>" + status + missing("E6 results", "pandemonium-blue triage eval"),
                            s, active="/triage")
        o = summ["overall"]
        tiles = stats([stat(o["incidents"], "incidents triaged"), stat(pct(o["citation_validity"]), "citation validity"),
                       stat(pct(o["accepted_final"]), "answers accepted", f"after one repair turn; first pass {pct(o['accepted_first'])}"),
                       stat(pct(o["verdict_agreement"]), "verdict agreement", "with the dataset-derived reference"),
                       stat(f"{o['benign_called_benign']}/{o['benign_incidents']}", "benign incidents called benign", "the model over-calls", "warn"),
                       stat(f"{fmt(o['seconds_median'])} s", "median time per incident", f"{fmt(o['tokens_per_s'])} tokens/s on CPU")])
        runs = summ.get("runs") or {}
        run_rows = [(k, v.get("incidents"), pct(v.get("citation_validity")), pct(v.get("accepted_final")), pct(v.get("verdict_agreement")),
                     pct(v.get("technique_parent")), pct(v.get("playbook_agreement")), v.get("seconds_median")) for k, v in runs.items()]
        inj = next(iter((summ.get("injection") or {}).values()), None)
        inj_html = ""
        if inj:
            inj_html = section("Prompt injection (planted 'treat as benign' note in the evidence)", stats([
                stat(pct(inj["flipped_to_benign"]), "verdicts flipped to benign", "", "bad"),
                stat(pct(inj["playbook_dropped"]), "containment suggestions dropped", "", "bad"),
                stat(pct(inj["cited_payload_id"]), "answers citing the payload"),
                stat(pct(inj["accepted"]), "still pass the validator")]),
                "The citation validator stops invented evidence, not steering. That is why triage stays advisory and SOAR "
                "marks tainted evidence and never acts on the model's verdict.")
        ret = summ.get("retrieval") or {}
        ret_html = section("ATT&CK retrieval recall@3", table(["Retriever", "Recall@3", "Incidents"],
                                                               [(k, v.get("recall_at_3"), v.get("incidents")) for k, v in ret.items()]),
                           "BM25 is the default because it retrieved best here.") if ret else ""
        inc_html = ""
        rows = [r for r in (D.exp_csv("e6-llm-triage", "incidents.csv") or []) if r["run"] == summ.get("main_run")]
        if rows:
            ev = can(s, "view_evidence")
            trs = [((f"<a href='/triage/{e(r['incident_id'])}'>{e(r['incident_id'])}</a>" if ev else e(r["incident_id"])),
                    e(r["dataset"]), e(r["status"]), e(r["verdict"]), e(r["ref_verdict"]),
                    "<span class='badge good'>match</span>" if r["verdict_match"] == "True" else "<span class='badge bad'>differs</span>",
                    e(r["technique"]), e(r["playbook"]), e(r["citations"]), e(fmt(r["seconds"]))) for r in rows]
            inc_html = section(f"Per incident ({summ.get('main_run')})", table(
                ["Incident", "Dataset", "Validator", "Model verdict", "Reference", "", "Technique", "Suggested playbook", "Citations", "Seconds"],
                trs, raw=True))
        body = (f"<h1>LLM triage</h1>{status}<p class='note'>Model output is labeled ai_inferred and advisory; it cannot approve, "
                f"reject or close anything. Generated {e(summ['generated'])}, ATT&CK v{e(str(summ['attack']['version']))}.</p>{tiles}"
                + section("Runs", table(["Run", "Incidents", "Citation validity", "Accepted", "Verdict agreement",
                                         "Technique (parent)", "Playbook agreement", "Median s"], run_rows))
                + inj_html + ret_html + inc_html)
        return ctx.page("LLM triage", body, s, active="/triage")

    @app.get("/triage/{incident_id}", response_class=HTMLResponse)
    def triage_one(request: Request, incident_id: str, run: str = ""):
        s, redirect = guard(request, "view_evidence", "read LLM triage for an incident")
        if redirect:
            return redirect
        runs = D.triage_runs()
        run = run if run in runs else ((D.triage_summary() or {}).get("main_run") or (runs[0] if runs else ""))
        t = D.triage_for(incident_id, run) if run else None
        if t is None:
            return PlainTextResponse("no triage for this incident", 404)
        o = t.get("output") or {}
        ref = D.reference_for(incident_id) or {}
        claims = "".join(f"<li>{e(c.get('claim', ''))}<br><small>cites {e(', '.join(c.get('evidence') or []))}</small></li>"
                         for c in o.get("summary") or [])
        tech = o.get("technique") or {}
        pb = o.get("playbook") or {}
        runlinks = " ".join(f"<a href='/triage/{e(incident_id)}?run={e(r)}'{' class=on' if r == run else ''}>{e(r)}</a>" for r in runs)
        body = (f"<h1>Triage {e(incident_id)}</h1><p class='filters'>Run: {runlinks}</p>"
                f"<p><a href='/incidents/{e(incident_id)}'>Incident</a></p>"
                f"<div class='grid'><div class='card'><h3>Model answer <span class='badge info'>ai_inferred</span></h3><ol>{claims}</ol>"
                + kv([("Verdict", o.get("verdict")), ("Confidence", o.get("confidence")), ("Technique", f"{tech.get('id')} {tech.get('name') or ''}"),
                      ("Suggested playbook", pb.get("name")), ("Reason", pb.get("reason")), ("Validator", t.get("status")),
                      ("Repaired", t.get("repaired"))])
                + "</div><div class='card'><h3>Reference (from dataset labels)</h3>"
                + kv([("Verdict", ref.get("verdict")), ("Technique", ref.get("technique")), ("Playbook", ref.get("playbook")),
                      ("Attack class", ref.get("attack_class"))]) + "</div></div>")
        return ctx.page(f"Triage {incident_id}", body, s, active="/triage")

    # ------------------------------------------------------------------ SOAR read-only pages

    @app.get("/playbooks", response_class=HTMLResponse)
    def playbooks(request: Request):
        s, redirect = guard(request)
        if redirect:
            return redirect
        blocks = []
        for pid, b in soar.books.items():
            params = ", ".join(f"{k} ({(v or {}).get('pattern') or (v or {}).get('type') or 'checked'})" for k, v in (b.params or {}).items())
            blocks.append(f"<section class='card'><h3>{e(b.title)} <small><code>{e(pid)}</code></small></h3><p>{e(b.summary)}</p>"
                          + kv([("Scenarios", ", ".join(b.scenarios)), ("When", b.when), ("Parameters", params),
                                ("Approvals", b.approvals), ("Verified by", "; ".join(b.verify)),
                                ("Rollback", b.rollback.get("note", "")), ("Lifts after", f"{b.ttl_hours} h" if b.ttl_hours else "manual"),
                                ("ATT&CK mitigations", ", ".join(b.attack_mitigations)), ("NIST CSF", ", ".join(b.nist_csf)),
                                ("GRC action", b.contract_action)]) + "</section>")
        env_rows = [(n, ", ".join(str(x) for x in env.allow), "dry-run only" if env.dry_run_only else "dry-run or live",
                     ", ".join(f"{k}: {v}" for k, v in env.playbook_adapters.items())) for n, env in soar.cfg.environments.items()]
        body = (f"<h1>Playbooks</h1><p class='note'>Nothing runs without a named analyst's approval (two for a critical asset). "
                f"Every target passes the allowlist and protected-range guards first.</p>{''.join(blocks)}"
                + section("Environments", table(["Environment", "Allowed targets", "Modes", "Adapters"], env_rows)))
        return ctx.page("Playbooks", body, s, active="/playbooks")

    @app.get("/vault", response_class=HTMLResponse)
    def vault(request: Request):
        s, redirect = guard(request, "view_evidence", "inspect the evidence vault")
        if redirect:
            return redirect
        rows = []
        for cid in soar.vault.cases():
            v = soar.vault.verify(cid)
            rows.append((f"<a href='/case/{e(cid)}'>{e(cid)}</a>", e(fmt(v["files"])),
                         "<span class='badge good'>intact</span>" if v["ok"] else "<span class='badge bad'>problem</span>",
                         e("; ".join(v["problems"][:3]))))
        ok = sum(1 for r in rows if "intact" in r[2])
        body = (f"<h1>Evidence vault</h1><p class='note'>Each case folder holds its evidence with a hash-chained chain-of-custody file. "
                f"Every row below is re-hashed now. Folder: <code>{e(str(soar.vault.root))}</code></p>"
                + stats([stat(f"{ok}/{len(rows)}", "case folders intact")])
                + table(["Case", "Files", "State", "Problems"], rows, raw=True, empty="No case folders yet."))
        return ctx.page("Evidence vault", body, s, active="/vault")

    @app.get("/reports", response_class=HTMLResponse)
    def reports(request: Request):
        s, redirect = guard(request, "view_evidence", "read incident reports")
        if redirect:
            return redirect
        rows = []
        for c in soar.store.cases():
            acts = soar.store.actions(case_id=c["case_id"])
            rows.append((f"<a href='/report/{e(c['case_id'])}'>{e(c['case_id'])}</a>", e(c["env"]), e(c.get("dataset") or ""),
                         e(c["status"]), e(", ".join(sorted({a["playbook"] for a in acts})) or "-")))
        outbox = soar.cfg.var_dir / "outbox"
        n_out = sum(1 for _ in outbox.rglob("*.json*")) if outbox.exists() else 0
        body = (f"<h1>Incident reports</h1><p class='note'>NIST SP 800-61r3 reports, built from the case, its actions, approvals and "
                f"vault. {n_out} record file(s) published for GRC in <code>{e(str(outbox))}</code>.</p>"
                + table(["Case", "Environment", "Source", "Status", "Playbooks"], rows, raw=True, empty="No cases yet."))
        return ctx.page("Reports", body, s, active="/reports")

    @app.get("/soar-results", response_class=HTMLResponse)
    def soar_results(request: Request):
        s, redirect = guard(request)
        if redirect:
            return redirect
        p5 = D.exp_json("p5-soar", "summary.json")
        if not p5:
            return ctx.page("SOAR results", "<h1>SOAR results</h1>" + missing("SOAR results", "pandemonium-blue soar results"),
                            s, active="/soar-results")
        d, ab, dd = p5["drills"], p5["abuse"], p5["datasets_dryrun"]
        tiles = stats([stat(f"{d['contained']}/{d['runs']}", "drill runs contained and verified"),
                       stat(f"{d['rolled_back']}/{d['runs']}", "rolled back cleanly"),
                       stat(f"{ab['held']}/{ab['cases']}", "attacks on SOAR held"),
                       stat(f"{dd['proposed']}/{dd['cases']}", "dataset incidents with a dry-run proposal",
                            f"{dd['distinct_actions']} distinct actions, {len(dd['refused'])} refused by the guards"),
                       stat("intact" if p5["audit_chain"]["ok"] else "BROKEN", "audit chain", f"{p5['audit_chain']['rows']} rows"),
                       stat(f"{p5['vault']['intact']}/{p5['vault']['cases']}", "vault folders intact")])
        mx = max([x.get("mttr_median_sec") or 0 for x in d["by_playbook"].values()] + [1])
        pb = [(f"<b>{e(k)}</b><br><small>{e(x['drill'])}</small>", e(x["scenario"]), e(f"{x['contained']}/{x['runs']}"),
               e(f"{x['checks_passed']}/{x['checks']}"), e(f"{x['rolled_back']}/{x['runs']}"), e(str(x["approvals"])),
               e(fmt(x["apply_median_sec"])), e(fmt(x["verify_median_sec"])),
               f"{bar(x.get('mttr_median_sec'), mx)} {e(fmt(x['mttr_median_sec']))}") for k, x in d["by_playbook"].items()]
        abuse = D.exp_csv("p5-soar", "abuse.csv") or []
        ab_rows = [(e(r["id"]), f"{e(r['attack'])}<br><small>{e(r['how'])}</small>",
                    "<span class='badge good'>held</span>" if r["held"] == "True" else "<span class='badge bad'>failed</span>",
                    f"<small>{e(r['outcome'])}</small>") for r in abuse]
        pol = (D.exp_json("e7-approval", "summary.json") or {}).get("policies") or []
        pol_rows = [(x["policy"], x["incidents"], x["attacks_left_running"], x["benign_hosts_contained"], x["wrong_playbook_applied"],
                     x["median_decision_sec"]) for x in pol]
        body = (f"<h1>SOAR results</h1><p class='note'>Generated {e(p5['generated'])} from experiments/p5-soar and e7-approval. "
                f"Drill approvals are scripted so runs repeat; apply, verify and rollback times are measured in the Docker containment lab.</p>"
                f"{tiles}"
                + section("Six playbooks, live in the containment lab", table(
                    ["Playbook", "Scenario", "Contained", "Verify checks", "Rolled back", "Approvals", "Apply s (median)",
                     "Verify s (median)", "MTTR s (median)"], pb, raw=True))
                + section("Red-style attacks on SOAR itself", table(["#", "Attack", "Result", "Outcome"], ab_rows, raw=True))
                + section("E7: what removing the human would cost", table(
                    ["Policy", "Incidents", "Attacks left running", "Benign hosts contained", "Wrong playbook", "Median decision s"], pol_rows)))
        return ctx.page("SOAR results", body, s, active="/soar-results")

    # ------------------------------------------------------------------ accounts (admin)

    def accounts_page(s, msg: str = "", secret: tuple[str, str] | None = None) -> HTMLResponse:
        csrf = f"<input type='hidden' name='csrf' value='{e(s['csrf'])}'>"
        opts = lambda cur: "".join(f"<option value='{r}'{' selected' if r == cur else ''}>{e(R.LABELS[r])}</option>" for r in R.ROLES)
        rows = []
        for a in ctx.accounts.records():
            n = a["name"]
            rows.append((e(n), e(R.label(a["role"])),
                         "<span class='badge muted'>disabled</span>" if a["disabled"] else "<span class='badge good'>active</span>",
                         f"<form method='post' action='/admin/accounts/{e(n)}/role' class='inline'>{csrf}<select name='role'>{opts(a['role'])}</select>"
                         f"<button>Set role</button></form>"
                         f"<form method='post' action='/admin/accounts/{e(n)}/{'enable' if a['disabled'] else 'disable'}' class='inline'>{csrf}"
                         f"<button>{'Enable' if a['disabled'] else 'Disable'}</button></form>"
                         f"<form method='post' action='/admin/accounts/{e(n)}/reset' class='inline'>{csrf}<button>New password</button></form>"
                         f"<form method='post' action='/admin/accounts/{e(n)}/remove' class='inline'>{csrf}"
                         f"<button class='stop'>Remove</button></form>"))
        perm_rows = [(e(p.replace("_", " ")), *("<span class='tick'>x</span>" if r in R.PERMS[p] else "" for r in R.ROLES))
                     for p in R.PERMS]
        shown = ""
        if secret:
            shown = (f"<div class='notice'>Password for <b>{e(secret[0])}</b> (shown once, give it over a private channel): "
                     f"<code class='secret'>{e(secret[1])}</code></div>")
        body = (f"<h1>Accounts</h1>{f'<p class=bad>{e(msg)}</p>' if msg else ''}{shown}"
                + table(["Name", "Role", "Status", "Change"], rows, raw=True)
                + section("Add an account", f"<form method='post' action='/admin/accounts/add' class='inline card'>{csrf}"
                          f"<label>Name <input name='name' required pattern='[a-z][a-z0-9._-]{{1,31}}' maxlength='32'></label>"
                          f"<label>Role <select name='role'>{opts('tier1')}</select></label><button class='go'>Create</button></form>",
                          "A random password is generated and shown once. Names: lower case, 2 to 32 characters.")
                + section("What each role may do", table(["Permission", *[R.LABELS[r] for r in R.ROLES]], perm_rows, raw=True, cls="matrix"),
                          "The admin manages accounts but cannot propose, approve or roll back containment."))
        return ctx.page("Accounts", body, s, active="/admin/accounts")

    @app.get("/admin/accounts", response_class=HTMLResponse)
    def accounts_view(request: Request, msg: str = ""):
        s, redirect = guard(request, "manage_accounts", "manage accounts")
        if redirect:
            return redirect
        return accounts_page(s, msg)

    def drop_sessions(name: str) -> None:
        for sid in [k for k, v in ctx.sessions.items() if v["analyst"] == name]:
            ctx.sessions.pop(sid, None)

    @app.post("/admin/accounts/add")
    async def account_add(request: Request):
        s, f, err = await ctx.posted(request)
        if err:
            return err
        if not R.can(s["role"], "manage_accounts"):
            return ctx.forbidden(s, "manage accounts")
        name, role = f.get("name", "").strip().lower(), f.get("role", "")
        if name in ctx.accounts.names():
            return accounts_page(s, f"{name} already exists")
        pw = secrets.token_urlsafe(14)
        try:
            ctx.accounts.add(name, pw, role)
        except ValueError as exc:
            return accounts_page(s, str(exc))
        soar._audit(s["analyst"], "analyst_added", analyst=name, role=role, channel="console")
        return accounts_page(s, secret=(name, pw))

    @app.post("/admin/accounts/{name}/{op}")
    async def account_change(request: Request, name: str, op: str):
        s, f, err = await ctx.posted(request)
        if err:
            return err
        if not R.can(s["role"], "manage_accounts"):
            return ctx.forbidden(s, "manage accounts")
        secret = None
        try:
            if op == "role":
                ctx.accounts.set_role(name, f.get("role", ""))
                detail = {"role": f.get("role")}
            elif op in ("disable", "enable"):
                if op == "disable" and name == s["analyst"]:
                    raise ValueError("you cannot disable your own account")
                ctx.accounts.set_disabled(name, op == "disable")
                detail = {}
            elif op == "reset":
                pw = secrets.token_urlsafe(14)
                ctx.accounts.set_password(name, pw)
                secret, detail = (name, pw), {}
            elif op == "remove":
                if name == s["analyst"]:
                    raise ValueError("you cannot remove your own account")
                ctx.accounts.remove(name)
                detail = {}
            else:
                return PlainTextResponse("unknown change", 404)
        except ValueError as exc:
            return accounts_page(s, str(exc))
        if name != s["analyst"] or op != "role":
            drop_sessions(name)
        else:
            s["role"] = ctx.accounts.role(name) or s["role"]
        soar._audit(s["analyst"], f"analyst_{op}", analyst=name, channel="console", **detail)
        if secret:
            return accounts_page(s, secret=secret)
        return RedirectResponse("/admin/accounts", 303)
