"""``soar`` commands (Phase 5: human-approved containment).

    pandemonium-blue soar analyst add NAME [--role ROLE]      # console account (password prompted or generated)
    pandemonium-blue soar analyst list | role NAME --role R | disable NAME | enable NAME | reset NAME
    pandemonium-blue soar lab up | down | status               # Docker containment lab (docker/soarlab)
    pandemonium-blue soar ingest datasets | redcheck           # open cases from Blue's incidents
    pandemonium-blue soar list | show CASE
    pandemonium-blue soar propose CASE [--playbook P] [--mode dry-run|live]
    pandemonium-blue soar approve ACTION --as NAME | reject ACTION --as NAME --reason R | rollback ACTION --as NAME
    pandemonium-blue soar drill [NAME ...] [--runs N] [--wait-ui]   # attack, detect, approve, contain, verify, roll back
    pandemonium-blue soar serve [--port 8765]                  # the Blue console (same as `console serve`)
    pandemonium-blue soar report CASE | --all                  # NIST SP 800-61r3 reports + GRC incident records
    pandemonium-blue soar verify                               # audit chain and every vault folder
    pandemonium-blue soar halt | resume                        # kill switch
    pandemonium-blue soar sweep                                # expire stale proposals, lift containments past their TTL
    pandemonium-blue soar abuse                                # Red-style attacks on SOAR itself
    pandemonium-blue soar results                              # experiments/p5-soar and e7-approval, results page
    pandemonium-blue soar watch [--env lab] [--once]            # new Wazuh alerts -> cases, by itself
    pandemonium-blue soar check [--reach]                      # ready for the range? keys, addresses, assets
    pandemonium-blue soar assets import FILE [--check]         # GRC's inventory -> configs/assets/lab-assets.json
"""
from __future__ import annotations

import argparse
import getpass
import json
import os
import secrets
import sys
from pathlib import Path


def _soar(args):
    from .soar import config
    from .soar.engine import Soar

    var = Path(args.var) if getattr(args, "var", None) else None
    config.load_secrets((var or config.VAR) / "range.env")
    config.load_secrets(config.VAR.parent / "localsite" / "site.env")   # the test shop's admin token, if made
    cfg = config.load(var_dir=var)
    return Soar(cfg)


def _connect_grc(soar, background: bool = True, refresh_sec: float = 0) -> None:
    """Integrated mode: use GRC's criticality tiers and send every settled case to GRC."""
    from .soar import deliver, ingest
    if deliver.attach(soar, background=background, refresh_sec=refresh_sec):
        t = ingest.use_grc_tiers()
        print(f"GRC: {t['tiers']} criticality tiers from {t['source']}; settled cases are sent by themselves", flush=True)


def _password(name: str) -> str:
    from .soar.auth import Accounts
    if not sys.stdin.isatty():
        raise ValueError("approvals from the CLI need a terminal to type the password")
    return getpass.getpass(f"password for {name}: ")


def _check_analyst(soar, name: str, perm: str) -> None:
    from .console import roles
    from .soar.auth import Accounts
    acc = Accounts(soar.cfg.var_dir / "analysts.json")
    if name not in acc.names():
        raise ValueError(f"no analyst {name!r}; add one with `soar analyst add {name}`")
    if not roles.can(acc.role(name), perm):
        soar._audit(name, "forbidden", what=perm, channel="cli")
        raise ValueError(f"{name} is {roles.label(acc.role(name))}; that role cannot {perm.replace('_', ' ')}")
    if not acc.check(name, _password(name)):
        soar._audit(name, "login_failed", channel="cli")
        raise ValueError("wrong password")


def cmd_analyst(args) -> int:
    from .soar.auth import Accounts
    soar = _soar(args)
    acc = Accounts(soar.cfg.var_dir / "analysts.json")
    if args.action == "list":
        for r in acc.records():
            print(f"{r['name']:<20} {r['role']:<10} {'disabled' if r['disabled'] else 'active'}")
        return 0
    if not args.name:
        raise ValueError("give the account name")
    if args.action in ("role", "disable", "enable", "reset"):
        if args.action == "role":
            acc.set_role(args.name, args.role)
        elif args.action in ("disable", "enable"):
            acc.set_disabled(args.name, args.action == "disable")
        else:
            pw = secrets.token_urlsafe(14)
            acc.set_password(args.name, pw)
            print(f"new password for {args.name} (shown once): {pw}")
        soar._audit("soar:cli", f"analyst_{args.action}", analyst=args.name, **({"role": args.role} if args.action == "role" else {}))
        print(f"{args.name}: {args.action} done")
        return 0
    if args.generate or not sys.stdin.isatty():
        pw = secrets.token_urlsafe(14)
        acc.add(args.name, pw, args.role)
        print(f"analyst {args.name} ({args.role}) created. Password (shown once): {pw}")
    else:
        pw = getpass.getpass("new password (10+ characters): ")
        if pw != getpass.getpass("again: "):
            raise ValueError("passwords differ")
        acc.add(args.name, pw, args.role)
        print(f"analyst {args.name} ({args.role}) created")
    soar._audit("soar:cli", "analyst_added", analyst=args.name, role=args.role)
    return 0


def cmd_lab(args) -> int:
    from .soar import lab
    if args.action == "up":
        print(lab.up(build=not args.no_build))
    elif args.action == "down":
        print(lab.down())
    rows = lab.status() if args.action in ("up", "status") else []
    for name, ok, detail in rows:
        print(f"{'PASS' if ok else 'FAIL'}  {name:<26} {detail}")
    return 0 if all(ok for _, ok, _ in rows) else 1


def cmd_ingest(args) -> int:
    from .soar import ingest
    soar = _soar(args)
    items = ingest.load_datasets(args.names or ("cic-friday", "unsw-0122")) if args.source == "datasets" \
        else ingest.load_redcheck(args.names or None)
    cases = ingest.open_cases(soar, items)
    tainted = sum(1 for c in cases if (c.get("taint") or {}).get("tainted"))
    print(f"{len(cases)} cases from {args.source} ({tainted} with tainted evidence)")
    if args.propose:
        n_ok = n_ref = 0
        for c in cases:
            try:
                a = soar.propose(c["case_id"], mode="dry-run")
                n_ok += 1
                print(f"  {c['case_id']}  {a['playbook']:<30} {json.dumps(a['params'])}")
            except Exception as exc:
                n_ref += 1
                print(f"  {c['case_id']}  refused: {exc}")
        print(f"{n_ok} proposals (dry-run), {n_ref} refused by the guards or with no fitting playbook")
    return 0


def cmd_list(args) -> int:
    from .soar import priority
    soar = _soar(args)
    for c in priority.rank(soar.store.cases()):
        acts = soar.store.actions(case_id=c["case_id"])
        last = acts[0] if acts else None
        print(f"{priority.score(c['facts']):>2}  {c['case_id']}  {c['env']:<9} {c['status']:<15} {str(c.get('dataset')):<26} "
              f"{(last['playbook'] + ' ' + last['state'] + ' ' + last['action_id']) if last else ''}")
    return 0


def cmd_show(args) -> int:
    from .soar import report
    soar = _soar(args)
    print(report.to_markdown(report.build(soar, args.case)))
    return 0


def cmd_propose(args) -> int:
    soar = _soar(args)
    a = soar.propose(args.case, args.playbook, mode=args.mode)
    print(f"{a['action_id']}  {a['playbook']}  {json.dumps(a['params'])}  mode={a['mode']}  "
          f"needs {a['required_approvals']} approval(s)  hash={a['params_hash']}")
    return 0


def cmd_approve(args) -> int:
    soar = _soar(args)
    _check_analyst(soar, args.analyst, "approve")
    a = soar.store.action(args.action_id)
    if a is None:
        raise ValueError(f"no action {args.action_id}")
    print(f"{a['playbook']} {json.dumps(a['params'])} mode={a['mode']} hash={a['params_hash']}")
    a = soar.approve(args.action_id, args.analyst, args.hash or a["params_hash"], args.comment or "")
    print(f"state: {a['state']}")
    for o in a["outcomes"]:
        for c in o.get("checks", []):
            print(f"  {o['step']}: {c['check']} {c['passed']} {c['detail']}")
    return 0


def cmd_reject(args) -> int:
    soar = _soar(args)
    _check_analyst(soar, args.analyst, "reject")
    _connect_grc(soar, background=False)
    print(soar.reject(args.action_id, args.analyst, args.reason)["state"])
    return 0


def cmd_rollback(args) -> int:
    soar = _soar(args)
    _check_analyst(soar, args.analyst, "rollback")
    _connect_grc(soar, background=False)
    a = soar.rollback(args.action_id, args.analyst, args.reason or "")
    print(a["state"])
    return 0


def cmd_drill(args) -> int:
    from .soar import chains, drill, lab, results
    known = {**drill.DRILLS, **chains.CHAINS}
    names = args.names or list(drill.DRILLS)
    unknown = [n for n in names if n not in known]
    if unknown:
        print(f"unknown drill {', '.join(unknown)}; choose from: {', '.join(known)}")
        return 2
    if args.samples:
        os.environ[chains.SAMPLES_ENV] = args.samples
    if "chain-windows" in names:
        try:
            chains.recordings()
        except FileNotFoundError as exc:
            print(exc)
            return 2
    finding = json.loads(Path(args.retest).read_text(encoding="utf-8")) if args.retest else None
    lab.export_env()
    soar = _soar(args)
    _connect_grc(soar, background=False)
    rows = []
    n = 0
    for r in range(1, args.runs + 1):
        for name in names:
            n += 1
            run_id = f"run-{args.run_base + n - 1:04d}"
            rows.append(drill.run_drill(soar, known[name], r, think_seconds=args.think, wait_ui=args.wait_ui,
                                        rollback=not args.no_rollback, run_id=run_id, finding=finding))
    # chains get their own file, so the drill totals keep meaning one attack step each
    out = results.save_drills([x for x in rows if x["drill"] in drill.DRILLS], soar)
    in_chains = [x for x in rows if x["drill"] in chains.CHAINS]
    if in_chains:
        out = results.save_drills(in_chains, soar, "chains.csv")
    print(f"\n{sum(1 for x in rows if x.get('state') == 'contained')}/{len(rows)} contained and verified; results in {out}")
    return 0


def cmd_serve(args) -> int:
    import uvicorn
    from .soar import lab
    from .soar.web import create_app
    lab.export_env()
    soar = _soar(args)
    from .soar.auth import Accounts
    if not Accounts(soar.cfg.var_dir / "analysts.json").names():
        print("no accounts yet: run `pandemonium-blue console bootstrap` (or `soar analyst add NAME --role lead`) first")
        return 1
    if args.host not in ("127.0.0.1", "localhost", "::1"):
        print(f"warning: serving on {args.host}; only bind to the SOC VLAN address in the lab")
    print(f"Blue console on http://{args.host}:{args.port}/")
    _connect_grc(soar, refresh_sec=300)

    def sweeper():   # expire stale proposals and lift containments past their TTL
        import time
        while True:
            time.sleep(60)
            try:
                soar.sweep()
            except Exception as exc:   # keep the UI up; the next sweep tries again
                print(f"sweep failed: {exc}")

    import threading
    threading.Thread(target=sweeper, name="soar-sweep", daemon=True).start()
    uvicorn.run(create_app(soar), host=args.host, port=args.port, log_level="warning")
    return 0


def cmd_report(args) -> int:
    from .soar import report
    soar = _soar(args)
    ids = [c["case_id"] for c in soar.store.cases()] if args.all else [args.case]
    for cid in ids:
        out = report.write(soar, cid, send=not args.no_send)
        d = out.get("delivery")
        grc = (f"  GRC: {d['status']}" + (f" ({d['detail']})" if d["detail"] else "")) if d else \
              ("  GRC: not sent (--no-send)" if out["grc"] else "  GRC: no record (case has no exercise run id)")
        print(f"{cid}: {out['html']}{grc}")
    return 0


def cmd_verify(args) -> int:
    soar = _soar(args)
    chain = soar.store.verify_audit()
    print(f"audit chain: {'intact' if chain['ok'] else 'BROKEN at row ' + str(chain.get('broken_at')) + ': ' + chain['reason']}"
          f" ({chain['rows']} rows)")
    bad = 0
    for cid in soar.vault.cases():
        v = soar.vault.verify(cid)
        if not v["ok"]:
            bad += 1
            print(f"vault {cid}: " + "; ".join(v["problems"]))
    print(f"vault: {len(soar.vault.cases()) - bad}/{len(soar.vault.cases())} case folders intact")
    return 0 if chain["ok"] and not bad else 1


def cmd_halt(args) -> int:
    soar = _soar(args)
    path = soar.cfg.kill_switch_file
    if args.command_name == "halt":
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("halted from the CLI\n", encoding="utf-8")
        soar._audit("soar:cli", "kill_switch_on")
        print(f"kill switch on ({path}); no containment is applied until `soar resume`")
    else:
        path.unlink(missing_ok=True)
        soar._audit("soar:cli", "kill_switch_off")
        print("kill switch off")
    return 0


def cmd_sweep(args) -> int:
    soar = _soar(args)
    _connect_grc(soar, background=False)
    print(soar.sweep())
    return 0


def cmd_abuse(args) -> int:
    from .soar import abuse
    rows = abuse.run(live_lab=args.live)
    held = sum(1 for r in rows if r["held"])
    for r in rows:
        print(f"{'HELD' if r['held'] else 'FAIL'}  {r['id']:<4} {r['attack']:<58} {r['outcome']}")
    print(f"\n{held}/{len(rows)} attacks on SOAR held")
    return 0 if held == len(rows) else 1


def cmd_watch(args) -> int:
    from .soar import watch
    soar = _soar(args)
    triage = None if args.no_triage else watch.llm_triage(args.model)
    var = soar.cfg.var_dir
    if args.source == "localsite":
        from .localsite import site
        fetch = watch.FileFetch(site.LOG, var / "watch-localsite.offset")
        state, env, what = var / "watch-localsite.json", args.env if args.env != "lab" else "local", "the test shop log"
    else:
        fetch, state, env, what = watch.indexer_fetch(), var / "watch.json", args.env, "Wazuh"
    _connect_grc(soar)
    w = watch.Watcher(soar, fetch, env=env, window=args.window, min_severity=args.min_severity,
                      state_path=state, triage=triage, log=lambda m: print(m, flush=True))
    print(f"watching {what} for {env}: every {args.interval:.0f} s, {args.window:.0f} s window, "
          f"sensor alerts from {args.min_severity} up, LLM triage {'on' if triage else 'off'}", flush=True)
    try:
        w.run(interval=args.interval, once=args.once)
    except KeyboardInterrupt:
        pass
    return 0


def cmd_check(args) -> int:
    from .soar import lab, readiness
    lab.export_env()                     # the Docker lab's own keys, for --env docker
    _soar(args)                          # loads var/soar/range.env into the environment
    rows = readiness.check(args.env, reach=args.reach)
    for status, name, detail in rows:
        print(f"{status:<5} {name:<30} {detail}")
    fails = sum(1 for r in rows if r[0] == "FAIL")
    warns = sum(1 for r in rows if r[0] == "WARN")
    print()
    print(f"{fails} to fix, {warns} to look at" if fails or warns else "ready")
    return 1 if fails else 0


def cmd_assets(args) -> int:
    from .soar import readiness
    r = readiness.import_assets(args.file, write=not args.check)
    print(f"{r['assets']} assets in {r['source']}")
    for who, errs in r["errors"].items():
        for e in errs:
            print(f"  ERROR {who}: {e}")
    ch = r["changes"]
    for k in ("added", "removed", "criticality"):
        if ch[k]:
            print(f"  {k}: {', '.join(ch[k])}")
    print(f"  two approvals for: {', '.join(r['critical']) or 'none (no asset is critical)'}")
    if r["errors"]:
        print("nothing written: fix the errors above")
        return 1
    print("written to configs/assets/lab-assets.json" if r["written"] else "checked only (--check); nothing written")
    return 0


def cmd_results(args) -> int:
    from .soar import results
    soar = _soar(args)
    out = results.write_all(soar)
    for k, v in out.items():
        print(f"{k}: {v}")
    return 0


def add_parsers(sub) -> None:
    p = sub.add_parser("soar", help="human-approved containment (Phase 5)")
    p.add_argument("--var", help="state folder (default var/soar)")
    s = p.add_subparsers(dest="soar_cmd", required=True)

    from .console.roles import ROLES
    an = s.add_parser("analyst", help="console accounts and roles")
    an.add_argument("action", choices=["add", "list", "role", "disable", "enable", "reset"])
    an.add_argument("name", nargs="?")
    an.add_argument("--role", default="tier2", choices=list(ROLES) + ["analyst"],
                    help="viewer, tier1, tier2, responder, lead or admin (analyst = tier2)")
    an.add_argument("--generate", action="store_true", help="generate a random password and print it once")
    an.set_defaults(func=cmd_analyst)

    lb = s.add_parser("lab", help="Docker containment lab")
    lb.add_argument("action", choices=["up", "down", "status"])
    lb.add_argument("--no-build", action="store_true")
    lb.set_defaults(func=cmd_lab)

    ing = s.add_parser("ingest", help="open cases from Blue's incidents")
    ing.add_argument("source", choices=["datasets", "redcheck"])
    ing.add_argument("names", nargs="*", help="datasets (cic-friday unsw-0122) or redcheck scenarios")
    ing.add_argument("--propose", action="store_true", help="also raise a dry-run proposal for each case")
    ing.set_defaults(func=cmd_ingest)

    s.add_parser("list", help="cases and their latest action").set_defaults(func=cmd_list)
    sh = s.add_parser("show", help="one case as a report in the terminal")
    sh.add_argument("case")
    sh.set_defaults(func=cmd_show)

    pr = s.add_parser("propose", help="propose containment for a case")
    pr.add_argument("case")
    pr.add_argument("--playbook")
    pr.add_argument("--mode", choices=["dry-run", "live"])
    pr.set_defaults(func=cmd_propose)

    for name, fn in (("approve", cmd_approve), ("reject", cmd_reject), ("rollback", cmd_rollback)):
        x = s.add_parser(name)
        x.add_argument("action_id")
        x.add_argument("--as", dest="analyst", required=True)
        if name == "approve":
            x.add_argument("--hash", help="parameter hash you checked (default: the current one)")
            x.add_argument("--comment")
        else:
            x.add_argument("--reason", required=name == "reject")
        x.set_defaults(func=fn)

    dr = s.add_parser("drill", help="attack, detect, approve, contain, verify, roll back in the Docker lab")
    dr.add_argument("names", nargs="*", help="drills (default: all six), or chain-network, chain-linux, chain-windows")
    dr.add_argument("--runs", type=int, default=1)
    dr.add_argument("--think", type=float, default=0.0, help="seconds each scripted analyst waits before approving")
    dr.add_argument("--wait-ui", action="store_true", help="wait for approvals in the UI instead of scripting them")
    dr.add_argument("--no-rollback", action="store_true")
    dr.add_argument("--run-base", type=int, default=9001, help="first exercise run number (drills use run-9001 up)")
    dr.add_argument("--samples", help="folder of EVTX-ATTACK-SAMPLES for chain-windows "
                                      "(default var/datasets/evtx-attack-samples/repo)")
    dr.add_argument("--retest", metavar="FINDING.json",
                    help="re-run this Red finding's PoC while its asset is contained (M07-04)")
    dr.set_defaults(func=cmd_drill)

    sv = s.add_parser("serve", help="the Blue console (approval UI and every Blue stage)")
    sv.add_argument("--host", default="127.0.0.1")
    sv.add_argument("--port", type=int, default=8765)
    sv.set_defaults(func=cmd_serve)

    rp = s.add_parser("report", help="NIST SP 800-61r3 incident report")
    rp.add_argument("case", nargs="?")
    rp.add_argument("--all", action="store_true")
    rp.add_argument("--no-send", action="store_true", help="write the report only; do not send the incident to GRC")
    rp.set_defaults(func=cmd_report)

    s.add_parser("verify", help="check the audit chain and the evidence vault").set_defaults(func=cmd_verify)
    for name in ("halt", "resume"):
        s.add_parser(name, help="kill switch").set_defaults(func=cmd_halt, command_name=name)
    s.add_parser("sweep", help="expire proposals, lift containments past their TTL").set_defaults(func=cmd_sweep)
    ab = s.add_parser("abuse", help="Red-style attacks on SOAR itself")
    ab.add_argument("--live", action="store_true", help="also run the attacks that need the Docker lab")
    ab.set_defaults(func=cmd_abuse)
    s.add_parser("results", help="write experiments/p5-soar, e7-approval and the results page").set_defaults(func=cmd_results)

    wt = s.add_parser("watch", help="open cases from new Wazuh alerts by itself (only Tier 3/4 low-impact cases are contained by policy)")
    wt.add_argument("--env", default="lab", help="SOAR environment the alerts come from (default lab; local for the test shop)")
    wt.add_argument("--source", default="wazuh", choices=["wazuh", "localsite"],
                    help="wazuh (the indexer) or localsite (the test shop's request log on this PC)")
    wt.add_argument("--interval", type=float, default=30.0, help="seconds between polls")
    wt.add_argument("--window", type=float, default=900.0, help="seconds of events kept for correlation")
    wt.add_argument("--min-severity", default="high", choices=["low", "medium", "high", "critical"],
                    help="sensor alerts at this severity or above become detections on their own")
    wt.add_argument("--no-triage", action="store_true", help="do not ask the local LLM for triage")
    wt.add_argument("--model", help="Ollama model for triage (default qwen2.5:3b)")
    wt.add_argument("--once", action="store_true", help="one poll, then exit")
    wt.set_defaults(func=cmd_watch)

    ck = s.add_parser("check", help="is SOAR ready for the range: keys, addresses, assets, live playbooks")
    ck.add_argument("--env", default="lab")
    ck.add_argument("--reach", action="store_true", help="also connect to every device and the Wazuh indexer")
    ck.set_defaults(func=cmd_check)

    asg = s.add_parser("assets", help="GRC's asset inventory")
    asg.add_argument("action", choices=["import"])
    asg.add_argument("file", help="GRC inventory, CSV or JSON (asset_profile fields)")
    asg.add_argument("--check", action="store_true", help="validate and show changes, write nothing")
    asg.set_defaults(func=cmd_assets)
