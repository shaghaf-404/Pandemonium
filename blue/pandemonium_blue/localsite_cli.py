"""``localsite`` commands: a live test on this PC, outside Docker.

    pandemonium-blue localsite serve [--port 8090]     # the test shop on 127.0.0.1
    pandemonium-blue localsite attack [--steps ...]    # brute force, SQL injection, probing (127.0.0.1 only)
    pandemonium-blue localsite demo                    # shop + case watcher + attack, until Ctrl+C
    pandemonium-blue localsite status                  # which shop accounts are locked
"""
from __future__ import annotations

import argparse
import threading
import time


def cmd_serve(args) -> int:
    from .localsite import site
    srv = site.serve(port=args.port)
    print(f"test shop on http://127.0.0.1:{args.port}/  (request log {site.LOG})", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


def cmd_attack(args) -> int:
    from .localsite import attack
    attack.run(args.steps, user=args.user, port=args.port)
    return 0


def cmd_status(args) -> int:
    from .localsite import site
    for user, a in sorted(site.accounts(create=False).items()):
        print(f"{user:<8} {'LOCKED by ' + str(a.get('locked_by')) if a['locked'] else 'active'}")
    return 0


def cmd_demo(args) -> int:
    from .localsite import attack, site
    from .soar import watch
    from .soar_cli import _soar

    srv = site.serve(port=args.port)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    print(f"1. test shop up on http://127.0.0.1:{args.port}/", flush=True)

    soar = _soar(args)
    var = soar.cfg.var_dir
    offset = var / "watch-localsite.offset"
    offset.parent.mkdir(parents=True, exist_ok=True)
    offset.write_text(str(site.LOG.stat().st_size if site.LOG.exists() else 0), encoding="utf-8")  # only this run's requests
    w = watch.Watcher(soar, watch.FileFetch(site.LOG, offset), env="local",
                      window=900, state_path=var / "watch-localsite.json",
                      triage=None if args.no_triage else watch.llm_triage(),
                      log=lambda m: print("   watcher: " + m, flush=True))
    if not args.same_case:
        # each demo run is its own incident; a real watcher adds new evidence to the open case instead
        w.state["open"] = {}
    started = time.time()
    threading.Thread(target=w.run, kwargs={"interval": 5}, daemon=True).start()
    print("2. case watcher reading the shop's request log every 5 s; AI advice "
          + ("on" if w.triage else "off (start the local AI with `pandemonium-blue console llm`, "
                                   "or use Ask the AI on the case page later)"), flush=True)

    print("3. attacking the shop from 127.0.0.1:", flush=True)
    attack.run(port=args.port, log=lambda m: print("   " + m, flush=True))

    deadline = time.time() + 120
    hit = None
    while time.time() < deadline and not hit:
        time.sleep(2)
        hit = next((o["case_id"] for o in w.state["open"].values() if o["last"] >= started), None)
    if not hit:
        print("4. no case within 2 minutes; see the watcher lines above", flush=True)
    else:
        c = soar.store.case(hit)
        f = c["facts"]
        print(f"4. case {c['case_id']}: {c['incident'].get('summary')}", flush=True)
        if c["status"] != "open":
            print(f"   (this attacker's case was already {c['status']}; the new evidence is in its vault)", flush=True)
        print(f"   account under attack: {f.get('user')}, techniques {', '.join(f.get('mitre_techniques') or [])}", flush=True)
        print(f"""
Now in the Blue console (http://127.0.0.1:8765, run-blue -Profile console if it is not up):
  a. Respond > Cases > {c['case_id']}: read the evidence and the AI's advice.
  b. Propose disable_ad_account. Pick dry-run first to see the exact call, then propose it live.
  c. Sign in as a second analyst (tier 2, responder or lead) and approve it.
  d. SOAR locks {f.get('user')} on the shop and checks a sign-in now gets HTTP 423.
  e. `pandemonium-blue localsite status` shows the lock; Roll back unlocks it.
Keep this window open while you do it; Ctrl+C stops the shop and the watcher.""", flush=True)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    srv.shutdown()
    return 0


def add_parsers(sub: argparse._SubParsersAction) -> None:
    from .localsite.attack import STEPS
    p = sub.add_parser("localsite", help="live test on this PC: a small test shop, local attacks, Blue reacting")
    p.add_argument("--var", help="SOAR state folder (default var/soar)")
    s = p.add_subparsers(dest="localsite_cmd", required=True)
    sv = s.add_parser("serve", help="the test shop on 127.0.0.1")
    sv.add_argument("--port", type=int, default=8090)
    sv.set_defaults(func=cmd_serve)
    at = s.add_parser("attack", help="attack the test shop from 127.0.0.1")
    at.add_argument("--steps", nargs="+", default=list(STEPS), choices=list(STEPS))
    at.add_argument("--user", default="alice", help="account to brute-force")
    at.add_argument("--port", type=int, default=8090)
    at.set_defaults(func=cmd_attack)
    dm = s.add_parser("demo", help="shop + case watcher + attack, then you contain it in the console")
    dm.add_argument("--port", type=int, default=8090)
    dm.add_argument("--no-triage", action="store_true", help="skip the local LLM triage")
    dm.add_argument("--same-case", action="store_true",
                    help="add this run's evidence to the case still open from the last run, as the real watcher does")
    dm.set_defaults(func=cmd_demo)
    s.add_parser("status", help="which shop accounts are locked").set_defaults(func=cmd_status)
