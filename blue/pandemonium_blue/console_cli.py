"""``console`` commands: the Blue console and the health checks the launcher uses.

    pandemonium-blue console serve [--host 127.0.0.1] [--port 8765]   # every Blue stage on one role-based site
    pandemonium-blue console bootstrap                                 # first accounts (admin, lead) if missing
    pandemonium-blue console health [--json] [--require GROUP ...]     # what is up; exit 1 if a required part is not
    pandemonium-blue console llm                                       # start the local LLM (Ollama) for triage
    pandemonium-blue console samples [--if-missing]                    # test flows for the ML lab page
"""
from __future__ import annotations

import argparse
import json
import secrets
import time
from pathlib import Path


def _var(args) -> Path:
    from .soar import config
    return Path(args.var) if getattr(args, "var", None) else config.VAR


def cmd_serve(args) -> int:
    from .soar_cli import cmd_serve as serve
    return serve(args)


def cmd_bootstrap(args) -> int:
    """Make the first accounts so the console can be opened at all.

    Passwords go to var/soar/analysts-initial.txt (git-ignored), never to the
    terminal, because the launcher keeps a log of what it prints.
    """
    from .console import roles
    from .soar.auth import Accounts
    var = _var(args)
    acc = Accounts(var / "analysts.json")
    have = {r["role"] for r in acc.records() if not r["disabled"]}
    made = []
    for name, role in (("admin", "admin"), ("lead", "lead")):
        if role in have or (role == "lead" and have & {"lead", "responder"}):
            continue
        if name in acc.names():
            name = f"{name}{secrets.randbelow(900) + 100}"
        pw = secrets.token_urlsafe(14)
        acc.add(name, pw, role)
        made.append((name, role, pw))
    if not made:
        print("accounts: present (" + ", ".join(f"{r['name']} {r['role']}" for r in acc.records()) + ")")
        return 0
    out = var / "analysts-initial.txt"
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("a", encoding="utf-8") as f:
        for name, role, pw in made:
            f.write(f"analyst {name} ({role}) created {time.strftime('%Y-%m-%d %H:%M')}. Password (shown once): {pw}\n")
    for name, role, _ in made:
        print(f"accounts: created {name} ({roles.label(role)}); password in {out}")
    return 0


def cmd_health(args) -> int:
    from .console import health
    rows = health.check_all(force=True)
    if args.json:
        print(json.dumps(rows, indent=2))
    else:
        for r in rows:
            print(f"{r['state'].upper():<5} {r['group']:<16} {r['name']:<22} {r['detail']}")
    bad = [r for r in rows if r["group"] in (args.require or []) and r["state"] != "up"]
    return 1 if bad else 0


def cmd_llm(args) -> int:
    """Start Ollama with Blue's model folder (fetching the CPU build once if needed) and make sure the model is there.

    Unlike `triage setup` this does not rebuild the ATT&CK index, so it is quick on every start.
    """
    from .triage import setup
    from .triage.ollama import DEFAULT_MODEL
    from .triage_cli import _client_and_server
    client = _client_and_server()
    setup.pull(client, DEFAULT_MODEL)
    print(f"llm: Ollama {client.version()} at {client.host}, model {DEFAULT_MODEL} ready")
    return 0


def cmd_samples(args) -> int:
    """Copy a few hundred held-out test flows into var/console for the ML lab page."""
    from .console import mlbank
    if args.if_missing and mlbank.BANK.is_file():
        print(f"samples: present ({mlbank.BANK})")
        return 0
    if not (mlbank.MODELS / "meta.json").is_file():
        print("samples: skipped, no trained models (run `pandemonium-blue ml train`)")
        return 3
    try:
        counts = mlbank.build()
    except ImportError as exc:
        print(f"samples: skipped, the ML packages are missing ({exc}); pip install -e \".[ml]\"")
        return 3
    except FileNotFoundError as exc:
        print(f"samples: skipped, {exc}")
        return 3
    for ds, c in counts.items():
        print(f"samples: {ds} {c['rows']} flows ({c['malicious']} malicious) from {c['test_rows']:,} test flows")
    return 0


def add_parsers(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser("console", help="the Blue console: every stage on one role-based site, and health checks")
    p.add_argument("--var", help="state folder (default var/soar)")
    s = p.add_subparsers(dest="console_cmd", required=True)
    sv = s.add_parser("serve", help="run the console (approval queue, telemetry, detection, triage, results)")
    sv.add_argument("--host", default="127.0.0.1")
    sv.add_argument("--port", type=int, default=8765)
    sv.set_defaults(func=cmd_serve)
    s.add_parser("bootstrap", help="create the first admin and lead accounts if there are none").set_defaults(func=cmd_bootstrap)
    s.add_parser("llm", help="start the local LLM for triage (Ollama + qwen2.5:3b)").set_defaults(func=cmd_llm)
    sm = s.add_parser("samples", help="test flows for the ML lab page (from the held-out test blocks)")
    sm.add_argument("--if-missing", action="store_true", help="do nothing if the bank exists")
    sm.set_defaults(func=cmd_samples)
    h = s.add_parser("health", help="check every Blue service")
    h.add_argument("--json", action="store_true")
    h.add_argument("--require", nargs="*", choices=["platform", "telemetry", "triage", "containment lab"],
                   help="exit 1 unless every check in these groups is up")
    h.set_defaults(func=cmd_health)
