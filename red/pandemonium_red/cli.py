"""`pandemo` — the Pandemonium Red console.

Run it with no arguments to drop into the console (Metasploit-style):

    pandemo                         # banner + interactive prompt
    pandemo> check 172.16.10.10     # short commands inside

Or run a single command directly:

    pandemo check http://172.16.10.10:3000
    pandemo allow
    pandemo version

Run a full closed-loop round (targets -> attack -> verify -> publish):

    pandemo run                       # rule brain, HexStrike, standalone
    pandemo run --brain llm           # live LLM brain (Ollama), falls back to rules
    pandemo run --dry-run             # send nothing (pipeline smoke test)

The allowlist is always enforced and only verified findings are published.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__, banner
from .config import load_allowlist
from .exceptions import TargetNotAllowedError
from .executor import DryRunExecutor, HexStrikeExecutor
from .gateway import DEFAULT_GRC_URL, Gateway
from .orchestrator import Campaign
from .planner import LLMPlanner, build_planner

DEFAULT_ALLOWLIST = Path(__file__).resolve().parent.parent / "config" / "allowlist.example.yaml"
DEFAULT_HEXSTRIKE = "http://127.0.0.1:8888"
DEFAULT_OLLAMA = "http://127.0.0.1:11434"


def _color(text: str, code: str) -> str:
    return f"\033[{code}m{text}\033[0m" if banner.supports_color() else text


def _prompt() -> str:
    return _color("pandemo", "38;5;160") + _color(">", "38;5;243") + " "


HELP = """commands:
  check <target>     check one target against the allowlist
  allow              show the active allowlist
  clear              redraw the banner
  help               this help
  exit               leave the console"""


def _check(allowlist, target: str) -> bool:
    target = target.strip()
    if not target:
        print("usage: check <target>")
        return False
    try:
        host = allowlist.enforce(target)
        print(f"  {_color('[+] allowed', '38;5;040')}  {target}  ->  {host}")
        return True
    except TargetNotAllowedError as exc:
        print(f"  {_color('[-] refused', '38;5;196')}  {exc}")
        return False


def _show_allowlist(allowlist) -> None:
    for net in allowlist.networks:
        print(f"  net   {net}")
    for host in sorted(allowlist.hostnames):
        print(f"  host  {host}")


def _console(allowlist_path: Path) -> int:
    allowlist = load_allowlist(allowlist_path)
    print(banner.render(version=__version__, allowlist=str(allowlist_path)))
    print(f"  type {chr(39)}help{chr(39)} for commands, {chr(39)}exit{chr(39)} to quit\n")
    while True:
        try:
            line = input(_prompt()).strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return 0
        if not line:
            continue
        cmd, _, arg = line.partition(" ")
        cmd = cmd.lower()
        if cmd in ("exit", "quit", "q"):
            return 0
        elif cmd in ("help", "?"):
            print(HELP)
        elif cmd == "check":
            _check(allowlist, arg)
        elif cmd == "allow":
            _show_allowlist(allowlist)
        elif cmd == "clear":
            print(banner.render(version=__version__, allowlist=str(allowlist_path)))
        else:
            print(f"  unknown command: {line!r}  (try 'help')")


def _run(args) -> int:
    """Run one closed-loop round: pick targets, attack, verify, publish."""
    allowlist = load_allowlist(args.allowlist)

    # --- executor (the hands) -----------------------------------------
    if args.dry_run:
        executor = DryRunExecutor(allowlist)
        exec_status = "dry-run (no packets sent)"
    else:
        executor = HexStrikeExecutor(allowlist, base_url=args.hexstrike)
        exec_status = f"HexStrike @ {args.hexstrike}"

    # --- planner (the brain) ------------------------------------------
    if args.brain == "llm":
        probe = LLMPlanner(model=args.model, base_url=args.ollama)
        if probe.available():
            planner = build_planner("llm", model=args.model, ollama_url=args.ollama)
            brain_status = f"LLM {args.model} @ {args.ollama} (connected)"
        else:
            planner = build_planner("rule")
            brain_status = (
                f"LLM {args.model} @ {args.ollama} unreachable -> using rule playbook"
            )
    else:
        planner = build_planner("rule")
        brain_status = "rule playbook"

    gateway = Gateway(
        exercise_run_id=args.run_id,
        mode=args.mode,
        base_url=args.grc,
        allowlist=allowlist,
        out_dir=Path(args.out),
    )

    print(_color("  brain   ", "38;5;243") + brain_status)
    print(_color("  hands   ", "38;5;243") + exec_status)
    print(_color("  mode    ", "38;5;243") + f"{args.mode} (run {args.run_id})")
    print()

    campaign = Campaign(gateway, executor, planner=planner)
    result = campaign.run_round(max_attempts=args.max_attempts)

    print("  " + _color(result.summary, "38;5;040"))
    if args.mode == "standalone":
        print(_color("  findings written under: ", "38;5;243") + str(Path(args.out)))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="pandemo", add_help=True, description="Pandemonium Red console")
    parser.add_argument("--allowlist", type=Path, default=DEFAULT_ALLOWLIST, help="path to the allowlist file")
    sub = parser.add_subparsers(dest="command")

    p_check = sub.add_parser("check", help="check one target against the allowlist")
    p_check.add_argument("target")
    sub.add_parser("allow", help="show the active allowlist")
    sub.add_parser("console", help="open the interactive console")
    sub.add_parser("version", help="print the version")

    p_run = sub.add_parser("run", help="run one closed-loop round (attack -> verify -> publish)")
    p_run.add_argument("--brain", choices=["rule", "llm"], default="rule", help="planner: rule playbook or live LLM")
    p_run.add_argument("--model", default="llama3", help="Ollama model name (with --brain llm)")
    p_run.add_argument("--ollama", default=DEFAULT_OLLAMA, help="Ollama server URL")
    p_run.add_argument("--hexstrike", default=DEFAULT_HEXSTRIKE, help="HexStrike API URL")
    p_run.add_argument("--dry-run", action="store_true", help="use the dry-run executor (sends nothing)")
    p_run.add_argument("--mode", choices=["standalone", "integrated"], default="standalone", help="standalone (fixtures+out/) or integrated (GRC)")
    p_run.add_argument("--grc", default=DEFAULT_GRC_URL, help="GRC URL (with --mode integrated)")
    p_run.add_argument("--run-id", default="run-0001", help="exercise run id")
    p_run.add_argument("--out", default="out", help="where standalone findings are written")
    p_run.add_argument("--max-attempts", type=int, default=3, help="max attack attempts per target")

    args = parser.parse_args(argv)

    # No subcommand -> open the console (the base `pandemo`).
    if args.command in (None, "console"):
        return _console(args.allowlist)
    if args.command == "version":
        print(f"pandemo {__version__}")
        return 0
    if args.command == "run":
        return _run(args)

    allowlist = load_allowlist(args.allowlist)
    if args.command == "check":
        return 0 if _check(allowlist, args.target) else 1
    if args.command == "allow":
        _show_allowlist(allowlist)
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
