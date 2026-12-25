"""``pandemo-orchestrate`` command line.

The command is intentionally a conductor, not a scanner: it invokes the real
Red CLI (or reads a synthetic Red fixture), consumes Blue incident records,
and talks to GRC over its documented REST API.  A degraded peer is reported,
not hidden and not fatal.
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from .client import ResilientClient
from .contracts import ContractError, Contracts
from .orchestrator import Orchestrator
from .red import RedRunner


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pandemo-orchestrate",
        description="E08 closed-loop conductor: GRC -> Red -> Blue -> GRC",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run", help="run one or more closed exercise rounds")
    run.add_argument("--grc-url", default=os.environ.get("PANDEMONIUM_GRC_URL", "http://127.0.0.1:8765"),
                     help="GRC base URL (default: PANDEMONIUM_GRC_URL or loopback:8765)")
    run.add_argument("--asset-id", default="WEB-01", help="asset whose risk is read (default WEB-01)")
    run.add_argument("--rounds", type=int, default=2,
                     help="rounds to run; round 2 is the evasion/adaptation round (default 2)")
    run.add_argument("--scenario", default="S1", help="scenario tag written to run_window (default S1)")
    run.add_argument("--out", default="out", help="report, ledger and run-window directory")
    run.add_argument("--ledger", default="", help="ledger JSONL path (default OUT/ledger.jsonl)")
    run.add_argument("--run-id", action="append", default=[], help="explicit run id (repeatable)")
    run.add_argument("--red-findings-file", action="append", default=[],
                     help="Red finding JSON/JSONL fixture (repeatable per round)")
    run.add_argument("--incidents-file", action="append", default=[],
                     help="Blue incident JSON/JSONL fixture (repeatable per round)")
    run.add_argument("--incidents-url", action="append", default=[],
                     help="Blue incident HTTP endpoint (repeatable)")
    run.add_argument("--red-target", default="", help="allowlisted URL for a real Red webcheck run")
    run.add_argument("--red-command", default="",
                     help="Red CLI command prefix (default: python -m pandemonium_red.cli)")
    run.add_argument("--red-arg", action="append", default=[],
                     help="extra Red CLI argument, repeatable (e.g. --red-arg=--login-url)")
    run.add_argument("--red-evasion-arg", action="append", default=[],
                     help="extra Red CLI argument used only in the evasion round")
    run.add_argument("--red-timeout", type=float, default=60.0)
    run.add_argument("--timeout", type=float, default=3.0, help="HTTP request timeout in seconds")
    run.add_argument("--attempts", type=int, default=3, help="bounded attempts per HTTP request")
    run.add_argument("--backoff", type=float, default=0.05, help="initial exponential backoff in seconds")
    run.add_argument("--max-backoff", type=float, default=1.0)
    run.add_argument("--breaker-threshold", type=int, default=3)
    run.add_argument("--breaker-cooldown", type=float, default=5.0)
    return parser


def _build(args: argparse.Namespace) -> Orchestrator:
    contracts = Contracts()
    client = ResilientClient(
        args.grc_url,
        timeout=args.timeout,
        attempts=args.attempts,
        backoff=args.backoff,
        max_backoff=args.max_backoff,
        breaker_threshold=args.breaker_threshold,
        breaker_cooldown=args.breaker_cooldown,
    )
    red_runner = RedRunner(
        args.red_command or None,
        target=args.red_target,
        asset_id=args.asset_id,
        out_dir=Path(args.out) / "red",
        timeout=args.red_timeout,
        extra_args=args.red_arg,
        evasion_args=args.red_evasion_arg,
    )
    ledger = Path(args.ledger) if args.ledger else None
    return Orchestrator(
        args.grc_url,
        asset_id=args.asset_id,
        out_dir=Path(args.out),
        ledger_path=ledger,
        rounds=args.rounds,
        scenario=args.scenario,
        findings_files=args.red_findings_file,
        incidents_files=args.incidents_file,
        incidents_urls=args.incidents_url,
        run_ids=args.run_id,
        client=client,
        contracts=contracts,
        red_runner=red_runner,
    )


def main(argv: list[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    if args.command != "run":
        parser.error("unknown command")
    try:
        orchestrator = _build(args)
        result = orchestrator.run()
    except (ContractError, OSError, ValueError) as exc:
        print(f"pandemo-orchestrate: configuration error: {exc}", file=sys.stderr)
        return 2
    print(
        f"E08: {result.summary.get('rounds', 0)} round(s), "
        f"risk {result.summary.get('risk_before')} -> {result.summary.get('risk_after')} "
        f"(delta {result.summary.get('risk_delta')}), "
        f"findings {result.summary.get('findings_posted')}, "
        f"incidents {result.summary.get('incidents_posted')}, "
        f"contained {result.summary.get('contained_incidents')}, "
        f"degraded rounds {result.summary.get('degraded_rounds')}"
    )
    for row in result.rounds:
        print(
            f"  round {row['round']}: run={row['exercise_run_id']} "
            f"risk {row['risk_before']} -> {row['risk_after']} "
            f"(delta {row['risk_delta']}) findings={row['findings_posted']} "
            f"incidents={row['incidents_posted']} contained={row['contained']} "
            f"status={row['status']}"
        )
    print(f"report: {result.report_path}")
    print(f"after-action: {result.markdown_path}")
    print(f"ledger: {result.ledger_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
