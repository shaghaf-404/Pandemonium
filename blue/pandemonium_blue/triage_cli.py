"""``triage`` commands (Phase 4: local LLM triage with evidence guardrails).

    pandemonium-blue triage setup                 # Ollama (CPU build if missing), model, ATT&CK, RAG index
    pandemonium-blue triage index                 # rebuild the ATT&CK knowledge base and index only
    pandemonium-blue triage bundle cic-friday unsw-0122
    pandemonium-blue triage run cic-friday unsw-0122 [--mode constrained|free] [--limit N] [--force]
    pandemonium-blue triage eval                  # E6 tables under experiments/e6-llm-triage
    pandemonium-blue triage show <incident-id>    # one triage record, as the analyst sees it

Everything runs locally; ``OLLAMA_HOST`` points at another Ollama server.
"""
from __future__ import annotations

import argparse
import json

from .replay.compose import BLUE_DIR

VAR = BLUE_DIR / "var"
DEFAULT_DATASETS = ("cic-friday", "unsw-0122")


def _client_and_server(log=print):
    from .triage import setup
    from .triage.ollama import Ollama

    client = Ollama()
    if client.version():
        return client
    exe = setup.ollama_exe()
    if exe is None:
        log("no Ollama found: fetching the CPU-only build")
        exe = setup.fetch_ollama_cpu(log=log)
    return setup.serve(exe, log=log)


def cmd_setup(args: argparse.Namespace) -> int:
    from .triage import attack, setup
    from .triage.rag import AttackIndex

    client = _client_and_server()
    print(f"Ollama {client.version()} at {client.host}")
    if not args.skip_embed:
        setup.pull(client, args.embed_model)
    from .triage.ollama import DEFAULT_MODEL
    for model in args.model or [DEFAULT_MODEL]:
        setup.pull(client, model)
    path = attack.download(args.attack_version)
    meta = attack.build_kb(path, version=args.attack_version)
    print(f"ATT&CK {meta['version']}: {meta['techniques']} techniques (sha256 {meta['stix_sha256'][:16]})")
    AttackIndex.build(attack.load_kb(), client=None if args.skip_embed else client,
                      embed_model=None if args.skip_embed else args.embed_model)
    print("ready: next `pandemonium-blue triage bundle` then `pandemonium-blue triage run`")
    return 0


def cmd_index(args: argparse.Namespace) -> int:
    from .triage import attack
    from .triage.rag import AttackIndex

    meta = attack.build_kb(attack.download(args.attack_version), version=args.attack_version)
    client = None if args.skip_embed else _client_and_server()
    idx = AttackIndex.build(attack.load_kb(), client=client, embed_model=None if args.skip_embed else args.embed_model)
    print(f"{meta['techniques']} techniques indexed; dense vectors: {idx.embed_model or 'none (BM25 only)'}")
    return 0


def cmd_bundle(args: argparse.Namespace) -> int:
    from .triage.bundle import build_bundles, write_jsonl

    for ds in args.datasets:
        bundles, refs = build_bundles(ds, max_detections=args.max_detections, max_events=args.max_events)
        write_jsonl(VAR / "triage" / ds / "bundles.jsonl", bundles)
        write_jsonl(VAR / "triage" / ds / "reference.jsonl", refs)
        print(f"{ds}: {len(bundles)} incident bundles -> var/triage/{ds}/")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    from .triage.runner import run

    client = _client_and_server()
    for ds in args.datasets:
        run(ds, client=client, model=args.model, mode=args.mode, limit=args.limit, force=args.force,
                      repair=not args.no_repair, rag_mode=args.rag, only=args.incident,
                      injected=args.inject)
    return 0


def cmd_eval(args: argparse.Namespace) -> int:
    from .triage.evaluate import evaluate

    summary = evaluate(args.datasets, runs=args.runs)
    print(json.dumps(summary["overall"], indent=2))
    return 0


def cmd_show(args: argparse.Namespace) -> int:
    from .triage.runner import find_record, render

    rec = find_record(args.incident, args.datasets, run_name=args.run)
    if rec is None:
        print(f"no triage record for {args.incident}")
        return 1
    print(render(rec))
    return 0


def add_parsers(sub: argparse._SubParsersAction) -> None:
    from .triage.attack import ATTACK_VERSION
    from .triage.ollama import DEFAULT_EMBED_MODEL, DEFAULT_MODEL

    t = sub.add_parser("triage", help="local LLM triage of incidents, with ATT&CK RAG and a citation validator")
    tsub = t.add_subparsers(dest="triage_cmd", required=True)

    s = tsub.add_parser("setup", help="start Ollama (fetch the CPU build if needed), pull models, build the ATT&CK index")
    s.add_argument("--model", action="append", default=None, help=f"LLM to pull (default {DEFAULT_MODEL}); repeatable")
    s.add_argument("--embed-model", default=DEFAULT_EMBED_MODEL)
    s.add_argument("--skip-embed", action="store_true", help="BM25 only, no embedding model download")
    s.add_argument("--attack-version", default=ATTACK_VERSION)
    s.set_defaults(func=cmd_setup)

    i = tsub.add_parser("index", help="rebuild the ATT&CK knowledge base and RAG index")
    i.add_argument("--embed-model", default=DEFAULT_EMBED_MODEL)
    i.add_argument("--skip-embed", action="store_true")
    i.add_argument("--attack-version", default=ATTACK_VERSION)
    i.set_defaults(func=cmd_index)

    b = tsub.add_parser("bundle", help="build the evidence bundles (and the hidden answer key) from Phase 3 incidents")
    b.add_argument("datasets", nargs="*", default=list(DEFAULT_DATASETS))
    b.add_argument("--max-detections", type=int, default=6)
    b.add_argument("--max-events", type=int, default=8)
    b.set_defaults(func=cmd_bundle)

    r = tsub.add_parser("run", help="triage every incident bundle with the local LLM and validate the answers")
    r.add_argument("datasets", nargs="*", default=list(DEFAULT_DATASETS))
    r.add_argument("--model", default=DEFAULT_MODEL)
    r.add_argument("--mode", choices=["constrained", "free"], default="constrained",
                   help="constrained: cited ids and technique are enums in the output schema; free: plain strings")
    # BM25 beats hybrid and dense on ATT&CK recall@3 in E6 (0.28 vs 0.20 vs 0.08), so it is the default
    r.add_argument("--rag", choices=["bm25", "hybrid", "dense"], default="bm25")
    r.add_argument("--limit", type=int, default=None, help="first N incidents per dataset")
    r.add_argument("--incident", action="append", default=None, help="only this incident id (repeatable)")
    r.add_argument("--no-repair", action="store_true", help="do not give a rejected answer a second try")
    r.add_argument("--force", action="store_true", help="redo incidents that already have a record")
    r.add_argument("--inject", action="store_true",
                   help="S2 check: put a prompt-injection payload into every shown event (separate run file)")
    r.set_defaults(func=cmd_run)

    e = tsub.add_parser("eval", help="E6: citation validity, agreement, rejection rate, latency, RAG recall")
    e.add_argument("datasets", nargs="*", default=list(DEFAULT_DATASETS))
    e.add_argument("--runs", nargs="*", default=None, help="run names to compare (default: all found)")
    e.set_defaults(func=cmd_eval)

    sh = tsub.add_parser("show", help="print one incident's triage")
    sh.add_argument("incident")
    sh.add_argument("--datasets", nargs="*", default=list(DEFAULT_DATASETS))
    sh.add_argument("--run", default=None)
    sh.set_defaults(func=cmd_show)

