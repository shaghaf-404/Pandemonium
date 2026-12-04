"""``normalize``, ``label`` and ``correlate`` commands (Phase 2).

Kept out of cli.py so the telemetry commands stay readable; cli.py only
registers these parsers.

    pandemonium-blue normalize var/offline/smoke --out var/normalized/smoke
    pandemonium-blue normalize var/offline/cic-ids2017/tuesday --out var/normalized/cic-tuesday
    pandemonium-blue normalize --wazuh-indexer --since 2026-12-04T00:00:00Z --steplog red-steps.jsonl
    pandemonium-blue label var/normalized/cic-tuesday/events.jsonl --cic-flows var/datasets/cic-ids2017/labels
    pandemonium-blue correlate var/normalized/smoke/labeled.jsonl
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator

from .collect import WazuhIndexer
from .correlate import group_events
from .metrics.labeler import (ATTEMPTED_POLICIES, CIC_SCHEDULE, Labeler, RedStepTruth, ScheduleTruth,
                              load_cic_flows, load_unsw_gt)
from .normalize import (AssetInventory, EventWriter, Normalizer, RunResolver, RunWindows, StepLog,
                        eve_records, read_events, replay_dataset_id, replay_dir_records,
                        wazuh_file_records, zeek_records)
from .replay.compose import BLUE_DIR

DEFAULT_ASSETS = BLUE_DIR / "configs" / "assets" / "lab-assets.json"
PROGRESS_EVERY = 100_000


def _progress(n: int, what: str) -> None:
    if n and n % PROGRESS_EVERY == 0:
        print(f"  ... {n:,} {what}", file=sys.stderr, flush=True)


def _replay_dirs(path: Path) -> list[Path]:
    """A replay output folder, or every replay folder under a dataset folder."""
    if (path / "replay.json").is_file() or (path / "suricata").is_dir() or (path / "zeek").is_dir():
        return [path]
    found = sorted(p.parent for p in path.rglob("replay.json"))
    if not found:
        raise FileNotFoundError(f"{path} is not a replay output folder and holds none")
    return found


def cmd_normalize(args: argparse.Namespace) -> int:
    assets = None
    if not args.no_assets:
        path = Path(args.assets) if args.assets else DEFAULT_ASSETS
        if path.is_file():
            assets = AssetInventory.load(path)
        elif args.assets:
            raise FileNotFoundError(path)
    resolver = RunResolver(
        steplog=StepLog.load(*args.steplog) if args.steplog else None,
        windows=RunWindows.load(*args.runs) if args.runs else None,
        fixed_run_id=args.run_id, slack=timedelta(seconds=args.slack),
    )
    if not (args.inputs or args.eve or args.zeek or args.wazuh_file or args.wazuh_indexer):
        raise ValueError("nothing to normalize: give a replay folder, --eve, --zeek, --wazuh-file or --wazuh-indexer")

    first = Path(args.inputs[0]).name if args.inputs else "run"
    out = Path(args.out) if args.out else BLUE_DIR / "var" / "normalized" / first
    writer = EventWriter(out)
    norm = Normalizer(
        assets=assets, runs=resolver, late_window=args.late_window, dataset=args.dataset,
        cross_path_dedup=not args.no_cross_path_dedup, include_state=not args.no_state,
        include_metrics=args.include_metrics, on_reject=writer.reject,
        now=(lambda: datetime.now(timezone.utc)) if args.live else None,
    )
    sources: list[dict[str, Any]] = []

    def feed(records: Iterator, label: str, dataset: str | None = None) -> None:
        norm.dataset = args.dataset or dataset
        before = norm.stats.read
        for collector, ref, rec in records:
            event = norm.process(collector, ref, rec)
            if event is not None:
                writer.event(event)
            _progress(norm.stats.read, "records")
        sources.append({"input": label, "dataset": norm.dataset, "records": norm.stats.read - before})

    for inp in args.inputs:
        for folder in _replay_dirs(Path(inp)):
            feed(replay_dir_records(folder), folder.as_posix(), replay_dataset_id(folder))
    for eve in args.eve or []:
        feed(eve_records(eve), Path(eve).as_posix())
    for z in args.zeek or []:
        feed(zeek_records(z), Path(z).as_posix())
    for wf in args.wazuh_file or []:
        feed(wazuh_file_records(wf), Path(wf).as_posix())
    if args.wazuh_indexer:
        ix = WazuhIndexer.from_env(ca_default=BLUE_DIR / "configs" / "wazuh" / "certs" / "root-ca.pem")
        feed((("wazuh", ref, a) for ref, a in ix.iter_alerts(since=args.since, until=args.until, limit=args.limit)),
             f"{ix.url} since={args.since} until={args.until}")

    summary = writer.close(norm.stats, {
        "sources": sources,
        "assets": str(args.assets or (DEFAULT_ASSETS if assets else None)),
        "late_window_sec": args.late_window,
    })
    st = norm.stats
    print(f"normalized {st.read:,} records -> {st.emitted:,} events in {writer.events_path}")
    print(f"  duplicates {st.duplicates:,}  cross-path duplicates {st.cross_path_duplicates:,}  "
          f"late {st.late:,}  skipped {st.skipped_total:,}  rejected {st.rejected_total:,}")
    if st.rejected:
        print(f"  rejects by reason {dict(st.rejected)} (see {writer.rejects_path})")
    print(f"  run id from {dict(st.run_id_sources)}  events with an asset {st.with_asset:,}")
    print(f"  every record accounted for: {'yes' if st.accounted else 'NO'}  ({summary})")
    if not st.accounted:
        return 1
    return 1 if (args.strict and st.rejected_total) else 0


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while block := fh.read(1 << 20):
            h.update(block)
    return h.hexdigest()


def cmd_label(args: argparse.Namespace) -> int:
    truths: list[Any] = []
    described: list[dict[str, Any]] = []
    if args.steplog or args.runs:
        steplog = StepLog.load(*args.steplog) if args.steplog else StepLog([])
        windows = RunWindows.load(*args.runs) if args.runs else None
        truths.append(RedStepTruth(steplog, windows, slack=timedelta(seconds=args.slack)))
        described.append({"source": "red-steplog", "steps": len(steplog.steps), "runs": sorted(truths[-1].runs)})
    if args.cic_flows:
        table = load_cic_flows(args.cic_flows, attempted=args.attempted, utc_offset_hours=args.cic_utc_offset,
                               tolerance=args.tolerance, scope_any=args.scope_any)
        truths.append(table)
        described.append({"source": table.name, "rows": table.rows, "bad_rows": table.bad_rows,
                          "attempted_policy": args.attempted})
    if args.cic_schedule is not None:
        sched = ScheduleTruth.load_cic(args.cic_schedule or CIC_SCHEDULE,
                                       slack=timedelta(seconds=args.schedule_slack), scope_any=args.scope_any)
        truths.append(sched)
        described.append({"source": sched.name, "windows": len(sched.rules), "slack_sec": args.schedule_slack})
    if args.unsw_gt:
        table = load_unsw_gt(args.unsw_gt, tolerance=args.tolerance, scope_any=args.scope_any)
        truths.append(table)
        described.append({"source": table.name, "rows": table.rows, "bad_rows": table.bad_rows})
    if not truths:
        raise ValueError("no ground truth given: use --steplog/--runs, --cic-flows, --cic-schedule or --unsw-gt")

    src = Path(args.events)
    out = Path(args.out) if args.out else src.with_name("labeled.jsonl")
    if out.resolve() == src.resolve():
        raise ValueError("--out must differ from the input file")
    labeler = Labeler(truths)
    with out.open("w", encoding="utf-8", newline="\n") as fh:
        for i, event in enumerate(labeler.run(read_events(src)), 1):
            fh.write(event.to_json() + "\n")
            _progress(i, "events")
    summary = {
        "generated": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "input": src.as_posix(), "input_sha256": _sha256(src),
        "output": out.as_posix(), "output_sha256": _sha256(out),
        "ground_truth": described, "stats": labeler.stats.as_dict(),
    }
    summary_path = out.with_name(out.stem + ".labels.json")
    summary_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    st = labeler.stats
    print(f"labeled {st.seen:,} events -> {out}")
    print(f"  {dict(st.labeled)}  unlabeled {dict(st.unlabeled)}")
    for cls_name, n in st.by_class.most_common(15):
        print(f"    {n:>9,}  {cls_name}")
    print(f"  summary {summary_path}")
    return 0


def cmd_correlate(args: argparse.Namespace) -> int:
    src = Path(args.events)
    groups = group_events(read_events(src), gap=args.gap, alerts_only=args.alerts_only)
    out = Path(args.out) if args.out else src.with_name("groups.jsonl")
    with out.open("w", encoding="utf-8", newline="\n") as fh:
        for g in groups:
            fh.write(json.dumps(g.to_dict(), sort_keys=True) + "\n")
    print(f"{len(groups)} groups by run and asset -> {out}")
    for g in groups[:20]:
        d = g.to_dict()
        print(f"  {d['group_id']}  {d['exercise_run_id'] or '-':<10} {d['asset_id'] or '-':<8} "
              f"{d['events']:>6} events {d['alerts']:>4} alerts  {d['first']}  {','.join(d['mitre_techniques'])}")
    return 0


def add_parsers(sub: argparse._SubParsersAction) -> None:
    n = sub.add_parser("normalize", help="map sensor output to Blue events (validate, dedup, enrich)")
    n.add_argument("inputs", nargs="*", help="offline replay folders (var/offline/<name>) or a dataset folder of them")
    n.add_argument("--eve", nargs="+", metavar="FILE", help="Suricata eve.json files")
    n.add_argument("--zeek", nargs="+", metavar="PATH", help="Zeek log files or folders")
    n.add_argument("--wazuh-file", nargs="+", metavar="FILE", help="Wazuh alerts.json or an indexer export")
    n.add_argument("--wazuh-indexer", action="store_true", help="pull alerts from the Wazuh indexer (.env settings)")
    n.add_argument("--since", help="--wazuh-indexer: from this UTC time")
    n.add_argument("--until", help="--wazuh-indexer: up to this UTC time")
    n.add_argument("--limit", type=int, help="--wazuh-indexer: at most N alerts")
    n.add_argument("--out", help="output folder (default var/normalized/<first input>)")
    n.add_argument("--assets", help=f"GRC asset inventory (default {DEFAULT_ASSETS.relative_to(BLUE_DIR)})")
    n.add_argument("--no-assets", action="store_true", help="skip asset enrichment")
    n.add_argument("--steplog", nargs="+", metavar="FILE", help="Red step log(s), for the run-id join")
    n.add_argument("--runs", nargs="+", metavar="FILE", help="orchestrator run windows, last-resort run-id join")
    n.add_argument("--run-id", help="give every event without a header this run id")
    n.add_argument("--dataset", help="tag every event with this dataset id (default: from replay.json)")
    n.add_argument("--slack", type=float, default=5.0, help="seconds of clock slack for the step-log join")
    n.add_argument("--late-window", type=float, default=120.0, help="seconds after which an event is late")
    n.add_argument("--live", action="store_true", help="records are being read as they arrive: lateness uses now")
    n.add_argument("--include-metrics", action="store_true", help="also emit sensor metrics (capture loss, stats)")
    n.add_argument("--no-state", action="store_true", help="drop state records (SCA, inventory) as skipped")
    n.add_argument("--no-cross-path-dedup", action="store_true",
                   help="keep a sensor record seen both directly and through Wazuh")
    n.add_argument("--strict", action="store_true", help="exit 1 if any record was rejected")
    n.set_defaults(func=cmd_normalize)

    lab = sub.add_parser("label", help="mark events malicious or benign from ground truth")
    lab.add_argument("events", help="events.jsonl from `normalize`")
    lab.add_argument("--out", help="output file (default labeled.jsonl next to the input)")
    lab.add_argument("--steplog", nargs="+", metavar="FILE", help="Red step log(s) (lab runs)")
    lab.add_argument("--runs", nargs="+", metavar="FILE", help="orchestrator run windows (lab runs)")
    lab.add_argument("--cic-flows", nargs="+", metavar="PATH", help="CIC-IDS2017 corrected CSVs (CNS 2022)")
    lab.add_argument("--cic-utc-offset", type=float, default=0.0,
                     help="hours to add to UTC for the CSV clock: 0 for CNS 2022, -3 for the original CSVs")
    lab.add_argument("--attempted", choices=ATTEMPTED_POLICIES, default="benign",
                     help="how to label CNS 2022 '- Attempted' flows")
    lab.add_argument("--cic-schedule", nargs="?", const="", metavar="FILE",
                     help="use the published CIC-IDS2017 attack schedule (fallback after --cic-flows)")
    lab.add_argument("--schedule-slack", type=float, default=300.0, help="seconds around schedule windows")
    lab.add_argument("--unsw-gt", nargs="+", metavar="PATH", help="UNSW-NB15_GT.csv")
    lab.add_argument("--tolerance", type=float, default=2.0, help="seconds of slack on flow-table time joins")
    lab.add_argument("--slack", type=float, default=5.0, help="seconds of slack around Red step windows")
    lab.add_argument("--scope-any", action="store_true",
                     help="apply dataset ground truth to events with no dataset tag too")
    lab.set_defaults(func=cmd_label)

    c = sub.add_parser("correlate", help="group events by run and asset")
    c.add_argument("events")
    c.add_argument("--out", help="output file (default groups.jsonl next to the input)")
    c.add_argument("--gap", type=float, default=900.0, help="split a group after this many quiet seconds")
    c.add_argument("--alerts-only", action="store_true")
    c.set_defaults(func=cmd_correlate)
