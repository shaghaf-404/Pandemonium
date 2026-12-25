"""``pandemonium-blue grc`` and ``pandemonium-blue retest``: Blue's links to GRC and Red.

    pandemonium-blue grc status                  # integrated or standalone, queued / rejected / delivered
    pandemonium-blue grc assets [--check]        # GET /api/v1/assets/profile -> configs/assets/lab-assets.json
    pandemonium-blue grc export [FILE] [--all]   # Blue's hosts GRC does not list, as an import file for GRC
    pandemonium-blue grc kpis [RUN] [--out CSV]  # MTTD, MTTC, MTTR, containment and risk, read back from GRC
    pandemonium-blue grc flush                   # resend incidents queued while GRC was down
    pandemonium-blue grc push CASE | --all       # (re)send case incidents to POST /api/v1/incidents
    pandemonium-blue retest ACTION FINDING.json  # re-run Red's PoC after a containment (virtual patch)
    pandemonium-blue srs-export EVENTS OUT       # events in the SRS canonical schema (M05-04)

Set ``PANDEMONIUM_GRC_URL`` (or put it in var/soar/range.env) for integrated mode.
"""
from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path


def cmd_grc(args: argparse.Namespace) -> int:
    from .interop import grc as grc_mod
    from .interop.grc import GrcClient
    client = GrcClient.from_env(**({"state_dir": Path(args.var).parent / "grc"} if args.var else {}))
    if args.action == "status":
        st = client.status()
        print(f"mode      {st['mode']}" + (f" ({st['url']})" if st["url"] else " (set PANDEMONIUM_GRC_URL for integrated)"))
        print(f"queued    {st['queued']}   rejected {st['rejected']}   delivered {st['delivered']}")
        print(f"assets    cached {st['assets_cached_at'] or 'never'}")
        return 0
    if args.action == "assets":
        r = client.sync_assets(write=not args.check)
        print(f"{r['assets']} assets from {r['source']}" + (f" (stale: {r.get('why')})" if r.get("stale") else ""))
        for who, errs in (r.get("errors") or {}).items():
            for e in errs:
                print(f"  ERROR {who}: {e}")
        for k, v in (r.get("changes") or {}).items():
            if v:
                print(f"  {k}: {', '.join(v)}")
        print("written to configs/assets/lab-assets.json" if r.get("written") else "nothing written")
        return 1 if r.get("errors") or r["source"] != "grc" else 0
    if args.action == "export":
        out = args.case or "grc-asset-import.json"
        doc = client.export_assets(only_missing=not args.all)
        with open(out, "w", encoding="utf-8") as f:
            f.write(json.dumps(doc, indent=2) + "\n")
        print(f"{len(doc['assets'])} assets for GRC to review -> {out}: {', '.join(a['asset_id'] for a in doc['assets']) or 'none'}")
        return 0
    if args.action == "kpis":
        rows = client.kpis(args.case)
        out = args.out or "grc-kpis.csv"
        with open(out, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=grc_mod.KPI_COLS, lineterminator="\n")
            w.writeheader()
            w.writerows(rows)
        print(f"{len(rows)} incidents as GRC stores them -> {out}")
        return 0
    if args.action == "flush":
        done = client.flush()
        for d in done:
            print(f"{d.incident_id}: {d.status} {d.http or ''} {d.detail}")
        print(f"{len(done)} sent, {client.status()['queued']} still queued")
        return 0
    if args.action == "push":
        from .soar import report
        from .soar_cli import _soar
        soar = _soar(args)
        ids = [c["case_id"] for c in soar.store.cases()] if args.all else [args.case]
        bad = 0
        for cid in ids:
            data = report.build(soar, cid)
            rec = report.contract_incident(data)
            if not rec:
                print(f"{cid}: no record (no exercise run id or asset)")
                continue
            d = client.post_incident(rec)
            bad += d.status in ("rejected", "conflict")
            print(f"{cid}: {d.status} {d.http or ''} {d.detail}")
        return 1 if bad else 0
    return 2


def cmd_retest(args: argparse.Namespace) -> int:
    from .interop import retest
    from .soar_cli import _soar
    soar = _soar(args)
    finding = json.loads(open(args.finding, encoding="utf-8").read())
    findings = finding if isinstance(finding, list) else [finding]
    for f in findings:
        r = retest.run(soar, args.action, f, live=args.live)
        print(f"{r['finding_id']}: {r['result']}  ({r['method']}) {r['detail']}")
    return 0


def cmd_srs_export(args: argparse.Namespace) -> int:
    from .normalize import srs
    n = srs.export_file(args.events, args.out, resolve_raw=not args.no_raw)
    print(f"{n} events in the SRS canonical schema -> {args.out}")
    return 0


def add_parsers(sub) -> None:
    sx = sub.add_parser("srs-export", help="normalized events in the SRS canonical schema (M05-04)")
    sx.add_argument("events", help="events.jsonl written by `pandemonium-blue normalize`")
    sx.add_argument("out", help="output .jsonl")
    sx.add_argument("--no-raw", action="store_true", help="keep raw_log as a reference, do not read source files")
    sx.set_defaults(func=cmd_srs_export)

    g = sub.add_parser("grc", help="GRC API: asset profiles in, incidents out (SRS API-01, API-04)")
    g.add_argument("action", choices=["status", "assets", "export", "kpis", "flush", "push"])
    g.add_argument("case", nargs="?", help="case id for push, file name for export, one run id for kpis (default: all)")
    g.add_argument("--all", action="store_true", help="push every case; export every asset")
    g.add_argument("--out", help="kpis: CSV file (default grc-kpis.csv)")
    g.add_argument("--check", action="store_true", help="assets: show what would change, write nothing")
    g.add_argument("--var", help=argparse.SUPPRESS)
    g.set_defaults(func=cmd_grc)

    r = sub.add_parser("retest", help="re-run a Red finding's PoC after containment (SRS M07-04 virtual patch)")
    r.add_argument("action", help="the SOAR action (act-...) whose containment is being checked")
    r.add_argument("finding", help="Red finding JSON (one finding or a list)")
    r.add_argument("--live", action="store_true", help="send the PoC (otherwise it is only rendered)")
    r.add_argument("--var", help=argparse.SUPPRESS)
    r.set_defaults(func=cmd_retest)
