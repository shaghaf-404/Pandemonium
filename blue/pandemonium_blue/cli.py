"""``pandemonium-blue``: command line for the Blue telemetry stack.

    pandemonium-blue stack up | down | status | rules | check
    pandemonium-blue replay offline <pcap> [--ingest] [--home-net CIDR ...]
    pandemonium-blue replay live <pcap> [--multiplier X | --mbps N | --topspeed]
    pandemonium-blue pcap synth smoke|benign <out.pcap>
    pandemonium-blue datasets list | check <id> | replay <id> [--day D]
    pandemonium-blue normalize [replay-dir ...] [--eve F] [--zeek P] [--wazuh-file F | --wazuh-indexer]
    pandemonium-blue label <events.jsonl> [--steplog F] [--cic-flows P] [--cic-schedule] [--unsw-gt P]
    pandemonium-blue correlate <events.jsonl> [--gap S]
    pandemonium-blue triage setup | index | bundle | run | eval | show
    pandemonium-blue soar analyst | lab | ingest | drill | serve | report | verify | abuse | results
    pandemonium-blue grc status | assets | flush | push;  pandemonium-blue retest ACTION FINDING

Works the same on Windows PowerShell, macOS and Linux; the Makefile targets
are shortcuts to these commands.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Sequence

from .replay import datasets as ds_mod
from .replay.compose import ComposeError, docker_available
from .replay.pcapgen import SAMPLES
from .replay.runner import Replayer
from .stack import Stack, smoke_check
from . import console_cli, detect_cli, interop_cli, localsite_cli, pipeline_cli, soar_cli, triage_cli


def _print_result(result) -> None:
    rec = result.record
    print(f"\n{result.name}: {rec['pcap']['file']} sha256={rec['pcap']['sha256'][:16]}")
    if result.out_dir:
        print(f"  output   {result.out_dir}")
    sur = rec.get("suricata", {})
    if sur:
        print(f"  suricata {sur.get('event_types')}")
        for sig, count in list(sur.get("alerts", {}).items())[:10]:
            print(f"    alert  {count:>6}  {sig}")
    if rec.get("zeek"):
        print(f"  zeek     {rec['zeek']}")


def _need_docker() -> None:
    if not docker_available():
        raise ComposeError("Docker is not running. Start Docker Desktop (or the docker service) and retry.")


def cmd_stack(args: argparse.Namespace) -> int:
    stack = Stack()
    _need_docker()
    if args.action == "up":
        stack.up(build=not args.no_build)
        print("stack is starting. Dashboard: https://127.0.0.1:8443 (first start takes 1 to 3 minutes)")
        print("next: `pandemonium-blue stack rules` once for ET Open, then `pandemonium-blue stack check`")
    elif args.action == "down":
        stack.down(volumes=args.volumes)
    elif args.action == "status":
        print(stack.status())
    elif args.action == "certs":
        print("generated" if stack.certs(force=args.force) else "certificates already present (use --force)")
    elif args.action == "rules":
        stack.rules_update()
    elif args.action == "check":
        hops = smoke_check(stack, timeout=args.timeout)
        width = max(len(h.name) for h in hops)
        for hop in hops:
            print(f"{'PASS' if hop.ok else 'FAIL'}  {hop.name:<{width}}  {hop.detail}")
        return 0 if all(h.ok for h in hops) else 1
    return 0


def cmd_replay(args: argparse.Namespace) -> int:
    _need_docker()
    replayer = Replayer(sensor_name=args.sensor_name)
    if args.mode == "offline":
        result = replayer.offline(Path(args.pcap), name=args.name, ingest=args.ingest,
                                  home_net=args.home_net or None,
                                  out_dir=Path(args.out) if args.out else None)
        _print_result(result)
        if args.expect_sid:
            got = {int(k.split(":", 1)[0]) for k in result.record["suricata"]["alerts"] if k.split(":", 1)[0].isdigit()}
            missing = set(args.expect_sid) - got
            if missing:
                print(f"FAIL: expected sids not seen: {sorted(missing)}")
                return 1
        if args.expect_no_alerts and result.alert_count:
            print(f"FAIL: expected no alerts, got {result.alert_count}")
            return 1
    else:
        replayer.live(Path(args.pcap), multiplier=args.multiplier, mbps=args.mbps,
                      topspeed=args.topspeed, loop=args.loop)
    return 0


def cmd_pcap(args: argparse.Namespace) -> int:
    builder = SAMPLES[args.sample]()
    digest = builder.write(Path(args.out))
    print(f"{args.out}  {len(builder.frames)} packets  sha256={digest}")
    return 0


def cmd_datasets(args: argparse.Namespace) -> int:
    if args.action == "list":
        manifest = ds_mod.load_manifest()["datasets"]
        for key, spec in manifest.items():
            print(f"{key:<14} {spec['title']}")
            print(f"{'':<14} pcaps:  {spec['pcap_source']}")
            print(f"{'':<14} labels: {spec['labels_source']}")
            print(f"{'':<14} days:   {', '.join(f['day'] for f in spec['files'])}")
        return 0
    ds = ds_mod.load(args.dataset, root=Path(args.root) if args.root else None)
    if args.action == "check":
        rows = ds_mod.check(ds, day=args.day, hash_files=args.hash)
        print(f"{ds.id} in {ds.local_dir}")
        for row in rows:
            print(f"  {row['day']:<12} {row['files']:>4} files {row['bytes'] / 1e9:>8.2f} GB  {row['hash']}")
        return 0 if all(r["files"] for r in rows) else 1
    _need_docker()
    results = ds_mod.replay(ds, Replayer(sensor_name=args.sensor_name), day=args.day,
                            ingest=args.ingest, limit=args.limit)
    for result in results:
        _print_result(result)
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="pandemonium-blue", description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("stack", help="run the Docker telemetry stack")
    s.add_argument("action", choices=["up", "down", "status", "certs", "rules", "check"])
    s.add_argument("--no-build", action="store_true", help="up: do not rebuild the sensor-tools image")
    s.add_argument("--volumes", action="store_true", help="down: also delete volumes (Wazuh data, rules)")
    s.add_argument("--force", action="store_true", help="certs: regenerate even if present")
    s.add_argument("--timeout", type=float, default=180.0, help="check: seconds to wait for the Wazuh alert")
    s.set_defaults(func=cmd_stack)

    r = sub.add_parser("replay", help="push a pcap through Suricata and Zeek")
    rsub = r.add_subparsers(dest="mode", required=True)
    off = rsub.add_parser("offline", help="read the pcap from disk (deterministic, keeps pcap time)")
    off.add_argument("pcap")
    off.add_argument("--name", help="output folder name (default: pcap file name)")
    off.add_argument("--out", help="explicit output folder")
    off.add_argument("--ingest", action="store_true", help="also send alerts and Zeek notices to Wazuh (var/ingest/)")
    off.add_argument("--home-net", nargs="+", metavar="CIDR", help="HOME_NET for Suricata and Zeek local_nets")
    off.add_argument("--expect-sid", type=int, nargs="+", metavar="SID", help="fail unless these sids alert")
    off.add_argument("--expect-no-alerts", action="store_true", help="fail if anything alerts")
    off.add_argument("--sensor-name", default="ids-01")
    off.set_defaults(func=cmd_replay)
    live = rsub.add_parser("live", help="tcpreplay onto the tap the running sensors sniff")
    live.add_argument("pcap")
    speed = live.add_mutually_exclusive_group()
    speed.add_argument("--multiplier", type=float, help="speed factor on original timing (default 1)")
    speed.add_argument("--mbps", type=float, help="fixed rate in Mbps")
    speed.add_argument("--topspeed", action="store_true", help="as fast as possible")
    live.add_argument("--loop", type=int, default=1)
    live.add_argument("--sensor-name", default="ids-01")
    live.set_defaults(func=cmd_replay)

    g = sub.add_parser("pcap", help="generate test pcaps")
    gsub = g.add_subparsers(dest="pcap_cmd", required=True)
    synth = gsub.add_parser("synth", help="write a deterministic sample pcap")
    synth.add_argument("sample", choices=sorted(SAMPLES))
    synth.add_argument("out")
    synth.set_defaults(func=cmd_pcap)

    d = sub.add_parser("datasets", help="public datasets (CIC-IDS2017, UNSW-NB15)")
    dsub = d.add_subparsers(dest="action", required=True)
    dsub.add_parser("list").set_defaults(func=cmd_datasets)
    for name in ("check", "replay"):
        x = dsub.add_parser(name)
        x.add_argument("dataset")
        x.add_argument("--day")
        x.add_argument("--root", help="datasets folder (default BLUE_DATASETS_DIR or var/datasets)")
        x.set_defaults(func=cmd_datasets)
        if name == "check":
            x.add_argument("--hash", action="store_true", help="also compute SHA-256")
        else:
            x.add_argument("--ingest", action="store_true")
            x.add_argument("--limit", type=int, help="replay at most N pcaps")
            x.add_argument("--sensor-name", default="ids-01")
    pipeline_cli.add_parsers(sub)
    detect_cli.add_parsers(sub)
    triage_cli.add_parsers(sub)
    soar_cli.add_parsers(sub)
    console_cli.add_parsers(sub)
    localsite_cli.add_parsers(sub)
    interop_cli.add_parsers(sub)
    return p


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (ComposeError, FileNotFoundError, FileExistsError, KeyError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
