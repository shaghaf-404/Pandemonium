"""``detect``, ``rules``, ``ml``, ``results`` and ``deception`` commands (Phase 3).

    pandemonium-blue detect var/normalized/unsw-0122/labeled.jsonl
    pandemonium-blue rules test
    pandemonium-blue rules list
    pandemonium-blue rules evtx
    pandemonium-blue ml features var/normalized/unsw-0122/labeled.jsonl --dataset unsw-0122
    pandemonium-blue ml train var/ml/features/unsw-0122.npz var/ml/features/cic-friday.npz
    pandemonium-blue ml retune var/ml/features/<your-run>.npz     # thresholds for your own network
    pandemonium-blue results
    pandemonium-blue deception render

The ML commands need the optional dependencies: pip install -e ".[ml]".
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from .replay.compose import BLUE_DIR

VAR = BLUE_DIR / "var"


def cmd_detect(args: argparse.Namespace) -> int:
    from .detect.ruletest import SIGMA_DIR
    from .detect.runner import run_detection

    src = Path(args.events)
    out = Path(args.out) if args.out else VAR / "detect" / src.parent.name
    summary = run_detection(src, out, rules_dir=args.rules or SIGMA_DIR, max_evidence=args.max_evidence)
    print(f"{summary['detections']:,} detections from {summary['events']:,} events -> {out}")
    return 0


def cmd_rules_test(args: argparse.Namespace) -> int:
    from .detect import ruletest

    results = ruletest.run_all()
    failed = [r for r in results if not r.ok]
    for r in failed:
        want = "fire" if r.kind == "positive" else "stay quiet"
        print(f"FAIL {r.rule_file} {r.kind} '{r.name}': expected to {want}, fired {r.fired or 'nothing'}")
    files = len({r.rule_file for r in results})
    print(f"{len(results) - len(failed)}/{len(results)} cases passed in {files} rule files")
    return 1 if failed else 0


def cmd_rules_matrix(args: argparse.Namespace) -> int:
    from .detect import mixedos

    out = Path(args.out) if args.out else Path(__file__).resolve().parent.parent / "experiments" / "mixed-os"
    res = mixedos.write(out)
    for r in res["rows"]:
        print(f"{r['area']:<10} TP {r['tp']:>3} FP {r['fp']:>3} FN {r['fn']:>3} TN {r['tn']:>3}  "
              f"P {r['precision']:.3f} R {r['recall']:.3f} F1 {r['f1']:.3f}")
    print(f"-> {out}")
    return 0


def cmd_final_eval(args: argparse.Namespace) -> int:
    from .detect import final_eval

    d = final_eval.write(Path(args.out) if args.out else None)
    print(f"{len(d['rows'])} confusion matrices and {len(d['sweep'])} threshold points -> "
          f"{args.out or final_eval.EXP / 'final-evaluation'}")
    return 0


def cmd_rules_list(args: argparse.Namespace) -> int:
    from .detect.ruletest import SIGMA_DIR
    from .detect.sigma import RuleSet

    rs = RuleSet.load(SIGMA_DIR)
    rows = [(r.id, r.level, r.layer, ",".join(r.techniques), r.title) for r in rs.rules if r.generate]
    rows += [(c.id, c.level, "correlation", ",".join(c.techniques), c.title) for c in rs.correlations]
    for row in sorted(rows):
        print(f"{row[0]:<34} {row[1]:<9} {row[2]:<12} {row[3]:<22} {row[4]}")
    print(f"{len(rows)} detecting rules")
    return 0


def cmd_rules_evtx(args: argparse.Namespace) -> int:
    from .detect import winlogs

    summary = winlogs.run(args.samples or winlogs.SAMPLES_DIR, args.out or winlogs.OUT_DIR)
    for r in summary["per_rule"]:
        print(f"  {r['rule']:<28} {r['caught']}/{r['target_files']} target files")
    print(f"{summary['targets_caught']}/{summary['targets']} target files caught, "
          f"{summary['other_detections']} detections outside the targets -> {args.out or winlogs.OUT_DIR}")
    return 0


def cmd_ml_features(args: argparse.Namespace) -> int:
    from .detect.ml.features import describe, features_from_file

    dataset = args.dataset or Path(args.events).parent.name
    out = Path(args.out) if args.out else VAR / "ml" / "features" / f"{dataset}.npz"
    fs = features_from_file(args.events, dataset, out)
    print(json.dumps(describe(fs), indent=2))
    print(f"-> {out}")
    return 0


def cmd_ml_train(args: argparse.Namespace) -> int:
    from .detect.ml.train import train

    out = Path(args.out) if args.out else VAR / "ml" / "models" / "pooled"
    meta = train(args.features, out, models=tuple(args.models))
    for name, m in meta["models"].items():
        print(f"{name:<8} val F1 {m.get('val_f1', 0):.4f}  threshold {m['threshold']:.4g}")
    print(f"-> {out}")
    return 0


def cmd_ml_retune(args: argparse.Namespace) -> int:
    from .detect.ml.retune import retune

    src = Path(args.models) if args.models else VAR / "ml" / "models" / "pooled"
    out = Path(args.out) if args.out else VAR / "ml" / "models" / "site"
    r = retune(args.features, src, out)
    print(f"tuned on {r['tune_rows']:,} flows ({r['tune_attack']:,} attack), "
          f"reported on {r['test_rows']:,} held-out flows ({r['test_attack']:,} attack)")
    for name, m in r["models"].items():
        line = f"{name:<8} threshold {m['old_threshold']:.4g} -> {m['threshold']:.4g}"
        if "test_new" in m:
            o, n = m["test_old"], m["test_new"]
            line += (f"   held-out recall {o['recall']:.3f} -> {n['recall']:.3f}, "
                     f"precision {o['precision']:.3f} -> {n['precision']:.3f}, false alarms {o['fp']} -> {n['fp']}")
        print(line)
    print(f"-> {out} (the trained models in {src} are unchanged)")
    return 0


def cmd_results(args: argparse.Namespace) -> int:
    from .detect.results import run_results

    run_results(tuple(args.datasets), force=args.force, models=tuple(args.models))
    return 0


def cmd_deception_render(args: argparse.Namespace) -> int:
    from .detect import deception

    out = Path(args.out) if args.out else VAR / "deception"
    record = deception.render(out)
    for f in record["files"]:
        print(f"  {out / f}")
    print(f"{len(record['tokens'])} honeytokens -> {out} (run the scripts on the named lab hosts)")
    return 0


def cmd_redcheck(args: argparse.Namespace) -> int:
    from . import redcheck

    if args.redcheck_cmd == "list":
        for s in redcheck.SCENARIOS:
            print(f"{s.name:<22} {s.tool:<9} {s.technique:<10} {s.note}")
        return 0
    if args.redcheck_cmd == "down":
        redcheck.down()
        return 0
    summary = redcheck.run(args.scenario, attack=args.redcheck_cmd == "run", keep_up=getattr(args, "keep_up", False))
    print(f"{summary['attacks_detected']}/{summary['attacks']} attacks detected; "
          f"{summary['benign_false_positive_alerts']} false-positive rule alerts -> experiments/red-tools/")
    return 0


def cmd_lateral(args: argparse.Namespace) -> int:
    from .detect import lateral
    from .detect.runner import iter_event_dicts
    edges = lateral.sessions(iter_event_dicts(args.events))
    found = lateral.detect((s.event for s in edges), window=args.window, fanout=args.fanout)
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        with open(args.out, "w", encoding="utf-8", newline="\n") as fh:
            for d in found:
                fh.write(json.dumps(d, sort_keys=True) + "\n")
    hosts = lateral.host_features(edges)
    print(f"{len(edges)} remote admin sessions between {len(hosts)} hosts, {len(found)} detections")
    for h, f in sorted(hosts.items(), key=lambda kv: -kv[1]["out_degree"])[:10]:
        print(f"  {h}: reached {f['out_degree']}, reached by {f['in_degree']}, opened {f['sessions_opened']}")
    for d in found:
        ex = d["explanation"]
        print(f"  {d['t_detect']} {d['severity']:<6} {d['detector']}: "
              f"{ex['group'].get('path') or ex['group']['source'] + ' to ' + ', '.join(ex['matched']['hosts'])}")
    return 0


def add_parsers(sub: argparse._SubParsersAction) -> None:
    d = sub.add_parser("detect", help="run the Sigma rules over labeled or normalized events")
    d.add_argument("events", help="events.jsonl or labeled.jsonl")
    d.add_argument("--out", help="output folder (default var/detect/<input folder>)")
    d.add_argument("--rules", help="rule folder (default the bundled rules)")
    d.add_argument("--max-evidence", type=int, default=50, help="event ids kept per detection")
    d.set_defaults(func=cmd_detect)

    lt = sub.add_parser("lateral", help="lateral movement graph over normalized events (M06-02)")
    lt.add_argument("events", help="events.jsonl or labeled.jsonl")
    lt.add_argument("--out", help="write the detections here (JSON lines)")
    lt.add_argument("--window", type=float, default=3600.0, help="seconds one chain of hops may take (default 3600)")
    lt.add_argument("--fanout", type=int, default=4, help="hosts reached in 10 minutes that raise a fan-out (default 4)")
    lt.set_defaults(func=cmd_lateral)

    fe = sub.add_parser("final-eval", help="one page with every detection result (M06-05)")
    fe.add_argument("--out", help="output folder (default experiments/final-evaluation)")
    fe.set_defaults(func=cmd_final_eval)

    r = sub.add_parser("rules", help="test and list the detection rules")
    rsub = r.add_subparsers(dest="rules_cmd", required=True)
    rsub.add_parser("test", help="run every rule's positive and negative test cases").set_defaults(func=cmd_rules_test)
    mx = rsub.add_parser("matrix", help="mixed-OS confusion matrix over every rule test sample")
    mx.add_argument("--out", help="output folder (default experiments/mixed-os)")
    mx.set_defaults(func=cmd_rules_matrix)
    rsub.add_parser("list", help="list the rules with level and ATT&CK ids").set_defaults(func=cmd_rules_list)
    ev = rsub.add_parser("evtx", help="run the Windows rules over public attack logs (EVTX-ATTACK-SAMPLES)")
    ev.add_argument("--samples", help="folder of .evtx files (default var/datasets/evtx-attack-samples/repo)")
    ev.add_argument("--out", help="output folder (default experiments/windows-attack-samples)")
    ev.set_defaults(func=cmd_rules_evtx)

    m = sub.add_parser("ml", help="flow features and models (needs the [ml] extra)")
    msub = m.add_subparsers(dest="ml_cmd", required=True)
    f = msub.add_parser("features", help="build the flow feature matrix from labeled events")
    f.add_argument("events")
    f.add_argument("--dataset", help="dataset key (default the input folder name)")
    f.add_argument("--out", help="output .npz (default var/ml/features/<dataset>.npz)")
    f.set_defaults(func=cmd_ml_features)
    t = msub.add_parser("train", help="train RandomForest, XGBoost and IsolationForest")
    t.add_argument("features", nargs="+", help="feature .npz files (pooled)")
    t.add_argument("--out", help="model folder (default var/ml/models/pooled)")
    t.add_argument("--models", nargs="+", default=["rf", "xgb", "iforest"], choices=["rf", "xgb", "iforest"])
    t.set_defaults(func=cmd_ml_train)
    rt = msub.add_parser("retune", help="new thresholds from your own labelled traffic (models unchanged)")
    rt.add_argument("features", nargs="+", help="feature .npz files of your own labelled traffic")
    rt.add_argument("--models", help="trained model folder (default var/ml/models/pooled)")
    rt.add_argument("--out", help="new model folder (default var/ml/models/site)")
    rt.set_defaults(func=cmd_ml_retune)

    res = sub.add_parser("results", help="rules, features, training, evaluation, SHAP and experiment tables")
    res.add_argument("--datasets", nargs="+", default=["cic-friday", "unsw-0122"],
                     help="folders under var/normalized with a labeled.jsonl")
    res.add_argument("--models", nargs="+", default=["rf", "xgb", "iforest"], choices=["rf", "xgb", "iforest"])
    res.add_argument("--force", action="store_true", help="redo every step even if its output is fresh")
    res.set_defaults(func=cmd_results)

    rc = sub.add_parser("redcheck", help="Red's tool classes vs Blue in an isolated Docker network, measured")
    rcs = rc.add_subparsers(dest="redcheck_cmd", required=True)
    rr = rcs.add_parser("run", help="attack the isolated target, capture, and score every layer")
    rr.add_argument("--scenario", action="append", default=None, help="only this scenario (repeatable)")
    rr.add_argument("--keep-up", action="store_true", help="leave the target running afterwards")
    rr.set_defaults(func=cmd_redcheck)
    rsc = rcs.add_parser("score", help="re-score the saved pcaps (after a rule change), no new attacks")
    rsc.add_argument("--scenario", action="append", default=None)
    rsc.set_defaults(func=cmd_redcheck)
    rcs.add_parser("list", help="the scenarios").set_defaults(func=cmd_redcheck)
    rcs.add_parser("down", help="stop and remove the redcheck containers").set_defaults(func=cmd_redcheck)

    dc = sub.add_parser("deception", help="honeytoken deployment kit")
    dsub = dc.add_subparsers(dest="deception_cmd", required=True)
    rd = dsub.add_parser("render", help="write the lab scripts for the honeytokens (fresh fake key each time)")
    rd.add_argument("--out", help="output folder (default var/deception)")
    rd.set_defaults(func=cmd_deception_render)
