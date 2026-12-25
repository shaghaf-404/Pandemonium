"""``make results``: rebuild every Phase 3 table and figure from the labeled datasets.

    pandemonium-blue results                       # cic-friday and unsw-0122
    pandemonium-blue results --datasets unsw-0122  # one dataset only
    pandemonium-blue results --force               # redo steps whose outputs look current

Inputs are the Phase 2 files ``var/normalized/<dataset>/labeled.jsonl``.
Each step skips itself when its output is newer than its input, so a rerun
after a change to one rule only redoes what that change touches.

Outputs:

* ``var/detect/<dataset>/``: detections, flagged flows, ML detections with
  SHAP, incidents (large, not committed).
* ``var/ml/``: feature matrices and trained models (not committed).
* ``experiments/``: the tables, figures and write-ups the report uses
  (committed): E1 rules vs ML vs combined, E4 cross-dataset and drift, E5
  explanation samples, ATT&CK coverage layer.
* ``docs/model_cards/``: one page per model.
"""
from __future__ import annotations

import json
import time
from collections import Counter
from pathlib import Path
from typing import Any

import numpy as np

from ..replay.compose import BLUE_DIR
from .ruletest import SIGMA_DIR
from .sigma import RuleSet

VAR = BLUE_DIR / "var"
EXPERIMENTS = BLUE_DIR / "experiments"
MODEL_CARDS = BLUE_DIR / "docs" / "model_cards"
DEFAULT_DATASETS = ("cic-friday", "unsw-0122")
DATASET_NAMES = {"cic-friday": "CIC-IDS2017 Friday (corrected labels)", "unsw-0122": "UNSW-NB15 22 Jan 2015"}


def _log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def _fresh(output: Path, *inputs: Path) -> bool:
    return output.is_file() and all(output.stat().st_mtime >= i.stat().st_mtime for i in inputs if i.exists())


def _md_table(rows: list[dict[str, Any]], cols: list[tuple[str, str]]) -> str:
    head = "| " + " | ".join(t for _, t in cols) + " |"
    sep = "|" + "|".join("---" if k in ("layer", "dataset", "model", "train", "test", "title", "feature",
                                         "attack_family") else "---:" for k, _ in cols) + "|"
    body = []
    for r in rows:
        cells = []
        for k, _ in cols:
            v = r.get(k, "")
            if isinstance(v, float):
                v = f"{v:.3f}" if abs(v) < 10 else f"{v:,.1f}"
            elif isinstance(v, int) and not isinstance(v, bool):
                v = f"{v:,}"
            cells.append(str(v))
        body.append("| " + " | ".join(cells) + " |")
    return "\n".join([head, sep, *body])


def run_results(datasets: tuple[str, ...] = DEFAULT_DATASETS, *, force: bool = False,
                models: tuple[str, ...] = ("rf", "xgb", "iforest")) -> dict[str, Any]:
    from .ml import evaluate as ev
    from .ml import shap_explain as sx
    from .ml.features import FeatureSet, describe, features_from_file
    from .ml.train import train
    from .runner import run_detection
    from ..correlate import incidents_from_detections

    ruleset = RuleSet.load(SIGMA_DIR)
    titles = {r.id: r.title for r in ruleset.rules} | {c.id: c.title for c in ruleset.correlations}
    summary: dict[str, Any] = {"generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "datasets": {}}

    # 1-2. Rules and features, per dataset.
    feature_files: dict[str, Path] = {}
    for key in datasets:
        labeled = VAR / "normalized" / key / "labeled.jsonl"
        if not labeled.is_file():
            raise FileNotFoundError(f"{labeled} is missing: run `pandemonium-blue normalize` and `label` first")
        ddir = VAR / "detect" / key
        if force or not _fresh(ddir / "detect.json", labeled, *SIGMA_DIR.rglob("*.yml")):
            _log(f"{key}: running {len(ruleset)} rules")
            run_detection(labeled, ddir)
        ffile = VAR / "ml" / "features" / f"{key}.npz"
        if force or not _fresh(ffile, labeled):
            _log(f"{key}: building flow features")
            features_from_file(labeled, key, ffile)
        feature_files[key] = ffile

    # 3. Models: pooled (the main ones) and one per dataset (cross-dataset test).
    pooled_dir = VAR / "ml" / "models" / "pooled"
    newest = max(f.stat().st_mtime for f in feature_files.values())
    if force or not (pooled_dir / "meta.json").is_file() or (pooled_dir / "meta.json").stat().st_mtime < newest:
        _log("training pooled models")
        train(list(feature_files.values()), pooled_dir, models=models)
    cross_dirs = {}
    if len(datasets) > 1:
        for key, f in feature_files.items():
            d = VAR / "ml" / "models" / f"only-{key}"
            if force or not (d / "meta.json").is_file() or (d / "meta.json").stat().st_mtime < f.stat().st_mtime:
                _log(f"training on {key} only (cross-dataset)")
                train([f], d, models=("rf", "xgb"))
            cross_dirs[key] = d
    meta = json.loads((pooled_dir / "meta.json").read_text(encoding="utf-8"))

    # 4-6. Evaluate, explain, correlate.
    sets = {k: FeatureSet.load(f) for k, f in feature_files.items()}
    e1 = EXPERIMENTS / "e1-rules-vs-ml"
    e5 = EXPERIMENTS / "e5-explanations"
    all_rows, fam_rows, rule_rows, examples = [], [], [], []
    xgb = None
    if "xgb" in meta["models"]:
        from .ml.train import load_model
        from .ml.drift import bounds_from_featureset
        xgb = load_model("xgb", pooled_dir)
    review = []
    rng = np.random.default_rng(411)
    for key, fs in sets.items():
        _log(f"{key}: evaluating layers on the test blocks")
        res = ev.evaluate_dataset(key, fs, pooled_dir, VAR / "detect" / key, e1, titles)
        all_rows += res["rows"]
        fam_rows += res["families"]
        rule_rows += res["per_rule"]
        info = {"flows": describe(fs), "test_hours": res["test_hours"]}
        if xgb is not None:
            test = np.flatnonzero(fs.mask("test"))
            dets = sx.ml_detections(fs, xgb, meta["models"]["xgb"]["threshold"], test,
                                    bounds=meta.get("feature_bounds") or bounds_from_featureset(fs))
            sx.write_jsonl(VAR / "detect" / key / "ml_detections.jsonl", dets)
            info["ml_detections_test"] = len(dets)
            sample = test[rng.choice(len(test), size=min(3000, len(test)), replace=False)]
            sx.beeswarm(xgb, fs.X[sample], fs.features, e5 / "figures" / f"shap_summary_{key}.png",
                        f"{DATASET_NAMES.get(key, key)}: SHAP values, XGBoost (3,000 test flows)")
            imp = sx.global_importance(xgb, fs.X[sample], fs.features)
            info["shap_top_features"] = [n for n, _ in imp[:10]]
            from .ml import plots
            plots.bar_importance([n for n, _ in imp[:15]], [v for _, v in imp[:15]],
                                 f"{DATASET_NAMES.get(key, key)}: mean |SHAP|, XGBoost", e5 / "figures" /
                                 f"shap_importance_{key}.png", "mean |SHAP value| (log-odds)")
            by_event = {d["event_ids"][0]: d for d in dets}
            index = {e: i for i, e in enumerate(fs.event_id[test].tolist())}
            seen_fam: set[str] = set()
            for d in dets:
                i = test[index[d["event_ids"][0]]]
                if fs.y[i] != 1:
                    continue
                fam = ev.family(str(fs.attack[i]))
                if fam not in seen_fam:
                    seen_fam.add(fam)
                    examples.append((key, fam, sx.example_markdown(fs, d, str(fs.attack[i]))))
            picks = rng.choice(len(dets), size=min(15, len(dets)), replace=False) if dets else []
            for p in picks:
                d = dets[int(p)]
                i = test[index[d["event_ids"][0]]]
                review.append((key, d, "malicious" if fs.y[i] else "benign", str(fs.attack[i])))
            del by_event
            # Incidents from every layer's detections.
            rule_dets = [json.loads(line) for line in (VAR / "detect" / key / "detections.jsonl").open(encoding="utf-8")]
            incidents = incidents_from_detections(rule_dets + dets)
            sx.write_jsonl(VAR / "detect" / key / "incidents.jsonl", incidents)
            info["incidents"] = len(incidents)
            info["incidents_multi_layer"] = sum("correlation" in i["detection_layers"] for i in incidents)
        summary["datasets"][key] = info

    # Windows rules on public attack logs, when the samples are downloaded.
    from . import winlogs
    if any(winlogs.SAMPLES_DIR.rglob("*.evtx")) if winlogs.SAMPLES_DIR.is_dir() else False:
        _log("Windows rules on EVTX-ATTACK-SAMPLES")
        summary["windows_attack_samples"] = {k: v for k, v in winlogs.run(quiet=True).items() if k != "per_rule"}

    ev.write_csv(e1 / "results.csv", all_rows)
    ev.write_csv(e1 / "recall_by_family.csv", fam_rows)
    ev.write_csv(e1 / "rules_per_rule.csv", rule_rows)

    # E4: cross-dataset and drift.
    e4 = EXPERIMENTS / "e4-cross-dataset"
    cross = ev.cross_dataset(sets, cross_dirs) if cross_dirs else []
    if cross:
        ev.write_csv(e4 / "results.csv", cross)
    top_feats = list(dict.fromkeys(f for k in sets for f in summary["datasets"][k].get("shap_top_features", [])))
    drift = ev.drift_table(sets, meta["features"], top_feats[:15]) if len(sets) > 1 and top_feats else []
    if drift:
        ev.write_csv(e4 / "psi.csv", drift)

    _write_e1_readme(e1, all_rows, fam_rows, rule_rows, summary, meta)
    if cross:
        _write_e4_readme(e4, cross, drift)
    _write_e5(e5, examples, review)
    _write_navigator(EXPERIMENTS / "attack-coverage", ruleset, rule_rows)
    _write_model_cards(meta, all_rows, cross, summary)
    (EXPERIMENTS / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    _log(f"done: tables and figures in {EXPERIMENTS.relative_to(BLUE_DIR)}")
    return summary


E1_COLS = [("dataset", "Dataset"), ("layer", "Layer"), ("precision", "Precision"), ("recall", "Recall"),
           ("f1", "F1"), ("fpr", "FPR"), ("fp_per_hour", "FP/hour"), ("tp", "TP"), ("fp", "FP"), ("fn", "FN"),
           ("incident_precision", "Incident precision"), ("episode_recall", "Episode recall")]


def _write_e1_readme(out: Path, rows, fam_rows, rule_rows, summary, meta) -> None:
    lines = ["# E1: rules vs. ML vs. combined", "",
             "Generated by `pandemonium-blue results`; do not edit by hand.", "",
             "Every layer is scored on the same rows: the Zeek connections in the held-out **test** time blocks "
             "(2-minute blocks, every fifth one; see `pandemonium_blue/detect/ml/features.py`). A flow counts as "
             "alerted when a layer's detection covers it. ML thresholds were tuned for best F1 on the validation "
             "blocks and frozen before the test blocks were scored.", "",
             "**Episode recall** is the incident-level view: malicious flows of one attack family from one source, "
             "split at 15 quiet minutes, count as one episode, detected if any of its flows alerted. "
             "**Incident precision** groups each layer's alerts by source host the same way.", "",
             _md_table(rows, E1_COLS), ""]
    for key in summary["datasets"]:
        lines += [f"![{key} confusion](figures/confusion_{key}.png)", "",
                  f"![{key} precision-recall](figures/pr_{key}.png)", "",
                  f"![{key} recall per family](figures/recall_by_family_{key}.png)", ""]
    noisy = [r for r in rows if "fp_touching_attacker_net" in r]
    if noisy:
        lines += ["## Label noise in UNSW-NB15", "",
                  "UNSW-NB15's attack traffic comes from 175.45.176.0/24 (IXIA hosts). Its ground-truth table "
                  "does not list every attack flow, so some flows to or from those hosts are labeled benign. The "
                  "table below counts how many of each layer's false positives touch that subnet; they are "
                  "probably unlisted attack flows, not real false alarms. The headline table keeps the labels as "
                  "the dataset publishes them. As a sensitivity check, the last four columns score the same alerts "
                  "with every flow to or from those hosts counted as malicious.", "",
                  _md_table(noisy, [("layer", "Layer"), ("fp", "FP"), ("fp_touching_attacker_net",
                                                                         "FP touching 175.45.176.0/24"),
                                    ("precision_attacker_relabel", "Precision (relabeled)"),
                                    ("recall_attacker_relabel", "Recall (relabeled)"),
                                    ("f1_attacker_relabel", "F1 (relabeled)"),
                                    ("fp_attacker_relabel", "FP (relabeled)")]), ""]
    lines += ["## Per rule, whole capture", "",
              "Rules are not trained, so all blocks count here. Only rules that fired on a Zeek connection appear.",
              "", _md_table(sorted(rule_rows, key=lambda r: (r["dataset"], -r["flows"])),
                            [("dataset", "Dataset"), ("title", "Rule"), ("flows", "Flows"), ("malicious", "Malicious"),
                             ("benign", "Benign"), ("precision", "Precision"),
                             ("benign_touching_attacker_net", "Benign touching attacker net")]), "",
              f"Training: {meta['train_rows_used']:,} flows ({meta['train_malicious']:,} malicious), "
              f"validation {meta['val_rows']:,}. Thresholds: " +
              ", ".join(f"{k} {v['threshold']:.3f}" for k, v in meta["models"].items()) + ".", ""]
    sweep = [{"model": k, **row} for k, v in meta["models"].items() for row in v.get("threshold_sweep") or []]
    if sweep:
        lines += ["## Threshold sweep (validation blocks)", "",
                  "How each model trades precision for recall as its alert threshold moves. "
                  "The frozen threshold above is the best-F1 point on these same rows.", "",
                  _md_table(sweep, [("model", "Model"), ("threshold", "Threshold"), ("precision", "Precision"),
                                    ("recall", "Recall"), ("f1", "F1"), ("fpr", "FPR"), ("fp", "FP"), ("fn", "FN")]), ""]
        from .ml import evaluate as ev
        out.mkdir(parents=True, exist_ok=True)
        ev.write_csv(out / "threshold_sweep.csv", sweep)
    out.mkdir(parents=True, exist_ok=True)
    (out / "README.md").write_text("\n".join(lines), encoding="utf-8")


def _write_e4_readme(out: Path, cross, drift) -> None:
    lines = ["# E4: does a model trained on one dataset work on another?", "",
             "Generated by `pandemonium-blue results`.", "",
             "Each model is trained on one dataset's train blocks, its threshold tuned on the same dataset's "
             "validation blocks, then tested on every dataset's test blocks. `F1 (retuned)` shows what the same "
             "model reaches when only the threshold is re-tuned on the target's validation blocks, which separates "
             "a bad threshold from features that do not carry over.", "",
             _md_table(cross, [("train", "Trained on"), ("test", "Tested on"), ("model", "Model"),
                               ("precision", "Precision"), ("recall", "Recall"), ("f1", "F1"),
                               ("f1_retuned_threshold", "F1 (retuned)")]), ""]
    if drift:
        cols = [("feature", "Feature")] + [(k, k.replace("psi_", "PSI ").replace("_", " ")) for k in drift[0]
                                           if k != "feature"]
        lines += ["## Drift (Population Stability Index)", "",
                  "PSI of the most important features (by SHAP) between the datasets, and between each dataset's "
                  "train and test blocks. Above 0.2 is the master plan's drift alarm.", "", _md_table(drift, cols), ""]
    (out / "README.md").write_text("\n".join(lines), encoding="utf-8")


def _write_e5(out: Path, examples, review) -> None:
    lines = ["# E5: explanations", "", "Generated by `pandemonium-blue results`.", "",
             "Every XGBoost alert carries its top 5 SHAP features (`var/detect/<dataset>/ml_detections.jsonl`); "
             "every rule alert carries the fields it matched. One example per attack family follows.", ""]
    for key, fam, md in examples:
        lines += [f"### {key}: {fam}", "", md, ""]
    lines += ["![SHAP summary](figures/shap_summary_cic-friday.png)", ""]
    (out / "README.md").parent.mkdir(parents=True, exist_ok=True)
    (out / "README.md").write_text("\n".join(lines), encoding="utf-8")
    sheet = ["# E5 review sheet: do the explanations point at the right evidence?", "",
             "30 alerts drawn at random from the test blocks (seed 411). For each, a reviewer marks whether the "
             "top features are a sensible reason to flag this flow (yes / partly / no). The plan's E5 metric is the "
             "share of yes.", ""]
    for n, (key, d, label, attack) in enumerate(review[:30], 1):
        e = d["explanation"]
        feats = "; ".join(f"{t['feature']}={t['value']:g} ({t['shap']:+.2f})" for t in e["top_features"])
        sheet += [f"{n}. **{key}**, truth: {label} ({attack}), score {e['score']}: {feats}  ", "   Verdict: ____", ""]
    (out / "review_sheet.md").write_text("\n".join(sheet), encoding="utf-8")


def _write_navigator(out: Path, ruleset: RuleSet, rule_rows) -> None:
    """ATT&CK Navigator layer: techniques with a rule (1) and techniques a rule caught on a dataset (2)."""
    fired = Counter()
    for r in rule_rows:
        if r["malicious"]:
            for rule in [*ruleset.rules, *ruleset.correlations]:
                if rule.id == r["rule_id"]:
                    fired.update(rule.techniques)
    covered: dict[str, list[str]] = {}
    for rule in [*ruleset.rules, *ruleset.correlations]:
        if isinstance(rule, type(ruleset.rules[0])) and not rule.generate:
            continue
        for t in rule.techniques:
            covered.setdefault(t, []).append(rule.title)
    techniques = []
    for t, titles in sorted(covered.items()):
        caught = t in fired
        techniques.append({"techniqueID": t, "score": 2 if caught else 1,
                           "comment": ("caught on a public dataset; " if caught else "rule only (needs lab data); ")
                           + "; ".join(sorted(set(titles)))})
    layer = {
        "name": "Pandemonium Blue detection coverage", "versions": {"layer": "4.5", "navigator": "5.1.0"},
        "domain": "enterprise-attack",
        "description": "1 = a Blue Sigma rule covers the technique; 2 = that rule also caught labeled attack flows "
                       "on CIC-IDS2017 or UNSW-NB15. Generated by pandemonium-blue results.",
        "gradient": {"colors": ["#ffffff", "#9dc8f7", "#1757ac"], "minValue": 0, "maxValue": 2},
        "legendItems": [{"label": "rule exists", "color": "#9dc8f7"}, {"label": "rule caught dataset attacks",
                                                                      "color": "#1757ac"}],
        "techniques": techniques,
    }
    out.mkdir(parents=True, exist_ok=True)
    (out / "blue-rules-layer.json").write_text(json.dumps(layer, indent=2) + "\n", encoding="utf-8")


def _write_model_cards(meta, rows, cross, summary) -> None:
    from .ml.evaluate import MODEL_NAMES
    MODEL_CARDS.mkdir(parents=True, exist_ok=True)
    about = {
        "rf": ("Supervised baseline: 200 trees, depth 24, balanced per dataset by sample weight.",
               "Needs labeled attacks; only knows the attack families in its training data."),
        "xgb": ("Gradient-boosted trees (hist, depth 8, early stopping on validation AUC-PR). The production "
                "candidate: every alert carries its top 5 SHAP features.",
                "Same as RandomForest; scores are not calibrated probabilities across datasets."),
        "iforest": ("Unsupervised: fitted on benign training flows only, scores how isolated a flow is. Meant for "
                    "attacks no label covers.",
                    "Flags anything unusual, including rare benign traffic; precision is far below the supervised "
                    "models, so it suits hunting and triage more than blocking."),
    }
    for name, info in meta["models"].items():
        mine = [r for r in rows if r["layer"] == MODEL_NAMES[name]]
        xs = [r for r in cross if r["model"] == MODEL_NAMES[name]]
        lines = [f"# Model card: {MODEL_NAMES[name]}", "",
                 "Generated by `pandemonium-blue results`; numbers are from the last run on kim.", "",
                 "## What it is", "", about[name][0], "",
                 "## Data", "",
                 "Zeek connections from public datasets replayed through Blue's own Suricata and Zeek "
                 "(Phase 1) and labeled from the datasets' ground truth (Phase 2). No lab data and no data Blue "
                 "made itself.", ""]
        for d in meta["datasets"]:
            lines.append(f"- {DATASET_NAMES.get(Path(d['file']).stem, d['name'])}: {d['train_rows']:,} train, "
                         f"{d['val_rows']:,} validation, {d['test_rows']:,} test flows.")
        lines += ["", f"Features: {len(meta['features'])} (flow sizes and timing, TCP state and history flags, "
                  "service, HTTP/DNS/TLS/SSH fields from the same connection, per-host counts over 1 and 5 "
                  "minutes). No IP addresses, Zeek local flags or source ports, so nothing names the network.", "",
                  "Split: 2-minute capture blocks, pattern train-train-val-train-test, never random rows.", "",
                  f"Threshold: {info['threshold']:.4f} (best F1 on validation, F1 {info['val_f1']:.3f}), frozen "
                  "before testing.", "", "## Results on the test blocks", "",
                  _md_table(mine, [("dataset", "Dataset"), ("precision", "Precision"), ("recall", "Recall"),
                                   ("f1", "F1"), ("fpr", "FPR"), ("fp_per_hour", "FP/hour"),
                                   ("episode_recall", "Episode recall")]), ""]
        if xs:
            lines += ["Cross-dataset (E4):", "", _md_table(xs, [("train", "Trained on"), ("test", "Tested on"),
                                                                 ("f1", "F1"), ("f1_retuned_threshold",
                                                                                "F1 (retuned)")]), ""]
        lines += ["## Limits and blind spots", "", f"- {about[name][1]}",
                  "- Trained on 2015 and 2017 captures; the lab's traffic, tools and timing differ (see E4 for how "
                  "badly a model can transfer).",
                  "- Flow features only: payload-only attacks inside one normal-looking connection (single SQL "
                  "injection, a web shell request) are left to the Sigma rules.",
                  "- UNSW-NB15's ground truth misses some attack flows (see E1), so its precision is understated.",
                  "- Time blocks stand in for runs; neighbouring blocks share hosts and attacks, so test scores are "
                  "optimistic compared with a new day or a new network.", ""]
        (MODEL_CARDS / f"{name}.md").write_text("\n".join(lines), encoding="utf-8")
