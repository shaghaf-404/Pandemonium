"""Score the live Zeek and Suricata flows with the trained XGBoost model.
Uses the repo's own steps only (normalize, features, model, SHAP), the same as `redcheck` does. Nothing is trained or tuned.
Run: docker exec -i pandemonium-soc-blue-console-1 python - < ml_live.py
"""
import json, subprocess, sys, tempfile
from pathlib import Path
import numpy as np
from pandemonium_blue.detect.ml import shap_explain as sx
from pandemonium_blue.detect.ml.features import build_features
from pandemonium_blue.detect.ml.train import load_model
VAR = Path("/app/var"); M = VAR / "ml/models/pooled"
out = Path(tempfile.mkdtemp())
r = subprocess.run(["pandemonium-blue", "normalize", "--zeek", str(VAR / "zeek"), "--out", str(out), "--dataset", "live/lab"], capture_output=True, text=True, cwd="/app")
print(r.stdout[-700:] or r.stderr[-700:])
events = [json.loads(l) for l in open(out / "events.jsonl", encoding="utf-8") if l.strip()]
fs = build_features(iter(events), "live/lab")
meta = json.loads((M / "meta.json").read_text(encoding="utf-8"))
thr = float(meta["models"]["xgb"]["threshold"])
print("events:", len(events), "| flows scored:", len(fs.y))
if len(fs.y):
    d = sx.ml_detections(fs, load_model("xgb", M), thr, np.arange(len(fs.y)), bounds=meta.get("feature_bounds"))
    print(f"flagged by XGBoost at threshold {thr:.4f}:", len(d))
    for x in d[:6]: print(json.dumps({k: x.get(k) for k in ("timestamp", "source", "destination", "severity", "explanation")})[:420])
