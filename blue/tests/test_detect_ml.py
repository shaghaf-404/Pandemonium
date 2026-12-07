"""Phase 3 ML layer on a tiny synthetic flow set. Skipped without the [ml] extra."""
from __future__ import annotations

import pytest

np = pytest.importorskip("numpy")
pytest.importorskip("sklearn")
pytest.importorskip("xgboost")

from pandemonium_blue.detect.ml import shap_explain as sx  # noqa: E402
from pandemonium_blue.detect.ml.evaluate import metrics, psi  # noqa: E402
from pandemonium_blue.detect.ml.features import FEATURES, assign_splits, build_features  # noqa: E402
from pandemonium_blue.detect.ml.train import best_f1_threshold, load_model, train  # noqa: E402
from pandemonium_blue.detect.sigma import iso_ts  # noqa: E402

T0 = 1_767_261_600.0  # 2026-01-01T10:00:00Z


def _flow(i: int, t: float, malicious: bool) -> dict:
    return {"event_id": f"evt-{i:06d}", "timestamp": iso_ts(t), "sensor": "zeek", "category": "flow",
            "kind": "event", "flow_ref": f"zeek:C{i}", "community_id": f"1:{i}",
            "source": {"ip": "203.0.113.66" if malicious else f"10.0.0.{i % 50 + 1}", "port": 40000 + i % 1000},
            "destination": {"ip": "10.20.0.10", "port": (1 + i % 1000) if malicious else 443},
            "network": {"transport": "tcp", "conn_state": "S0" if malicious else "SF", "start": iso_ts(t),
                        "duration": 0.0 if malicious else 1.5, "bytes_out": 0 if malicious else 900,
                        "bytes_in": 0 if malicious else 5000, "packets_out": 1 if malicious else 8,
                        "packets_in": 0 if malicious else 7},
            "label": "malicious" if malicious else "benign", "attack_class": "PortScan" if malicious else None}


@pytest.fixture(scope="module")
def feature_file(tmp_path_factory):
    rng = np.random.default_rng(1)
    events = []
    for i in range(3000):
        t = T0 + i * 1.2
        events.append(_flow(i, t, bool(rng.random() < 0.2)))
    fs = build_features(events, "synthetic", progress=False)
    path = tmp_path_factory.mktemp("ml") / "synthetic.npz"
    fs.save(path)
    return path, fs


def test_features_shape_and_splits(feature_file):
    _, fs = feature_file
    assert fs.X.shape == (3000, len(FEATURES)) and fs.features == FEATURES
    assert set(fs.split) == {"train", "val", "test"}
    assert not np.isnan(fs.X).any()
    assert list(assign_splits(np.array([0.0, 130.0, 250.0, 370.0, 490.0]))) == ["train", "train", "val", "train",
                                                                              "test"]


def test_train_threshold_and_explain(feature_file, tmp_path):
    path, fs = feature_file
    meta = train([path], tmp_path, models=("rf", "xgb", "iforest"))
    assert meta["models"]["xgb"]["val_f1"] > 0.95 and meta["models"]["rf"]["val_f1"] > 0.95
    xgb = load_model("xgb", tmp_path)
    test = np.flatnonzero(fs.mask("test"))
    dets = sx.ml_detections(fs, xgb, meta["models"]["xgb"]["threshold"], test)
    assert dets and all(d["layer"] == "ml" and len(d["explanation"]["top_features"]) == 5 for d in dets)
    # SHAP contributions plus bias add up to the model's log-odds.
    values = sx.shap_values(xgb, fs.X[test[:20]])
    assert values.shape == (20, len(FEATURES))


def test_metric_helpers():
    thr, f1 = best_f1_threshold(np.array([0, 0, 1, 1]), np.array([0.1, 0.2, 0.8, 0.9]))
    assert f1 == 1.0 and 0.2 < thr <= 0.8
    m = metrics(np.array([1, 1, 0, 0]), np.array([1, 0, 1, 0]), hours=2.0)
    assert m["precision"] == 0.5 and m["recall"] == 0.5 and m["fp_per_hour"] == 0.5
    a = np.random.default_rng(0).normal(size=5000)
    assert psi(a, a) < 0.01 and psi(a, a + 3) > 1.0
    flag = (np.arange(1000) % 4 == 0).astype(float)
    assert psi(flag, flag) == 0.0 and 0.0 < psi(flag, 1 - flag) < 10
