"""Mixed-OS rule confusion matrix and the ML threshold sweep."""
from pandemonium_blue.detect import mixedos


def test_matrix_covers_every_os_and_has_no_errors():
    res = mixedos.matrix()
    areas = {r["area"] for r in res["rows"]}
    assert {"windows", "linux", "network", "web", "all"} <= areas
    total = next(r for r in res["rows"] if r["area"] == "all")
    assert total["tp"] > 100 and total["tn"] > 100
    assert total["fp"] == 0 and total["fn"] == 0, res["misses"]


def test_threshold_sweep_counts():
    import pytest
    np = pytest.importorskip("numpy")
    from pandemonium_blue.detect.ml.train import threshold_sweep

    y = np.array([1, 1, 0, 0])
    s = np.array([0.9, 0.4, 0.6, 0.1])
    rows = {r["threshold"]: r for r in threshold_sweep(y, s, (0.5, 0.95))}
    assert (rows[0.5]["tp"], rows[0.5]["fp"], rows[0.5]["fn"], rows[0.5]["tn"]) == (1, 1, 1, 1)
    assert rows[0.5]["precision"] == 0.5 and rows[0.5]["fpr"] == 0.5
    assert rows[0.95]["tp"] == 0 and rows[0.95]["f1"] == 0.0
