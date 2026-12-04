import pytest

from pandemonium_blue import ConfusionMatrix, durations


def test_confusion_matrix_scores():
    cm = ConfusionMatrix(tp=8, fp=2, tn=85, fn=5)
    assert cm.precision == pytest.approx(0.8)
    assert cm.recall == pytest.approx(8 / 13)
    assert cm.f1 == pytest.approx(2 * 0.8 * (8 / 13) / (0.8 + 8 / 13))
    assert cm.accuracy == pytest.approx(0.93)
    assert cm.fpr == pytest.approx(2 / 87)


def test_add_counts_each_cell():
    cm = ConfusionMatrix()
    for pred, act in [(True, True), (True, False), (False, True), (False, False)]:
        cm.add(pred, act)
    assert (cm.tp, cm.fp, cm.fn, cm.tn) == (1, 1, 1, 1)


def test_empty_matrix_does_not_divide_by_zero():
    assert ConfusionMatrix().as_dict()["f1"] == 0.0


def test_durations():
    d = durations(
        "2026-12-04T10:00:00Z",
        "2026-12-04T10:00:42Z",
        "2026-12-04T10:03:00Z",
        "2026-12-04T10:13:00+00:00",
    )
    assert d == {"mttd_sec": 42.0, "mttc_sec": 138.0, "mttr_sec": 600.0}


def test_durations_missing_stage_is_none():
    assert durations("2026-12-04T10:00:00Z", None)["mttd_sec"] is None


def test_durations_rejects_negative():
    with pytest.raises(ValueError):
        durations("2026-12-04T10:00:10Z", "2026-12-04T10:00:00Z")
