"""The final evaluation page is built from, and agrees with, the committed result files."""
from pandemonium_blue.detect import final_eval


def test_committed_page_is_current(tmp_path):
    final_eval.write(tmp_path)
    for name in ("README.md", "results.csv", "thresholds.csv"):
        assert (tmp_path / name).read_text(encoding="utf-8") == \
            (final_eval.EXP / "final-evaluation" / name).read_text(encoding="utf-8"), f"{name}: run pandemonium-blue final-eval"


def test_fpr_and_threshold_direction():
    assert final_eval.scores(8, 2, 2, 88) == {"tp": 8, "fp": 2, "fn": 2, "tn": 88, "precision": 0.8, "recall": 0.8,
                                             "f1": 0.8, "accuracy": 0.96, "fpr": 0.02222}
    for m in final_eval.MODELS:
        pts = [p for p in final_eval.collect()["sweep"] if p["model"] == m]
        assert [p["fp"] for p in pts] == sorted((p["fp"] for p in pts), reverse=True)
        assert [p["fn"] for p in pts] == sorted(p["fn"] for p in pts)
