"""The compliance question set and its scoring (SRS M08, E06-01). No language model is used here.

Test doubles check the harness itself. Their scores are marked as simulated and say nothing about a model.
"""

import json
import os
import sys
import unittest
from collections import Counter
from pathlib import Path
from unittest import mock

GRC = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(GRC), str(GRC / "tools")]

import evaluate_ai  # noqa: E402
from standards_engine import Corpus  # noqa: E402


class DatasetTest(unittest.TestCase):
    def setUp(self):
        self.data = evaluate_ai.load()

    def test_size_and_every_required_kind_of_question(self):
        questions = self.data["questions"]
        self.assertGreaterEqual(len(questions), 30)
        self.assertEqual(len({q["id"] for q in questions}), len(questions))
        self.assertEqual(len({q["question"] for q in questions}), len(questions))
        kinds = Counter(q["category"] for q in questions)
        for kind in ("answerable", "multi_framework", "conflicting_obligations", "ambiguous", "human_review",
                     "insufficient_evidence"):
            self.assertGreaterEqual(kinds[kind], 4, kind)

    def test_expected_references_exist(self):
        controls, documents = Corpus().controls, {d["source"] for d in self.data["documents"]}
        for question in self.data["questions"]:
            with self.subTest(question["id"]):
                for reference in (r for group in question.get("cite", []) for r in group):
                    known = reference[4:] in documents if reference.startswith("doc:") else reference in controls
                    self.assertTrue(known, reference)
                self.assertEqual("cite" in question, question["expected"] == "answered")
                self.assertEqual("terms" in question, question["expected"] == "answered")


class HarnessTest(unittest.TestCase):
    def run_set(self, mode, simulate=None):
        with mock.patch.dict(os.environ, {"GRC_LLM_PROVIDER": "none", "GRC_LLM_CACHE": "0"}):
            return evaluate_ai.evaluate(mode, simulate)

    def test_rules_only_run_calls_no_model(self):
        result = self.run_set("rules")
        self.assertEqual((result["model"], result["measured"]["model_calls_answered"]), (None, 0))
        self.assertEqual(result["measured"]["by_category"]["answerable"]["not_as_expected"], 0)
        self.assertEqual(result["measured"]["needs_person"], 9, "ambiguous and legal questions are never scored")
        self.assertIn("not a measure of general accuracy", result["limits"])

    def test_simulated_results_are_labelled(self):
        result = self.run_set("simulated", "ideal")
        self.assertIn("SIMULATED", result["meaning"])
        self.assertEqual(result["model"], "test-double-ideal")
        self.assertIsNone(result["measured"]["latency_sec"], "a double has no latency to report")

    def test_invented_citations_and_figures_never_score(self):
        measured = self.run_set("simulated", "invented")["measured"]
        self.assertEqual(measured["claims_kept"], 0)
        self.assertGreater(measured["claims_dropped_by_checks"], 20)
        for kind in ("answerable", "multi_framework", "conflicting_obligations"):
            self.assertEqual(measured["by_category"][kind]["as_expected"], 0, kind)
        self.assertEqual(measured["quality_gate"]["PASS"], 0)

    def test_a_timeout_falls_back_to_rules_and_is_counted(self):
        measured = self.run_set("simulated", "timeout")["measured"]
        self.assertGreater(measured["model_failures_with_rule_fallback"], 20)
        self.assertEqual((measured["model_calls_answered"], measured["mean_citation_validity"]), (0, None))

    def test_scoring_needs_every_source_and_the_key_term(self):
        question = {"expected": "answered", "cite": [["GDPR:Art.33"], ["doc:Rule A"]], "terms": ["72"]}
        evidence = [{"evidence_id": "control:GDPR:Art.33", "citation": "GDPR Art.33"},
                    {"evidence_id": "doc:r1:1", "citation": "Rule A, Article 1"}]

        def outcome(text, *cited):
            return evaluate_ai.judge(question, {"status": "answered", "evidence": evidence,
                                                "claims": [{"text": text, "citations": list(cited)}]})[0]
        self.assertEqual(outcome("Within 72 hours.", "control:GDPR:Art.33", "doc:r1:1"), "as_expected")
        self.assertEqual(outcome("Within 72 hours.", "control:GDPR:Art.33"), "not_as_expected")
        self.assertEqual(outcome("Soon.", "control:GDPR:Art.33", "doc:r1:1"), "not_as_expected")


class PublishedResultsTest(unittest.TestCase):
    def test_result_files_say_how_they_were_made(self):
        for path in sorted((GRC / "docs").glob("ai_evaluation_v1_*.json")):
            with self.subTest(path.name):
                result = json.loads(path.read_text(encoding="utf-8"))
                self.assertIn(result["run_type"], ("model", "rules"), "no simulated result is published")
                self.assertEqual(result["dataset"]["questions"], len(result["results"]))
                self.assertEqual(result["run_type"] == "model", bool(result["model"]))


if __name__ == "__main__":
    unittest.main()
