"""E06-01: release quality gates (citation validity, XAI completeness, confidence) and provider fallback."""

import copy

import os
import sys
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

GRC = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(GRC))

import llm  # noqa: E402
import quality  # noqa: E402
from storage import init_db  # noqa: E402
from test_ingest_rag import FakeLLM, cite_first  # noqa: E402
from test_server import GrcFixture, example  # noqa: E402

GATES = {"GRC_AI_GATE_CITATION_VALIDITY": "", "GRC_AI_GATE_XAI_COMPLETENESS": "", "GRC_AI_GATE_MIN_CONFIDENCE": ""}


class GateUnitTest(unittest.TestCase):
    def test_grounded_answer_with_valid_citations_passes(self):
        result = quality.evaluate_rag({"status": "answered", "quality": {"citation_validity": 1.0, "supported_claims": 2}})
        self.assertEqual((result["status"], result["failing"], result["kind"]), ("PASS", [], "rag"))
        self.assertEqual({gate["gate"] for gate in result["gates"]}, {"citation_validity", "min_confidence"})
        self.assertTrue(all(gate["passed"] for gate in result["gates"]))

    def test_unresolved_citations_fail_the_citation_gate(self):
        result = quality.evaluate_rag({"status": "answered", "confidence": 0.9,
                                       "quality": {"citation_validity": 0.5, "supported_claims": 1}})
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["failing"], ["citation_validity"])
        gate = next(g for g in result["gates"] if g["gate"] == "citation_validity")
        self.assertEqual((gate["observed"], gate["threshold"], gate["passed"]), (0.5, 0.9, False))

    def test_answer_without_citations_cannot_pass(self):
        result = quality.evaluate_rag({"status": "insufficient_evidence", "quality": {"citation_validity": None,
                                                                                      "supported_claims": 0}})
        self.assertEqual(result["failing"], ["citation_validity", "min_confidence"])
        self.assertFalse(result["gates"][0]["passed"])

    def test_complete_explanation_passes_and_incomplete_one_fails(self):
        complete = quality.evaluate_xai(example("incident.json")["xai_explanation"])
        self.assertEqual((complete["status"], complete["kind"]), ("PASS", "xai"))
        self.assertEqual(complete["gates"][0]["observed"], 1.0)
        partial = quality.evaluate_xai({"summary": "An anomaly was detected.", "confidence": "medium"})
        self.assertEqual(partial["status"], "FAIL")
        self.assertEqual(partial["failing"], ["xai_completeness", "min_confidence"])
        self.assertIn("missing", partial["gates"][0]["detail"])

    def test_rule_explanations_are_not_asked_for_model_fields(self):
        """Blue's rule explanations failed the gate because it expected a score, features and a confidence."""
        rule = {"summary": "Rule fired", "kind": "rule", "detector": "web_sqli", "rule_title": "SQL injection",
                "matched": {"http.uri": "synthetic"}, "evidence": ["det-1"], "provenance": "verified"}
        self.assertEqual(quality.evaluate_xai(rule)["status"], "PASS")
        for kind in ("correlation", "deception"):
            self.assertEqual(quality.evaluate_xai({**rule, "kind": kind, "matched": None})["status"], "PASS", kind)
        # Still a real gate: a rule must say what matched, a stated low confidence counts, and a model needs its fields.
        self.assertEqual(quality.evaluate_xai({**rule, "matched": None})["failing"], ["xai_completeness"])
        self.assertEqual(quality.evaluate_xai({**rule, "confidence": "low"})["failing"], ["min_confidence"])
        self.assertEqual(quality.evaluate_xai({**rule, "kind": "ml"})["failing"], ["xai_completeness", "min_confidence"])

    def test_low_confidence_fails_even_when_complete(self):
        explanation = copy.deepcopy(example("incident.json")["xai_explanation"])
        explanation["confidence"] = "low"
        result = quality.evaluate_xai(explanation)
        self.assertEqual((result["status"], result["failing"]), ("FAIL", ["min_confidence"]))
        self.assertEqual(result["gates"][1]["observed"], 0.3)

    def test_thresholds_are_configurable(self):
        with mock.patch.dict(os.environ, {**GATES, "GRC_AI_GATE_CITATION_VALIDITY": "0.4",
                                          "GRC_AI_GATE_MIN_CONFIDENCE": "0.2"}):
            result = quality.evaluate_rag({"quality": {"citation_validity": 0.5, "supported_claims": 1}})
            config = {item["gate"]: item["threshold"] for item in quality.config()}
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(config["citation_validity"], 0.4)
        self.assertEqual(config["min_confidence"], 0.2)

    def test_invalid_threshold_setting_falls_back_to_the_default(self):
        with mock.patch.dict(os.environ, {**GATES, "GRC_AI_GATE_XAI_COMPLETENESS": "not-a-number"}):
            self.assertEqual(quality.threshold("xai_completeness"), 1.0)

    def test_generic_evaluation_uses_stated_confidence(self):
        self.assertEqual(quality.evaluate({"confidence": 0.9})["status"], "PASS")
        self.assertEqual(quality.evaluate({"confidence": 0.1}, "generic")["failing"], ["min_confidence"])

    def test_status_reports_history_and_gate_health(self):
        with tempfile.TemporaryDirectory() as tmp:
            database = Path(tmp) / "grc.sqlite3"
            init_db(database)
            empty = quality.status(database)
            self.assertEqual((empty["status"], empty["checks"]["total"]), ("no_data", 0))
            quality.record(database, quality.evaluate_xai({"summary": "only a summary"}), "inc-1")
            quality.record(database, quality.evaluate_xai(example("incident.json")["xai_explanation"]), "inc-0042")
            report = quality.status(database)
        self.assertEqual((report["status"], report["checks"]["total"], report["checks"]["failed"]), ("fail", 2, 1))
        self.assertEqual(report["by_gate"]["xai_completeness"]["checks"], 2)
        self.assertEqual(report["by_gate"]["xai_completeness"]["failed"], 1)
        self.assertEqual(len(report["config"]), 3)
        self.assertEqual(report["recent_checks"][0]["subject"], "inc-0042")


class GateApiTest(GrcFixture):
    def test_gate_endpoint_exposes_configuration_before_any_check(self):
        status, body = self.call("/api/v1/ai/quality-gates")
        self.assertEqual(status, 200)
        self.assertEqual(body["status"], "no_data")
        self.assertEqual({item["gate"] for item in body["config"]},
                         {"citation_validity", "xai_completeness", "min_confidence"})
        self.assertEqual(body["provider"]["retry_attempts"], llm.retries())

    def test_stored_explanation_is_gated_and_shown(self):
        self.assertEqual(self.call("/api/v1/incidents", example("incident.json"))[0], 201)
        body = self.call("/api/v1/ai/quality-gates")[1]
        self.assertEqual((body["status"], body["checks"]["total"], body["checks"]["passed"]), ("pass", 1, 1))
        self.assertEqual(body["recent_checks"][0]["kind"], "xai")
        self.assertEqual(body["by_gate"]["xai_completeness"]["last_observed"], 1.0)
        self.assertEqual(self.call("/api/v1/ai/status")[1]["quality_gate_status"], "pass")

    def test_weak_explanation_fails_the_gate_without_blocking_ingestion(self):
        incident = copy.deepcopy(example("incident.json"))
        incident["xai_explanation"] = "Something happened."
        self.assertEqual(self.call("/api/v1/incidents", incident)[0], 201)
        body = self.call("/api/v1/ai/quality-gates")[1]
        self.assertEqual((body["status"], body["checks"]["failed"]), ("fail", 1))
        self.assertEqual(set(body["recent_checks"][0]["failing"]), {"xai_completeness", "min_confidence"})
        self.assertEqual(self.call("/api/v1/ai/status")[1]["quality_gate_status"], "fail")


class RagGateTest(GrcFixture):
    """A real grounded answer is gated at request time; a failing gate never blocks the answer."""

    def setUp(self):
        super().setUp()
        self.llm = ThreadingHTTPServer(("127.0.0.1", 0), FakeLLM)
        threading.Thread(target=self.llm.serve_forever, daemon=True).start()
        FakeLLM.behaviors = {"primary": "ok", "primary:reply": cite_first,
                             "primary:usage": {"prompt_tokens": 120, "completion_tokens": 30}}
        FakeLLM.seen = []
        self.env = mock.patch.dict(os.environ, {"GRC_LLM_BASE_URL": f"http://127.0.0.1:{self.llm.server_port}/v1",
                                                "GRC_LLM_MODEL": "primary", "GRC_LLM_CACHE": "0"})
        self.env.start()
        llm.HEALTH.update(consecutive_failures=0, last_error=None, last_ok_at=None, last_error_at=None)
        self.assertIn(self.call("/api/v1/compliance/map", {
            "source": "Directive A", "text": "Article 2. Audit logs shall be retained for a minimum of 2 years."})[0], (200, 201))

    def tearDown(self):
        self.env.stop()
        self.llm.shutdown()
        self.llm.server_close()
        super().tearDown()

    def test_partially_cited_answer_is_recorded_as_a_failed_gate(self):
        status, answer = self.call("/api/v1/compliance/ask", {"question": "How long must audit logs be retained?"})
        self.assertEqual((status, answer["method"]), (200, "llm_rag"))
        body = self.call("/api/v1/ai/quality-gates")[1]
        self.assertEqual(body["recent_checks"][0]["kind"], "rag")
        self.assertIn("citation_validity", body["recent_checks"][0]["failing"])
        self.assertEqual(body["status"], "fail")
        self.assertEqual(answer["quality"]["citation_validity"], 0.5)

    def test_threshold_override_can_release_the_same_answer(self):
        with mock.patch.dict(os.environ, {**GATES, "GRC_AI_GATE_CITATION_VALIDITY": "0.5",
                                          "GRC_AI_GATE_MIN_CONFIDENCE": "0.5"}):
            self.call("/api/v1/compliance/ask", {"question": "How long must audit logs be retained?"})
            body = self.call("/api/v1/ai/quality-gates")[1]
        self.assertEqual((body["status"], body["checks"]["passed"]), ("pass", 1))



class RefusalTest(unittest.TestCase):
    def test_a_refusal_is_not_applicable_and_never_a_pass(self):
        refusal = {"status": "insufficient_evidence", "quality": {"citation_validity": None, "unsupported_claims": 0, "supported_claims": 0}}
        self.assertTrue(quality.is_refusal(refusal))
        dropped = {**refusal, "quality": {"citation_validity": 0.0, "unsupported_claims": 2, "supported_claims": 0}}
        self.assertFalse(quality.is_refusal(dropped), "claims that were made and dropped stay a failed check")
        with tempfile.TemporaryDirectory() as tmp:
            database = Path(tmp) / "grc.sqlite3"
            init_db(database)
            quality.record(database, quality.evaluate(refusal, "refusal"), "q1")
            report = quality.status(database)
            self.assertEqual((report["status"], report["checks"]["not_applicable"], report["checks"]["passed"]), ("not_applicable", 1, 0))
            self.assertEqual(report["by_gate"]["citation_validity"]["checks"], 0)
            quality.record(database, quality.evaluate_rag({"quality": {"citation_validity": 1.0, "supported_claims": 1}}), "q2")
            self.assertEqual(quality.status(database)["status"], "pass")

if __name__ == "__main__":
    unittest.main()
