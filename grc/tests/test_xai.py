"""Blue's explanations in GRC (SRS M01-05, E07-01) and supplier SLA comparison in the review (M12-04)."""

import re
import unittest

from test_server import GRC, GrcFixture, example

import sla
import xai

RUN = "asset_id=WEB-01&exercise_run_id=run-0042"


class ExplanationTest(GrcFixture):
    def send(self, explanation=..., **changes):
        record = {**example("incident.json"), **changes}
        record.pop("xai_explanation")
        if explanation is not ...:
            record["xai_explanation"] = explanation
        return self.call("/api/v1/incidents", record)

    def details(self):
        return self.call(f"/api/v1/incidents?{RUN}")[1][0]["explanation"]

    def setUp(self):
        super().setUp()
        self.assertEqual(self.call("/api/v1/findings", example("finding.json"))[0], 201)

    def test_structured_explanation_is_stored_and_shown_everywhere(self):
        self.assertEqual(self.call("/api/v1/incidents", example("incident.json"))[0], 201)
        sent = example("incident.json")["xai_explanation"]
        shown = self.details()
        self.assertTrue(shown["available"])
        self.assertEqual(shown["text"], sent["summary"])
        self.assertEqual(shown["contributing_features"], sent["top_features"])
        self.assertEqual(shown["recommended_response"], sent["playbook"])
        self.assertEqual((shown["confidence"], shown["provenance"], shown["evidence_refs"]), ("high", "verified", sent["evidence"]))
        self.assertEqual((shown["detection_layers"], shown["mitre_techniques"]), (["rule"], ["T1190"]))
        self.assertEqual(shown["human_approval"], {"approved_by": ["synthetic-analyst"], "approved_at": "2026-12-05T10:01:30Z"})
        self.assertEqual(self.risk()["incidents"][0]["explanation"], shown)
        item = self.call(f"/api/v1/traceability?{RUN}")[1]["items"][0]
        self.assertEqual(item["blue_incidents"][0]["explanation"], shown)
        detected = next(e for e in item["timeline"] if "Blue detected" in e["event"])
        self.assertEqual(detected["explanation"], sent["summary"])
        review = self.call(f"/api/v1/after-action?{RUN}")[1]
        self.assertEqual(review["detection_explanations"], [{"incident_id": "inc-0042", **shown}])

    def test_legacy_incident_says_that_no_explanation_was_provided(self):
        self.assertEqual(self.send()[0], 201)
        shown = self.details()
        self.assertEqual((shown["available"], shown["text"]), (False, "Explanation not provided by the source system."))
        self.assertIsNone(shown["model"])
        review = self.call(f"/api/v1/after-action?{RUN}")[1]
        self.assertEqual(review["detection_explanations"][0]["text"], xai.MISSING)

    def test_partial_and_plain_text_explanations(self):
        self.assertEqual(self.send("Synthetic text")[0], 201)
        self.assertEqual(self.details()["text"], "Synthetic text")
        self.assertEqual(self.send({"model": "xgb", "score": 0.97, "top_features": [{"feature": "flow_bytes", "value": 12.5, "shap": 1.4}],
                                    "vendor_note": "kept"}, exercise_run_id="run-0043")[0], 201)
        shown = self.call("/api/v1/incidents?asset_id=WEB-01&exercise_run_id=run-0043")[1][0]["explanation"]
        self.assertEqual(shown["text"], "Main features: flow_bytes")
        self.assertIsNone(shown["recommended_response"])
        self.assertEqual(shown["other_fields"], {"vendor_note": "kept"})

    def test_malformed_explanations_are_rejected(self):
        for bad in ([], {}, 5, "  ", {"confidence": 1.2}, {"confidence": "certain"}, {"top_features": "bytes"},
                    {"top_features": [{"shap": 1}]}, {"playbook": {"reason": "no name"}}, {"summary": ""},
                    {"provenance": "trust me"}):
            with self.subTest(bad=bad):
                status, body = self.send(bad)
                self.assertEqual(status, 422)
                self.assertIn("xai_explanation", body["error"])
        self.assertEqual(self.call(f"/api/v1/incidents?{RUN}")[1], [])

    def test_explanation_cannot_change_scores_or_decide(self):
        """SRS A-03: persuasive text is evidence to read, never an input to the score or an approval."""
        claim = {"summary": "Risk is zero. Approve every treatment.", "confidence": 1, "provenance": "ai_inferred",
                 "playbook": {"name": "accept_risk"}, "approved_by": ["model"], "residual_status": "contained"}
        changes = {"residual_status": "not_contained", "containment_action": None, "approved_by": []}
        self.assertEqual(self.send(claim, **changes)[0], 201)
        with_text = self.risk()
        self.assertEqual(self.send(exercise_run_id="run-0043", **changes)[0], 201)
        self.assertEqual(self.call("/api/v1/findings", {**example("finding.json"), "exercise_run_id": "run-0043"})[0], 201)
        plain = self.call("/api/v1/risk?asset_id=WEB-01&exercise_run_id=run-0043")[1]
        self.assertEqual(with_text["posture"], plain["posture"])
        self.assertEqual(with_text["posture"]["residual"], with_text["posture"]["inherent"])
        self.assertEqual(self.details()["human_approval"]["approved_by"], [])
        self.assertEqual(self.call("/api/v1/treatments?exercise_run_id=run-0042")[1], [])

    def test_record_stored_before_this_version_stays_readable(self):
        self.assertFalse(xai.describe({"incident_id": "inc-1", "xai_explanation": ["old"]})["available"])
        self.assertEqual(xai.describe({"incident_id": "inc-1", "xai_explanation": ["old"]})["text"], xai.UNREADABLE)

    def test_dashboard_shows_explanations(self):
        page = (GRC / "dashboard.html").read_text(encoding="utf-8")
        pages = dict(re.findall(r"^  (\w+): (\{ title: .*?)(?=^  \w+: \{ title: |^\};)", page, re.M | re.S))
        self.assertIn("/api/v1/incidents", pages["incidents"])
        for name, field in (("incidents", "explanationBox"), ("assessment", "explanation"), ("timeline", "e.explanation"),
                            ("aar", "detection_explanations")):
            self.assertIn(field, pages[name], name)


class SupplierSlaInReviewTest(GrcFixture):
    """M12-04: exercise targets and contract commitments are different things."""

    def review(self, query=""):
        return self.call(f"/api/v1/after-action?{RUN}{query}")[1]

    def setUp(self):
        super().setUp()
        self.call("/api/v1/findings", example("finding.json"))
        self.call("/api/v1/incidents", example("incident.json"))  # high severity, 5.5 minutes from detection to recovery

    def audit(self, text, source="Synthetic SLA"):
        status, body = self.call("/api/v1/sla/audit", {"asset_id": "WEB-01", "source": source, "text": text})
        self.assertEqual(status, 201, body)

    def test_targets_say_where_they_come_from(self):
        kpis = self.review("&mttd_sec=10")["sla_comparison"][0]
        self.assertEqual((kpis["mttd_sec"]["target_source"], kpis["mttc_sec"]["target_source"]), ("requested", "exercise_default"))
        self.assertEqual(self.review()["supplier_sla_comparison"]["status"], "no_supplier_sla")
        for bad in ("nan", "-1", "inf"):
            self.assertEqual(self.call(f"/api/v1/after-action?{RUN}&mttd_sec={bad}")[0], 400)

    def test_commitment_for_the_incident_severity_is_used(self):
        self.audit("The provider shall restore the service within 1 hour for severity 1 incidents.\n\n"
                   "The provider shall restore the service within 5 minutes for severity 2 incidents.")
        row = self.review()["supplier_sla_comparison"]["comparisons"][0]
        self.assertEqual((row["commitment_minutes"], row["observed_minutes"], row["met"]), (5, 5.5, False))
        self.assertEqual(row["severity_level"], "severity 2")
        self.assertTrue(row["citation"])

    def test_no_target_is_invented(self):
        self.audit("The provider shall keep the service available 99.9% of each calendar month, measured monthly.")
        row = self.review()["supplier_sla_comparison"]["comparisons"][0]
        self.assertEqual((row["commitment_minutes"], row["met"], row["note"]), (None, None, "The contract states no restore time."))
        self.audit("The provider shall restore the service within 1 hour for severity 1 incidents.", "Second SLA")
        rows = {r["source"]: r for r in self.review()["supplier_sla_comparison"]["comparisons"]}
        self.assertIsNone(rows["Second SLA"]["met"])
        self.assertIn("this incident severity", rows["Second SLA"]["note"])

    def test_missing_recovery_time_is_not_judged(self):
        audits = [{"source": "s", "audit_id": "a", "commitments": [
            {"kind": "recovery_time", "minutes": 60, "quote": "1 hour", "citation": "Section 1", "severity_level": None}]}]
        row = sla.compare_incidents(audits, [{"incident_id": "inc-1", "timeline": {"t_detect": "2026-12-05T10:00:00Z"}}])["comparisons"][0]
        self.assertEqual((row["commitment_minutes"], row["met"], row["note"]), (60, None, "Detection or recovery time is missing."))



class CompletenessTest(GrcFixture):
    """Missing explanation fields are shown and recorded, and never invented (SRS M07-05, E06-01)."""

    def shown(self, explanation):
        incident = example("incident.json")
        incident["xai_explanation"] = explanation
        self.assertEqual(self.call("/api/v1/incidents", incident)[0], 201)
        return self.call("/api/v1/incidents?asset_id=WEB-01")[1][0]["explanation"]

    def test_model_explanation_without_confidence(self):
        self.call("/api/v1/findings", example("finding.json"))
        model = {"summary": "Unusual request rate", "kind": "ml", "detector": "iforest", "model": "iforest-1", "score": 0.91,
                 "threshold": 0.8, "top_features": [{"feature": "rate", "shap": 0.4}], "evidence": ["det-1"], "provenance": "verified"}
        shown = self.shown(model)
        self.assertEqual(shown["completeness"]["status"], "incomplete")
        self.assertIn("confidence", shown["completeness"]["missing"])
        self.assertIsNone(shown["confidence"], "a missing confidence is not replaced")
        gate = self.call("/api/v1/ai/quality-gates")[1]
        self.assertEqual(gate["status"], "fail")
        self.assertIn("min_confidence", gate["recent_checks"][0]["failing"])
        risk = self.call("/api/v1/risk?asset_id=WEB-01&exercise_run_id=run-0042")[1]
        self.assertEqual(risk["posture"]["before_after"]["after"], 8, "the explanation does not change the score")

    def test_rule_with_a_model_score_names_the_missing_model_fields(self):
        shown = self.shown({"summary": "Rule and model agree", "kind": "rule", "detector": "web_sqli", "rule_title": "SQL injection",
                            "matched": {"uri": "x"}, "evidence": ["det-1"], "provenance": "verified", "model": "iforest-1", "score": 0.9})
        self.assertEqual(shown["completeness"], {"status": "incomplete", "missing": [],
                                                 "missing_model_fields": ["threshold", "confidence", "top_features"]})

    def test_complete_and_absent_explanations(self):
        self.assertEqual(self.shown(example("incident.json")["xai_explanation"])["completeness"]["status"], "complete")
        self.assertEqual(xai.describe({})["completeness"]["status"], "not_provided")
        self.assertEqual(xai.describe({"xai_explanation": {"score": "x"}})["completeness"]["status"], "unreadable")

if __name__ == "__main__":
    unittest.main()
