"""E07-01: one executive timeline per exercise run, with the before/after risk delta."""

import sys
import unittest
import urllib.request
from pathlib import Path

GRC = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(GRC))

import timeline  # noqa: E402
from test_rbac import digest  # noqa: E402
from test_server import GrcFixture, example  # noqa: E402


def sample_run(**overrides):
    run = {
        "exercise_run_id": "run-0042", "asset_id": "WEB-01",
        "asset": {"asset_id": "WEB-01", "asset_type": "web_application", "criticality_tier": "high",
                  "criticality_level": 2, "owner": "Web Team"},
        "posture": {"baseline": 8, "inherent": 20, "residual": 8,
                    "before_after": {"before": 20, "after": 8, "delta": -12}},
        "level": "medium", "status": "contained",
        "findings": [{"finding_id": "find-0042", "title": "Object ID enumeration", "exploit_status": "verified",
                      "chain": [{"order": 1, "technique": "T1190"}, {"order": 2, "technique": "T1068"}]}],
        "incidents": [{"incident_id": "inc-0042", "t_attack_start": "2026-12-05T10:00:00Z",
                       "t_detect": "2026-12-05T10:00:30Z", "t_approve": "2026-12-05T10:01:30Z",
                       "t_contain": "2026-12-05T10:02:00Z", "t_recover": "2026-12-05T10:06:00Z",
                       "containment_action": "isolate_host_core", "residual_status": "contained",
                       "detection_layers": ["rule"], "mitre_techniques": ["T1190"], "approved_by": ["analyst"],
                       "mttc_sec": 90, "explanation": "40 object IDs in 30 seconds."}],
        "risk_history": [{"trigger": "incident inc-0042", "inherent": 20, "residual": 8,
                          "recorded_at": "2026-12-05T10:02:05Z"}],
        "after_action": {"status": "draft_for_review", "summary": "1 finding and 1 incident on WEB-01.",
                         "corrective_actions": [{"action": "remediate"}]},
    }
    run.update(overrides)
    return run


class TimelineAssemblyTest(unittest.TestCase):
    def test_one_chronological_timeline_links_every_stage(self):
        item = timeline.build([sample_run()], generated_at="2026-12-25T00:00:00Z")["runs"][0]
        self.assertEqual(set(item["coverage"]), set(timeline.STAGES))
        self.assertTrue(item["complete"])
        self.assertEqual(item["gaps"], [])
        ordered = [event["at"] for event in item["events"]]
        self.assertEqual(ordered, sorted(ordered))
        titles = " ".join(event["title"] for event in item["events"])
        for expected in ("WEB-01 in scope", "find-0042", "detected by Blue", "isolate_host_core executed",
                         "Residual risk recalculated", "After-action review"):
            self.assertIn(expected, titles)
        stages = [event["stage"] for event in item["events"]]
        self.assertEqual([stage for stage in stages if stage == "asset"], ["asset"])
        self.assertLess(stages.index("red_finding"), stages.index("blue_incident"))
        self.assertLess(stages.index("blue_incident"), stages.index("soar_containment"))
        self.assertLess(stages.index("soar_containment"), stages.index("risk_update"))
        self.assertLess(stages.index("risk_update"), stages.index("aar"))

    def test_before_after_risk_delta_is_reported(self):
        item = timeline.build([sample_run()])["runs"][0]
        self.assertEqual((item["risk"]["baseline"], item["risk"]["before"], item["risk"]["after"]), (8, 20, 8))
        self.assertEqual((item["risk"]["delta"], item["risk"]["change_percent"], item["risk"]["trend"]), (-12, -60.0, "down"))
        self.assertIn("-12", item["risk"]["narrative"])
        self.assertEqual(item["red_findings"], ["find-0042"])
        self.assertEqual(item["blue_incidents"], ["inc-0042"])

    def test_missing_records_are_reported_as_gaps_not_crashes(self):
        run = sample_run(risk_history=[], incidents=[], after_action={}, posture={})
        item = timeline.build([run])["runs"][0]
        self.assertIn("blue_incident", item["gaps"])
        self.assertIn("risk_update", item["gaps"])
        self.assertFalse(item["complete"])
        self.assertTrue(item["events"])
        self.assertIsNone(item["risk"]["delta"])

    def test_derived_times_are_labelled(self):
        item = timeline.build([sample_run()])["runs"][0]
        derived = [event for event in item["events"] if event["at_source"] == "derived"]
        self.assertEqual({event["stage"] for event in derived}, {"asset", "red_finding", "aar"})

    def test_html_page_escapes_stored_text(self):
        run = sample_run()
        run["findings"][0]["title"] = "<script>alert(1)</script>"
        page = timeline.render_page(timeline.build([run]))
        self.assertIn("Unified end-to-end traceability timeline", page)
        for label in timeline.STAGE_LABELS.values():
            self.assertIn(label, page)
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", page)
        self.assertIn("-12", page)


class TimelineApiTest(GrcFixture):
    def seed(self):
        self.assertEqual(self.call("/api/v1/findings", example("finding.json"))[0], 201)
        self.assertEqual(self.call("/api/v1/incidents", example("incident.json"))[0], 201)

    def test_timeline_endpoint_returns_stages_and_delta(self):
        self.seed()
        status, body = self.call("/api/v1/timeline?asset_id=WEB-01&exercise_run_id=run-0042")
        self.assertEqual((status, body["count"]), (200, 1))
        item = body["runs"][0]
        self.assertTrue(item["complete"])
        self.assertEqual((item["risk"]["before"], item["risk"]["after"], item["risk"]["delta"]), (20, 8, -12))
        stamps = [event["at"] for event in item["events"]]
        self.assertEqual(stamps, sorted(stamps))
        self.assertIn("inc-0042: isolate_host_core executed", [event["title"] for event in item["events"]])

    def test_timeline_endpoint_filters(self):
        self.seed()
        self.assertEqual(self.call("/api/v1/timeline?asset_id=DB-01")[1]["count"], 0)
        self.assertEqual(self.call("/api/v1/timeline")[1]["count"], 1)

    def test_server_rendered_timeline_page(self):
        self.seed()
        with urllib.request.urlopen(self.base + "/timeline?asset_id=WEB-01") as response:
            page = response.read().decode()
            self.assertEqual(response.status, 200)
            self.assertEqual(response.headers["Content-Type"], "text/html; charset=utf-8")
        self.assertIn("Unified end-to-end traceability timeline (E07-01)", page)
        self.assertIn("SOAR containment action", page)
        self.assertIn("isolate_host_core", page)
        self.assertIn("run-0042", page)
        self.assertIn("-12", page)



class TreatmentEventsTest(GrcFixture):
    def test_decisions_and_their_recorded_times_are_on_the_timeline(self):
        self.users.update({"ciso-01": {"token_sha256": digest("ciso"), "roles": ["ciso"]},
                           "comp-01": {"token_sha256": digest("comp"), "roles": ["compliance_officer"]}})
        self.call("/api/v1/findings", example("finding.json"))
        self.call("/api/v1/incidents", example("incident.json"))
        proposal = example("treatment.json")
        self.assertEqual(self.call("/api/v1/treatments", proposal, token="comp")[0], 201)
        self.assertEqual(self.call("/api/v1/treatments", {**proposal, "status": "approved", "provenance": "human_approved",
                                                          "approval_reason": "Fix agreed"}, token="ciso")[0], 201)
        applied = {**proposal, "status": "applied", "applied_at": "2026-12-05T11:00:00Z", "verification": "Retested by Red"}
        self.assertEqual(self.call("/api/v1/treatments", applied, token="comp")[0], 201)
        run = self.call("/api/v1/timeline?asset_id=WEB-01")[1]["runs"][0]
        events = [e for e in run["events"] if e["stage"] == "risk_treatment"]
        by_status = {e["title"].rsplit(" ", 1)[-1]: e for e in events}
        self.assertEqual(set(by_status), {"proposed", "approved", "applied"})
        self.assertEqual({k: e["at_source"] for k, e in by_status.items()},
                         {"proposed": "recorded", "approved": "recorded", "applied": "reported"})
        self.assertIn("by ciso-01. Fix agreed", by_status["approved"]["detail"])
        self.assertIn("by comp-01", by_status["proposed"]["detail"])
        self.assertIn("by comp-01. Retested by Red", by_status["applied"]["detail"])
        self.assertTrue(run["optional_stages"]["risk_treatment"])

    def test_a_run_without_a_treatment_is_still_complete(self):
        run = timeline.build([sample_run()])["runs"][0]
        self.assertTrue(run["complete"])
        self.assertFalse(run["optional_stages"]["risk_treatment"])

if __name__ == "__main__":
    unittest.main()
