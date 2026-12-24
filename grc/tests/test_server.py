"""End-to-end tests for the GRC API: run with `python -m unittest discover grc/tests`."""

import hashlib
import json
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from functools import partial
from http.server import ThreadingHTTPServer
from pathlib import Path

GRC = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(GRC))

import server  # noqa: E402
from governance import bia  # noqa: E402

EXAMPLES = GRC / "examples"


def example(name):
    return json.loads((EXAMPLES / name).read_text())


class GrcFixture(unittest.TestCase):
    """Starts the API on a free loopback port with a temporary database."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.database = Path(self.tmp.name) / "grc.sqlite3"
        server.init_db(self.database)
        assets = server.load_assets(EXAMPLES / "assets.json")
        self.reviewers = {}
        self.corpus = server.Corpus()  # fresh catalog, crosswalk and document index per test
        self.users = {}
        handler = partial(server.Handler, assets=assets, database=self.database, reviewers=self.reviewers,
                          users=self.users, corpus=self.corpus)
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.base = f"http://127.0.0.1:{self.httpd.server_port}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.tmp.cleanup()

    def call(self, path, body=None, token=None):
        data = None if body is None else json.dumps(body).encode()
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        request = urllib.request.Request(self.base + path, data=data, headers=headers)
        try:
            with urllib.request.urlopen(request) as response:
                return response.status, json.loads(response.read())
        except urllib.error.HTTPError as error:
            return error.code, json.loads(error.read())

    def risk(self):
        return self.call("/api/v1/risk?asset_id=WEB-01&exercise_run_id=run-0042")[1]


class GrcApiTest(GrcFixture):

    # Assets -----------------------------------------------------------------

    def test_asset_profile_has_handout_fields(self):
        status, profile = self.call("/api/v1/assets/profile?asset_id=WEB-01")
        self.assertEqual(status, 200)
        for key in ("asset_id", "ip_or_url", "criticality_tier", "mtd_minutes",
                    "rpo_minutes", "applicable_standards"):
            self.assertIn(key, profile)

    def test_asset_missing_rpo_is_rejected(self):
        profile = example("assets.json")[0]
        del profile["rpo_minutes"]
        with self.assertRaises(Exception):
            server.asset_rules.STRICT.validate(profile)

    # Findings and chains ----------------------------------------------------

    def test_chain_is_kept_and_poc_dropped(self):
        finding = example("finding.json")
        finding["verified_poc"] = "curl http://web-01.example.test/exploit"
        finding["chain"].reverse()
        self.assertEqual(self.call("/api/v1/findings", finding)[0], 201)
        with server.closing(server.sqlite3.connect(self.database)) as db:
            stored, = db.execute("SELECT payload FROM evidence WHERE kind = 'findings'").fetchone()
        stored = json.loads(stored)
        self.assertNotIn("verified_poc", stored)
        self.assertEqual([step["order"] for step in stored["chain"]], [1, 2])

    def test_duplicate_chain_order_is_rejected(self):
        finding = example("finding.json")
        finding["chain"][1]["order"] = 1
        self.assertEqual(self.call("/api/v1/findings", finding)[0], 422)

    def test_resubmission_is_idempotent_and_change_conflicts(self):
        finding = example("finding.json")
        self.assertEqual(self.call("/api/v1/findings", finding)[0], 201)
        self.assertEqual(self.call("/api/v1/findings", finding)[0], 200)
        finding["cwe_id"] = "CWE-639"
        self.assertEqual(self.call("/api/v1/findings", finding)[0], 409)

    # Incidents and risk -----------------------------------------------------

    def test_risk_drops_after_verified_containment(self):
        # The example finding is a verified two-step chain: likelihood 5, impact 4.
        self.call("/api/v1/findings", example("finding.json"))
        self.assertEqual(self.risk()["findings"][0]["residual_score"], 20)
        self.call("/api/v1/incidents", example("incident.json"))
        report = self.risk()
        self.assertEqual(report["findings"][0]["inherent_score"], 20)
        self.assertEqual(report["findings"][0]["residual_score"], 8)
        metrics = report["incidents"][0]
        self.assertEqual((metrics["mttd_sec"], metrics["mttc_sec"], metrics["mttr_sec"]), (30, 90, 240))

    def test_incident_before_finding_resolves_later(self):
        self.call("/api/v1/incidents", example("incident.json"))
        self.assertEqual(self.risk()["unmatched_finding_ids"], ["find-0042"])
        self.call("/api/v1/findings", example("finding.json"))
        self.assertEqual(self.risk()["unmatched_finding_ids"], [])

    def test_incident_accepts_handout_field_names(self):
        incident = example("incident.json")
        incident["target_asset"] = incident.pop("asset_id")
        incident["mitre_technique_id"] = "T1190"
        self.assertEqual(self.call("/api/v1/incidents", incident)[0], 201)

    def test_incident_alias_disagreement_is_rejected(self):
        incident = example("incident.json")
        incident["target_asset"] = "DB-01"
        self.assertEqual(self.call("/api/v1/incidents", incident)[0], 422)

    def test_out_of_order_timestamps_are_rejected(self):
        incident = example("incident.json")
        incident["t_contain"] = "2026-12-05T09:00:00Z"
        self.assertEqual(self.call("/api/v1/incidents", incident)[0], 422)

    def test_malformed_body_is_rejected(self):
        self.assertEqual(self.call("/api/v1/findings", ["not", "an", "object"])[0], 422)

    # Treatments -------------------------------------------------------------

    def test_treatment_lifecycle(self):
        treatment = example("treatment.json")
        self.assertEqual(self.call("/api/v1/treatments", treatment)[0], 201)
        self.assertEqual(self.call("/api/v1/treatments", treatment)[0], 200)

        approved = {**treatment, "status": "approved", "provenance": "human_approved"}
        self.assertEqual(self.call("/api/v1/treatments", approved)[0], 201)

        applied = {**treatment, "status": "applied", "provenance": "verified",
                   "applied_at": "2026-12-05T10:10:00Z", "verification": "Synthetic: probe blocked"}
        self.assertEqual(self.call("/api/v1/treatments", applied)[0], 201)

        status, listing = self.call("/api/v1/treatments?exercise_run_id=run-0042")
        self.assertEqual(status, 200)
        self.assertEqual(listing[0]["current"]["status"], "applied")
        self.assertEqual([item["status"] for item in listing[0]["history"]],
                         ["proposed", "approved", "applied"])

    def test_ai_cannot_approve_treatment(self):
        treatment = example("treatment.json")
        self.call("/api/v1/treatments", treatment)
        approved = {**treatment, "status": "approved"}  # still ai_inferred
        self.assertEqual(self.call("/api/v1/treatments", approved)[0], 422)

    def test_treatment_cannot_skip_approval(self):
        treatment = example("treatment.json")
        self.call("/api/v1/treatments", treatment)
        applied = {**treatment, "status": "applied", "provenance": "verified",
                   "applied_at": "2026-12-05T10:10:00Z", "verification": "Synthetic"}
        self.assertEqual(self.call("/api/v1/treatments", applied)[0], 409)

    def test_treatment_fixed_fields_cannot_change(self):
        treatment = example("treatment.json")
        self.call("/api/v1/treatments", treatment)
        approved = {**treatment, "status": "approved", "provenance": "human_approved",
                    "action": "disable_account"}
        self.assertEqual(self.call("/api/v1/treatments", approved)[0], 422)

    def test_accept_requires_action_none(self):
        treatment = {**example("treatment.json"), "decision": "accept"}
        self.assertEqual(self.call("/api/v1/treatments", treatment)[0], 422)

    def test_budget_portfolio_and_alternative_for_same_risk(self):
        path = "/api/v1/treatments/optimize"
        portfolio = example("treatment_options.json")
        status, result = self.call(path, portfolio)
        self.assertEqual(status, 200)
        self.assertEqual(result["selected_option_ids"], ["B", "C"])
        self.assertEqual(result["total_cost"], 100)
        self.assertEqual(result["expected_risk_reduction"], 13)
        portfolio["options"][1]["risk_id"] = "same"
        portfolio["options"][2]["risk_id"] = "same"
        self.assertEqual(self.call(path, portfolio)[1]["selected_option_ids"], ["A"])
        self.assertEqual(self.call(path, {**portfolio, "budget": -1})[0], 422)
        self.assertEqual(self.call(path, {**portfolio, "budget": 0})[1]["selected_option_ids"], [])

    def test_risk_acceptance_uses_authenticated_reviewer(self):
        path = "/api/v1/treatments"
        proposal = {**example("treatment.json"), "decision": "accept", "action": "none"}
        self.assertEqual(self.call(path, proposal)[0], 201)
        approved = {**proposal, "status": "approved", "provenance": "human_approved",
                    "approval_reason": "Synthetic scenario reviewed", "approved_by": "spoofed"}
        self.assertEqual(self.call(path, approved)[0], 403)
        self.reviewers["owner-01"] = hashlib.sha256(b"test-reviewer-token").hexdigest()
        self.assertEqual(self.call(path, approved, token="incorrect")[0], 403)
        self.assertEqual(self.call(path, approved, token="test-reviewer-token")[0], 201)
        current = self.call(path + "?exercise_run_id=run-0042")[1][0]["current"]
        self.assertEqual(current["approved_by"], "owner-01")
        self.assertTrue(current["recorded_at"])

    def test_compliance_extraction_traceability_and_conflict(self):
        text = (EXAMPLES / "new_regulation.txt").read_text()
        status, report = self.call("/api/v1/compliance/map", {"source": "New synthetic upload", "text": text,
                                                              "frameworks": ["ISO27001", "PCIDSS", "GDPR"]})
        self.assertEqual(status, 201)
        logs = next(r for r in report["requirements"] if "Administrator audit logs" in r["clause"]["text"])
        self.assertEqual((logs["clause"]["article"], logs["clause"]["page"]), ("Article 2", 1))
        self.assertIn("PCIDSS:10.5.1", [m["control_id"] for m in logs["mappings"]])
        self.assertTrue(report["conflicts"])
        stored = self.call("/api/v1/compliance/reports?report_id=" + report["report_id"])[1]
        self.assertEqual({c["review_status"] for c in stored["conflicts"]}, {"pending_human_review"})
        status, gaps = self.call("/api/v1/compliance/gaps", example("org_controls.json"))
        self.assertEqual(status, 200)
        self.assertIn("gap", json.dumps(gaps))

    def test_removed_legacy_endpoints_answer_404(self):
        for path in ("/api/v1/compliance/extract", "/api/v1/compliance/assess"):
            self.assertEqual(self.call(path, {"source": "x"})[0], 404)
        self.assertEqual(self.call("/api/v1/engine")[0], 404)

    def test_after_action_and_selectable_risk(self):
        self.call("/api/v1/findings", example("finding.json"))
        self.call("/api/v1/incidents", example("incident.json"))
        query = "?asset_id=WEB-01&exercise_run_id=run-0042"
        status, risk = self.call("/api/v1/risk" + query + "&method=qualitative")
        self.assertEqual(status, 200)
        self.assertEqual(risk["findings"][0]["residual_score"], 2)
        self.assertEqual(self.call("/api/v1/risk" + query + "&method=unknown")[0], 400)
        status, review = self.call("/api/v1/after-action" + query)
        self.assertEqual(status, 200)
        self.assertEqual(review["incidents"][0]["mttr_sec"], 240)
        self.assertTrue(review["incidents"][0]["timeline"]["t_detect"])
        self.assertTrue(review["incidents"][0]["evidence_event_ids"])

    def test_recovery_comparison_checks_budget_and_rpo(self):
        status, result = self.call("/api/v1/recovery", example("recovery_options.json"))
        self.assertEqual(status, 200)
        self.assertEqual(result["recommended"]["strategy"], "warm")
        self.assertFalse(result["options"][0]["within_rpo"])
        self.assertFalse(result["options"][2]["within_budget"])

    def test_threat_model_and_continuity(self):
        status, result = self.call("/api/v1/threat-model", example("threat_model.json"))
        self.assertEqual(status, 200)
        failure = next(item for item in result["failure_scenarios"] if item["failed_asset_id"] == "DB-01")
        self.assertEqual(failure["affected_asset_ids"], ["APP-01", "WEB-01"])
        self.assertEqual(failure["critical_asset_ids"], ["WEB-01"])
        status, result = self.call("/api/v1/continuity", example("continuity_review.json"))
        self.assertEqual(status, 200)
        self.assertEqual(result["sla_checks"][0]["checks"]["recovery_minutes"], "exceeds_target")
        self.assertEqual(result["sla_checks"][0]["checks"]["data_loss_minutes"], "unmeasurable")
        self.assertEqual(result["notification_drafts"][0]["due_at"], "2026-12-06T10:00:00+00:00")


class BiaTest(unittest.TestCase):
    def test_rpo_fails_independently_of_mtd(self):
        profile = example("assets.json")[0]
        result = bia(profile, 12)
        self.assertTrue(result["downtime_within_mtd"])
        self.assertFalse(result["data_loss_within_rpo"])


if __name__ == "__main__":
    unittest.main()
