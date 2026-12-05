"""End-to-end tests for the GRC API: run with `python -m unittest discover grc/tests`."""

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


class GrcApiTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.database = Path(self.tmp.name) / "grc.sqlite3"
        server.init_db(self.database)
        assets = server.load_assets(EXAMPLES / "assets.json")
        handler = partial(server.Handler, assets=assets, database=self.database)
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.base = f"http://127.0.0.1:{self.httpd.server_port}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.tmp.cleanup()

    def call(self, path, body=None):
        data = None if body is None else json.dumps(body).encode()
        request = urllib.request.Request(
            self.base + path, data=data, headers={"Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(request) as response:
                return response.status, json.loads(response.read())
        except urllib.error.HTTPError as error:
            return error.code, json.loads(error.read())

    def risk(self):
        return self.call("/api/v1/risk?asset_id=WEB-01&exercise_run_id=run-0042")[1]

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
            server.ASSET.validate(profile)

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
        self.assertEqual(self.call("/api/v1/findings", finding)[0], 400)

    def test_resubmission_is_idempotent_and_change_conflicts(self):
        finding = example("finding.json")
        self.assertEqual(self.call("/api/v1/findings", finding)[0], 201)
        self.assertEqual(self.call("/api/v1/findings", finding)[0], 200)
        finding["cwe_id"] = "CWE-639"
        self.assertEqual(self.call("/api/v1/findings", finding)[0], 409)

    # Incidents and risk -----------------------------------------------------

    def test_risk_drops_after_verified_containment(self):
        self.call("/api/v1/findings", example("finding.json"))
        self.assertEqual(self.risk()["findings"][0]["residual_score"], 16)
        self.call("/api/v1/incidents", example("incident.json"))
        report = self.risk()
        self.assertEqual(report["findings"][0]["inherent_score"], 16)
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
        self.assertEqual(self.call("/api/v1/incidents", incident)[0], 400)

    def test_out_of_order_timestamps_are_rejected(self):
        incident = example("incident.json")
        incident["t_contain"] = "2026-12-05T09:00:00Z"
        self.assertEqual(self.call("/api/v1/incidents", incident)[0], 400)

    def test_malformed_body_is_rejected(self):
        self.assertEqual(self.call("/api/v1/findings", ["not", "an", "object"])[0], 400)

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
        self.assertEqual(self.call("/api/v1/treatments", approved)[0], 400)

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
        self.assertEqual(self.call("/api/v1/treatments", approved)[0], 400)

    def test_accept_requires_action_none(self):
        treatment = {**example("treatment.json"), "decision": "accept"}
        self.assertEqual(self.call("/api/v1/treatments", treatment)[0], 400)


class BiaTest(unittest.TestCase):
    def test_rpo_fails_independently_of_mtd(self):
        profile = example("assets.json")[0]
        result = bia(profile, 12)
        self.assertTrue(result["downtime_within_mtd"])
        self.assertFalse(result["data_loss_within_rpo"])


if __name__ == "__main__":
    unittest.main()
