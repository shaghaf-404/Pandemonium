"""GRC with the real Blue and Red client code, synthetic data only, nothing offensive.

Profile -> verified finding -> inherent risk -> Blue incident -> containment ->
residual risk -> register -> after-action review -> history, plus delivery failures.
"""

import json
import socket
import sys
import threading
import unittest
import urllib.error
import urllib.request
from functools import partial
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

GRC = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(GRC))
sys.path.insert(0, str(GRC.parent / "blue"))
sys.path.insert(0, str(GRC.parent / "red"))

import server  # noqa: E402
from test_server import EXAMPLES, GrcFixture, example  # noqa: E402

try:
    from pandemonium_blue.soar.report import contract_incident
    from pandemonium_red.gateway import Gateway
except ImportError as exc:  # pragma: no cover - a GRC-only checkout
    contract_incident = Gateway = None
    IMPORT_ERROR = str(exc)


def blue_case(**changes):
    """A synthetic SOAR case shaped like Blue's case store."""
    case = {
        "case": {"case_id": "inc-9001", "status": "closed",
                 "incident": {"exercise_run_id": "run-0042", "finding_ids": ["find-0042"], "detection_layers": ["rule"],
                              "summary": "Synthetic detection", "t_detect": "2026-12-05T10:00:30"},
                 "facts": {"asset_id": "WEB-01", "severity": "high", "mitre_techniques": ["T1190"],
                           "t_attack_start": "2026-12-05T10:00:00"}},
        "actions": [{"state": "contained", "mode": "live", "verified": 1, "playbook": "isolate_host_core",
                     "approvals": [{"kind": "apply", "decision": "approve", "analyst": "synthetic-analyst"}],
                     "timeline": {"mttd_sec": 30, "mttc_sec": 90, "mttr_sec": 240, "t_approve": "2026-12-05T10:01:30",
                                  "t_contain": "2026-12-05T10:02:00", "t_recover": "2026-12-05T10:06:00"}}],
        "events": [{"event_id": "synthetic-blue-event-9001"}],
    }
    case["case"].update(changes)
    return case


@unittest.skipIf(contract_incident is None, "Blue or Red packages are not importable")
class BlueIntegrationTest(GrcFixture):
    def incident(self, run_id=None):
        return contract_incident(blue_case(), run_id)

    def residual(self, run_id="run-0042"):
        report = self.call(f"/api/v1/risk?asset_id=WEB-01&exercise_run_id={run_id}")[1]
        return [(f["inherent_score"], f["residual_score"]) for f in report["findings"]]

    def test_full_lifecycle(self):
        profiles = Gateway("run-0042", mode="integrated", base_url=self.base).get_profiles()
        web = next(p for p in profiles if p.asset_id == "WEB-01")
        self.assertTrue(web.ip_or_url)
        self.assertEqual(self.call("/api/v1/findings", example("finding.json"))[0], 201)
        inherent, before = self.residual()[0]
        self.assertEqual(inherent, before)
        self.assertEqual(self.call("/api/v1/incidents", self.incident())[0], 201)
        inherent_after, after = self.residual()[0]
        self.assertEqual(inherent_after, inherent)
        self.assertLess(after, inherent)
        register = self.call("/api/v1/risk-register")[1]["risks"]
        self.assertEqual([(r["asset_id"], r["residual_score"]) for r in register], [("WEB-01", after)])
        status, review = self.call("/api/v1/after-action?asset_id=WEB-01&exercise_run_id=run-0042")
        self.assertEqual(status, 200)
        self.assertIn("inc-9001", json.dumps(review))
        history = self.call("/api/v1/risk-history?asset_id=WEB-01")[1]
        self.assertEqual(len(history), 2)

    def test_blue_explanation_is_stored_and_shown(self):
        """M01-05: the explanation Blue's builder writes today passes GRC's schema and is displayed as sent."""
        case = blue_case()
        case["detections"] = [{"detection_id": "det-9001", "layer": "rule", "detector": "web_sqli",
                               "rule_title": "SQL injection", "mitre_techniques": ["T1190"],
                               "explanation": {"kind": "rule", "matched": {"http.uri": "synthetic"}}}]
        case["actions"][0]["reason"] = "Outside source reached the web server"
        sent = contract_incident(case)
        self.assertEqual(self.call("/api/v1/findings", example("finding.json"))[0], 201)
        self.assertEqual(self.call("/api/v1/incidents", sent)[0], 201)
        shown = self.call("/api/v1/incidents?asset_id=WEB-01&exercise_run_id=run-0042")[1][0]["explanation"]
        self.assertTrue(shown["available"])
        self.assertEqual(shown["text"], sent["xai_explanation"]["summary"])
        self.assertEqual((shown["kind"], shown["rule_title"]), ("rule", "SQL injection"))
        self.assertEqual(shown["recommended_response"]["name"], "isolate_host_core")
        self.assertIs(shown["used_in_risk_score"], False)
        self.assertEqual(self.call("/api/v1/ai/quality-gates")[1]["status"], "pass")

    def test_repeated_delivery_changes_nothing(self):
        self.call("/api/v1/findings", example("finding.json"))
        self.call("/api/v1/incidents", self.incident())
        settled, history = self.residual(), self.call("/api/v1/risk-history")[1]
        for _ in range(3):
            self.assertEqual(self.call("/api/v1/findings", example("finding.json"))[0], 200)
            self.assertEqual(self.call("/api/v1/incidents", self.incident())[0], 200)
        self.assertEqual(self.residual(), settled)
        self.assertEqual(self.call("/api/v1/risk-history")[1], history)
        altered = {**self.incident(), "residual_status": "not_contained"}
        self.assertEqual(self.call("/api/v1/incidents", altered)[0], 409)
        self.assertEqual(self.residual(), settled)

    def test_incident_before_finding_reaches_the_same_result(self):
        self.assertEqual(self.call("/api/v1/incidents", self.incident())[0], 201)
        self.assertEqual(self.residual(), [])
        self.call("/api/v1/findings", example("finding.json"))
        inherent, residual = self.residual()[0]
        self.assertLess(residual, inherent)

    def test_incident_from_another_run_does_not_reduce_this_run(self):
        self.call("/api/v1/findings", example("finding.json"))
        before = self.residual()
        self.assertEqual(self.call("/api/v1/incidents", self.incident("run-0099"))[0], 201)
        self.assertEqual(self.residual(), before)

    def test_bad_deliveries_are_rejected_and_store_nothing(self):
        good = self.incident()
        cases = {
            "missing run": {k: v for k, v in good.items() if k != "exercise_run_id"},
            "unknown asset": {**good, "asset_id": "NOPE-01"},
            "bad timestamp": {**good, "t_detect": "yesterday"},
            "timestamp without a time zone": {**good, "t_detect": "2026-12-05T10:00:30"},
            "bad run id": {**good, "exercise_run_id": "42"},
        }
        for name, body in cases.items():
            with self.subTest(name):
                status, answer = self.call("/api/v1/incidents", body)
                self.assertEqual(status, 422, answer)
        unverified = {**example("finding.json"), "exploit_status": "unverified"}
        self.assertEqual(self.call("/api/v1/findings", unverified)[0], 422)
        request = urllib.request.Request(self.base + "/api/v1/incidents", data=b'{"incident_id": ',
                                         headers={"Content-Type": "application/json"})
        with self.assertRaises(urllib.error.HTTPError) as caught:
            urllib.request.urlopen(request)
        self.assertEqual(caught.exception.code, 422)
        self.assertEqual(self.call("/api/v1/risk-history")[1], [])

    def test_late_incident_updates_risk_and_review(self):
        """Containment evidence that arrives after the review was read still counts, with its original times."""
        self.call("/api/v1/findings", example("finding.json"))
        path = "/api/v1/after-action?asset_id=WEB-01&exercise_run_id=run-0042"
        self.assertEqual(self.call(path)[1]["incidents"], [])
        self.assertEqual(self.call("/api/v1/incidents", self.incident())[0], 201)
        review = self.call(path)[1]
        self.assertEqual((review["incidents"][0]["mttd_sec"], review["incidents"][0]["mttc_sec"]), (30, 90))
        self.assertLess(self.residual()[0][1], self.residual()[0][0])
        self.assertEqual(review["detection_explanations"][0]["text"], "Explanation not provided by the source system.")

    def test_stalled_client_times_out_and_others_are_served(self):
        with mock.patch.object(server.Handler, "timeout", 0.5):
            with socket.create_connection(("127.0.0.1", self.httpd.server_port), timeout=5) as stalled:
                stalled.sendall(b"POST /api/v1/incidents HTTP/1.1\r\nHost: x\r\nContent-Length: 500\r\n\r\n{")
                self.assertEqual(self.call("/api/v1/health")[0], 200)
                self.assertIn(b" 408 ", stalled.recv(200))
        self.assertEqual(self.call("/api/v1/incidents?asset_id=WEB-01")[1], [])
        self.assertEqual(self.call("/api/v1/incidents", self.incident())[0], 201)

    def test_service_restart_keeps_evidence_and_accepts_redelivery(self):
        self.call("/api/v1/findings", example("finding.json"))
        self.call("/api/v1/incidents", self.incident())
        settled = self.residual()
        self.httpd.shutdown()
        self.httpd.server_close()
        with self.assertRaises(urllib.error.URLError):
            urllib.request.urlopen(self.base + "/api/v1/health", timeout=2)
        server.init_db(self.database)
        assets = server.load_assets(EXAMPLES / "assets.json")
        quarantine = server.restore_state(self.database, assets, self.corpus)
        handler = partial(server.Handler, assets=assets, database=self.database, corpus=self.corpus,
                          quarantine=quarantine)
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.base = f"http://127.0.0.1:{self.httpd.server_port}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.assertEqual(self.call("/api/v1/incidents", self.incident())[0], 200)
        self.assertEqual(self.residual(), settled)


if __name__ == "__main__":
    unittest.main()
