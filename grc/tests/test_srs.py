"""Tests for the Enterprise SRS requirements added to GRC (M01, M08-M12, E04, E07, E08)."""

import hashlib
import hmac
import json
import sqlite3
import sys
from contextlib import closing
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import server  # noqa: E402
import standards_engine  # noqa: E402
from test_server import GrcFixture, example  # noqa: E402


def sarif(*findings):
    """A SARIF 2.1.0 log shaped like Red's report.to_sarif output."""
    results = []
    for finding in findings:
        props = {key: finding[key] for key in finding if key not in ("title", "target_asset")}
        results.append({
            "ruleId": finding.get("mitre_technique_id") or finding.get("cwe_id"),
            "level": "error" if finding["exploit_status"] == "verified" else "warning",
            "message": {"text": finding["title"]},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": finding["target_asset"]}}}],
            "properties": props,
        })
    return {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [{"tool": {"driver": {"name": "Pandemonium-Red", "rules": []}},
                      "automationDetails": {"id": "run-0042"}, "results": results}]}


class SrsTest(GrcFixture):
    get = GrcFixture.call

    # M01 -------------------------------------------------------------------

    def test_profiles_publish_hostname_and_numeric_tier(self):
        status, profiles = self.get("/api/v1/assets/profile")
        self.assertEqual(status, 200)
        self.assertTrue(all(p["hostname"] for p in profiles))
        levels = {p["asset_id"]: p["criticality_level"] for p in profiles}
        self.assertEqual((levels["FW-01"], levels["WEB-01"], levels["LNX-01"]), (1, 2, 3))
        self.assertTrue({"llm_chatbot", "firewall", "linux_host", "windows_ad"} <= {p.get("asset_type") for p in profiles})

    def test_sarif_findings_are_ingested_and_unverified_rejected(self):
        verified = {**example("finding.json")}
        verified.pop("verified_poc", None)
        unverified = {**verified, "finding_id": "find-0043", "exploit_status": "unverified"}
        status, body = self.call("/api/v1/findings", sarif(verified, unverified))
        self.assertEqual(status, 201)
        self.assertEqual([a["finding_id"] for a in body["accepted"]], ["find-0042"])
        self.assertIn("Only verified findings", body["rejected"][0]["error"])
        self.assertEqual(self.risk()["findings"][0]["likelihood_basis"], "verified multi-step chain (2 steps)")
        self.assertEqual(self.call("/api/v1/findings", sarif(unverified))[0], 422)
        self.assertEqual(self.call("/api/v1/findings", {**example("finding.json"), "exploit_status": "failed"})[0], 422)

    def test_malformed_json_is_422(self):
        import urllib.request
        request = urllib.request.Request(self.base + "/api/v1/incidents", data=b"{broken",
                                         headers={"Content-Type": "application/json"})
        with self.assertRaises(urllib.error.HTTPError) as caught:
            urllib.request.urlopen(request)
        self.assertEqual(caught.exception.code, 422)

    # M11-03 ----------------------------------------------------------------

    def test_pending_ciso_approval_and_signed_rationale(self):
        self.reviewers["ciso-01"] = hashlib.sha256(b"ciso-token").hexdigest()
        proposal = {**example("treatment.json"), "decision": "accept", "action": "none"}
        status, body = self.call("/api/v1/treatments", proposal)
        self.assertEqual((status, body["workflow_state"]), (201, "PENDING_CISO_APPROVAL"))
        approval = {**proposal, "status": "approved", "provenance": "human_approved",
                    "approval_reason": "Residual 8 is within appetite until the Q1 fix."}
        self.assertEqual(self.call("/api/v1/treatments", approval)[0], 403)
        status, body = self.call("/api/v1/treatments", approval, token="ciso-token")
        self.assertEqual((status, body["workflow_state"]), (201, "APPROVED"))
        current = self.get("/api/v1/treatments?exercise_run_id=run-0042")[1][0]["current"]
        self.assertTrue(current["signature_valid"])
        self.assertEqual(current["requested_by"], "unauthenticated")
        self.assertIn("approved_at", current)
        signed = {k: v for k, v in current.items() if k not in ("approval_signature", "recorded_at", "signature_valid")}
        expected = hmac.new(self.reviewers["ciso-01"].encode(), json.dumps(signed, sort_keys=True).encode(),
                            hashlib.sha256).hexdigest()
        self.assertEqual(current["approval_signature"], expected)

    # M10-01 ----------------------------------------------------------------

    def test_cramm_mehari_ebios_with_transparent_parameters(self):
        self.call("/api/v1/findings", example("finding.json"))
        self.call("/api/v1/incidents", example("incident.json"))
        query = "/api/v1/risk?asset_id=WEB-01&exercise_run_id=run-0042&method="
        expected = {"cramm": (7, 3), "mehari": (4, 3), "ebios": (12, 6)}
        for method, (inherent, residual) in expected.items():
            finding = self.get(query + method)[1]["findings"][0]
            self.assertEqual((finding["inherent_score"], finding["residual_score"]), (inherent, residual), method)
            self.assertIn("formula", finding["inherent"]["parameters"])
        methods = self.get("/api/v1/risk-methods")[1]["methods"]
        self.assertEqual(len(methods), 7)

    # M08-02 ----------------------------------------------------------------

    def test_article_citations_and_uploads_join_the_index(self):
        first = self.call("/api/v1/compliance/map", {
            "source": "Directive A", "text": "Article 2. Audit logs shall be retained for a minimum of 2 years.",
            "frameworks": ["ISO27001"]})[1]
        self.assertEqual(first["requirements"][0]["clause"]["citation"], "Article 2 (page 1)")
        second = self.call("/api/v1/compliance/map", {
            "source": "Circular B", "text": "Section 4(b). Audit logs must be deleted within 90 days.",
            "frameworks": ["ISO27001"]})[1]
        requirement = second["requirements"][0]
        self.assertEqual(requirement["related_documents"][0]["citation"], "Article 2 (page 1)")
        conflict = second["conflicts"][0]
        self.assertEqual(conflict["kind"], "conflict")
        cited = {p.get("citation") for p in [conflict["first"], *conflict["with"]]}
        self.assertEqual(cited, {"Article 2 (page 1)", "Section 4(b) (page 1)"})
        corpus = standards_engine.Corpus()
        server.restore_state(self.database, {}, corpus)
        self.assertEqual({d["source"] for d in corpus.documents}, {"Directive A", "Circular B"})

    # M12-03 ----------------------------------------------------------------

    def test_breach_clocks_start_and_close(self):
        self.call("/api/v1/findings", example("finding.json"))
        self.assertEqual(self.get("/api/v1/breach-clocks")[1]["clocks"], [])
        self.call("/api/v1/incidents", example("incident.json"))
        clocks = {c["regime"]: c for c in self.get("/api/v1/breach-clocks")[1]["clocks"]}
        self.assertEqual(set(clocks), {"GDPR", "PDPL"})
        pdpl = clocks["PDPL"]
        self.assertEqual(pdpl["due_at"], "2026-12-08T10:00:30+00:00")
        self.assertEqual(pdpl["data_subject_due_at"], "2026-12-13T10:00:30+00:00")  # Thu + 3 working days
        self.assertIn("remaining_sec", pdpl)
        self.assertEqual(pdpl["trigger"]["notification_required"], "undetermined - DPO assessment pending")
        self.assertEqual(pdpl["draft_notification"]["status"], "draft_not_sent")
        close = {"clock_id": pdpl["clock_id"], "action": "notified", "notified_at": "2026-12-06T09:00:00Z",
                 "rationale": "Notice filed with the PDPC."}
        self.assertEqual(self.call("/api/v1/breach-clocks", close)[0], 403)  # nobody authorized
        self.reviewers["dpo"] = hashlib.sha256(b"dpo-token").hexdigest()
        # External communication must be approved first.
        self.assertEqual(self.call("/api/v1/breach-clocks", close, token="dpo-token")[0], 409)
        approve = {"clock_id": pdpl["clock_id"], "action": "approve_notification", "rationale": "Reportable breach."}
        self.assertEqual(self.call("/api/v1/breach-clocks", approve, token="dpo-token")[1]["status"], "approved_for_sending")
        status, closed = self.call("/api/v1/breach-clocks", close, token="dpo-token")
        self.assertEqual((status, closed["status"], closed["met_deadline"]), (200, "notified", True))
        self.assertEqual(closed["data_subject_due_at"], "2026-12-09T09:00:00+00:00")  # Sun + 3 working days
        self.assertEqual([h["event"] for h in closed["history"]], ["clock started", "approve_notification", "notified"])
        self.assertEqual(self.call("/api/v1/breach-clocks", close, token="dpo-token")[0], 409)
        manual = {"incident_id": "inc-0042", "asset_id": "WEB-01", "regime": "PDPL",
                  "awareness_at": "2026-12-05T10:00:30Z"}
        self.assertEqual(self.call("/api/v1/breach-clocks", manual, token="dpo-token")[0], 422)  # already exists

    # M08-04 ----------------------------------------------------------------

    def test_prompt_injection_controls_are_required_for_llm_systems(self):
        systems = example("ai_systems.json")["systems"]
        result = {s["system_id"]: s for s in self.call("/api/v1/ai-systems", {"systems": systems})[1]["systems"]}
        issues = " ".join(i["finding"] for i in result["AI-BLUE-02"]["issues"])
        self.assertIn("prompt-injection", issues)
        red = {**systems[0]}
        del red["prompt_injection_controls"]
        flagged = self.call("/api/v1/ai-systems/assess", {"systems": [red]})[1]["systems"][0]
        self.assertFalse(flagged["deployable"])
        stored = self.get("/api/v1/ai-systems")[1]
        self.assertEqual(stored["summary"]["systems"], 4)

    # M09-04 and E07-01 -----------------------------------------------------

    def test_end_to_end_traceability(self):
        self.call("/api/v1/org-controls", {"org_controls": example("org_controls.json")["org_controls"]})
        report = self.call("/api/v1/compliance/map", example("compliance_map.json"))[1]
        mfa = next(r for r in report["requirements"] if r["clause"]["text"].startswith("Article 5"))
        self.call("/api/v1/compliance/reviews", {
            "report_id": report["report_id"], "clause_id": mfa["clause"]["clause_id"], "control_id": "ISO27001:A.8.2",
            "decision": "accept", "relationship": "partial", "rationale": "MFA protects privileged remote access.",
            "reviewer": "grc-analyst", "provenance": "human_approved"})
        self.call("/api/v1/findings", example("finding.json"))
        self.call("/api/v1/incidents", example("incident.json"))
        trace = self.get("/api/v1/traceability?asset_id=WEB-01")[1]
        item = trace["items"][0]
        privileged = next(r for r in item["requirements"] if r["control_id"] == "ISO27001:A.8.2")
        self.assertEqual(privileged["org_controls"][0]["org_control"], "IAM-02")
        self.assertEqual(privileged["org_controls"][0]["policy_ref"], "POL-IAM/1")
        self.assertEqual(privileged["regulatory_clauses"][0]["citation"], "Article 5 (page 1)")
        self.assertIn("inc-0042: Blue detected", [e["event"] for e in item["timeline"]])
        self.assertEqual({n["type"] for n in trace["nodes"]},
                         {"risk", "asset", "red_evidence", "blue_evidence", "requirement", "org_control", "policy",
                          "regulatory_clause", "after_action"})

    # M01-06 and E04-01 -----------------------------------------------------

    def test_audit_log_is_hash_chained_and_detects_tampering(self):
        self.call("/api/v1/findings", example("finding.json"))
        self.call("/api/v1/incidents", example("incident.json"))
        self.call("/api/v1/treatments", example("treatment.json"))
        log = self.get("/api/v1/audit-log")[1]
        self.assertTrue(log["chain_valid"])
        self.assertEqual([e["actor"] for e in log["entries"]][:2],
                         ["red-team (unauthenticated)", "blue-team (unauthenticated)"])
        # The storage trigger refuses a rewrite; an attacker who drops it is still caught by the chain.
        with closing(sqlite3.connect(self.database)) as db, db:
            self.assertRaises(sqlite3.DatabaseError, db.execute,
                              "UPDATE audit_log SET entry = replace(entry, 'inc-0042', 'inc-9999') WHERE seq = 2")
            db.execute("DROP TRIGGER audit_log_no_update")
            db.execute("UPDATE audit_log SET entry = replace(entry, 'inc-0042', 'inc-9999') WHERE seq = 2")
        self.assertFalse(self.get("/api/v1/audit-log")[1]["chain_valid"])
        self.assertEqual(self.get("/api/v1/audit-log/verify")[1]["first_broken"]["seq"], 2)

    def test_seed_loads_controls_and_ai_register_once(self):
        server.seed(self.database)
        self.assertEqual(len(self.get("/api/v1/org-controls")[1]), 4)
        server.seed(self.database)
        self.assertEqual(len(self.get("/api/v1/org-controls")[1]), 4)

    def test_dashboard_has_role_workspaces(self):
        import urllib.request
        with urllib.request.urlopen(self.base + "/") as response:
            page = response.read().decode()
        for role in ("ciso", "compliance", "analyst", "admin"):
            self.assertIn(f'data-role-panel="{role}"', page)


if __name__ == "__main__":
    import unittest
    unittest.main()
