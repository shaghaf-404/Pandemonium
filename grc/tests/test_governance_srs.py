"""M08-03/04, M09, E03, M10, M11-02, M12-02/04 and E08 behaviors added for the SRS baseline."""

import hashlib
import json
import os
import sys
import tempfile
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import server  # noqa: E402
from optimizer import select_treatments  # noqa: E402
from test_ingest_rag import FakeLLM  # noqa: E402
from test_server import GrcFixture, example  # noqa: E402


def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


class GovernanceTest(GrcFixture):
    get = GrcFixture.call

    # M08-03 ------------------------------------------------------------------
    def test_policy_versions_and_ciso_approval(self):
        self.users["ciso-01"] = {"token_sha256": digest("ciso"), "roles": ["ciso"]}
        self.users["comp-01"] = {"token_sha256": digest("comp"), "roles": ["compliance_officer"]}
        first = self.call("/api/v1/policies/generate", example("policy_request.json"), token="comp")[1]
        second = self.call("/api/v1/policies/generate", example("policy_request.json"), token="ciso")[1]
        self.assertEqual((first["document_control"]["version"], second["document_control"]["version"]), (1, 2))
        self.assertEqual(first["document_control"]["approval"]["status"], "pending")
        self.assertEqual(first["document_control"]["owner"], "CISO")
        statements = first["hierarchy"][0]["statements"]
        self.assertTrue(all(s["traces_to"] for s in statements))
        approve = {"policy_id": first["policy_id"], "version": 2, "decision": "approve", "rationale": "Meets PCI 10.5.1."}
        self.assertEqual(self.call("/api/v1/policies/approve", approve, token="comp")[0], 403)
        self.assertEqual(self.call("/api/v1/policies/approve", approve, token="ciso")[0], 403)  # ciso wrote v2
        approve["version"] = 1
        status, policy = self.call("/api/v1/policies/approve", approve, token="ciso")
        self.assertEqual((status, policy["document_control"]["approval"]["status"]), (200, "approved"))
        self.assertTrue(policy["document_control"]["approval"]["signature"])
        self.assertEqual(self.call("/api/v1/policies/approve", approve, token="ciso")[0], 409)
        self.assertEqual(self.get("/api/v1/policies")[1][0]["document_control"]["version"], 2)

    # M08-04 ------------------------------------------------------------------
    def test_ai_registry_fields_and_review_history(self):
        document = example("ai_systems.json")
        shipped = self.call("/api/v1/ai-systems", document)[1]
        blue = next(s for s in shipped["systems"] if s["system_id"] == "AI-BLUE-02")
        self.assertEqual(blue["model"]["deployment"], "local")
        self.assertFalse(blue["privacy"]["data_leaves_environment"])
        next(s for s in document["systems"] if s["system_id"] == "AI-BLUE-02")["model"]["hosting"] = "remote"
        result = self.call("/api/v1/ai-systems", document)[1]
        blue = next(s for s in result["systems"] if s["system_id"] == "AI-BLUE-02")
        self.assertEqual(blue["model"]["deployment"], "external")
        self.assertTrue(blue["privacy"]["data_leaves_environment"])
        self.assertIn("Art. 14 cross-border transfer licence", blue["privacy"]["pdpl_considerations"])
        self.assertIn("ISO42001:A.6", blue["iso42001"])
        self.assertEqual(blue["assessment"], "rule_based")
        review = {"system_id": "AI-GRC-01", "decision": "approved_for_use", "rationale": "Advisory only; outputs reviewed.",
                  "reviewer": "comp-01", "evaluation": {"metrics": {"reviewer_acceptance_rate": 0.82}}}
        reviewed = self.call("/api/v1/ai-systems/review", review)[1]
        self.assertEqual(reviewed["review_history"][-1]["decision"], "approved_for_use")
        self.assertEqual(reviewed["evaluation_history"][0]["metrics"], {"reviewer_acceptance_rate": 0.82})

    def test_ai_review_limits_and_registry_refresh(self):
        path = "/api/v1/ai-systems"
        document = example("ai_systems.json")
        self.assertEqual(self.call(path, document)[0], 200)
        for decision in ("changes_required", "suspended", "approved_for_use"):
            code, item = self.call(path + "/review", {
                "system_id": "AI-GRC-01", "decision": decision,
                "reviewer": "comp-01", "rationale": "Synthetic test decision"})
            self.assertEqual(code, 200)
            self.assertEqual(item["deployable"], decision == "approved_for_use")
            system = next(s for s in document["systems"] if s["system_id"] == "AI-GRC-01")
            system["review_history"] = [{"decision": "approved_for_use", "reviewer": "fake"}]
            refreshed = self.call(path, document)[1]["systems"]
            saved = next(s for s in refreshed if s["system_id"] == "AI-GRC-01")
            self.assertEqual(saved["review_history"], item["review_history"])
            self.assertEqual(saved["deployable"], item["deployable"])
        self.assertEqual(len(saved["review_history"]), 3)

    def test_ai_approval_cannot_override_high_risk(self):
        path = "/api/v1/ai-systems"
        self.call(path, example("ai_systems.json"))
        code, item = self.call(path + "/review", {
            "system_id": "AI-BLUE-02", "decision": "approved_for_use",
            "reviewer": "comp-01", "rationale": "Test only"})
        self.assertEqual(code, 200)
        self.assertIn(item["model_risk"], ("high", "critical"))
        self.assertFalse(item["deployable"])

    # M09-02 and E03 ----------------------------------------------------------
    def test_mapping_detail_fields(self):
        report = self.call("/api/v1/compliance/map", {
            "source": "Synthetic directive", "synthetic": True, "frameworks": ["PCIDSS", "GDPR"],
            "text": "Article 1. The controller shall retain audit logs for a minimum of 2 years, unless a court orders deletion."})[1]
        mapping = next(m for m in report["requirements"][0]["mappings"] if m["control_id"] == "PCIDSS:10.5.1")
        for key in ("source", "target", "common_obligations", "missing_obligations", "scope_differences",
                    "supporting_evidence", "classification", "rationale", "confidence", "review_status"):
            self.assertIn(key, mapping)
        self.assertEqual(mapping["common_obligations"], ["retention_min_days"])
        self.assertEqual(mapping["source"]["citation"], "Article 1 (page 1)")
        self.assertIn("controller", mapping["source"]["responsible_parties"])
        self.assertTrue(mapping["source"]["exceptions"][0].startswith("unless a court"))
        self.assertEqual(mapping["target"]["source_reference"],
                         "https://www.pcisecuritystandards.org/document_library/ - 10.5.1")
        self.assertEqual(mapping["review_status"], "pending_human_review")

    def test_conflict_categories_labels_and_review(self):
        report = self.call("/api/v1/compliance/map", {
            "source": "Synthetic conflict demo", "synthetic": True,
            "frameworks": ["PCIDSS", "GDPR", "PDPL", "NIST80053"],
            "text": ("Article 1. Audit logs must be retained for a minimum of 400 days.\n\n"
                     "Article 2. Audit logs must be deleted within 90 days.\n\n"
                     "Article 4. Personal data must be deleted within 60 days.\n\n"
                     "Article 5. Personal data breaches must be reported within 48 hours.\n\n"
                     "Article 3. Personal data breaches must be reported to the regulator within 24 hours.")})[1]
        categories = {c["category"] for c in report["conflicts"]}
        self.assertTrue({"genuine_conflict", "regulatory_tension", "different_scope", "partial_overlap",
                         "different_applicability", "missing_evidence"} <= categories, categories)
        genuine = next(c for c in report["conflicts"] if c["category"] == "genuine_conflict")
        self.assertTrue(genuine["hypothetical"])
        self.assertFalse(genuine["verified_legal_conflict"])
        self.assertIsNone(genuine["resolution"])
        self.assertEqual(len(genuine["references"]), 2)
        real = next(c for c in report["conflicts"] if not any(p.get("source") for p in [c["first"], *c["with"]]))
        self.assertFalse(real["hypothetical"])
        decision = {"report_id": report["report_id"], "conflict_id": genuine["conflict_id"],
                    "decision": "escalated_to_legal", "rationale": "Directive minimum exceeds its own deletion rule.",
                    "reviewer": "comp-01"}
        self.assertEqual(self.call("/api/v1/compliance/conflicts/review", {**decision, "decision": "auto_fixed"})[0], 422)
        status, entry = self.call("/api/v1/compliance/conflicts/review", decision)
        self.assertEqual((status, entry["reviewer"]), (201, "comp-01"))
        stored = self.get("/api/v1/compliance/reports?report_id=" + report["report_id"])[1]
        reviewed = next(c for c in stored["conflicts"] if c["conflict_id"] == genuine["conflict_id"])
        self.assertEqual(reviewed["review_status"], "escalated_to_legal")
        self.assertTrue(reviewed["review_history"][0]["decided_at"].endswith("Z"))

    def test_latest_mapping_review_controls_traceability(self):
        self.call("/api/v1/findings", example("finding.json"))
        report = self.call("/api/v1/compliance/map", {
            "source": "Synthetic access policy", "synthetic": True, "frameworks": ["ISO27001"],
            "text": "Article 1. The organization shall restrict privileged access rights."})[1]
        review = {"report_id": report["report_id"], "clause_id": report["requirements"][0]["clause"]["clause_id"],
                  "control_id": "ISO27001:A.8.2", "reviewer": "comp-01", "provenance": "human_approved",
                  "rationale": "Synthetic review of privileged access scope."}
        for decision, relation, expected in (("accept", "partial", ["partial"]),
                                             ("modify", "overlapping", ["overlapping"]),
                                             ("reject", "overlapping", [])):
            self.assertEqual(self.call("/api/v1/compliance/reviews",
                                       dict(review, decision=decision, relationship=relation))[0], 201)
            item = self.get("/api/v1/traceability?asset_id=WEB-01")[1]["items"][0]
            control = next(c for c in item["requirements"] if c["control_id"] == review["control_id"])
            self.assertEqual([c["relationship"] for c in control["regulatory_clauses"]], expected)
        history = self.get("/api/v1/compliance/reports?report_id=" + report["report_id"])[1]["reviews"]
        self.assertEqual([x["decision"] for x in history], ["accept", "modify", "reject"])

    def test_traceability_reaches_treatment_and_aar(self):
        self.call("/api/v1/org-controls", example("org_controls.json"))
        self.call("/api/v1/findings", example("finding.json"))
        self.call("/api/v1/incidents", example("incident.json"))
        self.call("/api/v1/treatments", example("treatment.json"))
        item = self.get("/api/v1/traceability?asset_id=WEB-01")[1]["items"][0]
        self.assertEqual(item["treatment_decisions"][0]["treatment_id"], "trt-0042")
        self.assertTrue(item["after_action_summary"]["corrective_actions"])
        self.assertTrue(any("trt-0042 proposed" in e["event"] for e in item["timeline"]))

    # M10 ---------------------------------------------------------------------
    def test_threat_model_provenance_graph_and_review(self):
        result = self.call("/api/v1/threat-model", example("threat_model.json"))[1]
        self.assertNotIn("ai_inferred", {s["provenance"] for s in result["suggested_threats"]})
        self.assertEqual({s["provenance"] for s in result["suggested_threats"]}, {"rule_based"})
        self.assertEqual(result["ai_status"], "not_requested")
        self.assertTrue(result["graph"]["edges"])
        self.assertEqual(result["critical_dependencies"][0]["asset_id"], "DB-01")
        spof = next(s for s in result["single_points_of_failure"] if s["asset_id"] == "DB-01")
        self.assertIn("business_impact", spof)
        self.assertEqual(spof["provenance"], "deterministic_graph_analysis")
        suggestion = result["suggested_threats"][0]
        review = {"asset_id": suggestion["asset_id"], "stride": suggestion["stride"], "decision": "confirmed",
                  "rationale": "Matches the WEB-01 exposure.", "reviewer": "risk-analyst"}
        self.assertEqual(self.call("/api/v1/threat-model/review", review)[0], 201)
        again = self.call("/api/v1/threat-model", example("threat_model.json"))[1]
        confirmed = next(s for s in again["suggested_threats"]
                         if (s["asset_id"], s["stride"]) == (suggestion["asset_id"], suggestion["stride"]))
        self.assertEqual((confirmed["review_status"], confirmed["reviewed_by"]), ("confirmed", "risk-analyst"))

    def test_ai_assisted_threats_are_validated(self):
        fake = ThreadingHTTPServer(("127.0.0.1", 0), FakeLLM)
        threading.Thread(target=fake.serve_forever, daemon=True).start()
        FakeLLM.behaviors = {"m": "ok", "m:reply": {"threats": [
            {"asset_id": "WEB-01", "stride": "spoofing", "scenario": "Credential stuffing against the public login.",
             "evidence": ["zone"], "recommendation": "Rate-limit logins."},
            {"asset_id": "GHOST-9", "stride": "tampering", "scenario": "An asset that does not exist.", "evidence": ["zone"]},
            {"asset_id": "WEB-01", "stride": "magic", "scenario": "Not a STRIDE category at all.", "evidence": ["zone"]},
            {"asset_id": "WEB-01", "stride": "tampering", "scenario": "Claims evidence the record lacks.", "evidence": ["firmware"]},
            {"asset_id": "WEB-01", "stride": "information_disclosure", "scenario": "Order records leak through the public site.",
             "evidence": ["data_classes: pii"]},
            {"asset_id": "WEB-01", "stride": "denial_of_service", "scenario": "Names an attribute with a false value.",
             "evidence": ["data_classes: biometric"]},
        ]}}
        try:
            with mock.patch.dict(os.environ, {"GRC_LLM_BASE_URL": f"http://127.0.0.1:{fake.server_port}/v1",
                                              "GRC_LLM_MODEL": "m"}):
                result = self.call("/api/v1/threat-model", {**example("threat_model.json"), "ai_assist": True})[1]
        finally:
            fake.shutdown()
            fake.server_close()
        self.assertEqual(result["ai_status"], "ok")
        self.assertEqual([(t["asset_id"], t["stride"], t["provenance"]) for t in result["ai_suggested_threats"]],
                         [("WEB-01", "spoofing", "ai_inferred"), ("WEB-01", "information_disclosure", "ai_inferred")])
        self.assertEqual(len(result["ai_rejected_output"]), 4)

    def test_risk_reduction_and_confirmation_weighting(self):
        self.call("/api/v1/findings", example("finding.json"))
        self.call("/api/v1/incidents", example("incident.json"))
        risk = self.risk()
        self.assertEqual(risk["findings"][0]["risk_reduction"], {"absolute": 12, "percent": 60.0})
        self.assertEqual(risk["posture"]["before_after"], {"before": 20, "after": 8, "delta": -12})
        weak = {**example("finding.json"), "finding_id": "find-0099", "confirmation": "configuration"}
        weak.pop("chain", None)
        self.call("/api/v1/findings", weak)
        weak_result = next(f for f in self.risk()["findings"] if f["finding_id"] == "find-0099")
        self.assertEqual((weak_result["inherent_score"], weak_result["likelihood_basis"]),
                         (12, "verified with configuration evidence only"))

    def test_unverified_ai_findings_never_change_risk(self):
        ai = {**example("finding.json"), "finding_id": "find-0aa", "provenance": "ai_inferred"}
        self.assertEqual(self.call("/api/v1/findings", ai)[0], 422)
        inconsistent = {**example("finding.json"), "finding_id": "find-0ab", "verification_state": "inconclusive"}
        self.assertEqual(self.call("/api/v1/findings", inconsistent)[0], 422)
        self.assertEqual(self.risk()["findings"], [])

    # M11-02 ------------------------------------------------------------------
    def test_optimizer_explains_roi_rejections_and_caps(self):
        result = select_treatments([
            {"option_id": "waf", "risk_id": "R1", "cost": 40, "expected_risk_reduction": 30, "strategy": "mitigate"},
            {"option_id": "insure", "risk_id": "R1", "cost": 20, "expected_risk_reduction": 10, "strategy": "transfer"},
            {"option_id": "mfa", "risk_id": "R2", "cost": 30, "expected_risk_reduction": 8},
            {"option_id": "gold", "risk_id": "R3", "cost": 500, "expected_risk_reduction": 50},
        ], 80, {"R1": 20, "R2": 8, "R3": 16})
        self.assertEqual(result["selected_option_ids"], ["mfa", "waf"])
        self.assertEqual(result["expected_risk_reduction"], 28)  # waf capped from 30 to R1's 20
        self.assertEqual(result["capped_options"], ["waf", "gold"])  # gold 50 -> R3's 16
        self.assertEqual(result["residual_risk"], {"before": 44, "after": 16, "reduction_percent": 63.6})
        reasons = {r["option_id"]: r["reason"] for r in result["rejected"]}
        self.assertIn("alternative for R1", reasons["insure"])
        self.assertIn("more than the whole budget", reasons["gold"])
        self.assertEqual(result["budget_utilization_percent"], 87.5)
        self.assertEqual(next(s for s in result["selected"] if s["option_id"] == "waf")["roi"], 0.5)
        self.assertEqual(self.call("/api/v1/treatments/optimize", {"budget": 80, "options": [
            {"option_id": "x", "cost": 10, "expected_risk_reduction": 1, "strategy": "pray"}]})[0], 422)

    # M12-02 ------------------------------------------------------------------
    def test_recovery_recommendation_uses_business_impact(self):
        options = [{"strategy": "warm", "cost": 100, "recovery_minutes": 25, "data_loss_minutes": 8},
                   {"strategy": "hot", "cost": 140, "recovery_minutes": 10, "data_loss_minutes": 2},
                   {"strategy": "shared", "cost": 60, "recovery_minutes": 200, "data_loss_minutes": 60}]
        high = self.call("/api/v1/recovery", {"asset_id": "WEB-01", "budget": 150, "options": options})[1]
        self.assertEqual(high["recommended"]["strategy"], "hot")
        self.assertIn("fastest recovery", high["basis"])
        shared = next(o for o in high["options"] if o["strategy"] == "shared")
        self.assertIn("within_mtd", shared["failed_checks"])

    def test_sla_responsibility_and_escalation_gaps(self):
        result = self.call("/api/v1/continuity", {"asset_id": "WEB-01", "slas": [
            {"clause_ref": "SLA 1", "text": "Recovery as agreed by the parties."},
            {"clause_ref": "SLA 2", "text": ("The provider shall restore service within 20 minutes, measured per calendar "
                                             "month; each miss earns a 10% service credit. Escalate to the on-call manager "
                                             "within 15 minutes.")}]})[1]
        vague, good = result["sla_checks"]
        self.assertIn("Ambiguous responsibility: 'as agreed'.", vague["wording"]["responsibility_and_escalation_gaps"])
        self.assertTrue(good["wording"]["complete"])

    # M12-04 ------------------------------------------------------------------
    def test_after_action_review_has_all_sections(self):
        self.call("/api/v1/findings", example("finding.json"))
        self.call("/api/v1/incidents", example("incident.json"))
        review = self.get("/api/v1/after-action?asset_id=WEB-01&exercise_run_id=run-0042")[1]
        for key in ("summary", "affected_assets", "evidence", "root_cause", "sla_comparison", "containment_outcome",
                    "residual_risk", "lessons_learned", "corrective_actions", "follow_up_status", "observed_downtime",
                    "policy_update_proposals"):
            self.assertIn(key, review)
        self.assertTrue(all(a["owner"] and a["status"] == "open" for a in review["corrective_actions"]))
        self.assertIn("mttd_sec", review["sla_comparison"][0])
        empty = self.get("/api/v1/after-action?asset_id=DB-01&exercise_run_id=run-0042")[1]
        self.assertEqual(empty["root_cause"]["status"], "unknown")

    # E08 ---------------------------------------------------------------------
    def test_duplicate_events_do_not_move_risk(self):
        self.call("/api/v1/findings", example("finding.json"))
        self.call("/api/v1/incidents", example("incident.json"))
        before = self.get("/api/v1/risk-history?asset_id=WEB-01")[1]
        for _ in range(3):
            self.assertEqual(self.call("/api/v1/findings", example("finding.json"))[0], 200)
            self.assertEqual(self.call("/api/v1/incidents", example("incident.json"))[0], 200)
        self.assertEqual(self.get("/api/v1/risk-history?asset_id=WEB-01")[1], before)
        self.assertEqual(self.risk()["findings"][0]["residual_score"], 8)

    def test_database_failure_returns_safe_503(self):
        broken = tempfile.mkdtemp()  # a directory is not a database file
        handler = server.Handler.__new__(server.Handler)
        handler.database = broken
        self.httpd.RequestHandlerClass.keywords["database"] = broken
        status, body = self.call("/api/v1/risk-register")
        self.assertEqual(status, 503)
        self.assertEqual(set(body), {"error", "reference"})
        self.assertNotIn(broken, json.dumps(body))
