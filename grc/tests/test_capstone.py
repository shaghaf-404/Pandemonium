"""Tests for the compliance engine, risk methods, governance drafts and dashboard."""

import hashlib
import json
import os
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import common  # noqa: E402
import llm  # noqa: E402
import policies  # noqa: E402
import resilience  # noqa: E402
import server  # noqa: E402
import standards_engine  # noqa: E402
from test_server import GrcFixture, example  # noqa: E402

GRC = Path(__file__).resolve().parent.parent


class CapstoneTest(GrcFixture):
    def get(self, path):
        return self.call(path)

    # Pillar I: standards and cross-framework mapping ------------------------

    def test_frameworks_are_preloaded_with_crosswalk(self):
        status, frameworks = self.get("/api/v1/frameworks")
        self.assertEqual(status, 200)
        self.assertEqual({f["framework_id"] for f in frameworks},
                         {"ISO27001", "ISO42001", "PCIDSS", "GDPR", "NIST80053", "NIST80030", "PDPL"})
        for framework in frameworks:
            for key in ("version", "source_reference", "coverage", "review_status", "licence"):
                self.assertTrue(framework.get(key), (framework["framework_id"], key))
        status, links = self.get("/api/v1/crosswalk?control_id=GDPR:Art.33")
        self.assertIn("PDPL:Art.7", {link["target"] for link in links} | {link["source"] for link in links})
        self.assertTrue(all(link["rationale"] for link in links))

    def test_unseen_document_is_mapped_with_gaps_and_conflicts(self):
        status, report = self.call("/api/v1/compliance/map", example("compliance_map.json"))
        self.assertEqual(status, 201)
        by_text = {r["clause"]["text"].split(".")[0]: r for r in report["requirements"]}
        self.assertEqual(by_text["Article 7"]["status"], "gap")
        self.assertTrue(by_text["Article 7"]["gaps"])
        logs = by_text["Article 2"]
        pci = next(m for m in logs["mappings"] if m["control_id"] == "PCIDSS:10.5.1")
        self.assertEqual(pci["relationship"], "partial")
        self.assertIn("730 days vs control 365 days", pci["rationale"])
        self.assertIn("logging", pci["basis"]["shared_concepts"])
        patches = next(m for m in by_text["Article 6"]["mappings"] if m["control_id"] == "PCIDSS:6.3.3")
        self.assertIn("the new clause is stricter", patches["rationale"])
        self.assertEqual(report["status"], "needs_human_review")
        kinds = {c["kind"] for c in report["conflicts"]}
        self.assertTrue({"tension", "harmonize"} <= kinds)
        retention = [c for c in report["conflicts"] if "730 days" in c["explanation"]]
        self.assertTrue(retention and retention[0]["status"] == "needs_human_review")
        self.assertTrue(any(c["kind"] == "tension" and c["first"].get("control_id") == "PDPL:Art.14"
                            for c in report["conflicts"]))
        # Same upload again returns the stored report.
        status, again = self.call("/api/v1/compliance/map", example("compliance_map.json"))
        self.assertEqual((status, again["report_id"]), (200, report["report_id"]))

    def test_direct_retention_conflict_is_a_conflict(self):
        status, report = self.call("/api/v1/compliance/map", {
            "source": "Two synthetic rules",
            "text": "Audit logs must be retained for a minimum of 400 days.\n\nAudit logs must be deleted within 90 days.",
            "frameworks": ["ISO27001"],
        })
        self.assertEqual(status, 201)
        self.assertEqual(report["summary"]["conflicts"], 1)
        self.assertEqual(report["conflicts"][0]["kind"], "conflict")

    def test_mapping_review_is_stored_and_crosswalk_extended(self):
        report = self.call("/api/v1/compliance/map", example("compliance_map.json"))[1]
        clause = next(r for r in report["requirements"] if r["clause"]["text"].startswith("Article 2"))
        review = {"report_id": report["report_id"], "clause_id": clause["clause"]["clause_id"],
                  "control_id": "PCIDSS:10.5.1", "decision": "accept", "relationship": "partial",
                  "rationale": "Directive needs 2 years; PCI needs 1 year.", "reviewer": "grc-analyst",
                  "provenance": "ai_inferred"}
        self.assertEqual(self.call("/api/v1/compliance/reviews", review)[0], 422)
        review["provenance"] = "human_approved"
        self.assertEqual(self.call("/api/v1/compliance/reviews", review)[0], 201)
        stored = self.get(f"/api/v1/compliance/reports?report_id={report['report_id']}")[1]
        self.assertEqual(stored["reviews"][0]["reviewed_by"], "grc-analyst")
        link = {"source_control": "ISO27001:A.8.24", "target_control": "PCIDSS:4.2.1", "decision": "accept",
                "relationship": "partial", "rationale": "PCI fixes the transmission scope.", "reviewer": "grc-analyst",
                "provenance": "human_approved"}
        status, saved = self.call("/api/v1/compliance/reviews", link)
        self.assertEqual((status, saved["origin"]), (201, "human_approved"))
        links = self.get("/api/v1/crosswalk?control_id=PCIDSS:4.2.1")[1]
        self.assertEqual(links[0]["reviewed_by"], "grc-analyst")

    def test_gap_analysis_finds_satisfies_one_not_other(self):
        status, result = self.call("/api/v1/compliance/gaps", example("org_controls.json"))
        self.assertEqual(status, 200)
        pci = {row["requirement"]: row for row in result["frameworks"]["PCIDSS"]["requirements"]}
        self.assertEqual(pci["PCIDSS:10.5.1"]["status"], "partial")
        self.assertEqual(pci["PCIDSS:10.5.1"]["traceability"][0]["evidence_ref"], "LAB-RETENTION-TEST-42")
        pairs = {(g["satisfied"], g["not_satisfied"]) for g in result["satisfies_one_not_other"]}
        self.assertIn(("ISO27001:A.8.5", "PCIDSS:8.4.2"), pairs)
        self.assertIn(("PDPL:Art.7", "GDPR:Art.33"), pairs)

    # Pillar II: risk ----------------------------------------------------------

    def test_single_step_scores_lower_than_chain(self):
        finding = example("finding.json")
        del finding["chain"]
        self.call("/api/v1/findings", finding)
        result = self.risk()["findings"][0]
        self.assertEqual((result["inherent_score"], result["likelihood_basis"]), (16, "verified single-step finding"))

    def test_risk_methods_and_compliance_drift(self):
        self.call("/api/v1/findings", example("finding.json"))
        query = "/api/v1/risk?asset_id=WEB-01&exercise_run_id=run-0042"
        iso = self.get(query + "&method=iso27005&acceptance_threshold=20")[1]["findings"][0]
        self.assertTrue(iso["inherent"]["acceptable"])
        octave = self.get(query + "&method=octave_allegro")[1]["findings"][0]
        self.assertEqual(octave["inherent"]["level"], "pool_1_mitigate")
        drift = iso["compliance_drift"]
        self.assertIn("ISO27001:A.8.2", [c["control_id"] for c in drift["controls"]])
        self.assertIn("PDPL:Art.7", [c["control_id"] for c in drift["notification_review"]])
        self.assertEqual(self.get(query + "&method=iso27005&acceptance_threshold=99")[0], 400)

    def test_register_history_and_treatment_status(self):
        self.call("/api/v1/findings", example("finding.json"))
        register = self.get("/api/v1/risk-register")[1]
        self.assertEqual(register["risks"][0]["status"], "open")
        self.call("/api/v1/incidents", example("incident.json"))
        self.assertEqual(self.get("/api/v1/risk-register")[1]["risks"][0]["status"], "contained")
        treatment = example("treatment.json")
        self.call("/api/v1/treatments", treatment)
        self.call("/api/v1/treatments", {**treatment, "status": "approved", "provenance": "human_approved"})
        self.call("/api/v1/treatments", {**treatment, "status": "applied", "provenance": "verified",
                                         "applied_at": "2026-12-05T10:10:00Z", "verification": "rule hit counter"})
        self.assertEqual(self.get("/api/v1/risk-register")[1]["risks"][0]["status"], "treated")
        history = self.get("/api/v1/risk-history?asset_id=WEB-01")[1]
        self.assertEqual([h["residual"] for h in history][:2], [20, 8])
        self.assertEqual(len(history), 5)

    def test_avoid_and_transfer_need_a_reviewer(self):
        for decision, trt in (("avoid", "trt-a1"), ("transfer", "trt-a2")):
            proposal = {**example("treatment.json"), "treatment_id": trt, "decision": decision, "action": "none"}
            self.assertEqual(self.call("/api/v1/treatments", proposal)[0], 201)
            approval = {**proposal, "status": "approved", "provenance": "human_approved", "approval_reason": "ok"}
            self.assertEqual(self.call("/api/v1/treatments", approval)[0], 403)

    def test_asset_update_publishes_new_version_and_changes_risk(self):
        self.call("/api/v1/findings", example("finding.json"))
        profile = {**self.get("/api/v1/assets/profile?asset_id=WEB-01")[1], "criticality_tier": "critical"}
        self.assertEqual(profile["criticality_level"], 2)
        self.assertEqual(self.call("/api/v1/assets/profile", profile)[0], 422)  # tier and level disagree
        profile["criticality_level"] = 1
        status, updated = self.call("/api/v1/assets/profile", profile)
        self.assertEqual((status, updated["profile_version"]), (200, 2))
        self.assertEqual(self.risk()["findings"][0]["inherent_score"], 25)
        self.reviewers["owner-01"] = hashlib.sha256(b"token").hexdigest()
        self.assertEqual(self.call("/api/v1/assets/profile", profile)[0], 403)
        self.assertEqual(self.call("/api/v1/assets/profile", profile, token="token")[1]["updated_by"], "owner-01")
        # A restart restores the latest version.
        assets = server.load_assets(Path(server.__file__).parent / "examples/assets.json")
        server.restore_state(self.database, assets, standards_engine.Corpus())
        self.assertEqual(assets["WEB-01"]["profile_version"], 3)

    # Pillars I and IV: governance drafts --------------------------------------

    def test_policy_hierarchy_traces_to_controls(self):
        status, policy = self.call("/api/v1/policies/generate", example("policy_request.json"))
        self.assertEqual(status, 200)
        tiers = [tier["tier"] for tier in policy["hierarchy"]]
        self.assertEqual(tiers, ["policy", "standard", "procedure"])
        requirement = next(r for r in policy["hierarchy"][1]["requirements"] if "365 days" in r["text"])
        self.assertEqual(requirement["traces_to"], ["PCIDSS:10.5.1"])
        self.assertTrue(policy["open_conflicts"])
        self.assertEqual(self.call("/api/v1/policies/generate", {"topic": "astrology"})[0], 422)

    def test_every_regulatory_record_is_complete(self):
        """M08-01: framework, version, reference, summary, objective, scope, evidence, source and verification."""
        corpus = server.Corpus()
        for key, record in corpus.controls.items():
            for field in ("framework_id", "version", "ref", "title", "summary", "security_objective", "applicable_scope",
                          "required_evidence", "source_reference", "review_status"):
                self.assertTrue(record.get(field), f"{key}: {field}")
            self.assertIn(record["verification_status"], ("reference_checked", "secondary_source_checked", "not_rechecked"))
        self.assertEqual({k.split(":")[1].split(".")[0] for k in corpus.controls if k.startswith("PCIDSS:")},
                         {str(n) for n in range(1, 13)})
        self.assertTrue(all(f["verification_note"] for f in corpus.frameworks.values()))

    def test_ai_register_flags_iso42001_issues(self):
        status, result = self.call("/api/v1/ai-systems/assess", example("ai_systems.json"))
        self.assertEqual(status, 200)
        systems = {s["system_id"]: s for s in result["systems"]}
        self.assertTrue(systems["AI-RED-01"]["deployable"])
        self.assertFalse(systems["AI-BLUE-01"]["deployable"])
        self.assertIn("ISO42001:A.9", [c for issue in systems["AI-BLUE-01"]["issues"] for c in issue["controls"]])
        # Blue's triage model runs locally, so only a hosted variant raises the cross-border transfer issue.
        def controls(system):
            return [c for issue in system["issues"] for c in issue["controls"]]
        self.assertNotIn("PDPL:Art.14", controls(systems["AI-BLUE-02"]))
        hosted = next(s for s in example("ai_systems.json")["systems"] if s["system_id"] == "AI-BLUE-02")
        hosted["model"]["hosting"] = "remote"
        flagged = self.call("/api/v1/ai-systems/assess", {"systems": [hosted]})[1]["systems"][0]
        self.assertIn("PDPL:Art.14", controls(flagged))
        red = {**example("ai_systems.json")["systems"][0]}
        del red["scope_allowlist"]
        flagged = self.call("/api/v1/ai-systems/assess", {"systems": [red]})[1]["systems"][0]
        self.assertEqual(flagged["model_risk"], "critical")

    def test_sla_wording_notification_presets_and_escalation(self):
        result = self.call("/api/v1/continuity", example("continuity_review.json"))[1]
        vague, clear = result["sla_checks"][2], result["sla_checks"][3]
        self.assertIn("commercially reasonable", vague["wording"]["vague_terms"])
        self.assertFalse(vague["wording"]["enforceable"])
        self.assertTrue(clear["wording"]["enforceable"])
        pdpl, gdpr = result["notification_drafts"][1:3]
        self.assertEqual(pdpl["due_at"], "2026-12-13T08:00:00+00:00")
        # 72 h lands on Sunday 13 Dec; three working days (Fri-Sat weekend) is Wednesday 16 Dec.
        self.assertEqual(pdpl["data_subject_notice"]["due_at"], "2026-12-16T08:00:00+00:00")
        self.assertEqual(gdpr["rule_ref"], "GDPR Art. 33(1)")
        roles = [e["role"] for e in result["escalation"]]
        self.assertIn("Data protection officer", roles)
        self.assertEqual(result["escalation"][0]["notify_by"], "2026-12-10T08:35:00+00:00")

    def test_threat_model_spof_and_suggestions(self):
        result = self.call("/api/v1/threat-model", example("threat_model.json"))[1]
        self.assertEqual({s["asset_id"] for s in result["single_points_of_failure"]}, {"APP-01", "DB-01"})
        self.assertIn(("WEB-01", "spoofing"), {(s["asset_id"], s["stride"]) for s in result["suggested_threats"]})

    def test_after_action_proposes_policy_updates(self):
        self.call("/api/v1/findings", example("finding.json"))
        self.call("/api/v1/incidents", example("incident.json"))
        review = self.get("/api/v1/after-action?asset_id=WEB-01&exercise_run_id=run-0042&mttd_sec=10")[1]
        self.assertFalse(review["incidents"][0]["kpis"]["mttd_sec"]["met"])
        self.assertIn("Access Control Policy", [p["policy"] for p in review["policy_update_proposals"]])
        self.assertTrue(review["notification_review"])

    def test_dashboard_is_served(self):
        import urllib.request
        with urllib.request.urlopen(self.base + "/") as response:
            self.assertIn(b"Pandemonium GRC", response.read())


class FakeLLM(BaseHTTPRequestHandler):
    reply = {}

    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"]))
        body = json.dumps({"choices": [{"message": {"content": json.dumps(FakeLLM.reply)}}]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class LlmMappingTest(unittest.TestCase):
    def setUp(self):
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), FakeLLM)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.env = mock.patch.dict(os.environ, {
            "GRC_LLM_BASE_URL": f"http://127.0.0.1:{self.httpd.server_port}/v1", "GRC_LLM_MODEL": "fake"})
        self.env.start()
        self.corpus = standards_engine.Corpus()

    def tearDown(self):
        self.env.stop()
        self.httpd.shutdown()
        self.httpd.server_close()

    def test_model_output_is_validated_against_retrieved_context(self):
        clause = {"clause_id": "c1", "text": "Audit logs must be retained for a minimum of 2 years."}
        FakeLLM.reply = {"mappings": [
            {"control_id": "PCIDSS:10.5.1", "relationship": "partial", "evidence_quote": "retained for a minimum of 2 years",
             "rationale": "Both fix log retention minimums; the clause asks for two years instead of twelve months."},
            {"control_id": "ISO27001:A.9.9", "relationship": "equivalent", "evidence_quote": "Audit logs",
             "rationale": "A control that does not exist in the corpus at all."},
            {"control_id": "PCIDSS:10.2.1", "relationship": "overlapping", "evidence_quote": "logs are encrypted",
             "rationale": "Quote that does not appear in the clause text."},
        ]}
        report = standards_engine.map_document(self.corpus, [clause], "doc", ["PCIDSS"])
        requirement = report["requirements"][0]
        self.assertTrue(report["engine"]["used_llm"])
        self.assertEqual([m["control_id"] for m in requirement["mappings"]], ["PCIDSS:10.5.1"])
        self.assertEqual(requirement["mappings"][0]["method"], "llm_rag")
        reasons = {r["reason"] for r in requirement["rejected_model_output"]}
        self.assertEqual(reasons, {"control not among retrieved candidates", "evidence quote is not in the clause"})

    def test_slow_model_cannot_hold_a_document_open(self):
        """M08-02: after the document's AI time limit the remaining clauses are mapped with rules."""
        FakeLLM.reply = {"mappings": []}
        clauses = [{"clause_id": f"c{i}", "text": "Audit logs must be retained for a minimum of 2 years."} for i in range(70)]
        clock, real = [0], llm.complete_json

        def takes_40_seconds(*args, **kwargs):
            clock[0] += 40
            return real(*args, **kwargs)
        with mock.patch.object(standards_engine, "time", SimpleNamespace(monotonic=lambda: clock[0])), \
                mock.patch.object(llm, "complete_json", takes_40_seconds), \
                mock.patch.dict(os.environ, {"GRC_LLM_DOCUMENT_SEC": "90"}):
            report = standards_engine.map_document(self.corpus, clauses, "doc", ["PCIDSS"])
        self.assertEqual((report["engine"]["ai_clauses"], report["engine"]["ai_skipped_by_time_limit"]), (2, 68))
        self.assertEqual(report["requirements"][-1]["mappings"][0]["method"], "retrieval_heuristic")

    def test_one_failed_call_does_not_hide_that_ai_was_used(self):
        FakeLLM.reply = {"mappings": []}
        clauses = [{"clause_id": f"c{i}", "text": f"Audit logs must be retained for a minimum of {i + 2} years."} for i in range(2)]
        real, calls = llm.complete_json, []

        def second_call_fails(*args, **kwargs):
            calls.append(1)
            if len(calls) == 2:
                raise llm.LLMError("timeout")
            return real(*args, **kwargs)
        with mock.patch.object(llm, "complete_json", second_call_fails):
            engine = standards_engine.map_document(self.corpus, clauses, "doc", ["PCIDSS"])["engine"]
        self.assertEqual((engine["used_llm"], engine["ai_clauses"], len(engine["llm_errors"])), (True, 1, 1))

    def test_spof_explanations_are_checked_against_the_graph(self):
        FakeLLM.reply = {"threats": [], "spof_explanations": [
            {"asset_id": "DB-01", "explanation": "Both dependent services stop when the database is lost.",
             "mitigation": "Add a tested replica."},
            {"asset_id": "APP-01", "explanation": "An outage would cost 987654 dollars per hour."},
            {"asset_id": "APP-01", "explanation": "Its loss stops 2 critical services."},
            {"asset_id": "WEB-01", "explanation": "The web server is also a single point of failure."}]}
        model = json.loads((GRC / "examples/threat_model.json").read_text())
        result = resilience.dependency_review({**model, "ai_assist": True})
        spofs = {s["asset_id"]: s for s in result["single_points_of_failure"]}
        self.assertEqual(spofs["DB-01"]["provenance"], "deterministic_graph_analysis")
        self.assertEqual((spofs["DB-01"]["ai_explanation"]["provenance"], spofs["DB-01"]["ai_explanation"]["review_status"]),
                         ("ai_inferred", "pending_human_review"))
        self.assertNotIn("ai_explanation", spofs["APP-01"])
        self.assertEqual({r["reason"] for r in result["ai_rejected_output"]},
                         {"explanation contains a figure that is not in the data",
                          "explanation miscounts the critical services",
                          "asset is not a computed single point of failure"})

    def test_summary_that_contradicts_the_records_is_not_shown(self):
        """A real local model once gave the tolerable downtime (60) as the measured downtime (6)."""
        measured = [{"incident_id": "inc-0042", "observed_minutes": 6.0, "mtd_minutes": 60}]
        facts = {"downtime": server.downtime_sentence(measured), "residual_risk": 8}
        self.assertIn("down for 6 minutes", facts["downtime"])
        for text, good in (("The service was down for 6 minutes, within the maximum tolerable downtime of 60 minutes.", True),
                           ("Observed downtime was 6 minutes. Residual risk is 8.", True),
                           ("There were 60 minutes of observed downtime.", False),
                           ("The service was down for 60 minutes.", False),
                           ("The incident cost 5000 dollars.", False)):
            with self.subTest(text):
                self.assertEqual(server.summary_problem(text, facts, measured) is None, good)

    def test_unchanged_procedure_steps_stay_template(self):
        cache_off = mock.patch.dict(os.environ, {"GRC_LLM_CACHE": "0"})  # the same prompt gets two answers here
        cache_off.start()
        self.addCleanup(cache_off.stop)
        request = {"topic": "logging", "expand_with_llm": True}
        template = policies.generate_policy(self.corpus, {"topic": "logging"})["hierarchy"][2]["procedures"]
        FakeLLM.reply = {"procedures": [{"title": p["title"], "steps": p["steps"]} for p in template]}
        draft = policies.generate_policy(self.corpus, request)
        self.assertEqual(draft["method"], "deterministic_template")
        self.assertEqual({p["provenance"] for p in draft["hierarchy"][2]["procedures"]}, {"template"})
        FakeLLM.reply["procedures"][0]["steps"] = ["Open the dashboard and check yesterday's alerts."]
        draft = policies.generate_policy(self.corpus, request)
        self.assertEqual((draft["method"], draft["hierarchy"][2]["procedures"][0]["provenance"]),
                         ("template_with_llm_procedures", "ai_inferred"))

    def test_provider_setting_selects_the_local_endpoint_or_turns_ai_off(self):
        with mock.patch.dict(os.environ, {"GRC_LLM_PROVIDER": "ollama", "GRC_LLM_BASE_URL": ""}):
            self.assertEqual(llm.settings(), ("http://127.0.0.1:11434/v1", "fake"))
        with mock.patch.dict(os.environ, {"GRC_LLM_PROVIDER": "none"}):
            self.assertFalse(llm.configured())

    def test_env_file_fills_only_what_the_shell_did_not_set(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {"GRC_LLM_MODEL": "shell"}):
            path = Path(tmp) / ".env"
            path.write_text("# comment\nGRC_LLM_MODEL=file\nGRC_TEST_ONLY='from file'\n", encoding="utf-8-sig")
            common.load_env(path)
            self.assertEqual((os.environ["GRC_LLM_MODEL"], os.environ["GRC_TEST_ONLY"]), ("shell", "from file"))

    def test_remote_endpoint_is_refused_without_opt_in(self):
        with mock.patch.dict(os.environ, {"GRC_LLM_BASE_URL": "https://llm.example.test/v1"}):
            clause = {"clause_id": "c1", "text": "Audit logs must be retained for a minimum of 2 years."}
            report = standards_engine.map_document(self.corpus, [clause], "doc", ["PCIDSS"])
        self.assertFalse(report["engine"]["used_llm"])
        self.assertIn("GRC_LLM_ALLOW_REMOTE", report["engine"]["llm_errors"][0]["error"])
        self.assertEqual(report["requirements"][0]["mappings"][0]["method"], "retrieval_heuristic")


if __name__ == "__main__":
    unittest.main()
