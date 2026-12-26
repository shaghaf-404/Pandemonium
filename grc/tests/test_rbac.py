"""RBAC and CISO sign-off (SRS M11-03, M01-06, E04-01)."""

import hashlib
import json
import sqlite3
import sys
from contextlib import closing
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from test_server import GrcFixture, example  # noqa: E402


def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


class RbacTest(GrcFixture):
    get = GrcFixture.call

    def setUp(self):
        super().setUp()
        self.users.update({
            "ciso-01": {"token_sha256": digest("ciso"), "roles": ["ciso"]},
            "owner-web": {"token_sha256": digest("owner-web"), "roles": ["risk_owner"], "assets": ["WEB-01"]},
            "owner-db": {"token_sha256": digest("owner-db"), "roles": ["risk_owner"], "assets": ["DB-01"]},
            "comp-01": {"token_sha256": digest("comp"), "roles": ["compliance_officer"]},
            "audit-01": {"token_sha256": digest("audit"), "roles": ["auditor"]},
            "admin-01": {"token_sha256": digest("admin"), "roles": ["administrator"]},
            "view-01": {"token_sha256": digest("view"), "roles": ["viewer"]},
        })
        self.proposal = {**example("treatment.json"), "decision": "accept", "action": "none"}
        self.approval = {**self.proposal, "status": "approved", "provenance": "human_approved",
                         "approval_reason": "Residual risk within appetite until the Q1 patch window."}

    def test_whoami_reports_roles(self):
        me = self.get("/api/v1/whoami", token="owner-web")[1]
        self.assertEqual((me["user"], me["roles"], me["mode"]), ("owner-web", ["risk_owner"], "enforced"))
        self.assertIn("approve_risk_decision", me["permissions"])
        self.assertFalse(self.get("/api/v1/whoami")[1]["authenticated"])

    def test_acceptance_stays_pending_until_authorized_approval(self):
        status, body = self.call("/api/v1/treatments", self.proposal, token="comp")
        self.assertEqual((status, body["workflow_state"]), (201, "PENDING_CISO_APPROVAL"))
        for token in (None, "view", "audit", "comp", "admin", "owner-db", "wrong"):
            self.assertEqual(self.call("/api/v1/treatments", self.approval, token=token)[0], 403, token)
        state = self.get("/api/v1/treatments?exercise_run_id=run-0042")[1][0]["workflow_state"]
        self.assertEqual(state, "PENDING_CISO_APPROVAL")
        status, body = self.call("/api/v1/treatments", self.approval, token="owner-web")
        self.assertEqual((status, body["workflow_state"]), (201, "APPROVED"))
        current = self.get("/api/v1/treatments?exercise_run_id=run-0042")[1][0]["current"]
        self.assertEqual((current["approved_by"], current["requested_by"], current["approver_roles"]),
                         ("owner-web", "comp-01", ["risk_owner"]))
        self.assertTrue(current["signature_valid"])
        self.assertTrue(current["approved_at"].endswith("Z"))

    def test_requester_cannot_approve_own_request(self):
        self.call("/api/v1/treatments", self.proposal, token="ciso")
        status, body = self.call("/api/v1/treatments", self.approval, token="ciso")
        self.assertEqual(status, 403)
        self.assertIn("Separation of duties", body["error"])

    def test_rationale_is_mandatory(self):
        self.call("/api/v1/treatments", self.proposal)
        approval = {**self.approval}
        del approval["approval_reason"]
        self.assertEqual(self.call("/api/v1/treatments", approval, token="ciso")[0], 422)

    def test_rejection_workflow_and_history(self):
        self.call("/api/v1/treatments", self.proposal)
        rejection = {**self.proposal, "status": "rejected", "provenance": "human_approved"}
        self.assertEqual(self.call("/api/v1/treatments", rejection, token="ciso")[0], 422)  # needs a reason
        rejection["rejection_reason"] = "Exposure too high for acceptance; patch instead."
        status, body = self.call("/api/v1/treatments", rejection, token="ciso")
        self.assertEqual((status, body["workflow_state"]), (201, "REJECTED"))
        self.assertEqual(self.call("/api/v1/treatments", self.approval, token="owner-web")[0], 409)  # terminal
        item = self.get("/api/v1/treatments?exercise_run_id=run-0042")[1][0]
        self.assertEqual([h["status"] for h in item["history"]], ["proposed", "rejected"])
        self.assertEqual(item["current"]["rejected_by"], "ciso-01")
        self.assertTrue(item["current"]["signature_valid"])

    def test_ai_cannot_approve_and_forged_fields_are_dropped(self):
        self.call("/api/v1/treatments", self.proposal)
        ai = {**self.approval, "provenance": "ai_inferred"}
        self.assertEqual(self.call("/api/v1/treatments", ai, token="ciso")[0], 422)
        forged = {**self.approval, "approved_by": "ciso-01", "approval_signature": "0" * 64}
        self.call("/api/v1/treatments", forged, token="owner-web")
        current = self.get("/api/v1/treatments?exercise_run_id=run-0042")[1][0]["current"]
        self.assertEqual(current["approved_by"], "owner-web")
        self.assertTrue(current["signature_valid"])

    def test_tampered_approval_is_detected(self):
        self.call("/api/v1/treatments", self.proposal)
        self.call("/api/v1/treatments", self.approval, token="ciso")
        with closing(sqlite3.connect(self.database)) as db, db:
            seq, payload = db.execute("SELECT seq, payload FROM treatments WHERE status = 'approved'").fetchone()
            changed = json.loads(payload)
            changed["approval_reason"] = "edited after signing"
            db.execute("UPDATE treatments SET payload = ? WHERE seq = ?", (json.dumps(changed, sort_keys=True), seq))
        self.assertFalse(self.get("/api/v1/treatments?exercise_run_id=run-0042")[1][0]["current"]["signature_valid"])

    def test_approval_retransmission_is_idempotent(self):
        self.call("/api/v1/treatments", self.proposal)
        self.assertEqual(self.call("/api/v1/treatments", self.approval, token="ciso")[0], 201)
        code, body = self.call("/api/v1/treatments", self.approval, token="ciso")
        self.assertEqual(code, 200)
        self.assertNotEqual(body.get("audit"), "write_failed")
        entries = self.get("/api/v1/audit-log", token="audit")[1]["entries"]
        self.assertEqual(sum(e["status"] == 200 and e["actor"] == "ciso-01"
                             and e["target"] == body["treatment_id"] for e in entries), 1)
        changed = {**self.approval, "approval_reason": "different rationale"}
        self.assertEqual(self.call("/api/v1/treatments", changed, token="ciso")[0], 409)

    def test_policy_exception_needs_sign_off(self):
        proposal = {**example("treatment.json"), "treatment_id": "trt-0b", "policy_exception": True}
        self.call("/api/v1/treatments", proposal)
        approval = {**proposal, "status": "approved", "provenance": "human_approved",
                    "approval_reason": "Temporary exception for the migration window."}
        self.assertEqual(self.call("/api/v1/treatments", approval, token="comp")[0], 403)
        self.assertEqual(self.call("/api/v1/treatments", approval, token="ciso")[0], 201)

    def test_role_checks_on_other_human_decisions(self):
        profile = self.get("/api/v1/assets/profile?asset_id=WEB-01")[1]
        profile.pop("criticality_level")
        self.assertEqual(self.call("/api/v1/assets/profile", profile)[0], 403)
        self.assertEqual(self.call("/api/v1/assets/profile", profile, token="ciso")[0], 403)
        self.assertEqual(self.call("/api/v1/assets/profile", profile, token="admin")[0], 200)
        controls = example("org_controls.json")
        self.assertEqual(self.call("/api/v1/org-controls", controls, token="view")[0], 403)
        self.assertEqual(self.get("/api/v1/audit-log", token="view")[0], 403)
        self.assertEqual(self.get("/api/v1/audit-log", token="audit")[0], 200)
        plan = {"asset_id": "DB-01", "plan_id": "plan-db", "strategy": "hot", "recovery_minutes": 10,
                "backup_interval_minutes": 5}
        self.assertEqual(self.call("/api/v1/recovery-plans", plan, token="owner-web")[0], 403)
        self.assertEqual(self.call("/api/v1/recovery-plans", plan, token="owner-db")[0], 201)

    def test_uploads_and_policy_drafts_need_a_role(self):
        document = {"source": "Synthetic", "text": "Article 1\nThe controller shall retain audit logs for 2 years."}
        for path, body in (("/api/v1/compliance/map", document), ("/api/v1/policies/generate", {})):
            for token in (None, "view", "audit"):
                self.assertEqual(self.call(path, body, token=token)[0], 403, (path, token))
        self.assertEqual(self.call("/api/v1/compliance/map", document, token="admin")[0], 201)

    def test_expired_token_is_rejected(self):
        self.users["admin-01"]["expires_at"] = "2020-01-01T00:00:00Z"
        me = self.call("/api/v1/whoami", token="admin")[1]
        self.assertEqual((me["authenticated"], me["error"]), (False, "Expired token"))
        self.assertEqual(self.call("/api/v1/audit-log", token="admin")[0], 403)

    def test_evidence_ingestion_stays_open_for_red_and_blue(self):
        self.assertEqual(self.call("/api/v1/findings", example("finding.json"))[0], 201)
        self.assertEqual(self.call("/api/v1/incidents", example("incident.json"))[0], 201)

    def test_audit_log_records_authenticated_actor(self):
        self.call("/api/v1/treatments", self.proposal, token="comp")
        self.call("/api/v1/treatments", self.approval, token="ciso")
        entries = self.get("/api/v1/audit-log", token="audit")[1]["entries"]
        self.assertEqual([(e["actor"], e["authenticated"]) for e in entries], [("comp-01", True), ("ciso-01", True)])
