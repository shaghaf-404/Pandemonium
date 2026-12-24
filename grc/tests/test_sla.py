"""Supplier SLA audit: PDF upload, clause findings, asset comparison and human review (SRS M12-02)."""

import base64
import hashlib
import io
import sys
import unittest
from pathlib import Path

from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_server import EXAMPLES, GrcFixture  # noqa: E402

COMPLETE = """Service Level Agreement
1.1 The provider shall keep the service available at least 99.9% of each calendar month, measured by the customer's monitoring.
2.1 The provider shall restore the service within 20 minutes of an outage.
2.2 The provider shall limit data loss to a recovery point objective of 5 minutes.
3.1 The provider shall notify the customer of every security incident within 4 hours.
3.2 The provider shall escalate unresolved incidents to its duty manager within 30 minutes.
4.1 The provider shall pay a service credit of 10% of the monthly fee for each missed service level."""


def pdf(*pages):
    buffer = io.BytesIO()
    page = canvas.Canvas(buffer, pagesize=A4)
    for text in pages:
        for number, line in enumerate(text.splitlines()):
            page.setFont("Helvetica", 8)
            page.drawString(40, 790 - 18 * number, line)
        page.showPage()
    page.save()
    return base64.b64encode(buffer.getvalue()).decode()


class SlaAuditTest(GrcFixture):
    def audit(self, expected=201, token=None, **fields):
        status, body = self.call("/api/v1/sla/audit", {"asset_id": "WEB-01", "source": "Vendor SLA", **fields}, token)
        self.assertEqual(status, expected, body)
        return body

    def kinds(self, body):
        return {f["issue_type"] for f in body["findings"]}

    def test_example_pdf_reports_every_required_issue_with_its_page(self):
        content = base64.b64encode((EXAMPLES / "vendor_sla.pdf").read_bytes()).decode()
        body = self.audit(pdf_base64=content, synthetic=True)
        self.assertEqual(self.kinds(body), {
            "vague_uptime_commitment", "missing_availability_percentage", "unclear_incident_response_deadline",
            "inconsistent_recovery_commitments", "recovery_exceeds_target", "missing_financial_penalty",
            "ambiguous_responsibility", "missing_escalation_procedure", "missing_measurement_conditions"})
        self.assertEqual((body["document"]["kind"], body["document"]["pages"]), ("pdf", 2))
        remedy = next(f for f in body["findings"] if f["issue_type"] == "missing_financial_penalty")
        self.assertEqual((remedy["page"], remedy["citation"]), (2, "Section 5.1 (page 2)"))
        self.assertIn("sole discretion", remedy["original_clause"])
        for finding in body["findings"]:
            for key in ("issue", "explanation", "severity", "recommendation", "citation", "finding_id"):
                self.assertTrue(finding[key], key)
            self.assertEqual((finding["review_status"], finding["provenance"]), ("pending_human_review", "rule_based"))

    def test_inconsistent_recovery_names_both_clauses(self):
        content = base64.b64encode((EXAMPLES / "vendor_sla.pdf").read_bytes()).decode()
        found = [f for f in self.audit(pdf_base64=content)["findings"]
                 if f["issue_type"] == "inconsistent_recovery_commitments"]
        rto = next(f for f in found if "RTO" in f["explanation"])
        self.assertIn("'4 hours' in Section 2.1 (page 1) but '8 hours' in Section 4.1 (page 2)", rto["explanation"])
        self.assertEqual(rto["related_clauses"][0]["citation"], "Section 2.1 (page 1)")

    def test_complete_sla_has_no_findings(self):
        for fields in ({"text": COMPLETE}, {"pdf_base64": pdf(COMPLETE)}):
            body = self.audit(**fields)
            self.assertEqual(body["findings"], [])
            promised = {p["kind"]: p.get("minutes", p.get("percent")) for p in body["commitments"]}
            self.assertEqual((promised["recovery_time"], promised["data_loss"], promised["availability"]), (20, 5, 99.9))
        self.assertEqual(body["summary"]["topics_missing"], [])

    def test_incomplete_sla_reports_what_is_absent(self):
        body = self.audit(text="Service level agreement. The provider shall keep the service available 99.5% of each calendar month.")
        self.assertEqual(self.kinds(body), {"unclear_recovery_objective", "missing_financial_penalty",
                                            "missing_escalation_procedure", "unclear_incident_response_deadline"})
        self.assertEqual(sum("unclear_recovery_objective" == f["issue_type"] for f in body["findings"]), 2)  # RTO and RPO
        self.assertTrue(all(f["page"] is None and "no such clause" in f["citation"] for f in body["findings"]))

    def test_commitments_per_severity_level_are_not_a_contradiction(self):
        text = COMPLETE.replace("within 20 minutes of an outage",
                                "within 20 minutes for severity 1, 4 hours for severity 2")
        self.assertEqual(self.audit(text=text)["findings"], [])

    def test_weaker_commitment_than_the_asset_needs(self):
        body = self.audit(text=COMPLETE.replace("within 20 minutes", "within two hours"))
        self.assertEqual(self.kinds(body), {"recovery_exceeds_target"})
        self.assertIn("needs an RTO of 30 minutes", body["findings"][0]["explanation"])

    def test_validation_errors_are_clear(self):
        cases = [
            ({"pdf_base64": base64.b64encode(b"not a pdf").decode()}, "unsupported_file"),
            ({"pdf_base64": "%%%"}, "invalid_base64"),
            ({"pdf_base64": pdf("")}, "no_text"),
            ({"text": "   "}, "invalid_request"),
            ({}, "invalid_request"),
            ({"text": COMPLETE, "pdf_base64": pdf(COMPLETE)}, "invalid_request"),
            ({"text": "Lunch is served at noon in the main building."}, "not_an_sla"),
            ({"text": COMPLETE + "\n5.1 \u041f\u043e\u0441\u0442\u0430\u0432\u0449\u0438\u043a"}, "unsupported_language"),
        ]
        for fields, code in cases:
            body = self.audit(422, **fields)
            self.assertEqual(body["code"], code)
        self.assertEqual(self.call("/api/v1/sla/audit", {"asset_id": "NOPE", "source": "x", "text": COMPLETE})[0], 422)
        self.assertEqual(self.call("/api/v1/sla/audits")[1], [])

    def test_review_is_recorded_and_audited(self):
        body = self.audit(text=COMPLETE.replace("within 20 minutes", "within two hours"))
        review = {"audit_id": body["audit_id"], "finding_id": body["findings"][0]["finding_id"],
                  "decision": "raised_with_supplier", "rationale": "Ask for 30 minutes.", "reviewer": "comp-01"}
        self.assertEqual(self.call("/api/v1/sla/review", {**review, "decision": "fixed"})[0], 422)
        self.assertEqual(self.call("/api/v1/sla/review", {**review, "finding_id": "F99"})[0], 422)
        self.assertEqual(self.call("/api/v1/sla/review", {**review, "rationale": " "})[0], 422)
        self.assertEqual(self.call("/api/v1/sla/review", review)[0], 201)
        stored = self.call("/api/v1/sla/audits")[1]
        self.assertEqual(stored[0]["findings"][0]["review_status"], "raised_with_supplier")
        self.assertEqual(stored[0]["findings"][0]["review_history"][0]["reviewer"], "comp-01")
        log = self.call("/api/v1/audit-log")[1]
        self.assertTrue(log["chain_valid"])
        self.assertEqual([e["target"] for e in log["entries"]], [body["audit_id"]] * 2)

    def test_same_document_is_stored_once(self):
        first = self.audit(text=COMPLETE)
        self.assertEqual(self.audit(200, text=COMPLETE)["audit_id"], first["audit_id"])
        self.assertEqual(len(self.call("/api/v1/sla/audits")[1]), 1)

    def test_upload_and_review_need_permission_when_users_exist(self):
        digest = hashlib.sha256(b"analyst-token").hexdigest()
        self.users["viewer"] = {"token_sha256": digest, "roles": ["auditor"], "assets": ["*"]}
        self.audit(403, text=COMPLETE)
        self.audit(403, "analyst-token", text=COMPLETE)
        self.assertEqual(self.call("/api/v1/sla/review", {"audit_id": "x"}, "analyst-token")[0], 403)


if __name__ == "__main__":
    unittest.main()
