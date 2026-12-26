"""Regression checks for MFA scope in proposed mappings (M09-02)."""
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import standards_engine as engine

TEXT = "The organization shall implement multi-factor authentication for all privileged accounts and remote access services."
PCI = "PCIDSS:8.4.2"


class AccessScopeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.corpus = engine.Corpus()

    def test_rules_compare_access_scopes(self):
        report = engine.map_document(self.corpus, [{"text": TEXT, "clause_id": "p1-1", "page": 1}],
                                     "Synthetic MFA policy", use_llm=False, top_k=10)
        links = {m["control_id"]: m for m in report["requirements"][0]["mappings"]}
        self.assertIn("mfa", links[PCI]["common_obligations"])
        self.assertIn("cardholder data environment", links[PCI]["scope_differences"][0])
        self.assertEqual(links[PCI]["relationship"], "partial")
        self.assertIn("mfa", links["ISO27001:A.8.2"]["missing_obligations"])

    def test_llm_equivalence_kept_as_proposal_only(self):
        class Reply(dict):
            run = {"cached": False}
        reply = Reply(mappings=[dict(control_id=PCI, relationship="equivalent",
                                     rationale="Both require MFA for the same population.", evidence_quote=TEXT)])
        with mock.patch.object(engine.llm, "complete_json", return_value=reply), mock.patch.object(engine.llm, "record_outcome"):
            links, rejected, _ = engine.llm_mappings({"text": TEXT, "clause_id": "p1-1"}, self.corpus.retrieve(TEXT), self.corpus)
        self.assertFalse(rejected)
        link = links[0]
        self.assertEqual((link["classification"], link["relationship"]), ("partial", "partial"))
        self.assertEqual(link["basis"]["original_proposal"]["relationship"], "equivalent")
        self.assertEqual(link["review_status"], "pending_human_review")
        self.assertIn("privileged accounts", link["rationale"])

    def test_equal_scope_and_non_duties(self):
        for text, expected in [
            ("Employees must use MFA for all access into the CDE.", True),
            ("Employees must not use MFA for remote access.", False),
            ("Employees may use MFA for remote access.", False),
            ("Employees must use MFA for remote access unless exempt.", False),
        ]:
            detail = engine.mapping_detail({"text": text, "page": 1, "clause_id": "p1-1"}, self.corpus.controls[PCI], [], self.corpus)
            self.assertEqual("mfa" in detail["common_obligations"], expected, text)
            self.assertNotIn("access_scope_gap", detail)
