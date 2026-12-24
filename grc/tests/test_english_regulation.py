"""English regulatory documents, the primary ingestion path (SRS M08-02, M09, E03).

Mirrors every functional check of the multilingual tests on synthetic English
fixtures, and adds gap detection and conflicts.
"""

import base64
import shutil
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import ingest  # noqa: E402
import llm  # noqa: E402
from standards_engine import extract_obligations, is_english  # noqa: E402
from test_server import GrcFixture  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures"
SOURCE = "Synthetic Data Protection Regulation"


def pdf(name):
    return base64.b64encode((FIXTURES / name).read_bytes()).decode()


def has_english_ocr():
    if not (shutil.which("tesseract") and shutil.which("pdftoppm")):
        return False
    return "eng" in subprocess.run(["tesseract", "--list-langs"], capture_output=True, text=True).stdout.split()


def found(text):
    return [(o["type"], o.get("days", o.get("hours"))) for o in extract_obligations(text)]


class EnglishObligationTest(unittest.TestCase):
    def check(self, prefix, variants, expected):
        for text in variants:
            with self.subTest(text=text):
                self.assertEqual(found(prefix + text), expected)

    def test_retention_in_digits_words_and_wrapped_lines(self):
        self.check("The controller shall retain audit logs for ", [
            "at least 2 years.", "at least two years.", "not less than two (2) years.", "a minimum of\n2\nyears.",
        ], [("retention_min_days", 730)])

    def test_notification_and_deletion_deadlines(self):
        self.check("The controller shall notify the authority ", ["within 48 hours.", "within forty-eight hours."],
                   [("notify_within_hours", 48)])
        self.check("The controller shall notify the authority ", ["within seventy-two hours."],
                   [("notify_within_hours", 72)])
        self.check("Personal data shall be deleted ", ["within 30 days.", "within thirty days.", "within thirty (30) days."],
                   [("retention_max_days", 30)])


class EnglishRegulationApiTest(GrcFixture):
    def upload(self, name="synthetic_regulation_en.pdf", **extra):
        return self.call("/api/v1/compliance/map", {"source": SOURCE, "pdf_base64": pdf(name), "synthetic": True, **extra})

    def by_article(self, report):
        return {r["clause"]["citation"]: r for r in report["requirements"] if r["obligations"] or r["status"] == "gap"}

    def check_obligations(self, report):
        rows = self.by_article(report)
        kinds = {cite: [(o["type"], o.get("days", o.get("hours"))) for o in r["obligations"]] for cite, r in rows.items()}
        self.assertIn(("retention_min_days", 730), kinds["Article 1 (page 1)"])
        self.assertIn(("notify_within_hours", 48), kinds["Article 2 (page 1)"])
        self.assertIn(("retention_max_days", 30), kinds["Article 3 (page 1)"])
        self.assertIn(("access_request_within_days", 15), kinds["Article 4 (page 2)"])
        self.assertIn(("transfer_restricted", None), kinds["Article 5 (page 2)"])
        return rows

    def test_citations_obligations_mapping_gaps_and_conflicts(self):
        status, report = self.upload(frameworks=["PCIDSS", "GDPR", "PDPL"])
        self.assertEqual(status, 201)
        self.assertEqual(report["document"]["languages"], ["en"])
        self.assertEqual(report["document"]["pages"], 2)
        rows = self.check_obligations(report)
        self.assertIn("PCIDSS:10.5.1", [m["control_id"] for m in rows["Article 1 (page 1)"]["mappings"]])
        self.assertEqual(rows["Article 6 (page 2)"]["status"], "gap")
        self.assertTrue(rows["Article 6 (page 2)"]["gaps"])
        self.assertTrue(report["conflicts"])
        self.assertIn("harmonize", {c["kind"] for c in report["conflicts"]})
        self.assertNotIn("interpretation", rows["Article 1 (page 1)"]["clause"])  # English needs no translation

    def test_answers_cite_the_english_source(self):
        report = self.upload()[1]
        with mock.patch.object(llm, "configured", return_value=False):
            answer = self.call("/api/v1/compliance/ask", {"question": "How long must audit logs be retained?",
                                                          "sources": [SOURCE]})[1]
        self.assertEqual(answer["status"], "answered")
        self.assertTrue(answer["claims"][0]["citations"][0].startswith(f"doc:{report['report_id']}:"))
        self.assertTrue(all(is_english(claim["text"]) for claim in answer["claims"]))

    @unittest.skipUnless(has_english_ocr(), "tesseract with English is not installed")
    def test_scanned_english_regulation_uses_english_ocr_by_default(self):
        self.assertEqual(ingest.LIMITS["ocr_langs"], "eng")
        status, report = self.upload("synthetic_regulation_en_scanned.pdf", frameworks=["PCIDSS", "GDPR", "PDPL"])
        self.assertEqual(status, 201)
        self.assertEqual({p["method"] for p in report["pages"]}, {"ocr"})
        self.check_obligations(report)


class EnglishModelOutputTest(unittest.TestCase):
    def test_non_english_model_text_is_rejected_but_exact_quotes_are_kept(self):
        self.assertTrue(llm.non_english({"summary": "\u0627\u0644\u0646\u0638\u0627\u0645"}))
        self.assertTrue(llm.non_english({"claims": [{"text": "\u4fdd\u7559"}]}))
        self.assertFalse(llm.non_english({"summary": "Retain logs for one year \u2013 see \u00a710.",
                                          "evidence_quote": "\u0627\u0644\u0646\u0638\u0627\u0645"}))


if __name__ == "__main__":
    unittest.main()
