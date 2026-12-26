"""English regulatory documents, the primary ingestion path (SRS M08-02, M09, E03).

Obligations, citations, mapping, gaps and conflicts on synthetic English fixtures,
and refusal of documents that are not in English.
"""

import base64
import shutil
import subprocess
import sys
import unicodedata
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import ingest  # noqa: E402
import llm  # noqa: E402
from standards_engine import Corpus, extract_obligations, is_english, map_document  # noqa: E402
from test_server import GrcFixture  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures"
SOURCE = "Synthetic Data Protection Regulation"
FOREIGN = "\u0627\u0644\u0646\u0638\u0627\u0645"     # letters of a non-Latin script, written as escapes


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

    def test_data_localization_and_erasure_wordings(self):
        """Found with an unseen health directive: neither rule was recognised, so its conflicts were missed."""
        self.check("", ["Patient records must be stored only on servers located inside the national territory.",
                        "Personal data must be hosted in Egypt.", "Customer data shall remain within the European Union."],
                   [("data_localization", None)])
        self.check("Operators must erase personal data ", ["when the patient withdraws consent.",
                                                           "if the customer requests it.", "upon request."],
                   [("erase_on_request", None)])
        self.check("", ["Records must not be erased when a customer requests it."], [("erasure_prohibited", None)])
        self.check("", ["Meetings must be held in the country office."], [])

    def test_unseen_directive_conflicts_reach_the_reviewer(self):
        """E03-01: residency against portability, and retention of patient records against erasure."""
        clauses = [{"clause_id": f"p1-{n}", "page": 1, "text": text} for n, text in enumerate([
            "Article 4. Operators shall retain patient records for at least 10 years.",
            "Article 7. Patient records must be stored only on servers located inside the national territory."], 1)]
        report = map_document(Corpus(), clauses, "Synthetic Health Directive", use_llm=False)
        pairs = {(c["first"].get("citation"), other.get("control_id")): c for c in report["conflicts"] for other in c["with"]}
        for key in (("Article 4 (page 1)", "GDPR:Art.17"), ("Article 4 (page 1)", "PDPL:Art.2"),
                    ("Article 7 (page 1)", "GDPR:Art.20")):
            self.assertEqual((pairs[key]["kind"], pairs[key]["status"]), ("tension", "needs_human_review"), key)
        quoted = [r["summary"] for r in pairs["Article 7 (page 1)", "GDPR:Art.20"]["references"]]
        self.assertIn(clauses[1]["text"], quoted, "the reviewer sees the uploaded clause, not only its number")
        mapped = {m["control_id"] for m in report["requirements"][1]["mappings"]}
        self.assertTrue({"PDPL:Art.14", "GDPR:Art.44"} <= mapped, mapped)

    def test_clause_numbers_ranges_and_several_actions(self):
        self.assertEqual(found("Under clause 5.2 the controller shall retain audit logs for at least 3 years."),
                         [("retention_min_days", 1095)])
        self.assertEqual(found("The company shall answer an access request within 15 days."),
                         [("access_request_within_days", 15)])
        both = found("The controller shall notify the authority within 72 hours. "
                     "Personal data shall be deleted within 10 days.")
        self.assertIn(("notify_within_hours", 72), both)
        self.assertIn(("retention_max_days", 10), both)

    def test_pdf_artifacts_are_repaired_and_the_extracted_text_is_kept(self):
        raw = "Article 1\nThe controller shall noti\ufb01\u200bcation-log and retain audit logs for at least 2 years."
        clause = ingest.ingest({"source": "s", "text": raw})["clauses"][-1]
        self.assertIn("notification-log", clause["text"])
        self.assertIn("\ufb01", clause["original_text"])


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


class EnglishOnlyTest(GrcFixture):
    def refused(self, **record):
        before = self.call("/api/v1/documents")[1]
        status, body = self.call("/api/v1/compliance/map", {"source": SOURCE, **record})
        self.assertEqual((status, body.get("code")), (422, "unsupported_language"), body)
        self.assertTrue(is_english(str(body)), body)
        self.assertEqual(self.call("/api/v1/documents")[1], before)     # nothing was stored
        return body["error"]

    def test_documents_in_another_language_are_refused_and_not_stored(self):
        english = "Article 1. Logs shall be retained for at least 2 years."
        self.refused(text=FOREIGN)
        self.refused(text=f"{english}\n\n{FOREIGN}")
        self.refused(text=english, source=FOREIGN)
        self.refused(clauses=[{"clause_id": "c1", "text": f"{english} {FOREIGN}"}])
        self.refused(text="Logs shall be retained for \u0662 years.")      # non-Latin digits
        with mock.patch.object(ingest, "pdf_pages", return_value=[(1, english, "text_layer"), (2, FOREIGN, "text_layer")]):
            self.assertIn("page 2", self.refused(pdf_base64=pdf("synthetic_regulation_en.pdf")))

    def test_accented_and_technical_english_is_accepted(self):
        text = "Caf\u00e9 operators shall retain \u03bc-service logs for at least 2 years \u2013 see \u00a710\u00b2."
        self.assertEqual(self.call("/api/v1/compliance/map", {"source": SOURCE, "text": text})[0], 201)

    @unittest.skipUnless(has_english_ocr(), "tesseract with English is not installed")
    def test_scan_that_english_ocr_cannot_read_is_refused(self):
        with mock.patch.object(ingest, "ocr", return_value=("gibberish words", 20.0)):
            self.refused(pdf_base64=pdf("synthetic_regulation_en_scanned.pdf"))

    def test_questions_must_be_english(self):
        status, body = self.call("/api/v1/compliance/ask", {"question": FOREIGN})
        self.assertEqual(status, 422)
        self.assertTrue(is_english(str(body)), body)

    def test_older_stored_text_in_another_language_is_not_indexed(self):
        corpus = Corpus()
        corpus.index_document({"report_id": "old", "source": "old", "requirements": [
            {"status": "mapped", "concepts": ["logging"], "obligations": [], "clause": {"clause_id": "c", "text": FOREIGN}}]})
        self.assertEqual(corpus.documents, [])

    def test_no_arabic_script_in_the_grc_source_tree(self):
        root = Path(__file__).resolve().parent.parent
        for path in root.rglob("*"):
            if path.suffix not in {".py", ".md", ".html", ".json", ".yaml", ".yml", ".txt", ".example"} \
                    or {"var", ".venv", "node_modules"} & set(path.relative_to(root).parts):
                continue
            letters = [c for c in path.read_text(encoding="utf-8") if not c.isascii()
                       and unicodedata.name(c, "").startswith("ARABIC")]
            self.assertEqual(letters, [], path)


class EnglishModelOutputTest(unittest.TestCase):
    def test_non_english_model_text_is_rejected_but_exact_quotes_are_kept(self):
        self.assertTrue(llm.non_english({"summary": "\u0627\u0644\u0646\u0638\u0627\u0645"}))
        self.assertTrue(llm.non_english({"claims": [{"text": "\u4fdd\u7559"}]}))
        self.assertFalse(llm.non_english({"summary": "Retain logs for one year \u2013 see \u00a710.",
                                          "evidence_quote": "\u0627\u0644\u0646\u0638\u0627\u0645"}))


if __name__ == "__main__":
    unittest.main()
