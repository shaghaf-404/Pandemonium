"""Exact control and article references, and what an answer may say about them (SRS M08-02, E06-01).

The questions are examples of a kind, not special cases: every check runs over several frameworks and wordings.
"""

import json
import re
import sys
import time
import unittest
from pathlib import Path
from unittest import mock

GRC = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(GRC))

import llm  # noqa: E402
import rag  # noqa: E402
import references  # noqa: E402
from standards_engine import Corpus  # noqa: E402

CORPUS = Corpus()


def found(text):
    return [(i["framework_id"], i["reference"], i["status"]) for i in references.parse(text, CORPUS)["references"]]


class ReferenceTest(unittest.TestCase):
    def test_one_control_has_many_spellings(self):
        for text in ("ISO 27001 A.5.34", "ISO/IEC 27001:2022 Annex A.5.34", "Annex A.5.34", "A.5.34", "ISO27001 control 5.34",
                     "Annex A control 5.34 of ISO 27001", "iso 27001 annex a 5.34", "ISO/IEC 27001 A 5.34", "ISO-27001 A.5.34?"):
            with self.subTest(text):
                self.assertEqual(found(text), [("ISO27001", "A.5.34", "found")])

    def test_one_article_has_many_spellings(self):
        for text in ("GDPR Article 33", "GDPR Art. 33", "Article 33 of the GDPR", "art 33 GDPR",
                     "Article 33 of Regulation (EU) 2016/679", "General Data Protection Regulation article 33"):
            with self.subTest(text):
                self.assertEqual(found(text), [("GDPR", "Art.33", "found")])
        self.assertEqual(found("GDPR Article 33(1)"), [("GDPR", "Art.33(1)", "broader")])

    def test_lists_and_several_laws(self):
        self.assertEqual([r for _, r, _ in found("Articles 32, 33 and 35 of the GDPR")], ["Art.32", "Art.33", "Art.35"])
        self.assertEqual(found("Article 7 of the PDPL and GDPR Article 32"),
                         [("PDPL", "Art.7", "found"), ("GDPR", "Art.32", "found")])
        self.assertEqual(found("PCI DSS v4.0.1 requirement 10.5.1"), [("PCIDSS", "10.5.1", "found")])
        self.assertEqual(found("NIST SP 800-53 Rev. 5 CP-9"), [("NIST80053", "CP-9", "found")])

    def test_wrong_reference_differs_from_one_missing_here(self):
        for text in ("GDPR Article 150", "GDPR Article 0", "GDPR Article 100", "ISO 27001 A.5.99", "ISO 27001 A.9.1", "ISO 27001 A.6.9"):
            with self.subTest(text):
                self.assertEqual([s for _, _, s in found(text)], ["does_not_exist"])
        for text in ("GDPR Article 13", "ISO 27001 A.6.3", "PCI DSS 9.9.9"):
            with self.subTest(text):        # real, or not provable as wrong: the catalogue just does not hold it
                self.assertEqual([s for _, _, s in found(text)], ["not_in_catalog"])

    def test_other_numbers_are_not_references(self):
        for text in ("Keep logs for 5.34 years", "version A.1.2.3 of the tool", "Is TLS 1.2 allowed under ISO 27001 cryptography rules in 2026?"):
            with self.subTest(text):
                self.assertNotIn("found", [s for _, _, s in found(text)])

    def test_every_stored_control_is_found_by_its_own_name(self):
        for key, control in CORPUS.controls.items():
            fid, ref = control["framework_id"], control["ref"]
            if not re.fullmatch(r"Art\.\d+(\(\w+\))*|A\.\d+\.\d+|[A-Z]{2}-\d+", ref):
                continue
            with self.subTest(key):
                name = CORPUS.frameworks[fid]["name"]
                self.assertIn((fid, ref, "found"), found(f"What does {name} {ref} require?"))


class LongInputTest(unittest.TestCase):
    """Anyone may ask a question, so no question may keep the server busy (reported on pull request 60)."""

    def quick(self, work, text):
        started = time.process_time()
        work(text)
        self.assertLess(time.process_time() - started, 0.5, repr(text[:40]))

    def test_repeated_separators_do_not_block_the_parser(self):
        # 300 characters are enough: "ISO" with 300 spaces took over two seconds, and 1,000 took minutes.
        for start in ("ISO", "ISO/IEC", "ISO IEC", "EU", "NIST", "NIST SP", "PCI", "law", "Article 5", "Annex A", "A.5", "27001", "GDPR"):
            for filler in (" ", "\n", "\t", "/ ", "- ", ": ", ", ", "1 ", "1, ", ". "):
                with self.subTest(start=start, filler=filler):
                    self.quick(lambda text: references.parse(text, CORPUS), start + filler * (300 // len(filler)) + "x")

    def test_spaces_count_towards_the_length_limit(self):
        for text in ("ISO" + " " * 5000, " " * 5000 + "What is ISO 27001?", "a" * 2001):
            with self.assertRaises(ValueError):
                self.quick(lambda text: rag.answer(CORPUS, text), text)

    def test_the_longest_question_is_answered_quickly(self):
        with mock.patch.object(llm, "configured", lambda: False):
            self.quick(lambda text: rag.answer(CORPUS, text), "ISO" + " " * 1990 + "27001")

    def test_iso_spellings_are_still_recognised(self):
        for text in ("ISO 27001", "ISO27001", "ISO/IEC 27001:2022", "ISO / IEC 27001", "ISO-27001", "ISO/IEC-27001", "ISO: 27001", "ISO IEC27001", "27001"):
            with self.subTest(text):
                self.assertEqual(references.frameworks_in(f"What does {text} say?"), ["ISO27001"])
                self.assertEqual(references.frameworks_in(f"What does {text.replace('27001', '42001')} say?"), ["ISO42001"])


def reply(*claims):
    """A model that answers with these claims and records what it was shown."""
    calls = []

    def complete(system, user, **options):
        calls.append({"system": system, **json.loads(user), **options})
        value = llm.Reply({"claims": [{"citations": list(c), "text": t} for c, t in claims]})
        value.run = {"cached": False, "model": "test"}
        return value
    complete.calls = calls
    return complete


class AnswerTest(unittest.TestCase):
    def ask(self, question, *claims, corpus=CORPUS, **options):
        model = reply(*claims)
        with mock.patch.object(llm, "configured", lambda: True), mock.patch.object(llm, "complete_json", model), \
                mock.patch.object(llm, "record_outcome"):
            return rag.answer(corpus, question, **options), model.calls

    def test_named_control_is_answered_from_its_own_record(self):
        for key in ("ISO27001:A.5.34", "GDPR:Art.33", "PCIDSS:10.5.1", "NIST80053:CP-9"):
            control = CORPUS.controls[key]
            name = CORPUS.frameworks[control["framework_id"]]["name"]
            with self.subTest(key):
                answer, calls = self.ask(f"What are the requirements of {name} {control['ref']}?")
                self.assertEqual((answer["status"], answer["method"]), ("answered", "reference_lookup"))
                self.assertEqual([c["citations"] for c in answer["claims"]], [[f"control:{key}"]])
                self.assertIn(control["summary"], answer["claims"][0]["text"])
                self.assertEqual((answer["evidence"][0]["reference"], answer["evidence"][0]["match"]), (key, "exact_reference"))
                self.assertEqual(calls, [])         # the record is the answer; no tokens are spent

    def test_a_topic_question_about_a_named_control_shows_the_model_that_control_only(self):
        answer, calls = self.ask("How should an organization protect personally identifiable information under ISO 27001 Annex A.5.34?",
                                 (["control:ISO27001:A.5.34"], "Identify and meet requirements for the protection of PII."))
        self.assertEqual(answer["status"], "answered")
        self.assertEqual([e["evidence_id"] for e in calls[0]["evidence"]], ["control:ISO27001:A.5.34"])

    def test_wrong_and_missing_references_get_no_answer_and_no_model_call(self):
        for question, reason in (("What does GDPR Article 150 require?", "reference_not_found"),
                                 ("What does ISO 27001 A.5.99 require about personal data?", "reference_not_found"),
                                 ("What does GDPR Article 13 require?", "reference_not_in_catalog")):
            with self.subTest(question):
                answer, calls = self.ask(question)
                self.assertEqual((answer["status"], answer["reason"], answer["claims"], calls),
                                 ("insufficient_evidence", reason, [], []))
                self.assertTrue(answer["status_note"])

    def test_one_wrong_reference_beside_a_real_one_is_reported(self):
        answer, _ = self.ask("What do GDPR Article 33 and GDPR Article 150 require?")
        self.assertEqual({c for claim in answer["claims"] for c in claim["citations"]}, {"control:GDPR:Art.33"})
        self.assertIn("has no Article 150", answer["status_note"])

    def test_unsupported_topics_get_no_answer(self):
        for question in ("What is the best pizza recipe?", "Who won the football match yesterday?"):
            with self.subTest(question):
                answer, calls = self.ask(question)
                self.assertEqual((answer["reason"], calls), ("no_relevant_evidence", []))

    def test_missing_detail_is_not_guessed(self):
        for question in ("What is the maximum fine under GDPR Article 33?", "What key length in bits does ISO 27001 A.8.24 require?"):
            with self.subTest(question):
                answer, calls = self.ask(question)
                self.assertEqual((answer["status"], answer["reason"], calls), ("insufficient_evidence", "insufficient_control_detail", []))

    def test_abstention_and_rejection_are_told_apart(self):
        question = "How long must audit logs be retained under PCI DSS?"
        self.assertEqual(self.ask(question)[0]["reason"], "model_abstained")
        answer, _ = self.ask(question, (["control:PCIDSS:10.5.1"], "Logs must be kept for 99 months."))
        self.assertEqual((answer["status"], answer["reason"]), ("insufficient_evidence", "claims_rejected"))
        self.assertIn("figure", answer["unsupported_claims"][0]["reason"])

    def test_only_the_named_frameworks_are_used(self):
        answer, calls = self.ask("Compare GDPR and ISO 27001 requirements for protecting personal data",
                                 (["control:GDPR:Art.5(1)(c)"], "Process only personal data that is adequate and necessary for the purpose."))
        used = {e["evidence_id"].split(":")[1] for e in calls[0]["evidence"]}
        self.assertEqual(used, {"GDPR", "ISO27001"})
        self.assertEqual({e["reference"].split(":")[0] for e in answer["evidence"]}, {"GDPR", "ISO27001"})

    def test_a_framework_the_model_forgot_is_added_from_the_record(self):
        answer, _ = self.ask("Compare GDPR and ISO 27001 requirements for protecting personal data",
                             (["control:GDPR:Art.5(1)(c)"], "Process only personal data that is adequate and necessary for the purpose."))
        self.assertEqual([c.get("provenance") for c in answer["claims"]], [None, "deterministic"])
        key = answer["claims"][1]["citations"][0].removeprefix("control:")
        self.assertTrue(key.startswith("ISO27001:"))
        self.assertIn(CORPUS.controls[key]["summary"], answer["claims"][1]["text"])
        self.assertEqual(answer["quality"]["supported_claims"], 1)      # the model gets no credit for the added text
        self.assertIn("added from the records", answer["status_note"])

    def test_two_documents_that_disagree_are_both_shown(self):
        corpus, documents = Corpus(), []
        for source, hours in (("Fast Rule", 24), ("Standard Rule", 72)):
            text = f"The operator must report a personal data breach to the regulator within {hours} hours."
            documents.append({"report_id": source, "clause_id": "p1-1", "source": source, "citation": "Article 1", "text": text,
                              "vector": corpus.weigh(rag.Counter(rag.tokens(text))), "concepts": rag.concepts_in(text)})
        corpus.documents = documents
        answer, _ = self.ask("How many hours are there to report a personal data breach to the regulator?",
                             (["doc:Fast Rule:p1-1"], "Report a personal data breach within 24 hours."), corpus=corpus)
        self.assertIn("72 hours", " ".join(c["text"] for c in answer["claims"]))

    def test_the_law_of_another_country_is_not_answered_with_a_stored_one(self):
        for question in ("Which Japanese law governs personal data breaches?", "What does HIPAA say about personal data breaches?",
                         "How are personal data breaches reported under the law of Brazil?"):
            with self.subTest(question):
                answer, calls = self.ask(question)
                self.assertEqual((answer["reason"], calls), ("reference_not_in_catalog", []))
        self.assertNotEqual(self.ask("May we send personal data to Japan under GDPR?")[0]["reason"], "reference_not_in_catalog")

    def test_a_request_filter_is_not_widened_by_the_question(self):
        answer, _ = self.ask("What does GDPR say about personal data breaches?", frameworks=["PCIDSS"])
        self.assertLessEqual({e["reference"].split(":")[0] for e in answer["evidence"]}, {"PCIDSS"})

    def test_uploaded_documents_stay_out_of_a_question_about_a_named_framework(self):
        corpus = Corpus()
        text = "Personal data breaches shall be reported within 5 hours."
        vector, _, concepts = (corpus.weigh(rag.Counter(rag.tokens(text))), None, rag.concepts_in(text))
        corpus.documents = [{"report_id": "r1", "clause_id": "p1-1", "source": "Bank Circular", "citation": "Article 33",
                             "text": text, "vector": vector, "concepts": concepts}]
        named = rag.retrieve(corpus, "When must a personal data breach be reported under GDPR?")
        self.assertEqual({e["kind"] for e in named}, {"control"})
        self.assertIn("document_clause", {e["kind"] for e in rag.retrieve(corpus, "When must a personal data breach be reported?")})
        self.assertIn("document_clause", {e["kind"] for e in rag.retrieve(
            corpus, "What do GDPR and the Bank Circular say about reporting a personal data breach?")})

    def test_the_model_can_only_cite_what_it_was_shown(self):
        _, calls = self.ask("How long must audit logs be retained under PCI DSS?")
        claim = calls[0]["schema"]["properties"]["claims"]
        self.assertEqual(claim["items"]["properties"]["citations"]["items"]["enum"], [e["evidence_id"] for e in calls[0]["evidence"]])
        self.assertEqual((claim["maxItems"], calls[0]["max_tokens"]), (rag.MAX_CLAIMS, rag.MAX_OUTPUT_TOKENS))


class ClaimCheckTest(unittest.TestCase):
    """Mistakes a real 1.5B model made. Each one has to be removed, and a faithful sentence has to stay."""

    def evidence(self, *keys):
        shown = []
        for key in keys:
            control = CORPUS.controls[key]
            shown.append({"evidence_id": f"control:{key}", "kind": "control", "reference": key,
                          "citation": f"{CORPUS.frameworks[control['framework_id']]['name']} {control['ref']}",
                          "text": f"{control['title']}: {control['summary']}"})
        return shown

    def test_faithful_sentence_is_kept(self):
        shown = self.evidence("ISO27001:A.5.34", "PDPL:Art.7")
        for item in shown:
            self.assertIsNone(rag.contradiction(item["text"], [item], "What applies?", shown))

    def test_another_article_is_not_credited(self):
        shown = self.evidence("GDPR:Art.33")
        self.assertIn("Art.34", rag.contradiction("Article 34 requires notification of the authority within 72 hours.", shown, "?", shown))

    def test_words_of_another_framework_are_not_borrowed(self):
        shown = self.evidence("ISO27001:A.5.34", "PDPL:Art.14")
        problem = rag.contradiction("Protect PII and transfer data abroad with a licence from the Centre.", shown[:1], "?", shown)
        self.assertIn("another framework", problem)

    def test_a_ban_that_is_not_in_the_source_is_removed(self):
        shown = self.evidence("ISO27001:A.8.13")
        self.assertIn("prohibition", rag.contradiction("Backup copies are never allowed outside the site.", shown, "?", shown))

    def test_unrelated_text_with_a_valid_citation_is_removed(self):
        shown = self.evidence("ISO27001:A.8.13")
        self.assertIn("does not contain", rag.contradiction(
            "Employees attend yearly football tournaments sponsored by management.", shown, "?", shown))


class KnowledgeBaseTest(unittest.TestCase):
    def test_key_points_name_their_source_and_check_date(self):
        detailed = [c for c in CORPUS.controls.values() if c.get("key_points")]
        self.assertGreaterEqual(len(detailed), 10)
        for control in detailed:
            with self.subTest(control["ref"]):
                self.assertTrue(control["key_points_source"].startswith("https://"), control["key_points_source"])
                self.assertRegex(control["key_points_checked"], r"^\d{4}-\d\d-\d\d$")
                self.assertTrue(all(isinstance(p, str) and len(p) < 400 for p in control["key_points"]))

    def test_iso_guidance_is_not_presented_as_the_standard(self):
        points = CORPUS.controls["ISO27001:A.5.34"]["key_points"]
        self.assertIn("not from the text of the standard", " ".join(points))

    def test_pdpl_answers_keep_the_legal_warning(self):
        with mock.patch.object(llm, "configured", lambda: False):
            answer = rag.answer(CORPUS, "What does Article 7 of the PDPL require?")
        self.assertIn("verification by a lawyer", answer["notice"])


if __name__ == "__main__":
    unittest.main()
