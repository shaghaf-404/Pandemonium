"""Duties, prohibitions and permissions read from regulatory text (SRS M08-02, M08-03, M09-02, E03-01)."""

import json
import sqlite3
import sys
import time
import unittest
from contextlib import closing
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import ingest  # noqa: E402
from obligations import analyse, describe_obligation, extract_obligations, segments  # noqa: E402
from standards_engine import Corpus, compare_obligations, detect_conflicts, map_document  # noqa: E402
from test_server import GrcFixture  # noqa: E402

NATIONAL = "national territory"


def only(text):
    found = extract_obligations(text)
    assert len(found) == 1, (text, found)
    return found[0]


class PolarityTest(unittest.TestCase):
    """The twelve reference sentences, then the wordings around them."""

    def test_localisation_and_its_opposite_are_different_duties(self):
        keep, ban = only("Personal data must be stored in Egypt."), only("Personal data must not be stored in Egypt.")
        self.assertEqual((keep["type"], keep["jurisdictions"], keep["scope"]), ("data_localization", ["Egypt"], ["personal_data"]))
        self.assertEqual((ban["type"], ban["jurisdictions"]), ("storage_location_prohibited", ["Egypt"]))
        self.assertEqual(describe_obligation(keep), "Store personal data in Egypt.")
        self.assertEqual(describe_obligation(ban), "Do not store personal data in Egypt.")

    def test_every_wording_of_a_storage_ban(self):
        for text in ("Storage of personal data in Egypt is prohibited.", "It is prohibited to store personal data in Egypt.",
                     "No personal data shall be stored in Egypt.", "Personal data cannot be hosted in Egypt.",
                     "Operators shall ensure that personal data is not stored in Egypt.", "Personal data may not be kept in Egypt.",
                     "Personal data must be stored outside Egypt."):
            with self.subTest(text=text):
                self.assertEqual((only(text)["type"], only(text)["jurisdictions"]), ("storage_location_prohibited", ["Egypt"]))

    def test_banning_storage_elsewhere_is_localisation(self):
        for text in ("Personal data must not be stored outside Egypt.", "Personal data may only be stored in Egypt.",
                     "Personal data must not be stored anywhere other than Egypt."):
            with self.subTest(text=text):
                self.assertEqual((only(text)["type"], only(text)["exclusive"]), ("data_localization", True))
                self.assertEqual(describe_obligation(only(text)), "Store personal data only in Egypt.")

    def test_transfer_ban_is_not_softened_and_a_licence_is_not_hardened(self):
        ban = only("Personal data shall not be transferred outside Egypt.")
        self.assertEqual((ban["type"], ban["modality"], ban["jurisdictions"]), ("transfer_restricted", "prohibition", ["Egypt"]))
        self.assertEqual(describe_obligation(ban), "Do not transfer personal data outside Egypt.")
        gated = only("Personal data shall not be transferred abroad without a licence from the Centre.")
        self.assertEqual((gated["modality"], gated["exceptions"]), ("restriction", ["without a licence from the Centre"]))
        self.assertIn("only through an approved mechanism", describe_obligation(gated))

    def test_permissions_and_exemptions_create_no_duty(self):
        for text, modality in (("Personal data may be stored in Egypt.", "permission"),
                               ("Operators are not required to store personal data in Egypt.", "exemption"),
                               ("Audit logs need not be retained for at least 2 years.", "exemption"),
                               ("Personal data may be erased on request.", "permission")):
            with self.subTest(text=text):
                statement, = analyse(text)
                self.assertEqual((statement["modality"], statement["obligations"]), (modality, []))

    def test_place_names(self):
        self.assertEqual(only("Personal data must remain within the European Union.")["jurisdictions"], ["European Union"])
        self.assertEqual(only("Personal data must be stored in Egypt or the European Union.")["jurisdictions"],
                         ["Egypt", "European Union"])

    def test_retention_and_early_deletion(self):
        for text in ("Patient records must be retained for ten years.", "Patient records must not be deleted before ten years.",
                     "Patient records must not be deleted within 10 years.", "Patient records must be kept until 10 years after discharge."):
            with self.subTest(text=text):
                self.assertEqual((only(text)["type"], only(text)["days"]), ("retention_min_days", 3650))
        for text in ("Personal data must not be kept for longer than 30 days.", "Personal data must be erased within thirty days.",
                     "Retention of personal data shall not exceed 30 days."):
            with self.subTest(text=text):
                self.assertEqual((only(text)["type"], only(text)["days"]), ("retention_max_days", 30))

    def test_erasure_and_the_legal_hold(self):
        erase = only("Personal data must be erased when consent is withdrawn.")
        self.assertEqual((erase["type"], erase["conditions"]), ("erase_on_request", ["when consent is withdrawn"]))
        hold = only("Personal data must not be erased when a legal retention obligation applies.")
        self.assertEqual((hold["type"], hold["conditions"]), ("erasure_prohibited", ["when a legal retention obligation applies"]))
        self.assertTrue(describe_obligation(hold).startswith("Do not erase personal data (condition:"))

    def test_conditional_transfer_keeps_its_condition_and_is_flagged(self):
        statement, = analyse("Data may be transferred only with documented authorization.")
        self.assertEqual(statement["modality"], "restriction")
        self.assertEqual(statement["obligations"][0]["conditions"], ["with documented authorization"])
        self.assertTrue(any("cross-border" in flag for flag in statement["review_flags"]))
        self.assertNotIn("abroad", describe_obligation(statement["obligations"][0]))

    def test_local_storage_keeps_its_exception_and_names_no_country(self):
        statement, = analyse("Data must be stored locally unless an approved exception applies.")
        duty = statement["obligations"][0]
        self.assertEqual((duty["type"], duty["jurisdictions"], duty["exceptions"]),
                         ("data_localization", [NATIONAL], ["unless an approved exception applies"]))
        self.assertIn("The country is not named", statement["review_flags"])
        self.assertIn("exception: unless an approved exception applies", describe_obligation(duty))

    def test_unclear_wording_is_flagged_instead_of_decided(self):
        for text in ("Storing personal data in Egypt is not prohibited.", "Personal data must not be stored only in Egypt.",
                     "Personal data must not be retained for 10 years."):
            with self.subTest(text=text):
                statement, = analyse(text)
                self.assertEqual(statement["obligations"], [])
                self.assertTrue(statement["review_flags"])

    def test_each_modal_verb_governs_its_own_part(self):
        parts = analyse("Personal data must be stored in Egypt but must not be transferred abroad.")
        self.assertEqual([p["modality"] for p in parts], ["requirement", "prohibition"])
        self.assertEqual([p["obligations"][0]["type"] for p in parts], ["data_localization", "transfer_restricted"])
        listed = analyse("The operator must not: (a) store personal data in Egypt; (b) transfer personal data abroad.")
        self.assertEqual([p["obligations"][0].get("modality", p["obligations"][0]["type"]) for p in listed],
                         ["storage_location_prohibited", "prohibition"])

    def test_authority_and_affected_people_are_separate_recipients(self):
        first, second = extract_obligations("The controller shall notify the supervisory authority within 72 hours and inform the "
                                            "affected individuals within 3 days.")
        self.assertEqual((first["audience"], second["audience"]), ("supervisory authority", "data_subjects"))

    def test_recommendation_is_not_drafted_as_mandatory(self):
        self.assertTrue(describe_obligation(only("Personal data should be stored in Egypt.")).startswith("Recommended, not mandatory"))

    def test_original_sentence_is_kept_as_evidence(self):
        text = "Storage of Personal Data in Egypt is PROHIBITED."
        self.assertEqual(analyse(text)[0]["text"], text)


def clash(first, second):
    """What the engine reports for one clause of each of two documents."""
    found = detect_conflicts(Corpus(), [({"source": "A", "clause_id": "1"}, extract_obligations(first)),
                                        ({"source": "B", "clause_id": "1"}, extract_obligations(second))])
    return [(c["kind"], c["category"]) for c in found]


class OpposingDutiesTest(unittest.TestCase):
    def test_storage_required_and_banned_in_the_same_place(self):
        self.assertEqual(clash("Personal data must be stored in Egypt.", "Personal data must not be stored in Egypt."),
                         [("conflict", "genuine_conflict")])
        self.assertEqual(clash("Personal data must be stored in Germany.",
                               "Personal data must not be stored in the European Union."), [("conflict", "genuine_conflict")])

    def test_no_conflict_when_another_place_is_allowed_or_nothing_is_required(self):
        for first, second in (("Personal data must be stored in Egypt.", "Personal data must not be stored in Germany."),
                              ("Personal data must be stored in Egypt or Germany.", "Personal data must not be stored in Egypt."),
                              ("Personal data may be stored in Egypt.", "Personal data must not be stored in Egypt."),
                              ("Personal data must be stored in Egypt.", "Personal data must not be stored outside Egypt.")):
            with self.subTest(first=first, second=second):
                self.assertEqual(clash(first, second), [])

    def test_two_places_conflict_only_when_both_are_exclusive(self):
        self.assertEqual(clash("Personal data must be stored in Egypt.", "Personal data must be stored in Germany."),
                         [("tension", "regulatory_tension")])
        self.assertEqual(clash("Personal data must be stored only in Egypt.", "Personal data must be stored only in Germany."),
                         [("conflict", "genuine_conflict")])

    def test_unnamed_country_is_missing_evidence(self):
        self.assertEqual(clash("Personal data must be stored locally.", "Personal data must not be stored in Egypt."),
                         [("missing_evidence", "missing_evidence")])

    def test_conditions_and_exceptions_turn_a_conflict_into_a_tension(self):
        self.assertEqual(clash("Personal data must be stored in Egypt unless an approved exception applies.",
                               "Personal data must not be stored in Egypt."), [("tension", "regulatory_tension")])
        self.assertEqual(clash("Personal data must be erased when consent is withdrawn.",
                               "Personal data must not be erased when a legal retention obligation applies."),
                         [("tension", "regulatory_tension")])
        self.assertEqual(clash("Personal data must be erased within 30 days.", "Personal data must not be erased."),
                         [("conflict", "genuine_conflict")])

    def test_residency_and_portability_is_a_tension_not_a_contradiction(self):
        found = detect_conflicts(Corpus(), [({"source": "A", "clause_id": "1"}, extract_obligations("Personal data must be stored in Egypt.")),
                                            ({"framework_id": "GDPR", "control_id": "GDPR:Art.20"},
                                             [{"type": "portability_right", "scope": ["personal_data"]}])])
        self.assertEqual([c["kind"] for c in found], ["tension"])
        self.assertIn("not a contradiction by itself", found[0]["explanation"])
        self.assertFalse(found[0]["verified_legal_conflict"])

    def test_same_duty_for_different_places_is_only_a_partial_match(self):
        hint, notes = compare_obligations(extract_obligations("Personal data must be stored in Egypt."),
                                          extract_obligations("Personal data must be stored in Germany."))
        self.assertEqual(hint, "partial")
        self.assertIn("not for the same place", notes[0])


class PolicyFromRegulationTest(GrcFixture):
    CLAUSES = ("Article 1. Personal data must not be stored in Egypt.\n\nArticle 2. Personal data may be archived in Germany.\n\n"
               "Article 3. Data must be stored locally unless an approved exception applies.\n\n"
               "Article 4. Personal data must not be erased when a legal retention obligation applies.")

    def draft(self, text, **extra):
        status, report = self.call("/api/v1/compliance/map", {"source": "Synthetic Storage Rule", "text": text, "synthetic": True})
        self.assertEqual(status, 201)
        status, policy = self.call("/api/v1/policies/generate", {"topic": "data_protection", "sources": ["Synthetic Storage Rule"], **extra})
        self.assertEqual(status, 200)
        rows = [r for r in policy["hierarchy"][1]["requirements"] if r["traces_to"][0].startswith("doc:")]
        return report, policy, {r["citation"].split(", ")[1].split(" (")[0]: r for r in rows}

    def test_policy_follows_the_direction_of_the_clause(self):
        report, policy, rows = self.draft(self.CLAUSES)
        self.assertEqual(rows["Article 1"]["text"], "Do not store personal data in Egypt.")
        self.assertEqual(rows["Article 1"]["evidence"], "Personal data must not be stored in Egypt.")
        self.assertNotIn("Article 2", rows)       # a permission is not drafted as a requirement
        self.assertNotIn("Germany", json.dumps(policy))
        self.assertTrue(rows["Article 3"]["review_flags"])
        self.assertTrue(rows["Article 4"]["text"].startswith("Do not erase"))
        self.assertNotIn("Store personal data in Egypt.", json.dumps(policy))
        self.assertEqual(policy["document_control"]["approval"]["status"], "pending")
        first = report["requirements"][0]
        self.assertEqual((first["statements"][0]["modality"], first["clause"]["text"]),
                         ("prohibition", "Article 1. Personal data must not be stored in Egypt."))
        self.assertGreaterEqual(report["summary"]["needs_interpretation"], 1)

    def test_opposed_regulations_reach_the_policy_as_open_conflicts(self):
        self.call("/api/v1/compliance/map", {"source": "Second Rule", "text": "Article 9. Personal data must be stored in Egypt."})
        _, policy, _ = self.draft(self.CLAUSES)
        _, both = self.call("/api/v1/policies/generate", {"topic": "data_protection",
                                                          "sources": ["Synthetic Storage Rule", "Second Rule"]})
        self.assertNotIn("genuine_conflict", {c["category"] for c in policy["open_conflicts"]})
        self.assertIn("genuine_conflict", {c["category"] for c in both["open_conflicts"]})

    def test_policy_without_documents_is_unchanged_and_unknown_sources_are_refused(self):
        policy = self.call("/api/v1/policies/generate", {"topic": "data_protection"})[1]
        self.assertTrue(all(not t.startswith("doc:") for r in policy["hierarchy"][1]["requirements"] for t in r["traces_to"]))
        self.assertEqual(self.call("/api/v1/policies/generate", {"topic": "data_protection", "sources": ["Nothing"]})[0], 422)

    def test_report_made_with_older_rules_is_kept_and_mapped_again(self):
        body = {"source": "Synthetic Storage Rule", "text": self.CLAUSES}
        first = self.call("/api/v1/compliance/map", body)[1]
        self.assertIn("duplicate", self.call("/api/v1/compliance/map", body)[1])
        old = {**first, "report_id": "map-old", "engine": {k: v for k, v in first["engine"].items() if k != "obligation_rules"}}
        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute("UPDATE compliance_reports SET report_id = 'map-old', payload = ?", (json.dumps(old),))
            db.execute("UPDATE documents SET report_id = 'map-old'")
        again = self.call("/api/v1/compliance/map", body)[1]
        self.assertNotIn("duplicate", again)
        self.assertEqual({r["report_id"] for r in self.call("/api/v1/compliance/reports")[1]}, {"map-old", first["report_id"]})


class LongClauseTest(GrcFixture):
    """A clause with many separators must not keep the server busy (reported on pull request 60)."""

    def test_many_separators_are_read_in_linear_time(self):
        for unit in ("x; ", "a and b; ", "; and ", "data must be kept; ", "x;", ";", "a;b-", "' ;", "x;must;", "a" * 50 + ";"):
            with self.subTest(unit):
                started = time.process_time()       # 20,000 characters of "x; " took over nine seconds
                segments((unit * 20000)[:20000])
                self.assertLess(time.process_time() - started, 1)

    def test_a_long_list_still_belongs_to_its_verb(self):
        items = "; ".join(f"record type {n}" for n in range(60))
        self.assertEqual(segments(f"{items} must be kept; and logs must not be deleted"),
                         [f"{items} must be kept", "logs must not be deleted"])
        self.assertEqual(segments("Personal data; and logs must be kept"), ["Personal data; and logs must be kept"])

    def test_punctuation_does_not_change_the_split(self):
        for text, parts in {
            "data;logs;copies must be kept;logs must not be deleted": ["data;logs;copies must be kept", "logs must not be deleted"],
            "(a) no data; is kept there": ["(a) no data; is kept there"],
            "; no data in this file is kept; logs must be kept": ["; no data in this file is kept", "logs must be kept"],
        }.items():
            with self.subTest(text):
                self.assertEqual(segments(text), parts)

    def test_the_work_for_one_document_is_limited(self):
        """Every pair of duties is compared, so a document full of duties is stopped and nothing is stored."""
        clauses = [{"clause_id": f"c{n}", "text": f"Personal data must be kept for {n + 1} days and deleted within {n + 2} days."}
                   for n in range(400)]
        with mock.patch.dict(ingest.LIMITS, {"analysis_cpu_sec": 0.5}):
            started = time.process_time()
            status, reply = self.call("/api/v1/compliance/map", {"source": "s", "clauses": clauses})
            self.assertLess(time.process_time() - started, 3)
        self.assertEqual((status, reply["code"]), (422, "too_complex"))
        self.assertEqual(self.call("/api/v1/compliance/reports")[1], [])
        self.assertEqual(self.call("/api/v1/compliance/map", {"source": "s", "clauses": clauses[:20]})[0], 201)

    def test_the_length_of_a_clause_is_limited(self):
        def send(text):
            return self.call("/api/v1/compliance/map", {"source": "s", "clauses": [{"clause_id": "c1", "text": text}]})
        text = "Personal data must be kept for thirty days. "
        self.assertEqual(send(text)[0], 201)
        for long in (text * 100, text + " " * 5000):
            status, reply = send(long)
            self.assertEqual(status, 422)
            self.assertIn("4000 characters", reply["error"])


if __name__ == "__main__":
    unittest.main()
