"""Regression tests for Arabic extraction (SRS M08-02).

Bug: with pypdf 6.21.4 the text layer read "لا تقل عن2. سنوات" and no obligation
was found. A second case: PDFs printed by Chrome came out in visual word order
with every pypdf version.
"""

import base64
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import arabic  # noqa: E402
import ingest  # noqa: E402
from standards_engine import extract_obligations  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures"

RETAIN = "يجب على المتحكم الاحتفاظ بسجلات التدقيق "
NOTIFY = "يلتزم المتحكم بإخطار المركز "
ERASE = "يجب حذف البيانات الشخصية "


def found(text):
    return [(o["type"], o.get("days", o.get("hours"))) for o in extract_obligations(text)]


class ArabicObligationTest(unittest.TestCase):
    def check(self, prefix, variants, expected):
        for text in variants:
            with self.subTest(text=text):
                self.assertEqual(found(prefix + text), expected)

    def test_retention_two_years_in_many_spellings(self):
        self.check(RETAIN, [
            "لمدة لا تقل عن2. سنوات", "لمدة لا تقل عن 2 سنوات.", "لمدة لا تقل عن ٢ سنوات", "لمدة لا تقل عن ۲ سنوات",
            "لمدة لا تقل عن 2، سنوات", "لمدة لا تقل عن 2 - سنوات", "لمدة لا تقل عن2سنوات", "لمدة لا تقل عن سنتين",
            "لمدة لا تقل عن عامين", "لمدة لا تَقِلُّ عن ٢ سَنَوات", "لمدة لا تقـــل عن 2 سنـوات",
            "لمدة لا تقل\nعن 2\nسنوات", "\u202bلمدة لا تقل عن\u200f 2 سنوات\u202c", "لمدة لا تقل عن سنوات 2",
        ], [("retention_min_days", 730)])

    def test_notification_48_hours(self):
        self.check(NOTIFY, [
            "خلال48. ساعة", "خلال ٤٨ ساعة", "خلال . 48 ساعة", "خلال ثمان وأربعين ساعة", "خلال ثماني وأربعين ساعة",
            "خلال ساعة 48", "في مدة لا تتجاوز 48 ساعة", "في غضون 48 ساعة",
        ], [("notify_within_hours", 48)])

    def test_written_dual_and_singular_numbers(self):
        self.check(NOTIFY, ["خلال اثنتين وسبعين ساعة"], [("notify_within_hours", 72)])
        self.check(NOTIFY, ["خلال يومين"], [("notify_within_hours", 48)])
        self.check(ERASE, ["خلال30. يوما", "خلال ثلاثين يوماً", "خلال شهر", "خلال شهر واحد"], [("retention_max_days", 30)])
        self.check(RETAIN, ["لمدة لا تقل عن خمسة عشر عاما"], [("retention_min_days", 15 * 365)])
        self.check(RETAIN, ["لمدة لا تقل عن مائة وثمانين يوما"], [("retention_min_days", 180)])

    def test_decimals_and_clause_numbers_keep_their_meaning(self):
        self.assertEqual(found(RETAIN + "لمدة لا تقل عن 2.5 سنة"), [("retention_min_days", 912.5)])
        self.assertEqual(found(RETAIN + "لمدة لا تقل عن ٢٫٥ سنة"), [("retention_min_days", 912.5)])
        self.assertEqual(found(RETAIN + "وفق البند 5.2 لمدة لا تقل عن 3 سنوات"), [("retention_min_days", 1095)])
        self.assertIn("5.2", arabic.repair("وفق البند 5.2 من اللائحة"))

    def test_minimum_maximum_access_request_and_several_actions(self):
        self.assertEqual(found(RETAIN + "لمدة لا تقل عن سنتين ولا تزيد على خمس سنوات"),
                         [("retention_min_days", 730), ("retention_max_days", 1825)])
        self.assertEqual(found("يجب على الشركة الرد على طلب الاطلاع خلال 15 يوما"), [("access_request_within_days", 15)])
        self.assertEqual(found(NOTIFY + "خلال 72 ساعة ويجب حذف البيانات الشخصية خلال 10 أيام"),
                         [("notify_within_hours", 72), ("retention_max_days", 10)])

    def test_conditions_exceptions_and_responsible_party(self):
        item = extract_obligations("يلتزم المعالج بإخطار المتحكم خلال 24 ساعة إذا وقع خرق للبيانات، ما لم يكن مشفرا.")[0]
        self.assertEqual(item["responsible_party"], "المعالج")
        self.assertEqual(item["condition"], "إذا وقع خرق للبيانات")
        self.assertEqual(item["exception"], "ما لم يكن مشفرا")

    def test_original_text_is_preserved(self):
        raw = "المادة (1)\nيجب على المتحكم الاحتفاظ بسجلات التدقيق لمدة لا تقل عن٢. سنوات"
        clause = ingest.ingest({"source": "s", "text": raw})["clauses"][-1]
        self.assertIn("عن 2 سنوات", clause["text"])
        self.assertIn("عن٢. سنوات", clause["original_text"])


class ArabicPdfLayoutTest(unittest.TestCase):
    """PDFs printed by Chromium: a different producer from the reportlab fixture."""

    def obligations(self, name):
        data = base64.b64encode((FIXTURES / name).read_bytes()).decode()
        clauses = ingest.ingest({"source": name, "pdf_base64": data})["clauses"]
        return clauses, {(c["article"], o["type"], o.get("days", o.get("hours")))
                         for c in clauses for o in extract_obligations(c["text"])}

    def test_arabic_indic_digits(self):
        clauses, result = self.obligations("synthetic_arabic_indic_digits.pdf")
        self.assertTrue({("المادة 1", "retention_min_days", 730), ("المادة 2", "notify_within_hours", 72),
                         ("المادة 3", "retention_max_days", 30)} <= result, result)
        self.assertIn("الاحتفاظ", " ".join(c["text"] for c in clauses))

    def test_wrapped_lines_and_written_numbers(self):
        _, result = self.obligations("synthetic_arabic_wrapped_words.pdf")
        self.assertTrue({("المادة 1", "retention_min_days", 1825), ("المادة 1", "retention_max_days", 2555),
                         ("المادة 2", "notify_within_hours", 48),
                         ("المادة 3", "access_request_within_days", 30)} <= result, result)

    def test_mixed_arabic_and_english(self):
        _, result = self.obligations("synthetic_arabic_mixed_language.pdf")
        self.assertTrue({("المادة 1", "retention_min_days", 730),
                         ("المادة 2", "notify_within_hours", 48)} <= result, result)


if __name__ == "__main__":
    unittest.main()
