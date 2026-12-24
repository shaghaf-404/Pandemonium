"""Arabic text normalization for regulatory documents (SRS M08-02).

Two levels, so the original wording is never lost:

* ``repair()`` fixes extraction artifacts and keeps the wording: presentation
  forms and ligatures, bidi and zero-width controls, tatweel, Arabic-Indic and
  Persian digits, missing spaces around digits, and punctuation that a PDF
  extractor moved between a number and its time unit ("48. ساعة").
* ``matching()`` is used only to find obligations: it also drops diacritics,
  folds alef/yaa/taa-marbuta variants and turns dual, singular and written
  numbers into digits ("ثمان وأربعين ساعة" -> "48 ساعه"). It is never shown.

Decimal separators are kept ("2.5 سنة" stays 2.5); thousands separators are removed.
"""

import re
import unicodedata

DIGITS = str.maketrans("٠١٢٣٤٥٦٧٨٩۰۱۲۳۴۵۶۷۸۹", "01234567890123456789")
CONTROLS = re.compile("[\u200b-\u200f\u202a-\u202e\u2066-\u2069\u061c\ufeff]")
DIACRITICS = re.compile("[\u0610-\u061a\u064b-\u065f\u0670\u06d6-\u06ed]")
PRESENTATION = re.compile("[\ufb00-\ufb06\ufb50-\ufdff\ufe70-\ufefc]+")   # Arabic and Latin ligatures
FOLD = str.maketrans("أإآٱىةک\u06cc", "ااااي\u0647كي")
LETTER = "\u0621-\u064a\u066e-\u06d3"


def fold(text):
    return text.translate(FOLD)


# Folded spellings. Each unit: (english name, days per unit; 0 for hours).
UNITS = {fold(word): value for words, value in (
    ("ساعة ساعات", ("hour", 0)),
    ("يوم يوما أيام", ("day", 1)),
    ("أسبوع أسبوعا أسابيع", ("week", 7)),
    ("شهر شهرا أشهر شهور", ("month", 30)),
    ("سنة سنوات سنين عام عاما أعوام", ("year", 365)),
) for word in words.split()}
UNIT = "(?:" + "|".join(sorted(UNITS, key=len, reverse=True)) + ")"
# The same words as they appear before folding, for repairing displayed text.
UNIT_ANY = ("(?:ساعة|ساعه|ساعات|يوما|يوم|أيام|ايام|أسبوعا|أسبوع|اسبوع|أسابيع|اسابيع|شهرا|شهر|أشهر|اشهر|شهور|"
            "سنوات|سنين|سنة|سنه|عاما|عام|أعوام|اعوام)")
STRAY = r"[.,:;،؛·•\-–—_|/\\]+"


def repair(text):
    text = PRESENTATION.sub(lambda m: unicodedata.normalize("NFKC", m[0]), text)
    text = unicodedata.normalize("NFC", CONTROLS.sub("", text))
    text = text.translate(DIGITS).replace("\u0640", "").replace("\u00a0", " ")
    text = text.replace("\u066b", ".").replace("\u066c", "")          # Arabic decimal / thousands separators
    text = re.sub(rf"([{LETTER}])(\d)", r"\1 \2", text)              # "عن2" -> "عن 2"
    text = re.sub(rf"(\d)([{LETTER}])", r"\1 \2", text)
    # "48. ساعة" -> "48 ساعة". Only before a time unit, so "2.5" and "البند 5.2" are untouched.
    return re.sub(rf"(\d)[ \t]*{STRAY}[ \t]*(?={UNIT_ANY}(?![{LETTER}]))", r"\1 ", text)


def clean(text):
    """repair() without diacritics: for keyword searches."""
    return DIACRITICS.sub("", repair(text))


ONES = {fold(word): value for words, value in (
    ("واحد واحدة إحدى", 1), ("اثنين اثنتين اثنان اثنتان اثني اثنا", 2), ("ثلاث ثلاثة", 3), ("أربع أربعة", 4),
    ("خمس خمسة", 5), ("ست ستة", 6), ("سبع سبعة", 7), ("ثمان ثماني ثمانية", 8), ("تسع تسعة", 9), ("عشر عشرة", 10),
) for word in words.split()}
TENS = {fold(word): value for words, value in (
    ("عشرين عشرون", 20), ("ثلاثين ثلاثون", 30), ("أربعين أربعون", 40), ("خمسين خمسون", 50), ("ستين ستون", 60),
    ("سبعين سبعون", 70), ("ثمانين ثمانون", 80), ("تسعين تسعون", 90), ("مائة مئة", 100),
) for word in words.split()}
DUALS = {fold(word): fold(unit) for words, unit in (
    ("ساعتين ساعتان", "ساعة"), ("يومين يومان", "يوم"), ("أسبوعين أسبوعان", "أسبوع"),
    ("شهرين شهران", "شهر"), ("سنتين سنتان عامين عامان", "سنة"),
) for word in words.split()}


def alternation(words):
    return "(?:" + "|".join(sorted(words, key=len, reverse=True)) + ")"


START = rf"(?<![{LETTER}])"
END = rf"(?![{LETTER}])"
TEEN = fold("عشر|عشرة")
NUMBER_WORDS = re.compile(
    START + rf"(?:(?P<teen>{alternation(ONES)}) (?P<ten>{TEEN})"
    rf"|(?P<hundred>{alternation([fold('مائة'), fold('مئة')])}) و ?(?P<extra>{alternation(TENS)}|{alternation(ONES)})"
    rf"|(?P<one>{alternation(ONES)}) و ?(?P<tens>{alternation(TENS)})"
    rf"|(?P<single>{alternation(list(TENS) + list(ONES))}))"
    rf"(?= (?:{UNIT}){END})")
TRIGGER = fold(r"(?:خلال|عن|على|أقصاه|أقصاها|تتجاوز|يتجاوز|أقصى|لمدة|مدة|مهلة)")


def number_value(match):
    if match["teen"]:
        return ONES[match["teen"]] + 10
    if match["hundred"]:
        return 100 + TENS.get(match["extra"], ONES.get(match["extra"], 0))
    if match["one"]:
        return ONES[match["one"]] + TENS[match["tens"]]
    return TENS.get(match["single"], ONES.get(match["single"]))


def matching(text):
    text = " ".join(fold(clean(text)).split())
    # A number that bidi reordering left after its unit: "خلال ساعة 48" -> "خلال 48 ساعة".
    text = re.sub(rf"({TRIGGER}) ({UNIT}) (\d+(?:\.\d+)?){END}(?! ?{UNIT})", r"\1 \3 \2", text)
    text = re.sub(rf"({TRIGGER}) ?{STRAY} ?(?=\d)", r"\1 ", text)    # "خلال . 48"
    text = NUMBER_WORDS.sub(lambda m: str(number_value(m)), text)
    text = re.sub(START + rf"({alternation(DUALS)}){END}", lambda m: f"2 {DUALS[m[1]]}", text)
    one = fold("واحد|واحدة")
    text = re.sub(START + rf"({UNIT}) (?:{one}){END}", r"1 \1", text)   # "سنة واحدة" -> "1 سنة"
    return re.sub(rf"({TRIGGER}) ({UNIT}){END}", r"\1 1 \2", text)     # "خلال شهر" -> "خلال 1 شهر"


def pattern(expression):
    """Compile a pattern written in normal Arabic spelling against matching() output."""
    return re.compile(fold(expression))


MINIMUM = r"(?:لا تقل (?:مدته |مدتها )?عن|لا يقل (?:مدته |مدتها )?عن|على الأقل|بحد أدنى|مدة أدناها|كحد أدنى)"
MAXIMUM = (r"(?:لا تزيد (?:عن|على)|لا يزيد (?:عن|على)|لا تتجاوز|لا يتجاوز|بما لا يجاوز|بحد أقصى|كحد أقصى|"
           r"مدة أقصاها|موعد أقصاه)")
DEADLINE = (r"(?:خلال|في غضون|في موعد أقصاه|في مدة|في مهلة|بحد أقصى)(?: مدة| فترة| مهلة)?"
            r"(?: (?:لا تتجاوز|لا تزيد (?:عن|على)|أقصاها))?|" + MAXIMUM)
AMOUNT = r" ?(\d+(?:\.\d+)?) (" + UNIT + ")" + END
ACTIONS = {name: pattern(expression) for name, expression in (
    ("notify", r"إخطار|إبلاغ|إعلام|يخطر|تخطر|يبلغ|تبلغ"),
    ("access", r"طلب (?:الاطلاع|الوصول)|طلبات (?:الاطلاع|الوصول)|حق (?:الاطلاع|الوصول)"),
    ("delete", r"حذف|محو|إتلاف|يمحى|تحذف|يحذف"),
    ("retain", r"الاحتفاظ|يحتفظ|تحتفظ|حفظ"),
)}
PARTIES = ("المتحكم", "المعالج", "مسؤول حماية البيانات", "مقدم الخدمة", "المؤسسة", "الشركة", "المنشأة", "الجهة")
CLAUSE_END = r"(?=[،.؛]|$)"
CONDITION = pattern(r"(?<![ء-ي])(?:إذا|في حال(?:ة)?|متى|شريطة|بشرط) [^،.؛]+?" + CLAUSE_END)
EXCEPTION = pattern(r"(?<![ء-ي])(?:ما لم|إلا إذا|باستثناء|فيما عدا|ويستثنى|إلا في) [^،.؛]+?" + CLAUSE_END)


def action_before(text, position):
    """The obligation verb closest before a number (or the first after it)."""
    hits = [(m.start(), name) for name, expression in ACTIONS.items() for m in expression.finditer(text)]
    before = [h for h in hits if h[0] < position]
    return (max(before) if before else min(hits))[1] if hits else None


def qualifiers(original):
    """Responsible party, condition and exception, quoted in the document's own spelling."""
    text = " ".join(clean(original).split())
    folded = fold(text)                     # one-to-one folding, so offsets match ``text``
    found = {}
    parties = sorted((folded.find(fold(p)), p) for p in PARTIES if fold(p) in folded)
    if parties:
        found["responsible_party"] = parties[0][1]
    for key, expression in (("condition", CONDITION), ("exception", EXCEPTION)):
        match = expression.search(folded)
        if match:
            found[key] = text[match.start():match.end()].strip()
    return found


def amount(number, unit):
    value = float(number) * (UNITS[unit][1] or 1)
    return int(value) if value.is_integer() else value


def obligations(original, scope):
    text = matching(original)
    found = []
    for kind, expression in (("min", pattern(MINIMUM + AMOUNT)), ("max", pattern("(?:" + DEADLINE + ")" + AMOUNT))):
        for match in expression.finditer(text):
            number, unit = match[1], match[2]
            action = action_before(text, match.start())
            days = UNITS[unit][1]
            if action == "notify" and kind == "max":
                item = {"type": "notify_within_hours", "hours": amount(number, unit) * (24 if days else 1),
                        "scope": scope}
                if fold("المركز") in text:
                    item["audience"] = "PDPC"
            elif action == "access" and kind == "max" and days:
                item = {"type": "access_request_within_days", "days": amount(number, unit), "scope": scope}
            elif action == "retain" and days:
                item = {"type": f"retention_{kind}_days", "days": amount(number, unit), "scope": scope}
            elif action == "delete" and kind == "max" and days:
                item = {"type": "retention_max_days", "days": amount(number, unit), "scope": scope}
            else:
                continue
            found.append(item)
    if ACTIONS["delete"].search(text) and pattern(r"بناء على طلب|عند طلب").search(text):
        found.append({"type": "erase_on_request", "scope": scope})
    if pattern(r"نقل البيانات").search(text) and pattern(r"خارج|دولة أجنبية").search(text) \
            and pattern(r"ترخيص|تصريح|لا يجوز|يحظر").search(text):
        found.append({"type": "transfer_restricted", "scope": scope})
    extra = qualifiers(original)
    return [{**item, **extra} for item in found]
