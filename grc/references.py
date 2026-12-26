"""Framework names and exact control or article references in a question (SRS M08-02, E06-01).

``ISO 27001``, ``ISO/IEC 27001:2022``, ``Annex A.5.34``, ``A.5.34`` and ``control 5.34`` name the same record, and
``GDPR Article 33``, ``Art. 33(1)`` and ``Articles 33 and 34`` name articles. ``parse`` finds these mentions and says for
each one whether the catalogue holds it, whether it is a real reference that the catalogue does not hold, or
whether the framework has no such reference at all. Only references are matched here, never answers.
"""

import re

# How a text names a framework. The version is part of the name, so "v4.0.1" or "2016/679" is never read as a reference.
# Questions come from anyone, so separators are one character class: several optional spaces in a row would let a long run
# of spaces be split in countless ways and block the server.
NAMES = {
    "GDPR": r"(?:\b(?:EU|UK)\s+)?\bGDPR\b|\b(?:EU\s+)?general data protection regulation\b(?:\s*\((?:GDPR|EU)\))?(?:\s*2016/679)?|"
            r"\bregulation\s+\(EU\)\s*(?:no\.?\s*)?2016/679\b",
    "ISO27001": r"(?:\bISO[\s/:-]*(?:IEC[\s/:-]*)?|\b)27001\b(?:\s*[:-]\s*20\d\d)?",
    "ISO42001": r"(?:\bISO[\s/:-]*(?:IEC[\s/:-]*)?|\b)42001\b(?:\s*[:-]\s*20\d\d)?",
    "NIST80053": r"(?:\bNIST\s*)?(?:\bSP\s*)?\b800-53\b(?:\s*,?\s*rev(?:ision)?\.?\s*\d)?",
    "NIST80030": r"(?:\bNIST\s*)?(?:\bSP\s*)?\b800-30\b(?:\s*,?\s*rev(?:ision)?\.?\s*\d)?",
    "PCIDSS": r"\bPCI(?:[\s-]*DSS)?\b(?:\s*,?\s*(?:v|version\s*)\.?\s*\d(?:\.\d)*)?",
    "PDPL": r"\b(?:egypt(?:ian|'s)?\s+)?(?:PDPL\b|personal data protection law\b)(?:\s*\(PDPL\))?|"
            r"\blaw\s+(?:no\.?\s*)?151(?:\s*/\s*|\s+of\s+)2020\b|\begypt(?:ian)?\b",
}
NAMES = {fid: re.compile(pattern, re.IGNORECASE) for fid, pattern in NAMES.items()}

# Numbering of the published texts, used only to tell a wrong reference from one that is missing here.
# GDPR has 99 articles. ISO/IEC 27001:2022 Annex A has 93 controls: A.5.1-37, A.6.1-8, A.7.1-14 and A.8.1-34.
GDPR_ARTICLES = 99
ANNEX_A = {5: 37, 6: 8, 7: 14, 8: 34}
CLAUSES = {4: 4, 5: 3, 6: 3, 7: 5, 8: 3, 9: 3, 10: 2}
NIST_FAMILIES = "AC|AT|AU|CA|CM|CP|IA|IR|MA|MP|PE|PL|PM|PS|PT|RA|SA|SC|SI|SR"
ARTICLE_LAWS = ("GDPR", "PDPL")

NUMBER = r"\d{1,4}(?:\s?\(\w{1,4}\))*"
ARTICLES = re.compile(rf"\b(?:articles?|arts?)\b\.?\s*({NUMBER}(?:\s*(?:,\s*and|,|and|or|&|to|-|–)\s*(?:(?:article|art)\b\.?\s*)?{NUMBER})*)",
                      re.IGNORECASE)
ANNEX = re.compile(r"\b[Aa](?:nnex|NNEX)\s+[Aa]\b[\s.]*(?:controls?\s+)?(?:[Aa]\s*\.?\s*)?(\d{1,2}(?:\.\d{1,3}){0,2})(?![\d-])|"
                   r"\b(?:A\s?\.?\s?|a\.)(\d{1,2}(?:\.\d{1,3}){1,2})(?![\d-])|\bA\.(\d{1,2})(?![\d.-])")
ANNEX_WORD = re.compile(r"\bannex\s+a\b", re.IGNORECASE)
DOTTED = re.compile(r"\b(?:(control|clause|section|requirement|req)s?\.?\s+)?(\d{1,2}\.\d{1,3}(?:\.\d{1,3})?)(?![\d.]*\d)\b", re.IGNORECASE)
NIST_CONTROL = re.compile(rf"\b({NIST_FAMILIES})-(\d{{1,2}})\b(?:\s?\(\d+\))?", re.IGNORECASE)
NIST_TASK = re.compile(r"\btask\s*(\d-\d{1,2})\b", re.IGNORECASE)


def frameworks_in(text):
    """Framework IDs named in a text, in the order they appear."""
    found = {fid: match.start() for fid, pattern in NAMES.items() if (match := pattern.search(text))}
    if re.search(r"\bNIST\b", text, re.I) and not {"NIST80053", "NIST80030"} & set(found):
        found["NIST80053"] = found["NIST80030"] = re.search(r"\bNIST\b", text, re.I).start()
    return sorted(found, key=found.get)


def _blank(text, spans):
    """Cover the spans with a character that no pattern matches, so that nothing is read across a removed name."""
    for start, end in spans:
        text = text[:start] + "\0" * (end - start) + text[end:]
    return text


def _law_of(text, start, end, mentions):
    """Which article-numbered law a reference belongs to: "Article 7 of the PDPL", "GDPR Article 33", or the nearest one."""
    laws = [(s, e, fid) for s, e, fid in mentions if fid in ARTICLE_LAWS]
    if len({fid for *_, fid in laws}) < 2:
        return laws[0][2] if laws else None
    for s, _, fid in laws:
        if s >= end and re.fullmatch(r"\s*(?:\(|(?:of|in|under|from)\s+(?:the\s+)?)?", text[end:s], re.I):
            return fid
    return min(laws, key=lambda law: (start - law[1] if law[1] <= start else law[0] - end, law[0] > end))[2]


def _expand(listing):
    """"33 and 34(1)" gives two numbers; "33 to 35" gives three."""
    parts = re.split(rf"({NUMBER})", listing)
    numbers, result = parts[1::2], []
    for position, number in enumerate(numbers):
        number = re.sub(r"\s", "", number)
        joiner = parts[2 * position].strip().casefold()
        if position and joiner in ("to", "-", "–") and number.isdigit() and result[-1].isdigit() and 0 < int(number) - int(result[-1]) <= 10:
            result.extend(str(n) for n in range(int(result[-1]) + 1, int(number)))
        result.append(number)
    return result


def _exists(fid, ref):
    """False when the published numbering has no such reference, True when it has, None when it is not known here."""
    if fid == "GDPR" and (match := re.match(r"Art\.(\d+)", ref)):
        return 1 <= int(match[1]) <= GDPR_ARTICLES
    if fid == "ISO27001" and (match := re.fullmatch(r"A\.(\d+)(?:\.(\d+))?(\.\d+)?", ref)):
        theme, number = int(match[1]), match[2]
        return theme in ANNEX_A and not match[3] and (number is None or 1 <= int(number) <= ANNEX_A[theme])
    return None


def locate(corpus, fid, ref):
    """Find one normalised reference in the catalogue of one framework.

    ``found`` is the exact record, ``broader`` the record of the whole article when a paragraph was asked for, and
    ``partial`` the recorded parts of an article or theme that has no record of its own.
    """
    refs = {c["ref"].casefold(): key for key, c in corpus.controls.items() if c["framework_id"] == fid}
    wanted = ref.casefold()
    base = {"framework_id": fid, "reference": ref}
    if wanted in refs:
        return {**base, "status": "found", "control_ids": [refs[wanted]]}
    if _exists(fid, ref) is False:
        return {**base, "status": "does_not_exist", "control_ids": []}
    parts = [key for name, key in refs.items() if name.startswith((wanted + "(", wanted + "."))]
    if parts:
        return {**base, "status": "partial", "control_ids": parts}
    while wanted.endswith(")"):
        wanted = wanted[:wanted.rindex("(")]
        if wanted in refs:
            return {**base, "status": "broader", "control_ids": [refs[wanted]]}
    return {**base, "status": "not_in_catalog", "control_ids": []}


def parse(text, corpus):
    """Return ``{"frameworks", "references", "topic", "articles"}``.

    ``frameworks`` are those the text names or whose numbering it uses. ``topic`` is the text without framework names
    and references: what is really being asked. ``articles`` are article numbers given without naming a law; they may
    belong to an uploaded document, so they are never reported as wrong.
    """
    named = frameworks_in(text)
    mentions = sorted((m.start(), m.end(), fid) for fid, pattern in NAMES.items() for m in pattern.finditer(text))
    rest = _blank(text, [m[:2] for m in mentions])
    items, spans, articles = [], [], []

    def add(fid, ref, match):
        spans.append(match.span())
        item = locate(corpus, fid, ref)
        if item not in items:
            items.append(item)

    for match in ARTICLES.finditer(rest):
        law = _law_of(text, *match.span(), mentions)
        for number in _expand(match[1]):
            if law:
                add(law, f"Art.{number}", match)
            elif not named:
                spans.append(match.span())
                articles.append(number)
                items.extend(item for fid in ARTICLE_LAWS if (item := locate(corpus, fid, f"Art.{number}"))["control_ids"])
    rest = _blank(rest, spans)
    iso = [fid for fid in named if fid in ("ISO27001", "ISO42001")]
    for match in ANNEX.finditer(rest):
        ref = "A." + next(group for group in match.groups() if group)
        holders = [fid for fid in iso or ("ISO27001", "ISO42001") if locate(corpus, fid, ref)["control_ids"]]
        if iso or holders or _exists("ISO27001", ref):
            for fid in holders or iso[:1] or ["ISO27001"]:
                add(fid, ref, match)
    rest = _blank(rest, spans)
    for match in DOTTED.finditer(rest):
        word, number = (match[1] or "").casefold(), match[2]
        depth = [int(n) for n in number.split(".")]
        if iso and "PCIDSS" not in named or iso and word in ("control", "clause"):
            clause = word == "clause" or (word != "control" and depth[1] <= CLAUSES.get(depth[0], 0))
            add(iso[0], number if clause or len(depth) == 3 else f"A.{number}", match)
        elif "PCIDSS" in named:
            add("PCIDSS", number, match)
    for match in NIST_CONTROL.finditer(rest):
        if match[0].isupper() or "NIST80053" in named:
            add("NIST80053", f"{match[1].upper()}-{int(match[2])}", match)
    if "NIST80030" in named:
        for match in NIST_TASK.finditer(rest):
            add("NIST80030", f"Step{match[1][0]}.Task{match[1]}", match)
    topic = ANNEX_WORD.sub(" ", _blank(rest, spans))
    frameworks = named + [i["framework_id"] for i in items if i["framework_id"] not in named and not articles]
    return {"frameworks": list(dict.fromkeys(frameworks)), "references": items, "articles": articles,
            "topic": " ".join(topic.replace("\0", " ").split())}
