"""Reading duties, prohibitions and permissions from regulatory English (SRS M08-02, M09-02, E03-01).

``analyse(text)`` splits a clause into statements. Each statement keeps its original wording as evidence and says
whether it is a requirement, a prohibition, a restriction ("only with ..."), a permission, a recommendation or an
exemption, with the places, conditions and exceptions it names. Measurable duties are derived from that reading:

* a prohibition never becomes the matching positive duty ("must not be stored in Egypt" is not localisation);
* a permission ("may be stored in Egypt") creates no duty;
* wording that can be read in more than one way is flagged for a person instead of being decided here.

``extract_obligations(text)`` returns only the duties. The fields ``modality``, ``jurisdictions``, ``conditions``,
``exceptions`` and ``exclusive`` are added when they say something; a plain requirement has none of them.
These are fixed wording rules, not a legal interpretation.
"""

import re
from bisect import bisect_left

from ingest import normalize

RULES_VERSION = 3       # stored reports made with older rules are mapped again when the document is uploaded again

SCOPE_WORDS = {
    "audit_logs": ["log", "audit trail", "audit record"],
    "backups": ["backup", "back-up"],
    "personal_data": ["personal data", "pii", "data subject", "personal information", "patient", "health record",
                      "medical record", "customer record", "customer data", "employee record", "employee data"],
    "account_data": ["cardholder", "account data", "pan"],
}
UNIT_DAYS = {"day": 1, "week": 7, "month": 30, "year": 365}

NUMBER_WORDS = {word: value for value, word in enumerate(
    "one two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen sixteen seventeen "
    "eighteen nineteen twenty".split(), 1)}
TENS_WORDS = dict(zip("twenty thirty forty fifty sixty seventy eighty ninety".split(), range(20, 100, 10)))
WRITTEN = re.compile(
    r"\b(?:(?P<tens>" + "|".join(TENS_WORDS) + r")(?:[- ](?P<ones>" + "|".join(list(NUMBER_WORDS)[:9]) + r"))?|"
    r"(?P<single>" + "|".join(sorted(NUMBER_WORDS, key=len, reverse=True)) + r"))"
    r"(?=(?:\s*\(\d+\))?\s+(?:(?:working|business|calendar)\s+)?(?:hour|day|week|month|year)s?\b)")

NATIONAL = "national territory"      # the text means "the country" without naming it
EU_MEMBERS = ("Austria Belgium Bulgaria Croatia Cyprus Czechia Denmark Estonia Finland France Germany Greece Hungary "
              "Ireland Italy Latvia Lithuania Luxembourg Malta Netherlands Poland Portugal Romania Slovakia Slovenia "
              "Spain Sweden").split()
PLACES = {name.casefold(): name for name in EU_MEMBERS + (
    "Egypt Jordan Lebanon Kuwait Qatar Bahrain Oman Morocco Tunisia Algeria Turkey India China Japan Singapore "
    "Switzerland Norway Iceland Canada Brazil Australia Russia Nigeria Kenya").split()}
PLACES.update({
    "arab republic of egypt": "Egypt", "european union": "European Union", "eu": "European Union",
    "european economic area": "European Economic Area", "eea": "European Economic Area",
    "united states of america": "United States", "united states": "United States", "usa": "United States",
    "united kingdom": "United Kingdom", "uk": "United Kingdom", "saudi arabia": "Saudi Arabia",
    "kingdom of saudi arabia": "Saudi Arabia", "united arab emirates": "United Arab Emirates",
    "uae": "United Arab Emirates", "south africa": "South Africa",
    "national territory": NATIONAL, "national borders": NATIONAL, "country": NATIONAL,
})
PLACE = r"(?:the\s+)?(?:(?:territory|borders|boundaries|jurisdiction)\s+of\s+(?:the\s+)?)?(?P<place>" + "|".join(
    sorted(map(re.escape, PLACES), key=len, reverse=True)) + r")\b(?!\s+(?:office|manager|code|club))"
MORE_PLACES = re.compile(r"\s*(?:,(?:\s*(?:or|and))?|or|and)\s+(?:in\s+|within\s+)?" + PLACE)
OUTSIDE = re.compile(r"\b(?:outside(?:\s+of)?|beyond|other\s+than(?:\s+in)?|except\s+(?:in|within))\s+" + PLACE)
INSIDE = re.compile(r"\b(?:inside|within|in)\s+" + PLACE)
LEAVE = re.compile(r"\bleav(?:e|es|ing)\s+" + PLACE)
TOWARDS = re.compile(r"\b(?:to|into)\s+" + PLACE)
ABROAD = re.compile(r"\b(?:abroad|overseas|cross-border|(?:an|any)?other\s+countr(?:y|ies)|third\s+countr(?:y|ies)|"
                    r"foreign\s+(?:countr(?:y|ies)|state|jurisdiction)s?)\b")
LOCALLY = re.compile(r"\b(?:locally|in-country|on\s+(?:local|national)\s+(?:servers?|soil)|data\s+residency|"
                     r"(?:data\s+)?locali[sz]ation)\b")

STORE = re.compile(r"\b(?:(?:re)?stor(?:e|es|ed|ing|age)|keep(?:s|ing)?|kept|host(?:s|ed|ing)?|process(?:es|ed|ing)?|"
                   r"remain(?:s|ed|ing)?|resid(?:e|es|ed|ing|ency)|locat(?:ed|ing|ion)|held|hold(?:s|ing)?|"
                   r"maintain(?:s|ed|ing)?|locali[sz](?:ed|ation))\b")
RETAIN = re.compile(r"\b(?:retain|retention|keep|kept|stor(?:e|ed|ing|age)\b|preserv|archiv)\w*")
ERASE = re.compile(r"\b(?:delet|eras|dispos|destroy|destruct|purg)\w*")
TRANSFER = re.compile(r"\b(?:transfer|send|sent|move|export|leave)\w*")
DATA_NOUN = re.compile(r"\b(?:data|records?|logs?|backups?|information|copies)\b")

# Fixed phrases whose "not" or "only" is part of a number or a list, not of the duty.
NEUTRAL = [(re.compile(pattern), text) for pattern, text in (
    (r"\bnot\s+less\s+than\b", "no less than"), (r"\bnot\s+(?:more|longer)\s+than\b", "no more than"),
    (r"\bnot\s+later\s+than\b", "within"), (r"\bno\s+later\s+than\b", "within"),
    (r"\b(?:must|shall|may|can|should|will)\s+not\s+exceed\b", "must be at most"),
    (r"\bwhether\s+or\s+not\b", "whether"), (r"\bnot\s+only\b", "both"),
)]
MODALS = [(kind, re.compile(pattern)) for kind, pattern in (
    ("double_negative", r"\bnot\s+(?:prohibited|forbidden|banned|unlawful|illegal)\b|"
                        r"\b(?:do|does)\s+not\s+(?:prohibit|prevent|preclude|forbid|apply)\b|"
                        r"\bmay\s+not\s+refuse\b|\bnot\s+fail\s+to\b"),
    ("exemption", r"\bneed\s+not\b|\bneedn't\b|\b(?:is|are|be)\s+(?:\w+\s+)?not\s+(?:\w+\s+)?(?:required|obliged|obligated|necessary|"
                  r"mandatory)\b|\bno\s+(?:obligation|requirement|duty)\b|\b(?:do|does)\s+not\s+(?:have\s+to|need\s+to|require)\b"),
    ("prohibition", r"\b(?:must|shall|may|can|should|will|could|is|are|be|does|do)\s+(?:\w+ly\s+)?(?:not|never)\b"
                    r"(?:\s+(?:be\s+)?(?:permitted|allowed|authori[sz]ed|lawful)\b)?|\b(?:cannot|can't|mustn't|shan't)\b|"
                    r"\b(?:prohibit(?:s|ed|ion)?|forbid(?:s|den)?|banned|unlawful|illegal)\b|\brefrain(?:s)?\s+from\b|"
                    r"\bunder\s+no\s+circumstances\b|\bimpermissible\b"),
    ("prohibition", r"^\W*(?:\(\w+\)\s*)?no\s+(?:\w+\s+){1,6}?(?:must|shall|may|can|is|are|will)\b"),
    ("recommendation", r"\b(?:should|ought\s+to|(?:is|are)\s+(?:recommended|encouraged|advised))\b"),
    ("permission", r"\b(?:may|can|could|might)\b|\b(?:is|are|be)\s+(?:permitted|allowed|entitled|free)\b|\bpermitted\s+to\b"),
    ("requirement", r"\b(?:must|shall|will|required?|requires|(?:has|have|needs?)\s+to|(?:is|are)\s+to\s+be|obliged|obligated|"
                    r"mandatory|ensures?)\b"),
)]
ANY_MODAL = re.compile("|".join(f"(?:{pattern.pattern})" for kind, pattern in MODALS))
INNER_MODAL = re.compile("|".join(f"(?:{pattern.pattern})" for kind, pattern in MODALS if not pattern.pattern.startswith("^")))
# Longer than any wording that a modal pattern or a fixed phrase spans.
OVERLAP_WORDS, OVERLAP_CHARS = 16, 300
WORD = re.compile(r"\w+")
JOINT = re.compile(r";\s*(?:and\s+|or\s+|but\s+)?|,?\s+(?:and|but|or|however,?|whereas)\s+(?=(?:[\w'-]+\s+){0,6}?"
                   r"(?:must|shall|may|should|cannot|need\s+not|is\s+prohibited|are\s+prohibited)\b)", re.I)
SENTENCE = re.compile(r"(?<!\bArt\.)(?<!\bNo\.)(?<!\bSec\.)(?<!\bCl\.)(?<!e\.g\.)(?<!i\.e\.)(?<=[.!?])\s+(?=[\"'(\u201c]?[A-Z0-9])")

EXCEPTION = re.compile(r"\b(?:unless|except|excluding|save\s+(?:where|as)|other\s+than|provided\s+that|where\s+feasible|"
                       r"without(?!\s+(?:undue\s+)?delay\b)(?!\s+limitation\b))\b[^.;]*", re.I)
CONDITION = re.compile(r"\b(?:when(?:ever)?|where(?!\s+feasible)|if|once|until|subject\s+to|on\s+condition\s+that|as\s+long\s+as)"
                       r"\b[^.;,]*", re.I)
ONLY_WITH = re.compile(r"\bonly\s+((?:with|where|when|if|after|upon|on|under|by|to|for|through|via|following)\b[^.;]*)", re.I)
APPROVAL = re.compile(r"\b(?:licen[cs]es?|permits?|approvals?|authori[sz]ations?|consent)\b")
VAGUE = re.compile(r"\b(?:where|as|if|when)\s+(?:appropriate|possible|practicable|feasible|necessary)\b|\breasonabl[ey]\b")
PERIOD = r"(?:a\s+(?:period|minimum|maximum)\s+of\s+)?(\d+)\s+(day|week|month|year)s?"
LOWER = re.compile(r"\b(at least|(?:a )?minimum of|no less than|for a minimum of)\s+" + PERIOD)
UPPER = re.compile(r"\b(no longer than|no more than|not exceed(?:ing)?|(?:a )?maximum of|at most|up to)\s+" + PERIOD)
ON_REQUEST = re.compile(r"(?:on|upon|at the) request|right to (?:erasure|be forgotten)|withdr[ae]w\w*\s+(?:\w+\s+){0,2}consent|"
                        r"consent (?:is|has been|was) (?:withdrawn|revoked)|(?:when|if|where)\s[^.;]*\brequests?\b")
AUTHORITY = re.compile(r"\b(?:to|notify|inform)\s+the\s+((?:[a-z]+\s){0,3}(?:authority|regulator|centre|center|"
                       r"commission|supervisor|supervisory authority|ministry))")
PEOPLE = re.compile(r"\b(?:data subjects?|(?:affected|concerned)\s+(?:individuals|persons|people|customers|patients|users)|"
                    r"individuals concerned|(?:to|notify|inform)\s+(?:the\s+)?(?:individuals|customers|patients|persons|people|users))\b")


def scopes_in(text):
    lowered = normalize(text).casefold()
    return [scope for scope, words in SCOPE_WORDS.items() if any(word in lowered for word in words)] or ["records"]


def digits(text):
    """"thirty days", "forty-eight hours" and "thirty (30) days" become "30 days", "48 hours" and "30 days"."""
    def value(match):
        if match["tens"]:
            return str(TENS_WORDS[match["tens"]] + NUMBER_WORDS.get(match["ones"], 0))
        return str(NUMBER_WORDS[match["single"]])
    text = WRITTEN.sub(value, text)
    return re.sub(r"(\d+)\s*\(\1\)", r"\1", text)


def plain(text):
    text = digits(" ".join(text.casefold().split()))
    for pattern, replacement in NEUTRAL:
        text = pattern.sub(replacement, text)
    return text


def segments(sentence):
    """Split "A shall keep X and must not delete Y" so that each modal verb governs its own part."""
    parts, start, seen = [], 0, 0
    words = [match.start() for match in WORD.finditer(sentence)]
    for joint in JOINT.finditer(sentence):
        # "Personal data and logs must be kept": without a modal on the left this is a list, not two duties.
        # Text before ``seen`` has no modal, so only its last words are read again, and never more than OVERLAP_CHARS.
        # Reading the whole left side at every joint would take quadratic time on a long list.
        first = bisect_left(words, seen)
        window = max(words[first - OVERLAP_WORDS], start) if first >= OVERLAP_WORDS else start
        if window < seen - OVERLAP_CHARS:       # begin at a whole word, or where the unread text begins
            near = bisect_left(words, seen - OVERLAP_CHARS)
            window = min(words[near] if near < len(words) else seen, seen)
        modal = ANY_MODAL if window == start else INNER_MODAL
        if modal.search(plain(sentence[window:joint.start()])):
            parts.append(sentence[start:joint.start()].strip())
            start = joint.end()
            seen = start
        else:
            seen = joint.start()
    parts.append(sentence[start:].strip())
    return [part for part in parts if part]


def modals(text):
    found, taken = [], []
    for kind, pattern in MODALS:
        for match in pattern.finditer(text):
            if not any(a < match.end() and match.start() < b for a, b in taken):
                taken.append(match.span())
                found.append((match.start(), kind))
    return sorted(found)


def modality_at(found, position, inherited=None):
    """The modal verb that governs an action: the last one before it, else the first one after it."""
    before = [kind for at, kind in found if at <= position]
    after = [kind for at, kind in found if at > position]
    return before[-1] if before else after[0] if after else inherited


def places(pattern, text):
    """All places a phrase names: "in Egypt or the European Union" gives both."""
    found = []
    for match in pattern.finditer(text):
        names, end = [PLACES[match["place"]]], match.end()
        while more := MORE_PLACES.match(text, end):
            names.append(PLACES[more["place"]])
            end = more.end()
        found += [name for name in names if name not in found]
    return found


def covers(outer, inner):
    """True when being inside ``inner`` means being inside ``outer``."""
    return outer == inner or (outer in ("European Union", "European Economic Area")
                              and (inner in EU_MEMBERS or inner == "European Union"))


def unique(items):
    return [item for n, item in enumerate(items) if item not in items[:n]]


def read_segment(part, sentence_scope, inherited, about_data=False):
    """One statement: how it is meant, what it covers and the duties it creates."""
    text = plain(part)
    exceptions = [" ".join(m[0].split()) for m in EXCEPTION.finditer(part)]
    conditions = [" ".join(m[0].split()) for m in CONDITION.finditer(EXCEPTION.sub("", part))]
    # "other than Egypt" and "except in Egypt" name a place. They are not exceptions to the duty.
    exceptions = [e for e in exceptions if not OUTSIDE.match(plain(e))]
    main = EXCEPTION.sub(lambda m: m[0] if OUTSIDE.match(m[0]) else " ", text)
    main = CONDITION.sub(" ", main)
    found = modals(main)
    first_action = next((m.start() for m in [p.search(main) for p in (STORE, ERASE, TRANSFER)] if m), 0)
    overall = modality_at(found, first_action, inherited)
    # A list item such as "(b) not store data abroad" keeps the lead-in and adds its own negation.
    if not found and re.match(r"\W*(?:\(\w+\)\s*)?(?:not|never)\b", main):
        overall = "prohibition"
    fallback = overall if not found else inherited
    only = bool(re.search(r"\bonly\b", main))
    flags, duties = [], []
    if overall == "permission" and only:
        overall = "restriction"
    about_data = about_data or bool(DATA_NOUN.search(text))
    own_scope = scopes_in(part)
    scope = own_scope if own_scope != ["records"] else sentence_scope
    only_with = [" ".join(m[1].split()) for m in ONLY_WITH.finditer(part)]

    def modality(match):
        kind = modality_at(found, match.start(), fallback)
        return "restriction" if kind == "permission" and only else kind

    def add(kind, how=None, **values):
        item = {"type": kind, **values, "scope": ["systems"] if kind == "patch_within_days" else scope}
        if how in ("prohibition", "restriction", "recommendation"):
            item["modality"] = how
        if conditions or only_with:
            item["conditions"] = unique(only_with + conditions)
        if exceptions:
            item["exceptions"] = exceptions
        duties.append(item)

    def soft(kind):
        return "recommendation" if kind == "recommendation" else None

    named = []
    if about_data and (store := STORE.search(main)):
        kind = modality(store)
        outside, inside = places(OUTSIDE, main), places(INSIDE, main)
        named = outside or inside
        local = LOCALLY.search(main)
        if kind in ("requirement", "restriction", "recommendation", "prohibition") and (outside or inside or local) \
                and not TRANSFER.search(main):
            banned = kind == "prohibition"
            if banned and only and inside:
                flags.append("It is unclear whether storage there is banned or only exclusive storage there")
            elif local and not named:
                flags.append("The country is not named")
                add("storage_location_prohibited" if banned else "data_localization", soft(kind), jurisdictions=[NATIONAL])
            else:
                # Banning storage outside a place, or requiring it inside, both keep the data in that place.
                keeps = bool(outside) == banned
                extra = {"exclusive": True} if keeps and (only or banned or "remain" in store[0]) else {}
                add("data_localization" if keeps else "storage_location_prohibited", soft(kind), jurisdictions=named, **extra)
                if NATIONAL in named:
                    flags.append("The country is not named")
        elif kind == "double_negative" and (named or local):
            flags.append("Double negative or suspended rule about where data is stored")

    if about_data and (move := TRANSFER.search(main)):
        kind = modality(move)
        out, away, to = places(OUTSIDE, main) or places(LEAVE, main), ABROAD.search(main), places(TOWARDS, main)
        named = named or out or to
        strict = move[0].startswith(("transfer", "leave", "export"))
        gated = kind in ("requirement", "permission") and (only_with or only or APPROVAL.search(main))
        if (out or away or to or strict) and (kind in ("prohibition", "restriction") or gated):
            banned = kind == "prohibition" and not exceptions and not conditions
            unstated = not (out or away or to)
            values = ({"jurisdictions": out} if out else {"destinations": to} if to else
                      {"cross_border": "not_stated"} if unstated else {})
            add("transfer_restricted", "prohibition" if banned else "restriction", **values)
            if unstated:
                flags.append("The clause does not say whether the transfer is cross-border")
        elif kind == "double_negative":
            flags.append("Double negative or suspended rule about transfers")

    erase = ERASE.search(main)
    retain = RETAIN.search(main)
    if erase:
        kind = modality(erase)
        if kind == "prohibition":
            floor = re.search(r"\b(?:before|until|within|earlier than|sooner than|for|less than|at least)\s+(?:at least\s+)?"
                              + PERIOD, text)
            if floor:
                add("retention_min_days", days=int(floor[1]) * UNIT_DAYS[floor[2]])
            elif re.search(r"\b(?:earlier|sooner|before (?:then|that))\b", main):
                pass  # restates the retention period of the same sentence
            else:
                add("erasure_prohibited")
        elif kind not in ("permission", "exemption", "double_negative"):
            for match in re.finditer(r"\b(within|no longer than|no more than|not exceed(?:ing)?|maximum of|at most|after)\s+"
                                     + PERIOD, text):
                add("retention_max_days", soft(kind), days=int(match[2]) * UNIT_DAYS[match[3]])
            if ON_REQUEST.search(text):
                add("erase_on_request", soft(kind))
        elif kind == "double_negative":
            flags.append("Double negative or suspended rule about erasure")
    if retain and not (erase and re.search(r"\bnot\b", main) and not re.search(r"\b(?:retain|keep|kept|stor)", main)):
        kind = modality(retain)
        lower, upper = list(LOWER.finditer(text)), list(UPPER.finditer(text))
        # "kept for ten years" states a period to keep the data, not a duty to delete it afterwards.
        fixed = [] if lower or upper else list(re.finditer(r"\b(for|until)\s+" + PERIOD, text))
        if kind == "prohibition":
            over = re.search(r"\b(?:longer than|more than|beyond|after|over)\s+" + PERIOD, text)
            under = re.search(r"\b(?:less than|under|fewer than)\s+" + PERIOD, text)
            if over:
                add("retention_max_days", days=int(over[1]) * UNIT_DAYS[over[2]])
            elif under:
                add("retention_min_days", days=int(under[1]) * UNIT_DAYS[under[2]])
            elif fixed or lower or upper:
                flags.append("A retention period is combined with a prohibition; the intended limit is unclear")
            elif not erase and not named and not re.sub(r"\W|\bafter\b.*", "", main[retain.end():]):
                after = re.search(r"\bafter\b[^.;]*", part, re.I)
                conditions += [after[0]] if after else []
                add("storage_prohibited")
        elif kind not in ("exemption", "double_negative"):
            if kind != "permission":
                for match in lower + fixed:
                    add("retention_min_days", soft(kind), days=int(match[2]) * UNIT_DAYS[match[3]])
            if not erase:
                for match in upper:
                    add("retention_max_days", soft(kind), days=int(match[2]) * UNIT_DAYS[match[3]])

    def positive(match):
        return match and modality(match) not in ("prohibition", "exemption", "permission", "double_negative")

    notify = re.search(r"\b(?:notif|report|inform)\w*", main)
    if positive(notify):
        recipients = sorted([(m.start(), m[1].strip()) for m in AUTHORITY.finditer(text)]
                            + [(m.start(), "data_subjects") for m in PEOPLE.finditer(text)])
        for match in re.finditer(r"within\s+(\d+)\s+(hour|day)s?\b", text):
            before = [name for at, name in recipients if at < match.start()]
            audience = before[-1] if before else recipients[0][1] if recipients else None
            add("notify_within_hours", soft(modality(notify)), hours=int(match[1]) * (24 if match[2] == "day" else 1),
                **({"audience": audience} if audience else {}))
        if re.search(r"within\s+\d+\s+(?:working|business)\s+days?", text):
            flags.append("A deadline in working days is not converted to hours")
    patch = re.search(r"\bpatch\w*", main)
    if positive(patch):
        for match in re.finditer(r"within\s+(\d+)\s+(day|week|month)s?", text):
            add("patch_within_days", soft(modality(patch)), days=int(match[1]) * UNIT_DAYS[match[2]])
    access = re.search(r"access request|request(?:s)? (?:for|of) access|right of access", main)
    if positive(access):
        for match in re.finditer(r"within\s+(\d+)\s+(day|week|month)s?", text):
            add("access_request_within_days", soft(modality(access)), days=int(match[1]) * UNIT_DAYS[match[2]])
    portable = re.search(r"portab\w*|machine-readable format", main)
    if portable and modality(portable) not in ("prohibition", "exemption", "double_negative"):
        add("portability_right")

    kinds = {kind for _, kind in found}
    if "double_negative" in kinds and not flags:
        flags.append("Double negative or suspended rule")
    if VAGUE.search(text) and duties:
        flags.append("Discretionary wording leaves room for judgement")
    return {
        "text": part, "modality": overall or "unstated", "jurisdictions": named, "conditions": unique(only_with + conditions),
        "exceptions": exceptions, "obligations": unique(duties), "review_flags": unique(flags),
    }


def analyse(text):
    """Every statement in a clause, in order, with the original wording."""
    statements = []
    clause_scope = scopes_in(text)
    for sentence in SENTENCE.split(" ".join(normalize(text).split())):
        named = scopes_in(sentence)
        scope = named if named != ["records"] else clause_scope
        inherited, about_data = None, bool(DATA_NOUN.search(plain(sentence)))
        for part in segments(sentence):
            item = read_segment(part, scope, inherited, about_data)
            if item["modality"] != "unstated":
                inherited = {"restriction": "permission"}.get(item["modality"], item["modality"])
            if item["modality"] != "unstated" or item["obligations"]:
                statements.append(item)
    return statements


def extract_obligations(text):
    """The duties and prohibitions in a clause (retention bounds, notices, erasure, transfers, storage location)."""
    return unique([duty for statement in analyse(text) for duty in statement["obligations"]])


def names_storage_location(text):
    """True when a sentence about data or records says where they must, may or must not be kept."""
    for sentence in SENTENCE.split(text):
        lowered = plain(sentence)
        if DATA_NOUN.search(lowered) and STORE.search(lowered) and (
                INSIDE.search(lowered) or OUTSIDE.search(lowered) or LOCALLY.search(lowered)):
            return True
    return False


# Obligation types that restrict or remove data, as a reviewer reads them.
DESCRIPTIONS = {
    "retention_min_days": "Keep {scope} for at least {days} days",
    "retention_max_days": "Delete {scope} within {days} days once no longer needed",
    "notify_within_hours": "Notify the {audience} within {hours} hours of awareness",
    "erase_on_request": "Erase {scope} on a valid request or withdrawal of consent, unless a documented legal exception applies",
    "erasure_prohibited": "Do not erase {scope}",
    "storage_prohibited": "Do not store {scope}",
    "minimize_retention": "Keep {scope} only as long as the purpose requires",
    "minimize": "Collect only the {scope} the purpose needs",
    "data_localization": "Store {scope} {only}in {place}",
    "storage_location_prohibited": "Do not store {scope} in {place}",
    "portability_right": "Provide {scope} in a machine-readable format on request",
    "patch_within_days": "Install critical security patches within {days} days of release",
    "access_request_within_days": "Answer access requests within {days} days",
}


def place_label(name):
    if name == NATIONAL:
        return "the country (not named in the source)"
    return f"the {name}" if name.startswith(("European", "United")) or name == "Netherlands" else name


def describe_obligation(item):
    """The duty as one policy sentence, with its direction, place, conditions and exceptions kept."""
    scope = ", ".join(item["scope"]).replace("_", " ")
    places_named = [place_label(p) for p in item.get("jurisdictions", [])]
    place = " or ".join(places_named) or "the approved country"
    kind, how = item["type"], item.get("modality")
    if kind == "transfer_restricted":
        limit = "only through an approved mechanism or licence"
        if item.get("cross_border") == "not_stated":
            target, limit = "to another party", "only under the stated condition"
        else:
            target = (f"outside {' or '.join(places_named)}" if places_named else
                      f"to {' or '.join(map(place_label, item['destinations']))}" if item.get("destinations") else "abroad")
        text = (f"Do not transfer {scope} {target}" if how == "prohibition" else
                f"Transfer {scope} {target} {limit}")
    else:
        template = DESCRIPTIONS.get(kind)
        if template is None:
            return kind
        text = template.format(scope=scope, place=place, days=item.get("days"), hours=item.get("hours"),
                               only="only " if item.get("exclusive") else "",
                               audience=str(item.get("audience", "authority")).replace("_", " "))
    if how == "recommendation":
        text = f"Recommended, not mandatory: {text[0].lower()}{text[1:]}"
    notes = [f"condition: {c}" for c in item.get("conditions", [])] + [f"exception: {e}" for e in item.get("exceptions", [])]
    return text + (f" ({'; '.join(notes)})" if notes else "") + "."
