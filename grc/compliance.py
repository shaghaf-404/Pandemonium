"""Source-cited control coverage and retention conflict analysis."""

import base64
import re
import subprocess

STOP_WORDS = {"must", "shall", "should", "with", "from", "that", "this", "requirements"}
RELATIONSHIPS = {"equivalent", "overlapping", "partial", "framework_specific"}


def text_field(value, field):
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} must be a nonempty string")
    return value.strip()


def objects(value, field, limit=200):
    if not isinstance(value, list) or len(value) > limit or any(not isinstance(item, dict) for item in value):
        raise ValueError(f"{field} must contain at most {limit} objects")
    return value


def extract_document(record):
    source = text_field(record.get("source"), "source")
    if "pdf_base64" in record:
        pdf = base64.b64decode(text_field(record["pdf_base64"], "pdf_base64"), validate=True)
        try:
            result = subprocess.run(
                ["pdftotext", "-layout", "-l", "51", "-", "-"],
                input=pdf, capture_output=True, timeout=10, check=True,
            )
        except FileNotFoundError as exc:
            raise ValueError("PDF extraction requires pdftotext (Poppler)") from exc
        except (subprocess.TimeoutExpired, subprocess.CalledProcessError) as exc:
            raise ValueError("Could not extract text from the PDF") from exc
        pages = result.stdout.decode("utf-8", errors="replace").rstrip("\f").split("\f")
    else:
        pages = [text_field(record.get("text"), "text")]
    if len(pages) > 50:
        raise ValueError("Use a document of at most 50 pages")
    clauses = []
    for page, content in enumerate(pages, 1):
        for paragraph in re.split(r"\n\s*\n", content.strip()):
            paragraph = " ".join(paragraph.split())
            if paragraph:
                clauses.append({"clause_id": f"p{page}-{len(clauses) + 1}", "page": page, "text": paragraph})
    if not clauses or len(clauses) > 200:
        raise ValueError("Document must have extractable text and at most 200 paragraphs")
    controls = index(objects(record.get("controls", []), "controls"), "control_id")
    terms_by_control = {
        key: terms(text_field(control.get("description"), "description"))
        for key, control in controls.items()
    }
    for clause in clauses:
        clause_terms = terms(clause["text"])
        candidates = [
            {"control_id": key, "matched_terms": sorted(clause_terms & control_terms)}
            for key, control_terms in terms_by_control.items() if clause_terms & control_terms
        ]
        clause["candidate_controls"] = sorted(
            candidates, key=lambda item: (-len(item["matched_terms"]), item["control_id"])
        )[:3]
    return {"source": source, "clauses": clauses, "status": "extracted_for_review"}


def terms(text):
    return set(re.findall(r"[^\W\d_]{4,}", text.casefold())) - STOP_WORDS


def index(items, field):
    result = {}
    for item in items:
        key = text_field(item.get(field), field)
        if key in result:
            raise ValueError(f"Duplicate {field}: {key}")
        result[key] = item
    return result


def assess_compliance(record):
    documents = index(objects(record.get("documents"), "documents"), "source")
    clauses = {
        (source, clause_id): {"source": source, **clause}
        for source, document in documents.items()
        for clause_id, clause in index(objects(document.get("clauses"), "clauses"), "clause_id").items()
    }
    if len(clauses) > 200:
        raise ValueError("Assess at most 200 clauses per request")
    controls = index(objects(record.get("controls"), "controls"), "control_id")
    assessments = {ref: [] for ref in clauses}
    retention = {}
    for ref, clause in clauses.items():
        text_field(clause.get("text"), "text")
        if type(clause.get("page")) is not int or clause["page"] < 1:
            raise ValueError("page must be a positive integer")
        constraint = clause.get("retention")
        if constraint is not None:
            if not isinstance(constraint, dict):
                raise ValueError("retention must be an object")
            scope = text_field(constraint.get("scope"), "retention.scope")
            kind, days = constraint.get("bound"), constraint.get("days")
            if kind not in ("minimum", "maximum") or type(days) is not int or days < 0:
                raise ValueError("retention requires a minimum or maximum and nonnegative integer days")
            retention.setdefault(scope, {"minimum": [], "maximum": []})[kind].append((days, ref))

    for mapping in objects(record.get("mappings", []), "mappings"):
        ref = (text_field(mapping.get("source"), "source"), text_field(mapping.get("clause_id"), "clause_id"))
        control = controls.get(text_field(mapping.get("control_id"), "control_id"))
        if ref not in clauses or control is None:
            raise ValueError("Mapping references an unknown clause or control")
        relationship = mapping.get("relationship")
        if relationship not in tuple(RELATIONSHIPS):
            raise ValueError("Invalid mapping relationship")
        assessment = {
            "control_id": control["control_id"],
            "policy_ref": text_field(control.get("policy_ref"), "policy_ref"),
            "evidence_ref": text_field(mapping.get("evidence_ref"), "evidence_ref"),
            "risk_ref": text_field(mapping.get("risk_ref"), "risk_ref"),
            "rationale": text_field(mapping.get("rationale"), "rationale"),
            "relationship": relationship,
            "covers_requirement": mapping.get("covers_requirement", False),
        }
        if type(assessment["covers_requirement"]) is not bool:
            raise ValueError("covers_requirement must be a boolean")
        assessments[ref].append(assessment)

    conflicts = []
    for scope, bounds in retention.items():
        for minimum, minimum_ref in bounds["minimum"]:
            for maximum, maximum_ref in bounds["maximum"]:
                if minimum > maximum and minimum_ref != maximum_ref:
                    conflicts.append({
                        "scope": scope, "minimum_days": minimum, "maximum_days": maximum,
                        "minimum_clause": clauses[minimum_ref], "maximum_clause": clauses[maximum_ref],
                        "status": "needs_human_review",
                    })
    return {
        "requirements": [
            {"clause": clause, "mappings": assessments[ref], "coverage": (
                "proposed_covered" if any(item["covers_requirement"] for item in assessments[ref])
                else "partial" if assessments[ref] else "gap"
            )}
            for ref, clause in clauses.items()
        ],
        "conflicts": conflicts,
        "status": "needs_human_review",
    }
