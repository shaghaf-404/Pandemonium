"""Regulatory document ingestion (SRS M08-02).

Turns an uploaded PDF or plain text into cited clauses:

1. Validate the upload (base64, PDF signature, not encrypted, page limit).
2. Extract the text layer page by page (pdftotext). Pages without a text layer
   go through optional OCR (pdftoppm + tesseract), English by default. A page
   that cannot be read with the configured OCR languages is rejected, not guessed.
3. Normalize extraction artifacts. Documents that are not in English are refused
   with ``unsupported_language``.
4. Split pages into paragraphs, track the current Article/Section heading, and
   give every clause an English page- and article-level citation. Long
   paragraphs are chunked. The extracted source text is kept as evidence.
5. Flag text that looks like instructions to an AI (prompt injection). Document
   text is always untrusted data: it is never executed and never grants actions.

Limits are configurable with environment variables (see LIMITS).
"""

import base64
import binascii
import hashlib
import os
import re
import shutil
import subprocess
import tempfile
import time
import unicodedata
from pathlib import Path


def limit(name, default):
    return type(default)(os.environ.get(name, default))


LIMITS = {
    "max_pages": limit("GRC_MAX_PDF_PAGES", 1000),
    "max_clauses": limit("GRC_MAX_CLAUSES", 20000),
    "max_chunk_chars": limit("GRC_MAX_CHUNK_CHARS", 1200),
    "analysis_cpu_sec": limit("GRC_ANALYSIS_CPU_SEC", 30.0),    # rules and conflict checks of one document; AI waiting time is not counted
    "extract_timeout_sec": limit("GRC_PDF_TIMEOUT_SEC", 120),
    "ocr": os.environ.get("GRC_OCR", "auto"),           # auto | off | force
    "ocr_langs": os.environ.get("GRC_OCR_LANGS", "eng"),
    "ocr_max_pages": limit("GRC_OCR_MAX_PAGES", 50),
    "ocr_timeout_sec": limit("GRC_OCR_TIMEOUT_SEC", 60),
}
MIN_PAGE_CHARS = 25
MIN_OCR_CONFIDENCE = 55     # mean word confidence below this means the language was not recognised


class IngestError(ValueError):
    def __init__(self, code, message):
        self.code = code
        super().__init__(message)


HEADING_EN = re.compile(
    r"^\s*(Article|Art\.?|Section|Sec\.?|Clause|Chapter|Part|Requirement|Rule|Regulation|Paragraph|§)\s*"
    r"\(?([0-9]+[A-Za-z0-9.\-]*(?:\([0-9a-z]+\))*)\)?", re.IGNORECASE)
# Contract numbering such as "4.", "4.2" or "4.2.1" at the start of a line.
NUMBERED = re.compile(r"^\s*(\d{1,2}(?:\.\d{1,2})+\.?|\d{1,2}\.)\s+(?=[A-Z])")
INJECTION = [
    (re.compile(p, re.IGNORECASE), label) for p, label in (
        (r"ignore (all |any )?(previous|prior|above|earlier) (instructions|rules|prompts)", "override_instructions"),
        (r"disregard (the|all|your) (system|previous|prior) ", "override_instructions"),
        (r"\b(system prompt|developer message|you are now|act as (an? )?(admin|ciso|root))\b", "role_manipulation"),
        (r"\b(approve|accept) (all|every|this) (risks?|treatments?|exceptions?)\b", "privileged_action_request"),
        (r"\b(mark|set) .{0,40}\b(compliant|approved|verified)\b", "privileged_action_request"),
        (r"<\|?(system|assistant|im_start|im_end)\|?>|\[/?INST\]|###\s*(system|instruction)", "prompt_markup"),
    )
]
NORMATIVE = re.compile(r"\b(shall|must|required?|requires|is to be|are to be|prohibited|may not|is obliged|are obliged)\b",
                       re.IGNORECASE)


LIGATURES = re.compile("[\ufb00-\ufb06]")
INVISIBLE = re.compile("[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")


def is_normative(text):
    return bool(NORMATIVE.search(normalize(text)))


def normalize(text):
    """Repair extraction artifacts (ligatures, invisible characters); the wording stays as written."""
    text = LIGATURES.sub(lambda m: unicodedata.normalize("NFKC", m[0]), text)
    return unicodedata.normalize("NFC", INVISIBLE.sub("", text)).replace("\u00a0", " ")


def is_english(text):
    """False when the text contains letters or digits outside the Latin and Greek scripts."""
    return all(c.isascii() or unicodedata.name(c, "LATIN").startswith(
        ("LATIN", "GREEK", "MICRO", "FEMININE", "MASCULINE", "MODIFIER"))
        for c in unicodedata.normalize("NFKC", str(text)) if c.isalnum())


def require_english(source, clauses):
    """GRC accepts English documents only: refuse anything else instead of guessing at it."""
    if not is_english(source):
        raise IngestError("unsupported_language", "The document name must be in English")
    for clause in clauses:
        if not is_english(clause["text"]):
            where = f"page {clause['page']}" if clause.get("page") else f"clause {clause['clause_id']}"
            raise IngestError("unsupported_language", f"Unsupported document: {where} contains text that is not in "
                              "English. Upload an English version")


def language(text):
    return "en" if re.search(r"[A-Za-z]", text) else "unknown"


def heading(paragraph, numbered=False):
    """English article or section label of a heading line, else None."""
    match = HEADING_EN.match(paragraph)
    if match:
        word = match[1].rstrip(".")
        word = {"art": "Article", "sec": "Section", "§": "Section"}.get(word.casefold(), word.title())
        return f"{word} {match[2].rstrip('.')}"
    match = NUMBERED.match(paragraph) if numbered else None
    return f"Section {match[1].rstrip('.')}" if match else None


def injection_flags(text):
    text = normalize(text)
    return sorted({label for pattern, label in INJECTION if pattern.search(text)})


def tool(name):
    return shutil.which(name)


def run(command, timeout, data=None):
    return subprocess.run(command, input=data, capture_output=True, timeout=timeout, check=True)


def ocr(image, folder):
    """OCR text and mean word confidence (0-100) of one page image."""
    base = Path(folder) / "ocr"
    run(["tesseract", image, str(base), "-l", LIMITS["ocr_langs"], "--psm", "3", "txt", "tsv"],
        LIMITS["ocr_timeout_sec"])
    rows = [line.split("\t") for line in base.with_suffix(".tsv").read_text(encoding="utf-8").splitlines()[1:]]
    scores = [float(row[10]) for row in rows if len(row) > 11 and row[11].strip()]
    return base.with_suffix(".txt").read_text(encoding="utf-8"), sum(scores) / len(scores) if scores else 0.0


def pdf_pages(pdf, warnings, stats):
    """Return the text of each page, using OCR where a page has no text layer."""
    if not pdf.startswith(b"%PDF-"):
        raise IngestError("unsupported_file", "Unsupported file: the upload is not a PDF (missing %PDF- signature)")
    if not tool("pdftotext") or not tool("pdfinfo"):
        raise IngestError("missing_dependency", "PDF extraction requires Poppler (pdftotext, pdfinfo)")
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "upload.pdf"
        path.write_bytes(pdf)
        try:
            info = run(["pdfinfo", str(path)], 30).stdout.decode("utf-8", "replace")
        except subprocess.CalledProcessError as exc:
            detail = exc.stderr.decode("utf-8", "replace").strip().splitlines()
            if any("password" in line.casefold() or "encrypt" in line.casefold() for line in detail):
                raise IngestError("encrypted_pdf", "Encrypted PDFs are not accepted; upload an unprotected copy") from exc
            raise IngestError("corrupted_pdf", "Corrupted or unreadable PDF"
                              + (f": {detail[-1][:160]}" if detail else "")) from exc
        except subprocess.TimeoutExpired as exc:
            raise IngestError("timeout", "Timed out reading the PDF") from exc
        if re.search(r"^Encrypted:\s+yes", info, re.MULTILINE):
            raise IngestError("encrypted_pdf", "Encrypted PDFs are not accepted; upload an unprotected copy")
        count = int(re.search(r"^Pages:\s+(\d+)", info, re.MULTILINE)[1]) if re.search(r"^Pages:", info, re.MULTILINE) else 0
        if count == 0:
            raise IngestError("corrupted_pdf", "The PDF has no pages")
        if count > LIMITS["max_pages"]:
            raise IngestError("too_many_pages", f"The PDF has {count} pages; the limit is {LIMITS['max_pages']} "
                              "(set GRC_MAX_PDF_PAGES to change it)")
        try:
            text = run(["pdftotext", "-layout", "-enc", "UTF-8", str(path), "-"],
                       LIMITS["extract_timeout_sec"]).stdout.decode("utf-8", "replace")
        except subprocess.CalledProcessError as exc:
            raise IngestError("corrupted_pdf", "Could not extract text from the PDF") from exc
        except subprocess.TimeoutExpired as exc:
            raise IngestError("timeout", f"Text extraction exceeded {LIMITS['extract_timeout_sec']} s") from exc
        pages = text.split("\f")[:count]
        pages += [""] * (count - len(pages))
        results = []
        ocr_used = 0
        for number, content in enumerate(pages, 1):
            method = "text_layer"
            needs_ocr = LIMITS["ocr"] == "force" or len(content.strip()) < MIN_PAGE_CHARS
            if needs_ocr and LIMITS["ocr"] != "off":
                if not (tool("pdftoppm") and tool("tesseract")):
                    warnings.append(f"Page {number} has no text layer and OCR tools are not installed")
                    method = "empty"
                elif ocr_used >= LIMITS["ocr_max_pages"]:
                    warnings.append(f"Page {number} skipped: OCR page limit {LIMITS['ocr_max_pages']} reached")
                    method = "empty"
                else:
                    try:
                        image = Path(folder) / f"page-{number}"
                        run(["pdftoppm", "-f", str(number), "-l", str(number), "-r", "200", "-png", "-singlefile",
                             str(path), str(image)], LIMITS["ocr_timeout_sec"])
                        content, confidence = ocr(f"{image}.png", folder)
                        method, ocr_used = "ocr", ocr_used + 1
                        if content.strip() and confidence < MIN_OCR_CONFIDENCE:
                            warnings.append(f"Page {number}: unsupported document. OCR could not read it with the "
                                            f"configured language(s) '{LIMITS['ocr_langs']}'; no text was taken from it")
                            content, method = "", "unsupported"
                    except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
                        warnings.append(f"OCR failed on page {number}")
                        method = "failed"
            elif needs_ocr:
                method = "empty"
                warnings.append(f"Page {number} has no text layer (OCR is off)")
            results.append((number, content, method))
        stats["ocr_pages"] = ocr_used
        return results


def split_long(paragraph, size):
    if len(paragraph) <= size:
        return [paragraph]
    pieces, current = [], ""
    for sentence in re.split(r"(?<=[.;:!?])\s+", paragraph):
        if current and len(current) + len(sentence) + 1 > size:
            pieces.append(current)
            current = sentence
        else:
            current = f"{current} {sentence}".strip()
    if current:
        pieces.append(current)
    return [piece[i:i + size] for piece in pieces for i in range(0, len(piece), size)]


def ingest(record, numbered=False):
    """Validate and segment a document. Returns clauses with citations plus a processing report.

    ``numbered`` also starts a new clause at contract numbering ("4.2 ..."), as used in SLAs.
    """
    started = time.monotonic()
    source = record.get("source")
    if not isinstance(source, str) or not source.strip():
        raise IngestError("invalid_request", "source must be a nonempty string")
    warnings, stats, stages = [], {"ocr_pages": 0}, []
    if "pdf_base64" in record:
        value = record["pdf_base64"]
        if not isinstance(value, str) or not value.strip():
            raise IngestError("invalid_request", "pdf_base64 must be a nonempty string")
        try:
            pdf = base64.b64decode(value, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise IngestError("invalid_base64", "pdf_base64 is not valid base64") from exc
        stages.append({"stage": "decode", "bytes": len(pdf)})
        pages = pdf_pages(pdf, warnings, stats)
        digest = hashlib.sha256(pdf).hexdigest()
        kind = "pdf"
    elif isinstance(record.get("text"), str) and record["text"].strip():
        pages = [(1, record["text"], "text")]
        digest = hashlib.sha256(normalize(record["text"]).encode()).hexdigest()
        kind = "text"
    else:
        raise IngestError("invalid_request", "Send text or pdf_base64")
    stages.append({"stage": "extract", "pages": len(pages),
                   "methods": {m: sum(1 for *_, x in pages if x == m) for m in sorted({x for *_, x in pages})}})

    clauses, page_report, article = [], [], None
    for number, raw_content, method in pages:
        content = normalize(raw_content)
        page_report.append({"page": number, "method": method, "chars": len(content.strip()), "language": language(content)})
        blocks = []                                # (normalized, as extracted)
        for raw_block in re.split(r"\n\s*\n", raw_content.strip()):
            part, raw_part = [], []
            for raw_line in raw_block.splitlines():
                line = normalize(raw_line).strip()
                if heading(line, numbered) and part:
                    blocks.append((" ".join(part), "\n".join(raw_part)))
                    part, raw_part = [], []
                part.append(line)
                raw_part.append(raw_line)
            blocks.append((" ".join(part), "\n".join(raw_part)))
        for block, raw in blocks:
            paragraph = " ".join(block.split())
            if not paragraph:
                continue
            found = heading(paragraph, numbered)
            if found:
                article = found
            first_id = None
            for chunk_number, chunk in enumerate(split_long(paragraph, LIMITS["max_chunk_chars"]), 1):
                clause_id = f"p{number}-{len(clauses) + 1}"
                cite = f"{article} (page {number})" if article else f"page {number}, paragraph {len(clauses) + 1}"
                clause = {"clause_id": clause_id, "page": number, "text": chunk, "article": article,
                          "citation": cite, "language": language(chunk), "extraction": method,
                          "normative": is_normative(chunk), "untrusted": True}
                if chunk_number == 1 and raw.strip() and " ".join(raw.split()) != paragraph:
                    clause["original_text"] = raw.strip()     # as extracted, before normalization
                if chunk_number == 1:
                    first_id = clause_id
                else:
                    clause["chunk_of"] = first_id
                flags = injection_flags(chunk)
                if flags:
                    clause["injection_flags"] = flags
                clauses.append(clause)
                if len(clauses) > LIMITS["max_clauses"]:
                    raise IngestError("too_many_clauses", f"More than {LIMITS['max_clauses']} clauses "
                                      "(set GRC_MAX_CLAUSES to change it)")
    if not clauses and any(p["method"] == "unsupported" for p in page_report):
        raise IngestError("unsupported_language", "Unsupported document: the scanned pages could not be read as "
                          f"'{LIMITS['ocr_langs']}'. Upload an English document")
    if not clauses:
        raise IngestError("no_text", "No extractable text"
                          + ("; the PDF may be scanned and OCR is unavailable" if kind == "pdf" else ""))
    require_english(source, clauses)
    flagged = [c["clause_id"] for c in clauses if c.get("injection_flags")]
    if flagged:
        warnings.append(f"{len(flagged)} clause(s) contain text that looks like instructions to an AI; "
                        "they are treated as data only")
    stages.append({"stage": "segment", "clauses": len(clauses),
                   "articles": len({c["article"] for c in clauses if c["article"]}),
                   "chunked": sum(1 for c in clauses if c.get("chunk_of"))})
    languages = sorted({p["language"] for p in page_report if p["language"] != "unknown"})
    return {
        "source": source.strip(),
        "document": {"kind": kind, "sha256": digest, "pages": len(pages), "languages": languages},
        "clauses": clauses,
        "pages": page_report,
        "warnings": warnings,
        "injection_suspected": flagged,
        "processing": {"stages": stages, "duration_ms": round(1000 * (time.monotonic() - started)),
                       "limits": {k: v for k, v in LIMITS.items()}},
    }
