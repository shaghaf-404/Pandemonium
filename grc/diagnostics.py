"""Runtime dependency check: what document extraction and OCR can actually do here.

    python grc/diagnostics.py            # report; exit 1 if PDF extraction or English OCR is missing

The same report is served at GET /api/v1/diagnostics and summarised at startup.
"""

import json
import platform
import shutil
import subprocess
import sys
from importlib import metadata

import ingest

REQUIRED_LANGS = ("eng",)
OPTIONAL_LANGS = ("ara",)     # only for scanned Arabic source documents
INSTALL = {
    "poppler": "Install poppler-utils (Debian/Ubuntu: apt install poppler-utils; Windows: add Poppler's bin folder to PATH)",
    "tesseract": "Install tesseract-ocr with the eng language pack, or run GRC with Docker Compose",
    "pypdf": "pip install -r grc/requirements.txt (needed only for Arabic source documents)",
}


def tool(name, *version_args):
    path = shutil.which(name)
    if not path:
        return {"available": False, "version": None}
    try:
        done = subprocess.run([path, *version_args], capture_output=True, text=True, timeout=10)
        lines = (done.stdout or done.stderr).splitlines()
        return {"available": True, "version": lines[0].strip() if lines else None}
    except (OSError, subprocess.TimeoutExpired):
        return {"available": False, "version": None}


def languages():
    if not shutil.which("tesseract"):
        return []
    try:
        done = subprocess.run(["tesseract", "--list-langs"], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return []
    return sorted(line.strip() for line in (done.stdout + done.stderr).splitlines()[1:] if line.strip())


def version(package):
    try:
        return metadata.version(package)
    except metadata.PackageNotFoundError:
        return None


def report():
    tools = {name: tool(name, "-v") for name in ("pdftotext", "pdfinfo", "pdftoppm")}
    tools["tesseract"] = tool("tesseract", "--version")
    langs = languages()
    missing_langs = [lang for lang in REQUIRED_LANGS if lang not in langs]
    packages = {name: version(name) for name in ("jsonschema", "referencing", "pypdf", "PyYAML", "reportlab")}
    pdf_ok = tools["pdftotext"]["available"] and tools["pdfinfo"]["available"]
    ocr_ok = tools["pdftoppm"]["available"] and tools["tesseract"]["available"] and not missing_langs
    actions = []
    if not pdf_ok or not tools["pdftoppm"]["available"]:
        actions.append(INSTALL["poppler"])
    if not tools["tesseract"]["available"] or missing_langs:
        actions.append(INSTALL["tesseract"] + (f" (missing: {', '.join(missing_langs)})" if missing_langs else ""))
    if not packages["pypdf"]:
        actions.append(INSTALL["pypdf"])
    return {
        "pdf_text_extraction": bool(pdf_ok),
        "optional_arabic_text_extraction": bool(pdf_ok and packages["pypdf"]),
        "optional_ocr_languages": {lang: lang in langs for lang in OPTIONAL_LANGS},
        "ocr_available": bool(ocr_ok),
        "ocr_mode": ingest.LIMITS["ocr"],
        "ocr_languages_installed": langs,
        "ocr_languages_missing": missing_langs,
        "tools": tools,
        "python": platform.python_version(),
        "packages": packages,
        "optional_missing": [name for name in ("PyYAML", "reportlab") if not packages[name]],
        "actions": actions,
    }


if __name__ == "__main__":
    result = report()
    print(json.dumps(result, indent=2))
    sys.exit(0 if result["pdf_text_extraction"] and result["ocr_available"] else 1)
