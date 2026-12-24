# GRC installation guide

GRC needs Python 3.10 or newer. Everything else is optional.

| Component | Needed for | Install |
|---|---|---|
| Python 3.10+ and `pip` | Everything | python.org or your package manager |
| `jsonschema`, `pypdf` | Runtime | `pip install -r grc/requirements.txt` |
| `pyyaml`, `reportlab` | Running the tests | `pip install -r grc/requirements-dev.txt` |
| poppler (`pdftotext`, `pdfinfo`, `pdftoppm`) | PDF upload | Linux: `apt install poppler-utils`; Windows: poppler release zip, add `bin` to PATH |
| Tesseract with `eng` | Scanned PDFs (OCR) | Linux: `apt install tesseract-ocr tesseract-ocr-eng`; Windows: UB Mannheim installer |
| Ollama (or any OpenAI-compatible local server) | Optional AI assistance | ollama.com, then `ollama pull llama3.1:8b` |

Without poppler, text uploads still work and PDF uploads return a clear error. Without Tesseract, scanned pages are
reported as having no text. Without an LLM, every feature runs in deterministic mode.

## 1. Get the code

```powershell
git clone https://github.com/shaghaf-404/Pandemonium.git
cd Pandemonium
git checkout feature/grc-srs-completion   # until it is merged
```

## 2. Install (Windows PowerShell)

```powershell
py -3 -m venv grc\.venv
grc\.venv\Scripts\Activate.ps1
pip install -r grc\requirements-dev.txt
python -m unittest discover -s grc\tests       # expect: Ran 164 tests ... OK (OCR tests skip without Tesseract)
python grc\server.py --db grc\var\grc.sqlite3
```

## 2. Install (Linux or macOS)

```bash
python3 -m venv grc/.venv
. grc/.venv/bin/activate
pip install -r grc/requirements-dev.txt
python -m unittest discover -s grc/tests
python grc/server.py --db grc/var/grc.sqlite3
```

Open <http://127.0.0.1:8765/> for the dashboard. The database directory is created on first start, the synthetic
asset inventory (`grc/examples/assets.json`) is loaded and checked (an invalid file stops start-up with exit code 2),
and synthetic organisational controls and the AI register are seeded once.

If port 8765 is taken (for example by another team's console), start GRC with `--port 8780` and point Red's gateway at
`http://127.0.0.1:8780`.

## 3. Enforced roles (optional)

```powershell
python grc\tools\make_users.py grc\var\users.json ciso-01:ciso owner-web:risk_owner:WEB-01 compliance-01:compliance_officer auditor-01:auditor admin-01:administrator viewer-01:viewer
python grc\server.py --db grc\var\grc.sqlite3 --users grc\var\users.json
```

The tool prints each token once and stores only SHA-256 digests. `grc/var/` is git-ignored; never commit tokens.
Paste a token into the dashboard's "Bearer token" box and press *Sign in*.

## 4. Optional local LLM

```powershell
$env:GRC_LLM_BASE_URL = "http://127.0.0.1:11434/v1"
$env:GRC_LLM_MODEL = "qwen2.5:3b"        # after: ollama pull qwen2.5:3b
$env:GRC_LLM_FALLBACK_MODEL = ""               # optional second model
$env:GRC_LLM_MONTHLY_TOKEN_BUDGET = "2000000"  # optional cap
python grc\server.py --db grc\var\grc.sqlite3
```

Check the connection at <http://127.0.0.1:8765/api/v1/ai/status?probe=1>. With Docker, copy `grc/.env.example` to
`grc/.env` and add `--env-file grc/.env` to the compose command.

Remote endpoints are refused unless `GRC_LLM_ALLOW_REMOTE=1`; use that only with synthetic data, and add the
provider's published prices to `grc/config/llm_pricing.json` first so cost estimates are not "unpriced".

## 5. Docker

```bash
docker compose -f grc/docker-compose.yml up --build      # run from the repository root
```

The image installs poppler and Tesseract (English), runs as a non-root user, keeps the database in the
`grc-data` volume and publishes the port on `127.0.0.1` only. To use roles, uncomment the `users.json` mount and
`command` lines in `grc/docker-compose.yml`. With Ollama on the host, set
`GRC_LLM_BASE_URL=http://host.docker.internal:11434/v1`.

> Verification status: `docker compose config` passes. The image build could not be completed in the build environment
> because Docker Hub was blocked by its network policy. Run the command above on a normal machine and record the result.

## Check PDF and OCR support

`python grc/diagnostics.py` (or `GET /api/v1/diagnostics`) lists PDF and OCR availability, installed languages, versions
and what to install. It exits with code 1 if PDF extraction or English OCR is missing; the Docker build runs it.
On Windows, install Poppler and Tesseract and add both to `PATH`.

**Optional Arabic source documents.** Text-layer PDFs need only `pypdf`. Scanned ones also need the Arabic pack and
`GRC_OCR_LANGS=ara+eng`; with Docker set `GRC_OCR_EXTRA_PACKAGES=tesseract-ocr-ara` in `grc/.env` before building.

## Upgrading an existing database

Assets that lack mandatory fields are quarantined (see ADR-005). Stop the server, then:

```bash
python grc/tools/migrate_assets.py --db grc/var/grc.sqlite3                                # report only
python grc/tools/migrate_assets.py --db grc/var/grc.sqlite3 --values values.json --apply  # confirmed values
```

## 6. Benchmark

```bash
python grc/tools/benchmark.py --requests 1000 --out grc/docs/benchmark_results.json
```

## 7. Integrated run with Red

Start GRC first, then run Red in integrated mode (its default GRC URL is `http://127.0.0.1:8765`). Red reads
`GET /api/v1/assets/profile` and posts verified findings. Blue incidents can be posted to `POST /api/v1/incidents`
using `contracts/schemas/incident.schema.json`.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `error: grc/examples/assets.json: … exceeds MTD` at start-up | An asset violates RTO + WRT ≤ MTD. Fix the file. |
| `OSError: [Errno 98] Address already in use` | Another process uses the port; use `--port`. |
| Upload returns `code: no_text` | Scanned PDF without Tesseract, or `GRC_OCR=off`. |
| Upload returns `code: encrypted_pdf` | Remove the password first. |
| Dashboard says "Not authorized" | Enforced mode; sign in with a token whose role allows the action. |
| `/health` shows `llm: down` | The model server is not running; GRC continues in deterministic mode. |
