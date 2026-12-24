# GRC installation guide

GRC needs Python 3.10 or newer. Everything else is optional.

| Component | Needed for | Install |
|---|---|---|
| Python 3.10+ and `pip` | Everything | python.org or your package manager |
| `jsonschema` | Runtime | `pip install -r grc/requirements.txt` |
| `pyyaml`, `reportlab` | Running the tests | `pip install -r grc/requirements-dev.txt` |
| poppler (`pdftotext`, `pdfinfo`, `pdftoppm`) | PDF upload | Linux: `apt install poppler-utils`; Windows: poppler release zip, add `bin` to PATH |
| Tesseract with `eng` | Scanned PDFs (OCR) | Linux: `apt install tesseract-ocr tesseract-ocr-eng`; Windows: UB Mannheim installer |
| Ollama (or any OpenAI-compatible local server) | Optional AI assistance | ollama.com, then `ollama pull qwen2.5:3b` |

Without poppler, text uploads still work and PDF uploads return a clear error. Without Tesseract, scanned pages are
reported as having no text. Without an LLM, every feature runs in deterministic mode.

## 1. Windows: every command

PowerShell, from the project folder. `C:\Users\hp\Pandemonium-GRC` is the team's folder; use your own path if it differs.

```powershell
cd C:\Users\hp\Pandemonium-GRC

# 1. Check the branch: it must print feature/grc-srs-completion
git branch --show-current
git status --short

# 2-3. Create the virtual environment, activate it and install the packages
py -3 -m venv grc\.venv
grc\.venv\Scripts\Activate.ps1
python -m pip install -r grc\requirements-dev.txt

# 4. Start GRC with Python (stop it with Ctrl+C; the data stays in grc\var)
python grc\server.py --db grc\var\grc.sqlite3

# 5. Or start it with Docker Compose. Use one of the two, not both: they share port 8765
docker compose -f grc/docker-compose.yml up --build -d

# 6. Optional AI with Ollama
ollama pull qwen2.5:3b
if (-not (Test-Path grc\.env)) { Copy-Item grc\.env.example grc\.env }
notepad grc\.env          # set GRC_LLM_MODEL=qwen2.5:3b, save, restart GRC

# 7. Health
Invoke-RestMethod http://127.0.0.1:8765/api/v1/health

# 8. Demonstration users and database, separate from your own data; existing tokens are kept
python grc\tools\demo.py serve

# 9. Dashboard (new terminal)
Start-Process http://127.0.0.1:8765/

# 10. Demonstration data (new terminal, while "serve" runs)
python grc\tools\demo.py load

# 11. All tests: "Ran 199 tests ... OK". OCR tests are skipped without Tesseract
python -m unittest discover -s grc/tests -v

# 12. Rehearse the complete demonstration on a temporary database
python grc\tools\demo.py check

# 13. Stop without deleting data: Ctrl+C for Python; for Docker
docker compose -f grc/docker-compose.yml down
```

If PowerShell refuses to run `Activate.ps1`, use `grc\.venv\Scripts\python` instead of `python`. If port 8765 is in use (Blue's console
uses it too), add `--port 8780` and point Red's gateway at `http://127.0.0.1:8780`.

To get the code the first time: `git clone https://github.com/shaghaf-404/Pandemonium.git`, then
`git switch feature/grc-srs-completion`.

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

## 3. Enforced roles (optional)

```powershell
python grc\tools\make_users.py grc\var\users.json ciso-01:ciso owner-web:risk_owner:WEB-01 compliance-01:compliance_officer auditor-01:auditor admin-01:administrator viewer-01:viewer
python grc\server.py --db grc\var\grc.sqlite3 --users grc\var\users.json
```

The tool prints each token once and stores only SHA-256 digests. Users that already exist keep their token. `grc/var/` is git-ignored; never commit tokens.
Paste a token into the dashboard's "Bearer token" box and press *Sign in*.

## 4. Optional local AI model

Install Ollama, then:

```powershell
ollama pull qwen2.5:3b
Copy-Item grc\.env.example grc\.env
notepad grc\.env          # set GRC_LLM_MODEL=qwen2.5:3b
```

Restart GRC. Docker Compose and `python grc/server.py` both read `grc/.env`, and `GRC_LLM_PROVIDER=ollama` finds Ollama on this
computer in both cases. Check it at <http://127.0.0.1:8765/api/v1/ai/status?probe=1> or on the *AI governance* page. If a
container cannot reach Ollama on Linux, start Ollama with `OLLAMA_HOST=0.0.0.0`. On a computer without a GPU an answer takes
7 to 40 seconds; the button counts the seconds. An unchanged question reuses the earlier answer (`GRC_LLM_CACHE=0` turns that off).

Remote endpoints are refused unless `GRC_LLM_ALLOW_REMOTE=1`; use that only with synthetic data, and add the
provider's published prices to `grc/config/llm_pricing.json` first so cost estimates are not "unpriced".

## 5. Docker

```bash
docker compose -f grc/docker-compose.yml up --build      # run from the repository root
```

The image installs poppler and Tesseract (English), runs as a non-root user, keeps the database in the
`grc-data` volume and publishes the port on `127.0.0.1` only. To use roles, uncomment the `users.json` mount and
`command` lines in `grc/docker-compose.yml`.

```powershell
docker compose -f grc/docker-compose.yml ps        # STATUS must show (healthy)
docker compose -f grc/docker-compose.yml restart   # data is kept
docker compose -f grc/docker-compose.yml down      # the data stays in the grc-data volume
```

What was verified and what was not is in `GRC_Test_Report.md`, section Docker.

## Check PDF and OCR support

`python grc/diagnostics.py` (or `GET /api/v1/diagnostics`) lists PDF and OCR availability, installed languages, versions
and what to install. It exits with code 1 if PDF extraction or English OCR is missing; the Docker build runs it.
On Windows, install Poppler and Tesseract and add both to `PATH`.

Only English documents are accepted, so the English Tesseract model is the only language pack needed.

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
