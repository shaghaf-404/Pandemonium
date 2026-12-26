# GRC installation guide

**The demonstration deployment is Docker Compose** (section 5), as the course requires. Python without Docker is for development and tests.
GRC needs Python 3.10 or newer. Everything else is optional.

| Component | Needed for | Install |
|---|---|---|
| Python 3.10+ and `pip` | Everything | python.org or your package manager |
| `jsonschema` | Runtime | `pip install -r grc/requirements.txt` |
| `pyyaml`, `reportlab` | Running the tests | `pip install -r grc/requirements-dev.txt` |
| poppler (`pdftotext`, `pdfinfo`, `pdftoppm`) | PDF upload | Linux: `apt install poppler-utils`; Windows: poppler release zip, add `bin` to PATH |
| Tesseract with `eng` | Scanned PDFs (OCR) | Linux: `apt install tesseract-ocr tesseract-ocr-eng`; Windows: UB Mannheim installer |
| Ollama (or any OpenAI-compatible local server) | Optional AI assistance | ollama.com, then `ollama pull qwen2.5:1.5b` |

Without poppler, text uploads still work and PDF uploads return a clear error. Without Tesseract, scanned pages are
reported as having no text. Without an LLM, every feature runs in deterministic mode.

## 1. Windows: every command

Open PowerShell from the repository root directory.

```powershell

# 1. Check the branch: it must print main
git branch --show-current
git status --short

# 2-3. Create the virtual environment, activate it and install the packages
python -m venv grc\.venv
grc\.venv\Scripts\Activate.ps1
python -m pip install -r grc\requirements-dev.txt

# 4. Start GRC with Python (stop it with Ctrl+C; the data stays in grc\var)
python grc\server.py --db grc\var\grc.sqlite3

# 5. Or start it with Docker Compose. Use one of the two, not both: they share port 8765
docker compose -f grc/docker-compose.yml up --build -d

# 6. Optional AI with Ollama
ollama pull qwen2.5:1.5b
if (-not (Test-Path grc\.env)) { Copy-Item grc\.env.example grc\.env }
notepad grc\.env          # set GRC_LLM_MODEL=qwen2.5:1.5b, save, restart GRC

# 7. Health
Invoke-RestMethod http://127.0.0.1:8765/api/v1/health

# 8. Demonstration users and database, separate from your own data; existing tokens are kept
python grc\tools\demo.py serve

# 9. Dashboard (new terminal)
Start-Process http://127.0.0.1:8765/

# 10. Demonstration data (new terminal, while "serve" runs)
python grc\tools\demo.py load

# 11. All tests: "Ran 408 tests ... OK". OCR tests are skipped without Tesseract
python -m unittest discover -s grc/tests -v

# 12. Rehearse the complete demonstration on a temporary database
python grc\tools\demo.py check

# 13. Stop without deleting data: Ctrl+C for Python; for Docker
docker compose -f grc/docker-compose.yml down
```

If PowerShell refuses to run `Activate.ps1`, use `grc\.venv\Scripts\python` instead of `python`. If port 8765 is in use (Blue's console
uses it too), add `--port 8780` and point Red's gateway at `http://127.0.0.1:8780`.

To get the code the first time: `git clone --branch main https://github.com/shaghaf-404/Pandemonium.git`, then
`cd Pandemonium`.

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
ollama pull qwen2.5:1.5b
Copy-Item grc\.env.example grc\.env
notepad grc\.env          # set GRC_LLM_MODEL=qwen2.5:1.5b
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

This starts a development instance without sign-in. For a demonstration use the script, which adds sign-in for people and
services, a local model and all checks:

```bash
bash grc/setup-demo.sh                          # demo inventory, tokens in ~/.grc-demo
GRC_INVENTORY=team bash grc/setup-demo.sh       # proposed team inventory, own volume, tokens in ~/.grc-team
GRC_AI=0 bash grc/setup-demo.sh                 # no model
bash grc/setup-demo.sh --platform               # isolated copy inside the root Compose file, port 8877
```

Run it again to start after a stop. It keeps accounts, tokens, records and models, and never removes a volume. Both inventories use port
8765, so the second command replaces the running container and leaves the other volume untouched.

| File | Adds |
|---|---|
| `docker-compose.yml` | GRC, port on `127.0.0.1` only, volume `grc-data`, non-root user, Poppler and Tesseract (English) |
| `compose.rbac.yml` | Sign-in for people and for the Red and Blue services |
| `compose.team.yml` | Team inventory in volume `grc-team-data` |
| `compose.ai.yml` | Ollama for GRC alone, reachable only from GRC |
| `compose.platform.yml` | GRC with sign-in and its own model service `grc-ollama` inside the root `docker-compose.yml`, selected with `PANDEMONIUM_GRC_FILE` ([platform check](../Platform-check.md)) |

| Variable | Default | Meaning |
|---|---|---|
| `GRC_HOST_PORT` | 8765 | Port on this computer |
| `GRC_ASSET_INVENTORY` | `demo` | `demo` or `team`; tied to the database |
| `GRC_INGEST_AUTH` | empty | `required`, `open`, or empty: see [service authentication](GRC_Service_Authentication.md) |
| `GRC_RED_SERVICE_TOKEN_SHA256`, `GRC_BLUE_SERVICE_TOKEN_SHA256` | empty | Digests, when no services file is used |
| `GRC_LLM_MODEL` | `qwen2.5:1.5b` with `compose.ai.yml` | Local model |
| `GRC_OLLAMA_IMAGE` | `ollama/ollama:latest` | Pin a version or digest for a repeatable setup |
| `GRC_INVENTORY`, `GRC_AI`, `GRC_PROJECT` | `demo`, `1`, `grc` | For `setup-demo.sh` only |

**Computer with 4 GB of memory.** Use qwen2.5:1.5b or `GRC_AI=0`, keep one model loaded (already set), and do not start Blue's stack next to it.
Run the tests without Docker: they need no container.

**Upgrade of an existing sign-in setup.** The first start of this version creates `services.json` beside the existing users. Users and their
tokens stay valid. From then on Red and Blue need their service tokens.

**Whole platform with sign-in**, once Red and Blue send their tokens:
`PANDEMONIUM_GRC_FILE=compose.platform.yml docker compose up -d`. Create the two account files in the
`pandemonium_grc-data` volume first, with the same two tools.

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
`GET /api/v1/assets/profile` and posts verified findings. With sign-in, Red needs its service token
([handoff](handoff/Red_Interoperability_Handoff.md)).

## 8. Integrated run with Blue

Set `PANDEMONIUM_GRC_URL` in `blue/.env` to the GRC address, for example `http://host.docker.internal:8765` on the same computer, and start
Blue again (`blue/README.md`). Blue then reads asset criticality from GRC and posts each finished incident, with its explanation,
to `POST /api/v1/incidents`. If GRC is down, Blue queues the incident and sends it later. With sign-in, Blue needs its service token first: a refused
incident is not sent again by itself ([handoff](handoff/Blue_Evidence_and_XAI_Handoff.md)).

## 9. Whole platform and the EVE-NG lab

`docker compose up -d --build` in the repository root starts Red, GRC (development mode) and the lab targets together. Do not run it next to the
GRC-only stack: both use port 8765. To reach GRC from the EVE-NG lab, follow [`eve-ng/README.md`](eve-ng/README.md).

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `error: grc/examples/assets.json: … exceeds MTD` at start-up | An asset violates RTO + WRT ≤ MTD. Fix the file. |
| `OSError: [Errno 98] Address already in use` | Another process uses the port; use `--port`. |
| Upload returns `code: no_text` | Scanned PDF without Tesseract, or `GRC_OCR=off`. |
| Upload returns `code: encrypted_pdf` | Remove the password first. |
| Findings or incidents get 401 | The service token is missing or wrong. See [service authentication](GRC_Service_Authentication.md) |
| `holds records of the 'demo' asset inventory` | A database keeps one inventory. Use `compose.team.yml` or another `--db` |
| Dashboard says "Not authorized" | Enforced mode; sign in with a token whose role allows the action. |
| `/health` shows `llm: down` | The model server is not running; GRC continues in deterministic mode. |
