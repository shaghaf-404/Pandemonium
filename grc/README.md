# Pandemonium GRC (CNC 419)

GRC turns verified Red findings and Blue incidents into risk, compliance and recovery decisions. It is one Python
service with a SQLite database and a dashboard. It works alone with synthetic data, or connected to Red and Blue.
The interface, documents and output are in English; documents in other languages are refused.

```mermaid
flowchart LR
  RED["Red (CNC 418)"] -- "POST findings, svc-red token" --> API
  BLUE["Blue (CNC 411)"] -- "POST incidents, svc-blue token" --> API
  API -- "GET assets/profile" --> RED
  API -- "GET assets/profile" --> BLUE
  USER["CISO, compliance officer,<br/>risk owner, auditor"] --> UI["Dashboard"] --> API
  subgraph GRC["GRC service"]
    API["REST API, roles, validation"] --> CORE["Compliance mapping, risk methods,<br/>optimizer, BIA, SLA, reviews"]
    CORE --> DB[("SQLite: evidence, decisions,<br/>hash-chained audit log")]
    CORE --> KB["7 frameworks, uploaded regulations"]
  end
  CORE -. "optional" .-> LLM["Local model (Ollama)"]
```

**Prerequisites:** Docker with Compose, or Python 3.10 or newer. Poppler, Tesseract and Ollama are optional and already handled by Docker,
except Ollama. Full layer diagram: [architecture](docs/GRC_Architecture.md). API reference: [API documentation](docs/GRC_API_Documentation.md).

## Start with Docker: sign-in and a local model (Linux)

From the repository root, use Bash with Docker Engine and the Compose plugin.

```bash
bash grc/setup-demo.sh
```

Run as your normal user. The first run needs internet access for images and Qwen.
The script uses the standalone Compose project `grc` and reuses its named volumes.
It may recreate the service containers. Avoid running another stack on port 8765, or set `GRC_HOST_PORT`.
Accounts are created only when they do not exist yet. The private files `~/.grc-demo/tokens.txt` (people) and
`~/.grc-demo/service-tokens.txt` (Red and Blue) stay outside Git and out of screenshots. Existing tokens
cannot be recovered from the database. Never delete the demo's named volumes to restart it.

| Variant | Command |
|---|---|
| Without a model, for a computer with little memory | `GRC_AI=0 bash grc/setup-demo.sh` |
| Proposed team inventory, in its own volume and with its own tokens | `GRC_INVENTORY=team bash grc/setup-demo.sh` |

Open http://127.0.0.1:8765/ on the Docker host or forward that loopback port
over SSH. Sign in with the token for compliance-01. The startup probe checks
model availability. To test inference, ask a compliance question and check
`/api/v1/ai/status?probe=1` for a successful request and token usage.
This setup does not seed incidents, start other teams' services or test integration.
Run the same script again to start the demo after a stop.

## Start for development, without sign-in

This mode accepts findings and incidents without a token and is for one isolated computer. The demonstration uses the script above.

**Docker** (from the repository root; nothing else to install):

```powershell
docker compose -f grc/docker-compose.yml up --build
```

**Python 3.10 or newer** (Windows PowerShell), for development and tests only:

```powershell
py -3 -m venv grc\.venv
grc\.venv\Scripts\python -m pip install -r grc\requirements.txt
grc\.venv\Scripts\python grc\server.py --db grc\var\grc.sqlite3
```

Open <http://127.0.0.1:8765/>. PDF upload without Docker also needs Poppler, and scanned PDFs need Tesseract
([installation guide](docs/GRC_Installation_Guide.md)).

**AI is optional.** Install Ollama, run `ollama pull qwen2.5:1.5b`, copy `grc/.env.example` to `grc/.env`, set
`GRC_LLM_MODEL=qwen2.5:1.5b` and restart. Without a model, rules and retrieval keep every feature working.

## Demonstration

```powershell
grc\.venv\Scripts\python grc\tools\demo.py check   # rehearses every step on a temporary database
grc\.venv\Scripts\python grc\tools\demo.py serve   # own database and users in grc\var\demo; never deletes anything
```

Script: [`docs/GRC_Demo_Script.md`](docs/GRC_Demo_Script.md).

## Try it with synthetic data (development mode)

```powershell
$B = "http://127.0.0.1:8765/api/v1"
Invoke-RestMethod "$B/findings"  -Method Post -ContentType "application/json" -InFile grc\examples\finding.json
Invoke-RestMethod "$B/incidents" -Method Post -ContentType "application/json" -InFile grc\examples\incident.json
```

Risk on WEB-01 rises from 8 to 20 with the finding and falls back to 8 after containment. Then upload
`grc\examples\vendor_sla.pdf` under *Business Impact and Resilience > SLA auditing* and
`grc\examples\unseen_health_directive.pdf` under *Compliance and Regulatory Intelligence > Regulatory document upload*.

## Where things are

| File | Purpose | SRS |
|---|---|---|
| `server.py` | HTTP API: route tables, validation, authorization, audit | M01, E08 |
| `storage.py` | SQLite tables, first-start data, state after a restart | M01 |
| `assets.py`, `recovery.py` | Asset rules; RTO + WRT ≤ MTD and RPO checks | M01, M12-01 |
| `ingest.py`, `rag.py` | PDF text, English OCR, clauses; grounded answers with citations | M08-02 |
| `obligations.py` | Reads duties, prohibitions, conditions and exceptions in a clause | M09-02, E03 |
| `standards/`, `standards_engine.py` | Seven frameworks, mapping, gaps, conflicts | M08-01, M09, E03 |
| `policies.py` | Policy drafts and the ISO/IEC 42001 AI register | M08-03, M08-04 |
| `governance.py` | Seven risk methods, recovery sites, after-action review | M10, M12-02, M12-04 |
| `resilience.py` | Dependencies, STRIDE, single points of failure, breach deadlines | M10-02, M12-03 |
| `sla.py` | Supplier SLA analysis, comparison with incident times | M12-02, M12-04 |
| `xai.py` | Shows Blue's explanation of an incident; never changes risk | M01-05 |
| `tools/evaluate_ai.py`, `examples/evaluation_questions.json` | 38 compliance questions and their scoring | E06 |
| `tools/check_inventory.py` | Dry run for an asset inventory | M01-01 |
| `tools/demo.py` | Separate demonstration environment and rehearsal | |
| `optimizer.py` | Budget knapsack | M11-02 |
| `auth.py`, `tools/make_services.py`, `tools/evidence_relay.py` | Roles, tokens, signatures; Red and Blue service identities | M11-03, E04 |
| `llm.py`, `finops.py` | Local model client with fallback; tokens, cost, budget | E05, E06 |
| `quality.py` | Release gate for AI answers and explanations | E06 |
| `audit_chain.py`, `timeline.py` | Tamper-evident audit log; one timeline per exercise run | E04, E07 |
| `dashboard.html` | The whole interface | M01-06 |

## Interface for Red and Blue

| Call | Who | Rule |
|---|---|---|
| `GET /api/v1/assets/profile` | Red, Blue | Shared asset register; `?asset_id=` returns one |
| `POST /api/v1/findings` | Red | Only verified findings, as JSON or SARIF 2.1.0 |
| `POST /api/v1/incidents` | Blue | Incident with UTC timeline and containment status |

Both POST calls answer 201 for a new record, 200 for an identical repeat, 409 for a changed repeat, 422 for invalid
data, and 401 or 403 without the right [service token](docs/GRC_Service_Authentication.md). Use the same `exercise_run_id` and `asset_id` on both sides. Blue also sends `xai_explanation`
(`schemas/xai_explanation.schema.json`, optional); without it GRC shows that no explanation was provided. All operations: [`docs/openapi.yaml`](docs/openapi.yaml).

## Tests

```powershell
grc\.venv\Scripts\python -m pip install -r grc\requirements-dev.txt
grc\.venv\Scripts\python -m unittest discover -s grc/tests -v
```

## Documents

[Traceability](docs/GRC_SRS_Traceability.md) · [Gap analysis](docs/GRC_Gap_Analysis.md) · [Design questions](docs/GRC_Design_Questions.md) ·
[Architecture](docs/GRC_Architecture.md) · [API](docs/GRC_API_Documentation.md) ·
[RBAC role model](docs/GRC_RBAC_Role_Model.md) · [Service authentication](docs/GRC_Service_Authentication.md) ·
[Handoff to Blue](docs/handoff/Blue_Evidence_and_XAI_Handoff.md) · [Handoff to Red](docs/handoff/Red_Interoperability_Handoff.md) · [Installation](docs/GRC_Installation_Guide.md) · [User guide](docs/GRC_User_Guide.md) ·
[AI governance](docs/GRC_AI_Governance.md) · [FinOps](docs/GRC_FinOps.md) · [Test report](docs/GRC_Test_Report.md) ·
[Limitations](docs/GRC_Limitations.md) · [Pre-submission checklist](docs/deliverables/GRC_Pre_Submission_Checklist.md) · [EVE-NG lab](docs/eve-ng/README.md) · [Team asset draft](docs/Team-asset-draft.md) · [Demo script](docs/GRC_Demo_Script.md) ·
[Report, canvas and presentation](docs/deliverables/)

All supplied data is synthetic. Framework records are team-written summaries, not the official texts.
