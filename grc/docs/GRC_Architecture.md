# GRC architecture (CNC 419)

GRC is one Python process (`grc/server.py`) with a SQLite database and a single-page dashboard (`grc/dashboard.html`).
It binds to `127.0.0.1:8765` by default. Red and Blue talk to it over the shared REST contracts in `contracts/schemas`.
Decisions behind this shape are recorded in `docs/adr/`.

## Mapping to the SRS five-layer architecture

The SRS (section 1.2) asks every subsystem to organise its components into five logical layers.
The diagram shows where each GRC module sits. Arrows are calls or data flow.

```mermaid
flowchart TB
  subgraph L1["1. User Experience Layer"]
    DASH["dashboard.html<br/>8 sections, 23 pages,<br/>role workspaces"]
  end
  subgraph L2["2. Business Services Layer"]
    COMP["Cross-framework compliance engine<br/>standards_engine.py (M09, E03)"]
    RISK["Pluggable ISRM: 7 methods<br/>governance.py (M10-01, M10-03/04)"]
    OPT["Budget optimizer, 0/1 knapsack<br/>optimizer.py (M11-02)"]
    BIA["BIA, recovery sites, SLA audit,<br/>breach clocks, AAR<br/>recovery.py, sla.py, resilience.py (M12)"]
    POL["Policy hierarchy<br/>policies.py (M08-03)"]
  end
  subgraph L3["3. Identity, Safety & Governance Layer"]
    AUTH["RBAC, 6 roles, signed approvals,<br/>Red and Blue service identities<br/>auth.py (M11-03, E04)"]
    AIREG["ISO 42001 AI register,<br/>prompt-injection checks (M08-04)"]
    AUDIT["Hash-chained audit log"]
  end
  subgraph L4["4. Intelligence & Assets Layer"]
    RAG["Clause-level RAG with grounding<br/>rag.py (M08-02, E06)"]
    ING["PDF ingestion, English OCR<br/>ingest.py (M08-02)"]
    LLM["Optional local LLM, fallback model,<br/>FinOps meter: llm.py, finops.py (E05, E06)"]
    CORPUS["Knowledge base: 7 frameworks,<br/>118 records — standards/*.json"]
    MATH["Deterministic calculators:<br/>risk scores, RTO+WRT≤MTD, knapsack"]
  end
  subgraph L5["5. Integration & Data Persistence Layer"]
    API["REST API /api/v1 (API-01..04)<br/>JSON Schema + SARIF 2.1.0, OpenAPI 3.0"]
    DB[("SQLite: evidence, treatments,<br/>audit_log, documents, policies,<br/>recovery_plans, ai_usage, …")]
  end
  RED["Red (CNC 418)"] -- "GET assets/profile · POST findings / SARIF" --> API
  BLUE["Blue (CNC 411)"] -- "POST incidents" --> API
  DASH --> API
  API --> AUTH --> AUDIT --> DB
  API --> COMP & RISK & OPT & BIA & POL
  COMP --> RAG --> CORPUS
  COMP --> ING
  RAG --> LLM
  RISK --> MATH
  OPT --> MATH
  BIA --> MATH
  API --> XAI["Blue explanations, read-only<br/>xai.py (M01-05)"] --> DB
  POL --> AIREG
  RISK & BIA & COMP & POL --> DB
```

| SRS layer | GRC components | Modules |
|---|---|---|
| 1. User Experience | `dashboard.html` (8 sections, 23 pages, CSV/JSON export, live breach countdowns), `timeline.py` and `finops.py` pages (`/timeline`, `/finops`) | M01, M09, M12, E07 |
| 2. Business Services | `standards_engine.py`, `obligations.py`, `governance.py`, `optimizer.py`, `recovery.py`, `resilience.py`, `sla.py`, `policies.py`, `xai.py` | M01-05, M09, M10, M11, M12, E03 |
| 3. Identity, Safety & Governance | `auth.py`, CISO sign-off in `server.py`, AI register checks in `policies.py`, `audit_chain.py`, `quality.py` (AI release gate) | M08, M11-03, M12, E04 |
| 4. Intelligence & Assets | `assets.py`, `diagnostics.py`, `rag.py`, `ingest.py`, `llm.py`, `finops.py`, `standards/*.json`, deterministic calculators | M08, M09, M10, M11, E05, E06 |
| 5. Integration & Persistence | `server.py` (route tables), `openapi.py`, `storage.py`, `contracts/schemas`, SQLite | M01, E08 |

## Request path

1. `Handler.safely()` wraps every request: database errors become `503 {error, reference}`, other errors `500`,
   never a stack trace.
2. The body is size-checked (`GRC_MAX_BODY_MB`, `GRC_MAX_UPLOAD_MB` for uploads), parsed and validated against the
   JSON Schema for the endpoint. Invalid input gets `422` with the failing path.
3. `auth.Directory` identifies the caller from `Authorization: Bearer …` and checks the permission for human decisions. For findings and
   incidents this happens before the body is parsed: only `svc-red`, `svc-blue` or an administrator may send them (ADR-006).
4. The handler runs the business service, writes to SQLite, appends the audit entry, then sends the response.

## Data model (SQLite tables)

| Table | Holds |
|---|---|
| `evidence` | Verified findings and incidents, keyed by kind, run and record ID (idempotent) |
| `risk_history` | Inherent and residual score after every event |
| `treatments` | Treatment versions with workflow state and signatures |
| `audit_log` | Hash-chained record of every write and actor |
| `asset_versions` | Published asset profile versions |
| `recovery_plans` | Versioned plans with validation status |
| `documents`, `compliance_reports` | Ingested regulatory documents, versions and mapping reports |
| `mapping_reviews`, `crosswalk_reviews`, `conflict_reviews`, `threat_reviews` | Human decisions on mappings, crosswalk links, conflicts and threats |
| `sla_audits`, `sla_reviews` | Supplier SLA audits and the human decision on each finding |
| `policies` | Generated policy, standard and SOP versions and approvals |
| `breach_clocks` | Statutory clocks and their history |
| `ai_usage` | One row per LLM call (tokens, latency, model, cost or "unpriced") |
| `ai_degradations`, `ai_quality_checks` | Each fall from the primary model, and each quality gate result |
| `settings` | The asset inventory this database belongs to (ADR-007) |
| `optimizer_runs` | Stored optimizer inputs and results |
| `org_controls`, `ai_systems` | Synthetic organisational controls and AI register (seeded once) |

## Asset validation and document language

`assets.py` is the only place an asset profile is judged valid; the API, import, start-up and stored versions call it
(ADR-005). The platform is English only: `ingest.py` refuses documents that contain another script, so stored evidence, citations
and answers are always English. The text as extracted is kept next to the repaired text.

## Blue's explanations (M01-05)

`POST /incidents` accepts an optional `xai_explanation` (`grc/schemas/xai_explanation.schema.json`). The shared contract in
`contracts/` is unchanged and incidents without it are still accepted. `xai.py` checks its shape, stores what Blue sent and
shows it in incident details, risk evidence, the timeline and the after-action review. No risk, treatment or approval code reads
it. A missing explanation is reported as missing; GRC never writes one.

## Provenance

Every result says where it came from: `verified` (Red proof or Blue containment), `deterministic`, `rule_based`,
`deterministic_graph_analysis`, `ai_inferred` (pending human review) or `human_approved`. Only `verified` evidence
changes risk; only `human_approved` decisions change treatment state.

## Deployment

- Local: `python grc/server.py --db grc/var/grc.sqlite3` (see `GRC_Installation_Guide.md`).
- Container: `grc/Dockerfile` (Python 3.12 slim, poppler, tesseract with English, non-root user,
  health check on `/api/v1/health`) and `grc/docker-compose.yml` (port published on loopback only, named volume).
- Overlays: `compose.rbac.yml` (sign-in for people and services), `compose.team.yml` (team inventory, own volume), `compose.ai.yml` (local model
  for GRC alone), `compose.platform.yml` (sign-in and the model inside the root file, beside Blue's own `ollama` service).
- Lab: the same container behind FW-CTRL and CTRL-GRC in EVE-NG (`eve-ng/README.md`).
