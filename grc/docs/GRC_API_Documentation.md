# GRC API documentation

Base URL: `http://127.0.0.1:8765/api/v1`. The machine-readable contract is `grc/docs/openapi.yaml` (OpenAPI 3.0.3),
also served live at `GET /api/v1/openapi.json`. Both are generated from `grc/openapi.py`; a test fails if a route
is added to the server without being documented, or if the YAML file is out of date
(`python grc/openapi.py > grc/docs/openapi.yaml` regenerates it).

## Conventions

| Topic | Rule |
|---|---|
| Format | JSON, UTF-8. Request bodies are validated with JSON Schema (draft-07) from `contracts/schemas` and `red/schemas`. |
| Time | ISO 8601 UTC (`2026-12-21T09:00:00Z`). |
| Correlation | `exercise_run_id` (pattern `run-NNNN`) and `asset_id` link Red, Blue and GRC records. |
| Validation errors | `422 {"error": "..."}` naming the failing field; BIA errors add `subject` and `violations` (see below). Malformed JSON is 422 too. GET with bad query parameters gets 400. |
| Authorization | `Authorization: Bearer <token>` when users are configured. A malformed header, an unknown token or a role without the permission gets `403` with the reason. Findings and incidents need a service token unless GRC runs in open development mode; there a missing or invalid token gets `401`. See [GRC_Service_Authentication.md](GRC_Service_Authentication.md). |
| Other web sites | A POST without a token from a page of another web site gets `403` (`Origin`, `Host` and `Sec-Fetch-Site` are checked). Programs send no `Origin` and are not affected. |
| Conflicts | `409` when a resubmission changes an immutable record or a decided policy is decided again. |
| Idempotency | Re-sending an identical finding, incident or treatment returns the stored record (200) and changes nothing. |
| Server errors | `503 {"error": "Storage temporarily unavailable; retry later", "reference": "…"}` or `500 {"error": "Internal error", "reference": "…"}`. No stack traces. |
| Slow clients | A connection silent for 30 seconds is closed (408 if the body is incomplete). |
| Limits | Body ≤ `GRC_MAX_BODY_MB` (1 MB); `/compliance/map` and `/sla/audit` ≤ `GRC_MAX_UPLOAD_MB` (40 MB). Larger or empty bodies get 422. |
| Audit | Every write, and every refusal of a known identity, is appended to a hash-chained audit log (`GET /audit-log`). The log is append-only in storage, and `GET /audit-log/verify` reports `OK` or the first broken link. A cut at the end is found only with a head hash that was saved outside GRC: `?anchor=<hash>`. |

## Shared contract endpoints (Red and Blue)

### API-01 `GET /assets/profile`
Returns every asset profile, or one with `?asset_id=WEB-01`. Fields include `asset_id`, `hostname`, `ip_or_url`,
optional `confirmation` (`proposed|confirmed`), `criticality_tier` (`critical|high|medium|low`), `criticality_level` (1 = most critical), `rto_minutes`,
`wrt_minutes`, `mtd_minutes`, `rpo_minutes`, `applicable_standards`, `owner`, `profile_version`.
Every profile satisfies RTO + WRT ≤ MTD. Measured response time: see `benchmark_results.json`
(n = 1000, average 1.9 ms, p95 2.1 ms, loopback).

### API-03 `POST /findings`
A verified Red finding (`red/schemas/finding.schema.json`) or a SARIF 2.1.0 log. Rules:
`exploit_status` must be `verified`, `provenance` must not be `ai_inferred`, and `verification_state` must be
absent or `verified`; otherwise 422. Proof-of-concept payloads are dropped before storage. Duplicate chain steps are rejected.

```bash
# The service token stays in a file and out of the command line.
curl -s -H @<(sed -n 's/^svc-red /Authorization: Bearer /p' ~/.grc-demo/service-tokens.txt) -H "Content-Type: application/json" \
  -d @grc/examples/finding.json http://127.0.0.1:8765/api/v1/findings
```

### API-04 `POST /incidents`
A Blue incident (`contracts/schemas/incident.schema.json`) with timeline and containment status. An incident may
arrive before its finding; it is linked when the finding arrives. Timestamps out of order or without a time zone are rejected with 422.

The optional field `xai_explanation` carries why Blue raised the incident. Blue's SOAR sends it. Every part is optional; plain text is accepted too.

| Field | Meaning |
|---|---|
| `summary` | One or two sentences |
| `kind`, `detector`, `rule_title`, `matched` | `rule`, `correlation`, `ml` or `deception`; what fired and on which conditions |
| `model`, `score`, `threshold`, `confidence` | For a model: result against its threshold; confidence as low/medium/high or 0 to 1 |
| `top_features` | List of `{feature, value, shap}` |
| `playbook`, `containment_rationale` | Chosen response and why |

```json
"xai_explanation": {"kind": "rule", "summary": "One session read 40 object IDs in 30 seconds.", "confidence": "high"}
```

`GET /incidents?asset_id=WEB-01` returns incidents with `explanation: {available, text, ...}`. Without one, `available` is false and `text`
is "Explanation not provided by the source system." `completeness` gives `status` (`complete`, `incomplete`, `not_provided`, `unreadable`)
and the missing fields. The explanation never changes risk. A malformed one is 422.

## Asset profile validation

`POST /assets/profile` and `POST /assets/import` require `asset_id`, `hostname`, `ip_or_url`, `owner`,
`criticality_tier`, `rto_minutes`, `wrt_minutes`, `mtd_minutes`, `rpo_minutes` and `applicable_standards`
(`schemas/asset_profile.strict.schema.json`). A failure is HTTP 422 with a `violations` list, one entry per field, and
nothing is stored. A quarantined legacy asset answers 409 on `GET /assets/profile?asset_id=…`.

## Supplier SLA audit

`POST /sla/audit` takes `asset_id`, `source` and either `pdf_base64` or `text`. The answer lists `findings` (each with
`original_clause`, `citation`, `page`, `issue`, `explanation`, `severity`, `recommendation` and `review_status`), the measurable
`commitments`, and the asset's targets. Sending the same document again returns the stored audit (200). Errors are 422 with a
`code`: `unsupported_file`, `encrypted_pdf`, `corrupted_pdf`, `no_text`, `unsupported_language`, `invalid_base64`, `invalid_request`
or `not_an_sla`. `POST /sla/review` records `confirmed`, `dismissed` or `raised_with_supplier` with a rationale.

## Operations

`POST /compliance/map` returns `unsupported_language` (422) and stores nothing when the document or its name is not in
English, or when a scan cannot be read by English OCR. `POST /compliance/ask` refuses non-English questions (422).

`GET /api/v1/ai/status?probe=1` reports the model state; `GET /api/v1/diagnostics` reports PDF, OCR and dependency status.

### Answers of `POST /compliance/ask`

Optional request fields, both of a recorded exercise: `exercise_run_id` and `incident_id`. They only attribute the usage; an unknown ID returns 422.

New response fields; the earlier ones are unchanged:

| Field | Content |
|---|---|
| `reason` | Why there is no answer (`null` when there is one): `reference_not_found`, `reference_not_in_catalog`, `no_relevant_evidence`, `insufficient_control_detail`, `model_abstained`, `claims_rejected` |
| `references` | Each control or article found in the question, with `status`: `found`, `broader`, `partial`, `not_in_catalog`, `does_not_exist` |
| `notice` | Standing warnings of the records used, such as the legal check that the PDPL records still need |
| `evidence[].match` | `exact_reference` or `topic` |
| `claims[].provenance` | `deterministic` on text that GRC added from a record because the model left that source out |

`method` has one new value, `reference_lookup`: the question asked only what a named control says, so the record answers and no model is called.

## BIA validation error (example)

```json
{
  "error": "Invalid recovery configuration for asset: RTO 90 + WRT 30 = 120 minutes exceeds MTD 60 minutes by 60",
  "subject": "asset",
  "violations": [{"constraint": "RTO + WRT <= MTD", "field": "mtd_minutes", "rto_minutes": 90, "wrt_minutes": 30,
                   "planned_downtime_minutes": 120, "mtd_minutes": 60, "excess_minutes": 60,
                   "message": "RTO 90 + WRT 30 = 120 minutes exceeds MTD 60 minutes by 60"}]
}
```

## Treatment approval (M11-03)

`POST /treatments` with `decision` in `mitigate|transfer|avoid|accept` (and `policy_exception` where relevant).
Accept, transfer, avoid and policy exceptions go to `PENDING_CISO_APPROVAL`. Approval is a second `POST` of the same
treatment with `status: "approved"`, `provenance: "human_approved"`, an `approval_reason`, and the approver's token.
The approver must differ from the requester. Rejection uses `status: "rejected"` and `rejection_reason`.
`GET /treatments?exercise_run_id=…` returns each treatment with its history, `workflow_state` and `signature_valid`.

## All operations (59)

The OpenAPI file describes the 57 API operations; `/finops` and `/timeline` are HTML pages.

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/v1/assets/profile` | API-01: asset profiles (one with asset_id, all without) |
| POST | `/api/v1/assets/profile` | Publish a new asset profile version (BIA invariant enforced) |
| POST | `/api/v1/assets/import` | All-or-nothing import of asset profiles |
| POST | `/api/v1/findings` | API-03: verified finding (JSON) or Red SARIF 2.1.0 log; unverified findings get 422 |
| POST | `/api/v1/incidents` | API-04: Blue incident with timeline and containment status |
| GET | `/api/v1/incidents` | Blue incidents with their explanation, or a note that none was provided |
| GET | `/api/v1/whoami` | Current user, roles and permissions |
| GET | `/api/v1/audit-log` | Hash-chained audit log with integrity check |
| GET | `/api/v1/audit-log/verify` | Append-only chain verifier: `OK` or the first broken link; `anchor` finds a cut end |
| GET | `/api/v1/health` | Storage, LLM, corpus and auth health |
| GET | `/api/v1/ai/status` | AI state, model, latency, fallback, tokens (probe=1 checks the endpoint) |
| GET | `/api/v1/ai/quality-gates` | E06-01: release gate thresholds, pass/fail history and recorded provider degradations |
| GET | `/api/v1/diagnostics` | PDF and OCR availability, installed languages, dependency versions |
| GET | `/api/v1/finops` | E05-01: LLM usage, unit economics per module/run and budget-vs-actual |
| GET | `/finops` | Server-rendered FinOps admin page (tokens, cost, latency per module/run; budget vs actual) |
| GET | `/api/v1/frameworks` | Pre-loaded frameworks with version, coverage and source |
| GET | `/api/v1/frameworks/controls` | Controls of one framework |
| GET | `/api/v1/crosswalk` | Reviewed links between frameworks |
| POST | `/api/v1/compliance/map` | Upload text or a base64 PDF; extract, cite, map, detect conflicts, index |
| GET | `/api/v1/documents` | Ingested documents with versions and duplicate tracking |
| GET | `/api/v1/compliance/reports` | Mapping reports (one with report_id) with review history |
| POST | `/api/v1/compliance/ask` | Grounded question answering with citations or insufficient_evidence |
| POST | `/api/v1/compliance/reviews` | Human decision on a proposed mapping or a crosswalk link |
| POST | `/api/v1/compliance/conflicts/review` | Human decision on a detected conflict |
| POST | `/api/v1/compliance/gaps` | Coverage and satisfies-one-not-the-other gaps |
| GET | `/api/v1/org-controls` | Organizational controls |
| POST | `/api/v1/org-controls` | Store organizational controls |
| GET | `/api/v1/traceability` | Clause -> control -> policy -> Red/Blue evidence -> risk -> treatment -> AAR |
| GET | `/api/v1/timeline` | One executive timeline per exercise run with the before/after risk delta (E07-01) |
| GET | `/timeline` | Server-rendered HTML of the unified end-to-end timeline (filters: `asset_id`, `exercise_run_id`) |
| GET | `/api/v1/policies` | Latest version of each generated policy |
| POST | `/api/v1/policies/generate` | Generate a versioned policy -> standard -> SOP hierarchy |
| POST | `/api/v1/policies/approve` | CISO approval or rejection of a policy version (signed) |
| GET | `/api/v1/ai-systems` | Assessment of the stored AI register |
| POST | `/api/v1/ai-systems` | Store AI systems and assess them |
| POST | `/api/v1/ai-systems/assess` | Assess AI systems without storing them |
| POST | `/api/v1/ai-systems/review` | Record a review decision and evaluation |
| GET | `/api/v1/risk` | Risk for an asset and run with the chosen method |
| GET | `/api/v1/risk-methods` | Every scoring method with its parameters |
| GET | `/api/v1/risk-register` | Risk register with status and treatments |
| GET | `/api/v1/risk-history` | Scores after every recorded event |
| POST | `/api/v1/threat-model` | Dependency graph, SPOF, STRIDE (rule-based; ai_assist for LLM) |
| POST | `/api/v1/threat-model/review` | Confirm or reject a suggested threat |
| GET | `/api/v1/treatments` | Treatments of a run with history and signature checks |
| POST | `/api/v1/treatments` | Propose, approve, reject, apply or roll back a treatment |
| POST | `/api/v1/treatments/optimize` | Exact knapsack portfolio within a budget |
| GET | `/api/v1/optimizer-runs` | Recent optimizer results |
| POST | `/api/v1/bia` | BIA report; proposed objectives must satisfy RTO + WRT <= MTD |
| POST | `/api/v1/recovery` | Compare recovery site options |
| GET | `/api/v1/recovery-plans` | Stored recovery plans |
| POST | `/api/v1/recovery-plans` | Create or update a validated recovery plan |
| POST | `/api/v1/sla/audit` | Audit a supplier SLA (base64 PDF or text) against the asset's RTO and RPO |
| GET | `/api/v1/sla/audits` | Stored SLA audits with findings and review status |
| POST | `/api/v1/sla/review` | Human decision on one SLA finding |
| POST | `/api/v1/continuity` | Single SLA clause check, notification drafts and escalation |
| GET | `/api/v1/breach-clocks` | Statutory breach clocks with time left |
| POST | `/api/v1/breach-clocks` | Create a clock or approve, record or close a notice |
| GET | `/api/v1/after-action` | Structured after-action review |
| GET | `/api/v1/openapi.json` | This document |

## Configuration (environment variables)

Set them in the shell or in `grc/.env` (copy `.env.example`); the shell wins.

| Variable | Default | Effect |
|---|---|---|
| `GRC_MAX_BODY_MB` | 1 | Maximum JSON body |
| `GRC_MAX_UPLOAD_MB` | 40 | Maximum body for PDF uploads |
| `GRC_MAX_PDF_PAGES` | 1000 | Pages per PDF |
| `GRC_MAX_CLAUSES` | 20000 | Clauses per document |
| `GRC_MAX_CHUNK_CHARS` | 1200 | Longest chunk before splitting |
| `GRC_ANALYSIS_CPU_SEC` | 30 | Processor time for the rules and conflict checks of one document; more gets 422 with code `too_complex` and nothing is stored |
| (fixed) | 4000 | Characters in one entry of `clauses`; a longer one gets 422 |
| `GRC_PDF_TIMEOUT_SEC` | 120 | Text extraction timeout |
| `GRC_OCR` | auto | `auto` (pages without text), `off`, `force` |
| `GRC_OCR_LANGS` | eng | Tesseract language |
| `GRC_OCR_MAX_PAGES` / `GRC_OCR_TIMEOUT_SEC` | 50 / 60 | OCR limits |
| `GRC_LLM_PROVIDER` | unset | `ollama` fills in the local endpoint; `openai-compatible`; `none` turns AI off |
| `GRC_LLM_MODEL` | unset | Model name; unset = deterministic mode |
| `GRC_LLM_BASE_URL` | unset | Endpoint, when it is not the local Ollama |
| `GRC_LLM_FALLBACK_MODEL` | unset | Second model tried once after an error or timeout |
| `GRC_LLM_API_KEY` | unset | Only for endpoints that need one; never commit it |
| `GRC_LLM_ALLOW_REMOTE` | 0 | Non-loopback endpoints are refused unless 1 |
| `GRC_LLM_TIMEOUT_SEC` | 120 | Per-call timeout |
| `GRC_LLM_DOCUMENT_SEC` | 90 | AI time for one uploaded document; later clauses are mapped with rules |
| `GRC_LLM_CACHE` | 1 | Reuse an answer while model, prompt and data are unchanged; 0 = always ask |
| `GRC_LLM_MONTHLY_TOKEN_BUDGET` | 0 (no cap) | Calls are refused (deterministic fallback) once the month's tokens reach it |
| `GRC_LLM_MONTHLY_COST_LIMIT` | unset | Cap on estimated external API cost per month |
| `GRC_LLM_INFRA_COST_PER_HOUR` | unset | Operator's rate for local inference; unset = infrastructure cost unknown |
| `GRC_LLM_PRICING` | `grc/config/llm_pricing.json` | Per-1k-token prices for cost estimates |
