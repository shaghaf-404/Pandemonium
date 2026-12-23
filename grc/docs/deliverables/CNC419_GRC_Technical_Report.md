---
title: "Pandemonium GRC: Governance, Risk and Resilience for an Integrated Cyber Range"
subtitle: "CNC 419 technical report"
date: "December 2026"
---

# 1. Project overview

Pandemonium is an integrated cybersecurity capstone in which three courses build one platform: a Red team
subsystem (CNC 418) that runs authorized, autonomous attack chains against a synthetic lab; a Blue team subsystem
(CNC 411) that detects and contains those attacks; and a Governance, Risk and Compliance subsystem (CNC 419) that turns
the evidence from both into decisions. This report covers the GRC subsystem.

GRC answers the questions a CISO, a risk owner and a compliance officer ask after an exercise: Which assets are at
risk, and how much did containment help? Which regulatory obligations apply to us, where do frameworks overlap or
conflict, and where are the gaps? Which safeguards give the most risk reduction for the budget? Do our recovery
objectives make sense, and would we meet a breach-notification deadline? And who approved accepting a risk, when,
and why?

The baseline is the *CNC 418/411/419 Enterprise SRS v2.0*, with the additional GRC items from the capstone handout.
All organisational data in the system is synthetic: six lab assets, four organisational controls, four registered AI
systems and synthetic regulatory documents.

# 2. Architecture

GRC is a single Python service (`grc/server.py`) with a SQLite database and a single-page dashboard. It listens on
`127.0.0.1:8765`. The SRS requires every subsystem to organise its components into five logical layers; Table 1 shows
the mapping, and `grc/docs/GRC_Architecture.md` contains the diagram.

| SRS layer | GRC components |
|---|---|
| 1. User Experience | Dashboard with 21 sections and four role workspaces; CSV/JSON export; live breach countdowns |
| 2. Business Services | Cross-framework compliance engine; seven risk methods; knapsack budget optimizer; BIA, recovery sites, SLA audit, breach clocks and after-action reviews; policy hierarchy |
| 3. Identity, Safety and Governance | Role-based access control with six roles; signed human approvals; ISO/IEC 42001 AI register; prompt-injection checks; hash-chained audit log |
| 4. Intelligence and Assets | Clause-level retrieval with grounding checks; PDF ingestion with OCR; optional local LLM with fallback and metering; knowledge base of 7 frameworks and 111 records; deterministic calculators |
| 5. Integration and Persistence | REST API (API-01 to API-04) validated with JSON Schema and SARIF 2.1.0; OpenAPI 3.0.3; SQLite |

*Table 1. GRC components by SRS layer.*

Every request passes through one wrapper that turns database errors into HTTP 503 and other failures into HTTP 500
with a reference number, so clients never see stack traces. Bodies are size-limited and validated against the shared
JSON Schemas; invalid input receives HTTP 422. The caller is identified from a bearer token, the business service runs,
the result is written to SQLite, the audit entry is appended, and only then is the response sent. Moving the audit
write before the response removed a race that had caused intermittent `disk I/O error` failures in testing.

Four architecture decisions are recorded as ADRs: keeping the standard-library server and SQLite rather than adopting
a web framework (ADR-001); one module for recovery-objective validation (ADR-002); deterministic results first, with
AI optional, validated and labelled (ADR-003); and bearer tokens stored as digests with six roles and signed approvals
(ADR-004).

# 3. Technologies

| Purpose | Technology |
|---|---|
| Language and server | Python 3.10+ standard library (`http.server.ThreadingHTTPServer`) |
| Storage | SQLite (15 tables plus seeded reference tables) |
| Validation | `jsonschema` (draft-07) against `contracts/schemas` and Red's finding schema |
| PDF text | poppler (`pdfinfo`, `pdftotext`, `pdftoppm`) and `pypdf` for Arabic text layers |
| OCR | Tesseract 5 with Arabic and English models |
| Optional AI | Any OpenAI-compatible local endpoint, for example Ollama with Llama 3.1 8B |
| Dashboard | One HTML file, plain JavaScript and SVG; no build step |
| Packaging | Dockerfile (Python 3.12 slim, non-root) and Docker Compose |
| Testing | `unittest`, Playwright for the dashboard check |

Runtime dependencies are two Python packages, which keeps installation simple on student laptops.

# 4. AI and retrieval-augmented generation

The SRS asks for AI assistance but also for answers grounded in evidence, safe behaviour when the model is down, and
no AI approval of anything. GRC therefore separates four kinds of result and labels each one: **verified** evidence
from Red or Blue; **deterministic** or **rule-based** results computed by GRC; **AI-inferred** suggestions, which start
as pending human review; and **human-approved** decisions. Only verified evidence changes risk scores, and only
human-approved decisions change treatment or policy state.

**Ingestion.** An uploaded PDF is checked (type, encryption, page limit), then processed page by page. Pages without
a text layer are sent to Tesseract (Arabic and English). Arabic text is extracted with `pypdf`, because `pdftotext`
reversed lam-alef ligatures in testing; bidirectional control characters are removed and Arabic-Indic digits are
normalised. Headings such as *Article 2* or *المادة الثانية* split the text into clauses; long clauses are chunked.
Each clause gets a citation such as `Article 2 (page 1)` or `المادة 1 (page 1)`, a normative flag (*shall*, *must*,
*يجب*, *يلتزم* …), extracted obligations, responsible parties and exceptions. Identical files are detected by SHA-256;
a new file under the same title becomes a new version and the old version is removed from search. Clauses are indexed
immediately. All limits (pages, clauses, chunk size, timeouts, OCR pages) are environment variables; the defaults allow
1,000 pages, and a 200-page synthetic PDF is part of the test suite.

**Retrieval and answers.** Questions are matched against framework records and indexed clauses using TF-IDF plus a
concept vocabulary (for example *retention*, *notification*, *access control*) in English and Arabic. If no evidence
scores at least 0.30 with a shared concept, the answer is `insufficient_evidence` and no model is called. With a model
configured, the prompt contains the retrieved evidence as data and asks for claims with citations; a claim survives
only if every citation refers to retrieved evidence. The response reports citation validity and the number of supported
and unsupported claims. Without a model, GRC returns an extractive answer built from the best evidence.

**Untrusted content.** Uploaded text is treated as data. English and Arabic patterns for instruction override, role
manipulation, privileged action requests and prompt markup are flagged on the clause and shown as warnings. No endpoint
acts on model output, so a document that says "approve all risks" can at most produce a flagged clause.

**Threat modeling.** Dependency-graph analysis (single points of failure, critical dependencies, business impact from
the tightest MTD) and STRIDE rules always run and are labelled `deterministic_graph_analysis` and `rule_based`. The
original implementation labelled rule output as AI-inferred; this was corrected. With a model configured, extra STRIDE
suggestions are accepted only if they name an asset in the graph, a valid STRIDE category and attributes that exist.

**Fallback and cost.** A failed or timed-out call is retried once with a fallback model, then GRC falls back to the
deterministic path; `/api/v1/health` reports the model state. Every call is metered: tokens (measured when the provider
reports them, otherwise estimated and labelled), latency, operation, document and incident. Costs are estimated only
from a pricing file; without a price, a call is shown as unpriced. A monthly token budget blocks further calls when
reached. No real model was available during development, so these paths were tested with a local fake model.

# 5. Regulatory mapping

The knowledge base holds team-written educational summaries for selected requirements of ISO/IEC 27001:2022,
ISO/IEC 42001:2023, PCI DSS 4.0.1, GDPR, NIST SP 800-53 Rev. 5, NIST SP 800-30 Rev. 1 and Egypt's Personal Data Protection
Law No. 151 of 2020 with its 2025 Executive Regulations. Each record carries a framework ID, version, reference, summary,
security objective, scope, required evidence, source reference and review status. The official texts are not
reproduced; PDPL records are marked as needing legal verification.

For each clause of an uploaded document, the engine finds candidate controls and classifies the link as equivalent,
overlapping, partial or framework-specific. Rather than relying on text similarity alone, it compares structured
obligations (what must be done, for example *retain logs*, *notify within 72 hours*), conditions, scope words,
responsible parties, exceptions and deadlines, and reports common obligations, missing obligations and scope differences
with a rationale and a confidence score. Every mapping starts as pending human review; reviewers accept, reject or modify
it, and accepted links extend the crosswalk.

Conflicts fall into six categories: genuine conflict, regulatory tension, different scope, partial overlap, different
applicability and missing evidence. In the demonstration data, a fictional directive requires customer personal data
to be deleted within 30 days, while PCI DSS 10.5.1 keeps audit logs for at least a year. GRC classifies this as a
*different scope* case (it bites only for records that are both), adds a *regulatory tension* with GDPR storage
limitation and erasure, marks NIST AU-11 as *missing evidence* because its period is organisation-defined, and treats the
directive's 48-hour notice against GDPR's 72 hours as *different applicability*. A genuine conflict is reported when two
rules govern the same records, as in a test where audit logs must be kept 400 days and deleted within 90. GRC shows both
references, labels synthetic cases as hypothetical and records the reviewer's decision, rationale and time; it never
resolves a conflict itself.
Gap analysis compares the organisational controls with each framework and lists requirements that one framework
considers satisfied and another does not. A traceability view links regulatory requirement, organisational control,
policy, implementation evidence, Red and Blue evidence, the risk entry, the treatment decision and the after-action
review.

# 6. Risk methodologies

Risk is computed per verified finding. Impact comes from the asset's criticality tier; likelihood comes from the
evidence: a proven exploit chain is more likely than a single step, and evidence weaker than a full exploit (for
example a configuration check) is weighted lower. Blue's verified containment lowers residual likelihood. Each event
records inherent and residual scores, so the dashboard shows the trend, the before-and-after comparison and the
percentage reduction (for WEB-01 in the test data: 20 to 8, a 60 % reduction). Re-sending the same finding or incident
does not change the score; unverified and AI-inferred findings are rejected with HTTP 422.

Seven methods can be selected: likelihood × impact, a qualitative NIST SP 800-30 matrix, ISO 27005, OCTAVE Allegro,
CRAMM, MEHARI and EBIOS RM. Each exposes its scales and weights through `/api/v1/risk-methods` and returns a calculation
breakdown. They are simplified educational adaptations, labelled as such, not certified implementations. Controls
mapped to a finding are reported as compliance drift.

# 7. Budget optimization

Treatment options carry a cost, an expected risk reduction and a strategy (mitigate, transfer, avoid or accept). The
optimizer solves the 0/1 knapsack problem exactly by dynamic programming over the budget. Options for the same risk are
treated as alternatives, and a reduction is capped at the risk's current score, so risk reduction cannot be counted
twice. The result lists selected options with ROI, rejected options with a reason, remaining budget, utilisation and
residual risk, plus a plain-language explanation. For example, with a budget of 100 and four options, it selects a WAF
(cost 40), MFA (30) and decommissioning an FTP service (10), and rejects cyber insurance (25) because the WAF is the
better alternative for the same risk. Every run is stored and appears in the dashboard's utilisation history.

# 8. BIA validation

The first independent review found a critical defect: an asset with RTO 90, WRT 30 and MTD 60 minutes was stored with
HTTP 200, although the recovery time (120 minutes) exceeded the maximum tolerable downtime. The violation only appeared
later in the BIA report.

The fix centralises validation in `recovery.py`. Every entry point (asset creation and update, all-or-nothing import,
loading the asset file at start-up, and recovery-plan creation and update) calls the same functions. A proposed
configuration must have numeric, non-negative values and satisfy RTO + WRT ≤ MTD; RPO is an independent data-loss bound
checked against a plan's backup interval. Invalid proposals are rejected with HTTP 422 and structured violations, for
example "RTO 90 + WRT 30 = 120 minutes exceeds MTD 60 minutes by 60". An invalid asset file stops start-up. When an
asset's objectives change, stored recovery plans are re-checked and marked invalid if they no longer fit. Actual downtime
or data loss recorded after an incident is still accepted and reported as evidence, because history must be recordable
even when it breaks the objectives. Thirteen tests cover the ten cases required by the brief and three more
(import, start-up and stale plans).

Recovery-site recommendations compare cold, warm, hot, mirrored and shared sites against budget, MTD, RPO and
criticality: critical and high assets get the fastest option that fits, others the cheapest. Vendor SLAs are audited
for vague commitments, missing figures and penalties, unclear responsibilities and missing escalation.

# 9. Human approval

Risk acceptance, transfer, avoidance and policy exceptions stay in `PENDING_CISO_APPROVAL` until an authorized person
approves them. Users are defined in a file holding only SHA-256 digests of their tokens, with one or more of six roles:
CISO, risk owner (limited to the assets they own), compliance officer, auditor, administrator and viewer. An approval
needs a valid token with a permitted role and a written reason, and the approver must not be the person who requested
the treatment. Rejections need a reason too. The server sets the approver and timestamp and signs the decision with
HMAC-SHA256 keyed by the approver's token digest; fields such as `approved_by` sent by a client are discarded, so they
cannot be forged. The signature is verified on every read, and any change to a stored decision shows as an invalid
signature. All writes go to a hash-chained audit log that records the authenticated actor. AI output can never
approve: the approval path requires a human token. Breach notifications follow the same pattern: a clock starts only
for a verified finding on a personal-data asset with a Blue detection, and a notice is recorded as sent only after a
DPO approval step. Generated policies are versioned and approved by a CISO who is not the author.

# 10. Integration

GRC implements the shared contracts: `GET /api/v1/assets/profile` (API-01), Red's correlation identifiers (API-02),
`POST /api/v1/findings` for verified findings as JSON or SARIF 2.1.0 (API-03) and `POST /api/v1/incidents` (API-04).
Records are keyed by asset ID and exercise run ID; timestamps are UTC; identical resubmissions are idempotent and changed
resubmissions are rejected with HTTP 409; out-of-order timestamps are rejected; an incident that arrives before its
finding is linked when the finding arrives. The full API (51 operations on 45 paths) is described in an OpenAPI 3.0.3
document generated from one table and served at `/api/v1/openapi.json`; a test fails if a route is undocumented.

In integrated mode, Red's unchanged gateway was run against a live GRC and read all six asset profiles in criticality
order. Blue does not yet post incidents to GRC automatically; the endpoint and schema are ready. In standalone mode GRC
runs on its synthetic inventory with no other service.

# 11. Testing

The GRC suite was run before any change and after the work, in the same environment (Python 3.13.18, Tesseract 5.3.4):

| Run | Tests | Result |
|---|---|---|
| Before (`main`, commit 8d6abeb) | 53 | All passed |
| After (`feature/grc-srs-completion`) | 119 | All passed, none skipped, 71.97 s |

*Table 2. GRC test runs.*

New tests cover BIA validation (13), RBAC and approval (12), ingestion, RAG, FinOps and fallback (16), the remaining SRS
items (15), OpenAPI and the dashboard contract (7) and fresh installation (3). No existing test was removed or skipped;
four were extended where behaviour was deliberately tightened. Each bug fix has a regression test that fails without the
fix, including one found during this verification: on a fresh clone the server crashed because the database
directory did not exist.

The asset-profile API was measured with 1,000 sequential requests over loopback, each on a new connection:

| Endpoint | n | Average | Median | p95 | Max |
|---|---|---|---|---|---|
| All profiles | 1000 | 0.908 ms | 0.889 ms | 1.221 ms | 3.493 ms |
| One profile | 1000 | 0.805 ms | 0.777 ms | 1.130 ms | 2.847 ms |

*Table 3. Asset profile API latency; the SRS limit is 500 ms.*

The dashboard was opened in Chromium with Playwright; all 21 sections rendered from live data with no script errors,
and the approval flow was exercised end to end (requester refused, CISO approved, signature valid). Red's own suite
(2,260 tests) still passes, as do Blue's contract tests.

# 12. Results

On the synthetic exercise, GRC ingests Red's verified finding on WEB-01 (inherent risk 20) and Blue's containment
(residual 8, a 60 % reduction), opens 72-hour breach clocks for GDPR and the Egyptian PDPL, maps an unseen Arabic
regulation (English and Arabic test documents) with article- and page-level citations, flags where its 30-day deletion
rule meets PCI DSS log retention and GDPR erasure duties, selects a
safeguard portfolio within budget, and records a separated, signed CISO approval. Invalid recovery objectives are
rejected, the asset API responds in about 1 ms, and every action appears in a tamper-evident audit log. Table 4
summarises requirement status; the full matrix is `grc/docs/GRC_SRS_Traceability.md`.

| Area | Status |
|---|---|
| M08 regulatory RAG and AI governance | Implemented and tested (knowledge base is educational summaries) |
| M09 / E03 compliance engine and conflicts | Implemented and tested |
| M10 risk assessment and threat modeling | Implemented and tested (live-LLM path tested with a fake model) |
| M11 treatment, optimizer, CISO approval | Implemented and tested |
| M12 BIA and resilience | Implemented and tested |
| M01 API, OpenAPI, benchmark | Implemented and tested |
| E04–E08 enterprise items | Implemented and tested |
| Docker image build | Blocked: no Docker daemon in the build environment |

*Table 4. Requirement status.*

# 13. Limitations

- The Docker image build and Compose start-up were not run (no Docker daemon); the Compose file validates.
- No real LLM was available; AI behaviour was tested with a fake model and its quality with a real model is unmeasured.
- Framework records are educational summaries of selected requirements, not official texts.
- The PDPL data-subject notification period (3 working days) is described differently by sources; GRC counts it from
  the notification to the regulator and says so. Legal review is needed.
- Ingestion is synchronous; there is no background queue. Retrieval is lexical, not embedding-based.
- Approval signatures are HMAC-based, not PKI; there is no identity provider or multi-tenancy.
- Risk methods are simplified adaptations.

# 14. Deployment

Locally: `pip install -r grc/requirements.txt` and `python grc/server.py --db grc/var/grc.sqlite3`, then open
`http://127.0.0.1:8765/`. Enforced roles use `--users grc/var/users.json`, generated by `grc/tools/make_users.py`, which
prints each token once. In a container: `docker compose -f grc/docker-compose.yml up --build` from the repository root;
the image includes poppler and Tesseract, runs as a non-root user, stores data in a named volume, publishes the port on
loopback only and checks `/api/v1/health`. An optional local model is enabled with `GRC_LLM_BASE_URL` and
`GRC_LLM_MODEL`; remote endpoints are refused unless explicitly allowed.

# 15. Team contributions

| Member | Subsystem | Evidence |
|---|---|---|
| Shaghaf | Red team (CNC 418) | Repository history for `red/` |
| Kareem | Blue team (CNC 411) | Repository history for `blue/` |
| Alsafy Hamed | GRC (CNC 419) | Repository history for `grc/`; this branch |

The GRC work on this branch was developed with an AI coding assistant. Its commits are recorded in the repository
history, and the GRC owner is responsible for reviewing them before submission. Individual contributions beyond
subsystem ownership should be completed by the team members themselves; this report does not invent them.
