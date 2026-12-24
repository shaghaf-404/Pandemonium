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

Requests are size-limited, validated against the shared JSON Schemas (422 on failure), authenticated, executed, stored
and audited before the response is sent; errors return a reference number, never a stack trace.

Five architecture decisions are recorded as ADRs: keeping the standard-library server and SQLite rather than adopting
a web framework (ADR-001); one module for recovery-objective validation (ADR-002); deterministic results first, with
AI optional, validated and labelled (ADR-003); and bearer tokens stored as digests with six roles and signed approvals
(ADR-004); and a strict GRC asset schema with the shared contract unchanged and incomplete legacy records
quarantined rather than guessed (ADR-005).

# 3. Technologies

GRC uses the Python 3.10+ standard library HTTP server, SQLite, `jsonschema` against the shared contracts, poppler and
`pypdf` for PDF text, Tesseract 5 with Arabic and English models, an optional OpenAI-compatible local model (for example
Ollama), a single-file dashboard with plain JavaScript and SVG, Docker Compose, `unittest` and Playwright. Two runtime
Python packages keep installation simple.

# 4. AI and retrieval-augmented generation

The SRS asks for AI assistance but also for answers grounded in evidence, safe behaviour when the model is down, and
no AI approval of anything. GRC therefore separates four kinds of result and labels each one: **verified** evidence
from Red or Blue; **deterministic** or **rule-based** results computed by GRC; **AI-inferred** suggestions, which start
as pending human review; and **human-approved** decisions. Only verified evidence changes risk scores, and only
human-approved decisions change treatment or policy state.

**Ingestion.** An uploaded PDF is checked (type, encryption, page limit) and processed page by page; pages without a
text layer go to Tesseract (Arabic and English). A second review found that pypdf 6.21.4 moved a sentence period between a
number and its unit (`خلال48. ساعة`), which broke obligation extraction. GRC now takes reading order from `pdftotext`,
spelling from `pypdf`, and then normalizes digits, punctuation, spacing, ligatures and number words. Decimals keep their
meaning and the original text is stored beside the normalized one. Headings such as *Article 2* or *المادة الثانية* split
clauses, each with an article and page citation, obligations, responsible parties, conditions and exceptions. Files are
de-duplicated by SHA-256 and versioned. Table and two-column layouts are untested.

![Arabic regulation upload with article and page citations](screenshots/upload_arabic.png){width=48%}

**Retrieval and answers.** Questions are matched against framework records and indexed clauses using TF-IDF plus a
concept vocabulary (for example *retention*, *notification*, *access control*) in English and Arabic. If no evidence
scores at least 0.30 with a shared concept, the answer is `insufficient_evidence` and no model is called. With a model
configured, the prompt contains the retrieved evidence as data and asks for claims with citations; a claim survives
only if every citation refers to retrieved evidence. The response reports citation validity and the number of supported
and unsupported claims. Without a model, GRC returns an extractive answer built from the best evidence.

**Untrusted content and threats.** Uploaded text is data: instruction-like English and Arabic patterns are flagged, and no
endpoint acts on model output. Single points of failure and STRIDE threats come from graph analysis and rules and are
labelled as such; model suggestions, when a model is configured, are checked against the graph and await human review.

**Fallback and cost.** A failed or timed-out call is retried once with a fallback model, then GRC falls back to the
deterministic path; `/api/v1/health` reports the model state. Every call is metered: tokens (measured when the provider
reports them, otherwise estimated and labelled), latency, operation, document and incident. Costs are estimated only
from a pricing file; without a price, a call is shown as unpriced. A monthly token budget blocks further calls when
reached. Only models on this computer are reachable by default, and a status endpoint and dashboard card show whether a model
is online. No real model could be installed during development, so the real-model acceptance test is **blocked**; these
paths were tested with a local fake model. FinOps measured in this build: zero real LLM calls, zero tokens and no cost
figure. Local inference is not reported as free: its infrastructure cost is unknown unless the operator supplies a rate.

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

Conflicts are classified as genuine conflict, regulatory tension, different scope, partial overlap, different
applicability or missing evidence. For example, a fictional 30-day deletion rule against PCI DSS 10.5.1's one-year log
retention is a *different scope* case. GRC shows both references, labels synthetic cases as hypothetical and records the
reviewer's decision; it never resolves a conflict itself. Gap analysis lists requirements one framework considers
satisfied and another does not, and a traceability view links requirement, control, policy, evidence, risk, treatment
and after-action review.

![A flagged conflict with both references and the reviewer's decision form](screenshots/conflict.png){width=70%}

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

![Risk register after Red's finding and Blue's containment](screenshots/risk_register.png){width=85%}

# 7. Budget optimization

Treatment options carry a cost, an expected risk reduction and a strategy (mitigate, transfer, avoid or accept). The
optimizer solves the 0/1 knapsack problem exactly by dynamic programming over the budget. Options for the same risk are
treated as alternatives, and a reduction is capped at the risk's current score, so risk reduction cannot be counted
twice. The result lists selected options with ROI, rejected options with a reason, remaining budget, utilisation and
residual risk, plus a plain-language explanation. For example, with a budget of 100 and four options, it selects a WAF
(cost 40), MFA (30) and decommissioning an FTP service (10), and rejects cyber insurance (25) because the WAF is the
better alternative for the same risk. Every run is stored and appears in the dashboard's utilisation history.

![Optimizer result for a budget of 100](screenshots/optimizer.png){width=72%}

# 8. BIA and asset validation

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

The second review also found that incomplete asset profiles were accepted. All ten mandatory fields are now enforced on
every path, with one error per field and no partial writes; incomplete stored records are quarantined until an operator
completes them.

![The BIA rejection from the running application](screenshots/bia_422.png){width=36%}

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

![After-action review built from the evidence](screenshots/aar.png){width=72%}

# 10. Integration

GRC implements the shared contracts: `GET /api/v1/assets/profile` (API-01), Red's correlation identifiers (API-02),
`POST /api/v1/findings` for verified findings as JSON or SARIF 2.1.0 (API-03) and `POST /api/v1/incidents` (API-04).
Records are keyed by asset ID and exercise run ID; timestamps are UTC; identical resubmissions are idempotent and changed
resubmissions are rejected with HTTP 409; out-of-order timestamps are rejected; an incident that arrives before its
finding is linked when the finding arrives. The full API (53 operations on 47 paths) is described in an OpenAPI 3.0.3
document generated from one table and served at `/api/v1/openapi.json`; a test fails if a route is undocumented.

In integrated mode, Red's unchanged gateway was run against a live GRC and read all six asset profiles in criticality
order. The lifecycle from profile to after-action review is tested with Blue's own incident builder and synthetic data,
including repeats, wrong order, unknown assets, malformed input and a restart. Blue's running service does not yet post to
GRC automatically. The cross-course payload for containment, accepted with HTTP 201:

```json
{"incident_id": "inc-0042", "exercise_run_id": "run-0042", "asset_id": "WEB-01",
 "finding_ids": ["find-0042"], "detected": true, "provenance": "verified",
 "t_attack_start": "2026-12-05T10:00:00Z", "t_detect": "2026-12-05T10:00:30Z",
 "t_contain": "2026-12-05T10:02:00Z", "t_recover": "2026-12-05T10:06:00Z",
 "containment_action": "isolate_host_core", "residual_status": "contained",
 "evidence_event_ids": ["synthetic-blue-event-0042"]}
```

In standalone mode GRC
runs on its synthetic inventory with no other service.

# 11. Testing

| Run | pypdf | Tests | Result |
|---|---|---|---|
| Before any GRC work (`main`, 8d6abeb) | 6.17.0 | 53 | All passed |
| Before the second review | 6.17.0 / 6.21.4 | 119 | All passed / 1 error |
| Final | 6.17.0 and 6.21.4 | 154 | All passed on both |

*Table 2. GRC test runs.*

No existing test was removed, skipped or weakened, and each confirmed bug has a regression test. The asset-profile API was
measured with 1,000 sequential loopback requests per endpoint, with no errors:

| Endpoint | Average | Median | p95 | p99 | Max |
|---|---|---|---|---|---|
| All profiles | 1.703 ms | 1.675 ms | 1.983 ms | 2.320 ms | 3.731 ms |
| One profile | 0.818 ms | 0.795 ms | 0.998 ms | 1.142 ms | 1.869 ms |

*Table 3. Asset profile API latency; the SRS limit is 500 ms.*

The dashboard was driven in Chromium with Playwright; all 21 sections rendered from live data with no script errors.
Red's suite (2,260 tests) passed in the first phase of the branch.

# 12. Results and limitations

On the synthetic exercise, WEB-01 moves from inherent risk 20 to residual 8, an Arabic regulation is ingested with article
and page citations, conflicts are flagged for review and a separated, signed approval is recorded. M09, M11 and M12 are
implemented and tested; M08 is partial and M10 lacks LLM-written SPOF explanations (full matrix:
`grc/docs/GRC_SRS_Traceability.md`). Open limits:

- The Docker image was not built (base image pull refused by the build network); the Compose file validates.
- No real LLM was available, so AI quality is unmeasured.
- Framework records are team-written summaries, not official texts; PDPL timing needs legal review.
- Arabic free-text retrieval is weak and complex PDF layouts are untested.
- Ingestion is synchronous; signatures are HMAC-based, with no identity provider or multi-tenancy.
- Risk methods are simplified adaptations.

# 13. Deployment

Locally: `pip install -r grc/requirements.txt` and `python grc/server.py --db grc/var/grc.sqlite3`, then open
`http://127.0.0.1:8765/`. Enforced roles use `--users grc/var/users.json`, generated by `grc/tools/make_users.py`, which
prints each token once. In a container: `docker compose -f grc/docker-compose.yml up --build` from the repository root;
the image includes poppler and Tesseract, runs as a non-root user, stores data in a named volume, publishes the port on
loopback only and checks `/api/v1/health`. An optional local model is enabled with `GRC_LLM_BASE_URL` and
`GRC_LLM_MODEL` (copy `grc/.env.example` to `grc/.env` for Docker); remote endpoints are refused unless explicitly
allowed. API documentation is in `grc/docs/GRC_API_Documentation.md` and `/api/v1/openapi.json`.

# 14. Business model canvas (GRC part)

| Box | GRC content |
|---|---|
| Problem | Spreadsheets go stale once a vulnerability is exploited; framework overlap is tracked by hand; risk acceptance lacks evidence |
| Customers | Buyer: CISO or risk committee. Daily users: compliance officer, risk analyst, auditor |
| Value proposition | Verified exploit and containment evidence updates risk, compliance and budget, with signed human decisions |
| Solution and advantage | Clause-level Arabic and English mapping, live residual risk, budget optimizer; closed loop with Red and Blue |
| Key metrics | Measured: API p95 2 ms; 60 % residual reduction in the synthetic exercise; 154 tests. AI quality: not yet measured |
| Cost structure | Open-source dependencies; LLM spend so far zero; hosting, hardware and support costs not yet estimated |
| Revenue (hypothesis) | Annual SaaS subscription by monitored assets, plus support; prices not set and not market-tested |
| Governance and trust | Synthetic data only, local model by default, human approval, hash-chained audit, no automatic breach submission |

# 15. Team contributions

| Member | Subsystem | Evidence |
|---|---|---|
| Shaghaf | Red team (CNC 418) | Repository history for `red/` |
| Kareem | Blue team (CNC 411) | Repository history for `blue/` |
| Alsafy Hamed | GRC (CNC 419) | Repository history for `grc/`; this branch |

The GRC work used an AI coding assistant; the GRC owner reviews it before submission.
