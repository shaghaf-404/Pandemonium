# GRC SRS traceability matrix (CNC 419)

Baseline: *CNC 418/411/419 Enterprise SRS v2.0* and the *Integrated Cybersecurity Capstone Projects* handout.
Last full run: **240 tests, all passing, none skipped** (`GRC_Test_Report.md`). Test names refer to `grc/tests`.

| Label | Meaning |
|---|---|
| IMPLEMENTED AND TESTED | Code exists, an automated test exercises it, and the test passed. |
| IMPLEMENTED BUT NOT VERIFIED | Code or configuration exists but could not be run here. |
| PARTIALLY IMPLEMENTED | Part of the requirement is done; the missing part is named. |
| NOT IMPLEMENTED | Nothing exists. |
| BLOCKED BY EXTERNAL DEPENDENCY | Needs something outside the team's control. |

## Mandatory features

| Feature ID | Official Requirement | Implementation | Evidence | Test Result | Remaining Work | Status |
|---|---|---|---|---|---|---|
| M08-01 | Pre-loaded knowledge base of the named frameworks | `standards/*.json`: 7 frameworks, 118 records with version, objective, scope, evidence, source, review status, how the reference was checked | Compliance frameworks page | `test_capstone` passed | Complete official texts need licences; ISO records not re-checked | PARTIALLY IMPLEMENTED |
| M08-02 | Ingest unseen regulation PDFs; answer with article and page citations | `ingest.py`, `rag.py` | `screenshots/upload_english.png`; real-model answers in `ai_evaluation.json` | `test_ingest_rag`, `test_english_regulation` passed | Tables and two-column PDFs untested | IMPLEMENTED AND TESTED |
| M08-03 | Policy, standard and procedure hierarchy | `policies.py`, Policy drafts page | Versioned drafts, CISO approval | `test_governance_srs`, `test_rbac` passed | None | IMPLEMENTED AND TESTED |
| M08-04 | Governance of AI models (ISO/IEC 42001) | `policies.py`, AI governance page | Register with risk, controls and review history | `test_governance_srs`, `test_srs` passed | None | IMPLEMENTED AND TESTED |
| M09-01 | Many-to-many mapping between frameworks | `standards_engine.py`, `crosswalk.json` | `screenshots/mapping.png` | `test_capstone` passed | Human review of proposed links | IMPLEMENTED AND TESTED |
| M09-02 | Rationale for every mapping | `mapping_detail`: common and missing obligations, scope, confidence | `screenshots/mapping.png` | `test_mapping_detail_fields` passed | None | IMPLEMENTED AND TESTED |
| M09-03 | Gaps and "satisfies one, not the other"; drift | `gap_analysis`, `compliance_drift` | Gap analysis page | `test_capstone` passed | None | IMPLEMENTED AND TESTED |
| M09-04 | Traceability from requirement to evidence | `/api/v1/traceability`, Incident timeline page | Requirement, control, policy, evidence, risk, treatment, review | `test_end_to_end_traceability` passed | None | IMPLEMENTED AND TESTED |
| M10-01 | Selectable risk methods | `governance.py`: seven methods with published weights | Risk assessment page | `test_srs`, `test_capstone` passed | Methods are simplified adaptations | IMPLEMENTED AND TESTED |
| M10-02 | AI-assisted STRIDE and single points of failure | `resilience.py`: graph and rules, plus model proposals and explanations checked against the graph | `ai_evaluation.json`: 4 threats and 2 explanations accepted for review | `test_spof_explanations_are_checked_against_the_graph`, `test_ai_assisted_threats_are_validated` passed | None | IMPLEMENTED AND TESTED |
| M10-03 | Inherent risk elevation from Red findings | `risk_report`: a verified finding raises likelihood by strength of proof | Risk assessment page, breakdown: WEB-01 baseline 8, inherent 20 | `test_server`, `test_integration_blue` passed | None | IMPLEMENTED AND TESTED |
| M10-04 | Residual risk recalculation from Blue incidents | `risk_report`, `/risk-history`, live risk register: verified containment lowers residual likelihood | `screenshots/risk_trend.png`, `risk_register.png`: 20 before, 8 after | `test_server`, `test_integration_blue`, `test_capstone` passed | A run with Blue's live service | IMPLEMENTED AND TESTED |
| M11-01 | Mitigate, transfer, avoid, accept | `/treatments`, CISO approvals page | Request form and history | `test_server`, `test_capstone` passed | None | IMPLEMENTED AND TESTED |
| M11-02 | Best safeguards for a budget, with ROI | `optimizer.py`: exact 0/1 knapsack | `screenshots/optimizer.png` | `test_optimizer_explains_roi_rejections_and_caps` passed | None | IMPLEMENTED AND TESTED |
| M11-03 | CISO sign-off with rationale | `auth.py`: roles, separation of duties, signatures | `screenshots/approval.png` | `test_rbac` (14 tests) passed | None | IMPLEMENTED AND TESTED |
| M12-01 | RTO + WRT ≤ MTD; RPO checked separately | `recovery.py` on every entry point | `screenshots/bia_422.png` | `test_bia` (13 tests) passed | None | IMPLEMENTED AND TESTED |
| M12-02 | Recovery sites and supplier SLA audit | `governance.py`, `sla.py`: PDF or text, ten kinds of issue, page references, comparison with the asset | `screenshots/sla_audit.png` | `test_sla` (10 tests), `test_governance_srs` passed | Rules can miss unusual wording | IMPLEMENTED AND TESTED |
| M12-03 | Escalation and breach notification deadlines | `resilience.py`, Breach notification page | `screenshots/breach.png` | `test_srs`, `test_capstone` passed | PDPL timing needs a lawyer | IMPLEMENTED AND TESTED |
| M12-04 | After-action review from evidence, with MTTD, MTTC and MTTR against SLAs | `after_action`, `sla.compare_incidents` | `screenshots/aar.png` | `test_after_action_review_has_all_sections`, `test_xai` passed | None | IMPLEMENTED AND TESTED |

## Shared integration (M01) and engineering

| Feature ID | Official Requirement | Implementation | Evidence | Test Result | Remaining Work | Status |
|---|---|---|---|---|---|---|
| M01-01 | Asset registry with owner, address, criticality and recovery objectives | `assets.py`, strict schema (ADR-005) | Asset inventory page | `test_assets` passed | None | IMPLEMENTED AND TESTED |
| M01-02 | Asset profile API under 500 ms | `GET /assets/profile` | `benchmark_results.json`: n = 1000, p95 2.1 ms | Benchmark, 0 errors | None | IMPLEMENTED AND TESTED |
| M01-03 | Exercise correlation by run ID | Red and Blue tag traffic; GRC links records by `exercise_run_id` and `asset_id` | A record of another run does not change this run | `test_incident_from_another_run_does_not_reduce_this_run` passed | Header tagging belongs to Red and Blue | IMPLEMENTED AND TESTED |
| M01-04 | Verified findings, JSON and SARIF 2.1.0 | `POST /findings` | 201; unverified gets 422 | `test_srs`, `test_server` passed | None | IMPLEMENTED AND TESTED |
| M01-05 | Blue incidents with XAI explanation, times and containment status | `POST /incidents`, `xai.py`, Incident details page | `screenshots/incident.png` | `test_xai` (11 tests), `test_integration_blue` passed | Blue's builder does not send `xai_explanation` yet; GRC then shows "not provided" | IMPLEMENTED AND TESTED |
| M01-06 | Role workspaces and audited actions | Workspace selector, hash-chained log | Audit logs page | `test_srs`, `test_rbac` passed | Red and Blue workspaces are theirs | IMPLEMENTED AND TESTED |
| M01 | Standalone and integrated modes | Red's unchanged gateway against GRC | Read 6 profiles in criticality order | Manual run | None | IMPLEMENTED AND TESTED |
| M01 | Blue's running service posts incidents | Outside GRC; GRC accepts the contract | Simulated with Blue's incident builder | `test_integration_blue` passed; no live run | Run both services together | IMPLEMENTED BUT NOT VERIFIED |
| DEP-01 | OpenAPI 3.0 | `openapi.py`, `docs/openapi.yaml` | Every route documented | `test_openapi` passed | None | IMPLEMENTED AND TESTED |
| DEP | Docker start-up | `Dockerfile`, `docker-compose.yml` | See `GRC_Test_Report.md`, Docker section | Shipped image built; container healthy; data kept after re-creation | None | IMPLEMENTED AND TESTED |

## Official advanced and bonus features

The bonus modules describe the whole platform. GRC implements only its own part, so modules that need Red and Blue are partial.

| Feature ID | Official Requirement | Implementation | Evidence | Test Result | Remaining Work | Status |
|---|---|---|---|---|---|---|
| E03-01 | Detect conflicting obligations and alert a human | `detect_conflicts`, Conflict review page | `screenshots/conflict.png` | `test_governance_srs` passed | None | IMPLEMENTED AND TESTED |
| E04-01 | Unified roles and SSO simulation across three portals | GRC part: `auth.py` six roles mapped to the shared Operator / Analyst / CISO / Auditor model (`docs/GRC_RBAC_Role_Model.md`), append-only hash-chained log with `GET /api/v1/audit-log/verify` | `screenshots/approval.png`, chain status on the Audit logs page | `test_rbac`, `test_audit_chain` passed | Shared sign-in with Red and Blue | PARTIALLY IMPLEMENTED |
| E05-01 | AI cost, tokens and latency per module; budgets; entitlements | GRC part: `finops.py` meters every call per module and per exercise run (tokens, estimated cost, latency p50/avg/max); enforces `GRC_LLM_MONTHLY_TOKEN_BUDGET`, `GRC_LLM_MONTHLY_COST_LIMIT` (API + infrastructure) and prices local hours with `GRC_LLM_INFRA_COST_PER_HOUR`; server-rendered `/finops` admin page | `/finops` page, AI FinOps dashboard page, `ai_evaluation.json` | `test_finops`, `test_ingest_rag`, `test_operations` passed | Red and Blue usage; paid plans are out of scope | PARTIALLY IMPLEMENTED |
| E06-01 | AI quality gates and provider fallback | GRC part: `quality.py` release gate with configurable citation-validity, XAI-completeness and minimum-confidence thresholds; pass/fail with failing criteria recorded per AI answer and explanation; `GET /api/v1/ai/quality-gates`; bounded retries, fallback model, then deterministic rules, with every degradation recorded | AI governance page, `/api/v1/ai/quality-gates`, `ai_evaluation.json` | `test_quality`, `test_finops`, `test_ingest_rag` passed | Red's and Blue's quality thresholds | PARTIALLY IMPLEMENTED |
| E07-01 | One timeline from asset to after-action review | GRC part: `/api/v1/traceability` (requirement graph) and `/api/v1/timeline` (one chronology per exercise run), server-rendered `/timeline` page: asset → verified finding → Blue incident/telemetry → SOAR containment → residual risk update → AAR, with the before/after risk delta | `/timeline` page, Incident timeline page | `test_governance_srs`, `test_timeline` passed | Live data from Red and Blue in one run | PARTIALLY IMPLEMENTED |
| E08-01 | Duplicates, order, malformed input, outages; live evasion round | GRC part: 200, 409, 422, 503; stalled clients closed; restart keeps data | `GRC_Test_Report.md` | `test_server`, `test_integration_blue`, `test_governance_srs` passed | Live Red evasion against Blue adaptation | PARTIALLY IMPLEMENTED |

## Additional engineering (not in the SRS)

Fallback for old asset records, reuse of unchanged AI answers, `tools/demo.py`, diagnostics page, benchmark tool.

## Left out on purpose

Kubernetes, billing, multi-tenancy, real SSO, extra risk methods, extra AI models, background jobs and other languages.
