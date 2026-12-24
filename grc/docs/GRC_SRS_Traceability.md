# GRC SRS traceability matrix (CNC 419)

Baseline: *CNC 418/411/419 Enterprise SRS v2.0* and the *Integrated Cybersecurity Capstone Projects* handout.
Last full run: **175 tests, all passing, none skipped** (`GRC_Test_Report.md`). Test names refer to `grc/tests`.

| Label | Meaning |
|---|---|
| IMPLEMENTED AND TESTED | Code exists, an automated test exercises it, and the test passed. |
| IMPLEMENTED BUT NOT VERIFIED | Code or configuration exists but could not be run here. |
| PARTIALLY IMPLEMENTED | Part of the requirement is done; the missing part is named. |
| NOT IMPLEMENTED | Nothing exists. |
| BLOCKED BY EXTERNAL DEPENDENCY | Needs something outside the team's control. |

## Mandatory features

| Feature ID | Official Requirement | Implementation | Evidence | Test Result | Final Status |
|---|---|---|---|---|---|
| M08-01 | Pre-loaded knowledge base of the named frameworks | `standards/*.json`: 7 frameworks, 111 records with version, objective, scope, evidence, source, review status | Compliance frameworks page | `test_capstone` passed | PARTIALLY IMPLEMENTED: selected controls as team summaries, not complete texts |
| M08-02 | Ingest unseen regulation PDFs; answer with article and page citations | `ingest.py`, `rag.py` | `screenshots/upload_english.png`; real-model answer in `ai_inference_results.json` | `test_ingest_rag`, `test_english_regulation` passed | IMPLEMENTED AND TESTED |
| M08-03 | Policy, standard and procedure hierarchy | `policies.py`, Policy drafts page | Versioned drafts, CISO approval | `test_governance_srs`, `test_rbac` passed | IMPLEMENTED AND TESTED |
| M08-04 | Governance of AI models (ISO/IEC 42001) | `policies.py`, AI governance page | Register with risk, controls and review history | `test_governance_srs`, `test_srs` passed | IMPLEMENTED AND TESTED |
| M09-01 | Many-to-many mapping between frameworks | `standards_engine.py`, `crosswalk.json` | `screenshots/mapping.png` | `test_capstone` passed | IMPLEMENTED AND TESTED |
| M09-02 | Rationale for every mapping | `mapping_detail`: common and missing obligations, scope, confidence | `screenshots/mapping.png` | `test_mapping_detail_fields` passed | IMPLEMENTED AND TESTED |
| M09-03 | Gaps and "satisfies one, not the other"; drift | `gap_analysis`, `compliance_drift` | Gap analysis page | `test_capstone` passed | IMPLEMENTED AND TESTED |
| M09-04 | Traceability from requirement to evidence | `/api/v1/traceability`, Incident timeline page | Requirement, control, policy, evidence, risk, treatment, review | `test_end_to_end_traceability` passed | IMPLEMENTED AND TESTED |
| M10-01 | Selectable risk methods | `governance.py`: seven methods with published weights | Risk assessment page | `test_srs`, `test_capstone` passed | IMPLEMENTED AND TESTED (simplified adaptations) |
| M10-02 | AI-assisted STRIDE and single points of failure | `resilience.py`: graph and rules, plus model proposals and explanations checked against the graph | `ai_inference_results.json`: 3 accepted, 3 rejected, 2 explanations | `test_spof_explanations_are_checked_against_the_graph`, `test_ai_assisted_threats_are_validated` passed | IMPLEMENTED AND TESTED |
| M10-03 | Inherent and residual risk update with evidence | `risk_report`, `/risk-history` | `screenshots/risk_trend.png`: 20 to 8 | `test_server`, `test_integration_blue` passed | IMPLEMENTED AND TESTED |
| M10-04 | Live risk register | `/risk-register`, Risk register page | `screenshots/risk_register.png` | `test_capstone` passed | IMPLEMENTED AND TESTED |
| M11-01 | Mitigate, transfer, avoid, accept | `/treatments`, CISO approvals page | Request form and history | `test_server`, `test_capstone` passed | IMPLEMENTED AND TESTED |
| M11-02 | Best safeguards for a budget, with ROI | `optimizer.py`: exact 0/1 knapsack | `screenshots/optimizer.png` | `test_optimizer_explains_roi_rejections_and_caps` passed | IMPLEMENTED AND TESTED |
| M11-03 | CISO sign-off with rationale | `auth.py`: roles, separation of duties, signatures | `screenshots/approval.png` | `test_rbac` (14 tests) passed | IMPLEMENTED AND TESTED |
| M12-01 | RTO + WRT ≤ MTD; RPO checked separately | `recovery.py` on every entry point | `screenshots/bia_422.png` | `test_bia` (13 tests) passed | IMPLEMENTED AND TESTED |
| M12-02 | Recovery sites and supplier SLA audit | `governance.py`, `sla.py`: PDF or text, ten kinds of issue, page references, comparison with the asset | `screenshots/sla_audit.png` | `test_sla` (10 tests), `test_governance_srs` passed | IMPLEMENTED AND TESTED |
| M12-03 | Escalation and breach notification deadlines | `resilience.py`, Breach notification page | `screenshots/breach.png` | `test_srs`, `test_capstone` passed | IMPLEMENTED AND TESTED (PDPL timing needs a lawyer) |
| M12-04 | After-action review from evidence | `after_action` | `screenshots/aar.png` | `test_after_action_review_has_all_sections` passed | IMPLEMENTED AND TESTED |

## Shared integration (M01) and engineering

| Feature ID | Official Requirement | Implementation | Evidence | Test Result | Final Status |
|---|---|---|---|---|---|
| M01-01 | Asset registry with owner, address, criticality and recovery objectives | `assets.py`, strict schema (ADR-005) | Asset inventory page | `test_assets` passed | IMPLEMENTED AND TESTED |
| M01-02 | Asset profile API under 500 ms | `GET /assets/profile` | `benchmark_results.json`: n = 1000, p95 3.2 ms | Benchmark, 0 errors | IMPLEMENTED AND TESTED |
| M01-04 | Verified findings, JSON and SARIF 2.1.0 | `POST /findings` | 201; unverified gets 422 | `test_srs`, `test_server` passed | IMPLEMENTED AND TESTED |
| M01-05 | Blue incidents with timeline | `POST /incidents` | Repeat, late and invalid records handled | `test_integration_blue` passed | IMPLEMENTED AND TESTED |
| M01-06 | Role workspaces and audited actions | Workspace selector, hash-chained log | Audit logs page | `test_srs`, `test_rbac` passed | IMPLEMENTED AND TESTED |
| M01 | Standalone and integrated modes | Red's unchanged gateway against GRC | Read 6 profiles in criticality order | Manual run | IMPLEMENTED AND TESTED |
| M01 | Blue's running service posts incidents | Outside GRC | GRC accepts the contract | Tested with Blue's incident builder only | IMPLEMENTED BUT NOT VERIFIED |
| DEP-01 | OpenAPI 3.0 | `openapi.py`, `docs/openapi.yaml` | Every route documented | `test_openapi` passed | IMPLEMENTED AND TESTED |
| DEP | Docker start-up | `Dockerfile`, `docker-compose.yml` | See `GRC_Test_Report.md`, Docker section | Shipped image built; container healthy; data kept after re-creation | IMPLEMENTED AND TESTED |

## Bonus features (kept)

| Feature ID | Official Requirement | Implementation | Evidence | Test Result | Final Status |
|---|---|---|---|---|---|
| E03 | Regulatory conflicts with human decision | `detect_conflicts`, Conflict review page | `screenshots/conflict.png` | `test_governance_srs` passed | IMPLEMENTED AND TESTED |
| E04 | Role-based access | `auth.py`, six roles | Users file | `test_rbac` passed | IMPLEMENTED AND TESTED |
| E05 | AI cost and token tracking | `finops.py` | 7 real local calls recorded | `test_ingest_rag`, `test_operations` passed | IMPLEMENTED AND TESTED |
| E06 | Safe fallback and AI quality checks | `llm.py`, `rag.py` | Claims without valid citations are dropped | `test_ingest_rag` passed | IMPLEMENTED AND TESTED |
| E07 | Unified timeline | `/api/v1/traceability` | Incident timeline page | `test_governance_srs` passed | IMPLEMENTED AND TESTED |
| E08 | Duplicates, order, failures | `server.py` | Safe 503, 409 and 422 | `test_server`, `test_governance_srs` passed | IMPLEMENTED AND TESTED |
