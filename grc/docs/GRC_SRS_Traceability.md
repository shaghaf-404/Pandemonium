# GRC SRS traceability matrix (CNC 419)

Baseline: *CNC 418/411/419 Enterprise SRS v2.0* and the *Integrated Cybersecurity Capstone Projects* handout.
Last full run: **409 tests on 2026-12-27, all passing, none skipped** (`GRC_Test_Report.md`). Test names refer to `grc/tests`.

| Label | Meaning |
|---|---|
| IMPLEMENTED AND TESTED | Code exists, an automated test exercises it, and the test passed. |
| IMPLEMENTED BUT NOT VERIFIED | Code or configuration exists but could not be run here. |
| PARTIALLY IMPLEMENTED | Part of the requirement is done; the missing part is named. |
| NOT IMPLEMENTED | Nothing exists. |
| BLOCKED BY EXTERNAL DEPENDENCY | Needs something outside the team's control. |

*Implemented and tested* describes the software. Whether a feature has been **demonstrated** with the other two teams is a separate question,
answered in the last section.

## Mandatory features

| Feature ID | Official Requirement | Implementation | Evidence | Test Result | Remaining Work | Status |
|---|---|---|---|---|---|---|
| M08-01 | Pre-loaded knowledge base of the named frameworks | `standards/*.json`: 7 frameworks, 118 records with version, objective, scope, evidence, source, review status, how the reference was checked | Compliance frameworks page | `test_capstone` passed | Complete official texts need licences; ISO records not re-checked | PARTIALLY IMPLEMENTED |
| M08-02 | Ingest unseen regulation PDFs; answer with article and page citations | `ingest.py`, `rag.py` | `screenshots/upload_english.png`; real-model answers in `ai_evaluation_v1_model_qwen2.5-1.5b.json` and, earlier, `ai_evaluation.json` | `test_ingest_rag`, `test_english_regulation`, `test_evaluation` passed | Tables and two-column PDFs untested | IMPLEMENTED AND TESTED |
| M08-03 | Policy, standard and procedure hierarchy | `policies.py`, Policy drafts page; prohibitions, conditions and exceptions of the source clause are kept | Versioned drafts, CISO approval | `test_governance_srs`, `test_rbac`, `test_obligations` passed | None | IMPLEMENTED AND TESTED |
| M08-04 | Governance of AI models (ISO/IEC 42001) | `policies.py`, AI governance page | Register with risk, controls and review history | `test_governance_srs`, `test_srs` passed | None | IMPLEMENTED AND TESTED |
| M09-01 | Many-to-many mapping between frameworks | `standards_engine.py`, `obligations.py`, `crosswalk.json` | `screenshots/mapping.png` | `test_capstone`, `test_obligations` passed | Human review of proposed links | IMPLEMENTED AND TESTED |
| M09-02 | Rationale for every mapping | `mapping_detail`: common and missing obligations, scope, confidence | `screenshots/mapping.png` | `test_mapping_detail_fields` passed | None | IMPLEMENTED AND TESTED |
| M09-03 | Gaps and "satisfies one, not the other"; drift | `gap_analysis`, `compliance_drift` | Gap analysis page | `test_capstone` passed | None | IMPLEMENTED AND TESTED |
| M09-04 | Traceability from requirement to evidence | `/api/v1/traceability`, Incident timeline page | Requirement, control, policy, evidence, risk, treatment, review | `test_end_to_end_traceability` passed | None | IMPLEMENTED AND TESTED |
| M10-01 | Selectable risk methods | `governance.py`: seven methods with published weights | Risk assessment page | `test_srs`, `test_capstone` passed | Methods are simplified adaptations | IMPLEMENTED AND TESTED |
| M10-02 | AI-assisted STRIDE and single points of failure | `resilience.py`: graph and rules, plus model proposals and explanations checked against the graph | `ai_evaluation.json`: 4 threats and 2 explanations accepted for review | `test_spof_explanations_are_checked_against_the_graph`, `test_ai_assisted_threats_are_validated` passed | None | IMPLEMENTED AND TESTED |
| M10-03 | Inherent risk elevation from Red findings | `risk_report`: a verified finding raises likelihood by strength of proof | Risk assessment page, breakdown: WEB-01 baseline 8, inherent 20 | `test_server`, `test_integration_blue` passed | None | IMPLEMENTED AND TESTED |
| M10-04 | Residual risk recalculation from Blue incidents | `risk_report`, `/risk-history`, live risk register: verified containment lowers residual likelihood | `screenshots/risk_trend.png`, `risk_register.png`: 20 before, 8 after | `test_server`, `test_integration_blue`, `test_capstone` passed | A run with Blue's running SOC | IMPLEMENTED AND TESTED |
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
| M01-01 | Asset registry with owner, address, criticality and recovery objectives | `assets.py`, strict schema (ADR-005); a demo or a team inventory, one per database (ADR-007) | Asset inventory page; `tools/check_inventory.py` | `test_assets`, `test_inventory`, `test_team_registry` passed | Red and Blue confirm the team list | IMPLEMENTED AND TESTED |
| M01-02 | Asset profile API under 500 ms | `GET /assets/profile` | `benchmark_results.json`: n = 1000, p95 2.1 ms | Benchmark, 0 errors | None | IMPLEMENTED AND TESTED |
| M01-03 | Exercise correlation by run ID | Red and Blue tag traffic; GRC links records by `exercise_run_id` and `asset_id` | A record of another run does not change this run | `test_incident_from_another_run_does_not_reduce_this_run` passed | Header tagging belongs to Red and Blue | IMPLEMENTED AND TESTED |
| M01-04 | Verified findings, JSON and SARIF 2.1.0 | `POST /findings`; service identity `svc-red` (ADR-006) | 201; unverified gets 422; no token gets 401 when sign-in is on | `test_srs`, `test_server`, `test_service_auth` passed | Red sends the token (`handoff/`) | IMPLEMENTED AND TESTED |
| M01-05 | Blue incidents with XAI explanation, times and containment status | `POST /incidents`, `xai.py`, Incident details page; service identity `svc-blue` | `screenshots/incident.png`; an incomplete explanation is named as incomplete | `test_xai` (14 tests), `test_integration_blue`, `test_service_auth` passed | Blue sends the token, and a confidence for model alerts (`handoff/`) | IMPLEMENTED AND TESTED |
| M01-06 | Role workspaces and audited actions | Workspace selector, hash-chained log | Audit logs page | `test_srs`, `test_rbac` passed | Red and Blue workspaces are theirs | IMPLEMENTED AND TESTED |
| M01 | Standalone and integrated modes | Red's unchanged gateway against GRC | Read 6 profiles in criticality order | Manual run | The root Compose file starts GRC in development mode until Red and the orchestrator send tokens | IMPLEMENTED AND TESTED |
| M01 | Blue's running service posts incidents | Outside GRC; GRC accepts the contract | Blue's SOAR code delivered a synthetic case over HTTP: 201, WEB-01 from 20 to 8 | `test_integration_blue` and Blue's `test_interop` passed; Blue reports that its SOC delivered run-1902 to a GRC on Kareem's computer | Repeat it with service tokens and between two computers | IMPLEMENTED BUT NOT VERIFIED |
| DEP-01 | OpenAPI 3.0 | `openapi.py`, `docs/openapi.yaml` | Every route documented | `test_openapi` passed | None | IMPLEMENTED AND TESTED |
| M01 | GRC reachable from the EVE-NG lab | Docker Compose service behind FW-CTRL and CTRL-GRC | `eve-ng/README.md` with pictures: HTTP 200 on 8765, port 8080 blocked | Manual runs, 2026-12-25 and 2026-12-26 | VPN to the other hosts; OPNsense image | IMPLEMENTED BUT NOT VERIFIED |
| DEP | Docker start-up | `Dockerfile`, `docker-compose.yml` | See `GRC_Test_Report.md`, Docker section | Clean install, repeated start, team inventory and an upgraded old database on a test computer, 2026-12-26 | The same on the demo server | IMPLEMENTED AND TESTED |

## Official advanced and bonus features

The bonus modules describe the whole platform. GRC implements only its own part, so modules that need Red and Blue are partial.

| Feature ID | Official Requirement | Implementation | Evidence | Test Result | Remaining Work | Status |
|---|---|---|---|---|---|---|
| E03-01 | Detect conflicting obligations and alert a human | `detect_conflicts`, Conflict review page | `screenshots/conflict.png`; `examples/unseen_health_directive.pdf`: retention against erasure (possible tension), localisation against portability (possible tension); opposing duties on the same data (conflict) | `test_governance_srs`, `test_english_regulation`, `test_obligations` passed | A lawyer decides real cases | IMPLEMENTED AND TESTED |
| E04-01 | Unified roles and SSO simulation across three portals | GRC part: `auth.py` six roles mapped to the shared Operator / Analyst / CISO / Auditor model (`docs/GRC_RBAC_Role_Model.md`), append-only hash-chained log with `GET /api/v1/audit-log/verify`, which also accepts a hash saved outside GRC; service identities | `screenshots/approval.png`, chain status on the Audit logs page | `test_rbac`, `test_audit_chain`, `test_service_auth` passed | Shared sign-in with Red and Blue | PARTIALLY IMPLEMENTED |
| E05-01 | AI cost, tokens and latency per module; budgets; entitlements | GRC part: `finops.py` meters every call per module and per exercise run (tokens, estimated cost, latency p50/avg/max); enforces `GRC_LLM_MONTHLY_TOKEN_BUDGET`, `GRC_LLM_MONTHLY_COST_LIMIT` (API + infrastructure) and prices local hours with `GRC_LLM_INFRA_COST_PER_HOUR`; server-rendered `/finops` admin page | `/finops` page, AI FinOps dashboard page, `ai_evaluation_v1_model_qwen2.5-1.5b.json` | `test_finops`, `test_ingest_rag`, `test_operations` passed | Red and Blue usage; paid plans are out of scope | PARTIALLY IMPLEMENTED |
| E06-01 | AI quality gates and provider fallback | GRC part: `quality.py` release gate with configurable citation-validity, XAI-completeness and minimum-confidence thresholds; pass/fail with failing criteria recorded per AI answer and explanation; `GET /api/v1/ai/quality-gates`; bounded retries, fallback model, then deterministic rules, with every degradation recorded | AI governance page, `/api/v1/ai/quality-gates`; 38-question evaluation, `tools/evaluate_ai.py` | `test_quality`, `test_finops`, `test_ingest_rag`, `test_evaluation` passed | Red's and Blue's quality thresholds | PARTIALLY IMPLEMENTED |
| E07-01 | One timeline from asset to after-action review | GRC part: `/api/v1/traceability` (requirement graph) and `/api/v1/timeline` (one chronology per exercise run), server-rendered `/timeline` page: asset → verified finding → Blue incident/telemetry → SOAR containment → residual risk update → treatment, when one exists → AAR, with each time marked as recorded, reported or derived, with the before/after risk delta | `/timeline` page, Incident timeline page | `test_governance_srs`, `test_timeline` passed | Live data from Red and Blue in one run | PARTIALLY IMPLEMENTED |
| E08-01 | Duplicates, order, malformed input, outages; live evasion round | GRC part: 200, 409, 422, 503; stalled clients closed; restart keeps data | `GRC_Test_Report.md` | `test_server`, `test_integration_blue`, `test_governance_srs` passed | Live Red evasion against Blue adaptation; the team's orchestrator (`integration/orchestrator`) plays two rounds with synthetic data | PARTIALLY IMPLEMENTED |

## Capstone handout, CNC 419 (Project C)

| Handout section | Requirement | Where it is met | Status |
|---|---|---|---|
| Pillar I | Unseen regulation, policy tiers, governance of the Red and Blue models | M08-01 to M08-04 | Done; framework texts are summaries |
| Section 3 | Many-to-many mapping, rationale, gaps, traceability, explainable report | M09-01 to M09-04 | Done |
| Section 3, stretch | A genuine conflict is flagged to a person | E03-01 | Done |
| Pillar II | Selectable methods, SPOF, STRIDE, live inherent and residual risk with chains | M10-01 to M10-04 | Done |
| Pillar III | Four strategies, budget optimizer, CISO sign-off | M11-01 to M11-03 | Done |
| Pillar IV | RTO + WRT ≤ MTD, separate RPO, recovery sites, SLA audit, CSIRT and breach clocks, reviews | M12-01 to M12-04 | Done |
| Section 4 | Three API calls; the handout's names `target_asset` and `mitre_technique_id` are accepted too | M01-02, M01-04, M01-05 | Done; `title`, `detected` and `t_detect` are also required by the team's contract |
| Section 5 | Synthetic data; AI output traceable and reviewed | `GRC_AI_Governance.md` | Done |
| 6A | Report, 8 to 10 pages, with names and IDs | `deliverables/CNC419_GRC_Technical_Report.pdf` | Done: full names are in the report. Student IDs are only in the submitted copy, because the repository is public |
| 6B | Narrated video, 3 to 5 minutes | Written narration, guide and checklist are ready | **Open: to be recorded by Alsafy Hamed Nagy** |
| 6C | Repository, Docker, samples, README with diagram and API | `grc/README.md` | Done in this version; it reaches `main` only when the team commits it |
| Section 7 | Live run with Red and Blue, 5 to 7 minutes | `GRC_Demo_Script.md` | **Open: rehearsal on the team's hosts** |

## Implementation and demonstration

| | State on 2026-12-26 |
|---|---|
| Mandatory CNC 419 features, implementation | Implemented and tested. M08-01 is partial, because the framework records are summaries |
| Demonstrated with sample Red and Blue records | Yes: asset, finding, incident, risk 8 to 20 to 8, approval, review |
| Demonstrated with Red's and Blue's own code on one computer | Yes: Red's gateway read the profiles; Blue's SOAR code posted an incident (2026-12-25) |
| Demonstrated by Blue with live detections on Kareem's computer | Reported in `blue/docs/response-evidence.md` (run-1902, 2026-12-26), with an earlier GRC version; not repeated by us |
| Demonstrated live across the team's computers | **No.** No Red or Blue record has crossed the team network |
| Bonus modules E04 to E08 | GRC's part only; the platform-wide part needs all three teams |

## Additional engineering (not in the SRS)

Service tokens for evidence, the evidence relay, a separate team inventory, fallback for old asset records, reuse of unchanged AI answers, `tools/demo.py`, diagnostics page, benchmark tool.

## Left out on purpose

Kubernetes, billing, multi-tenancy, real SSO, extra risk methods, extra AI models, background jobs and other languages.
