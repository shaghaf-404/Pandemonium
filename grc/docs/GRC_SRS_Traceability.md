# GRC SRS traceability matrix (CNC 419)

Baseline: *CNC 418/411/419 Enterprise SRS v2.0*, plus the extra GRC items in *Integrated Cybersecurity Capstone Projects*.
Branch: `feature/grc-srs-completion` (from `main` at `8d6abeb`). Last full run: **164 tests, all passing** (see `GRC_Test_Report.md`).

Status labels:

| Label | Meaning |
|---|---|
| IMPLEMENTED AND TESTED | Code exists and an automated test in `grc/tests` exercises it; the test was run and passed. |
| IMPLEMENTED BUT NOT VERIFIED | Code or configuration exists but could not be executed in the build environment. |
| PARTIALLY IMPLEMENTED | Part of the requirement is implemented and tested; the missing part is named. |
| NOT IMPLEMENTED | Nothing exists yet. |
| BLOCKED BY EXTERNAL DEPENDENCY | Needs a service, licence or tool that is not available. |

"Before" is the state on `main` at `8d6abeb` (53 GRC tests passing).

## M08 – Regulatory RAG and AI governance

| Feature ID | Requirement | Status before | Missing before | Implementation files | Test evidence | Final status |
|---|---|---|---|---|---|---|
| M08-01 | Knowledge base: ISO 27001:2022, ISO 42001, PCI DSS, GDPR, NIST 800-53, NIST 800-30, Egypt PDPL; each record with framework ID, version, reference, summary, objective, scope, evidence, source, review status | 6 frameworks, records had reference, title, summary and tags only | NIST SP 800-30 as a structured source; version, objective, scope, evidence, source and review status per record | `standards/*.json` (new `nist80030.json`), `standards_engine.py` | `test_capstone.test_frameworks_are_preloaded_with_crosswalk` (7 frameworks, metadata fields, PDPL flagged `needs_legal_verification`) | IMPLEMENTED AND TESTED (team-written educational summaries of selected controls, not the official texts; see Limitations) |
| M08-02 | Unseen PDF ingestion: large files, OCR, English (Arabic sources optional), page by page, configurable limits, chunking, article extraction, obligations, page and article citations, duplicates, versions, immediate retrieval, progress, safe rejection | 50 pages and 200 paragraphs hard-coded; English heading rules; no OCR, duplicates or versions | Everything except basic extraction | `ingest.py` (new), `standards_engine.py`, `server.py` (`/compliance/map`, `/documents`) | `test_ingest_rag`: English PDF, Arabic text-layer PDF, scanned Arabic PDF with OCR, 200-page PDF, corrupted, encrypted and unsupported files (422 + code), page limit env var, duplicates and versions | IMPLEMENTED AND TESTED (processing is synchronous; no background queue) |
| M08-02 | Grounded RAG; every answer cites evidence; explicit insufficient-evidence result; document text treated as untrusted | Retrieval for mapping only | Question answering, claim-level grounding, injection handling | `rag.py` (new), `llm.py`, `server.py` (`/compliance/ask`) | `test_insufficient_evidence_is_explicit`, `test_only_grounded_claims_survive`, `test_model_saying_insufficient_is_respected`, `test_document_instructions_cannot_trigger_actions` | IMPLEMENTED AND TESTED |
| M08-03 | Policy → standard → SOP, traceable to requirements, with owner, review status, version and approval | Hierarchy generated, not stored, no approval | Versioning, document control, CISO approval | `policies.py`, `server.py` (`/policies/generate`, `/policies/approve`, `GET /policies`) | `test_governance_srs.test_policy_versions_and_ciso_approval`, `test_capstone.test_policy_hierarchy_traces_to_controls` | IMPLEMENTED AND TESTED |
| M08-04 | AI registry: model and version, provider, deployment, purpose, data classification, minimization, privilege boundaries, prompt-injection protection, human approval, risk, ISO 42001, GDPR/PDPL, evaluation and review history | Register with ISO 42001 checks and injection controls | Version, provider, deployment, purpose, classification, privacy considerations, review history | `policies.py`, `server.py` (`/ai-systems`, `/ai-systems/review`), `examples/ai_systems.json` | `test_ai_registry_fields_and_review_history`, `test_capstone.test_ai_register_flags_iso42001_issues`, `test_srs.test_prompt_injection_controls_are_required_for_llm_systems` | IMPLEMENTED AND TESTED |

## M09 / E03 – Cross-framework compliance

| Feature ID | Requirement | Status before | Missing before | Implementation files | Test evidence | Final status |
|---|---|---|---|---|---|---|
| M09-01 | Equivalent, overlapping, partial, framework-specific, many-to-many mappings | Crosswalk and retrieval mapping with confidence | Per-link classification label | `standards_engine.py` | `test_mapping_detail_fields`, `test_capstone.test_unseen_document_is_mapped_with_gaps_and_conflicts` | IMPLEMENTED AND TESTED |
| M09-02 | Each mapping: source, target, references, evidence, common and missing obligations, scope differences, classification, rationale, confidence, review status; structured comparison of obligations, conditions, scope, parties, exceptions, deadlines | Rationale and confidence | Obligation sets, scope differences, parties, exceptions, review status | `standards_engine.py` (`mapping_detail`, `clause_structure`) | `test_mapping_detail_fields` | IMPLEMENTED AND TESTED |
| M09-03 | Gaps and "satisfies one, not the other" | Implemented | – | `compliance.py`, `standards_engine.py` | `test_capstone.test_gap_analysis_finds_satisfies_one_not_other` | IMPLEMENTED AND TESTED |
| M09 | Compliance drift | Implemented | – | `governance.py` | `test_capstone.test_risk_methods_and_compliance_drift` | IMPLEMENTED AND TESTED |
| M09 | Traceability: requirement → org control → policy/SOP → implementation evidence → Red/Blue evidence → risk → treatment → AAR | Stopped at the risk entry | Treatment decisions and AAR nodes | `server.py` (`/traceability`) | `test_traceability_reaches_treatment_and_aar`, `test_srs.test_end_to_end_traceability` | IMPLEMENTED AND TESTED |
| E03 | Conflict categories: genuine conflict, partial overlap, different applicability, different scope, regulatory tension, missing evidence; both references shown; never auto-resolved; review workflow; hypothetical label | Conflict / tension / harmonize | The six categories, references, review workflow, labels | `standards_engine.py`, `server.py` (`/compliance/conflicts/review`) | `test_conflict_categories_labels_and_review`, `test_capstone.test_direct_retention_conflict_is_a_conflict` | IMPLEMENTED AND TESTED |

## M10 – Risk assessment and threat modeling

| Feature ID | Requirement | Status before | Missing before | Implementation files | Test evidence | Final status |
|---|---|---|---|---|---|---|
| M10-01 | ISO 27005, NIST 800-30, OCTAVE Allegro, CRAMM, MEHARI, EBIOS, custom; transparent, validated, configurable, documented weights, breakdown, reproducible | All methods present with parameters | – (adaptations already labelled) | `governance.py`, `/risk-methods` | `test_srs.test_cramm_mehari_ebios_with_transparent_parameters`, `test_capstone.test_risk_methods_and_compliance_drift` | IMPLEMENTED AND TESTED (simplified educational adaptations, not certified implementations) |
| M10-02 | AI-assisted STRIDE and SPOF with graph, critical dependencies, business impact, evidence, recommendations, human confirmation, provenance; rule output never labelled as AI | Rule-based suggestions labelled `ai_inferred` (bug) | Real LLM path, provenance fix, review | `resilience.py` (`ai_threats`, `dependency_review`), `server.py` (`/threat-model`, `/threat-model/review`) | `test_threat_model_provenance_graph_and_review`, `test_ai_assisted_threats_are_validated` | IMPLEMENTED AND TESTED (the live-LLM path is tested with a local fake model; no real model was available) |
| M10-03/04 | Baseline, inherent, residual, reduction %, before/after, history, drift, trend, evidence-linked; duplicates do not move risk; unverified AI findings cannot change risk | History and residual | Baseline, reduction %, posture block, confirmation weighting, explicit AI rejection | `governance.py`, `server.py` | `test_risk_reduction_and_confirmation_weighting`, `test_unverified_ai_findings_never_change_risk`, `test_duplicate_events_do_not_move_risk`, `test_server.test_risk_drops_after_verified_containment` | IMPLEMENTED AND TESTED |

## M11 – Treatment and budget optimization

| Feature ID | Requirement | Status before | Missing before | Implementation files | Test evidence | Final status |
|---|---|---|---|---|---|---|
| M11-01 | Mitigate, transfer, avoid, accept | Implemented | – | `server.py` | `test_capstone.test_avoid_and_transfer_need_a_reviewer`, `test_server.test_treatment_lifecycle` | IMPLEMENTED AND TESTED |
| M11-02 | Knapsack optimizer: budget, cost, reduction, ROI, selected and rejected, remaining budget, before/after residual, explanation, validation, no double counting | Knapsack with alternatives per risk | ROI, rejection reasons, residual, explanation, caps | `optimizer.py`, `/treatments/optimize`, `/optimizer-runs` | `test_optimizer_explains_roi_rejections_and_caps`, `test_server.test_budget_portfolio_and_alternative_for_same_risk` | IMPLEMENTED AND TESTED |
| M11-03 | PENDING_CISO_APPROVAL until authorized approval; authenticated identity, roles, written rationale, timestamp, signed record, requester ≠ approver, rejection, history, tamper evidence, AI never approves | Reviewer tokens, signed approval | Roles, separation of duties, mandatory rationale, rejection, signature check on read | `auth.py` (new), `server.py`, `contracts/schemas/treatment.schema.json` (additive) | `test_rbac` (12 tests), `test_srs.test_pending_ciso_approval_and_signed_rationale` | IMPLEMENTED AND TESTED |

## M12 – BIA and resilience

| Feature ID | Requirement | Status before | Missing before | Implementation files | Test evidence | Final status |
|---|---|---|---|---|---|---|
| M12-01 | **Bug:** RTO 90 + WRT 30 > MTD 60 accepted with 200. Central validation of RTO + WRT ≤ MTD on create, update, import, startup and recovery plans; 422; RPO independent; historical violations still recordable | Bug reproduced on `main` | Central validation everywhere | `recovery.py` (new), `server.py`, `governance.py` | `test_bia` (13 tests, the 10 required cases plus import, startup and stale plans) | IMPLEMENTED AND TESTED |
| M12-02 | Cold, warm, hot, mirrored, shared sites; budget, objectives, MTD, data loss, business impact | Sites and budget checks | Criticality-aware ranking and stored, versioned plans | `governance.py` (`recovery_options`), `server.py` (`/recovery`, `/recovery-plans`) | `test_recovery_recommendation_uses_business_impact`, `test_server.test_recovery_comparison_checks_budget_and_rpo` | IMPLEMENTED AND TESTED |
| M12-02 | SLA audit: vague commitments, missing objectives, penalties, ambiguous responsibilities, escalation | First three | Responsibilities and escalation | `resilience.py` | `test_sla_responsibility_and_escalation_gaps` | IMPLEMENTED AND TESTED |
| M12-03 | CSIRT roles, escalation matrix, live countdown, jurisdiction, triggers, draft report, human approval before external communication; verified legal timelines | Clocks, presets, escalation | Approval step before "notified", draft notice, verified PDPL basis | `resilience.py`, `server.py` (`/breach-clocks`), dashboard | `test_srs.test_breach_clocks_start_and_close`, `test_capstone.test_sla_wording_notification_presets_and_escalation` | IMPLEMENTED AND TESTED (legal sources in `GRC_Limitations.md`) |
| M12-04 | AAR: summary, timeline, assets, evidence, root cause or "unknown", MTTD/MTTC/MTTR, SLA comparison, containment, residual risk, lessons, corrective actions, policy updates, owners, follow-up | Most fields | Summary, evidence, root cause, residual risk, owners, follow-up | `governance.py` (`after_action`) | `test_after_action_review_has_all_sections` | IMPLEMENTED AND TESTED |

## M01 – Shared API and integration

| Feature ID | Requirement | Status before | Missing before | Implementation files | Test evidence | Final status |
|---|---|---|---|---|---|---|
| M01 | OpenAPI 3.0 | None | Spec | `openapi.py` (new), `docs/openapi.yaml`, `GET /api/v1/openapi.json` | `test_openapi` (every route documented, no draft-07 keywords, YAML in sync, dashboard calls only documented paths) | IMPLEMENTED AND TESTED (checked structurally; no external OpenAPI validator was available offline) |
| M01 | JSON Schema, SARIF 2.1.0, asset IDs, run IDs, UTC timestamps, unverified rejection, duplicates, idempotency, out-of-order, malformed, 422, audit, safe errors | Implemented except safe 5xx and a write/audit race | Safe 500/503 bodies; audit written before the response | `server.py` | `test_server`, `test_srs.test_sarif_findings_are_ingested_and_unverified_rejected`, `test_srs.test_malformed_json_is_422`, `test_database_failure_returns_safe_503`, `test_srs.test_audit_log_is_hash_chained_and_detects_tampering` | IMPLEMENTED AND TESTED |
| M01-02 | Asset profile API < 500 ms with avg, median, p95, max, n | Not measured | Benchmark | `tools/benchmark.py`, `docs/benchmark_results.json` | n = 1000: avg 0.908 ms, median 0.889, p95 1.221, max 3.493 (all profiles) | IMPLEMENTED AND TESTED |
| M01 | Standalone and integrated modes | Standalone | Integrated check | Red `gateway.py` (unchanged) against live GRC | Manual run: Red's gateway in integrated mode read 6 profiles from GRC; Red suite 2260 passed | IMPLEMENTED AND TESTED (Blue does not yet POST incidents to GRC; GRC accepts them via the contract) |

## Enterprise items

| Feature ID | Requirement | Status before | Missing before | Implementation files | Test evidence | Final status |
|---|---|---|---|---|---|---|
| E04 | CISO, risk owner, compliance officer, auditor, administrator, viewer; role workspaces; backend authorization; audited actions | Reviewer list only | Roles, permissions, workspaces | `auth.py`, `server.py`, `dashboard.html`, `tools/make_users.py` | `test_rbac`, `test_srs.test_dashboard_has_role_workspaces` | IMPLEMENTED AND TESTED |
| E05 | Token usage, cost per request, document, incident and operation, monthly use, budgets, warnings, latency, history; configurable pricing; measured vs estimated | None | All | `llm.py`, `server.py` (`UsageMeter`, `/finops`), `config/llm_pricing.json` | `test_finops_measured_and_estimated_usage`, `test_token_budget_blocks_and_falls_back` | IMPLEMENTED AND TESTED (no real usage exists yet; dashboards show zero, not invented figures) |
| E06 | Citation validity, unsupported claims, grounded evaluation, timeouts, model fallback, deterministic fallback, visible health | Output validation only | Measurements, fallback model, health | `rag.py`, `llm.py`, `/health` | `test_fallback_model_after_provider_error`, `test_timeout_falls_back_to_deterministic_and_health_shows_it`, `test_only_grounded_claims_survive` | IMPLEMENTED AND TESTED |
| E07 | Asset → exercise → finding → incident → containment → risk → treatment → approval → AAR | Partial | Treatment, approval, AAR events | `server.py` (`/traceability` timeline), dashboard "Incident timeline" | `test_traceability_reaches_treatment_and_aar` | IMPLEMENTED AND TESTED |
| E08 | Duplicates, out-of-order, malformed JSON, peer outages, DB errors, stale assets, LLM timeouts, bad evidence | Most | DB errors, LLM timeout, stale plans | `server.py`, `llm.py` | `test_duplicate_events_do_not_move_risk`, `test_server.test_out_of_order_timestamps_are_rejected`, `test_database_failure_returns_safe_503`, `test_bia.test_asset_change_invalidates_stored_plans`, `test_timeout_falls_back_...`, `test_server.test_incident_before_finding_resolves_later` (peer late or missing) | IMPLEMENTED AND TESTED |

## Dashboard, packaging and installation

| Feature ID | Requirement | Status before | Missing before | Implementation files | Test evidence | Final status |
|---|---|---|---|---|---|---|
| UI | 21 sections, real data only, heatmap, inherent vs residual, trend, coverage, budget, recovery, approvals, conflicts, health, exports, states | 4 role tabs | Most sections and charts | `dashboard.html` | `test_openapi.DashboardContractTest` (21 sections, only documented endpoints, no literal KPI numbers); Playwright run over all 21 sections with no script errors | IMPLEMENTED AND TESTED |
| INST | Fresh install and database initialization | Crashed when `grc/var/` did not exist (bug found during verification) | Create the parent directory | `server.py` (`init_db`) | `test_install` (3 tests; failed before the fix, pass after) | IMPLEMENTED AND TESTED |
| DOCK | Docker build and compose | Dockerfile and compose existed, never built | OCR packages, health check, new env vars | `Dockerfile`, `docker-compose.yml` | `docker compose config` passes; `docker build` fails: no Docker daemon in the build environment | BLOCKED BY EXTERNAL DEPENDENCY |

## Current matrix after the second review (M01, M08–M12)

This table supersedes the status columns above where they differ.

| Feature ID | Requirement | Status | Implementation File | Automated Test | Actual Evidence | Remaining Work |
|---|---|---|---|---|---|---|
| M01-01 | Mandatory asset profile fields, 422, no partial writes | IMPLEMENTED AND TESTED | `assets.py`, strict schema | `test_assets` | Screenshot `asset_validation.png` | Shared contract still looser (team decision) |
| M01-02 | Asset profile API < 500 ms | IMPLEMENTED AND TESTED | `tools/benchmark.py` | benchmark run, n = 1000 | `benchmark_results.json`: p95 1.98 ms, 0 errors | Re-measure on the demo laptop |
| M01-03/04 | Finding and incident APIs, Blue and Red integration | IMPLEMENTED AND TESTED | `server.py` | `test_server`, `test_integration_blue`, `test_srs` | Synthetic lifecycle, 201 responses | Blue's live service does not post yet |
| M08-01 | Pre-loaded standards knowledge base | PARTIALLY IMPLEMENTED | `standards/*.json` | `test_capstone` | 111 records, 7 frameworks | Selected controls as team summaries; legal review |
| M08-02 | PDF ingestion and OCR, English primary | IMPLEMENTED AND TESTED | `ingest.py`, `diagnostics.py`, optional `arabic.py` | `test_english_regulation`, `test_ingest_rag`, `test_multilingual_arabic` | 164 tests on pypdf 6.17.0 and 6.21.4; `upload_english.png` | Tables and two-column layouts untested |
| M08-02 | Grounded question answering | IMPLEMENTED AND TESTED | `rag.py` | `test_ingest_rag`, `test_english_regulation` | English citations, insufficient-evidence state | Weak over non-English sources |
| M08-02 | Real local model (Ollama) | BLOCKED BY EXTERNAL DEPENDENCY | `llm.py`, `.env.example` | fake model only (`test_operations`) | None with a real model | Run acceptance with Ollama |
| M08-03 | Policy, standard, SOP with approval | IMPLEMENTED AND TESTED | `policies.py` | `test_governance_srs`, `test_rbac` | Test run | - |
| M08-04 | AI register and governance | IMPLEMENTED AND TESTED | `policies.py`, `server.py` | `test_governance_srs`, `test_operations` | AI governance page | Confirm Blue triage entry |
| M09-01/02/03 | Cross-framework mapping, gaps | IMPLEMENTED AND TESTED | `standards_engine.py`, `compliance.py` | `test_capstone`, `test_governance_srs` | Mapping report on synthetic directive | Human review of mappings |
| M09/E03 | Conflict review | IMPLEMENTED AND TESTED | `standards_engine.py`, `server.py` | `test_governance_srs` | `conflict.png` | Legal confirmation |
| M10-01 | Risk methods | IMPLEMENTED AND TESTED | `governance.py` | `test_srs`, `test_capstone` | Method breakdowns | Simplified adaptations |
| M10-02 | STRIDE and SPOF | PARTIALLY IMPLEMENTED | `resilience.py` | `test_governance_srs` | Graph and rule output | LLM SPOF explanation missing; real model untested |
| M10-03/04 | Inherent, residual, trend | IMPLEMENTED AND TESTED | `governance.py` | `test_integration_blue`, `test_governance_srs` | 20 to 8 in `risk_register.png` | - |
| M11-01 | Mitigate, transfer, avoid, accept | IMPLEMENTED AND TESTED | `server.py` | `test_server`, `test_capstone` | Test run | - |
| M11-02 | Budget optimizer | IMPLEMENTED AND TESTED | `optimizer.py` | `test_server`, `test_governance_srs` | `optimizer.png` | - |
| M11-03 | CISO approval, separation of duties | IMPLEMENTED AND TESTED | `auth.py`, `server.py` | `test_rbac` | `sod_refused.png`, `approved.png` | SSO not implemented (optional) |
| M12-01 | RTO + WRT <= MTD | IMPLEMENTED AND TESTED | `recovery.py` | `test_bia` | `bia_422.png` | - |
| M12-02 | Recovery sites and SLA audit | IMPLEMENTED AND TESTED | `governance.py`, `resilience.py` | `test_governance_srs`, `test_server` | Test run | - |
| M12-03 | Breach clocks and human approval | IMPLEMENTED AND TESTED | `resilience.py` | `test_srs` | `breach.png` | Legal confirmation of PDPL timing |
| M12-04 | After-action review | IMPLEMENTED AND TESTED | `governance.py` | `test_governance_srs` | `aar.png` | - |
| DOCK | Container build and start | BLOCKED BY EXTERNAL DEPENDENCY | `Dockerfile`, `docker-compose.yml` | `docker compose config` | Image pull refused | Run on a normal machine |
