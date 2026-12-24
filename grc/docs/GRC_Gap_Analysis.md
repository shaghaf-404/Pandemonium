# GRC gap analysis

Audit of the GRC subsystem on `main` at `8d6abeb` against SRS v2.0 and the capstone handout, done before any change,
followed by what this branch closed and what remains. Per-requirement detail is in `GRC_SRS_Traceability.md`.

## Method

1. Read `grc/` on `main` and ran its tests: **53 passed**.
2. Walked each SRS requirement (M01, M08–M12, E03–E08) and the brief's checklist, and tried each one against a running
   server with synthetic data.
3. Classified each gap as P0 (correctness or safety), P1 (mandatory feature missing) or P2 (enterprise or bonus).

## Gaps found on `main`

| Priority | Area | Gap found | Evidence |
|---|---|---|---|
| P0 | M12-01 | RTO 90 + WRT 30 against MTD 60 accepted with HTTP 200; the violation only appeared later as `downtime_within_mtd: false`. No validation on import, start-up or plans | Reproduced with `POST /api/v1/assets/profile` |
| P0 | M11-03 | Any configured reviewer could approve; no roles, no separation between requester and approver, rationale optional, no rejection path, signature not re-checked on read | Code review of `server.py` |
| P0 | M10-02 | Rule-based STRIDE suggestions were labelled `ai_inferred` | `resilience.py` |
| P0 | M01 | Unexpected exceptions could drop the connection; audit entry written after the response (race) | Code review; intermittent `disk I/O error` in tests |
| P0 | M10-03 | `confirmation` and `verification_state` were dropped from findings, so weak evidence scored like a full exploit | `server.py` allowlist |
| P1 | M08-02 | PDF ingestion capped at 50 pages and 200 paragraphs; English-only headings; no OCR, duplicates, versions or page citations | `standards_engine.py` |
| P1 | M08-02 | No question answering, no grounding check, no insufficient-evidence result | – |
| P1 | M08-01 | NIST SP 800-30 only as a scoring method, not a structured source; records lacked version, objective, scope, evidence, source and review status | `standards/*.json` |
| P1 | M08-03 | Policies generated but not stored, versioned or approved | `policies.py` |
| P1 | M08-04 | AI register lacked version, provider, deployment, purpose, data classification, privacy notes and review history | `examples/ai_systems.json` |
| P1 | M09-02 | Mappings had rationale and confidence only: no obligation comparison, scope differences, parties, exceptions or review status | `standards_engine.py` |
| P1 | E03 | Three conflict kinds instead of six categories; no review workflow | `standards_engine.py` |
| P1 | M11-02 | Optimizer gave no ROI, no rejection reasons, no residual risk, no explanation | `optimizer.py` |
| P1 | M12-02 | Recovery plans were not stored; site ranking ignored criticality; SLA audit missed responsibilities and escalation | `governance.py`, `resilience.py` |
| P1 | M12-03 | A breach clock could be marked notified with no approval step; PDPL basis unverified | `resilience.py` |
| P1 | M12-04 | AAR lacked summary, evidence, root cause, residual risk, owners and follow-up | `governance.py` |
| P1 | M01 | No OpenAPI document; asset API never benchmarked | – |
| P2 | E04 | No roles beyond "reviewer"; no workspaces | – |
| P2 | E05 / E06 | No token metering, budgets, fallback model or AI health | – |
| P2 | E07 | Traceability stopped at the risk entry | – |
| P2 | UI | Dashboard had four role tabs; most of the 21 functions had no page | `dashboard.html` |
| P2 | Install | Docker files never built; (found later) fresh start crashed without `grc/var/` | – |

## Closed on this branch

All P0 and P1 gaps above, the P2 items E04–E07, the dashboard and the fresh-install crash. A second review then found
two more gaps, also closed:

| Gap | Fix | Test |
|---|---|---|
| Arabic periods misread with pypdf 6.21.4, one test erroring | Hybrid extraction and two-level normalization (optional Arabic support) | `test_multilingual_arabic.py` |
| Platform mixed Arabic and English | English-only interface and output, English OCR by default | `test_english_regulation.py` |
| Incomplete asset profiles accepted | Central strict validation, quarantine, migration tool (ADR-005) | `test_assets.py` |

Also added: OCR diagnostics, AI status, clearer FinOps cost kinds, Blue integration lifecycle and failure tests, role
checks for upload and policy drafting, token expiry. The suite is now 164 tests.

## Still open

| Item | Status | Reason |
|---|---|---|
| Docker image build and compose start-up | BLOCKED BY EXTERNAL DEPENDENCY | Docker Hub refused by the build environment's network policy |
| Behaviour with a real LLM | BLOCKED BY EXTERNAL DEPENDENCY | No model could be installed; tested with a fake model |
| Questions over non-English sources | PARTIALLY IMPLEMENTED | Matching relies on shared concepts |
| LLM-written SPOF explanations | NOT IMPLEMENTED | Graph and rule explanations only |
| Background ingestion queue | NOT IMPLEMENTED | Synchronous within limits (ADR-001) |
| Blue's running service posting incidents | Outside GRC | GRC side tested with Blue's incident builder |
| SSO / identity provider, multi-tenancy | NOT IMPLEMENTED | Optional stretch items |
| Legal confirmation of PDPL timing; re-check of ISO, PCI DSS and NIST references | Needs human review | Records are flagged; summaries are team-written |
