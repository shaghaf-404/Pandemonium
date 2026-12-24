# Pandemonium GRC

GRC is an English-language platform: interface, documentation, generated output and OCR default to English. Arabic source documents remain an optional input (see `arabic.py`); everything GRC derives from them is in English and the source text is kept as evidence.

This local service implements CNC 419: the Red–Blue–GRC data exchange, a standard-neutral compliance engine, pluggable risk scoring, treatment governance, BIA and resilience checks, and a live dashboard. Red and Blue read a shared asset register. GRC receives their records, correlates evidence, and updates the risk register. The service binds to loopback and uses SQLite. Use the supplied synthetic records for the first walkthrough.

| Handout pillar | Where it lives | Endpoints |
|---|---|---|
| I. Standard-neutral ingestion, cross-framework mapping (section 3) | `standards/`, `standards_engine.py`, `llm.py` | `/compliance/map`, `/compliance/reviews`, `/compliance/gaps`, `/frameworks`, `/crosswalk` |
| I. Policy hierarchy, ISO 42001 AI governance | `policies.py` | `/policies/generate`, `/ai-systems/assess` |
| II. Pluggable ISRM, threat modelling, live risk | `governance.py`, `resilience.py` | `/risk`, `/risk-register`, `/risk-history`, `/threat-model` |
| III. Budget optimizer, four treatments, CISO sign-off | `optimizer.py`, `server.py` | `/treatments/optimize`, `/treatments` |
| IV. BIA, resumption sites, SLAs, breach notice, AAR | `governance.py`, `resilience.py` | `/bia`, `/recovery`, `/continuity`, `/after-action` |
| Red–Blue–GRC bridge | `server.py` | `/assets/profile`, `/findings`, `/incidents` |
| Dashboard | `dashboard.html` | `GET /` |

All paths start with `/api/v1` except the dashboard.

### Documentation

| Document | Content |
|---|---|
| [`docs/GRC_SRS_Traceability.md`](docs/GRC_SRS_Traceability.md) | Requirement-by-requirement status, files and tests |
| [`docs/GRC_Gap_Analysis.md`](docs/GRC_Gap_Analysis.md) | Gaps found on `main`, what was closed, what remains |
| [`docs/GRC_Architecture.md`](docs/GRC_Architecture.md) | Five-layer SRS mapping diagram, request path, tables; ADRs in [`docs/adr/`](docs/adr/) |
| [`docs/GRC_API_Documentation.md`](docs/GRC_API_Documentation.md), [`docs/openapi.yaml`](docs/openapi.yaml) | API conventions, all 53 operations, configuration |
| [`docs/GRC_Installation_Guide.md`](docs/GRC_Installation_Guide.md) | Windows and Linux install, roles, LLM, Docker |
| [`docs/GRC_User_Guide.md`](docs/GRC_User_Guide.md) | The 21 dashboard sections |
| [`docs/GRC_Test_Report.md`](docs/GRC_Test_Report.md) | Baseline 53 → 164 tests, benchmark, what could not be verified |
| [`docs/GRC_AI_Governance.md`](docs/GRC_AI_Governance.md), [`docs/GRC_FinOps.md`](docs/GRC_FinOps.md) | AI controls, provenance, metering and budgets |
| [`docs/GRC_Demo_Script.md`](docs/GRC_Demo_Script.md), [`docs/GRC_Limitations.md`](docs/GRC_Limitations.md) | Four-minute demo; known limits |
| [`docs/deliverables/`](docs/deliverables/) | CNC 419 technical report (Markdown and PDF), presentation outline, screenshot checklist |

### Enterprise SRS traceability (GRC features)

| SRS feature | Implementation | Evidence (test) |
|---|---|---|
| M01-01 asset & identity registry, tiers 1–4 | `examples/assets.json` (web app, DB, AD, LLM chatbot, firewall, Linux host); `criticality_level` 1 = most critical, derived from `criticality_tier` | `test_srs.test_profiles_publish_hostname_and_numeric_tier` |
| M01-02 API-01 asset profile | `GET /assets/profile` with `hostname`, `ip_or_url`, `criticality_tier`, `criticality_level`, `mtd_minutes`, `rpo_minutes`, `applicable_standards`, `profile_version` | same |
| M01-04 API-03 findings (JSON + SARIF 2.1.0) | `POST /findings` takes a finding or Red's SARIF log; anything not `verified` is rejected with 422 | `test_sarif_findings_are_ingested_and_unverified_rejected` |
| M01-05 API-04 incidents | `POST /incidents`, timestamps recomputed into MTTD/MTTC/MTTR | `test_server` |
| M01-06 role workspaces + audited actions | six roles (`auth.py`, `--users`), dashboard workspaces CISO / Compliance / Risk analyst / Admin; hash-chained `GET /audit-log` | `test_dashboard_has_role_workspaces`, `test_audit_log_is_hash_chained_and_detects_tampering` |
| M08-01 pre-loaded knowledge base | `standards/` (ISO 27001, ISO 42001, PCI DSS, GDPR, NIST 800-53, NIST 800-30, PDPL) with version, objective, scope, evidence, source and review status | `test_capstone` |
| M08-02 unseen PDF ingestion with citations | `POST /compliance/map`; each clause gets `citation` (for example "Article 2 (page 1)") and joins the retrieval index for later uploads (`related_documents`, cross-document conflicts) | `test_article_citations_and_uploads_join_the_index` |
| M08-03 policy hierarchy | `POST /policies/generate` | `test_capstone` |
| M08-04 AI model governance | `POST/GET /ai-systems`, including prompt-injection controls | `test_prompt_injection_controls_are_required_for_llm_systems` |
| M09-01/02 many-to-many mapping with rationale | `standards_engine.py`, `crosswalk.json` | `test_capstone` |
| M09-03 gap & drift | `POST /compliance/gaps`; `compliance_drift` on every risk | `test_capstone` |
| M09-04 traceability graph | `GET /traceability`: clause → requirement → org control → policy → Red/Blue evidence → risk → AAR, as items and as nodes/edges | `test_end_to_end_traceability` |
| M10-01 selectable ISRM | `method=` product, qualitative (NIST 800-30), iso27005, octave_allegro, cramm, mehari, ebios; `GET /risk-methods` lists every weight | `test_cramm_mehari_ebios_with_transparent_parameters` |
| M10-02 SPOF & STRIDE | `POST /threat-model` | `test_capstone` |
| M10-03/04 live inherent/residual risk | `GET /risk`, `/risk-register`, `/risk-history` | `test_server`, `test_capstone` |
| M11-01/02 four strategies, knapsack | `POST /treatments`, `/treatments/optimize` | `test_server` |
| M11-03 CISO sign-off | `workflow_state` `PENDING_CISO_APPROVAL`; approval needs a reviewer token and is stored with an HMAC `approval_signature` | `test_pending_ciso_approval_and_signed_rationale` |
| M12-01/02 BIA, sites, SLA audit | RTO + WRT ≤ MTD enforced everywhere (`recovery.py`, 422); `POST /bia`, `/recovery`, `/recovery-plans`, `/continuity` | `test_bia`, `test_server`, `test_capstone` |
| M12-03 CSIRT escalation & breach clocks | clocks start automatically (`GET/POST /breach-clocks`), live countdown on the CISO tab; escalation matrix in `/continuity` | `test_breach_clocks_start_and_close` |
| M12-04 automated AAR | `GET /after-action` | `test_capstone` |
| E03-01 regulatory conflicts | conflicts and tensions in `/compliance/map`, across frameworks and earlier uploads | `test_capstone`, `test_srs` |
| E07-01 trace timeline (bonus) | `timeline` in `/traceability`, Risk analyst tab | `test_end_to_end_traceability` |
| E08-01 malformed JSON → 422, idempotency (bonus) | every validation error on POST returns 422; duplicates return 200, changed duplicates 409 | `test_malformed_json_is_422`, `test_server` |

## 0. Run with Docker

From the repository root:

```bash
docker compose -f grc/docker-compose.yml up --build
```

The port is published on `127.0.0.1:8765` only. Open <http://127.0.0.1:8765/> for the dashboard. Data persists in the `grc-data` volume. The LLM variables in the compose file are optional (section 14).

## 1. Start GRC

From the repository root, with Python 3.10 or newer:

```bash
python3 -m venv grc/.venv
grc/.venv/bin/python -m pip install -r grc/requirements.txt
mkdir -p grc/var
grc/.venv/bin/python grc/server.py --db grc/var/demo.sqlite3
```

Open <http://127.0.0.1:8765/> for the live dashboard: 21 sections from the executive overview to the audit log, all drawn from the API (see `docs/GRC_User_Guide.md`). For enforced roles, create a users file with `python grc/tools/make_users.py` and start with `--users` (see `docs/GRC_Installation_Guide.md`). Leave this terminal running. Run the commands below in a second terminal from the repository root. To repeat the demo from an empty database, stop the server and restart it with a fresh database path.

## 2. Publish the asset profile

```bash
curl --fail-with-body -sS 'http://127.0.0.1:8765/api/v1/assets/profile?asset_id=WEB-01'
```

Check that the response includes the asset ID, address, criticality, MTD, RPO, and applicable standards. Remove the query parameter to list all assets. Replace the example inventory by passing `--assets path/to/assets.json` at startup. Agree on the inventory with both teams before using it with their exports. Red and Blue should use this profile as shared business context.

## 3. Send a Red finding export

```bash
curl --fail-with-body -sS -H 'Content-Type: application/json' \
  --data-binary @grc/examples/finding.json http://127.0.0.1:8765/api/v1/findings

curl --fail-with-body -sS 'http://127.0.0.1:8765/api/v1/risk?asset_id=WEB-01&exercise_run_id=run-0042'
```

The example asset starts at a baseline of **8**. The example is a verified two-step chain, so its finding-level inherent and residual scores are both **20**. A single-step verified finding scores **16**. GRC validates the Red finding contract and retains governance metadata, including every step of a multi-step `chain` (sorted by `order`; duplicate orders are rejected). It drops `verified_poc` so no executable exploit is stored. Keep underlying evidence with the producing team and use the finding ID and chain step `evidence` IDs to trace it.

## 4. Send a Blue incident export

```bash
curl --fail-with-body -sS -H 'Content-Type: application/json' \
  --data-binary @grc/examples/incident.json http://127.0.0.1:8765/api/v1/incidents

curl --fail-with-body -sS 'http://127.0.0.1:8765/api/v1/risk?asset_id=WEB-01&exercise_run_id=run-0042'
```

Check that inherent risk remains **20**, residual risk falls to **8**, and the report links the finding, incident and Blue evidence IDs. The sample timeline yields MTTD **30 s**, MTTC **90 s**, and MTTR **240 s**. Capture this before-and-after result for the demo and use the timeline and evidence IDs as inputs to the after-action review.

The default scoring model multiplies impact by likelihood. Criticality maps to impact from 1 to 5. Baseline likelihood is 2, a verified finding uses 4, a verified multi-step chain uses 5, and consistent verified containment uses 2 for residual risk. Treat these values as team assumptions to review. A detection alone, an AI-inferred incident, or conflicting verified containment reports leaves residual risk at the finding level.

## 5. Verify the two BIA limits

```bash
curl --fail-with-body -sS -H 'Content-Type: application/json' \
  -d '{"asset_id":"WEB-01","observed_data_loss_minutes":8}' \
  http://127.0.0.1:8765/api/v1/bia
```

The recovery plan takes 30 + 15 = **45 minutes**, within the 60-minute MTD. The observed loss window is **8 minutes**, within the 10-minute RPO. Repeat with **12 minutes** of data loss to demonstrate that the RPO can fail independently while the downtime check still passes. For the final demo, measure the loss window from the failure time back to the recovered data point.

## 6. Record a treatment decision

A treatment moves through `proposed → approved → applied | failed`, and an applied treatment can be `rolled_back`. GRC stores each status once with a server timestamp. The commands below demonstrate a local mitigation. Approving risk acceptance or a policy exception requires a configured reviewer.

```bash
# AI proposes (provenance ai_inferred is allowed for a proposal)
curl --fail-with-body -sS -H 'Content-Type: application/json' \
  --data-binary @grc/examples/treatment.json http://127.0.0.1:8765/api/v1/treatments

# A human risk owner approves: only provenance human_approved is accepted
sed 's/"ai_inferred"/"human_approved"/; s/"proposed"/"approved"/' grc/examples/treatment.json |
  curl --fail-with-body -sS -H 'Content-Type: application/json' --data-binary @- \
  http://127.0.0.1:8765/api/v1/treatments

curl --fail-with-body -sS 'http://127.0.0.1:8765/api/v1/treatments?exercise_run_id=run-0042'
```

The guardrails are as follows:

- An `ai_inferred` record cannot approve a treatment.
- Approving `accept`, `transfer` or `avoid`, or a policy exception, always needs a configured reviewer token.
- A treatment cannot skip approval.
- `accept` and `transfer` decisions must use `action: none`.
- Blue's `applied` report needs `applied_at` and `verification`.
- The run, asset, decision, action, parameters and risk ID cannot change after the proposal.
- Resending an identical status returns HTTP 200.
- An invalid transition returns HTTP 409.

## 7. Run the tests

```bash
grc/.venv/bin/python -m unittest discover -s grc/tests -v
```

The suite starts the API on a free loopback port with a temporary database. It covers these cases:

- the asset profile fields;
- chain storage;
- duplicate and conflicting resubmission;
- out-of-order evidence;
- Blue's field-name aliases;
- timestamp ordering;
- the risk change before and after containment;
- the treatment lifecycle guardrails;
- the two independent BIA limits.

`tests/test_capstone.py` adds the compliance engine (unseen document mapping, conflicts, reviews, gap analysis, LLM output validation with a local fake model, remote-endpoint refusal), the four risk methods and chain likelihood, compliance drift, the risk register and history, reviewer-only treatment decisions, asset versioning, policy hierarchy, the ISO 42001 register, SLA wording, notification presets and escalation, single points of failure, the after-action review and the dashboard. `tests/test_srs.py` covers the Enterprise SRS additions (SARIF, 422, tiers, CISO signature, CRAMM/MEHARI/EBIOS, citations and document index, breach clocks, prompt-injection checks, traceability, audit chain, seeding, role workspaces). `test_bia.py`, `test_rbac.py`, `test_ingest_rag.py`, `test_english_regulation.py`, `test_multilingual_arabic.py`, `test_assets.py`, `test_operations.py`, `test_integration_blue.py`, `test_governance_srs.py`, `test_openapi.py` and `test_install.py` cover the SRS completion work (see `docs/GRC_Test_Report.md`). The suite has 164 tests; install `requirements-dev.txt` first. OCR tests are skipped when Tesseract is missing; the one optional Arabic OCR test is skipped without the Arabic pack.

## 8. Connect the team exports

| Owner | Change to make | Acceptance check |
|---|---|---|
| GRC | Publish the shared inventory through `GET /api/v1/assets/profile`. Agree with both teams on a unique ID for each exercise, such as `run-0042`. | Both teams see the same criticality and resilience targets. |
| Red | Have the reporting component submit one exported finding object to `POST /api/v1/findings`. Use the shared `exercise_run_id` and the inventory `asset_id` as the finding’s `target_asset`. | GRC returns HTTP 201 for a new finding. The risk report lists verified findings. |
| Blue | Have the incident reporting component submit one object to `POST /api/v1/incidents`. Use the same run and asset ID. Fill `finding_ids` when evidence supports the match and include evidence event IDs, UTC timestamps, provenance, and residual status. | The report traces the incident to the finding and shows the response KPIs. |
| GRC and Blue | For the treatment milestone, have a risk owner review the proposal and use the shared treatment schema to exchange the decision and Blue’s verified outcome. | The final demo can trace the proposal, decision, approval and verification to the same run. |

The examples exchange JSON locally. Red can submit an exported finding through its GRC gateway. Sending Blue incidents from the Blue reporting workflow remains an integration task. Use the current draft contracts in [contracts](../contracts/README.md). Blue sends `asset_id` and optionally `mitre_techniques` per the repository schema. The PDF uses `target_asset` and `mitre_technique_id` in its interface table. GRC accepts either spelling for incidents. It converts the PDF names to the schema names before validation and rejects a record whose two asset names disagree. GRC requires `ip_or_url`, `hostname` and `owner` on new and updated asset profiles (ADR-005); the shared contract is unchanged, so Blue's examples stay valid. Keep loopback for the local demo. A shared deployment requires authenticated producer identities and protected transport before trusting submitted provenance.

A repeat submission of the same stored evidence returns HTTP 200. Reuse of the same record ID within a run with changed stored fields returns HTTP 409. Malformed input returns HTTP 400. Blue may arrive before Red. Its unresolved finding references appear in `unmatched_finding_ids` and resolve when matching evidence arrives for the same asset and run.

## 9. Recommend treatments under a budget

```bash
curl --fail-with-body -sS -H 'Content-Type: application/json' \
  --data-binary @grc/examples/treatment_options.json http://127.0.0.1:8765/api/v1/treatments/optimize
```

The example selects **B and C**, with a total cost of **100** and expected risk reduction of **13**. Use integer cost units and integer risk-reduction points. The endpoint compares combinations and prefers lower cost when two portfolios provide the same reduction. Options that share a `risk_id` are alternatives. Independent options are assumed to have additive benefits. The result is a recommendation. Submit a selected decision to the treatment endpoint for review. The local planner accepts at most 100 options and a budget up to 100,000 units.

## 10. Authorize a risk acceptance or policy exception

Create a local reviewer binding from a randomly generated bearer token. Run this command in a fresh shell from the repository root. Keep the generated token private and use the same shell to send the approval.

```bash
export GRC_REVIEWER_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
python3 -c 'import hashlib,json,os; print(json.dumps({"risk-owner-01": hashlib.sha256(os.environ["GRC_REVIEWER_TOKEN"].encode()).hexdigest()}))' > grc/var/reviewers.json
```

Restart GRC with `--reviewers grc/var/reviewers.json`. In that mode all treatment approvals require a configured bearer token and an `approval_reason`. Use a fresh treatment ID. For risk acceptance, set `decision` to `accept` and `action` to `none`. For a policy exception, include `"policy_exception": true` in the proposal and the approval. POST the proposal first. Then POST the same treatment with `status: approved`, `provenance: human_approved`, and a reason. Pass the token with `-H "Authorization: Bearer $GRC_REVIEWER_TOKEN"`. The server records the reviewer identity from the credential and timestamps the approval. For shared deployments, integrate organizational identity and authorization before exposing the service.

## 11. Review a regulatory document

The extraction endpoint accepts `{"source":"Document title","text":"Clause text"}` or `{"source":"Document title","pdf_base64":"..."}`. PDF extraction requires Poppler's `pdftotext` in PATH and a text-based PDF. Supply a `controls` array with `control_id` and `description` to retrieve candidate controls for each paragraph. Candidates include the matching terms and page references. A reviewer records the mapping rationale, policy and evidence references, and risk reference.

For example, upload a local PDF from Bash and save the extraction result:

```bash
python3 -c 'import base64,json,pathlib,sys; p=pathlib.Path(sys.argv[1]); print(json.dumps({"source":p.name,"pdf_base64":base64.b64encode(p.read_bytes()).decode()}))' path/to/document.pdf |
  curl --fail-with-body -sS -H 'Content-Type: application/json' --data-binary @- \
  http://127.0.0.1:8765/api/v1/compliance/extract
```

Use the extraction result as an entry in `documents` for the assessment request. Add reviewed links in `mappings`. For a retention conflict, annotate each affected clause with a scope, a minimum or maximum bound, and a number of days.

```bash
curl --fail-with-body -sS -H 'Content-Type: application/json' \
  --data-binary @grc/examples/compliance_review.json http://127.0.0.1:8765/api/v1/compliance/assess
```

The synthetic example shows a proposed mapping with evidence, gaps, and a 90-day minimum that conflicts with a 30-day maximum for the same records. A candidate is a retrieval result. Coverage comes from the supplied human-readable rationale and evidence, and the report is marked for review. Save request and response files locally to preserve the assessment. The demo does not bundle licensed standards or use a hosted model.

## 12. Compare risk, recovery, and incident review

```bash
curl --fail-with-body -sS 'http://127.0.0.1:8765/api/v1/risk?asset_id=WEB-01&exercise_run_id=run-0042&method=qualitative'
curl --fail-with-body -sS 'http://127.0.0.1:8765/api/v1/after-action?asset_id=WEB-01&exercise_run_id=run-0042'
curl --fail-with-body -sS -H 'Content-Type: application/json' \
  --data-binary @grc/examples/recovery_options.json http://127.0.0.1:8765/api/v1/recovery
```

Choose the scoring model with `method`:

| `method` | Model | Notes |
|---|---|---|
| `product` (default) | likelihood × impact, 1–25 | levels low / medium / high / very_high |
| `qualitative` | 5×5 matrix adapted from NIST SP 800-30 | levels very_low … very_high |
| `iso27005` | consequence × likelihood with a risk acceptance criterion | set `&acceptance_threshold=` (default 6); result says `acceptable` |
| `octave_allegro` | relative risk score over prioritized impact areas, then mitigation pool | set `impact_areas` and optional `impact_priorities` on the asset (see `DB-01`) |

Each finding also carries `compliance_drift`: the controls in the asset's `applicable_standards` that the verified finding shows are not working, and `notification_review` when the asset holds personal data and the finding allows unauthorized access. `GET /api/v1/risk-register` lists every risk with its status (open, contained, treated, accepted, transferred, avoided) and linked treatments. `GET /api/v1/risk-history` records the scores after every finding, incident and treatment change; the dashboard chart reads it. The after-action endpoint builds a draft from stored evidence: ordered timeline, KPIs against targets (override with `&mttd_sec=`, `&mttc_sec=`, `&mttr_sec=`), what went well and what to improve, root-cause hypotheses, policy update proposals for the failed controls and breach-notice review. Add `&narrate=1` with an LLM configured for a plain-language summary labelled `ai_inferred`. The recovery example recommends the **warm** site because it meets RTO, MTD and RPO within budget.

## 13. Review dependencies, SLAs, and notification deadlines

```bash
curl --fail-with-body -sS -H 'Content-Type: application/json' \
  --data-binary @grc/examples/threat_model.json http://127.0.0.1:8765/api/v1/threat-model
curl --fail-with-body -sS -H 'Content-Type: application/json' \
  --data-binary @grc/examples/continuity_review.json http://127.0.0.1:8765/api/v1/continuity
```

The threat report shows which services depend on each asset, lists single points of failure (non-redundant assets whose loss reaches a high or critical service), links analyst-supplied STRIDE scenarios to evidence, and suggests further STRIDE threats from service attributes for an analyst to confirm. The continuity report checks SLA figures against RTO and RPO and, when an SLA has `text`, flags vague wording ("commercially reasonable", "as soon as possible"), missing figures, missing remedies and missing measurement periods. A notification with `regime: "GDPR"` or `"PDPL"` fills the authority, rule and 72-hour window and drafts the data-subject notice (PDPL: three working days with a Friday–Saturday weekend). Add `severity` and `declared_at` to get the escalation matrix and CSIRT roles. Verify regulatory windows before relying on a draft. These endpoints are local calculations and send no notifications.

## 14. Map an unseen regulatory document (graded engineering challenge)

Six frameworks are pre-loaded in `standards/` as control catalogs with team-written one-line summaries (not the licensed text): ISO/IEC 27001:2022, ISO/IEC 42001:2023, PCI DSS v4.0.1, GDPR, NIST SP 800-53 Rev. 5 and Egypt PDPL. `standards/crosswalk.json` holds reviewed links between frameworks, each with a relationship and rationale.

```bash
curl --fail-with-body -sS -H 'Content-Type: application/json' \
  --data-binary @grc/examples/compliance_map.json http://127.0.0.1:8765/api/v1/compliance/map
```

The body takes `text`, `pdf_base64` or pre-split `clauses`, and optional `frameworks`. The engine:

1. Splits the document into clauses and extracts measurable obligations (retention minimums and maximums, notice windows, patch windows, erasure, transfer and portability duties).
2. Retrieves candidate controls from every selected framework (TF-IDF index plus a concept vocabulary: RAG retrieval).
3. Proposes `equivalent`, `overlapping` or `partial` links. A link needs a shared regulated concept, not only shared words, and the rationale compares parameters ("clause 730 days vs control 365 days; the new clause is stricter").
4. Marks each clause `mapped`, `partially_mapped`, `gap` or `not_a_requirement`, and lists the frameworks with no match.
5. Flags conflicts for a human reviewer: `conflict` (same records, incompatible bounds), `tension` (for example a retention minimum against GDPR or PDPL erasure, or PDPL transfer licensing against GDPR portability) and `harmonize` (different notice windows; plan for the stricter one).

The example directive yields gaps (phishing training), partial mappings (2-year log retention vs PCI 10.5.1; 14-day patching vs PCI 6.3.3; 48-hour breach notice vs GDPR Art. 33 / PDPL Art. 7), and retention-vs-erasure tensions. Reports are stored and returned by `GET /api/v1/compliance/reports?report_id=…`.

**Optional LLM.** Set `GRC_LLM_BASE_URL` and `GRC_LLM_MODEL` for any OpenAI-compatible endpoint (for example Ollama at `http://127.0.0.1:11434/v1`). The model only sees the clause and the retrieved candidates. GRC rejects any output that names a control outside the candidates, uses an invalid relationship, lacks a rationale, or quotes text that is not in the clause; rejections appear in `rejected_model_output`. Non-loopback endpoints are refused unless `GRC_LLM_ALLOW_REMOTE=1`, so synthetic-data rules are not broken by accident. Without an LLM the deterministic engine runs and every link is still labelled `ai_inferred` and `needs_human_review`.

**Human review.** Record a decision on a proposed link, or add a reviewed link between two frameworks:

```bash
curl --fail-with-body -sS -H 'Content-Type: application/json' -d '{"report_id":"<id>","clause_id":"p1-3","control_id":"PCIDSS:10.5.1","decision":"accept","relationship":"partial","rationale":"Directive needs 2 years; PCI needs 12 months.","reviewer":"grc-analyst","provenance":"human_approved"}' http://127.0.0.1:8765/api/v1/compliance/reviews
```

With `--reviewers`, the reviewer comes from the bearer token. Reviewed crosswalk links survive restarts.

**Gap analysis.** `POST /api/v1/compliance/gaps` with `grc/examples/org_controls.json` reports coverage per framework with traceability (requirement → organizational control → policy → evidence → risk) and the controls that satisfy one framework but not another (for example MFA that meets ISO A.8.5 but only partly PCI 8.4.2).

## 15. Generate a policy hierarchy

```bash
curl --fail-with-body -sS -H 'Content-Type: application/json' \
  --data-binary @grc/examples/policy_request.json http://127.0.0.1:8765/api/v1/policies/generate
```

The result has three tiers: the **policy** (executive mandate, approver, review cycle), the **standard** (measurable requirements, using the strictest applicable parameter, for example 365-day log retention from PCI 10.5.1) and the **procedures** (owner and steps). Every statement traces to framework controls, and open conflicts for the topic are listed. Topics: access_control, authentication, logging, incident_response, vulnerability_management, continuity, data_protection, cryptography, supplier, ai_governance. With `expand_with_llm: true` and an LLM configured, procedure steps are expanded and labelled `ai_inferred`.

## 16. Govern the Red and Blue AI systems (ISO/IEC 42001)

```bash
curl --fail-with-body -sS -H 'Content-Type: application/json' \
  --data-binary @grc/examples/ai_systems.json http://127.0.0.1:8765/api/v1/ai-systems/assess
```

Each registered AI system is checked for an owner, an offensive scope allowlist, autonomous disruptive actions on high-criticality assets without human oversight, personal data sent to a remote model, lawful basis and minimization, evaluation metrics, decision logging and an impact assessment. Findings cite ISO 42001, GDPR and PDPL controls; a system with a high or critical finding is marked not deployable. In the example the Blue SOAR fails because it can disable accounts and isolate high-criticality hosts autonomously without a human approval step.

## 17. Change asset criticality

POST a full profile to `/api/v1/assets/profile` to publish a new version (`profile_version` increments, `updated_at` is set). With `--reviewers`, a reviewer token is required. Red and Blue can compare `profile_version` to detect stale context. Risk recalculates with the new criticality, and versions survive restarts.

## 18. Breach clocks, traceability and audit log

- **Breach clocks.** When a verified finding on an asset that holds personal data has a matching Blue incident with a detection time, GRC starts a clock for each applicable regime (GDPR Art. 33, PDPL Art. 7): authority deadline, data-subject deadline and time left. The CISO tab counts down live. Close a clock with `POST /api/v1/breach-clocks` and `{"clock_id", "action": "notified" | "not_reportable", "notified_at", "rationale"}`; create one by hand with `incident_id`, `asset_id`, `regime` and `awareness_at`.
- **Traceability.** `GET /api/v1/traceability?asset_id=WEB-01&exercise_run_id=run-0042` returns, for each risk, the requirements the finding contradicts, the organizational controls and policies behind them, reviewed regulatory clauses, Red and Blue evidence, treatments and an ordered timeline. Organizational controls live in `POST/GET /api/v1/org-controls`.
- **Audit log.** Every accepted write is appended to a SHA-256 hash chain. `GET /api/v1/audit-log` reports `chain_valid`; editing any stored entry breaks it.
- **Seed data.** On first start GRC loads `examples/org_controls.json` and `examples/ai_systems.json` (synthetic). Start with `--no-seed` to skip this.

## Notes for Red and Blue

- Validation errors on POST now return **422** (was 400). Treat any non-2xx as a failure.
- `POST /findings` rejects findings that are not `verified`. Red already sends only verified findings; SARIF logs from `report.to_sarif` are accepted as they are.
- Asset profiles gained `hostname`, `asset_type` and `criticality_level` (1 = most critical). `criticality_tier` is unchanged.

## Limits

- Full list: [`docs/GRC_Limitations.md`](docs/GRC_Limitations.md).
- The catalogs are paraphrased summaries for the lab. Verify references against the official or licensed texts before relying on them; PDPL timelines follow the 2020 law and its Executive Regulations.
- The deterministic engine is retrieval plus rules. Its proposals are a starting point for a reviewer, not a compliance opinion.
- Shared deployment needs organizational identity, TLS and authenticated producers before submitted provenance can be trusted.
