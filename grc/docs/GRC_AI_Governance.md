# GRC AI governance

This document covers two things: how GRC governs the AI systems used across the capstone (the AI register, M08-04),
and how GRC governs its own optional AI (RAG, mapping, threat suggestions, AAR wording; M08-02, M10-02, E06).

## 1. Four kinds of result, never mixed

| Label in the API and dashboard | Meaning | Can it change authoritative records? |
|---|---|---|
| `verified` | Red proof of exploit or Blue containment evidence that passed schema validation | Yes: it moves risk scores |
| `deterministic`, `rule_based`, `deterministic_graph_analysis` | Computed by GRC's own rules, formulas or graph code; reproducible | It produces reports and suggestions only |
| `ai_inferred` | Produced by an LLM and checked against retrieved evidence | No. It starts as `pending_human_review` |
| `human_approved` | A signed decision by an authorized person | Yes: it changes treatment and policy state |

Unverified or `ai_inferred` findings sent to `POST /findings` are rejected with 422 (`test_unverified_ai_findings_never_change_risk`).
AI can never approve a treatment, policy or notification: approvals require a human role and token, and the
`approved_by` and signature fields are set by the server, never taken from input (`test_ai_cannot_approve_and_forged_fields_are_dropped`).

## 2. GRC's own AI

| Control | Implementation | Test |
|---|---|---|
| Off by default | No LLM is called unless `GRC_LLM_BASE_URL` and `GRC_LLM_MODEL` are set | `test_health_reports_storage_corpus_and_auth` |
| Local only by default | Non-loopback endpoints are refused unless `GRC_LLM_ALLOW_REMOTE=1` | `test_remote_endpoint_is_refused_without_opt_in` |
| Grounded answers | Retrieval first (TF-IDF plus a concept vocabulary over controls and indexed clauses). With no strong evidence (score < 0.30 or no shared concept) the answer is `insufficient_evidence`; the model is not called | `test_insufficient_evidence_is_explicit` |
| Claim checking | The model must return claims with citations. A claim survives only if every citation is a retrieved evidence ID. Reported as `quality: {citation_validity, supported_claims, unsupported_claims}` | `test_only_grounded_claims_survive` |
| Honest refusal | A model answer of "insufficient evidence" is kept, not overridden | `test_model_saying_insufficient_is_respected` |
| Untrusted documents | Uploaded text is passed as data inside delimiters with a system instruction never to follow it; English injection patterns (plus patterns for Arabic source documents) (override instructions, role manipulation, privileged action requests, prompt markup) are flagged on the clause and shown as warnings; no endpoint acts on model output | `test_document_instructions_cannot_trigger_actions` |
| Validated threat suggestions | AI STRIDE suggestions must reference an asset in the graph, a valid STRIDE category and attributes that exist; others are dropped. Rule output is labelled `rule_based`, never AI | `test_ai_assisted_threats_are_validated`, `test_threat_model_provenance_graph_and_review` |
| Fallback | Primary model → `GRC_LLM_FALLBACK_MODEL` → deterministic path. Timeouts and budget exhaustion fall back the same way | `test_fallback_model_after_provider_error`, `test_timeout_falls_back_to_deterministic_and_health_shows_it`, `test_token_budget_blocks_and_falls_back` |
| Visible health | `/api/v1/health` reports `not_configured`, `configured_untested`, `ok`, `degraded` or `down` with the last error type | same |
| Metering | Every call is recorded (see `GRC_FinOps.md`) | `test_finops_measured_and_estimated_usage` |

## 3. AI register (ISO/IEC 42001 considerations)

`GET /api/v1/ai-systems` assesses each registered system with rules (`assessment: rule_based`). The synthetic register
in `grc/examples/ai_systems.json` holds four systems: the Red attack agent (local LLM, autonomous), the Blue detector
and SOAR (isolation forest and rules), a Blue LLM triage assistant (hosted, advisory) and the GRC mapping assistant
(optional local LLM, advisory).

Each entry records: model name, version and provider; local or external deployment; intended purpose; data
classification and minimisation; autonomy and privilege boundaries; prompt-injection controls (required for any
LLM system); whether human approval is required; risk level and whether it may be deployed; ISO 42001 clauses to
consider; GDPR and Egypt PDPL considerations (for example personal data sent to an external provider); and evaluation and
review history. People add reviews with `POST /api/v1/ai-systems/review`; the history is kept.

The ISO 42001 and privacy notes are prompts for a human reviewer, not a conformity assessment.

## 4. What is not claimed

- No real LLM was available while building and testing; the AI paths were exercised with a local fake model that
  returns controlled answers. Quality with a specific real model has not been measured.
- Retrieval is lexical with a hand-made concept vocabulary, not embedding-based.
- Injection detection is pattern-based and will miss novel phrasings. The main defence is architectural: model output
  cannot trigger actions and is validated against evidence.

## Local model boundary and status

- By default only this computer can serve a model: loopback addresses and `host.docker.internal`. Other hosts are refused
  unless `GRC_LLM_ALLOW_REMOTE=1`. Redirects are not followed and local calls bypass HTTP proxies.
- `GET /api/v1/ai/status` (with `?probe=1` to ask the endpoint which models it has) reports online or offline, model,
  provider, deployment type, last successful request, latency, fallback state, tokens and estimated cost. The AI
  governance page shows the same values.
- Deterministic fallback output is labelled as such and is never presented as a model result.
- Uploading documents and drafting policies need a permitted role when users are configured; tokens can carry `expires_at`.
- The real-model acceptance test is **blocked**: no model could be installed in the build environment.
- To confirm before submission: the seeded AI register describes Blue's alert triage as an external hosted LLM, while
  Blue's code calls a local Ollama. The team should confirm which is right and correct the register.

## Output language

Every system prompt requires professional English. A model reply that contains text in a non-Latin script outside an exact
quote field is rejected and the deterministic English path is used. This check cannot tell English from other
Latin-script languages.

