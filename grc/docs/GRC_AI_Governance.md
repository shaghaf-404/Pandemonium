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
| Off by default | No LLM is called unless a model is named in `GRC_LLM_MODEL` | `test_health_reports_storage_corpus_and_auth` |
| Local only by default | Non-loopback endpoints are refused unless `GRC_LLM_ALLOW_REMOTE=1` | `test_remote_endpoint_is_refused_without_opt_in` |
| Grounded answers | Retrieval first (TF-IDF plus a concept vocabulary over controls and indexed clauses). With no strong evidence (score < 0.30 or no shared concept) the answer is `insufficient_evidence`; the model is not called | `test_insufficient_evidence_is_explicit` |
| Claim checking | The model must return claims with citations. A claim survives only if every citation is a retrieved evidence ID, it names no framework other than the ones it cites, and every figure in it appears in the cited text. Reported as `quality: {citation_validity, supported_claims, unsupported_claims}` | `test_only_grounded_claims_survive`, `test_claims_that_contradict_their_evidence_are_dropped` |
| Honest refusal | A model answer of "insufficient evidence" is kept, not overridden | `test_model_saying_insufficient_is_respected` |
| Untrusted documents | Uploaded text is passed as data inside delimiters with a system instruction never to follow it; English injection patterns (override instructions, role manipulation, privileged action requests, prompt markup) are flagged on the clause and shown as warnings; no endpoint acts on model output | `test_document_instructions_cannot_trigger_actions` |
| Validated threat suggestions | AI STRIDE suggestions must reference an asset in the graph, a valid STRIDE category and attributes that exist; others are dropped. Explanations of single points of failure may only cover assets the graph found, figures present in the data and the right number of critical services. An after-action summary with an unknown figure or a wrong downtime is rejected. Rule output is labelled `rule_based`, never AI | `test_ai_assisted_threats_are_validated`, `test_spof_explanations_are_checked_against_the_graph`, `test_threat_model_provenance_graph_and_review` |
| Fallback | Primary model → bounded retries (`GRC_LLM_RETRIES`, default one extra attempt) → `GRC_LLM_FALLBACK_MODEL` → deterministic path. Timeouts and budget exhaustion fall back the same way; each departure from the primary path is recorded in `ai_degradations` | `test_fallback_model_after_provider_error`, `test_timeout_falls_back_to_deterministic_and_health_shows_it`, `test_token_budget_blocks_and_falls_back`, `test_total_failure_degrades_to_rules_without_an_error` |
| Release quality gate | `quality.py` evaluates AI output against three configurable thresholds: citation-validity rate (`GRC_AI_GATE_CITATION_VALIDITY`), XAI completeness (`GRC_AI_GATE_XAI_COMPLETENESS`) and minimum confidence (`GRC_AI_GATE_MIN_CONFIDENCE`, high=1.0, medium=0.6, low=0.3). A response returns PASS/FAIL with the failing criteria, recorded in `ai_quality_checks` and shown at `GET /api/v1/ai/quality-gates` and on the AI governance page. A failing gate blocks release, never the request | `test_quality`, `test_partially_cited_answer_is_recorded_as_a_failed_gate` |
| Visible health | `/api/v1/health` reports `not_configured`, `configured_untested`, `ok`, `degraded` or `down` with the last error type | same |
| Reused answers | Only when model, prompt and data are unchanged; shown as reused, recorded as `cached` with zero tokens | `test_ingest_rag` |
| Blue's explanations | Displayed as received. No risk, treatment or approval code reads them; a missing one is never written by GRC | `test_xai` |
| Metering | Every call is recorded (see `GRC_FinOps.md`) | `test_finops_measured_and_estimated_usage` |

## 3. AI register (ISO/IEC 42001 considerations)

`GET /api/v1/ai-systems` assesses each registered system with rules (`assessment: rule_based`). The synthetic register
in `grc/examples/ai_systems.json` holds four systems: the Red attack agent (local LLM, autonomous), the Blue detector
and SOAR (isolation forest and rules), a Blue LLM triage assistant (local Ollama model, advisory) and the GRC mapping assistant
(optional local LLM, advisory).

Each entry records: model name, version and provider; local or external deployment; intended purpose; data
classification and minimisation; autonomy and privilege boundaries; prompt-injection controls (required for any
LLM system); whether human approval is required; risk level and whether it may be deployed; ISO 42001 clauses to
consider; GDPR and Egypt PDPL considerations (for example personal data sent to an external provider); and evaluation and
review history. People add reviews with `POST /api/v1/ai-systems/review`; the history is kept.

The ISO 42001 and privacy notes are prompts for a human reviewer, not a conformity assessment.

## 4. What is not claimed

- One local model (qwen2.5:3b) was run on twelve questions and a few other tasks: 8 of 8 answerable questions had the expected reference
  and 4 of 4 unanswerable ones were refused (`ai_evaluation.json`). This is not a measure of general accuracy.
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

## Output language

Every system prompt requires professional English. A model reply that contains text in a non-Latin script outside an exact
quote field is rejected and the deterministic English path is used. This check cannot tell English from other
Latin-script languages.

