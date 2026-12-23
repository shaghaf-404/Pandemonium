# ADR-003: Deterministic results first; AI output is optional, validated and labelled

- Status: accepted
- Date: 2026-12-23
- Context files: `grc/llm.py`, `grc/rag.py`, `grc/resilience.py`, `grc/standards_engine.py`

## Context

The SRS asks for AI-assisted mapping, RAG answers, STRIDE suggestions and AAR summaries. It also asks that GRC keeps
working when the model is down, never invents evidence, and never lets AI approve anything. The earlier threat model
labelled rule-based output as `ai_inferred`, which overstated what the system did.

## Decision

- Every feature has a deterministic path (rules, graph analysis, TF-IDF retrieval, extractive answers) that always runs.
- An LLM is used only when `GRC_LLM_BASE_URL` and `GRC_LLM_MODEL` are set. Remote endpoints are refused unless
  `GRC_LLM_ALLOW_REMOTE=1`.
- LLM output is checked against what GRC retrieved: claims whose citations are not in the retrieved evidence are dropped;
  STRIDE suggestions must name an asset in the graph, a valid STRIDE category and attributes that exist.
  If nothing survives, the answer is `insufficient_evidence`.
- Every result carries a provenance label: `deterministic`, `rule_based`, `deterministic_graph_analysis`,
  `ai_inferred`, `verified`, `human_approved`. AI suggestions start as `pending_human_review`.
- Document text is wrapped as untrusted data in prompts; injection patterns are flagged; no tool or approval can be
  triggered from model output.
- Timeouts and provider errors fall back to a second model, then to the deterministic path; `/api/v1/health` shows the state.

## Consequences

- The demo works offline with no model; results are reproducible.
- The AI path is tested with a local fake model, not a real one (no model was available in the build environment).
- Answers are sometimes shorter or say "insufficient evidence" where a free-form model would have guessed. That is intended.
