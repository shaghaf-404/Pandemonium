# GRC AI FinOps (E05)

GRC records every LLM call it makes and reports usage and estimated cost. It never invents usage or billing figures:
with no LLM configured, every number is zero.

## What is recorded

One row per call in the `ai_usage` table: time, month, operation (`compliance_ask`, `compliance_mapping`,
`threat_modeling`, `policy_procedures`, `after_action_summary`), model, document reference, incident reference, input and output tokens, token source,
latency, status (`ok`, `ok_fallback_model`, `timeout`, `error`, `blocked_budget`), cost and cost basis.

| Field | Rule |
|---|---|
| Token source | `measured` when the provider returns a `usage` block; `estimated` (≈ characters ÷ 4) otherwise; `none` for refused calls |
| Cost | Tokens × the per-1k price for that model in `grc/config/llm_pricing.json` (or the file named by `GRC_LLM_PRICING`). No price → `null`, shown as *unpriced*. |
| Cost basis | `estimate from configured pricing (USD)` or `pricing_not_configured`. Every cost is an estimate from configured prices, never a bill; the token source column says whether the tokens themselves were measured or estimated |

The shipped pricing file lists three local Ollama models at price 0, with a note that hardware and power are not
modelled. Before using a hosted model, add the provider's current published prices; GRC does not look them up.

## Reports

`GET /api/v1/finops` (and the *AI FinOps* dashboard page) returns: total and successful calls; usage and estimated cost
by operation, document, incident, month and model; p50 and p95 latency of successful calls; the monthly token budget,
tokens used this month, percent used and a warning above 80 % and when exhausted; and the call history.

## Cost kinds

The report keeps these apart: provider-reported cost (none of the supported endpoints return it, so it is empty), estimated
external API cost, unpriced external calls, local inference calls and hours, and an infrastructure estimate. The last one is
*unknown* unless the operator sets `GRC_LLM_INFRA_COST_PER_HOUR`; local inference is not reported as free of cost.
Failed and blocked calls are counted separately. `GRC_LLM_MONTHLY_COST_LIMIT` caps estimated external spend per month.

## Budget

`GRC_LLM_MONTHLY_TOKEN_BUDGET` sets a cap in tokens per calendar month (unset or 0 = no cap). Once the month's tokens
reach it, further calls are refused before being sent (`status: blocked_budget`) and the feature falls back to its
deterministic path. Tested by `test_token_budget_blocks_and_falls_back`.

## Evidence in this build

The automated tests use a fake model that returns a known `usage` block (measured) or none (estimated).

A separate run with a real local model (qwen2.5:3b, CPU) recorded 7 successful calls: 4,170 input and 1,445 output tokens, all
measured by the provider, and 3.7 minutes of inference. External cost was 0; infrastructure cost is shown as unknown because no
hourly rate was set. Details: `ai_inference_results.json`.
