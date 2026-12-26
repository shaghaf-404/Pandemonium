# GRC AI FinOps (E05)

GRC records every LLM call it makes and reports usage and estimated cost. It never invents usage or billing figures:
with no LLM configured, every number is zero.

Review of 2026-12-26 with causes and measurements: [`GRC_AI_Retrieval_and_FinOps_Review.md`](GRC_AI_Retrieval_and_FinOps_Review.md).

## What is recorded

One row per call in the `ai_usage` table: time, month, operation (`compliance_ask`, `compliance_mapping`,
`threat_modeling`, `policy_procedures`, `after_action_summary`), model, document reference, incident reference, input and output tokens, token source,
latency, status (`ok`, `ok_fallback_model`, `timeout`, `error`, `busy`, `blocked_budget`, `cached`), cost and cost basis.

`busy` means that a local model was still writing another answer when the time limit ended; nothing was sent to it. One question gives one
row for each model that was tried, not one for each attempt, so retries never count tokens twice. Tokens of a call that failed are unknown
and stored as 0 with source `none`; its time is real and is counted as local inference time.

| Field | Rule |
|---|---|
| Token source | `measured` when the provider returns a `usage` block; `estimated` (≈ characters ÷ 4) otherwise; `none` for refused calls |
| Cost | Tokens × the per-1k price for that model in `grc/config/llm_pricing.json` (or the file named by `GRC_LLM_PRICING`). No price → `null`, shown as *unpriced*. |
| Cost basis | `estimate from configured pricing (USD)` or `pricing_not_configured`. Every cost is an estimate from configured prices, never a bill; the token source column says whether the tokens themselves were measured or estimated |

The shipped pricing file lists three local Ollama models at external price 0. That is the provider price only; hardware and power are
not in it. Before using a hosted model, add the provider's current published prices; GRC does not look them up.

## A call that ran is not yet an answer

`successful_calls` (status `ok`) says that the model replied. Whether the reply could be used is a separate figure, stored in the
`ai_outcomes` table and reported under `outcomes`, in total and by operation:

| Outcome | Meaning |
|---|---|
| `supported` | At least one claim passed the evidence checks and was used |
| `abstained` | The model gave no answer |
| `rejected` | The checks removed everything it said |
| `invalid_output` | The reply was cut off, was not JSON or was not in English |

`supported_rate` = supported ÷ all checked replies. It is not model accuracy: a supported claim matches its source by rule-based checks,
which can miss a subtle mistake. Calls from before this version have no outcome and are not counted. An answer
that GRC gives from its own records without a model (`reference_lookup`, `extractive_retrieval`) is not an AI call and appears in neither figure.

## Reused answers

When the model, prompt and data are unchanged, GRC reuses its earlier answer from memory instead of asking again. The call is
recorded as `cached` with zero tokens and is counted in `cached_calls`, never as a new inference; the page says that the answer was
reused and when it was produced. A restart empties the cache; `GRC_LLM_CACHE=0` turns it off.

## Reports

`GET /api/v1/finops` returns: total and successful calls; usage and estimated cost by operation, document, incident,
month, model and exercise run; unit economics per module and per run (tokens, estimated cost, latency p50/avg/max);
p50 and p95 latency of successful calls; budget vs actual for all three controls; the recorded provider degradations;
and the call history. The *AI FinOps* dashboard page shows the same figures, and the server-rendered `/finops` page is
the printable admin view with the budget-vs-actual table and the unit-economics table per module and run.

## Exercise runs and incidents

A call is listed under a run or an incident only when it belongs to one:

- the AI summary of an after-action review (`GET /after-action?exercise_run_id=…&narrate=1`, the button on the page), and
- a question sent with the optional fields `exercise_run_id` or `incident_id` of `POST /compliance/ask`. GRC accepts recorded IDs only and
  returns 422 for others, so usage cannot be booked on a run that does not exist.

Document mapping belongs to a document, not a run. Until one of the two is used, "By exercise run" and "By incident" are empty; that is
correct and not a fault. A call about several incidents is listed under each and counted in `shared_calls`, so those rows can add up to more than the total.

## Cost kinds

The report keeps these apart: provider-reported cost (none of the supported endpoints return it, so it is empty), estimated
external API cost, unpriced external calls, local inference calls and hours, and an infrastructure estimate. The last one is
*unknown* unless the operator sets `GRC_LLM_INFRA_COST_PER_HOUR`. Local inference uses hardware, power and time, so its cost is never zero:
the pages show "local cost not included", and `spending.estimate_complete` is false with the reason in `cost_not_included`.
Failed and blocked calls are counted separately. `GRC_LLM_MONTHLY_COST_LIMIT` caps estimated external spend plus priced local inference per month.

## Set the limits

All three settings are optional and empty by default. Put them in `grc/.env` (used by the standalone and the root Compose files) and
recreate the container: `docker compose ... up -d grc`. The data volume is kept. The figures below are examples, not recommendations.

```
GRC_LLM_MONTHLY_TOKEN_BUDGET=200000
GRC_LLM_MONTHLY_COST_LIMIT=5.00
GRC_LLM_INFRA_COST_PER_HOUR=0.05
```

- **Token budget:** look at *tokens this month* after a normal week, multiply by 4 to 5 and add a margin.
- **Hourly rate of a local model:** `watts under load ÷ 1000 × price of one kWh`, plus `purchase price ÷ expected hours of use` when the
  computer was bought for this. On a rented server: the hourly price of the server. Use one currency for the rate, the limit and
  `llm_pricing.json`; GRC does not convert.
- **Empty or 0** means that no rate is known. The cost is then shown as *unknown*, never as 0.
- **A cost limit needs a price to count.** With a limit but no hourly rate, local calls cannot reach it; the page and `budget.warning` say so. Use the
  token budget, which always works.
- **A value that cannot be read** (`50k`, `5 USD`, `-1`) is ignored and reported in `budget.warning`. Before, it switched the limit off silently.

Limits are checked before a call, because its size is not known in advance: one call can go over the limit, and the next is refused.

Check them without touching the deployment: `python grc/tools/verify_ai_controls.py --model` starts a second GRC on a temporary database, sets a small
budget and shows that the next call is refused.

## Budget

Three operator controls are enforced before every call, using the calls already metered for the calendar month:

| Setting | What it caps | Enforcement |
|---|---|---|
| `GRC_LLM_MONTHLY_TOKEN_BUDGET` | input + output tokens | at or above the cap, calls are refused (`status: blocked_budget`) and the caller uses its deterministic path |
| `GRC_LLM_MONTHLY_COST_LIMIT` | estimated external API cost **plus** priced local inference | at or above the limit, calls are refused the same way |
| `GRC_LLM_INFRA_COST_PER_HOUR` | turns local inference hours (summed time of local calls, including those that failed or timed out) into money, so local inference is never counted as free when the rate is set | contributes to the cost limit and is reported separately as an estimate |

The budget report shows tokens used and remaining, external and infrastructure estimates, total estimated spend,
remaining cost and the blocking reason. Tested by `test_finops` (`test_token_budget_blocks_calls`,
`test_cost_limit_counts_external_api_estimates`, `test_infrastructure_rate_prices_local_inference_hours`) and
`test_token_budget_blocks_and_falls_back`.

## Evidence in this build

The automated tests use a fake model that returns a known `usage` block (measured) or none (estimated).

The current model (qwen2.5:1.5b, CPU) used 16,235 input and 4,806 output tokens in the 38-question evaluation of 2026-12-26
(`ai_evaluation_v1_model_qwen2.5-1.5b.json`). An earlier run with another model (qwen2.5:3b, CPU) answered 8 questions with 4,211 input and 984 output tokens, all measured by the provider.
External cost was 0; infrastructure cost is shown as unknown because no hourly rate was set. Details: `ai_evaluation.json`; the
earlier seven calls are in `ai_inference_results.json`.
