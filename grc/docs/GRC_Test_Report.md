# GRC test report

Every result below comes from a command that was run on 2026-12-24. Linux x86_64, 4 virtual CPU cores, Python 3.13.18,
Poppler 24.02.0, Tesseract 5.3.4 (English).

## Automated tests

| Run | Tests | Passed | Failed | Skipped |
|---|---|---|---|---|
| `main` before the GRC work (`8d6abeb`) | 53 | 53 | 0 | 0 |
| Before the final cleanup (`14eb0ac`) | 157 | 157 | 0 | 0 |
| After the cleanup (`0a6e966`) | 175 | 175 | 0 | 0 |
| **Final** | **240** | **240** | **0** | **0** |

Counted from Git: the cleanup added 18 tests (157 to 175; an earlier version of this report said 17), the final review added
24 (175 to 199), the E07/E04 bonus work added 13 (199 to 212), and the E05/E06 bonus work added
28 (212 to 240). These are net
numbers. No check was dropped: the menu test for 21 separate entries was replaced by one for the eight sections, and the one test of the retired `/compliance/extract` and `/compliance/assess` calls now checks the
same behaviour on `/compliance/map` and `/compliance/gaps`.
OCR tests are skipped, not passed, on a machine without Tesseract.

| File | Tests | Covers |
|---|---|---|
| `test_assets.py` | 10 | Mandatory fields, invalid values, duplicates, legacy records, quarantine |
| `test_audit_chain.py` | 5 | Append-only chain, tamper and deletion detection, storage triggers, verify endpoint |
| `test_bia.py` | 13 | RTO + WRT ≤ MTD on every entry point, independent RPO, stale plans |
| `test_capstone.py` | 26 | Knowledge base, mapping, conflicts, gaps, risk methods, model output checks, SPOF explanations, AI settings |
| `test_demo.py` | 5 | The whole demonstration, no deletion, users kept, commands in the script |
| `test_english_regulation.py` | 14 | Refusal of other languages, English obligations, citations, scanned English |
| `test_finops.py` | 14 | Per-run/module metering, token/cost/infra budget enforcement, degradations, FinOps page |
| `test_governance_srs.py` | 15 | Policy approval, AI register, conflict review, optimizer, recovery ranking, after-action review, safe 503 |
| `test_ingest_rag.py` | 17 | PDF, OCR, 200 pages, broken files, duplicates, grounding, injection, budget, fallback, timeout |
| `test_install.py` | 3 | Fresh database, repeat initialisation, start from an empty directory |
| `test_integration_blue.py` | 8 | Full lifecycle with Blue's incident builder, repeats, order, late evidence, stalled client, restart |
| `test_openapi.py` | 9 | Every route documented, YAML in sync, eight dashboard groups, no literal KPI numbers |
| `test_operations.py` | 8 | AI status, local-only endpoints, redirects, cost kinds, OCR diagnostics, one default per setting |
| `test_quality.py` | 14 | Gate pass/fail (citations, XAI, confidence), thresholds, recorded checks, fallback degradation |
| `test_rbac.py` | 14 | Approvals, separation of duties, rationale, rejection, forged fields, tampering |
| `test_server.py` | 24 | Contracts, repeats, order, malformed input, treatment lifecycle, regulation mapping, removed endpoints |
| `test_sla.py` | 10 | Valid, invalid, incomplete and ambiguous SLAs; PDF pages; asset comparison; review; permissions |
| `test_srs.py` | 12 | SARIF, unverified rejection, breach clocks, audit chain, traceability, workspaces |
| `test_timeline.py` | 8 | Timeline stages, chronological order, before/after delta, gaps, escaping, API and HTML page |
| `test_xai.py` | 11 | Blue's explanation: stored, shown, missing, malformed, partial, no effect on risk or approval, supplier times |

## Bugs fixed and their regression tests

| Bug | Test |
|---|---|
| RTO 90 + WRT 30 accepted against MTD 60 | `test_bia` |
| Asset without owner, host name or address accepted | `test_assets.test_every_mandatory_field` |
| Rule output labelled as AI | `test_governance_srs.test_threat_model_provenance_graph_and_review` |
| Weak evidence scored like an exploit | `test_governance_srs.test_risk_reduction_and_confirmation_weighting` |
| Fresh clone crashed without `grc/var/` | `test_install` |
| Overview showed the oldest optimizer run as the last one | `test_openapi.test_newest_optimizer_run_is_shown` |
| An approved breach notice past its deadline still showed "overdue" | Browser run below |
| Model text identical to the template was labelled as AI | `test_capstone.test_unchanged_procedure_steps_stay_template` |
| `make_users.py` replaced existing users and tokens | `test_demo` |
| Explanations from Blue were not shown | `test_xai` |
| An answer credited one framework with another's rule, or could state an invented figure | `test_ingest_rag.test_claims_that_contradict_their_evidence_are_dropped` |
| A model's summary gave the downtime limit as the measured downtime | `test_capstone.test_summary_that_contradicts_the_records_is_not_shown` |
| Two critical services reported where there was one | `test_capstone.test_spof_explanations_are_checked_against_the_graph` |
| One timed-out call made the report say that no AI was used | `test_capstone.test_one_failed_call_does_not_hide_that_ai_was_used` |
| A client that stopped sending kept its connection forever | `test_integration_blue.test_stalled_client_times_out_and_others_are_served` |
| AI timeout differed between code, Compose and `.env.example` | `test_operations.test_code_compose_and_example_file_share_defaults` |

## Dashboard

Playwright drove Chromium through a real server with enforced roles: empty state, regulation PDF upload, question, conflict
decision, policy draft, SLA PDF upload and review, SLA error message, risk request and CISO approval, optimizer, BIA rejection,
recovery plan, asset update, breach notice approval, incident details, after-action review. All 23 pages opened with no script error and no
sideways scrolling at 390 px. The report screenshots come from this run. The six export buttons each
produced a file.

## Performance

`python grc/tools/benchmark.py --requests 1000`, loopback, no errors. The SRS limit is 500 ms.

| Endpoint | Average | Median | p95 | p99 | Max |
|---|---|---|---|---|---|
| All profiles | 1.923 ms | 1.906 ms | 2.135 ms | 2.373 ms | 4.249 ms |
| One profile | 1.091 ms | 1.085 ms | 1.288 ms | 1.409 ms | 1.709 ms |

## Docker

| Check | Result |
|---|---|
| Build of the shipped `Dockerfile` (`python:3.12-slim`, Debian 13) | Built, including the PDF and OCR check. Only the workspace's proxy certificate and HTTPS package address were added to the base image |
| Start with the shipped Compose file | Container healthy; dashboard 200; finding, incident with explanation, SLA PDF (11 issues) and scanned PDF (OCR, 12 clauses) accepted |
| Restart, and removal and re-creation of the container | Data still there |
| Ollama on the host | Reached from the container: one question answered in 13.8 s with a valid citation; the same question again was reused at once |
| User inside the container | Non-root (uid 10001) |

## Real AI model

qwen2.5:3b (4-bit) in Ollama, CPU only (4 virtual cores), synthetic data. Record: `ai_evaluation.json`. Repeat with
`python grc/tools/evaluate_ai.py --out grc/docs/ai_evaluation.json`.

**Twelve questions, final code**

| Measure | Result |
|---|---|
| Answerable questions with the expected fact and reference | 8 of 8 |
| Unanswerable questions refused | 4 of 4, before calling the model |
| Claims shown | 17; every citation points to retrieved evidence |
| Claims dropped by the checks | 2, both naming a framework they did not cite |
| Read by hand against the cited text | 15 of 17 fully supported. One true statement cites an article that does not say it; one has an extra irrelevant citation; one supported claim is off topic |
| Time per answer | 7.4 to 19.4 s, median 14.7 s |
| Tokens | 4,211 in, 984 out; no API cost, power not measured |

The first run of the same questions kept 23 claims, and reading them showed 3 that credited one framework with another's rule. That is
why the source and figure checks exist. The reading was done by the AI assistant that wrote the code; a team member should repeat it.

**Other operations**

| Operation | Tokens in / out | Seconds | Outcome |
|---|---|---|---|
| STRIDE and SPOF explanations | 416 / 520 | 49 | 4 threats accepted, 2 explanations. Before the fix one run had all four rejected |
| After-action summary, 3 runs | 543 / 118 to 127 | 11 to 13 | Downtime correct in all three. Before the fix one run was wrong; such text is now rejected |
| Scanned regulation, 12 clauses | not kept | 91 | 5 clauses by AI, one timed out, rules did the rest; the 90-second limit held |
| Any unchanged request again | 0 | under 0.1 | Reused and labelled as reused |

Before the final review the same tasks took 80 s (threats) and 44 s (summary); that earlier record is `ai_inference_results.json`.
Twelve questions on one machine do not measure general accuracy. Automated tests use a fake model.

## Integration

Red's unchanged gateway in integrated mode read six profiles from the running GRC in criticality order; in standalone mode it
used its own file. The lifecycle from asset to after-action review runs in `test_integration_blue` with Blue's incident builder.
It is a simulation: Blue's
live service was not run against GRC, and its builder does not send `xai_explanation` yet, so the explanation was tested with synthetic data.
No Red or Blue file and no shared contract was changed. Red's gateway tests (7) and
Blue's contract tests (12) pass unchanged.

## AI retrieval, reliability and FinOps review (2026-12-26)

303 tests, all passing, none skipped, with Tesseract installed (`main` had 245). The two new files are `test_references` (28 tests: exact references, refusals, claim checks, knowledge base) and
`test_ai_reliability` (26: deadlines, retries, output limit, mapping time, accounting, pages, verification procedure). Causes, before and after, and
the run with a real local model: [`GRC_AI_Retrieval_and_FinOps_Review.md`](GRC_AI_Retrieval_and_FinOps_Review.md).
