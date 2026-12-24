# GRC test report

Every result below comes from a command that was run on 2026-12-24. Linux x86_64, 4 virtual CPU cores, Python 3.13.18,
Poppler 24.02.0, Tesseract 5.3.4 (English).

## Automated tests

| Run | Tests | Passed | Failed | Skipped |
|---|---|---|---|---|
| `main` before the GRC work (`8d6abeb`) | 53 | 53 | 0 | 0 |
| Before the final cleanup (`14eb0ac`) | 157 | 157 | 0 | 0 |
| **Final** | **175** | **175** | **0** | **0** |

The cleanup added 17 tests and removed none. The one test of the retired `/compliance/extract` and `/compliance/assess` calls
now checks the same behaviour (clause, page, mapping, gap, conflict pending review) on `/compliance/map` and `/compliance/gaps`.
OCR tests are skipped, not passed, on a machine without Tesseract.

| File | Tests | Covers |
|---|---|---|
| `test_assets.py` | 10 | Mandatory fields, invalid values, duplicates, legacy records, quarantine |
| `test_bia.py` | 13 | RTO + WRT ≤ MTD on every entry point, independent RPO, stale plans |
| `test_capstone.py` | 22 | Knowledge base, mapping, conflicts, gaps, risk methods, model output checks, SPOF explanations, AI settings |
| `test_english_regulation.py` | 14 | Refusal of other languages, English obligations, citations, scanned English |
| `test_governance_srs.py` | 15 | Policy approval, AI register, conflict review, optimizer, recovery ranking, after-action review, safe 503 |
| `test_ingest_rag.py` | 15 | PDF, OCR, 200 pages, broken files, duplicates, grounding, injection, budget, fallback, timeout |
| `test_install.py` | 3 | Fresh database, repeat initialisation, start from an empty directory |
| `test_integration_blue.py` | 6 | Full lifecycle with Blue's incident builder, repeats, order, restart |
| `test_openapi.py` | 9 | Every route documented, YAML in sync, eight dashboard groups, no literal KPI numbers |
| `test_operations.py` | 7 | AI status, local-only endpoints, redirects, cost kinds, OCR diagnostics |
| `test_rbac.py` | 14 | Approvals, separation of duties, rationale, rejection, forged fields, tampering |
| `test_server.py` | 24 | Contracts, repeats, order, malformed input, treatment lifecycle, regulation mapping, removed endpoints |
| `test_sla.py` | 10 | Valid, invalid, incomplete and ambiguous SLAs; PDF pages; asset comparison; review; permissions |
| `test_srs.py` | 12 | SARIF, unverified rejection, breach clocks, audit chain, traceability, workspaces |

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

## Dashboard

Playwright drove Chromium through a real server with enforced roles: empty state, regulation PDF upload, question, conflict
decision, policy draft, SLA PDF upload and review, SLA error message, risk request and CISO approval, optimizer, BIA rejection,
recovery plan, asset update, breach notice approval, after-action review. All 22 pages opened with no script error and no
sideways scrolling at 390 px. The report screenshots come from this run. Export buttons were not clicked.

## Performance

`python grc/tools/benchmark.py --requests 1000`, loopback, no errors. The SRS limit is 500 ms.

| Endpoint | Average | Median | p95 | p99 | Max |
|---|---|---|---|---|---|
| All profiles | 2.537 ms | 2.495 ms | 3.186 ms | 3.393 ms | 3.714 ms |
| One profile | 1.516 ms | 1.495 ms | 1.933 ms | 2.300 ms | 3.914 ms |

## Docker

| Check | Result |
|---|---|
| Build of the shipped `Dockerfile` (`python:3.12-slim`, Debian 13) | Built, including the PDF and OCR check. Only the workspace's proxy certificate and HTTPS package address were added to the base image |
| Start with the shipped Compose file | Container healthy; dashboard 200; finding, SLA PDF (11 issues) and scanned PDF (OCR, 12 clauses) accepted; profile p95 3.5 ms over 300 requests |
| Restart, and removal and re-creation of the container | Data still there |
| Ollama on the host | Reached from the container. With a 40-second limit the scanned PDF returned after 41 s: 2 clauses mapped by AI, one timed out and the rest used rules |
| User inside the container | Non-root (uid 10001) |

## Real AI model

qwen2.5:3b (4-bit) in Ollama, CPU only, synthetic data. Full record: `ai_inference_results.json`.

| Operation | Tokens in / out | Seconds | Outcome |
|---|---|---|---|
| Grounded question on GDPR breach notice | 430 / 72 | 16.9 | "72 hours", cites Art. 33, 1 of 1 claims supported |
| STRIDE and SPOF explanations | 445 / 687 | 79.6 | 3 proposals accepted, 3 rejected by the checks, 2 explanations |
| After-action summary | 1914 / 133 | 43.7 | Matches the records |
| Policy procedures | 314 / 78 | 11.0 | Returned the template steps unchanged |
| Clause mapping (3 calls) | 1067 / 475 | 22 to 24 each | 2 mappings accepted, 1 rejected |

These are single runs. They show that the paths work, not how good the model is. Automated tests use a fake model.

## Integration

Red's unchanged gateway in integrated mode read six profiles from the running GRC in criticality order; in standalone mode it
used its own file. The lifecycle from asset to after-action review runs in `test_integration_blue` with Blue's incident builder.
Blue's live service was not run against GRC.
