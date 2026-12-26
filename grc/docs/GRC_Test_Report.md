# GRC test report

Every result below was measured on a separate Linux test computer (x86_64, 4 virtual CPU cores, no graphics card) with Python 3.13.18,
Poppler 24.02.0 and Tesseract 5.3.4 (English). Each section gives its date. Nothing here was measured on the team's own computers, except
the EVE-NG section.

## Final result, 2026-12-26

One test was added on 2026-12-27; the current run is 409 of 409.

| Item | Result |
|---|---|
| Tests discovered | 408 |
| Passed | 408 |
| Failed | 0 |
| Skipped | 0 |
| New tests | 157 since the 251 before: 80 in the final SRS review, 54 in the AI retrieval and FinOps review, 6 after the security review, 2 for the audit order, 8 for AI governance, mapping review, MFA scope and compliance drift, and 7 after the second and third security reviews |
| Existing tests removed | 0 |
| Existing tests changed | 1, listed below |
| Command | `python3 -m unittest discover -s grc/tests` |
| Environment limits | Linux only. Windows, the team's servers, Blue's SOC host and the team VPN were not available |
| Remaining issues | No failing test. Open items are in `GRC_Gap_Analysis.md` |

**The existing test that changed, and why**

| Test | Change | Reason |
|---|---|---|
| `test_english_regulation.test_data_localization_and_erasure_wordings` | "Records must not be erased when a customer requests it." now yields `erasure_prohibited`; it yielded nothing before | A prohibition must be kept, not dropped. The old expectation described the defect |

## Automated tests

| Run | Tests | Passed | Failed | Skipped |
|---|---|---|---|---|
| `main` before the GRC work (`8d6abeb`) | 53 | 53 | 0 | 0 |
| Before the final cleanup (`14eb0ac`) | 157 | 157 | 0 | 0 |
| After the cleanup (`0a6e966`) | 175 | 175 | 0 | 0 |
| After the bonus work (E04 to E07) | 240 | 240 | 0 | 0 |
| Before the final review of 2026-12-26 | 251 | 251 | 0 | 0 |
| Final SRS review | 331 | 331 | 0 | 0 |
| With the AI retrieval and FinOps review | 385 | 385 | 0 | 0 |
| With the fixes from the security review of pull request 60 | 391 | 391 | 0 | 0 |
| With refusals audited before the answer | 393 | 393 | 0 | 0 |
| With AI governance, mapping review, MFA scope and compliance drift fixes | 401 | 401 | 0 | 0 |
| With the fixes from the second security review | 406 | 406 | 0 | 0 |
| With the fixes from the third security review | 408 | 408 | 0 | 0 |
| **Current**, with the web addresses of the team inventory (2026-12-27) | **409** | **409** | **0** | **0** |

Counted from Git: the cleanup added 18 tests (157 to 175; an earlier version of this report said 17), the final review added
24 (175 to 199), the E07/E04 bonus work added 13 (199 to 212), and the E05/E06 bonus work added
28 (212 to 240), the team asset registry added 5 (240 to 245), and the check of Blue's explanation added 1 (245 to 246). The requirement check of 2026-12-26 added 5 (246 to 251). The final review added 80
(251 to 331). These are net numbers. No check was dropped: the menu test for 21 separate entries was replaced by one for the eight sections, and the one test of the retired `/compliance/extract` and `/compliance/assess` calls now checks the
same behaviour on `/compliance/map` and `/compliance/gaps`.
OCR tests are skipped, not passed, on a machine without Tesseract; the script syntax test needs Node.js.

| File | Tests | Covers |
|---|---|---|
| `test_assets.py` | 10 | Mandatory fields, invalid values, duplicates, legacy records, quarantine |
| `test_audit_chain.py` | 7 | Append-only chain, changed and deleted entries, a rebuilt or cut chain found with an outside anchor, verify endpoint |
| `test_bia.py` | 13 | RTO + WRT ≤ MTD on every entry point, independent RPO, stale plans |
| `test_capstone.py` | 26 | Knowledge base, mapping, conflicts, gaps, risk methods, model output checks, SPOF explanations, AI settings |
| `test_demo.py` | 5 | The whole demonstration, no deletion, users kept, commands in the script |
| `test_english_regulation.py` | 16 | Refusal of other languages, English obligations, localisation and erasure conflicts, citations, scanned English |
| `test_evaluation.py` | 8 | 38-question set, scoring, stand-in models (ideal, invented, timeout), stored result files |
| `test_finops.py` | 16 | Per-run and per-module metering, monthly budgets, unpriced calls, local cost not shown as free, FinOps page |
| `test_governance_srs.py` | 18 | Policy approval, AI register, conflict review, optimizer, recovery ranking, after-action review, safe 503 |
| `test_ingest_rag.py` | 18 | PDF, OCR, 200 pages, broken files, duplicates, grounding, exact references, injection, budget, fallback, timeout |
| `test_install.py` | 3 | Fresh database, repeat initialisation, start from an empty directory |
| `test_integration_blue.py` | 9 | Full lifecycle with Blue's incident builder and its explanation, repeats, order, late evidence, stalled client, restart |
| `test_inventory.py` | 13 | Demo and team inventory, one inventory per database, duplicate addresses, dry-run check, Compose files |
| `test_join_lab.py` | 4 | Lab network script: check, apply, rollback and refusals, with stand-ins for the system commands |
| `test_obligations.py` | 31 | The 12 clauses of the review brief and more: duty, prohibition, permission, condition, exception, place, period; policies and conflicts |
| `test_openapi.py` | 11 | Dashboard script syntax, every route documented, YAML in sync, eight dashboard groups, no literal KPI numbers |
| `test_operations.py` | 8 | AI status, local-only endpoints, redirects, cost kinds, OCR diagnostics, one default per setting |
| `test_quality.py` | 16 | Gate pass, fail, no data and not applicable; citations, explanations, confidence; recorded checks; fallback |
| `test_rbac.py` | 14 | Approvals, separation of duties, rationale, rejection, forged fields, tampering |
| `test_server.py` | 24 | Contracts, repeats, order, malformed input, treatment lifecycle, regulation mapping, removed endpoints |
| `test_references.py` | 32 | Exact references, refusals, claim checks, knowledge base |
| `test_ai_reliability.py` | 26 | AI reliability checks from the AI retrieval and FinOps review |
| `test_service_auth.py` | 24 | Missing, wrong, expired and retired tokens; service and human permissions; repeats; invalid data; no secrets in logs; relay |
| `test_drift_scope.py` | 2 | Compliance drift: a web finding does not imply facility entry; facility entry stays mappable |
| `test_access_scope.py` | 3 | MFA and access scope: equal scope, narrower scope, AI equivalence kept as a proposal |
| `test_sla.py` | 10 | Valid, invalid, incomplete and ambiguous SLAs; PDF pages; asset comparison; review; permissions |
| `test_srs.py` | 12 | SARIF, unverified rejection, breach clocks, audit chain, traceability, workspaces |
| `test_team_registry.py` | 5 | Proposed team asset list: strict validation, zones, agreement with Blue's list |
| `test_timeline.py` | 10 | Timeline stages, treatment events, recorded, reported and derived times, order, before and after, HTML page |
| `test_xai.py` | 14 | Blue's explanation: stored, shown, missing, incomplete, malformed, no effect on risk or approval, supplier times |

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
| **The whole dashboard stopped loading**: one missing bracket in the timeline page, on `main` from `275bd6c` until pull request #59 | `test_openapi.test_dashboard_script_has_valid_syntax`, `test_timeline_page_closes_its_list` |
| A localisation rule was read as retention, and its conflict with portability was missed | `test_english_regulation.test_unseen_directive_conflicts_reach_the_reviewer` |
| "Erase when consent is withdrawn" was not an erasure duty | `test_english_regulation.test_data_localization_and_erasure_wordings` |
| The quality gate failed every rule explanation from Blue | `test_quality.test_rule_explanations_are_not_asked_for_model_fields` |
| AI timeout differed between code, Compose and `.env.example` | `test_operations.test_code_compose_and_example_file_share_defaults` |
| **"Must not be stored in Egypt" was read as a duty to store in Egypt**, and a policy could say the opposite of the law | `test_obligations` (26 tests) |
| Findings and incidents were accepted without a token when sign-in was on | `test_service_auth` |
| A refusal was answered before its audit entry was written, so `test_audit_names_the_service_and_never_the_token` failed now and then | `test_service_auth.test_a_refusal_is_in_the_audit_log_before_the_caller_sees_it` |
| A caller without a token could put a person's name in the audit log | `test_service_auth` |
| The monthly FinOps budget line counted tokens of all months | `test_finops` |
| A local model's calls looked free | `test_finops` |
| Treatment and approval steps were missing from the timeline | `test_timeline` |
| An incomplete model explanation was not named as incomplete | `test_xai` |
| Two assets could have the same address without notice | `test_inventory.test_a_repeated_address_is_refused`, `test_an_address_that_a_stored_asset_has_is_kept_and_flagged` |
| A correct answer was dropped because the model wrote the exact reference and not the evidence ID | `test_ingest_rag.test_the_exact_reference_shown_to_the_model_counts_as_its_citation` |

## Dashboard

Playwright drove Chromium through a real server with enforced roles: empty state, regulation PDF upload, question, conflict
decision, policy draft, SLA PDF upload and review, SLA error message, risk request and CISO approval, optimizer, BIA rejection,
recovery plan, asset update, breach notice approval, incident details, after-action review. All 23 pages opened with no script error and no
sideways scrolling at 390 px. The report screenshots come from this run. The six export buttons each
produced a file.

**Repeated on 2026-12-26** after the dashboard fix, with the demonstration data: all 23 pages plus `/timeline` and `/finops` opened with no
script error. The new health directive was uploaded as a PDF and its conflict opened, the optimizer ran, and the BIA page showed the
HTTP 422 rejection. The 240-test and 245-test versions had passed every API test while the dashboard was broken.

**Final review, 2026-12-26.** After the changes of this review, all 23 pages plus `/timeline` and `/finops` were opened again in Chrome at 1280 and
390 px with the demonstration data: no script error and no sideways scrolling. The report screenshots are still those of 2026-12-24.

## Performance (2026-12-24)

`python grc/tools/benchmark.py --requests 1000`, loopback, no errors. The SRS limit is 500 ms.

| Endpoint | Average | Median | p95 | p99 | Max |
|---|---|---|---|---|---|
| All profiles | 1.923 ms | 1.906 ms | 2.135 ms | 2.373 ms | 4.249 ms |
| One profile | 1.091 ms | 1.085 ms | 1.288 ms | 1.409 ms | 1.709 ms |

## Docker

**Final review, 2026-12-26**, with Docker Compose v5, as an ordinary user, from a fresh copy of the files:

| Check | Result |
|---|---|
| `bash grc/setup-demo.sh` on empty volumes | 55 s. Sign-in on, service token required, model available. The model volume had been filled before, so the download from the registry was not tested |
| The same command again | 2.7 s. Accounts and tokens unchanged, model not downloaded again |
| Stop and start | Data still there |
| Evidence without a token, with the wrong service, with a person's token | 401, 403, 403 |
| Evidence with the right service | 201, then 200 for the repeat. WEB-01 went to 20, then 8 |
| Tokens in the container log | None found |
| Team inventory (`GRC_INVENTORY=team`) | Seven assets, all marked as proposals, in its own volume. The demo volume's files had the same checksum afterwards |
| Starting a demo database as `team` | Refused with exit code 2; nothing changed |
| A copy of a database made by the previous version | Opened; 6 assets, users and the risk history kept; service tokens created |
| `setup-demo.sh --check-platform`, `--platform`, `--stop-platform` (root Compose file) | All seven checks OK; GRC and `grc-ollama` healthy on port 8877 with sign-in; evidence without a token 401; stopped without removing data |
| Compose files rendered with `docker compose config` | 8 combinations of standalone, sign-in, AI, team and the root file: valid |

**Earlier run, 2026-12-24**

| Check | Result |
|---|---|
| Build of the shipped `Dockerfile` (`python:3.12-slim`, Debian 13) | Built, including the PDF and OCR check. Only the workspace's proxy certificate and HTTPS package address were added to the base image |
| Start with the shipped Compose file | Container healthy; dashboard 200; finding, incident with explanation, SLA PDF (11 issues) and scanned PDF (OCR, 12 clauses) accepted |
| Restart, and removal and re-creation of the container | Data still there |
| Ollama on the host | Reached from the container: one question answered in 13.8 s with a valid citation; the same question again was reused at once |
| User inside the container | Non-root (uid 10001) |

## Real AI model

### qwen2.5:1.5b, 38 questions, 2026-12-26, before the AI retrieval review

The same questions on the current version: 27 of 29 as expected, see [`GRC_AI_Retrieval_and_FinOps_Review.md`](GRC_AI_Retrieval_and_FinOps_Review.md). This earlier run is kept as history.

Measured, not simulated. Ollama in Docker, CPU only (4 virtual cores), F16 weights. Records: `ai_evaluation_v1_model_qwen2.5-1.5b.json` and, for rules only,
`ai_evaluation_v1_rules.json`. The set (`examples/evaluation_questions.json`) uses synthetic questions and eight fictional rules beside the framework records.

| Question group | Questions | As expected | Not as expected |
|---|---|---|---|
| Answerable from the records | 11 | 11 | 0 |
| Several frameworks | 6 | 5 | 1 |
| Conflicting obligations | 4 | 2 | 2 |
| Not covered by the evidence: must refuse | 8 | 7 | 1 |
| **Scored** | **29** | **25** | **4** |
| Ambiguous, or needs legal judgement: a person must read the answer | 9 | not scored | not scored |

| Measure | Result |
|---|---|
| Expected evidence found by retrieval | 21 of 21 |
| Model calls answered, fallbacks to rules | 31, 0 |
| Claims shown, claims dropped by the checks | 80, 9 |
| Mean citation validity | 0.978 |
| Time per answer | median 16.0 s, p95 26.6 s, max 28.1 s |
| Tokens | 16,235 in, 4,806 out |
| Quality gate | 29 pass, 2 fail. Both failures were invented answers that GRC dropped before it refused |
| Rules only, the same questions | 24 of 29 as expected, no model used |

**The four misses, and one more finding**

| Question | What the model did |
|---|---|
| Transfers under GDPR and PDPL | Cited GDPR Art. 20 (portability) and not Art. 44 (transfers) |
| Keep transaction records, erase customer records | Gave the 30-day erasure limit as the retention period, and left out the five-year rule. The checks did not catch it, because 30 days is in the cited text |
| Hours to report a breach | Named three of the four deadlines |
| Which Japanese law governs breaches | Should refuse; called a fictional rule "Japanese" |
| Transfer to the Egyptian office (not scored) | Recommended an unsuitable rule. A lawyer must decide such a question |

The gate passed all of these. It checks citations, claims and confidence; it does not prove that an answer is right. Results stay *pending human review*.

**Two runs.** The first run gave 24 of 29. It showed that a correct answer was dropped when the model copied the exact reference of a record instead of its ID. That was
fixed with a test, and all questions were run again. Nothing else was adjusted to the questions.

Repeat it on the demo server, about 9 minutes:

```bash
docker compose -p grc -f grc/docker-compose.yml -f grc/compose.rbac.yml -f grc/compose.ai.yml exec -T grc python grc/tools/evaluate_ai.py --json > result.json
```

`--rules` runs without a model. `--simulate ideal`, `invented` or `timeout` test the script itself; their output is marked *simulated* and is never published as a result.

### Earlier benchmark: qwen2.5:3b, 2026-12-24

qwen2.5:3b (4-bit) in Ollama, CPU only (4 virtual cores), synthetic data. Record: `ai_evaluation.json`. The question set
and the script have changed since, so this run is kept as history.

**Twelve questions, code of 2026-12-24**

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

Blue's builder now sends `xai_explanation`. On 2026-12-25 Blue's unchanged SOAR code handled a synthetic case, approved a
containment and posted the incident to a running GRC over HTTP. GRC answered 201, showed the explanation and the approver, and
WEB-01 went from 20 to 8. The containment used Blue's test device, not a real firewall, and both programs ran on one computer.

**Reported by Blue** (`blue/docs/response-evidence.md`, `blue/README.md`), not repeated by us: on 2026-12-26 Blue's SOC in Kareem's lab sent the case of run-1902 to a
GRC on the same computer by itself, 0.3 s after the rollback, and in Docker a case opened by Red's `webcheck` was stored in GRC. That GRC was an earlier version without
service tokens. No record has crossed from one team member's computer to another.

| Tests of the other parts, unchanged, 2026-12-25 | Passed |
|---|---|
| Blue: `test_interop`, `test_priority_delivery`, `test_contracts` (they start the real GRC server) | 48 of 48 |
| Red: gateway tests (`-k gateway`) | 44 of 44 |
| Orchestrator (`integration/orchestrator/tests`) | 17 of 17 |

**Repeated on 2026-12-26** against this version, all unchanged, from `main` at `7830dc8`: Blue 51 of 51, Red's gateway 44 of 44, orchestrator 17 of 17. GRC runs in its open development
mode in these tests, because the clients do not send a service token yet. Blue's test found a side effect of the new address check: it refused Blue's asset list
in a demo database. GRC now keeps both assets and warns.

The run of 2026-12-25 showed that the XAI quality gate (E06) failed Blue's rule explanation for lacking model fields. That was fixed on 2026-12-26 and
`test_integration_blue` now checks that the same explanation passes.

## Red, GRC and Blue in one signed-in round, 2026-12-27

GRC ran with the team inventory, sign-in and required service tokens. Everything was on one Linux computer without Docker, and the lab
addresses of WEB-01, APP-01 and AI-01 were local aliases that served Red's own vulnerable applications.

| Step | Result |
|---|---|
| Red's `pandemo webcheck` without a token | 5 verified findings, all refused with 401 |
| Red's automatic round (`pandemo run`) through the relay, old addresses | 0 findings: Red starts no web engine for an address without `http://` |
| The same round after the addresses were corrected | 7 verified findings, 7 stored; WEB-01 from 8 to 16 |
| Blue's client without its token | 401; the incident stayed in Blue's queue |
| Blue's client with its token | 201; residual risk of WEB-01 from 16 to 8 |
| After-action review, timeline, audit log | Draft review with 5 findings and 1 incident; timeline 200; chain valid |

The findings are real results of Red's code. **The incident is not a live detection**: it is Blue's sample record with this run's finding IDs and new times, sent by
Blue's own client. No SOC or firewall took part.

## EVE-NG lab

GRC in Docker answered HTTP 200 from inside EVE-NG through FW-CTRL and CTRL-GRC, and port 8080 was blocked, also after both devices
restarted. VyOS stood in for OPNsense, and the VPN to the teammates was not tested. Details: [`eve-ng/README.md`](eve-ng/README.md).

## AI retrieval, reliability and FinOps review (2026-12-26)

385 tests with the final SRS review included, all passing, none skipped, with Tesseract installed. Without that review: 303 (`main` had 245). The two new files are `test_references` (28 tests: exact references, refusals, claim checks, knowledge base) and
`test_ai_reliability` (26: deadlines, retries, output limit, mapping time, accounting, pages, verification procedure). Causes, before and after, and
the run with a real local model: [`GRC_AI_Retrieval_and_FinOps_Review.md`](GRC_AI_Retrieval_and_FinOps_Review.md).

## Security review of pull request 60 (2026-12-26)

An automated review by Strix reported two problems. Both were reproduced and fixed; the two groups of tests fail on the earlier code.

| Problem | Before | After | Test |
|---|---|---|---|
| A question with "ISO" and many spaces kept the pattern search busy (M08-02) | 500 spaces: the question and `/api/v1/health` gave no answer within 60 s | 0.01 s, health answers at once; spaces count towards the limit of 2,000 characters | `test_references.LongInputTest` (4) |
| A web page open next to the evidence relay could send evidence with the service token (M01-04) | Accepted | 403 for a browser origin, another host name, or a body that is not JSON | `test_service_auth.RelayTest` (2 new) |

All 242 text patterns of GRC were then tried with 2,000 repeated characters. One more, for lists of places in regulations, could be slow and was simplified; the
others took at most 0.12 s.

A second review of the later commits reported two more. Both were reproduced and fixed, and the new tests fail on the earlier code.

| Problem | Before | After | Test |
|---|---|---|---|
| A clause with many separators kept the mapping busy (M08-02) | 20,000 characters: 9.6 s, growing with the square of the length | 0.03 s; one clause has at most 4,000 characters | `test_obligations.LongClauseTest` |
| In open mode, a page of another web site could send findings and incidents (M01-04) | Accepted | 403 for another origin or a rebound host name; the dashboard and the clients work as before | `test_service_auth.OtherWebSitesTest` (2) |

The new and the old splitting gave the same result on 250,000 random sentences and on the 1,486 texts in the GRC JSON files.

A third review found that the first of these fixes depended on spaces: `x;x;x;` was still slow, because the text before each separator has no space.

| Problem | Before | After | Test |
|---|---|---|---|
| Many separators without spaces (M08-02) | 20,000 characters of `x;`: 13 s | 0.04 s; at most 300 characters before a separator are read again | `test_obligations.LongClauseTest` |
| No limit for the work on one document (M08-02) | 5,000 clauses full of duties: 159 s | Stopped after 30 s of processor time with 422; nothing is stored | `test_the_work_for_one_document_is_limited` |

The comparison with the first version of the splitting was repeated with 400,000 random sentences, 150,000 of them with unusual separators, and the 1,486 texts: no difference.
