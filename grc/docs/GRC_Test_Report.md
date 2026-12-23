# GRC test report

Every result below was produced by running the command shown, in the build environment described. Nothing is
reported as passing without having been executed.

## Environment

| Item | Value |
|---|---|
| Date | 2026-12-23 |
| OS | Linux x86_64 (cloud build workspace, 2 CPU cores) |
| Python | 3.13.18 |
| jsonschema / pypdf | 4.26.0 / 6.17.0 |
| poppler (`pdftotext`) | 24.02.0 |
| Tesseract | 5.3.4 with `ara` and `eng` |
| Docker | CLI present, **no daemon** |
| Network / pip | Not available |
| LLM | None available; AI paths tested against a local fake OpenAI-compatible server started by the tests |

## Summary

| Run | Command | Result |
|---|---|---|
| Baseline, `main` at `8d6abeb` (before changes) | `python -m unittest discover -s grc/tests` | **53 tests, OK** (≈27 s) |
| Final, `feature/grc-srs-completion` | same | **119 tests, OK, 0 skipped** (71.97 s) |
| Red subsystem, unchanged code, same branch | `cd red && python -m pytest -q tests` | 2260 passed, 4 skipped |
| Blue contract tests (shared schemas, one schema extended) | `cd blue && python -m pytest -q tests/test_contracts.py` | 12 passed |
| Blue full suite | `cd blue && python -m pytest -q tests` | 220 passed, 4 skipped, 1 failed: `test_soar.py::test_abuse_suite_holds` needs `fastapi`, which is not installed here. Blue code was not changed. |

No existing GRC test was deleted or skipped. Four existing tests were changed because the behaviour they checked was
deliberately tightened; each change adds assertions rather than removing them:

| Test | Change |
|---|---|
| `test_srs.test_pending_ciso_approval_and_signed_rationale` | Also asserts `signature_valid`, `requested_by` and `approved_at`; excludes the new read-only `signature_valid` field when recomputing the signature |
| `test_srs.test_breach_clocks_start_and_close` | Now requires an approver token and an `approve_notification` step before `notified`, and checks the history and the data-subject due date |
| `test_srs.test_end_to_end_traceability` | Expects the new `after_action` node type in addition to the old ones |
| `test_capstone.test_frameworks_are_preloaded_with_crosswalk` | Expects NIST SP 800-30 and checks the new record metadata; rule reference now `GDPR Art. 33(1)` |

## Tests by module (final run)

| File | Tests | Covers |
|---|---|---|
| `test_server.py` | 23 | Contracts API-01..04, idempotency, out-of-order events, malformed input, treatment lifecycle, budget portfolio |
| `test_capstone.py` | 18 | Knowledge base, mapping, conflicts, gap analysis, risk methods, drift, policies, AI register, SLA, threat model, AAR, LLM output validation |
| `test_srs.py` | 12 | SARIF ingestion, unverified rejection, CRAMM/MEHARI/EBIOS, breach clocks, audit hash chain, traceability, dashboard workspaces |
| `test_bia.py` | 13 | M12-01 regression: the ten required cases, import, start-up file, plans invalidated after an asset change, stored invalid versions |
| `test_rbac.py` | 12 | M11-03 and E04: pending until authorized approval, separation of duties, mandatory rationale, rejection, forged fields, tamper detection, idempotent retransmission, policy exceptions, audited actor |
| `test_ingest_rag.py` | 16 | M08-02 and E05/E06: English, Arabic and scanned Arabic PDFs, 200-page PDF, corrupt/encrypted/unsupported files, limits, duplicates and versions, insufficient evidence, injection, grounding, FinOps, budget, fallback model, timeout, health |
| `test_governance_srs.py` | 15 | Policy versions and approval, AI registry, mapping detail, conflict categories and review, traceability to AAR, threat provenance, risk reduction, unverified AI findings, optimizer, recovery ranking, SLA gaps, AAR sections, duplicate events, safe 503 |
| `test_openapi.py` | 7 | Every route documented, OpenAPI 3.0 keywords, YAML in sync, served spec, dashboard has 21 sections, calls only documented endpoints, no literal KPI numbers |
| `test_install.py` | 3 | Fresh install: database directory created, initialization idempotent, server starts from an empty directory and serves health and dashboard |
| **Total** | **119** | |

## Bugs fixed, each with a regression test

| Bug | Regression test | Failed before fix |
|---|---|---|
| Asset with RTO 90 + WRT 30 > MTD 60 accepted with 200 | `test_bia.test_exceeding_mtd_is_rejected_and_not_saved` and 12 more in `test_bia.py` | Yes (reproduced on `main`) |
| Rule-based threat suggestions labelled `ai_inferred` | `test_governance_srs.test_threat_model_provenance_graph_and_review` | Yes |
| Finding allowlist dropped `confirmation` and `verification_state`, so weak evidence scored like an exploit | `test_governance_srs.test_risk_reduction_and_confirmation_weighting` | Yes |
| Audit entry written after the response; intermittent `sqlite3.OperationalError: disk I/O error` | No deterministic test (timing race); after the fix the full suite ran clean on every run; `test_rbac.test_audit_log_records_authenticated_actor` checks the entry | Intermittent |
| Encrypted PDF reported as corrupted (found during development of the new ingestion) | `test_ingest_rag.test_unsafe_and_broken_uploads_are_rejected` | Yes |
| Arabic text extracted with reversed lam-alef ligatures by `pdftotext` (found during development) | `test_ingest_rag.test_arabic_pdf_text_layer` | Yes |
| Fresh clone: server crashed with "unable to open database file" when `grc/var/` did not exist | `test_install.test_init_db_creates_missing_parent_directories`, `test_server_starts_from_an_empty_directory` | Yes (both failed with the fix stashed, pass with it) |

## Other verification

| Check | How | Result |
|---|---|---|
| Asset profile API < 500 ms | `python grc/tools/benchmark.py --requests 1000` | All profiles: n = 1000, avg 0.908 ms, median 0.889, p95 1.221, p99 1.709, max 3.493. One profile: avg 0.805, median 0.777, p95 1.130, max 2.847. Loopback, new TCP connection per request. **Pass** |
| Dashboard | Playwright (Chromium) opened all 21 sections against a live server with synthetic data; ran *Analyze*, *Optimize* and an invalid BIA check; switched the four workspaces | Every section rendered content, no script errors. One expected browser console entry: the 422 response for the invalid BIA proposal |
| Integrated mode | Red's `Gateway(mode="integrated")` against a live GRC | Read 6 profiles, ordered by criticality |
| Fresh install | `git archive HEAD` into an empty directory, start server with a database path whose directory does not exist | Failed before the fix (bug above); passes after |
| Docker Compose file | `docker compose -f grc/docker-compose.yml config` | Valid |
| Docker image build | `docker build -f grc/Dockerfile .` | **Not run: no Docker daemon** ("failed to connect to the docker API at unix:///var/run/docker.sock") |
| Clean `pip install` | — | **Not run: no network.** Packages were already present in the environment |
| Arabic and English documents | `test_arabic_pdf_text_layer`, `test_scanned_arabic_pdf_uses_ocr`, `test_english_pdf_is_cited_indexed_and_retrievable_at_once` | Pass, citations such as `المادة 1 (page 1)` and `Article 2 (page 1)` |
| OpenAPI | `test_openapi` (structural checks) | Pass. No external OpenAPI validator was available offline |

## How to reproduce

```bash
pip install -r grc/requirements-dev.txt
python -m unittest discover -s grc/tests -v
python grc/tools/benchmark.py --requests 1000
docker compose -f grc/docker-compose.yml up --build   # on a machine with Docker
```

The OCR test is skipped automatically when Tesseract with Arabic and English is not installed; the summary line then
shows `skipped=1`.
