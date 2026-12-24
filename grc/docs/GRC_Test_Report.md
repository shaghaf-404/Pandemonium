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

| Run | pypdf | Tests | Result |
|---|---|---|---|
| Baseline before the second review (`9b5cc90`) | 6.17.0 | 119 | All passed |
| Same commit | 6.21.4 | 119 | 1 error (`test_arabic_pdf_text_layer`), matching the reviewer's report |
| After the fixes | 6.17.0 | 154 | All passed |
| After the fixes, fresh clone and virtual environment | 6.21.4 | 154 | All passed |

No test was removed, skipped or weakened. `main` before any GRC work had 53 tests.

## Tests by module (final run)

| File | Tests | Covers |
|---|---|---|
| `test_server.py` | 23 | Contracts API-01..04, idempotency, out-of-order events, malformed input, treatment lifecycle, budget portfolio |
| `test_capstone.py` | 18 | Knowledge base, mapping, conflicts, gap analysis, risk methods, drift, policies, AI register, SLA, threat model, AAR, LLM output validation |
| `test_srs.py` | 12 | SARIF ingestion, unverified rejection, CRAMM/MEHARI/EBIOS, breach clocks, audit hash chain, traceability, dashboard workspaces |
| `test_bia.py` | 13 | M12-01 regression: the ten required cases, import, start-up file, plans invalidated after an asset change, stored invalid versions |
| `test_rbac.py` | 14 | M11-03 and E04: pending until authorized approval, separation of duties, mandatory rationale, rejection, forged fields, tamper detection, idempotent retransmission, policy exceptions, audited actor |
| `test_ingest_rag.py` | 17 | M08-02 and E05/E06: English, Arabic and scanned Arabic PDFs, 200-page PDF, corrupt/encrypted/unsupported files, limits, duplicates and versions, insufficient evidence, injection, grounding, FinOps, budget, fallback model, timeout, health |
| `test_governance_srs.py` | 15 | Policy versions and approval, AI registry, mapping detail, conflict categories and review, traceability to AAR, threat provenance, risk reduction, unverified AI findings, optimizer, recovery ranking, SLA gaps, AAR sections, duplicate events, safe 503 |
| `test_openapi.py` | 7 | Every route documented, OpenAPI 3.0 keywords, YAML in sync, served spec, dashboard has 21 sections, calls only documented endpoints, no literal KPI numbers |
| `test_install.py` | 3 | Fresh install: database directory created, initialization idempotent, server starts from an empty directory and serves health and dashboard |
| `test_arabic.py` | 10 | Arabic digits, spacing, written and dual numbers, decimals, conditions, original text kept, several layouts |
| `test_assets.py` | 10 | Every mandatory field, invalid values, duplicates, start-up file, legacy `ip`, quarantine, shared contract |
| `test_operations.py` | 6 | AI status and probe, local-only endpoints, redirects, cost kinds, OCR diagnostics |
| `test_integration_blue.py` | 6 | Full lifecycle with Blue's incident builder, repeats, order, other run, bad input, restart |
| **Total** | **154** | |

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

| Arabic periods misread with pypdf 6.21.4 | `test_arabic.py`, `test_ingest_rag.test_arabic_pdf_text_layer` | Yes (reproduced) |
| Asset without owner, host name or address accepted | `test_assets.test_every_mandatory_field` | Yes |

## Other verification

| Check | How | Result |
|---|---|---|
| Asset profile API < 500 ms | `python grc/tools/benchmark.py --requests 1000` | All profiles: n = 1000, avg 1.703 ms, median 1.675, p95 1.983, p99 2.320, min 1.378, max 3.731, errors 0 %. One profile: avg 0.818, median 0.795, p95 0.998, p99 1.142, min 0.618, max 1.869, errors 0 %. Loopback. **Pass** |
| Dashboard | Playwright opened all 21 sections on a fresh server; asset form, BIA check, Arabic upload, optimizer, refused and approved treatment | No script errors. Exports were not clicked individually |
| Integrated mode | Red's `Gateway(mode="integrated")` against a live GRC | Read 6 profiles, ordered by criticality |
| Fresh install | `git archive HEAD` into an empty directory, start server with a database path whose directory does not exist | Failed before the fix (bug above); passes after |
| Docker Compose file | `docker compose -f grc/docker-compose.yml config` | Valid |
| Docker image build | `docker compose -f grc/docker-compose.yml up -d --build` with a running daemon | **Blocked: Docker Hub refused by the network policy** |
| Clean `pip install` | New virtual environment from a fresh clone (pypdf 6.21.4, jsonschema 4.26.0) | Pass, 154 tests |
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
