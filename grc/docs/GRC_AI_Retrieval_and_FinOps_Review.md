# GRC AI retrieval, reliability and FinOps review

Date: 2026-12-26. Base: `main` at `f59fff2`. Features: M08-02 and M09 (questions and mapping), M08-04 (AI governance),
E05-01 (FinOps), E06-01 (quality gates and fallback). Only `grc/` changed.

Every issue was first reproduced on `main` with a real local model. The model was `qwen2.5:1.5b`, 4-bit, in Ollama 0.13.5 on 4 CPU cores and
15 GB of memory. It is built from the published F16 weights with a plain chat template, so it is not byte-identical to the Ollama library build.

## 1. Root causes

| Reported | Cause |
|---|---|
| "Requirements of A.5.34" gives `insufficient_evidence` although a similar question works | References were compared as ordinary words. The tokens of `A.5.34` match nothing, so the right record scored 0.124, came fifth and stayed under the 0.30 limit. The other wording worked because it repeats words of the record |
| GDPR Article 33, asked plainly, gives no answer | The same: the article number was never looked up |
| Claims about the PDPL in a GDPR and ISO 27001 question | Retrieval ignored the frameworks that the question names, so all seven competed for the places in the prompt |
| The model abstains although the evidence is there | The prompt asked for a `status` field next to the claims. A small model often filled it in with "insufficient" while its claims were valid |
| One `compliance_mapping` timeout, p95 of 33.9 s | Nothing limited the length of an answer (one ran to 3,788 tokens), a timeout was repeated with a full new time limit, and a clause was started even when the document's time was almost over |
| XAI completeness shows 0 checks | Correct: only an incident that arrives with Blue's `xai_explanation` is checked, and none had arrived |
| By run and by incident are empty | Correct for the calls made: only the AI summary of an after-action review carried those IDs |
| Local cost | Correct as unknown without a rate. But time of failed local calls was missing, a rate of 0 counted as a price, and an unreadable limit switched itself off without a message |
| Clipped FinOps columns | Tables wider than their card: 683 of 532 pixels for unit economics at a width of 1366 |

## 2. Changes

| Area | Change | Files |
|---|---|---|
| References | One parser for control and article references; wrong and missing references are told apart by the published numbering (GDPR has 99 articles, ISO/IEC 27001:2022 Annex A has 93 controls) | `references.py` (new) |
| Answers | Named record first, named frameworks only, `reason` for every refusal, a record answers a pure reference question without the model | `rag.py` |
| Claim checks | Added: another article, a prohibition that the source does not have, another framework's words, too little in common with the source. None was removed | `rag.py` |
| Completeness | A named framework or an equally relevant uploaded document that the model skipped is added as stored text, marked `deterministic` | `rag.py` |
| Local model | Answer length limit, reply schema for Ollama, one deadline for retries and fallback, no repeat after a timeout, one local request at a time | `llm.py` |
| Mapping | Only related controls are sent, at most two AI links for each clause, no clause is started that cannot finish; rules map the rest | `standards_engine.py` |
| FinOps | `ai_outcomes` table, optional run and incident on questions, corrected local hours, unknown costs named, unreadable limits reported | `finops.py`, `storage.py`, `server.py`, `openapi.py` |
| Quality gates | Rule explanations are not asked for model fields, a refusal is *not applicable*, the page says what exercises each gate. Thresholds are unchanged | `quality.py` |
| Knowledge base | Checked key points for nine GDPR articles (gdpr-info.eu) and implementation guidance for ISO A.5.34, labelled as not from the standard | `standards/gdpr.json`, `standards/iso27001.json` |
| Dashboard | FinOps tables fit their card; in a narrow card a row becomes a labelled list | `dashboard.html`, `finops.py` |
| Settings | `GRC_LLM_MAX_OUTPUT_TOKENS`, `GRC_OLLAMA_KEEP_ALIVE` (15 minutes), examples for the three limits, all switched off | `.env.example`, Compose files |
| Verification | Runs the gates, references, metering and budget on a temporary database | `tools/verify_ai_controls.py` (new) |

Ports, volumes, users, SSO, the separate Ollama of GRC, and Red and Blue code are unchanged. The API only gains optional fields.

## 3. Before and after

Same computer, same model build, no answer cache.

| Question or task | `main` | This change |
|---|---|---|
| What are the requirements of A.5.34? | `insufficient_evidence`, record fifth with 0.124 | The record of A.5.34, 0 s, no tokens |
| Protecting PII under Annex A.5.34 | Answered from A.5.34 | Answered from A.5.34 |
| GDPR Article 33 | `insufficient_evidence` | The record of Article 33 |
| GDPR Article 150, ISO A.5.99 | `insufficient_evidence` | `insufficient_evidence`, `reference_not_found` |
| GDPR Article 13 (real, not stored) | `insufficient_evidence` | `insufficient_evidence`, `reference_not_in_catalog` |
| GDPR and ISO 27001 compared | A claim without citation, with PDPL content | A cited claim for each framework, no PDPL |
| Mapping of 6 clauses in 90 s | 129.0 s, 1 clause by AI, 1 timeout | 80.8 s, 3 clauses by AI, no timeout |

### 38 questions

The 38-question synthetic set (`examples/evaluation_questions.json`, part of the final SRS review) was put to both versions. Nine questions need a person's
judgement and are not scored.

| Measure | `main` | This change |
|---|---|---|
| As expected, of 29 scored | 22 | 27 |
| Answerable from one framework, of 11 | 8 | 11 |
| Several frameworks, of 6 | 6 | 5 |
| Documents that disagree, of 4 | 2 | 3 |
| Must be refused, of 8 | 6 | 8 |
| Claims kept / removed by the checks | 49 / 26 | 42 / 0 |
| Quality gate passed / failed | 23 / 8 | 28 / 0 |
| Output tokens | 3,953 | 1,674 |
| Time of a model answer: median / p95 / longest | 21.4 / 33.6 / 140.0 s | 10.0 / 23.1 / 24.6 s |

The gate thresholds are the same in both columns. Fewer answers fail because the reply format allows only passages that were shown as citations. Not as expected in the new
version: one transfer question (Article 20 cited, 44 expected) and one pair of retention rules (one document missed).

## 4. Tests

| Run | Result |
|---|---|
| `python -m unittest discover -s grc/tests` (the same files, run four at a time) | 303 passed, 0 failed, 0 skipped; `main` has 245 tests |
| New: `test_references` 28, `test_ai_reliability` 26, and 4 more in `test_finops` and `test_quality` | One or more for each cause in section 1 |
| `python grc/tools/verify_ai_controls.py --model` with the real local model | All checks passed in 42 s; 2 calls, 1,473 tokens |
| Chromium at 1366, 900 and 390 pixels: FinOps, AI governance, questions, `/finops` | No script error, no table wider than its card |
| Docker, standalone Compose file: `main` started with data, replaced by this version on the same volume, then rolled back | Healthy each time, findings and incidents still there, port on 127.0.0.1 only |
| Compose configuration of the standalone, root and isolated platform modes | Valid; ports, volumes and networks as before |

Two OCR tests failed while the language model was using all processor cores, because Tesseract ran into its page time limit. They passed when the
model was idle, and in the full run above. On a small server, do not upload scanned documents while an AI answer is being written.

`test_slow_model_cannot_hold_a_document_open` was rewritten: its clock now moves with each model call, and it expects the same result as before.

## 5. Remaining limitations

- Not run on the 4 GB server, with the official Ollama library build of the model, on Windows, with the live SOC of Blue, or with SSO switched on. Here the model process
  used 1.7 GB of memory. Expect other times on the server; `verify_ai_controls.py --model` measures them there.
- The time and token figures are from a small synthetic set on one computer that ran tests at the same time. They are not a measure of general accuracy.
- The rules that add a skipped source and refuse the law of another country were written after a first run of the 38 questions showed the
  need (22 of 29 as expected). The final run used the same questions, so it is not an independent test.
- The checks compare words, figures and references. A sentence can pass them and still be subtly wrong; people review AI output.
- The catalogue holds selected provisions. For the others GRC says that they are not stored. ISO text is licensed and was not copied.
- For a broad topic the ranking can still prefer a neighbouring article: a question about transfers under GDPR was answered from Article 20 instead of 44.
- A model that is slower than `GRC_LLM_DOCUMENT_SEC` for one clause leaves the mapping of a document to the rules; the report says how many clauses.
- XAI completeness shows real figures only when Blue sends `xai_explanation`. Blue's code was not changed.

## 6. Safe check of a Docker deployment

Run from the repository root with the same `-p` and `-f` options that started the deployment. The volumes and `grc/.env` are not touched; never add `-v` to `down`.

```bash
C="docker compose -p grc -f grc/docker-compose.yml -f grc/compose.rbac.yml -f grc/compose.ai.yml"   # use your own project and files
docker ps --format '{{.Names}}  {{.Image}}'          # find the running project and image first

# 1. Back up the database and keep the present image for a rollback
mkdir -p ~/grc-backup
$C exec -T grc python -c "import sqlite3; s=sqlite3.connect('/data/grc.sqlite3'); d=sqlite3.connect('/tmp/b.sqlite3'); s.backup(d)"
$C cp grc:/tmp/b.sqlite3 ~/grc-backup/grc-before.sqlite3
IMAGE=$(docker inspect -f '{{.Config.Image}}' "$($C ps -q grc)"); echo "$IMAGE"      # note this name
docker tag "$(docker inspect -f '{{.Image}}' "$($C ps -q grc)")" pandemonium-grc:before

# 2. Build, then replace only the GRC container
$C build grc && $C up -d grc

# 3. Check
$C ps
curl -s http://127.0.0.1:8765/api/v1/health
$C exec -T grc python grc/tools/verify_ai_controls.py            # temporary database, no model
$C exec -T grc python grc/tools/verify_ai_controls.py --model    # uses the local model for some minutes
```

When Ollama shares the network of the `grc` container, replacing that container also needs `$C up -d` for the `ollama` service. Its model volume stays.

## 7. Rollback

```bash
docker tag pandemonium-grc:before "$IMAGE"      # the name printed in step 1
$C up -d --no-build
```

The only database change is the new table `ai_outcomes`. The earlier version ignores it, so the database does not need to be restored. In
Git: `git revert -m 1 <merge commit>`.
