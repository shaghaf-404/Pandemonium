# GRC gap analysis

What was missing when the GRC work started on `main` (`8d6abeb`, 53 tests), how each gap was closed, and what is open.
Status per requirement is in `GRC_SRS_Traceability.md`.

## Closed

| Priority | Feature | Gap | Fix |
|---|---|---|---|
| P0 | M12-01 | RTO 90 + WRT 30 was accepted against MTD 60 | One validator for every entry point, HTTP 422 (ADR-002) |
| P0 | M01-01 | Assets without owner, host name or address were accepted | Strict validation and quarantine of old records (ADR-005) |
| P0 | M11-03 | Any reviewer could approve, with no separation of duties or rejection | Six roles, mandatory rationale, signed decisions (ADR-004) |
| P0 | M10-02 | Rule output was labelled as AI | Separate provenance labels (ADR-003) |
| P0 | M10-03 | Weak evidence scored like a proven exploit | Confirmation strength kept and weighted |
| P1 | M08-02 | 50-page limit, no OCR, versions, page citations or question answering | `ingest.py`, `rag.py` |
| P1 | M08-01/03/04 | Thin records; policies and AI systems not versioned or reviewed | Metadata, versions, approvals, review history |
| P1 | M09, E03 | No comparison of obligations; no conflict review | Structured mapping, six conflict categories, decisions |
| P1 | M10-02 | No AI explanation of single points of failure | Model text checked against the graph, pending review |
| P1 | M11-02 | No ROI, reasons or residual risk | Explained exact knapsack |
| P1 | M12-02 | Supplier SLAs could only be typed line by line | PDF or text upload with clause findings, `sla.py` |
| P1 | M12-03/04 | Notice could be marked sent without approval; thin reviews | Approval step, draft notice, complete review |
| P1 | M01 | No OpenAPI file or benchmark | Generated specification, benchmark tool |
| P2 | E04 to E08 | Roles, token metering, fallback, timeline, safe failures | Implemented |

## Simplified in the final cleanup

| Removed or changed | Why it was safe |
|---|---|
| `compliance.py`, `/compliance/extract`, `/compliance/assess` and their example | An older second path for PDF extraction and mapping. `/compliance/map` and `/compliance/gaps` do the same with citations; the test was moved to them |
| `/engine` | Repeated `/health`, `/frameworks` and `/risk-methods`, and listed only four of the seven methods |
| Two long `if` chains in `server.py` | Replaced by route tables. Storage and FinOps moved to their own files |
| 21 menu entries | Eight sections with tabs; every page is still there |

## Corrected in the final review

| Problem | Fix |
|---|---|
| The demo script deleted `grc\var`, which also holds real data and users | Separate `grc\var\demo` environment, `tools/demo.py`, rehearsal command |
| `make_users.py` silently replaced existing users and tokens | Existing users are kept |
| Demo requests had no Authorization header and used roles without the permission | Role table; the whole sequence is run by a test |
| Blue's explanations (M01-05) were rejected or lost | Optional `xai_explanation`, shown in four places; missing ones are named as missing |
| After-action review compared times only with fixed defaults | Targets are labelled; supplier commitments compared when the SLA states them |
| AI answers could credit one framework with another's rule | Source and figure checks on every claim |
| AI timeout differed between code, Compose and the example file | One value (120 s) and a test that compares all three |
| A client that stopped sending could hold a connection open | 30-second limit |
| NIST coverage was overstated; some PDPL and PCI records were missing or imprecise | 118 records, each saying how its reference was checked |
| M10-03 and M10-04 were described the wrong way round; bonus modules were marked complete | Traceability corrected |
| The report said 17 tests were added; Git shows 18 (157 to 175) | Test report corrected |

## Open

| Item | Status | Note |
|---|---|---|
| Complete framework texts (M08-01) | PARTIALLY IMPLEMENTED | Copyright and time; selected controls as summaries |
| Blue's live service sending incidents | Outside GRC | Contract tested with Blue's builder |
| AI answer quality on a larger question set | NOT IMPLEMENTED | Twelve questions were checked by hand, not a quality benchmark |
| Blue sends `xai_explanation` | Outside GRC | GRC accepts it; Blue's builder does not send it yet |
| Background ingestion, SSO, multi-tenancy | NOT IMPLEMENTED | Optional; left out on purpose |
| Legal confirmation of PDPL timing | Needs a lawyer | Records are flagged |
