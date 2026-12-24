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

## Open

| Item | Status | Note |
|---|---|---|
| Complete framework texts (M08-01) | PARTIALLY IMPLEMENTED | Copyright and time; selected controls as summaries |
| Build of the shipped Docker image | IMPLEMENTED BUT NOT VERIFIED | Debian package server not reachable from the build workspace |
| Blue's live service sending incidents | Outside GRC | Contract tested with Blue's builder |
| AI answer quality on a larger question set | NOT IMPLEMENTED | Seven real calls were recorded, not a quality benchmark |
| Background ingestion, SSO, multi-tenancy | NOT IMPLEMENTED | Optional; left out on purpose |
| Legal confirmation of PDPL timing | Needs a lawyer | Records are flagged |
