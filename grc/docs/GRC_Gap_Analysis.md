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
| P2 | M01-05 | Blue's builder did not send `xai_explanation` | Blue now sends it; `test_blue_explanation_is_stored_and_shown` checks the real builder |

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

## Corrected on 2026-12-26

Found by checking every CNC 419 requirement again, with a regulation the engine had never seen
(`examples/unseen_health_directive.pdf`).

| Feature | Problem | Fix |
|---|---|---|
| M01-06, E07-01 | One missing bracket stopped every dashboard page on `main` until pull request #59 | Fixed; the script's syntax is now tested |
| E03-01 | A rule that data must stay in one country was read as a retention rule, and its tension with data portability was missed | New `data_localization` obligation; the tension goes to the reviewer |
| E03-01 | "Patient records" were not treated as personal data, so a 10-year retention duty was not compared with erasure | Patient, health, customer and employee records count as personal data |
| M08-02 | "Erase when consent is withdrawn" was not recognised as an erasure duty | Added; "must not be erased" is not read as one |
| E03-01 | The conflict page showed only the number of an uploaded clause | It now quotes the clause |
| E06-01 | The quality gate failed every rule explanation from Blue, because it asked for model fields | Each kind is checked for the fields that apply to it |

## Closed in the final review of 2026-12-26

| Feature | Problem | Fix |
|---|---|---|
| M09-01, M08-03, E03-01 | "Personal data must not be stored in Egypt" was read as a duty to store it there, so a policy could say the opposite of the law | `obligations.py` keeps duty, prohibition, permission, condition, exception, place and period; mapping, policies and conflicts use them; unclear sentences go to a person |
| M09-01, M12-03 | Imprecise summaries of GDPR Art. 17, 20, 33 and 34 and of the PDPL notice rules | Corrected against the published GDPR text and, for the PDPL, unofficial translations; still marked for legal review |
| M01-04, M01-05, E04-01 | Findings and incidents were accepted without a token when sign-in was on | Service identities for Red and Blue with one permission each (ADR-006); development mode is visible |
| M01-01 | The team list could be used only by replacing the demo data | A selectable team inventory in its own database, a dry-run check and a refusal to mix them (ADR-007) |
| M01-01 | Two assets could share one address without notice | Refused inside one list; an address that a stored asset has gives a warning, and nothing is merged |
| E04-01 | A chain that was rebuilt or cut at the end could not be noticed | Verification against a hash saved outside GRC |
| E05-01 | The monthly budget line counted tokens of all months; local calls looked free | Corrected; the page lists the costs that are not included |
| E06-01 | "No data", "not applicable" and "pass" could be confused; only 12 questions had been asked | Separate states; 38 questions in six groups with a repeatable script |
| E07-01 | Treatment steps were missing, and derived times looked recorded | Added; every time names its origin |
| M01-05 | An incomplete explanation of a model alert looked complete | The missing fields are listed and the gate fails |
| M08-02 | A correct answer was dropped when the model wrote the exact reference instead of the evidence ID | The exact reference of one retrieved record is accepted |
| DEP | Setup worked only with AI and only for the demo list; GRC's model service could clash with Blue's | Options for no AI, team list, port and project name; one script for the standalone, team and platform setups |
| EVE-NG | `join-lab.sh` changed the network at once and had no way back | It checks by default, keeps a backup and has a rollback |

## Closed after pull request 60 was opened

| Feature | Problem | Fix |
|---|---|---|
| E04-01 | A refused request was answered before its audit entry was written, so the log could miss it for a moment | The entry is written first; a refusal stays a refusal if the log cannot be written |
| 6A | Names, test total and AI results in the report and canvas were missing or old | Updated; student IDs are only in the submitted copy |
| 6C | No automatic check ran the GRC tests on GitHub | `.github/workflows/grc.yml` |

## Open

| Item | Kind | Status | Who |
|---|---|---|---|
| Recorded video, 3 to 5 minutes | Mandatory (6B) | Text ready, not recorded | Alsafy Hamed Nagy |
| Live run with Red and Blue, 5 to 7 minutes | Mandatory (section 7) | Blue reports live cases in a GRC on Kareem's computer; no record has crossed the team network | All three |
| Confirm the seven-asset team list | Mandatory for the joint run | All records are proposals | Shaghaf, Kareem |
| Send the service tokens | Needed once sign-in is on in the joint run | Clients unchanged; a relay is ready | Shaghaf, Kareem |
| Business model canvas prices | Mandatory (canvas) | Proposals | The team |
| Complete framework texts (M08-01) | Mandatory, partial | Selected controls as summaries; copyright and time | – |
| Legal confirmation of the PDPL records | Accuracy | Records are flagged | A lawyer |
| Confidence for alerts that only a model raised | Quality (E06) | Blue sends a score and a threshold, no confidence; the gate records *fail* | Kareem |
| AI mistakes that pass the checks | Quality (E06) | Seen in the 38 questions, see `GRC_Test_Report.md`; answers stay pending review | A reviewer reads every answer |
| Encryption of the lab link | Security | Plain HTTP inside the lab; TLS would need a proxy | Optional |
| Windows, OPNsense, the IDS sensor and a restart of the EVE host | Verification | Not tested | Alsafy, Kareem |
| Background ingestion, embeddings, shared sign-in, multi-tenancy | Optional | Left out on purpose | – |
