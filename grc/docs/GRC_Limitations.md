# GRC limitations

## Not verified here

| Item | What was done instead | What to do |
|---|---|---|
| Windows | All runs were on Linux | Run the test suite on Windows |
| Blue's running SOC posting to this version | Blue reports a live case in an earlier GRC version on Kareem's computer (`blue/docs/response-evidence.md`, run-1902). Here, Blue's SOAR code delivered a synthetic case on one computer | Repeat it with service tokens, between the team's hosts |
| GRC reached over the team VPN | GRC answered through the lab firewall inside EVE-NG on one host (`eve-ng/README.md`) | Test with Blue's host online |
| Red findings on AI-01 and APP-01 in the default setup | The default demo inventory holds six assets and WEB-01 is the only one Red's lab attacks; a finding on an unknown asset gets 422. The team inventory accepts them | The team confirms the draft (`Team-asset-draft.md`), then uses it in the joint round |
| Red and Blue sending the service tokens | Blue's client sends its token (pull request 61). Red's does not; Red's own `pandemo` was tested through the relay on one computer (`GRC_Test_Report.md`) | Red adds the header or runs the relay (`handoff/`) |
| `join-lab.sh` in its new form on the real Docker machine | Tests with stand-ins for `ip`, `netplan` and `docker` | Run it with `--check` first, with a console window open |
| OPNsense as the control firewall | VyOS stood in for it | Repeat with the OPNsense image |
| External OpenAPI validator | Structural tests only | Open `docs/openapi.yaml` in any OpenAPI 3.0 validator |
| Browsers | Chromium only | Check the browser used for the demo |

## Content

- **Framework records are team-written summaries of selected controls** (118 records), not the official texts of ISO/IEC
  27001, ISO/IEC 42001, PCI DSS, GDPR or NIST. Each has a source reference and says how it
  was checked: NIST against the OSCAL catalogue, GDPR against the published text or a secondary source, PCI DSS and PDPL against secondary
  sources, ISO not re-checked because the standards are sold. This is teaching material, not a legal database.
- **Egypt PDPL records need legal verification.** GRC counts 72 hours to the PDPC from awareness (Law 151/2020 Art. 7), and three
  working days for data subjects from the PDPC notification (Executive Regulations Art. 5, Ministerial Decision 816/2025). It relied on
  unofficial translations and law-firm notes. These also disagree by a day on when the grace period ended (31 October or
  1 November 2026).
- **GDPR Art. 34** has no fixed hour count and GRC does not invent one.
- **Risk methods are simplified educational adaptations**, not certified implementations.
- **Conflicts are potential issues** for a reviewer. Synthetic cases are labelled hypothetical.
- **After-action targets** are exercise defaults unless the reviewer enters others. Supplier times appear only if the SLA states them for
  that severity.
- **The SLA audit reads wording with fixed rules.** It can miss unusual phrasing or flag a clause that is explained
  elsewhere, does not calculate business hours, and is not legal advice.

## AI

- Two small models were tried on CPU at different times and on different question sets: qwen2.5:3b (12 questions) and qwen2.5:1.5b
  (38 questions, `GRC_Test_Report.md`). The results cannot be compared with each other and do not measure general accuracy.
- An uploaded document gets 30 seconds of processor time for the rules and conflict checks (`GRC_ANALYSIS_CPU_SEC`). Every pair of duties is compared, so a document with
  thousands of duties must be sent in parts.
- An uploaded document gets 90 seconds of AI time (`GRC_LLM_DOCUMENT_SEC`). Later clauses use rules and the report says how many.
- The model makes mistakes. Checks remove claims without valid citations, claims that name a framework they do not cite, unknown figures and a
  wrong downtime. They cannot catch every wrong sentence, so AI results stay pending human review and never change risk, budget or approvals.
- A question that names a framework is answered from that framework only. To include an uploaded document, name it in the question or choose it.
- Exact matching covers the catalogue, which holds selected provisions: 10 records have checked key points, the others one summary. For a control that is
  not stored, or a detail that a summary does not state, GRC says so and gives no answer. ISO text is licensed and is not reproduced.
- For a broad topic question ("compare GDPR and ISO 27001 on protecting data") the ranking can still pick a neighbouring article, for example GDPR Art. 5
  instead of Art. 32. Naming the article avoids this.
- One request at a time goes to a local model. Others wait up to `GRC_LLM_TIMEOUT_SEC` and then use rules.
- Retrieval uses TF-IDF and a concept vocabulary, not embeddings. Prompt-injection detection is pattern-based; the real
  protection is that model output cannot trigger an action.

- The XAI quality gate checks a rule, correlation or honeytoken only for the fields that apply to it. A model explanation needs a score,
  a threshold, top features and a confidence. Blue sends no confidence, so an incident raised only by a model is still recorded as *fail*;
  it is stored and shown, and risk is not affected.
- Duties, prohibitions, conditions and exceptions are recognised by wording. Double negatives, pronouns that point to another article and
  cross-references can be misread; unclear sentences are marked for review. A person must read the clause.

## Engineering

- Findings and incidents need a service token when sign-in is on. The link is plain HTTP, so a token can be captured on the lab network. There is
  no TLS, no request signature and no rate limit (`GRC_Service_Authentication.md`). The root `docker-compose.yml` still starts GRC in development mode.
- The audit log finds changed, deleted and reordered entries. A cut at the end is found only with a head hash saved outside GRC, and a person with
  full access to the server can replace the whole log and the program.
- Documents are processed inside the request; there is no queue. Tables and two-column pages are untested.
- Only English documents are accepted. The check recognises other scripts, not other Latin-script languages.
- Approval signatures are HMAC-based, not PKI. There is no SSO. New tokens need a restart.
- SQLite suits one exercise at a time, not many simultaneous users.
- Costs are estimates from configured prices. Local inference cost is unknown until a rate is configured.
