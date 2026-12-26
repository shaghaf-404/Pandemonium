# GRC limitations

## Not verified here

| Item | What was done instead | What to do |
|---|---|---|
| Windows | All runs were on Linux | Run the test suite on Windows |
| Blue's live service posting to GRC | Tested with Blue's own incident builder | Run both services together |
| Real explanations from Blue | Blue's builder does not send `xai_explanation` yet, so GRC shows "not provided"; tested with synthetic ones | Blue adds the optional field |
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

- One small local model (qwen2.5:3b) was tried on CPU: 12 questions and a few other tasks (`GRC_Test_Report.md`). This is not a measure
  of general accuracy. Answers took 7 to 19 seconds and threat modelling 49 seconds.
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

## Engineering

- Documents are processed inside the request; there is no queue. Tables and two-column pages are untested.
- Only English documents are accepted. The check recognises other scripts, not other Latin-script languages.
- Approval signatures are HMAC-based, not PKI. There is no SSO. New tokens need a restart.
- SQLite suits one exercise at a time, not many simultaneous users.
- Costs are estimates from configured prices. Local inference cost is unknown until a rate is configured.
