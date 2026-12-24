# GRC limitations

## Not verified here

| Item | What was done instead | What to do |
|---|---|---|
| Building the shipped Docker image | The same steps were built on Ubuntu 24.04 and run through the shipped Compose file: healthy, data kept after restart, model reachable. The shipped `python:3.12-slim` base was pulled, but its Debian package server was not reachable | Run `docker compose -f grc/docker-compose.yml up --build` once on a team laptop |
| Windows | All runs were on Linux | Run the test suite on Windows |
| Blue's live service posting to GRC | Tested with Blue's own incident builder | Run both services together |
| External OpenAPI validator | Structural tests only | Open `docs/openapi.yaml` in any OpenAPI 3.0 validator |
| Browsers | Chromium only | Check the browser used for the demo |

## Content

- **Framework records are team-written summaries of selected controls** (111 records), not the official texts of ISO/IEC
  27001, ISO/IEC 42001, PCI DSS, GDPR or NIST. Each has a source reference and review status.
- **Egypt PDPL records need legal verification.** GRC counts 72 hours to the PDPC from awareness (Law 151/2020 Art. 7;
  Executive Regulations Art. 5, Ministerial Decision 816/2025). Sources differ on when the three working days for data
  subjects start; GRC counts them from the PDPC notification and says so.
- **GDPR Art. 34** has no fixed hour count and GRC does not invent one.
- **Risk methods are simplified educational adaptations**, not certified implementations.
- **Conflicts are potential issues** for a reviewer. Synthetic cases are labelled hypothetical.
- **The SLA audit reads wording with fixed rules.** It can miss unusual phrasing or flag a clause that is explained
  elsewhere, does not calculate business hours, and is not legal advice.

## AI

- One small local model (qwen2.5:3b) was run on CPU: 7 calls, 11 to 80 seconds each. This shows the paths work; it is not
  a measure of quality. Threat modelling took 80 seconds, so set `GRC_LLM_TIMEOUT_SEC` to 180 on a machine without a GPU.
- The model makes mistakes that pass automatic checks: it once called two services critical when one was. Every AI result
  therefore stays pending human review and never changes risk, budget or approvals.
- Retrieval uses TF-IDF and a concept vocabulary, not embeddings. Prompt-injection detection is pattern-based; the real
  protection is that model output cannot trigger an action.

## Engineering

- Documents are processed inside the request; there is no queue. Tables and two-column pages are untested.
- Only English documents are accepted. The check recognises other scripts, not other Latin-script languages.
- Approval signatures are HMAC-based, not PKI. There is no SSO. New tokens need a restart.
- SQLite suits one exercise at a time, not many simultaneous users.
- Costs are estimates from configured prices. Local inference cost is unknown until a rate is configured.
