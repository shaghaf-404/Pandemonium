# GRC limitations

Known limits of the GRC subsystem on `feature/grc-srs-completion`, stated plainly so nobody over-claims in the report
or the defense.

## Not verified in the build environment

| Item | Why | What to do |
|---|---|---|
| Docker image build and `docker compose up` | The Docker daemon started, but pulling `python:3.12-slim` from Docker Hub was refused by the network policy. `docker compose config` passes. | Run `docker compose -f grc/docker-compose.yml up --build` on a normal machine; open `/api/v1/health` and `/api/v1/diagnostics` |
| A real LLM | Ollama's model registry was blocked and no model was installed. AI paths were tested with a local fake model | Install Ollama, pull a model, check `/api/v1/ai/status?probe=1`, run the demo's AI steps, record latency and FinOps figures |
| OpenAPI validation with an external validator | None was run | Run any OpenAPI 3.0 validator on `grc/docs/openapi.yaml` |
| Blue's live pipeline posting to GRC | Tested with Blue's incident builder and synthetic data, not with a running Blue service | Blue posts to `/api/v1/incidents` using the shared schema |
| Windows run | All runs were on Linux | Run the test suite on the team laptops |

## Content

- **Framework records are educational summaries**, written by the team in their own words, for selected controls only.
  They are not the official texts of ISO/IEC 27001, ISO/IEC 42001, PCI DSS, NIST SP 800-53, NIST SP 800-30 or GDPR,
  which are copyrighted (ISO, PCI SSC) or long. Each record has a `source_reference` and `review_status`.
- **Egypt PDPL records are marked `needs_legal_verification`.** The notification rule implemented is: notify the
  PDPC within 72 hours of becoming aware of a breach (Law 151/2020 Art. 7; Executive Regulations Art. 5, Ministerial
  Decision No. 816 of 2025). Data subjects are to be notified within 3 working days; sources differ on whether that
  period runs from the notification to the PDPC or from the breach. GRC counts it from the PDPC notification and shows
  this note. A lawyer must confirm before real use.
- **GDPR**: Art. 33(1) 72 hours to the supervisory authority, from EUR-Lex. Art. 34 (data subjects, "without undue
  delay") has no fixed hour count and GRC does not invent one.
- **Conflict examples are synthetic.** Where no verified legal conflict exists, the case is labelled hypothetical
  and `verified_legal_conflict` is `false`. GRC never resolves a conflict on its own.
- **Risk methods are simplified educational adaptations** of ISO 27005, NIST SP 800-30, OCTAVE Allegro, CRAMM, MEHARI
  and EBIOS RM, with documented scales. They are not certified implementations.

## Engineering

- **Document ingestion is synchronous.** A large PDF is processed inside the request (page by page, within the
  configured limits). There is no background queue or progress polling; the response reports the stages afterwards.
- **Retrieval is lexical** (TF-IDF plus a concept vocabulary), not embedding-based. Arabic retrieval relies on the
  Arabic concept phrases in `standards_engine.py`.
- **Arabic extraction** takes word order from `pdftotext` and spelling from `pypdf`, then normalizes digits, spacing and
  number words; the original text is kept beside the normalized text. It is tested with pypdf 6.17.0 and 6.21.4 on
  synthetic layouts. Tables, two-column pages and footnotes have not been tested.
- **Arabic questions** get weak retrieval: free-text matching is still built around English tokens and a small concept list.
- **Obligation extraction is rule-based** and covers retention, notification, deletion and access-request periods;
  other wordings can be missed, so mappings stay pending human review.
- **Single points of failure** are explained by graph analysis and rules, not written by an LLM.
- **Asset records** that predate the strict schema are quarantined until an operator completes them (ADR-005).
- **Prompt-injection detection is pattern-based** (English and Arabic). The real protection is that model output
  cannot trigger actions and is validated against evidence.
- **Signatures are HMAC-SHA256 keyed by the approver's token digest.** They prove which configured user approved and
  detect tampering, but they are not PKI signatures and there is no identity provider, SSO or multi-tenancy.
- **Token rotation** requires regenerating the users file and restarting the server.
- **SQLite** serialises writes; fine for one exercise at a time, not for many concurrent users.
- **Cost figures are estimates** from configured prices. Local models are priced at 0 (hardware and power not modelled).
- **The dashboard** is a single HTML file without a build step; it was tested in Chromium only.
- **Benchmark** numbers come from a cloud workspace on loopback; a student laptop will differ.
