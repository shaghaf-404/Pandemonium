# GRC answers to the SRS design questions

SRS section 4 asks each team to settle these points. This page gives the GRC side. DEP-02, OQ-02 and OQ-03 belong to Blue and Red.

## Assumptions

| ID | Assumption | How GRC meets it |
|---|---|---|
| A-01 | Synthetic data only | Every shipped asset, supplier, budget and regulation is fictional; remote model endpoints are refused by default |
| A-02 | Isolated lab | The port is published on loopback; in EVE-NG only port 8765 passes the control firewall (`eve-ng/README.md`) |
| A-03 | A model is never the authority | Scores, BIA rules, the optimizer and approvals are plain code; model text waits for a person (ADR-003) |
| A-04 | Standalone and integrated modes | `grc/examples/` holds mock Red and Blue records; the same endpoints accept the live ones |

## DEP-01: contracts and time format

- Findings use `red/schemas/finding.schema.json`; incidents and assets use `contracts/schemas/`. GRC's OpenAPI 3.0 file is generated
  from the server, and a test fails when the two differ.
- Times are ISO 8601 in UTC, for example `2026-12-05T10:00:30Z`. A time without a zone, or events out of order, get 422.
- The handout's names `target_asset` and `mitre_technique_id` are accepted for incidents and stored under the contract's names.
- GRC recalculates MTTD, MTTC and MTTR from the times and refuses figures that do not agree.
- `contracts/README.md` still calls the schemas a draft. All three leads must approve them to freeze them.

## OQ-01: local or external models, and the token budget

GRC uses a local model for every task: answers with citations, mapping suggestions, STRIDE suggestions, procedures and the review
summary. No task needs an external service, so no document leaves the lab. Without a model, rules and retrieval do the work.
`GRC_LLM_MONTHLY_TOKEN_BUDGET` and `GRC_LLM_MONTHLY_COST_LIMIT` stop calls at the limit, unchanged requests are reused, and one
document gets at most 90 seconds. Twelve questions to qwen2.5:3b used 4,211 input and 984 output tokens.

## OQ-04: how a conflict reaches the reviewer

The *Conflict review* page shows both obligations next to each other, each with its framework or document, article, page and
text or summary, and a sentence that says why they collide. GRC proposes no winner. The reviewer picks a decision, for example *escalated to
legal*, and must write a reason; both are stored with name and time in the audit log. Two examples:

| Sources | Clash |
|---|---|
| PCI DSS 10.5.1 (keep audit logs 12 months) and GDPR Art. 17 / PDPL Art. 2 (erase on request) | Logs may hold personal data |
| Fictional health directive Art. 7 (data stays in the country) and GDPR Art. 20 (portability) | The recipient may be abroad |

Try the second one: upload `grc/examples/unseen_health_directive.pdf`.
