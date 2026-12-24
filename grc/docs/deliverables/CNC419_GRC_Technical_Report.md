---
title: "Pandemonium GRC: Governance, Risk and Resilience for an Integrated Cyber Range"
subtitle: "CNC 419 technical report"
date: "December 2026"
---

| Member | Student ID | Course and part |
|---|---|---|
| Alsafy Hamed | To be added by the team | CNC 419, GRC (this report) |
| Shaghaf | To be added by the team | CNC 418, Red |
| Kareem | To be added by the team | CNC 411, Blue |

*Full official names and student IDs must be completed by the team before submission.*

# 1. Project overview

Pandemonium is one platform built by three courses. Red (CNC 418) runs authorized attack chains against a synthetic lab.
Blue (CNC 411) detects and contains them. GRC (CNC 419) turns the evidence from both into decisions: which assets are at
risk, which obligations apply and where they conflict, which safeguards are worth the budget, whether the business can
recover in time, and who approved a risk and why. The baseline is the *Enterprise SRS v2.0* and the capstone handout.
All organisational data is synthetic.

![Figure 1. The exercise loop between Red, Blue and GRC. Scores are from the synthetic WEB-01 exercise](workflow.svg){width=88%}

Red reads asset criticality from GRC, attacks, and sends verified findings. Blue sends the incident with its timeline.
GRC links them by asset and exercise run, updates the risk, and feeds approved lessons into the next exercise. An incident may also
carry Blue's explanation of the alert (M01-05): the rule or model, matched evidence, confidence and the reason for containment. GRC
shows it as received and never uses it in a score or approval. If it is missing, GRC says so and does not write one.

# 2. Architecture

GRC is one Python service with a SQLite database and a single-page dashboard. Figure 2 places its parts in the five layers
that the SRS requires.

![Figure 2. GRC components in the five SRS layers](architecture.svg){width=88%}

A request is size-limited, validated (HTTP 422 on failure), authorized, executed, stored and written to the audit log before
the answer is sent. Internal errors return a reference number, never a stack trace.

**Technologies.** Python standard library, SQLite, `jsonschema` (the only runtime package), Poppler and Tesseract for PDF
and English OCR, plain JavaScript and SVG, Ollama as the optional local model server, Docker Compose, `unittest`, Playwright.

**Architecture decisions**

| ADR | Decision | Reason and cost |
|---|---|---|
| 001 | Standard-library server and SQLite | Easy to install and explain; not meant for many simultaneous users |
| 002 | One module validates recovery objectives | The same rule on every entry point; historical violations stay recordable |
| 003 | Deterministic results first, AI optional and labelled | Works without a model; AI text needs a human review |
| 004 | Hashed tokens, six roles, signed approvals | Separation of duties can be proven; no single sign-on |

# 3. AI and retrieval-augmented generation

Every result carries its origin: *verified* evidence, *deterministic* or *rule-based* calculation, *AI-inferred* text, or
*human-approved* decision. Only verified evidence changes risk, and only a person changes the state of a treatment, policy
or notice.

**Ingestion.** A PDF is checked, read page by page, and sent to English OCR where a page has no text. Clauses keep their
article and page. Files are versioned and duplicates detected. Documents in other languages are refused. Egypt's PDPL is
covered by English summaries that need legal verification.

**Answers.** Retrieval (TF-IDF and a concept vocabulary) finds evidence first. If the evidence is weak, the answer is
`insufficient_evidence` and no model is called. Otherwise the model must return claims with citations, and a claim is dropped
when its citation is invalid, when it names a framework it does not cite, or when it states a figure that the evidence lacks. Uploaded text is treated as data; no endpoint acts on model output.

**Measured with a real model.** qwen2.5:3b (4-bit) ran in Ollama on four CPU cores with synthetic data.

| Task | Time | Result |
|---|---|---|
| 8 questions the records can answer | 7 to 19 s, median 15 s | 8 of 8 with the expected fact and reference; 17 claims shown, 2 dropped |
| 4 questions they cannot answer | under 0.1 s | 4 of 4 refused without calling the model |
| STRIDE threats and single points of failure | 49 s | 4 threats and 2 explanations accepted for review |
| After-action summary, 3 runs | 11 to 13 s | Figures agree with the records |
| Scanned regulation, 12 clauses | 91 s | 5 clauses by AI, one timeout, rules did the rest |

Reading the 17 claims against their sources found 15 fully supported, one with a citation that does not state it and one with an
extra irrelevant citation. Earlier runs were worse: some answers credited ISO 27001 with a NIST rule, and one summary gave the downtime
limit as the measured downtime. The present checks come from those errors. Twelve questions do not measure general accuracy.

If a model fails, GRC tries a fallback model and then its rules. An unchanged request reuses the earlier answer and is labelled as
reused. Tokens, latency and estimated cost are recorded per call, with optional monthly limits.

# 4. Regulatory mapping

The knowledge base holds 118 team-written summaries of selected requirements from ISO/IEC 27001:2022, ISO/IEC 42001:2023,
PCI DSS 4.0.1, GDPR, NIST SP 800-53, NIST SP 800-30 and Egypt's PDPL (Law 151 of 2020). For each clause of an unseen
document, the engine compares obligations, deadlines, scope and parties with the candidate controls. It labels each link
equivalent, overlapping, partial or framework-specific, with the common and missing obligations and a confidence.
Reviewers accept or reject each link. Gap analysis also lists controls that satisfy one framework but not another.

<figure>
<img src="screenshots/upload_english.png" style="width:36%" alt="upload english"> <img src="screenshots/mapping.png" style="width:63%" alt="mapping">
<figcaption>Figure 3. Left: an unseen English regulation uploaded as PDF. Right: a clause mapped to several frameworks, with reasons</figcaption>
</figure>

Conflicts are sorted into six categories, for example a retention minimum against a deletion duty. GRC shows both
references and never resolves a conflict itself.

<figure>
<img src="screenshots/conflict.png" style="width:66%" alt="conflict">
<figcaption>Figure 4. A flagged conflict between synthetic documents, with the references and the reviewer's decision</figcaption>
</figure>

# 5. Risk assessment

Impact comes from asset criticality and likelihood from evidence: a proven attack chain scores higher than a single step or
a configuration check. Verified containment lowers the residual likelihood. In the synthetic exercise WEB-01 goes from 20 to
8, a 60 % reduction. A verified Red finding raises inherent risk (M10-03); a Blue
incident recalculates residual risk (M10-04). Repeated records do not move the score, and unverified or AI-inferred findings are rejected.

Seven methods can be selected: likelihood × impact, NIST SP 800-30, ISO 27005, OCTAVE Allegro, CRAMM, MEHARI and EBIOS RM.
They are simplified adaptations with published weights. Dependency analysis finds single points of failure, and STRIDE
suggestions wait for an analyst's confirmation.

<figure>
<img src="screenshots/risk_trend.png" style="width:62%" alt="risk trend"> <img src="screenshots/risk_register.png" style="width:88%" alt="risk register"> <img src="screenshots/incident.png" style="width:62%" alt="incident">
<figcaption>Figure 5. Risk after Red's finding and Blue's containment; the live risk register; the incident with Blue's explanation (synthetic)</figcaption>
</figure>

# 6. Budget optimization

Each safeguard has a cost, an expected risk reduction and a strategy. The optimizer solves the 0/1 knapsack problem exactly.
Options for the same risk are alternatives, and a reduction cannot exceed the risk's score, so no benefit is counted twice.
With 100 units it selects a web firewall (40), MFA (30) and decommissioning FTP (10), and explains why insurance (25) loses.

<figure>
<img src="screenshots/optimizer.png" style="width:58%" alt="optimizer">
<figcaption>Figure 6. Optimizer result for a budget of 100</figcaption>
</figure>

# 7. Business impact and supplier SLAs

A recovery plan must satisfy RTO + WRT ≤ MTD, and the RPO is checked separately against the backup interval. An early
version accepted RTO 90 + WRT 30 against MTD 60. The rule now applies when an asset or plan is created, updated, imported or
loaded at start-up, and a violation returns HTTP 422. Recovery sites (cold, warm, hot, mirrored, shared) are compared by
budget, objectives and criticality.

<figure>
<img src="screenshots/bia_422.png" style="width:52%" alt="bia 422">
<figcaption>Figure 7. An impossible recovery objective is rejected</figcaption>
</figure>

A supplier SLA can be uploaded as a PDF or pasted as text. It uses the same ingestion as regulations. Fixed rules look for vague
uptime promises, missing percentages, unclear or contradictory recovery limits, optional penalties, unnamed responsibilities,
missing escalation, open incident deadlines and missing measurement conditions. The promised recovery is compared with the
asset. Each issue shows the clause, page, reason, severity and improvement, and waits for a reviewer.

<figure>
<img src="screenshots/sla_audit.png" style="width:66%" alt="sla audit">
<figcaption>Figure 8. A synthetic hosting SLA with 11 issues. The supplier promises 4 hours but WEB-01 needs 30 minutes</figcaption>
</figure>

# 8. Human approval, breach notice and after-action review

Accepting, transferring or avoiding a risk stays `PENDING_CISO_APPROVAL` until a permitted user, who is not the requester,
approves it with a written reason. The server sets the name and time and signs the record (HMAC-SHA256); every read checks the
signature. All writes go to a hash-chained audit log.

<figure>
<img src="screenshots/approval.png" style="width:80%" alt="approval">
<figcaption>Figure 9. An accepted risk with requester, approver and a valid signature</figcaption>
</figure>

A breach clock starts only when a verified finding on an asset with personal data matches a Blue detection. GRC prepares a
draft for GDPR Art. 33 or the Egyptian PDPL (72 hours each), leaves unknown facts marked, and sends nothing. The after-action
review is built from the stored evidence: timeline, detection and containment times, root cause or "unknown", lessons,
corrective actions with owners and policy updates. Times are compared with exercise targets and, separately, with what the audited
supplier contract states for that severity; if it states nothing, GRC says so.

<figure>
<img src="screenshots/breach.png" style="width:52%" alt="breach"> <img src="screenshots/aar.png" style="width:47%" alt="aar">
<figcaption>Figure 10. Left: draft breach notice awaiting approval. Right: after-action review</figcaption>
</figure>

# 9. Integration

`GET /api/v1/assets/profile`, `POST /api/v1/findings` (JSON or SARIF 2.1.0) and `POST /api/v1/incidents` follow the shared
contracts. Repeats answer 200, changed repeats 409, invalid data 422; an incident may arrive before its finding. All 54
operations are described in OpenAPI 3.0. Red's unchanged gateway read six profiles from the running service. The full
lifecycle is tested with Blue's incident builder, which is a simulation; Blue's live service was not connected and its builder does not send
the explanation yet. A shortened incident payload:

```json
{"incident_id": "inc-0042", "exercise_run_id": "run-0042", "asset_id": "WEB-01", "finding_ids": ["find-0042"],
 "t_detect": "2026-12-05T10:00:30Z", "t_contain": "2026-12-05T10:02:00Z", "residual_status": "contained",
 "xai_explanation": {"kind": "correlation", "summary": "One session read 40 object IDs in 30 seconds.", "confidence": "high"}}
```

# 10. Testing

| Run | Tests | Passed | Failed | Skipped |
|---|---|---|---|---|
| Before the GRC work | 53 | 53 | 0 | 0 |
| Before the final cleanup | 157 | 157 | 0 | 0 |
| After the cleanup | 175 | 175 | 0 | 0 |
| Final | 199 | 199 | 0 | 0 |

A browser run covered uploads, reviews, approvals and error messages on all 23 pages with no script error. The asset profile
API answered 1,000 requests with a p95 of 2.1 ms and a maximum of 4.2 ms; the limit is 500 ms.

# 11. Deployment

`docker compose -f grc/docker-compose.yml up --build`, then open `http://127.0.0.1:8765/`. Without Docker:
`pip install -r grc/requirements.txt` and `python grc/server.py --db grc/var/grc.sqlite3`. The container runs as a non-root
user, publishes only on this computer and keeps data in a volume. A model is enabled by naming it in `grc/.env`; remote
models are refused by default.

The shipped image was built and started with this Compose file. The container became healthy, accepted an incident with an
explanation, an SLA PDF and a scanned regulation, kept its data after a restart and a re-creation, and answered a question through the local
model. `python grc/tools/demo.py serve` starts a separate demonstration database, so a rehearsal never touches real data.

# 12. Limitations

- Framework records are summaries of selected controls, not full texts. PDPL timing needs a lawyer.
- One small model was tried on twelve questions and a few tasks; this is not a general quality measurement.
- The SLA audit reads wording with rules and can miss unusual phrasing. PDF tables and two columns are untested.
- Risk methods are simplified. Signatures are not PKI, and there is no single sign-on.
- Windows and Blue's live service were not tested. Shared sign-in and a live Red against Blue round need the other two parts.

# 13. Business model canvas, GRC contribution

The one-page canvas for the whole platform is a separate file, `Pandemonium_Business_Model_Canvas.pdf`.

| Box | Content |
|---|---|
| Problem | Risk registers go stale after an exploit; overlapping rules are compared by hand |
| Customers | CISO and risk committee (buyers); compliance officers, analysts, auditors (users) |
| Value | Verified evidence updates risk, compliance and budget, with signed decisions |
| Advantage | A closed loop with Red and Blue; citations for every compliance claim |
| Metrics | *Measured:* 60 % residual reduction in the exercise; p95 2.1 ms; about 650 tokens per answered question |
| Costs | *Measured:* no external AI spend. *Estimates, not quotes:* small server 20 to 40 USD a month; the SRS estimates 0.30 USD of AI per document |
| Revenue | *Hypothesis:* yearly subscription by monitored assets; not market-tested |
| Trust | Synthetic data, local model, human approval, audit log |

# 14. Contributions

| Member | Part | Evidence |
|---|---|---|
| Alsafy Hamed | GRC | History of `grc/` |
| Shaghaf | Red | History of `red/` |
| Kareem | Blue | History of `blue/` |

An AI coding assistant was used for the GRC work; the owner reviews it before submission.
