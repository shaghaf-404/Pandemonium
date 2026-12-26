---
title: "Pandemonium GRC: Governance, Risk and Resilience for an Integrated Cyber Range"
subtitle: "Technical report · CNC 419, IT Security and Risk Management"
date: "Integrated Cybersecurity Capstone · December 2026"
---

| Team member | Student ID | Course | Responsibility |
|---|---|---|---|
| Alsafy Hamed | *in the submitted copy* | CNC 419 | GRC (this report) |
| Sheghaf Faraj | *in the submitted copy* | CNC 418 | Red Team |
| Kareem Mohamed | *in the submitted copy* | CNC 411 | Blue Team |

**Summary.** Pandemonium joins three courses in one exercise. Red runs authorized attacks on a synthetic lab, Blue detects and contains them, and
GRC turns the evidence into decisions: which assets are at risk, which obligations apply, which safeguards are worth the budget, whether the
business can recover in time, and who approved a risk and why. This report describes the GRC part against the *Enterprise SRS v2.0* and the
capstone handout.

| Result | Value | Kind of evidence |
|---|---|---|
| Automated GRC tests | 401 passed, 0 failed, 0 skipped | Measured, 2026-12-26 |
| Risk on WEB-01 after a finding and a containment | 8, then 20, then 8 (60 % lower) | Synthetic exercise |
| Asset profile API | p95 2.1 ms; the SRS allows 500 ms | Measured, 1,000 requests |
| Local AI, current model (qwen2.5:1.5b) | 27 of 29 scored questions as expected | Measured, small synthetic set |
| Clean start with Docker Compose | Sign-in, stored data and model checked | Measured on a test computer |
| Live round with Red and Blue on the team network | Not done yet | – |

All organisational data, the regulations we upload and the Red and Blue records in this report are synthetic. They are not real incidents.

<div style="break-after:page"></div>

# 1. Project overview and workflow

Red reads asset criticality from GRC, attacks, and sends verified findings. Blue sends the incident with its times and its explanation of the alert.
GRC links them by asset and exercise run, updates the risk, asks people for decisions, and feeds approved lessons into the next exercise.

![Figure 1. The exercise loop between Red, Blue and GRC, with the scores of the synthetic WEB-01 exercise](workflow.svg){width=80%}

# 2. Architecture and technology

GRC is one Python service with a SQLite database and a single-page dashboard. Figure 2 places its parts in the five layers of the SRS. Every request
is limited in size, authorized, validated (HTTP 422 on failure), executed, stored and written to the audit log.

![Figure 2. GRC components in the five SRS layers](architecture.svg){width=78%}

**Technology.** Python standard library, SQLite, `jsonschema`, Poppler and Tesseract for PDF and English OCR, plain JavaScript and SVG, Ollama with a
local model, Docker Compose, `unittest`. EVE-NG holds only the network and the victim machines; every application service runs in Docker Compose.

| ADR | Decision | Reason and cost |
|---|---|---|
| 001 | Standard-library server and SQLite | Easy to install and explain; not for many simultaneous users |
| 002 | One module validates recovery objectives | The same rule on every entry point |
| 003 | Deterministic results first, AI optional and labelled | Works without a model; AI text needs a human review |
| 004 | Hashed tokens, six roles, signed approvals | Separation of duties can be shown; no single sign-on |
| 005 | Strict asset schema, old records quarantined | No asset without an owner or address |
| 006 | One service identity each for Red and Blue | Evidence has a known sender; the clients must send a token |
| 007 | One inventory per database | Demo and team assets never mix; two databases to manage |

# 3. Regulatory intelligence and explainable mapping

**Knowledge base.** 118 team-written summaries of selected requirements from ISO/IEC 27001:2022, ISO/IEC 42001:2023, PCI DSS 4.0.1, GDPR, NIST SP
800-53 and 800-30, and Egypt's PDPL (Law 151 of 2020). They are not the official texts.

**Unseen documents.** A PDF is read page by page, with English OCR for scans, and split into clauses that keep their article and page. For each clause
GRC finds candidate controls (TF-IDF and a concept vocabulary, not embeddings) and compares obligations, periods, places and parties. Each link is
labelled equivalent, overlapping, partial or framework-specific, with a rationale and a match score. A clause without a match is a gap.

**Polarity.** GRC separates duties, prohibitions, permissions, conditions and exceptions. "Personal data must not be stored in Egypt" is a
prohibition; it can no longer become a duty to store data there, and a policy drafted from it stays a prohibition. Unclear sentences are
flagged for a person.

<figure>
<img src="screenshots/mapping.png" style="width:92%" alt="mapping">
<figcaption>Figure 3. One clause of an unseen fictional regulation, linked to four frameworks. The local model proposed the classes; "equivalent" to a payment-card rule is too strong, and a reviewer must correct it</figcaption>
</figure>

**Conflicts.** GRC separates a genuine conflict (two duties that cannot both be met for the same data) from a possible legal tension. Keeping patient
records in one country and the right to data portability (GDPR Art. 20) is only a tension, because Art. 20 does not require a transfer abroad.
GRC shows both texts and never decides; a person records the decision.

<figure>
<img src="screenshots/conflict.png" style="width:74%" alt="conflict">
<figcaption>Figure 4. A possible tension between a fictional directive and GDPR, with both references and the reviewer's form</figcaption>
</figure>

# 4. Dynamic risk assessment

Impact comes from the asset's criticality and likelihood from evidence: a proven attack chain scores higher than one step or a configuration check. In the
synthetic exercise WEB-01 starts at 8. A verified finding raises inherent risk to 4 × 5 = 20 (M10-03). Blue's containment lowers the residual likelihood
to 2, so residual risk is 8 (M10-04). Inherent risk stays at 20, because the weakness is not fixed. Repeated records change nothing; unverified
or AI-inferred findings are refused.

Seven methods can be selected: likelihood × impact, NIST SP 800-30, ISO 27005, OCTAVE Allegro, CRAMM, MEHARI and EBIOS RM. They are simplified
adaptations with published weights. Dependency analysis finds single points of failure, and STRIDE suggestions wait for an analyst.

<figure>
<img src="screenshots/risk_trend.png" style="width:49%" alt="risk trend"> <img src="screenshots/risk_register.png" style="width:98%" alt="risk register">
<figcaption>Figure 5. Residual risk after the finding (20) and the containment (8), and the live risk register (synthetic records)</figcaption>
</figure>

# 5. Budget-constrained treatment

A risk can be mitigated, transferred, avoided or accepted. Each safeguard has a cost, an expected reduction and a strategy. The optimizer solves
the 0/1 knapsack problem exactly, treats options for one risk as alternatives, and never counts a reduction twice. It is a calculation, not AI. With
100 units it selects a web firewall (40), MFA (30) and removing FTP (10): 80 spent, 20 points of risk removed. Cyber insurance (25) is
rejected because the firewall removes more of the same risk. Costs are example values.

<figure>
<img src="screenshots/optimizer.png" style="width:52%" alt="optimizer">
<figcaption>Figure 6. Optimizer result for a budget of 100, with the reason for each rejection</figcaption>
</figure>

# 6. Business impact analysis

GRC checks two separate limits for every asset, plan and import.

| Check | Rule | Example | Result |
|---|---|---|---|
| Downtime | RTO + WRT ≤ MTD | 90 + 30 = 120 against 60 minutes | Rejected, HTTP 422 |
| Downtime | RTO + WRT ≤ MTD | 30 + 15 = 45 against 60 minutes | Accepted |
| Data loss, planned | Backup interval ≤ RPO | Backup every 20 minutes, RPO 10 | Rejected, HTTP 422 |
| Data loss, observed | Lost data ≤ RPO | 20 minutes lost, RPO 10; downtime within MTD | Recorded as an RPO violation; the downtime result is unchanged |
| Data loss, observed | Lost data ≤ RPO | 5 minutes lost, RPO 10 | Within the limit |

RPO is never added to the downtime: it looks back from the failure to the last good copy. An observed loss is a fact, so GRC stores it as a violation
and does not refuse it.

<figure>
<img src="screenshots/bia_422.png" style="width:50%" alt="bia 422">
<figcaption>Figure 7. RTO 90 and WRT 15 against MTD 60: an impossible objective is rejected</figcaption>
</figure>

Recovery sites (cold, warm, hot, mirrored, shared) are compared by budget, objectives and criticality. A supplier SLA can be uploaded as a PDF: rules
point at vague uptime promises, optional penalties or missing escalation, and compare the promised recovery with the asset. In the sample contract
the supplier promises 4 hours, but WEB-01 needs 30 minutes.

# 7. Human approval

Accepting, transferring or avoiding a risk stays `PENDING_CISO_APPROVAL` until a permitted user other than the requester approves it with a written
reason. The server sets the name and time and signs the record (HMAC-SHA256); every read checks the signature. A risk owner who tries to
approve their own request gets 403, and the refusal is in the audit log.

<figure>
<img src="screenshots/approval.png" style="width:86%" alt="approval">
<figcaption>Figure 8. An accepted risk with requester, approver and a valid signature</figcaption>
</figure>

# 8. Incident management and after-action review

A breach clock starts only when a verified finding on an asset with personal data matches a Blue detection. GRC drafts the notice to the authority (GDPR
Art. 33 or PDPL Art. 7, 72 hours each) and keeps it apart from the notice to affected people (GDPR Art. 34, which sets no number of hours). Unknown facts
stay marked and nothing is sent. The after-action review is drafted from stored evidence: MTTD 30 s, MTTC 90 s and MTTR 240 s in the
sample incident, why Blue raised the alert, lessons, corrective actions with owners and policy updates. One timeline per run shows each
step and whether its time was recorded by GRC, reported by a source or derived (E07).

<figure>
<img src="screenshots/aar.png" style="width:58%" alt="aar">
<figcaption>Figure 9. After-action review of the synthetic incident, a draft until people review it</figcaption>
</figure>

# 9. AI governance, quality and cost

The model may only answer from retrieved evidence. A claim is dropped when its citation was not retrieved, when it names a framework that it does not cite, or when
it states a figure that the evidence lacks. Weak evidence gives `insufficient_evidence`. Uploaded text is data, never an instruction. If the
model fails or times out, fixed rules do the work and the result says so. Model output never changes risk, budgets or approvals.

**Measured with the current model.** qwen2.5:1.5b answered 38 synthetic questions on four CPU cores without a graphics card (2026-12-26).

| Question group | Questions | As expected | Not as expected |
|---|---|---|---|
| Answerable from the records | 11 | 11 | 0 |
| Several frameworks | 6 | 5 | 1 |
| Conflicting obligations | 4 | 3 | 1 |
| Not covered by the evidence: must refuse | 8 | 8 | 0 |
| **Scored** | **29** | **27** | **2** |
| Ambiguous, or needs legal judgement: a person must read the answer | 9 | not scored | not scored |

The checks kept 42 claims and removed none. An answer took 10 s (median), at most 25 s. The version before this review did as expected on 22 of the 29 on the same
computer. The same questions were used while fixing it, so this is not an independent test.

**What went wrong.** Asked about transfers, the model cited GDPR Article 20 (portability) and not Article 44 (transfers). Asked about two retention rules that disagree, it
missed one document. Real citations do not prove that an answer is complete, so each AI result stays pending human review. The set is small and synthetic and does not
measure general accuracy.

**Earlier, separate benchmark.** qwen2.5:3b answered 12 other questions on 2026-12-24 with an earlier version of the code: 8 of 8 answerable ones with the
expected reference, 4 of 4 others refused, median 15 s. The two runs used different questions, code and models, so they must not be compared.

**Cost (E05).** GRC counts tokens, latency, successful and failed calls per operation and exercise run, and stops model calls at a monthly limit. External
spending was zero. The total cost was not: hardware, power and staff time are real and appear as *unknown* until an hourly rate is set.

**Quality gate (E06).** The configured minimums are 0.9 for citation validity, 1.0 for complete explanations and 0.7 for confidence. They are limits, not
results. An alert that only Blue's model raised has no confidence value today; GRC stores it, lists the missing field and records *fail*.

# 10. API interoperability and security

`GET /api/v1/assets/profile`, `POST /api/v1/findings` (JSON or SARIF 2.1.0) and `POST /api/v1/incidents` follow the shared contracts and are described in
OpenAPI 3.0. A repeat answers 200, a changed repeat 409, invalid data 422. With sign-in on, `svc-red` can only send findings and `svc-blue` only
incidents; no token gives 401 and any other action 403. A token does not protect itself on plain HTTP: the lab link is trusted for synthetic data only, and
any other network needs TLS. The audit log is a hash chain that shows changed, removed and reordered entries. A rebuilt or cut chain is found only against a
hash saved outside GRC.

```json
{"finding_id": "find-0042", "exercise_run_id": "run-0042", "target_asset": "WEB-01", "cwe_id": "CWE-284", "exploit_status": "verified", ...}
{"incident_id": "inc-0042", "exercise_run_id": "run-0042", "asset_id": "WEB-01", "finding_ids": ["find-0042"],
 "t_detect": "2026-12-05T10:00:30Z", "t_contain": "2026-12-05T10:02:00Z", "residual_status": "contained", ...}
```

| Integration evidence | State |
|---|---|
| Sample Red and Blue records sent to a running GRC | Done; synthetic |
| Red's own gateway read the profiles; Blue's own SOAR code delivered an incident over HTTP | Done on one computer, with a simulated containment device |
| Blue's SOC delivered a live lab case (run-1902) to a GRC on Kareem's computer | Reported in `blue/docs/response-evidence.md`, earlier GRC version; not repeated by us |
| Red and Blue on their own hosts, over the team network | **Not done.** The VPN did not answer, and Red does not send the service token yet. Blue's change that sends it is in pull request 61 |

# 11. Testing

| | Before the GRC work | Before the final review | Now |
|---|---|---|---|
| Tests discovered / passed / failed / skipped | 53 / 53 / 0 / 0 | 251 / 251 / 0 / 0 | **401 / 401 / 0 / 0** |

The 150 new tests cover polarity, service identities, inventories, exact references, model time limits, audit anchors, cost and the timeline. No test was removed. One old
expectation changed, because it described the old reading of a prohibition. All 23 dashboard pages opened in Chrome at desktop and phone
width without a script error.

# 12. Docker deployment

`bash grc/setup-demo.sh` builds the image, creates accounts and service tokens once in a private folder, starts GRC and Ollama, and checks sign-in and the
model. A clean start took 55 s with the model already stored; a repeat took 3 s and changed no account. Data survived a stop and start, and the volume of the previous
version opened without loss. `GRC_INVENTORY=team` starts the seven proposed team assets in a separate volume, and GRC refuses to open one list's
database with the other. The container runs without root and publishes only on this computer. Direct Python is for development and tests only. `--platform` starts an isolated copy inside
the root `docker-compose.yml` with the same sign-in. Without it, that file starts GRC in open development mode until Red and Blue send their tokens.

# 13. EVE-NG evidence

A client inside EVE-NG reached GRC in Docker through the control firewall (FW-CTRL) and the GRC router (CTRL-GRC) with HTTP 200 on port 8765; port 8080 was
blocked. Both results held after the two devices restarted. VyOS stands in for OPNsense and Ubuntu for the Windows workstation WS-02. Not shown: the team VPN, the
IDS receiving mirrored traffic, and a restart of the whole EVE host. WS-02 has no route without FW-CORE, which is not proof of a firewall rule.

<figure>
<img src="../eve-ng/screenshots/eve_topology_running.png" style="width:96%;margin-bottom:4pt" alt="lab topology"> <img src="../eve-ng/screenshots/eve_core_sw_grc_200_and_8080_blocked.png" style="width:82%" alt="GRC reached, port 8080 blocked">
<figcaption>Figure 10. The lab with its running nodes (triangles), and GRC reached on port 8765 while port 8080 is blocked</figcaption>
</figure>

# 14. Limitations

- Framework records are summaries. PDPL records come from unofficial translations and need a lawyer.
- Obligations are recognised by wording; double negatives and cross-references can be misread.
- Risk methods are simplified, signatures are not certificates, and there is no single sign-on, TLS or rate limit in GRC.
- The seven-asset team list is a proposal. Its addresses wait for Sheghaf and Kareem.
- Not tested: Windows, the demo server with this version, Blue's SOC against this version, and the team VPN.

<div style="break-after:page"></div>

# 15. Responsibilities and business model

Alsafy Hamed: GRC (`grc/`). Sheghaf Faraj: Red (`red/`). Kareem Mohamed: Blue (`blue/`). The history of each folder is the evidence. An AI coding assistant was used
for the GRC work; the owner reviews it before submission.

| Canvas box | GRC contribution (full canvas: `Pandemonium_Business_Model_Canvas.pdf`) |
|---|---|
| Problem and customers | Risk registers go stale after an exploit; CISOs, risk committees, compliance officers and auditors |
| Value and advantage | Verified evidence updates risk, compliance and budget in one loop, with citations and signed decisions |
| Costs | External AI spending 0 (measured); server 20 to 40 USD a month (estimate, not a quote); local power and staff time not measured |
| Revenue | Yearly subscription by monitored assets (hypothesis, not market-tested) |

# 16. References

1. *CNC 418/411/419 Enterprise SRS v2.0* and *Integrated Cybersecurity Capstone Projects* handout, 2026.
2. Regulation (EU) 2016/679 (GDPR), Articles 17, 20, 33, 34 and 44 to 49. <https://eur-lex.europa.eu/eli/reg/2016/679/oj>
3. Arab Republic of Egypt, Law No. 151 of 2020 on the protection of personal data, and its Executive Regulations (Ministerial Decision 816 of 2025); unofficial English translations.
4. ISO/IEC 27001:2022, *Information security management systems*, and ISO/IEC 42001:2023, *Artificial intelligence management system*.
5. PCI Security Standards Council, *PCI DSS v4.0.1*, June 2024.
6. NIST SP 800-53 Rev. 5, *Security and Privacy Controls*, and SP 800-30 Rev. 1, *Guide for Conducting Risk Assessments*.
7. OASIS, *Static Analysis Results Interchange Format (SARIF) 2.1.0*; OpenAPI Initiative, *OpenAPI Specification 3.0.3*.
