# GRC user guide

Open <http://127.0.0.1:8765/>. The left menu has eight sections; tabs at the top of a section open its
pages (23 in all). *Workspace* in the header narrows the menu to one role's work. It does not change permissions, which the
server enforces from your token.

The header shows live service health (storage, LLM, authorization mode) and who you are signed in as.
In *open lab mode* (no users file, for development only) you can read everything and make ordinary changes without a token, but nobody can
approve risk acceptance, transfer, avoidance or policy exceptions. In *enforced mode*, which the Docker Compose demonstration uses, paste your token and press *Sign in*. In enforced mode the
Red and Blue platforms also need their own tokens before GRC accepts a finding or an incident
([service authentication](GRC_Service_Authentication.md)). These tokens belong to services; do not sign in with them.

Every page shows *Loading…* while it fetches, a grey message when there is nothing yet, a green message after a
successful action and a red message with the server's reason when something fails. All numbers and charts come from
the API. Only the threat-model and optimizer inputs start with an example, labelled synthetic.

## 1. Executive Overview

**Executive overview.** Tiles: risks in the register, risks still open or only contained, highest residual score,
treatments waiting for CISO approval, running breach clocks, framework conflicts and tensions, budget used by the last
optimization, and whether all recovery objectives and plans are valid. Charts: residual risk heatmap (impact by residual
likelihood; hover a cell for the risk IDs), inherent vs residual score per risk, service health, budget utilization.

## 2. Assets and Risk Management

**Asset inventory.** The synthetic asset register with tier, level (1 = most critical), RTO + WRT against MTD, RPO,
owner and profile version. *Export CSV / JSON*. The *Identity* column says whether an address is `confirmed` or only
`proposed`. *Executive Overview* names the inventory this database belongs to: the synthetic `demo` list or the `team` list.
One database holds one inventory; GRC refuses to start with the other one, so the two lists never mix.

**Risk register.** One row per verified finding: inherent and residual score, reduction %, status, likelihood basis and
the number of drifting controls. Exportable.

**Risk assessment.** Choose asset, exercise run and method (likelihood × impact, NIST SP 800-30, ISO 27005, OCTAVE
Allegro, CRAMM, MEHARI, EBIOS RM). The trend chart plots inherent (dashed) and residual risk after each finding,
incident and treatment. *Incident evidence* lists the Blue incidents behind the score with their explanation. The breakdown shows baseline → inherent → residual and every parameter; *Raw JSON* shows the
method's weights. Adapted methods are labelled as adaptations.

**Threat modeling.** Paste a services graph (an example is pre-filled) and press *Analyze*. You get single points of
failure with business impact, critical dependencies and STRIDE suggestions. Each suggestion shows its provenance
(`rule based`, `deterministic graph analysis`, or `ai inferred` when an LLM is configured and *AI assistance* is on) and
stays *pending human review* until someone presses *Confirm*. With AI on, each single point of failure also gets an explanation
to review.

**Adding or updating an asset.** On *Asset inventory*, fill every field of *Add or update an asset* and press *Save
asset*. Problems are listed per field and nothing is saved until all are fixed. Saving needs the `manage_assets`
permission when roles are enforced.

## 3. Compliance and Regulatory Intelligence

**Compliance frameworks.** The seven pre-loaded frameworks with version, coverage and review status. *Controls* lists each
record's objective, required evidence and source reference. Each record
also says how its reference was checked. These are team-written summaries, not official texts.

**Regulatory document upload.** Choose a PDF (English; scanned pages use English OCR) or paste text, give it a title,
and press *Ingest and map*. The result shows each processing stage, warnings (for example possible prompt-injection text),
and every clause with its citation, its mappings and how GRC read it: an obligation, a prohibition, a permission or a denied
permission, with any condition or exception. "Must not delete records" is read as a prohibition, not as a duty to delete.
Uploading the same file again reports a duplicate; uploading a new
file with the same title creates a new version and retires the old one from search. *Grounded question answering*
answers only from cited evidence; if the evidence is weak it says `insufficient_evidence`. While a model
works, the button shows the seconds; an unchanged question reuses the earlier answer and the page says so.

A scanned page that English OCR cannot read is reported as unsupported. Documents in other languages are refused.

**Cross-framework mapping.** Pick a mapping report, open a clause, and read each link: target control, classification
(equivalent, overlapping, partial, framework-specific), confidence, common and missing obligations, scope differences
and rationale.

**Gap analysis.** Coverage bars per framework from the organisational controls, and the list of requirements that are
satisfied for one framework but not another.

**Conflict review.** Each detected conflict shows its category (genuine conflict, regulatory tension, different scope,
partial overlap, different applicability, missing evidence), the explanation and both references. GRC never resolves a
conflict: choose a decision, write a rationale and press *Record decision*. Synthetic cases are labelled hypothetical.

**Policy drafts.** Pick a topic and press *Generate draft*: policy, standard and procedures, each statement with the controls it
implements. A policy can also be drafted from an uploaded regulation; prohibitions stay prohibitions and conditions are kept.
A CISO who did not create the draft approves it.

## 4. Risk Treatment and Approvals

**Treatment optimizer.** Edit the budget and options and press *Optimize*. You see spent, remaining, utilization,
total risk reduction, the selected options with ROI, and each rejected option with its reason. Every run is stored and
appears in the utilization history.

**CISO approvals.** *Request a risk decision* asks to accept, transfer or avoid a risk from the register. The table lists treatments
waiting for a decision. Open one, write a rationale and press *Approve* or *Reject*
(signed in as a CISO or the asset's risk owner, and not as the requester). The history table shows who decided,
when, and whether the stored signature still verifies.

## 5. Business Impact and Resilience

**Business impact analysis.** RTO, WRT, MTD, headroom and RPO for every asset. The form checks a proposed
configuration; RTO 90 + WRT 30 against MTD 60 is rejected with the exact excess.

**Recovery planning.** Stored plans with version and status, and a form to add a plan (cold, warm, hot, mirrored or
shared site). Plans that break the asset's MTD or RPO are refused. When an asset's objectives change, its plans are
re-checked and marked *invalid after asset change* if they no longer fit.

**SLA auditing.** Choose the asset that depends on the supplier, then upload the SLA as a PDF or paste its text and press
*Analyse SLA*. Try `grc/examples/vendor_sla.pdf`. Each issue opens to show the original clause with section and page, why it is
a problem, its severity and a suggested improvement. Below, the supplier's commitments are compared with the asset's RTO and
RPO. Record *confirmed*, *raised with supplier* or *dismissed* with a reason. The rules only point at wording; a person decides.

## 6. Incidents and After-Action Reviews

**Incident details.** For one Blue incident: times, containment, and Blue's explanation (rule or model, matched conditions,
confidence, main features, playbook and the reason for containment). If Blue sent none, the page says "Explanation not provided
by the source system." If Blue sent only part of it, the page lists the missing fields, and the quality gate for
explanations does not count it as complete. The explanation is for people to read; it never changes a score or approves anything.

**Incident timeline.** For the chosen asset and run: every event from finding to after-action review, the requirement →
control → policy → evidence chain, and the treatment decisions with signature status. Treatment steps appear when a treatment
exists. Each time is shown as recorded by GRC, reported by a source or derived. *Executive timeline* in the header opens
`/timeline`, one printable page per run with the risk before and after.

**Breach notification.** Live countdowns to the statutory deadline (GDPR Art. 33(1) 72 hours; Egypt PDPL Art. 7, 72 hours to
the PDPC). A clock starts only for a verified finding on a personal-data asset with a Blue detection. Nothing is sent
by GRC. Each clock has a draft notice; facts GRC does not know stay marked UNKNOWN. *Approve notice*, *Record as sent* and
*Not reportable* each need a rationale.

**After-action reviews.** Summary, MTTD/MTTC/MTTR against exercise targets, comparison with the times the supplier's SLA states for
that severity (or a note that it states none), why Blue detected it, containment outcome, residual risk, lessons,
corrective actions with owners, proposed policy updates and root cause (or "unknown" when the evidence does not show it).
The review is a draft for human sign-off.

## 7. AI Governance and FinOps

*AI governance* also shows whether a model is online and whether PDF extraction and OCR are available. *AI FinOps* shows
failed calls, tokens, cost kinds and limits.

**AI governance.** The AI register with model and version, deployment (local or external), autonomy, risk, whether it
may be deployed, prompt-injection controls and the main issue found.

**AI FinOps.** LLM calls, tokens this month, budget use, p95 latency, usage by operation and document, and the call
history. A local model has no invoice, but it still uses hardware, power and staff time; GRC lists what the figure does not
include. Token counts are labelled *measured* (reported by the provider) or *estimated*. Costs come only from
`grc/config/llm_pricing.json`; without a price a call is shown as *unpriced*. With no LLM configured, there are no calls to count.

## 8. Administration and Audit Logs

**Audit logs.** Every write with time, actor, whether the actor was authenticated, action, target and status. The header
says whether the hash chain is intact. Note the newest hash somewhere outside GRC, for example in the exercise log, and
check it later with `GET /api/v1/audit-log/verify?anchor=<hash>`: this also detects a chain that was rebuilt or cut short.
Exportable as CSV or JSON.
