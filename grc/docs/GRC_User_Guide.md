# GRC user guide

Open <http://127.0.0.1:8765/>. The left menu lists the 21 functions in six groups. The *Workspace* buttons above the
page narrow the menu to one role's work; they do not change permissions, which the server enforces from your token.

| Workspace | Sections shown |
|---|---|
| CISO | Executive overview, Risk register, CISO approvals, Treatment optimizer, Breach notification, After-action reviews, AI FinOps, Audit logs |
| Compliance officer | Compliance frameworks, Regulatory document upload, Cross-framework mapping, Gap analysis, Conflict review, Breach notification, AI governance, Audit logs |
| Risk analyst | Asset inventory, Risk register, Risk assessment, Threat modeling, BIA, Recovery planning, SLA auditing, Incident timeline, After-action reviews |
| Administrator / auditor | Executive overview, Asset inventory, AI governance, AI FinOps, Audit logs |

The header shows live service health (storage, LLM, authorization mode) and who you are signed in as.
In *open lab mode* (no users file) you can read everything and make ordinary changes without a token, but nobody can
approve risk acceptance, transfer, avoidance or policy exceptions. In *enforced mode* paste your token and press *Sign in*.

Every page shows *Loading…* while it fetches, a grey message when there is nothing yet, a green message after a
successful action and a red message with the server's reason when something fails. All numbers and charts come from
the API; nothing is pre-filled.

## Overview

**Executive overview.** Tiles: risks in the register, risks still open or only contained, highest residual score,
treatments waiting for CISO approval, running breach clocks, framework conflicts and tensions, budget used by the last
optimization, and whether all recovery objectives and plans are valid. Charts: residual risk heatmap (impact by residual
likelihood; hover a cell for the risk IDs), inherent vs residual score per risk, service health, budget utilization.

## Assets and risk

**Asset inventory.** The synthetic asset register with tier, level (1 = most critical), RTO + WRT against MTD, RPO,
owner and profile version. *Export CSV / JSON*.

**Risk register.** One row per verified finding: inherent and residual score, reduction %, status, likelihood basis and
the number of drifting controls. Exportable.

**Risk assessment.** Choose asset, exercise run and method (likelihood × impact, NIST SP 800-30, ISO 27005, OCTAVE
Allegro, CRAMM, MEHARI, EBIOS RM). The trend chart plots inherent (dashed) and residual risk after each finding,
incident and treatment. The breakdown shows baseline → inherent → residual and every parameter; *Raw JSON* shows the
method's weights. Adapted methods are labelled as adaptations.

**Threat modeling.** Paste a services graph (an example is pre-filled) and press *Analyze*. You get single points of
failure with business impact, critical dependencies and STRIDE suggestions. Each suggestion shows its provenance
(`rule based`, `deterministic graph analysis`, or `ai inferred` when an LLM is configured and *AI assistance* is on) and
stays *pending human review* until someone presses *Confirm*.

**Adding or updating an asset.** On *Asset inventory*, fill every field of *Add or update an asset* and press *Save
asset*. Problems are listed per field and nothing is saved until all are fixed. Saving needs the `manage_assets`
permission when roles are enforced.

## Compliance

**Compliance frameworks.** The seven pre-loaded frameworks with version, coverage and review status. *Controls* lists each
record's objective, required evidence and source reference. These are team-written summaries, not official texts.

**Regulatory document upload.** Choose a PDF (English; scanned pages use English OCR) or paste text, give it a title,
and press *Ingest and map*. The result shows each processing stage, warnings (for example possible prompt-injection text),
and every clause with its citation and mappings. Uploading the same file again reports a duplicate; uploading a new
file with the same title creates a new version and retires the old one from search. *Grounded question answering*
answers only from cited evidence; if the evidence is weak it says `insufficient_evidence`.

A scanned page that cannot be read with the configured OCR language is reported as unsupported. For a source document in
another supported language, each clause shows an unofficial English interpretation beside the original evidence.

**Cross-framework mapping.** Pick a mapping report, open a clause, and read each link: target control, classification
(equivalent, overlapping, partial, framework-specific), confidence, common and missing obligations, scope differences
and rationale.

**Gap analysis.** Coverage bars per framework from the organisational controls, and the list of requirements that are
satisfied for one framework but not another.

**Conflict review.** Each detected conflict shows its category (genuine conflict, regulatory tension, different scope,
partial overlap, different applicability, missing evidence), the explanation and both references. GRC never resolves a
conflict: choose a decision, write a rationale and press *Record decision*. Synthetic cases are labelled hypothetical.

## Treatment

**Treatment optimizer.** Edit the budget and options and press *Optimize*. You see spent, remaining, utilization,
total risk reduction, the selected options with ROI, and each rejected option with its reason. Every run is stored and
appears in the utilization history.

**CISO approvals.** Treatments waiting for a decision. Open one, write a rationale and press *Approve* or *Reject*
(signed in as a CISO or the asset's risk owner, and not as the requester). The history table shows who decided,
when, and whether the stored signature still verifies.

## Resilience

**Business impact analysis.** RTO, WRT, MTD, headroom and RPO for every asset. The form checks a proposed
configuration; RTO 90 + WRT 30 against MTD 60 is rejected with the exact excess.

**Recovery planning.** Stored plans with version and status, and a form to add a plan (cold, warm, hot, mirrored or
shared site). Plans that break the asset's MTD or RPO are refused. When an asset's objectives change, its plans are
re-checked and marked *invalid after asset change* if they no longer fit.

**SLA auditing.** Paste vendor SLA clauses, one per line. Each clause is marked enforceable or not, with the problems
found (vague wording, no figure, no penalty, unclear responsibility, no escalation).

**Incident timeline.** For the chosen asset and run: every event from finding to after-action review, the requirement →
control → policy → evidence chain, and the treatment decisions with signature status.

**Breach notification.** Live countdowns to the statutory deadline (GDPR Art. 33(1) 72 hours; Egypt PDPL 72 hours to
the PDPC). A clock starts only for a verified finding on a personal-data asset with a Blue detection. Nothing is sent
by GRC: *Approve notice* records the DPO's approval, *Record sent* records the time the notice went out, and
*Not reportable* closes the clock with a rationale.

**After-action reviews.** Summary, MTTD/MTTC/MTTR against targets, containment outcome, residual risk, lessons,
corrective actions with owners, proposed policy updates and root cause (or "unknown" when the evidence does not show it).
The review is a draft for human sign-off.

## AI

*AI governance* also shows whether a model is online and whether PDF extraction and OCR are available. *AI FinOps* shows
failed calls, tokens, cost kinds and limits.

**AI governance.** The AI register with model and version, deployment (local or external), autonomy, risk, whether it
may be deployed, prompt-injection controls and the main issue found.

**AI FinOps.** LLM calls, tokens this month, budget use, p95 latency, usage by operation and document, and the call
history. Token counts are labelled *measured* (reported by the provider) or *estimated*. Costs come only from
`grc/config/llm_pricing.json`; without a price a call is shown as *unpriced*. With no LLM configured, everything is zero.

## Audit

**Audit logs.** Every write with time, actor, whether the actor was authenticated, action, target and status. The header
says whether the hash chain is intact. Exportable as CSV or JSON.
