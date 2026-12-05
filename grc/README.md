# Pandemonium GRC

This local service implements the first CNC 419 milestone from the capstone handout, Project C §4. Red and Blue read a shared asset register. GRC receives their records, correlates evidence, and updates a risk report. The service binds to loopback and uses SQLite. Use the supplied synthetic records for the first walkthrough.

## 1. Start GRC

From the repository root, with Python 3.10 or newer:

```bash
python3 -m venv grc/.venv
grc/.venv/bin/python -m pip install -r grc/requirements.txt
mkdir -p grc/var
grc/.venv/bin/python grc/server.py --db grc/var/demo.sqlite3
```

Leave this terminal running. Run the commands below in a second terminal from the repository root. To repeat the demo from an empty database, stop the server and restart it with a fresh database path.

## 2. Publish the asset profile

```bash
curl --fail-with-body -sS 'http://127.0.0.1:8765/api/v1/assets/profile?asset_id=WEB-01'
```

Check that the response includes the asset ID, address, criticality, MTD, RPO, and applicable standards. Remove the query parameter to list all assets. Replace the example inventory by passing `--assets path/to/assets.json` at startup. Agree on the inventory with both teams before using it with their exports. Red and Blue should use this profile as shared business context.

## 3. Send a Red finding export

```bash
curl --fail-with-body -sS -H 'Content-Type: application/json' \
  --data-binary @grc/examples/finding.json http://127.0.0.1:8765/api/v1/findings

curl --fail-with-body -sS 'http://127.0.0.1:8765/api/v1/risk?asset_id=WEB-01&exercise_run_id=run-0042'
```

The example asset starts at a baseline of **8**. After the verified finding, its finding-level inherent and residual scores are both **16**. GRC validates the Red finding contract and retains governance metadata, including every step of a multi-step `chain` (sorted by `order`; duplicate orders are rejected). It drops `verified_poc` so no executable exploit is stored. Keep underlying evidence with the producing team and use the finding ID and chain step `evidence` IDs to trace it.

## 4. Send a Blue incident export

```bash
curl --fail-with-body -sS -H 'Content-Type: application/json' \
  --data-binary @grc/examples/incident.json http://127.0.0.1:8765/api/v1/incidents

curl --fail-with-body -sS 'http://127.0.0.1:8765/api/v1/risk?asset_id=WEB-01&exercise_run_id=run-0042'
```

Check that inherent risk remains **16**, residual risk falls to **8**, and the report links the finding, incident and Blue evidence IDs. The sample timeline yields MTTD **30 s**, MTTC **90 s**, and MTTR **240 s**. Capture this before-and-after result for the demo and use the timeline and evidence IDs as inputs to the after-action review.

The demo scoring model multiplies impact by likelihood. Criticality maps to impact from 1 to 5. Baseline likelihood is 2, a verified finding uses 4 for inherent risk, and consistent verified containment uses 2 for residual risk. Treat these values as team assumptions to review. A detection alone, an AI-inferred incident, or conflicting verified containment reports leaves residual risk at the finding level.

## 5. Verify the two BIA limits

```bash
curl --fail-with-body -sS -H 'Content-Type: application/json' \
  -d '{"asset_id":"WEB-01","observed_data_loss_minutes":8}' \
  http://127.0.0.1:8765/api/v1/bia
```

The recovery plan takes 30 + 15 = **45 minutes**, within the 60-minute MTD. The observed loss window is **8 minutes**, within the 10-minute RPO. Repeat with **12 minutes** of data loss to demonstrate that the RPO can fail independently while the downtime check still passes. For the final demo, measure the loss window from the failure time back to the recovered data point.

## 6. Record a treatment decision

A treatment moves through `proposed → approved → applied | failed`, and an applied treatment can be `rolled_back`. GRC stores each status once, so the listing is the audit trail.

```bash
# AI proposes (provenance ai_inferred is allowed for a proposal)
curl --fail-with-body -sS -H 'Content-Type: application/json' \
  --data-binary @grc/examples/treatment.json http://127.0.0.1:8765/api/v1/treatments

# A human risk owner approves: only provenance human_approved is accepted
sed 's/"ai_inferred"/"human_approved"/; s/"proposed"/"approved"/' grc/examples/treatment.json |
  curl --fail-with-body -sS -H 'Content-Type: application/json' --data-binary @- \
  http://127.0.0.1:8765/api/v1/treatments

curl --fail-with-body -sS 'http://127.0.0.1:8765/api/v1/treatments?exercise_run_id=run-0042'
```

The guardrails are as follows:

- An `ai_inferred` record cannot approve a treatment.
- A treatment cannot skip approval.
- `accept` and `transfer` decisions must use `action: none`.
- Blue's `applied` report needs `applied_at` and `verification`.
- The run, asset, decision, action, parameters and risk ID cannot change after the proposal.
- Resending an identical status returns HTTP 200.
- An invalid transition returns HTTP 409.

## 7. Run the tests

```bash
grc/.venv/bin/python -m unittest discover -s grc/tests -v
```

The suite starts the API on a free loopback port with a temporary database. It covers these cases:

- the asset profile fields;
- chain storage;
- duplicate and conflicting resubmission;
- out-of-order evidence;
- Blue's field-name aliases;
- timestamp ordering;
- the risk change before and after containment;
- the treatment lifecycle guardrails;
- the two independent BIA limits.

## 8. Connect the team exports

| Owner | Change to make | Acceptance check |
|---|---|---|
| GRC | Publish the shared inventory through `GET /api/v1/assets/profile`. Agree with both teams on a unique ID for each exercise, such as `run-0042`. | Both teams see the same criticality and resilience targets. |
| Red | Have the reporting component submit one exported finding object to `POST /api/v1/findings`. Use the shared `exercise_run_id` and the inventory `asset_id` as the finding’s `target_asset`. | GRC returns HTTP 201 for a new finding. The risk report lists verified findings. |
| Blue | Have the incident reporting component submit one object to `POST /api/v1/incidents`. Use the same run and asset ID. Fill `finding_ids` when evidence supports the match and include evidence event IDs, UTC timestamps, provenance, and residual status. | The report traces the incident to the finding and shows the response KPIs. |
| GRC and Blue | For the treatment milestone, have a risk owner review the proposal and use the shared treatment schema to exchange the decision and Blue’s verified outcome. | The final demo can trace the proposal, decision, approval and verification to the same run. |

The working demo exchanges JSON locally. Live producer adapters and the treatment workflow are milestones below. Use the current draft contracts in [contracts](../contracts/README.md). Blue sends `asset_id` and optionally `mitre_techniques` per the repository schema. The PDF uses `target_asset` and `mitre_technique_id` in its interface table. GRC accepts either spelling for incidents. It converts the PDF names to the schema names before validation and rejects a record whose two asset names disagree. The asset profile defines `ip_or_url` as in the PDF; it stays optional until Blue's examples carry it. Keep loopback for the local demo. A shared deployment requires authenticated producer identities and protected transport before trusting submitted provenance.

A repeat submission of the same stored evidence returns HTTP 200. Reuse of the same record ID within a run with changed stored fields returns HTTP 409. Malformed input returns HTTP 400. Blue may arrive before Red. Its unresolved finding references appear in `unmatched_finding_ids` and resolve when matching evidence arrives for the same asset and run.

## 9. Complete the remaining CNC 419 milestones

The PDF supplies the acceptance criteria. The following order lets the team demonstrate each capability independently before combining them.

| Milestone | What to build | What to show for grading |
|---|---|---|
| Standard ingestion and mapping, pp. 11–12 | Use permitted sources for ISO 27001, ISO 42001, PCI DSS, GDPR, NIST SP 800 and Egypt PDPL. Build upload, extraction and retrieval with document, page and clause citations. Store many-to-many links between requirements, controls, internal policy, evidence and risk. Have reviewers accept or correct proposed mappings. | Upload an unseen document. Show equivalent, overlapping, partial and framework-specific links with rationale, a gap report, and a conflict assigned for review. Use synthetic conflict examples until legal interpretation is reviewed. |
| Policy and AI governance, p. 11 | Generate linked drafts for executive policy, standards and procedures. Keep an AI model register covering data minimization, model risk, privilege boundaries and reviewers. | Trace a proposed policy change back to the requirement and show the reviewer’s decision. |
| ISRM and threat modeling, p. 12 | Move the current demo formula behind a selectable scoring interface. Add an explicitly documented adaptation of a named methodology. Model asset dependencies, single points of failure, STRIDE categories and compliance drift. | Compare scoring methods on the same finding and explain which evidence changed residual risk and why. |
| Treatment and approval, p. 12 | The treatment exchange, status history and human-approval rule are in place (section 6). Still to build: costs and expected risk reduction for mitigate, transfer, avoid and accept options; portfolio selection under a strict budget; and the named risk owner on each decision. | Demonstrate that the total stays under budget, that acceptance requires an authorized human, and that applied, failed and rolled-back outcomes are auditable. |
| Resilience and post-incident governance, pp. 12–13 | Keep the two BIA checks. Add recovery site comparisons, SLA review, CSIRT responsibilities, notification tracking and generated after-action reviews grounded in evidence. | Show both BIA limits independently, then use the Blue timeline to explain an improvement with an owner and due date. |
| Final integration and submission, pp. 13–16 | Wire the reporting adapters, add a dashboard and reproducible packaging, and run the complete approved workflow. Prepare the report, repository instructions and 3–5 minute narrated demo. | Show the asset profile, unseen-document mapping, risk change, treatment under budget, human approval, both BIA limits and the after-action review. Include duplicate, delayed, malformed and conflicting evidence cases. |

Suggested ownership follows the existing project split. GRC owns scoring, governance and the risk register. Red owns finding exports. Blue owns incident exports and defensive outcome verification. All three leads review shared schema changes.
