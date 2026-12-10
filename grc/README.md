# Pandemonium GRC

This local service implements the CNC 419 data exchange and governance demos. Red and Blue read a shared asset register. GRC receives their records, correlates evidence, and updates a risk report. The service binds to loopback and uses SQLite. Use the supplied synthetic records for the first walkthrough.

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

A treatment moves through `proposed → approved → applied | failed`, and an applied treatment can be `rolled_back`. GRC stores each status once with a server timestamp. The commands below demonstrate a local mitigation. Approving risk acceptance or a policy exception requires a configured reviewer.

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

The examples exchange JSON locally. Red can submit an exported finding through its GRC gateway. Sending Blue incidents from the Blue reporting workflow remains an integration task. Use the current draft contracts in [contracts](../contracts/README.md). Blue sends `asset_id` and optionally `mitre_techniques` per the repository schema. The PDF uses `target_asset` and `mitre_technique_id` in its interface table. GRC accepts either spelling for incidents. It converts the PDF names to the schema names before validation and rejects a record whose two asset names disagree. The asset profile defines `ip_or_url` as in the PDF; it stays optional until Blue's examples carry it. Keep loopback for the local demo. A shared deployment requires authenticated producer identities and protected transport before trusting submitted provenance.

A repeat submission of the same stored evidence returns HTTP 200. Reuse of the same record ID within a run with changed stored fields returns HTTP 409. Malformed input returns HTTP 400. Blue may arrive before Red. Its unresolved finding references appear in `unmatched_finding_ids` and resolve when matching evidence arrives for the same asset and run.

## 9. Recommend treatments under a budget

```bash
curl --fail-with-body -sS -H 'Content-Type: application/json' \
  --data-binary @grc/examples/treatment_options.json http://127.0.0.1:8765/api/v1/treatments/optimize
```

The example selects **B and C**, with a total cost of **100** and expected risk reduction of **13**. Use integer cost units and integer risk-reduction points. The endpoint compares combinations and prefers lower cost when two portfolios provide the same reduction. Options that share a `risk_id` are alternatives. Independent options are assumed to have additive benefits. The result is a recommendation. Submit a selected decision to the treatment endpoint for review. The local planner accepts at most 100 options and a budget up to 100,000 units.

## 10. Authorize a risk acceptance or policy exception

Create a local reviewer binding from a randomly generated bearer token. Run this command in a fresh shell from the repository root. Keep the generated token private and use the same shell to send the approval.

```bash
export GRC_REVIEWER_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
python3 -c 'import hashlib,json,os; print(json.dumps({"risk-owner-01": hashlib.sha256(os.environ["GRC_REVIEWER_TOKEN"].encode()).hexdigest()}))' > grc/var/reviewers.json
```

Restart GRC with `--reviewers grc/var/reviewers.json`. In that mode all treatment approvals require a configured bearer token and an `approval_reason`. Use a fresh treatment ID. For risk acceptance, set `decision` to `accept` and `action` to `none`. For a policy exception, include `"policy_exception": true` in the proposal and the approval. POST the proposal first. Then POST the same treatment with `status: approved`, `provenance: human_approved`, and a reason. Pass the token with `-H "Authorization: Bearer $GRC_REVIEWER_TOKEN"`. The server records the reviewer identity from the credential and timestamps the approval. For shared deployments, integrate organizational identity and authorization before exposing the service.

## 11. Review a regulatory document

The extraction endpoint accepts `{"source":"Document title","text":"Clause text"}` or `{"source":"Document title","pdf_base64":"..."}`. PDF extraction requires Poppler's `pdftotext` in PATH and a text-based PDF. Supply a `controls` array with `control_id` and `description` to retrieve candidate controls for each paragraph. Candidates include the matching terms and page references. A reviewer records the mapping rationale, policy and evidence references, and risk reference.

For example, upload a local PDF from Bash and save the extraction result:

```bash
python3 -c 'import base64,json,pathlib,sys; p=pathlib.Path(sys.argv[1]); print(json.dumps({"source":p.name,"pdf_base64":base64.b64encode(p.read_bytes()).decode()}))' path/to/document.pdf |
  curl --fail-with-body -sS -H 'Content-Type: application/json' --data-binary @- \
  http://127.0.0.1:8765/api/v1/compliance/extract
```

Use the extraction result as an entry in `documents` for the assessment request. Add reviewed links in `mappings`. For a retention conflict, annotate each affected clause with a scope, a minimum or maximum bound, and a number of days.

```bash
curl --fail-with-body -sS -H 'Content-Type: application/json' \
  --data-binary @grc/examples/compliance_review.json http://127.0.0.1:8765/api/v1/compliance/assess
```

The synthetic example shows a proposed mapping with evidence, gaps, and a 90-day minimum that conflicts with a 30-day maximum for the same records. A candidate is a retrieval result. Coverage comes from the supplied human-readable rationale and evidence, and the report is marked for review. Save request and response files locally to preserve the assessment. The demo does not bundle licensed standards or use a hosted model.

## 12. Compare risk, recovery, and incident review

```bash
curl --fail-with-body -sS 'http://127.0.0.1:8765/api/v1/risk?asset_id=WEB-01&exercise_run_id=run-0042&method=qualitative'
curl --fail-with-body -sS 'http://127.0.0.1:8765/api/v1/after-action?asset_id=WEB-01&exercise_run_id=run-0042'
curl --fail-with-body -sS -H 'Content-Type: application/json' \
  --data-binary @grc/examples/recovery_options.json http://127.0.0.1:8765/api/v1/recovery
```

The default risk method remains the original demo product. The qualitative method uses a local likelihood and impact matrix inspired by NIST SP 800-30. The after-action endpoint builds a draft from stored Blue evidence, response KPIs and available timestamps. The recovery example recommends the **warm** site because it meets RTO, MTD and RPO within budget.

## 13. Review dependencies, SLAs, and notification deadlines

```bash
curl --fail-with-body -sS -H 'Content-Type: application/json' \
  --data-binary @grc/examples/threat_model.json http://127.0.0.1:8765/api/v1/threat-model
curl --fail-with-body -sS -H 'Content-Type: application/json' \
  --data-binary @grc/examples/continuity_review.json http://127.0.0.1:8765/api/v1/continuity
```

The threat report shows which services depend on each asset and links analyst-supplied STRIDE scenarios to evidence. Model required dependencies in `depends_on`. The continuity report flags missing or insufficient measurable SLA terms and computes draft deadlines from the supplied awareness time, approved reporting window, rule reference and CSIRT owner. Verify the applicable reporting window before using the draft. These endpoints are local calculations and send no notifications.

## Remaining capstone work

- Add an approved framework corpus, persistent mapping reviews, and a model-backed mapping pipeline with citations and reviewer evaluation. The current document workflow extracts text, retrieves candidate controls, and evaluates structured links.
- Add policy hierarchy and an AI governance register. Extend the dependency and continuity drafts with persisted reviews and CSIRT follow-through. Complete live Blue delivery, shared deployment authentication, and the integrated demo.
