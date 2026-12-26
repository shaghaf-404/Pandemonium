# Handoff to Blue: incidents, explanations and the service token

For Kareem. No Blue file was changed. This page says what GRC accepts today, what Blue can improve, and what to test together.

## 1. Service token (needed for the joint run)

GRC with sign-in now answers 401 to `POST /api/v1/incidents` without the `svc-blue` token. `GrcClient._request` in
`blue/pandemonium_blue/interop/grc.py` sends no `Authorization` header, and 401 is not in `RETRY_STATUSES`, so such an incident goes to
`var/grc/rejected.jsonl` and is **not** sent again by itself. Choose one:

- **Preferred, Blue's change.** Read the token from a private setting, for example `PANDEMONIUM_GRC_TOKEN`, and add
  `"Authorization": f"Bearer {token}"` to the headers when it is set. Without the setting nothing changes. Please also consider keeping 401 and 403
  in the outbox, because they are configuration problems and not bad records.
- **No change in Blue.** Run `grc/tools/evidence_relay.py` next to Blue and set `PANDEMONIUM_GRC_URL=http://127.0.0.1:8770`
  ([instructions](../GRC_Service_Authentication.md#compatibility-plan)). The relay answers 503 when GRC is down, so Blue's queue keeps working.

GRC hands over the token privately. `svc-blue` can send incidents and nothing else.

## 2. Explanations (`xai_explanation`)

The field stays optional and every valid incident is stored, with or without it. GRC never changes a risk score because of it and never fills in a
missing value. An incomplete explanation is marked "incomplete explanation" with the names of the missing fields, and the quality gate records *fail*.

| Field | Rule or correlation | Honeytoken (`deception`) | Model (`ml`) |
|---|---|---|---|
| `summary`, `kind`, `detector`, `evidence`, `provenance` | Needed for a complete explanation | Needed | Needed |
| `rule_title` | Needed | Optional | Needed (the name of the model alert) |
| `matched` | Needed for `rule`, optional for `correlation` | Optional | Optional |
| `score`, `threshold`, `top_features` | Optional | Optional | Needed |
| `confidence` | Optional | Optional | **Needed; Blue does not send it today** |
| `playbook`, `containment_rationale`, `model` | Optional | Optional | Optional |

"Needed" is about completeness. No field is needed for the incident to be accepted, but a field with a wrong type is refused with 422.

**What Blue sends today.** `xai_explanation()` in `soar/report.py` sends no `confidence`. Results in GRC:

- An incident raised by a rule: complete, gate *pass*.
- A rule together with a model score: complete as a rule, shown as incomplete for the model part (`missing_model_fields: ["confidence"]`), gate *pass* for the rule.
- An incident raised only by a model: incomplete, gate *fail*, incident stored, risk updated as usual.

**Suggested change.** Send `confidence` as `low`, `medium`, `high` or a number from 0 to 1, but only if Blue has a real basis for it. An anomaly score is not
automatically a probability. If there is none, leave the field out: GRC then shows it as missing, which is the honest result.

```json
{"kind": "ml", "summary": "Request rate far above the baseline.", "detector": "iforest", "rule_title": "HTTP rate anomaly",
 "model": "iforest-web-3", "score": 0.91, "threshold": 0.80, "confidence": "medium",
 "top_features": [{"feature": "requests_per_min", "value": 240, "shap": 0.42}], "evidence": ["det-118"], "provenance": "verified"}
```

## 3. Asset list

`blue/configs/assets/lab-assets.json` and GRC's proposed team list agree on the seven identities, host names, zones and addresses. They differ in
recovery times and data classes: GRC's values for WEB-01 and DC-01 come from its own examples. Please confirm the addresses and identities in
[Team-asset-draft.md](../Team-asset-draft.md). GRC publishes unconfirmed records with `"confirmation": "proposed"`; extra fields do not break the contract.

## 4. Joint test

1. GRC runs with the team inventory and sign-in: `GRC_INVENTORY=team bash grc/setup-demo.sh`.
2. Blue reads the profiles (`pandemonium-blue grc assets --check`) and sees seven assets.
3. Red's finding for the same `exercise_run_id` is in GRC. Blue finishes one real case.
4. Expected: Blue shows *delivered* (201), GRC shows `svc-blue` in the audit log and lower residual risk on that asset.
5. Send it again: *duplicate* (200). Stop GRC, finish a case, start GRC: the queue delivers it.

**State.** Blue's own record shows that run-1902 reached a GRC on Kareem's computer by itself (`blue/docs/response-evidence.md`). That was an earlier GRC version, which
accepted evidence without a token. **Not done yet:** the same with this version and the `svc-blue` token, and between two computers.
