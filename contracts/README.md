# Contracts

The shared schemas and IDs that let Red, Blue and GRC act as one platform. Each system may use its own internal models, but anything that crosses a boundary must validate against a schema here.

> **Status: DRAFT.** Blue proposed these in Phase 0. They become binding once Red (Shaghaf) and GRC (Alsafy) approve the pull request that adds them. Change a field only through a PR that all three leads review.

## Schemas

| File | Producer | Consumers | Carries |
|------|----------|-----------|---------|
| [`schemas/common.schema.json`](schemas/common.schema.json) | all | all | `exercise_run_id`, provenance tag, timestamps, MITRE technique id |
| [`schemas/asset_profile.schema.json`](schemas/asset_profile.schema.json) | GRC | Red, Blue | `asset_id`, criticality, RTO/MTD, applicable standards |
| [`../red/schemas/finding.schema.json`](../red/schemas/finding.schema.json) | Red | Blue, GRC | verified finding and its attack chain (owned by Red) |
| [`schemas/incident.schema.json`](schemas/incident.schema.json) | Blue | GRC | detection and containment result, MTTD/MTTC/MTTR, control effectiveness |
| [`schemas/treatment.schema.json`](schemas/treatment.schema.json) | GRC | Blue | a risk treatment to apply as a config change, and its confirmation |
| [`schemas/red_step.schema.json`](schemas/red_step.schema.json) | Red | Blue | one executed step: run, finding, source, target, `t_start`/`t_end` (Blue's ground truth for labels and MTTD) |
| [`schemas/run_window.schema.json`](schemas/run_window.schema.json) | orchestrator | Blue | when a round was open (`run.control`), the last-resort run-id join |

## Shared IDs

| Field | Format | Set by | Example |
|-------|--------|--------|---------|
| `exercise_run_id` | `run-` + 4 or more digits | orchestrator | `run-0042` |
| `finding_id` | Red's id, unique per run | Red | `find-1a2b3c4d` |
| `asset_id` | upper-case host name from the lab IP plan | GRC | `WEB-01` |
| `incident_id` | `inc-` + hex | Blue | `inc-5e6f7a8b` |
| `treatment_id` | `trt-` + hex | GRC | `trt-9c0d1e2f` |

## Provenance

Every record that crosses a boundary carries `provenance`, one of:

- `ai_inferred`: produced by an AI component and not yet checked.
- `verified`: checked by code (for example Red's verifier, or Blue's containment verification).
- `human_approved`: a person accepted it.

No AI output may trigger a containment action or a risk acceptance while it is `ai_inferred`.

## Timestamps

UTC, ISO 8601 with a `Z` or `+00:00` offset, taken from NTP-synced lab clocks (JUMP-01). MTTD is `t_detect - t_attack_start`, MTTC is `t_contain - t_detect`, MTTR is `t_recover - t_contain`.

## Bus topics

The orchestrator hosts a Redis Streams bus, with REST as the fallback (see the root README for endpoints).

| Topic | Producer | Payload |
|-------|----------|---------|
| `run.control` | orchestrator | round opened or closed, with `exercise_run_id` |
| `grc.assets` | GRC | `asset_profile` |
| `red.findings` | Red | `finding` |
| `blue.events` | Blue | normalized Blue events (internal, for replay) |
| `blue.detections` | Blue | detections with their explanations |
| `blue.containment` | Blue | containment actions and their verification |
| `blue.metrics` | Blue | `incident` (per-run results for GRC) |
| `grc.treatments` | GRC | `treatment` |
| `blue.treatment_status` | Blue | `treatment` with `status` set to applied or failed |

## Open questions for Red and GRC

1. Red: can each finding's chain step carry `t_start` and `t_end`? Blue uses them as ground truth for labeling and as the start of the MTTD clock. Blue drafted `red_step.schema.json` for a per-step log (JSON Lines, one step per line); Blue's labeler also reads `t_start`/`t_end` straight from a finding's `chain` if Red prefers that.
2. Red: can HTTP traffic carry an `X-Exercise-Run-Id` header so Blue can join events to a run?
3. GRC: are the criticality tiers `low`, `medium`, `high`, `critical` right?
4. GRC: which treatment types should SOAR support first?
