# Orchestrator

Runs one round of the game and ties every record in it together.

## Responsibilities

1. Open a round by issuing a fresh `exercise_run_id` (format in [`contracts/`](../../contracts/)).
2. Ask GRC to publish the current asset profiles for the round.
3. Start Red against the allowlisted lab targets.
4. Collect Blue's detections, containment actions and metrics.
5. Pass Blue's results to GRC, then hand GRC's treatment back to Blue's SOAR to apply.
6. Close the round and record its start and end times.

## Event bus

The orchestrator hosts the shared bus (Redis Streams, with a REST fallback). Topic names are defined in [`contracts/README.md`](../../contracts/README.md).

## Status

Not started. Ownership is still open; agree it as a team before Phase 1.
