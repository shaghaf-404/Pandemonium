# ADR-002: One validation module for recovery objectives (RTO + WRT ≤ MTD)

- Status: accepted
- Date: 2026-12-23
- Context files: `grc/recovery.py`, `grc/server.py`, `grc/governance.py`, `grc/tests/test_bia.py`

## Context

An independent test posted an asset with RTO 90, WRT 30, MTD 60. GRC stored it (HTTP 200) and only later reported
`downtime_within_mtd: false`. The check existed in the BIA report, not at the places where data enters: asset creation,
update, import, start-up loading and recovery plans.

At the same time, GRC must still record what actually happened in an incident, even when real downtime exceeded MTD.

## Decision

Create `recovery.py` with three functions and call it from every entry point:

- `validate_objectives(profile)`: required, numeric, non-negative values and RTO + WRT ≤ MTD. RPO is checked on its own.
- `validate_plan(profile, plan)`: a recovery plan's recovery time plus WRT against MTD, and its data loss against RPO.
- `evaluate(profile, proposed, observed...)`: the BIA report. Observed downtime or data loss beyond the limits is
  reported as evidence (`evidence_violations`), never rejected.

Invalid proposals raise `RecoveryValidationError`, which the server turns into HTTP 422 with a list of structured
violations (`constraint`, `field`, `message`, and `excess_minutes` where it applies). Imports are all-or-nothing. An invalid asset file stops start-up
with exit code 2. When an asset's objectives change, stored plans are re-checked and marked `invalid_after_asset_change`.

## Consequences

- One place to read and test the rule; 13 tests cover the ten required cases plus import, start-up and stale plans.
- Existing stored data that violates the rule is not silently restored (`test_invalid_stored_version_is_not_restored`).
- Clients that used to send invalid profiles now get 422. This is the intended behaviour change.
