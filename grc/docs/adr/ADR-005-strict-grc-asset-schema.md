# ADR-005: Strict GRC asset schema, shared contract unchanged, legacy records quarantined

- Status: accepted
- Date: 2026-12-24
- Context files: `grc/assets.py`, `grc/schemas/asset_profile.strict.schema.json`, `grc/server.py`, `grc/tools/migrate_assets.py`

## Context

A second review showed that GRC accepted incomplete asset profiles. The SRS makes owner, host name, address, criticality,
recovery objectives and applicable standards mandatory. The shared contract in `contracts/` is used by Red and Blue,
names the address `ip` and does not require an owner; Blue's tests validate examples against it.

## Decision

- GRC validates against its own stricter schema, in one module (`assets.py`), on every path: create, update, import,
  start-up file, stored versions, publication and the dashboard form (which posts to the same API). Failures are HTTP 422
  with one entry per field, and a rejected update stores nothing.
- The shared contract is not changed. Every profile GRC publishes also satisfies it (tested).
- Legacy data is never completed by guessing. The only automatic mapping is `ip` to `ip_or_url`, for file and stored data.
- A stored asset that is still incomplete is **quarantined**: kept, not published, counted in `/api/v1/health`,
  answered with 409 when requested by ID, and completed with `tools/migrate_assets.py` using values an operator confirms.
- An invalid start-up asset file stops the server.

## Consequences

A client that posted partial profiles now receives 422. Red and Blue readers are unaffected. An existing database with
incomplete assets shows fewer published assets until the migration tool is run. Aligning the shared contract with the
stricter rules needs agreement from all three subsystem owners and is left open.
