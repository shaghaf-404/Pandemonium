# ADR-007: One asset inventory per database

- Status: accepted; the team list itself waits for the owners' confirmation
- Date: 2026-12-26
- Context files: `grc/assets.py`, `grc/storage.py`, `grc/compose.team.yml`, `grc/tools/check_inventory.py`

## Context

The demo inventory (six assets) and the proposed team inventory (seven) overlap: WEB-01 and DC-01 have different addresses, and LNX-01 and APP-01 share
one. Loading one list into the other's database would attach old risks to the wrong computer.

## Decision

- `GRC_ASSET_INVENTORY` or `--inventory` selects `demo` or `team`. The first start writes the name into the database, and a later start with another name
  stops without a change. An older database without a name counts as `demo`.
- Docker keeps the team records in their own volume.
- Records that an owner has not confirmed carry `confirmation: proposed`. An administrator sets `confirmed` through the normal asset update.
- Uncertain identities are reported by a dry run and never merged. A host name or address may belong to one asset only.

## Consequences

Switching needs a restart and has its own users and tokens. Risk history does not move between inventories.
