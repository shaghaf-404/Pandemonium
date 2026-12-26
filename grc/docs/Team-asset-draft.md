# Team asset inventory review (M01-01 and M01-02)

Seven proposed records for the joint lab, in `grc/examples/assets.team-draft.json`. GRC can serve them, but every record is marked
`"confirmation": "proposed"` until its owner confirms it. The default stays the six-asset demo inventory, in its own database.

## Source and decisions

The topology defines the zones. Blue's configs/assets/lab-assets.json is a placeholder.
It supplies the names, zones and proposed addresses. For WEB-01 and DC-01 the existing
GRC examples take precedence for business impact, standards and data classification.
For the other five profiles, the Blue draft supplies provisional recovery times and
criticality. Owners are synthetic roles. The internal classification for both
workstations and the jump host is a proposal. Standards are illustrative tags.
The team must confirm these assumptions before publication.

## Review before any import

- Confirm all seven identities and addresses with the lab owners, especially WS-01,
  WS-02 and JUMP-01. Snapshot agreement alone cannot confirm a deployed address.
- Review the new DC-01 address against the active directory inventory.
- APP-01 shares the old LNX-01 demo address. GRC refuses to open a demo database with this list. If one
  record is imported into a demo database, both assets stay and GRC warns about the shared address.
- WEB-01, APP-01 and AI-01 carry the URL that Red attacks (`http://172.16.10.10:3000`, `http://10.10.30.20`, `http://172.16.10.20`), as in Red's sample
  list and the lab containers. With a bare address Red's automatic round (`pandemo run`) starts no web engine and finds nothing. A team database
  created before 2026-12-27 keeps the old addresses: import the list again as administrator, or start with a new volume.
- Keep CHAT-01 separate from AI-01 until the application owner confirms identity.
  DB-01 and FW-01 remain demo records. No records are deleted or renamed.
- Confirm asset owners, data classes, recovery objectives and criticality. RPO is
  an independent data loss bound. Check RTO + WRT <= MTD for every asset.
- When an owner confirms a record, an administrator saves it with `"confirmation": "confirmed"`. Until all seven are confirmed, do not call the
  list approved.

## Check it, then use it

```bash
python grc/tools/check_inventory.py                          # dry run: compares with Blue's list, the zones and the lab containers
GRC_INVENTORY=team bash grc/setup-demo.sh                     # Docker, with its own volume, users and tokens (~/.grc-team)
python grc/server.py --db grc/var/team.sqlite3 --inventory team   # development only, without Docker
```

The dry run finds no invalid record and lists the open points above. It reads files only, and nothing is merged or approved.
Then `GET /api/v1/assets/profile` returns the seven records and `GET /api/v1/health` shows `asset_inventory.name: team`.

Tests: `test_team_registry.py` and `test_inventory.py`. Without the full checkout, the comparison with Blue's list is skipped.
