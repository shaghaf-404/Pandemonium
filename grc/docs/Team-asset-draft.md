# Team asset inventory review (M01-01 and M01-02)

This seven-record proposal is for offline review at revision f095d4c.
It does not update the running API, change the default demo seed or authorize any activity.
Keep the existing demo database intact.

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
- APP-01 shares the old LNX-01 demo address. Never append this file to the demo database.
- Keep CHAT-01 separate from AI-01 until the application owner confirms identity.
  DB-01 and FW-01 remain demo records. No records are deleted or renamed.
- Confirm asset owners, data classes, recovery objectives and criticality. RPO is
  an independent data loss bound. Check RTO + WRT <= MTD for every asset.
- After approval use a separate lab database and compare the published profiles
  with the approved list before connecting any consumers.

## Offline verification

From the repository root with the GRC Python dependencies installed, run
`python3 grc/tests/test_team_registry.py -v`. All five checks should pass with
the full checkout. An image containing GRC alone will skip the Blue comparison.
