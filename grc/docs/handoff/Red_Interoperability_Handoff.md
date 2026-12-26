# Handoff to Red: findings, targets and the service token

For Shaghaf. No Red file was changed.

## 1. Service token (needed for the joint run)

GRC with sign-in now answers 401 to `POST /api/v1/findings` without the `svc-red` token. `Gateway` builds its `BackendClient` without an
`Authorization` header. Choose one:

- **Preferred, Red's change.** Read the token from a private setting, for example `PANDEMO_GRC_TOKEN`, and pass it as
  `headers={"Authorization": f"Bearer {token}"}` to the `BackendClient` that talks to GRC. That class already hides header values in its logs.
  Do not add it to `Gateway.headers()`: those headers go to the targets.
- **No change in Red.** Run `grc/tools/evidence_relay.py` on the same computer and set `PANDEMO_GRC_URL=http://127.0.0.1:8770`
  ([instructions](../GRC_Service_Authentication.md#compatibility-plan)).

`svc-red` can send findings and nothing else.

## 2. What GRC accepts

| Rule | Answer |
|---|---|
| `exploit_status` is `verified` and `provenance` is not `ai_inferred` | Otherwise 422 |
| `asset_id` (or `target_asset`) is in GRC's inventory | Otherwise 422 |
| JSON finding or SARIF 2.1.0 | 201 |
| The same finding again / with other content | 200 / 409 |
| Body up to 1 MiB; proof-of-concept payloads are removed before storage | |

## 3. Targets and the asset list

GRC serves one of two inventories: `demo` (six synthetic assets, the default) or `team` (seven proposed lab assets). Red's lab targets are
WEB-01, AI-01 and APP-01. **With the demo inventory, findings on AI-01 and APP-01 are refused** because those assets are not in it. Use the team
inventory for a joint run (`GRC_INVENTORY=team bash grc/setup-demo.sh`).

Please confirm these points. GRC does not decide them:

| Point | Seen in the repository |
|---|---|
| Address of WEB-01 | Red's sample and the target container use port 3000 (`http://172.16.10.10:3000`). GRC's team list has the same URL since 2026-12-27; please confirm it |
| Criticality | Red's sample gives AI-01 *medium*. GRC's team list gives *high* |
| AI-01 and CHAT-01 | Both are AI applications. Same system or two? GRC keeps both |
| APP-01 and LNX-01 | Same address 10.10.30.20 in the two GRC lists. Same computer or two? GRC keeps both |

`python grc/tools/check_inventory.py` prints the full list of open points and changes nothing.

## 4. Joint test

1. GRC runs with the team inventory and sign-in.
2. Red reads the profiles and sees seven assets in criticality order.
3. Red sends one verified finding with the agreed `exercise_run_id`. Expected: 201 and a higher inherent risk on that asset.
4. Red sends it again: 200. Red sends it without the token: 401.

**Not done yet:** no live Red finding has crossed the team network to GRC. Blue reports that Red's `webcheck` led to a Blue case in GRC, in one Docker stack. Tested so far: Red's own gateway read the profiles on one
computer, and findings in Red's schema were accepted from sample files.
