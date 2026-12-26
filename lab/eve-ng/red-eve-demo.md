# Red on EVE-NG — demo runbook (`pandemo` console)

How to run the Pandemonium Red tool from a Kali node inside the EVE-NG lab and
attack the team's victims over the lab network. The `pandemo` **console** is the
node tool: open it on `RED-EXT-01` / `RED-OPS-01` and drive the whole engagement
from the `pandemo>` prompt, like any other Kali tool.

## Target map (from the topology / `lab/targets/compose.yaml`)

| Victim | EVE IP:port | Engine | SRS |
|--------|-------------|--------|-----|
| WEB-01  | `172.16.10.10:3000` | `webcheck`    | M02-02 |
| APP-01  | `10.10.30.20:80`    | `accesscheck` | M02-03 |
| APP-01 (API) | `10.10.30.20:8090` | `apicheck` | M02-05 |
| AI-01   | `172.16.10.20:80`   | `llmcheck`    | M02-04 |
| BOOK-01 | `10.10.30.21:80`    | `accesscheck --strategy sdct` | M02-03 (SDCT) |

These IPs match the allowlist (`red/config/allowlist.example.yaml`): the DMZ
`172.16.10.0/24` and Servers `10.10.30.0/24` zones are allowed; the control
plane, SOC and management zones stay denied.

## 1. Install on the Red Kali node

```bash
pip install pandemonium-red     # or: pipx install pandemonium-red
pandemo                         # opens the console (the node tool)
```

## 2. Reachability (VPN) — not a pandemo setting

`pandemo` only needs L3 reachability to the victim IPs; it does not configure the
network. On the EVE side the Red node reaches:
- the DMZ (`172.16.10.0/24`) through `INET-RTR` → `FW-EDGE`,
- the Servers VLAN (`10.10.30.0/24`) through the core firewalls,
- other hosts across the ZeroTier fabric (see `pandemonium_vpn_setup.md`).

Sanity check before the demo: `curl -s -o /dev/null -w '%{http_code}\n' http://172.16.10.10:3000/`.

## 3. Configs for EVE

`apicheck`'s config uses **relative** paths, so the same `lab-api.json` works on
EVE — just point the CLI at the EVE host. `accesscheck` and SDCT configs carry
**absolute** URLs, so use the EVE copies in `lab/eve-ng/configs/`:
- `lab-identities.eve.json`  → APP-01 at `10.10.30.20`
- `lab-sdct.eve.json`        → BOOK-01 at `10.10.30.21`

Generate `lab-api.json` with `lab configs` (or copy it); the EVE copies above are
ready to use as-is.

## 4. Run the engagement from the console

```text
pandemo
pandemo> webcheck    http://172.16.10.10:3000/
pandemo> apicheck    http://10.10.30.20:8090/ --config lab-api.json
pandemo> accesscheck http://10.10.30.20/      --config lab-identities.eve.json
pandemo> accesscheck http://10.10.30.21/      --config lab-sdct.eve.json --strategy sdct
pandemo> llmcheck    --fixture vulnerable-chatbot        # offline AI check
pandemo> exit
```

Each run writes an evidence report + SARIF under `out/`. `llmcheck` against the
live AI-01 needs an endpoint config; `--fixture` is the self-contained offline
check and is the safe default for the demo.

## 5. Self-contained alternative (no EVE)

Everything above also runs against the bundled Docker lab on one host, bound to
`127.0.0.1` for safety:

```text
pandemo> lab up
pandemo> lab configs
pandemo> webcheck http://127.0.0.1:3000/
... (see `lab configs` output for the localhost commands) ...
pandemo> lab down
```

Use the EVE IPs for the live team demo; use the localhost lab for reproducible,
offline testing.
