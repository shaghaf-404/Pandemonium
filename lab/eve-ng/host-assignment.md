# Host assignment — who runs what

The lab spans **3 machines**, each running EVE-NG, joined over the ZeroTier VPN
in `pandemonium_vpn_setup.txt`. Zones/subnets follow the IP plan in `README.md`.

The target is the heaviest (Windows DC + AI + workstations), so it gets the
strongest machine.

## Host A — Target environment  (owner: person 1)

`FW-EDGE_FortiGate`, `INET-RTR`, `FW-CORE`, `CORE-SW`, `FW-CTRL`,
`DC-01`, `APP-01`, `JUMP-01`, `WS-01`, `WS-02`, `WEB-01`, `AI-01`

Zones hosted: DMZ, Users, Servers, Management + the core/edge infrastructure.
> Heaviest RAM footprint (Windows guests + the LLM on `AI-01`).

## Host B — RED zone  (owner: person 2)

`RED-EXT-01`, `SIM-EXT`, `CTRL-RED`, `RED-OPS-01` + Pandemonium Red stack

Zones hosted: Simulated internet (external attackers) + red control.
> Lightest (mostly Kali).

## Host C — BLUE + GRC  (owner: person 3)

`SIEM`, `IDS`, `SOAR`, `BLUE-SOC-01`, `CTRL-BLUE`, `CTRL-GRC`, `GRC-01`, `ORCH-01`

Zones hosted: SOC + control plane (governance / orchestration).
> Medium-heavy (`SIEM` is RAM-hungry).

## Cross-host links (ride the VPN)

Only the links that cross machines go over the shared Cloud (see
`pandemonium_vpn_setup.txt`):

| Link | Between hosts | Carries |
|------|---------------|---------|
| Simulated internet (`INET-RTR` ↔ `RED-EXT-01` / `SIM-EXT`) | A ↔ B | external attack path |
| Red control (`FW-CTRL` ↔ `CTRL-RED`) | A ↔ B | red mgmt |
| Control plane (`FW-CTRL` ↔ `CTRL-BLUE` / `CTRL-GRC`) | A ↔ C | blue + GRC mgmt |
| SOC log feed (sensors → `SIEM`/`SOAR`) | A → C | syslog / alerts (L3) |

> For isolation, give each cross-host link its own ZeroTier network bridged to a
> different `pnet` (see the optional section in `pandemonium_vpn_setup.txt`).
