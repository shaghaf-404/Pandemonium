# Host assignment — who runs what

The lab spans **3 machines**, each running EVE-NG, joined over the ZeroTier VPN
in `pandemonium_vpn_setup.md`. Zones/subnets follow the IP plan in `README.md`.

The target is the heaviest (Windows DC + AI + workstations), so it gets the
strongest machine.

## Host A — Target environment  (owner: person 1)

`FW-EDGE_FortiGate`, `INET-RTR`, `FW-CORE`, `CORE-SW`, `FW-CTRL`,
`DC-01`, `APP-01`, `JUMP-01`, `WS-01`, `WS-02`, `WEB-01`, `AI-01`, `IDS`

Zones hosted: DMZ, Users, Servers, Management + the core/edge infrastructure.
The `IDS` sensor lives here because it must tap `CORE-SW` traffic directly (local
SPAN); its monitoring NIC is promiscuous with no IP, and its management NIC sits
on the control plane so it can ship alerts to the SOC.
> Heaviest RAM footprint (Windows guests + the LLM on `AI-01`).

## Host B — RED zone  (owner: person 2)

`RED-EXT-01`, `SIM-EXT`, `CTRL-RED`, `RED-OPS-01` + Pandemonium Red stack

Zones hosted: Simulated internet (external attackers) + red control.
> Lightest (mostly Kali).

## Host C — BLUE + GRC  (owner: person 3)

`SIEM`, `SOAR`, `BLUE-SOC-01`, `CTRL-BLUE`, `CTRL-GRC`, `GRC-01`, `ORCH-01`

Zones hosted: SOC analytics + control plane (governance / orchestration).
Blue runs the SOC from here; `SIEM`/`SOAR` receive logs and IDS alerts over the
control plane.
> Medium-heavy (`SIEM` is RAM-hungry).

## Cross-host segments (the only things the VPN bridges)

Only two L2 segments actually cross machines. Each carries its **existing** subnet
from the `README.md` IP plan — no invented addressing.

| Bridged segment | Subnet | Hosts | ZeroTier network |
|-----------------|--------|-------|------------------|
| Simulated internet (`INET-RTR` ↔ `RED-EXT-01` / `SIM-EXT`) | 203.0.113.0/24 | A + B | `ZT-INET` → Cloud1 / pnet1 |
| Control plane (OOB) (`FW-CTRL` ↔ `CTRL-RED` / `CTRL-BLUE` / `CTRL-GRC`) | 192.168.100.0/24 | A + B + C | `ZT-CTRL` → Cloud2 / pnet2 |

Everything else stays inside one host. **SOC telemetry** — syslog / Windows Event
Forwarding / NetFlow from the Host A hosts, plus IDS alerts — rides the control
plane to `SIEM` / `SOAR` on Host C. That is L3, so it needs no extra bridged
segment and no cross-host packet mirror.
