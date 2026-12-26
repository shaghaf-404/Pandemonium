# Topology

Full node and link map of the EVE-NG lab, aligned to the zone/IP plan in
`README.md`. Use this as the wiring reference when building the lab.

## Zones (per `README.md` IP plan)

| Zone | Subnet | Nodes |
|------|--------|-------|
| Simulated internet | 203.0.113.0/24 | `RED-EXT-01`, `SIM-EXT` |
| DMZ | 172.16.10.0/24 | `WEB-01`, `AI-01` (Docker) |
| Users VLAN | 10.10.20.0/24 | `WS-01`, `WS-02` |
| Servers VLAN | 10.10.30.0/24 | `DC-01`, `APP-01` (Docker) |
| SOC | 10.10.40.0/24 | `SIEM`, `IDS`, `SOAR` (Docker) |
| Management | 10.10.99.0/24 | `JUMP-01` |
| Control plane (OOB) | 192.168.100.0/24 | `ORCH-01`, `GRC-01`, `BLUE-SOC-01`, `RED-OPS-01`, `CTRL-*` |

Infrastructure that spans zones: `FW-EDGE_FortiGate`, `FW-CORE`, `FW-CTRL`,
`INET-RTR`, `CORE-SW`, `CTRL-GRC`, `CTRL-RED`, `CTRL-BLUE`.

Host addresses are in [`ip-plan.md`](ip-plan.md). Red's control-plane block is
`192.168.100.20–.29` (`RED-OPS-01` = `.20`, `CTRL-RED` OOB = `.21`), kept clear of
Blue's `.30` and Host A's `.34` so the three teams never collide. `RED-OPS-01`
sits **behind `CTRL-RED`** (not `CTRL-BLUE` — that is Blue's node), and `CTRL-RED`
reaches the control plane over the shared `VPN-FABRIC` (pnet3), the same cross-host
segment Blue joins via `CTRL-BLUE eth1`. `FW-CTRL` also routes there once installed;
until then `VPN-FABRIC` is the path, so Red never touches a Blue/GRC node.

## Link map

```
Net (internet) ── INET-RTR fa0/0
                  INET-RTR fa0/1 ── FortiGate port1

FortiGate port2 ── FW-CORE vtnet0
FortiGate port3 ── DOCKER-DMZ        (cloud pnet6: WEB-01, AI-01)

FW-CORE vtnet1 ── CORE-SW eth8

CORE-SW eth0 ── WS-01        eth2 ── DOCKER-SIEM (cloud pnet9)
CORE-SW eth1 ── WS-02        eth3 ── DOCKER-IDS  (cloud pnet8, mirror port)
CORE-SW eth5 ── DC-01        eth6 ── DOCKER-APP  (cloud pnet7: APP-01)
CORE-SW eth7 ── JUMP-01      eth9 ── FW-CTRL vtnet0

FW-CTRL vtnet1 ── CTRL-GRC  fa1/0   (fa0/0 ── GRC-01,  fa0/1 ── ORCH-01)
FW-CTRL vtnet2 ── CTRL-RED  fa0/0   (fa0/1 ── RED-OPS-01)
FW-CTRL vtnet3 ── VPN-FABRIC (cloud pnet3, cross-host) ── CTRL-BLUE eth1
CTRL-BLUE eth0 ── DOCKER-SOC (cloud pnet9) ── BLUE-SOC-01

Net (internet) ── RED-EXT-01, SIM-EXT   (external attackers)
```

## SRS module mapping

| Node | Role | SRS module |
|------|------|------------|
| `WEB-01` | Vulnerable web app (XSS, SQLi, SSRF, session, CORS) | M02-02 |
| `APP-01` | Business logic / access control (IDOR, BOLA, priv-esc) | M02-03 |
| `AI-01` | LLM / RAG target | M02-04 |
| `BOOK-01` | Booking workflow victim (SDCT business-logic counterfactuals) | M02-03 |
| `APP-01` / `WEB-01` | API surface (OpenAPI, GraphQL, JWT) | M02-05 |

Zone ↔ Pandemonium component:
- RED = brain (planner) + hands (executor) + judge (verify engines)
- BLUE = defensive validation (detection of RED's actions)
- GRC + ORCH = coach (orchestrator) + scribe (report / ledger / traceability)

## Fixes applied to the draft topology

1. **Naming** — external attacker = `RED-EXT-01`, internal red host =
   `RED-OPS-01`, control router stays `CTRL-RED`. (The draft table in
   `README.md` still says `RED-01` — sync it.)
2. **Blue roles** — `SIEM`/`IDS`/`SOAR` on the core = in-band sensors
   (data plane); `BLUE-SOC-01` behind `CTRL-BLUE` = SOC console (control plane).
3. **Stray `Fortinet` icon removed.**
4. **IDS visibility (SPAN)** — see below.

## IDS SPAN / port mirror

The IDS only sees traffic addressed to it unless the switch mirrors to its port.

Preferred — make `CORE-SW` a managed L2 switch (`viosl2`) and configure SPAN:
```
conf t
monitor session 1 source interface Gi0/0 both
monitor session 1 source interface Gi0/1 both
monitor session 1 destination interface Gi0/3
end
```
- `source` = ports to watch, `destination` = the IDS port (`Gi0/3`).
- Or mirror a VLAN: `monitor session 1 source vlan 1 - 10 both`.

Quick alternative (EVE host) — flood the bridge so it acts like a hub:
```bash
brctl show                  # find the bridge for that network
brctl setageing <bridge> 0  # ageing 0 = flood everything
```
Trade-off: the monitored link is no longer point-to-point. Prefer SPAN.
