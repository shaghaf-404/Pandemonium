# IP plan — Pandemonium EVE-NG lab

Authoritative address plan for the lab. Kept in sync with Red's allowlist
(`red/config/allowlist.example.yaml`) and the target definitions
(`lab/targets/compose.yaml`). The lab runs across three EVE-NG hosts joined over
the ZeroTier VPN (`pandemonium_vpn_setup.md`); only the simulated-internet and
control-plane segments cross machines.

Owners: **A** = target environment, **B** = Red, **C** = Blue + GRC
(see `host-assignment.md`).

## Zones

| Zone | Subnet | Crosses hosts | Red may attack |
|------|--------|---------------|----------------|
| Simulated internet | 203.0.113.0/24 | A + B (ZT-INET → pnet1) | yes (edge) |
| DMZ | 172.16.10.0/24 | no | yes |
| Users VLAN | 10.10.20.0/24 | no | yes |
| Servers VLAN | 10.10.30.0/24 | no | yes |
| SOC | 10.10.40.0/24 | no | no |
| Management | 10.10.99.0/24 | no | no |
| Control plane (OOB) | 192.168.100.0/24 | A + B + C (ZT-CTRL → pnet2) | no |

## Host addresses (committed)

### Simulated internet — 203.0.113.0/24
| Host | IP | Owner |
|------|----|-------|
| INET-RTR (edge gateway) | 203.0.113.1 | A |
| `red` (docker) | 203.0.113.10 | B |
| SIM-EXT | 203.0.113.20 | B |

### DMZ — 172.16.10.0/24
| Host | IP | Owner |
|------|----|-------|
| WEB-01 | 172.16.10.10 | A |
| AI-01 | 172.16.10.20 | A |
| `red` (docker, DMZ leg) | 172.16.10.250 | B |
| `sim-ext` (docker, DMZ leg) | 172.16.10.251 | B |

### Servers VLAN — 10.10.30.0/24
| Host | IP | Owner |
|------|----|-------|
| APP-01 (web :80 / API :8090) | 10.10.30.20 | A |
| BOOK-01 (SDCT :80) | 10.10.30.21 | A |
| `red` (docker, servers leg) | 10.10.30.250 | B |

### SOC — 10.10.40.0/24
| Host | IP | Owner |
|------|----|-------|
| SOC / Wazuh manager (API :55000) | 10.10.40.10 | C |

### Control plane (OOB) — 192.168.100.0/24
| Host | IP | Owner |
|------|----|-------|
| **RED-OPS-01** | **192.168.100.20** | **B (Red)** |
| **CTRL-RED** (OOB interface) | **192.168.100.21** | **B (Red)** |
| CTRL-BLUE | 192.168.100.30 | C |
| CORE-SW (eth9, toward FW-CTRL) | 192.168.100.34 | A |
| GRC-01 / ORCH-01 | assigned by GRC team | C |
| BLUE-SOC-01 | assigned by Blue team | C |
| operator host (over VPN) | 192.168.100.201 | — |

## Allocation blocks (so the three teams never collide)

| Range | Owner | Notes |
|-------|-------|-------|
| 192.168.100.20–.29 | **B (Red)** | RED-OPS-01 = .20, CTRL-RED = .21; rest reserved for Red |
| 192.168.100.30–.39 | C (Blue) | CTRL-BLUE = .30 |
| 192.168.100.34 | A | CORE-SW eth9 (edge/core toward FW-CTRL) |
| 192.168.100.200–.254 | operator / VPN | host-side addresses reached over ZT-CTRL |

GRC-01, ORCH-01 and BLUE-SOC-01 sit on the control plane too; their exact host
addresses are owned by the GRC / Blue teams and are **not** set here, to avoid
clobbering work those teams have already finished. Red reaches GRC-01 on **:8765**
(the report/ledger endpoint) over the shared **`VPN-FABRIC` (pnet3)**: `RED-OPS-01`
→ `CTRL-RED` → `VPN-FABRIC`, the same flat control segment Blue already joins via
`CTRL-BLUE eth1` (`.30`). Red touches no Blue/GRC node on this path.

## Notes / open items

- **FW-CTRL is not yet installed** (see `blue-lab-notes.md`), so the control plane
  runs flat over `VPN-FABRIC` (pnet3) — which Blue has already verified
  (`CTRL-BLUE .30` ↔ operator `.201`). On that flat segment RED-OPS-01 → GRC-01
  reporting works once `CTRL-RED` is bridged to `VPN-FABRIC` and GRC-01 is on it;
  `FW-CTRL` is only required if the control plane is later split into routed
  segments.
- Management (`10.10.99.0/24`) and SOC (`10.10.40.0/24`) stay off Red's allowlist.
- Values like `192.168.100.5` / `.10` that appear in code are test fixtures, not
  host assignments.
