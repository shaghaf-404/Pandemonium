# EVE-NG lab

The isolated cyber range that Red attacks, Blue defends and GRC governs.

## What goes here

- `topology/` for the EVE-NG export (`.unl`) of the full lab.
- `configs/` for node configs (FortiGate, OPNsense, vIOS switch, Windows and Linux hosts).
- `ip-plan.md` for the address plan below, kept in sync with Red's allowlist.

## Zones (draft, matches `red/config/allowlist.example.yaml`)

| Zone | Subnet | Hosts | Red may attack |
|------|--------|-------|----------------|
| Simulated internet | 203.0.113.0/24 | RED-01, SIM-EXT | yes (edge) |
| DMZ | 172.16.10.0/24 | WEB-01, AI-01 | yes |
| Users VLAN | 10.10.20.0/24 | WS-01, WS-02 | yes |
| Servers VLAN | 10.10.30.0/24 | DC-01, APP-01 | yes |
| SOC | 10.10.40.0/24 | SIEM, IDS, SOAR | no |
| Management | 10.10.99.0/24 | JUMP-01 | no |
| Control plane (out of band) | 192.168.100.0/24 | ORCH-01, GRC, CTRL-BLUE | no |

## Rules

- Nothing in the lab may reach the real internet.
- Every host takes NTP from JUMP-01 so detection and containment timestamps agree.
- Pin every image to a version and note it in `configs/`.

## Status

Not started. Open question: whose machine hosts EVE-NG, and can it run every node at once (about 64 GB RAM planned).
