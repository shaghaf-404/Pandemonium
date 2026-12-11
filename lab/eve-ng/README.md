# EVE-NG lab

The isolated cyber range that Red attacks, Blue defends and GRC governs.

## What goes here

- `topology.md` — full node and link map, SRS module mapping, and the IDS SPAN config.
- `node-images.md` — image / EVE-NG template and RAM estimate per node.
- `host-assignment.md` — how the lab is split across the 3 machines (who runs what).
- `pandemonium_vpn_setup.md` — ZeroTier VPN that joins the 3 EVE hosts into one lab.
- `topology/` for the EVE-NG export (`.unl`) of the full lab.
- `configs/` for node configs (FortiGate, OPNsense, vIOS switch, Windows and Linux hosts).
- `ip-plan.md` for the address plan below, kept in sync with Red's allowlist.

## Zones (matches `red/config/allowlist.example.yaml`)

| Zone | Subnet | Hosts | Red may attack |
|------|--------|-------|----------------|
| Simulated internet | 203.0.113.0/24 | RED-EXT-01, SIM-EXT | yes (edge) |
| DMZ | 172.16.10.0/24 | WEB-01, AI-01 | yes |
| Users VLAN | 10.10.20.0/24 | WS-01, WS-02 | yes |
| Servers VLAN | 10.10.30.0/24 | DC-01, APP-01 | yes |
| SOC | 10.10.40.0/24 | SIEM, IDS, SOAR | no |
| Management | 10.10.99.0/24 | JUMP-01 | no |
| Control plane (out of band) | 192.168.100.0/24 | CTRL-RED, CTRL-BLUE, CTRL-GRC, RED-OPS-01, BLUE-SOC-01, GRC-01, ORCH-01 | no |

## Rules

- Nothing in the lab may reach the real internet.
- Every host takes NTP from JUMP-01 so detection and containment timestamps agree.
- Pin every image to a version and note it in `configs/`.

## Status

Split across 3 EVE-NG machines joined over a ZeroTier VPN — no single ~64 GB host needed.
See `host-assignment.md` for who runs what and `pandemonium_vpn_setup.md` for the VPN.
