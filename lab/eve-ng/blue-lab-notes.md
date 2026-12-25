# EVE-NG lab notes, Blue part

Checked on the EVE-NG host on 2026-12-25 (EVE-NG PRO 7.4.0-2, Ubuntu 24.04.5, in VMware Workstation).
`topology/Pandemonium.unl` is the team drawing with the Blue machines filled in, and `configs/` holds
the settings of FW-CORE, CORE-SW, CTRL-BLUE and WS-01. DC-01 has no config file here.
`topology/team-topology-2026-12-25-docker-clouds.png` shows this drawing running, before DC-01 was started;
`topology/team-topology-running-2026-12-25.png` shows the drawing it replaced. The Docker files for the EVE host are in
`blue/eve-host/`, and the test results in `blue/docs/eve-lab-evidence.md`.

WS-01's audit rules are the ones in `blue/configs/auditd/pandemonium.rules`.

## Machines that have been powered on

| Node | Image | Version | Real or stand-in |
|---|---|---|---|
| FW-CORE | opnsense-26.7-key | OPNsense 26.7 | real firewall VM |
| CORE-SW_Collector | vyos-2026.11-key | VyOS 2026.11 | VyOS instead of the planned Cisco switch |
| CTRL-BLUE | vyos-2026.11-key | VyOS 2026.11 | VyOS instead of the planned Cisco router |
| WS-01 | linux-debian13-ws01 | Debian 13.8, Wazuh agent 4.14.11, auditd 4.0.2 | Linux instead of a Windows workstation |
| DC-01 | winserver-2022-blue | Windows Server 2022 Datacenter Evaluation, Sysmon 15.31, Wazuh agent | real domain controller for `pandemonium.lab` since the evening of 25 December, with DNS; its evaluation period has expired |

All other nodes in the drawing have never been powered on this host and have no image set here:
RED-EXT-01, SIM-EXT, INET-RTR, FW-EDGE_FortiGate, WS-02, JUMP-01, FW-CTRL, CTRL-GRC, CTRL-RED,
GRC-01, ORCH-01, RED-OPS-01, BLUE-SOC-01.

SIEM, IDS, SOAR, WEB-01, AI-01 and APP-01 are no longer nodes. Everything that runs in Docker is a cloud:

| Cloud | Bridge | Connected to |
|---|---|---|
| DOCKER-DMZ | pnet6 | FW-EDGE_FortiGate port3 |
| DOCKER-APP | pnet7 | CORE-SW eth6 |
| DOCKER-IDS | pnet8 | CORE-SW eth3 (mirror port) |
| DOCKER-SIEM, DOCKER-SOC | pnet9 | CORE-SW eth2; CTRL-BLUE eth0 and BLUE-SOC-01 |
| VPN-FABRIC | pnet3 | CTRL-BLUE eth1, FW-CTRL vtnet3 |

No container has been attached to DOCKER-DMZ or DOCKER-APP on this host yet.

The images are not in this repository. The names ending in `-key`, `-ws01` and `-blue` are local
copies prepared on this host, so install your own image and select it on the node.

## Interfaces and addresses

| Node | Interface | VLAN | Address |
|---|---|---|---|
| FW-CORE | vtnet0 (EDGE) | none | 10.10.254.2/30 |
| FW-CORE | vtnet1 (trunk) | 20 Users | 10.10.20.1/24 |
| FW-CORE | vtnet1 (trunk) | 30 Servers | 10.10.30.1/24 |
| FW-CORE | vtnet1 (trunk) | 40 SOC | 10.10.40.1/24 |
| FW-CORE | vtnet1 (trunk) | 99 Management | 10.10.99.1/24 and 10.10.99.3/32 (API) |
| CORE-SW | eth0, eth1 | 20 | WS-01, WS-02 ports |
| CORE-SW | eth2 | 40 | port to the Docker SOC |
| CORE-SW | eth3 | none | mirror of eth0, eth5 and eth8, to the IDS |
| CORE-SW | eth5, eth6 | 30 | DC-01, APP-01 ports |
| CORE-SW | eth7 | 99 | JUMP-01 port |
| CORE-SW | eth8 | 20, 30, 40, 99 | trunk to FW-CORE |
| CORE-SW | br0.99 | 99 | 10.10.99.4/24 |
| CORE-SW | eth9 | none | 192.168.100.34/24, towards FW-CTRL |
| CTRL-BLUE | eth0 | none | 10.10.40.30/24 |
| CTRL-BLUE | eth1 | none | 192.168.100.30/24, on VPN-FABRIC |
| WS-01 | lan0 | 20 | 10.10.20.21/24 |
| DC-01 | Ethernet 2 | 30 | 10.10.30.10/24 |

## Docker on the EVE host

Wazuh 4.14.11 (manager and indexer) and Suricata 8.0.8 run in Docker on the EVE host, not as nodes.

- **pnet9** is the SOC network. The EVE host has 10.10.40.10/24 on it, and Wazuh listens there (514/udp, 1514, 1515).
- **pnet8** receives the mirror port for Suricata.
- After every EVE start, before starting Wazuh: add 10.10.40.10/24 to pnet9, and routes to
  10.10.20.0/24, 10.10.30.0/24 and 10.10.99.0/24 through 10.10.40.1.
- There is no Wazuh dashboard on this host.

## Differences from topology.md and host-assignment.md

- CORE-SW and CTRL-BLUE are VyOS, not Cisco. The mirror port is a VyOS port mirror, not Cisco SPAN.
- WS-01 is Debian 13, not Windows.
- DC-01 is the only machine in the `pandemonium.lab` domain. No workstation has joined it.
- SIEM, IDS and SOAR are not nodes. Wazuh and Suricata run in Docker as described above. SOAR ran on the
  Windows PC that hosts EVE, and reached FW-CORE through the EVE host.
- FW-CORE, CORE-SW, WS-01 and DC-01 (Host A in the plan) run on the same host as the Blue SOC (Host C).
- FW-CTRL is not installed. The 192.168.100.0/24 control network has only been tested with the ping below.
- FW-EDGE_FortiGate was not run here.
- FW-CORE's edge link uses 10.10.254.0/30, which is not in the README address plan.
- Time does not come from JUMP-01, because that node is not installed. FW-CORE and the VyOS nodes still
  have their default internet time servers. Change this when JUMP-01 exists.

## FW-CORE towards FW-EDGE

- Static routes to 172.16.10.0/24 and 203.0.113.0/24 through 10.10.254.1 (gateway EDGE_FORTI).
- EDGE_FORTI is set to "Mark gateway as down" **on purpose**. OPNsense 26.7 takes any active gateway as the
  default route, and this link must not be one. The static routes still use it.
- UDP 514 is allowed from 10.10.254.1 to 10.10.40.10, for the FortiGate's logs. **Not proven:** a stand-in
  for the FortiGate never reached FW-CORE, so no log has come through this rule.
- "Block bogon networks" is off on the EDGE interface.
- Both routes stayed, without a default route, after a routing reconfigure and after reapplying EDGE. A
  reboot was not tested.
- `configs/FW-CORE/config.xml` is not a new export. It is the earlier cleaned file with these settings
  added, so the ids and order of the new entries can differ from the live firewall.

## VPN

ZeroTier runs on this EVE host and is bridged into pnet3 (Cloud3). VPN-FABRIC carries only the control
network, 192.168.100.0/24. INET-RTR no longer connects to it.

On 2026-12-25 at 20:20:40 UTC, CTRL-BLUE (192.168.100.30) pinged 192.168.100.201 on Sheghaf's host: 4 sent,
4 received, 15 to 62 ms. Pings from .201 and .202 also reach CTRL-BLUE. Three earlier tries, at 20:09, 20:16
and 20:20:10 UTC, got no answer. Only ping is answered from the VPN; other traffic to this side is blocked.
The network ID is not in this repository.

## Removed from the files here

Password hashes, API keys, the web certificate and its private key, SSH public keys, the VyOS login
lines and FW-CORE's change history. Set your own before you use these files.
