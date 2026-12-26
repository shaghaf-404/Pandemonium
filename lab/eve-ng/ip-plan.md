# Blue's static lab addresses

These addresses are fixed. They were in use on Blue's EVE-NG host on 26 December 2026. The zones are in `README.md`,
the interfaces and ports in `blue-lab-notes.md`.

## Machines

| Machine | Address | Network (gateway) | Runs as |
|---|---|---|---|
| WS-01 | 10.10.20.21/24 | Users, VLAN 20 (10.10.20.1) | EVE node, Debian 13 |
| DC-01 | 10.10.30.10/24 | Servers, VLAN 30 (10.10.30.1) | EVE node, Windows Server 2022 domain controller |
| APP-01 | 10.10.30.20/24 | Servers, VLAN 30 (10.10.30.1) | Docker on pnet7: website on port 80, API on port 8090 |
| Wazuh | 10.10.40.10/24 | SOC, VLAN 40 (10.10.40.1) | Docker on pnet9: 514/udp, 1514, 1515 |
| CTRL-BLUE | 10.10.40.30/24 | SOC, VLAN 40 (10.10.40.1) | EVE node, VyOS |
| CTRL-BLUE | 192.168.100.30/24 | Control network, on the team VPN | the same node, second interface |
| CORE-SW | 10.10.99.4/24 | Management, VLAN 99 (10.10.99.1) | EVE node, VyOS |
| CORE-SW | 192.168.100.34/24 | Control network, port to FW-CTRL | the same node. FW-CTRL is not installed |

## FW-CORE (OPNsense)

| Address | Use |
|---|---|
| 10.10.20.1/24 | Gateway of the Users network |
| 10.10.30.1/24 | Gateway of the Servers network |
| 10.10.40.1/24 | Gateway of the SOC network |
| 10.10.99.1/24 | Gateway of the Management network |
| 10.10.99.3/32 | API that SOAR uses |
| 10.10.254.2/30 | Link to FW-EDGE, which is 10.10.254.1 |

Suricata and Zeek listen on the mirror port (pnet8) and need no address there.

## What teammates can reach

- **Over the team VPN only 192.168.100.30 answers, and only to ping.** The 10.10.x.x addresses are closed from the VPN.
  Ask Blue before a test, so that the path can be opened and detection is running.
- The Blue console and GRC listen on 127.0.0.1 of Blue's laptop only.
- WEB-01 (172.16.10.10) and AI-01 (172.16.10.20) are on Red's host.

## Planned, not running in Blue's lab

| Machine | Address | Status |
|---|---|---|
| BOOK-01 | 10.10.30.21 | Red's booking app for `red-eve-demo.md`. Blue knows its name, but it is not an asset yet: GRC has to set its criticality first |
| WS-02 | 10.10.20.22 | Never started here |
| JUMP-01 | 10.10.99.10 | Never started here |

No VPN network id, home address or password belongs in this file.
