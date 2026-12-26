# Connecting Docker to EVE-NG

EVE-NG holds only the network and the victim endpoints: FortiGate, Cisco and
OPNsense appliances, the Windows domain controller, workstations. Red, Blue's
AI and SOAR, GRC and every application or LLM target run from
`docker-compose.yml` (course policy, Dec 2026). This page joins the two.

## What runs where

| In EVE-NG | In Docker |
|---|---|
| INET-RTR, FW-EDGE, FW-CORE, CORE-SW, FW-CTRL | Red: `red` (RED-EXT-01 and RED-OPS-01), `sim-ext` |
| CTRL-RED, CTRL-BLUE, CTRL-GRC | Targets: `web-01`, `ai-01`, `app-01` (+ `app-01-api`) |
| DC-01, WS-01, WS-02, JUMP-01 | Blue: Wazuh, Suricata, Zeek, console, watcher, Ollama |
| | GRC: `grc` |

In the lab drawing each Docker part is a Cloud. A Cloud is a bridge on the EVE
host (`pnetN`), so whatever is plugged into it is on that network segment.

| Cloud | Bridge | Segment | Containers | Host |
|---|---|---|---|---|
| DOCKER-INTERNET | pnet5 | 203.0.113.0/24 | `red` .10, `sim-ext` .20 | Red |
| DOCKER-DMZ | pnet6 | 172.16.10.0/24 | `web-01` .10, `ai-01` .20 | Red |
| DOCKER-APP | pnet7 | 10.10.30.0/24 | `app-01` .20 | Blue |
| DOCKER-IDS | pnet8 | mirror port | Suricata, Zeek | Blue |
| DOCKER-SOC | pnet9 | 10.10.40.0/24 | Wazuh, SOAR | Blue |
| DOCKER-GRC, DOCKER-RED | pnet1 and pnet2 on Blue's host; not used yet | 192.168.100.0/24 side | | GRC, Red |
| VPN-FABRIC | pnet3 | 192.168.100.0/24 | none | all |

The gateways are the lab devices: INET-RTR `203.0.113.1`, FW-EDGE port3
`172.16.10.1`, FW-CORE `10.10.30.1`. Until those are configured, containers
reach only their own segment.

## Red's host: EVE-NG in a KVM VM, Docker on the Linux host

Two isolated libvirt networks carry the two segments. They have no IP address,
no DHCP and no NAT, so nothing in the lab gets out through them.

1. For each of `pdm-internet` / `br-pdm-inet` and `pdm-dmz` / `br-pdm-dmz`,
   define a network with this XML, then autostart and start it:

   ```xml
   <network>
     <name>pdm-internet</name>
     <bridge name="br-pdm-inet" stp="off" delay="0"/>
   </network>
   ```

2. Attach both to the EVE VM as extra virtio cards with fixed MAC addresses
   (`virsh attach-interface … --mac 52:54:00:70:64:05 --live --config`, and
   `…:06` for the DMZ).
3. On EVE, put the first card into pnet5 and the second into pnet6.
   **Match them by MAC, not by name.** They come up as `eth3` and `eth4`, and
   EVE's default `/etc/network/interfaces` puts `eth3` into pnet3, which is the
   VPN: after a reboot the simulated internet would join the control plane. Set
   `bridge_ports none` for pnet3 to pnet6 and attach the cards from a boot script.
4. Start the containers from the repository root:

   ```bash
   docker compose -f docker-compose.yml -f lab/eve-ng/compose.eve.yaml up -d
   ```

Switching between this and the standalone stack changes the networks, so run
`docker compose down` first (volumes are kept).

## Blue's host: APP-01

`compose.eve-servers.yaml` puts APP-01 on the interface that carries VLAN 30:

```bash
EVE_SERVERS_PARENT=pnet7 docker compose -f docker-compose.yml \
  -f lab/eve-ng/compose.eve-servers.yaml up -d app-01 app-01-api
```

This file has been checked with `docker compose config` only; it has not run on
Blue's host yet.

## Good to know

- `red` has one fixed address, so only one Red container runs at a time.
- A macvlan container cannot talk to its own Docker host over that network.
  Test from another container or from EVE.
- Red's default route is INET-RTR. Its second network, `172.30.90.0/24`, is only
  for GRC and tools on the Docker host.
- The standalone stack uses the lab's real subnets on Docker bridges. Do not run
  it on a machine that also routes `10.10.30.0/24` or `172.16.10.0/24` to the lab.
- The targets write no nginx, auditd or Wazuh agent logs. Blue sees attacks on
  them through FW-EDGE and the IDS.
