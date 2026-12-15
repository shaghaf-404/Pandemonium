# Blue machine: EVE-NG nodes, images and the Docker side

Course rule (Dr. Hataba, Dec 2026): EVE-NG is only the network and the victim
endpoints. Every Blue AI/SOAR service runs from `blue/docker-compose.yml`.
So Kareem's share of the lab (`lab/eve-ng/image-downloads.md`) splits in two:

| Node in the team list | Where it runs | Image to download |
|---|---|---|
| `CORE-SW` | EVE-NG | Cisco **vIOS-L2** (needed for SPAN) |
| `CTRL-BLUE` | EVE-NG | Cisco **vIOS** |
| `FW-CORE` | EVE-NG | **OPNsense** (Blue's SOAR adapter speaks the OPNsense API; pfSense would need a new adapter) |
| `DC-01` | EVE-NG | **Windows Server 2019 or 2022** (Server Core saves about 2 GB of RAM) |
| `IDS` | EVE-NG, sensors only | **Ubuntu Server 22.04/24.04** running `docker compose up -d suricata zeek` on the SPAN NIC |
| `SIEM` | Docker on kim | none: `docker compose up -d` (Wazuh) |
| `SOAR` | Docker on kim | none: `docker compose --profile soc up -d` (console, watcher, Ollama) |
| `BLUE-SOC-01` | Docker on kim | none: the Blue console at http://127.0.0.1:8766 |

The IDS is the one Blue piece inside EVE, because the SPAN mirror only exists
inside the lab. It still runs the same pinned containers from the compose file.

## EVE-NG image folders

Copy each image to the EVE VM, rename the disk to `virtioa.qcow2`, then run
`/opt/unetlab/wrappers/unl_wrapper -a fixpermissions`.

| Image | Folder |
|---|---|
| vIOS-L2 | `/opt/unetlab/addons/qemu/viosl2-<version>/virtioa.qcow2` |
| vIOS | `/opt/unetlab/addons/qemu/vios-<version>/virtioa.qcow2` |
| OPNsense | `/opt/unetlab/addons/qemu/linux-opnsense-<version>/virtioa.qcow2` |
| Windows Server | `/opt/unetlab/addons/qemu/winserver-<version>/virtioa.qcow2` |
| Ubuntu (IDS) | `/opt/unetlab/addons/qemu/linux-ubuntu-server-<version>/virtioa.qcow2` |

## FortiGate (not on the Blue machine)

`FW-EDGE_FortiGate` belongs to Shaghaf's machine. If the team uses one of
Kareem's downloaded images:

- **Use FortiOS 7.0.12 (or 7.2.0).** Builds up to 7.2.0 boot with a built-in
  15-day evaluation and need no Fortinet account. Limits: 1 vCPU, 1 GB RAM,
  low encryption, HTTP-only GUI. `exe factoryreset2` restarts the 15 days and
  keeps the interface addresses.
- 7.2.1 and later (7.2.12, 7.4.12, 7.6.7, 7.6.8, 8.0.0) use the "permanent
  trial": the VM must log in to FortiCloud over the internet, and it allows
  only 3 interfaces, 3 firewall policies and 3 routes. `FW-EDGE` uses 4 ports
  (`port1` to `port4`), so this would break the topology.
- Folder: `/opt/unetlab/addons/qemu/fortinet-FGT-v7.0.12/virtioa.qcow2`.
  Some downloads name the disk `fortios.qcow2`: rename it.
- The eval GUI is HTTP only, so set Blue's FortiGate adapter to
  `base_url: "http://<FortiGate address>"` in `configs/soar/soar.yaml`.

## Joining the lab to Docker on kim

1. In VMware, add a host-only network (for example VMnet2, no DHCP) to the
   EVE-NG VM. In EVE it appears as a Cloud network (`pnet1`/Cloud1).
2. Give the Windows adapter for VMnet2 the SIEM address `10.10.40.10/24`.
3. In `blue/.env` set `BLUE_BIND_ADDR=10.10.40.10`, so Wazuh (1514, 1515,
   514/udp, 55000) listens where the lab expects the SIEM.
4. Link `CORE-SW Gi0/2` (the SIEM port) to Cloud1. Lab hosts' Wazuh agents
   and firewall syslog now reach the Docker SIEM.
5. The IDS VM gets the SPAN port (`CORE-SW Gi0/3`) and a SOC NIC. Its Wazuh
   agent ships Suricata and Zeek logs to 10.10.40.10 (see `eve-ng-telemetry.md`).

## RAM on a 16 GB PC

| What | RAM |
|---|---|
| Windows host | ~3 GB |
| Docker Desktop: Wazuh (indexer heap 1 GB) + console + watcher | ~4 GB |
| Ollama qwen2.5:3b (only while triaging) | ~2.5 GB |
| EVE VM: CORE-SW 1 + CTRL-BLUE 0.5 + FW-CORE 1 + IDS 1.5 + DC-01 2-4 | 6-8 GB |

That is over 16 GB with everything on. Cap WSL in `%UserProfile%\.wslconfig`
(`[wsl2]` then `memory=6GB`), use Server Core for DC-01, and power on only the
nodes the current scenario needs. Without Ollama the watcher still opens cases
and SOAR still proposes playbooks; only the LLM triage note is missing.
